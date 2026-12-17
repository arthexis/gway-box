"""Bounded Codex rollout restore binding; never resume a session.

Inputs are explicitly selected, private staged copies and independently pinned
digests. No live path access, auth lookup, subprocess, or lease mutation.
"""
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import ctypes
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
import tempfile

def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

index = load("verify-codex-index")
bundle = index.bundle
MAX_ROLLOUT = 32 * 1024 * 1024
MAX_LINE = 4 * 1024 * 1024
MAX_ROWS = 100000
ISSUE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#[1-9][0-9]*")


def absolute(value):
    if (type(value) is not str or not value.startswith("/") or value.startswith("//") or
            str(PurePosixPath(value)) != value or ".." in PurePosixPath(value).parts):
        raise ValueError("canonical recorded absolute path required")
    return PurePosixPath(value)


def read(root, relative, digest, limit):
    if not isinstance(digest, str) or not bundle.HEX.fullmatch(digest):
        raise ValueError("trusted digest required")
    path = root / relative
    # Original recorded paths are never opened; check the restored tree only.
    if path.resolve(strict=True) != path:
        raise ValueError("staged link rejected")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or info.st_nlink != 1):
        raise ValueError("private staged file required")
    raw = bundle.read_regular(root, relative, limit)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("staged digest mismatch")
    return raw


def decompress_zstd(raw, limit=MAX_ROLLOUT):
    """Bounded single-frame native zstd; no external commands or file writes."""
    if not 0 < limit <= MAX_ROLLOUT or not raw.startswith(b"\x28\xb5\x2f\xfd"):
        raise ValueError("unsupported zstd frame")
    lib = ctypes.CDLL("libzstd.so.1")
    size_t = ctypes.c_size_t
    for name, args, result in (
            ("ZSTD_findFrameCompressedSize", [ctypes.c_void_p, size_t], size_t),
            ("ZSTD_isError", [size_t], ctypes.c_uint),
            ("ZSTD_decompress", [ctypes.c_void_p, size_t, ctypes.c_void_p, size_t], size_t)):
        fn = getattr(lib, name)
        fn.argtypes, fn.restype = args, result
    source = ctypes.create_string_buffer(raw)
    size = lib.ZSTD_findFrameCompressedSize(source, len(raw))
    if lib.ZSTD_isError(size) or size != len(raw):
        raise ValueError("invalid or concatenated zstd frame")
    output = ctypes.create_string_buffer(limit)
    size = lib.ZSTD_decompress(output, limit, source, len(raw))
    if lib.ZSTD_isError(size) or not 0 < size <= limit:
        raise ValueError("zstd decode failed or output bound exceeded")
    return output.raw[:size]


def reject_constant(value):
    raise ValueError("nonfinite JSON number")


def document(raw):
    try:
        return json.loads(raw, object_pairs_hook=bundle.unique_object, parse_constant=reject_constant)
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("invalid staged JSON") from None


def text_projection(item):
    """Pinned core TurnItem to v2 payload, simple text-only subset."""
    kind = item["type"]
    if kind in ("CommandExecution","McpToolCall"):
        return tool_projection(item)
    if kind == "Reasoning":
        summary,content=item.get("summary_text"),item.get("raw_content",[])
        if (set(item)-{"type","id","summary_text","raw_content"}
                or any(type(v) is not list or any(type(s) is not str for s in v)
                       for v in (summary,content))):
            raise ValueError("unsupported reasoning projection")
        return {"type":"reasoning","id":item["id"],"summary":summary,"content":content}
    if kind == "Plan":
        if set(item)!={"type","id","text"} or type(item["text"]) is not str:
            raise ValueError("unsupported plan")
        return {"type":"plan","id":item["id"],"text":item["text"]}
    if kind == "FunctionCallOutput":
        output = item.get("output")
        if (set(item)-{"type","id","name","namespace","output"}
                or type(item.get("name")) is not str or not item["name"]
                or item.get("namespace") is not None and type(item["namespace"]) is not str
                or type(output) is not str or len(output.encode("utf-8")) > 1024):
            raise ValueError("unsupported function output projection")
        return {"type":"functionCallOutput","id":item["id"],"name":item["name"],
                "namespace":item.get("namespace"),"output":output}
    content = item.get("content")
    if type(content) is not list:
        raise ValueError("unsupported item content")
    if kind == "AgentMessage":
        extras = ("moderation","phase","memory_citation","delivery","questions")
        if (set(item) - {"type","id","content",*extras}
                or any(item.get(key) is not None for key in extras)
                or any(type(part) is not dict or set(part) != {"type","text"}
                       or part["type"] != "Text" or type(part["text"]) is not str for part in content)):
            raise ValueError("unsupported agent message projection")
        return {"type":"agentMessage","id":item["id"],
                "text":"".join(part["text"] for part in content),
                "moderation":None,"phase":None,"memoryCitation":None,"delivery":None,"questions":None}
    if kind == "UserMessage":
        if (set(item) - {"type","id","content","client_id"}
                or item.get("client_id") is not None and type(item["client_id"]) is not str
                or any(type(part) is not dict or set(part) - {"type","text","text_elements"}
                       or part.get("type") != "text" or type(part.get("text")) is not str
                       or part.get("text_elements",[]) != [] for part in content)):
            raise ValueError("unsupported user message projection")
        return {"type":"userMessage","id":item["id"],"clientId":item.get("client_id"),
                "content":[{"type":"text","text":part["text"],"text_elements":[]} for part in content]}
    raise ValueError("unsupported item projection")


def duration_ms(value):
    if value is None:
        return None
    if (type(value) is not dict or set(value)!={"secs","nanos"}
            or type(value["secs"]) is not int or not 0<=value["secs"]<=2**53
            or type(value["nanos"]) is not int or not 0<=value["nanos"]<1000000000):
        raise ValueError("unsupported duration")
    return value["secs"]*1000+value["nanos"]//1000000


def tool_projection(item):
    """Narrow pinned upstream mapping; no command execution or redaction guess."""
    kind=item["type"]
    if kind=="CommandExecution":
        optional={"plugin_id","script_path","process_id","interaction_input","aggregated_output","exit_code","duration"}
        if (set(item)-({"type","id","command","cwd","parsed_cmd","source","status"}|optional)
                or any(item.get(k) is not None for k in ("plugin_id","script_path","process_id","interaction_input"))
                or item.get("command") not in (["true"],["false"])
                or item.get("parsed_cmd") != [{"type":"unknown","cmd":item["command"][0]}]
                or item.get("source")!="agent" or item.get("status") not in ("completed","failed","declined")):
            raise ValueError("unsupported command presentation")
        cwd=item.get("cwd")
        if type(cwd) is not str or not re.fullmatch(r"file:///[A-Za-z0-9_./-]+",cwd):
            raise ValueError("unsupported command cwd")
        absolute(cwd[7:])
        output=item.get("aggregated_output")
        exit_code=item.get("exit_code")
        if (output is not None and (type(output) is not str or len(output.encode("utf-8"))>65536)
                or exit_code is not None and (type(exit_code) is not int or not -2**31<=exit_code<2**31)):
            raise ValueError("unsupported command output")
        return {"type":"commandExecution","id":item["id"],"pluginId":None,"scriptPath":None,
                "command":item["command"][0],"cwd":cwd[7:],"processId":None,"source":"agent",
                "status":item["status"],"commandActions":[{"type":"unknown","command":item["command"][0]}],
                "aggregatedOutput":output or None,"exitCode":exit_code,"durationMs":duration_ms(item.get("duration"))}
    optional={"environment_id","connector_id","mcp_app_resource_uri","mcp_app_ui","link_id","app_name",
              "action_name","plugin_id","read_only_hint","result","error","duration"}
    if (set(item)-({"type","id","server","tool","arguments","status"}|optional)
            or any(item.get(k) is not None for k in optional-{"result","error","duration"})
            or any(type(item.get(k)) is not str or not item[k] for k in ("server","tool"))
            or type(item.get("arguments")) is not dict
            or len(json.dumps(item["arguments"],ensure_ascii=False,separators=(",",":")).encode())>262144
            or item.get("status") not in ("completed","failed")):
        raise ValueError("unsupported MCP presentation")
    result,error=item.get("result"),item.get("error")
    if result is not None:
        if (type(result) is not dict or set(result)-{"content","structuredContent","_meta","isError"}
                or result.get("_meta") is not None
                or result.get("isError") not in (None,True,False)
                or type(result.get("content")) is not list
                or any(type(p) is not dict or set(p)!={"type","text"} or p["type"]!="text"
                       or type(p["text"]) is not str for p in result["content"])
                or len(json.dumps(result,ensure_ascii=False,separators=(",",":")).encode())>65536):
            raise ValueError("unsupported MCP result")
        result={"content":result["content"],"structuredContent":result.get("structuredContent"),"_meta":None}
    if error is not None and (type(error) is not dict or set(error)!={"message"}
                              or type(error["message"]) is not str or len(error["message"].encode())>65536):
        raise ValueError("unsupported MCP error")
    return {"type":"mcpToolCall","id":item["id"],"server":item["server"],"tool":item["tool"],
            "environmentId":None,"status":item["status"],"arguments":item["arguments"],
            "appContext":None,"mcpAppUi":None,"pluginId":None,"readOnlyHint":None,
            "result":result,"error":error,"durationMs":duration_ms(item.get("duration"))}


def item_lifecycle(row, payload):
    started, completed = payload.get("started_at_ms"), payload.get("completed_at_ms")
    if any(value is not None and (type(value) is not int or not 0 <= value <= 2**63-1)
           for value in (started,completed)):
        raise ValueError("invalid item lifecycle")
    try:
        timestamp = row["timestamp"]
        if type(timestamp) is not str or not timestamp.endswith("Z"):
            raise ValueError("unsupported timestamp")
        date = datetime.fromisoformat(timestamp[:-1]+"+00:00")
        delta = date-datetime(1970,1,1,tzinfo=timezone.utc)
        fallback = delta.days*86400000+delta.seconds*1000+delta.microseconds//1000
    except (KeyError,TypeError,ValueError,OverflowError):
        raise ValueError("invalid rollout timestamp") from None
    return started if started is not None else fallback, started, completed


def verify(root, *, index_digest, recorded_home, recorded_workspace,
           issue, at, account_digest, policy_digest, journal_digest, rollout_digests,
           history_digest=None, verify_item_inventory=False, rebuild_destination=None):
    root = Path(root)
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise ValueError("canonical private stage required")
    st = root.lstat()
    if st.st_uid != os.geteuid() or st.st_mode & 0o077 or not stat.S_ISDIR(st.st_mode):
        raise ValueError("private stage required")
    home, workspace = absolute(recorded_home), absolute(recorded_workspace)
    if (not isinstance(issue, str) or not ISSUE.fullmatch(issue)
            or not isinstance(at, str) or not at or len(at) > 64
            or any(not isinstance(x, str) or not bundle.HEX.fullmatch(x)
                   for x in (account_digest, policy_digest))):
        raise ValueError("exact external dispatch binding required")
    dbpath = root / "state_5.sqlite"
    topology = index.verify(dbpath, index_digest)
    journal_key = hashlib.sha256((issue + "\n" + at).encode()).hexdigest()
    journal = document(read(root, "app-server/" + journal_key + ".json", journal_digest, 1024 * 1024))
    if (type(journal) is not dict or type(journal.get("schema")) is not int or journal["schema"] != 1
            or tuple(journal.get(key) for key in ("issue", "at", "workspace", "codex_home", "account", "policy"))
            != (issue, at, recorded_workspace, recorded_home, account_digest, policy_digest)
            or journal.get("phase") != "process_reaped" or journal.get("terminal_status") != "completed"
            or journal.get("error_code") is not None):
        raise ValueError("unsupported or mismatched dispatch journal")
    thread, turn = journal.get("thread_id"), journal.get("turn_id")
    if any(type(x) is not str or not index.THREAD.fullmatch(x) for x in (thread, turn)):
        raise ValueError("invalid dispatch identities")
    if journal.get("prior_thread_id") not in (None, thread):
        raise ValueError("prior thread mismatch")
    with closing(sqlite3.connect(dbpath.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        rows = db.execute("SELECT id,cwd,rollout_path,archived FROM threads LIMIT ?",
                          (index.MAX_THREADS + 1,)).fetchall()
    if len(rows) != topology["thread_count"]:
        raise ValueError("index inventory changed")
    if type(rollout_digests) is not dict or len(rollout_digests) != len(rows):
        raise ValueError("complete explicit rollout digests required")
    seen = set()
    bound = False
    projected = {}
    lineage = {}
    expected_items = []
    expected_payloads = {}
    item_versions = {}
    repeated_items = 0
    tool_items = 0
    mcp_items = command_items = 0
    expected_turns = []
    turn_metadata = {}
    compressed_count = 0
    total_decoded = 0
    for identity, cwd, rollout, archived in rows:
        original = absolute(rollout)
        absolute(cwd)
        try:
            relative = original.relative_to(home).as_posix()
        except ValueError:
            raise ValueError("rollout outside recorded home") from None
        # Owner index may retain the plain filename after compression.
        if relative.endswith(".jsonl") and relative not in rollout_digests:
            relative += ".zst"
        parts = PurePosixPath(relative).parts
        if (len(parts) < 2 or parts[0] != ("archived_sessions" if archived else "sessions")
                or not parts[-1].startswith("rollout-") or not parts[-1].endswith((".jsonl", ".jsonl.zst"))
                or relative in seen or relative not in rollout_digests):
            raise ValueError("unsupported or ambiguous rollout path")
        seen.add(relative)
        raw = read(root, relative, rollout_digests[relative], MAX_ROLLOUT)
        if relative.endswith(".zst"):
            raw = decompress_zstd(raw)
            compressed_count += 1
        total_decoded += len(raw)
        if total_decoded > 128 * 1024 * 1024:
            raise ValueError("aggregate decoded rollout bound exceeded")
        if not raw.endswith(b"\n"):
            raise ValueError("incomplete rollout tail")
        lines = raw.splitlines()
        if not lines or len(lines) > MAX_ROWS:
            raise ValueError("rollout row bound")
        starts, completes = [], []
        positions = []
        byte_offset = 0
        mode = None
        base = None
        first_ordinal = 0
        local_turns = {}
        for ordinal, line in enumerate(raw.splitlines(keepends=True)):
            positions.append((byte_offset, byte_offset + len(line)))
            byte_offset += len(line)
            if len(line) > MAX_LINE:
                raise ValueError("rollout line bound")
            row = document(line)
            if type(row) is not dict or type(row.get("type")) is not str or type(row.get("payload")) is not dict:
                raise ValueError("invalid rollout envelope")
            payload = row["payload"]
            if ordinal == 0:
                if (row["type"] != "session_meta" or payload.get("id") != identity
                        or payload.get("cwd") != cwd or payload.get("history_mode", "legacy") not in ("legacy", "paginated")
                        or payload.get("subagent_history_start_ordinal") is not None
                        or payload.get("inherited_history_visibility") not in (None,"all")
                        or payload.get("forked_from_ordinal_exclusive") is not None):
                    raise ValueError("rollout metadata mismatch or unsupported history mode")
                mode = payload.get("history_mode", "legacy")
                base = payload.get("history_base")
                if base is not None:
                    if (mode != "paginated" or type(base) is not dict
                            or set(base) != {"thread_id","end_ordinal_exclusive","end_byte_offset"}
                            or type(base["thread_id"]) is not str or not index.THREAD.fullmatch(base["thread_id"])
                            or type(base["end_ordinal_exclusive"]) is not int or base["end_ordinal_exclusive"] < 1
                            or type(base["end_byte_offset"]) is not int or base["end_byte_offset"] < 1
                            or payload.get("forked_from_id") not in (None, base["thread_id"])):
                        raise ValueError("unsupported history base")
                    first_ordinal = base["end_ordinal_exclusive"]
                elif payload.get("forked_from_id") is not None:
                    raise ValueError("rollout metadata mismatch or unsupported history mode")
            if mode == "paginated" and (type(row.get("ordinal")) is not int or row["ordinal"] != first_ordinal + ordinal):
                raise ValueError("noncontiguous paginated rollout ordinal")
            if ordinal != 0 and row["type"] == "session_meta":
                raise ValueError("duplicate session metadata")
            if verify_item_inventory and mode == "paginated" and ordinal:
                # Narrow complete local inventory: simple completed turns and
                # completed user/agent items. Other projection semantics defer.
                if row["type"] != "event_msg":
                    raise ValueError("unsupported projected item envelope")
                kind, tid = payload.get("type"), payload.get("turn_id")
                if type(tid) is not str or not tid:
                    raise ValueError("missing projected turn")
                if kind in ("task_started", "turn_started"):
                    if tid in local_turns:
                        raise ValueError("duplicate turn start")
                    local_turns[tid] = [first_ordinal + ordinal, positions[-1][0], None, None]
                    turn_metadata[(identity,tid)] = [payload.get("root_turn_id"),payload.get("client_turn_id"),None,None,None]
                elif kind in ("task_complete", "turn_complete"):
                    if tid not in local_turns or local_turns[tid][2] is not None or payload.get("error") is not None:
                        raise ValueError("unsupported terminal projection")
                    local_turns[tid][2:] = [first_ordinal + ordinal, positions[-1][1]]
                    meta=turn_metadata[(identity,tid)]
                    if meta[0] is None:
                        meta[0]=payload.get("root_turn_id")
                    meta[2:]=[payload.get("started_at"),payload.get("completed_at"),payload.get("duration_ms")]
                    if any(v is not None and type(v) is not str for v in meta[:2]) or any(
                            v is not None and (type(v) is not int or not 0<=v<=2**63-1) for v in meta[2:]):
                        raise ValueError("unsupported turn metadata")
                elif kind == "item_completed":
                    item = payload.get("item")
                    if (tid not in local_turns or local_turns[tid][2] is not None
                            or payload.get("thread_id") != identity or type(item) is not dict
                            or item.get("type") not in ("UserMessage","AgentMessage","FunctionCallOutput","McpToolCall","CommandExecution","Plan","Reasoning")
                            or type(item.get("id")) is not str or not item["id"]):
                        raise ValueError("unsupported completed item")
                    projection = text_projection(item)
                    key = (identity, tid, item["id"])
                    sequence = first_ordinal + ordinal
                    created, started, completed = item_lifecycle(row,payload)
                    if key in item_versions:
                        first, _, old_created, old_started, old_completed = item_versions[key]
                        if expected_payloads[key]["type"] != projection["type"]:
                            raise ValueError("item type change unsupported")
                        item_versions[key] = (first,sequence,old_created,
                                              old_started if old_started is not None else started,
                                              old_completed if old_completed is not None else completed)
                        repeated_items += 1
                    else:
                        item_versions[key] = (sequence,sequence,created,started,completed)
                        if projection["type"] == "functionCallOutput":
                            tool_items += 1
                        elif projection["type"] == "mcpToolCall":
                            mcp_items += 1
                        elif projection["type"] == "commandExecution":
                            command_items += 1
                    expected_payloads[key] = projection
                else:
                    raise ValueError("unsupported projection event")
            if identity == thread and row["type"] == "event_msg" and payload.get("turn_id") == turn:
                kind = payload.get("type")
                if kind in ("task_started", "turn_started"):
                    starts.append(ordinal)
                elif kind in ("task_complete", "turn_complete"):
                    if payload.get("error") is not None:
                        raise ValueError("terminal error conflict")
                    completes.append(ordinal)
                elif kind == "turn_aborted":
                    raise ValueError("terminal abort conflict")
        if mode == "paginated":
            projected[identity] = (len(raw), first_ordinal + len(lines))
            lineage[identity] = (base, first_ordinal, [end for _, end in positions])
            if verify_item_inventory:
                for tid, offsets in local_turns.items():
                    if offsets[2] is None:
                        raise ValueError("uncompleted projected turn")
                    expected_turns.append((identity, tid, *offsets, "completed", None))
        if identity == thread:
            if cwd != str(workspace) or len(starts) != 1 or len(completes) != 1 or starts[0] >= completes[0]:
                raise ValueError("exact completed turn/workspace not proven")
            bound = True
            if mode == "paginated":
                target_positions = (first_ordinal + starts[0], positions[starts[0]][0], first_ordinal + completes[0], positions[completes[0]][1])
            else:
                target_positions = None
    if not bound or seen != set(rollout_digests):
        raise ValueError("unresolved rollout or dispatch binding")
    expected_items = [(*key,version[0],expected_payloads[key]["type"])
                      for key,version in item_versions.items()]
    # Validate each exact ancestor bookmark against the ancestor's own
    # logical uncompressed byte boundary; no inferred ancestry or replay.
    for identity, (base, _, _) in lineage.items():
        visited = {identity}
        while base is not None:
            parent = base["thread_id"]
            if parent in visited or parent not in lineage:
                raise ValueError("missing or cyclic rollout lineage")
            visited.add(parent)
            ancestor, start, ends = lineage[parent]
            offset = base["end_ordinal_exclusive"] - start - 1
            if not 0 <= offset < len(ends) or ends[offset] != base["end_byte_offset"]:
                raise ValueError("ancestor bookmark mismatch")
            base = ancestor
    # Verify visible inherited prefix, excluding later ancestor suffix.
    segments = []
    inherited_turns = inherited_items = 0
    if verify_item_inventory and thread in lineage:
        current, cutoff = thread, None
        while True:
            ancestor, start, ends = lineage[current]
            end = start + len(ends) if cutoff is None else cutoff
            segments.append((current, start, end))
            if ancestor is None:
                break
            current, cutoff = ancestor["thread_id"], ancestor["end_ordinal_exclusive"]
        segments.reverse()
        visible = set()
        for owner, start, end in segments:
            local = [row for row in expected_turns if row[0]==owner and start<=row[2]<end]
            if any(row[4]>=end or row[1] in visible for row in local):
                raise ValueError("ambiguous or partial inherited turn")
            ids = {row[1] for row in local}
            visible.update(ids)
            items = [row for row in expected_items if row[0]==owner and start<=row[3]<end]
            if any(row[1] not in ids for row in items):
                raise ValueError("inherited item without visible complete turn")
            if owner != thread:
                inherited_turns += len(local)
                inherited_items += len(items)
    # A fully materialized projection must agree with the
    # actual JSONL byte offsets, ordinal, and exact completed dispatch turn.
    # Explicit staged filename is a mapping, not discovery of Codex storage.
    if rebuild_destination is not None:
        if not projected or not verify_item_inventory or target_positions is None or history_digest is not None:
            raise ValueError("strict rollout-only reconstruction required")
    elif projected:
        if history_digest is None or target_positions is None:
            raise ValueError("paginated dispatch projection required")
        history = root / "thread-history.sqlite"
        read(root, history.name, history_digest, 32 * 1024 * 1024)
        if any(os.path.lexists(str(history) + suffix) for suffix in ("-wal", "-shm", "-journal")):
            raise ValueError("standalone history snapshot required")
        with closing(sqlite3.connect(history.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ValueError("history integrity mismatch")
            checkpoints = db.execute("SELECT thread_id,next_rollout_byte_offset,next_rollout_ordinal "
                                     "FROM thread_history_projection_state LIMIT ?", (index.MAX_THREADS+1,)).fetchall()
            if len(checkpoints) != len(projected) or dict((k, (b, o)) for k,b,o in checkpoints) != projected:
                raise ValueError("projection checkpoint mismatch")
            turns = db.execute("SELECT rollout_ordinal,rollout_byte_offset,rollout_end_ordinal,"
                               "rollout_end_byte_offset,status,error_json FROM thread_turns "
                               "WHERE thread_id=? AND turn_id=?", (thread, turn)).fetchall()
            if turns != [(*target_positions, "completed", None)]:
                raise ValueError("projection turn mismatch")
            if verify_item_inventory:
                actual_turns = db.execute("SELECT thread_id,turn_id,rollout_ordinal,rollout_byte_offset,"
                    "rollout_end_ordinal,rollout_end_byte_offset,status,error_json FROM thread_turns LIMIT ?",
                    (MAX_ROWS+1,)).fetchall()
                actual_items = db.execute("SELECT thread_id,turn_id,item_id,rollout_ordinal,item_type,item_json,updated_at_ordinal,created_at_ms,started_at_ms,completed_at_ms FROM thread_items LIMIT ?",
                    (MAX_ROWS+1,)).fetchall()
                if (len(expected_turns) > MAX_ROWS or len(expected_items) > MAX_ROWS
                        or sorted(actual_turns) != sorted(expected_turns)
                        or sorted(row[:5] for row in actual_items) != sorted(expected_items)
                        or len(set(expected_items)) != len(expected_items)):
                    raise ValueError("projected inventory mismatch")
                for row in actual_items:
                    if type(row[5]) is not str or document(row[5]) != expected_payloads[row[:3]]:
                        raise ValueError("projected text payload mismatch")
                    version = item_versions[row[:3]]
                    if tuple(row[6:]) != version[1:]:
                        raise ValueError("projected item lifecycle mismatch")
                for owner,start,end in segments:
                    actual = db.execute("SELECT turn_id,item_id,rollout_ordinal FROM thread_items "
                        "WHERE thread_id=? AND rollout_ordinal>=? AND rollout_ordinal<?",
                        (owner,start,end)).fetchall()
                    expected = sorted((row[1],row[2],row[3]) for row in expected_items
                                      if row[0]==owner and start<=row[3]<end)
                    if sorted(actual) != expected:
                        raise ValueError("visible inherited item mismatch")
        read(root, history.name, history_digest, 32 * 1024 * 1024)
    elif history_digest is not None:
        raise ValueError("unexpected history snapshot")
    # Recheck all selected bytes; no path or identity is emitted in result.
    index.verify(dbpath, index_digest)
    read(root, "app-server/" + journal_key + ".json", journal_digest, 1024 * 1024)
    for path, digest in rollout_digests.items():
        read(root, path, digest, MAX_ROLLOUT)
    rebuilt = None
    if rebuild_destination is not None:
        rebuilt = publish_projection(root, rebuild_destination, projected, expected_turns,
                                     expected_items, expected_payloads, item_versions, turn_metadata)
    return {"status": "staged-paginated-dispatch-binding-verified" if projected else "staged-legacy-rollout-binding-verified", "thread_count": len(rows),
            "matched_completed_turn": True, "session_rollouts_verified": True,
            "account_digest_matched": True, "projection_checkpoint_verified": bool(projected and rebuilt is None),
            "reconstructed_subset_sha256": rebuilt,
            "local_mcp_items": mcp_items, "local_command_items": command_items,
            "complete_history_projection_verified": False,
            "local_item_turn_inventory_verified": bool(projected and verify_item_inventory and rebuilt is None),
            "local_text_payloads_verified": bool(projected and verify_item_inventory and rebuilt is None),
            "local_function_outputs_verified": tool_items, "repeated_item_updates_verified": repeated_items,
            "inherited_turn_count": inherited_turns, "inherited_item_count": inherited_items,
            "lineage_bookmarks_verified": len([1 for base,_,_ in lineage.values() if base is not None]),
            "compressed_rollouts_verified": compressed_count, "resume_authorized": False,
            "lease_reconciled": False, "original_process_cleanup_verified": False,
            "production_last_good": False, "backup_admitted": False}


def restore_bound_workspace(root, capture_root, destination, capture_digest, **bindings):
    """Compose existing verification and capture restoration; not admission.

    The caller supplies externally pinned inputs and a canonical original
    workspace binding. No original path is opened or modified.
    """
    checked = verify(root, **bindings)
    worktree = load("restore-worktree").restore(
        capture_root, destination, capture_digest,
        expected_workspace=bindings["recorded_workspace"])
    return {"status": "staged-dispatch-and-workspace-restored",
            "dispatch": checked, "worktree": worktree,
            "resume_authorized": False, "lease_reconciled": False,
            "production_last_good": False, "backup_admitted": False}


def publish_projection(source, destination, checkpoints, turns, items, payloads, versions, turn_metadata):
    """Native table layout with explicitly non-native subset provenance."""
    destination=Path(destination)
    parent=destination.parent
    if (not destination.is_absolute() or parent.resolve(strict=True)!=parent
            or parent==source or source in parent.parents
            or os.path.lexists(destination)):
        raise ValueError("separate new reconstruction destination required")
    info=parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
        raise ValueError("private reconstruction parent required")
    if len(turns)>MAX_ROWS or len(items)>MAX_ROWS:
        raise ValueError("reconstruction inventory bound")
    with tempfile.TemporaryDirectory(dir=parent,prefix=".projection-") as tmp:
        path=Path(tmp)/"subset.sqlite"
        with closing(sqlite3.connect(path)) as db,db:
            db.execute("CREATE TABLE box_projection_scope(scope TEXT NOT NULL)")
            db.execute("INSERT INTO box_projection_scope VALUES ('disposable-subset-not-native')")
            apply_native_schema(db)
            db.executemany("INSERT INTO thread_history_projection_state VALUES (?,?,?)",[(k,*v) for k,v in sorted(checkpoints.items())])
            for row in sorted(turns):
                key=row[:2]
                own=sorted((i for i in items if i[:2]==key),key=lambda i:i[3])
                users=[i[2] for i in own if i[4]=="userMessage"]
                agents=[i[2] for i in own if i[4]=="agentMessage"]
                db.execute("INSERT INTO thread_turns(thread_id,turn_id,rollout_ordinal,rollout_byte_offset,rollout_end_ordinal,rollout_end_byte_offset,status,error_json,root_turn_id,client_turn_id,started_at,completed_at,duration_ms,first_user_item_id,final_agent_item_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (*row,*turn_metadata[key],users[0] if users else None,agents[-1] if agents else None))
            db.executemany("INSERT INTO thread_items(thread_id,turn_id,item_id,rollout_ordinal,item_type,item_json,updated_at_ordinal,created_at_ms,started_at_ms,completed_at_ms) VALUES (?,?,?,?,?,?,?,?,?,?)",
                [(*row,json.dumps(payloads[row[:3]],sort_keys=True,separators=(",",":")),*versions[row[:3]][1:]) for row in sorted(items)])
            if db.execute("PRAGMA integrity_check").fetchall()!=[("ok",)]:
                raise ValueError("reconstructed subset integrity failed")
        path.chmod(0o600)
        with path.open("rb") as stream:
            digest=hashlib.file_digest(stream,"sha256").hexdigest()
            os.fsync(stream.fileno())
        os.link(path,destination,follow_symlinks=False)
        path.unlink()
        fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return digest


def apply_native_schema(db):
    """Apply only reviewed offline schema SQL, not arbitrary input migrations."""
    path=Path(__file__).with_name("codex-thread-history-schema.json")
    raw=path.read_bytes()
    data=document(raw)
    if data["revision"]!="58a34cdec07973026e933ce8ee6d436df11d22b9" or len(data["migrations"])!=10:
        raise ValueError("unsupported pinned schema")
    for ordinal,entry in enumerate(data["migrations"],1):
        sql=entry["sql"].encode("utf-8")
        digest=hashlib.sha1(b"blob "+str(len(sql)).encode()+b"\x00"+sql).hexdigest()
        if not entry["path"].startswith(f"{ordinal:04d}_") or digest!=entry["git_blob_sha1"]:
            raise ValueError("pinned migration blob mismatch")
        db.executescript(entry["sql"])
