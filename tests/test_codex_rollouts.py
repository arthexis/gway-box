from contextlib import closing
import hashlib
import ctypes
import base64
import platform
import shutil
import importlib.util
import json
import os
import subprocess
from pathlib import Path
import sqlite3
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

snapshot, restore, verify = (load(n) for n in ("snapshot-sqlite", "restore-sqlite", "verify-codex-rollouts"))
A = "11111111-1111-1111-1111-111111111111"
B = "22222222-2222-2222-2222-222222222222"
TURN = "33333333-3333-3333-3333-333333333333"
HOME, WORK = "/fixture/original/codex", "/fixture/original/workspace"
ISSUE, AT = "fixture/repo#1", "2026-01-01T00:00:00Z"
REL_A, REL_B = "sessions/2026/01/01/rollout-a.jsonl", "archived_sessions/rollout-b.jsonl"

def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(raw)
    path.chmod(0o600)
    return hashlib.sha256(raw).hexdigest()

def line(kind, payload):
    return {"timestamp": AT, "type": kind, "payload": payload}

class RolloutTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.workspace = str(self.root / "workspace")
        self.stage = self.root / "stage"
        self.stage.mkdir(mode=0o700)
        self.args = {"recorded_home": HOME, "recorded_workspace": self.workspace, "issue": ISSUE, "at": AT,
                     "account_digest": "a"*64, "policy_digest": "b"*64}
        self.journal = {"schema": 1, "issue": ISSUE, "at": AT, "workspace": self.workspace, "codex_home": HOME,
                        "account": "a"*64, "policy": "b"*64, "phase": "process_reaped",
                        "thread_id": A, "turn_id": TURN, "prior_thread_id": None,
                        "terminal_status": "completed", "error_code": None}
        self.journal_path = self.stage / "app-server" / (hashlib.sha256((ISSUE+"\n"+AT).encode()).hexdigest()+".json")
        self.lines = [line("session_meta", {"id": A, "cwd": self.workspace}),
                      line("event_msg", {"type": "task_started", "turn_id": TURN}),
                      line("event_msg", {"type": "task_complete", "turn_id": TURN})]
        self.args["rollout_digests"] = {}
        self.write_rollout(REL_A, self.lines)
        self.write_rollout(REL_B, [line("session_meta", {"id": B, "cwd": self.workspace})])
        self.write_journal()
        source = self.root / "source.sqlite"
        with closing(sqlite3.connect(source)) as db, db:
            db.execute("CREATE TABLE threads(id TEXT, attached_thread_parent_id TEXT, archived INTEGER, cwd TEXT, rollout_path TEXT)")
            db.executemany("INSERT INTO threads VALUES (?,?,?,?,?)",
                           [(A, B, 0, self.workspace, HOME+"/"+REL_A), (B, None, 1, self.workspace, HOME+"/"+REL_B)])
        snap = self.root / "snapshot.sqlite"
        receipt = snapshot.snapshot(source, snap)
        self.args["index_digest"] = receipt["sha256"]
        restore.restore(snap, self.stage/"state_5.sqlite", receipt["sha256"])

    def write_rollout(self, rel, lines):
        raw = b"".join(json.dumps(x).encode()+b"\n" for x in lines)
        # Copy actual fixture bytes into stage rather than interpreting actions.
        source = self.root / ("source-" + Path(rel).name)
        digest = write(source, raw)
        self.args["rollout_digests"][rel] = write(self.stage/rel, source.read_bytes())
        self.assertEqual(digest, self.args["rollout_digests"][rel])

    def write_journal(self):
        self.args["journal_digest"] = write(self.journal_path, json.dumps(self.journal).encode())

    def check(self):
        return verify.verify(self.stage, **self.args)

    def test_restored_exact_completed_turn(self):
        before = {p: p.read_bytes() for p in self.stage.rglob("*") if p.is_file()}
        result = self.check()
        self.assertTrue(result["matched_completed_turn"])
        self.assertFalse(result["resume_authorized"])
        self.assertFalse(result["lease_reconciled"])
        self.assertNotIn(A, str(result))
        self.assertEqual(before, {p: p.read_bytes() for p in before})

    def test_mismatched_thread(self):
        self.lines[0]["payload"]["id"] = B
        self.write_rollout(REL_A, self.lines)
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_workspace(self):
        self.lines[0]["payload"]["cwd"] = "/wrong"
        self.write_rollout(REL_A, self.lines)
        with self.assertRaises(ValueError):
            self.check()

    def test_duplicate_terminal(self):
        self.write_rollout(REL_A, self.lines + [self.lines[-1]])
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_account_or_policy(self):
        for key in ("account", "policy"):
            old = self.journal[key]
            self.journal[key] = "c"*64
            self.write_journal()
            with self.assertRaises(ValueError):
                self.check()
            self.journal[key] = old
        self.write_journal()

    def test_unconfirmed_journal(self):
        self.journal["phase"] = "acknowledged"
        self.write_journal()
        with self.assertRaises(ValueError):
            self.check()

    def test_paginated_mode_deferred(self):
        self.lines[0]["payload"]["history_mode"] = "paginated"
        self.write_rollout(REL_A, self.lines)
        with self.assertRaises(ValueError):
            self.check()

    def paginated(self, items=False, lineage=False, updates=False, tools=False):
        self.lines[0]["payload"]["history_mode"] = "paginated"
        start = 0
        if lineage:
            parent = [line("session_meta", {"id": B, "cwd": self.workspace, "history_mode":"paginated"})]
            parent += [line("event_msg",{"type":"task_started","turn_id":"parent-turn"}),
                       line("event_msg",{"type":"item_completed","thread_id":B,"turn_id":"parent-turn",
                             "item":{"type":"UserMessage","id":"parent-item","content":[{"type":"text","text":"inherited request","text_elements":[]}]}}),
                       line("event_msg",{"type":"task_complete","turn_id":"parent-turn"}),
                       line("event_msg",{"type":"task_started","turn_id":"excluded-turn"}),
                       line("event_msg",{"type":"item_completed","thread_id":B,"turn_id":"excluded-turn",
                             "item":{"type":"AgentMessage","id":"excluded-item","content":[{"type":"Text","text":"excluded suffix"}]}}),
                       line("event_msg",{"type":"task_complete","turn_id":"excluded-turn"})]
            for ordinal,row in enumerate(parent):
                row["ordinal"]=ordinal
            self.write_rollout(REL_B, parent)
            parent_parts = (self.stage/REL_B).read_bytes().splitlines(keepends=True)
            parent_size = sum(map(len,parent_parts))
            self.lines[0]["payload"]["history_base"] = {"thread_id": B, "end_ordinal_exclusive": 4, "end_byte_offset": sum(map(len,parent_parts[:4]))}
            start = 4
        if items:
            self.lines.insert(2,line("event_msg", {"type":"item_completed","thread_id":A,"turn_id":TURN,
                              "item":{"type":"AgentMessage","id":"fixture-item","content":[{"type":"Text","text":"fixture "},{"type":"Text","text":"response"}]}}))
        if updates:
            self.lines.insert(3,line("event_msg",{"type":"item_completed","thread_id":A,"turn_id":TURN,
                "started_at_ms":123,"completed_at_ms":456,
                "item":{"type":"AgentMessage","id":"fixture-item","content":[{"type":"Text","text":"corrected response"}]}}))
            self.lines.insert(4,line("event_msg",{"type":"item_completed","thread_id":A,"turn_id":TURN,
                "started_at_ms":200,"completed_at_ms":300,
                "item":{"type":"FunctionCallOutput","id":"tool-item","name":"fixture_tool","namespace":"fixture","output":"result"}}))
            self.lines.insert(5,line("event_msg",{"type":"item_completed","thread_id":A,"turn_id":TURN,
                "started_at_ms":999,"completed_at_ms":888,
                "item":{"type":"FunctionCallOutput","id":"tool-item","name":"fixture_tool","namespace":"fixture","output":"corrected result"}}))
        if tools:
            self.lines.insert(-1,line("event_msg",{"type":"item_completed","thread_id":A,"turn_id":TURN,
                "item":{"type":"CommandExecution","id":"command-item","command":["true"],"cwd":"file://"+self.workspace,
                        "parsed_cmd":[{"type":"unknown","cmd":"true"}],"source":"agent","status":"completed",
                        "aggregated_output":"","exit_code":0,"duration":{"secs":0,"nanos":12000000}}}))
            self.lines.insert(-1,line("event_msg",{"type":"item_completed","thread_id":A,"turn_id":TURN,
                "item":{"type":"McpToolCall","id":"mcp-item","server":"fixture","tool":"fixture_read",
                        "arguments":{"key":"value"},"status":"completed","result":{"content":[{"type":"text","text":"result"}],"isError":False}}}))
        for i, row in enumerate(self.lines, start):
            row["ordinal"] = i
        self.write_rollout(REL_A, self.lines)
        parts = (self.stage/REL_A).read_bytes().splitlines(keepends=True)
        history = self.root/"projection.sqlite"
        with closing(sqlite3.connect(history)) as db, db:
            db.execute("CREATE TABLE thread_history_projection_state(thread_id TEXT PRIMARY KEY,next_rollout_byte_offset INTEGER,next_rollout_ordinal INTEGER)")
            db.execute("CREATE TABLE thread_turns(thread_id TEXT,turn_id TEXT,rollout_ordinal INTEGER,rollout_byte_offset INTEGER,rollout_end_ordinal INTEGER,rollout_end_byte_offset INTEGER,status TEXT,error_json TEXT)")
            db.execute("CREATE TABLE thread_items(thread_id TEXT,turn_id TEXT,item_id TEXT,rollout_ordinal INTEGER,item_type TEXT,item_json TEXT,updated_at_ordinal INTEGER,created_at_ms INTEGER,started_at_ms INTEGER,completed_at_ms INTEGER)")
            db.execute("INSERT INTO thread_history_projection_state VALUES (?,?,?)", (A, sum(map(len,parts)), start+len(parts)))
            if lineage:
                db.execute("INSERT INTO thread_history_projection_state VALUES (?,?,?)", (B,parent_size,len(parent_parts)))
                for tid,begin,end in (("parent-turn",1,3),("excluded-turn",4,6)):
                    db.execute("INSERT INTO thread_turns VALUES (?,?,?,?,?,?,?,?)",(B,tid,begin,sum(map(len,parent_parts[:begin])),end,sum(map(len,parent_parts[:end+1])),"completed",None))
                db.execute("INSERT INTO thread_items(thread_id,turn_id,item_id,rollout_ordinal,item_type,item_json) VALUES (?,?,?,?,?,?)",(B,"parent-turn","parent-item",2,"userMessage",json.dumps({"type":"userMessage","id":"parent-item","clientId":None,"content":[{"type":"text","text":"inherited request","text_elements":[]}]})))
                db.execute("INSERT INTO thread_items(thread_id,turn_id,item_id,rollout_ordinal,item_type,item_json) VALUES (?,?,?,?,?,?)",(B,"excluded-turn","excluded-item",5,"agentMessage",json.dumps({"type":"agentMessage","id":"excluded-item","text":"excluded suffix","moderation":None,"phase":None,"memoryCitation":None,"delivery":None,"questions":None})))
            db.execute("INSERT INTO thread_turns VALUES (?,?,?,?,?,?,?,?)", (A, TURN, start+1, len(parts[0]), start+len(parts)-1, sum(map(len,parts)), "completed", None))
            if items:
                db.execute("INSERT INTO thread_items(thread_id,turn_id,item_id,rollout_ordinal,item_type,item_json) VALUES (?,?,?,?,?,?)",(A,TURN,"fixture-item",start+2,"agentMessage",json.dumps({"type":"agentMessage","id":"fixture-item","text":"fixture response","moderation":None,"phase":None,"memoryCitation":None,"delivery":None,"questions":None})))
                self.args["verify_item_inventory"] = True
            db.execute("UPDATE thread_items SET updated_at_ordinal=rollout_ordinal,created_at_ms=1767225600000")
            if updates:
                db.execute("UPDATE thread_items SET item_json=json_set(item_json,'$.text','corrected response'),updated_at_ordinal=?,started_at_ms=123,completed_at_ms=456 WHERE item_id='fixture-item'",(start+3,))
                db.execute("INSERT INTO thread_items VALUES (?,?,?,?,?,?,?,?,?,?)",(A,TURN,"tool-item",start+4,"functionCallOutput",json.dumps({"type":"functionCallOutput","id":"tool-item","name":"fixture_tool","namespace":"fixture","output":"corrected result"}),start+5,200,200,300))
            if tools:
                for ordinal,row in enumerate(self.lines,start):
                    item=row["payload"].get("item",{})
                    if item.get("id")=="command-item":
                        projected={"type":"commandExecution","id":"command-item","pluginId":None,"scriptPath":None,
                            "command":"true","cwd":self.workspace,"processId":None,"source":"agent","status":"completed",
                            "commandActions":[{"type":"unknown","command":"true"}],"aggregatedOutput":None,"exitCode":0,"durationMs":12}
                    elif item.get("id")=="mcp-item":
                        projected={"type":"mcpToolCall","id":"mcp-item","server":"fixture","tool":"fixture_read",
                            "environmentId":None,"status":"completed","arguments":{"key":"value"},"appContext":None,
                            "mcpAppUi":None,"pluginId":None,"readOnlyHint":None,"result":{"content":[{"type":"text","text":"result"}],"structuredContent":None,"_meta":None},"error":None,"durationMs":None}
                    else:
                        continue
                    db.execute("INSERT INTO thread_items VALUES (?,?,?,?,?,?,?,?,?,?)",(A,TURN,item["id"],ordinal,projected["type"],json.dumps(projected),ordinal,1767225600000,None,None))
        snap = self.root/"projection-snapshot.sqlite"
        receipt = snapshot.snapshot(history,snap)
        self.args["history_digest"] = receipt["sha256"]
        restore.restore(snap,self.stage/"thread-history.sqlite",receipt["sha256"])

    def test_paginated_exact_checkpoint_and_turn(self):
        self.paginated()
        result = self.check()
        self.assertTrue(result["projection_checkpoint_verified"])
        self.assertFalse(result["complete_history_projection_verified"])
        self.assertFalse(result["resume_authorized"])

    def compress(self, rel):
        lib = ctypes.CDLL("libzstd.so.1")
        n = ctypes.c_size_t
        lib.ZSTD_compressBound.argtypes, lib.ZSTD_compressBound.restype = [n], n
        lib.ZSTD_compress.argtypes, lib.ZSTD_compress.restype = [ctypes.c_void_p,n,ctypes.c_void_p,n,ctypes.c_int], n
        plain = (self.stage/rel).read_bytes()
        source = ctypes.create_string_buffer(plain)
        capacity = lib.ZSTD_compressBound(len(plain))
        output = ctypes.create_string_buffer(capacity)
        size = lib.ZSTD_compress(output,capacity,source,len(plain),1)
        self.assertLessEqual(size,capacity)
        self.args["rollout_digests"][rel+".zst"] = write(self.stage/(rel+".zst"),output.raw[:size])
        del self.args["rollout_digests"][rel]
        (self.stage/rel).unlink()
        return plain

    def test_compressed_lineage_and_complete_local_inventory(self):
        self.paginated(items=True,lineage=True)
        self.compress(REL_A)
        self.compress(REL_B)
        result = self.check()
        self.assertEqual(result["compressed_rollouts_verified"],2)
        self.assertEqual(result["lineage_bookmarks_verified"],1)
        self.assertTrue(result["local_item_turn_inventory_verified"])
        self.assertTrue(result["local_text_payloads_verified"])
        self.assertEqual(result["inherited_turn_count"],1)
        self.assertEqual(result["inherited_item_count"],1)
        self.assertFalse(result["complete_history_projection_verified"])

    def test_bad_lineage_bookmark(self):
        self.paginated(items=True,lineage=True)
        self.lines[0]["payload"]["history_base"]["end_byte_offset"] -= 1
        self.write_rollout(REL_A,self.lines)
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_projected_item(self):
        self.paginated(items=True)
        path = self.stage/"thread-history.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("DELETE FROM thread_items")
        self.args["history_digest"] = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaises(ValueError):
            self.check()

    def test_changed_projected_content_with_valid_digest(self):
        self.paginated(items=True,lineage=True)
        path = self.stage/"thread-history.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE thread_items SET item_json=json_set(item_json,'$.text','different') WHERE item_id='fixture-item'")
        self.args["history_digest"] = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError,"projected text payload mismatch"):
            self.check()

    def test_ancestor_payload_mismatch(self):
        self.paginated(items=True,lineage=True)
        path = self.stage/"thread-history.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE thread_items SET item_json=json_set(item_json,'$.content[0].text','different') WHERE item_id='parent-item'")
        self.args["history_digest"] = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError,"projected text payload mismatch"):
            self.check()

    def test_tool_projection_and_independent_subset_reconstruction(self):
        self.paginated(items=True,lineage=True,updates=True,tools=True)
        self.compress(REL_A)
        original=self.check()
        self.assertEqual(original["local_mcp_items"],1)
        self.assertEqual(original["local_command_items"],1)
        source=self.stage/"thread-history.sqlite"
        before=source.read_bytes()
        target=self.root/"rebuilt.sqlite"
        args=dict(self.args)
        del args["history_digest"]
        result=verify.verify(self.stage,rebuild_destination=target,**args)
        self.assertFalse(result["projection_checkpoint_verified"])
        self.assertFalse(result["resume_authorized"])
        self.assertEqual(result["reconstructed_subset_sha256"],hashlib.sha256(target.read_bytes()).hexdigest())
        self.assertEqual(source.read_bytes(),before)
        with self.assertRaises(ValueError):
            verify.verify(self.stage,rebuild_destination=target,**args)
        with closing(sqlite3.connect(target)) as db:
            self.assertEqual(db.execute("SELECT scope FROM box_projection_scope").fetchone(),("disposable-subset-not-native",))
        write(source,target.read_bytes())
        self.args["history_digest"]=result["reconstructed_subset_sha256"]
        self.assertEqual(self.check()["local_command_items"],1)

    def test_native_schema_and_persisted_large_outputs(self):
        self.paginated(items=True,lineage=True,updates=True,tools=True)
        for row in self.lines:
            item=row["payload"].get("item",{})
            if item.get("id")=="command-item":
                item["aggregated_output"]="a"*32740+"\n... command output truncated for persistence ...\n"+"b"*32740
                self.assertLessEqual(len(item["aggregated_output"].encode()),65536)
            if item.get("id")=="mcp-item":
                item["result"]["content"][0]["text"]="head"+"x"*60000+"…100000 chars truncated…tail"
        self.write_rollout(REL_A,self.lines)
        args=dict(self.args)
        del args["history_digest"]
        target=self.root/"native-layout.sqlite"
        result=verify.verify(self.stage,rebuild_destination=target,**args)
        self.assertFalse(result["resume_authorized"])
        with closing(sqlite3.connect(target)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM thread_realtime_items").fetchone(),(0,))
            self.assertEqual(db.execute("SELECT first_user_item_id FROM thread_turns WHERE turn_id='parent-turn'").fetchone(),("parent-item",))
            self.assertEqual(db.execute("SELECT final_agent_item_id FROM thread_turns WHERE turn_id=?",(TURN,)).fetchone(),("fixture-item",))
            self.assertEqual(db.execute("SELECT count(*) FROM sqlite_master WHERE name='idx_thread_items_updated_page'").fetchone(),(1,))
            self.assertEqual(db.execute("SELECT count(*) FROM sqlite_master WHERE name='_sqlx_migrations'").fetchone(),(0,))
            command=json.loads(db.execute("SELECT item_json FROM thread_items WHERE item_id='command-item'").fetchone()[0])
            mcp=json.loads(db.execute("SELECT item_json FROM thread_items WHERE item_id='mcp-item'").fetchone()[0])
            self.assertIn("command output truncated for persistence",command["aggregatedOutput"])
            self.assertTrue(mcp["result"]["content"][0]["text"].endswith("tail"))
        self.assertTrue((self.stage/"thread-history.sqlite").exists())

    def test_reasoning_and_structured_mcp(self):
        self.assertEqual(verify.text_projection({"type":"Reasoning","id":"r","summary_text":["summary"],"raw_content":["synthetic"]}),
                         {"type":"reasoning","id":"r","summary":["summary"],"content":["synthetic"]})
        item={"type":"McpToolCall","id":"m","server":"fixture","tool":"read","arguments":{},"status":"completed",
              "result":{"content":[],"structuredContent":{"fixture":True}}}
        self.assertEqual(verify.tool_projection(item)["result"]["structuredContent"],{"fixture":True})

    def test_persisted_tool_bounds_and_plan(self):
        item={"type":"McpToolCall","id":"fixture","server":"fixture","tool":"read","arguments":{},"status":"completed",
              "result":{"content":[{"type":"text","text":"x"*65536}]}}
        with self.assertRaises(ValueError):
            verify.tool_projection(item)
        self.assertEqual(verify.text_projection({"type":"Plan","id":"p","text":"fixture plan"}),
                         {"type":"plan","id":"p","text":"fixture plan"})

    def test_tool_projection_tampered_result(self):
        self.paginated(items=True,tools=True)
        path=self.stage/"thread-history.sqlite"
        with closing(sqlite3.connect(path)) as db,db:
            db.execute("UPDATE thread_items SET item_json=json_set(item_json,'$.exitCode',1) WHERE item_id='command-item'")
        self.args["history_digest"]=hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError,"projected text payload mismatch"):
            self.check()

    def test_repeated_items_and_function_output(self):
        self.paginated(items=True,lineage=True,updates=True)
        result = self.check()
        self.assertEqual(result["repeated_item_updates_verified"],2)
        self.assertEqual(result["local_function_outputs_verified"],1)
        self.assertFalse(result["resume_authorized"])

    def test_repeated_update_stale_projection(self):
        self.paginated(items=True,updates=True)
        path = self.stage/"thread-history.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE thread_items SET updated_at_ordinal=rollout_ordinal WHERE item_id='tool-item'")
        self.args["history_digest"] = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError,"projected item lifecycle mismatch"):
            self.check()

    def test_repeated_update_lifecycle_not_rewritten(self):
        self.paginated(items=True,updates=True)
        path = self.stage/"thread-history.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE thread_items SET created_at_ms=999,started_at_ms=999 WHERE item_id='tool-item'")
        self.args["history_digest"] = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError,"projected item lifecycle mismatch"):
            self.check()

    def test_compressed_trailing_frame_and_bound(self):
        self.paginated()
        plain = self.compress(REL_A)
        path = self.stage/(REL_A+".zst")
        raw = path.read_bytes()
        with self.assertRaises(ValueError):
            verify.decompress_zstd(raw,len(plain)-1)
        with self.assertRaises(ValueError):
            verify.decompress_zstd(raw+raw)

    def test_paginated_projection_skew(self):
        self.paginated()
        path = self.stage/"thread-history.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE thread_history_projection_state SET next_rollout_ordinal=2")
        self.args["history_digest"] = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaises(ValueError):
            self.check()

    def test_paginated_turn_offset_skew(self):
        self.paginated()
        path = self.stage/"thread-history.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE thread_turns SET rollout_byte_offset=0")
        self.args["history_digest"] = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaises(ValueError):
            self.check()

    def test_combined_actual_git_workspace_and_paginated_dispatch(self):
        self.paginated(items=True,lineage=True,updates=True)
        self.compress(REL_A)
        workspace = Path(self.workspace)
        workspace.mkdir(mode=0o700)
        env = {"PATH":os.environ["PATH"],"HOME":str(self.root),"GIT_CONFIG_NOSYSTEM":"1",
               "GIT_CONFIG_GLOBAL":"/dev/null","GIT_OPTIONAL_LOCKS":"0","LC_ALL":"C"}
        def git(path,*args):
            return subprocess.check_output(["git","-C",str(path),*args],env=env,timeout=10)
        git(workspace,"init","-q")
        git(workspace,"config","user.name","Fixture")
        git(workspace,"config","user.email","fixture@example.invalid")
        (workspace/"work.txt").write_text("committed")
        git(workspace,"add","work.txt")
        git(workspace,"commit","-qm","fixture")
        (workspace/"work.txt").write_text("staged")
        git(workspace,"add","work.txt")
        (workspace/"work.txt").write_text("unfinished")
        os.link(workspace/"work.txt",workspace/"work-alias.txt")
        (workspace/"work-link").symlink_to("work.txt")
        os.setxattr(workspace/"work.txt","user.box.fixture",b"workspace-metadata")
        expected = git(workspace,"status","--porcelain=v1")
        def restored_metadata(folder):
            self.assertEqual((folder/"work.txt").stat().st_ino,(folder/"work-alias.txt").stat().st_ino)
            self.assertEqual((folder/"work.txt").stat().st_nlink,2)
            self.assertEqual(os.readlink(folder/"work-link"),"work.txt")
            self.assertEqual(os.getxattr(folder/"work-alias.txt","user.box.fixture"),b"workspace-metadata")
        captured = self.root/"captured"
        result = load("capture-stable-resource").capture(workspace,captured,kind="worktree")
        target = self.root/"restored-workspace"
        # A valid dispatch may not bind to a capture of another workspace.
        wrong = dict(self.args)
        wrong["recorded_workspace"] = "/fixture/other"
        with self.assertRaises(ValueError):
            verify.restore_bound_workspace(self.stage,captured/"capture",target,
                                           result["receipt_sha256"],**wrong)
        self.assertFalse(target.exists())
        # Seal exact synthetic files (including empty Git capture blobs) as
        # one nonempty metadata document. This encoding is fixture-only.
        source = self.root/"bundle-input"
        source.mkdir(mode=0o700)
        (source/"recovery").mkdir(mode=0o700)
        node, generation = "gway-fixture", "codex-git-1"
        for src,name in (("gway-001.resources.json","inventory.json"),("gway-001.dependencies.json","dependencies.json")):
            doc = json.loads((ROOT/"docs/recovery"/src).read_bytes())
            doc["box_id"] = node
            (source/"recovery"/name).write_text(json.dumps(doc))
        (source/"fixture.img").write_bytes(b"Fixture marker, not bootable")
        (source/"plan.json").write_text(json.dumps({"fixture":"codex-git"}))
        files = {}
        for folder,prefix in ((self.stage,"codex"),(captured/"capture","worktree")):
            for p in folder.rglob("*"):
                if p.is_file():
                    files[prefix+"/"+p.relative_to(folder).as_posix()] = base64.b64encode(p.read_bytes()).decode()
        payload = {"files":files,"bindings":self.args,"capture_sha256":result["receipt_sha256"]}
        (source/"combined.json").write_text(json.dumps(payload,sort_keys=True))
        entries = [{"path":"fixture.img","role":"recovery-image"},{"path":"plan.json","role":"restore-plan"},
                   *({"path":name,"role":"metadata"} for name in ("recovery/inventory.json","recovery/dependencies.json","combined.json"))]
        arch = "arm64" if platform.machine()=="aarch64" else "amd64"
        builder, importer, generations = (load(n) for n in ("build-offline-bundle","import-offline-bundle","staged-generation-index"))
        built = self.root/"built"
        digest = builder.build(source,built,{"schema_version":1,"mode":"recover","architecture":arch,
                   "source_node":node,"artifacts":entries})["manifest_sha256"]
        staging,state = self.root/"generations",self.root/"index"
        staging.mkdir(mode=0o700)
        state.mkdir(mode=0o700)
        staged = staging/generation
        importer.import_bundle(built,staged,digest,"recover",arch,node)
        receipt_index = generations.Index(state,staging)
        receipt_index.initialize()
        receipt_index.record(generation,digest,"recover",arch,node)
        decoded = json.loads((staged/"combined.json").read_bytes())
        restored = self.root/"decoded"
        restored.mkdir(mode=0o700)
        for name in ("codex", "worktree"):
            (restored/name).mkdir(mode=0o700)
        # Paths are exact fixture inputs, no generic archive extractor.
        self.assertEqual(set(decoded["files"]),set(files))
        self.assertEqual(decoded["bindings"],self.args)
        for name,data in decoded["files"].items():
            write(restored/name,base64.b64decode(data,validate=True))
        bound = verify.restore_bound_workspace(restored/"codex",restored/"worktree",target,
                                               decoded["capture_sha256"],**decoded["bindings"])
        self.assertEqual(git(target,"status","--porcelain=v1"),expected)
        self.assertEqual((target/"work.txt").read_text(),"unfinished")
        restored_metadata(target)
        self.assertTrue(bound["worktree"]["resource_metadata_verified"])
        self.assertTrue(bound["dispatch"]["projection_checkpoint_verified"])
        self.assertFalse(bound["resume_authorized"])
        self.assertFalse(bound["lease_reconciled"])
        # A capture of another repository with valid bytes must also fail.
        other = self.root/"other"
        other.mkdir(mode=0o700)
        git(other,"init","-q")
        other_capture = self.root/"other-capture"
        second = load("capture-stable-resource").capture(other,other_capture,kind="worktree")
        rejected = self.root/"rejected"
        with self.assertRaises(ValueError):
            verify.restore_bound_workspace(self.stage,other_capture/"capture",rejected,
                                           second["receipt_sha256"],**self.args)
        self.assertFalse(rejected.exists())
        # Only after successful restore and rejection checks attach evidence.
        revision = subprocess.check_output(["git","-C",str(ROOT),"rev-parse","HEAD"],text=True,timeout=10).strip()
        evidence = {"schema_version":1,"scope":"disposable-fixture","generation":generation,
                    "manifest_sha256":digest,"source_node":node,"architecture":arch,
                    "group_id":"developer-continuation","fixture_id":"codex-git-restore",
                    "source_revision":revision,"outcome":"passed"}
        raw = json.dumps(evidence,sort_keys=True,separators=(",",":")).encode()
        sha = hashlib.sha256(raw).hexdigest()
        self.assertTrue(receipt_index.attach_fixture_evidence(generation,digest,arch,node,raw,sha))
        reopened = generations.Index(state,staging).fixture_evidence(generation,digest,arch,node)
        self.assertEqual(reopened["fixture_evidence"],[{"group_id":"developer-continuation",
                         "fixture_id":"codex-git-restore","evidence_sha256":sha}])
        self.assertFalse(reopened["restore_verified"])
        print("Combined Codex-Git imported generation evidence:",raw.decode(),"sha256="+sha)
        output = os.environ.get("BOX_CODEX_FIXTURE_OUTPUT")
        if output:
            export = Path(output)
            export.mkdir(mode=0o700)
            shutil.copytree(staged,export/"generation")
            (export/"receipt.json").write_bytes(raw)
            (export/"receipt.sha256").write_text(sha+"\n")
            fresh = self.root/"independent"
            fresh.mkdir(mode=0o700)
            for name in ("state","staging","decoded"):
                (fresh/name).mkdir(mode=0o700)
            again = fresh/"staging"/generation
            independent = generations.Index(fresh/"state",fresh/"staging")
            independent.initialize()
            self.assertEqual(independent.retain_fixture_export(export,generation,digest,arch,node,sha),reopened)
            decoded_again = json.loads((again/"combined.json").read_bytes())
            self.assertEqual(decoded_again,decoded)
            for name in ("codex","worktree"):
                (fresh/"decoded"/name).mkdir(mode=0o700)
            for name,data in decoded_again["files"].items():
                write(fresh/"decoded"/name,base64.b64decode(data,validate=True))
            second_target = fresh/"restored"
            second_result = verify.restore_bound_workspace(fresh/"decoded/codex",fresh/"decoded/worktree",second_target,
                                         decoded_again["capture_sha256"],**decoded_again["bindings"])
            self.assertEqual(second_result,bound)
            self.assertEqual(git(second_target,"status","--porcelain=v1"),expected)
            restored_metadata(second_target)
            independent.attach_fixture_evidence(generation,digest,arch,node,(export/"receipt.json").read_bytes(),(export/"receipt.sha256").read_text().strip())
            self.assertEqual(independent.fixture_evidence(generation,digest,arch,node),reopened)
            print("Independent exported Codex-Git generation restore and receipt verified")

    def test_wrong_digest(self):
        self.args["rollout_digests"][REL_A] = "0"*64
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_rollout(self):
        del self.args["rollout_digests"][REL_B]
        with self.assertRaises(ValueError):
            self.check()

    def test_truncated_tail(self):
        path = self.stage/REL_A
        self.args["rollout_digests"][REL_A] = write(path, path.read_bytes()[:-1])
        with self.assertRaises(ValueError):
            self.check()

if __name__ == "__main__":
    unittest.main()
