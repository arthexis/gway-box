"""Produce only synthetic, digest-pinned inputs for native library CI."""
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from test_codex_rollouts import RolloutTests, verify, line, A, TURN, REL_A, REL_B

def main():
    out=Path(sys.argv[1]).resolve()
    out.mkdir(mode=0o700)
    fixture=RolloutTests()
    fixture.setUp()
    try:
        fixture.paginated(items=True,lineage=True,updates=True,tools=True)
        for row in fixture.lines:
            item=row["payload"].get("item",{})
            if item.get("id")=="mcp-item":
                item["result"]["structuredContent"]={"fixture":True}
            if row["type"]=="event_msg" and row["payload"].get("type")=="item_completed":
                # Native ItemCompletedEvent requires completion timestamp.
                row["payload"].setdefault("completed_at_ms",1)
        fixture.lines.insert(-1,line("event_msg",{"type":"item_completed","thread_id":A,"turn_id":TURN,
            "completed_at_ms":1,"item":{"type":"Reasoning","id":"reasoning-item",
              "summary_text":["synthetic summary"],"raw_content":["synthetic detail"]}}))
        start=fixture.lines[0]["ordinal"]
        for ordinal,row in enumerate(fixture.lines,start):
            row["ordinal"]=ordinal
        fixture.write_rollout(REL_A,fixture.lines)
        # Export core items for independent native serde/projection comparison.
        core={}
        ancestor_rows = [json.loads(line) for line in (fixture.stage/REL_B).read_bytes().splitlines()]
        for row in ancestor_rows + fixture.lines:
            item=row["payload"].get("item")
            if item:
                core[item["id"]]=item
        (out/"core.json").write_text(json.dumps(core))
        fixture.compress(REL_A)
        args=dict(fixture.args)
        del args["history_digest"]
        result=verify.verify(fixture.stage,rebuild_destination=out/"subset.sqlite",**args)
        assert not result["resume_authorized"]
        (out/"subset.sha256").write_text(result["reconstructed_subset_sha256"]+"  subset.sqlite\n")
    finally:
        fixture.doCleanups()

if __name__=="__main__":
    main()
