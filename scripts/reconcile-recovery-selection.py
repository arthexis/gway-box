"""Prepare a private 22→23 resource selection draft; never carry approvals forward."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("compose_selection",Path(__file__).with_name("compose-recovery-selection.py"))
compose=importlib.util.module_from_spec(spec);spec.loader.exec_module(compose)
selection=compose.selection
ADDED="remote-fault-history"
GROUP="remote-continuation"


def require(ok):
    if not ok:raise ValueError("selection generation reconciliation refused")


def reconcile(previous, graph, prior, prior_pin, current, public):
    """Reuse exactly matching candidate selectors, not prior review authority."""
    selection.validate(previous,graph,prior)
    selection.validate(current,graph,public)
    require(selection.canonical_digest(prior)==prior_pin and previous["box_id"]==current["box_id"]=="gway-001")
    old={r["id"]:r for r in previous["resources"]}
    new={r["id"]:r for r in current["resources"]}
    require(len(old)==22 and set(new)==set(old)|{ADDED} and ADDED not in old and
            all(new[key]==row for key,row in old.items()))
    require(new[ADDED]["owner"]=="gway-remote" and new[ADDED]["method"]=="sqlite")
    old_groups={g["id"]:g for g in previous["groups"]}
    new_groups={g["id"]:g for g in current["groups"]}
    require(set(old_groups)==set(new_groups) and len(old_groups)==9)
    for key,row in old_groups.items():
        if key==GROUP:
            expected={**row,"members":[*row["members"],ADDED],"required_evidence":new_groups[key]["required_evidence"]}
            require(new_groups[key]==expected)
        else:require(new_groups[key]==row)
    require({k:v for k,v in previous.items() if k not in ("resources","groups")}==
            {k:v for k,v in current.items() if k not in ("resources","groups")})
    public_new=next(row for row in public["bindings"] if row["id"]==ADDED)
    require(public_new["basis"]=={"kind":"historical-inventory"} and
            public_new["selectors"]==[{"id":"database","kind":"sqlite","path":"/var/lib/gway-fault-retention/faults.sqlite3"}])
    by_id={row["id"]:row for row in prior["bindings"]}
    plan=copy.deepcopy(prior)
    plan["inventory_sha256"]=selection.canonical_digest(current)
    plan["bindings"]=[copy.deepcopy(public_new if row["id"]==ADDED else by_id[row["id"]])
                      for row in public["bindings"]]
    plan["unresolved"].append("Inventory generation advanced: reconcile fresh resource metadata, owner review and restore evidence for all bindings, regenerate approval/site/dispatch and staging projection; no previous authorization carried forward.")
    result=selection.validate(current,graph,plan)
    sqlite_count=sum(item["kind"]=="sqlite" for row in plan["bindings"] for item in row["selectors"])
    return plan,{**result,"status":"private-selection-reconciliation-draft",
                 "previous_selection_sha256":prior_pin,"selection_sha256":selection.canonical_digest(plan),
                 "retained_candidate_bindings":22,"new_candidate_bindings":1,"sqlite_candidate_count":sqlite_count,
                 "requires_fresh_owner_review":True,"approval_carried_forward":False,
                 "site_reuse_authorized":False,"capacity_verified":False,"timer_activation_authorized":False}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous-inventory",type=Path,required=True)
    parser.add_argument("--prior-selection",type=Path,required=True)
    parser.add_argument("--prior-selection-sha256",required=True)
    parser.add_argument("--output",type=Path,help="Optional new private draft; omit for check-only.")
    args=parser.parse_args(argv)
    try:
        docs=ROOT/"docs/recovery"
        previous=selection.read(args.previous_inventory)
        graph=selection.read(docs/"gway-001.dependencies.json")
        current=selection.read(docs/"gway-001.resources.json")
        public=selection.read(docs/"gway-001.selection.json")
        prior=compose.read_private(args.prior_selection)
        plan,receipt=reconcile(previous,graph,prior,args.prior_selection_sha256,current,public)
        if args.output is not None:
            require(args.output!=args.prior_selection)
            compose.write_private(args.output,plan)
    except (OSError,ValueError,KeyError,TypeError,StopIteration,RecursionError):
        print(json.dumps({"status":"rejected","reason":"private selection reconciliation unavailable"}))
        return 2
    print(json.dumps(receipt,sort_keys=True));return 0


if __name__=="__main__":sys.exit(main())
