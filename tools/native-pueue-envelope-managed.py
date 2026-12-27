#!/usr/bin/env python3
"""Real disposable source CLI/worker v4 direct, park and mock rotation seam."""
import argparse
import json
import os
from pathlib import Path
import runpy
import sys
import traceback

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from resource_payload import CustodyScope
from resource_payload_fixture import MockCustody

HERE=Path(__file__).resolve()
D=runpy.run_path(str(HERE.with_name("native-pueue-envelope-direct-lane.py")))
P=runpy.run_path(str(HERE.with_name("native-pueue-envelope-park-lane.py")))
POC=D["POC"];require=D["require"];private_file=D["private_file"]


def managed(q,setup):
    setup(q)
    root=q.root
    scope=CustodyScope(os.geteuid(),"pueue-admission",json.loads((root/"worker-authority.json").read_text())["queue"])
    custody=MockCustody(root/"vault",scope,D["read_private"],writer=True)
    custody.create(scope)
    private_file(root/"fixture-managed-v4",b"managed-v4\n")
    return custody,scope


def direct(q):
    D["scenario"](q,prepare=lambda q: managed(q,D["setup"]))


def park_rotation(q):
    custody,scope=managed(q,P["setup"])
    marker=q.root/"fixture-low-headroom";private_file(marker,b"low\n")
    old=P["invoke"](q,"--submit",kind="unit")
    old_row=q.status(old,"Stashed")
    old_token=P["task_token"](old_row)
    old_rec=P["rec"](q,old)
    rotate=custody.rotate(scope)
    P["restart"](q)
    require(P["invoke"](q,"--submit",kind="unit")==old and all(P["rec"](q,old)[k]==old_rec[k] for k in ("request_id","request_hash","token","task_created_at","fingerprint")),
            "v4 old-generation same ID changed")
    P["invoke"](q,"--submit",75,different=True,kind="unit")
    new=P["invoke"](q,"--submit",kind="unit",request_id=P["ROTATED_REQUEST"])
    new_row=q.status(new,"Stashed");new_token=P["task_token"](new_row)
    history=q.root/"envelopes"
    contexts=[json.loads((history/(tok+".bound")).read_text())["data"]["context"] for tok in (old_token,new_token)]
    require(contexts[0]["schema"]==4 and contexts[1]["schema"]==4
            and contexts[0]["key_version"]==1 and contexts[1]["key_version"]==rotate.version
            and contexts[0]["identity_key_id"]==contexts[1]["identity_key_id"]
            and contexts[0]["key_id"]!=contexts[1]["key_id"],
            "separate identity/encryption rotation not established")
    require(P["invoke"](q,"--tick")=="" and len(q.tasks())==2,"resource admission bypassed")
    marker.unlink()
    results={}
    for count in (1,2):
        ident=P["invoke"](q,"--tick")
        require(ident in (old,new) and ident not in results,"native dispatcher changed job")
        created=(old_row if ident==old else new_row)["created_at"]
        results[ident]=P["done"](q,ident,created,count=count)
    P["restart"](q)
    require(P["invoke"](q,"--submit",kind="unit")==old and
            P["invoke"](q,"--submit",kind="unit",request_id=P["ROTATED_REQUEST"])==new,
            "historical v4 alias changed after restart")
    for ident,token in ((old,old_token),(new,new_token)):
        q.cli("restart","--in-place","--stashed",ident);q.status(ident,"Stashed")
        q.cli("enqueue",ident);q.status(ident,"Done",{"Failed":75})
        outcome=q.root/"home/.local/state/resource-outcomes"/(token+"-exit.json")
        require(json.loads(outcome.read_text())==results[ident],"native replay changed terminal proof")
    require((q.root/"executions.txt").read_bytes()==b"executed\n"*2,"duplicate v4 execution")
    q.stop();D["scan"](q,(*P["GEN_CANARIES"],P["ROTATED_REQUEST"].encode()))


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--pueue",required=True);p.add_argument("--pueued",required=True)
    args=p.parse_args()
    for scenario in (direct,park_rotation):
        with POC["queue"](POC["executable"](args.pueue),POC["executable"](args.pueued)) as q:
            scenario(q)
        print("Managed v4 source native PASS: "+scenario.__name__,flush=True)


if __name__=="__main__":
    try: main()
    except Exception as err:
        where=":".join(f"{Path(f.filename).name}/{f.lineno}" for f in traceback.extract_tb(err.__traceback__))
        print(f"managed v4 source held ({type(err).__name__}, {where})",file=sys.stderr)
        sys.exit(75)
