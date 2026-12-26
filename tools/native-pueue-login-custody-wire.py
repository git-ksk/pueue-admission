#!/usr/bin/env python3
"""Existing v4/v5 actual Pueue entry points, native synthetic custody only."""
import argparse
import hashlib
import os
from pathlib import Path
import runpy
import shutil
import sys

HERE=Path(__file__).resolve()
O=runpy.run_path(str(HERE.with_name("native-pueue-protected-output.py")))
H=O["H"];Q=O["Q"];require=O["require"];private_file=O["private_file"]


def configure(q,broker):
    mock,scope,_=H["setup"](q)
    O["enable"](q)
    target=q.root/"native-custody-broker"
    shutil.copyfile(broker,target);target.chmod(0o700)
    private_file(q.root/"fixture-custody-broker-sha",hashlib.sha256(target.read_bytes()).hexdigest().encode("ascii"))
    private_file(q.root/"fixture-custody-native-wire",b"native-wire-v1\n")
    return mock,scope


def direct(q,broker):
    configure(q,broker)
    ident=H["generic"](q,diagnostics=True)
    token,_=O["finish"](q,ident)
    O["do_read"](q,ident,"native-wire-output.bin","stdout")
    recorded=O["evidence"](q,token)
    pin=q.root/"fixture-custody-broker-sha";saved=pin.read_bytes()
    pin.write_bytes(b"0"*64)
    O["grant"](q,ident,expected=75)
    pin.write_bytes(saved)
    O["do_read"](q,ident,"native-wire-restored.bin","stderr")
    require(O["evidence"](q,token)==recorded,"custody rejection changed receipt")
    H["scan"](q)


def keyed(q,broker):
    mock,scope=configure(q,broker)
    ident=H["generic"](q,request=H["REQUEST"],diagnostics=True)
    q.status(ident,"Stashed")
    mock.rotate(scope);H["P"]["restart"](q)
    require(H["tick"](q)==ident,"native custody wire keyed dispatch mismatch")
    token,_=O["finish"](q,ident)
    O["do_read"](q,ident,"native-wire-old.bin","stderr")
    O["next_output"](q)
    new=H["generic"](q,request=H["P"]["ROTATED_REQUEST"],diagnostics=True)
    require(H["tick"](q)==new,"native custody wire current dispatch mismatch")
    next_token,_=O["finish"](q,new)
    O["do_read"](q,new,"native-wire-new.bin","stdout")
    require(token!=next_token,"native custody wire replay")
    H["scan"](q)


def main():
    p=argparse.ArgumentParser();p.add_argument("--pueue",required=True);p.add_argument("--pueued",required=True)
    p.add_argument("--broker",required=True);a=p.parse_args()
    broker=Path(a.broker).resolve()
    for name,fn in (("direct, receipt, explicit output and descriptor isolation",direct),
                    ("keyed, restart, old/new generation and explicit output",keyed)):
        with Q["queue"](Q["executable"](a.pueue),Q["executable"](a.pueued)) as q:fn(q,broker)
        print("Native custody wire PASS: "+name,flush=True)


if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt):
        print("Native custody wire HOLD",file=sys.stderr)
        sys.exit(75)
