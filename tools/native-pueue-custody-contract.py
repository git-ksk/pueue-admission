#!/usr/bin/env python3
"""Compare contract fixtures against a disposable Pueue 4.0.5 child, not an install."""
import argparse
import copy
import hashlib
import os
from pathlib import Path
import runpy
import stat
import sys
import tempfile

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))

import resource_custody_contract as contract
from tools.test_custody_activation_contract import fixture, verify

NATIVE = runpy.run_path(str(BASE / "tools/native-pueue-restart.py"))
require = NATIVE["require"]


def file_witness(path, check, *, content=False):
    info = path.lstat()
    require(check(info.st_mode), "unexpected fixture endpoint file type")
    sha = hashlib.sha256(path.read_bytes()).hexdigest() if content else None
    return dict(path=str(path), device=info.st_dev, inode=info.st_ino, uid=info.st_uid,
                mode=stat.S_IMODE(info.st_mode), sha256=sha)


def observe(q, probe, template, build):
    require(q.owns_endpoint(), "fixture endpoint escaped its native child")
    birth = q.run([probe, str(q.child.pid)])
    require(birth.returncode == 0 and birth.stdout.strip().isascii()
            and birth.stdout.strip().isdecimal(), "owned daemon birth is unavailable")
    tasks = q.tasks()
    require(q.owns_endpoint(), "fixture endpoint changed during observation")
    endpoint = copy.deepcopy(template["endpoint"])
    endpoint.update(client=file_witness(Path(q.client), stat.S_ISREG, content=True),
                    executable=file_witness(Path(q.daemon), stat.S_ISREG, content=True),
                    socket=file_witness(q.socket, stat.S_ISSOCK),
                    state=file_witness(q.root / "data", stat.S_ISDIR),
                    config=file_witness(q.config, stat.S_ISREG, content=True))
    endpoint["daemon"].update(pid=q.child.pid, birth_us=int(birth.stdout.strip()),
                              incarnation=f"{q.starts + 256:032x}")
    history = copy.deepcopy(template["history"])
    history["queue"] = hashlib.sha256(contract._canonical(tasks)).hexdigest()
    return dict(endpoint=endpoint, history=history, build=build, default="raw-default",
                active_unknown=0, protected_attempts=0)


def acceptance(q, probe):
    q.verify_versions()
    q.start()
    require(q.tasks() == {}, "fixture did not start with an empty isolated queue")
    marker = q.root / "never-ran"
    stashed_id = q.add("/usr/bin/touch", str(marker), options=("--stashed",))
    done_id = q.add("/usr/bin/true")
    stashed = q.status(stashed_id, "Stashed")
    done = q.status(done_id, "Done", "Success")
    m, role, floor, _, _ = fixture()
    m["owner"] = role["identity"]["uid"] = role["audit_uid"] = m["identity"]["uid"] = os.geteuid()
    before = observe(q, probe, m, m["from_build"])
    m.update(endpoint=copy.deepcopy(before["endpoint"]), history=copy.deepcopy(before["history"]))
    after = observe(q, probe, m, m["to_build"])
    require(verify(m, role, floor, before, after) == "fixture-contract-match-only",
            "activation comparison is not fixture-only")
    # Rollback reuses the same exact candidate/prior tuple in reverse, with
    # an independent mock floor for the currently running candidate generation.
    undo = copy.deepcopy(m)
    undo.update(purpose="rollback-fixture", from_build=m["to_build"], to_build=m["from_build"])
    reverse_floor = dict(floor, generation=m["to_build"]["generation"])
    require(verify(undo, role, reverse_floor, after, before) == "fixture-contract-match-only",
            "rollback comparison is not fixture-only")
    q.stop()
    q.start()
    later = observe(q, probe, m, m["to_build"])
    old_daemon = before["endpoint"]["daemon"]
    new_daemon = later["endpoint"]["daemon"]
    require(old_daemon["birth_us"] != new_daemon["birth_us"], "native daemon birth did not advance")
    require(old_daemon["incarnation"] != new_daemon["incarnation"], "fixture incarnation did not advance")
    require(later["history"] == before["history"] and q.status(stashed_id, "Stashed") == stashed
            and q.status(done_id, "Done", "Success") == done and not marker.exists(),
            "legacy queue, history or execution changed across fixture restart")
    for manifest, floor_pin, first, last in ((m, floor, before, later),
                                            (undo, reverse_floor, later, before)):
        try:
            verify(manifest, role, floor_pin, first, last)
        except contract.ContractHold:
            pass
        else:
            raise RuntimeError("stale activation or rollback endpoint accepted")
    q.stop()
    print("NATIVE_CUSTODY_FIXTURE_PASS: exact activation/rollback; actual restart held; tasks preserved")


class FixtureArguments(argparse.ArgumentParser):
    def error(self, _message):
        # The default includes caller-controlled arguments and paths.
        raise ValueError("invalid fixture arguments")


def main():
    parser = FixtureArguments(prog="native-pueue-custody-contract", description=__doc__)
    parser.add_argument("--pueue", required=True)
    parser.add_argument("--pueued", required=True)
    parser.add_argument("--birth-probe", required=True)
    args = parser.parse_args()
    require(sys.platform == "darwin" and os.geteuid() != 0 and os.getuid() == os.geteuid(),
            "isolated native birth check requires unprivileged macOS")
    client, daemon, probe = (NATIVE["executable"](p) for p in (args.pueue, args.pueued, args.birth_probe))
    with tempfile.TemporaryDirectory(prefix="pca-", dir="/private/tmp") as temporary:
        q = NATIVE["NativeQueue"](Path(temporary), client, daemon)
        try:
            acceptance(q, probe)
        finally:
            q.cleanup()


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt):
        # Untrusted filesystem paths and tool diagnostics are not reportable.
        print("Native custody fixture unavailable or failed.", file=sys.stderr)
        raise SystemExit(1) from None
