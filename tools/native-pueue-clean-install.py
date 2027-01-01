#!/usr/bin/env python3
"""R1/R2. Never use a real account, selected daemon or existing manager."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import tempfile

HERE=Path(__file__).resolve()
base=runpy.run_path(str(HERE.with_name("native-pueue-payload-home.py")))
Fixture,need=base["Fixture"],base["need"]


def inventory(root):
    def pin(path):
        s=path.lstat()
        content=(os.readlink(path) if stat.S_ISLNK(s.st_mode) else
                 hashlib.sha256(path.read_bytes()).digest() if stat.S_ISREG(s.st_mode) else None)
        return s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,s.st_mtime_ns,s.st_ctime_ns,content
    return {p.relative_to(root):pin(p) for p in [root,*root.rglob("*")]}


def reject_invalid_package(fn):
    try:fn()
    except ValueError:return
    raise RuntimeError("invalid archive accepted")


def corrupt_archives(raw,revision):
    import io,warnings,zipfile
    import resource_package as pkg
    pkg.parse_artifact(raw,pkg.digest(raw),revision)
    # Recomputed digest tests schema/path protections, not merely SHA rejection.
    def make(change):
        with zipfile.ZipFile(io.BytesIO(raw)) as src:
            vals={e.filename:(e,src.read(e)) for e in src.infolist()}
        change(vals);buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z:
            for e,v in vals.values():z.writestr(e,v)
        return buf.getvalue()
    def missing(vals):vals.pop(next(n for n in vals if n.startswith("wheels/")))
    def traversal(vals):
        e=zipfile.ZipInfo("../escape");e.create_system=3;e.external_attr=(stat.S_IFREG|0o600)<<16
        vals[e.filename]=(e,b"x")
    def symlink(vals):
        n="source/resource-submit";e,v=vals[n];e.external_attr=(stat.S_IFLNK|0o777)<<16
        vals[n]=(e,v)
    def casefold(vals):
        e=zipfile.ZipInfo("SOURCE/resource-submit");e.create_system=3;e.external_attr=(stat.S_IFREG|0o600)<<16
        vals[e.filename]=(e,b"x")
    def wheel_tamper(vals):
        n=next(n for n in vals if n.startswith("wheels/"));e,v=vals[n];vals[n]=(e,v[:-1]+bytes([v[-1]^1]))
    for change in (missing,traversal,symlink,casefold,wheel_tamper):
        bad=make(change);reject_invalid_package(lambda:pkg.parse_artifact(bad,pkg.digest(bad),revision))
    duplicate=io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw)) as src,zipfile.ZipFile(duplicate,"w") as dest:
        for e in src.infolist():dest.writestr(e,src.read(e))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore",UserWarning)
            dest.writestr(src.infolist()[0],src.read(src.infolist()[0]))
    bad=duplicate.getvalue();reject_invalid_package(lambda:pkg.parse_artifact(bad,pkg.digest(bad),revision))
    reject_invalid_package(lambda:pkg.parse_artifact(raw,"0"*64,revision))
    reject_invalid_package(lambda:pkg.parse_artifact(raw,pkg.digest(raw),"0"*40))
    for invalid in (b'{"value":NaN}',b'{"value":Infinity}',b'{"value":1e999}'):
        reject_invalid_package(lambda:pkg.strict_json(invalid))
    print("Artifact missing/traversal/symlink/duplicate/casefold/tamper/checksum/revision/finite JSON negative PASS")


def prepare_queue(f):
    f.run([str(f.manager/".local/bin/resource-protected-setup"),"prepare","--confirm-private"])
    f.start()
    for group,cap in (("unit",4),("cloud-review",4),("build",2),("heavy",1),("opportunistic",1)):
        f.cli("group","add",group,"--parallel",str(cap))
    f.cli("parallel","1")


def old_receipt(f,ident):
    receipt=json.loads(f.installed("receipt",ident))["payload_observation"]
    need(receipt["task_id"]==ident and receipt["pueue_state"]=="Done"
         and receipt["payload_state"]=="EXIT_OBSERVED" and receipt["payload_exit_code"]==0
         and receipt["cleanup_fence"]=="NO_FENCE_OBSERVED")
    return receipt


def exercise(f,prior,a):
    old=prior.manager;new=f.manager
    env={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":str(f.normal)}
    f.normal.mkdir(mode=0o700);(f.root/"producer-tmp").mkdir(mode=0o700)
    (f.root/"fixture").write_bytes(b"payload-home-fixture\n")
    installer=[sys.executable,"-B",str(HERE.parents[1]/"install.py")]
    previous=[sys.executable,"-B",a.previous_installer]
    source=["--artifact",a.old_artifact,"--artifact-sha256",a.old_sha256,"--revision",a.old_revision]
    candidate=["--artifact",a.artifact,"--artifact-sha256",a.sha256,"--revision",a.revision]
    def command(prefix,action,target,extra,expected=0):
        return f.run([*prefix,action,"--target",str(target),"--confirm-offline",*extra],env=env,expected=expected)
    command(previous,"initialize",old,[*source,"--confirm-instance",str(old)])
    prior.normal.mkdir(mode=0o700)
    (prior.root/"producer-tmp").mkdir(mode=0o700)
    (prior.root/"work-private").mkdir(mode=0o700)
    (prior.root/"fixture").write_bytes(b"payload-home-fixture\n")
    prepare_queue(prior)
    prior.installed("activate","--confirm-private","--client",prior.client,
                    "--daemon-pid",str(prior.child.pid),"--enable-dispatch")
    task=prior.submit("private",explicit=False)
    need(prior.installed("audit","--protected").strip()==task.encode())
    original=prior.terminal(task,"private")
    receipt=old_receipt(prior,task)
    authority=prior.q/"worker-authority.json"
    identity=json.loads(authority.read_bytes())
    need(identity["pid"]==prior.child.pid)
    prior.stop()
    sentinel=old/".local/state/retained-private-state"
    sentinel.write_bytes(os.urandom(32));immutable=inventory(old)
    for action,options in (("install",[]),("initialize",["--confirm-instance",str(old)]),("upgrade",[])):
        command(installer,action,old,[*candidate,*options],1)
        need(inventory(old)==immutable)
    for options in ([*candidate,"--confirm-instance",str(old)],[*source,"--confirm-instance",str(new)]):
        command(installer,"initialize",new,options,1)
        need(not os.path.lexists(new) and inventory(old)==immutable)
    command(installer,"initialize",new,[*candidate,"--confirm-instance",str(new)])
    # The prior verified writer must reject a candidate HOME before
    # provisioning or mutating the new queue, even with a valid key.
    pristine=inventory(new)
    f.run([str(old/".local/bin/resource-submit"),"unit","--request-id","wrong-generation",
           "--label","old-writer","--","/usr/bin/true"],expected=75)
    need(inventory(new)==pristine and inventory(old)==immutable)
    prepare_queue(f)
    # A disposable, unscheduled native row is sufficient to reject activation.
    ident=f.cli("add","--stashed","--print-task-id","--","/usr/bin/true").strip().decode()
    rows=f.rows();need(set(rows)=={ident} and "Stashed" in rows[ident]["status"])
    def manager_files():
        # Daemon data and socket timestamps belong to Pueue itself.
        return {p:v for p,v in inventory(new).items() if not any(
            p.is_relative_to((f.q/name).relative_to(new)) for name in ("data","run","tmp","state","cache","p.sock"))}
    before=manager_files()
    f.installed("activate","--confirm-private","--client",f.client,"--daemon-pid",str(f.child.pid),
                "--enable-dispatch",expected=75)
    need(f.rows()==rows and manager_files()==before)
    f.stop()
    need(inventory(old)==immutable)
    # Offline rollback selects the untouched old instance, never imports
    # its registry or keys into the new one.
    need(b"0.1.7" in command(previous,"doctor",old,[]))
    need(inventory(old)==immutable)
    # Select only the original isolated manager. Verify its endpoint and
    # exact native history before updating the supervised daemon PID.
    failed=inventory(new)
    prior.start()
    need(prior.rows()=={task:original} and json.loads(authority.read_bytes())==identity)
    replacement=authority.with_name("worker-authority.next")
    with replacement.open("x") as stream:
        json.dump({**identity,"pid":prior.child.pid},stream)
        stream.flush();os.fsync(stream.fileno())
    os.replace(replacement,authority)
    fd=os.open(prior.q,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    need(old_receipt(prior,task)==receipt and prior.terminal(task,"private")==original)
    need(prior.rows()=={task:original} and inventory(new)==failed)
    prior.stop()
    print("PASS previous installation preserved, nonempty queue refused, previous daemon restored with identical receipt, no fence or replay")


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser()
    for name in ("pueue","pueued","artifact","revision","sha256","previous-installer","old-artifact","old-sha256","old-revision"):
        p.add_argument("--"+name,required=True)
    a=p.parse_args()
    sys.path.insert(0,str(HERE.parents[1]))
    corrupt_archives(Path(a.artifact).read_bytes(),a.revision)
    with tempfile.TemporaryDirectory(prefix="pahome-",dir="/tmp") as name, tempfile.TemporaryDirectory(prefix="pahome-",dir="/tmp") as old:
        f=Fixture(Path(name).resolve(),str(Path(a.pueue).resolve(strict=True)),str(Path(a.pueued).resolve(strict=True)))
        prior=Fixture(Path(old).resolve(),f.client,f.daemon)
        try:exercise(f,prior,a)
        finally:
            for fixture in (f,prior):
                if fixture.child is not None:
                    if fixture.child.poll() is None:fixture.child.terminate()
                    fixture.child.wait(timeout=8)


if __name__=="__main__":main()
