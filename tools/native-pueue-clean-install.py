#!/usr/bin/env python3
"""R1/R2. Never use a real account, selected daemon or existing manager."""
import argparse
import hashlib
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


def exercise(f,a):
    old=f.root/"old";new=f.manager
    env={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":str(f.normal)}
    f.normal.mkdir(mode=0o700);(f.root/"producer-tmp").mkdir(mode=0o700)
    (f.root/"fixture").write_bytes(b"payload-home-fixture\n")
    installer=[sys.executable,"-B",str(HERE.parents[1]/"install.py")]
    previous=[sys.executable,"-B",a.previous_installer]
    source=["--artifact",a.old_artifact,"--artifact-sha256",a.old_sha256,"--revision",a.old_revision]
    candidate=["--artifact",a.artifact,"--artifact-sha256",a.sha256,"--revision",a.revision]
    def command(prefix,action,target,extra,expected=0):
        return f.run([*prefix,action,"--target",str(target),"--confirm-offline",*extra],env=env,expected=expected)
    command(previous,"install",old,source)
    sentinel=old/".local/state/retained-private-state"
    sentinel.write_bytes(os.urandom(32));immutable=inventory(old)
    for action,options in (("install",[]),("initialize",["--confirm-instance",str(old)]),("upgrade",[])):
        command(installer,action,old,[*candidate,*options],1)
        need(inventory(old)==immutable)
    for options in ([*candidate,"--confirm-instance",str(old)],[*source,"--confirm-instance",str(new)]):
        command(installer,"initialize",new,options,1)
        need(not os.path.lexists(new) and inventory(old)==immutable)
    command(installer,"initialize",new,[*candidate,"--confirm-instance",str(new)])
    setup=str(new/".local/bin/resource-protected-setup")
    f.run([setup,"prepare","--confirm-private"]);f.start()
    for group,cap in (("unit",4),("cloud-review",4),("build",2),("heavy",1),("opportunistic",1)):
        f.cli("group","add",group,"--parallel",str(cap))
    f.cli("parallel","1")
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
    need(b"0.1.5" in command(previous,"doctor",old,[]))
    need(inventory(old)==immutable)
    print("PASS previous installation preserved, nonempty queue refused, offline rollback verified")


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser()
    for name in ("pueue","pueued","artifact","revision","sha256","previous-installer","old-artifact","old-sha256","old-revision"):
        p.add_argument("--"+name,required=True)
    a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="pahome-",dir="/tmp") as name:
        f=Fixture(Path(name).resolve(),str(Path(a.pueue).resolve(strict=True)),str(Path(a.pueued).resolve(strict=True)))
        try:exercise(f,a)
        finally:
            if f.child is not None:
                if f.child.poll() is None:f.child.terminate()
                f.child.wait(timeout=8)


if __name__=="__main__":main()
