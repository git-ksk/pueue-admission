"""Compatible installer FD capacity with genuine file/OFD locks.

Disposable subprocesses only alter their own limits; no live endpoint or
actual package/worker execution in this suite.
"""
import contextlib
import errno
import fcntl
import io
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import resource_compatible_upgrade as u
import test_compatible_upgrade as migration_fixture

HERE=Path(__file__).resolve()
EXTRA=("resource-heavy-slot.lock","resource-extra-slot.lock","resource-launch-serial.lock")

def create(path):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_NOFOLLOW,0o600)
    os.close(fd)

def fill(state,pairs):
    for name in EXTRA:create(state/name)
    for i in range(1,pairs+1):
        token=f"{i:032x}"
        for suffix in (".lock","-health.lock"):create(state/("resource-v2-"+token+suffix))

def limit(soft,hard=None):
    prior=resource.getrlimit(resource.RLIMIT_NOFILE)
    hard=prior[1] if hard is None else hard
    resource.setrlimit(resource.RLIMIT_NOFILE,(soft,hard))
    return resource.getrlimit(resource.RLIMIT_NOFILE)

@contextlib.contextmanager
def fixture(pairs):
    with tempfile.TemporaryDirectory(prefix="compatible-fd-budget-") as directory:
        root=Path(directory).resolve();home=root/"manager"
        state=home/".local/state";state.mkdir(parents=True,mode=0o700)
        package=home/".local/admission-versions";package.mkdir(mode=0o700)
        host=root/".local/pueue-admission-route";host.mkdir(parents=True,mode=0o700)
        hostlock=host/"handoff.lock";create(hostlock)
        for name in ("resource-start.lock","resource-park-controller.lock"):create(state/name)
        fill(state,pairs)
        endpoint=state/"resource-protected-v1";endpoint.mkdir(mode=0o700)
        for name in ("diagnostics","output-control","output-exports"):(endpoint/name).mkdir(mode=0o700)
        create(endpoint/"output-control/access.lock")
        with contextlib.ExitStack() as stack:
            hostfd=os.open(hostlock,os.O_RDWR|os.O_NOFOLLOW);stack.callback(os.close,hostfd)
            pgfd=os.open(package,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);stack.callback(os.close,pgfd)
            fcntl.flock(hostfd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            yield home,state,endpoint,host,hostfd

def child_observer(home,endpoint,host,fd,gate,controller,check,budget):
    witness=u.lock_witness(host,home,fd,gate,controller)
    output=check.output_proof
    code="""import json,resource,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import resource_compatible_upgrade as u
g,c,stable=u.borrowed_locks(json.loads(sys.argv[2]),Path(sys.argv[3]))
stable();u.borrowed_output_fence(json.loads(sys.argv[4]),Path(sys.argv[5]))()
soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
assert soft==int(sys.argv[6]) and hard==int(sys.argv[7])
print('BORROWED_REAL_FDS')
"""
    r=subprocess.run([sys.executable,"-I","-B","-c",code,str(HERE.parent),json.dumps(witness),str(home),
          json.dumps(output),str(endpoint),str(budget.effective),str(budget.hard)],stdin=subprocess.DEVNULL,
          capture_output=True,pass_fds=(fd,gate,controller,output["fd"]),timeout=10)
    assert (r.returncode,r.stdout,r.stderr)==(0,b"BORROWED_REAL_FDS\n",b"")
    check()
    for path in (state_path(home,"resource-v2-"+"0"*31+"1.lock"),endpoint/"output-control/access.lock"):
        other=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            try:fcntl.flock(other,fcntl.LOCK_SH|fcntl.LOCK_NB)
            except BlockingIOError:pass
            else:raise AssertionError("parent lock no longer held after child")
        finally:os.close(other)

def state_path(home,name):return home/".local/state"/name

def direct_case(case):
    if case=="low-soft":
        pairs=123;prior=limit(256)
    elif case=="small":
        pairs=3;prior=limit(256)
    elif case=="high":
        pairs=123;prior=limit(1024)
    elif case=="sparse":
        pairs=30;prior=limit(256)
    else:raise AssertionError
    with fixture(pairs) as (home,state,endpoint,host,fd):
        extra=None
        if case=="sparse":extra=fcntl.fcntl(fd,fcntl.F_DUPFD,210)
        names=set(os.listdir(state))
        try:
            with u.migration_fd_budget(home) as budget:
                assert len(budget.locks)==2*pairs+3
                if case in ("low-soft","sparse"):
                    assert budget.soft==256<budget.effective==budget.required
                else:assert budget.effective==prior[0]
                if extra is not None:assert budget.highest_fd>=extra
                with u.manager_fence(home,history=True,budget=budget) as (check,gate,controller):
                    child_observer(home,endpoint,host,fd,gate,controller,check,budget)
                assert resource.getrlimit(resource.RLIMIT_NOFILE)==(budget.effective,prior[1])
            assert resource.getrlimit(resource.RLIMIT_NOFILE)==prior
            assert set(os.listdir(state))==names
            result={"case":case,"locks":len(budget.locks),"soft_before":prior[0],
                    "soft_used":budget.effective,"hard":prior[1],"required":budget.required,"restored":True}
        finally:
            if extra is not None:os.close(extra)
    print(json.dumps(result))

def low_hard_case():
    prior=limit(256,256)
    f=migration_fixture.UpgradeTests("test_idle_switch_requires_actor_rebootstrap")
    f.setUp()
    try:
        f.configure(pending=False)
        state=f.manager/".local/state";fill(state,123)
        before=(f.selector.read_bytes(),tuple(sorted(p.name for p in f.packages.iterdir())),
                (f.manager/".local/bin").resolve(),{p.name:p.read_bytes() for p in f.shim_dir.iterdir()})
        try:f.phase("switch")
        except u.MigrationDescriptorHeld as e:
            assert "stage=hard-limit" in str(e) and "soft=256 hard=256 worker_locks=249" in str(e)
        else:raise AssertionError("hard-limit accepted")
        after=(f.selector.read_bytes(),tuple(sorted(p.name for p in f.packages.iterdir())),
                (f.manager/".local/bin").resolve(),{p.name:p.read_bytes() for p in f.shim_dir.iterdir()})
        assert before==after and not f.progress.exists() and not f.probes
        assert resource.getrlimit(resource.RLIMIT_NOFILE)==prior
        print(json.dumps({"case":"low-hard","unchanged":True,"early_fixed_hold":True,"locks":249}))
    finally:f.doCleanups()

def manage_case():
    prior=limit(256)
    f=migration_fixture.UpgradeTests("test_idle_switch_requires_actor_rebootstrap");f.setUp()
    try:
        f.configure(pending=False);fill(f.manager/".local/state",123)
        original=u.observe.side_effect;inherited=[]
        def observed(*a,**kw):
            soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
            assert soft>256 and hard==prior[1]
            result=subprocess.run([sys.executable,"-I","-B","-c","import resource,sys; assert resource.getrlimit(resource.RLIMIT_NOFILE)==tuple(map(int,sys.argv[1:]))",
                        str(soft),str(hard)],stdin=subprocess.DEVNULL,capture_output=True,pass_fds=(a[7],a[8],a[9]),timeout=10)
            assert (result.returncode,result.stdout,result.stderr)==(0,b"",b"")
            inherited.append(soft)
            return original(*a,**kw)
        with patch.object(u,"observe",side_effect=observed):
            assert "READY_CLOSED" in f.phase("switch")
            assert resource.getrlimit(resource.RLIMIT_NOFILE)==prior
            f.loaded=True
            assert "PROTECTED_ACTIVE" in f.phase("finalize")
            assert resource.getrlimit(resource.RLIMIT_NOFILE)==prior
        assert len(inherited)==3 and json.loads(f.selector.read_bytes())["state"]=="PROTECTED_ACTIVE" and not f.progress.exists()
        print(json.dumps({"case":"manage","phases":2,"observer_children":len(inherited),"restored":True}))
    finally:f.doCleanups()

def failure_case():
    prior=limit(256)
    with fixture(123) as (home,state,endpoint,host,fd):
        # Initial authority drift cannot change the reserved lock set.
        with u.migration_fd_budget(home) as budget:
            new=state/("resource-v2-"+"e"*32+".lock");create(new)
            try:
                with u.manager_fence(home,history=True,budget=budget):raise AssertionError("drift accepted")
            except ValueError:pass
            new.unlink()
            # Force failure after some real lock acquisitions; the original
            # manager fence must close all partial handles.
        assert resource.getrlimit(resource.RLIMIT_NOFILE)==prior
        contested=state/("resource-v2-"+"0"*30+"7b.lock")
        other=os.open(contested,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            fcntl.flock(other,fcntl.LOCK_SH|fcntl.LOCK_NB)
            try:
                with u.migration_fd_budget(home) as budget:
                    with u.manager_fence(home,history=True,budget=budget):raise AssertionError("contested accepted")
            except BlockingIOError:pass
            assert resource.getrlimit(resource.RLIMIT_NOFILE)==prior
            for path in (state/"resource-start.lock",state/"resource-park-controller.lock"):
                check=os.open(path,os.O_RDWR|os.O_NOFOLLOW)
                try:fcntl.flock(check,fcntl.LOCK_EX|fcntl.LOCK_NB)
                finally:os.close(check)
        finally:os.close(other)
        try:
            with u.migration_fd_budget(home) as budget:
                raise RuntimeError("fixture original failure")
        except RuntimeError as e:assert str(e)=="fixture original failure"
        assert resource.getrlimit(resource.RLIMIT_NOFILE)==prior
        with patch.object(resource,"setrlimit",side_effect=OSError(errno.EPERM,"fixture denied")):
            try:
                with u.migration_fd_budget(home):raise AssertionError("limit raise failed but entered")
            except u.MigrationDescriptorHeld as e:assert "stage=raise-soft" in str(e)
        assert resource.getrlimit(resource.RLIMIT_NOFILE)==prior
        # Retry *restoration only* intentionally injected as unavailable;
        # original body exception still wins, sanitized warning is emitted.
        real=resource.setrlimit
        def fail_restore(which,limits):
            if limits==prior:raise OSError(errno.EPERM,"fixture denied")
            return real(which,limits)
        stderr=io.StringIO()
        try:
            with patch.object(resource,"setrlimit",side_effect=fail_restore),contextlib.redirect_stderr(stderr):
                try:
                    with u.migration_fd_budget(home):raise RuntimeError("fixture original failure")
                except RuntimeError as e:assert str(e)=="fixture original failure"
            assert stderr.getvalue()=="WARN: compatible update process descriptor limit restoration unavailable\n"
        finally:real(resource.RLIMIT_NOFILE,prior)
    print(json.dumps({"case":"failure","restored":True,"lock_drift_held":True,"contended_released":True,"raise_failure_held":True,"original_preserved":True}))

class MigrationFDBudget(unittest.TestCase):
    def case(self,case):
        result=subprocess.run([sys.executable,"-B",str(HERE),"--fixture",case],cwd=HERE.parent,
                              stdin=subprocess.DEVNULL,capture_output=True,timeout=35)
        self.assertEqual((result.returncode,result.stderr),(0,b""),
                         result.stdout.decode("ascii",errors="replace"))
        data=json.loads(result.stdout);self.assertEqual(data["case"],case)
        return data
    def test_low_soft_many_real_locks_and_child_restored(self):self.assertEqual(self.case("low-soft")["locks"],249)
    def test_small_adequate_soft_unchanged(self):self.assertEqual(self.case("small")["soft_used"],256)
    def test_adequate_high_soft_unchanged(self):self.assertEqual(self.case("high")["soft_used"],1024)
    def test_sparse_fd_count_uses_highest(self):self.assertGreater(self.case("sparse")["required"],256)
    def test_real_manage_hard_limit_before_publication(self):self.assertTrue(self.case("low-hard")["unchanged"])
    def test_manage_switch_finalize_and_child_limits(self):self.assertEqual(self.case("manage")["observer_children"],3)
    def test_drift_partial_failure_and_restoration(self):self.assertTrue(self.case("failure")["original_preserved"])

if __name__=="__main__":
    if sys.argv[1:2]==["--fixture"]:
        case=sys.argv[2]
        if case in ("low-soft","small","high","sparse"):direct_case(case)
        elif case=="low-hard":low_hard_case()
        elif case=="failure":failure_case()
        elif case=="manage":manage_case()
        else:raise AssertionError("unknown fixture")
    else:unittest.main()
