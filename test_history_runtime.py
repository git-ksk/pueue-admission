"""B3 actual file-backed root/aggregate transaction tests; no live native."""
import copy
from dataclasses import replace
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock,patch
import resource_history_index as hi
import resource_history_runtime as hr
import resource_history_lookup as hl
import resource_history_cold as hc
import test_history_index as fx
from test_history_cold import retained, POLICY, ENDPOINT
from resource_payload import ManagedBinding


class RuntimeIndexTests(unittest.TestCase):
    def build(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        ip=Path(temp.name).resolve()/"index";ap=Path(temp.name).resolve()/"anchor"
        ip.mkdir(mode=0o700);ap.mkdir(mode=0o700)
        index=hi.HistoryIndex(ip,ap,fx.SCOPE,fx.IDENTITY,fx.INDEX_KEY,fx.ANCHOR_KEY)
        cold,raw,_,_=retained(1);hot=fx.pair(2,bound=True)
        hot[1]["binding"]["config_digest"]=ENDPOINT
        pairs=[cold,hot]
        tail={"task_id":"2","created_at":fx.STAMP,"queue":fx.DEPLOYMENT,"config_digest":ENDPOINT,
              "kind":"protected","identity":hot[0]}
        context=[fx.SCOPE,fx.IDENTITY,fx.EPOCH,fx.CONF,fx.GEN,POLICY,ENDPOINT]
        key=b"g"*32
        runtime={"pair_count":2,"native_count":2,"cold":hr.retained_descriptor({"1":raw},context,key),
                 "hot":hi.runtime_projection([hot]),"policy":POLICY,"endpoint_config":ENDPOINT,
                 "pending_token":None,"raw_pending":None,"cold_registry_max_created":None,"raw":hr.raw_descriptor({},context,key)}
        witness=index.initialize(pairs,fx.manifest(pairs,tail=tail,native_count=2),fx.GEN,tail,fx.EPOCH,runtime=runtime)
        return index,ip,ap,witness,hot,runtime

    def test_mixed_hot_cold_explicit_receipt_uses_real_index_and_holds_drift(self):
        from contextlib import nullcontext
        from test_history_cold import ColdTests,COLD_KEY
        import resource_park as park
        index,ip,ap,witness,hot,_=self.build()
        (token,record),row,_,_=retained(1)
        _,root=index.runtime_root();authority=ColdTests.authority(index).history
        t=Mock();t.binding.return_value=(ManagedBinding(**record['binding']),[])
        t.rt.exists_strict.return_value=False
        history=object.__new__(hr.RuntimeHistory)
        history.transport=t;history.index=index;history.keys={'aggregate':b'g'*32,'cold':COLD_KEY}
        # Only the synthetic account/selector authority boundary is injected;
        # the file-backed imported pair, aggregate and B2 receipt proof are real.
        history.authority_scope=lambda gate:nullcontext(lambda:authority)
        raw={'tasks':{'1':row,'2':{'id':2,'dependencies':[]}}}
        requested=['2','1','9'];obs=({'1':row},witness,root)
        before={p.relative_to(ip):p.read_bytes() for p in ip.rglob('*') if p.is_file()}
        with patch.object(park,'journal_exists',return_value=False),patch.object(hi,'_publish_new',side_effect=AssertionError('receipt write')),patch.object(hi,'_replace',side_effect=AssertionError('receipt replace')):
            receipts=history.cold_receipts(object(),raw,requested,obs)
            self.assertEqual(receipts,{'1':{'task_id':'1','pueue_state':'Done','wrapper_result':'Success',
                'payload_state':'EXIT_OBSERVED','payload_exit_code':0,'cleanup_fence':'NO_FENCE_OBSERVED'}})
            t.binding.assert_called_once_with('1',row)
            t.binding.reset_mock()
            self.assertEqual(history.cold_receipts(object(),raw,['2','9'],obs),{})
            t.binding.assert_not_called()
            altered=copy.deepcopy(row);altered['priority']=1
            with self.assertRaises(hi.HistoryHeld):history.cold_receipts(object(),{'tasks':{'1':altered,'2':raw['tasks']['2']}},requested,({'1':altered},witness,root))
            with self.assertRaises(hi.HistoryHeld):history.cold_receipts(object(),{'tasks':{'1':row,'2':{'id':2,'dependencies':[1]}}},requested,obs)
            t.rt.exists_strict.return_value=True
            with self.assertRaises(hi.HistoryHeld):history.cold_receipts(object(),raw,requested,obs)
            t.rt.exists_strict.return_value=False
            history.authority_scope=lambda gate:nullcontext(lambda:replace(authority,root=replace(witness,seq=witness.seq+1)))
            with self.assertRaises(hi.HistoryHeld):history.cold_receipts(object(),raw,requested,obs)
        self.assertEqual(index.current(),witness)
        self.assertEqual({p.relative_to(ip):p.read_bytes() for p in ip.rglob('*') if p.is_file()},before)

    def test_exact_one_way_bind_and_permanent_replay_denial(self):
        index,ip,ap,witness,hot,runtime=self.build()
        token,record=fx.pair(3,alias_bucket=11,token_bucket=12)
        pending=index.insert_pair(witness,token,record,fx.GEN,hot_pairs=[hot])
        self.assertEqual(index.runtime_root()[1]["runtime"]["pending_token"],token)
        self.assertEqual(index.audit(),3)
        with self.assertRaises(hi.HistoryHeld):
            index.insert_pair(pending,*fx.pair(4),fx.GEN,hot_pairs=[hot,(token,record)])
        binding={"queue":fx.DEPLOYMENT,"token":token,"task_id":"3","created_at":fx.STAMP,"config_digest":ENDPOINT}
        with self.assertRaises(hi.HistoryHeld):
            index.bind_pair(pending,token,record,{**binding,"task_id":"2"},[hot,(token,record)])
        self.assertEqual(index.current(),pending)
        end=index.bind_pair(pending,token,record,binding,[hot,(token,record)])
        root=index.runtime_root()[1]
        self.assertEqual(end.seq,2)
        self.assertEqual(root["runtime"]["native_count"],3)
        self.assertEqual(root["runtime"]["cold"],runtime["cold"])
        self.assertEqual(root["native_tail"]["task_id"],"3")
        self.assertEqual(index.lookup_token(token)["binding"],binding)
        self.assertEqual(index.audit(),3)
        for call,args in ((index.bind_pair,(end,token,record,binding,[hot,(token,record)])),
                          (index.insert_pair,(end,token,record,fx.GEN))):
            with self.assertRaises(hi.HistoryHeld):call(*args)
        self.assertFalse((ap/hi.INTENT).exists())

    def test_raw_reservation_no_alias_and_exact_tail_advance(self):
        index,ip,ap,initial,hot,runtime=self.build()
        token="e"*32
        pending=index.begin_raw(initial,token)
        self.assertEqual(index.runtime_root()[1]["runtime"]["raw_pending"],token)
        self.assertIsNone(index.lookup_token(token))
        with self.assertRaises(hi.HistoryHeld):
            index.begin_raw(pending,"f"*32)
        tail={"task_id":"3","created_at":fx.STAMP,"queue":fx.DEPLOYMENT,"config_digest":ENDPOINT,
              "kind":"raw","identity":"d"*64}
        final=index.finish_raw(pending,token,tail,{"count":1,"digest":"a"*64})
        root=index.runtime_root()[1]
        self.assertEqual(root["runtime"]["raw"]["count"],1)
        self.assertEqual(root["runtime"]["cold"],runtime["cold"])
        self.assertEqual(root["runtime"]["native_count"],3)
        self.assertEqual(index.audit(),2)
        self.assertIsNone(index.lookup_token(token))
        with self.assertRaises(hi.HistoryHeld):index.finish_raw(final,token,tail,{"count":2,"digest":"a"*64})

    def test_bind_crash_retains_intent_no_replay(self):
        index,ip,ap,w,hot,_=self.build()
        token,record=fx.pair(3)
        p=index.insert_pair(w,token,record,fx.GEN,hot_pairs=[hot])
        b={"queue":fx.DEPLOYMENT,"token":token,"task_id":"3","created_at":fx.STAMP,"config_digest":ENDPOINT}
        real=hi._replace
        def fail(fd,name,raw,pin):
            if name==hi.ANCHOR:raise OSError("synthetic lost sync")
            return real(fd,name,raw,pin)
        with patch.object(hi,"_replace",side_effect=fail):
            with self.assertRaises(hi.HistoryHeld):index.bind_pair(p,token,record,b,[hot,(token,record)])
        self.assertTrue((ap/hi.INTENT).exists())
        with self.assertRaises(hi.HistoryHeld):index.current()

    def test_hot_256th_preflight_and_257th_reject_no_writes(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        ip=Path(temp.name).resolve()/"index";ap=Path(temp.name).resolve()/"anchor"
        ip.mkdir(mode=0o700);ap.mkdir(mode=0o700)
        index=hi.HistoryIndex(ip,ap,fx.SCOPE,fx.IDENTITY,fx.INDEX_KEY,fx.ANCHOR_KEY)
        hot=[fx.pair(i,bound=True) for i in range(255)]
        for _,r in hot:r["binding"]["config_digest"]=ENDPOINT
        tail={"task_id":"254","created_at":fx.STAMP,"queue":fx.DEPLOYMENT,"config_digest":ENDPOINT,
              "kind":"protected","identity":hot[-1][0]}
        runtime={"pair_count":255,"native_count":255,"cold":{"count":0,"digest":"a"*64},
                 "hot":hi.runtime_projection(hot),"policy":POLICY,"endpoint_config":ENDPOINT,
                 "pending_token":None,"raw_pending":None,"cold_registry_max_created":None,"raw":{"count":0,"digest":"b"*64}}
        w=index.initialize(hot,fx.manifest(hot,tail=tail,native_count=255),fx.GEN,tail,fx.EPOCH,runtime=runtime)
        token,record=fx.pair(255)
        with patch.object(hi,"_publish_new",side_effect=AssertionError("preflight wrote")),patch.object(hi,"_replace",side_effect=AssertionError("preflight replaced")):
            self.assertEqual(index.check_insert_pair(w,token,record,fx.GEN,hot_pairs=hot),w)
        pending=index.insert_pair(w,token,record,fx.GEN,hot_pairs=hot)
        binding={"queue":fx.DEPLOYMENT,"token":token,"task_id":"255","created_at":fx.STAMP,"config_digest":ENDPOINT}
        final=index.bind_pair(pending,token,record,binding,hot+[(token,record)])
        hot.append((token,{**record,"binding":binding}))
        with patch.object(hi,"_publish_new",side_effect=AssertionError("cap wrote")),patch.object(hi,"_replace",side_effect=AssertionError("cap replaced")):
            with self.assertRaises(hi.HistoryHeld):index.check_insert_pair(final,*fx.pair(256),fx.GEN,hot_pairs=hot)
        self.assertEqual(index.current(),final)
        self.assertFalse((ap/hi.INTENT).exists())

    def test_register_capacity_rejection_before_original_journal(self):
        import resource_park as park
        t=Mock(durable_ack=False);t.ctx=object();t.history_runtime=Mock();t.new_token.return_value="a"*32
        t.history_preflight_capacity.side_effect=hi.HistoryHeld("cap")
        with patch.object(park.rt,"SOURCE_DELIVERY",t),patch.object(park.rt,"INSTALLED",True),              patch.object(park.rt,"ensure_current_config"),patch.object(park.ad,"valid_estimates",return_value=True),              patch.object(park.ad,"group_ok",return_value=True),patch.object(park,"request_outcome",return_value=None),              patch.object(park.rt,"exists_strict",return_value=False),patch.object(park,"journal_exists",return_value=False),              patch.object(park,"_check_index_capacity"),patch.object(park,"write_registration_intent") as journal:
            with self.assertRaises(hi.HistoryHeld):
                park.register_locked("unit","fixture",128,10,["true"],Path("/fixture"),{},{},"b"*64)
        journal.assert_not_called();t.add_parked.assert_not_called()
        t.history_preflight_capacity.assert_called_once_with("a"*32)

    def test_scheduler_age_clock_rollback_and_equal_boundary(self):
        h=hr.RuntimeHistory
        for value in (9,10,float("nan")):
            with self.assertRaises(hi.HistoryHeld):h.order_after_cold(10,{},value)
        h.order_after_cold(10,{"a":{"phase":"parked","created":11}},12)
        h.order_after_cold(None,{"a":{"phase":"dispatching","created":1}},2)
        for phase in ("parked","dispatching"):
            with self.assertRaises(hi.HistoryHeld):h.order_after_cold(10,{"a":{"phase":phase,"created":10}})
        h.order_after_cold(10,{"a":{"phase":"dispatched","created":1}},11)

    def test_real_telemetry_cutoff_boundary_and_clock_rollback(self):
        from datetime import datetime
        _,row,_,_=retained(1)
        h=object.__new__(hr.RuntimeHistory)
        end=datetime.fromisoformat(row["status"]["Done"]["end"]).timestamp()
        h.check_telemetry_cutoff({"1":row},end+14*86400+1)
        for now in (end+14*86400,end+14*86400-1):
            with self.assertRaises(hi.HistoryHeld):h.check_telemetry_cutoff({"1":row},now)

    def test_matching_host_active_no_local_history_cannot_fallback(self):
        import resource_migration_route as route
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        root=Path(temp.name).resolve();home=root/"manager";state=home/"state";endpoint=state/"endpoint"
        login=root/"login";host=login/".local"/route.ROOT_NAME
        for p in (home,home/".local",state,endpoint,login,login/".local",host):p.mkdir(mode=0o700)
        lock=host/"handoff.lock";lock.write_bytes(b"");lock.chmod(0o600)
        selector=host/"selector.json"
        selected={"schema":2,"state":"PROTECTED_ACTIVE","manager_home":str(home),"history":{"epoch":fx.EPOCH,
                  "manifest":"a"*64,"marker_sha256":"b"*64},"generation":"c"*32,"revision":"d"*40,
                  "artifact_sha256":"e"*64,"manager_config":"f"*64,"activation_digest":"1"*64,
                  "legacy_digest":"2"*64,"quarantine_digest":None,"legacy_fenced":True,
                  "lock":[lock.stat().st_dev,lock.stat().st_ino]}
        selector.write_bytes(hi._canonical(selected));selector.chmod(0o600)
        t=SimpleNamespace(rt=SimpleNamespace(H=home,S=state,__file__=str(home/"generation/resource_runtime.py")),
                         endpoint=SimpleNamespace(root=endpoint))
        self.assertFalse(hr.RuntimeHistory.present(t))
        with patch.object(route,"login_home",return_value=login),patch.object(route,"read_active",
                return_value=(selector.read_bytes(),selected,home,home/"generation")):
            with self.assertRaises(hi.HistoryHeld):hr.preselect(t)
        self.assertFalse(hr.RuntimeHistory.present(t))
        # Present host root cannot be treated as absent on missing selector.
        selector.unlink()
        with patch.object(route,"login_home",return_value=login):
            with self.assertRaises(hi.HistoryHeld):hr.preselect(t)
        selector.write_bytes(hi._canonical(selected));selector.chmod(0o600)
        with patch.object(route,"login_home",return_value=login),patch("resource_package.private_file",side_effect=PermissionError):
            with self.assertRaises(PermissionError):hr.preselect(t)
        pending=host/"compatible-upgrade-pending.json";pending.write_bytes(b"{}");pending.chmod(0o600)
        with patch.object(route,"login_home",return_value=login):
            with self.assertRaises(hi.HistoryHeld):hr.preselect(t)
        pending.unlink()
        (root/"unrelated").mkdir(mode=0o700)
        unrelated={**selected,"schema":1,"manager_home":str(root/"unrelated")}
        del unrelated["history"];selector.write_bytes(hi._canonical(unrelated))
        with patch.object(route,"login_home",return_value=login),patch.object(route,"read_active") as active:
            self.assertFalse(hr.preselect(t));active.assert_not_called()
        # Atomic progress writes by A alter the route directory timestamps,
        # but not the ownership pin, selector bytes, or B's independent mode.
        import resource_package as package
        read=package.private_file
        replacement=host/"progress-next"
        replacement.write_bytes(b"{}");replacement.chmod(0o600)
        def roll_progress(path,*args,**kwargs):
            raw=read(path,*args,**kwargs)
            if path==selector and replacement.exists():replacement.replace(pending)
            return raw
        with patch.object(route,"login_home",return_value=login),patch.object(package,"private_file",side_effect=roll_progress):
            self.assertFalse(hr.preselect(t))
        self.assertTrue(pending.exists())

    def test_closed_pending_scope_in_fresh_isolated_python(self):
        import fcntl,subprocess,sys
        import resource_migration_route as route
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        root=Path(temp.name).resolve();login=root/"login";host=login/".local"/route.ROOT_NAME
        a=root/"manager-a";b=root/"manager-b";inherited=root/"unrelated-inherited-home"
        for p in (login,login/".local",host,a,a/".local",a/"state",b,b/".local",b/"state",inherited):
            p.mkdir(mode=0o700)
        lock=host/"handoff.lock";lock.write_bytes(b"");lock.chmod(0o600)
        selected={"schema":1,"state":"CLOSED","manager_home":str(a),"generation":"c"*32,"revision":"d"*40,
                  "artifact_sha256":"e"*64,"manager_config":"f"*64,"activation_digest":"1"*64,
                  "legacy_digest":"2"*64,"quarantine_digest":None,"legacy_fenced":True,
                  "lock":[lock.stat().st_dev,lock.stat().st_ino]}
        pending=host/"compatible-upgrade-pending.json";pending.write_bytes(b"{}");pending.chmod(0o600)
        selector=host/"selector.json";selector.touch(mode=0o600)
        code = '''
import os,pwd,sys
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import patch
repo,fixture_login,home,allow=sys.argv[1:]
assert sys.flags.isolated and sys.dont_write_bytecode
assert os.environ["HOME"]!=pwd.getpwuid(os.getuid()).pw_dir
sys.path.insert(0,repo)
import resource_history_runtime as h, resource_migration_route as route
t=NS(rt=NS(H=Path(home),S=Path(home)/"state",__file__=home+"/resource_runtime.py"),
     endpoint=NS(root=Path(home)/"state"/"endpoint"))
# Redirect only the login-home path inside this real child; never inherit a
# parent-only mock, and never use its arbitrary environment HOME as authority.
with patch.object(route,"login_home",return_value=Path(fixture_login)), patch.object(route,"select_lock",side_effect=AssertionError):
    try:
        allowed=h.preselect(t) is False
    except (h.hi.HistoryHeld,ValueError,OSError):
        allowed=False
assert allowed==(allow=="yes")
'''
        def child(manager,allowed):
            cp=subprocess.run([sys.executable,"-I","-B","-c",code,str(Path(__file__).resolve().parent),
                               str(login),str(manager),"yes" if allowed else "no"],
                              env={**os.environ,"HOME":str(inherited)},capture_output=True,timeout=10)
            self.assertEqual(cp.returncode,0,cp.stderr.decode())
        with lock.open("r+b") as held:
            fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
            for state in ("CLOSED","PROTECTED_ACTIVE"):
                selector.write_bytes(hi._canonical({**selected,"state":state}))
                child(a,False)
                child(b,True)
            for change in ({"manager_home":str(root/"absent")},{"lock":[0,0]},{"state":"UNKNOWN"}):
                selector.write_bytes(hi._canonical({**selected,**change}))
                child(b,False)
            selector.write_bytes(hi._canonical(selected))
            (b/".local"/hr.REQUIRED).touch(mode=0o600)
            child(b,False)

    def test_fresh_bootstrap_real_file_provider_and_empty_index(self):
        import resource_runtime as rt,resource_admission as ad,resource_park as park
        import resource_delivery as delivery,resource_file_custody as fc
        from resource_payload import CustodyScope
        from contextlib import ExitStack
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        root=Path(temp.name).resolve();home=root/"manager";local=home/".local";state=local/"state";endpoint=state/"private"
        for path in (home,local,state,endpoint,*(endpoint/n for n in ("envelopes","diagnostics","custody")),state/"resource-parked"):
            path.mkdir(mode=0o700)
        index=state/"resource-registration-index.json";index.touch(mode=0o600);index.write_bytes(b"{}")
        intent=state/hr.FRESH_INTENT;intent.touch(mode=0o600);intent.write_bytes(b"{}")
        scope=CustodyScope(os.geteuid(),"pueue-admission","3"*32)
        # Same real file provider; Linux fixture substitutes only Darwin ACL API.
        acl=patch.object(fc,"_no_acl");acl.start();self.addCleanup(acl.stop)
        digest=fc.initialize(endpoint/"custody",scope)
        provider=fc.FileCustody(scope,endpoint/"custody",digest)
        e=Mock();e.root=endpoint;e.queue=scope.deployment;e.config_digest="4"*64
        e.private=lambda p,n:delivery.ConfiguredEndpoint.private(e,p,n)
        e.call.return_value=b'{"groups":{},"tasks":{}}'
        with ExitStack() as stack:
            for module,name,value in ((rt,"H",home),(rt,"S",state),(rt,"START",state/"resource-start.lock"),(rt,"INSTALLED",True),
                (park,"ROOT",state/"resource-parked"),(park,"INDEX",index),(park,"REGISTRATION",state/"registration.json"),
                (park,"JOURNAL",state/"reconcile.json")):
                stack.enter_context(patch.object(module,name,value))
            stack.enter_context(patch.object(rt,"ensure_current_config"))
            transport=delivery.NativeDelivery(rt,ad,e,provider,scope,endpoint/"envelopes",endpoint/"diagnostics")
            base={"provider":"file","deployment":scope.deployment,"manager_config":rt.CONFIG.identity_digest,
                  "queue_config":e.config_digest,"key_file_sha256":digest}
            verify=Mock(return_value=True)
            with rt.lock(state/"resource-park-controller.lock") as controller,rt.Gate(wait=1) as gate:
                raw=hr.initialize_fresh(transport,gate,controller,"a"*40,"b"*64,base,verify)
                self.assertFalse((state/"resource-protected-delivery-v1.json").exists())
                self.assertGreater(verify.call_count,10)
                self.assertEqual(hi._parse(raw)["schema"],3)
                self.assertEqual(hi._parse(raw)["history"],e.activation["history"])
                self.assertEqual(list((endpoint/"envelopes").iterdir()),[])
                self.assertEqual(list((endpoint/"history-v6/hot-manager").iterdir())[0].name,"resource-payload-delivery-identity.json")
                import resource_migration_route as route
                login=root/"login";login.mkdir(mode=0o700)
                with patch.object(route,"login_home",return_value=login):
                    self.assertTrue(hr.preselect(transport))
                    lane=transport.lane();history=hr.RuntimeHistory(transport,lane)
                    with history.authority_scope(gate) as read:
                        self.assertEqual(read().root.seq,0)
                    from resource_history_retirement import _retirement_host_scope
                    transport.history_runtime=history
                    with _retirement_host_scope(transport) as check:
                        self.assertTrue(check())
                        saved=e.activation_raw;e.activation_raw=b"wrong"
                        with self.assertRaises(hi.HistoryHeld):check()
                        e.activation_raw=saved
                    required=home/".local"/hr.REQUIRED
                    raw_required=required.read_bytes();required.unlink()
                    with self.assertRaises(hi.HistoryHeld):hr.preselect(transport)
                    required.touch(mode=0o600);required.write_bytes(raw_required)
                    self.assertTrue(hr.preselect(transport))
                with self.assertRaises(hi.HistoryHeld):
                    hr.initialize_fresh(transport,gate,controller,"a"*40,"b"*64,base,verify)
            e.call.assert_called_with(["status","--json"])

    def test_unavailable_revoke_mode_sanitized_no_original_or_shadow_write(self):
        import io,sys,runpy,contextlib
        import resource_park as park
        for exc in (hi.HistoryHeld("private path synthetic"),TypeError("private path synthetic"),OSError("private path synthetic")):
            out=io.StringIO();err=io.StringIO()
            with patch.object(park.rt,"INSTALLED",True),patch.object(park.rt,"Gate",return_value=contextlib.nullcontext()),                  patch.object(hr,"preselect",side_effect=exc),patch.object(park,"read") as read,patch.object(park,"save") as save,                  patch.object(sys,"argv",["resource_park.py","revoke","1"]),contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
                with self.assertRaises(SystemExit) as held:runpy.run_path(str(Path(park.__file__)),run_name="__main__")
            self.assertEqual(held.exception.code,75)
            self.assertEqual(out.getvalue(),"RESULT DEFERRED: history revocation unavailable\n")
            self.assertFalse(err.getvalue())
            read.assert_not_called();save.assert_not_called()

    def test_migration_native_capture_strict_duplicate_nonfinite(self):
        call=Mock(return_value=b'{"groups":{},"tasks":{}}')
        t=SimpleNamespace(endpoint=SimpleNamespace(call=call))
        self.assertEqual(hr._migration_raw(t),{"groups":{},"tasks":{}})
        call.assert_called_once_with(["status","--json"])
        for raw in (b'{"groups":{},"tasks":{},"tasks":{}}',b'{"groups":{},"tasks":{"0":{"value":NaN}}}',
                    b'{"groups":[],"tasks":{}}'):
            call.return_value=raw
            with self.assertRaises((ValueError,hi.HistoryHeld)):hr._migration_raw(t)

    def test_legacy_state_builder_is_not_a_runtime_entrypoint(self):
        for fn in ("migrate_shadow", "_migrate_shadow", "migration_preflight", "verify_migrated"):
            self.assertFalse(hasattr(hr,fn))

    def test_original_historical_index_exact_bound_above_four_mib(self):
        from tools.history_fixture_support import _read_original_index
        import json
        import resource_park as park
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        path=Path(temp.name)/"resource-registration-index.json"
        records={str(i):{"token":f"{i:032x}","fingerprint":"a"*64,"request_id":f"{i:064x}",
                         "request_hash":"b"*64,"created":1.25} for i in range(20000)}
        expected=park.registration_index(records)
        raw=json.dumps(expected,ensure_ascii=True,allow_nan=False).encode("ascii")
        self.assertGreater(len(raw),park.REGISTRATION_INDEX_LIMIT)
        self.assertEqual(len(raw),park._index_size(expected))
        path.write_bytes(raw);path.chmod(0o600)
        self.assertEqual(_read_original_index(path,records),expected)
        path.write_bytes(raw+b" ")
        with self.assertRaises((ValueError,hi.HistoryHeld)):_read_original_index(path,records)
        changed=copy.deepcopy(expected);changed["1"][1]="c"*64
        path.write_bytes(json.dumps(changed).encode("ascii"))
        with self.assertRaises(hi.HistoryHeld):_read_original_index(path,records)
        print(f"B3_HISTORICAL_INDEX bytes={len(raw)} exact_expected_only=True")

    def test_runtime_hot_projection_mismatch_denied_before_write(self):
        index,ip,ap,w,hot,_=self.build()
        token,record=fx.pair(3)
        with patch.object(hi,"_publish_new",side_effect=AssertionError("no publication")):
            with self.assertRaises(hi.HistoryHeld):index.insert_pair(w,token,record,fx.GEN,hot_pairs=[])
            with self.assertRaises(hi.HistoryHeld):index.insert_pair(w,token,record,fx.NEW_GEN,hot_pairs=[hot])
        self.assertEqual(index.current(),w)

    def test_independent_adoption_survives_all_shadow_absence(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        root=Path(temp.name).resolve()
        home=root/"home";state=root/"state";endpoint=root/"endpoint"
        for path in (home,state,endpoint,home/".local"):path.mkdir(mode=0o700)
        t=SimpleNamespace(rt=SimpleNamespace(H=home,S=state),endpoint=SimpleNamespace(root=endpoint))
        self.assertFalse(hr.RuntimeHistory.present(t))
        p=home/".local"/hr.REQUIRED
        p.write_bytes(hi._canonical({"data":{"epoch":fx.EPOCH,"manifest":"a"*64,"marker_sha256":"b"*64,"host_root":str(root/"login/.local/pueue-admission-route")},"tag":"c"*64}))
        p.chmod(0o600)
        self.assertTrue(hr.RuntimeHistory.present(t))
        self.assertEqual(hr.RuntimeHistory.expected(t)["data"]["epoch"],fx.EPOCH)
        p.write_bytes(b"corrupt")
        self.assertTrue(hr.RuntimeHistory.present(t))
        with self.assertRaises((hi.HistoryHeld,ValueError)):hr.RuntimeHistory.expected(t)

    def test_runtime_partition_exact_real_index_no_cold_shard_reads(self):
        for n in (1000,10000):
            temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
            ip=Path(temp.name).resolve()/"index";ap=Path(temp.name).resolve()/"anchor"
            ip.mkdir(mode=0o700);ap.mkdir(mode=0o700)
            index=hi.HistoryIndex(ip,ap,fx.SCOPE,fx.IDENTITY,fx.INDEX_KEY,fx.ANCHOR_KEY)
            _,source,_,_=retained(1);pairs=[];cold={}
            for i in range(n):
                token,r=fx.pair(i,"ARCHIVED");r["native_presence"]="RETAINED";pairs.append((token,r))
                row=copy.deepcopy(source);wire=f"synthetic-worker protected-run --protected-worker 1 --token {token}"
                row.update(id=i,command=wire,original_command=wire);cold[str(i)]=row
            hot=fx.pair(n,bound=True);hot[1]["binding"]["config_digest"]=ENDPOINT
            pairs.append(hot);tail={"task_id":str(n),"created_at":fx.STAMP,"queue":fx.DEPLOYMENT,
                "config_digest":ENDPOINT,"kind":"protected","identity":hot[0]}
            context=[fx.SCOPE,fx.IDENTITY,fx.EPOCH,fx.CONF,fx.GEN,POLICY,ENDPOINT];key=b"g"*32
            runtime={"pair_count":len(pairs),"native_count":n+1,"cold":hr.retained_descriptor(cold,context,key),
                     "hot":hi.runtime_projection([hot]),"policy":POLICY,"endpoint_config":ENDPOINT,
                     "pending_token":None,"raw_pending":None,"cold_registry_max_created":None,"raw":hr.raw_descriptor({},context,key)}
            w=index.initialize(pairs,fx.manifest(pairs,tail=tail,native_count=n+1),fx.GEN,tail,fx.EPOCH,runtime=runtime)
            hot_row=copy.deepcopy(source);hot_row["id"]=n;wire=f"synthetic-worker protected-run --protected-worker 1 --token {hot[0]}"
            hot_row.update(command=wire,original_command=wire)
            raw={"tasks":{**cold,str(n):hot_row},"groups":{}}
            h=object.__new__(hr.RuntimeHistory);h.index=index;h.keys={"aggregate":key,"tail":b"t"*32}
            bind=Mock(return_value=(ManagedBinding(**hot[1]["binding"]),[]))
            h.transport=SimpleNamespace(candidate=lambda row:True,binding=bind,_binding_fields=bind,raw_token=lambda row:None,
                        endpoint=SimpleNamespace(queue=fx.DEPLOYMENT,config_digest=ENDPOINT,verify=Mock()))
            witness,root=index.runtime_root();opened=[];actual=os.open
            def capture(path,flags,*args,**kwargs):
                opened.append((os.fspath(path),flags));return actual(path,flags,*args,**kwargs)
            with patch.object(hi.os,"open",side_effect=capture):
                filtered,retained_rows,_,_=h._partition(raw,(witness,root,[hot]))
            self.assertEqual(filtered["tasks"],{str(n):hot_row})
            self.assertEqual(len(retained_rows),n)
            self.assertEqual(bind.call_count,2)
            self.assertFalse(any(name.startswith("shard-") or name.endswith(".archive") for name,_ in opened))
            self.assertFalse(any(flags&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND) for _,flags in opened))
            raw["tasks"]["0"]["envs"]["SYNTHETIC_ONLY"]="drift"
            with self.assertRaises(hi.HistoryHeld):h._partition(raw,(witness,root,[hot]))
            print(f"B3_AGGREGATE native={n+1} hot=1 selected_native_binding_calls=2 cold_shard_opens=0 archive_opens=0 write_opens=0")

    def test_actual_aggregate_drift_and_scale_no_file_reads(self):
        _,source,_,_=retained(1)
        context=[fx.SCOPE,fx.IDENTITY,fx.EPOCH,fx.CONF,fx.GEN,POLICY,ENDPOINT]
        key=b"g"*32
        def rows(count):
            result={}
            for i in range(count):
                item=copy.deepcopy(source);item["id"]=i
                token=f"{i:032x}";command=f"synthetic-worker protected-run --protected-worker 1 --token {token}"
                item.update(command=command,original_command=command);result[str(i)]=item
            return result
        for n in (1000,10000):
            value=rows(n)
            with patch.object(os,"open",side_effect=AssertionError("aggregate cannot open files")):
                before=hr.retained_descriptor(value,context,key)
                self.assertEqual(before["count"],n)
                self.assertEqual(before,hr.retained_descriptor(dict(reversed(list(value.items()))),context,key))
                value["0"]["envs"]["SYNTHETIC_ONLY"]="changed"
                self.assertNotEqual(before,hr.retained_descriptor(value,context,key))
        del value["1"]
        self.assertNotEqual(before,hr.retained_descriptor(value,context,key))


if __name__=="__main__":unittest.main()
