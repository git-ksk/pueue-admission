"""File-backed C archive integration; actual ciphertext/receipts/Gate,
synthetic native endpoint. No real payload or native mutation.
"""
import copy
import os
import unittest
from unittest.mock import patch

import resource_history_index as hi
import resource_history_retirement as retirement
import history_fixture_support as hr
import resource_park as park
import resource_runtime as rt
from resource_compatible_upgrade import migration_output_fence
from resource_payload import PrivateRecords,_json
import test_output_history_migration_fence as fixture

class RetirementRuntimeTests(unittest.TestCase):
    put=fixture.OutputHistoryMigrationFence.put
    submit=fixture.OutputHistoryMigrationFence.submit
    service=fixture.OutputHistoryMigrationFence.service
    snapshot_output=fixture.OutputHistoryMigrationFence.snapshot_output

    def setUp(self):
        fixture.OutputHistoryMigrationFence.setUp(self)
        t=self.transport;b=self.bound;ctx=b.context
        # Real invocation record format, but fixture's native endpoint is
        # synthetic and no external process has been started.
        with PrivateRecords(self.history)._directory() as fd:
            PrivateRecords(self.history)._publish_record(fd,b.token+".invoked",_json({
                "schema":4,"queue":b.native.queue,"config":b.native.config_digest,
                "token":b.token,"route":ctx.route,"kind":ctx.kind,"disk_mib":ctx.disk_mib,"floor_gib":ctx.floor_gib}))
        freeze=patch.object(park,"FREEZE",self.state/"freeze");freeze.start();self.addCleanup(freeze.stop)
        logs=self.endpoint.root/"data"/"task_logs";logs.mkdir(mode=0o700,parents=True)
        (logs.parent).chmod(0o700)
        self.native_log=logs/"16.log";self.native_log.write_bytes(b"private-synthetic-native-output");self.native_log.chmod(0o600)
        self.old=self.snapshot_output()
        with rt.lock(self.state/"resource-park-controller.lock") as controller,rt.Gate(wait=1) as gate:
            h,proof=hr.migrate_shadow(t,gate,controller,"b"*40,lambda:True,host_root=self.host,_clock=lambda:self.clock)
        self.assertEqual(proof["hot_count"],1);self.assertEqual(proof["cold_count"],0)
        self.h=h;t.history_runtime=h;h.activate()
        self.native=copy.deepcopy(self.queue);self.before_calls=len(self.calls)
        # The public entry will use actual installed host selection; this
        # integration seam holds real private fixture START/controller and
        # existing worker/health files with native and host observer mocked.
        slot="v2-"+self.bound.token
        for name in ("resource-"+slot+".lock","resource-"+slot+"-health.lock"):
            p=self.state/name;p.write_bytes(b"");p.chmod(0o600)

    def archive(self):
        import contextlib
        with rt.lock(self.state/"resource-park-controller.lock") as controller,rt.Gate(wait=1) as gate:
            with contextlib.ExitStack() as stack:
                check=retirement._lock_target_worker(self.transport,self.bound.token,self.bound.context.kind,stack)
                output,_=stack.enter_context(migration_output_fence(self.endpoint.root))
                return retirement._archive_locked(self.transport,self.bound.token,gate,controller,lambda:True,
                                                    check,output,self.clock+1)
    def test_archive_one_actual_private_source_and_receipt_without_native_mutation(self):
        token=self.bound.token;result=self.archive()
        self.assertEqual(self.h.index.current(),result);root=self.h.read_root()[1]
        self.assertEqual(root["runtime"]["hot"]["count"],0);self.assertEqual(root["runtime"]["cold"]["count"],1)
        self.assertEqual(root["runtime"]["native_count"],2)
        record=self.h.index.lookup_token(token)
        self.assertEqual(record["terminal"]["payload_exit_code"],0)
        self.assertEqual(record["terminal_facts"]["proof_kind"],"STARTED_EXIT")
        self.assertEqual(record["native_presence"],"RETAINED")
        self.assertEqual(self.h.index.resolve_alias(record["alias"],record["contract"]).record,record)
        self.assertFalse((self.h.envelopes/(token+".bound")).exists())
        self.assertFalse((self.state/"resource-waiting"/(token+".json")).exists())
        self.assertTrue((self.h.archive/(token+".archive")).is_file())
        files=retirement._verify_existing_archive(self.h.archive,record,self.h.keys["archive"],
            [self.h.index.scope,self.h.index.identity_ref,result.epoch])
        self.assertEqual(files["native-log/16.log"],self.native_log.read_bytes())
        self.assertEqual(self.native_log.read_bytes(),b"private-synthetic-native-output")
        self.assertEqual(self.native,self.queue);self.assertEqual(set(self.calls[self.before_calls:]),{"status"})
        self.assertEqual(self.old,{name:__import__("pathlib").Path(name).read_bytes() for name in self.old})
    def test_unexpected_helper_evidence_holds_before_archive_or_journal(self):
        token=self.bound.token
        before=self.h.index.current()
        for suffix in ("-helper-intent.json","-helper-armed.json","-unknown.json"):
            path=self.state/"resource-outcomes"/(token+suffix)
            path.write_bytes(b"{}");path.chmod(0o600)
            with self.subTest(suffix=suffix),self.assertRaises(hi.HistoryHeld):
                self.archive()
            self.assertEqual(path.read_bytes(),b"{}")
            self.assertEqual(self.h.index.current(),before)
            self.assertFalse(list(self.h.archive.iterdir()))
            self.assertTrue((self.h.envelopes/(token+".bound")).exists())
            path.unlink()

    def test_inbound_peer_blocks_before_archive_or_journal(self):
        self.queue["tasks"]["17"]["dependencies"]=[16]
        # The native raw peer drift also contradicts existing root authority.
        before=self.h.index.current()
        with self.assertRaises((hi.HistoryHeld,RuntimeError)):self.archive()
        self.assertEqual(self.h.index.current(),before);self.assertFalse(list(self.h.archive.iterdir()))
    def test_archive_publish_failure_holds_original_sources(self):
        token=self.bound.token
        with patch.object(retirement,"_publish_archive",side_effect=OSError("fixture archive IO")):
            with self.assertRaises(OSError):self.archive()
        self.assertTrue((self.h.envelopes/(token+".bound")).exists())
        self.assertEqual(self.native,self.queue)
        with self.assertRaises(hi.HistoryHeld):self.h.index.current()


class NoStartRetirementTests(unittest.TestCase):
    put=fixture.OutputHistoryMigrationFence.put
    submit=fixture.OutputHistoryMigrationFence.submit
    def setUp(self):
        from datetime import datetime,timedelta
        import test_registration_recovery as base
        base.RecoveryTests.setUp(self)
        root=self.work.parent
        self.home=root/"manager-home";self.home.mkdir(mode=0o700);(self.home/".local").mkdir(mode=0o700)
        self.host=root/"login"/".local"/"pueue-admission-route";self.host.mkdir(mode=0o700,parents=True)
        t=self.transport;self.endpoint.root=self.state/"resource-protected-v1";self.endpoint.root.mkdir(mode=0o700)
        self.history.rename(self.endpoint.root/"envelopes");self.history=self.endpoint.root/"envelopes";t.history=self.history
        self.diagnostics.rename(self.endpoint.root/"diagnostics");self.diagnostics=self.endpoint.root/"diagnostics";t.diagnostic_root=self.diagnostics
        for obj,key,value in ((rt,"H",self.home),(park,"FREEZE",self.state/"freeze")):
            p=patch.object(obj,key,value);p.start();self.addCleanup(p.stop)
        self.assertEqual(self.submit("unit"),(0,"16\n"))
        row=self.queue["tasks"]["16"];row["envs"]={};row["dependencies"]=[15]
        enqueued=row["status"]["Queued"]["enqueued_at"];now=datetime.now().astimezone()
        start=now.isoformat();end=(now+timedelta(microseconds=7)).isoformat()
        row["status"]={"Done":{"enqueued_at":enqueued,"start":start,"end":end,"result":"DependencyFailed"}}
        if self._testMethodName=="test_failed_to_spawn_typed_receipt":
            row["dependencies"]=[];row["status"]["Done"]["result"]={"FailedToSpawn":"synthetic native error"}
        native,_=t.binding("16",row);self.bound=t.lane().bound_attempt(native)
        for ident,command,result in ((15,"/bin/false",{"Failed":1}),(17,"/bin/true","Success")):
            changed={**copy.deepcopy(row),"id":ident,"command":command,"original_command":command,
                     "label":"synthetic raw peer","dependencies":[]}
            changed["status"]["Done"]["result"]=result;self.queue["tasks"][str(ident)]=changed
        logs=self.endpoint.root/"data"/"task_logs";logs.mkdir(mode=0o700,parents=True);logs.parent.chmod(0o700)
        if self._testMethodName=="test_failed_to_spawn_typed_receipt":
            log=logs/"16.log";log.write_bytes(b"private-synthetic-failure");log.chmod(0o600)
        self.clock=int(now.timestamp())+3
        with rt.lock(self.state/"resource-park-controller.lock") as controller,rt.Gate(wait=1) as gate:
            h,proof=hr.migrate_shadow(t,gate,controller,"b"*40,lambda:True,host_root=self.host,_clock=lambda:self.clock)
        self.assertEqual(proof["hot_count"],1);self.assertEqual(proof["cold_count"],0)
        self.h=h;t.history_runtime=h;h.activate();self.native=copy.deepcopy(self.queue)
    def archive(self):
        import contextlib
        with rt.lock(self.state/"resource-park-controller.lock") as controller,rt.Gate(wait=1) as gate:
            with contextlib.ExitStack() as stack:
                check=retirement._lock_target_worker(self.transport,self.bound.token,self.bound.context.kind,stack,allow_absent=True)
                output,_=stack.enter_context(migration_output_fence(self.endpoint.root))
                return retirement._archive_locked(self.transport,self.bound.token,gate,controller,lambda:True,
                                                    check,output,self.clock+1)
    def assert_archived_no_start(self,result):
        from datetime import datetime
        import resource_history_cold as hc
        import resource_history_lookup as hl
        token=self.bound.token;self.archive();r=self.h.index.lookup_token(token)
        self.assertEqual(r["terminal"]["wrapper_result"],result);self.assertEqual(r["terminal"]["payload_state"],"UNKNOWN")
        self.assertIsNone(r["terminal"]["payload_exit_code"]);facts=r["terminal_facts"]
        self.assertEqual(facts["proof_kind"],"VERIFIED_NO_START");self.assertIsNone(facts["telemetry"]["started"])
        stamp=self.native["tasks"]["16"]["status"]["Done"]["start"]
        self.assertEqual(facts["telemetry"]["reported_start"],datetime.fromisoformat(stamp).timestamp())
        witness,root=self.h.read_root();context=[self.h.index.scope,self.h.index.identity_ref,witness.epoch]
        files=retirement._verify_existing_archive(self.h.archive,r,self.h.keys["archive"],context)
        self.assertEqual(hi._parse(files["native/row.json"]),self.native["tasks"]["16"])
        self.assertEqual(files.get("native-log/16.log"),b"private-synthetic-failure" if result=="FailedToSpawn" else None)
        issue=hc.ColdIssuance(hr._scope_tuple(self.h.index.scope),hr._ref_tuple(self.h.index.identity_ref),
            witness.epoch,r["alias"],r["contract"],hl.Binding(**r["binding"]),hr._ref_tuple(r["key_ref"]),r["key_proof"],
            r["manager_config"],r["policy"],r["projected_fingerprint"],r["terminal"],r["archive"],True,r["native_row_proof"])
        self.assertEqual(hc.issue_no_start_fields(self.native["tasks"]["16"],issue,facts,self.h.keys["cold"])["native_row_proof"],r["native_row_proof"])
        changed=copy.deepcopy(self.native["tasks"]["16"]);changed["envs"]["changed"]="synthetic"
        with self.assertRaises(hi.HistoryHeld):hc.issue_no_start_fields(changed,issue,facts,self.h.keys["cold"])
        with self.assertRaises(hi.HistoryHeld):hc.issue_retained_fields(self.native["tasks"]["16"],issue,self.h.keys["cold"])
        g=root["generation"]
        authority=hc.ColdAuthority(hl.Authority(hl.HistoryMode.EXPECTED_ACTIVE,hl.Evidence.CURRENT,
            hr._scope_tuple(self.h.index.scope),hr._ref_tuple(self.h.index.identity_ref),
            (*hr._ref_tuple(g["key_ref"]),g["key_proof"]),"b"*64,root["config_digest"],"c"*64,
            True,True,witness),root["runtime"]["policy"],root["runtime"]["endpoint_config"])
        source=hc.ColdSourceWitness(authority,issue.binding,self.native["tasks"]["16"],issue,
            True,True,True,True,True,True,True,True,"NO_FENCE_OBSERVED")
        decision=hc.verify_cold_terminal(token,authority,lambda:authority,self.h.index,lambda *_:source,self.h.keys["cold"])
        self.assertEqual(decision.historical.wrapper_result,result);self.assertEqual(decision.historical.payload_state,"UNKNOWN")
        self.assertEqual(self.native,self.queue)
        self.assertFalse((self.state/"resource-waiting").exists());self.assertFalse((self.state/"resource-outcomes").exists())
    def test_dependency_failed_typed_receipt(self):self.assert_archived_no_start("DependencyFailed")
    def test_failed_to_spawn_typed_receipt(self):self.assert_archived_no_start("FailedToSpawn")
    def test_no_start_rejects_each_orphan_outcome_before_journal(self):
        from resource_waiting import OUTCOME_SUFFIXES
        root=self.state/"resource-outcomes";root.mkdir(mode=0o700)
        before=self.h.index.current()
        for suffix in OUTCOME_SUFFIXES:
            with self.subTest(suffix=suffix):
                path=root/(self.bound.token+suffix)
                path.touch(mode=0o600);path.write_bytes(b"partial")
                with self.assertRaises((hi.HistoryHeld,RuntimeError)):self.archive()
                self.assertEqual(self.h.index.current(),before)
                self.assertEqual(path.read_bytes(),b"partial")
                self.assertFalse(list(self.h.archive.iterdir()))
                path.unlink()
    def test_partial_invocation_marker_holds_no_archive(self):
        path=self.h.envelopes/(self.bound.token+".invoked");path.write_bytes(b"partial");path.chmod(0o600)
        before=self.h.index.current()
        with self.assertRaises((hi.HistoryHeld,RuntimeError)):self.archive()
        self.assertEqual(self.h.index.current(),before);self.assertFalse(list(self.h.archive.iterdir()))
    def test_partial_worker_lock_pair_holds(self):
        path=self.state/("resource-v2-"+self.bound.token+".lock");path.write_bytes(b"");path.chmod(0o600)
        before=self.h.index.current()
        with self.assertRaises(hi.HistoryHeld):self.archive()
        self.assertEqual(self.h.index.current(),before);self.assertFalse(list(self.h.archive.iterdir()))
