import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import resource_cloud_run as cloud
import resource_runtime as rt
import resource_admission as ad

loader = importlib.machinery.SourceFileLoader('submit_ref_candidate', str(Path(__file__).with_name('resource-submit')))
spec = importlib.util.spec_from_loader(loader.name, loader)
submit = importlib.util.module_from_spec(spec)
loader.exec_module(submit)
COMMAND = ['gcloud', 'run', 'deploy', 'example-service', '--project', 'example-project', '--region=us-central1', '--source', '.', '--no-traffic']
FILE = 'example-project.us-central1.example-service.json'
REFS = {'env': [
    {'name': 'WORKER_TOKEN', 'secret': 'example-worker-token', 'version': '4'},
    {'name': 'SERVICE_API_KEY', 'secret': 'example-api-ref', 'version': 'latest'},
]}
OPTION = '--update-secrets=SERVICE_API_KEY=example-api-ref:latest,WORKER_TOKEN=example-worker-token:4'
SUBMIT = ['resource-submit', 'deploy', '--label', 'example-release', '--cloud-run-secret-refs', '--']


class CloudRunReferenceTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        root = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.cwd = root / 'work'
        self.cwd.mkdir()
        self.refs = root / 'refs'
        self.refs.mkdir(mode=0o700)
        self.path = self.refs / FILE
        self.raw = json.dumps(REFS).encode()
        self.path.write_bytes(self.raw)
        self.path.chmod(0o600)
        self.stack.enter_context(patch.object(cloud, 'ROOT', self.refs))
        self.stack.enter_context(patch.object(Path, 'cwd', return_value=self.cwd))
        self.out = io.StringIO()
        self.err = io.StringIO()
        self.stack.enter_context(contextlib.redirect_stdout(self.out))
        self.stack.enter_context(contextlib.redirect_stderr(self.err))

    def invoke(self, argv):
        with patch.object(submit.sys, 'argv', argv):
            return submit.main()

    def submit_to_fake_queue(self, argv=None):
        state = {'groups': {g: {'parallel_tasks': n} for g,n in ad.CAP.items()}}
        with patch.object(rt, 'Gate', return_value=contextlib.nullcontext()), \
                patch.object(submit, 'state', return_value=state), \
                patch.object(submit.subprocess, 'run', return_value=subprocess.CompletedProcess([],0,'15\n','')) as queue:
            self.assertEqual(self.invoke(argv or SUBMIT+COMMAND), 0)
        queue.assert_called_once()
        captured = queue.call_args
        self.assertEqual(captured.args[0][:5], [submit.P,'add','-g','heavy','-p'])
        self.assertEqual(captured.args[0][7:9], ['-e','--'])
        return captured.args[0][9:], captured.kwargs['env']

    def invoke_fake_worker(self, argv, queue_argv=None, admission_error=None):
        task = {'path': str(self.cwd), 'created_at': 'example-generation',
                'command': shlex.join(queue_argv or argv)}
        with patch.object(rt, 'lock', return_value=contextlib.nullcontext(1)), \
                patch.object(rt, 'Gate', return_value=contextlib.nullcontext()), \
                patch.object(rt, 'state', return_value={'tasks':{}}), \
                patch.object(ad, 'own', return_value=('15', task)), \
                patch.object(ad, 'task_info', return_value=('deploy',argv[argv.index('--token')+1],1024,10)), \
                patch.object(submit.recovery, 'recover_locked'), \
                patch.object(submit.waiting, 'previous'), \
                patch.object(submit.waiting, 'mark') as mark, \
                patch.object(submit.resource_park, 'registered', return_value=False), \
                patch.object(ad, 'active_jobs', return_value=[]), \
                patch.object(ad, 'snapshot', return_value=(30,1,(1,1))), \
                patch.object(ad, 'evaluate', side_effect=admission_error) as evaluate, \
                patch.object(rt, 'supervise', return_value=0) as launch:
            code = self.invoke(argv)
        return code, launch, mark, evaluate

    def test_native_payload_is_reference_free_and_worker_only_passes_provider_refs(self):
        with patch.dict(os.environ, {'FIXTURE_CREDENTIAL': 'fixture-value'}):
            worker, queue_env = self.submit_to_fake_queue()
            # Pueue receives an ordinary direct payload and a content digest only.
            self.assertEqual(worker[-len(COMMAND):], COMMAND)
            self.assertIn(hashlib.sha256(self.raw).hexdigest(), worker)
            native_command = shlex.join(worker)
            for value in ('WORKER_TOKEN','SERVICE_API_KEY','example-worker-token','example-api-ref','--update-secrets',str(self.path),'fixture-value'):
                self.assertNotIn(value, native_command)
                self.assertNotIn(value, self.out.getvalue()+self.err.getvalue())
            self.assertNotIn('FIXTURE_CREDENTIAL', queue_env)
            # The audit persists its existing task identity/hash, not the
            # original SDK arguments or the manifest fields.
            audit_path = self.cwd / 'audit.json'
            log_path = self.cwd / 'audit.log'
            state = {'tasks': {'15': {'group':'heavy', 'command':native_command, 'created_at':'fixture'}},
                     'groups': {g: {'parallel_tasks':n} for g,n in ad.CAP.items()}}
            with patch.object(submit,'AUDIT',audit_path), patch.object(submit,'LOG',log_path):
                self.assertEqual(submit.audit_locked(state), 0)
            self.assertFalse(log_path.exists())
            audit = audit_path.read_text()
            self.assertIn(hashlib.sha256(native_command.encode()).hexdigest(), audit)
            for value in ('WORKER_TOKEN','example-worker-token',OPTION,'fixture-value'):
                self.assertNotIn(value, audit)
            code, launch, mark, evaluate = self.invoke_fake_worker(worker)
            self.assertEqual(code, 0)
            launch.assert_called_once()
            self.assertEqual(launch.call_args.args[0], COMMAND+[OPTION])
            self.assertEqual(launch.call_args.kwargs['exec_env'], {**queue_env, **cloud.SDK_ENV})
            self.assertNotIn('FIXTURE_CREDENTIAL', launch.call_args.kwargs['exec_env'])
            self.assertNotIn('CLOUDSDK_CORE_DISABLE_FILE_LOGGING', queue_env)
            self.assertIs(launch.call_args.kwargs['quiet_child'], True)
            evaluate.assert_called_once()
            self.assertEqual(evaluate.call_args.args[0], 'deploy')
            self.assertEqual([c.args[1] for c in mark.call_args_list], ['launch-boundary','terminal'])

    def test_mutated_manifest_and_native_argv_prevent_worker_launch(self):
        worker, _ = self.submit_to_fake_queue()
        self.path.write_bytes(self.raw+b'\n')
        code, launch, mark, evaluate = self.invoke_fake_worker(worker)
        self.assertEqual(code, 75)
        self.assertIn('manifest changed', self.err.getvalue())
        launch.assert_not_called()
        mark.assert_not_called()
        self.path.write_bytes(self.raw)
        code, launch, mark, evaluate = self.invoke_fake_worker(worker, worker[:-1])
        self.assertEqual(code, 75)
        self.assertIn('worker argv mismatch', self.err.getvalue())
        launch.assert_not_called()
        mark.assert_not_called()

    def test_deploy_still_defers_without_launch(self):
        worker, _ = self.submit_to_fake_queue()
        code, launch, mark, evaluate = self.invoke_fake_worker(worker, admission_error=ad.RetryAdmission('exclusive workload active'))
        self.assertEqual(code, 75)
        launch.assert_not_called()
        mark.assert_not_called()
        evaluate.assert_called_once()

    def test_existing_guard_and_typed_option_disallow_inline_credentials(self):
        invalid = [
            # Existing generic guard must still reject the same input with and without opt-in.
            SUBMIT+COMMAND+['--access-token=fixture-only-value'],
            ['resource-submit','deploy','--label','example-release','--']+COMMAND+['--access-token=fixture-only-value'],
            SUBMIT+COMMAND+['--update-env-vars=WORKER_TOKEN=fixture-only-value'],
            SUBMIT+COMMAND+['--update-secrets=ALT=example-ref:1'],
            SUBMIT+COMMAND+['--flags-file=example.yaml'],
            SUBMIT+COMMAND+['--log-http'],
            SUBMIT+['/bin/sh','-c','example'],
            SUBMIT[:-1]+['--cloud-run-secret-refs=fixture-only-value','--']+COMMAND,
        ]
        for argv in invalid:
            with self.subTest(argv=argv), patch.object(submit.subprocess,'run') as queue:
                self.assertEqual(self.invoke(argv), 75)
                queue.assert_not_called()
        self.assertNotIn('fixture-only-value', self.err.getvalue())

    def test_invalid_manifest_entries_and_overlarge_documents_fail_closed(self):
        bad = [
            b'{"env":[],"env":[]}',
            b'{"env":[{"name":"WORKER_TOKEN","secret":"example-ref","version":"1","literal":"fixture-only-value"}]}',
            b'{"env":[{"name":"WORKER_TOKEN","secret":"value,OTHER=value","version":"1"}]}',
            b'{"env":[{"name":"WORKER_TOKEN","secret":"example-ref","version":"01"}]}',
            b'{"env":[{"name":"WORKER_TOKEN","secret":"example-ref","version":1}]}',
            b'{"env":[{"name":"WORKER_TOKEN","secret":"sk-synthetic-fake-value","version":"1"}]}',
            json.dumps({'env': [REFS['env'][0]]*2}).encode(),
            b' '* (cloud.MAX_BYTES+1),
        ]
        for raw in bad:
            with self.subTest(raw=raw), patch.object(submit.subprocess,'run') as queue:
                self.path.write_bytes(raw)
                self.assertEqual(self.invoke(SUBMIT+COMMAND), 75)
                queue.assert_not_called()
        self.assertNotIn('fixture-only-value', self.err.getvalue())

    def test_non_private_symlink_hardlink_fifo_and_directory_rejected(self):
        # These inputs must be rejected before submitting anything.
        blocked_queue = self.stack.enter_context(patch.object(submit.subprocess, 'run'))
        steps = []
        self.path.chmod(0o644)
        steps.append(self.invoke(SUBMIT+COMMAND))
        self.path.chmod(0o600)
        other = self.refs / 'other.json'
        os.link(self.path, other)
        steps.append(self.invoke(SUBMIT+COMMAND))
        self.path.unlink()
        self.path.symlink_to(other)
        steps.append(self.invoke(SUBMIT+COMMAND))
        self.path.unlink()
        os.mkfifo(self.path, 0o600)
        steps.append(self.invoke(SUBMIT+COMMAND))
        self.path.unlink()
        self.path.mkdir(mode=0o700)
        steps.append(self.invoke(SUBMIT+COMMAND))
        self.path.rmdir()
        self.path.write_bytes(self.raw)
        self.path.chmod(0o600)
        self.refs.chmod(0o755)
        steps.append(self.invoke(SUBMIT+COMMAND))
        self.assertEqual(steps,[75]*6)
        blocked_queue.assert_not_called()

    def test_plain_deploy_still_registers_without_reading_reference_manifest(self):
        plain = ['resource-submit','deploy','--label','example-release','--']+COMMAND
        with patch.object(cloud, 'read_bindings') as read:
            worker, _ = self.submit_to_fake_queue(plain)
        read.assert_not_called()
        self.assertNotIn('--cloud-run-ref-digest', worker)
        self.assertEqual(worker[-len(COMMAND):], COMMAND)


    def test_actual_child_streams_discarded_but_status_and_exit_code_preserved(self):
        # Capture the actual inherited stdout/stderr of a real supervisor;
        # no gcloud, native queue, cloud access, or live state involved.
        harness = """
import pathlib, sys
import resource_cloud_run as cloud
import resource_runtime as rt
state = pathlib.Path(sys.argv[1])
state.mkdir(mode=0o700)
rt.S = state
rt.START = state / 'start.lock'
private = sys.argv[2] == 'private'
code = int(sys.argv[3])
payload = (
    "import os,sys;"
    "assert all(os.environ.get(k) == v for k,v in " + repr(cloud.SDK_ENV) + ".items());"
    "assert sys.stdin.read() == '';" if private else ""
) + (
    "import sys;"
    "print('TEST_STDOUT_SENTINEL', flush=True);"
    "print('TEST_STDERR_SENTINEL', file=sys.stderr, flush=True);"
    "sys.exit(" + str(code) + ")"
)
with rt.lock(state / 'fixture.lock') as fd, rt.Gate() as gate:
    result = rt.supervise([sys.executable, '-B', '-c', payload], 'fixture', fd, gate,
                          admitted_leases=set(), quiet_child=private,
                          exec_env=cloud.SDK_ENV if private else None)
sys.exit(result)
"""
        for mode, code in [('private',0), ('private',19), ('ordinary',19)]:
            with self.subTest(mode=mode, code=code):
                result = subprocess.run(
                    [sys.executable, '-B','-c',harness,str(self.cwd / (mode+str(code))),mode,str(code)],
                    cwd=Path(__file__).resolve().parent, input='unexpected child input',
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertIn(('RESULT COMPLETED' if code==0 else 'RESULT FAILED') + f' child_exit={code}', result.stdout)
                if mode == 'private':
                    self.assertNotIn('TEST_STDOUT_SENTINEL', result.stdout)
                    self.assertNotIn('TEST_STDERR_SENTINEL', result.stderr)
                else:
                    self.assertIn('TEST_STDOUT_SENTINEL', result.stdout)
                    self.assertIn('TEST_STDERR_SENTINEL', result.stderr)
