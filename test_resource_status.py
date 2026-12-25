import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest


class RecoveryStatus(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.state = self.home / '.local' / 'state'
        self.state.mkdir(mode=0o700, parents=True)
        self.queue = self.home / 'queue-fixture.json'
        self.root = Path(__file__).resolve().parent

    def invoke(self, *, json_mode=True, queue={'tasks': {}}, task=None):
        if queue is None:
            self.queue.unlink(missing_ok=True)
        else:
            self.queue.write_text(json.dumps(queue))
        wrapper = """
import json, pathlib, runpy, sys
import resource_runtime as rt
queue = pathlib.Path(sys.argv[1])
rt.state = lambda: json.loads(queue.read_text())
sys.argv = sys.argv[2:]
runpy.run_path(sys.argv[0], run_name='__main__')
"""
        argv = [sys.executable, '-B', '-c', wrapper, str(self.queue),
                str(self.root / 'resource-status')]
        if json_mode:
            argv.append('--json')
        if task is not None:
            argv.extend(['--task',str(task)])
        return subprocess.run(argv, cwd=self.root, env={**os.environ, 'HOME': str(self.home)},
                              capture_output=True, text=True, timeout=10)

    def private(self, name, value):
        path = self.state / name
        path.write_text(json.dumps(value))
        path.chmod(0o600)
        return path

    def native(self, state):
        token = 'ab' * 16
        marker = f'resource-v2-{token}-lease.json'
        args = [str(self.home / '.local/bin/resource-submit'), 'v2-run', '--class', 'unit',
                '--token', token, '--disk-mib', '512', '--min-free-gib', '10',
                '--', '/usr/bin/true']
        task = {'created_at': 'fixture-creation', 'command': shlex.join(args),
                'group': 'unit', 'status': state, 'path': '/fixture-path-omitted'}
        return marker, {'tasks': {'88': task}}

    def test_payload_query_preserves_active_jobs_and_explicit_unknown(self):
        _,queue=self.native({'Done':{'result':'Success'}})
        obs=self.invoke(queue=queue,task="88")
        self.assertEqual(obs.returncode,0,obs.stderr)
        data=json.loads(obs.stdout)
        self.assertEqual(data["jobs"],[])
        self.assertEqual(data["payload_observation"]["payload_state"],"UNKNOWN")
        self.assertIsNone(data["payload_observation"]["payload_exit_code"])
        self.assertNotIn("payload_observation",json.loads(self.invoke(queue=queue).stdout))
        text=self.invoke(queue=queue,task="88",json_mode=False)
        self.assertIn("Payload #88: UNKNOWN",text.stdout)
        self.assertIn("not replay authority",text.stdout)

    def test_terminal_lease_is_visible_even_without_an_active_row(self):
        name, queue = self.native({'Done': {'result': 'Success'}})
        entry = self.private(name, {'task': '88', 'created_at': 'fixture-creation',
                                    'phase': 'unresolved', 'opaque': 'fixture-only-payload'})
        obs = self.invoke(queue=queue)
        self.assertEqual(obs.returncode, 0, obs.stderr)
        data = json.loads(obs.stdout)
        self.assertEqual(data['jobs'], [])
        self.assertEqual(data['recovery'], {
            'state': 'HOLD', 'state_observation': 'available', 'queue_observation': 'available',
            'lease_entries': 1, 'unmatched_lease_entries': 1, 'emergency_entries': 0})
        text = self.invoke(queue=queue, json_mode=False)
        self.assertIn('Recovery: HOLD', text.stdout)
        for private in (name, 'fixture-only-payload', 'fixture-path-omitted'):
            self.assertNotIn(private, obs.stdout + obs.stderr + text.stdout + text.stderr)
        self.assertTrue(entry.is_file())

    def test_emergency_entry_is_visible_even_without_native_task_or_readable_record(self):
        name = 'resource-v2-owned-fixture-emergency.json'
        emergency = self.state / name
        emergency.write_text('opaque fixture, deliberately not a parsed record')
        archived = self.private('resource-v2-lease-recovered-88-fixture.json', {})
        obs = self.invoke()
        self.assertEqual(obs.returncode, 0, obs.stderr)
        summary = json.loads(obs.stdout)['recovery']
        self.assertEqual((summary['state'], summary['emergency_entries'],
                          summary['lease_entries']), ('HOLD', 1, 0))
        self.assertNotIn(name, obs.stdout + obs.stderr)
        self.assertNotIn('opaque fixture', obs.stdout + obs.stderr)
        self.assertTrue(archived.is_file())

    def running_fixture(self):
        name, queue = self.native({'Running': {'start': '2026-12-18T00:00:00+00:00'}})
        return name, queue, {'task': '88', 'created_at': 'fixture-creation', 'phase': 'running',
                             'supervisor': 123, 'supervisor_birth': 'fixture supervisor birth',
                             'pgid': 456, 'leader_birth': 'fixture leader birth',
                             'health_protocol': 1, 'time': 1766016000}

    def test_correlated_running_lease_is_not_itself_an_unresolved_lease(self):
        name, queue, data = self.running_fixture()
        self.private(name, data)
        result = self.invoke(queue=queue)
        self.assertEqual(result.returncode, 0, result.stderr)
        info = json.loads(result.stdout)
        self.assertEqual(info['jobs'][0]['state'], 'EXECUTING')
        self.assertEqual(info['recovery']['state'], 'NO_FENCE_OBSERVED')
        self.assertEqual(info['recovery']['unmatched_lease_entries'], 0)
        self.private(name, {**data, 'phase': 'unresolved'})
        info = json.loads(self.invoke(queue=queue).stdout)
        self.assertEqual(info['jobs'][0]['state'], 'RECONCILE')
        self.assertEqual(info['recovery']['state'], 'HOLD')

    def test_running_row_with_missing_or_invalid_ownership_evidence_holds(self):
        name, queue, data = self.running_fixture()
        for key, bad in (('supervisor', True), ('supervisor_birth', ''),
                         ('pgid', '456'), ('pgid', data['supervisor']),
                         ('leader_birth', None), ('health_protocol', True), ('time', False)):
            with self.subTest(key=key, bad=bad):
                original = {k: v for k, v in data.items() if k != key} if bad is None else {**data, key: bad}
                self.private(name, original)
                result = self.invoke(queue=queue)
                self.assertEqual(result.returncode, 0, result.stderr)
                snapshot = json.loads(result.stdout)
                self.assertEqual(snapshot['jobs'][0]['state'], 'RECONCILE')
                self.assertEqual(snapshot['jobs'][0]['reason_code'], 'LEASE_UNVERIFIED')
                self.assertEqual(snapshot['recovery']['state'], 'HOLD')
                self.assertEqual(snapshot['recovery']['unmatched_lease_entries'], 1)

    def test_running_row_does_not_trust_unsafe_mode_or_echo_unknown_phase(self):
        name, queue, data = self.running_fixture()
        path = self.private(name, data)
        path.chmod(0o700)
        snapshot = json.loads(self.invoke(queue=queue).stdout)
        self.assertEqual(snapshot['jobs'][0]['state'], 'STARTING_OR_UNVERIFIED')
        self.assertEqual(snapshot['recovery']['state'], 'HOLD')
        self.assertEqual(snapshot['warnings'], [{'id': '88', 'code': 'OBSERVATION_UNAVAILABLE'}])
        self.private(name, {**data, 'phase': 'fixture-internal-value'})
        result = self.invoke(queue=queue)
        snapshot = json.loads(result.stdout)
        self.assertEqual(snapshot['jobs'][0]['reason_code'], 'LEASE_UNVERIFIED')
        self.assertEqual(snapshot['recovery']['state'], 'HOLD')
        self.assertNotIn('fixture-internal-value', result.stdout + result.stderr)

    def test_clean_state_reports_no_fence_observed_not_permission(self):
        obs = self.invoke()
        self.assertEqual(obs.returncode, 0, obs.stderr)
        data = json.loads(obs.stdout)
        self.assertEqual(data['schema_version'], 1)
        self.assertEqual(data['recovery']['state'], 'NO_FENCE_OBSERVED')
        self.assertEqual(data['recovery']['unmatched_lease_entries'], 0)
        self.assertIn('not admission clearance', self.invoke(json_mode=False).stdout)

    def test_directory_unavailable_is_explicit_in_both_formats(self):
        self.state.rmdir()
        self.state.write_text('fixture invalid state directory')
        obs = self.invoke()
        self.assertEqual(obs.returncode, 1)
        data = json.loads(obs.stdout)
        self.assertEqual(data['recovery']['state'], 'OBSERVATION_UNAVAILABLE')
        self.assertIsNone(data['recovery']['lease_entries'])
        self.assertIsNone(data['recovery']['emergency_entries'])
        self.assertEqual(data['warnings'], [{'code': 'RECOVERY_OBSERVATION_UNAVAILABLE'}])
        text = self.invoke(json_mode=False)
        self.assertEqual(text.returncode, 1)
        self.assertIn('Recovery: OBSERVATION_UNAVAILABLE', text.stdout)
        self.assertIn('lease_entries=?', text.stdout)

    def test_queue_unavailable_is_nonzero_with_partial_evidence_and_no_raw_diagnostics(self):
        result = self.invoke(queue=None)
        self.assertEqual(result.returncode, 1)
        snapshot = json.loads(result.stdout)
        self.assertEqual(snapshot['recovery']['state'], 'OBSERVATION_UNAVAILABLE')
        self.assertIsNone(snapshot['recovery']['unmatched_lease_entries'])
        self.assertEqual(snapshot['warnings'], [{'code': 'QUEUE_OBSERVATION_UNAVAILABLE'}])
        emergency = self.private('resource-owned-fixture-emergency.json', {'opaque': 'not-for-output'})
        result = self.invoke(queue=None)
        self.assertEqual(result.returncode, 1)
        snapshot = json.loads(result.stdout)
        self.assertEqual(snapshot['recovery']['state'], 'HOLD')
        self.assertEqual(snapshot['recovery']['emergency_entries'], 1)
        self.assertIsNone(snapshot['recovery']['unmatched_lease_entries'])
        self.assertNotIn('Traceback', result.stdout + result.stderr)
        self.assertNotIn('not-for-output', result.stdout + result.stderr)
        self.assertTrue(emergency.is_file())
