"""Offline contracts for the fixed localhost policy candidate; no live calls."""

from contextlib import ExitStack
import copy
import hashlib
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import security_load_policy_p1 as policy
from safety_guards import SafetyError
from security_load_plan import candidate, validate_candidate
from test_security_load_e2_first import options_fixture, RUN, ORIGIN


def options():
    value = options_fixture()
    value['tags']['design_sha256'] = policy.DESIGN_SHA
    value['scenarios']['event']['duration'] = '59.833s'
    value['scenarios']['recovery']['startTime'] = '2m0s'
    return value


def fixture(folder, *, origin_delta=0):
    plan = candidate('E3-F', 1)
    events, terminals, points = [], [], []
    for slot, timing in zip(plan['slots'], plan['timing']):
        phase, index = slot['phase'], slot['slot_id']
        start = ORIGIN + timing['offset_ms']
        end = start + 25
        rid = f'{index + 1:032x}'
        origin = ORIGIN + plan['phase_bounds_ms'][phase]['start_ms']
        if phase != 'before':
            origin += origin_delta
        limit = phase == 'event'
        status = 429 if limit else 200
        events.extend([
            {'event': 'attempt_start', 'run_id': RUN, 'slot_id': index, 'phase': phase,
             'route_id': slot['route_id'], 'start_ms': start, 'scenario_start_ms': origin},
            {'event': 'attempt_end', 'run_id': RUN, 'slot_id': index, 'end_ms': end,
             'outcome': 'http', 'status': status, 'request_id': rid, 'html': not limit,
             'marker_present': not limit, 'duration_ms': 25.0},
        ])
        terminals.append({'schema_version': 3, 'timestamp': datetime.fromtimestamp(
            end / 1000, tz=timezone.utc).isoformat(timespec='seconds'),
            'request_id': rid, 'method': 'GET', 'route_class': 'main', 'status': status,
            'action': 'limit' if limit else 'pass', 'reason': 'redis_rate_exceeded' if limit else 'none',
            'risk_score': 15, 'risk_state': 'final', 'decision_source': 'security_policy',
            'request_time_seconds': .025, 'upstream_time_seconds': '-' if limit else '.025',
            'ua_class': 'browser'})
        for metric in ('iterations', 'http_reqs'):
            points.append({'type': 'Point', 'metric': metric, 'data': {'value': 1,
                           'tags': {'arm': 'B', 'run_id': RUN, 'design_sha256': policy.DESIGN_SHA,
                                    'scenario': phase}}})
    for name, rows in [('request-outcomes.jsonl', events), ('security.v2.json.log', terminals),
                       ('k6-raw.jsonl', points), ('resources.jsonl', [])]:
        (folder / name).write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')
    for name, value in [('design.json', plan), ('native-inspect.json', options()),
                        ('timeline.json', {'launch_ms': ORIGIN - 100, 'exit_ms': ORIGIN + 250000,
                                           'exit_code': 0})]:
        (folder / name).write_text(json.dumps(value), encoding='utf-8')
    return {'start_ms': ORIGIN - 2000, 'end_ms': ORIGIN + 280000}


class PolicyTests(unittest.TestCase):
    def test_fixed_schedule_and_source(self):
        plan = candidate('E3-F', 1)
        self.assertEqual(validate_candidate(plan), policy.DESIGN_SHA)
        self.assertEqual(plan['planned_attempts'], 270)
        text = policy.SCRIPT.read_text(encoding='utf-8')
        self.assertEqual(policy.mon.source_digest(policy.SCRIPT), policy.SCRIPT_SHA)
        for phase in policy.e2.PHASES:
            part = re.search(rf'{phase}: Object.freeze\(\[(.*?)\]\)', text, re.S)[1]
            self.assertEqual(re.findall(r"'R0[123]'", part), [repr(s['route_id'])
                             for s in plan['slots'] if s['phase'] == phase])
        self.assertIn('recovery: 210', text)
        self.assertEqual(text.count('http.get('), 1)
        self.assertIn('https://127.0.0.1:18443', text)
        self.assertIn("['/','/userappointment/','/User_SearchAppointment/']", text)

    def test_native_options(self):
        value = options()
        before = copy.deepcopy(value)
        policy.check_options(value, RUN)
        self.assertEqual(value, before)

    def test_explicit_native_boolean_options(self):
        text = policy.SCRIPT.read_text(encoding='utf-8')
        for key in ('noConnectionReuse', 'noVUConnectionReuse', 'noCookiesReset'):
            with self.subTest(key=key, source=True):
                self.assertEqual(len(re.findall(rf'^    {key}: false,$', text, re.M)), 1)
            for value in (None, True, 0, 'false'):
                row = options()
                row[key] = value
                with self.subTest(key=key, value=value), self.assertRaisesRegex(
                    SafetyError, 'e2_native_option:' + key
                ):
                    policy.check_options(row, RUN)
            row = options()
            del row[key]
            with self.subTest(key=key, missing=True), self.assertRaisesRegex(
                SafetyError, 'e2_native_option:' + key
            ):
                policy.check_options(row, RUN)

    def test_native_budget_rejected(self):
        for key, value in [('rate', 4), ('maxVUs', 3), ('duration', '60s'), ('startTime', '61s')]:
            row = options()
            row['scenarios']['event'][key] = value
            with self.subTest(key=key), self.assertRaises(SafetyError):
                policy.check_options(row, RUN)

    def test_native_target_override_rejected(self):
        row = options()
        row['hosts'] = {'127.0.0.1': '192.0.2.1'}
        with self.assertRaises(SafetyError):
            policy.check_options(row, RUN)

    def test_nominal_replay_retains_unverified_clock(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            bounds = fixture(folder, origin_delta=1)
            with patch.object(policy.mon, 'resource_review', return_value={'resource_samples_valid': True}):
                review = policy.closed_review(folder, RUN, bounds, {})
            self.assertTrue(policy.accounting_complete(review))
            self.assertEqual(review['origin_delta_ms'], {'before': 0, 'event': 1, 'recovery': 1})
            self.assertFalse(review['exact_origin_mapping'])
            self.assertFalse(review['temporal_recovery_verified'])
            self.assertFalse(review['topology_verified'])
            event = next(r for r in review['replay']['accounting']['groups'] if r['phase'] == 'event')
            self.assertEqual(event['limit'], 180)
            review['resources']['resource_samples_valid'] = False
            self.assertFalse(policy.accounting_complete(review))

    def test_native_count_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            bounds = fixture(folder)
            path = folder / 'k6-raw.jsonl'
            path.write_text(''.join(path.read_text().splitlines(keepends=True)[1:]), encoding='utf-8')
            with patch.object(policy.mon, 'resource_review', return_value={'resource_samples_valid': True}):
                review = policy.closed_review(folder, RUN, bounds, {})
            self.assertFalse(policy.accounting_complete(review))

    def test_wrong_route_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            bounds = fixture(folder)
            path = folder / 'request-outcomes.jsonl'
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            rows[0]['route_id'] = 'R99'
            path.write_text(''.join(json.dumps(r) + '\n' for r in rows), encoding='utf-8')
            with self.assertRaisesRegex(SafetyError, 'policy_slot_identity'):
                policy.closed_review(folder, RUN, bounds, {})


    def test_post_stop_deferral_restores_without_arm(self):
        self.simulate_run(defer=True)

    def test_single_arm_closes_and_restores(self):
        self.simulate_run(defer=False)

    def test_after_arm_deferral_restores_and_skips_review(self):
        self.simulate_run(defer=False, after_arm_defer=True)

    def simulate_run(self, defer, after_arm_defer=False):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / RUN
            folder.mkdir()
            marker = MagicMock(run_id=RUN)
            marker.create_run_directory.return_value = folder
            dev = MagicMock(ids={'app': 'dev'})
            runner = MagicMock(previous_epochs=[], closed_volumes={}, prom_history={})
            runner.arm.return_value = {'run_id': RUN}
            owner = {'container_ids': {}}
            calls = []
            dev.stop.side_effect = lambda: calls.append('stop')
            dev.restore.side_effect = lambda: calls.append('restore')
            runner.arm.side_effect = lambda arm: (calls.append(arm) or {'run_id': RUN})
            mon = policy.mon
            with ExitStack() as stack:
                patches = [
                    patch.object(policy.os, 'name', 'nt'),
                    patch.object(mon, 'validate_evidence_root', return_value=root),
                    patch.object(policy, 'own_sources', return_value='sha'),
                    patch.object(mon, 'idle'), patch.object(mon, 'disk_check'), patch.object(mon, 'Docker'),
                    patch.object(policy, 'current_handoff', return_value={'batch': RUN}),
                    patch.object(mon, 'predecessor_evidence', return_value={
                        'development_ids': dev.ids, 'historical_sources': {}}),
                    patch.object(policy, 'native_inspect'), patch.object(mon, 'source_probe'),
                    patch.object(mon, 'RunMarker', return_value=marker),
                    patch.object(mon, 'DevelopmentSession', return_value=dev),
                    patch.object(policy, 'PolicyCandidate', return_value=runner),
                    patch.object(mon, 'windows_preflight_sample', return_value={
                        'available_mib': 1000 if defer else 2048}),
                    patch.object(mon, 'read_json', side_effect=lambda path: (
                        {'passed': not after_arm_defer, 'reason': 'monitor_windows_floor'}
                        if path.name == 'idle-admission.json' else owner)),
                    patch.object(mon, 'write_json'), patch.object(mon, 'verify_sources'),
                    patch.object(mon, 'verify_closed_owner', return_value=True),
                    patch.object(mon, 'verify_prom_history'), patch.object(policy, 'closed_review'),
                    patch.object(policy, 'accounting_complete', return_value=True),
                    patch.object(mon, 'seal_and_copy', side_effect=lambda f, r, m, result: result),
                ]
                for item in patches:
                    stack.enter_context(item)
                result = policy.run()
                if after_arm_defer:
                    policy.closed_review.assert_not_called()
            self.assertEqual(calls, ['stop', 'restore'] if defer else ['stop', 'B', 'restore'])
            self.assertEqual(result['result'], 'DEFERRED' if defer or after_arm_defer
                             else 'ACCOUNTING_CANDIDATE_COMPLETE')
            if after_arm_defer:
                self.assertFalse(result['measurement_started'])
                self.assertEqual(result['reason'], 'monitor_windows_floor')
            if defer:
                runner.arm.assert_not_called()
            else:
                runner.arm.assert_called_once_with('B')

class RecoveryAndDeferralTests(unittest.TestCase):
    def test_windows_floor_records_actual_and_skips_vm(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            docker = MagicMock()
            with patch.object(policy.mon, 'windows_preflight_sample', return_value={'available_mib': 1535}):
                report = policy.memory_admission(docker, 'redis', folder)
            self.assertEqual(report['reason'], 'monitor_windows_floor')
            self.assertEqual(report['windows_available_mib'], 1535)
            self.assertIsNone(report['vm_available_bytes'])
            self.assertFalse(report['passed'])
            self.assertEqual(json.loads((folder / 'memory-admission.json').read_text()), report)
            docker.call.assert_not_called()

    def test_vm_floor_and_boundary(self):
        for mib in (767, 768):
            with self.subTest(mib=mib), tempfile.TemporaryDirectory() as temp:
                folder = Path(temp)
                docker = MagicMock()
                docker.call.return_value = f'MemTotal: 4011112 kB\nMemAvailable: {mib * 1024} kB\n'
                with patch.object(policy.mon, 'windows_preflight_sample', return_value={'available_mib': 1536}):
                    report = policy.memory_admission(docker, 'redis', folder)
                self.assertEqual(report['passed'], mib == 768)
                self.assertEqual(report['vm_available_bytes'], mib * 1024**2)
                self.assertEqual(report['reason'], None if mib == 768 else 'monitor_vm_floor')

    def test_bad_vm_scope_is_not_deferral(self):
        with tempfile.TemporaryDirectory() as temp:
            docker = MagicMock()
            docker.call.return_value = 'MemTotal: 1 kB\nMemAvailable: 1 kB\n'
            with patch.object(policy.mon, 'windows_preflight_sample', return_value={'available_mib': 2048}):
                with self.assertRaisesRegex(SafetyError, 'vm_memory_scope_mismatch'):
                    policy.memory_admission(docker, 'redis', Path(temp))
            self.assertFalse((Path(temp) / 'memory-admission.json').exists())

    def test_before_stop_memory_defers_without_collector_or_generator(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            runner = policy.PolicyCandidate.__new__(policy.PolicyCandidate)
            runner.active = {'redis': 'redis'}
            runner.evidence = {'fixture': {}, 'tls': {}, 'trust': {}}
            runner.treatment, runner.prom_volume, runner.docker = 'OFF', None, MagicMock()
            mon = policy.mon
            with patch.object(mon, 'generator_idle'), patch.object(policy, 'native_inspect', return_value={}), \
                    patch.object(mon, 'verify_lab', return_value={}), \
                    patch.object(mon, 'trust_receipt', return_value={}), \
                    patch.object(mon, 'windows_preflight_sample', return_value={'available_mib': 1000}), \
                    patch.object(mon.runtime, 'MonitoringCollector') as collector, \
                    patch.object(policy.subprocess, 'Popen') as launch:
                policy.PolicyCandidate.before_stop(runner, None, RUN, folder, {},
                                                   {'redis': {'Id': 'redis'}}, {'fixture': {}})
            gate = mon.read_json(folder / 'idle-admission.json')
            self.assertFalse(gate['passed'])
            self.assertFalse(gate['measurement_started'])
            self.assertEqual(gate['reason'], 'monitor_windows_floor')
            collector.assert_not_called()
            launch.assert_not_called()
            self.assertFalse((folder / 'resources.jsonl').exists())

    def test_deferral_rejects_unrelated_errors(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(SafetyError, 'policy_deferral_reason'):
                policy.defer_before_measurement(Path(temp), 'policy_source_changed')

    def test_deferred_close_no_log_dependency_and_rejects_measurement(self):
        for measured in (False, True):
            with self.subTest(measured=measured), tempfile.TemporaryDirectory() as temp:
                folder = Path(temp)
                runner = policy.PolicyCandidate.__new__(policy.PolicyCandidate)
                runner.active = {n: n for n in policy.mon.contract.CORE}
                runner.images = {n: 'image' for n in runner.active}
                runner.docker, runner.guard = MagicMock(), MagicMock(return_value=[])
                runner.prom_history = {}
                runner.prom_owner = {'container_id': 'prom', 'started_at': 'time'}
                stopped = {n: {'Id': n, 'State': {'Status': 'exited', 'ExitCode': 0,
                           'OOMKilled': False, 'StartedAt': 'time'}, 'RestartCount': 0}
                           for n in runner.active}
                policy.defer_before_measurement(folder, 'monitor_windows_floor')
                if measured:
                    (folder / 'k6-stdout.log').touch()
                    with self.assertRaisesRegex(SafetyError, 'policy_deferral_measurement_present'):
                        runner.after_stop(None, RUN, folder, stopped)
                    continue
                with patch.object(policy.mon, 'verify_retained_prometheus'), \
                        patch.object(policy.mon, 'verify_prom_history'):
                    runner.after_stop(None, RUN, folder, stopped)
                self.assertEqual(runner.active, {})
                self.assertFalse(policy.mon.read_json(folder / 'deferred-closure.json')['terminal_exported'])
                self.assertEqual(policy.mon.read_json(folder / 'final-ownership.json')['run_id'], RUN)
                runner.docker.call.assert_not_called()

    def test_recovery_receipt_rejects_changed_source(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'asg_e3_memory_development_recovery_20261207.py').write_text('changed')
            with self.assertRaisesRegex(SafetyError, 'policy_recovery_source_changed'):
                policy.recovery_receipt(root, {})

    def test_recovery_receipt_pins_both_archives_and_epochs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'asg_e3_memory_development_recovery_20261207.py'
            source.write_text('# test fixture\n', encoding='utf-8')
            epochs = [f'{n:040x}' for n in range(45)]
            epoch = f'{45:040x}'
            prev = {'epochs': epochs, 'owner': {'run_id': policy.OWNER}}
            inventory = {'fixture': 'a' * 64}
            digest = hashlib.sha256(policy.mon.manifest_bytes(inventory)).hexdigest()
            owner = {'run_id': RUN}
            rec = SimpleNamespace(RUN=RUN, EPOCH=epoch, partial=MagicMock(return_value=inventory),
                                  receipts=MagicMock(return_value=({}, {}, owner, {})))
            spec = SimpleNamespace(loader=MagicMock())
            receipt = {'kind': 'e3_memory_development_recovery', 'batch_id': policy.RECOVERY_BATCH,
                       'run_id': RUN, 'reason': 'monitor_windows_floor', 'measurement_started': False,
                       'historical_predecessor': policy.P3[0], 'predecessor_retained': False,
                       'final_ownership': owner, 'redis_epoch': epoch, 'previous_epochs': epochs + [epoch],
                       'previous_epoch_count': 46, 'workload_authorized': False, 'e3_main_evaluated': False,
                       'result': 'PASS', 'development_restoration': 'PASS', 'backup_verified': True,
                       'runtime_owner_verified': True, 'failed_inventory_sha256': digest}
            with patch.object(policy, 'RECOVERY_SOURCE', hashlib.sha256(source.read_bytes()).hexdigest()), \
                    patch.object(policy, 'FAILED_INVENTORY', digest), \
                    patch.object(policy.importlib.util, 'spec_from_file_location', return_value=spec), \
                    patch.object(policy.importlib.util, 'module_from_spec', return_value=rec), \
                    patch.object(policy.mon, 'verify_archive') as archive, \
                    patch.object(policy.mon, 'read_json', return_value=receipt):
                result = policy.recovery_receipt(root, prev)
                self.assertEqual(result['epochs'], epochs + [epoch])
                self.assertEqual(result['owner'], owner)
                self.assertEqual(archive.call_count, 2)
                self.assertTrue(all(c.args[1] == policy.RECOVERY_SEAL for c in archive.call_args_list))
                receipt['measurement_started'] = True
                with self.assertRaisesRegex(SafetyError, 'policy_recovery_receipt_changed'):
                    policy.recovery_receipt(root, prev)


if __name__ == '__main__':
    unittest.main()
