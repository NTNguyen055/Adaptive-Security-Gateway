"""Offline regressions for MON-ERR-02 admission and pinned recovery continuity."""

from contextlib import ExitStack
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import monitoring_pair_runner as m
from safety_guards import SafetyError
from test_monitoring_pair_runner import RUN


def idle_rows(duration=3.0):
    return [{'phase': 'idle', 'monotonic': 100 + i * 5, 'duration_s': duration,
             'policy_sample': {}, 'acquisition_contract': 'MON-ACQUISITION-v2',
             'component_duration_s': {'runtime': duration / 2}, 'warnings': []}
            for i in range(6)]


class IdleTests(unittest.TestCase):
    def test_nominal(self):
        gate = m.idle_timing(idle_rows())
        self.assertTrue(gate['passed'])
        self.assertEqual(gate['component_max_s'], {'runtime': 1.5})

    def test_observed_slow_sample(self):
        gate = m.idle_timing(idle_rows(11.297)[:1])
        self.assertFalse(gate['passed'])
        self.assertEqual(gate['max_duration_s'], 11.297)

    def test_slow_with_enough_samples(self):
        self.assertFalse(m.idle_timing(idle_rows(5.01))['passed'])

    def test_gap(self):
        rows = idle_rows()
        rows[3]['monotonic'] += 2
        self.assertFalse(m.idle_timing(rows)['passed'])

    def test_missing_or_rejected(self):
        for key in ('missing', 'policy_rejected'):
            rows = idle_rows()
            rows[2][key] = True
            self.assertFalse(m.idle_timing(rows)['passed'])

    def test_old_contract(self):
        rows = idle_rows()
        del rows[1]['acquisition_contract']
        self.assertFalse(m.idle_timing(rows)['passed'])

    def test_invalid_duration(self):
        rows = idle_rows()
        rows[0]['duration_s'] = None
        self.assertFalse(m.idle_timing(rows)['passed'])

    def execute(self, rows, error=None):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            runner = m.MonitoringPair.__new__(m.MonitoringPair)
            runner.evidence = {'runner_sha256': 'sha', 'historical_sources': {}, 'trust': 'trust'}
            runner.guard = MagicMock()
            collector = MagicMock()

            def watchdog_factory(_, handle):
                def phase(name, seconds):
                    self.assertEqual((name, seconds), ('idle', 30))
                    for row in rows:
                        handle.write(json.dumps(row) + '\n')
                    handle.flush()
                    if error:
                        raise SafetyError(error)
                return SimpleNamespace(run_phase=phase)

            patches = [patch.object(m, 'generator_idle'),
                       patch.object(m, 'verify_design_sources', return_value='sha'),
                       patch.object(m, 'verify_sources'), patch.object(m, 'verify_lab', return_value='tls'),
                       patch.object(m, 'trust_receipt', return_value='trust'),
                       patch.object(m, 'Watchdog', side_effect=watchdog_factory),
                       patch.object(m.subprocess, 'Popen')]
            with ExitStack() as stack:
                mocks = [stack.enter_context(p) for p in patches]
                if error and error not in m.TIMING_REASONS:
                    with self.assertRaisesRegex(SafetyError, error):
                        runner.measurement(RUN, folder, collector, 'tls')
                    self.assertFalse((folder / 'idle-admission.json').exists())
                else:
                    self.assertIsNone(runner.measurement(RUN, folder, collector, 'tls'))
                    gate = m.read_json(folder / 'idle-admission.json')
                    self.assertFalse(gate['passed'])
                    self.assertFalse(gate['measurement_started'])
                mocks[-1].assert_not_called()
                collector.collect.assert_not_called()

    def test_stale_closes_without_generator(self):
        self.execute(idle_rows(11.297)[:1], 'stale_sample')

    def test_slow_gate_closes_without_generator(self):
        self.execute(idle_rows(5.01))

    def test_security_failure_not_converted_to_deferral(self):
        self.execute(idle_rows()[:1], 'monitor_epoch_changed')

    def test_success_gate_launches_only_once(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            runner = m.MonitoringPair.__new__(m.MonitoringPair)
            runner.evidence = {'runner_sha256': 'sha', 'historical_sources': {}, 'trust': 'trust'}
            runner.active = {'gateway': 'owned-gateway'}
            runner.guard, runner.marker, runner.metrics = MagicMock(), MagicMock(), MagicMock()
            collector = MagicMock()
            collector.collect.return_value = (SimpleNamespace(windows_available=2048 * m.MIB,
                vm_available=1024 * m.MIB), {'duration_s': 3.0})
            process = MagicMock(returncode=0)
            process.poll.return_value = 0
            phases = []

            def factory(_, handle):
                def phase(name, seconds, process=None):
                    phases.append(name)
                    if name == 'idle':
                        for row in idle_rows():
                            handle.write(json.dumps(row) + '\n')
                        handle.flush()
                return SimpleNamespace(run_phase=phase, accept_sample=MagicMock(), policy=MagicMock())

            patches = [patch.object(m, 'generator_idle'),
                       patch.object(m, 'verify_design_sources', return_value='sha'),
                       patch.object(m, 'verify_sources'), patch.object(m, 'verify_lab', return_value='tls'),
                       patch.object(m, 'trust_receipt', return_value='trust'),
                       patch.object(m, 'Watchdog', side_effect=factory),
                       patch.object(m, 'k6_command', return_value=(['k6', 'fixed-script'], {})),
                       patch.object(m, 'arguments', return_value=[]),
                       patch.object(m.subprocess, 'Popen', return_value=process)]
            with ExitStack() as stack:
                mocks = [stack.enter_context(p) for p in patches]
                self.assertEqual(runner.measurement(RUN, folder, collector, 'tls'), 0)
                mocks[-1].assert_called_once()
            self.assertEqual(phases, ['idle', 'warmup_measurement_drain', 'settle'])
            self.assertTrue(m.read_json(folder / 'idle-admission.json')['passed'])
            self.assertTrue((folder / 'timeline.json').is_file())


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        epochs = [f'{i:040x}' for i in range(1, 39)]
        context = dict.fromkeys(('historical_sources', 'gateway_candidate', 'app_candidate', 'tls',
                                 'trust', 'private_env_sha256', 'development_ids'), 'synthetic')
        old = {'run_id': m.runtime.P3_RUN, 'images': {'app': 'image'}}
        self.chain = {'epochs': epochs, 'owner': old, 'preflight': context, 'runtime': {'fixture': 'fixture'}}
        self.failed = {**context, 'previous_epochs': epochs, 'predecessor': old,
                       'runner_sha256': m.FAILED_RUNNER, 'design_sha256': m.DESIGN_SHA,
                       'workload_authorized': False, 'fixture': 'fixture'}
        self.report = {'kind': 'mon_p1_stale_idle_recovery', 'batch_id': m.RECOVERY_BATCH,
                       'run_id': m.RECOVERY_RUN, 'reason': 'stale_sample', 'measurement_started': False,
                       'historical_predecessor': m.runtime.P3, 'predecessor_retained': False,
                       'result': 'PASS', 'development_restoration': 'PASS', 'backup_restore': 'PASS',
                       'runtime_owner_verified': True, 'failed_inventory_sha256': m.FAILED_INVENTORY,
                       'redis_epoch': m.RECOVERY_EPOCH, 'previous_epoch_count': 39,
                       'previous_epochs': epochs + [m.RECOVERY_EPOCH], 'workload_authorized': False,
                       'monitoring_overhead_evaluated': False,
                       'final_ownership': {'run_id': m.RECOVERY_RUN, 'images': old['images'],
                                           'owners': {'redis': m.RECOVERY_RUN, 'gateway': m.RECOVERY_RUN},
                                           'prometheus': None, 'stopped_prometheus_id': m.PROM_ID}}
        self.receipt = {'run_id': m.RECOVERY_RUN, 'arm': 'B', 'workload_authorized': False,
                        'fixture': 'fixture', 'volumes': {},
                        'redis_before_app': {'run_id': m.RECOVERY_EPOCH},
                        'redis_after_app': {'run_id': m.RECOVERY_EPOCH}}

    def review(self):
        with patch.object(m, 'validate_created_volumes'):
            return m.recovery_identity(self.report, self.failed, self.chain, self.receipt)

    def test_recovered_owner(self):
        self.assertEqual(self.review()['run_id'], m.RECOVERY_RUN)

    def test_started_measurement_rejected(self):
        self.report['measurement_started'] = True
        with self.assertRaisesRegex(SafetyError, 'monitor_recovery_disposition'):
            self.review()

    def test_epoch_reuse(self):
        self.chain['epochs'][-1] = m.RECOVERY_EPOCH
        with self.assertRaisesRegex(SafetyError, 'monitor_recovery_epochs'):
            self.review()

    def test_changed_runner(self):
        self.failed['runner_sha256'] = 'incorrect'
        with self.assertRaisesRegex(SafetyError, 'monitor_recovery_chain'):
            self.review()

    def test_changed_fixture(self):
        self.receipt['fixture'] = 'changed'
        with self.assertRaisesRegex(SafetyError, 'monitor_recovery_chain'):
            self.review()

    def test_redis_epoch_mismatch(self):
        self.receipt['redis_after_app']['run_id'] = 'incorrect'
        with self.assertRaisesRegex(SafetyError, 'monitor_recovery_owner'):
            self.review()

    def test_old_owner_rejected(self):
        self.report['final_ownership']['run_id'] = m.runtime.P3_RUN
        with self.assertRaisesRegex(SafetyError, 'monitor_recovery_owner'):
            self.review()

    def test_archive_pin_rejected_before_adoption(self):
        with patch.object(m.runtime, 'p3_archives', return_value=self.chain), \
                patch.object(m, 'verify_archive', side_effect=SafetyError('handoff_seal_identity')), \
                patch.object(m, 'verify_closed_owner') as live:
            with self.assertRaisesRegex(SafetyError, 'handoff_seal_identity'):
                m.recovered_handoff(MagicMock(), Path('.'))
            live.assert_not_called()


if __name__ == '__main__':
    unittest.main()
