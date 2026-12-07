"""Synthetic orchestration and review regression; no Docker or native execution."""

from contextlib import ExitStack
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
import json
from unittest.mock import MagicMock, patch

import monitoring_pair_runner as m
from safety_guards import SafetyError
from test_monitoring_contract import fixture, pair_runs, target


RUN = '20261206T120000Z-0123456789abcdef'


def samples(treatment):
    ids = {n: str(i) * 64 for i, n in enumerate(sorted(m.contract.expected_names(treatment)), 1)}
    rows = []
    for t in range(90, 251, 5):
        obs = {'scrape_s': (t // 15) * 15, 'acquired_s': t + 1, 'duration_s': .02}
        rows.append({'policy_sample': {'windows_available': 2048 * m.MIB, 'vm_available': 2400 * m.MIB},
                     'treatment': treatment, 'vm_total_bytes': 4107378688, 'vm_cpus': 2,
                     'phase': 'warmup_measurement_drain' if t < 220 else 'settle',
                     'utc_epoch_s': t + 2, 'duration_s': 2, 'warnings': [],
                     'docker_stats': [{'ID': cid, 'CPUPerc': '1.5%', 'MemUsage': '10MiB / 4GiB'}
                                      for cid in ids.values()],
                     'scrape_observation': obs if treatment == 'ON' else None,
                     'prometheus_storage_bytes': 1024 if treatment == 'ON' else None})
    return rows, ids


def ready_runs():
    off, on = pair_runs()
    for row in (off, on):
        row['terminal'] = {'status_counts_consistent': True}
    return off, on


class ReviewTests(unittest.TestCase):
    def test_off_resources(self):
        rows, ids = samples('OFF')
        result = m.resource_review(rows, ids, 'OFF', 100, 220, 219.5)
        self.assertTrue(result['resource_samples_valid'])
        self.assertEqual(result['measurement_samples'], 24)
        self.assertIsNone(result['scrape_coverage_minimum_met'])
        self.assertEqual(result['services']['app']['ram_mean_mib'], 10)

    def test_on_resources_early_exit(self):
        rows, ids = samples('ON')
        result = m.resource_review(rows, ids, 'ON', 100, 220, 219.5)
        self.assertTrue(result['resource_samples_valid'])
        self.assertTrue(result['scrape_coverage_minimum_met'])
        self.assertEqual(result['tsdb_max_bytes'], 1024)

    def test_missing_sample(self):
        rows, ids = samples('OFF')
        rows.append({'missing': 'TimeoutExpired'})
        self.assertFalse(m.resource_review(rows, ids, 'OFF', 100, 220, 219.5)['resource_samples_valid'])

    def test_gap(self):
        rows, ids = samples('OFF')
        rows = [r for r in rows if not 122 <= r['utc_epoch_s'] <= 137]
        self.assertFalse(m.resource_review(rows, ids, 'OFF', 100, 220, 219.5)['resource_samples_valid'])

    def test_wrong_stats_identity(self):
        rows, ids = samples('ON')
        rows[3]['docker_stats'][0]['ID'] = 'f' * 64
        with self.assertRaisesRegex(SafetyError, 'monitor_stats_ids'):
            m.resource_review(rows, ids, 'ON', 100, 220, 220)

    def test_scrape_missing_post_drain(self):
        rows, ids = samples('ON')
        rows = [r for r in rows if r['utc_epoch_s'] < 225]
        result = m.resource_review(rows, ids, 'ON', 100, 220, 220)
        self.assertFalse(result['scrape_coverage_minimum_met'])

    def test_off_scrape_not_allowed(self):
        rows, ids = samples('OFF')
        rows[0]['scrape_observation'] = {'scrape_s': 90, 'acquired_s': 91, 'duration_s': 0.01}
        with self.assertRaisesRegex(SafetyError, 'monitor_scrape_treatment'):
            m.resource_review(rows, ids, 'OFF', 100, 220, 220)

    def test_pair_gate_adverse(self):
        off, on = ready_runs()
        on['measurement_successful'] = 119
        self.assertTrue(m.pair_ready(on))
        self.assertIsNone(m.contract.pair_summary(m.PAIR, off, on)['latency_on_minus_off_ms']['mean'])

    def test_pair_gate_missing(self):
        off, on = ready_runs()
        for key, value in (('resource_samples_valid', False), ('accounting_complete', False),
                           ('full_offered_load', False), ('scrape_coverage_minimum_met', True)):
            row = deepcopy(off)
            row[key] = value
            self.assertFalse(m.pair_ready(row))
        on['terminal']['status_counts_consistent'] = False
        self.assertFalse(m.pair_ready(on))

    def test_terminal_aggregate(self):
        row = dict.fromkeys(m.ACCESS_FIELDS)
        row.update(schema_version=3, request_id='1'*32, route_class='main', status=200,
                   action='pass', reason='none')
        report = {'phases': {'warmup': {'status_counts': {'200': 1}},
                             'measurement': {'status_counts': {}}}}
        result = m.terminal_review([row], report)
        self.assertTrue(result['status_counts_consistent'])
        self.assertFalse(result['request_level_join_verified'])
        with self.assertRaisesRegex(SafetyError, 'monitor_terminal_duplicate'):
            m.terminal_review([row, row], report)

    def test_clock_boundary(self):
        starts = {('warmup', 0): {'scenario_start_ms': 100000, 'start_ms': 100000},
                  ('measurement', 0): {'scenario_start_ms': 160001, 'start_ms': 160002}}
        ends = {k: {'start_ms': v['start_ms'], 'end_ms': v['start_ms'] + 20} for k, v in starts.items()}
        timeline = {'generator_start_utc_s': 99, 'generator_end_utc_s': 280,
                    'settle_end_utc_s': 305}
        with patch.object(m, 'collect_attempts', return_value=(starts, ends)):
            self.assertEqual(m.measurement_bounds(Path('.'), RUN, timeline), (100, 160.001, 280.001))
            starts[('measurement', 0)]['start_ms'] = 160000
            with self.assertRaisesRegex(SafetyError, 'monitor_cross_phase'):
                m.measurement_bounds(Path('.'), RUN, timeline)


class LifecycleTests(unittest.TestCase):
    def check_app_command_branch(self, valid):
        from safety_guards import APP_V3_COMMAND

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = m.MonitoringPair.__new__(m.MonitoringPair)
            runner.directory = root
            runner.treatment = 'OFF'
            runner.app_variant = m.APP_V3
            runner.gateway_variant = m.GATEWAY_V2
            runner.original_metadata = {}
            runner.images = {}
            runner.docker = MagicMock()
            runner.marker = MagicMock()
            runner.guard = MagicMock(return_value=[])
            runner.run_override = MagicMock(return_value={})
            db = {'Id': m.REFERENCE_DB}
            resolved = {'name': m.PROJECT, 'services': {
                'app': {'image': m.app_identity(m.APP_V3)[0],
                        'command': list(APP_V3_COMMAND) if valid else ['unexpected']},
                'gateway': {'image': m.gateway_identity(m.GATEWAY_V2)[0]},
                'db': {},
            }, 'volumes': {'mysql_data': {'name': m.REFERENCE_VOLUME}}}
            runner.docker.call.return_value = json.dumps(resolved)
            patches = [
                patch.object(m, 'generator_idle'),
                patch.object(m, 'new_id', return_value=RUN),
                patch.object(m, 'benchmark_rows', return_value={'db': db}),
                patch.object(m, 'check_attachments'),
                patch.object(m, 'port_open', return_value=False),
                patch.object(m, 'validate_new_volume_names'),
                patch.object(m, 'volume_inventory', return_value=set()),
                patch.object(m, 'compose_args', return_value=[]),
                patch.object(m, 'compose_override', return_value={'volumes': {}}),
                patch.object(m, 'validate_service', side_effect=SafetyError('test_stop_before_db_start')),
            ]
            with ExitStack() as stack:
                mocks = [stack.enter_context(item) for item in patches]
                expected = 'test_stop_before_db_start' if valid else 'resolved_app_command_mismatch'
                with self.assertRaisesRegex(SafetyError, expected):
                    runner.arm('B')
                self.assertEqual(mocks[-1].call_count, int(valid))
            runner.docker.call.assert_called_once_with('config', '--format', 'json')
            runner.marker.verify.assert_not_called()

    def test_arm_static_v3_command_accepted_before_db_start(self):
        self.check_app_command_branch(True)

    def test_arm_static_v3_command_mismatch_before_db_start(self):
        self.check_app_command_branch(False)

    def test_reject_order(self):
        runner = object.__new__(m.MonitoringPair)
        runner.completed = []
        runner.active = {}
        with self.assertRaisesRegex(SafetyError, 'monitor_treatment_order'):
            runner.run_treatment('ON')

    def test_start_prometheus_fresh_volume(self):
        f = fixture(True)
        row = f['rows'][-1]
        original = deepcopy(row)
        original['Id'] = m.PROM_ID
        original['State'].update(Running=False, Status='exited')
        old_name = m.PROJECT + '_prometheus_data'
        old_meta = deepcopy(f['prom_volume'])
        old_meta['Name'] = old_name
        old_meta['Mountpoint'] = '/var/lib/docker/volumes/' + old_name + '/_data'
        original['Mounts'][-1].update(Name=old_name, Source=old_meta['Mountpoint'])
        created = deepcopy(row)
        created['State'].update(Running=False, Status='created')
        created['NetworkSettings']['Ports'] = {}
        core_rows = f['rows'][:-1]
        core = {r['Config']['Labels']['com.docker.compose.service']: r for r in core_rows}
        config = {n: f['config'][n] for n in core}
        runner = object.__new__(m.MonitoringPair)
        runner.original_metadata = {old_name: old_meta}
        runner.guard = MagicMock(side_effect=[core_rows + [original], core_rows + [created],
                                               core_rows + [row]])
        runner.docker = MagicMock()
        runner.marker = MagicMock()
        runner.run_override = MagicMock(return_value={'volumes': {}})
        runner.record_owned_start = MagicMock()
        runner.check_memory = MagicMock()
        resolved = {'name': m.PROJECT, 'volumes': {'prometheus_data': {'name': f['prom_volume']['Name']}},
                    'services': {**config, 'prometheus': {'image': m.contract.PROM_REF,
                                                         'command': m.contract.COMMAND}}}
        runner.docker.call.side_effect = [m.json.dumps(resolved), '', '']
        runner.docker.inspect.return_value = [row]
        epoch = m.contract.epoch_seconds(row['State']['StartedAt'])
        with patch.object(m, 'ROOT', Path('D:/Projects/Adaptive-Security-Gateway')), \
                patch.object(m, 'port_open', return_value=False), patch.object(m, 'write_json'), \
                patch.object(m, 'volume_inventory', return_value={old_name}), \
                patch.object(m, 'inspect_volume', return_value=f['prom_volume']), \
                patch.object(m, 'compose_args', return_value=['compose', '-p', m.PROJECT]), \
                patch.object(m.runtime, 'target_payload', return_value=(target(epoch+1), epoch+2)):
            result = runner.start_prometheus(m.E1Plan('B', 'L2', purpose='main'), f['run_id'],
                                             Path('.'), config, core)
        self.assertEqual(set(result), m.contract.expected_names('ON'))
        self.assertEqual(runner.prom_volume, f['prom_volume'])
        runner.record_owned_start.assert_called_once_with('prometheus', created)
        runner.docker.call.assert_any_call('container', 'start', row['Id'], timeout=60)

    def test_start_wrong_predecessor(self):
        f = fixture(True)
        runner = object.__new__(m.MonitoringPair)
        runner.guard = MagicMock(return_value=f['rows'])
        runner.docker = MagicMock()
        with self.assertRaisesRegex(SafetyError, 'monitor_original_prometheus'):
            runner.start_prometheus(None, RUN, Path('.'), {}, {})
        runner.docker.call.assert_not_called()

    def test_stop_prometheus_exact_id(self):
        f = fixture(True)
        row = f['rows'][-1]
        stopped = deepcopy(row)
        stopped['State'].update(Running=False, Status='exited', ExitCode=0)
        stopped['NetworkSettings']['Ports'] = {}
        runner = object.__new__(m.MonitoringPair)
        runner.active = {'prometheus': row['Id']}
        runner.prom_volume = f['prom_volume']
        runner.marker = MagicMock()
        runner.docker = MagicMock()
        runner.docker.inspect.side_effect = [[row], [stopped]]
        runner.run_folder = MagicMock(return_value=Path('.'))
        with patch.object(m, 'ROOT', Path('D:/Projects/Adaptive-Security-Gateway')), \
                patch.object(m, 'port_open', return_value=False), patch.object(m, 'write_json'):
            runner.stop_prometheus(f['run_id'], row)
        runner.docker.call.assert_called_once_with('container', 'stop', '--timeout', '60', row['Id'], timeout=75)
        self.assertFalse(runner.active)
        self.assertEqual(runner.prom_owner['volume'], f['prom_volume'])

    def test_stop_changed_epoch(self):
        f = fixture(True)
        row = f['rows'][-1]
        other = deepcopy(row)
        other['State']['StartedAt'] = 'other'
        runner = object.__new__(m.MonitoringPair)
        runner.active = {'prometheus': row['Id']}
        runner.marker = MagicMock()
        runner.docker = MagicMock()
        runner.docker.inspect.return_value = [other]
        with self.assertRaisesRegex(SafetyError, 'monitor_stop_epoch'):
            runner.stop_prometheus(f['run_id'], row)
        runner.docker.call.assert_not_called()

    def verify_owner(self, changed=False):
        f = fixture(True)
        rows = deepcopy(f['rows'])
        for row in rows:
            row['State'].update(Running=False, Status='exited', ExitCode=0)
            row['NetworkSettings']['Ports'] = {}
        core = {r['Config']['Labels']['com.docker.compose.service']: r for r in rows[:-1]}
        core['db']['Id'] = m.REFERENCE_DB
        ids = {n: r['Id'] for n, r in core.items()}
        epochs = {n: r['State']['StartedAt'] for n, r in core.items()}
        images = {n: r['Image'] for n, r in core.items()}
        prom = rows[-1]
        owner = {'container_ids': ids, 'started_at': epochs, 'images': images,
                 'run_id': RUN, 'owners': {'gateway': RUN, 'redis': RUN},
                 'stopped_prometheus_id': prom['Id'], 'stopped_prometheus_started_at': epochs['db'],
                 'prometheus': {'container_id': prom['Id'], 'volume': f['prom_volume']}}
        receipt = {'run_id': RUN, 'started_at': epochs, 'services': {
            n: {'container_id': ids[n], 'image_id': images[n]} for n in ids}, 'volumes': {}}
        volumes = {f['prom_volume']['Name']: f['prom_volume']}
        reference = {'Name': m.REFERENCE_VOLUME, 'Mountpoint': core['db']['Mounts'][0]['Source']}
        volumes[reference['Name']] = reference
        for n, key, index in (('redis', 'redis_data', 0), ('gateway', 'gateway_logs', 0),
                              ('gateway', 'gateway_audit', 1)):
            mount = core[n]['Mounts'][index]
            meta = {'Name': mount['Name'], 'Mountpoint': mount['Source']}
            receipt['volumes'][key] = meta
            volumes[meta['Name']] = meta
        closed = {v['Name']: v for v in receipt['volumes'].values()}
        if changed:
            prom['State']['StartedAt'] = 'different'
        docker = MagicMock()
        docker.containers.return_value = rows
        with patch.object(m, 'ROOT', Path('D:/Projects/Adaptive-Security-Gateway')), \
                patch.object(m, 'TLS_ROOT', Path('D:/ASG-Benchmark/tls')), \
                patch.object(m, 'inspect_volume', side_effect=lambda d, name: volumes[name]), \
                patch.object(m, 'validate_reference_volume'), patch.object(m, 'port_open', return_value=False), \
                patch.object(m, 'development_rows', return_value={'app': {'Id': 'dev'}}), \
                patch.object(m, 'task_action', return_value={'state': 'Ready'}):
            return m.verify_closed_owner(docker, owner, receipt, {'development_ids': {'app': 'dev'}}, closed)

    def test_closed_owner(self):
        self.assertTrue(self.verify_owner())

    def test_closed_owner_changed(self):
        with self.assertRaisesRegex(SafetyError, 'monitor_final_prometheus'):
            self.verify_owner(changed=True)

    def test_real_seal_and_copy(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / RUN
            folder.mkdir()
            (folder / 'sample.txt').write_text('synthetic evidence\n', encoding='utf-8')
            usb = root / 'usb'
            usb.mkdir()
            marker = MagicMock(run_id=RUN)
            with patch.object(m, 'USB', usb), patch.object(m, 'disk_check'):
                result = m.seal_and_copy(folder, root, marker, {'result': 'synthetic'})
            self.assertTrue(result['usb_copy_verified'])
            self.assertEqual((folder / 'SHA256SUMS').read_bytes(), (usb / RUN / 'SHA256SUMS').read_bytes())
            m.verify_archive(folder, result['seal_sha256'])
            m.verify_archive(usb / RUN, result['seal_sha256'])
            marker.release.assert_called_once_with(closed=True, restored=True)

    def test_pair_orchestration(self):
        self.simulate(True)

    def test_off_incomplete_skips_on(self):
        self.simulate(False)

    def test_post_stop_memory_deferral(self):
        self.simulate(False, deferred=True)

    def test_abort_retains_marker(self):
        self.simulate(False, abort=True)

    def test_idle_deferral_closes_and_restores(self):
        self.simulate(False, idle_deferred=True)

    def simulate(self, ready, deferred=False, abort=False, idle_deferred=False):
        off, on = ready_runs()
        if not ready:
            off['resource_samples_valid'] = False
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / RUN
            folder.mkdir()
            marker = MagicMock(run_id=RUN)
            marker.create_run_directory.return_value = folder
            runner = MagicMock()
            runner.completed = []
            runner.summaries = {}
            runner.previous_epochs = ['epoch']
            runner.closed_volumes = {}
            runner.active = {}
            dev = MagicMock(ids={'app': 'synthetic'})
            events = []

            def treatment(t):
                events.append(t)
                if abort:
                    raise SafetyError('synthetic_abort')
                runner.completed.append(t)
                if idle_deferred:
                    (folder / t).mkdir()
                    (folder / t / 'idle-admission.json').write_text(
                        '{"passed": false}', encoding='utf-8')
                    raise SafetyError('monitor_idle_admission_deferred')
                runner.summaries[t] = off if t == 'OFF' else on
                return runner.summaries[t]

            runner.run_treatment.side_effect = treatment
            dev.stop.side_effect = lambda: events.append('stop')
            dev.restore.side_effect = lambda: events.append('restore')
            patches = [
                patch.object(m.os, 'name', 'nt'),
                patch.object(m, 'validate_evidence_root', return_value=root),
                patch.object(m, 'verify_design_sources', return_value='sha'),
                patch.object(m, 'idle'), patch.object(m, 'disk_check'), patch.object(m, 'Docker'),
                patch.object(m, 'recovered_handoff', return_value={}),
                patch.object(m, 'predecessor_evidence', return_value={
                    'development_ids': dev.ids, 'historical_sources': {}}),
                patch.object(m, 'native_inspect'), patch.object(m, 'source_probe'),
                patch.object(m, 'RunMarker', return_value=marker),
                patch.object(m, 'DevelopmentSession', return_value=dev),
                patch.object(m, 'MonitoringPair', return_value=runner),
                patch.object(m, 'windows_preflight_sample', return_value={
                    'available_mib': 1024 if deferred else 2048}),
                patch.object(m, 'read_json', side_effect=lambda path: {
                    'passed': False} if path.name == 'idle-admission.json' else {'owner': 'synthetic'}),
                patch.object(m, 'verify_sources'), patch.object(m, 'write_json'),
                patch.object(m, 'verify_closed_owner', return_value=True),
                patch.object(m, 'seal'), patch.object(m, 'safe_file', return_value=SimpleNamespace(
                    read_bytes=lambda: b'synthetic')), patch.object(m, 'USB', root / 'usb'),
                patch.object(m.shutil, 'copytree'), patch.object(m, 'verify_archive'),
            ]
            with ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                if abort:
                    with self.assertRaisesRegex(SafetyError, 'synthetic_abort'):
                        m.run()
                else:
                    result = m.run()
            if abort:
                self.assertEqual(events, ['stop', 'OFF'])
                marker.release.assert_not_called()
                runner.stop_owned_after_failure.assert_called_once()
            elif idle_deferred:
                self.assertEqual(events, ['stop', 'OFF', 'restore'])
                self.assertEqual(result['result'], 'DEFERRED')
                self.assertEqual(result['closed_without_measurement'], ['OFF'])
                self.assertEqual(result['completed_treatments'], [])
                marker.release.assert_called_once_with(closed=True, restored=True)
            elif deferred:
                self.assertEqual(events, ['stop', 'restore'])
                self.assertEqual(result['result'], 'DEFERRED')
                marker.release.assert_called_once_with(closed=True, restored=True)
            else:
                self.assertEqual(events, ['stop', 'OFF'] + (['ON'] if ready else []) + ['restore'])
                self.assertEqual(result['result'], 'PAIR_CANDIDATE_COMPLETE' if ready else 'INCOMPLETE')
                marker.release.assert_called_once_with(closed=True, restored=True)


if __name__ == '__main__':
    unittest.main()
