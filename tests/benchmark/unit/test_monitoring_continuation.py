"""Offline continuation tests; no Docker, k6, or HTTP operations."""

from contextlib import ExitStack
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import builtins
import symtable
import unittest
from unittest.mock import MagicMock, patch

import monitoring_continuation as m
from safety_guards import SafetyError
from test_monitoring_contract import fixture, pair_runs, RUN, OTHER


class ContinuationTests(unittest.TestCase):
    def test_frozen_pair_orders(self):
        self.assertEqual(m.pair_spec(2)['order'], ['ON', 'OFF'])
        self.assertEqual(m.pair_spec(3)['order'], ['OFF', 'ON'])
        self.assertEqual(m.pair_spec(2)['reference_pair'], 'L2-P2')
        self.assertEqual(m.pair_spec(3)['reference_pair'], 'L2-P3')
        for n in (1, 4, True):
            with self.assertRaises(SafetyError):
                m.pair_spec(n)

    def test_explicit_predecessor(self):
        m.validate_predecessor_args(2, None, None)
        m.validate_predecessor_args(3, RUN, 'a' * 64)
        for args in ((2, RUN, 'a' * 64), (3, None, None), (3, '../bad', 'a' * 64)):
            with self.assertRaises(SafetyError):
                m.validate_predecessor_args(*args)

    def test_global_references(self):
        tree = symtable.symtable(Path(m.__file__).read_text(encoding='utf-8'), m.__file__, 'exec')

        def check(table):
            for name in table.get_identifiers():
                symbol = table.lookup(name)
                if symbol.is_global() and symbol.is_referenced():
                    self.assertTrue(name in vars(m) or hasattr(builtins, name), name)
            for child in table.get_children():
                check(child)

        check(tree)

    def test_p1_pin(self):
        with patch.object(m.p1, 'verify_design_sources', return_value='bad'):
            with self.assertRaisesRegex(SafetyError, 'monitor_p1_source_changed'):
                m.verify_design_sources()

    def test_p2_on_before_off(self):
        self.simulate(2)

    def test_p3_off_before_on(self):
        self.simulate(3)

    def test_on_incomplete_skips_off(self):
        self.simulate(2, ready=False)

    def simulate(self, number, ready=True):
        spec = m.pair_spec(number)
        off, on = pair_runs(spec['pair_id'])
        for run in (off, on):
            run['terminal'] = {'status_counts_consistent': True}
        runs = {'OFF': off, 'ON': on}
        first = spec['order'][0]
        if not ready:
            runs[first]['resource_samples_valid'] = False
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / RUN
            folder.mkdir()
            marker = MagicMock(run_id=RUN)
            marker.create_run_directory.return_value = folder
            runner = MagicMock(completed=[], summaries={}, active={}, previous_epochs=[],
                               closed_volumes={}, prom_history={})
            dev = MagicMock(ids={'app': 'dev'})
            events = []

            def treatment(t):
                events.append(t)
                runner.completed.append(t)
                runner.summaries[t] = runs[t]
                return runs[t]

            runner.run_treatment.side_effect = treatment
            dev.stop.side_effect = lambda: events.append('stop')
            dev.restore.side_effect = lambda: events.append('restore')
            patches = [
                patch.object(m.os, 'name', 'nt'),
                patch.object(m, 'validate_evidence_root', return_value=root),
                patch.object(m, 'verify_design_sources', return_value='sha'),
                patch.object(m, 'idle'), patch.object(m, 'disk_check'), patch.object(m, 'Docker'),
                patch.object(m, 'handoff', return_value={'batch': RUN}),
                patch.object(m, 'predecessor_evidence', return_value={
                    'development_ids': dev.ids, 'historical_sources': {}}),
                patch.object(m, 'native_inspect'), patch.object(m, 'source_probe'),
                patch.object(m, 'RunMarker', return_value=marker),
                patch.object(m, 'DevelopmentSession', return_value=dev),
                patch.object(m, 'MonitoringContinuation', return_value=runner),
                patch.object(m, 'windows_preflight_sample', return_value={'available_mib': 2048}),
                patch.object(m, 'read_json', return_value={'owner': 'synthetic'}),
                patch.object(m, 'verify_sources'), patch.object(m, 'write_json'),
                patch.object(m, 'verify_closed_owner', return_value=True),
                patch.object(m, 'verify_prom_history'),
                patch.object(m, 'seal_and_copy', side_effect=lambda f, r, mark, result: result),
            ]
            with ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                result = m.run(number, *([RUN, 'a' * 64] if number == 3 else []))
            expected = spec['order'] if ready else [first]
            self.assertEqual(events, ['stop', *expected, 'restore'])
            self.assertEqual(result['result'], 'PAIR_CANDIDATE_COMPLETE' if ready else 'INCOMPLETE')


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.root = Path('D:/ASG-Benchmark')
        self.folder = self.root / m.P1_BATCH
        self.context = dict.fromkeys(m.CONTEXT, 'synthetic')
        self.old = {'owner': {'run_id': OTHER, 'prometheus': None, 'images': {'app': 'a'}},
                    'epochs': [f'{i:040x}' for i in range(1, 40)], 'preflight': self.context,
                    'core_volumes': {}, 'prom_volumes': {}}
        self.pf = {**self.context, 'predecessor': self.old['owner'], 'previous_epochs': self.old['epochs'],
                   'runner_sha256': m.P1_SHA, 'design_sha256': m.DESIGN_SHA}
        self.summary = {'kind': 'monitor_pair_candidate_v1', 'batch_id': m.P1_BATCH,
                        'pair_id': 'MON-P1', 'design_sha256': m.DESIGN_SHA,
                        'result': 'PAIR_CANDIDATE_COMPLETE', 'completed_treatments': ['OFF', 'ON'],
                        'closed_treatments': ['OFF', 'ON'], 'closed_without_measurement': [],
                        'development_restoration': 'PASS', 'runtime_owner_verified': True,
                        'workload_authorized': False, 'runs': {'OFF': {}, 'ON': {}}}
        self.files = {'preflight.json': self.pf, 'summary.json': self.summary,
                      'design.json': m.contract.design()}

    def test_bad_archive_seal(self):
        with patch.object(m, 'verify_archive', side_effect=SafetyError('bad seal')), \
                patch.object(m, 'read_json') as reader:
            with self.assertRaisesRegex(SafetyError, 'bad seal'):
                m.archive_pair(self.root, m.P1_BATCH, m.P1_SEAL, 1, self.old, m.P1_SHA)
            reader.assert_not_called()

    def reject(self, reason):
        with patch.object(m, 'verify_archive') as check, \
                patch.object(m, 'read_json', side_effect=lambda path: self.files[path.name]):
            with self.assertRaisesRegex(SafetyError, reason):
                m.archive_pair(self.root, m.P1_BATCH, m.P1_SEAL, 1, self.old, m.P1_SHA)
            self.assertEqual(check.call_count, 2)

    def test_wrong_historical_source(self):
        self.pf['runner_sha256'] = 'bad'
        self.reject('monitor_previous_chain')

    def test_wrong_historical_owner(self):
        self.pf['predecessor'] = {'run_id': RUN}
        self.reject('monitor_previous_chain')

    def test_incomplete_pair(self):
        self.summary['result'] = 'INCOMPLETE'
        self.reject('monitor_previous_disposition')

    def test_historical_order(self):
        self.summary['completed_treatments'] = ['ON', 'OFF']
        self.reject('monitor_previous_disposition')


class PrometheusTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture(True)
        self.rows = deepcopy(self.f['rows'])
        self.prom = self.rows[-1]
        self.prom['State'].update(Running=False, Status='exited', ExitCode=0)
        self.prom['NetworkSettings']['Ports'] = {}
        self.owner = {'run_id': OTHER, 'stopped_prometheus_id': self.prom['Id'],
                      'stopped_prometheus_started_at': self.prom['State']['StartedAt'],
                      'prometheus': {'container_id': self.prom['Id'], 'run_id': RUN,
                                     'started_at': self.prom['State']['StartedAt'],
                                     'image_id': m.contract.PROM_IMAGE, 'volume': self.f['prom_volume']}}
        self.docker = MagicMock()

    def verify(self):
        with patch.object(m, 'ROOT', Path('D:/Projects/Adaptive-Security-Gateway')), \
                patch.object(m, 'inspect_volume', return_value=self.f['prom_volume']):
            return m.verify_retained_prometheus(self.docker, self.rows, self.owner)

    def test_retained_on_owner_after_off(self):
        self.assertNotEqual(self.owner['run_id'], self.owner['prometheus']['run_id'])
        self.assertEqual(self.verify()['Id'], self.prom['Id'])

    def test_wrong_prom_epoch(self):
        self.prom['State']['StartedAt'] = 'different'
        with self.assertRaises(SafetyError):
            self.verify()

    def test_wrong_prom_run(self):
        self.owner['prometheus']['run_id'] = OTHER
        with self.assertRaises(SafetyError):
            self.verify()

    def test_history_rejects_old_tsdb_attachment(self):
        old = deepcopy(self.f['prom_volume'])
        old['Name'] = 'old'
        old['Mountpoint'] = '/var/lib/docker/volumes/old/_data'
        original = {'Name': m.PROJECT + '_prometheus_data', 'Mountpoint': '/original'}
        volumes = {old['Name']: old, self.f['prom_volume']['Name']: self.f['prom_volume']}
        all_meta = {**volumes, original['Name']: original}
        with patch.object(m, 'inspect_volume', side_effect=lambda d, n: all_meta[n]):
            m.verify_prom_history(self.docker, self.rows, volumes, self.owner)
            self.rows[0]['Mounts'].append({'Name': old['Name'], 'Source': old['Mountpoint']})
            with self.assertRaises(SafetyError):
                m.verify_prom_history(self.docker, self.rows, volumes, self.owner)

    def test_new_tsdb_replacement(self):
        from test_monitoring_contract import target

        old = deepcopy(self.prom)
        old['Id'] = '9' * 64
        old_volume = deepcopy(self.f['prom_volume'])
        old_volume['Name'] = m.volume_name(OTHER, 'prometheus')
        old_volume['Mountpoint'] = '/var/lib/docker/volumes/' + old_volume['Name'] + '/_data'
        old_volume['Labels']['asg.benchmark.run_id'] = OTHER
        old['Mounts'][-1].update(Name=old_volume['Name'], Source=old_volume['Mountpoint'])
        old_owner = {'container_id': old['Id'], 'started_at': old['State']['StartedAt'],
                     'volume': old_volume, 'run_id': OTHER, 'image_id': m.contract.PROM_IMAGE}
        row = self.f['rows'][-1]
        created = deepcopy(row)
        created['State'].update(Running=False, Status='created')
        created['NetworkSettings']['Ports'] = {}
        core_rows = self.f['rows'][:-1]
        core = {r['Config']['Labels']['com.docker.compose.service']: r for r in core_rows}
        config = {n: self.f['config'][n] for n in core}
        runner = object.__new__(m.MonitoringContinuation)
        runner.prom_owner = old_owner
        runner.prom_history = {old_volume['Name']: old_volume}
        runner.guard = MagicMock(side_effect=[core_rows + [old], core_rows + [created], core_rows + [row]])
        runner.docker = MagicMock()
        runner.marker = MagicMock()
        runner.run_override = MagicMock(return_value={'volumes': {}})
        runner.record_owned_start = MagicMock()
        runner.check_memory = MagicMock()
        resolved = {'name': m.PROJECT, 'volumes': {'prometheus_data': {'name': self.f['prom_volume']['Name']}},
                    'services': {**config, 'prometheus': {'image': m.contract.PROM_REF,
                                                         'command': m.contract.COMMAND}}}
        runner.docker.call.side_effect = [m.json.dumps(resolved), '', '']
        runner.docker.inspect.return_value = [row]
        epoch = m.contract.epoch_seconds(row['State']['StartedAt'])
        original = {'Name': m.PROJECT + '_prometheus_data', 'Mountpoint': '/original'}
        volumes = {old_volume['Name']: old_volume, self.f['prom_volume']['Name']: self.f['prom_volume'],
                   original['Name']: original}
        with patch.object(m, 'ROOT', Path('D:/Projects/Adaptive-Security-Gateway')), \
                patch.object(m, 'port_open', return_value=False), patch.object(m, 'write_json'), \
                patch.object(m, 'volume_inventory', return_value={old_volume['Name'], original['Name']}), \
                patch.object(m, 'inspect_volume', side_effect=lambda d, name: volumes[name]), \
                patch.object(m, 'compose_args', return_value=['compose', '-p', m.PROJECT]), \
                patch.object(m.runtime, 'target_payload', return_value=(target(epoch+1), epoch+2)):
            result = runner.start_prometheus(m.E1Plan('B', 'L2', purpose='main'), RUN,
                                             Path('.'), config, core)
        self.assertEqual(set(result), m.contract.expected_names('ON'))
        self.assertEqual(runner.prom_volume, self.f['prom_volume'])
        runner.record_owned_start.assert_called_once_with('prometheus', created)
        runner.docker.call.assert_any_call('container', 'start', row['Id'], timeout=60)

    def test_close_cross_run_prometheus(self):
        for row in self.rows:
            row['State'].update(Running=False, Status='exited', ExitCode=0)
            row['NetworkSettings']['Ports'] = {}
        core = {r['Config']['Labels']['com.docker.compose.service']: r for r in self.rows[:-1]}
        core['db']['Id'] = m.REFERENCE_DB
        ids = {n: r['Id'] for n, r in core.items()}
        epochs = {n: r['State']['StartedAt'] for n, r in core.items()}
        images = {n: r['Image'] for n, r in core.items()}
        self.owner.update(container_ids=ids, started_at=epochs, images=images,
                          owners={'gateway': OTHER, 'redis': OTHER})
        receipt = {'run_id': OTHER, 'started_at': epochs, 'services': {
            n: {'container_id': ids[n], 'image_id': images[n]} for n in ids}, 'volumes': {}}
        volumes = {self.f['prom_volume']['Name']: self.f['prom_volume']}
        reference = {'Name': m.REFERENCE_VOLUME, 'Mountpoint': core['db']['Mounts'][0]['Source']}
        volumes[reference['Name']] = reference
        for n, key, index in (('redis', 'redis_data', 0), ('gateway', 'gateway_logs', 0),
                              ('gateway', 'gateway_audit', 1)):
            mount = core[n]['Mounts'][index]
            meta = {'Name': mount['Name'], 'Mountpoint': mount['Source']}
            receipt['volumes'][key] = meta
            volumes[meta['Name']] = meta
        closed = {v['Name']: v for v in receipt['volumes'].values()}
        self.docker.containers.return_value = self.rows
        with patch.object(m, 'ROOT', Path('D:/Projects/Adaptive-Security-Gateway')), \
                patch.object(m, 'TLS_ROOT', Path('D:/ASG-Benchmark/tls')), \
                patch.object(m, 'inspect_volume', side_effect=lambda d, n: volumes[n]), \
                patch.object(m, 'validate_previous_container'), patch.object(m, 'validate_reference_volume'), \
                patch.object(m, 'port_open', return_value=False), \
                patch.object(m, 'development_rows', return_value={'app': {'Id': 'dev'}}), \
                patch.object(m, 'task_action', return_value={'state': 'Ready'}):
            self.assertTrue(m.verify_closed_owner(self.docker, self.owner, receipt,
                                                {'development_ids': {'app': 'dev'}}, closed))


if __name__ == '__main__':
    unittest.main()
