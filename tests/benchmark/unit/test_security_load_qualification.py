"""Offline tests for E2/E3 preparation and zero-HTTP qualification."""

from copy import deepcopy
import unittest

from safety_guards import MIB, SafetyError
from security_load_plan import candidate
from security_load_qualification import (
    DESIGN_SHA, PHASE_OPTIONS, capacity_contract, validate_created,
    validate_new_volumes, verify_options, verify_records, volume_contract,
)


RUN = '20261206T000000Z-0123456789abcdef'


def options_fixture():
    result = {'tags': {'arm': 'B', 'run_id': RUN, 'design_sha256': DESIGN_SHA}, 'scenarios': {},
              'maxRedirects': 0, 'insecureSkipTLSVerify': False, 'discardResponseBodies': True,
              'throw': False, 'systemTags': ['check', 'error_code', 'expected_response', 'method',
                                             'name', 'proto', 'scenario', 'status', 'tls_version']}
    for key in ('hosts', 'httpDebug', 'tlsAuth', 'executionSegment', 'executionSegmentSequence',
                'ext', 'vus', 'duration', 'iterations', 'stages', 'rps', 'noSetup', 'noTeardown'):
        result[key] = None
    for phase, (start, duration, rate, unit, vus, _) in PHASE_OPTIONS.items():
        result['scenarios'][phase] = {
            'executor': 'constant-arrival-rate', 'startTime': f'{start // 1000}s',
            'duration': f'{duration / 1000:.3f}s', 'rate': rate, 'timeUnit': f'{unit // 1000}s',
            'preAllocatedVUs': vus, 'maxVUs': vus, 'gracefulStop': '15s',
            'exec': 'observeSlot', 'env': None, 'tags': None,
        }
    return result


def records_fixture():
    plan = candidate('E3-M-S', 1)
    events, points = [], []
    phase_indices = {phase: 0 for phase in PHASE_OPTIONS}
    origin = 1800000000000
    for slot, timing in zip(plan['slots'], plan['timing']):
        phase = slot['phase']
        index = phase_indices[phase]
        phase_indices[phase] += 1
        events.append({'event': 'slot', 'run_id': RUN, 'design_sha256': DESIGN_SHA, 'phase': phase,
                       'index': index, 'start_ms': origin + timing['offset_ms'],
                       'scenario_start_ms': origin + PHASE_OPTIONS[phase][0]})
        points.append({'type': 'Point', 'metric': 'iterations', 'data': {'value': 1,
                       'tags': {'run_id': RUN, 'arm': 'B', 'design_sha256': DESIGN_SHA,
                                'scenario': phase}}})
    return events, points


class QualificationTests(unittest.TestCase):
    def test_capacity(self):
        result = capacity_contract(4107378688, 2, 2031, 2684227584)
        self.assertFalse(result['workload_authorized'])
        self.assertEqual(result['freshness_s'], 15)

    def test_capacity_mismatch(self):
        for total, cpus in ((4107382784, 2), (4107378688, 4), (4107378688, True)):
            with self.subTest(total=total, cpus=cpus), self.assertRaises(SafetyError):
                capacity_contract(total, cpus, 2031, 2684227584)

    def test_memory_floors(self):
        for windows, vm in ((1535, 768 * MIB), (1536, 768 * MIB - 1)):
            with self.assertRaises(SafetyError):
                capacity_contract(4107378688, 2, windows, vm)

    def test_all_candidate_volume_contracts(self):
        for cell in ('E2-L', 'E3-F', 'E3-M-S', 'E3-M-D'):
            plan = candidate(cell, 1)
            override = volume_contract(plan, RUN)
            self.assertEqual(set(override['volumes']), {'redis_data', 'gateway_logs', 'gateway_audit'})
            self.assertNotIn('mysql_data', override['volumes'])
            validate_new_volumes(plan, RUN, existing=[], attached=[], inventory_complete=True)

    def test_volume_collision_and_incomplete_inventory(self):
        plan = candidate('E2-L', 1)
        name = volume_contract(plan, RUN)['volumes']['redis_data']['name']
        for existing, attached, complete in (([name], [], True), ([], [name], True), ([], [], False)):
            with self.assertRaises(SafetyError):
                validate_new_volumes(plan, RUN, existing=existing, attached=attached,
                                     inventory_complete=complete)

    def test_created_volume_inventory_and_tampering(self):
        plan = candidate('E2-L', 1)
        created = {}
        for key, spec in volume_contract(plan, RUN)['volumes'].items():
            created[key] = {'Name': spec['name'], 'Driver': 'local', 'Scope': 'local', 'Options': None,
                            'Labels': {**spec['labels'], 'com.docker.compose.project': 'asg-benchmark',
                                       'com.docker.compose.volume': key}}
        validate_created(plan, RUN, created)
        created['redis_data']['Labels']['asg.benchmark.run_id'] = 'wrong'
        with self.assertRaises(SafetyError):
            validate_created(plan, RUN, created)

    def test_native_options(self):
        options = options_fixture()
        options['scenarios']['recovery']['startTime'] = '2m0s'
        options['scenarios']['recovery']['duration'] = '1m59s'
        verify_options(options, RUN)

    def test_native_vu_budget(self):
        options = options_fixture()
        options['scenarios']['event']['maxVUs'] = 3
        with self.assertRaises(SafetyError):
            verify_options(options, RUN)

    def test_native_option_override(self):
        options = options_fixture()
        options['hosts'] = {'unexpected': '127.0.0.1'}
        with self.assertRaises(SafetyError):
            verify_options(options, RUN)

    def test_native_complete_records(self):
        events, points = records_fixture()
        result = verify_records(events, points, RUN)
        self.assertEqual(sum(row['iterations'] for row in result.values()), 270)
        self.assertTrue(all(row['max_abs_jitter_ms'] == 0 for row in result.values()))

    def test_missing_and_duplicate_slots(self):
        events, points = records_fixture()
        for rows in (events[:-1], events + [events[0]]):
            with self.assertRaises(SafetyError):
                verify_records(rows, points, RUN)

    def test_native_drop_and_missing_counter(self):
        events, points = records_fixture()
        drop = deepcopy(points[0])
        drop['metric'] = 'dropped_iterations'
        for rows in (points[:-1], points + [drop]):
            with self.assertRaises(SafetyError):
                verify_records(events, rows, RUN)

    def test_network_metric_rejected(self):
        events, points = records_fixture()
        for metric in ('http_reqs', 'data_sent', 'ws_sessions', 'grpc_req_duration'):
            with self.assertRaises(SafetyError):
                verify_records(events, points + [{'type': 'Point', 'metric': metric,
                                                 'data': {'value': 1}}], RUN)

    def test_jitter_and_clock_offset(self):
        events, points = records_fixture()
        events[30]['start_ms'] += 200
        with self.assertRaises(SafetyError):
            verify_records(events, points, RUN)
        events, points = records_fixture()
        for row in events:
            if row['phase'] == 'recovery':
                row['start_ms'] += 200
                row['scenario_start_ms'] += 200
        with self.assertRaises(SafetyError):
            verify_records(events, points, RUN)

    def test_wrong_native_identity(self):
        events, points = records_fixture()
        points[0]['data']['tags']['arm'] = 'A'
        with self.assertRaises(SafetyError):
            verify_records(events, points, RUN)


if __name__ == '__main__':
    unittest.main()
