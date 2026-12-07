"""State/capacity contract and bounded zero-HTTP native qualification only.

Never starts/stops Docker, sends workload, or authorizes live E2/E3.
"""

import argparse
from collections import Counter
import hashlib
import json
import os
import re
import shutil
import subprocess
import time

from e1_evidence import json_lines, safe_file
from evidence_manifest import seal, verify_seal
from fresh_state_acceptance import generator_idle, new_id, write_json
from main_native import source_digest
from pilot_preflight import K6, K6_SHA, SOURCE_SHA
from pilot_runner import source_probe
from runtime_inspector import APPROVED_ROOT, BENCHMARK_ROOT, ROOT, Docker
from safety_guards import GIB, MIB, SafetyError, require, validate_environment, validate_run_id
from safety_guards import validate_volume, volume_name
from safety_state import RunMarker, _safe_existing_directory, validate_evidence_root
from security_load_handoff import NEW_SOURCES, USB, disk_check
from security_load_plan import candidate, validate_candidate
from state_preparation import VOLUME_KEYS


SCRIPT = BENCHMARK_ROOT / 'k6/security_load_scheduler.js'
SCRIPT_SHA = 'f802a0fa55a8757aa820c7aa142b1f44cfa07eead14203abe8ad3e1b1df2008e'
CONFIG = BENCHMARK_ROOT / 'k6/k6-local-config.json'
DESIGN_SHA = '2c66aaa583c466a4ed7910b6520ee75e6027fc9acacf5891eb105cd1a3af8b58'
PHASES = ('before', 'event', 'recovery')
# Separate from the historical E1 capacity revision. These are proposed E2/E3 bounds.
VM_TOTAL = 4107378688
VM_CPUS = 2
PHASE_OPTIONS = {
    'before': (0, 59000, 1, 2000, 1, 30),
    'event': (60000, 59833, 3, 1000, 2, 180),
    'recovery': (120000, 119000, 1, 2000, 1, 60),
}
DEADLINE_S = 260


def capacity_contract(total, cpus, windows_mib, vm_available):
    """Validate exact candidate capacity and unchanged admission floors, not authorization."""
    require(type(total) is int and total == VM_TOTAL and type(cpus) is int and cpus == VM_CPUS,
            'security_load_capacity_changed')
    require(type(windows_mib) is int and windows_mib >= 1536, 'security_load_windows_floor')
    require(type(vm_available) is int and 768 * MIB <= vm_available <= total,
            'security_load_vm_floor')
    return {'kind': 'security_load_capacity_candidate_v1', 'vm_total_bytes': total,
            'vm_cpus': cpus, 'windows_floor_mib': 1536, 'vm_floor_mib': 768,
            'cadence_s': 5, 'live_command_timeout_s': 5, 'freshness_s': 15,
            'workload_authorized': False}


def volume_contract(plan, run_id):
    """Pure B-only state-preparation contract, independent of E1Plan."""
    validate_candidate(plan)
    validate_run_id(run_id)
    return {'volumes': {key: {'name': volume_name(run_id, purpose), 'driver': 'local',
                             'labels': {'asg.benchmark.run_id': run_id,
                                        'asg.benchmark.purpose': purpose}}
                        for purpose, key in VOLUME_KEYS.items()}}


def validate_new_volumes(plan, run_id, *, existing, attached, inventory_complete):
    require(inventory_complete is True, 'security_load_inventory_incomplete')
    expected = {row['name'] for row in volume_contract(plan, run_id)['volumes'].values()}
    require(not expected.intersection(existing) and not expected.intersection(attached),
            'security_load_volume_conflict')


def validate_created(plan, run_id, created):
    expected = volume_contract(plan, run_id)['volumes']
    require(set(created) == set(expected), 'security_load_volume_inventory')
    for purpose, key in VOLUME_KEYS.items():
        validate_volume(created[key], run_id, purpose, compose_key=key)


def duration_ms(value):
    """Parse the limited Go duration forms returned by k6 inspect."""
    require(isinstance(value, str), 'security_load_duration')
    match = re.fullmatch(r'(?:(\d+)m)?(?:(\d+)(?:\.(\d{1,3}))?s)?', value)
    require(match is not None and bool(match[1] or match[2]), 'security_load_duration')
    return (int(match[1] or 0) * 60000 + int(match[2] or 0) * 1000
            + int((match[3] or '').ljust(3, '0')))


def verify_options(options, run_id):
    validate_run_id(run_id)
    require(options['tags'] == {'arm': 'B', 'run_id': run_id, 'design_sha256': DESIGN_SHA},
            'security_load_scheduler_tags')
    require(set(options['scenarios']) == set(PHASES), 'security_load_scheduler_phases')
    for phase, (start, duration, rate, unit, vus, _) in PHASE_OPTIONS.items():
        row = options['scenarios'][phase]
        require(set(row) == {'executor', 'startTime', 'duration', 'rate', 'timeUnit',
                            'preAllocatedVUs', 'maxVUs', 'gracefulStop', 'exec', 'env', 'tags'},
                'security_load_scheduler_shape')
        require(row['executor'] == 'constant-arrival-rate' and row['exec'] == 'observeSlot'
                and row['env'] is None and row['tags'] is None, 'security_load_scheduler_executor')
        require(duration_ms(row['startTime']) == start and duration_ms(row['duration']) == duration
                and duration_ms(row['timeUnit']) == unit and duration_ms(row['gracefulStop']) == 15000,
                'security_load_scheduler_duration')
        require(type(row['rate']) is int and row['rate'] == rate
                and type(row['maxVUs']) is int and row['maxVUs'] == vus
                and type(row['preAllocatedVUs']) is int and row['preAllocatedVUs'] == vus,
                'security_load_scheduler_budget')
    require(sum(row['maxVUs'] for row in options['scenarios'].values()) == 4,
            'security_load_scheduler_total_vus')
    for key, value in {'maxRedirects': 0, 'insecureSkipTLSVerify': False,
                       'discardResponseBodies': True, 'throw': False}.items():
        require(type(options[key]) is type(value) and options[key] == value,
                'security_load_scheduler_option')
    for key in ('hosts', 'httpDebug', 'tlsAuth', 'executionSegment', 'executionSegmentSequence',
                'ext', 'vus', 'duration', 'iterations', 'stages', 'rps', 'noSetup', 'noTeardown'):
        require(key in options and options[key] is None, 'security_load_scheduler_override')
    require(set(options['systemTags']) == {'check', 'error_code', 'expected_response', 'method',
                                         'name', 'proto', 'scenario', 'status', 'tls_version'},
            'security_load_scheduler_system_tags')


def verify_records(events, points, run_id):
    """Check a real native no-HTTP run against the fixed longest candidate."""
    validate_run_id(run_id)
    plan = candidate('E3-M-S', 1)
    require(validate_candidate(plan) == DESIGN_SHA, 'security_load_scheduler_design')
    seen = {phase: {} for phase in PHASES}
    for row in events:
        require(set(row) == {'event', 'run_id', 'design_sha256', 'phase', 'index',
                             'start_ms', 'scenario_start_ms'} and row['event'] == 'slot'
                and row['run_id'] == run_id and row['design_sha256'] == DESIGN_SHA,
                'security_load_scheduler_record')
        phase, index = row['phase'], row['index']
        require(phase in seen and type(index) is int and 0 <= index < PHASE_OPTIONS[phase][-1]
                and index not in seen[phase], 'security_load_scheduler_slot')
        require(all(type(row[k]) is int and row[k] > 0 for k in ('start_ms', 'scenario_start_ms')),
                'security_load_scheduler_clock')
        seen[phase][index] = row
    counts = Counter()
    for i, row in enumerate(points):
        require(i < 100000 and row.get('type') in ('Metric', 'Point'),
                'security_load_scheduler_point')
        if row['type'] != 'Point':
            continue
        metric, data = row['metric'], row['data']
        value = data['value']
        require(not metric.startswith(('http_', 'ws_', 'grpc_')) and metric != 'checks'
                and (metric not in ('data_sent', 'data_received') or value == 0),
                'security_load_scheduler_network')
        if metric in ('iterations', 'dropped_iterations'):
            tags = data['tags']
            phase = tags.get('scenario')
            require(phase in seen and tags.get('run_id') == run_id and tags.get('arm') == 'B'
                    and tags.get('design_sha256') == DESIGN_SHA and type(value) in (int, float)
                    and value == 1, 'security_load_scheduler_counter')
            counts[(phase, metric)] += 1
    result = {}
    offsets = {row['slot_id']: row['offset_ms'] for row in plan['timing']}
    for phase in PHASES:
        start, _, rate, unit, _, count = PHASE_OPTIONS[phase]
        require(set(seen[phase]) == set(range(count)) and counts[(phase, 'iterations')] == count
                and counts[(phase, 'dropped_iterations')] == 0, 'security_load_scheduler_count')
        rows = [seen[phase][i] for i in range(count)]
        origins = {row['scenario_start_ms'] for row in rows}
        require(len(origins) == 1, 'security_load_scheduler_origin')
        origin = origins.pop()
        slots = [slot['slot_id'] for slot in plan['slots'] if slot['phase'] == phase]
        jitter = max(abs(row['start_ms'] - origin - (offsets[slot] - start))
                     for row, slot in zip(rows, slots))
        require(jitter <= unit / rate / 2, 'security_load_scheduler_jitter')
        require(all(a['start_ms'] <= b['start_ms'] for a, b in zip(rows, rows[1:])),
                'security_load_scheduler_order')
        result[phase] = {'iterations': count, 'max_abs_jitter_ms': jitter,
                         'scenario_start_ms': origin, 'dropped': 0}
    base = result['before']['scenario_start_ms']
    require(all(abs(result[phase]['scenario_start_ms'] - base - PHASE_OPTIONS[phase][0]) <= 166
                for phase in PHASES), 'security_load_scheduler_phase_offset')
    return result


def verify_sources():
    validate_environment(os.environ)
    require(not any(k.upper().startswith(('ASG_SL_', 'ASG_E1_')) or k.upper() == 'GODEBUG'
                    for k in os.environ), 'security_load_scheduler_inherited_override')
    require(source_digest(SCRIPT) == SCRIPT_SHA
            and source_digest(CONFIG) == SOURCE_SHA['k6-local-config.json']
            and source_digest(BENCHMARK_ROOT / 'harness/security_load_plan.py') ==
            NEW_SOURCES['security_load_plan.py']
            and validate_candidate(candidate('E3-M-S', 1)) == DESIGN_SHA,
            'security_load_scheduler_source')
    require(hashlib.sha256(safe_file(K6).read_bytes()).hexdigest() == K6_SHA,
            'security_load_scheduler_binary')


def arguments(run_id):
    return ['--env', 'ASG_SL_MODE=ZERO_HTTP', '--env', 'ASG_SL_DESIGN=' + DESIGN_SHA,
            '--env', 'ASG_SL_RUN_ID=' + run_id]


def probe():
    """Explicit zero-HTTP qualification; preserves partial evidence on failure."""
    require(os.name == 'nt', 'security_load_windows_only')
    root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
    verify_sources()
    disk_check(root)
    _safe_existing_directory(USB)
    generator_idle()
    require(not os.path.lexists(root / 'STOP-PILOT'), 'operator_stop')
    sample = source_probe(Docker(), expected_total=VM_TOTAL)
    capacity = capacity_contract(sample['vm_total_bytes'], sample['vm_cpus'],
                                 sample['windows_available_mib'], sample['vm_available_bytes'])
    marker = RunMarker(root, ROOT, root, new_id())
    marker.acquire()
    folder = marker.create_run_directory()
    run_id = marker.run_id
    print(f'Zero-HTTP qualification evidence: {folder}', flush=True)
    env = dict(os.environ, K6_NO_USAGE_REPORT='true', GODEBUG='http2client=0')
    inspect = subprocess.run([str(K6), 'inspect', *arguments(run_id), str(SCRIPT)], env=env,
                             capture_output=True, text=True, encoding='utf-8', timeout=30, check=False)
    require(inspect.returncode == 0, 'security_load_scheduler_inspect')
    options = json.loads(inspect.stdout)
    verify_options(options, run_id)
    write_json(folder / 'inspect.json', options)
    write_json(folder / 'design.json', candidate('E3-M-S', 1))
    write_json(folder / 'capacity.json', capacity)
    write_json(folder / 'resource-source-probe.json', sample)
    args = [str(K6), 'run', '--no-usage-report', '--no-color', '--quiet', '--log-format', 'raw',
            '--include-system-env-vars=false', '--config', str(CONFIG), '--console-output',
            str(folder / 'slots.jsonl'), '--out', 'json=' + str(folder / 'k6-raw.jsonl'),
            *arguments(run_id), str(SCRIPT)]
    with (folder / 'stdout.log').open('xb') as out, (folder / 'stderr.log').open('xb') as err:
        process = subprocess.Popen(args, env=env, stdout=out, stderr=err, shell=False)
        try:
            deadline = time.monotonic() + DEADLINE_S
            while process.poll() is None:
                marker.verify()
                require(not os.path.lexists(root / 'STOP-PILOT'), 'operator_stop')
                require(time.monotonic() < deadline, 'security_load_scheduler_timeout')
                require(shutil.disk_usage(root).free >= 5 * GIB, 'disk_headroom_low')
                for path in folder.iterdir():
                    require(path.stat().st_size < 16 * MIB, 'security_load_scheduler_output_budget')
                time.sleep(.5)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
    require(process.returncode == 0 and (folder / 'stderr.log').stat().st_size == 0,
            'security_load_scheduler_exit')
    phases = verify_records(json_lines(folder / 'slots.jsonl'), json_lines(folder / 'k6-raw.jsonl'), run_id)
    verify_sources()
    report = {'kind': 'security_load_zero_http_qualification', 'result': 'PASS', 'run_id': run_id,
              'design_sha256': DESIGN_SHA, 'scheduler_sha256': SCRIPT_SHA, 'k6_sha256': K6_SHA,
              'phases': phases, 'total_iterations': 270, 'http_requests': 0,
              'total_vus_cap': 4, 'capacity_candidate': capacity,
              'live_lifecycle_verified': False, 'topology_verified': False,
              'workload_authorized': False}
    write_json(folder / 'summary.json', report)
    seal(folder)
    verify_seal(folder)
    disk_check(root)
    backup = USB / run_id
    require(not os.path.lexists(backup), 'security_load_scheduler_backup_exists')
    shutil.copytree(folder, backup)
    verify_seal(backup)
    require(safe_file(backup / 'SHA256SUMS').read_bytes() == safe_file(folder / 'SHA256SUMS').read_bytes(),
            'security_load_scheduler_backup_seal')
    marker.release(closed=True, restored=True)  # No Development mutation by this probe.
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zero-http-probe', action='store_true', required=True)
    parser.parse_args()
    try:
        print(json.dumps(probe(), indent=2))
        return 0
    except (SafetyError, OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        print('DENIED: ' + (str(exc) if isinstance(exc, SafetyError) else type(exc).__name__))
        print('Preserve evidence and marker if created; no automatic retry.')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
