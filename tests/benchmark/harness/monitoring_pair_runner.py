"""One fixed MON-P1 benign matched pair; no other workload or automatic retry."""

import argparse
from collections import Counter
from dataclasses import asdict
import hashlib
import json
import os
import re
import shutil
from statistics import mean
import subprocess
import time

from e1_evidence import collect_attempts, json_lines, reconcile_main, safe_file
from evidence_manifest import _inventory, manifest_bytes, process_client_evidence, seal
from fresh_state_acceptance import (
    REFERENCE_DB, benchmark_rows, check_attachments, compose_args, fixture_readback,
    generator_idle, inspect_volume, new_id, port_open, validate_service, verify_volume_set,
    validate_previous_container,
    volume_inventory, wait_healthy, write_json,
)
from lab_tls import TLS_ROOT, verify_lab
from main_native import arguments, native_inspect, source_digest
from main_plan import selected_pair, digest
from main_runner import verify_live_source
import monitoring_contract as contract
import monitoring_runtime as runtime
from pilot_recovery import PROM_ID
from pilot_runner import (
    DevelopmentSession, Pilot, PROBE_SHA, checked_source, execute_short, k6_command,
    source_probe, trust_receipt, verified_health, development_rows, task_action,
)
from resource_collector import Watchdog, meminfo, windows_preflight_sample
from runtime_inspector import APPROVED_ROOT, BENCHMARK_ROOT, ROOT, Docker, inspect_redis, normalize
from safety_guards import (
    APP_V3, APP_V3_COMMAND, GATEWAY_V2, GIB, MIB, PROJECT, E1Plan, SafetyError, app_identity, gateway_identity,
    require, validate_runtime, volume_name,
)
from safety_state import RunMarker, validate_evidence_root
from security_load_handoff import USB, disk_check, idle, read_json, verify_archive, verify_sources
from security_load_e2_first import private_env_sha
from security_load_live_review import AUDIT_PATH, audit_tar_metadata, read_audit_tar
from state_preparation import (
    REFERENCE_VOLUME, compose_override, disposable_purposes, validate_created_volumes,
    validate_new_volume_names, validate_redis_state, validate_reference_volume,
)
from waf_live_contract import ACCESS_FIELDS


PAIR = 'MON-P1'
REFERENCE = 'L2-P1'
DESIGN_SHA = 'beba0e283f985c88899d63af925e108041d968a5a7bd06c995461dad1c439d93'
RUNTIME_SHA = '12a84d460cdd13979e410908fa5e0a8fdc07028aaea06e5e5da60d09ad49a371'
ORDER = ('OFF', 'ON')
MIN_MEASUREMENT_SAMPLES = 20
MAX_MEASUREMENT_GAP_S = 10
SETTLE_S = 25
RECOVERY_BATCH = '20261206T145420Z-7f2428c7533e4045'
RECOVERY_RUN = '20261206T145444Z-b265fe6e420b44df'
RECOVERY_EPOCH = '4a1ebd28d2060d4b83073f6a183d4a14546a5ea7'
RECOVERY_SEAL = 'c69e25ba7dec908c48be571d09e93e1412190d882c3afd4171d102ad1a53e595'
FAILED_INVENTORY = '94b43bdea527f40c76e24abc988d86ce2a390bee6a9ade43c114259c0b820b76'
FAILED_RUNNER = '66ca3511ee79efb102bdcad4b51436280eb76c9d41f0d7bf9ec6d688acaf180f'
IDLE_MIN_SAMPLES = 5
IDLE_MAX_ACQUISITION_S = 5
IDLE_MAX_GAP_S = 6
TIMING_REASONS = frozenset({'stale_sample', 'sample_gap', 'initial_resource_sample_timeout',
                            'consecutive_missing_samples', 'monitor_idle_timing',
                            'monitor_launch_timing'})


def verify_design_sources():
    require(digest(contract.design()) == DESIGN_SHA, 'monitor_design_changed')
    require(source_digest(BENCHMARK_ROOT / 'harness/monitoring_runtime.py') == RUNTIME_SHA
            and source_digest(BENCHMARK_ROOT / 'harness/monitoring_contract.py') == runtime.CONTRACT_SHA,
            'monitor_adapter_changed')
    contract.verify_source_files(ROOT)
    require(verify_live_source() == contract.LIVE_SCRIPT_SHA, 'monitor_live_script_changed')
    return source_digest(BENCHMARK_ROOT / 'harness/monitoring_pair_runner.py')


def recovery_identity(report, failed, chain, receipt):
    """Link the pinned recovery disposition to the historical P3 chain."""
    expected = {'kind': 'mon_p1_stale_idle_recovery', 'batch_id': RECOVERY_BATCH,
                'run_id': RECOVERY_RUN, 'reason': 'stale_sample', 'measurement_started': False,
                'historical_predecessor': runtime.P3, 'predecessor_retained': False,
                'result': 'PASS', 'development_restoration': 'PASS', 'backup_restore': 'PASS',
                'runtime_owner_verified': True, 'failed_inventory_sha256': FAILED_INVENTORY,
                'redis_epoch': RECOVERY_EPOCH, 'previous_epoch_count': 39,
                'workload_authorized': False, 'monitoring_overhead_evaluated': False}
    require(all(type(report.get(k)) is type(v) and report[k] == v for k, v in expected.items()),
            'monitor_recovery_disposition')
    epochs = chain['epochs']
    require(len(epochs) == len(set(epochs)) == 38 and RECOVERY_EPOCH not in epochs
            and report['previous_epochs'] == epochs + [RECOVERY_EPOCH], 'monitor_recovery_epochs')
    context = ('historical_sources', 'gateway_candidate', 'app_candidate', 'tls', 'trust',
               'private_env_sha256', 'development_ids')
    require(all(failed[k] == chain['preflight'][k] for k in context)
            and failed['previous_epochs'] == epochs and failed['runner_sha256'] == FAILED_RUNNER
            and failed['design_sha256'] == DESIGN_SHA and failed['workload_authorized'] is False
            and all(failed['predecessor'][k] == v for k, v in chain['owner'].items())
            and failed['fixture'] == chain['runtime']['fixture'] == receipt['fixture'],
            'monitor_recovery_chain')
    owner = report['final_ownership']
    require(owner['run_id'] == receipt['run_id'] == RECOVERY_RUN
            and owner['images'] == chain['owner']['images']
            and owner['owners'] == {'redis': RECOVERY_RUN, 'gateway': RECOVERY_RUN}
            and owner['prometheus'] is None and owner['stopped_prometheus_id'] == PROM_ID
            and receipt['arm'] == 'B' and receipt['workload_authorized'] is False
            and receipt['redis_before_app']['run_id'] == receipt['redis_after_app']['run_id']
            == RECOVERY_EPOCH, 'monitor_recovery_owner')
    validate_created_volumes(E1Plan('B', 'L2', purpose='main'), RECOVERY_RUN, receipt['volumes'])
    return owner


def recovered_handoff(docker, root):
    chain = runtime.p3_archives(docker, root)
    name = 'recovery-' + RECOVERY_BATCH
    for base in (root, USB):
        verify_archive(base / name, RECOVERY_SEAL)
        folder = base / RECOVERY_BATCH
        require(not os.path.lexists(folder / 'SHA256SUMS'), 'monitor_failed_batch_has_seal')
        snapshot = manifest_bytes(_inventory(folder, 4 * GIB))
        require(hashlib.sha256(snapshot).hexdigest() == FAILED_INVENTORY,
                'monitor_failed_inventory_changed')
    folder = root / RECOVERY_BATCH
    report = read_json(root / name / 'recovery.json')
    failed = read_json(folder / 'preflight.json')
    receipt = read_json(folder / 'OFF/runtime-acceptance.json')
    require(read_json(folder / 'failure.json') == {'reason': 'stale_sample', 'completed': [],
            'workload_authorized': False}, 'monitor_recovered_failure_changed')
    owner = recovery_identity(report, failed, chain, receipt)
    for service, cid in owner['container_ids'].items():
        require(read_json(folder / 'OFF' / f'owned-start-{service}.json') == {
            'service': service, 'container_id': cid, 'image_id': owner['images'][service],
        }, 'monitor_recovered_journal')
    require(verify_closed_owner(docker, owner, receipt, failed,
                {v['Name']: v for v in receipt['volumes'].values()}), 'monitor_recovered_runtime')
    require(verify_lab() == failed['tls'] and trust_receipt(failed['tls']) == failed['trust'],
            'monitor_recovered_tls')
    require(private_env_sha() == failed['private_env_sha256'], 'monitor_recovered_environment')
    return {'kind': 'monitor_stale_recovery_handoff', 'batch_id': RECOVERY_BATCH,
            'run_id': RECOVERY_RUN, 'receipt_seal_sha256': RECOVERY_SEAL,
            'archives_verified': True, 'runtime_owner_verified': True, 'development_ready': True,
            'owner': owner, 'previous_epochs': report['previous_epochs'], 'previous_epoch_count': 39,
            'source_fingerprints_lf': chain['source_fingerprints_lf'], 'workload_authorized': False}


def predecessor_evidence(root, handoff, own_sha):
    failed = root / RECOVERY_BATCH
    pf = read_json(failed / 'preflight.json')
    rt = read_json(failed / 'OFF/runtime-acceptance.json')
    require(handoff['batch_id'] == RECOVERY_BATCH and handoff['run_id'] == RECOVERY_RUN
            and handoff['receipt_seal_sha256'] == RECOVERY_SEAL, 'monitor_recovery_handoff_identity')
    return {**{k: pf[k] for k in ('historical_sources', 'gateway_candidate', 'app_candidate',
                                'tls', 'trust', 'private_env_sha256', 'development_ids')},
            'predecessor': {**handoff['owner'], 'gateway_lab_tls': True, 'gateway_variant': GATEWAY_V2,
                            'app_variant': APP_V3}, 'previous_epochs': handoff['previous_epochs'],
            'handoff': handoff, 'fixture': rt['fixture'], 'runner_sha256': own_sha,
            'design_sha256': DESIGN_SHA, 'workload_authorized': False}


def idle_timing(rows):
    times = [r.get('monotonic') for r in rows]
    durations = [r.get('duration_s') for r in rows]
    valid = all(r.get('phase') == 'idle' and 'policy_sample' in r
                and not r.get('policy_rejected') and not r.get('missing')
                and r.get('acquisition_contract') == 'MON-ACQUISITION-v2' for r in rows)
    numeric = all(contract.number(x) for x in times + durations)
    gaps = [b - a for a, b in zip(times, times[1:])] if numeric else []
    passed = (valid and numeric and len(rows) >= IDLE_MIN_SAMPLES
              and max(durations, default=float('inf')) <= IDLE_MAX_ACQUISITION_S
              and all(0 < g <= IDLE_MAX_GAP_S for g in gaps))
    components = {}
    for row in rows:
        for name, value in row.get('component_duration_s', {}).items():
            if contract.number(value):
                components[name] = max(components.get(name, 0), value)
    return {'passed': passed, 'records': len(rows), 'component_max_s': components,
            'max_duration_s': max(durations, default=None) if numeric else None,
            'max_gap_s': max(gaps, default=None), 'measurement_started': False,
            'workload_authorized': False}


def memory_mib(value):
    match = re.fullmatch(r'\s*([0-9]+(?:\.[0-9]+)?)\s*(B|KiB|MiB|GiB|TiB)\s*', value)
    require(match is not None, 'monitor_memory_unit')
    return float(match[1]) * {'B': 2**-20, 'KiB': 2**-10, 'MiB': 1,
                              'GiB': 1024, 'TiB': 1024**2}[match[2]]


def measurement_bounds(folder, run_id, timeline):
    starts, ends = collect_attempts(json_lines(folder / 'request-outcomes.jsonl'), 'B', run_id,
                                    schedule=selected_pair(REFERENCE)['schedule'])
    origins = {p: {r['scenario_start_ms'] for (phase, _), r in starts.items() if phase == p}
               for p in ('warmup', 'measurement')}
    require(all(len(v) == 1 for v in origins.values()), 'monitor_phase_origin')
    warm, measure = (next(iter(origins[p])) / 1000 for p in ('warmup', 'measurement'))
    require(timeline['generator_start_utc_s'] <= warm <= measure
            and measure + 120 <= timeline['settle_end_utc_s'], 'monitor_capture_bounds')
    require(all((warm if p == 'warmup' else measure) <= r['start_ms'] / 1000
                < (measure if p == 'warmup' else measure + 120)
                for (p, _), r in starts.items()), 'monitor_cross_phase')
    require(all(r['start_ms'] <= r['end_ms']
                and r['end_ms'] / 1000 <= timeline['generator_end_utc_s'] for r in ends.values()),
            'monitor_completion_horizon')
    return warm, measure, measure + 120


def resource_review(rows, ids, treatment, start, end, drain):
    require(bool(rows), 'monitor_no_samples')
    valid = [r for r in rows if 'policy_sample' in r and not r.get('policy_rejected')]
    require(all(r['treatment'] == treatment and r['vm_total_bytes'] == 4107378688
                and r['vm_cpus'] == 2 for r in valid), 'monitor_sample_context')
    values = {name: {'cpu': [], 'ram': []} for name in ids}
    selected = [r for r in valid if r['phase'] == 'warmup_measurement_drain'
                and start <= r['utc_epoch_s'] - r['duration_s'] and r['utc_epoch_s'] <= end]
    for r in selected:
        require(len(r['docker_stats']) == len(ids)
                and {s['ID'] for s in r['docker_stats']} == set(ids.values()), 'monitor_stats_ids')
        for s in r['docker_stats']:
            name = next(n for n, cid in ids.items() if cid == s['ID'])
            cpu = float(s['CPUPerc'].removesuffix('%'))
            ram = memory_mib(s['MemUsage'].split('/')[0])
            require(contract.number(cpu) and contract.number(ram), 'monitor_sample_value')
            values[name]['cpu'].append(cpu)
            values[name]['ram'].append(ram)
    times = [r['utc_epoch_s'] - r['duration_s'] for r in selected]
    gaps = [b-a for a, b in zip([start] + times, times + [end])]
    cadence = len(times) >= MIN_MEASUREMENT_SAMPLES and all(
        0 <= x <= MAX_MEASUREMENT_GAP_S for x in gaps)
    ok = len(valid) == len(rows) and cadence
    obs = [r['scrape_observation'] for r in valid]
    require(all((v is None) == (treatment == 'OFF') for v in obs), 'monitor_scrape_treatment')
    coverage = None if treatment == 'OFF' else contract.scrape_coverage(
        obs, measurement_start=start, measurement_end=end, drain_end=max(end, drain))
    return {'resource_samples_valid': ok, 'records': len(rows), 'valid_records': len(valid),
            'measurement_samples': len(selected), 'max_window_gap_s': max(gaps),
            'warnings': sum(bool(r.get('warnings')) for r in valid),
            'services': {n: {'cpu_mean': mean(v['cpu']), 'ram_mean_mib': mean(v['ram'])}
                         for n, v in values.items()} if selected else {},
            'scrape_coverage': coverage,
            'scrape_coverage_minimum_met': None if coverage is None else coverage['coverage_minimum_met'],
            'measurement_clock': 'client scenario origin; host sample wall approximation',
            'cross_source_clock_provenance_verified': False,
            'collection_max_s': max((r['duration_s'] for r in valid), default=None),
            'windows_min_mib': min((r['policy_sample']['windows_available'] / MIB
                                    for r in valid), default=None),
            'vm_min_mib': min((r['policy_sample']['vm_available'] / MIB
                               for r in valid), default=None),
            'tsdb_max_bytes': max((r['prometheus_storage_bytes'] for r in valid), default=None)
            if treatment == 'ON' else None}


def terminal_review(rows, report):
    require(all(set(r) == ACCESS_FIELDS and r['schema_version'] == 3 for r in rows),
            'monitor_terminal_schema')
    require(len({r['request_id'] for r in rows}) == len(rows), 'monitor_terminal_duplicate')
    main = [r for r in rows if r['route_class'] == 'main']
    counts = Counter(str(r['status']) for r in main)
    expected = Counter()
    for group in report['phases'].values():
        expected.update(group['status_counts'])
    return {'main_records': len(main), 'status_counts': dict(counts),
            'status_counts_consistent': counts == expected,
            'main_http200_pass_none': sum(r['status'] == 200 and r['action'] == 'pass'
                                         and r['reason'] == 'none' for r in main),
            'request_level_join_verified': False}


class MonitoringPair(Pilot):
    """Reuse core lifecycle; extend only the explicit expected new TSDB and ON hook."""

    def __init__(self, docker, marker, directory, evidence):
        super().__init__(docker, marker, directory, evidence)
        self.previous_epochs = list(evidence['previous_epochs'])
        self.treatment = None
        self.prom_volume = None
        self.prom_owner = None
        self.completed = []
        self.closed_volumes = {}
        self.summaries = {}
        self.context = digest({k: evidence[k] for k in ('fixture', 'tls', 'trust', 'design_sha256',
                                                        'private_env_sha256', 'runner_sha256')})

    def guard(self):
        rows = super().guard()
        require(private_env_sha() == self.evidence['private_env_sha256']
                and source_digest(BENCHMARK_ROOT / 'harness/monitoring_pair_runner.py') ==
                self.evidence['runner_sha256'], 'monitor_runner_context_changed')
        return rows

    def make_plan(self, arm):
        require(arm == 'B', 'monitor_b_only')
        return E1Plan('B', 'L2', purpose='main')

    def run_folder(self, arm):
        require(arm == 'B' and self.treatment in ORDER, 'monitor_folder')
        return self.directory / self.treatment

    def record_owned_start(self, service, row):
        require(service not in self.active, 'monitor_duplicate_start')
        write_json(self.run_folder('B') / f'owned-start-{service}.json',
                   {'service': service, 'container_id': row['Id'], 'image_id': row['Image']})
        self.active[service] = row['Id']

    def start_prometheus(self, plan, run_id, folder, config, running):
        rows = self.guard()
        old = benchmark_rows(rows)['prometheus']
        require(old['Id'] == PROM_ID and old['Image'] == contract.PROM_IMAGE
                and old['State']['Status'] == 'exited' and old['State']['ExitCode'] == 0
                and old['State']['OOMKilled'] is False and old['RestartCount'] == 0
                and not port_open(19090), 'monitor_original_prometheus')
        require(normalize(old).mounts == tuple(sorted((
            ('bind', '', '/etc/prometheus/prometheus.yml', False),
            ('volume', PROJECT + '_prometheus_data', '/prometheus', True)))), 'monitor_original_mounts')
        check_attachments(rows, {PROJECT + '_prometheus_data':
                                self.original_metadata[PROJECT + '_prometheus_data']},
                          {PROJECT + '_prometheus_data': old['Id']})
        spec = contract.validate_fresh_volume(run_id, volume_inventory(self.docker),
                                               [m.get('Name', '') for r in rows for m in r['Mounts']],
                                               inventory_complete=True)
        override = folder / 'compose.monitor.json'
        value = self.run_override(plan, run_id)
        value['volumes']['prometheus_data'] = spec
        write_json(override, value)
        compose = compose_args('B', override) + ['--profile', 'monitoring']
        resolved = json.loads(self.docker.call(*compose, 'config', '--format', 'json'))
        require(resolved['name'] == PROJECT and resolved['volumes']['prometheus_data']['name'] == spec['name']
                and all(resolved['services'][n] == config[n] for n in contract.CORE)
                and resolved['services']['prometheus']['image'] == contract.PROM_REF
                and resolved['services']['prometheus']['command'] == contract.COMMAND,
                'monitor_resolved_treatment')
        self.marker.verify()
        self.docker.call(*compose, 'up', '--no-start', '--no-deps', '--force-recreate',
                         '--no-build', '--pull', 'never', 'prometheus', timeout=90)
        rows = self.guard()
        row = benchmark_rows(rows)['prometheus']
        require(row['Id'] != old['Id'] and {r['Id'] for r in rows if r['State']['Running']}
                == {v['Id'] for v in running.values()}, 'monitor_unexpected_start')
        volume = inspect_volume(self.docker, spec['name'])
        contract.validate_prometheus(row, run_id, volume, ROOT / 'prometheus/prometheus.yml',
                                     running=False, expected_id=row['Id'])
        check_attachments(rows, {volume['Name']: volume}, {volume['Name']: row['Id']})
        self.prom_volume = volume
        self.record_owned_start('prometheus', row)
        self.marker.verify()
        self.docker.call('container', 'start', row['Id'], timeout=60)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            self.guard()
            current = self.docker.inspect('container', 'inspect', row['Id'])[0]
            contract.validate_prometheus(current, run_id, volume, ROOT / 'prometheus/prometheus.yml',
                                         running=True, expected_id=row['Id'])
            self.check_memory(running['redis']['Id'])
            try:
                payload, acquired = runtime.target_payload()
                obs = contract.scrape_observation(payload, acquired_at=acquired,
                    epoch_start=contract.epoch_seconds(current['State']['StartedAt']))
            except (OSError, SafetyError, ValueError, KeyError, TypeError):
                time.sleep(2)
                continue
            write_json(folder / 'prometheus-ready.json', obs)
            return {**running, 'prometheus': current}
        raise SafetyError('monitor_prometheus_readiness_timeout')

    def check_memory(self, redis_id):
        require(windows_preflight_sample()['available_mib'] >= 1536, 'monitor_windows_floor')
        vm = meminfo(self.docker.call('exec', redis_id, 'cat', '/proc/meminfo', timeout=5), 4107378688)
        require(vm >= 768 * MIB, 'monitor_vm_floor')

    def before_stop(self, plan, run_id, folder, config, running, result):
        require(self.active == {n: r['Id'] for n, r in running.items()}
                and result['fixture'] == self.evidence['fixture'], 'monitor_core_identity')
        tls = self.evidence['tls']
        write_json(folder / 'health-tls.json', verified_health('B', tls))
        require(verify_lab() == tls and trust_receipt(tls) == self.evidence['trust'], 'monitor_tls')
        records = execute_short(checked_source('k6/tls_probe.js', PROBE_SHA), folder / 'tls-probe', probe=True)
        require(len(records) == 1, 'monitor_tls_probe_count')
        probe = json.loads(records[0])
        require(probe == {'event': 'tls_probe', 'status': 200, 'protocol': 'HTTP/1.1',
                          'tls_version': probe.get('tls_version'), 'healthy': True}
                and probe['tls_version'] in ('tls1.2', 'tls1.3'), 'monitor_tls_probe')
        self.snapshot(plan, run_id, config, set(running))
        self.check_memory(running['redis']['Id'])
        require(not port_open(19090), 'monitor_port_before_treatment')
        verify_volume_set(self.docker, self.guard(), plan, run_id, running)
        if self.treatment == 'ON':
            running = self.start_prometheus(plan, run_id, folder, config, running)
        collector = runtime.MonitoringCollector(self, run_id, config, running,
                    result['redis_after_app']['run_id'], folder, self.treatment, self.prom_volume)
        collector.verify_runtime()
        write_json(folder / 'monitoring-runtime.json', {
            'treatment': self.treatment, 'container_ids': collector.ids,
            'started_at': collector.started_at, 'prometheus_volume': self.prom_volume,
            'images': {n: r['Image'] for n, r in running.items()},
            'workload_authorized': False})
        generator_idle()
        write_json(folder / 'native-inspect.json', native_inspect(REFERENCE, 'B', run_id,
                                                                 workload=True, live=True))
        measured = self.measurement(run_id, folder, collector, tls)
        if measured is not None:
            self.metrics(folder, self.active['gateway'], 'after')
        collector.verify_runtime()
        verify_volume_set(self.docker, self.guard(), plan, run_id,
                          {n: running[n] for n in contract.CORE})
        if self.treatment == 'ON':
            self.stop_prometheus(run_id, running['prometheus'])
        _, final, _ = self.snapshot(plan, run_id, config, set(contract.CORE))
        require(all(final[n]['Id'] == self.active[n] and final[n]['State']['StartedAt'] ==
                    running[n]['State']['StartedAt'] for n in final), 'monitor_core_changed')
        fixture = fixture_readback(self.docker, final)
        require(fixture == result['fixture'], 'monitor_fixture_changed')
        write_json(folder / 'fixture-after.json', fixture)
        if measured is not None:
            self.reports['B'] = process_client_evidence(folder, 'B', run_id, exit_code=measured,
                                                       pair_id=REFERENCE)

    def measurement(self, run_id, folder, collector, tls):
        timeline = {}
        # Complete expensive source/TLS/environment checks before the idle freshness clock.
        generator_idle()
        require(verify_design_sources() == self.evidence['runner_sha256'], 'monitor_source_changed')
        verify_sources(ROOT, self.evidence['historical_sources'])
        require(verify_lab() == tls and trust_receipt(tls) == self.evidence['trust'], 'monitor_launch_tls')
        self.guard()
        with (folder / 'resources.jsonl').open('x', encoding='utf-8', newline='\n') as handle:
            watchdog = Watchdog(collector, handle)
            try:
                watchdog.run_phase('idle', 30)
                gate = idle_timing(list(json_lines(folder / 'resources.jsonl')))
                require(gate['passed'], 'monitor_idle_timing')
                self.metrics(folder, self.active['gateway'], 'before')
                generator_idle()
                require(verify_design_sources() == self.evidence['runner_sha256'], 'monitor_source_changed')
                verify_sources(ROOT, self.evidence['historical_sources'])
                sample, detail = collector.collect()
                watchdog.accept_sample('launch_gate', sample, detail, time.monotonic())
                require(detail['duration_s'] <= IDLE_MAX_ACQUISITION_S, 'monitor_launch_timing')
                require(sample.windows_available >= 1536 * MIB and sample.vm_available >= 768 * MIB,
                        'monitor_launch_memory_floor')
                watchdog.policy.check_freshness()
                self.marker.verify()
                args, env = k6_command(BENCHMARK_ROOT / 'k6/e1_main_live.js', folder)
                args[-1:-1] = ['--env', 'ASG_E1_EXECUTE=GUARDED_MAIN', *arguments(REFERENCE, 'B', run_id)]
                watchdog.policy.check_freshness()
            except SafetyError as exc:
                if str(exc) not in TIMING_REASONS:
                    raise
                handle.flush()
                gate = idle_timing([r for r in json_lines(folder / 'resources.jsonl') if r.get('phase') == 'idle'])
                write_json(folder / 'idle-admission.json', {**gate, 'passed': False, 'reason': str(exc)})
                # No main process was launched. Exact-ID closure and restoration remain mandatory.
                return None
            write_json(folder / 'idle-admission.json', {**gate, 'launch_sample_duration_s': detail['duration_s']})
            self.marker.verify()
            watchdog.policy.check_freshness()
            timeline['generator_start_utc_s'] = time.time()
            with (folder / 'k6-stdout.log').open('xb') as out, (folder / 'k6-stderr.log').open('xb') as err:
                process = subprocess.Popen(args, env=env, stdout=out, stderr=err, shell=False)
                try:
                    watchdog.run_phase('warmup_measurement_drain', 240, process)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=10)
            timeline['generator_end_utc_s'] = time.time()
            watchdog.run_phase('settle', SETTLE_S)
            timeline['settle_end_utc_s'] = time.time()
        write_json(folder / 'timeline.json', timeline)
        return process.returncode

    def stop_prometheus(self, run_id, row):
        self.marker.verify()
        cid = self.active['prometheus']
        require(row['Id'] == cid, 'monitor_stop_id')
        current = self.docker.inspect('container', 'inspect', cid)[0]
        require(current['State']['StartedAt'] == row['State']['StartedAt'], 'monitor_stop_epoch')
        contract.validate_prometheus(current, run_id, self.prom_volume, ROOT / 'prometheus/prometheus.yml',
                                     running=True, expected_id=cid)
        self.docker.call('container', 'stop', '--timeout', '60', cid, timeout=75)
        current = self.docker.inspect('container', 'inspect', cid)[0]
        contract.validate_prometheus(current, run_id, self.prom_volume, ROOT / 'prometheus/prometheus.yml',
                                     running=False, expected_id=cid)
        require(current['State']['StartedAt'] == row['State']['StartedAt'] and not port_open(19090),
                'monitor_prometheus_close')
        self.prom_owner = {'container_id': cid, 'started_at': current['State']['StartedAt'],
                           'volume': self.prom_volume, 'run_id': run_id, 'image_id': contract.PROM_IMAGE}
        write_json(self.run_folder('B') / 'prometheus-stopped.json', self.prom_owner)
        del self.active['prometheus']

    def after_stop(self, plan, run_id, folder, stopped):
        require(set(self.active) == set(contract.CORE) and all(
            stopped[n]['Id'] == cid and stopped[n]['State']['Status'] == 'exited'
            and stopped[n]['State']['OOMKilled'] is False and stopped[n]['RestartCount'] == 0
            for n, cid in self.active.items()), 'monitor_close_core')
        cid = self.active['gateway']
        self.docker.call('cp', cid + ':/usr/local/openresty/nginx/logs/security.v2.json.log',
                         str(folder / 'security.v2.json.log'), timeout=30)
        receipt = {'run_id': run_id, 'container_id': cid, 'source_path': AUDIT_PATH,
                   'volume': volume_name(run_id, 'gateway_audit'), 'raw_exported': False}
        try:
            receipt.update(audit_tar_metadata(read_audit_tar(cid)))
        except (SafetyError, OSError, subprocess.TimeoutExpired):
            receipt.update(state='UNAVAILABLE', bytes=None, sha256=None)
        current_rows = self.guard()
        current = benchmark_rows(current_rows)['gateway']
        require(current['Id'] == cid and current['State']['Status'] == 'exited'
                and current['State']['StartedAt'] == stopped['gateway']['State']['StartedAt'],
                'monitor_audit_owner')
        meta = inspect_volume(self.docker, receipt['volume'])
        check_attachments(current_rows, {meta['Name']: meta}, {meta['Name']: cid})
        write_json(folder / 'audit-source-receipt.json', receipt)
        self.owners = {'redis': run_id, 'gateway': run_id}
        self.predecessor_ids = dict(self.active)
        self.predecessor_started = {n: stopped[n]['State']['StartedAt'] for n in self.active}
        write_json(folder / 'final-ownership.json', {'run_id': run_id, 'owners': self.owners,
                   'container_ids': self.predecessor_ids, 'started_at': self.predecessor_started,
                   'images': self.images, 'prometheus': self.prom_owner,
                   'stopped_prometheus_id': stopped['prometheus']['Id'],
                   'stopped_prometheus_started_at': stopped['prometheus']['State']['StartedAt']})
        self.active = {}
        self.previous_gateway_variant = self.gateway_variant
        self.previous_app_variant = self.app_variant
        self.gateway_lab_tls = True

    def stop_owned_after_failure(self):
        self.marker.verify()
        cid = self.active.get('prometheus')
        if cid:
            row = self.docker.inspect('container', 'inspect', cid)[0]
            require(row['Id'] == cid and row['Config']['Labels']['com.docker.compose.project'] == PROJECT
                    and row['Config']['Labels']['com.docker.compose.service'] == 'prometheus',
                    'monitor_abort_identity')
            if row['State']['Running']:
                self.docker.call('container', 'stop', '--timeout', '10', cid, timeout=25)
        super().stop_owned_after_failure()

    def arm(self, arm):
        # Core preparation and exact-ID closure copied from Acceptance.arm.
        require(arm == "B" and self.treatment in ORDER, "monitor_b_only")
        generator_idle()
        print(f"Preparing Group {arm}", flush=True)
        plan = self.make_plan(arm)
        run_id = new_id()
        folder = self.run_folder(arm)
        folder.mkdir(exist_ok=False)
        rows = self.guard()
        services = benchmark_rows(rows)
        require(not any(row["State"]["Running"] for row in rows), "containers_must_be_stopped")
        owner_by_key = {"mysql_data": "db", "redis_data": "redis", "gateway_logs": "gateway",
                        "gateway_audit": "gateway", "prometheus_data": "prometheus"}
        original_owners = {name: services[owner_by_key[name.removeprefix(PROJECT + "_")]]["Id"]
                           for name in self.original_metadata
                           if owner_by_key[name.removeprefix(PROJECT + "_")] in services}
        check_attachments(rows, self.original_metadata, original_owners)
        require(not port_open(18000) and not port_open(18443), "benchmark_port_already_open")
        validate_new_volume_names(plan, run_id, existing_names=tuple(volume_inventory(self.docker)),
                                  attached_names=tuple(m.get("Name", "") for r in rows for m in r["Mounts"]),
                                  inventory_complete=True)
        override = folder / "compose.run.json"
        write_json(override, self.run_override(plan, run_id))
        compose = compose_args(arm, override)
        resolved = json.loads(self.docker.call(*compose, "config", "--format", "json"))
        config = resolved["services"]
        require(resolved["name"] == PROJECT, "resolved_project_mismatch")
        require(config["app"]["image"] == app_identity(self.app_variant)[0],
                "resolved_app_image_mismatch")
        if self.app_variant == APP_V3:
            require(config["app"]["command"] == list(APP_V3_COMMAND),
                    "resolved_app_command_mismatch")
        if arm == "B":
            require(config["gateway"]["image"] == gateway_identity(self.gateway_variant)[0],
                    "resolved_gateway_image_mismatch")
        for key, spec in compose_override(plan, run_id)["volumes"].items():
            require(resolved["volumes"][key]["name"] == spec["name"], "resolved_volume_mismatch")
        require(resolved["volumes"]["mysql_data"]["name"] == REFERENCE_VOLUME, "resolved_db_volume_mismatch")
        db = services["db"]
        require(db["Id"] == REFERENCE_DB, "canonical_db_container_changed")
        validate_service(db, "db", arm, run_id, self.images, config["db"], running=False)
        verify_volume_set(self.docker, rows, plan, run_id, {"db": db})
        self.marker.verify()
        self.record_owned_start("db", db)
        self.docker.call("container", "start", db["Id"], timeout=60)
        wait_healthy(self.docker, db["Id"])
        redis_id = self.create_start(plan, run_id, config, compose, "redis", {"db"})
        self.snapshot(plan, run_id, config, {"db", "redis"})
        print(f"Group {arm}: Redis started; checking empty keyspace", flush=True)
        fresh = inspect_redis(self.docker, redis_id)
        require(set(fresh.key_counts) == set(range(16)), "fresh_database_count")
        validate_redis_state(fresh, previous_run_ids=tuple(self.previous_epochs))
        write_json(folder / "redis-before-app.json", asdict(fresh))
        self.create_start(plan, run_id, config, compose, "app", {"db", "redis"})
        names = {"db", "redis", "app"}
        if arm == "B":
            self.create_start(plan, run_id, config, compose, "gateway", names)
            names = names | {"gateway"}
        _, running, created = self.snapshot(plan, run_id, config, names)
        validate_created_volumes(plan, run_id, created)
        own_port, other_port = (18000, 18443) if arm == "A" else (18443, 18000)
        require(port_open(own_port) and not port_open(other_port), "loopback_boundary_mismatch")
        validate_runtime(arm, run_id, tuple(normalize(r) for r in running.values()),
                         expected_images={n: self.images[n] for n in names},
                         network_member_ids=tuple(r["Id"] for r in running.values()),
                         inventory_complete=True, other_running_containers=0,
                         opposing_port_closed=True, host_binding_verified=True,
                         lab_tls=self.tls_directory_for(arm) is not None,
                         gateway_variant=self.gateway_variant, app_variant=self.app_variant)
        print(f"Group {arm}: verifying runtime and canonical fixture", flush=True)
        fixture = fixture_readback(self.docker, running)
        _, after, _ = self.snapshot(plan, run_id, config, names)
        require(all(after[n]["Id"] == running[n]["Id"] and
                    after[n]["State"]["StartedAt"] == running[n]["State"]["StartedAt"] for n in names),
                "runtime_changed_during_readback")
        state = inspect_redis(self.docker, redis_id)
        require(set(state.key_counts) == set(range(16)), "fresh_database_count")
        validate_redis_state(state, previous_run_ids=tuple(self.previous_epochs), expected_run_id=fresh.run_id)
        self.previous_epochs.append(state.run_id)
        result = {"arm": arm, "run_id": run_id, "fixture": fixture, "redis_before_app": asdict(fresh),
                  "redis_after_app": asdict(state), "services": {n: asdict(normalize(r)) for n, r in after.items()},
                  "started_at": {n: r["State"]["StartedAt"] for n, r in after.items()},
                  "volumes": created, "own_port_open": True, "opposing_port_closed": True,
                  "workload_authorized": False}
        write_json(folder / "runtime-acceptance.json", result)
        # Earlier run volumes are retained and must be detached after replacement.
        if self.closed_volumes:
            require(all(inspect_volume(self.docker, name) == meta
                        for name, meta in self.closed_volumes.items()), "monitor_old_volume_changed")
            check_attachments(self.guard(), self.closed_volumes, {})
        self.before_stop(plan, run_id, folder, config, after, result)
        for service in ("gateway", "app", "redis", "db"):
            if service not in names:
                continue
            current = benchmark_rows(self.guard())[service]
            require(current["Id"] == after[service]["Id"] and current["State"]["StartedAt"] ==
                    after[service]["State"]["StartedAt"], "stop_identity_changed")
            validate_service(current, service, arm, run_id, self.images, config[service], running=True,
                             tls_directory=self.tls_directory_for(arm),
                             gateway_variant=self.gateway_variant, app_variant=self.app_variant)
            self.docker.call("container", "stop", "--timeout", "60", current["Id"], timeout=75)
        final_rows = self.guard()
        require(not any(r["State"]["Running"] for r in final_rows), "containers_not_stopped")
        stopped = benchmark_rows(final_rows)
        require(all(stopped[n]["State"]["StartedAt"] == after[n]["State"]["StartedAt"]
                    for n in names), "monitor_closed_epoch_changed")
        exits = {n: stopped[n]["State"]["ExitCode"] for n in names}
        write_json(folder / "stopped.json", {"all_containers_stopped": True, "exit_codes": exits})
        require(all(code == 0 for code in exits.values()), "nonzero_shutdown_exit")
        require(not port_open(18000) and not port_open(18443), "benchmark_ports_not_closed")
        expected_new = {volume_name(run_id, p) for p in disposable_purposes(arm)}
        if self.treatment == "ON":
            require(self.prom_owner is not None and self.prom_volume is not None, "monitor_prom_close_missing")
            expected_new.add(self.prom_volume["Name"])
            require(inspect_volume(self.docker, self.prom_volume["Name"]) == self.prom_volume,
                    "monitor_prom_volume_changed")
            check_attachments(final_rows, {self.prom_volume["Name"]: self.prom_volume},
                              {self.prom_volume["Name"]: self.prom_owner["container_id"]})
        require(stopped["prometheus"]["Id"] == (self.prom_owner["container_id"]
                if self.treatment == "ON" else PROM_ID), "monitor_stopped_prometheus_identity")
        require(stopped["prometheus"]["State"]["Status"] == "exited"
                and stopped["prometheus"]["State"]["ExitCode"] == 0
                and not port_open(19090), "monitor_port_not_closed")
        require(volume_inventory(self.docker) == self.original_names | expected_new,
                "volume_inventory_changed_unexpectedly")
        require(all(inspect_volume(self.docker, n) == v for n, v in self.original_metadata.items()),
                "original_volume_metadata_changed")
        self.after_stop(plan, run_id, folder, stopped)
        self.closed_volumes.update({v["Name"]: v for v in created.values()})
        self.previous_run = run_id
        self.original_names = volume_inventory(self.docker)
        return result

    def run_treatment(self, treatment):
        require(len(self.completed) < 2 and treatment == ORDER[len(self.completed)]
                and not self.active, 'monitor_treatment_order')
        self.treatment = treatment
        self.prom_volume = self.prom_owner = None
        self.guard()
        require(verify_design_sources() == self.evidence['runner_sha256'], 'monitor_arm_source_changed')
        verify_sources(ROOT, self.evidence['historical_sources'])
        require(windows_preflight_sample()['available_mib'] >= 1536, 'monitor_pre_arm_floor')
        receipt = self.arm('B')
        self.completed.append(treatment)
        folder = self.run_folder('B')
        admission = read_json(folder / 'idle-admission.json')
        require(admission['passed'] is True, 'monitor_idle_admission_deferred')
        report = self.reports['B']
        replay = reconcile_main(json_lines(folder / 'request-outcomes.jsonl'),
                                json_lines(folder / 'k6-raw.jsonl'), 'B', receipt['run_id'],
                                pair_id=REFERENCE, exit_code=report['generator_exit_code'])
        require(replay == report == read_json(folder / 'client-report.json'), 'monitor_client_replay')
        timeline = read_json(folder / 'timeline.json')
        _, start, end = measurement_bounds(folder, receipt['run_id'], timeline)
        monitoring = read_json(folder / 'monitoring-runtime.json')
        resources = resource_review(list(json_lines(folder / 'resources.jsonl')), monitoring['container_ids'],
                                    treatment, start, end, timeline['generator_end_utc_s'])
        terminal = terminal_review(list(json_lines(folder / 'security.v2.json.log')), report)
        phase = report['phases']['measurement']
        latency = phase['successful_latency']['http_duration']
        result = {'pair_id': PAIR, 'treatment': treatment, 'run_id': receipt['run_id'],
                  'schedule_sha256': report['schedule_sha256'], 'matched_context': self.context,
                  'accounting_complete': report['client_accounting_complete'],
                  'full_offered_load': report['intended_load_delivered'], 'runtime_verified': True,
                  'measurement_scheduled': phase['scheduled'], 'measurement_successful': phase['successful'],
                  'warmup_successful': report['phases']['warmup']['successful'],
                  'measurement_status_counts': phase['status_counts'],
                  'measurement_transport': phase['transport'],
                  'measurement_dropped': phase['dropped_observed'],
                  'latency_ms': {k: latency[k + '_ms'] for k in ('mean', 'p50', 'p95', 'p99')},
                  'start_s': timeline['generator_start_utc_s'], 'end_s': timeline['settle_end_utc_s'],
                  'terminal': terminal, 'resources': resources,
                  'resource_samples_valid': resources['resource_samples_valid'],
                  'services': resources['services'],
                  'scrape_coverage_minimum_met': resources['scrape_coverage_minimum_met'],
                  'workload_authorized': False}
        write_json(folder / 'monitoring-summary.json', result)
        self.summaries[treatment] = result
        return result


def pair_ready(summary):
    return (summary['accounting_complete'] is True and summary['full_offered_load'] is True
            and summary['resource_samples_valid'] is True
            and summary['terminal']['status_counts_consistent'] is True
            and summary['scrape_coverage_minimum_met'] is (True if summary['treatment'] == 'ON' else None))



def verify_closed_owner(docker, owner, receipt, evidence, closed_volumes):
    """Read-only final handoff check, including the new or original stopped Prometheus."""
    rows = docker.containers()
    lab = [r for r in rows if (r['Config']['Labels'] or {}).get('com.docker.compose.project') == PROJECT]
    services = benchmark_rows(lab)
    require(set(services) == set(contract.CORE) | {'prometheus'}, 'monitor_final_inventory')
    ids = owner['container_ids']
    require(set(ids) == set(owner['started_at']) == set(contract.CORE)
            and owner['run_id'] == receipt['run_id'] and ids['db'] == REFERENCE_DB
            and owner['started_at'] == receipt['started_at']
            and set(receipt['services']) == set(contract.CORE)
            and all(receipt['services'][n]['container_id'] == ids[n]
                    and receipt['services'][n]['image_id'] == owner['images'][n] for n in ids),
            'monitor_final_owner')
    for name, row in services.items():
        state = row['State']
        require(state['Status'] == 'exited' and state['Running'] is False
                and state['ExitCode'] == 0 and state['OOMKilled'] is False
                and row['RestartCount'] == 0, 'monitor_final_stopped')
        if name == 'prometheus':
            require(row['Id'] == owner['stopped_prometheus_id'] and row['Image'] == contract.PROM_IMAGE
                    and state['StartedAt'] == owner['stopped_prometheus_started_at'],
                    'monitor_final_prometheus')
            if owner['prometheus'] is not None:
                meta = owner['prometheus']['volume']
                require(inspect_volume(docker, meta['Name']) == meta, 'monitor_final_tsdb')
                contract.validate_prometheus(row, owner['run_id'], meta, ROOT / 'prometheus/prometheus.yml',
                                             running=False, expected_id=owner['prometheus']['container_id'])
                check_attachments(rows, {meta['Name']: meta}, {meta['Name']: row['Id']})
            else:
                require(row['Id'] == PROM_ID, 'monitor_final_original_prometheus')
                meta = inspect_volume(docker, PROJECT + '_prometheus_data')
                check_attachments(rows, {meta['Name']: meta}, {meta['Name']: row['Id']})
            continue
        require(row['Id'] == ids[name] and row['Image'] == owner['images'][name]
                and state['StartedAt'] == owner['started_at'][name], 'monitor_final_core_epoch')
        if name == 'db':
            require(normalize(row).mounts == (('volume', REFERENCE_VOLUME, '/var/lib/mysql', True),),
                    'monitor_final_db_mount')
        else:
            validate_previous_container(row, name, owner['images'], owner['owners'].get(name),
                                        tls_directory=TLS_ROOT / 'server' if name == 'gateway' else None,
                                        gateway_variant=GATEWAY_V2, app_variant=APP_V3)
    reference = inspect_volume(docker, REFERENCE_VOLUME)
    validate_reference_volume(reference)
    check_attachments(rows, {REFERENCE_VOLUME: reference}, {REFERENCE_VOLUME: ids['db']})
    attached = {}
    for key, meta in receipt['volumes'].items():
        attached[meta['Name']] = ids['redis' if key == 'redis_data' else 'gateway']
    require(set(attached) <= set(closed_volumes) and
            all(inspect_volume(docker, n) == v for n, v in closed_volumes.items()),
            'monitor_final_volume_metadata')
    check_attachments(rows, closed_volumes, attached)
    require(not any(port_open(p) for p in (18000, 18443, 19090)), 'monitor_final_port')
    require({n: r['Id'] for n, r in development_rows(docker, running=True).items()}
            == evidence['development_ids'] and task_action('inspect')['state'] == 'Ready',
            'monitor_final_development')
    return True


def seal_and_copy(folder, root, marker, result):
    write_json(folder / 'summary.json', result)
    seal(folder)
    checksum = hashlib.sha256(safe_file(folder / 'SHA256SUMS').read_bytes()).hexdigest()
    disk_check(root)
    backup = USB / marker.run_id
    require(not os.path.lexists(backup), 'monitor_backup_exists')
    shutil.copytree(folder, backup)
    verify_archive(folder, checksum)
    verify_archive(backup, checksum)
    marker.release(closed=True, restored=True)
    return {**result, 'seal_sha256': checksum, 'usb_copy_verified': True, 'marker_retired': True}

def run():
    require(os.name == 'nt', 'monitor_windows_only')
    root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
    own_sha = verify_design_sources()
    idle(root)
    disk_check(root)
    docker = Docker()
    handoff = recovered_handoff(docker, root)
    evidence = predecessor_evidence(root, handoff, own_sha)
    native_inspect(REFERENCE, 'B', new_id(), workload=True, live=True)
    capacity = source_probe(docker, expected_total=4107378688)
    marker = RunMarker(root, ROOT, root, new_id())
    marker.acquire()
    folder = marker.create_run_directory()
    print(f'MON-P1 candidate evidence: {folder}', flush=True)
    runner = None
    try:
        require(recovered_handoff(docker, root) == handoff, 'monitor_handoff_changed')
        require(verify_design_sources() == own_sha, 'monitor_source_changed')
        write_json(folder / 'preflight.json', evidence)
        write_json(folder / 'capacity.json', capacity)
        write_json(folder / 'design.json', contract.design())
        dev = DevelopmentSession(docker, marker, folder)
        require(dev.ids == evidence['development_ids'], 'monitor_dev_identity')
        dev.stop()
        result = {'kind': 'monitor_pair_candidate_v1', 'batch_id': marker.run_id, 'pair_id': PAIR,
                  'design_sha256': DESIGN_SHA, 'workload_authorized': False,
                  'experimental_validity': 'pending_review', 'monitoring_overhead_evaluated': False}
        # No Benchmark state has changed yet: a failed host floor permits verified restoration.
        if windows_preflight_sample()['available_mib'] < 1536:
            dev.restore()
            require(recovered_handoff(docker, root) == handoff, 'monitor_deferred_owner_changed')
            require(verify_design_sources() == own_sha, 'monitor_deferred_source_changed')
            result.update(result='DEFERRED', reason='monitor_post_stop_floor',
                          completed_treatments=[], runs={}, development_restoration='PASS',
                          runtime_owner_verified=True, retained_predecessor=RECOVERY_BATCH)
            return seal_and_copy(folder, root, marker, result)
        runner = MonitoringPair(docker, marker, folder, evidence)
        try:
            off = runner.run_treatment('OFF')
            if pair_ready(off) and windows_preflight_sample()['available_mib'] >= 1536:
                runner.run_treatment('ON')
        except (SafetyError, OSError, ValueError, KeyError, TypeError) as exc:
            # Only a completed exact-ID arm with no active runtime may take the closed-review path.
            if runner.active or not runner.completed or len(runner.completed) == len(runner.summaries):
                raise
            require(not any(r['State']['Running'] for r in runner.guard()), 'monitor_review_not_closed')
            result['review_error'] = str(exc) if isinstance(exc, SafetyError) else type(exc).__name__
        result['runs'] = runner.summaries
        result['idle_admission'] = {t: read_json(folder / t / 'idle-admission.json')
                                    for t in runner.completed
                                    if (folder / t / 'idle-admission.json').is_file()}
        result['closed_treatments'] = list(runner.completed)
        result['closed_without_measurement'] = [t for t, gate in result['idle_admission'].items()
                                                if gate['passed'] is False]
        result['completed_treatments'] = [t for t in runner.completed
                                          if t not in result['closed_without_measurement']]
        dev.restore()
        result['development_restoration'] = 'PASS'
        if (runner.completed == list(ORDER) and set(runner.summaries) == set(ORDER)
                and all(pair_ready(v) for v in runner.summaries.values())):
            try:
                result['pair'] = contract.pair_summary(PAIR, runner.summaries['OFF'], runner.summaries['ON'])
                result['result'] = 'PAIR_CANDIDATE_COMPLETE'
            except (SafetyError, KeyError, ValueError, TypeError) as exc:
                result['result'] = 'INCOMPLETE'
                result['review_error'] = str(exc) if isinstance(exc, SafetyError) else type(exc).__name__
        else:
            result['result'] = ('DEFERRED' if result['closed_without_measurement']
                                else 'INCOMPLETE')
        last = folder / runner.completed[-1]
        result['final_ownership'] = read_json(last / 'final-ownership.json')
        require(verify_closed_owner(docker, result['final_ownership'],
                    read_json(last / 'runtime-acceptance.json'), evidence, runner.closed_volumes),
                'monitor_final_handoff')
        result['runtime_owner_verified'] = True
        result['previous_epochs'] = runner.previous_epochs
        require(verify_design_sources() == own_sha, 'monitor_final_source_changed')
        verify_sources(ROOT, evidence['historical_sources'])
        return seal_and_copy(folder, root, marker, result)
    except (Exception, KeyboardInterrupt) as exc:
        try:
            if not os.path.lexists(folder / 'SHA256SUMS'):
                write_json(folder / 'failure.json', {
                    'reason': str(exc) if isinstance(exc, SafetyError) else type(exc).__name__,
                    'completed': [] if runner is None else runner.completed, 'workload_authorized': False})
            if runner is not None:
                runner.stop_owned_after_failure()
        except Exception:
            print('Owned closure not verified; retain marker and evidence.', flush=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--approve-mon-p1-benign-only', action='store_true', required=True)
    parser.parse_args()
    try:
        result = run()
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0 if result['result'] == 'PAIR_CANDIDATE_COMPLETE' else 1
    except (Exception, KeyboardInterrupt) as exc:
        print('DENIED: ' + (str(exc) if isinstance(exc, SafetyError) else type(exc).__name__))
        print('Preserve evidence and marker if created. No automatic retry.')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
