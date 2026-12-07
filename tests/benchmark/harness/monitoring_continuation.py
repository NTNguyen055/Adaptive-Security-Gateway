"""Continue the frozen benign monitoring experiment, one matched pair per invocation.

MON-P1 runner remains unchanged; the continuation reuses its measurement predicates
and lifecycle helpers. No automatic retry or arbitrary workload configuration.
"""
import argparse
from pathlib import Path
import monitoring_pair_runner as p1
from dataclasses import asdict
import hashlib
import json
import os
import re
import subprocess
import time

from e1_evidence import collect_attempts, json_lines, reconcile_main
from evidence_manifest import _inventory, manifest_bytes, process_client_evidence
from fresh_state_acceptance import (
    REFERENCE_DB, benchmark_rows, check_attachments, compose_args, fixture_readback,
    generator_idle, inspect_volume, new_id, port_open, validate_service, verify_volume_set,
    validate_previous_container,
    volume_inventory, wait_healthy, write_json,
)
from lab_tls import TLS_ROOT, verify_lab
from main_native import arguments, native_inspect, source_digest
from main_plan import selected_pair, digest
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
from state_preparation import (
    REFERENCE_VOLUME, compose_override, disposable_purposes, validate_created_volumes,
    validate_new_volume_names, validate_redis_state, validate_reference_volume,
)


P1_BATCH = '20261206T153646Z-ff60b34f523b4c66'
P1_SEAL = '4f69d863d08eea66a4b0f492a2648cc5ae8702e0b505f1fd3dd847e4fa886ae7'
P1_RUNS = ('20261206T153714Z-09a715469f1549d5', '20261206T154307Z-893893777dbb4254')
P1_SHA = '30f76534b58f1150bceb9b28cb0034c4fb893b960cd3a426dcce9d4de2de1ef2'
DESIGN_SHA = p1.DESIGN_SHA
IDLE_MAX_ACQUISITION_S = p1.IDLE_MAX_ACQUISITION_S
TIMING_REASONS = p1.TIMING_REASONS
SETTLE_S = p1.SETTLE_S
idle_timing = p1.idle_timing
resource_review = p1.resource_review
terminal_review = p1.terminal_review
pair_ready = p1.pair_ready
seal_and_copy = p1.seal_and_copy
CONTEXT = ('historical_sources', 'gateway_candidate', 'app_candidate', 'tls', 'trust',
           'private_env_sha256', 'development_ids', 'fixture')


def pair_spec(number):
    require(type(number) is int and number in (2, 3), 'monitor_continuation_pair')
    return contract.design()['pairs'][number - 1]


def verify_design_sources():
    require(p1.verify_design_sources() == P1_SHA, 'monitor_p1_source_changed')
    return source_digest(BENCHMARK_ROOT / 'harness/monitoring_continuation.py')


def verify_retained_prometheus(docker, rows, owner):
    """The stopped TSDB owner need not be the latest core-services owner."""
    prom = owner['prometheus']
    require(prom is not None and owner['stopped_prometheus_id'] == prom['container_id']
            and owner['stopped_prometheus_started_at'] == prom['started_at'], 'monitor_prom_link')
    row = benchmark_rows([r for r in rows if (r['Config']['Labels'] or {}).get(
        'com.docker.compose.project') == PROJECT])['prometheus']
    meta = prom['volume']
    require(row['State']['StartedAt'] == prom['started_at'] and prom['image_id'] == contract.PROM_IMAGE
            and inspect_volume(docker, meta['Name']) == meta, 'monitor_retained_prom_epoch')
    contract.validate_prometheus(row, prom['run_id'], meta, ROOT / 'prometheus/prometheus.yml',
                                 running=False, expected_id=prom['container_id'])
    check_attachments(rows, {meta['Name']: meta}, {meta['Name']: prom['container_id']})
    return row


def verify_prom_history(docker, rows, volumes, owner):
    current = owner['prometheus']
    name = current['volume']['Name']
    require(volumes.get(name) == current['volume'], 'monitor_prom_history_current')
    require(all(inspect_volume(docker, n) == meta for n, meta in volumes.items()),
            'monitor_prom_history_metadata')
    check_attachments(rows, volumes, {name: current['container_id']})
    original = inspect_volume(docker, PROJECT + '_prometheus_data')
    check_attachments(rows, {original['Name']: original}, {})


def recovery_history(docker, root):
    chain = runtime.p3_archives(docker, root)
    name = 'recovery-' + p1.RECOVERY_BATCH
    for base in (root, USB):
        verify_archive(base / name, p1.RECOVERY_SEAL)
        folder = base / p1.RECOVERY_BATCH
        require(not os.path.lexists(folder / 'SHA256SUMS'), 'monitor_failed_batch_has_seal')
        require(hashlib.sha256(manifest_bytes(_inventory(folder, 4 * GIB))).hexdigest()
                == p1.FAILED_INVENTORY, 'monitor_failed_inventory_changed')
    folder = root / p1.RECOVERY_BATCH
    report = read_json(root / name / 'recovery.json')
    pf = read_json(folder / 'preflight.json')
    receipt = read_json(folder / 'OFF/runtime-acceptance.json')
    require(read_json(folder / 'failure.json') == {'reason': 'stale_sample', 'completed': [],
            'workload_authorized': False}, 'monitor_recovered_failure_changed')
    owner = p1.recovery_identity(report, pf, chain, receipt)
    return {'owner': owner, 'epochs': report['previous_epochs'], 'preflight': pf,
            'core_volumes': {v['Name']: v for v in receipt['volumes'].values()}, 'prom_volumes': {}}


def archive_pair(root, batch, checksum, number, previous, expected_sha):
    for base in (root, USB):
        verify_archive(base / batch, checksum)
    folder = root / batch
    pf = read_json(folder / 'preflight.json')
    summary = read_json(folder / 'summary.json')
    spec = contract.design()['pairs'][number - 1]
    order, pair, reference = spec['order'], spec['pair_id'], spec['reference_pair']
    require(summary['kind'] == 'monitor_pair_candidate_v1' and summary['batch_id'] == batch
            and summary['pair_id'] == pair and summary['design_sha256'] == DESIGN_SHA
            and summary['result'] == 'PAIR_CANDIDATE_COMPLETE'
            and summary['completed_treatments'] == summary['closed_treatments'] == order
            and summary['closed_without_measurement'] == [] and summary['development_restoration'] == 'PASS'
            and summary['runtime_owner_verified'] is True and summary['workload_authorized'] is False,
            'monitor_previous_disposition')
    require(read_json(folder / 'design.json') == contract.design()
            and pf['runner_sha256'] == expected_sha and pf['design_sha256'] == DESIGN_SHA
            and pf['previous_epochs'] == previous['epochs']
            and all(pf['predecessor'][k] == v for k, v in previous['owner'].items())
            and all(pf[k] == previous['preflight'][k] for k in CONTEXT), 'monitor_previous_chain')
    require(set(summary['runs']) == set(order), 'monitor_previous_run_inventory')
    if number == 2:
        require(pf['predecessor_batch'] == previous['batch']
                and pf['predecessor_seal'] == previous['seal'], 'monitor_previous_seal_chain')
    restored = read_json(folder / 'development-restored.json')
    require(restored['restored'] is True and restored['scheduler']['state'] == 'Ready'
            and restored['container_ids'] == pf['development_ids'], 'monitor_previous_restoration')
    epochs = list(previous['epochs'])
    core_volumes, prom_volumes = dict(previous['core_volumes']), dict(previous['prom_volumes'])
    prom = previous['owner']['prometheus']
    for t in order:
        arm = folder / t
        run = summary['runs'][t]
        rid = run['run_id']
        rt = read_json(arm / 'runtime-acceptance.json')
        owner = read_json(arm / 'final-ownership.json')
        require(rt['run_id'] == owner['run_id'] == rid and rt['arm'] == 'B'
                and rt['fixture'] == pf['fixture'] == read_json(arm / 'fixture-after.json')
                and rt['started_at'] == owner['started_at'] and owner['images'] == previous['owner']['images']
                and owner['owners'] == {'redis': rid, 'gateway': rid}
                and set(owner['container_ids']) == set(contract.CORE), 'monitor_previous_runtime')
        require(all(rt['services'][n]['container_id'] == cid and
                    rt['services'][n]['image_id'] == owner['images'][n]
                    and read_json(arm / f'owned-start-{n}.json') == {
                        'service': n, 'container_id': cid, 'image_id': owner['images'][n]}
                    for n, cid in owner['container_ids'].items()), 'monitor_previous_journal')
        epoch = rt['redis_before_app']['run_id']
        require(re.fullmatch('[0-9a-f]{40}', epoch) is not None and epoch not in epochs
                and epoch == rt['redis_after_app']['run_id'], 'monitor_previous_epoch')
        epochs.append(epoch)
        validate_created_volumes(E1Plan('B', 'L2', purpose='main'), rid, rt['volumes'])
        require(not set(core_volumes).intersection(v['Name'] for v in rt['volumes'].values()),
                'monitor_previous_volume_reuse')
        core_volumes.update({v['Name']: v for v in rt['volumes'].values()})
        if t == 'ON':
            prom = read_json(arm / 'prometheus-stopped.json')
            require(prom['run_id'] == rid and prom['image_id'] == contract.PROM_IMAGE
                    and prom['volume']['Name'] == volume_name(rid, 'prometheus')
                    and prom['volume']['Name'] not in prom_volumes, 'monitor_previous_prometheus')
            prom_volumes[prom['volume']['Name']] = prom['volume']
        # The first MON-P1 OFF predates any run-specific TSDB.
        require(owner['prometheus'] == prom, 'monitor_previous_prom_link')
        if prom is not None:
            require(owner['stopped_prometheus_id'] == prom['container_id']
                    and owner['stopped_prometheus_started_at'] == prom['started_at'], 'monitor_previous_prom_epoch')
        else:
            require(owner['stopped_prometheus_id'] == PROM_ID, 'monitor_previous_original_prom')
        report = read_json(arm / 'client-report.json')
        replay = reconcile_main(json_lines(arm / 'request-outcomes.jsonl'),
                                json_lines(arm / 'k6-raw.jsonl'), 'B', rid,
                                pair_id=reference, exit_code=report['generator_exit_code'])
        context = digest({k: pf[k] for k in ('fixture', 'tls', 'trust', 'design_sha256',
                                            'private_env_sha256', 'runner_sha256')})
        require(report == replay and run == read_json(arm / 'monitoring-summary.json')
                and run['matched_context'] == context and pair_ready(run)
                and run['accounting_complete'] == report['client_accounting_complete']
                and run['full_offered_load'] == report['intended_load_delivered'], 'monitor_previous_replay')
        phase = report['phases']['measurement']
        require(run['measurement_successful'] == phase['successful']
                and run['measurement_status_counts'] == phase['status_counts']
                and run['warmup_successful'] == report['phases']['warmup']['successful']
                and run['latency_ms'] == {k: phase['successful_latency']['http_duration'][k + '_ms']
                                          for k in ('mean', 'p50', 'p95', 'p99')}, 'monitor_previous_counts')
        timeline = read_json(arm / 'timeline.json')
        _, start, end = measurement_bounds(arm, rid, timeline, reference)
        monitoring = read_json(arm / 'monitoring-runtime.json')
        ids = {**owner['container_ids'], **({'prometheus': prom['container_id']} if t == 'ON' else {})}
        require(monitoring['container_ids'] == ids and monitoring['treatment'] == t,
                'monitor_previous_monitoring_ids')
        rows = list(json_lines(arm / 'resources.jsonl'))
        resources = resource_review(rows, ids, t, start, end, timeline['generator_end_utc_s'])
        require(resources == run['resources'] and resources['services'] == run['services']
                and terminal_review(list(json_lines(arm / 'security.v2.json.log')), report) == run['terminal'],
                'monitor_previous_resource_replay')
        gate = read_json(arm / 'idle-admission.json')
        require(gate['passed'] is True and gate == summary['idle_admission'][t]
                and {k: gate[k] for k in idle_timing([r for r in rows if r['phase'] == 'idle'])}
                == idle_timing([r for r in rows if r['phase'] == 'idle']), 'monitor_previous_idle')
    require(summary['previous_epochs'] == epochs and summary['final_ownership'] == owner
            and summary['pair'] == contract.pair_summary(pair, summary['runs']['OFF'], summary['runs']['ON']),
            'monitor_previous_summary')
    if number == 1:
        require(tuple(summary['runs'][t]['run_id'] for t in order) == P1_RUNS and len(epochs) == 41,
                'monitor_p1_pin')
    return {'owner': owner, 'epochs': epochs, 'preflight': pf, 'receipt': rt,
            'core_volumes': core_volumes, 'prom_volumes': prom_volumes,
            'batch': batch, 'seal': checksum, 'summary': summary}


def handoff(docker, root, number, batch, checksum, own_sha):
    previous = archive_pair(root, P1_BATCH, P1_SEAL, 1, recovery_history(docker, root), P1_SHA)
    if number == 3:
        previous = archive_pair(root, batch, checksum, 2, previous, own_sha)
    require(verify_closed_owner(docker, previous['owner'], previous['receipt'], previous['preflight'],
                                previous['core_volumes']), 'monitor_continuation_owner')
    verify_prom_history(docker, docker.containers(), previous['prom_volumes'], previous['owner'])
    require(verify_lab() == previous['preflight']['tls']
            and trust_receipt(previous['preflight']['tls']) == previous['preflight']['trust']
            and private_env_sha() == previous['preflight']['private_env_sha256'], 'monitor_continuation_context')
    return previous


def predecessor_evidence(previous, own_sha):
    pf = previous['preflight']
    return {**{k: pf[k] for k in CONTEXT},
            'predecessor': {**previous['owner'], 'gateway_lab_tls': True, 'gateway_variant': GATEWAY_V2,
                            'app_variant': APP_V3}, 'previous_epochs': previous['epochs'],
            'predecessor_batch': previous['batch'], 'predecessor_seal': previous['seal'],
            'core_volumes': previous['core_volumes'], 'prom_volumes': previous['prom_volumes'],
            'runner_sha256': own_sha, 'design_sha256': DESIGN_SHA, 'workload_authorized': False}


def measurement_bounds(folder, run_id, timeline, reference):
    starts, ends = collect_attempts(json_lines(folder / 'request-outcomes.jsonl'), 'B', run_id,
                                    schedule=selected_pair(reference)['schedule'])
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


class MonitoringContinuation(p1.MonitoringPair):
    """Reuse the accepted collector and lifecycle; allow only the frozen next pair."""

    def __init__(self, docker, marker, directory, evidence, spec):
        super().__init__(docker, marker, directory, evidence)
        self.pair, self.reference, self.order = spec['pair_id'], spec['reference_pair'], tuple(spec['order'])
        self.prom_owner = evidence['predecessor']['prometheus']
        self.closed_volumes = dict(evidence['core_volumes'])
        self.prom_history = dict(evidence['prom_volumes'])

    def guard(self):
        rows = Pilot.guard(self)
        require(private_env_sha() == self.evidence['private_env_sha256']
                and source_digest(BENCHMARK_ROOT / 'harness/monitoring_continuation.py') ==
                self.evidence['runner_sha256'], 'monitor_runner_context_changed')
        return rows

    def retained_owner(self):
        return {'prometheus': self.prom_owner, 'stopped_prometheus_id': self.prom_owner['container_id'],
                'stopped_prometheus_started_at': self.prom_owner['started_at']}

    def start_prometheus(self, plan, run_id, folder, config, running):
        rows = self.guard()
        old = verify_retained_prometheus(self.docker, rows, self.retained_owner())
        verify_prom_history(self.docker, rows, self.prom_history, self.retained_owner())
        require(not port_open(19090), 'monitor_port_before_treatment')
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
        # Old TSDB remains intact and detached after the exact-ID replacement.
        require(all(inspect_volume(self.docker, n) == meta for n, meta in self.prom_history.items()),
                'monitor_old_tsdb_changed')
        check_attachments(rows, self.prom_history, {})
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
        write_json(folder / 'native-inspect.json', native_inspect(self.reference, 'B', run_id,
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
                                                       pair_id=self.reference)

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
                args[-1:-1] = ['--env', 'ASG_E1_EXECUTE=GUARDED_MAIN', *arguments(self.reference, 'B', run_id)]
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

    def arm(self, arm):
        # Core preparation and exact-ID closure copied from Acceptance.arm.
        require(arm == "B" and self.treatment in self.order, "monitor_b_only")
        generator_idle()
        print(f"Preparing Group {arm}", flush=True)
        plan = self.make_plan(arm)
        run_id = new_id()
        folder = self.run_folder(arm)
        folder.mkdir(exist_ok=False)
        rows = self.guard()
        services = benchmark_rows(rows)
        require(not any(row["State"]["Running"] for row in rows), "containers_must_be_stopped")
        verify_retained_prometheus(self.docker, rows, self.retained_owner())
        verify_prom_history(self.docker, rows, self.prom_history, self.retained_owner())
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
        if self.treatment == "ON":
            self.prom_history[self.prom_volume['Name']] = self.prom_volume
        verify_retained_prometheus(self.docker, final_rows, self.retained_owner())
        verify_prom_history(self.docker, final_rows, self.prom_history, self.retained_owner())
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
        require(len(self.completed) < 2 and treatment == self.order[len(self.completed)]
                and not self.active, 'monitor_treatment_order')
        self.treatment = treatment
        self.prom_volume = None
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
                                pair_id=self.reference, exit_code=report['generator_exit_code'])
        require(replay == report == read_json(folder / 'client-report.json'), 'monitor_client_replay')
        timeline = read_json(folder / 'timeline.json')
        _, start, end = measurement_bounds(folder, receipt['run_id'], timeline, self.reference)
        monitoring = read_json(folder / 'monitoring-runtime.json')
        resources = resource_review(list(json_lines(folder / 'resources.jsonl')), monitoring['container_ids'],
                                    treatment, start, end, timeline['generator_end_utc_s'])
        terminal = terminal_review(list(json_lines(folder / 'security.v2.json.log')), report)
        phase = report['phases']['measurement']
        latency = phase['successful_latency']['http_duration']
        result = {'pair_id': self.pair, 'treatment': treatment, 'run_id': receipt['run_id'],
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
                require(owner['prometheus']['image_id'] == contract.PROM_IMAGE
                        and owner['prometheus']['container_id'] == row['Id']
                        and owner['prometheus']['started_at'] == state['StartedAt'], 'monitor_final_prom_link')
                meta = owner['prometheus']['volume']
                require(inspect_volume(docker, meta['Name']) == meta, 'monitor_final_tsdb')
                contract.validate_prometheus(row, owner['prometheus']['run_id'], meta,
                                             ROOT / 'prometheus/prometheus.yml', running=False,
                                             expected_id=owner['prometheus']['container_id'])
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


def run(number, predecessor_batch=None, predecessor_seal=None):
    spec = pair_spec(number)
    pair, reference, order = spec['pair_id'], spec['reference_pair'], spec['order']
    validate_predecessor_args(number, predecessor_batch, predecessor_seal)
    require(os.name == 'nt', 'monitor_windows_only')
    root = validate_evidence_root(APPROVED_ROOT, ROOT, APPROVED_ROOT)
    own_sha = verify_design_sources()
    idle(root)
    disk_check(root)
    docker = Docker()
    previous = handoff(docker, root, number, predecessor_batch, predecessor_seal, own_sha)
    evidence = predecessor_evidence(previous, own_sha)
    native_inspect(reference, 'B', new_id(), workload=True, live=True)
    capacity = source_probe(docker, expected_total=4107378688)
    marker = RunMarker(root, ROOT, root, new_id())
    marker.acquire()
    folder = marker.create_run_directory()
    print(f'{pair} candidate evidence: {folder}', flush=True)
    runner = None
    try:
        require(handoff(docker, root, number, predecessor_batch, predecessor_seal, own_sha)
                == previous, 'monitor_handoff_changed')
        require(verify_design_sources() == own_sha, 'monitor_source_changed')
        write_json(folder / 'preflight.json', evidence)
        write_json(folder / 'capacity.json', capacity)
        write_json(folder / 'design.json', contract.design())
        dev = DevelopmentSession(docker, marker, folder)
        require(dev.ids == evidence['development_ids'], 'monitor_dev_identity')
        dev.stop()
        result = {'kind': 'monitor_pair_candidate_v1', 'batch_id': marker.run_id, 'pair_id': pair,
                  'design_sha256': DESIGN_SHA, 'workload_authorized': False,
                  'experimental_validity': 'pending_review', 'monitoring_overhead_evaluated': False}
        # No Benchmark state has changed yet: a failed host floor permits verified restoration.
        if windows_preflight_sample()['available_mib'] < 1536:
            dev.restore()
            require(handoff(docker, root, number, predecessor_batch, predecessor_seal, own_sha)
                    == previous, 'monitor_deferred_owner_changed')
            require(verify_design_sources() == own_sha, 'monitor_deferred_source_changed')
            result.update(result='DEFERRED', reason='monitor_post_stop_floor',
                          completed_treatments=[], runs={}, development_restoration='PASS',
                          runtime_owner_verified=True, retained_predecessor=previous['batch'])
            return seal_and_copy(folder, root, marker, result)
        runner = MonitoringContinuation(docker, marker, folder, evidence, spec)
        try:
            first = runner.run_treatment(order[0])
            if pair_ready(first) and windows_preflight_sample()['available_mib'] >= 1536:
                runner.run_treatment(order[1])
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
        if (runner.completed == list(order) and set(runner.summaries) == set(order)
                and all(pair_ready(v) for v in runner.summaries.values())):
            try:
                result['pair'] = contract.pair_summary(pair, runner.summaries['OFF'], runner.summaries['ON'])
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
        verify_prom_history(docker, docker.containers(), runner.prom_history, result['final_ownership'])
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



def validate_predecessor_args(number, batch, checksum):
    pair_spec(number)
    if number == 2:
        require(batch is None and checksum is None, 'monitor_p2_uses_pinned_p1')
    else:
        require(isinstance(batch, str) and re.fullmatch(r'\d{8}T\d{6}Z-[0-9a-f]{16}', batch) is not None
                and isinstance(checksum, str) and re.fullmatch('[0-9a-f]{64}', checksum) is not None,
                'monitor_p3_requires_p2_receipt')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pair', type=int, choices=(2, 3), required=True)
    parser.add_argument('--predecessor-batch')
    parser.add_argument('--predecessor-seal')
    parser.add_argument('--approve-benign-only', action='store_true', required=True)
    args = parser.parse_args()
    try:
        result = run(args.pair, args.predecessor_batch, args.predecessor_seal)
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0 if result['result'] == 'PAIR_CANDIDATE_COMPLETE' else 1
    except (Exception, KeyboardInterrupt) as exc:
        print('DENIED: ' + (str(exc) if isinstance(exc, SafetyError) else type(exc).__name__))
        print('Preserve evidence and marker if created. No automatic retry.')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
