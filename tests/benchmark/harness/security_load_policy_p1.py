"""One fixed, low-rate localhost policy-boundary candidate; no arbitrary targets.

Reuse MON-P3 lifecycle, unchanged resource policy and E2/E3 evidence evaluators.
Only read-only synthetic application controls; no attack payloads or escalation.
"""

import argparse
import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import time
from pathlib import Path

import monitoring_continuation as mon
import security_load_e2_first as e2
from e1_evidence import json_lines, safe_file
from security_load_evidence import bounded, collect_events, slot_index
from security_load_plan import candidate, validate_candidate
from security_load_qualification import duration_ms
from security_load_replay import replay
from safety_guards import SafetyError, require, validate_run_id


DESIGN_SHA = '69395681848f52db54a6285eed7e7d3e7d218440d982b8b68f984464e00cce5d'
MON_SHA = 'e42fc5e5fb0a568817140031d9e841f17c9e417b6dd30293c1af4ebdd52bb526'
SCRIPT_SHA = 'cacafeaae0d53c2ba14585e5f48a7c0b413dd57fb961c45dfdf559544fbc5898'
SCRIPT = mon.BENCHMARK_ROOT / 'k6/security_load_policy_p1.js'
P2 = ('20261206T160945Z-1c6975e6f38d44dc',
      'a91fc641022d89274093f737ca53e7deeeb40a40fde30058e504e0b4944d6aa4')
P3 = ('20261206T162829Z-b0502838dec34257',
      '9d489e0d3b7d6e78647dcd97d2fc4e7d57070eef0c5844e32eab1fbb7dcfc6b0')
OWNER = '20261206T163454Z-322f44cd8b8f45e6'
RECOVERY_BATCH = '20261206T180415Z-a90339c722954f67'
RECOVERY_SEAL = 'd4fb1e4471078bdcdd7c444a5a3ac9ed785f47d9194050d39764aac5fe04a3be'
FAILED_INVENTORY = '7aa6c0ff88357bb7ae65f0a0e3991f45dbce2514ce36381d2ca0c997d50f21af'
RECOVERY_SOURCE = '5930b35485956db71f852b47b07433e7de61b2418ccdd63d382a940b9ac82678'
MEMORY_REASONS = frozenset({'monitor_windows_floor', 'monitor_vm_floor', 'policy_launch_memory_floor'})
SOURCES = {
    'security_load_plan.py': '99912a330dc170820fcb861c028a430e896552d03398c23d65f9dfc69b47e3ac',
    'security_load_evidence.py': '2c126e5c965ea530b72069f8cdd22ce7a539d675e1d864cc10693c062b1a8543',
    'security_load_windows.py': 'cedd5fdf5e66e9b9708b5d63dd122d087ad461069b3f2cc4d8e83813fd5d133c',
    'security_load_replay.py': 'fb11499b8714bd44dc16bc73cde6abff2c32e7b58ce28bc4f9d2c9e893e29736',
}


def own_sources():
    require(mon.verify_design_sources() == MON_SHA, 'policy_predecessor_source')
    require(mon.source_digest(SCRIPT) == SCRIPT_SHA, 'policy_script_changed')
    for name, expected in SOURCES.items():
        require(mon.source_digest(mon.BENCHMARK_ROOT / 'harness' / name) == expected,
                'policy_evaluator_changed')
    require(not any(k.upper().startswith('ASG_SL_') for k in os.environ), 'policy_env_override')
    require(validate_candidate(candidate('E3-F', 1)) == DESIGN_SHA, 'policy_design_changed')
    return mon.source_digest(Path(__file__))


def arguments(run_id):
    validate_run_id(run_id)
    return ['--env', 'ASG_SL_MODE=FIXED_LOCAL_POLICY_P1', '--env', 'ASG_SL_DESIGN=' + DESIGN_SHA,
            '--env', 'ASG_SL_RUN_ID=' + run_id]


def check_options(options, run_id):
    require(options['tags'] == {'arm': 'B', 'run_id': run_id, 'design_sha256': DESIGN_SHA},
            'policy_native_tags')
    require(set(options['scenarios']) == set(e2.PHASES), 'policy_native_phases')
    # Only the event duration and following recovery start differ from the validated E2 options.
    require(duration_ms(options['scenarios']['event']['duration']) == 59833
            and duration_ms(options['scenarios']['recovery']['startTime']) == 120000,
            'policy_native_duration')
    normalized = copy.deepcopy(options)
    normalized['tags']['design_sha256'] = e2.DESIGN_SHA
    normalized['scenarios']['event']['duration'] = '19.833s'
    normalized['scenarios']['recovery']['startTime'] = '80s'
    e2.check_options(normalized, run_id)


def native_inspect(run_id):
    result = subprocess.run([str(e2.K6), 'inspect', *arguments(run_id), str(SCRIPT)],
                            env=dict(os.environ, K6_NO_USAGE_REPORT='true', GODEBUG='http2client=0'),
                            capture_output=True, text=True, encoding='utf-8', timeout=30, check=False)
    require(result.returncode == 0, 'policy_native_inspect')
    options = json.loads(result.stdout)
    check_options(options, run_id)
    return options


def recovery_receipt(root, previous):
    """Read sealed recovery evidence; do not execute its recovery entry point."""
    path = safe_file(root / 'asg_e3_memory_development_recovery_20261207.py')
    require(hashlib.sha256(path.read_bytes()).hexdigest() == RECOVERY_SOURCE,
            'policy_recovery_source_changed')
    spec = importlib.util.spec_from_file_location('policy_recovery_receipts', path)
    rec = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rec)
    name = 'recovery-' + RECOVERY_BATCH
    for base in (root, mon.USB):
        mon.verify_archive(base / name, RECOVERY_SEAL)
        snapshot = rec.partial(base / RECOVERY_BATCH)
        require(hashlib.sha256(mon.manifest_bytes(snapshot)).hexdigest() == FAILED_INVENTORY,
                'policy_failed_inventory_changed')
    folder = root / RECOVERY_BATCH
    pf, rt, owner, volumes = rec.receipts(folder, previous)
    report = mon.read_json(root / name / 'recovery.json')
    expected = {'kind': 'e3_memory_development_recovery', 'batch_id': RECOVERY_BATCH,
                'run_id': rec.RUN, 'reason': 'monitor_windows_floor', 'measurement_started': False,
                'historical_predecessor': P3[0], 'predecessor_retained': False,
                'final_ownership': owner, 'redis_epoch': rec.EPOCH,
                'previous_epochs': previous['epochs'] + [rec.EPOCH], 'previous_epoch_count': 46,
                'workload_authorized': False, 'e3_main_evaluated': False, 'result': 'PASS',
                'development_restoration': 'PASS', 'backup_verified': True,
                'runtime_owner_verified': True, 'failed_inventory_sha256': FAILED_INVENTORY}
    require(all(type(report.get(k)) is type(v) and report[k] == v for k, v in expected.items()),
            'policy_recovery_receipt_changed')
    require(report['previous_epoch_count'] == len(set(report['previous_epochs'])) == 46,
            'policy_recovery_epoch_reuse')
    require(mon.read_json(root / name / 'recovery.json') == mon.read_json(mon.USB / name / 'recovery.json'),
            'policy_recovery_backup_changed')
    return {**previous, 'owner': owner, 'epochs': report['previous_epochs'], 'preflight': pf,
            'receipt': rt, 'core_volumes': volumes, 'batch': name, 'seal': RECOVERY_SEAL,
            'summary': report}


def current_handoff(docker, root):
    previous = mon.recovery_history(docker, root)
    previous = mon.archive_pair(root, mon.P1_BATCH, mon.P1_SEAL, 1, previous, mon.P1_SHA)
    previous = mon.archive_pair(root, *P2, 2, previous, MON_SHA)
    previous = mon.archive_pair(root, *P3, 3, previous, MON_SHA)
    require(previous['owner']['run_id'] == OWNER and len(previous['epochs']) ==
            len(set(previous['epochs'])) == 45, 'policy_handoff_identity')
    previous = recovery_receipt(root, previous)
    pf = previous['preflight']
    require(mon.verify_closed_owner(docker, previous['owner'], previous['receipt'], pf,
                                    previous['core_volumes']), 'policy_closed_owner')
    mon.verify_prom_history(docker, docker.containers(), previous['prom_volumes'], previous['owner'])
    require(mon.verify_lab() == pf['tls'] and mon.trust_receipt(pf['tls']) == pf['trust']
            and mon.private_env_sha() == pf['private_env_sha256'], 'policy_handoff_context')
    return previous


def memory_admission(docker, redis_id, folder):
    windows = mon.windows_preflight_sample()['available_mib']
    require(type(windows) is int and windows >= 0, 'policy_invalid_windows_memory')
    vm = None
    reason = 'monitor_windows_floor' if windows < 1536 else None
    if reason is None:
        vm = mon.meminfo(docker.call('exec', redis_id, 'cat', '/proc/meminfo', timeout=5), 4107378688)
        if vm < 768 * mon.MIB:
            reason = 'monitor_vm_floor'
    report = {'windows_available_mib': windows, 'vm_available_bytes': vm,
              'windows_floor_mib': 1536, 'vm_floor_bytes': 768 * mon.MIB,
              'passed': reason is None, 'reason': reason, 'measurement_started': False}
    mon.write_json(folder / 'memory-admission.json', report)
    return report


def defer_before_measurement(folder, reason, gate=None):
    require(reason in MEMORY_REASONS or reason in mon.TIMING_REASONS, 'policy_deferral_reason')
    mon.write_json(folder / 'idle-admission.json', {
        **(mon.idle_timing([]) if gate is None else gate), 'passed': False,
        'reason': reason, 'measurement_started': False, 'workload_authorized': False,
    })


def closed_review(folder, run_id, capture, ids):
    plan = candidate('E3-F', 1)
    require(validate_candidate(mon.read_json(folder / 'design.json')) == DESIGN_SHA, 'policy_review_design')
    check_options(mon.read_json(folder / 'native-inspect.json'), run_id)
    timeline = mon.read_json(folder / 'timeline.json')
    begin, end = capture['start_ms'], capture['end_ms']
    launch, exit_ms = timeline['launch_ms'], timeline['exit_ms']
    require(0 < begin <= launch <= exit_ms <= end, 'policy_capture_order')
    slots = slot_index(plan['cell'], plan['slots'])
    origins = {p: set() for p in e2.PHASES}
    events = []
    for row in bounded(json_lines(folder / 'request-outcomes.jsonl'), 540):
        if row.get('event') == 'attempt_start':
            require(set(row) == {'event', 'run_id', 'slot_id', 'route_id', 'phase',
                                 'scenario_start_ms', 'start_ms'}, 'policy_start_schema')
            slot = slots[row['slot_id']]
            phase = slot['phase']
            require(row['phase'] == phase and row['route_id'] == slot['route_id'], 'policy_slot_identity')
            origin = row['scenario_start_ms']
            require(type(origin) is int and launch <= origin <= exit_ms, 'policy_origin')
            origins[phase].add(origin)
            row = {k: v for k, v in row.items() if k not in {'phase', 'route_id', 'scenario_start_ms'}}
        events.append(row)
    starts, ends, _ = collect_events(events, slots, run_id, begin, end)
    require(all(launch <= r['start_ms'] <= exit_ms for r in starts.values())
            and all(launch <= r['end_ms'] <= exit_ms for r in ends.values()), 'policy_process_clock')
    require(all(len(v) == 1 for v in origins.values()), 'policy_phase_origins_missing')
    actual = {p: next(iter(v)) for p, v in origins.items()}
    require(actual['before'] < actual['event'] < actual['recovery'], 'policy_origin_order')
    bounds = {p: {k: actual['before'] + v for k, v in b.items()}
              for p, b in plan['phase_bounds_ms'].items()}
    delta = {p: actual[p] - bounds[p]['start_ms'] for p in origins}
    # Preserve actual origins; do not assert synchronized clocks or repair timestamp records.
    report = replay(plan, run_id, events, json_lines(folder / 'security.v2.json.log'),
                    json_lines(folder / 'k6-raw.jsonl'), phase_bounds_ms=bounds,
                    capture_start_ms=begin, capture_end_ms=end, generator_exit_code=timeline['exit_code'])
    resources = mon.resource_review(list(json_lines(folder / 'resources.jsonl')), ids, 'OFF',
                                    bounds['before']['start_ms'] / 1000,
                                    bounds['recovery']['end_ms'] / 1000, exit_ms / 1000)
    return {'replay': report, 'resources': resources, 'origin_delta_ms': delta,
            'exact_origin_mapping': all(v == 0 for v in delta.values()),
            'clock_basis': 'nominal_client_windows_not_verified_cross_source_clock',
            'temporal_recovery_verified': False, 'topology_verified': False}


def accounting_complete(review):
    report = review['replay']
    data = report['accounting']
    return (report['full_load_candidate'] is True and report['native_count_consistency'] is True
            and all(data[k] is True for k in ('slot_accounting_complete', 'full_offered_load',
                                             'http_correlation_complete', 'http_decision_coverage_complete'))
            and data['unmatched_terminal_records'] == data['duplicate_terminal_ids'] == 0
            and all(not r['transport'] and not r['missing_success_latency'] for r in data['groups'])
            and review['resources']['resource_samples_valid'] is True)


class PolicyCandidate(mon.MonitoringContinuation):
    def run_folder(self, arm):
        require(arm == 'B' and self.treatment == 'OFF', 'policy_arm')
        return self.directory / 'B'

    def guard(self):
        rows = super().guard()
        require(mon.source_digest(Path(__file__)) == self.evidence['policy_runner_sha256']
                and mon.source_digest(SCRIPT) == SCRIPT_SHA, 'policy_source_changed')
        return rows

    def before_stop(self, plan, run_id, folder, config, running, result):
        require(self.active == {n: r['Id'] for n, r in running.items()}
                and result['fixture'] == self.evidence['fixture'], 'policy_core_identity')
        require(self.treatment == 'OFF' and self.prom_volume is None, 'policy_monitor_off')
        mon.generator_idle()
        write = mon.write_json
        write(folder / 'design.json', candidate('E3-F', 1))
        write(folder / 'native-inspect.json', native_inspect(run_id))
        tls = self.evidence['tls']
        require(mon.verify_lab() == tls and mon.trust_receipt(tls) == self.evidence['trust'], 'policy_tls')
        admission = memory_admission(self.docker, running['redis']['Id'], folder)
        if not admission['passed']:
            defer_before_measurement(folder, admission['reason'])
            return
        collector = mon.runtime.MonitoringCollector(self, run_id, config, running,
                    result['redis_after_app']['run_id'], folder, 'OFF')
        collector.verify_runtime()
        gw = self.active['gateway']
        with (folder / 'resources.jsonl').open('x', encoding='utf-8', newline='\n') as handle:
            watchdog = mon.Watchdog(collector, handle)
            try:
                watchdog.run_phase('idle', 30)
                gate = mon.idle_timing(list(json_lines(folder / 'resources.jsonl')))
                require(gate['passed'], 'monitor_idle_timing')
                self.metrics(folder, gw, 'before')
                write(folder / 'clock-before.json', e2.gateway_clock(self.docker, gw))
                mon.generator_idle()
                require(own_sources() == self.evidence['policy_runner_sha256'], 'policy_source_changed')
                mon.verify_sources(mon.ROOT, self.evidence['historical_sources'])
                sample, detail = collector.collect()
                watchdog.accept_sample('launch_gate', sample, detail, time.monotonic())
                require(detail['duration_s'] <= mon.IDLE_MAX_ACQUISITION_S, 'monitor_launch_timing')
                write(folder / 'launch-memory-admission.json', {
                    'windows_available_bytes': sample.windows_available,
                    'vm_available_bytes': sample.vm_available,
                    'windows_floor_bytes': 1536 * mon.MIB, 'vm_floor_bytes': 768 * mon.MIB,
                    'measurement_started': False,
                })
                require(sample.windows_available >= 1536 * mon.MIB and sample.vm_available >= 768 * mon.MIB,
                        'policy_launch_memory_floor')
                self.marker.verify()
                args, env = mon.k6_command(SCRIPT, folder)
                args[-1:-1] = arguments(run_id)
                watchdog.policy.check_freshness()
            except SafetyError as exc:
                if str(exc) not in mon.TIMING_REASONS | MEMORY_REASONS:
                    raise
                handle.flush()
                gate = mon.idle_timing([r for r in json_lines(folder / 'resources.jsonl')
                                        if r.get('phase') == 'idle'])
                defer_before_measurement(folder, str(exc), gate)
                return
            else:
                write(folder / 'idle-admission.json', {**gate, 'launch_sample_duration_s': detail['duration_s']})
                self.marker.verify()
                watchdog.policy.check_freshness()
                launch = e2.now_ms()
                with (folder / 'k6-stdout.log').open('xb') as out, (folder / 'k6-stderr.log').open('xb') as err:
                    process = subprocess.Popen(args, env=env, stdout=out, stderr=err, shell=False)
                    try:
                        watchdog.run_phase('warmup_measurement_drain', 260, process)
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait(timeout=10)
                exit_ms = e2.now_ms()
                watchdog.run_phase('settle', 25)
                write(folder / 'timeline.json', {'launch_ms': launch, 'exit_ms': exit_ms,
                                                  'exit_code': process.returncode})
                self.metrics(folder, gw, 'after')
                write(folder / 'clock-after.json', e2.gateway_clock(self.docker, gw))
        collector.verify_runtime()
        mon.verify_volume_set(self.docker, self.guard(), plan, run_id, running)
        _, final, _ = self.snapshot(plan, run_id, config, set(running))
        require(all(final[n]['Id'] == self.active[n] and final[n]['State']['StartedAt'] ==
                    running[n]['State']['StartedAt'] for n in final), 'policy_runtime_changed')
        fixture = mon.fixture_readback(self.docker, final)
        require(fixture == result['fixture'], 'policy_fixture_changed')
        write(folder / 'fixture-after.json', fixture)

    def after_stop(self, plan, run_id, folder, stopped):
        gate = mon.read_json(folder / 'idle-admission.json')
        if gate['passed'] is True:
            return super().after_stop(plan, run_id, folder, stopped)
        require(gate['passed'] is False and gate['measurement_started'] is False
                and gate['reason'] in MEMORY_REASONS | mon.TIMING_REASONS,
                'policy_deferral_receipt')
        require(not any(os.path.lexists(folder / name) for name in (
            'timeline.json', 'k6-stdout.log', 'k6-stderr.log', 'request-outcomes.jsonl', 'k6-raw.jsonl',
        )), 'policy_deferral_measurement_present')
        require(set(self.active) == set(mon.contract.CORE) and all(
            stopped[n]['Id'] == cid and stopped[n]['State']['Status'] == 'exited'
            and stopped[n]['State']['OOMKilled'] is False and stopped[n]['RestartCount'] == 0
            and stopped[n]['State']['ExitCode'] == 0 for n, cid in self.active.items()), 'policy_deferral_close')
        rows = self.guard()
        mon.verify_retained_prometheus(self.docker, rows, self.retained_owner())
        mon.verify_prom_history(self.docker, rows, self.prom_history, self.retained_owner())
        self.owners = {'redis': run_id, 'gateway': run_id}
        self.predecessor_ids = dict(self.active)
        self.predecessor_started = {n: stopped[n]['State']['StartedAt'] for n in self.active}
        mon.write_json(folder / 'deferred-closure.json', {
            'measurement_started': False, 'terminal_exported': False, 'audit_exported': False,
            'reason': gate['reason'], 'fixture_after_verified': False,
        })
        mon.write_json(folder / 'final-ownership.json', {
            'run_id': run_id, 'owners': self.owners, 'container_ids': self.predecessor_ids,
            'started_at': self.predecessor_started, 'images': self.images, **self.retained_owner(),
        })
        self.active = {}
        self.previous_gateway_variant = self.gateway_variant
        self.previous_app_variant = self.app_variant
        self.gateway_lab_tls = True


def run():
    require(os.name == 'nt', 'policy_windows_only')
    root = mon.validate_evidence_root(mon.APPROVED_ROOT, mon.ROOT, mon.APPROVED_ROOT)
    own_sha = own_sources()
    mon.idle(root)
    mon.disk_check(root)
    docker = mon.Docker()
    previous = current_handoff(docker, root)
    evidence = mon.predecessor_evidence(previous, MON_SHA)
    evidence.update(policy_runner_sha256=own_sha, policy_script_sha256=SCRIPT_SHA,
                    policy_design_sha256=DESIGN_SHA, policy_scope='fixed_local_read_only_p1')
    native_inspect(mon.new_id())
    capacity = mon.source_probe(docker, expected_total=4107378688)
    marker = mon.RunMarker(root, mon.ROOT, root, mon.new_id())
    marker.acquire()
    folder = marker.create_run_directory()
    print(f'Fixed localhost policy P1 candidate evidence: {folder}', flush=True)
    runner = None
    try:
        require(own_sources() == own_sha and current_handoff(docker, root) == previous,
                'policy_predecessor_changed')
        mon.write_json(folder / 'preflight.json', evidence)
        mon.write_json(folder / 'capacity.json', capacity)
        mon.write_json(folder / 'design.json', candidate('E3-F', 1))
        dev = mon.DevelopmentSession(docker, marker, folder)
        require(dev.ids == evidence['development_ids'], 'policy_development_identity')
        dev.stop()
        result = {'kind': 'fixed_local_policy_p1_candidate', 'batch_id': marker.run_id,
                  'cell': 'E3-F', 'repetition': 1, 'design_sha256': DESIGN_SHA,
                  'experimental_validity': 'pending_review', 'workload_authorized': False,
                  'temporal_recovery_verified': False, 'topology_verified': False}
        if mon.windows_preflight_sample()['available_mib'] < 1536:
            dev.restore()
            require(current_handoff(docker, root) == previous, 'policy_deferred_owner_changed')
            result.update(result='DEFERRED', reason='policy_post_stop_floor',
                          development_restoration='PASS', runtime_owner_verified=True)
            return mon.seal_and_copy(folder, root, marker, result)
        runner = PolicyCandidate(docker, marker, folder, evidence, mon.pair_spec(3))
        runner.treatment = 'OFF'
        begin = e2.now_ms()
        receipt = runner.arm('B')
        capture = {'start_ms': begin, 'end_ms': e2.now_ms()}
        mon.write_json(folder / 'capture-bounds.json', capture)
        arm = folder / 'B'
        owner = mon.read_json(arm / 'final-ownership.json')
        result['run_id'] = receipt['run_id']
        result['idle_admission'] = mon.read_json(arm / 'idle-admission.json')
        if result['idle_admission']['passed'] is False:
            windows = mon.windows_preflight_sample()['available_mib']
            mon.write_json(folder / 'restore-memory-admission.json', {
                'windows_available_mib': windows, 'windows_floor_mib': 1536,
                'passed': type(windows) is int and windows >= 1536,
            })
            require(type(windows) is int and windows >= 1536, 'policy_restore_memory_floor')
        dev.restore()
        result['development_restoration'] = 'PASS'
        require(mon.verify_closed_owner(docker, owner, receipt, evidence, runner.closed_volumes),
                'policy_final_owner')
        mon.verify_prom_history(docker, docker.containers(), runner.prom_history, owner)
        result.update(runtime_owner_verified=True, final_ownership=owner, previous_epochs=runner.previous_epochs)
        if result['idle_admission']['passed'] is False:
            result.update(result='DEFERRED', reason=result['idle_admission']['reason'],
                          measurement_started=False, e3_main_evaluated=False)
        else:
            try:
                review = closed_review(arm, receipt['run_id'], capture, owner['container_ids'])
                mon.write_json(folder / 'review.json', review)
                result.update(result='ACCOUNTING_CANDIDATE_COMPLETE' if accounting_complete(review)
                              else 'INCOMPLETE', review=review)
            except (SafetyError, OSError, ValueError, KeyError, TypeError) as exc:
                result.update(result='INCOMPLETE', reason=str(exc) if isinstance(exc, SafetyError)
                              else type(exc).__name__)
        require(own_sources() == own_sha, 'policy_final_source_changed')
        mon.verify_sources(mon.ROOT, evidence['historical_sources'])
        return mon.seal_and_copy(folder, root, marker, result)
    except (Exception, KeyboardInterrupt) as exc:
        try:
            if not os.path.lexists(folder / 'SHA256SUMS'):
                mon.write_json(folder / 'failure.json', {
                    'reason': str(exc) if isinstance(exc, SafetyError) else type(exc).__name__,
                    'workload_authorized': False})
            if runner is not None:
                runner.stop_owned_after_failure()
        except Exception:
            print('Closure unverified; preserve marker and evidence.', flush=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--approve-fixed-local-policy-only', action='store_true', required=True)
    parser.parse_args()
    try:
        result = run()
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0 if result['result'] == 'ACCOUNTING_CANDIDATE_COMPLETE' else 1
    except (Exception, KeyboardInterrupt) as exc:
        print('DENIED: ' + (str(exc) if isinstance(exc, SafetyError) else type(exc).__name__))
        print('Preserve evidence and marker if created. No automatic retry.')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
