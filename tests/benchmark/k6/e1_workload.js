// Pilot candidate only. Launch authorization belongs to the future guarded runner.
import http from 'k6/http';
import exec from 'k6/execution';
import { check } from 'k6';
import { classify, FIXTURE, FIXTURE_SHA, requestSpec, scenarioOptions, schedule, SEED,
    USER_AGENT, validateIdentity, VERSION } from './e1_contract.js';

const arm = __ENV.ASG_E1_ARM;
const runId = __ENV.ASG_E1_RUN_ID;
validateIdentity(arm, runId);
const trace = JSON.parse(open('./e1_schedule.json'));
if (JSON.stringify(trace) !== JSON.stringify(schedule())) {
    throw new Error('schedule_mismatch');
}

export const options = {
    scenarios: scenarioOptions(),
    maxRedirects: 0,
    insecureSkipTLSVerify: false,
    noCookiesReset: false,
    noConnectionReuse: false,
    noVUConnectionReuse: false,
    discardResponseBodies: true,
    throw: false,
    systemTags: ['status', 'method', 'name', 'check', 'error_code', 'proto', 'tls_version',
        'scenario', 'expected_response'],
    tags: { arm, run_id: runId, trace: VERSION },
};

function authorized() {
    // A convenience latch, NOT a security boundary. The runner must enforce effective options,
    // exclusive lock, resource watchdog, verified runtime and certificate policy.
    if (__ENV.ASG_E1_EXECUTE !== 'GUARDED_PILOT' || __ENV.GODEBUG !== 'http2client=0') {
        exec.test.abort('guarded_pilot_required');
        throw new Error('guarded_pilot_required');
    }
}

export function setup() {
    authorized();
    console.log(JSON.stringify({ event: 'schedule', run_id: runId, arm, trace,
        fixture_id: FIXTURE, fixture_sha256: FIXTURE_SHA, label: 'benign', schema: 1 }));
}

export function sendE1() {
    authorized();
    const phase = exec.scenario.name;
    const index = exec.scenario.iterationInTest;
    let spec;
    try {
        spec = requestSpec(arm, phase, index);
    } catch (error) {
        exec.test.abort('request_spec_denied');
        throw error;
    }
    const common = { schema: 1, run_id: runId, arm, scenario: 'E1', cohort: phase,
        trace_version: VERSION, seed: SEED, fixture_id: FIXTURE, label: 'benign',
        started_index: index, planned_slot_id: null, route_id: spec.routeId, method: 'GET',
        expected_status: 200, marker_contract: spec.routeId + '-v1' };
    const start = Date.now();
    console.log(JSON.stringify({ ...common, event: 'attempt_start', start_ms: start,
        scenario_start_ms: exec.scenario.startTime }));

    // No credentials, query, forwarding headers, browser assets, redirect, or explicit retry.
    const params = {
        headers: { 'User-Agent': USER_AGENT, Accept: 'text/html' },
        redirects: 0, timeout: '10s', responseType: 'text',
        tags: { name: spec.routeId, route_id: spec.routeId, cohort: phase },
        responseCallback: http.expectedStatuses(200),
    };
    const httpStart = Date.now();
    const response = http.get(spec.url, params);
    const end = Date.now();
    const outcome = classify(response, spec.marker);
    console.log(JSON.stringify({ ...common, event: 'attempt_end', start_ms: start,
        http_start_ms: httpStart, end_ms: end, wall_ms: end >= httpStart ? end - httpStart : null, ...outcome }));
    check(outcome, { 'route_contract': (result) => result.contract_success },
        { route_id: spec.routeId, cohort: phase });
    if (outcome.outcome === 'http' && outcome.protocol !== 'HTTP/1.1') {
        exec.test.abort('unexpected_http_protocol');
    }
}

export function handleSummary(data) {
    return { stdout: JSON.stringify(data) + '\n' };
}
