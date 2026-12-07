// Guarded main workload. Execute only through main_runner.py after explicit approval.
import crypto from 'k6/crypto';
import http from 'k6/http';
import exec from 'k6/execution';
import { check } from 'k6';
import { classify, FIXTURE, FIXTURE_SHA, ORIGINS, ROUTES, USER_AGENT } from './e1_contract.js';
import { mainOptions, routeAt, schedule, VERSION } from './e1_main_contract.js';

const MAIN_EXECUTION_ENABLED = true;
const arm = __ENV.ASG_E1_ARM;
const runId = __ENV.ASG_E1_RUN_ID;
const trace = schedule(__ENV.ASG_E1_PAIR, value => crypto.sha256(value, 'hex'));
export const options = mainOptions(trace, arm, runId, 'sendE1');

function authorized() {
    // Not a security boundary. Future runner must independently enforce all runtime gates.
    if (!MAIN_EXECUTION_ENABLED || __ENV.ASG_E1_EXECUTE !== 'GUARDED_MAIN' ||
        __ENV.GODEBUG !== 'http2client=0') {
        exec.test.abort('main_execution_not_approved');
        throw new Error('main_execution_not_approved');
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
    let routeId;
    try {
        routeId = routeAt(trace, phase, index);
    } catch (error) {
        exec.test.abort('request_spec_denied');
        throw error;
    }
    const spec = ROUTES[routeId];
    const common = { schema: 1, run_id: runId, arm, scenario: 'E1', cohort: phase,
        trace_version: VERSION, seed: trace.seed, fixture_id: FIXTURE, label: 'benign',
        started_index: index, planned_slot_id: null, route_id: routeId, method: 'GET',
        expected_status: 200, marker_contract: routeId + '-v1' };
    const start = Date.now();
    console.log(JSON.stringify({ ...common, event: 'attempt_start', start_ms: start,
        scenario_start_ms: exec.scenario.startTime }));
    const params = {
        headers: { 'User-Agent': USER_AGENT, Accept: 'text/html' },
        redirects: 0, timeout: '10s', responseType: 'text',
        tags: { name: routeId, route_id: routeId, cohort: phase },
        responseCallback: http.expectedStatuses(200),
    };
    const httpStart = Date.now();
    const response = http.get(ORIGINS[arm] + spec.path, params);
    const end = Date.now();
    const outcome = classify(response, spec.marker);
    console.log(JSON.stringify({ ...common, event: 'attempt_end', start_ms: start,
        http_start_ms: httpStart, end_ms: end, wall_ms: end >= httpStart ? end - httpStart : null, ...outcome }));
    check(outcome, { 'route_contract': (result) => result.contract_success },
        { route_id: routeId, cohort: phase });
    if (outcome.outcome === 'http' && outcome.protocol !== 'HTTP/1.1') {
        exec.test.abort('unexpected_http_protocol');
    }
}

export function handleSummary(data) {
    return { stdout: JSON.stringify(data) + '\n' };
}
