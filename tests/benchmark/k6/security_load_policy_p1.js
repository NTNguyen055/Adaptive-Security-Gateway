// Fixed low-rate read-only localhost policy-boundary candidate, repetition 1.
// Never execute outside the reviewed Group B lifecycle.
import exec from 'k6/execution';
import http from 'k6/http';
import { classify, ROUTES, USER_AGENT } from './e1_contract.js';

const runId = __ENV.ASG_SL_RUN_ID;
const design = '69395681848f52db54a6285eed7e7d3e7d218440d982b8b68f984464e00cce5d';
if (!/^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{16}$/.test(runId || '') ||
    __ENV.ASG_SL_DESIGN !== design || __ENV.ASG_SL_MODE !== 'FIXED_LOCAL_POLICY_P1') {
    throw new Error('fixed_local_policy_p1');
}
const slots = Object.freeze({
    before: Object.freeze([
        'R01', 'R01', 'R02', 'R02', 'R01', 'R01', 'R03', 'R03', 'R02', 'R01',
        'R01', 'R02', 'R02', 'R02', 'R03', 'R03', 'R01', 'R01', 'R01', 'R01',
        'R01', 'R01', 'R02', 'R02', 'R01', 'R03', 'R01', 'R02', 'R03', 'R01'
    ]),
    event: Object.freeze([
        'R01', 'R01', 'R02', 'R01', 'R01', 'R02', 'R02', 'R01', 'R03', 'R03',
        'R01', 'R01', 'R01', 'R02', 'R03', 'R01', 'R02', 'R02', 'R03', 'R01',
        'R03', 'R01', 'R01', 'R02', 'R03', 'R02', 'R01', 'R01', 'R01', 'R02',
        'R01', 'R02', 'R01', 'R01', 'R03', 'R02', 'R02', 'R01', 'R03', 'R01',
        'R02', 'R01', 'R03', 'R01', 'R01', 'R02', 'R01', 'R03', 'R01', 'R02',
        'R02', 'R02', 'R03', 'R01', 'R01', 'R01', 'R02', 'R03', 'R01', 'R01',
        'R01', 'R03', 'R02', 'R01', 'R01', 'R02', 'R03', 'R02', 'R01', 'R01',
        'R01', 'R01', 'R02', 'R02', 'R03', 'R02', 'R01', 'R01', 'R03', 'R01',
        'R03', 'R01', 'R01', 'R03', 'R02', 'R02', 'R01', 'R01', 'R01', 'R02',
        'R01', 'R02', 'R01', 'R03', 'R02', 'R02', 'R01', 'R01', 'R03', 'R01',
        'R01', 'R02', 'R02', 'R03', 'R01', 'R01', 'R01', 'R03', 'R02', 'R01',
        'R01', 'R02', 'R02', 'R02', 'R03', 'R01', 'R03', 'R01', 'R01', 'R01',
        'R02', 'R01', 'R01', 'R01', 'R01', 'R02', 'R01', 'R02', 'R03', 'R03',
        'R01', 'R02', 'R01', 'R03', 'R02', 'R01', 'R01', 'R01', 'R02', 'R03',
        'R01', 'R03', 'R02', 'R01', 'R01', 'R01', 'R02', 'R01', 'R03', 'R02',
        'R02', 'R01', 'R03', 'R01', 'R02', 'R01', 'R02', 'R01', 'R03', 'R01',
        'R03', 'R02', 'R01', 'R01', 'R02', 'R03', 'R01', 'R02', 'R01', 'R01',
        'R03', 'R02', 'R03', 'R01', 'R01', 'R02', 'R01', 'R01', 'R02', 'R01'
    ]),
    recovery: Object.freeze([
        'R01', 'R02', 'R02', 'R01', 'R01', 'R02', 'R03', 'R01', 'R03', 'R01',
        'R01', 'R01', 'R02', 'R01', 'R02', 'R03', 'R01', 'R02', 'R01', 'R03',
        'R01', 'R02', 'R01', 'R01', 'R02', 'R02', 'R03', 'R03', 'R01', 'R01',
        'R01', 'R01', 'R03', 'R02', 'R02', 'R03', 'R01', 'R01', 'R01', 'R02',
        'R03', 'R01', 'R02', 'R02', 'R02', 'R03', 'R01', 'R01', 'R01', 'R01',
        'R01', 'R02', 'R01', 'R02', 'R03', 'R01', 'R02', 'R03', 'R01', 'R01'
    ]),
});
const first = Object.freeze({ before: 0, event: 30, recovery: 210 });

function phase(startTime, duration, rate, timeUnit, vus) {
    return { executor: 'constant-arrival-rate', startTime, duration, rate, timeUnit,
        preAllocatedVUs: vus, maxVUs: vus, gracefulStop: '15s', exec: 'sendBenign' };
}

export const options = {
    scenarios: {
        before: phase('0s', '59s', 1, '2s', 1),
        event: phase('60s', '59.833s', 3, '1s', 2),
        recovery: phase('120s', '119s', 1, '2s', 1),
    },
    tags: { arm: 'B', run_id: runId, design_sha256: design },
    maxRedirects: 0,
    insecureSkipTLSVerify: false,
    discardResponseBodies: true,
    throw: false,
    noConnectionReuse: false,
    noVUConnectionReuse: false,
    noCookiesReset: false,
    systemTags: ['check', 'error_code', 'expected_response', 'method', 'name',
        'proto', 'scenario', 'status', 'tls_version'],
};

export function sendBenign() {
    const phaseName = exec.scenario.name;
    const index = exec.scenario.iterationInTest;
    const route = slots[phaseName] && slots[phaseName][index];
    if (!route || !ROUTES[route] || __ENV.GODEBUG !== 'http2client=0') {
        exec.test.abort('fixed_local_policy_slot_denied');
        return;
    }
    const spec = ROUTES[route];
    if (!['/','/userappointment/','/User_SearchAppointment/'].includes(spec.path)) {
        exec.test.abort('fixed_local_policy_route_denied');
        return;
    }
    const slot = first[phaseName] + index;
    const start = Date.now();
    console.log(JSON.stringify({ event: 'attempt_start', run_id: runId, slot_id: slot,
        route_id: route, phase: phaseName, scenario_start_ms: exec.scenario.startTime,
        start_ms: start }));
    const response = http.get('https://127.0.0.1:18443' + spec.path, {
        headers: { 'User-Agent': USER_AGENT, Accept: 'text/html' },
        redirects: 0, timeout: '10s', responseType: 'text', tags: { name: route },
    });
    const end = Date.now();
    const result = classify(response, spec.marker);
    const ids = Object.entries(response.headers || {}).filter(([name]) =>
        name.toLowerCase() === 'x-request-id');
    const id = result.outcome === 'http' && ids.length === 1 &&
        /^[a-f0-9]{32}$/.test(String(ids[0][1])) ? String(ids[0][1]) : null;
    console.log(JSON.stringify({ event: 'attempt_end', run_id: runId, slot_id: slot,
        end_ms: end, outcome: result.outcome, status: result.status, request_id: id,
        html: result.html, marker_present: result.marker_present, duration_ms: result.timings_ms.duration }));
    if (result.outcome === 'http' && (result.protocol !== 'HTTP/1.1' ||
        !['tls1.2', 'tls1.3'].includes(result.tls_version))) {
        exec.test.abort('fixed_local_policy_transport_contract');
    }
}

export function handleSummary(data) {
    return { stdout: JSON.stringify(data) + '\n' };
}
