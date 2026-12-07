// Native zero-HTTP scheduler verification only. No import of k6/http.
import crypto from 'k6/crypto';
import exec from 'k6/execution';
import { mainOptions, routeAt, schedule } from './e1_main_contract.js';

const trace = schedule(__ENV.ASG_E1_PAIR, value => crypto.sha256(value, 'hex'));
const arm = __ENV.ASG_E1_ARM;
const runId = __ENV.ASG_E1_RUN_ID;
export const options = mainOptions(trace, arm, runId, 'observeSlot');

function authorized() {
    if (__ENV.ASG_E1_EXECUTE !== 'MAIN_ZERO_HTTP' || __ENV.GODEBUG !== 'http2client=0') {
        exec.test.abort('main_zero_http_probe_required');
        throw new Error('main_zero_http_probe_required');
    }
}

export function setup() {
    authorized();
    console.log(JSON.stringify({ event: 'schedule', pair_id: trace.pair_id, arm, run_id: runId, trace }));
}

export function observeSlot() {
    authorized();
    const phase = exec.scenario.name;
    const index = exec.scenario.iterationInTest;
    const route = routeAt(trace, phase, index);
    console.log(JSON.stringify({ event: 'slot', phase, index, route, start_ms: Date.now(),
        scenario_start_ms: exec.scenario.startTime }));
}

export function handleSummary(data) {
    return { stdout: JSON.stringify(data) + '\n' };
}
