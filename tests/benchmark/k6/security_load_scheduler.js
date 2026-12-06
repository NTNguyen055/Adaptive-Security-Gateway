// Fixed zero-HTTP qualification. No target, HTTP import, payload, or live mode.
import exec from 'k6/execution';

const runId = __ENV.ASG_SL_RUN_ID;
const design = '2c66aaa583c466a4ed7910b6520ee75e6027fc9acacf5891eb105cd1a3af8b58';
if (!/^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{16}$/.test(runId || '') ||
    __ENV.ASG_SL_DESIGN !== design || __ENV.ASG_SL_MODE !== 'ZERO_HTTP') {
    throw new Error('scheduler_qualification_only');
}

function phase(startTime, duration, rate, timeUnit, vus) {
    return { executor: 'constant-arrival-rate', startTime, duration, rate, timeUnit,
        preAllocatedVUs: vus, maxVUs: vus, gracefulStop: '15s', exec: 'observeSlot' };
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
    systemTags: ['check', 'error_code', 'expected_response', 'method', 'name',
        'proto', 'scenario', 'status', 'tls_version'],
};

export function observeSlot() {
    console.log(JSON.stringify({ event: 'slot', run_id: runId, design_sha256: design,
        phase: exec.scenario.name, index: exec.scenario.iterationInTest,
        start_ms: Date.now(), scenario_start_ms: exec.scenario.startTime }));
}

export function handleSummary(data) {
    return { stdout: JSON.stringify(data) + '\n' };
}
