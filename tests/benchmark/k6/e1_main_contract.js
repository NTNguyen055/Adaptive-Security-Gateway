// Main E1 schedule/options. Pure functions; no network or filesystem actions.
export const VERSION = 'E1-MAIN-v2';
const PHASES = { warmup: 60, measurement: 120 };
const LEVELS = { L1: [1, 2], L2: [1, 1], L3: [2, 1] };
const MIX = ['R01', 'R01', 'R01', 'R01', 'R01', 'R02', 'R02', 'R02', 'R03', 'R03'];

function require(condition, reason) {
    if (!condition) throw new Error(reason);
}

export function schedule(pairId, sha256) {
    require(typeof pairId === 'string' && /^L[123]-P[123]$/.test(pairId), 'main_pair_not_allowed');
    const level = pairId.slice(0, 2);
    const seed = 2026120500 + Number(level[1]) * 10 + Number(pairId[4]);
    const [rate, timeUnit] = LEVELS[level];
    const result = { version: VERSION, pair_id: pairId, seed, level, rate, time_unit_s: timeUnit };
    for (const phase of Object.keys(PHASES)) {
        const slots = PHASES[phase] * rate / timeUnit;
        const routes = [];
        for (let block = 0; block < slots / 10; block += 1) {
            const order = MIX.map((_, index) => ({ index,
                hash: sha256(`${VERSION}:${seed}:${phase}:${block}:${index}`) }));
            order.sort((a, b) => a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : a.index - b.index);
            routes.push(...order.map(item => MIX[item.index]));
        }
        result[phase] = routes;
    }
    return result;
}

export function scenarioOptions(trace, execName) {
    const [rate, timeUnit] = LEVELS[trace.level];
    require(trace.rate === rate && trace.time_unit_s === timeUnit, 'main_rate_mismatch');
    const common = { executor: 'constant-arrival-rate', rate, timeUnit: `${timeUnit}s`,
        preAllocatedVUs: 4, maxVUs: 4, gracefulStop: '15s', exec: execName };
    const halfInterval = timeUnit / (2 * rate);
    return {
        warmup: { ...common, startTime: '0s', duration: `${60 - halfInterval}s` },
        measurement: { ...common, startTime: '60s', duration: `${120 - halfInterval}s` },
    };
}

export function routeAt(trace, phase, index) {
    require(Object.prototype.hasOwnProperty.call(PHASES, phase), 'invalid_phase');
    require(Number.isInteger(index) && index >= 0 && index < trace[phase].length, 'attempt_budget');
    return trace[phase][index];
}

export function mainOptions(trace, arm, runId, execName) {
    require(execName === 'observeSlot' || execName === 'sendE1', 'invalid_executor');
    require(arm === 'A' || arm === 'B', 'invalid_arm');
    require(typeof runId === 'string' && /^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{16}$/.test(runId), 'invalid_run_id');
    return {
        scenarios: scenarioOptions(trace, execName),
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
}
