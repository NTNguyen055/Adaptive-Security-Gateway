// Pure workload contract: no network, file writes, or k6 runtime dependencies.
export const VERSION = 'E1-MAIN-v1';
export const SEED = 20261203;
export const FIXTURE = 'asg-synthetic-v1';
export const FIXTURE_SHA = '6f85ed0e3c21e4b76e4c6b5a565a4e91e2f6afde11031e460a381191fea4b2f7';
export const USER_AGENT = 'Mozilla/5.0 ASG-Benchmark-E1/1.0';
export const ORIGINS = Object.freeze({ A: 'http://127.0.0.1:18000', B: 'https://127.0.0.1:18443' });
export const ROUTES = Object.freeze({
    R01: Object.freeze({ path: '/', marker: 'Synthetic' }),
    R02: Object.freeze({ path: '/userappointment/', marker: 'Synthetic Specialty' }),
    R03: Object.freeze({ path: '/User_SearchAppointment/', marker: 'Tìm kiếm lịch hẹn' }),
});
export const PHASES = Object.freeze({ warmup: 60, measurement: 120 });
const BLOCK = ['R01', 'R01', 'R01', 'R01', 'R01', 'R02', 'R02', 'R02', 'R03', 'R03'];

function require(condition, reason) {
    if (!condition) {
        throw new Error(reason);
    }
}

export function schedule() {
    // LCG32 + Fisher-Yates; unsigned arithmetic is deterministic across JS engines.
    let state = SEED;
    const trace = [];
    for (let offset = 0; offset < 180; offset += 10) {
        const block = BLOCK.slice();
        for (let i = block.length - 1; i > 0; i -= 1) {
            state = (Math.imul(1664525, state) + 1013904223) >>> 0;
            const j = Math.floor((state / 4294967296) * (i + 1));
            [block[i], block[j]] = [block[j], block[i]];
        }
        trace.push(...block);
    }
    return { version: VERSION, seed: SEED, level: 'L2', rate: 1,
        warmup: trace.slice(0, 60), measurement: trace.slice(60) };
}

const TRACE = schedule();

export function validateIdentity(arm, runId) {
    require(arm === 'A' || arm === 'B', 'invalid_arm');
    require(typeof runId === 'string' && /^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{16}$/.test(runId), 'invalid_run_id');
}

export function requestSpec(arm, phase, index) {
    require(arm === 'A' || arm === 'B', 'invalid_arm');
    require(phase === 'warmup' || phase === 'measurement', 'invalid_phase');
    require(Number.isInteger(index) && index >= 0 && index < PHASES[phase], 'attempt_budget');
    const routeId = TRACE[phase][index];
    return { routeId, url: ORIGINS[arm] + ROUTES[routeId].path, marker: ROUTES[routeId].marker };
}

export function scenarioOptions() {
    const common = { executor: 'constant-arrival-rate', rate: 1, timeUnit: '1s',
        preAllocatedVUs: 4, maxVUs: 4, gracefulStop: '15s', exec: 'sendE1' };
    // Close admission halfway between the final intended start and the next tick.
    // Nominal cohort windows remain 60s/120s; this is a pilot candidate correction.
    return {
        warmup: { ...common, startTime: '0s', duration: '59.5s' },
        measurement: { ...common, startTime: '60s', duration: '119.5s' },
    };
}

function numberOrNull(value) {
    return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null;
}

export function classify(response, marker) {
    const status = Number.isInteger(response.status) ? response.status : 0;
    const code = Number.isInteger(response.error_code) ? response.error_code : 0;
    // k6 assigns 14xx/15xx error codes to complete HTTP error responses too.
    const httpCode = status >= 400 && status <= 599 && code === 1000 + status;
    const complete = status >= 100 && status <= 599 && (code === 0 || httpCode);
    const contentType = Object.entries(response.headers || {}).find(([name]) =>
        name.toLowerCase() === 'content-type');
    const html = complete && !!contentType && /^text\/html(?:\s*;|\s*$)/i.test(String(contentType[1]));
    const markerPresent = complete && typeof response.body === 'string' && response.body.includes(marker);
    const ok = complete && status === 200 && html && markerPresent;
    const timings = {};
    for (const key of ['duration', 'blocked', 'connecting', 'tls_handshaking', 'sending', 'waiting', 'receiving']) {
        timings[key] = numberOrNull((response.timings || {})[key]);
    }
    return {
        outcome: complete ? 'http' : 'transport', status: complete ? status : null,
        observed_status: status || null, error_code: code || null, html, marker_present: markerPresent,
        contract_success: ok, protocol: ['HTTP/1.1', 'HTTP/2.0', 'HTTP/1.0'].includes(response.proto)
            ? response.proto : null,
        tls_version: ['tls1.0', 'tls1.1', 'tls1.2', 'tls1.3'].includes(response.tls_version)
            ? response.tls_version : null,
        timings_ms: timings,
    };
}
