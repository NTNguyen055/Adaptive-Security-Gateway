// Can run with Node or k6; imports only the pure contract, never k6/http.
import { classify, requestSpec, scenarioOptions, schedule, validateIdentity } from '../k6/e1_contract.js';

export const options = { vus: 1, iterations: 1 };

function assert(condition, message) {
    if (!condition) throw new Error(message);
}

function rejects(fn) {
    let denied = false;
    try {
        fn();
    } catch (_) {
        denied = true;
    }
    assert(denied, 'expected denial');
}

export default function () {
    const trace = schedule();
    const tests = {
        deterministic: () => assert(JSON.stringify(trace) === JSON.stringify(schedule()), 'unstable trace'),
        phase_sizes: () => assert(trace.warmup.length === 60 && trace.measurement.length === 120, 'sizes'),
        block_mix: () => {
            for (const phase of ['warmup', 'measurement']) {
                for (let i = 0; i < trace[phase].length; i += 10) {
                    const block = trace[phase].slice(i, i + 10).sort().join(',');
                    assert(block === 'R01,R01,R01,R01,R01,R02,R02,R02,R03,R03', 'mix');
                }
            }
        },
        paired_routes: () => {
            for (const phase of ['warmup', 'measurement']) {
                for (let i = 0; i < trace[phase].length; i += 1) {
                    const a = requestSpec('A', phase, i);
                    const b = requestSpec('B', phase, i);
                    assert(a.routeId === b.routeId && a.marker === b.marker, 'pair mismatch');
                    assert(a.url.startsWith('http://127.0.0.1:18000/'), 'A origin');
                    assert(b.url.startsWith('https://127.0.0.1:18443/'), 'B origin');
                }
            }
        },
        rejects_identity: () => {
            rejects(() => validateIdentity('C', '20261203T000000Z-0123456789abcdef'));
            rejects(() => validateIdentity('A', 'bad'));
        },
        rejects_budget: () => {
            rejects(() => requestSpec('A', 'warmup', 60));
            rejects(() => requestSpec('B', 'measurement', 120));
            rejects(() => requestSpec('A', 'warmup', -1));
            rejects(() => requestSpec('A', 'other', 0));
            rejects(() => requestSpec('A', 'warmup', 0.5));
        },
        scenario_limits: () => {
            const s = scenarioOptions();
            assert(s.warmup.duration === '59.5s' && s.measurement.duration === '119.5s', 'duration');
            assert(s.measurement.startTime === '60s' && s.warmup.rate === 1 && s.measurement.rate === 1, 'rate');
            assert(s.warmup.maxVUs + s.measurement.maxVUs === 8, 'VUs');
        },
        success: () => assert(classify({ status: 200, body: 'Synthetic',
            headers: { 'Content-Type': 'text/html; charset=utf-8' } }, 'Synthetic').contract_success, 'success'),
        wrong_marker: () => assert(!classify({ status: 200, body: 'other',
            headers: { 'Content-Type': 'text/html' } }, 'Synthetic').contract_success, 'marker'),
        wrong_media: () => assert(!classify({ status: 200, body: 'Synthetic',
            headers: { 'Content-Type': 'application/json' } }, 'Synthetic').contract_success, 'media'),
        http_errors: () => {
            for (const status of [302, 403, 429, 503]) {
                const result = classify({ status, error_code: status >= 400 ? 1000 + status : 0 }, 'Synthetic');
                assert(result.outcome === 'http' && !result.contract_success, 'HTTP classification');
            }
        },
        transport_errors: () => {
            for (const status of [0, 200]) {
                const result = classify({ status, error_code: 1050, body: 'Synthetic' }, 'Synthetic');
                assert(result.outcome === 'transport' && result.status === null && !result.contract_success,
                    'transport classification');
            }
        },
        redacted_missing_timings: () => {
            const result = classify({ status: 0, error: 'secret', body: 'secret', timings: { duration: NaN } }, 'x');
            assert(result.timings_ms.duration === null && !JSON.stringify(result).includes('secret'), 'redaction');
        },
    };
    for (const [name, fn] of Object.entries(tests)) {
        fn();
        console.log(`PASS ${name}`);
    }
    console.log(`E1 CONTRACT: ${Object.keys(tests).length}/${Object.keys(tests).length} PASS`);
}
