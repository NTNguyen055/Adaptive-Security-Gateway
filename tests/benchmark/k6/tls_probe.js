// Exactly one readiness GET. No workload and no certificate-verification exception.
import http from 'k6/http';
import exec from 'k6/execution';

export const options = {
    vus: 1,
    iterations: 1,
    maxRedirects: 0,
    insecureSkipTLSVerify: false,
    discardResponseBodies: false,
    throw: false,
};

export default function () {
    if (__ENV.ASG_E1_EXECUTE !== 'GUARDED_TLS_PROBE' || __ENV.GODEBUG !== 'http2client=0') {
        exec.test.abort('guarded_probe_required');
        return;
    }
    const res = http.get('https://127.0.0.1:18443/health/', { redirects: 0, timeout: '10s' });
    let healthy = false;
    try {
        const data = res.json();
        healthy = data.status === 'healthy' && data.checks.db === 'ok' && data.checks.cache === 'ok';
    } catch (_) {
        healthy = false;
    }
    if (res.status !== 200 || res.proto !== 'HTTP/1.1' || !healthy) {
        exec.test.abort('tls_health_contract');
        return;
    }
    console.log(JSON.stringify({ event: 'tls_probe', status: res.status, protocol: res.proto,
        tls_version: res.tls_version, healthy: true }));
}
