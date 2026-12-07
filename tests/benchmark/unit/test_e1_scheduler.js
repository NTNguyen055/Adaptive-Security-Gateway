// Full-duration scheduler probe: no k6/http import and no application requests.
import exec from 'k6/execution';
import { requestSpec, scenarioOptions, validateIdentity, VERSION } from '../k6/e1_contract.js';

const arm = __ENV.ASG_E1_ARM;
const runId = __ENV.ASG_E1_RUN_ID;
validateIdentity(arm, runId);

export const options = {
    scenarios: scenarioOptions(),
    tags: { arm, run_id: runId, trace: VERSION },
    systemTags: ['scenario'],
};

export function sendE1() {
    const phase = exec.scenario.name;
    const index = exec.scenario.iterationInTest;
    let spec;
    try {
        spec = requestSpec(arm, phase, index);
    } catch (error) {
        exec.test.abort('scheduler_probe_budget');
        throw error;
    }
    console.log(JSON.stringify({ phase, index, route: spec.routeId, start_ms: Date.now() }));
}
