# Test directory guide

Run commands from the repository root. Start with [local setup](../docs/LOCAL_DEVELOPMENT.md).
Use `test_*.py` for discoverable test cases, `run_*.py` for explicit lab runs and
`check_*.py` for manual checks. Keep phase numbers in the research reports.

| Scope | Where to look |
|---|---|
| Gateway Lua and Django regression | [run-unit.sh](run-unit.sh), [Lua tests](../nginx/tests/), [Django tests](../docappsystem/docappsystem/tests/) |
| Jenkins | [run-ci.sh](run-ci.sh), [research regression](ci/run-research-ci.sh), [Gateway runtime](ci/gateway-suite-runtime.sh) |
| CI runner checks | [Lua suite parity](ci/check-ci-suite-parity.sh), [failure handling](ci/test-ci-fail-closed.sh) |
| Risk configuration | [preflight](configuration/check_risk_config.py), [tests](configuration/test_check_risk_config.py) |
| Feature extraction and dataset contracts | [behavioral](behavioral/) |
| Benchmark protocols, fixtures and unit tests | [benchmark](benchmark/README.md) |
| Gateway failure handling | [wiring checks](gateway_fault_lab/test_gateway_fault_wiring.py), [fault lab](gateway_fault_lab/) |
| Monitoring and dashboard tests | [monitoring](../monitoring/), [grafana](../grafana/) |

## ML integration (P4)

- [Inference tests](ml_integration/test_ml_inference_service.py) verify model integrity, 58 evaluation windows, input handling and loopback HTTP. Install [ML dependencies](../ml/inference/requirements.txt). Override the Windows defaults with `ASG_ML_MODEL_DIR` and `ASG_TEST_EVALUATION_FILE` when needed.
- [Adaptive E2E](ml_integration/run_adaptive_e2e.py) recreates the [integration lab](ml_integration/compose.lab.yml), exercises OFF, SHADOW, ENFORCE and outage fallback, then tears down the lab.
- [Adaptive worker lab](ml_integration/run_adaptive_workers.py) checks concurrent updates, pressure, expiry and reload in a disposable OpenResty container. It compares CPU time with Git revision `b7867de`. See the [P6.2A acceptance record](../docs/P6_2A_ADAPTIVE_ACCEPTANCE.md) for prerequisites, results and limits.

## Gateway experiments (P5)

The [policy comparison](gateway_experiments/run_policy_comparison.py) runs E1–E5.
The [below-rate-limit experiment](gateway_experiments/run_below_rate_limit.py) compares benign and bot traffic.
Use only the [isolated experiment stack](gateway_experiments/compose.lab.yml).
The scripts can flush lab Redis, recreate containers and write results under `D:\ASG-Benchmark\P5`.

## Local website checks

[ML integration](local_website/check_ml_integration.py) and [full-system verification](local_website/check_full_system.py)
operate on the development stack with `.env.local`. They can recreate the gateway and change ML mode.
The full-system check also modifies a test account. Run on disposable local data.
