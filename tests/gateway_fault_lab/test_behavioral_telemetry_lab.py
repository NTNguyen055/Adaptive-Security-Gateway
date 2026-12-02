"""Offline checks for exact behavioral metric coverage and bounded labels."""

from collections import Counter
import unittest

from run_behavioral_telemetry_lab import PREFIX, cases, verify_metrics


def fixture():
    arrivals = Counter(route for _, _, _, route, _, _, _ in cases())
    outcomes = Counter((route, str(status // 100) + "xx") for _, _, _, route, status, _, _ in cases())
    login = Counter(outcome for _, _, _, _, _, outcome, _ in cases() if outcome is not None)
    lines = []
    for route, count in arrivals.items():
        lines.extend([
            f'{PREFIX}arrivals_total{{route="{route}"}} {count}',
            f'{PREFIX}size_samples_total{{route="{route}"}} {count}',
            f'{PREFIX}request_bytes_total{{route="{route}"}} {count * 256}',
        ])
    for (route, status), count in outcomes.items():
        lines.append(f'{PREFIX}completions_total{{route="{route}",status_class="{status}"}} {count}')
    for outcome, count in login.items():
        lines.append(f'{PREFIX}login_outcomes_total{{outcome="{outcome}"}} {count}')
    return "\n".join(lines)


class BehavioralLabTests(unittest.TestCase):
    def test_expected_matrix(self):
        self.assertEqual(len(cases()), 13)
        self.assertEqual(sum(not case[-1] for case in cases()), 3)
        verify_metrics("", fixture())

    def test_missing_asset_arrival(self):
        with self.assertRaises(RuntimeError):
            verify_metrics("", fixture().replace('arrivals_total{route="static"} 2',
                                                 'arrivals_total{route="static"} 1'))

    def test_extra_native_arrival(self):
        with self.assertRaises(RuntimeError):
            verify_metrics("", fixture() + '\n' + PREFIX + 'arrivals_total{route="health"} 1')

    def test_fabricated_login_failure(self):
        with self.assertRaises(RuntimeError):
            verify_metrics("", fixture().replace('outcome="sync_v3_failure"} 1', 'outcome="sync_v3_failure"} 2'))

    def test_missing_size_samples(self):
        with self.assertRaises(RuntimeError):
            verify_metrics("", fixture().replace('size_samples_total{route="static"} 2',
                                                 'size_samples_total{route="static"} 1'))

    def test_counter_reset_rejected(self):
        with self.assertRaises(RuntimeError):
            verify_metrics(PREFIX + 'arrivals_total{route="main"} 10', fixture())

    def test_observation_failure_rejected(self):
        with self.assertRaises(RuntimeError):
            verify_metrics("", fixture() + '\n' + PREFIX + 'observation_errors_total{stage="arrival"} 1')

    def test_canary_label_rejected(self):
        with self.assertRaises(RuntimeError):
            verify_metrics("", fixture() + '\n' + PREFIX + 'arrivals_total{route="asgbehaviorcanary"} 1')


if __name__ == "__main__":
    unittest.main()
