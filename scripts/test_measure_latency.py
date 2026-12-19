import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


MODULE_PATH = Path(__file__).with_name("measure-latency.py")
SPEC = importlib.util.spec_from_file_location("measure_latency", MODULE_PATH)
measure_latency = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(measure_latency)


class LatencyHarnessTests(unittest.TestCase):
    def test_nearest_rank_percentiles(self):
        self.assertEqual(measure_latency.percentile([1, 2, 3, 4], 0.50), 2)
        self.assertEqual(measure_latency.percentile([1, 2, 3, 4], 0.95), 4)
        self.assertIsNone(measure_latency.percentile([], 0.99))

    def test_stall_threshold_is_strict_and_sums_only_stalls(self):
        count, total = measure_latency.stall_summary([500, 1000, 1000.5, 1200], 1000)
        self.assertEqual(count, 2)
        self.assertEqual(total, 2200.5)

    def test_summaries_report_timeouts_errors_p99_warning_and_unknown_strategy(self):
        metrics = {name: 10.0 for name in measure_latency.METRICS}
        samples = [
            {
                "target_id": "site",
                "connection_mode": "cold",
                "http_status": 200,
                "timeout": False,
                "error_type": None,
                "connection_reused": False,
                "sample_valid": True,
                "metrics": metrics,
            },
            {
                "target_id": "site",
                "connection_mode": "cold",
                "http_status": None,
                "timeout": True,
                "error_type": "TimeoutError",
                "connection_reused": False,
                "sample_valid": True,
                "metrics": metrics,
            },
        ]
        result = measure_latency.summarize(
            samples, [{"id": "site"}], "not_applicable",
        )[0]
        self.assertEqual(result["sample_count"], 2)
        self.assertEqual(result["timeout_ratio"], 0.5)
        self.assertEqual(result["error_type_counts"], {"TimeoutError": 1})
        self.assertTrue(any("p99" in warning for warning in result["warnings"]))
        self.assertIsNone(result["strategy"])
        self.assertIn("unverified", result["strategy_status"])

    def test_profile_state_checks_presence_without_modifying_files(self):
        class FakeBackend:
            def __init__(self, path):
                self.path = path

            def profile_dir(self):
                return self.path

        with tempfile.TemporaryDirectory() as temp_dir:
            profile_dir = Path(temp_dir)
            backend = FakeBackend(profile_dir)
            cold, error = measure_latency.verify_profile_state(backend, "cold")
            self.assertEqual(cold["status"], "pass")
            self.assertIsNone(error)
            profile = profile_dir / "sample.json"
            profile.write_text("{}", encoding="utf-8")
            warm, error = measure_latency.verify_profile_state(backend, "warm")
            self.assertEqual(warm["status"], "pass")
            self.assertIsNone(error)
            self.assertTrue(profile.exists())

    def test_strategy_snapshot_records_run_scope_ids_without_profile_keys(self):
        class FakeBackend:
            def __init__(self, path):
                self.path = path

            def profile_dir(self):
                return self.path

        with tempfile.TemporaryDirectory() as temp_dir:
            profile_dir = Path(temp_dir)
            (profile_dir / "net-hash.json").write_text(
                json.dumps({
                    "net_key": "sensitive-network-key",
                    "targets": [
                        {"key": "sensitive.example", "active": 17},
                        {"key": "other.example", "active": None},
                    ],
                }),
                encoding="utf-8",
            )
            result = measure_latency.snapshot_active_strategies(FakeBackend(profile_dir))
            self.assertEqual(result["status"], "verified")
            self.assertEqual(result["active_strategy_ids"], [17])
            self.assertNotIn("sensitive.example", json.dumps(result))
            self.assertNotIn("sensitive-network-key", json.dumps(result))

    def test_yok_handle_setting_is_warning_not_a_preflight_failure(self):
        backend = measure_latency.WindowsBackend()
        with (
            patch.object(backend, "is_admin", return_value=True),
            patch.object(backend, "process_names", return_value=set()),
        ):
            report, failures = backend.verify_bypass(
                "closed",
                {
                    "known_dpi_process_names": [],
                    "handle_inspector": "YOK",
                },
                None,
                "not_applicable",
            )
        self.assertEqual(failures, [])
        self.assertEqual(report["checks"]["windivert_handles"]["status"], "warning")
        self.assertTrue(report["warnings"])

    def test_preflight_failure_skips_behavioral_network_probe(self):
        class FakeBackend:
            def verify_bypass(self, *_args):
                return {"checks": {}}, ["process check failed"]

        report, failures = measure_latency.run_preflight(
            FakeBackend(),
            "closed",
            {"control_target_id": "control"},
            [{
                "id": "control",
                "url": "https://example.invalid/",
                "method": "GET",
                "role": "control",
            }],
            None,
            "not_applicable",
            1.0,
            1000.0,
        )
        self.assertEqual(failures, ["process check failed"])
        self.assertEqual(report["checks"]["behavioral_control"]["status"], "not_run")


if __name__ == "__main__":
    unittest.main()
