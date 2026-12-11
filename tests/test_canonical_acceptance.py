import json
import tempfile
import unittest
from pathlib import Path

from cni_chain.acceptance import main as acceptance_main
from cni_chain.metrics import simulate_slo
from cni_chain.naive import naive_control_passes, run_naive_incident
from cni_chain.pressure import memory_pressure_passes, run_memory_pressure
from cni_chain.scenario import run_canonical_scenario, run_chaos_suite


class CanonicalScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result = run_canonical_scenario()
        cls.report = cls.result.report

    def test_audit_passes_all_invariants(self) -> None:
        self.assertTrue(self.result.audit.passed, [c.to_dict() for c in self.result.audit.checks if not c.passed])
        self.assertTrue(all(check.passed for check in self.result.audit.checks))

    def test_switch_meets_two_second_budget(self) -> None:
        latency = self.report["summary"]["affected_switch_latency_ms"]
        self.assertIsNotNone(latency)
        self.assertLessEqual(latency, 2_000)
        self.assertEqual(latency, 598)

    def test_early_ready_was_denied(self) -> None:
        self.assertGreaterEqual(self.report["summary"]["early_ready_denied"], 2)
        denied_generations = {detail["at_ms"] for detail in self.report["early_ready_denied_details"]}
        self.assertEqual(len(denied_generations), 2)

    def test_delayed_old_cleanup_was_fenced(self) -> None:
        self.assertEqual(self.report["summary"]["old_cleanup_status"], "FENCED")
        decisions = self.report["summary"]["old_cleanup_decisions"]
        self.assertTrue(any(decision.get("decision") == "STALE_GENERATION_FENCE" for decision in decisions))
        self.assertTrue(any(decision.get("status") == "FENCED_REUSE_GUARD" for decision in decisions))

    def test_traffic_for_affected_and_unaffected(self) -> None:
        traffic = self.report["summary"]["traffic"]
        affected = traffic["cni-81800/cni-demo-81800"]
        unaffected = traffic["platform/billing-api-81800"]
        failed_pod = traffic["cni-fail-81800/cni-policy-fail-81800"]
        self.assertGreater(affected["total"], 0)
        self.assertEqual(affected["misrouted"], 0)
        self.assertEqual(affected["dropped"], 0)
        self.assertGreaterEqual(unaffected["total"], 140)
        self.assertEqual(unaffected["misrouted"], 0)
        self.assertEqual(unaffected["dropped"], 0)
        self.assertEqual(failed_pod["misrouted"], 0)

    def test_final_route_count(self) -> None:
        routes = self.report["summary"]["final_affected_default_routes"]
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0]["generation"], 2)


class SupportingGateTests(unittest.TestCase):
    def test_naive_control_reproduces_pathologies(self) -> None:
        report = run_naive_incident()
        self.assertTrue(naive_control_passes(report))
        required = {
            "READY_BEFORE_ALL_PLUGINS",
            "STALE_CLEANUP_DELETED_NEW_ROUTE",
            "STALE_DEL_RELEASED_NEW_IP",
            "RESIDUAL_DUAL_DEFAULT_ROUTES",
            "TRAFFIC_SENT_TO_PREVIOUS_POD",
        }
        self.assertTrue(required.issubset(set(report["pathology_codes"])))
        self.assertEqual(report["final_default_route_count"], 2)

    def test_memory_pressure_five_families(self) -> None:
        cases = run_memory_pressure()
        self.assertEqual(len(cases), 5)
        self.assertTrue(memory_pressure_passes(cases))
        self.assertEqual({case["family"] for case in cases}, {
            "attachments",
            "ip_leases",
            "routes",
            "plugin_result_waiters",
            "cleanup_queue",
        })

    def test_slo_budgets(self) -> None:
        slo = simulate_slo(iterations=1_000, switch_latency_ms=598)
        self.assertTrue(slo.passes)
        self.assertLessEqual(slo.p99_increase_ratio, 0.10)
        self.assertGreaterEqual(slo.throughput_ratio, 0.80)

    def test_chaos_suite_small(self) -> None:
        chaos = run_chaos_suite(seeds=12)
        self.assertTrue(chaos["passed"], chaos["failures"])
        self.assertTrue(chaos["all_probes_delivered"])
        self.assertEqual(chaos["seeds"], 12)

    def test_cli_quick_acceptance_writes_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            exit_code = acceptance_main(["--quick", "--output", directory])
            self.assertEqual(exit_code, 0)
            report_path = Path(directory) / "cni-chain-report.json"
            self.assertTrue(report_path.exists())
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertTrue(report["overall_passed"])
            self.assertEqual(report["gate_count"], 14)
            self.assertTrue((Path(directory) / "cni-chain-trace.jsonl").exists())


if __name__ == "__main__":
    unittest.main()
