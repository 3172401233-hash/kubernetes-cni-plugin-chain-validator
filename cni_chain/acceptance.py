"""Strict acceptance gates and JSON report generation."""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .metrics import simulate_slo, wall_smoke
from .naive import naive_control_passes, run_naive_incident
from .pressure import memory_pressure_passes, run_memory_pressure
from .scenario import deterministic_repeat_check, run_canonical_scenario, run_chaos_suite


def _gate(gate_id: str, title: str, passed: bool, evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"id": gate_id, "title": title, "passed": bool(passed), "evidence": evidence or {}}


def run_acceptance(quick: bool = False, output_dir: str | os.PathLike[str] = "artifacts") -> dict[str, Any]:
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    canonical = run_canonical_scenario()
    canonical_summary = canonical.report["summary"]
    switch_ms = int(canonical_summary["affected_switch_latency_ms"])

    naive_report = run_naive_incident(seed=81800)
    naive_ok = naive_control_passes(naive_report)

    pressure_cases = run_memory_pressure()
    pressure_ok = memory_pressure_passes(pressure_cases)

    iterations = 1000 if quick else 4000
    slo = simulate_slo(iterations=iterations, seed=81800, switch_latency_ms=switch_ms)
    wall = wall_smoke(iterations=500 if quick else 2000)

    chaos_seeds = 20 if quick else 80
    chaos = run_chaos_suite(seeds=chaos_seeds)

    determinism = deterministic_repeat_check()

    traffic = canonical_summary["traffic"]
    affected_traffic = traffic.get("cni-81800/cni-demo-81800", {})
    unaffected_traffic = traffic.get("platform/billing-api-81800", {})

    gates = [
        _gate(
            "canonical-invariants",
            "Canonical CNI race satisfies all generation, readiness, rollback and route invariants",
            canonical.audit.passed,
            {"failed_checks": [c.to_dict() for c in canonical.audit.checks if not c.passed]},
        ),
        _gate(
            "switch-within-2-seconds",
            "Affected Pod network switch completes within 2000 logical ms",
            canonical_summary["switch_within_deadline"],
            {"switch_latency_ms": switch_ms, "deadline_ms": 2000},
        ),
        _gate(
            "ready-barrier-denies-early",
            "Early Ready polls before policy completion are denied",
            canonical_summary["early_ready_denied"] >= 2,
            {"denied_attempts": canonical_summary["early_ready_denied"], "details": canonical.report["early_ready_denied_details"]},
        ),
        _gate(
            "stale-cleanup-fenced",
            "Delayed old DEL is fenced and preserves the new route/IP",
            any(check.check_id == "old-cleanup-generation-fence" and check.passed for check in canonical.audit.checks),
            {"old_cleanup_status": canonical_summary["old_cleanup_status"], "decisions": canonical_summary["old_cleanup_decisions"]},
        ),
        _gate(
            "cross-scope-reuse-rejected",
            "Same IP/netns reuse across Pod or namespace is rejected",
            canonical_summary["cross_scope_rejections"] >= 2,
            {"rejections": canonical.report["cross_scope_rejection_details"]},
        ),
        _gate(
            "partial-failure-rollback",
            "Policy failure rolls back IP/route/policy and never marks the generation Ready",
            any(check.check_id == "partial-failure-explicit-rollback" and check.passed for check in canonical.audit.checks),
            canonical_summary["partial_failure"],
        ),
        _gate(
            "p99-overhead-within-10-percent",
            "Hardened Pod network Ready P99 overhead is at most 10%",
            slo.p99_increase_ratio <= slo.p99_limit_ratio,
            slo.to_dict(),
        ),
        _gate(
            "throughput-at-least-80-percent",
            "Hardened normal network throughput retains at least 80% of baseline",
            slo.throughput_ratio >= slo.throughput_floor_ratio,
            slo.to_dict(),
        ),
        _gate(
            "memory-bounds-enforced",
            "Five required memory families have real item/byte caps and pressure rejects overflow",
            pressure_ok and all(check.passed for check in canonical.audit.checks if check.check_id == "memory-bounds"),
            {"pressure_cases": pressure_cases, "canonical_memory": canonical_summary["memory"]},
        ),
        _gate(
            "unaffected-pods-communicate",
            "Unaffected billing Pod completes all modeled probes",
            unaffected_traffic.get("total", 0) > 0 and unaffected_traffic.get("failed", 0) == 0,
            {"traffic": unaffected_traffic},
        ),
        _gate(
            "affected-traffic-converges",
            "Affected Pod probes all deliver to the current generation",
            affected_traffic.get("total", 0) > 0 and affected_traffic.get("misrouted", 0) == 0
            and affected_traffic.get("dropped", 0) == 0,
            {"traffic": affected_traffic},
        ),
        _gate(
            "naive-negative-control",
            "Unsafe legacy model reproduces every required pathology",
            naive_ok,
            {"pathology_codes": naive_report["pathology_codes"], "affected_traffic": naive_report["affected_traffic"]},
        ),
        _gate(
            "chaos-suite",
            f"{chaos_seeds} deterministic chaos interleavings pass all invariants",
            chaos["passed"] and chaos["all_probes_delivered"],
            {"seeds": chaos["seeds"], "faults_injected": chaos["faults_injected"], "failures": chaos["failures"][:10]},
        ),
        _gate(
            "deterministic-replay",
            "Canonical report is byte-for-byte structurally deterministic across runs",
            determinism["deterministic"] and determinism["first_audit_passed"] and determinism["second_audit_passed"],
            determinism,
        ),
    ]
    overall_passed = all(gate["passed"] for gate in gates)
    report = {
        "schema": "kubernetes-cni-plugin-chain-validator/report-v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "seed": 81800,
        "quick": quick,
        "status": "PASS" if overall_passed else "FAIL",
        "overall_passed": overall_passed,
        "gate_count": len(gates),
        "passed_gate_count": sum(1 for gate in gates if gate["passed"]),
        "gates": gates,
        "canonical": canonical.report,
        "naive_control": naive_report,
        "memory_pressure": pressure_cases,
        "slo": slo.to_dict(),
        "wall_smoke": wall,
        "chaos": {
            "seeds": chaos["seeds"],
            "passed": chaos["passed"],
            "faults_injected": chaos["faults_injected"],
            "all_probes_delivered": chaos["all_probes_delivered"],
            "cases": chaos["cases"],
            "failures": chaos["failures"],
        },
    }

    report_path = output / "cni-chain-report.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    trace_path = output / "cni-chain-trace.jsonl"
    with trace_path.open("w", encoding="utf-8") as handle:
        for event in canonical.report["events"]:
            handle.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
    (output / "cni-naive-control.json").write_text(
        json.dumps(naive_report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (output / "cni-memory-pressure.json").write_text(
        json.dumps(pressure_cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return report


def _print_summary(report: dict[str, Any]) -> None:
    print(f"CNI chain validator: {report['status']} "
          f"({report['passed_gate_count']}/{report['gate_count']} gates passed)")
    for gate in report["gates"]:
        marker = "PASS" if gate["passed"] else "FAIL"
        print(f"  [{marker}] {gate['id']}: {gate['title']}")
    slo = report["slo"]
    print(
        "SLO: "
        f"switch={report['canonical']['summary']['affected_switch_latency_ms']}ms "
        f"p99_overhead={slo['p99_increase_ratio']:.2%} "
        f"throughput_ratio={slo['throughput_ratio']:.4f}"
    )
    print(f"Report: artifacts/cni-chain-report.json")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic CNI plugin-chain validator")
    parser.add_argument(
        "command",
        nargs="?",
        choices=["demo", "naive", "pressure", "benchmark"],
        help="Optional shortcut command",
    )
    parser.add_argument("--quick", action="store_true", help="Use 20 chaos seeds and smaller SLO sample")
    parser.add_argument("--output", default="artifacts", help="Report output directory")
    parser.add_argument("--demo", action="store_true", help="Run and print the canonical incident timeline")
    parser.add_argument("--naive", action="store_true", help="Run only the unsafe negative control")
    parser.add_argument("--pressure", action="store_true", help="Run only memory pressure cases")
    parser.add_argument("--benchmark", action="store_true", help="Print SLO model")
    args = parser.parse_args(argv)
    if args.command == "demo":
        args.demo = True
    elif args.command == "naive":
        args.naive = True
    elif args.command == "pressure":
        args.pressure = True
    elif args.command == "benchmark":
        args.benchmark = True

    if args.demo:
        result = run_canonical_scenario()
        for event in result.world.events.to_list():
            print(f"t={event['at_ms']:>5}ms {event['kind']:<32} {event['message']}")
        print("AUDIT", "PASS" if result.audit.passed else "FAIL")
        return 0 if result.audit.passed else 1
    if args.naive:
        report = run_naive_incident()
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if naive_control_passes(report) else 1
    if args.pressure:
        cases = run_memory_pressure()
        print(json.dumps(cases, ensure_ascii=False, indent=2))
        return 0 if memory_pressure_passes(cases) else 1
    if args.benchmark:
        report = simulate_slo()
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        return 0 if report.passes else 1

    report = run_acceptance(quick=args.quick, output_dir=args.output)
    _print_summary(report)
    return 0 if report["overall_passed"] else 1
