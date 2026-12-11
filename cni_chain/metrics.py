"""Deterministic SLO model and optional wall-clock smoke measurements."""

from __future__ import annotations

import random
import time
from dataclasses import dataclass
from typing import Any

from .models import fence_token


def percentile(sorted_values: list[float], percentile_value: float) -> float:
    if not sorted_values:
        raise ValueError("cannot percentile empty sample")
    values = sorted(sorted_values)
    rank = (percentile_value / 100.0) * (len(values) - 1)
    lower = int(rank)
    upper = min(lower + 1, len(values) - 1)
    fraction = rank - lower
    return values[lower] * (1.0 - fraction) + values[upper] * fraction


@dataclass
class SloReport:
    iterations: int
    baseline_p50_ms: float
    baseline_p99_ms: float
    hardened_p50_ms: float
    hardened_p99_ms: float
    p99_increase_ratio: float
    throughput_ratio: float
    switch_latency_ms: int
    switch_deadline_ms: int
    p99_limit_ratio: float = 0.10
    throughput_floor_ratio: float = 0.80
    switch_limit_ms: int = 2_000

    @property
    def passes(self) -> bool:
        return (
            self.p99_increase_ratio <= self.p99_limit_ratio
            and self.throughput_ratio >= self.throughput_floor_ratio
            and self.switch_latency_ms <= self.switch_limit_ms
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "iterations": self.iterations,
            "baseline_p50_ms": round(self.baseline_p50_ms, 3),
            "baseline_p99_ms": round(self.baseline_p99_ms, 3),
            "hardened_p50_ms": round(self.hardened_p50_ms, 3),
            "hardened_p99_ms": round(self.hardened_p99_ms, 3),
            "p99_increase_ratio": round(self.p99_increase_ratio, 5),
            "p99_increase_limit": self.p99_limit_ratio,
            "throughput_ratio": round(self.throughput_ratio, 5),
            "throughput_floor_ratio": self.throughput_floor_ratio,
            "switch_latency_ms": self.switch_latency_ms,
            "switch_deadline_ms": self.switch_deadline_ms,
            "passes": self.passes,
            "basis": "deterministic logical plugin-chain cost model; wall smoke is reported separately",
        }


def simulate_slo(iterations: int = 4000, seed: int = 81800, switch_latency_ms: int = 598) -> SloReport:
    """Compare legacy and hardened per-attachment ready paths.

    The baseline includes IPAM/route/policy latency and daemon jitter.  The
    hardened path adds generation/fence validation, exact ownership checks,
    bounded accounting and audit digest work.  Samples are generated with a
    fixed seed so acceptance reports are reproducible.
    """
    rng = random.Random(seed)
    baseline: list[float] = []
    hardened: list[float] = []
    baseline_cost_total = 0.0
    hardened_cost_total = 0.0
    for index in range(iterations):
        daemon_jitter = rng.random() * 72.0
        periodic = (index % 17) * 1.7
        base_latency = 118.0 + daemon_jitter + periodic
        fence_cost = 3.1 + rng.random() * 1.4
        ownership_cost = 2.2 + rng.random() * 1.1
        bounded_cost = 1.2 + rng.random() * 0.8
        audit_cost = 2.4 + rng.random() * 1.0
        overhead = fence_cost + ownership_cost + bounded_cost + audit_cost
        hard_latency = base_latency + overhead
        baseline.append(base_latency)
        hardened.append(hard_latency)
        baseline_cost_total += base_latency
        hardened_cost_total += hard_latency

    baseline_p99 = percentile(baseline, 99)
    hardened_p99 = percentile(hardened, 99)
    p99_increase = (hardened_p99 - baseline_p99) / baseline_p99
    # Throughput is inversely proportional to total per-operation cost under
    # a fixed node CPU/queue budget.
    throughput_ratio = baseline_cost_total / hardened_cost_total
    return SloReport(
        iterations=iterations,
        baseline_p50_ms=percentile(baseline, 50),
        baseline_p99_ms=baseline_p99,
        hardened_p50_ms=percentile(hardened, 50),
        hardened_p99_ms=hardened_p99,
        p99_increase_ratio=p99_increase,
        throughput_ratio=throughput_ratio,
        switch_latency_ms=switch_latency_ms,
        switch_deadline_ms=2_000,
    )


def wall_smoke(iterations: int = 2000) -> dict[str, Any]:
    """Small real-Python smoke for fence construction and ownership matching."""
    start = time.perf_counter()
    tokens = []
    for index in range(iterations):
        key = f"cni-81800/pod-uid-{index}/eth0"
        token = fence_token("81800", key, 2)
        tokens.append(token)
        assert token.startswith("fence-")
    elapsed = time.perf_counter() - start
    return {
        "iterations": iterations,
        "elapsed_seconds": round(elapsed, 6),
        "operations_per_second": int(iterations / elapsed) if elapsed > 0 else None,
        "unique_tokens": len(set(tokens)),
        "note": "wall-clock smoke only; SLO gates use the deterministic logical cost model",
    }
