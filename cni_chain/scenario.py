"""Canonical UID 81800 incident timeline and deterministic chaos suite."""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any

from .coordinator import CniChainCoordinator, ChainRunResult
from .errors import ResourceConflict, ReadyBarrierError
from .models import (
    AttachmentRef,
    CleanupKind,
    PluginName,
    PodRef,
)
from .plugins import PluginFault
from .verifier import AuditReport, InvariantAuditor
from .world import CniWorld

SEED = "81800"
AFFECTED_NAMESPACE = "cni-81800"
AFFECTED_POD = "cni-demo-81800"
AFFECTED_UID = "pod-uid-cni-demo-81800"
AFFECTED_KEY = f"{AFFECTED_NAMESPACE}/{AFFECTED_UID}/eth0"
AFFECTED_NETNS = "/var/run/netns/cni-demo-81800"
AFFECTED_IP = "10.244.818.10"

UNaffected_NAMESPACE = "platform"
UNAFFECTED_POD = "billing-api-81800"
UNAFFECTED_UID = "pod-uid-billing-81800"
UNAFFECTED_KEY = f"{UNaffected_NAMESPACE}/{UNAFFECTED_UID}/eth0"
UNAFFECTED_NETNS = "/var/run/netns/billing-api-81800"
UNAFFECTED_IP = "10.244.818.11"

FAIL_NAMESPACE = "cni-fail-81800"
FAIL_POD = "cni-policy-fail-81800"
FAIL_UID = "pod-uid-cni-policy-fail-81800"
FAIL_KEY = f"{FAIL_NAMESPACE}/{FAIL_UID}/eth0"
FAIL_NETNS = "/var/run/netns/cni-policy-fail-81800"
FAIL_IP = "10.244.818.20"

INTRUDER_NAMESPACE = "other-namespace"
INTRUDER_POD = "intruder-81800"
INTRUDER_UID = "pod-uid-intruder-81800"
INTRUDER_KEY = f"{INTRUDER_NAMESPACE}/{INTRUDER_UID}/eth0"


@dataclass
class CanonicalScenarioResult:
    world: CniWorld
    coordinator: CniChainCoordinator
    report: dict[str, Any]
    audit: AuditReport


def _refs() -> dict[str, AttachmentRef]:
    return {
        "affected": AttachmentRef(PodRef(AFFECTED_NAMESPACE, AFFECTED_POD, AFFECTED_UID), "eth0"),
        "unaffected": AttachmentRef(PodRef(UNaffected_NAMESPACE, UNAFFECTED_POD, UNAFFECTED_UID), "eth0"),
        "failed": AttachmentRef(PodRef(FAIL_NAMESPACE, FAIL_POD, FAIL_UID), "eth0"),
        "intruder": AttachmentRef(PodRef(INTRUDER_NAMESPACE, INTRUDER_POD, INTRUDER_UID), "eth0"),
    }


def build_canonical_world(seed: str = SEED) -> tuple[CniWorld, CniChainCoordinator]:
    world = CniWorld(seed=seed)
    coordinator = CniChainCoordinator(world)
    fleet = world.fleet
    assert fleet is not None
    # Rolling daemon windows are logical milliseconds in the canonical timeline.
    fleet.add_restart(PluginName.IPAM, 1180, 160, epoch_after=2)
    fleet.add_restart(PluginName.ROUTE, 1380, 180, epoch_after=2)
    fleet.add_restart(PluginName.POLICY, 1560, 180, epoch_after=2)
    return world, coordinator


def run_canonical_scenario(seed: str = SEED) -> CanonicalScenarioResult:
    world, coordinator = build_canonical_world(seed)
    refs = _refs()
    early_ready_denied: list[dict[str, Any]] = []
    cross_scope_rejections: list[dict[str, Any]] = []

    # Generation 1 for the affected Pod: healthy complete chain.
    coordinator.attach(refs["affected"])
    coordinator.begin_generation(AFFECTED_KEY, reason="initial-add", preferred_ip=AFFECTED_IP)
    coordinator.prepare_netns(AFFECTED_KEY, path=AFFECTED_NETNS, reuse_path=False)
    initial = coordinator.run_chain(AFFECTED_KEY)
    assert initial.success, initial.error_message
    coordinator.probe_many(AFFECTED_KEY, AFFECTED_NAMESPACE, AFFECTED_POD, 12, start_at_ms=200, interval_ms=8)

    # Independent unaffected Pod in another namespace.
    world.set_time(200)
    coordinator.attach(refs["unaffected"])
    coordinator.begin_generation(UNAFFECTED_KEY, reason="initial-add", preferred_ip=UNAFFECTED_IP)
    coordinator.prepare_netns(UNAFFECTED_KEY, path=UNAFFECTED_NETNS, reuse_path=False)
    unaffected_initial = coordinator.run_chain(UNAFFECTED_KEY)
    assert unaffected_initial.success, unaffected_initial.error_message
    coordinator.probe_many(
        UNAFFECTED_KEY,
        UNaffected_NAMESPACE,
        UNAFFECTED_POD,
        120,
        start_at_ms=400,
        interval_ms=5,
    )

    # Cross-Pod/namespace reuse attempts must fail at the ownership registry.
    world.set_time(350)
    try:
        world.registry.allocate_netns(
            refs["intruder"], 1, "intruder-fence", world.now_ms, path=AFFECTED_NETNS, reuse_path=False
        )
    except ResourceConflict as exc:
        cross_scope_rejections.append({"resource": "netns", "code": exc.code, "message": str(exc)})
    try:
        world.registry.allocate_ip(
            refs["intruder"], 1, "intruder-fence", world.now_ms, address=AFFECTED_IP, netns_id="intruder-netns"
        )
    except ResourceConflict as exc:
        cross_scope_rejections.append({"resource": "ip", "code": exc.code, "message": str(exc)})

    # Pod sandbox rebuild: generation 2 reuses the same path/address but gets
    # a new monotonic generation and fence/resource epoch.
    world.set_time(1200)
    coordinator.begin_generation(
        AFFECTED_KEY,
        reason="pod-sandbox-rebuild",
        reuse_netns_path=True,
        preferred_ip=AFFECTED_IP,
    )
    coordinator.prepare_netns(AFFECTED_KEY, path=AFFECTED_NETNS, reuse_path=True)

    # The old DEL was already queued by old sandbox teardown and is delayed by
    # the route daemon rolling restart.  Its exact g1 snapshot is captured.
    old_cleanup = coordinator.schedule_cleanup(
        AFFECTED_KEY,
        generation=1,
        kind=CleanupKind.DEL,
        delay_ms=300,
        reason="old sandbox teardown delayed by plugin daemon rolling restart",
    )

    def between_plugins(plugin: PluginName, outcome: object, generation: object) -> None:
        if plugin is PluginName.IPAM:
            try:
                coordinator.attempt_kubelet_ready(AFFECTED_KEY, 2, source="kubelet-early-poll")
            except ReadyBarrierError as exc:
                early_ready_denied.append({"at_ms": world.now_ms, "plugin": plugin.value, "reason": str(exc)})
        elif plugin is PluginName.ROUTE:
            try:
                coordinator.attempt_kubelet_ready(AFFECTED_KEY, 2, source="kubelet-early-poll")
            except ReadyBarrierError as exc:
                early_ready_denied.append({"at_ms": world.now_ms, "plugin": plugin.value, "reason": str(exc)})
            # The delayed old cleanup becomes due while policy is still running.
            coordinator.process_due_cleanups()

    rebuild = coordinator.run_chain(AFFECTED_KEY, between_plugins=between_plugins)
    assert rebuild.success, rebuild.error_message
    coordinator.process_due_cleanups()
    coordinator.probe_many(
        AFFECTED_KEY,
        AFFECTED_NAMESPACE,
        AFFECTED_POD,
        24,
        start_at_ms=1850,
        interval_ms=10,
    )
    coordinator.probe_many(
        UNAFFECTED_KEY,
        UNaffected_NAMESPACE,
        UNAFFECTED_POD,
        20,
        start_at_ms=2000,
        interval_ms=10,
    )

    # Explicit partial-failure branch: policy fails after IPAM/route commit.
    world.set_time(1900)
    coordinator.attach(refs["failed"])
    coordinator.begin_generation(FAIL_KEY, reason="initial-add", preferred_ip=FAIL_IP)
    coordinator.prepare_netns(FAIL_KEY, path=FAIL_NETNS, reuse_path=False)
    fail_initial = coordinator.run_chain(FAIL_KEY)
    assert fail_initial.success, fail_initial.error_message

    world.set_time(2100)
    coordinator.begin_generation(
        FAIL_KEY, reason="rebuild-policy-failure", reuse_netns_path=True, preferred_ip=FAIL_IP
    )
    coordinator.prepare_netns(FAIL_KEY, path=FAIL_NETNS, reuse_path=True)
    policy_fault = PluginFault(
        plugin=PluginName.POLICY,
        generation=2,
        code="POLICY_COMMIT_TIMEOUT",
        message="policy daemon rolling restart did not commit before deadline",
        latency_extra_ms=80,
    )
    failed_run = coordinator.run_chain(
        FAIL_KEY,
        fault_selector=lambda plugin, generation, attempt: policy_fault
        if policy_fault.matches(plugin, generation, attempt)
        else None,
    )
    assert not failed_run.success
    assert failed_run.error_code == "POLICY_COMMIT_TIMEOUT", {
        "error_code": failed_run.error_code,
        "error_message": failed_run.error_message,
        "rollback_actions": failed_run.rollback_actions,
        "recent_events": world.events.to_list()[-12:],
    }

    # Retry with a fresh generation after explicit rollback succeeds.
    world.set_time(2600)
    coordinator.begin_generation(FAIL_KEY, reason="retry-after-rollback", reuse_netns_path=True, preferred_ip=FAIL_IP)
    coordinator.prepare_netns(FAIL_KEY, path=FAIL_NETNS, reuse_path=True)
    retry_run = coordinator.run_chain(FAIL_KEY)
    assert retry_run.success, retry_run.error_message
    # The known-good g1 generation is retired only after g3 commits; its
    # delayed old DEL is still generation-fenced and cannot touch g3 IP/route.
    coordinator.schedule_cleanup(
        FAIL_KEY,
        generation=1,
        kind=CleanupKind.DEL,
        delay_ms=0,
        reason="previous fail-attachment generation retired after successful retry",
    )
    coordinator.process_due_cleanups()
    coordinator.probe_many(FAIL_KEY, FAIL_NAMESPACE, FAIL_POD, 8, start_at_ms=2800, interval_ms=5)

    affected_record = world.attachments[AFFECTED_KEY]
    affected_generation = affected_record.generations[2]
    fail_record = world.attachments[FAIL_KEY]
    retry_generation = fail_record.generations[3]
    audit = InvariantAuditor(world, coordinator).audit(
        affected_key=AFFECTED_KEY,
        unaffected_key=UNAFFECTED_KEY,
        failed_key=FAIL_KEY,
        failed_generation=2,
        switch_latency_ms=affected_generation.switch_latency_ms,
        cross_scope_rejections=len(cross_scope_rejections),
    )

    final_default_routes = [
        route.to_dict()
        for route in world.registry.active_default_routes(f"netns:{AFFECTED_NETNS}")
    ]
    report: dict[str, Any] = {
        "seed": seed,
        "summary": {
            "canonical_invariants_passed": audit.passed,
            "affected_switch_latency_ms": affected_generation.switch_latency_ms,
            "switch_deadline_ms": 2000,
            "switch_within_deadline": bool(
                affected_generation.switch_latency_ms is not None
                and affected_generation.switch_latency_ms <= 2000
            ),
            "early_ready_denied": len(early_ready_denied),
            "cross_scope_rejections": len(cross_scope_rejections),
            "old_cleanup_status": old_cleanup.status.value,
            "old_cleanup_decisions": old_cleanup.decisions,
            "partial_failure": {
                "generation": 2,
                "success": failed_run.success,
                "error_code": failed_run.error_code,
                "rollback_actions": failed_run.rollback_actions,
            },
            "rollback_retry": {
                "generation": 3,
                "success": retry_run.success,
                "switch_latency_ms": retry_generation.switch_latency_ms,
            },
            "final_affected_default_routes": final_default_routes,
            "traffic": coordinator.communication_summary(),
            "memory": world.memory_snapshot(),
        },
        "early_ready_denied_details": early_ready_denied,
        "cross_scope_rejection_details": cross_scope_rejections,
        "audit": audit.to_dict(),
        "events": world.events.to_list(),
    }
    return CanonicalScenarioResult(world=world, coordinator=coordinator, report=report, audit=audit)


def run_chaos_suite(seeds: int = 80) -> dict[str, Any]:
    """Run deterministic interleavings with rebuilds, faults and stale DELs."""
    cases: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    for seed in range(seeds):
        rng = random.Random(seed * 7919 + 81800)
        world = CniWorld(seed=f"chaos-{seed}")
        coordinator = CniChainCoordinator(world)
        ref = AttachmentRef(
            PodRef(f"chaos-ns-{seed % 7}", f"chaos-pod-{seed}", f"chaos-uid-{seed}"),
            "eth0",
        )
        key = ref.key
        path = f"/var/run/netns/chaos-{seed}"
        address = f"10.244.818.{10 + seed % 200}"
        coordinator.attach(ref)
        coordinator.begin_generation(key, reason="initial-add", preferred_ip=address)
        coordinator.prepare_netns(key, path=path)
        first = coordinator.run_chain(key)
        if not first.success:
            failures.append({"seed": seed, "stage": "initial", "error": first.error_message})
            continue

        current_generation = 1
        faults_seen = 0
        for _step in range(rng.randint(1, 4)):
            current_generation += 1
            coordinator.begin_generation(
                key, reason="chaos-rebuild", reuse_netns_path=True, preferred_ip=address
            )
            coordinator.prepare_netns(key, path=path, reuse_path=True)
            fault: PluginFault | None = None
            if rng.random() < 0.45:
                plugin = rng.choice(list(PluginName))
                fault = PluginFault(plugin=plugin, generation=current_generation, code="CHAOS_PLUGIN_FAULT")
                faults_seen += 1
            result = coordinator.run_chain(
                key,
                fault_selector=lambda plugin, generation, attempt, fault=fault: fault
                if fault is not None and fault.matches(plugin, generation, attempt)
                else None,
            )
            if not result.success:
                current_generation += 1
                coordinator.begin_generation(
                    key, reason="chaos-retry", reuse_netns_path=True, preferred_ip=address
                )
                coordinator.prepare_netns(key, path=path, reuse_path=True)
                retry = coordinator.run_chain(key)
                if not retry.success:
                    failures.append({"seed": seed, "stage": "retry", "error": retry.error_message})
                    break

            record = coordinator.record(key)
            for old_generation in range(1, record.current_generation):
                coordinator.schedule_cleanup(
                    key,
                    old_generation,
                    kind=CleanupKind.DEL,
                    delay_ms=0,
                    reason="chaos stale cleanup",
                )
                coordinator.process_due_cleanups()

        coordinator.probe_traffic(key, ref.namespace, ref.pod_name, at_ms=world.now_ms + 10)
        audit = InvariantAuditor(world, coordinator).audit(affected_key=key, check_cross_scope=False)
        record = world.attachments[key]
        current = record.current()
        case = {
            "seed": seed,
            "final_generation": record.current_generation,
            "faults_injected": faults_seen,
            "audit_passed": audit.passed,
            "checks": len(audit.checks),
            "switch_latency_ms": current.switch_latency_ms if current else None,
            "probe_outcomes": [probe.outcome.value for probe in world.probes.values()],
            "active_waiters": [waiter.to_dict() for waiter in world.waiters.active()],
        }
        cases.append(case)
        if not audit.passed:
            failures.append({"seed": seed, "stage": "audit", "checks": [c.to_dict() for c in audit.checks if not c.passed]})

    return {
        "seeds": seeds,
        "passed": not failures,
        "cases": cases,
        "failures": failures,
        "faults_injected": sum(case["faults_injected"] for case in cases),
        "all_probes_delivered": all(
            all(outcome == "DELIVERED" for outcome in case["probe_outcomes"]) for case in cases
        ),
    }


def deterministic_repeat_check(seed: str = SEED) -> dict[str, Any]:
    first = run_canonical_scenario(seed)
    second = run_canonical_scenario(seed)
    excluded = {"events"}
    first_summary = {k: v for k, v in first.report["summary"].items() if k not in excluded}
    second_summary = {k: v for k, v in second.report["summary"].items() if k not in excluded}
    # Timestamps are deterministic because the clock and script are fixed.
    # Compare complete serializable reports excluding the raw event ring list.
    equal = first.report == second.report
    return {"deterministic": equal, "first_audit_passed": first.audit.passed, "second_audit_passed": second.audit.passed}
