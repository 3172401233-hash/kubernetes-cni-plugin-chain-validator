"""Independent invariant auditor for hardened CNI chain worlds."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .coordinator import CniChainCoordinator
from .models import ResourceState, TrafficOutcome
from .world import CniWorld


@dataclass
class Check:
    check_id: str
    title: str
    passed: bool
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.check_id, "title": self.title, "passed": self.passed, "evidence": self.evidence}


@dataclass
class AuditReport:
    passed: bool
    checks: list[Check]

    def to_dict(self) -> dict[str, Any]:
        return {"passed": self.passed, "checks": [check.to_dict() for check in self.checks]}


class InvariantAuditor:
    def __init__(self, world: CniWorld, coordinator: CniChainCoordinator | None = None):
        self.world = world
        self.coordinator = coordinator
        self.checks: list[Check] = []

    def check(self, check_id: str, title: str, passed: bool, **evidence: Any) -> Check:
        check = Check(check_id, title, bool(passed), evidence)
        self.checks.append(check)
        return check

    def audit(
        self,
        *,
        affected_key: str | None = None,
        unaffected_key: str | None = None,
        failed_key: str | None = None,
        failed_generation: int | None = None,
        switch_latency_ms: int | None = None,
        switch_deadline_ms: int = 2_000,
        cross_scope_rejections: int = 0,
        check_cross_scope: bool = True,
    ) -> AuditReport:
        self._check_memory_bounds()
        self._check_unique_complete_chains()
        self._check_ready_barrier()
        self._check_cleanup_fences()
        if check_cross_scope:
            self._check_scope_isolation(cross_scope_rejections)
        self._check_queues_and_waiters()
        self._check_traffic()
        if affected_key is not None:
            self._check_current_attachment(affected_key, switch_latency_ms, switch_deadline_ms)
        if unaffected_key is not None:
            self._check_unaffected(unaffected_key)
        if failed_key is not None and failed_generation is not None:
            self._check_rollback(failed_key, failed_generation)

        passed = all(check.passed for check in self.checks)
        return AuditReport(passed=passed, checks=self.checks)

    def _check_memory_bounds(self) -> None:
        world = self.world
        snapshots = {
            "attachments": world.attachments.snapshot().to_dict(),
            "chain_results": world.chain_results.snapshot().to_dict(),
            "plugin_waiters": world.waiters.snapshot(),
            "cleanup_queue": world.cleanup.snapshot(),
            "traffic_probes": world.probes.snapshot().to_dict(),
            "world_events": world.events.usage().to_dict(),
            "netns": world.registry.netns.snapshot().to_dict(),
            "ip_leases": world.registry.ip_leases.snapshot().to_dict(),
            "routes": world.registry.routes.snapshot().to_dict(),
            "policy_rules": world.registry.policies.snapshot().to_dict(),
        }
        violations = {name: usage for name, usage in snapshots.items() if not usage.get("within_limits", True)}
        self.check(
            "memory-bounds",
            "All attachment, IP, route, waiter, cleanup and event containers stay within hard limits",
            not violations,
            snapshots=snapshots,
            violations=violations,
        )

    def _check_unique_complete_chains(self) -> None:
        errors: list[str] = []
        complete_by_generation: dict[str, int] = {}
        for result_key, chain in self.world.chain_results.items():
            if result_key != chain.result_key:
                errors.append(f"key mismatch {result_key} != {chain.result_key}")
            complete_by_generation[chain.result_key] = complete_by_generation.get(chain.result_key, 0) + 1
            if not chain.is_complete():
                errors.append(f"{chain.result_key} is not complete: missing={[p.value for p in chain.missing_plugins()]}")
            for plugin, outcome in chain.outcomes.items():
                if not outcome.ok or not outcome.committed:
                    errors.append(f"{chain.result_key}.{plugin.value} not committed")
        duplicates = {key: count for key, count in complete_by_generation.items() if count != 1}
        if duplicates:
            errors.append(f"duplicate chain results: {duplicates}")
        self.check(
            "one-complete-chain-per-generation",
            "Each attachment generation has exactly one complete IPAM+route+policy chain result",
            not errors,
            complete_results=len(self.world.chain_results),
            errors=errors,
        )

    def _check_ready_barrier(self) -> None:
        errors: list[str] = []
        allowed_early = 0
        denied_attempts = 0
        ready_count = 0
        for record in self.world.attachments.values():
            for generation in record.generations.values():
                for attempt in generation.ready_attempts:
                    if attempt.get("allowed"):
                        if generation.chain is None or not generation.chain.is_complete():
                            allowed_early += 1
                            errors.append(
                                f"Ready allowed before complete chain for {generation.generation_key}"
                            )
                    else:
                        denied_attempts += 1
                if generation.ready_at_ms is not None:
                    ready_count += 1
                    if generation.chain is None or not generation.chain.is_complete():
                        errors.append(f"Ready generation {generation.generation_key} lacks complete chain")
                    if generation.committed_at_ms is None or generation.ready_at_ms < generation.committed_at_ms:
                        errors.append(f"Ready before commit for {generation.generation_key}")
        self.check(
            "ready-after-all-plugins",
            "Sandbox Ready is never earlier than the committed full plugin chain",
            not errors and allowed_early == 0,
            ready_generations=ready_count,
            denied_ready_attempts=denied_attempts,
            illegal_early_ready=allowed_early,
            errors=errors,
        )

    def _check_cleanup_fences(self) -> None:
        errors: list[str] = []
        inspected = 0
        stale_jobs = 0
        if self.coordinator is not None:
            containers = {
                "netns": self.world.registry.netns,
                "ip": self.world.registry.ip_leases,
                "route": self.world.registry.routes,
                "policy": self.world.registry.policies,
            }
            for job in self.coordinator.processed_cleanup_jobs:
                inspected += 1
                if job.generation < self.world.attachments[job.attachment_key].current_generation:
                    stale_jobs += 1
                for decision in job.decisions:
                    resource_id = decision.get("resource_id")
                    kind = decision.get("kind")
                    if not resource_id or kind not in containers:
                        continue
                    resource = containers[kind].get(str(resource_id))
                    if resource is None:
                        continue
                    if resource.generation != job.generation or resource.fence != job.fence:
                        errors.append(
                            f"cleanup {job.job_id} touched {kind} {resource_id} owned by "
                            f"g{resource.generation} with another fence"
                        )
        self.check(
            "old-cleanup-generation-fence",
            "Old DEL/CLEANUP only removes exact old-generation resources and cannot touch new owners",
            not errors,
            processed_jobs=inspected,
            stale_jobs_fenced=stale_jobs,
            errors=errors,
        )

    def _check_scope_isolation(self, cross_scope_rejections: int, required_rejections: int = 2) -> None:
        violations = self.world.registry.assert_no_cross_scope_owner()
        self.check(
            "ip-netns-pod-namespace-scope",
            "IP and netns reuse never crosses Pod or namespace ownership",
            not violations and cross_scope_rejections >= required_rejections,
            cross_scope_rejections=cross_scope_rejections,
            violations=violations,
        )

    def _check_queues_and_waiters(self) -> None:
        active_waiters = len(self.world.waiters.active())
        pending_cleanup = len(self.world.cleanup)
        self.check(
            "queues-drained-and-bounded",
            "Plugin waiters and cleanup queues reach terminal state after scenario",
            active_waiters == 0 and pending_cleanup == 0,
            active_waiters=active_waiters,
            pending_cleanup=pending_cleanup,
        )

    def _check_traffic(self) -> None:
        probes = list(self.world.probes.values())
        failed = [probe.to_dict() for probe in probes if probe.outcome is not TrafficOutcome.DELIVERED]
        self.check(
            "all-modeled-probes-delivered",
            "All hardened-world traffic probes select the current Ready route",
            bool(probes) and not failed,
            total_probes=len(probes),
            failed_probes=failed[:10],
            failure_count=len(failed),
        )

    def _check_current_attachment(self, key: str, switch_latency_ms: int | None, deadline_ms: int) -> None:
        record = self.world.attachments[key]
        ready_generation = record.ready_generation
        errors: list[str] = []
        if ready_generation is None:
            errors.append("attachment has no Ready generation")
        else:
            generation = record.generations[ready_generation]
            if generation.switch_latency_ms is None or generation.switch_latency_ms > deadline_ms:
                errors.append(f"switch latency {generation.switch_latency_ms} exceeds {deadline_ms}ms")
            if switch_latency_ms is not None and generation.switch_latency_ms != switch_latency_ms:
                errors.append("reported switch latency mismatch")
            active_defaults = self.world.registry.active_default_routes(f"netns:{record.netns_path}")
            current_defaults = [route for route in active_defaults if route.generation == ready_generation]
            stale_defaults = [route for route in active_defaults if route.generation != ready_generation]
            if len(current_defaults) != 1:
                errors.append(f"expected one current default route, found {len(current_defaults)}")
            if stale_defaults:
                errors.append(f"stale default routes remain: {[r.route_id for r in stale_defaults]}")
            current_ips = [
                lease
                for lease in self.world.registry.ip_leases_for_owner(key, ready_generation)
                if lease.state in (ResourceState.ACTIVE, ResourceState.ALLOCATED)
            ]
            if len(current_ips) != 1:
                errors.append(f"expected one active current IP lease, found {len(current_ips)}")
            else:
                address = current_ips[0].address
                if self.world.registry.ip_address_index.get(address) != current_ips[0].lease_id:
                    errors.append("current IP address index does not point to current lease")
        self.check(
            "affected-attachment-converged",
            "Affected attachment has one current route/IP, no stale defaults and meets switch deadline",
            not errors,
            ready_generation=ready_generation,
            switch_latency_ms=(record.generations[ready_generation].switch_latency_ms if ready_generation else None),
            deadline_ms=deadline_ms,
            errors=errors,
        )

    def _check_unaffected(self, key: str) -> None:
        record = self.world.attachments[key]
        ready_generation = record.ready_generation
        probes = [probe for probe in self.world.probes.values() if probe.source_key == key]
        bad = [probe.to_dict() for probe in probes if probe.outcome is not TrafficOutcome.DELIVERED]
        routes = self.world.registry.active_default_routes(f"netns:{record.netns_path}")
        self.check(
            "unaffected-pods-communicate",
            "Independent namespace/Pod attachment keeps its route and all probes succeed",
            ready_generation is not None and bool(probes) and not bad and len(routes) == 1,
            probes=len(probes),
            failed=len(bad),
            route_ids=[route.route_id for route in routes],
        )

    def _check_rollback(self, key: str, generation: int) -> None:
        record = self.world.attachments[key]
        gen = record.generations[generation]
        errors: list[str] = []
        if gen.status is not ResourceState and gen.status.value != "ROLLED_BACK":
            errors.append(f"failed generation status is {gen.status.value}")
        if record.ready_generation == generation:
            errors.append("rolled-back generation was marked Ready")
        active_routes = [r for r in self.world.registry.routes_for_owner(key, generation) if r.state == ResourceState.ACTIVE]
        active_ips = [i for i in self.world.registry.ip_leases_for_owner(key, generation) if i.state in (ResourceState.ACTIVE, ResourceState.ALLOCATED)]
        active_policies = [p for p in self.world.registry.policy_rules_for_owner(key, generation) if p.state == ResourceState.ACTIVE]
        if active_routes or active_ips or active_policies:
            errors.append(
                f"rollback left active resources routes={len(active_routes)} ips={len(active_ips)} policies={len(active_policies)}"
            )
        if not gen.rollback_actions:
            errors.append("no explicit rollback actions recorded")
        self.check(
            "partial-failure-explicit-rollback",
            "Failed plugin chain is not Ready and all compensating removals complete",
            not errors,
            status=gen.status.value,
            rollback_actions=gen.rollback_actions,
            errors=errors,
        )
