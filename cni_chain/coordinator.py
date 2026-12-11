"""Generation-fenced CNI chain coordinator.

The coordinator is the reference safe behavior.  It executes IPAM, route and
policy in fixed order, keeps a per-generation chain result, admits sandbox
Ready only after every required plugin commits, and compensates completed
plugins in reverse order on failure.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from .errors import CniChainError, FenceViolation, ReadyBarrierError
from .identity import ResourceOwner
from .models import (
    AttachmentRecord,
    AttachmentRef,
    AttachmentStatus,
    ChainResult,
    CleanupJob,
    CleanupKind,
    CleanupStatus,
    AttachmentGeneration,
    GenerationStatus,
    PluginName,
    PLUGIN_ORDER,
    RouteEntry,
    PolicyRule,
    TrafficOutcome,
    TrafficProbe,
    fence_token,
    stable_digest,
)
from .plugins import PluginFault
from .resources import DEFAULT_GATEWAY
from .world import CniWorld

FaultSelector = Callable[[PluginName, int, int], PluginFault | None]
BetweenPluginCallback = Callable[[PluginName, object, object], None]


@dataclass
class ChainRunResult:
    success: bool
    attachment_key: str
    generation: int
    chain: ChainResult | None = None
    error_code: str | None = None
    error_message: str | None = None
    rollback_actions: list[dict[str, object]] = field(default_factory=list)


class CniChainCoordinator:
    def __init__(self, world: CniWorld):
        self.world = world
        self._cleanup_sequence = 0
        self._probe_sequence = 0
        self.processed_cleanup_jobs: list[CleanupJob] = []

    def log(self, kind: str, message: str, payload: dict[str, object] | None = None) -> dict[str, object]:
        return self.world.log(kind, message, payload)

    def attach(self, ref: AttachmentRef) -> AttachmentRecord:
        existing = self.world.attachments.get(ref.key)
        if existing is not None:
            return existing
        record = AttachmentRecord(
            ref=ref,
            netns_path=f"/var/run/netns/{ref.pod_name}",
        )
        self.world.attachments[ref.key] = record
        self.log("attachment-registered", f"Registered attachment {ref.key}", {"attachment_key": ref.key})
        return record

    def record(self, attachment_key: str) -> AttachmentRecord:
        record = self.world.attachments.get(attachment_key)
        if record is None:
            raise KeyError(f"unknown attachment {attachment_key}")
        return record

    def begin_generation(
        self,
        attachment_key: str,
        *,
        reason: str = "initial-add",
        reuse_netns_path: bool = False,
        preferred_ip: str | None = None,
        switch_deadline_ms: int = 2_000,
    ):
        record = self.record(attachment_key)
        generation_number = record.current_generation + 1
        if len(record.generations) >= 16:
            raise CniChainError(f"attachment {attachment_key} exceeded 16 modeled generations")
        token = fence_token(self.world.seed, attachment_key, generation_number)
        now_ms = self.world.now_ms
        generation = AttachmentGeneration(
            attachment_key=attachment_key,
            generation=generation_number,
            fence=token,
            status=GenerationStatus.PENDING,
            created_at_ms=now_ms,
            started_at_ms=now_ms,
            deadline_ms=switch_deadline_ms,
            reason=reason,
            reuse_netns_path=reuse_netns_path,
            preferred_ip=preferred_ip,
        )
        record.generations[generation_number] = generation
        record.current_generation = generation_number
        record.status = AttachmentStatus.REBUILDING if generation_number > 1 else AttachmentStatus.PENDING
        if generation_number > 1:
            previous = record.generations.get(generation_number - 1)
            if previous is not None and previous.status in (GenerationStatus.READY, GenerationStatus.COMMITTED):
                previous.status = GenerationStatus.SUPERSEDED
        for plugin in PLUGIN_ORDER:
            self.world.waiters.register(
                attachment_key,
                generation_number,
                now_ms,
                now_ms + 5_000,
                plugin=plugin,
                barrier=f"{attachment_key}#g{generation_number}-chain",
            )
        self.log(
            "generation-started",
            f"Started generation g{generation_number} for {attachment_key}",
            {
                "attachment_key": attachment_key,
                "generation": generation_number,
                "fence": token,
                "reason": reason,
                "reuse_netns_path": reuse_netns_path,
                "preferred_ip": preferred_ip,
            },
        )
        return generation

    def prepare_netns(self, attachment_key: str, path: str | None = None, reuse_path: bool = False):
        record = self.record(attachment_key)
        generation = record.current()
        if generation is None:
            raise CniChainError("begin_generation before prepare_netns")
        netns = self.world.registry.allocate_netns(
            record.ref,
            generation.generation,
            generation.fence,
            self.world.now_ms,
            path=path or record.netns_path,
            reuse_path=reuse_path,
        )
        record.netns_path = netns.path
        return netns

    def _resolve_waiter(self, attachment_key: str, generation: int, plugin: PluginName, digest: str) -> None:
        registry = self.world.waiters.waiters
        for waiter in list(registry.values()):
            if (
                waiter.attachment_key == attachment_key
                and waiter.generation == generation
                and waiter.plugin == plugin
                and waiter.status.value == "WAITING"
            ):
                self.world.waiters.resolve(waiter.waiter_id, self.world.now_ms, digest)
                return

    def attempt_kubelet_ready(self, attachment_key: str, generation: int, source: str = "kubelet"):
        record = self.record(attachment_key)
        current = record.generations.get(generation)
        if current is None:
            raise ReadyBarrierError(f"ready requested for unknown generation {attachment_key}#g{generation}")
        allowed = False
        reason = ""
        if current.chain is None or not current.chain.is_complete():
            reason = "CHAIN_RESULT_INCOMPLETE"
        elif current.status not in (GenerationStatus.COMMITTED, GenerationStatus.READY):
            reason = f"GENERATION_STATUS_{current.status.value}"
        elif generation != record.current_generation:
            reason = "NOT_CURRENT_GENERATION"
        else:
            allowed = True

        attempt = {
            "at_ms": self.world.now_ms,
            "generation": generation,
            "source": source,
            "allowed": allowed,
            "reason": reason,
        }
        current.ready_attempts.append(attempt)
        self.log(
            "kubelet-ready-attempt",
            f"Ready attempt for {attachment_key}#g{generation}: {'allowed' if allowed else 'denied'}",
            attempt,
        )
        if not allowed:
            raise ReadyBarrierError(f"sandbox Ready blocked for {attachment_key}#g{generation}: {reason}")

        current.status = GenerationStatus.READY
        current.ready_at_ms = self.world.now_ms
        if current.chain is not None:
            current.chain.ready_at_ms = self.world.now_ms
        record.ready_generation = generation
        record.status = AttachmentStatus.READY
        self.log(
            "sandbox-ready",
            f"Sandbox {attachment_key} marked Ready after complete chain g{generation}",
            {
                "attachment_key": attachment_key,
                "generation": generation,
                "ready_at_ms": current.ready_at_ms,
                "switch_latency_ms": current.switch_latency_ms,
            },
        )
        return current

    def run_chain(
        self,
        attachment_key: str,
        *,
        fault_selector: FaultSelector | None = None,
        between_plugins: BetweenPluginCallback | None = None,
    ) -> ChainRunResult:
        record = self.record(attachment_key)
        generation = record.current()
        if generation is None:
            raise CniChainError("no current generation")
        record.status = AttachmentStatus.ADDING
        generation.status = GenerationStatus.RUNNING

        netns_resources = self.world.registry.netns_for_owner(attachment_key, generation.generation)
        netns = netns_resources[-1] if netns_resources else self.prepare_netns(attachment_key)
        outcomes: dict[PluginName, object] = {}

        try:
            for plugin in PLUGIN_ORDER:
                fault = fault_selector(plugin, generation.generation, 1) if fault_selector else None
                artifact_ids: dict[str, str] = {}

                if plugin is PluginName.IPAM:
                    lease = self.world.registry.allocate_ip(
                        record.ref,
                        generation.generation,
                        generation.fence,
                        self.world.now_ms,
                        address=generation.preferred_ip,
                        reuse_address=generation.generation > 1 and bool(generation.preferred_ip),
                        netns_id=netns.netns_id,
                    )
                    artifact_ids = {"ip_lease_id": lease.lease_id, "address": lease.address}
                elif plugin is PluginName.ROUTE:
                    route_id = f"route-{stable_digest(attachment_key)}-g{generation.generation}-default"
                    route = RouteEntry(
                        route_id=route_id,
                        table=f"netns:{netns.path}",
                        destination="0.0.0.0/0",
                        gateway=DEFAULT_GATEWAY,
                        device=f"veth-{stable_digest(attachment_key)[:10]}",
                        metric=100 + generation.generation * 10,
                        attachment_key=attachment_key,
                        generation=generation.generation,
                        fence=generation.fence,
                        resource_epoch=netns.epoch,
                        created_at_ms=self.world.now_ms,
                    )
                    self.world.registry.install_route(route)
                    artifact_ids = {"route_id": route.route_id, "table": route.table}
                else:
                    rule_specs = (
                        (100, "ALLOW", "ct-state-established"),
                        (200, "ALLOW", f"namespace:{record.ref.namespace}"),
                        (900, "DROP", "default-deny"),
                    )
                    rule_ids: list[str] = []
                    for priority, action, match in rule_specs:
                        rule_id = f"policy-{stable_digest(attachment_key)}-g{generation.generation}-p{priority}"
                        rule = PolicyRule(
                            rule_id=rule_id,
                            chain="cni-policy-chain",
                            priority=priority,
                            action=action,
                            match=match,
                            attachment_key=attachment_key,
                            generation=generation.generation,
                            fence=generation.fence,
                            created_at_ms=self.world.now_ms,
                        )
                        self.world.registry.install_policy_rule(rule)
                        rule_ids.append(rule_id)
                    artifact_ids = {"policy_rule_ids": ",".join(rule_ids)}

                outcome = self.world.runtime.call(
                    attachment_key=attachment_key,
                    generation=generation.generation,
                    fence=generation.fence,
                    plugin=plugin,
                    operation="ADD",
                    at_ms=self.world.now_ms,
                    attempt=1,
                    fault=fault,
                    artifact_ids=artifact_ids,
                )
                self.world.clock.set(outcome.finished_at_ms)
                outcomes[plugin] = outcome
                generation.chain = ChainResult(
                    attachment_key=attachment_key,
                    generation=generation.generation,
                    fence=generation.fence,
                    outcomes=dict(outcomes),  # type: ignore[arg-type]
                    complete=False,
                )
                self._resolve_waiter(attachment_key, generation.generation, plugin, outcome.digest)
                self.log(
                    "plugin-committed" if outcome.ok else "plugin-failed",
                    f"{plugin.value} ADD {('ok' if outcome.ok else outcome.error_code)} for {attachment_key}#g{generation.generation}",
                    outcome.to_dict(),
                )
                if not outcome.ok:
                    return self._abort_chain(record, generation, outcome)
                if between_plugins is not None:
                    between_plugins(plugin, outcome, generation)

            chain = ChainResult(
                attachment_key=attachment_key,
                generation=generation.generation,
                fence=generation.fence,
                outcomes=dict(outcomes),  # type: ignore[arg-type]
                complete=True,
                committed_at_ms=self.world.now_ms,
            )
            generation.chain = chain
            generation.committed_at_ms = self.world.now_ms
            generation.status = GenerationStatus.COMMITTED
            self.world.chain_results[chain.result_key] = chain
            self.log(
                "chain-committed",
                f"Complete chain result committed for {chain.result_key}",
                {"result_key": chain.result_key, "digest": chain.digest},
            )
            self.attempt_kubelet_ready(attachment_key, generation.generation, source="cni-chain-commit")
            return ChainRunResult(True, attachment_key, generation.generation, chain=chain)
        except Exception as exc:  # defensive: any unexpected failure still rolls back
            self.log("chain-exception", f"Unexpected chain failure: {exc}", {"error": str(exc)})
            return self._abort_chain(record, generation, None, error_message=str(exc))

    def _abort_chain(self, record: AttachmentRecord, generation, failed_outcome=None, error_message: str | None = None) -> ChainRunResult:
        generation.status = GenerationStatus.ROLLING_BACK
        record.status = AttachmentStatus.ROLLING_BACK
        if failed_outcome is not None and generation.chain is not None:
            generation.chain.complete = False
        actions = self.rollback_generation(record.key, generation.generation)
        generation.status = GenerationStatus.ROLLED_BACK
        record.status = AttachmentStatus.ROLLED_BACK
        self.world.waiters.cancel_for_generation(record.key, generation.generation, self.world.now_ms)
        error_code = getattr(failed_outcome, "error_code", None) or "CHAIN_EXCEPTION"
        message = error_message or getattr(failed_outcome, "error_message", None) or "plugin chain failed"
        self.log(
            "chain-rolled-back",
            f"Generation {generation.generation} for {record.key} failed and rolled back",
            {"attachment_key": record.key, "generation": generation.generation, "error_code": error_code, "actions": actions},
        )
        return ChainRunResult(
            success=False,
            attachment_key=record.key,
            generation=generation.generation,
            chain=generation.chain,
            error_code=error_code,
            error_message=message,
            rollback_actions=actions,
        )

    def rollback_generation(self, attachment_key: str, generation: int) -> list[dict[str, object]]:
        record = self.record(attachment_key)
        generation_obj = record.generations[generation]
        chain = generation_obj.chain
        actions: list[dict[str, object]] = []
        if chain is None:
            return actions
        for plugin in reversed(PLUGIN_ORDER):
            outcome = chain.outcomes.get(plugin)
            if outcome is None:
                continue
            mutations: list[dict[str, object]] = []
            try:
                if plugin is PluginName.POLICY:
                    raw_ids = outcome.artifact_ids.get("policy_rule_ids", "")
                    for rule_id in [item for item in raw_ids.split(",") if item]:
                        mutation = self.world.registry.remove_policy_rule(
                            rule_id, attachment_key, generation, generation_obj.fence, self.world.now_ms
                        )
                        mutations.append(mutation.to_dict())
                elif plugin is PluginName.ROUTE:
                    route_id = outcome.artifact_ids.get("route_id")
                    if route_id:
                        mutation = self.world.registry.remove_route(
                            route_id, attachment_key, generation, generation_obj.fence, self.world.now_ms
                        )
                        mutations.append(mutation.to_dict())
                elif plugin is PluginName.IPAM:
                    lease_id = outcome.artifact_ids.get("ip_lease_id")
                    if lease_id:
                        mutation = self.world.registry.release_ip(
                            lease_id, attachment_key, generation, generation_obj.fence, self.world.now_ms
                        )
                        mutations.append(mutation.to_dict())
            except FenceViolation as exc:
                mutations.append({"status": "FENCE_REJECTED", "error": str(exc)})
            action = {"plugin": plugin.value, "rolled_back": True, "mutations": mutations}
            actions.append(action)
            generation_obj.rollback_actions.append(action)
        return actions

    def resource_snapshot(self, attachment_key: str, generation: int) -> dict[str, list[str]]:
        registry = self.world.registry
        return {
            "netns": [item.netns_id for item in registry.netns_for_owner(attachment_key, generation)],
            "ip_leases": [item.lease_id for item in registry.ip_leases_for_owner(attachment_key, generation)],
            "routes": [item.route_id for item in registry.routes_for_owner(attachment_key, generation)],
            "policy_rules": [item.rule_id for item in registry.policy_rules_for_owner(attachment_key, generation)],
        }

    def schedule_cleanup(
        self,
        attachment_key: str,
        generation: int | None = None,
        *,
        kind: CleanupKind = CleanupKind.DEL,
        delay_ms: int = 0,
        reason: str = "",
        resource_ids: dict[str, list[str]] | None = None,
        selector: dict[str, str] | None = None,
    ) -> CleanupJob:
        record = self.record(attachment_key)
        generation_number = record.current_generation if generation is None else generation
        generation_obj = record.generations[generation_number]
        self._cleanup_sequence += 1
        job_id = f"cleanup-{self._cleanup_sequence:06d}"
        now_ms = self.world.now_ms
        ids = resource_ids or self.resource_snapshot(attachment_key, generation_number)
        job = CleanupJob(
            job_id=job_id,
            kind=kind,
            attachment_key=attachment_key,
            generation=generation_number,
            fence=generation_obj.fence,
            due_at_ms=now_ms + delay_ms,
            enqueued_at_ms=now_ms,
            reason=reason,
            resource_ids=ids,
            selector=selector or {"netns_path": record.netns_path},
        )
        self.world.cleanup.push(job)
        self.log(
            "cleanup-scheduled",
            f"Scheduled {kind.value} {job_id} for {attachment_key}#g{generation_number} at {job.due_at_ms}ms",
            job.to_dict(),
        )
        return job

    def process_cleanup_job(self, job: CleanupJob) -> CleanupJob:
        job.attempts += 1
        job.status = CleanupStatus.RUNNING
        record = self.world.attachments.get(job.attachment_key)
        current_generation = record.current_generation if record else job.generation
        decisions: list[dict[str, object]] = []
        if job.generation > current_generation:
            decisions.append({"decision": "FUTURE_GENERATION_REJECTED", "current_generation": current_generation})
            job.status = CleanupStatus.FAILED
            job.last_error = "cleanup targets a future generation"
            self.log("cleanup-rejected", job.last_error, job.to_dict())
            return job
        if job.generation < current_generation:
            decisions.append(
                {
                    "decision": "STALE_GENERATION_FENCE",
                    "job_generation": job.generation,
                    "current_generation": current_generation,
                    "rule": "old DEL/CLEANUP only touches exact old-generation resource IDs and fence",
                }
            )

        registry = self.world.registry
        try:
            for netns_id in job.resource_ids.get("netns", []):
                mutation = registry.remove_netns(
                    netns_id, job.attachment_key, job.generation, job.fence, self.world.now_ms
                )
                decisions.append(mutation.to_dict())
            for lease_id in job.resource_ids.get("ip_leases", []):
                mutation = registry.release_ip(
                    lease_id, job.attachment_key, job.generation, job.fence, self.world.now_ms
                )
                decisions.append(mutation.to_dict())
            for route_id in job.resource_ids.get("routes", []):
                mutation = registry.remove_route(
                    route_id, job.attachment_key, job.generation, job.fence, self.world.now_ms
                )
                decisions.append(mutation.to_dict())
            for rule_id in job.resource_ids.get("policy_rules", []):
                mutation = registry.remove_policy_rule(
                    rule_id, job.attachment_key, job.generation, job.fence, self.world.now_ms
                )
                decisions.append(mutation.to_dict())
        except FenceViolation as exc:
            decisions.append({"decision": "FENCE_VIOLATION_REJECTED", "error": str(exc)})
            job.last_error = str(exc)

        job.decisions.extend(decisions)
        self.processed_cleanup_jobs.append(job)
        if job.last_error and job.attempts < job.max_attempts:
            job.status = CleanupStatus.RETRY_WAIT
            retry_at = self.world.now_ms + 100 * job.attempts
            job.due_at_ms = retry_at
            self.world.cleanup.push(job)
        elif job.last_error:
            job.status = CleanupStatus.FAILED
        else:
            job.status = CleanupStatus.FENCED if job.generation < current_generation else CleanupStatus.DONE
        self.log(
            "cleanup-processed",
            f"Cleanup {job.job_id} finished as {job.status.value}",
            {"job_id": job.job_id, "status": job.status.value, "decisions": len(decisions)},
        )
        return job

    def process_due_cleanups(self, at_ms: int | None = None) -> list[CleanupJob]:
        boundary = self.world.now_ms if at_ms is None else at_ms
        jobs = self.world.cleanup.pop_due(boundary)
        return [self.process_cleanup_job(job) for job in jobs]

    def probe_traffic(
        self,
        source_key: str,
        namespace: str,
        pod_name: str,
        destination: str = "10.0.0.1:443",
        at_ms: int | None = None,
    ) -> TrafficProbe:
        self._probe_sequence += 1
        probe_id = f"probe-{self._probe_sequence:06d}"
        sent_at = self.world.now_ms if at_ms is None else at_ms
        record = self.world.attachments.get(source_key)
        probe = TrafficProbe(
            probe_id=probe_id,
            source_key=source_key,
            namespace=namespace,
            pod_name=pod_name,
            destination=destination,
            sent_at_ms=sent_at,
        )
        if record is None or record.ready_generation is None:
            probe.outcome = TrafficOutcome.DROPPED
            probe.note = "attachment has no Ready generation"
            self.world.probes[probe_id] = probe
            return probe

        table = f"netns:{record.netns_path}"
        routes = self.world.registry.active_default_routes(table)
        routes.sort(key=lambda item: (item.metric, item.route_id))
        if not routes:
            probe.outcome = TrafficOutcome.DROPPED
            probe.note = "no active default route in attachment netns"
            self.world.probes[probe_id] = probe
            return probe

        route = routes[0]
        probe.route_id = route.route_id
        probe.observed_owner_key = f"{route.attachment_key}#g{route.generation}"
        probe.latency_ms = 1 + (self._probe_sequence % 9)
        ready_generation = record.ready_generation
        if route.attachment_key == source_key and route.generation == ready_generation:
            probe.outcome = TrafficOutcome.DELIVERED
            probe.note = "selected current Ready generation route"
        elif route.attachment_key == source_key:
            probe.outcome = TrafficOutcome.MISROUTED
            probe.note = f"selected stale generation g{route.generation}; traffic reaches previous sandbox"
        else:
            probe.outcome = TrafficOutcome.MISROUTED
            probe.note = f"selected route owned by another attachment {route.attachment_key}"
        self.world.probes[probe_id] = probe
        return probe

    def probe_many(
        self,
        source_key: str,
        namespace: str,
        pod_name: str,
        count: int,
        *,
        start_at_ms: int | None = None,
        interval_ms: int = 1,
        destination: str = "10.0.0.1:443",
    ) -> list[TrafficProbe]:
        start = self.world.now_ms if start_at_ms is None else start_at_ms
        probes = []
        for index in range(count):
            probes.append(
                self.probe_traffic(
                    source_key,
                    namespace,
                    pod_name,
                    destination=destination,
                    at_ms=start + index * interval_ms,
                )
            )
        return probes

    def communication_summary(self) -> dict[str, object]:
        summary: dict[str, dict[str, int]] = {}
        for probe in self.world.probes.values():
            scope = f"{probe.namespace}/{probe.pod_name}"
            bucket = summary.setdefault(scope, {"total": 0, "delivered": 0, "dropped": 0, "misrouted": 0})
            bucket["total"] += 1
            if probe.outcome is TrafficOutcome.DELIVERED:
                bucket["delivered"] += 1
            elif probe.outcome is TrafficOutcome.DROPPED:
                bucket["dropped"] += 1
            else:
                bucket["misrouted"] += 1
        return summary
