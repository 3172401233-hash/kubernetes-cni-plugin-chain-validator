"""Ownership-fenced node resource registry for netns, IPs, routes and policy."""

from __future__ import annotations

from dataclasses import dataclass

from .bounded import BoundedDict, MemoryLimits
from .errors import ResourceConflict
from .identity import require_same_owner
from .models import (
    AttachmentRef,
    IPLease,
    NetnsResource,
    PolicyRule,
    ResourceState,
    RouteEntry,
    stable_digest,
)

DEFAULT_SUBNET = "10.244.818.0/24"
DEFAULT_GATEWAY = "10.244.818.1"


@dataclass
class Mutation:
    kind: str
    resource_id: str
    action: str
    status: str
    at_ms: int
    detail: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "resource_id": self.resource_id,
            "action": self.action,
            "status": self.status,
            "at_ms": self.at_ms,
            "detail": self.detail,
        }


class ResourceRegistry:
    """All modeled kernel/CNI resources with exact generation ownership."""

    def __init__(self, limits: MemoryLimits | None = None, seed: str = "81800"):
        self.limits = limits or MemoryLimits()
        self.seed = seed
        self.netns = BoundedDict[NetnsResource](
            "netns", self.limits.max_netns, self.limits.max_netns_bytes
        )
        self.ip_leases = BoundedDict[IPLease](
            "ip_leases", self.limits.max_ip_leases, self.limits.max_ip_bytes
        )
        self.routes = BoundedDict[RouteEntry](
            "routes", self.limits.max_routes, self.limits.max_route_bytes
        )
        self.policies = BoundedDict[PolicyRule](
            "policy_rules", self.limits.max_policy_rules, self.limits.max_policy_bytes
        )
        self.netns_path_index: dict[str, str] = {}
        self.ip_address_index: dict[str, str] = {}
        self.route_identity_index: dict[tuple[str, str, str, str], str] = {}
        self._sequence = 0
        self.mutations: list[Mutation] = []

    def _next_id(self, prefix: str) -> str:
        self._sequence += 1
        return f"{prefix}-{self.seed}-{self._sequence:06d}"

    def _record(self, mutation: Mutation) -> Mutation:
        self.mutations.append(mutation)
        return mutation

    def allocate_netns(
        self,
        ref: AttachmentRef,
        generation: int,
        fence: str,
        at_ms: int,
        path: str | None = None,
        reuse_path: bool = False,
    ) -> NetnsResource:
        netns_path = path or f"/var/run/netns/{ref.pod_name}-{ref.pod_uid[:8]}"
        current_id = self.netns_path_index.get(netns_path)
        reused_from: str | None = None
        epoch = 1
        if current_id is not None:
            current = self.netns[current_id]
            same_attachment = (
                current.attachment_key == ref.key
                and current.namespace == ref.namespace
                and current.pod_uid == ref.pod_uid
            )
            if not same_attachment:
                raise ResourceConflict(
                    f"netns path {netns_path} is owned by another Pod/namespace: "
                    f"current={current.namespace}/{current.pod_uid} gen{current.generation}, "
                    f"requested={ref.namespace}/{ref.pod_uid} gen{generation}"
                )
            if not reuse_path:
                raise ResourceConflict(f"netns path {netns_path} is already active for {ref.key}")
            current.state = ResourceState.SUPERSEDED
            reused_from = current.netns_id
            epoch = current.epoch + 1

        netns_id = self._next_id("netns")
        resource = NetnsResource(
            netns_id=netns_id,
            path=netns_path,
            epoch=epoch,
            attachment_key=ref.key,
            generation=generation,
            fence=fence,
            namespace=ref.namespace,
            pod_uid=ref.pod_uid,
            state=ResourceState.ACTIVE,
            created_at_ms=at_ms,
            reused_from=reused_from,
        )
        self.netns[netns_id] = resource
        self.netns_path_index[netns_path] = netns_id
        self._record(
            Mutation("netns", netns_id, "allocate", "ACTIVE", at_ms, {"path": netns_path, "epoch": epoch, "reused_from": reused_from})
        )
        return resource

    def remove_netns(
        self, netns_id: str, attachment_key: str, generation: int, fence: str, at_ms: int
    ) -> Mutation:
        resource = self.netns.get(netns_id)
        if resource is None:
            return self._record(Mutation("netns", netns_id, "delete", "NOT_FOUND", at_ms, {}))
        require_same_owner(resource, attachment_key, generation, fence)
        if self.netns_path_index.get(resource.path) == resource.netns_id:
            self.netns_path_index.pop(resource.path, None)
            resource.state = ResourceState.REMOVED
            status = "REMOVED"
        else:
            resource.state = ResourceState.SUPERSEDED
            status = "FENCED_SUPERSEDED"
        return self._record(
            Mutation("netns", netns_id, "delete", status, at_ms, {"path": resource.path, "current_path_owner": self.netns_path_index.get(resource.path)})
        )

    def allocate_ip(
        self,
        ref: AttachmentRef,
        generation: int,
        fence: str,
        at_ms: int,
        address: str | None = None,
        reuse_address: bool = False,
        netns_id: str = "",
        prefix: int = 24,
        subnet: str = DEFAULT_SUBNET,
    ) -> IPLease:
        if address is None:
            suffix = stable_digest(ref.key + self.seed) % 200 + 10
            address = f"10.244.818.{suffix}"
        current_lease_id = self.ip_address_index.get(address)
        allocation_epoch = 1
        if current_lease_id is not None:
            current = self.ip_leases[current_lease_id]
            if current.state not in (ResourceState.RELEASED, ResourceState.REMOVED):
                if (current.namespace, current.pod_uid) != (ref.namespace, ref.pod_uid):
                    raise ResourceConflict(
                        f"IP {address} reuse crosses Pod/namespace: "
                        f"current={current.namespace}/{current.pod_uid}, requested={ref.namespace}/{ref.pod_uid}"
                    )
                if current.attachment_key != ref.key or not reuse_address:
                    raise ResourceConflict(f"IP {address} is already leased to {current.attachment_key}")
                current.state = ResourceState.SUPERSEDED
                allocation_epoch = current.allocation_epoch + 1

        lease_id = self._next_id("ip-lease")
        lease = IPLease(
            lease_id=lease_id,
            address=address,
            prefix=prefix,
            subnet=subnet,
            attachment_key=ref.key,
            generation=generation,
            fence=fence,
            namespace=ref.namespace,
            pod_uid=ref.pod_uid,
            netns_id=netns_id,
            allocation_epoch=allocation_epoch,
            state=ResourceState.ACTIVE,
            created_at_ms=at_ms,
        )
        self.ip_leases[lease_id] = lease
        self.ip_address_index[address] = lease_id
        self._record(
            Mutation("ip", lease_id, "allocate", "ACTIVE", at_ms, {"address": address, "epoch": allocation_epoch})
        )
        return lease

    def release_ip(self, lease_id: str, attachment_key: str, generation: int, fence: str, at_ms: int) -> Mutation:
        lease = self.ip_leases.get(lease_id)
        if lease is None:
            return self._record(Mutation("ip", lease_id, "release", "NOT_FOUND", at_ms, {}))
        require_same_owner(lease, attachment_key, generation, fence)
        current_id = self.ip_address_index.get(lease.address)
        current = None
        if current_id == lease.lease_id:
            lease.state = ResourceState.RELEASED
            lease.released_at_ms = at_ms
            self.ip_address_index.pop(lease.address, None)
            status = "RELEASED"
        else:
            current = self.ip_leases.get(current_id) if current_id else None  # noqa: PLW0127
            lease.state = ResourceState.SUPERSEDED
            status = "FENCED_REUSE_GUARD"
        return self._record(
            Mutation(
                "ip",
                lease_id,
                "release",
                status,
                at_ms,
                {"address": lease.address, "current_lease_id": current_id, "current_owner": current.attachment_key if current else None},
            )
        )

    def install_route(self, route: RouteEntry) -> tuple[RouteEntry, bool]:
        existing = self.routes.get(route.route_id)
        if existing is not None:
            return existing, False
        identity = route.identity
        current_id = self.route_identity_index.get(identity)
        if current_id is not None and current_id != route.route_id:
            current = self.routes[current_id]
            if current.state == ResourceState.ACTIVE and current.owner != route.owner:
                # Keep the old generation route until its fenced cleanup runs.
                # The index points at the newest committed incarnation.
                pass
        self.routes[route.route_id] = route
        self.route_identity_index[identity] = route.route_id
        self._record(
            Mutation("route", route.route_id, "install", route.state.value, route.created_at_ms, {"identity": list(identity), "metric": route.metric})
        )
        return route, True

    def remove_route(
        self, route_id: str, attachment_key: str, generation: int, fence: str, at_ms: int
    ) -> Mutation:
        route = self.routes.get(route_id)
        if route is None:
            return self._record(Mutation("route", route_id, "remove", "NOT_FOUND", at_ms, {}))
        require_same_owner(route, attachment_key, generation, fence)
        if self.route_identity_index.get(route.identity) == route.route_id:
            self.route_identity_index.pop(route.identity, None)
        route.state = ResourceState.REMOVED
        route.removed_at_ms = at_ms
        return self._record(Mutation("route", route_id, "remove", "REMOVED", at_ms, {"identity": list(route.identity)}))

    def install_policy_rule(self, rule: PolicyRule) -> tuple[PolicyRule, bool]:
        existing = self.policies.get(rule.rule_id)
        if existing is not None:
            return existing, False
        self.policies[rule.rule_id] = rule
        self._record(
            Mutation("policy", rule.rule_id, "install", rule.state.value, rule.created_at_ms, {"chain": rule.chain, "priority": rule.priority})
        )
        return rule, True

    def remove_policy_rule(
        self, rule_id: str, attachment_key: str, generation: int, fence: str, at_ms: int
    ) -> Mutation:
        rule = self.policies.get(rule_id)
        if rule is None:
            return self._record(Mutation("policy", rule_id, "remove", "NOT_FOUND", at_ms, {}))
        require_same_owner(rule, attachment_key, generation, fence)
        rule.state = ResourceState.REMOVED
        return self._record(Mutation("policy", rule_id, "remove", "REMOVED", at_ms, {"chain": rule.chain, "priority": rule.priority}))

    def active_routes(self, table: str | None = None) -> list[RouteEntry]:
        return [
            route
            for route in self.routes.values()
            if route.state == ResourceState.ACTIVE and (table is None or route.table == table)
        ]

    def active_default_routes(self, table: str | None = None) -> list[RouteEntry]:
        return [route for route in self.active_routes(table) if route.is_default]

    def routes_for_owner(self, attachment_key: str, generation: int) -> list[RouteEntry]:
        return [r for r in self.routes.values() if r.attachment_key == attachment_key and r.generation == generation]

    def policy_rules_for_owner(self, attachment_key: str, generation: int) -> list[PolicyRule]:
        return [p for p in self.policies.values() if p.attachment_key == attachment_key and p.generation == generation]

    def ip_leases_for_owner(self, attachment_key: str, generation: int) -> list[IPLease]:
        return [i for i in self.ip_leases.values() if i.attachment_key == attachment_key and i.generation == generation]

    def netns_for_owner(self, attachment_key: str, generation: int) -> list[NetnsResource]:
        return [n for n in self.netns.values() if n.attachment_key == attachment_key and n.generation == generation]

    def usage_snapshot(self) -> dict[str, dict[str, object]]:
        return {
            "attachments_registry": {"items": 0, "bytes": 0},
            "netns": self.netns.snapshot().to_dict(),
            "ip": self.ip_leases.snapshot().to_dict(),
            "routes": self.routes.snapshot().to_dict(),
            "policy": self.policies.snapshot().to_dict(),
            "indexes": {
                "netns_path_index": len(self.netns_path_index),
                "ip_address_index": len(self.ip_address_index),
                "route_identity_index": len(self.route_identity_index),
            },
        }

    def assert_no_cross_scope_owner(self) -> list[str]:
        violations: list[str] = []
        ip_owners: dict[str, tuple[str, str]] = {}
        for lease in self.ip_leases.values():
            if lease.state not in (ResourceState.ACTIVE, ResourceState.ALLOCATED):
                continue
            prior = ip_owners.get(lease.address)
            owner = (lease.namespace, lease.pod_uid)
            if prior is not None and prior != owner:
                violations.append(f"IP {lease.address} has cross-scope owners {prior} and {owner}")
            ip_owners[lease.address] = owner
        path_owners: dict[str, tuple[str, str]] = {}
        for netns in self.netns.values():
            if netns.state not in (ResourceState.ACTIVE, ResourceState.ALLOCATED):
                continue
            prior = path_owners.get(netns.path)
            owner = (netns.namespace, netns.pod_uid)
            if prior is not None and prior != owner:
                violations.append(f"netns path {netns.path} has cross-scope owners {prior} and {owner}")
            path_owners[netns.path] = owner
        return violations
