"""Unsafe legacy control that reproduces the reported CNI race.

This module is deliberately separate from ``CniChainCoordinator``.  It has
no generation fence, no all-plugin Ready barrier and no exact resource
ownership.  The acceptance suite uses it as a negative control to prove the
scenario is not a happy-path self-fulfilling model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import TrafficOutcome, TrafficProbe

AFFECTED_NAMESPACE = "cni-81800"
AFFECTED_POD = "cni-demo-81800"
AFFECTED_UID = "pod-uid-cni-demo-81800"
AFFECTED_KEY = f"{AFFECTED_NAMESPACE}/{AFFECTED_UID}/eth0"
NETNS_PATH = "/var/run/netns/cni-demo-81800"
POD_IP = "10.244.818.10"
GATEWAY = "10.244.818.1"

UNaffected_NAMESPACE = "platform"
UNAFFECTED_POD = "billing-api-81800"
UNAFFECTED_KEY = f"{UNaffected_NAMESPACE}/pod-uid-billing-81800/eth0"
UNAFFECTED_IP = "10.244.818.11"
UNAFFECTED_NETNS = "/var/run/netns/billing-api-81800"


@dataclass
class LegacyRoute:
    route_id: str
    destination: str
    gateway: str
    device: str
    metric: int
    netns_path: str
    owner_generation: int
    attachment_key: str
    created_at_ms: int
    active: bool = True

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__) | {"active": self.active}


@dataclass
class LegacyState:
    routes: list[LegacyRoute] = field(default_factory=list)
    ip_owners: dict[str, dict[str, Any]] = field(default_factory=dict)
    ready: dict[str, dict[str, Any]] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    pathologies: list[str] = field(default_factory=list)
    probes: list[TrafficProbe] = field(default_factory=list)
    sequence: int = 0

    def event(self, at_ms: int, kind: str, message: str, **payload: Any) -> dict[str, Any]:
        self.sequence += 1
        event = {"sequence": self.sequence, "at_ms": at_ms, "kind": kind, "message": message, "payload": payload}
        self.events.append(event)
        return event

    def pathology(self, code: str, at_ms: int, message: str, **payload: Any) -> None:
        if code not in self.pathologies:
            self.pathologies.append(code)
        self.event(at_ms, "pathology", message, code=code, **payload)

    def active_default_routes(self, netns_path: str | None = None) -> list[LegacyRoute]:
        return [
            route
            for route in self.routes
            if route.active
            and route.destination == "0.0.0.0/0"
            and (netns_path is None or route.netns_path == netns_path)
        ]

    def probe(self, key: str, namespace: str, pod: str, at_ms: int) -> TrafficProbe:
        routes = self.active_default_routes(NETNS_PATH if key == AFFECTED_KEY else UNAFFECTED_NETNS)
        routes.sort(key=lambda route: (route.metric, route.created_at_ms, route.route_id))
        probe_id = f"legacy-probe-{len(self.probes) + 1:04d}"
        probe = TrafficProbe(
            probe_id=probe_id,
            source_key=key,
            namespace=namespace,
            pod_name=pod,
            destination="10.0.0.1:443",
            sent_at_ms=at_ms,
        )
        if not routes:
            probe.outcome = TrafficOutcome.DROPPED
            probe.note = "no route"
        else:
            route = routes[0]
            probe.route_id = route.route_id
            probe.observed_owner_key = f"{route.attachment_key}#g{route.owner_generation}"
            if route.attachment_key == key and route.owner_generation == self.ready[key]["generation"]:
                probe.outcome = TrafficOutcome.DELIVERED
            elif route.attachment_key == key:
                probe.outcome = TrafficOutcome.MISROUTED
                probe.note = f"legacy lowest-metric selection used previous generation g{route.owner_generation}"
            else:
                probe.outcome = TrafficOutcome.MISROUTED
                probe.note = "route owned by another attachment"
        self.probes.append(probe)
        return probe


def run_naive_incident(seed: int = 81800) -> dict[str, Any]:
    """Replay the unsafe timeline and return evidence of every target fault."""
    state = LegacyState()

    # Generation 1: a healthy initial chain.
    state.ip_owners[POD_IP] = {"attachment_key": AFFECTED_KEY, "generation": 1, "active": True}
    old_route = LegacyRoute(
        route_id=f"legacy-route-old-g1-{seed}",
        destination="0.0.0.0/0",
        gateway=GATEWAY,
        device=f"veth-old-{seed}",
        metric=100,
        netns_path=NETNS_PATH,
        owner_generation=1,
        attachment_key=AFFECTED_KEY,
        created_at_ms=120,
    )
    state.routes.append(old_route)
    state.ready[AFFECTED_KEY] = {"generation": 1, "at_ms": 136, "plugins": ["ipam", "route", "policy"]}
    state.event(136, "ready", "Legacy g1 sandbox Ready", generation=1)
    state.probe(AFFECTED_KEY, AFFECTED_NAMESPACE, AFFECTED_POD, 200)

    # Unaffected Pod on the same node stays on its own IP/netns/route.
    state.ip_owners[UNAFFECTED_IP] = {"attachment_key": UNAFFECTED_KEY, "generation": 1, "active": True}
    state.routes.append(
        LegacyRoute(
            route_id=f"legacy-route-billing-{seed}",
            destination="0.0.0.0/0",
            gateway=GATEWAY,
            device=f"veth-billing-{seed}",
            metric=100,
            netns_path=UNAFFECTED_NETNS,
            owner_generation=1,
            attachment_key=UNAFFECTED_KEY,
            created_at_ms=240,
        )
    )
    state.ready[UNAFFECTED_KEY] = {"generation": 1, "at_ms": 276, "plugins": ["ipam", "route", "policy"]}
    for offset in range(12):
        state.probe(UNAFFECTED_KEY, "platform", UNAFFECTED_POD, 300 + offset * 5)

    # Rebuild generation 2 reuses the same netns path and IP without fencing.
    state.event(300, "rebuild-started", "Legacy rebuild reuses netns path and IP", generation=2)
    state.ip_owners[POD_IP] = {"attachment_key": AFFECTED_KEY, "generation": 2, "active": True}
    new_route_a = LegacyRoute(
        route_id=f"legacy-route-new-g2-a-{seed}",
        destination="0.0.0.0/0",
        gateway=GATEWAY,
        device=f"veth-new-a-{seed}",
        metric=110,
        netns_path=NETNS_PATH,
        owner_generation=2,
        attachment_key=AFFECTED_KEY,
        created_at_ms=430,
    )
    state.routes.append(new_route_a)
    state.event(430, "plugin-add", "Route ADD g2 installed first default route", plugin="route")

    # Rolling route daemon restart and client retry create a duplicate route.
    state.event(450, "daemon-restart", "route daemon rolling restart", plugin="route")
    new_route_b = LegacyRoute(
        route_id=f"legacy-route-new-g2-b-{seed}",
        destination="0.0.0.0/0",
        gateway=GATEWAY,
        device=f"veth-new-b-{seed}",
        metric=112,
        netns_path=NETNS_PATH,
        owner_generation=2,
        attachment_key=AFFECTED_KEY,
        created_at_ms=520,
    )
    state.routes.append(new_route_b)
    state.event(520, "plugin-retry", "Unfenced route retry installed a duplicate default", plugin="route")

    # Readiness is admitted after IPAM+route while policy is still restarting.
    state.ready[AFFECTED_KEY] = {"generation": 2, "at_ms": 540, "plugins": ["ipam", "route"]}
    state.pathology(
        "READY_BEFORE_ALL_PLUGINS",
        540,
        "Sandbox became Ready before policy plugin completed",
        ready_at_ms=540,
        pending_plugin="policy",
        completed_plugins=["ipam", "route"],
    )
    state.pathology(
        "DUAL_DEFAULT_ROUTES",
        600,
        "Node/netns has three default route records during overlap",
        active_default_routes=[route.route_id for route in state.active_default_routes(NETNS_PATH)],
        count=len(state.active_default_routes(NETNS_PATH)),
    )
    state.probe(AFFECTED_KEY, AFFECTED_NAMESPACE, AFFECTED_POD, 610)

    # Delayed old DEL/CLEANUP is processed after the new chain.  It resolves
    # the shared netns path and deletes the newest/new route instead of the
    # exact old generation route.
    stale_route = state.active_default_routes(NETNS_PATH)[-1]
    stale_route.active = False
    state.pathology(
        "STALE_CLEANUP_DELETED_NEW_ROUTE",
        760,
        "Old DEL cleaned a route in the reused netns owned by generation 2",
        deleted_route_id=stale_route.route_id,
        deleted_owner_generation=stale_route.owner_generation,
        requested_generation=1,
        netns_path=NETNS_PATH,
    )
    ip_owner = state.ip_owners[POD_IP]
    ip_owner["active"] = False
    ip_owner["released_by_stale_del_generation"] = 1
    state.pathology(
        "STALE_DEL_RELEASED_NEW_IP",
        780,
        "Delayed DEL released the IP currently owned by attachment generation 2",
        address=POD_IP,
        current_owner_generation=2,
        del_request_generation=1,
    )

    # Policy finally completes, but the premature Ready state is never rolled back.
    state.event(900, "plugin-complete", "Policy ADD g2 completes after Ready", plugin="policy")

    for offset in range(20):
        state.probe(AFFECTED_KEY, AFFECTED_NAMESPACE, AFFECTED_POD, 950 + offset * 10)
    for offset in range(20):
        state.probe(UNAFFECTED_KEY, "platform", UNAFFECTED_POD, 960 + offset * 10)

    affected_probes = [probe for probe in state.probes if probe.source_key == AFFECTED_KEY]
    unaffected_probes = [probe for probe in state.probes if probe.source_key == UNAFFECTED_KEY]
    final_defaults = state.active_default_routes(NETNS_PATH)
    affected_summary = summarize_probes(affected_probes)
    unaffected_summary = summarize_probes(unaffected_probes)

    if len(final_defaults) >= 2:
        state.pathology(
            "RESIDUAL_DUAL_DEFAULT_ROUTES",
            1000,
            "Two default routes remain and lowest-metric selection points to previous Pod",
            routes=[route.to_dict() for route in final_defaults],
        )
    if affected_summary["misrouted"] > 0:
        state.pathology(
            "TRAFFIC_SENT_TO_PREVIOUS_POD",
            1000,
            "Affected probes select the stale generation-1 default route",
            summary=affected_summary,
        )

    return {
        "mode": "legacy-unsafe-control",
        "seed": seed,
        "pathology_codes": state.pathologies,
        "pathology_count": len(state.pathologies),
        "early_ready": state.ready[AFFECTED_KEY],
        "final_default_routes": [route.to_dict() for route in final_defaults],
        "final_default_route_count": len(final_defaults),
        "ip_state": state.ip_owners[POD_IP],
        "affected_traffic": affected_summary,
        "unaffected_traffic": unaffected_summary,
        "events": state.events,
        "probes": [probe.to_dict() for probe in state.probes],
        "expected_pathologies": [
            "READY_BEFORE_ALL_PLUGINS",
            "DUAL_DEFAULT_ROUTES",
            "STALE_CLEANUP_DELETED_NEW_ROUTE",
            "STALE_DEL_RELEASED_NEW_IP",
            "RESIDUAL_DUAL_DEFAULT_ROUTES",
            "TRAFFIC_SENT_TO_PREVIOUS_POD",
        ],
    }


def summarize_probes(probes: list[TrafficProbe]) -> dict[str, int]:
    summary = {"total": len(probes), "delivered": 0, "dropped": 0, "misrouted": 0}
    for probe in probes:
        if probe.outcome is TrafficOutcome.DELIVERED:
            summary["delivered"] += 1
        elif probe.outcome is TrafficOutcome.DROPPED:
            summary["dropped"] += 1
        else:
            summary["misrouted"] += 1
    return summary


def naive_control_passes(report: dict[str, Any]) -> bool:
    required = set(report["expected_pathologies"])
    return required.issubset(set(report["pathology_codes"])) and report["affected_traffic"]["misrouted"] > 0
