"""Hard memory-capacity pressure cases for the five required state families."""

from __future__ import annotations

from typing import Any

from .bounded import MemoryLimits
from .coordinator import CniChainCoordinator
from .errors import CapacityExceeded
from .models import (
    AttachmentRef,
    CleanupJob,
    CleanupKind,
    PluginName,
    PodRef,
    RouteEntry,
)
from .waiters import WaitRegistry
from .world import CniWorld, CleanupQueue


def _pressure_case(family: str, limit: int, attempted: int, operation) -> dict[str, Any]:
    rejected = 0
    error_code = None
    ok = False
    try:
        operation()
    except CapacityExceeded as exc:
        rejected = 1
        error_code = exc.code
        ok = exc.family == family and exc.limit == limit
    return {
        "family": family,
        "limit_items": limit,
        "attempted_items": attempted,
        "capacity_rejected": rejected,
        "error_code": error_code,
        "passed": ok,
    }


def run_memory_pressure() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def attachment_case() -> None:
        limits = MemoryLimits(max_attachments=1)
        world = CniWorld(limits=limits)
        coordinator = CniChainCoordinator(world)
        ref_one = AttachmentRef(PodRef("ns-a", "pod-a", "uid-a"), "eth0")
        ref_two = AttachmentRef(PodRef("ns-b", "pod-b", "uid-b"), "eth0")
        coordinator.attach(ref_one)
        coordinator.attach(ref_two)

    cases.append(_pressure_case("attachments", 1, 2, attachment_case))

    def ip_case() -> None:
        limits = MemoryLimits(max_ip_leases=1)
        world = CniWorld(limits=limits)
        ref = AttachmentRef(PodRef("ns", "pod", "uid"), "eth0")
        world.registry.allocate_ip(ref, 1, "fence-a", 0, address="10.0.0.1", netns_id="ns-1")
        world.registry.allocate_ip(ref, 1, "fence-a", 1, address="10.0.0.2", netns_id="ns-1")

    cases.append(_pressure_case("ip_leases", 1, 2, ip_case))

    def route_case() -> None:
        limits = MemoryLimits(max_routes=1)
        world = CniWorld(limits=limits)
        base = dict(
            attachment_key="ns/uid/eth0",
            generation=1,
            fence="fence",
            resource_epoch=1,
        )
        world.registry.install_route(
            RouteEntry(
                route_id="route-1",
                table="netns:/tmp/ns",
                destination="0.0.0.0/0",
                gateway="10.0.0.1",
                device="veth0",
                metric=100,
                created_at_ms=0,
                **base,
            )
        )
        world.registry.install_route(
            RouteEntry(
                route_id="route-2",
                table="netns:/tmp/ns",
                destination="10.0.0.0/24",
                gateway="10.0.0.1",
                device="veth0",
                metric=101,
                created_at_ms=1,
                **base,
            )
        )

    cases.append(_pressure_case("routes", 1, 2, route_case))

    def waiter_case() -> None:
        limits = MemoryLimits(max_waiters=1)
        registry = WaitRegistry(limits)
        registry.register("key", 1, 0, 5000, PluginName.IPAM)
        registry.register("key", 1, 0, 5000, PluginName.ROUTE)

    cases.append(_pressure_case("plugin_result_waiters", 1, 2, waiter_case))

    def cleanup_case() -> None:
        limits = MemoryLimits(max_cleanup_jobs=1)
        queue = CleanupQueue(limits)
        common = dict(
            kind=CleanupKind.DEL,
            attachment_key="key",
            generation=1,
            fence="fence",
        )
        queue.push(CleanupJob(job_id="cleanup-1", due_at_ms=0, enqueued_at_ms=0, **common))
        queue.push(CleanupJob(job_id="cleanup-2", due_at_ms=1, enqueued_at_ms=0, **common))

    cases.append(_pressure_case("cleanup_queue", 1, 2, cleanup_case))
    return cases


def memory_pressure_passes(cases: list[dict[str, Any]]) -> bool:
    return len(cases) == 5 and all(case["passed"] for case in cases)
