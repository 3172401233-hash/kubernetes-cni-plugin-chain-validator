"""Mutable deterministic world containing all CNI validator state."""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Any

from .bounded import BoundedDict, MemoryLimits, RingLog, Usage, estimate_bytes
from .clock import VirtualClock
from .models import AttachmentRecord, CleanupJob, TrafficProbe, WorldEvent
from .plugins import PluginDaemonFleet, PluginRuntime
from .resources import ResourceRegistry
from .waiters import WaitRegistry


class CleanupQueue:
    """Heap-backed delayed cleanup queue with hard count/byte bounds."""

    def __init__(self, limits: MemoryLimits):
        self.limits = limits
        self._heap: list[CleanupJob] = []
        self.bytes = 0
        self.peak_items = 0
        self.peak_bytes = 0
        self.rejections = 0

    def push(self, job: CleanupJob) -> None:
        size = estimate_bytes(job)
        if len(self._heap) + 1 > self.limits.max_cleanup_jobs:
            self.rejections += 1
            from .errors import CapacityExceeded

            raise CapacityExceeded("cleanup_queue", len(self._heap) + 1, self.limits.max_cleanup_jobs, "items")
        if self.bytes + size > self.limits.max_cleanup_bytes:
            self.rejections += 1
            from .errors import CapacityExceeded

            raise CapacityExceeded("cleanup_queue", self.bytes + size, self.limits.max_cleanup_bytes, "bytes")
        heapq.heappush(self._heap, job)
        self.bytes += size
        self.peak_items = max(self.peak_items, len(self._heap))
        self.peak_bytes = max(self.peak_bytes, self.bytes)

    def pop_due(self, now_ms: int) -> list[CleanupJob]:
        due: list[CleanupJob] = []
        while self._heap and self._heap[0].due_at_ms <= now_ms:
            job = heapq.heappop(self._heap)
            self.bytes -= estimate_bytes(job)
            due.append(job)
        return due

    def __len__(self) -> int:
        return len(self._heap)

    def snapshot(self) -> dict[str, Any]:
        return Usage(
            "cleanup_queue",
            len(self._heap),
            self.bytes,
            self.limits.max_cleanup_jobs,
            self.limits.max_cleanup_bytes,
            peak_items=self.peak_items,
            peak_bytes=self.peak_bytes,
            rejections=self.rejections,
        ).to_dict()


@dataclass
class CniWorld:
    seed: str = "81800"
    limits: MemoryLimits = field(default_factory=MemoryLimits)
    clock: VirtualClock = field(default_factory=VirtualClock)
    registry: ResourceRegistry | None = None
    waiters: WaitRegistry | None = None
    fleet: PluginDaemonFleet | None = None
    runtime: PluginRuntime | None = None
    attachments: BoundedDict[AttachmentRecord] | None = None
    chain_results: BoundedDict[Any] | None = None
    probes: BoundedDict[TrafficProbe] | None = None
    cleanup: CleanupQueue | None = None
    events: RingLog | None = None
    event_sequence: int = 0

    def __post_init__(self) -> None:
        if self.registry is None:
            self.registry = ResourceRegistry(self.limits, self.seed)
        if self.waiters is None:
            self.waiters = WaitRegistry(self.limits)
        if self.fleet is None:
            self.fleet = PluginDaemonFleet()
        if self.runtime is None:
            self.runtime = PluginRuntime(self.fleet, self.seed)
        if self.attachments is None:
            self.attachments = BoundedDict[AttachmentRecord](
                "attachments", self.limits.max_attachments, self.limits.max_attachment_bytes
            )
        if self.chain_results is None:
            self.chain_results = BoundedDict[Any](
                "chain_results", self.limits.max_generations, self.limits.max_generation_bytes
            )
        if self.probes is None:
            self.probes = BoundedDict[TrafficProbe](
                "traffic_probes", 4096, 8_000_000
            )
        if self.cleanup is None:
            self.cleanup = CleanupQueue(self.limits)
        if self.events is None:
            self.events = RingLog("world_events", self.limits.max_events, self.limits.max_event_bytes)

    @property
    def now_ms(self) -> int:
        return self.clock.now_ms

    def advance(self, milliseconds: int) -> int:
        return self.clock.advance(milliseconds)

    def set_time(self, milliseconds: int) -> None:
        self.clock.set(milliseconds)

    def log(self, kind: str, message: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        self.event_sequence += 1
        event = WorldEvent(
            sequence=self.event_sequence,
            at_ms=self.now_ms,
            kind=kind,
            message=message,
            payload=payload or {},
        )
        data = event.to_dict()
        assert self.events is not None
        self.events.append(data)
        return data

    def memory_snapshot(self) -> dict[str, Any]:
        assert self.registry is not None
        assert self.waiters is not None
        assert self.attachments is not None
        assert self.chain_results is not None
        assert self.probes is not None
        assert self.cleanup is not None
        assert self.events is not None
        return {
            "attachments": self.attachments.snapshot().to_dict(),
            "chain_results": self.chain_results.snapshot().to_dict(),
            "plugin_waiters": self.waiters.snapshot(),
            "cleanup_queue": self.cleanup.snapshot(),
            "traffic_probes": self.probes.snapshot().to_dict(),
            "world_events": self.events.usage().to_dict(),
            "resources": self.registry.usage_snapshot(),
        }
