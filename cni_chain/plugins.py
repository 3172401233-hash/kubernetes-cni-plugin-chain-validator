"""Deterministic CNI plugin chain and rolling daemon model."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from .errors import PluginExecutionError
from .models import PluginName, PluginOutcome

BASE_LATENCY_MS: dict[PluginName, int] = {
    PluginName.IPAM: 42,
    PluginName.ROUTE: 36,
    PluginName.POLICY: 58,
}

PLUGIN_VERSIONS: dict[PluginName, str] = {
    PluginName.IPAM: "ipam-daemon-81800-v2.4.1",
    PluginName.ROUTE: "route-daemon-81800-v1.9.7",
    PluginName.POLICY: "policy-daemon-81800-v3.1.0",
}


@dataclass(frozen=True)
class RestartWindow:
    start_ms: int
    duration_ms: int
    epoch_after: int

    def contains(self, at_ms: int) -> bool:
        return self.start_ms <= at_ms < self.start_ms + self.duration_ms

    @property
    def end_ms(self) -> int:
        return self.start_ms + self.duration_ms


@dataclass
class PluginDaemonFleet:
    node: str = "node-cni-81800"
    restarts: dict[PluginName, list[RestartWindow]] = field(default_factory=dict)
    call_counts: dict[PluginName, int] = field(default_factory=dict)

    def restart_windows(self, plugin: PluginName) -> list[RestartWindow]:
        return self.restarts.setdefault(plugin, [])

    def add_restart(self, plugin: PluginName, start_ms: int, duration_ms: int = 180, epoch_after: int = 2) -> RestartWindow:
        window = RestartWindow(start_ms, duration_ms, epoch_after)
        self.restart_windows(plugin).append(window)
        return window

    def daemon_at(self, plugin: PluginName, at_ms: int) -> tuple[str, int, bool, int]:
        """Return daemon id, epoch, availability and the earliest safe start."""
        epoch = 1
        safe_at = at_ms
        available = True
        for window in sorted(self.restart_windows(plugin), key=lambda item: item.start_ms):
            if at_ms >= window.end_ms:
                epoch = max(epoch, window.epoch_after)
            elif window.contains(at_ms):
                available = False
                safe_at = max(safe_at, window.end_ms)
                epoch = window.epoch_after - 1
            elif at_ms < window.start_ms:
                # A call started just before a restart may cross it; add the
                # restart cost through latency planning below.
                pass
        daemon_id = f"{plugin.value}-daemon-{self.node}-e{epoch}"
        return daemon_id, epoch, available, safe_at

    def crossing_restart_delay(self, plugin: PluginName, start_ms: int, latency_ms: int) -> int:
        end_ms = start_ms + latency_ms
        extra = 0
        for window in self.restart_windows(plugin):
            if start_ms < window.start_ms < end_ms:
                extra += window.duration_ms
        return extra

    def next_call_number(self, plugin: PluginName) -> int:
        self.call_counts[plugin] = self.call_counts.get(plugin, 0) + 1
        return self.call_counts[plugin]


@dataclass
class PluginFault:
    plugin: PluginName
    generation: int | None = None
    attempt: int = 1
    code: str = "PLUGIN_COMMIT_FAILED"
    message: str = "simulated plugin commit failure"
    latency_extra_ms: int = 0

    def matches(self, plugin: PluginName, generation: int, attempt: int) -> bool:
        if self.plugin != plugin or self.attempt != attempt:
            return False
        return self.generation is None or self.generation == generation


FaultSelector = Callable[[PluginName, int, int], PluginFault | None]


def constant_fault(fault: PluginFault) -> FaultSelector:
    return lambda plugin, generation, attempt: fault if fault.matches(plugin, generation, attempt) else None


class PluginRuntime:
    """Plans deterministic plugin execution and produces auditable outcomes."""

    def __init__(self, fleet: PluginDaemonFleet | None = None, seed: str = "81800"):
        self.fleet = fleet or PluginDaemonFleet()
        self.seed = seed
        self._call_sequence = 0

    def call(
        self,
        *,
        attachment_key: str,
        generation: int,
        fence: str,
        plugin: PluginName,
        operation: str,
        at_ms: int,
        attempt: int = 1,
        fault: PluginFault | None = None,
        artifact_ids: dict[str, str] | None = None,
    ) -> PluginOutcome:
        self._call_sequence += 1
        call_id = f"call-{self._call_sequence:06d}-{plugin.value}-{operation.lower()}"
        daemon_id, daemon_epoch, available, safe_at = self.fleet.daemon_at(plugin, at_ms)
        start_ms = max(at_ms, safe_at)
        base_latency = BASE_LATENCY_MS[plugin] + max(0, attempt - 1) * 18
        latency_ms = base_latency + self.fleet.crossing_restart_delay(plugin, start_ms, base_latency)
        if fault is not None:
            latency_ms += fault.latency_extra_ms
        finished_ms = start_ms + latency_ms
        failed = fault is not None
        outcome = PluginOutcome(
            call_id=call_id,
            attachment_key=attachment_key,
            generation=generation,
            fence=fence,
            plugin=plugin,
            operation=operation,
            daemon_id=daemon_id,
            daemon_epoch=daemon_epoch,
            requested_at_ms=at_ms,
            started_at_ms=start_ms,
            finished_at_ms=finished_ms,
            latency_ms=latency_ms,
            ok=not failed,
            committed=not failed,
            error_code=fault.code if failed else None,
            error_message=fault.message if failed else None,
            artifact_ids=dict(artifact_ids or {}),
            attempt=attempt,
        )
        # The chain coordinator treats a failed outcome as a transaction
        # abort and performs explicit reverse compensation.
        return outcome
