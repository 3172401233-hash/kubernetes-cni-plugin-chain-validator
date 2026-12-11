"""Bounded registry for pending plugin-result waiters."""

from __future__ import annotations

from .bounded import BoundedDict, MemoryLimits
from .models import PluginName, PluginWaiter, WaiterStatus


class WaitRegistry:
    def __init__(self, limits: MemoryLimits | None = None):
        limits = limits or MemoryLimits()
        self.limits = limits
        self.waiters = BoundedDict[PluginWaiter](
            "plugin_result_waiters",
            limits.max_waiters,
            limits.max_waiter_bytes,
        )
        self._sequence = 0

    def register(
        self,
        attachment_key: str,
        generation: int,
        at_ms: int,
        deadline_ms: int,
        plugin: PluginName | None = None,
        barrier: str | None = None,
    ) -> PluginWaiter:
        self._sequence += 1
        waiter_id = f"waiter-{self._sequence:06d}"
        waiter = PluginWaiter(
            waiter_id=waiter_id,
            attachment_key=attachment_key,
            generation=generation,
            plugin=plugin,
            barrier=barrier or f"{attachment_key}#g{generation}-chain",
            created_at_ms=at_ms,
            deadline_ms=deadline_ms,
        )
        self.waiters[waiter_id] = waiter
        return waiter

    def resolve(self, waiter_id: str, at_ms: int, outcome_digest: str) -> PluginWaiter:
        waiter = self.waiters[waiter_id]
        waiter.status = WaiterStatus.RESOLVED
        waiter.resolved_at_ms = at_ms
        waiter.outcome_digest = outcome_digest
        return waiter

    def fail(self, waiter_id: str, at_ms: int) -> PluginWaiter:
        waiter = self.waiters[waiter_id]
        waiter.status = WaiterStatus.TIMEOUT
        waiter.resolved_at_ms = at_ms
        return waiter

    def expire_due(self, now_ms: int) -> list[PluginWaiter]:
        expired = []
        for waiter in list(self.waiters.values()):
            if waiter.status == WaiterStatus.WAITING and now_ms >= waiter.deadline_ms:
                waiter.status = WaiterStatus.TIMEOUT
                waiter.resolved_at_ms = now_ms
                expired.append(waiter)
        return expired

    def cancel_for_generation(self, attachment_key: str, generation: int, at_ms: int) -> list[PluginWaiter]:
        cancelled = []
        for waiter in self.waiters.values():
            if (
                waiter.attachment_key == attachment_key
                and waiter.generation == generation
                and waiter.status == WaiterStatus.WAITING
            ):
                waiter.status = WaiterStatus.CANCELLED
                waiter.resolved_at_ms = at_ms
                cancelled.append(waiter)
        return cancelled

    def active(self) -> list[PluginWaiter]:
        return [w for w in self.waiters.values() if w.status == WaiterStatus.WAITING]

    def snapshot(self) -> dict[str, object]:
        usage = self.waiters.snapshot().to_dict()
        usage["active"] = len(self.active())
        return usage
