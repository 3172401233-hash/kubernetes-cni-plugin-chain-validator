"""Deterministic virtual clock and event scheduler."""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(order=True)
class ScheduledEvent:
    at_ms: int
    sequence: int
    kind: str = field(compare=False)
    payload: dict[str, Any] = field(default_factory=dict, compare=False)


class VirtualClock:
    """Millisecond clock whose time only moves through explicit operations."""

    def __init__(self, start_ms: int = 0):
        self.now_ms = start_ms
        self._sequence = 0
        self._heap: list[ScheduledEvent] = []

    def advance(self, milliseconds: int) -> int:
        if milliseconds < 0:
            raise ValueError("clock cannot move backwards")
        self.now_ms += int(milliseconds)
        return self.now_ms

    def set(self, milliseconds: int) -> None:
        if milliseconds < self.now_ms:
            raise ValueError("clock cannot move backwards")
        self.now_ms = int(milliseconds)

    def schedule(self, at_ms: int, kind: str, **payload: Any) -> ScheduledEvent:
        if at_ms < self.now_ms:
            raise ValueError("event cannot be scheduled in the past")
        self._sequence += 1
        event = ScheduledEvent(at_ms, self._sequence, kind, payload)
        heapq.heappush(self._heap, event)
        return event

    def due_events(self, at_ms: int | None = None) -> list[ScheduledEvent]:
        boundary = self.now_ms if at_ms is None else at_ms
        due: list[ScheduledEvent] = []
        while self._heap and self._heap[0].at_ms <= boundary:
            due.append(heapq.heappop(self._heap))
        return due

    def run_due(self, handler: Callable[[ScheduledEvent], None], at_ms: int | None = None) -> int:
        events = self.due_events(at_ms)
        for event in events:
            self.now_ms = max(self.now_ms, event.at_ms)
            handler(event)
        return len(events)

    def pending_count(self) -> int:
        return len(self._heap)
