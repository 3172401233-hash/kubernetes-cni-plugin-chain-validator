"""Bounded in-memory containers and explicit memory budgets.

The validator models safety state rather than real kernel objects.  Every
authoritative family has both an entry-count and an estimated-byte limit.
Capacity exhaustion is always raised; safety records are never silently
evicted.
"""

from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Generic, Iterable, Iterator, TypeVar

from .errors import CapacityExceeded

T = TypeVar("T")


def estimate_bytes(value: Any) -> int:
    """Deterministic coarse memory estimate for a modeled object."""
    if hasattr(value, "estimated_bytes"):
        try:
            return int(value.estimated_bytes)
        except Exception:
            pass
    if isinstance(value, (str, bytes, bytearray)):
        return len(value)
    try:
        return len(json.dumps(value, ensure_ascii=False, sort_keys=True, default=repr).encode("utf-8"))
    except Exception:
        return len(repr(value).encode("utf-8"))


@dataclass
class MemoryLimits:
    """Finite budgets for every queue/table named in the task."""

    max_attachments: int = 256
    max_generations: int = 4096
    max_ip_leases: int = 1024
    max_netns: int = 512
    max_routes: int = 4096
    max_policy_rules: int = 2048
    max_plugin_results: int = 16384
    max_waiters: int = 2048
    max_cleanup_jobs: int = 1024
    max_events: int = 20000

    max_attachment_bytes: int = 4_000_000
    max_generation_bytes: int = 8_000_000
    max_ip_bytes: int = 2_000_000
    max_netns_bytes: int = 1_000_000
    max_route_bytes: int = 6_000_000
    max_policy_bytes: int = 4_000_000
    max_plugin_result_bytes: int = 16_000_000
    max_waiter_bytes: int = 2_000_000
    max_cleanup_bytes: int = 4_000_000
    max_event_bytes: int = 8_000_000

    @classmethod
    def tiny(cls) -> "MemoryLimits":
        return cls(
            max_attachments=1,
            max_generations=1,
            max_ip_leases=1,
            max_netns=1,
            max_routes=1,
            max_policy_rules=1,
            max_plugin_results=1,
            max_waiters=1,
            max_cleanup_jobs=1,
            max_events=1,
            max_attachment_bytes=10_000,
            max_generation_bytes=10_000,
            max_ip_bytes=10_000,
            max_netns_bytes=10_000,
            max_route_bytes=10_000,
            max_policy_bytes=10_000,
            max_plugin_result_bytes=10_000,
            max_waiter_bytes=10_000,
            max_cleanup_bytes=10_000,
            max_event_bytes=10_000,
        )


@dataclass
class Usage:
    family: str
    items: int = 0
    bytes: int = 0
    max_items: int = 0
    max_bytes: int = 0
    peak_items: int = 0
    peak_bytes: int = 0
    rejections: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "items": self.items,
            "bytes": self.bytes,
            "max_items": self.max_items,
            "max_bytes": self.max_bytes,
            "peak_items": self.peak_items,
            "peak_bytes": self.peak_bytes,
            "rejections": self.rejections,
            "within_limits": self.items <= self.max_items and self.bytes <= self.max_bytes,
        }


class BoundedDict(Generic[T]):
    """Dictionary with hard item and estimated-byte limits."""

    def __init__(
        self,
        family: str,
        max_items: int,
        max_bytes: int,
        sizer: Callable[[Any], int] = estimate_bytes,
    ):
        self.family = family
        self.max_items = max_items
        self.max_bytes = max_bytes
        self._sizer = sizer
        self._data: dict[str, T] = {}
        self._sizes: dict[str, int] = {}
        self.usage = Usage(family, max_items=max_items, max_bytes=max_bytes)

    def _raise(self, metric: str, current: int, limit: int) -> None:
        self.usage.rejections += 1
        raise CapacityExceeded(self.family, current, limit, metric)

    def __setitem__(self, key: str, value: T) -> None:
        size = self._sizer(value)
        existed = key in self._data
        old_size = self._sizes.get(key, 0) if existed else 0
        next_items = len(self._data) + (0 if existed else 1)
        next_bytes = self.usage.bytes - old_size + size
        if next_items > self.max_items:
            self._raise("items", next_items, self.max_items)
        if next_bytes > self.max_bytes:
            self._raise("bytes", next_bytes, self.max_bytes)
        self._data[key] = value
        self._sizes[key] = size
        self.usage.items = len(self._data)
        self.usage.bytes = next_bytes
        self.usage.peak_items = max(self.usage.peak_items, self.usage.items)
        self.usage.peak_bytes = max(self.usage.peak_bytes, self.usage.bytes)

    def __getitem__(self, key: str) -> T:
        return self._data[key]

    def get(self, key: str, default: T | None = None) -> T | None:
        return self._data.get(key, default)

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __len__(self) -> int:
        return len(self._data)

    def keys(self) -> KeysView[str]:
        return self._data.keys()

    def values(self) -> ValuesView[T]:
        return self._data.values()

    def items(self) -> ItemsView[str, T]:
        return self._data.items()

    def pop(self, key: str, default: T | None = None) -> T | None:
        if key not in self._data:
            return default
        value = self._data.pop(key)
        self.usage.bytes -= self._sizes.pop(key, 0)
        self.usage.items = len(self._data)
        return value

    def clear(self) -> None:
        self._data.clear()
        self._sizes.clear()
        self.usage.items = 0
        self.usage.bytes = 0

    def snapshot(self) -> Usage:
        return self.usage


# Typing aliases kept local to avoid importing collections.abc at runtime cost.
from collections.abc import ItemsView, KeysView, ValuesView  # noqa: E402


class BoundedQueue(Generic[T]):
    """FIFO queue with hard count and byte budgets."""

    def __init__(self, family: str, max_items: int, max_bytes: int, sizer: Callable[[T], int] = estimate_bytes):
        self.family = family
        self.max_items = max_items
        self.max_bytes = max_bytes
        self._sizer = sizer
        self._items: deque[T] = deque()
        self._sizes: deque[int] = deque()
        self.usage = Usage(family, max_items=max_items, max_bytes=max_bytes)

    def _reject(self, metric: str, current: int, limit: int) -> None:
        self.usage.rejections += 1
        raise CapacityExceeded(self.family, current, limit, metric)

    def enqueue(self, item: T) -> None:
        size = self._sizer(item)
        if len(self._items) + 1 > self.max_items:
            self._reject("items", len(self._items) + 1, self.max_items)
        if self.usage.bytes + size > self.max_bytes:
            self._reject("bytes", self.usage.bytes + size, self.max_bytes)
        self._items.append(item)
        self._sizes.append(size)
        self.usage.items = len(self._items)
        self.usage.bytes += size
        self.usage.peak_items = max(self.usage.peak_items, self.usage.items)
        self.usage.peak_bytes = max(self.usage.peak_bytes, self.usage.bytes)

    def dequeue(self) -> T:
        if not self._items:
            raise IndexError(f"{self.family} queue is empty")
        item = self._items.popleft()
        self.usage.bytes -= self._sizes.popleft()
        self.usage.items = len(self._items)
        return item

    def peek(self) -> T:
        return self._items[0]

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[T]:
        return iter(self._items)

    def snapshot(self) -> Usage:
        return self.usage


class BoundedSet(Generic[T]):
    """Set with hard count and byte budgets."""

    def __init__(self, family: str, max_items: int, max_bytes: int, sizer: Callable[[T], int] = estimate_bytes):
        self.family = family
        self.max_items = max_items
        self.max_bytes = max_bytes
        self._sizer = sizer
        self._data: set[T] = set()
        self.usage = Usage(family, max_items=max_items, max_bytes=max_bytes)

    def add(self, item: T) -> None:
        if item in self._data:
            return
        size = self._sizer(item)
        if len(self._data) + 1 > self.max_items:
            self.usage.rejections += 1
            raise CapacityExceeded(self.family, len(self._data) + 1, self.max_items, "items")
        if self.usage.bytes + size > self.max_bytes:
            self.usage.rejections += 1
            raise CapacityExceeded(self.family, self.usage.bytes + size, self.max_bytes, "bytes")
        self._data.add(item)
        self.usage.items = len(self._data)
        self.usage.bytes += size
        self.usage.peak_items = max(self.usage.peak_items, self.usage.items)
        self.usage.peak_bytes = max(self.usage.peak_bytes, self.usage.bytes)

    def __contains__(self, item: object) -> bool:
        return item in self._data

    def __len__(self) -> int:
        return len(self._data)

    def snapshot(self) -> Usage:
        return self.usage


class RingLog:
    """Bounded event ring that drops oldest events only after the cap."""

    def __init__(self, family: str, max_entries: int, max_bytes: int):
        self.family = family
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self._entries: deque[dict[str, Any]] = deque()
        self.bytes = 0
        self.dropped = 0
        self.rejections = 0

    def append(self, event: dict[str, Any]) -> None:
        size = estimate_bytes(event)
        while len(self._entries) >= self.max_entries or (
            self.max_bytes and self.bytes + size > self.max_bytes and self._entries
        ):
            old = self._entries.popleft()
            self.bytes -= estimate_bytes(old)
            self.dropped += 1
        self._entries.append(event)
        self.bytes += size

    def __iter__(self) -> Iterator[dict[str, Any]]:
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def to_list(self) -> list[dict[str, Any]]:
        return list(self._entries)

    def usage(self) -> Usage:
        return Usage(
            self.family,
            len(self._entries),
            self.bytes,
            self.max_entries,
            self.max_bytes,
            peak_items=len(self._entries),
            peak_bytes=self.bytes,
            rejections=self.rejections,
        )
