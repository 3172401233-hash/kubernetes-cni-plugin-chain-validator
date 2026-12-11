"""Domain models for a generation-fenced CNI attachment chain."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class PluginName(str, Enum):
    IPAM = "ipam"
    ROUTE = "route"
    POLICY = "policy"


PLUGIN_ORDER: tuple[PluginName, ...] = (PluginName.IPAM, PluginName.ROUTE, PluginName.POLICY)

REQUIRED_PLUGINS: frozenset[PluginName] = frozenset(PLUGIN_ORDER)


class AttachmentStatus(str, Enum):
    PENDING = "PENDING"
    REBUILDING = "REBUILDING"
    ADDING = "ADDING"
    COMMITTED = "COMMITTED"
    READY = "READY"
    FAILED = "FAILED"
    ROLLING_BACK = "ROLLING_BACK"
    ROLLED_BACK = "ROLLED_BACK"
    SUPERSEDED = "SUPERSEDED"
    DELETED = "DELETED"


class GenerationStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMMITTED = "COMMITTED"
    READY = "READY"
    FAILED = "FAILED"
    ROLLING_BACK = "ROLLING_BACK"
    ROLLED_BACK = "ROLLED_BACK"
    SUPERSEDED = "SUPERSEDED"
    DELETED = "DELETED"


class ResourceState(str, Enum):
    ALLOCATED = "ALLOCATED"
    ACTIVE = "ACTIVE"
    PENDING_REMOVAL = "PENDING_REMOVAL"
    REMOVED = "REMOVED"
    SUPERSEDED = "SUPERSEDED"
    FENCED = "FENCED"
    RELEASED = "RELEASED"


class CleanupKind(str, Enum):
    DEL = "DEL"
    CLEANUP = "CLEANUP"
    ROLLBACK = "ROLLBACK"


class CleanupStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    DONE = "DONE"
    FENCED = "FENCED"
    FAILED = "FAILED"
    RETRY_WAIT = "RETRY_WAIT"


class WaiterStatus(str, Enum):
    WAITING = "WAITING"
    RESOLVED = "RESOLVED"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"


class TrafficOutcome(str, Enum):
    DELIVERED = "DELIVERED"
    DROPPED = "DROPPED"
    MISROUTED = "MISROUTED"


def stable_digest(payload: Any) -> str:
    """Stable SHA-256 digest for modeled artifact/result identity."""
    raw = repr(payload).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


@dataclass(frozen=True)
class PodRef:
    namespace: str
    pod_name: str
    pod_uid: str

    @property
    def pod_key(self) -> str:
        return f"{self.namespace}/{self.pod_name}/{self.pod_uid}"

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class AttachmentRef:
    pod: PodRef
    attachment_id: str = "eth0"

    @property
    def key(self) -> str:
        return f"{self.pod.namespace}/{self.pod.pod_uid}/{self.attachment_id}"

    @property
    def namespace(self) -> str:
        return self.pod.namespace

    @property
    def pod_uid(self) -> str:
        return self.pod.pod_uid

    @property
    def pod_name(self) -> str:
        return self.pod.pod_name

    def to_dict(self) -> dict[str, Any]:
        return {"key": self.key, "attachment_id": self.attachment_id, "pod": self.pod.to_dict()}


def fence_token(seed: str, attachment_key: str, generation: int) -> str:
    digest = hashlib.sha256(f"{seed}|{attachment_key}|g{generation}".encode()).hexdigest()[:20]
    return f"fence-{digest}"


@dataclass
class PluginOutcome:
    call_id: str
    attachment_key: str
    generation: int
    fence: str
    plugin: PluginName
    operation: str
    daemon_id: str
    daemon_epoch: int
    requested_at_ms: int
    started_at_ms: int
    finished_at_ms: int
    latency_ms: int
    ok: bool
    committed: bool
    error_code: str | None = None
    error_message: str | None = None
    artifact_ids: dict[str, str] = field(default_factory=dict)
    idempotency_key: str = ""
    digest: str = ""
    attempt: int = 1

    def __post_init__(self) -> None:
        if not self.idempotency_key:
            self.idempotency_key = f"{self.attachment_key}#g{self.generation}#{self.plugin.value}#add"
        if not self.digest:
            self.digest = stable_digest(
                [self.call_id, self.attachment_key, self.generation, self.plugin, self.ok, self.artifact_ids]
            )
        if self.latency_ms < 0:
            raise ValueError("latency must be non-negative")

    @property
    def estimated_bytes(self) -> int:
        return len(repr(self).encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["plugin"] = self.plugin.value
        return data


@dataclass
class ChainResult:
    attachment_key: str
    generation: int
    fence: str
    outcomes: dict[PluginName, PluginOutcome] = field(default_factory=dict)
    complete: bool = False
    committed_at_ms: int | None = None
    ready_at_ms: int | None = None
    digest: str = ""

    def __post_init__(self) -> None:
        if not self.digest:
            self.digest = stable_digest(
                [self.attachment_key, self.generation, self.fence, {k.value: v.digest for k, v in self.outcomes.items()}]
            )

    @property
    def result_key(self) -> str:
        return f"{self.attachment_key}#g{self.generation}"

    @property
    def estimated_bytes(self) -> int:
        return len(repr(self).encode("utf-8"))

    def missing_plugins(self) -> list[PluginName]:
        return [plugin for plugin in PLUGIN_ORDER if plugin not in self.outcomes or not self.outcomes[plugin].ok]

    def is_complete(self) -> bool:
        return self.complete and not self.missing_plugins()

    def to_dict(self) -> dict[str, Any]:
        return {
            "result_key": self.result_key,
            "attachment_key": self.attachment_key,
            "generation": self.generation,
            "fence": self.fence,
            "complete": self.complete,
            "committed_at_ms": self.committed_at_ms,
            "ready_at_ms": self.ready_at_ms,
            "digest": self.digest,
            "plugins": {name.value: outcome.to_dict() for name, outcome in self.outcomes.items()},
        }


@dataclass
class AttachmentGeneration:
    attachment_key: str
    generation: int
    fence: str
    status: GenerationStatus = GenerationStatus.PENDING
    created_at_ms: int = 0
    started_at_ms: int = 0
    committed_at_ms: int | None = None
    ready_at_ms: int | None = None
    deadline_ms: int = 2_000
    reason: str = "initial-add"
    reuse_netns_path: bool = False
    preferred_ip: str | None = None
    chain: ChainResult | None = None
    rollback_actions: list[dict[str, Any]] = field(default_factory=list)
    ready_attempts: list[dict[str, Any]] = field(default_factory=list)

    @property
    def generation_key(self) -> str:
        return f"{self.attachment_key}#g{self.generation}"

    @property
    def switch_latency_ms(self) -> int | None:
        if self.ready_at_ms is None:
            return None
        return max(0, self.ready_at_ms - self.started_at_ms)

    @property
    def estimated_bytes(self) -> int:
        return len(repr(self).encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "generation": self.generation,
            "fence": self.fence,
            "status": self.status.value,
            "created_at_ms": self.created_at_ms,
            "started_at_ms": self.started_at_ms,
            "committed_at_ms": self.committed_at_ms,
            "ready_at_ms": self.ready_at_ms,
            "deadline_ms": self.deadline_ms,
            "reason": self.reason,
            "reuse_netns_path": self.reuse_netns_path,
            "preferred_ip": self.preferred_ip,
            "switch_latency_ms": self.switch_latency_ms,
            "rollback_actions": self.rollback_actions,
            "ready_attempts": self.ready_attempts,
            "chain": self.chain.to_dict() if self.chain else None,
        }


@dataclass
class AttachmentRecord:
    ref: AttachmentRef
    current_generation: int = 0
    ready_generation: int | None = None
    status: AttachmentStatus = AttachmentStatus.PENDING
    generations: dict[int, AttachmentGeneration] = field(default_factory=dict)
    netns_path: str = ""

    @property
    def key(self) -> str:
        return self.ref.key

    def current(self) -> AttachmentGeneration | None:
        return self.generations.get(self.current_generation)

    @property
    def estimated_bytes(self) -> int:
        return len(repr(self).encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "attachment": self.ref.to_dict(),
            "current_generation": self.current_generation,
            "ready_generation": self.ready_generation,
            "status": self.status.value,
            "netns_path": self.netns_path,
            "generations": {str(number): generation.to_dict() for number, generation in self.generations.items()},
        }


@dataclass
class NetnsResource:
    netns_id: str
    path: str
    epoch: int
    attachment_key: str
    generation: int
    fence: str
    namespace: str
    pod_uid: str
    state: ResourceState = ResourceState.ALLOCATED
    created_at_ms: int = 0
    reused_from: str | None = None

    @property
    def owner(self) -> tuple[str, int, str]:
        return (self.attachment_key, self.generation, self.fence)

    @property
    def estimated_bytes(self) -> int:
        return len(repr(self).encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self) | {"state": self.state.value}


@dataclass
class IPLease:
    lease_id: str
    address: str
    prefix: int
    subnet: str
    attachment_key: str
    generation: int
    fence: str
    namespace: str
    pod_uid: str
    netns_id: str
    allocation_epoch: int
    state: ResourceState = ResourceState.ALLOCATED
    created_at_ms: int = 0
    released_at_ms: int | None = None

    @property
    def owner(self) -> tuple[str, int, str]:
        return (self.attachment_key, self.generation, self.fence)

    @property
    def estimated_bytes(self) -> int:
        return len(repr(self).encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self) | {"state": self.state.value}


@dataclass
class RouteEntry:
    route_id: str
    table: str
    destination: str
    gateway: str
    device: str
    metric: int
    attachment_key: str
    generation: int
    fence: str
    resource_epoch: int
    state: ResourceState = ResourceState.ACTIVE
    created_at_ms: int = 0
    removed_at_ms: int | None = None
    duplicate_of: str | None = None

    @property
    def identity(self) -> tuple[str, str, str, str]:
        return (self.table, self.destination, self.gateway, self.device)

    @property
    def is_default(self) -> bool:
        return self.destination in ("0.0.0.0/0", "::/0")

    @property
    def owner(self) -> tuple[str, int, str]:
        return (self.attachment_key, self.generation, self.fence)

    @property
    def estimated_bytes(self) -> int:
        return len(repr(self).encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["state"] = self.state.value
        data["is_default"] = self.is_default
        return data


@dataclass
class PolicyRule:
    rule_id: str
    chain: str
    priority: int
    action: str
    match: str
    attachment_key: str
    generation: int
    fence: str
    state: ResourceState = ResourceState.ACTIVE
    created_at_ms: int = 0

    @property
    def owner(self) -> tuple[str, int, str]:
        return (self.attachment_key, self.generation, self.fence)

    @property
    def estimated_bytes(self) -> int:
        return len(repr(self).encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self) | {"state": self.state.value}


@dataclass
class CleanupJob:
    job_id: str = field(compare=False)
    kind: CleanupKind = field(compare=False)
    attachment_key: str = field(compare=False)
    generation: int = field(compare=False)
    fence: str = field(compare=False)
    due_at_ms: int = field(compare=False, default=0)
    enqueued_at_ms: int = field(compare=False, default=0)
    attempts: int = field(compare=False, default=0)
    max_attempts: int = field(compare=False, default=3)
    status: CleanupStatus = field(compare=False, default=CleanupStatus.QUEUED)
    reason: str = field(compare=False, default="")
    resource_ids: dict[str, list[str]] = field(compare=False, default_factory=dict)
    selector: dict[str, str] = field(compare=False, default_factory=dict)
    decisions: list[dict[str, Any]] = field(compare=False, default_factory=list)
    last_error: str | None = None

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, CleanupJob):
            return NotImplemented
        return (self.due_at_ms, self.job_id) < (other.due_at_ms, other.job_id)

    def __post_init__(self) -> None:
        return None

    @property
    def estimated_bytes(self) -> int:
        return len(repr(self).encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "kind": self.kind.value,
            "attachment_key": self.attachment_key,
            "generation": self.generation,
            "fence": self.fence,
            "due_at_ms": self.due_at_ms,
            "enqueued_at_ms": self.enqueued_at_ms,
            "attempts": self.attempts,
            "status": self.status.value,
            "reason": self.reason,
            "resource_ids": self.resource_ids,
            "selector": self.selector,
            "decisions": self.decisions,
            "last_error": self.last_error,
        }


@dataclass
class PluginWaiter:
    waiter_id: str
    attachment_key: str
    generation: int
    plugin: PluginName | None
    barrier: str
    created_at_ms: int
    deadline_ms: int
    status: WaiterStatus = WaiterStatus.WAITING
    resolved_at_ms: int | None = None
    outcome_digest: str | None = None

    @property
    def estimated_bytes(self) -> int:
        return len(repr(self).encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "waiter_id": self.waiter_id,
            "attachment_key": self.attachment_key,
            "generation": self.generation,
            "plugin": self.plugin.value if self.plugin else None,
            "barrier": self.barrier,
            "created_at_ms": self.created_at_ms,
            "deadline_ms": self.deadline_ms,
            "status": self.status.value,
            "resolved_at_ms": self.resolved_at_ms,
            "outcome_digest": self.outcome_digest,
        }


@dataclass
class TrafficProbe:
    probe_id: str
    source_key: str
    namespace: str
    pod_name: str
    destination: str
    sent_at_ms: int
    outcome: TrafficOutcome = TrafficOutcome.DROPPED
    observed_owner_key: str | None = None
    route_id: str | None = None
    latency_ms: int = 0
    note: str = ""

    @property
    def estimated_bytes(self) -> int:
        return len(repr(self).encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self) | {"outcome": self.outcome.value}


@dataclass
class WorldEvent:
    sequence: int
    at_ms: int
    kind: str
    message: str
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"sequence": self.sequence, "at_ms": self.at_ms, "kind": self.kind, "message": self.message, "payload": self.payload}
