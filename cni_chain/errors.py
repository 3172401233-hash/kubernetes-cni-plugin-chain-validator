"""Typed failures used by the CNI chain validator."""

from __future__ import annotations


class CniChainError(Exception):
    """Base class for validator failures."""

    code = "CNI_CHAIN_ERROR"


class CapacityExceeded(CniChainError):
    """A bounded in-memory structure reached its item or byte limit."""

    code = "MEMORY_CAPACITY_EXCEEDED"

    def __init__(self, family: str, current: int, limit: int, metric: str = "items"):
        self.family = family
        self.current = current
        self.limit = limit
        self.metric = metric
        super().__init__(
            f"{family} {metric} capacity exceeded: current={current}, limit={limit}"
        )


class FenceViolation(CniChainError):
    """A request used a stale generation, token, or resource epoch."""

    code = "FENCE_VIOLATION"


class ResourceConflict(CniChainError):
    """A resource is owned by another Pod, namespace, or generation."""

    code = "RESOURCE_CONFLICT"


class ReadyBarrierError(CniChainError):
    """Kubelet/sandbox readiness was requested before the full chain committed."""

    code = "READY_BARRIER_NOT_MET"


class PluginExecutionError(CniChainError):
    """A simulated CNI plugin failed."""

    code = "PLUGIN_EXECUTION_FAILED"

    def __init__(self, plugin: str, reason: str, retryable: bool = False):
        self.plugin = plugin
        self.reason = reason
        self.retryable = retryable
        super().__init__(f"{plugin} plugin failed: {reason}")


class RollbackError(CniChainError):
    """Compensating rollback could not remove all committed artifacts."""

    code = "ROLLBACK_INCOMPLETE"


class DeadlineExceeded(CniChainError):
    """A switch or convergence deadline was missed."""

    code = "DEADLINE_EXCEEDED"
