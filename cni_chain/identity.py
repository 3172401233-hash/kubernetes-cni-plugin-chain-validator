"""Composite identity and fence helpers."""

from __future__ import annotations

from dataclasses import dataclass

from .errors import FenceViolation, ResourceConflict
from .models import AttachmentRef, IPLease, NetnsResource, RouteEntry, PolicyRule


@dataclass(frozen=True)
class ResourceOwner:
    attachment_key: str
    generation: int
    fence: str

    @classmethod
    def of(cls, resource: NetnsResource | IPLease | RouteEntry | PolicyRule) -> "ResourceOwner":
        return cls(resource.attachment_key, resource.generation, resource.fence)

    def matches(self, attachment_key: str, generation: int, fence: str) -> bool:
        return self.attachment_key == attachment_key and self.generation == generation and self.fence == fence


def require_same_owner(
    resource: NetnsResource | IPLease | RouteEntry | PolicyRule,
    attachment_key: str,
    generation: int,
    fence: str,
) -> None:
    owner = ResourceOwner.of(resource)
    if not owner.matches(attachment_key, generation, fence):
        raise FenceViolation(
            f"stale resource operation: resource={resource.__class__.__name__} "
            f"owner={owner.attachment_key}#g{owner.generation} token={owner.fence[:18]}... "
            f"request={attachment_key}#g{generation} token={fence[:18]}..."
        )


def assert_namespace_scope(ref: AttachmentRef, namespace: str, pod_uid: str) -> None:
    if ref.namespace != namespace or ref.pod_uid != pod_uid:
        raise ResourceConflict(
            f"resource reuse crosses Pod/namespace: attachment={ref.key}, requested=({namespace},{pod_uid})"
        )


def cross_owner_conflict(current_namespace: str, current_pod_uid: str, requested_namespace: str, requested_pod_uid: str) -> None:
    if (current_namespace, current_pod_uid) != (requested_namespace, requested_pod_uid):
        raise ResourceConflict(
            "IP/netns reuse is forbidden across Pod or namespace: "
            f"current=({current_namespace},{current_pod_uid}), requested=({requested_namespace},{requested_pod_uid})"
        )
