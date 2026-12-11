import unittest

from cni_chain.errors import FenceViolation, ResourceConflict
from cni_chain.models import AttachmentRef, PodRef, RouteEntry, fence_token
from cni_chain.resources import ResourceRegistry


def ref(namespace: str = "ns-a", pod: str = "pod-a", uid: str = "uid-a") -> AttachmentRef:
    return AttachmentRef(PodRef(namespace, pod, uid), "eth0")


class IdentityAndResourceTests(unittest.TestCase):
    def test_fence_tokens_are_generation_scoped_and_stable(self) -> None:
        first = fence_token("seed", "ns/uid/eth0", 1)
        second = fence_token("seed", "ns/uid/eth0", 1)
        third = fence_token("seed", "ns/uid/eth0", 2)
        self.assertEqual(first, second)
        self.assertNotEqual(first, third)
        self.assertTrue(first.startswith("fence-"))

    def test_ip_reuse_cannot_cross_namespace_or_pod(self) -> None:
        registry = ResourceRegistry(seed="test")
        owner = ref("ns-a", "pod-a", "uid-a")
        registry.allocate_ip(owner, 1, "fence-a", 0, address="10.0.0.1", netns_id="ns-1")
        intruder = ref("ns-b", "pod-b", "uid-b")
        with self.assertRaises(ResourceConflict):
            registry.allocate_ip(intruder, 1, "fence-b", 1, address="10.0.0.1", netns_id="ns-2")

    def test_netns_path_reuse_cannot_cross_pod(self) -> None:
        registry = ResourceRegistry(seed="test")
        owner = ref("ns-a", "pod-a", "uid-a")
        registry.allocate_netns(owner, 1, "fence-a", 0, path="/var/run/netns/shared")
        other = ref("ns-a", "pod-b", "uid-b")
        with self.assertRaises(ResourceConflict):
            registry.allocate_netns(other, 1, "fence-b", 1, path="/var/run/netns/shared")

    def test_stale_ip_release_guard_preserves_new_lease(self) -> None:
        registry = ResourceRegistry(seed="test")
        owner = ref()
        old = registry.allocate_ip(owner, 1, "fence-g1", 0, address="10.0.0.10", netns_id="ns-old")
        new = registry.allocate_ip(owner, 2, "fence-g2", 100, address="10.0.0.10", reuse_address=True, netns_id="ns-new")
        mutation = registry.release_ip(old.lease_id, owner.key, 1, "fence-g1", 200)
        self.assertEqual(mutation.status, "FENCED_REUSE_GUARD")
        self.assertEqual(registry.ip_address_index["10.0.0.10"], new.lease_id)
        current = registry.ip_leases[new.lease_id]
        self.assertEqual(current.state.value, "ACTIVE")

    def test_stale_route_removal_does_not_unindex_new_route(self) -> None:
        registry = ResourceRegistry(seed="test")
        common = dict(
            table="netns:/tmp/ns",
            destination="0.0.0.0/0",
            gateway="10.0.0.1",
            device="veth0",
            attachment_key="ns-a/uid-a/eth0",
        )
        old_route = RouteEntry(route_id="route-g1", metric=100, generation=1, fence="f1", resource_epoch=1, created_at_ms=0, **common)
        new_route = RouteEntry(route_id="route-g2", metric=120, generation=2, fence="f2", resource_epoch=2, created_at_ms=100, **common)
        registry.install_route(old_route)
        registry.install_route(new_route)
        mutation = registry.remove_route("route-g1", common["attachment_key"], 1, "f1", 200)
        self.assertEqual(mutation.status, "REMOVED")
        self.assertEqual(
            registry.route_identity_index[("netns:/tmp/ns", "0.0.0.0/0", "10.0.0.1", "veth0")],
            "route-g2",
        )
        self.assertEqual(len(registry.active_default_routes("netns:/tmp/ns")), 1)

    def test_wrong_fence_is_rejected(self) -> None:
        registry = ResourceRegistry(seed="test")
        owner = ref()
        lease = registry.allocate_ip(owner, 1, "correct", 0, address="10.0.0.1", netns_id="n")
        with self.assertRaises(FenceViolation):
            registry.release_ip(lease.lease_id, owner.key, 1, "wrong", 1)


if __name__ == "__main__":
    unittest.main()
