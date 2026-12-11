import unittest

from cni_chain.coordinator import CniChainCoordinator
from cni_chain.errors import ReadyBarrierError
from cni_chain.models import AttachmentRef, PluginName, PodRef, ResourceState
from cni_chain.plugins import PluginFault
from cni_chain.world import CniWorld


KEY = "test-ns/test-pod-uid/eth0"


def make_coordinator(seed: str = "unit") -> tuple[CniWorld, CniChainCoordinator, AttachmentRef]:
    world = CniWorld(seed=seed)
    coordinator = CniChainCoordinator(world)
    ref = AttachmentRef(PodRef("test-ns", "test-pod", "test-pod-uid"), "eth0")
    coordinator.attach(ref)
    return world, coordinator, ref


class CoordinatorTests(unittest.TestCase):
    def test_full_chain_commits_before_ready(self) -> None:
        world, coordinator, ref = make_coordinator()
        generation = coordinator.begin_generation(KEY, preferred_ip="10.0.0.10")
        coordinator.prepare_netns(KEY, path="/var/run/netns/test-pod")
        result = coordinator.run_chain(KEY)

        self.assertTrue(result.success, result.error_message)
        record = coordinator.record(KEY)
        self.assertEqual(record.ready_generation, 1)
        self.assertEqual(generation.status.value, "READY")
        self.assertEqual(generation.switch_latency_ms, 136)
        self.assertTrue(generation.chain.is_complete())
        self.assertEqual(len(world.chain_results), 1)
        self.assertEqual(world.waiters.active(), [])

    def test_ready_before_chain_is_denied(self) -> None:
        _world, coordinator, _ref = make_coordinator()
        coordinator.begin_generation(KEY)
        with self.assertRaises(ReadyBarrierError):
            coordinator.attempt_kubelet_ready(KEY, 1)
        generation = coordinator.record(KEY).generations[1]
        self.assertTrue(any(not attempt["allowed"] for attempt in generation.ready_attempts))
        self.assertIsNone(generation.ready_at_ms)

    def test_stale_generation_cleanup_preserves_new_chain(self) -> None:
        world, coordinator, _ref = make_coordinator()
        coordinator.begin_generation(KEY, preferred_ip="10.0.0.10")
        coordinator.prepare_netns(KEY, path="/var/run/netns/test-pod")
        first = coordinator.run_chain(KEY)
        self.assertTrue(first.success)

        world.set_time(1000)
        coordinator.begin_generation(KEY, reason="rebuild", reuse_netns_path=True, preferred_ip="10.0.0.10")
        coordinator.prepare_netns(KEY, path="/var/run/netns/test-pod", reuse_path=True)
        second = coordinator.run_chain(KEY)
        self.assertTrue(second.success)

        old_job = coordinator.schedule_cleanup(KEY, generation=1, delay_ms=0)
        processed = coordinator.process_due_cleanups()[0]
        self.assertIs(processed, old_job)
        self.assertEqual(processed.status.value, "FENCED")

        record = coordinator.record(KEY)
        current_routes = world.registry.active_default_routes("netns:/var/run/netns/test-pod")
        self.assertEqual(len(current_routes), 1)
        self.assertEqual(current_routes[0].generation, 2)
        current_leases = world.registry.ip_leases_for_owner(KEY, 2)
        self.assertEqual(len(current_leases), 1)
        self.assertEqual(current_leases[0].state, ResourceState.ACTIVE)
        self.assertEqual(world.registry.ip_address_index["10.0.0.10"], current_leases[0].lease_id)

    def test_policy_failure_rolls_back_and_cancels_downstream_waiters(self) -> None:
        world, coordinator, _ref = make_coordinator("rollback")
        coordinator.begin_generation(KEY, preferred_ip="10.0.0.20")
        coordinator.prepare_netns(KEY, path="/var/run/netns/rollback")
        self.assertTrue(coordinator.run_chain(KEY).success)

        world.set_time(2000)
        coordinator.begin_generation(KEY, reason="failed-rebuild", reuse_netns_path=True, preferred_ip="10.0.0.20")
        coordinator.prepare_netns(KEY, path="/var/run/netns/rollback", reuse_path=True)
        fault = PluginFault(plugin=PluginName.POLICY, generation=2, code="POLICY_TIMEOUT")
        result = coordinator.run_chain(
            KEY,
            fault_selector=lambda plugin, generation, attempt: fault
            if fault.matches(plugin, generation, attempt)
            else None,
        )

        self.assertFalse(result.success)
        self.assertEqual(result.error_code, "POLICY_TIMEOUT")
        generation = coordinator.record(KEY).generations[2]
        self.assertEqual(generation.status.value, "ROLLED_BACK")
        self.assertEqual(coordinator.record(KEY).ready_generation, 1)
        self.assertEqual(world.waiters.active(), [])
        rolled_back_routes = world.registry.routes_for_owner(KEY, 2)
        rolled_back_policies = world.registry.policy_rules_for_owner(KEY, 2)
        self.assertTrue(rolled_back_routes)
        self.assertTrue(rolled_back_policies)
        self.assertTrue(all(route.state == ResourceState.REMOVED for route in rolled_back_routes))
        self.assertTrue(all(rule.state == ResourceState.REMOVED for rule in rolled_back_policies))
        self.assertEqual(
            [lease for lease in world.registry.ip_leases_for_owner(KEY, 2) if lease.state == ResourceState.ACTIVE],
            [],
        )
        self.assertTrue(generation.rollback_actions)


if __name__ == "__main__":
    unittest.main()
