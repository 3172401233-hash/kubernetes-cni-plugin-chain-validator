import unittest

from cni_chain.bounded import BoundedDict, BoundedQueue, RingLog
from cni_chain.errors import CapacityExceeded


class BoundedContainerTests(unittest.TestCase):
    def test_bounded_dict_enforces_item_limit(self) -> None:
        table = BoundedDict("test", max_items=1, max_bytes=10_000)
        table["a"] = 1
        with self.assertRaises(CapacityExceeded) as ctx:
            table["b"] = 2
        self.assertEqual(ctx.exception.family, "test")
        self.assertEqual(table.snapshot().rejections, 1)
        self.assertEqual(len(table), 1)

    def test_bounded_dict_enforces_byte_limit(self) -> None:
        table = BoundedDict("bytes", max_items=10, max_bytes=4)
        with self.assertRaises(CapacityExceeded) as ctx:
            table["key"] = "a-very-long-value"
        self.assertEqual(ctx.exception.metric, "bytes")
        self.assertEqual(len(table), 0)

    def test_bounded_queue_fifo_and_accounting(self) -> None:
        queue = BoundedQueue[str]("q", max_items=3, max_bytes=10_000)
        queue.enqueue("first")
        queue.enqueue("second")
        self.assertEqual(queue.dequeue(), "first")
        self.assertEqual(len(queue), 1)
        self.assertEqual(queue.snapshot().items, 1)

    def test_bounded_queue_rejects_overflow(self) -> None:
        queue = BoundedQueue[int]("q", max_items=1, max_bytes=10_000)
        queue.enqueue(1)
        with self.assertRaises(CapacityExceeded):
            queue.enqueue(2)

    def test_ring_log_drops_oldest(self) -> None:
        log = RingLog("events", max_entries=2, max_bytes=10_000)
        for index in range(4):
            log.append({"sequence": index, "value": index})
        events = log.to_list()
        self.assertEqual([event["sequence"] for event in events], [2, 3])
        self.assertEqual(log.dropped, 2)


if __name__ == "__main__":
    unittest.main()
