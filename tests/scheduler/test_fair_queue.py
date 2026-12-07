def test_round_robin_gives_next_key_a_turn_and_keeps_fifo():
    from antigravity_proxy.scheduler.fair_queue import FairQueue

    queue = FairQueue()
    queue.add("a", "a1")
    assert queue.pop() == "a1"
    for key, item in [("a", "a2"), ("a", "a3"), ("b", "b1"), ("c", "c1"), ("b", "b2")]:
        queue.add(key, item)
    assert [queue.pop() for _ in range(5)] == ["b1", "c1", "a2", "b2", "a3"]


def test_removing_last_item_drops_its_key_from_rotation():
    from antigravity_proxy.scheduler.fair_queue import FairQueue

    queue = FairQueue()
    queue.add("a", "discard")
    queue.add("b", "first")
    queue.remove("a", "discard")
    queue.add("a", "second")
    assert len(queue) == 2
    assert [queue.pop(), queue.pop()] == ["first", "second"]
