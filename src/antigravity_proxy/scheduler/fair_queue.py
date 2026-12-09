"""Per-key FIFOs sharing one round-robin rotation."""

from collections import OrderedDict
from collections.abc import Iterator


class FairQueue[T]:
    def __init__(self) -> None:
        self._keys: OrderedDict[str, dict[T, None]] = OrderedDict()
        self._last: str | None = None
        self._size = 0

    def __len__(self) -> int:
        return self._size

    def __iter__(self) -> Iterator[T]:
        for items in self._keys.values():
            yield from items

    def add(self, key: str, item: T) -> None:
        items = self._keys.setdefault(key, {})
        if item in items:
            raise ValueError("duplicate queue entry")
        items[item] = None
        self._size += 1

    def remove(self, key: str, item: T) -> None:
        items = self._keys[key]
        del items[item]
        self._size -= 1
        if not items:
            del self._keys[key]

    def pop(self) -> T:
        key = next(iter(self._keys))
        if key == self._last:
            self._keys.move_to_end(key)
            key = next(iter(self._keys))
        self._last = key
        item = next(iter(self._keys[key]))
        self._keys.move_to_end(key)
        self.remove(key, item)
        return item
