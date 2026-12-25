"""Simple in-memory rate limits of the portal: at most one action per interval for a key (the
login or the client address).  An entry that can no longer refuse anything is forgotten, so the
tables hold the keys seen within one interval, not every key ever seen."""
import time

#: Seconds between two sweeps of the entries that can no longer refuse.
SWEEP_EVERY = 60.0
#: The window of ``allow_per_minute()``, in seconds.
MINUTE = 60.0


class RateLimiter:
    def __init__(self):
        self._last: dict[tuple, float] = {}
        self._counts: dict[tuple, list] = {}
        self._intervals: dict[str, float] = {}      # kind -> the longest interval it was asked with
        self._swept: float | None = None            # when the tables were last swept

    def _sweep(self, now: float) -> None:
        """At most every ``SWEEP_EVERY`` seconds, forget the slots as old as the interval of
        their kind and the counters without a stamp of the last minute: each allows the next
        action of its key as no entry does.  The interval of a kind is a setting of the portal:
        the longest one asked so far is the one every later call asks with."""
        if self._swept is not None and now - self._swept < SWEEP_EVERY:
            return
        self._swept = now
        for entry, last in list(self._last.items()):
            if now - last >= self._intervals.get(entry[0], 0.0):
                del self._last[entry]
        for entry, stamps in list(self._counts.items()):
            if not any(now - t < MINUTE for t in stamps):
                del self._counts[entry]

    def take_every(self, kind: str, key: str, interval: float, now: float | None = None) -> tuple[float, float | None]:
        """Take the slot of *key*: ``(0, previous)`` when the action is allowed now and recorded
        (*previous* is the timestamp replaced, None when the key had none: what ``give_back()``
        takes), else ``(seconds to wait, None)``."""
        now = time.monotonic() if now is None else now
        if interval > self._intervals.get(kind, 0.0):
            self._intervals[kind] = interval
        self._sweep(now)
        last = self._last.get((kind, key))
        if last is not None and now - last < interval:
            return interval - (now - last), None
        self._last[(kind, key)] = now
        return 0.0, last

    def allow_every(self, kind: str, key: str, interval: float, now: float | None = None) -> float:
        """0 when the action is allowed now (and recorded), else the seconds to wait."""
        return self.take_every(kind, key, interval, now)[0]

    def give_back(self, kind: str, key: str, previous: float | None) -> None:
        """Undo a ``take_every()`` that allowed the action: the slot was taken for nothing (a
        start that created no project).  Valid right after the take, by the same request: the
        requests of the same key made meanwhile were refused, so the entry is still the one taken."""
        if previous is None:
            self._last.pop((kind, key), None)
        else:
            self._last[(kind, key)] = previous

    def allow_per_minute(self, kind: str, key: str, limit: int, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        self._sweep(now)
        stamps = [t for t in self._counts.get((kind, key), []) if now - t < MINUTE]
        if len(stamps) >= limit:
            self._counts[(kind, key)] = stamps
            return False
        stamps.append(now)
        self._counts[(kind, key)] = stamps
        return True
