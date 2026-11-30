"""Whether the virtual machine of the kathara-kvm engine has room for one more project.

Run by the engine in its helper container, a container of the virtual machine itself (python3
-I -c <this file> reserve NEED KEEP HEADROOM HOLD), not on the host: what is read here is the
memory of the guest, and what is kept here is seen by every command that starts a project,
whoever runs it.  The standard library alone.

One run decides for one project and prints one line of JSON, ``{"ok": ..., "room": ...,
"available": ..., "headroom": ..., "pending": ...}`` (MiB):

* the room is the memory the guest has available (``MemAvailable`` of its /proc/meminfo: the
  figure is not per container), less KEEP that its own system keeps (``params.kvm_spare_mb``:
  the limit the guest gives the machines of the labs is that same figure, so this is what they
  may still take), less what the projects that run may still take, less what the projects being
  started will take;
* the projects that run hold less when nobody works in them than when they are evaluated or
  used: HEADROOM, a part of the memory in use in the guest, is left to them (a fifth: thirteen
  idle projects of an eight-machine lab held in a guest where their evaluations, run together,
  then had the kernel kill processes; nine hold with them);
* a project that is given room is noted with NEED, and counts from then on for what it has
  not taken yet: all of NEED at first, nothing after HOLD seconds, in a straight line between
  the two (its machines boot, then their services: the memory comes over half a minute,
  during which ``MemAvailable`` falls by as much);
* the decision and the note are made under a lock: two projects started at the same moment
  cannot both take the last room.

The notes are a file of the helper container: they go with it (the guest removes it at its
boot), and none lasts more than HOLD seconds.
"""
import fcntl
import json
import os
import sys
import time

LEDGER = '/tmp/sre-kvm-room.json'
MEMINFO = '/proc/meminfo'


def pending(entries, now: float, hold: float) -> float:
    """What the projects of *entries* (``[noted at, MiB]``) have not taken yet at *now*."""
    return sum(need * (1.0 - (now - at) / hold) for at, need in entries if 0 <= now - at < hold)


def decide(entries, now: float, total: float, available: float, need: float, keep: float, headroom: float,
           hold: float) -> tuple:
    """``(ok, room, entries)``: whether a project of *need* MiB holds in the *available* memory
    of a guest of *total* MiB, less *keep*, less the part *headroom* of what is in use, less
    what the projects of *entries* have not taken yet; the room in MiB; the entries still
    counted, the new project among them when it holds."""
    live = [[at, mb] for at, mb in entries if 0 <= now - at < hold]
    room = available - keep - headroom * max(0.0, total - available) - pending(live, now, hold)
    ok = need <= room
    if ok:
        live.append([now, need])
    return ok, room, live


def memory_mb(path: str = MEMINFO) -> tuple:
    """``(total, available)`` of a meminfo file, in MiB."""
    figures = {}
    with open(path, encoding='ascii', errors='replace') as f:
        for line in f:
            name, _, rest = line.partition(':')
            if name in ('MemTotal', 'MemAvailable'):
                figures[name] = int(rest.split()[0]) / 1024
    if len(figures) != 2:
        raise ValueError(f"no MemTotal and MemAvailable in {path}")
    return figures['MemTotal'], figures['MemAvailable']


def checked(entries) -> list:
    """What a ledger holds, when it holds notes: ``[number, number]`` pairs, else nothing."""
    if not isinstance(entries, list):
        return []
    return [[float(e[0]), float(e[1])] for e in entries
            if isinstance(e, list) and len(e) == 2
            and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in e)]


def reserve(need: float, keep: float, headroom: float, hold: float, *, ledger: str = LEDGER,
            meminfo: str = MEMINFO, clock=time.time) -> dict:
    """Decide for one project, under the lock of the ledger, and note it when it holds."""
    descriptor = os.open(ledger, os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(descriptor, 'r+', encoding='utf-8') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            entries = checked(json.loads(f.read() or '[]'))
        except ValueError:
            entries = []        # a ledger that cannot be read notes nothing
        now = clock()
        total, available = memory_mb(meminfo)
        before = pending(entries, now, hold)
        ok, room, live = decide(entries, now, total, available, need, keep, headroom, hold)
        f.seek(0)
        f.truncate()
        json.dump(live, f)
    return {'ok': ok, 'room': round(room), 'available': round(available),
            'headroom': round(headroom * max(0.0, total - available)), 'pending': round(before)}


def main(argv) -> int:
    if len(argv) != 5 or argv[0] != 'reserve':
        print("usage: kvm_room.py reserve NEED_MIB KEEP_MIB HEADROOM HOLD_SECONDS", file=sys.stderr)
        return 2
    try:
        need, keep, headroom, hold = (float(word) for word in argv[1:])
        if need < 0 or keep < 0 or not 0 <= headroom < 1 or hold <= 0:
            raise ValueError("a figure is out of its range")
        print(json.dumps(reserve(need, keep, headroom, hold)))
    except (OSError, ValueError) as e:
        print(f"{type(e).__name__}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
