#!/usr/bin/python3
"""Write the binary records of sysstat (the ``saDD`` files that ``sar -f`` reads) of days that never were.

Used by the host performance lab: the students read the records of a server that was slow some days ago, and nobody can wait
three days for them.  The file runs alone (standard library only): ``lib/host_perf.py`` copies it into the machine with the
description of the days, runs it and removes both.

    sar_record.py SPEC_FILE DIRECTORY

*SPEC_FILE* is a JSON document::

    {"host": "history", "release": "6.12.0", "seed": 42, "interval": 600, "memory_kb": 172536,
     "days": ["2026-12-26", "2026-12-27"], "disks": [[98, 0], [98, 16]],
     "events": [{"day": 1, "start": 870, "minutes": 50, "kind": "disk", "disk": 1, "waiting": 6}]}

An event starts *start* minutes after midnight (a multiple of the interval) and is of one kind:

- ``disk``: the disk of that index is busy all the time and *waiting* processes wait for it;
- ``cpu``: *waiting* processes want the processor;
- ``copy``: the disk of that index works hard and nobody waits (a nightly copy).

The same description gives the same files.  The format is the one of sysstat 12.7.5 for a 64-bit little-endian machine with
one processor (``sa.h`` and ``rd_stats.h`` of its sources); a counter is cumulative, as in ``/proc``.
"""
import calendar
import json
import os
import random
import struct
import sys

SYSSTAT_MAGIC = 0xD596
FORMAT_MAGIC = 0x2175
VERSION = (12, 7, 5, 0)
HZ = 100
R_STATS = 1

# id, magic, number of items, preceded by its number of items, size, (long long, long, int)
A_CPU, A_PCSW, A_SWAP, A_PAGE, A_IO, A_MEMORY, A_QUEUE, A_DISK = 1, 2, 4, 5, 6, 7, 9, 11
_ACTIVITIES = {
    A_CPU: (0x8B, True, 80, (10, 0, 0)),
    A_PCSW: (0x8B, False, 16, (1, 1, 0)),
    A_SWAP: (0x8A, False, 16, (0, 2, 0)),
    A_PAGE: (0x8A, False, 80, (0, 10, 0)),
    A_IO: (0x8B, False, 56, (7, 0, 0)),
    A_MEMORY: (0x8B, False, 136, (17, 0, 0)),
    A_QUEUE: (0x8C, False, 40, (3, 0, 3)),
    A_DISK: (0x8C, True, 80, (3, 3, 8)),
}


def _file_magic() -> bytes:
    return struct.pack('<HH4BII3I48x', SYSSTAT_MAGIC, FORMAT_MAGIC, *VERSION, 336, 0, 1, 1, 12)


def _file_header(spec: dict, day: tuple[int, int, int], start: int) -> bytes:
    year, month, number = day
    text = [name.encode()[:limit - 1] for name, limit in
            (('Linux', 65), (spec['host'], 65), (spec['release'], 65), ('x86_64', 65), ('UTC', 8))]
    head = struct.pack('<QQII i 3I 3I III BBb 65s65s65s65s8s', start, HZ, 2, len(_ACTIVITIES), year - 1900, 0, 0, 9, 2, 0, 1,
                       36, 24, 0, number, month - 1, 8, *text)
    return head.ljust(336, b'\0')


def _activity_list(spec: dict) -> bytes:
    out = b''
    for number, (magic, counted, size, types) in _ACTIVITIES.items():
        items = {A_CPU: 2, A_DISK: len(spec['disks'])}.get(number, 1)
        out += struct.pack('<9I', number, magic, items, 1, int(counted), size, *types)
    return out


class _Disk:
    """The counters of a disk."""

    def __init__(self, major: int, minor: int):
        self.major, self.minor = major, minor
        self.ios = self.read = self.written = self.read_ms = self.write_ms = self.busy_ms = self.queue_ms = 0

    def add(self, reads: int, writes: int, read_kb: int, write_kb: int, wait_ms: float, busy_ms: float) -> None:
        self.ios += reads + writes
        self.read += read_kb * 2
        self.written += write_kb * 2
        self.read_ms += int(reads * wait_ms)
        self.write_ms += int(writes * wait_ms)
        self.busy_ms += int(busy_ms)
        self.queue_ms += int((reads + writes) * wait_ms)

    def pack(self) -> bytes:
        limit = 1 << 32
        return struct.pack('<QQQQQQ8I', self.ios, 0, 0, self.read, self.written, 0, self.read_ms % limit,
                           self.write_ms % limit, self.busy_ms % limit, self.queue_ms % limit, self.major, self.minor, 0, 0)


def _event_at(spec: dict, day: int, minute: int) -> dict | None:
    """The event that fills the interval ending at *minute*."""
    for event in spec['events']:
        if event['day'] == day and event['start'] < minute <= event['start'] + event['minutes']:
            return event
    return None


def _day_shape(minute: int) -> float:
    """How busy a server for people is at that time: 0 at night, 1 in the middle of the day."""
    hour = minute / 60
    if hour < 7 or hour > 21:
        return 0.0
    return max(0.0, 1 - abs(hour - 14) / 7)


def day_record(spec: dict, day: int) -> bytes:
    """The file of the day number *day* of ``spec['days']``."""
    rng = random.Random(f"{spec['seed']}/{day}")
    year, month, number = (int(part) for part in spec['days'][day].split('-'))
    start = calendar.timegm((year, month, number, 0, 0, 0))
    step = spec['interval']
    total = spec['memory_kb']
    out = [_file_magic(), _file_header(spec, (year, month, number), start), _activity_list(spec)]

    # a machine that has been up for some hours: sar takes a processor whose counters are all 0 for one that is off
    cpu = dict.fromkeys(('user', 'nice', 'sys', 'idle', 'wait', 'steal', 'hard', 'soft', 'guest', 'gnice'), 0)
    cpu.update(user=180_000 + day * 700_000, sys=52_000 + day * 160_000, idle=2_750_000 + day * 7_700_000, wait=9_000 + day * 40_000)
    disks = [_Disk(*numbers) for numbers in spec['disks']]
    switches = processes = faults = major_faults = freed = 0
    load = [0.05, 0.05, 0.05]
    cached = 0.42 * total
    uptime = 3_000_000 + day * 8_640_000

    for index in range(86400 // step):
        minute = index * step // 60
        if index:
            event = _event_at(spec, day, minute)
            kind = event['kind'] if event else ''
            waiting = event.get('waiting', 0) if event else 0
            busy = _day_shape(minute)
            user = 1.0 + 14 * busy * rng.uniform(0.7, 1.2)
            system = 0.5 + 3 * busy * rng.uniform(0.7, 1.2)
            wait = rng.uniform(0.0, 0.3)
            running, blocked = rng.choice((0, 0, 0, 1)), 0
            rate = 1.5 + 6 * busy * rng.uniform(0.6, 1.3)
            work = [(0.2 * rate, 0.8 * rate, 6.0)] + [(0.3 * rate * rng.uniform(0.3, 1), 0.7 * rate * rng.uniform(0.3, 1), 7.0)
                                                      for _ in disks[1:]]
            waits = [rng.uniform(0.4, 1.4) for _ in disks]
            used = [n * w / 10 for (r, s, _), w in zip(work, waits) for n in (r + s,)]
            if kind == 'cpu':
                user, system, wait, running = rng.uniform(93, 97), rng.uniform(2, 3), 0.0, waiting + rng.choice((0, 0, 1))
            elif kind == 'disk':
                target = event['disk']
                wait, blocked = rng.uniform(80, 88), waiting
                requests = rng.uniform(150, 185)
                work[target] = (requests * 0.06, requests * 0.94, rng.uniform(20, 28))
                waits[target] = 1000 * waiting / requests
                used[target] = rng.uniform(98.6, 99.9)
            elif kind == 'copy':
                target = event['disk']
                wait, system = rng.uniform(6, 11), rng.uniform(4, 6)
                requests = rng.uniform(180, 240)
                work[target] = (requests, requests * 0.02, rng.uniform(110, 126))
                waits[target] = rng.uniform(1.6, 2.4)
                used[target] = rng.uniform(34, 46)

            ticks = step * HZ
            parts = {'user': int(ticks * user / 100), 'sys': int(ticks * system / 100), 'wait': int(ticks * wait / 100),
                     'soft': int(ticks * 0.0004)}
            parts['idle'] = max(0, ticks - sum(parts.values()))
            for name, value in parts.items():
                cpu[name] += value
            for disk, (reads, writes, size), wait_ms, busy_percent in zip(disks, work, waits, used):
                n_reads, n_writes = int(reads * step), int(writes * step)
                disk.add(n_reads, n_writes, int(n_reads * size), int(n_writes * size), wait_ms, busy_percent * step * 10)
            switches += int(step * (120 + 900 * busy + (1500 if kind == 'disk' else 0)))
            processes += int(step * (0.4 + 2 * busy))
            faults += int(step * (150 + 600 * busy))
            major_faults += int(step * 0.02)
            freed += int(step * (180 + 700 * busy))
            cached = min(0.55 * total, cached + 0.01 * total)
            goal = running + blocked + (user + system) / 100
            load = [value + (goal - value) * share for value, share in zip(load, (1.0, 0.86, 0.49))]
        else:
            running = blocked = 0

        used_kb = (0.36 + 0.05 * _day_shape(minute)) * total * rng.uniform(0.985, 1.0)
        free = max(rng.uniform(0.018, 0.026) * total, total - used_kb - cached)
        ust = start + index * step
        out.append(struct.pack('<QQI4B', uptime + index * step * 100, ust, 0, R_STATS, minute // 60, minute % 60, 0))
        one = struct.pack('<10Q', *cpu.values())
        out.append(struct.pack('<I', 2) + one + one)
        out.append(struct.pack('<QQ', switches, processes))
        out.append(struct.pack('<QQ', 0, 0))                          # nothing swapped, ever
        read = sum(disk.read for disk in disks)
        written = sum(disk.written for disk in disks)
        out.append(struct.pack('<10Q', read // 2, written // 2, faults, major_faults, freed, 0, 0, 0, 0, 0))
        ios = [disk.ios for disk in disks]
        out.append(struct.pack('<7Q', sum(ios), sum(ios) // 3, sum(ios) - sum(ios) // 3, read, written, 0, 0))
        swap_total = 2 * total
        out.append(struct.pack('<17Q', *(int(value) for value in (
            free, 0.05 * total, cached, total, swap_total, swap_total, 0, 0.9 * total, 0.4 * used_kb,
            0.3 * used_kb, 0.002 * total, 0.6 * used_kb, 0.09 * total, 0.01 * total, 0.01 * total, 0.02 * total,
            free + 0.8 * cached))))
        out.append(struct.pack('<QQQ3I4x', running, blocked, 64 + running + blocked, *(int(100 * value) for value in load)))
        out.append(struct.pack('<I', len(disks)) + b''.join(disk.pack() for disk in disks))
    return b''.join(out)


def write_days(spec: dict, directory: str) -> list[str]:
    """One file per day, named as sysstat names them (``sa`` and the number of the day in the month)."""
    names = []
    for index, day in enumerate(spec['days']):
        name = os.path.join(directory, 'sa' + day.split('-')[2])
        with open(name, 'wb') as file:
            file.write(day_record(spec, index))
        year, month, number = (int(part) for part in day.split('-'))
        last = calendar.timegm((year, month, number, 23, 50, 0))
        os.utime(name, (last, last))
        names.append(name)
    return names


if __name__ == '__main__':
    with open(sys.argv[1], encoding='utf-8') as spec_file:
        write_days(json.load(spec_file), sys.argv[2])
