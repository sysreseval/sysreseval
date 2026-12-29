#!/usr/bin/python3 -I
"""The services of the host performance lab: one program, installed under the name of each service.

It runs alone (standard library only) in the guest of a machine; ``lib/host_perf.py`` installs it, with a link per service in
/usr/local/bin, so that ps, top and pidstat show the name of the service.  What a service does is in the plan of the machine
(/usr/local/lib/services/plan), its settings, when it has some, in /etc/NAME.conf (lines ``name = value``), read when it
starts; those it runs with are in /run/NAME/settings.

A service does almost nothing until the command ``load`` says that it is under load: /run/load holds the names of the services
concerned and the time when it ends, ten minutes later at most.
"""
import base64
import json
import mmap
import os
import random
import signal
import subprocess
import sys
import threading
import time
import zlib

PLAN = '/usr/local/lib/services/plan'
LOAD = '/run/load'
NAME = os.path.basename(sys.argv[0])
MIB = 1 << 20


def plan() -> dict:
    with open(PLAN, 'rb') as file:
        return json.loads(zlib.decompress(base64.b64decode(file.read())))[NAME]


def load_end() -> float:
    """When the load of this service ends (0: it is not under load)."""
    try:
        with open(LOAD, encoding='utf-8') as file:
            until, *names = file.read().split()
        return float(until) if NAME in names and time.time() < float(until) else 0
    except (OSError, ValueError):
        return 0


def settings() -> dict:
    """The lines ``name = value`` of /etc/NAME.conf."""
    found = {}
    try:
        with open(f'/etc/{NAME}.conf', encoding='utf-8') as file:
            for line in file:
                key, equal, value = line.split('#')[0].partition('=')
                if equal:
                    found[key.strip()] = value.strip()
    except OSError:
        pass
    return found


def tell(**facts) -> None:
    """What the service runs with, for who wants to check it."""
    try:
        os.makedirs(f'/run/{NAME}', exist_ok=True)
        with open(f'/run/{NAME}/settings', 'w', encoding='utf-8') as file:
            file.write(''.join(f'{key} = {value}\n' for key, value in facts.items()))
    except OSError as error:
        say(f'cannot write /run/{NAME}/settings: {error}')


def say(text: str) -> None:
    print(text, flush=True)


def number(text, default: float) -> float:
    try:
        return float(text)
    except (TypeError, ValueError):
        say(f'{text!r} is not a number: {default:g} is used')
        return default


def compute(seconds: float) -> None:
    """Use the processor for that time, as seen by this process."""
    end = time.process_time() + seconds
    while time.process_time() < end:
        for _ in range(2000):
            pass


def touch(memory: bytearray) -> None:
    for place in range(0, len(memory), mmap.PAGESIZE):
        memory[place] = (memory[place] + 1) & 255


def in_children(count: int, work) -> None:
    """*work* in that many processes, until they all end."""
    children = []
    for _ in range(count):
        child = os.fork()
        if child == 0:
            work()
            os._exit(0)
        children.append(child)
    for child in children:
        os.waitpid(child, 0)


# ---------------------------------------------------------------------------
# what a service may do
# ---------------------------------------------------------------------------


def quiet(spec: dict) -> None:
    """A service without trouble: a little of everything, every ``every`` seconds (its settings, or *spec*).  With
    ``while_load``, it ends with the load."""
    path = f'/var/lib/{NAME}.state'
    pause = max(0.5, number(settings().get('every', spec.get('every')), 2.0))
    tell(every=f'{pause:g}')
    while load_end() or not spec.get('while_load'):
        compute(spec.get('cpu', 0.01))
        with open(path, 'w', encoding='utf-8') as file:
            file.write('x' * 1024 * spec.get('kb', 4))
        time.sleep(pause * random.uniform(0.8, 1.2))


def spin(spec: dict) -> None:
    """Processes that want the processor all the time."""
    def work():
        while load_end():               # asked again each time: `load stop` ends it before its time
            compute(0.2)
    while True:
        if load_end():
            in_children(spec['processes'], work)
        if spec.get('while_load'):
            return
        time.sleep(1)


def hold(spec: dict) -> None:
    """More memory than there is, used all the time."""
    memory = bytearray(spec['mb'] * MIB)
    while load_end():
        touch(memory)


def read_disk(spec: dict) -> None:
    """Processes that read a device, each request waited for, without the page cache."""
    def work():
        size, room = spec['kb'] * 1024, spec['room_mb'] * MIB
        device = os.open(spec['device'], os.O_RDONLY | os.O_DIRECT)
        page = mmap.mmap(-1, size)
        while load_end():
            os.lseek(device, random.randrange(room // size) * size, os.SEEK_SET)
            os.readv(device, [page])
    in_children(spec['processes'], work)


def keep(spec: dict) -> None:
    """A service that needs its memory, and keeps it."""
    memory = bytearray(spec['mb'] * MIB)
    touch(memory)
    say(f"ready, {spec['mb']} MiB of data in memory")
    while True:
        time.sleep(5)
        memory[random.randrange(len(memory))] = 1


def grow(spec: dict) -> None:
    """A job that takes more and more memory, then ends."""
    say('import started')
    parts = []
    for _ in range(spec['mb'] // 2):
        parts.append(bytearray(b'x') * (2 * MIB))
        time.sleep(0.03)
    time.sleep(1)
    say(f"import finished, {spec['mb']} MiB of data read")


def journal(spec: dict) -> None:
    """A service that writes one record per event in ``directory``, brought to the disk every ``flush`` seconds (0: each
    record by itself)."""
    own = settings()
    directory, flush = own.get('directory', '/var/tmp'), number(own.get('flush'), 0)
    tell(directory=directory, flush=f'{flush:g}')
    os.makedirs(directory, exist_ok=True)
    file = os.open(f'{directory}/{NAME}.log', os.O_WRONLY | os.O_CREAT, 0o644)
    lines, place, flushed = 0, 0, time.time()
    told, before = time.time(), 0
    while True:
        busy = load_end()
        if time.time() - told >= 10:
            if busy and lines - before > 5:
                say(f'{(lines - before) / (time.time() - told):.0f} events recorded per second, 200 arrive')
            told, before = time.time(), lines
        record = f'{time.time():.3f} event {lines:09d}\n'.encode()
        place = os.pwrite(file, record, place) + place if place < MIB else 0
        lines += 1
        if not flush or time.time() - flushed >= flush:
            os.fsync(file)
            flushed = time.time()
        time.sleep(0.004 if busy else 5)


def copy(spec: dict) -> None:
    """A service that writes much, in large blocks, in ``directory`` (its settings, or *spec*; *mb_per_s* under load)."""
    block = b'c' * MIB
    directory = settings().get('directory', spec['directory'])
    tell(directory=directory)
    os.makedirs(directory, exist_ok=True)
    file = os.open(f'{directory}/{NAME}.data', os.O_WRONLY | os.O_CREAT, 0o644)
    turn = 0
    while True:
        if load_end():
            os.pwrite(file, block, (turn % 24) * MIB)
            turn += 1
            time.sleep(1 / spec['mb_per_s'])
        else:
            time.sleep(1)


def scan(spec: dict) -> None:
    """A service that reads a large file again and again: it fills the page cache."""
    path = f'/var/tmp/{NAME}.data'
    with open(path, 'ab') as file:
        file.truncate(spec['mb'] * MIB)             # a hole: nothing on the disk, everything in the page cache
    while True:
        if load_end():
            with open(path, 'rb', buffering=0) as file:
                while file.read(MIB):
                    pass
            time.sleep(0.2)
        else:
            time.sleep(1)


def cache(spec: dict) -> None:
    """A service with a cache of ``cache_mb`` in its own memory."""
    size = int(number(settings().get('cache_mb'), 32))
    tell(cache_mb=size)
    while True:
        if load_end():
            memory = bytearray(size * MIB)
            say(f'cache of {size} MiB filled')
            while load_end():
                touch(memory)
                time.sleep(0.05)
            del memory
        time.sleep(1)


def watch(spec: dict) -> None:
    """A service that starts a check, a process of a few milliseconds, every ``interval`` seconds (0: without a pause)."""
    interval = number(settings().get('interval'), 30)
    tell(interval=f'{interval:g}')
    while True:
        subprocess.run(['/bin/sh', '-c', 'test -d /srv && /bin/true'], check=False)
        if interval > 0:
            time.sleep(interval)
        elif not load_end():
            time.sleep(5)


def pool(spec: dict) -> None:
    """A service with a fixed number of workers (threads)."""
    started = 0
    for index in range(spec['workers']):
        try:
            threading.Thread(target=lambda: threading.Event().wait(), daemon=True).start()
            started += 1
        except RuntimeError as error:
            say(f"worker {index + 1} of {spec['workers']} not started: {error} (Resource temporarily unavailable)")
            break
    say(f"{started} workers out of {spec['workers']} are ready")
    tell(workers=started)
    while True:
        if load_end():
            time.sleep(6)
            say(f"{spec['workers']} customers came, {spec['workers'] - started} were sent away")
        time.sleep(1)


def report(spec: dict) -> None:
    """A service that computes a report, again and again under load."""
    while True:
        if load_end():
            begin = time.time()
            compute(spec['cpu'])
            say(f"report ready in {time.time() - begin:.1f} s ({spec['cpu']:g} s of computing)")
        time.sleep(1)


def store(spec: dict) -> None:
    """A service that saves many small files, without asking that each one be brought to the disk at once."""
    os.makedirs(spec['directory'], exist_ok=True)
    while True:
        if load_end():
            begin = time.time()
            for index in range(spec['files']):
                with open(f"{spec['directory']}/part-{index:03d}", 'w', encoding='utf-8') as file:
                    file.write('x' * 2000)
            say(f"{spec['files']} small files saved in {time.time() - begin:.1f} s")
        time.sleep(2)


WORKS = {work.__name__: work for work in (quiet, spin, hold, read_disk, keep, grow, journal, copy, scan, cache, watch,
                                          pool, report, store)}


def main() -> None:
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    spec = plan()
    WORKS[spec['work']](spec)


if __name__ == '__main__':
    main()
