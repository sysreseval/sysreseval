"""What the running projects use: the containers of each project, their memory and their
processor time, with the processors the whole host uses.  Every ``[usage] interval`` seconds the
sampler finds the containers of the projects and reads what each uses in its cgroup (version 2:
``memory.current``, ``memory.stat``, ``cpu.stat``).  The status of the agent carries the figures
to the portal, which learns from them what a project of each lab costs (``portal/costs.py``).

Where the containers are found depends on the container engine of the host:

* Kathara: the Docker daemon is asked which containers Kathara runs (one request on its socket:
  the ``lab_hash`` label of a container names its project);
* Podman: nothing is asked.  The engine gives the machines of a project a slice of their own of
  the user manager of its account, ``<podman_slices>/srelab-<lab_hash>.slice``, where each
  machine is a ``libpod-<container id>.scope``: the directory is listed;
* kathara-kvm: the containers are in a virtual machine of the host, and so are their cgroups.
  The Docker daemon of that machine is asked which containers Kathara runs, then each one's
  figures (``GET /containers/<id>/stats``, one reading: the same two files, read by the daemon).
  It is asked on ``kvm_socket``, a socket the relay of the machine opens for this while it
  runs: a question there neither starts the machine nor keeps it running, and only the
  projects the engine runs are looked for there, when there is one.

The figures mean the same with the three (the machines of the project, nothing of what links
them, nor the virtual machine itself), but for one addition in the virtual machine: what each
container costs its guest outside its own cgroup (``VM_CONTAINER_OVERHEAD_MB``), which decides
how many projects the machine holds.  The portal learns one cost per lab and engine from all
its hosts.  What the virtual machine as a whole holds of the memory of its host is another
figure (``vm_used_mb()``), which the portal counts in the load of the host.

A project is **settled** once the set of its containers has stayed the same for
``SETTLE_AFTER`` seconds: the boot of the containers is left out of its figures, and a container
created again starts the count again.  Its processor figure is the mean number of cores it used
since then (not what it burns this second: an evaluation or a compilation is a burst).

Nothing here is a limit: a host without Docker socket, without the user manager of the Podman
account, without cgroup v2 or whose virtual machine does not answer gives no figure, and the
portal goes on with what the labs declare.

No ``SRE`` import: the portal reads the wire constants of this module."""
import asyncio
import contextlib
import json
import logging
import math
import os
import re
import time
from dataclasses import dataclass

import aiohttp

from ..config import UsageConfig
from ..identity import ENGINE_KATHARA_KVM

log = logging.getLogger('sreweb.agent')

#: The keys of ``GET /v1/status`` this module fills.
STATUS_CPUS = 'cpus'                # the processors of the host
STATUS_MEM_TOTAL = 'mem_total_mb'   # its memory (MemTotal), in MiB
STATUS_CPU_BUSY = 'cpu_busy'        # the cores the whole host uses, smoothed (None: not measured)
STATUS_USAGE = 'usage'              # one entry per project of the host, the keys below
USAGE_NAME = 'name'                 # its running lab name
USAGE_LAB = 'lab'                   # its lab, as the project names it (the `@` form of info.json)
USAGE_CONTAINERS = 'containers'     # its running containers (None: not measured)
USAGE_MEM = 'mem_mb'                # the memory they use, in MiB (None: not measured)
USAGE_CPU = 'cpu'                   # the cores they used on average since the project settled (None: not yet)
USAGE_SETTLED = 'settled'           # the set of its containers has been the same for SETTLE_AFTER seconds
USAGE_ENGINE = 'engine'             # the container engine that runs it (no key when the agent cannot tell)

SETTLE_AFTER = 120.0        # seconds without a change of the containers of a project before it is settled
MEAN_AFTER = 60.0           # seconds measured after that before a mean is told (a shorter one says little)
BUSY_TAU = 60.0             # time constant, in seconds, of the smoothed processor use of the host
DOCKER_TIMEOUT = 5.0        # the request to the Docker daemon
#: Where the cgroup of a container is, under the cgroup root: with the systemd driver of Docker
#: (the default on a cgroup v2 host), then with its cgroupfs driver.
CGROUP_DIRS = ('system.slice/docker-{id}.scope', 'docker/{id}')
KATHARA_FILTER = json.dumps({'label': ['app=kathara']}, separators=(',', ':'))
LAB_HASH_LABEL = 'lab_hash'
LAB_HASH_KEY = 'lab_hash'   # of info.json
CONTAINER_ID_RE = re.compile(r'[0-9a-f]{64}')
#: Podman: the cgroup of a container in the slice of its project (the scope of its monitor
#: process, ``libpod-conmon-<id>.scope``, is beside it and is not the container), and what a lab
#: hash is made of (never a path built from anything else).
PODMAN_SCOPE_RE = re.compile(r'libpod-([0-9a-f]{64})\.scope')
PODMAN_LAB_HASH_RE = re.compile(r'[A-Za-z0-9]+')
SLICE_SUFFIX = '.slice'
MIB = 1024 * 1024
#: The virtual machine of the kathara-kvm engine: one reading of the figures of a container
#: (without ``one-shot`` the daemon waits for a second reading, a second later), and how many
#: containers are asked at the same time.
STATS_QUERY = {'stream': 'false', 'one-shot': 'true'}
VM_STATS_AT_ONCE = 8
#: The measures in a row a virtual machine that has its socket may leave without answer before
#: that is said in the log: its relay opens the socket when the machine starts, its daemon
#: answers some seconds later (9 on a workstation, 45 in a nested machine).
VM_SILENT_MEASURES = 3
#: What a container of that virtual machine costs outside its own cgroup, in MiB, added to the
#: memory of its project: Docker keeps one helper process per container (``containerd-shim``)
#: in the group of its own service, and the kernel some memory per container.  On a host the
#: free memory shows it; in the machine nothing does, while the room of the machine is counted
#: from the costs of its projects — and a lab of six small containers costs three times what
#: its containers hold.  Measured on a workstation (Docker 29, 8 to 64 containers of one lab
#: started one project after the other, what the guest holds outside the group of its
#: containers): 9.0 MiB per container, 8.6 of them in the group of containerd.
VM_CONTAINER_OVERHEAD_MB = 9.0


def _why(error: Exception) -> str:
    """What an exception says, or its class when it says nothing (a timeout has no text)."""
    return str(error) or type(error).__name__


def parse_stat(text: str) -> dict:
    """The ``name value`` lines of a cgroup file (``cpu.stat``, ``memory.stat``) as
    ``{name: int}``; a line that is not one is left out."""
    values = {}
    for line in text.splitlines():
        name, _, value = line.partition(' ')
        try:
            values[name] = int(value)
        except ValueError:
            continue
    return values


def _read(path: str) -> str | None:
    try:
        with open(path, encoding='ascii', errors='replace') as f:
            return f.read()
    except OSError:
        return None


def cpu_usec(directory: str) -> int | None:
    """The processor time a cgroup has used so far, in microseconds (``usage_usec`` of its
    ``cpu.stat``); ``None`` when it cannot be read."""
    text = _read(os.path.join(directory, 'cpu.stat'))
    return parse_stat(text).get('usage_usec') if text is not None else None


def read_cgroup(directory: str) -> tuple:
    """``(memory in bytes, processor time in microseconds)`` of the cgroup *directory*: its
    working set (``memory.current`` less the ``inactive_file`` of ``memory.stat``: the pages of
    files the kernel gives back at once, what ``docker stats`` leaves out too) and the
    ``usage_usec`` of its ``cpu.stat``, each ``None`` when it cannot be read."""
    memory = None
    current = _read(os.path.join(directory, 'memory.current'))
    if current is not None:
        with contextlib.suppress(ValueError):
            stat = _read(os.path.join(directory, 'memory.stat'))
            inactive = parse_stat(stat).get('inactive_file', 0) if stat is not None else 0
            memory = max(0, int(current.strip()) - inactive)
    return memory, cpu_usec(directory)


def read_container(root: str, cid: str) -> tuple:
    """``read_cgroup()`` of the Docker container *cid* from its cgroup under *root*;
    ``(None, None)`` for a container without cgroup directory in either layout of
    ``CGROUP_DIRS`` (cgroup v1, another cgroup parent, a container that just ended) and for an
    id that is not one (never a path built from anything else)."""
    if not isinstance(cid, str) or not CONTAINER_ID_RE.fullmatch(cid):
        return None, None
    for layout in CGROUP_DIRS:
        directory = os.path.join(root, layout.format(id=cid))
        if os.path.isdir(directory):
            return read_cgroup(directory)
    return None, None


def podman_containers(slices: str, lab_hashes) -> tuple:
    """The containers of the projects *lab_hashes* on a host whose engine is Podman:
    ``({lab_hash: [container id]}, {container id: its cgroup directory})``, from the slices of
    the projects in the directory *slices* (the cgroup of a slice ``srelab.slice``: a project is
    the slice ``srelab-<lab_hash>.slice`` inside it, as systemd names the slices of a slice).
    A project without slice has no container.  Raises ``OSError`` when the directory above
    *slices* is not there: the user manager of the account of the engine does not run, nothing
    can be measured.  Run in a thread."""
    slices = slices.rstrip('/')
    os.stat(os.path.dirname(slices))
    name = os.path.basename(slices)
    prefix = name[:-len(SLICE_SUFFIX)] if name.endswith(SLICE_SUFFIX) else name
    by_lab: dict = {}
    where: dict = {}
    for lab_hash in lab_hashes:
        if not isinstance(lab_hash, str) or not PODMAN_LAB_HASH_RE.fullmatch(lab_hash):
            continue
        directory = os.path.join(slices, f'{prefix}-{lab_hash}{SLICE_SUFFIX}')
        try:
            entries = os.listdir(directory)
        except OSError:
            continue
        for entry in entries:
            match = PODMAN_SCOPE_RE.fullmatch(entry)
            if match:
                by_lab.setdefault(lab_hash, []).append(match.group(1))
                where[match.group(1)] = os.path.join(directory, entry)
    return by_lab, where


def containers_by_lab(body) -> dict:
    """``{lab_hash: [container id]}`` of the answer of ``GET /containers/json`` (the running
    containers Kathara labelled): the entries with an id and a ``lab_hash`` label that are
    strings, anything else left out."""
    found: dict = {}
    if not isinstance(body, list):
        return found
    for entry in body:
        if not isinstance(entry, dict):
            continue
        cid, labels = entry.get('Id'), entry.get('Labels')
        lab_hash = labels.get(LAB_HASH_LABEL) if isinstance(labels, dict) else None
        if isinstance(cid, str) and CONTAINER_ID_RE.fullmatch(cid) and isinstance(lab_hash, str) and lab_hash:
            found.setdefault(lab_hash, []).append(cid)
    return found


def _count(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def stats_figures(body) -> tuple:
    """``(memory in bytes, processor time in microseconds)`` of one reading of the statistics
    of a container by its Docker daemon (``GET /containers/<id>/stats``): what
    ``read_cgroup()`` gives for a container of the host, the daemon having read the same files
    (``memory_stats.usage`` is ``memory.current``, ``memory_stats.stats`` the lines of
    ``memory.stat``, ``cpu_stats.cpu_usage.total_usage`` the ``usage_usec`` in nanoseconds).
    ``(None, None)`` for a container that does not run (the daemon answers without memory
    figure) and for anything that is not such an answer."""
    if not isinstance(body, dict):
        return None, None
    memory_stats, cpu_stats = body.get('memory_stats'), body.get('cpu_stats')
    usage = _count(memory_stats.get('usage')) if isinstance(memory_stats, dict) else None
    if usage is None:
        return None, None
    stats = memory_stats.get('stats')
    inactive = _count(stats.get('inactive_file')) if isinstance(stats, dict) else None
    cpu_usage = cpu_stats.get('cpu_usage') if isinstance(cpu_stats, dict) else None
    total = _count(cpu_usage.get('total_usage')) if isinstance(cpu_usage, dict) else None
    return max(0, usage - (inactive or 0)), total // 1000 if total is not None else None


def vm_used_mb(directory: str) -> float | None:
    """What the virtual machine of the kathara-kvm engine holds of the memory of the host, in
    MiB, from the cgroup *directory* of the unit that runs it: the memory of the guest (shared
    memory of QEMU: ``shmem``) and QEMU's own (``anon``).  The pages of its disk files are left
    out: the host gives them back at once, and counts them as available.  ``None`` when the
    machine does not run (no cgroup) or without *directory*."""
    text = _read(os.path.join(directory, 'memory.stat')) if directory else None
    if text is None:
        return None
    stat = parse_stat(text)
    if 'anon' not in stat and 'shmem' not in stat:
        return None
    return (stat.get('anon', 0) + stat.get('shmem', 0)) / MIB


def _read_all(root: str, ids, where: dict | None = None) -> dict:
    """``{id: its figures}`` of every container of *ids* (``read_cgroup()`` of its directory in
    *where* when it is there, else ``read_container()``), and the processor time of the whole
    host under the key ``None`` (the root cgroup); run in a thread."""
    where = where or {}
    figures = {cid: read_cgroup(where[cid]) if cid in where else read_container(root, cid) for cid in ids}
    figures[None] = cpu_usec(root)
    return figures


@dataclass
class _Track:
    """What the sampler remembers of one project between two measures."""
    ids: frozenset                      # its containers at the last measure
    since: float                        # when that set was first seen
    base_at: float | None = None        # the measure its mean starts from (the first one once settled)
    base_usec: int | None = None        # the processor time its containers had used then
    containers: int | None = None       # the figures of the last measure (None: not measured)
    mem_mb: float | None = None
    cpu: float | None = None
    settled: bool = False


class UsageSampler:
    """The periodic measure of the projects of *registry* (``sample()``, run every
    ``cfg.interval`` seconds by its own task: never from the status handler, which a slow Docker
    daemon would hold longer than the portal waits for it) and what the status tells of it
    (``rows()``, ``cpu_busy``).  *docker_socket*: the socket of the daemon; *podman_slices*: the
    directory of the slices of the projects of the Podman engine; one of them, or both on a
    host that runs projects with both engines (a project is found in one of them: its hash is
    the same with either engine); *kvm_socket*: where the Docker daemon of the virtual machine
    of the kathara-kvm engine is asked (the projects that engine runs are looked for there and
    nowhere else, the others never there); all ``''`` for an agent that measures nothing (its
    status still lists its projects, without figures); *clock*: injectable for the tests."""

    def __init__(self, registry, cfg: UsageConfig, *, docker_socket: str, podman_slices: str = '',
                 kvm_socket: str = '', default_engine: str = '', clock=time.monotonic):
        self.registry = registry
        self.cfg = cfg
        self.docker_socket = docker_socket
        self.podman_slices = podman_slices
        self.kvm_socket = kvm_socket
        # the engine of a project that records none (older than the record): the default one of the host
        self.default_engine = default_engine
        self.clock = clock
        self.cpu_busy: float | None = None      # the cores the host uses, smoothed over BUSY_TAU
        self._tracks: dict[str, _Track] = {}
        self._host: tuple | None = None         # (clock, usage_usec) of the root cgroup at the last measure
        self._warned = ''                       # the last reason no measure could be made, logged once
        self._silent_measures = 0               # the measures in a row the virtual machine did not answer
        self._task: asyncio.Task | None = None

    @property
    def enabled(self) -> bool:
        return self.cfg.interval > 0 and bool(self.docker_socket or self.podman_slices or self.kvm_socket)

    # -- the measure ----------------------------------------------------------------------------

    async def _list_containers(self) -> dict:
        """``containers_by_lab()`` of the running Kathara containers; raises on any failure of
        the daemon."""
        timeout = aiohttp.ClientTimeout(total=DOCKER_TIMEOUT)
        # a session per measure: a connection kept would be dead after a restart of the daemon
        async with aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=self.docker_socket),
                                         timeout=timeout) as session:
            async with session.get('http://docker/containers/json', params={'filters': KATHARA_FILTER}) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"the Docker daemon answered {resp.status}")
                return containers_by_lab(await resp.json(content_type=None))

    def _in_the_machine(self, project) -> bool:
        """Whether *project* runs in the virtual machine of the kathara-kvm engine: the engine
        its origin file records, else the default one of the host."""
        return bool(self.kvm_socket) and (getattr(project, 'engine', '') or self.default_engine) == ENGINE_KATHARA_KVM

    async def _measure_the_machine(self, lab_hashes) -> tuple:
        """``({lab_hash: [container id]}, {container id: its figures})`` of the projects
        *lab_hashes* in the virtual machine: its daemon lists the containers Kathara runs, then
        reads those of these projects (``stats_figures()``; ``(None, None)`` for a container it
        does not answer for: it just ended).  Raises when the daemon does not list them."""
        timeout = aiohttp.ClientTimeout(total=DOCKER_TIMEOUT)
        connector = aiohttp.UnixConnector(path=self.kvm_socket, limit=VM_STATS_AT_ONCE)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            async with session.get('http://docker/containers/json', params={'filters': KATHARA_FILTER}) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"the Docker daemon of the virtual machine answered {resp.status}")
                by_lab = containers_by_lab(await resp.json(content_type=None))

            async def figures_of(cid: str) -> tuple:
                try:
                    async with session.get(f'http://docker/containers/{cid}/stats', params=STATS_QUERY) as resp:
                        if resp.status != 200:
                            return None, None
                        return stats_figures(await resp.json(content_type=None))
                except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError):
                    return None, None

            ids = [cid for lab_hash in lab_hashes for cid in by_lab.get(lab_hash, ())]
            return by_lab, dict(zip(ids, await asyncio.gather(*(figures_of(cid) for cid in ids))))

    def _warn(self, reason: str):
        """*reason* logged the first time it is met (and when it changes); ``''``: all is well."""
        if reason and reason != self._warned:
            log.warning("usage of the projects not measured: %s", reason)
        self._warned = reason

    async def sample(self):
        """One measure: the containers of every project of the registry, their figures, and the
        processors of the host.  Without project the Docker daemon is not asked, and the one
        of the virtual machine only for a project that runs there."""
        now = self.clock()
        projects = {p.rln: p for p in self.registry.projects.values()}
        hash_of = {rln: project.info.get(LAB_HASH_KEY) if isinstance(project.info, dict) else None
                   for rln, project in projects.items()}
        inside = {rln for rln, project in projects.items() if self._in_the_machine(project)}
        outside = [rln for rln in projects if rln not in inside]
        failures = (aiohttp.ClientError, asyncio.TimeoutError, OSError, RuntimeError, ValueError)
        by_lab: dict = {}
        where: dict = {}
        failed: list[str] = []      # the sources of the host that could not be asked, with the reason
        asked = 0
        if outside:
            if self.podman_slices:
                asked += 1
                try:
                    found, where = await asyncio.to_thread(podman_containers, self.podman_slices,
                                                           [hash_of[rln] for rln in outside])
                    by_lab.update(found)
                except failures as e:
                    failed.append(f"{self.podman_slices}: {_why(e)}")
            if self.docker_socket:
                asked += 1
                try:
                    for lab_hash, ids in (await self._list_containers()).items():
                        by_lab.setdefault(lab_hash, []).extend(ids)
                except failures as e:
                    failed.append(f"{self.docker_socket}: {_why(e)}")
        known = asked > len(failed)     # a source of the host answered: else nothing is known there
        # the virtual machine: asked for its own projects only, and only while its relay has
        # the socket (no socket: the machine does not run, which is not a failure)
        in_the_machine: dict | None = None      # None: it did not say what it runs
        figures_there: dict = {}
        silent = ''                             # why the machine, asked, did not say it
        if inside and os.path.exists(self.kvm_socket):
            try:
                in_the_machine, figures_there = await self._measure_the_machine(
                    {hash_of[rln] for rln in inside if isinstance(hash_of[rln], str)})
            except failures as e:
                silent = f"{self.kvm_socket}: {_why(e)}"
        self._silent_measures = self._silent_measures + 1 if silent else 0
        # a machine that is starting has its socket some seconds before its daemon answers:
        # its silence is only said once it lasts
        said = failed + [silent] if self._silent_measures >= VM_SILENT_MEASURES else failed
        if said:
            self._warn('; '.join(said))
        # a project whose containers are found nowhere while a source did not answer may have
        # them there: nothing is told of it (None), the others are measured
        ids_of = {}
        for rln, lab_hash in hash_of.items():
            if rln in inside:
                found = in_the_machine.get(lab_hash) if in_the_machine is not None and isinstance(lab_hash, str) else None
                ids_of[rln] = None if in_the_machine is None else frozenset(found or ())
            elif not known:
                ids_of[rln] = None
            else:
                found = by_lab.get(lab_hash) if isinstance(lab_hash, str) else None
                ids_of[rln] = None if found is None and failed else frozenset(found or ())
        wanted = set().union(*(ids_of[rln] for rln in outside if ids_of[rln] is not None)) if outside else set()
        figures = await asyncio.to_thread(_read_all, self.cfg.cgroup_root, wanted, where)
        self._host_measure(now, figures.pop(None))
        figures.update(figures_there)
        for rln in list(self._tracks):
            if rln not in projects:
                del self._tracks[rln]
        unread = 0
        for rln, ids in ids_of.items():
            track = self._tracks.get(rln)
            if ids is None:
                # its source did not answer: the project keeps its place (the settling goes
                # on), but nothing is told of it until the next measure
                if track is not None:
                    track.containers = track.mem_mb = track.cpu = None
                continue
            if track is None or track.ids != ids:
                track = self._tracks[rln] = _Track(ids=ids, since=now)
            missing = self._project_measure(track, now, [figures.get(cid, (None, None)) for cid in ids],
                                            VM_CONTAINER_OVERHEAD_MB if rln in inside else 0.0)
            if rln not in inside:
                unread += missing
        if failed or silent:
            pass        # said above: the reason stays until every source answers again
        elif wanted and unread == len(wanted):
            self._warn(f"no cgroup of a container found under {self.cfg.cgroup_root} (cgroup v2 expected)")
        elif known or in_the_machine is not None:
            self._warn('')

    @staticmethod
    def _project_measure(track: _Track, now: float, figures: list, overhead_mb: float = 0.0) -> int:
        """The figures of one project from those of its containers; the number of containers
        whose cgroup was not found.  *overhead_mb*: what each container costs outside its own
        cgroup, added to the memory of the project (``VM_CONTAINER_OVERHEAD_MB`` in the virtual
        machine)."""
        track.containers = len(figures)
        track.settled = bool(figures) and now - track.since >= SETTLE_AFTER
        memory = [m for m, _ in figures]
        used = [u for _, u in figures]
        # a figure missing for one container (it just ended, its cgroup is elsewhere) would make
        # the sum too low: nothing is told then
        track.mem_mb = sum(memory) / MIB + overhead_mb * len(figures) if figures and None not in memory else None
        total = sum(used) if figures and None not in used else None
        track.cpu = None
        if total is None:
            track.base_at = track.base_usec = None
        elif track.settled:
            if track.base_at is None or total < track.base_usec:
                track.base_at, track.base_usec = now, total     # the mean starts here
            elif now - track.base_at >= MEAN_AFTER:
                track.cpu = (total - track.base_usec) / 1e6 / (now - track.base_at)
        return sum(1 for m, u in figures if m is None and u is None)

    def _host_measure(self, now: float, usec: int | None):
        """The cores the host used since the last measure (the root cgroup), smoothed."""
        previous = self._host
        if usec is None:
            self._host = self.cpu_busy = None
            return
        self._host = (now, usec)
        if previous is None or now <= previous[0] or usec < previous[1]:
            return
        elapsed = now - previous[0]
        cores = (usec - previous[1]) / 1e6 / elapsed
        if self.cpu_busy is None:
            self.cpu_busy = cores
        else:
            self.cpu_busy += (1 - math.exp(-elapsed / BUSY_TAU)) * (cores - self.cpu_busy)

    # -- what the status tells ------------------------------------------------------------------

    def rows(self) -> list:
        """The ``usage`` of the status: every project of the registry now, with the figures of
        the last measure (``None`` before its first one: a project just created is listed at
        once, the portal counts it by the cost of its lab meanwhile), and the engine that runs
        it (the one its origin file records, else the default engine of the host)."""
        rows = []
        for project in self.registry.projects.values():
            track = self._tracks.get(project.rln)
            # which engine runs it: the portal learns the cost of a lab per engine
            engine = getattr(project, 'engine', '') or self.default_engine
            rows.append({
                USAGE_NAME: project.rln, USAGE_LAB: project.lab_name,
                USAGE_CONTAINERS: track.containers if track else None,
                USAGE_MEM: round(track.mem_mb, 1) if track and track.mem_mb is not None else None,
                USAGE_CPU: round(track.cpu, 4) if track and track.cpu is not None else None,
                USAGE_SETTLED: bool(track and track.settled),
                **({USAGE_ENGINE: engine} if engine else {}),
            })
        return rows

    # -- the loop -------------------------------------------------------------------------------

    async def run(self):
        while True:
            try:
                await self.sample()
            except Exception:
                log.exception("usage sample failed")
            await asyncio.sleep(self.cfg.interval)

    def start(self):
        if self.enabled and self._task is None:
            self._task = asyncio.ensure_future(self.run())

    async def stop(self):
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
