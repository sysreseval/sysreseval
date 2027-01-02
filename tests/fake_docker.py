"""A fake Docker daemon for the usage sampler of the agent (sreweb.agent.usage): an aiohttp
server on a unix socket answering ``GET /containers/json`` with its containers, and the cgroup
(version 2) of each of them in a directory, in either layout the sampler knows.

    docker = FakeDocker(short_dir)          # a short path: a unix socket path is limited
    await docker.start()
    cid = docker.add(lab_hash, mem=64 * MIB, cpu_usec=0)
    Harness(tmp_path, usage=docker.config())
    ...
    await docker.stop()

``FakePodman`` is the same for a host whose engine is Podman: no daemon, the cgroup tree alone,
with a slice per project in the user manager of the account of the engine.

Run as a program it is a fake host for the fake pool (``scripts/web-fake-pool.py --usage``): it
follows the projects directory of an agent on the fake ``sre`` and gives each project containers
that use memory and processor time (``Simulation``).
"""
import json
from pathlib import Path

from aiohttp import web

from fake_plugins import docker_version

MIB = 1024 * 1024
SYSTEMD, CGROUPFS = 'systemd', 'cgroupfs'
LAYOUTS = {SYSTEMD: 'system.slice/docker-{id}.scope', CGROUPFS: 'docker/{id}'}


def write_cgroup(directory, *, mem: int | None = None, inactive_file: int | None = None,
                 cpu_usec: int | None = None):
    """The files of a cgroup the sampler reads (those given)."""
    directory = Path(directory)
    if mem is not None:
        (directory / 'memory.current').write_text(f"{mem}\n")
    if inactive_file is not None:
        (directory / 'memory.stat').write_text(f"anon 4096\nfile 8192\ninactive_file {inactive_file}\nactive_file 0\n")
    if cpu_usec is not None:
        (directory / 'cpu.stat').write_text(f"usage_usec {cpu_usec}\nuser_usec {cpu_usec}\nsystem_usec 0\n")


def remove_cgroup(directory):
    for path in Path(directory).iterdir():
        path.unlink()
    Path(directory).rmdir()


class FakePodman:
    """The cgroups of the machines a Podman engine runs for the account of uid ``UID``: under
    the user manager of the account, ``srelab.slice`` holds one ``srelab-<lab_hash>.slice`` per
    project, with for each container its ``libpod-<id>.scope`` and, beside it, the scope of its
    monitor process (which is not the container).  The user manager runs from the start; the
    slices appear with the first container."""
    UID = 1100
    USER_MANAGER = f'user.slice/user-{UID}.slice/user@{UID}.service'

    def __init__(self, directory):
        self.directory = Path(directory)
        self.cgroup_root = self.directory / 'cgroup'
        self.user_manager = self.cgroup_root / self.USER_MANAGER
        self.user_manager.mkdir(parents=True, exist_ok=True)
        self.slices = self.user_manager / 'srelab.slice'
        self.containers: dict = {}      # id -> its lab hash
        self._serial = 0

    def config(self, **more) -> dict:
        """The ``[usage]`` table of the agent.toml of an agent measuring this host."""
        return {'podman_slices': str(self.slices), 'cgroup_root': str(self.cgroup_root), **more}

    def _directory(self, cid: str) -> Path:
        return self.slices / f"srelab-{self.containers[cid]}.slice" / f"libpod-{cid}.scope"

    def add(self, lab_hash: str, *, mem: int = 0, inactive_file: int = 0, cpu_usec: int = 0) -> str:
        """A new running container of the project *lab_hash*.  Returns its id."""
        self._serial += 1
        cid = f"{self._serial:064x}"
        self.containers[cid] = lab_hash
        directory = self._directory(cid)
        directory.mkdir(parents=True)
        write_cgroup(directory, mem=mem, inactive_file=inactive_file, cpu_usec=cpu_usec)
        monitor = directory.with_name(f"libpod-conmon-{cid}.scope")
        monitor.mkdir()
        write_cgroup(monitor, mem=2 * MIB, inactive_file=0, cpu_usec=1000)
        return cid

    def set(self, cid: str, **figures):
        write_cgroup(self._directory(cid), **figures)

    def remove(self, cid: str):
        """The container ended: its scope and the one of its monitor go, the slice stays."""
        directory = self._directory(cid)
        remove_cgroup(directory)
        remove_cgroup(directory.with_name(f"libpod-conmon-{cid}.scope"))
        del self.containers[cid]

    def host_cpu(self, usec: int):
        write_cgroup(self.cgroup_root, cpu_usec=usec)


class FakeDocker:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.socket = str(self.directory / 'docker.sock')
        self.cgroup_root = self.directory / 'cgroup'
        self.cgroup_root.mkdir(parents=True, exist_ok=True)
        self.containers: dict = {}      # id -> {'lab_hash', 'layout'}
        self.status = 200               # what the daemon answers
        self.body = None                # when set: answered in place of the list of containers
        self.requests: list = []        # the query of every request received
        self.plugins: list = []         # what GET /plugins answers (plugin_entry())
        self.version: dict = docker_version()     # what GET /version answers
        self.plugin_requests = 0
        self._runner = None
        self._serial = 0

    def config(self, **more) -> dict:
        """The ``[usage]`` table of the agent.toml of an agent measuring this daemon."""
        return {'docker_socket': self.socket, 'cgroup_root': str(self.cgroup_root), **more}

    # -- containers -----------------------------------------------------------------------------

    def _directory(self, cid: str):
        layout = self.containers[cid]['layout']
        return self.cgroup_root / LAYOUTS[layout].format(id=cid) if layout else None

    def add(self, lab_hash: str, *, mem: int = 0, inactive_file: int = 0, cpu_usec: int = 0,
            layout: str | None = SYSTEMD) -> str:
        """A new running container of the project *lab_hash*; *layout*: where its cgroup is
        (``None``: nowhere the sampler looks).  Returns its id."""
        self._serial += 1
        cid = f"{self._serial:064x}"
        self.containers[cid] = {'lab_hash': lab_hash, 'layout': layout}
        if layout:
            self._directory(cid).mkdir(parents=True)
            self.set(cid, mem=mem, inactive_file=inactive_file, cpu_usec=cpu_usec)
        return cid

    def set(self, cid: str, *, mem: int | None = None, inactive_file: int | None = None,
            cpu_usec: int | None = None):
        """The figures of a container: its ``memory.current``, the ``inactive_file`` of its
        ``memory.stat`` and the ``usage_usec`` of its ``cpu.stat`` (those given)."""
        write_cgroup(self._directory(cid), mem=mem, inactive_file=inactive_file, cpu_usec=cpu_usec)

    def remove(self, cid: str):
        directory = self._directory(cid)
        if directory is not None:
            remove_cgroup(directory)
        del self.containers[cid]

    def host_cpu(self, usec: int):
        """The processor time the whole host has used: the ``cpu.stat`` of the root cgroup."""
        write_cgroup(self.cgroup_root, cpu_usec=usec)

    # -- the daemon -----------------------------------------------------------------------------

    async def _containers(self, request):
        self.requests.append(dict(request.query))
        if self.body is not None:
            return web.json_response(self.body, status=self.status)
        return web.json_response(
            [{'Id': cid, 'State': 'running', 'Labels': {'app': 'kathara', 'lab_hash': c['lab_hash'], 'name': 'm'}}
             for cid, c in self.containers.items()], status=self.status)

    async def _plugins(self, request):
        self.plugin_requests += 1
        return web.json_response(self.plugins)

    async def _version(self, request):
        return web.json_response(self.version)

    async def start(self):
        app = web.Application()
        app.router.add_get('/containers/json', self._containers)
        app.router.add_get('/plugins', self._plugins)
        app.router.add_get('/version', self._version)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        await web.UnixSite(self._runner, self.socket).start()

    async def stop(self):
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None

    async def __aenter__(self):
        await self.start()
        return self

    async def __aexit__(self, *exc):
        await self.stop()


class FakeVirtualMachine:
    """The virtual machine of the kathara-kvm engine as the agent of its host sees it:

    * the Docker daemon of the guest on a unix socket that only exists while the machine runs
      (``start()`` / ``stop()``): ``GET /containers/json`` and, the cgroups of those containers
      being in the guest, ``GET /containers/<id>/stats`` for the figures of each;
    * the cgroup of the unit that runs the machine on the host (``holds()``): what the machine
      holds of the memory of the host.

    *memory_mb*: the memory it may take at most; *cache_mb*: the file cache its guest keeps
    before giving memory back to the host (0: it keeps it all).

    Its containers are numbered apart from those of a ``FakeDocker`` or ``FakePodman`` of the
    same test: one sampler reads them all."""
    UNIT = 'system.slice/sre-kvm.service'
    FIRST = 1 << 48

    def __init__(self, directory, *, memory_mb: int = 4096, cache_mb: int = 0):
        self.directory = Path(directory)
        self.socket = str(self.directory / 'observe.sock')
        self.cgroup_root = self.directory / 'cgroup'
        self.cgroup_root.mkdir(parents=True, exist_ok=True)
        self.cgroup = self.cgroup_root / self.UNIT
        self.memory_mb = memory_mb
        self.cache_mb = cache_mb
        self.containers: dict = {}      # id -> {'lab_hash', 'mem', 'inactive_file', 'cpu_usec', 'running'}
        self.status = 200               # what the daemon answers when asked its containers
        self.stats_status = 200         # ... and the figures of one
        self.requests: list = []        # the path of every request received
        self.plugins: list = []         # what GET /plugins answers (plugin_entry())
        self.version: dict = docker_version()     # what GET /version answers
        self.plugin_requests = 0
        self._runner = None
        self._serial = self.FIRST

    def config(self, **more) -> dict:
        """The ``[usage]`` table of the agent.toml of an agent of the host of this machine."""
        return {'kvm_socket': self.socket, 'kvm_cgroup': str(self.cgroup), 'kvm_memory_mb': self.memory_mb,
                'kvm_cache_mb': self.cache_mb, 'cgroup_root': str(self.cgroup_root), **more}

    def add(self, lab_hash: str, *, mem: int = 0, inactive_file: int = 0, cpu_usec: int = 0) -> str:
        """A new running container of the project *lab_hash*.  Returns its id."""
        self._serial += 1
        cid = f"{self._serial:064x}"
        self.containers[cid] = {'lab_hash': lab_hash, 'mem': mem, 'inactive_file': inactive_file,
                                'cpu_usec': cpu_usec, 'running': True}
        return cid

    def set(self, cid: str, **figures):
        self.containers[cid].update(figures)

    def remove(self, cid: str):
        del self.containers[cid]

    def holds(self, *, guest_mb: float | None, qemu_mb: float = 40, disk_cache_mb: float = 300):
        """What the unit of the machine is charged for on the host: the memory of the guest
        (shared memory), QEMU's own, and the pages of its disk files; ``guest_mb=None``: the
        machine does not run, its unit has no cgroup."""
        if guest_mb is None:
            if self.cgroup.is_dir():
                remove_cgroup(self.cgroup)
            return
        self.cgroup.mkdir(parents=True, exist_ok=True)
        shmem, anon, cache = (int(mb * MIB) for mb in (guest_mb, qemu_mb, disk_cache_mb))
        (self.cgroup / 'memory.current').write_text(f"{shmem + anon + cache}\n")
        (self.cgroup / 'memory.stat').write_text(
            f"anon {anon}\nfile {shmem + cache}\nkernel 4096\nshmem {shmem}\ninactive_file {cache}\nactive_file 0\n")

    # -- the daemon of the guest ----------------------------------------------------------------

    async def _containers(self, request):
        self.requests.append(request.path)
        if self.status != 200:
            return web.json_response({'message': 'no'}, status=self.status)
        return web.json_response(
            [{'Id': cid, 'State': 'running', 'Labels': {'app': 'kathara', 'lab_hash': c['lab_hash'], 'name': 'm'}}
             for cid, c in self.containers.items() if c['running']])

    async def _stats(self, request):
        self.requests.append(request.path)
        container = self.containers.get(request.match_info['cid'])
        if container is None:
            return web.json_response({'message': 'No such container'}, status=404)
        if self.stats_status != 200:
            return web.json_response({'message': 'no'}, status=self.stats_status)
        if dict(request.query) != {'stream': 'false', 'one-shot': 'true'}:
            return web.json_response({'message': 'a stream was asked for'}, status=400)
        if not container['running']:    # what the daemon says of a container that ended
            return web.json_response({'memory_stats': {}, 'cpu_stats': {'cpu_usage': {'total_usage': 0}}})
        return web.json_response({
            'read': '2026-11-29T10:00:00.000000000Z', 'name': '/kathara_x', 'id': request.match_info['cid'],
            'memory_stats': {'usage': container['mem'], 'limit': self.memory_mb * MIB,
                             'stats': {'anon': 4096, 'file': 8192, 'inactive_file': container['inactive_file'],
                                       'active_file': 0}},
            'cpu_stats': {'cpu_usage': {'total_usage': container['cpu_usec'] * 1000, 'usage_in_kernelmode': 0,
                                        'usage_in_usermode': container['cpu_usec'] * 1000},
                          'system_cpu_usage': 10 ** 12, 'online_cpus': 6}})

    async def _plugins(self, request):
        self.plugin_requests += 1       # apart from `requests`: the measures of the usage
        return web.json_response(self.plugins)

    async def _version(self, request):
        return web.json_response(self.version)

    async def start(self):
        """The machine runs: its relay opens the socket."""
        app = web.Application()
        app.router.add_get('/containers/json', self._containers)
        app.router.add_get('/containers/{cid}/stats', self._stats)
        app.router.add_get('/plugins', self._plugins)
        app.router.add_get('/version', self._version)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        await web.UnixSite(self._runner, self.socket).start()

    async def stop(self):
        """The machine is down: no socket."""
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
        Path(self.socket).unlink(missing_ok=True)

    async def __aenter__(self):
        await self.start()
        return self

    async def __aexit__(self, *exc):
        await self.stop()


# ---------------------------------------------------------------------------------------------
# a fake host of the fake pool (scripts/web-fake-pool.py --usage)
# ---------------------------------------------------------------------------------------------

DEFAULT_USAGE = (4, 60.0, 0.02)     # of a lab the table does not name: containers, MiB, cores
HOST_BASE_MB = 1500                 # the memory the fake host uses without any project


class Simulation:
    """A fake host for the fake pool: it follows the projects directory of an agent on the fake
    ``sre`` (which deploys no container), gives each project the containers of its lab, makes
    them use memory and processor time, and writes the memory of the host (``meminfo``: what
    ``[usage] meminfo`` of the agent reads) — so that the load of a fake host follows its
    projects.  *table*: ``{lab name: [containers, MiB, cores]}`` of a project of each lab (the
    names of the lab list, ``sre/dhcp.py``), ``DEFAULT_USAGE`` for the others."""

    def __init__(self, docker: FakeDocker, projects_dir, table: dict | None = None, *, mem_total_mb: int = 16384):
        self.docker = docker
        self.projects_dir = Path(projects_dir)
        self.table = table or {}
        self.mem_total_mb = mem_total_mb
        self.meminfo = docker.directory / 'meminfo'
        self.projects: dict = {}    # running lab name -> {'ids', 'mem_mb', 'cpu', 'usec'}
        self.host_usec = 0
        self.step(0.0)

    def _usage_of(self, lab: str) -> tuple:
        entry = self.table.get(lab.replace('@', '/'), DEFAULT_USAGE)
        return int(entry[0]), float(entry[1]), float(entry[2])

    def _running(self) -> dict:
        """``{running lab name: (lab_hash, lab_name)}`` of the projects whose info.json is there."""
        found = {}
        try:
            entries = sorted(self.projects_dir.iterdir())
        except OSError:
            return found
        for entry in entries:
            try:
                info = json.loads((entry / 'info.json').read_text())
            except (OSError, ValueError):
                continue
            if isinstance(info, dict) and isinstance(info.get('lab_hash'), str):
                found[entry.name] = (info['lab_hash'], str(info.get('lab_name') or ''))
        return found

    def step(self, elapsed: float):
        """*elapsed* seconds later: the containers of the new projects, those of the projects
        gone removed, the processor time used meanwhile, the memory of the host."""
        running = self._running()
        for name in [name for name in self.projects if name not in running]:
            for cid in self.projects.pop(name)['ids']:
                self.docker.remove(cid)
        for name, (lab_hash, lab) in running.items():
            if name not in self.projects:
                containers, mem_mb, cpu = self._usage_of(lab)
                ids = [self.docker.add(lab_hash, mem=int(mem_mb * MIB / max(1, containers)), cpu_usec=0)
                       for _ in range(containers)]
                self.projects[name] = {'ids': ids, 'mem_mb': mem_mb, 'cpu': cpu, 'usec': 0.0}
        for project in self.projects.values():
            used = project['cpu'] * elapsed * 1e6
            project['usec'] += used
            self.host_usec += used
            for cid in project['ids']:
                self.docker.set(cid, cpu_usec=int(project['usec'] / len(project['ids'])))
        self.docker.host_cpu(int(self.host_usec))
        available = max(0.0, self.mem_total_mb - HOST_BASE_MB - sum(p['mem_mb'] for p in self.projects.values()))
        tmp = self.meminfo.with_suffix('.tmp')
        tmp.write_text(f"MemTotal:       {self.mem_total_mb * 1024} kB\nMemAvailable:   {int(available * 1024)} kB\n")
        tmp.replace(self.meminfo)


async def serve(directory, projects_dir, table: dict, *, mem_total_mb: int, interval: float):
    """Run a fake host until the task is cancelled (SIGTERM / SIGINT of ``main``)."""
    import asyncio
    import time
    async with FakeDocker(directory) as docker:
        simulation = Simulation(docker, projects_dir, table, mem_total_mb=mem_total_mb)
        last = time.monotonic()
        while True:
            await asyncio.sleep(interval)
            now = time.monotonic()
            simulation.step(now - last)
            last = now


def main(argv=None) -> int:
    import argparse
    import asyncio
    import contextlib
    import signal
    parser = argparse.ArgumentParser(prog='fake_docker', description="a fake Docker daemon and host for the fake pool")
    parser.add_argument('--dir', required=True, help="a short directory: docker.sock, cgroup/ and meminfo are made there")
    parser.add_argument('--follow', required=True, metavar='PROJECTS_DIR', help="the projects directory of the agent")
    parser.add_argument('--usage', default='{}', metavar='JSON',
                        help='{lab name: [containers, MiB, cores]} of a project of each lab '
                             f'(the others: {list(DEFAULT_USAGE)})')
    parser.add_argument('--mem-total-mb', type=int, default=16384, help="the memory of the fake host (16384)")
    parser.add_argument('--interval', type=float, default=1.0, help="seconds between two steps (1)")
    args = parser.parse_args(argv)
    table = json.loads(args.usage)

    async def run():
        task = asyncio.ensure_future(serve(args.dir, args.follow, table, mem_total_mb=args.mem_total_mb,
                                           interval=args.interval))
        loop = asyncio.get_running_loop()
        for signum in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(signum, task.cancel)
        with contextlib.suppress(asyncio.CancelledError):
            await task
    asyncio.run(run())
    return 0


if __name__ == '__main__':
    import sys
    sys.exit(main())
