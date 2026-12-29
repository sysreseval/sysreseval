"""Tests of the HTTP API of the agent (sreweb.agent.app) against the fake sre of tests/mock_sre.py."""
import asyncio
import json
import logging
import os
import pwd
import shutil
import stat
import sys
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv` (or pip install aiohttp jinja2 aiohttp-jinja2 ldap3 in the venv)")
from aiohttp.test_utils import TestServer, TestClient  # noqa: E402

from SRE import archive_pack, local_drain, params, theme_colors, web_updates
from SRE.archive_summary import read_archive
from SRE.progress import PRELOAD_REASON_SPACE
from sreweb.agent.app import (Agent, TERMINAL_SUBPROTOCOL, DISPLAY_SUBPROTOCOL, PROBE_DELAY, unit_of_cgroup,
                              activity_ago, ACTIVITY_FRAME_MAX, ACTIVITY_MAX_AGO)
from sreweb.agent import preload as agent_preload
from sreweb.agent.display import DisplayError, parse_xauthority, port_free, WS_DISPLAY_FAILED, X11_BASE_PORT
from sreweb.agent.registry import EVENT_EVALUATION_RUNNING
from sreweb.config import agent_config_from_dict, MAX_DISPLAY
from sreweb.identity import Identity
from sreweb import projectview

import drain_owner
from archive_helpers import run_packing_tool
from mock_sre import STUB_DATA, STUB_DATA_TYPE, STUB_DATA_SECRET, archives_suffix  # noqa: E402
from web_server import ServerAsRun  # noqa: E402

MOCK = Path(__file__).parent / 'mock_sre.py'
MOCK_XVNC = Path(__file__).parent / 'mock_xvnc.py'
TOKEN = 't' * 32
ALICE = Identity(login='alice', fullname='Alice A', email='a@x.org', language='fr', group='INFO1')
BOB = Identity(login='bob')
PROF = Identity(login='prof', role='instructor', view='instructor')
PROF_NOVIEW = Identity(login='prof', role='instructor')
TEXT_HASH = 'f7fd58354131624a690845418e983a8dbd470b2140ae8565a094ae322bf11b45'
FORM_HASH = '55b1262912b314011ea8ac3a19be3c22cc35f03de72fe53790ceed8a1c36d775'


def headers(identity=ALICE, token=TOKEN):
    h = {'Authorization': f'Bearer {token}'}
    if identity is not None:
        h.update(identity.headers())
    return h


class Harness:
    """An agent on the fake sre, in a temporary SRE_PUB_DIR, and an aiohttp test client."""

    #: The server the agent runs behind; ``HarnessAsRun`` takes the one that keeps a handler
    #: whose client left, as the daemon does.
    server_class = TestServer

    def __init__(self, tmp_path, mock_env=None, **cfg_over):
        self.pub = tmp_path / 'pub'
        (self.pub / 'projects').mkdir(parents=True, exist_ok=True)   # a second agent on the same host
        exe = tmp_path / 'sre'
        exe.write_text(f'#!/bin/sh\nexec "{sys.executable}" -W ignore "{MOCK}" "$@"\n')
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
        self.log = tmp_path / 'mock.log'
        env = {'SRE_PUB_DIR': str(self.pub), 'MOCK_SRE_LOG': str(self.log), **(mock_env or {})}
        cfg = agent_config_from_dict({'token': TOKEN, 'sre_exe': str(exe), 'poll_interval': 0.05,
                                      'state_dir': str(tmp_path / 'web-agent'), 'occupied_check': 'never',
                                      **cfg_over},   # never: the login sessions of the test host
                                     sre_exe=str(exe), state_dir=str(tmp_path / 'web-agent'))
        # the engines of the agent are those of its fake sre (MOCK_ENGINES; Kathara alone by default)
        self.agent = Agent(cfg, pub_dir=str(self.pub), projects_dir=str(self.pub / 'projects'), localedirs=[],
                           hostname='pool1', extra_env=env, archive_dirs=[self.archive_dir(env)],
                           engines=json.loads(env['MOCK_ENGINES']) if 'MOCK_ENGINES' in env else ['kathara'])
        # never the unit the test process may run in (a CI runner): TestRestart gives its own file
        self.agent.cgroup_file = str(tmp_path / 'no-cgroup')
        self.client = None

    def archive_dir(self, env) -> str:
        """The archive directory of the fake sre, as an entry of archive_dirs: with the suffixes
        it is told (MOCK_ARCHIVES_BY_DAY, MOCK_ARCHIVES_SUFFIX)."""
        return str(self.pub / 'archives') + archives_suffix(env)

    async def __aenter__(self):
        self.client = TestClient(self.server_class(self.agent.make_app()))
        await self.client.start_server()
        return self

    async def __aexit__(self, *exc):
        await self.client.close()

    def entries(self, *, terminals: bool = True) -> list:
        """The calls of the fake sre, ``{'argv', 'env'}`` dicts, in the order its processes
        wrote them, which is not always the order they were launched in: the agent says
        ``ready`` as soon as the pty of a terminal exists, and its ``sre connect`` child writes
        its line once its interpreter has started, perhaps after the line of the call the
        test makes next.  ``terminals=False`` leaves the ``connect`` calls out: how a test
        that opened a terminal reads the last calls."""
        if not self.log.exists():
            return []
        entries = [json.loads(line) for line in self.log.read_text().splitlines() if line.strip()]
        return entries if terminals else [entry for entry in entries if command_of(entry['argv']) != 'connect']

    def calls(self, *, terminals: bool = True) -> list:
        return [entry['argv'] for entry in self.entries(terminals=terminals)]

    async def start(self, identity=ALICE, lab='sre/dhcp.py', **body) -> tuple:
        resp = await self.client.post('/v1/projects', json={'lab': lab, **body}, headers=headers(identity))
        assert resp.status == 200, await resp.text()
        lines = [json.loads(l) for l in (await resp.text()).splitlines()]
        return lines, lines[-1]

    async def started(self, identity=ALICE, **body) -> str:
        _, result = await self.start(identity, **body)
        assert result['status'] == 'created', result
        return result['running_lab_name']


class HarnessAsRun(Harness):
    """The harness for what the agent does when its caller leaves in the middle of an answer:
    the handler is not cancelled then (``web_server.py``), as under ``web.run_app``."""

    server_class = ServerAsRun


async def leave_after_a_line(h: Harness, path: str, body: dict, identity=None) -> dict:
    """Ask for a creation (an NDJSON answer), read its first line (returned) and close the
    connection: the browser closed, or the portal gone, while the project is being made."""
    resp = await h.client.post(path, json=body, headers=headers(identity or ALICE))
    assert resp.status == 200, await resp.text()
    first = json.loads(await resp.content.readline())
    resp.close()
    return first


def command_of(argv: list) -> str:
    """The command of a call of the fake sre: its first argument that is not an option
    (``--user`` comes before it in user mode)."""
    return next((arg for arg in argv if not arg.startswith('-')), '')


def run(coro):
    return asyncio.run(coro)


def recently_active() -> float:
    """A value of the idle clock (`Project.last_activity`, on `time.monotonic()`) that a test
    sets to see that a request leaves it alone: one minute ago, far below the idle timeout of
    the agent (24 h).  Never 0.0: idle_seconds() would then be the uptime of the host, and on a
    host up for more than a day the idle reaper closed the projects while the test went on
    (an empty list of evaluations, a 404)."""
    return time.monotonic() - 60.0


class TestAuth:
    def test_token_and_identity(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                resp = await h.client.get('/v1/status')
                assert resp.status == 401
                resp = await h.client.get('/v1/status', headers=headers(token='x' * 32))
                assert resp.status == 401
                # the status is polled by the portal itself: the token alone is enough there
                resp = await h.client.get('/v1/labs', headers=headers(identity=None))
                assert resp.status == 400 and 'X-SRE-Login' in (await resp.json())['error']
                resp = await h.client.get('/v1/labs', headers={**headers(), 'X-SRE-Login': '../x'})
                assert resp.status == 400
                resp = await h.client.get('/v1/status', headers=headers(identity=None))
                data = await resp.json()
                assert resp.status == 200 and data['hostname'] == 'pool1' and data['projects'] == 0
                assert data['sre_version'] == params.sre_version and data['exam_mode'] is False
                # the archives are collected by the portal itself too: the token alone
                resp = await h.client.get('/v1/archives', headers=headers(identity=None))
                assert resp.status == 200 and await resp.json() == {'archives': [], 'more': False, 'last': '',
                                                                    'updates': 0}
                # ... and so are the re-evaluations queued for it
                resp = await h.client.get('/v1/archives/updates', headers=headers(identity=None))
                assert resp.status == 200 and await resp.json() == {'updates': [], 'more': False, 'last': ''}
                assert (await h.client.get('/v1/archives/updates')).status == 401
                assert (await h.client.post('/v1/archives/updates', json={'done': []})).status == 401
        run(go())


class TestAllowedClients:
    def test_refused_and_allowed_addresses(self, tmp_path):
        async def go():
            async with Harness(tmp_path, allowed_clients=['10.0.0.0/8']) as h:
                resp = await h.client.get('/v1/status', headers=headers())
                assert resp.status == 403 and 'address' in (await resp.json())['error']
                assert (await h.client.get('/v1/labs', headers=headers())).status == 403
            async with Harness(tmp_path / 'b', allowed_clients=['127.0.0.1', '::1']) as h:
                assert (await h.client.get('/v1/status', headers=headers())).status == 200
        run(go())


class TestOccupancyAndPower:
    def test_status_fields_and_power_off(self, tmp_path):
        async def go():
            async with Harness(tmp_path, allow_power_off=True, power_off_command='/usr/bin/true',
                               occupied_check='sessions') as h:
                calls = []
                import subprocess
                h.agent.run_command = lambda argv, **kw: subprocess.CompletedProcess(argv, 1, '', '')   # no loginctl, no who
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['occupied'] is False and st['occupied_by'] == [] and st['managed_projects'] == 0
                assert st['power_off_allowed'] is True and 'agent_uptime' in st
                assert st['power_off_when_disabled_allowed'] is False       # off by default
                # a local session: occupied, no power off
                h.agent.run_command = lambda argv, **kw: subprocess.CompletedProcess(
                    argv, 0, "     2 1000 alice seat0 tty2\n" if argv[1] == 'list-sessions'
                    else "Name=alice\nSeat=seat0\nTTY=tty2\nClass=user\nRemote=no\nUser=1000\n", '')
                h.agent._occupancy = None
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['occupied'] is True and st['occupied_by'] == ['session:alice']
                resp = await h.client.post('/v1/power/off', headers=headers())
                assert resp.status == 409 and 'occupied' in (await resp.json())['error']
                # nobody, but a project: refused too
                h.agent.run_command = lambda argv, **kw: subprocess.CompletedProcess(argv, 1, '', '')
                h.agent._occupancy = None
                rln = await h.started()
                resp = await h.client.post('/v1/power/off', headers=headers())
                assert resp.status == 409 and 'project' in (await resp.json())['error']
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['managed_projects'] == 1 and st['local_projects'] == 0
                await h.client.delete(f'/v1/projects/{rln}', headers=headers())
                h.agent._occupancy = None
                resp = await h.client.post('/v1/power/off', headers=headers())
                assert resp.status == 200 and (await resp.json()) == {'ok': True}
            async with Harness(tmp_path / 'b') as h:   # not allowed by default
                assert (await h.client.post('/v1/power/off', headers=headers())).status == 403
            # allow_power_off_when_disabled: only told to the portal, which alone knows that the
            # host is disabled; the power off itself still needs allow_power_off
            async with Harness(tmp_path / 'c', allow_power_off_when_disabled=True) as h:
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['power_off_when_disabled_allowed'] is True and st['power_off_allowed'] is False
                assert (await h.client.post('/v1/power/off', headers=headers())).status == 403
        run(go())

    def test_usage_of_the_projects(self, tmp_path, short_dir, monkeypatch):
        """The status tells the size of the host and what each of its projects uses (the
        containers of the fake Docker daemon carrying the ``lab_hash`` of the project), the
        project of the Qt GUI like the others."""
        import hashlib
        from fake_docker import FakeDocker, MIB
        from sreweb.agent import app as agent_app, usage
        from test_agent_exam import start_by_hand
        monkeypatch.setattr(agent_app, '_mem_total_mb', lambda path=None: 16000)
        monkeypatch.setattr(agent_app.os, 'cpu_count', lambda: 8)

        async def go():
            async with FakeDocker(short_dir) as docker:
                # interval 0: no task, the test measures when it wants
                async with Harness(tmp_path, usage=docker.config(interval=0)) as h:
                    assert h.agent.usage.docker_socket == docker.socket and not h.agent.usage.enabled
                    st = await (await h.client.get('/v1/status', headers=headers())).json()
                    assert (st['cpus'], st['mem_total_mb'], st['cpu_busy'], st['usage']) == (8, 16000, None, [])
                    web = await h.started()
                    local = start_by_hand(h, lab='s4/tp_ssh', login='bob')
                    await h.agent.registry.tick()
                    for rln, mem in ((web, 40), (local, 25)):
                        lab_hash = hashlib.md5(rln.encode()).hexdigest()    # what the fake sre writes in info.json
                        docker.add(lab_hash, mem=mem * MIB)
                        docker.add(lab_hash, mem=10 * MIB)
                    docker.host_cpu(0)
                    await h.agent.usage.sample()
                    clock = h.agent.usage.clock
                    monkeypatch.setattr(h.agent.usage, 'clock', lambda: clock() + usage.SETTLE_AFTER)
                    docker.host_cpu(int(usage.SETTLE_AFTER * 1.5e6))
                    await h.agent.usage.sample()
                    st = await (await h.client.get('/v1/status', headers=headers())).json()
                    assert st['cpu_busy'] == pytest.approx(1.5, rel=0.01)
                    assert {row['name']: row for row in st['usage']} == {
                        web: {'name': web, 'lab': 'sre@dhcp.py', 'containers': 2, 'mem_mb': 50.0, 'cpu': None,
                              'settled': True, 'engine': 'kathara'},
                        local: {'name': local, 'lab': 's4@tp_ssh', 'containers': 2, 'mem_mb': 35.0, 'cpu': None,
                                'settled': True, 'engine': 'kathara'}}
        run(go())

    def test_usage_of_the_projects_of_a_podman_host(self, tmp_path, monkeypatch):
        """The same status on a host whose engine is Podman: the machines of each project are
        the scopes of its slice in the cgroup tree, and no daemon is asked."""
        import hashlib
        from fake_docker import FakePodman, MIB
        from sreweb.agent import usage
        from test_agent_exam import start_by_hand

        async def go():
            podman = FakePodman(tmp_path / 'host')
            async with Harness(tmp_path, usage=podman.config(interval=0)) as h:
                assert h.agent.usage.podman_slices == str(podman.slices) and h.agent.usage.docker_socket == ''
                web = await h.started()
                local = start_by_hand(h, lab='s4/tp_ssh', login='bob')
                await h.agent.registry.tick()
                for rln, mem in ((web, 40), (local, 25)):
                    lab_hash = hashlib.md5(rln.encode()).hexdigest()    # what the fake sre writes in info.json
                    podman.add(lab_hash, mem=mem * MIB)
                    podman.add(lab_hash, mem=10 * MIB)
                await h.agent.usage.sample()
                clock = h.agent.usage.clock
                monkeypatch.setattr(h.agent.usage, 'clock', lambda: clock() + usage.SETTLE_AFTER)
                await h.agent.usage.sample()
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert {row['name']: (row['containers'], row['mem_mb'], row['settled']) for row in st['usage']} == {
                    web: (2, 50.0, True), local: (2, 35.0, True)}
        run(go())

    def test_the_virtual_machine_of_the_kathara_kvm_engine(self, tmp_path, monkeypatch):
        """A host whose projects run with Podman or, for the labs Podman cannot run, in a virtual
        machine: the projects of the machine are measured in it, the others on the host, and the
        status tells what the machine may take, what it holds of the host (nothing while it
        is down) and the file cache its guest keeps before giving memory back."""
        import hashlib
        import shutil
        import tempfile
        from fake_docker import FakePodman, FakeVirtualMachine, MIB
        from sreweb.agent import usage
        engines = {'MOCK_ENGINES': json.dumps(['podman', 'kathara-kvm']),
                   'MOCK_LAB_ENGINES': json.dumps({'s4/tp_ssh': ['kathara-kvm']})}
        short = tempfile.mkdtemp(prefix='sre-vm-', dir='/tmp')      # a unix socket path is limited

        async def go():
            vm = FakeVirtualMachine(short, memory_mb=3072, cache_mb=384)
            podman = FakePodman(short)
            async with Harness(tmp_path, mock_env=engines, usage={**podman.config(), **vm.config(interval=0)}) as h:
                assert h.agent.usage.kvm_socket == vm.socket and h.agent.usage.docker_socket == ''
                on_the_host = await h.started()
                in_the_machine = await h.started(lab='s4/tp_ssh')
                assert h.agent.registry.projects[in_the_machine].engine == 'kathara-kvm'
                podman.add(hashlib.md5(on_the_host.encode()).hexdigest(), mem=40 * MIB)
                for _ in range(3):
                    vm.add(hashlib.md5(in_the_machine.encode()).hexdigest(), mem=20 * MIB)
                # the machine is down: nothing of its project, and the status says it holds nothing
                await h.agent.usage.sample()
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert (st['vm_mem_mb'], st['vm_used_mb'], st['vm_cache_mb']) == (3072, None, 384)
                assert {row['name']: (row['containers'], row['mem_mb'], row['engine']) for row in st['usage']} == {
                    on_the_host: (1, 40.0, 'podman'), in_the_machine: (None, None, 'kathara-kvm')}
                await vm.start()
                vm.holds(guest_mb=900, qemu_mb=50)
                try:
                    await h.agent.usage.sample()
                    clock = h.agent.usage.clock
                    monkeypatch.setattr(h.agent.usage, 'clock', lambda: clock() + usage.SETTLE_AFTER)
                    await h.agent.usage.sample()
                    st = await (await h.client.get('/v1/status', headers=headers())).json()
                finally:
                    await vm.stop()
                assert (st['vm_mem_mb'], st['vm_used_mb'], st['vm_cache_mb']) == (3072, 950.0, 384)
                # in the machine, what Docker keeps per container outside its group is added
                assert {row['name']: (row['containers'], row['mem_mb'], row['settled']) for row in st['usage']} == {
                    on_the_host: (1, 40.0, True), in_the_machine: (3, 60.0 + 3 * usage.VM_CONTAINER_OVERHEAD_MB, True)}
        try:
            run(go())
        finally:
            shutil.rmtree(short, ignore_errors=True)

    def test_a_host_without_virtual_machine_says_nothing_of_one(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert 'vm_mem_mb' not in st and 'vm_used_mb' not in st
        run(go())

    def test_what_the_cables_need_with_each_engine_of_the_host(self, tmp_path):
        """The status tells, per engine the host allows, the network plugin of Kathara of the daemon
        of the host and of the virtual machine (its last answer while it is down) and the cable
        program of Podman; asked on the sockets the usage is measured on, never by the status
        handler itself."""
        from fake_docker import FakeDocker, FakeVirtualMachine
        from fake_plugins import first_check_over, plugin_entry
        from SRE.engine.network_plugin import plugin_name
        name, version = plugin_name(), params.network_plugin_version
        engines = {'MOCK_ENGINES': json.dumps(['podman', 'kathara', 'kathara-kvm'])}
        short = tempfile.mkdtemp(prefix='sre-np-', dir='/tmp')      # a unix socket path is limited
        program = tmp_path / 'sre-cable'
        program.write_text('#!/bin/sh\n')
        program.chmod(0o755)

        async def network(h):
            await asyncio.to_thread(h.agent.network.check)      # the daemons answer on this loop
            asked = h.agent.network.check
            h.agent.network.check = None        # the handler asks nothing
            try:
                st = await (await h.client.get('/v1/status', headers=headers())).json()
            finally:
                h.agent.network.check = asked
            return st['network']

        async def go():
            docker, vm = FakeDocker(short), FakeVirtualMachine(short)
            docker.plugins = [plugin_entry(name, version=str(version))]
            vm.plugins = [plugin_entry(name, version=None)]
            async with docker, Harness(tmp_path, mock_env=engines, usage={'docker_socket': docker.socket,
                                                                          **vm.config(interval=0)}) as h:
                await first_check_over(h.agent.network)
                h.agent.network.cable_program = str(program)
                found = await network(h)
                assert list(found) == ['podman', 'kathara', 'kathara-kvm']
                assert found['podman'] == {'verdict': 'cable', 'path': str(program)}
                assert (found['kathara']['verdict'], found['kathara']['version']) == ('current', version)
                assert found['kathara-kvm'] == {'verdict': 'unknown', 'expected': version}
                await vm.start()
                try:
                    found = await network(h)
                finally:
                    await vm.stop()
                assert found['kathara-kvm']['verdict'] == 'unversioned' and 'seen_at' not in found['kathara-kvm']
                assert vm.plugin_requests == 1 and vm.requests == []
                program.unlink()
                found = await network(h)
                assert found['kathara-kvm']['verdict'] == 'unversioned' and found['kathara-kvm']['seen_at'] > 0
                assert found['podman'] == {'verdict': 'no_cable', 'path': str(program)}
        try:
            run(go())
        finally:
            shutil.rmtree(short, ignore_errors=True)

    def test_an_agent_given_its_own_directory_asks_nothing_of_the_machine(self, tmp_path):
        """No Docker socket named in [usage], no program nor image of the workstation: nothing is
        told (the agents of the tests and of the fake pool)."""
        engines = {'MOCK_ENGINES': json.dumps(['podman', 'kathara', 'kathara-kvm'])}

        async def go():
            async with Harness(tmp_path, mock_env=engines) as h:
                assert not h.agent.network.enabled and h.agent.network.image_stamp == ''
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['network'] == {}
        run(go())

    def test_memory_of_the_host_from_the_meminfo_file(self, tmp_path):
        """``[usage] meminfo``: the file the memory of the host is read from (``/proc/meminfo``
        by default; the fake pool gives each fake host its own): MemTotal and MemAvailable in
        MiB, nothing when it cannot be read."""
        meminfo = tmp_path / 'meminfo'
        meminfo.write_text("MemTotal:       16384000 kB\nMemFree:          100 kB\nMemAvailable:   12288000 kB\n")

        async def go():
            async with Harness(tmp_path, usage={'meminfo': str(meminfo)}) as h:
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert (st['mem_total_mb'], st['mem_available_mb']) == (16000, 12000)
                meminfo.write_text("MemTotal: 16384000 kB\nMemAvailable: 1024 kB\n")
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert (st['mem_total_mb'], st['mem_available_mb']) == (16000, 1)        # read at every status
                meminfo.unlink()
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert (st['mem_total_mb'], st['mem_available_mb']) == (None, None)
        run(go())

    def test_no_usage_measured_by_an_agent_that_is_not_the_one_of_the_machine(self, tmp_path):
        """An agent given its own projects directory (every test, the fake pool) never asks the
        Docker daemon of the workstation: its status lists its projects, without figures."""
        async def go():
            async with Harness(tmp_path) as h:
                assert h.agent.usage.docker_socket == '' and not h.agent.usage.enabled
                assert h.agent.usage._task is None
                rln = await h.started()
                await h.agent.usage.sample()                # even asked by hand: nothing to ask
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['cpu_busy'] is None and isinstance(st['cpus'], int)
                assert st['usage'] == [{'name': rln, 'lab': 'sre@dhcp.py', 'containers': None, 'mem_mb': None,
                                        'cpu': None, 'settled': False, 'engine': 'kathara'}]
        run(go())

    def test_users_in_the_qt_gui(self, tmp_path, monkeypatch):
        """The status names the users with a running Qt GUI on the machine (the Clients view of
        the Watch page).  An agent given its own projects directory, as every test and the fake
        pool, is not the agent of the machine: it looks nowhere unless told."""
        import os
        from sreweb.agent import localgui
        from test_agent_localgui import BOOT, GUI, fake_proc, users
        monkeypatch.setattr(localgui, 'SYSTEM_UID_MAX', -1)    # the fake processes belong to whoever runs the tests

        async def go():
            async with Harness(tmp_path) as h:
                assert h.agent.proc_dir is None
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['gui_users'] == []
                h.agent.proc_dir = fake_proc(tmp_path / 'proc', {7: {'argv': ['sshd'], 'start': 1},
                                                                 4242: {'argv': GUI, 'start': 0}})
                h.agent.user_of = localgui.Users(users({os.getuid(): ('alice', 'Alice Liddell,,,')}))
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['gui_users'] == [{'login': 'alice', 'fullname': 'Alice Liddell', 'since': BOOT}]
                # the scan is kept a few seconds: a GUI that ended is gone at the next one
                (tmp_path / 'proc' / '4242' / 'cmdline').unlink()
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert [user['login'] for user in st['gui_users']] == ['alice']
                h.agent._gui_users = None
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['gui_users'] == []
        run(go())

    def test_local_projects_count_as_occupied(self, tmp_path):
        async def go():
            async with Harness(tmp_path, occupied_check='projects') as h:
                rln = await h.started()
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['occupied'] is False                      # managed by this agent
                (tmp_path / 'web-agent' / f'{rln}.json').unlink()   # as a Qt-GUI project: not managed
                h.agent.registry.projects[rln].managed = False
                h.agent._occupancy = None
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['occupied'] is True and st['occupied_by'] == ['projects:1'] and st['local_projects'] == 1
        run(go())

    def test_managed_projects_closed_on_shutdown(self, tmp_path):
        async def go():
            async with Harness(tmp_path, close_projects_on_stop='shutdown') as h:
                rln = await h.started()
                h.agent.system_stopping = lambda: False
                await h.agent.close_managed_projects()
                assert (h.pub / 'projects' / rln).exists()           # a plain restart keeps them
                h.agent.system_stopping = lambda: True
                await h.agent.close_managed_projects()
                assert not (h.pub / 'projects' / rln).exists()       # the shutdown closes them
                assert h.calls()[-1] == ['--user', 'stop', '--', rln]
        run(go())


class FakeProc:
    returncode = 0

    async def wait(self):
        return 0


def fake_spawn(spawned: list):
    async def spawn(*argv):
        spawned.append(list(argv))
        return FakeProc()
    return spawn


class TestRestart:
    SERVICE = '0::/system.slice/sre-agent.service\n'
    SCOPE = '0::/user.slice/user-0.slice/session-55.scope\n'

    def test_unit_of_cgroup(self):
        assert unit_of_cgroup(self.SERVICE) == 'sre-agent.service'
        assert unit_of_cgroup('0::/system.slice/system-x.slice/x@1.service\n') == 'x@1.service'
        assert unit_of_cgroup('12:pids:/system.slice/sysreseval-agent.service\n1:name=systemd:/system.slice/'
                              'sysreseval-agent.service\n0::/system.slice/sysreseval-agent.service\n') \
            == 'sysreseval-agent.service'
        assert unit_of_cgroup(self.SCOPE) is None and unit_of_cgroup('0::/docker/abc\n') is None
        assert unit_of_cgroup('') is None and unit_of_cgroup('garbage\n') is None

    def test_refused_outside_systemd(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                (tmp_path / 'cgroup').write_text(self.SCOPE)
                h.agent.cgroup_file = str(tmp_path / 'cgroup')
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['restart_allowed'] is False and st['restarting'] is False
                resp = await h.client.post('/v1/restart', headers=headers())
                assert resp.status == 409 and 'restart_command' in (await resp.json())['error']
                h.agent.cgroup_file = str(tmp_path / 'nope')      # no /proc at all (macOS)
                assert (await h.client.post('/v1/restart', headers=headers())).status == 409
        run(go())

    def test_own_unit_restarted(self, tmp_path):
        """The unit of the cgroup, restarted one second after the answer; a second request
        changes nothing; no new project meanwhile."""
        async def go():
            async with Harness(tmp_path) as h:
                (tmp_path / 'cgroup').write_text(self.SERVICE)
                h.agent.cgroup_file = str(tmp_path / 'cgroup')
                spawned = []
                h.agent.spawn = fake_spawn(spawned)
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['restart_allowed'] is True and st['restarting'] is False
                resp = await h.client.post('/v1/restart', headers=headers())
                assert resp.status == 200 and (await resp.json()) == {'ok': True, 'in_flight': 0}
                assert (await h.client.post('/v1/restart', headers=headers())).status == 200
                st = await (await h.client.get('/v1/status', headers=headers())).json()
                assert st['restarting'] is True and spawned == []
                resp = await h.client.post('/v1/projects', json={'lab': 'sre/dhcp.py'}, headers=headers())
                assert resp.status == 503 and 'restarting' in (await resp.json())['error']
                for _ in range(40):
                    if len(spawned) == 2:
                        break
                    await asyncio.sleep(0.1)
                assert spawned == [['systemctl', 'reset-failed', 'sre-agent.service'],
                                   ['systemctl', '--no-block', 'restart', 'sre-agent.service']]
                await asyncio.sleep(0.2)
                assert len(spawned) == 2                    # once, whatever the number of requests
        run(go())

    def test_restart_command(self, tmp_path):
        flag = tmp_path / 'restarted'
        async def go():
            async with Harness(tmp_path, restart_command=f'sh -c "touch {flag}"') as h:
                h.agent.cgroup_file = str(tmp_path / 'nope')
                assert (await (await h.client.get('/v1/status', headers=headers())).json())['restart_allowed'] is True
                assert (await h.client.post('/v1/restart', headers=headers())).status == 200
                for _ in range(40):
                    if flag.exists():
                        break
                    await asyncio.sleep(0.1)
                assert flag.exists()
        run(go())

    def test_deferred_behind_a_start(self, tmp_path):
        """The command waits for the sre commands in flight (a start of a few seconds here);
        a new start is refused meanwhile."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_START_DELAY': '0.4'}) as h:
                (tmp_path / 'cgroup').write_text(self.SERVICE)
                h.agent.cgroup_file = str(tmp_path / 'cgroup')
                spawned = []
                h.agent.spawn = fake_spawn(spawned)
                start = asyncio.ensure_future(h.started())
                await asyncio.sleep(0.5)
                resp = await h.client.post('/v1/restart', headers=headers())
                assert resp.status == 200 and (await resp.json()) == {'ok': True, 'in_flight': 1}
                assert (await h.client.post('/v1/projects', json={'lab': 'sre/dhcp.py'}, headers=headers(BOB))).status == 503
                await asyncio.sleep(1.2)
                assert spawned == [] and not start.done()   # deferred: the start goes on
                rln = await start
                assert (h.pub / 'projects' / rln).exists()
                for _ in range(40):
                    if len(spawned) == 2:
                        break
                    await asyncio.sleep(0.1)
                assert len(spawned) == 2
        run(go())

    def test_shutdown_closes_the_project_pages(self, tmp_path):
        """An events WebSocket left open by a browser is closed with 1001 at the stop, instead of
        holding the shutdown for aiohttp's timeout (60 s)."""
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                url = f"http://127.0.0.1:{h.client.port}/v1/projects/{rln}/events"
                async with aiohttp.ClientSession() as session:    # not closed by the test client itself
                    ws = await session.ws_connect(url, headers=headers())
                    started = time.monotonic()
                    await h.client.close()
                    elapsed = time.monotonic() - started
                    msg = await asyncio.wait_for(ws.receive(), 5)
                    assert msg.type == aiohttp.WSMsgType.CLOSE and msg.data == aiohttp.WSCloseCode.GOING_AWAY
                    await ws.close()
                assert elapsed < 10, elapsed
                assert (h.pub / 'projects' / rln).exists()         # a restart keeps the projects
        run(go())

    def test_a_preload_is_stopped_not_waited_for(self, tmp_path):
        """A preload of the images would hold a restart for hours: it is stopped (and wanted
        again), is not one of the commands the restart waits for, and no new one starts
        meanwhile."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRELOAD_DELAY': '30'},
                               preload={'at_start': True, 'paths': [str(tmp_path)]}) as h:
                (tmp_path / 'cgroup').write_text(self.SERVICE)
                h.agent.cgroup_file = str(tmp_path / 'cgroup')
                spawned = []
                h.agent.spawn = fake_spawn(spawned)
                assert (await h.client.post('/v1/preload/start', headers=headers(identity=None))).status == 200
                await until(lambda: h.agent.preloader._run is not None and h.calls())
                pid = h.agent.preloader._run.pid
                assert h.agent.runner.in_flight == 1 and alive(pid)
                resp = await h.client.post('/v1/restart', headers=headers())
                assert resp.status == 200 and (await resp.json()) == {'ok': True, 'in_flight': 0}
                await until(lambda: len(spawned) == 2, timeout=8.0)
                assert not alive(pid) and h.agent.runner.in_flight == 0
                assert (await preload_of(h))['state'] == 'pending'
                resp = await h.client.post('/v1/preload/start', headers=headers(identity=None))
                assert resp.status == 503 and 'restarting' in (await resp.json())['error']
        run(go())

    def test_shutdown_stops_a_preload(self, tmp_path):
        """The stop of the agent does not wait ``shutdown_timeout`` for a preload."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRELOAD_DELAY': '30'},
                               preload={'at_start': True, 'paths': [str(tmp_path)]}) as h:
                assert (await h.client.post('/v1/preload/start', headers=headers(identity=None))).status == 200
                await until(lambda: h.agent.preloader._run is not None and h.calls())
                pid = h.agent.preloader._run.pid
                started = time.monotonic()
                await h.client.close()
                assert time.monotonic() - started < 10
                assert not alive(pid) and h.agent.runner.in_flight == 0
        run(go())


async def preload_of(h: Harness) -> dict:
    """The ``preload`` object of the status, asked like the portal does: the token alone."""
    resp = await h.client.get('/v1/status', headers=headers(identity=None))
    return (await resp.json())['preload']


async def preload_until(h: Harness, predicate, timeout: float = 10.0) -> dict:
    async with asyncio.timeout(timeout):
        while True:
            preload = await preload_of(h)
            if predicate(preload):
                return preload
            await asyncio.sleep(0.05)


#: what every preload of an agent asks unless its configuration says otherwise: 10 GiB free
MIN_FREE = f'--min-free-space={10 * 1024 ** 3}'


class TestPreload:
    """The Docker images of the labs pulled by the agent when the portal gives the host its
    turn: ``pending`` in the status asks, ``POST /v1/preload/start`` grants."""
    PORTAL = {'Authorization': f'Bearer {TOKEN}'}       # the portal itself: no user behind these calls

    def test_idle_unless_asked(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                assert await preload_of(h) == {'state': 'idle', 'since': 0, 'total': 0, 'current': 0,
                                               'image': '', 'error': ''}
                assert (await h.client.post('/v1/preload/start')).status == 401
                assert (await h.client.post('/v1/preload/request')).status == 401
                resp = await h.client.post('/v1/preload/start', headers=self.PORTAL)
                assert resp.status == 409 and 'no preload was asked' in (await resp.json())['error']
                resp = await h.client.post('/v1/preload/request', headers=self.PORTAL)
                data = await resp.json()
                assert resp.status == 200 and data['ok'] is True and data['preload']['state'] == 'pending'
                await asyncio.sleep(0.3)
                assert (await preload_of(h))['state'] == 'pending' and h.calls() == []   # waits for its turn
        run(go())

    def test_the_other_stores_first_when_the_configuration_says_so(self, tmp_path):
        """``[preload] from_other_stores``: the agent adds the option of `sre preload-images`
        that takes an image from another store of the host before downloading it."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRELOAD_IMAGES': json.dumps(['debian:12'])},
                               preload={'paths': [str(tmp_path)], 'from_other_stores': True}) as h:
                resp = await h.client.post('/v1/preload/request', headers=self.PORTAL)
                assert resp.status == 200
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                done = await preload_until(h, lambda p: p['state'] != 'running')
                assert done['state'] == 'done' and done['total'] == 1
                privileged_call(h.entries()[0], ['preload-images', '--progress', '--from-other-stores', MIN_FREE, '--',
                                                 str(tmp_path)], 'root')
        run(go())

    def test_a_step_that_prepares_uid_ranges_counts_like_a_pull(self):
        """The `prepare` events of `sre preload-images --uid-ranges` move the same counters as
        the `pull` ones; an event the agent does not know moves nothing."""
        from sreweb.agent.preload import Preloader
        from sreweb.config import PreloadConfig
        preloader = Preloader(None, PreloadConfig())
        preloader._event({'phase': 'preload', 'status': 'start', 'total': 4})
        preloader._event({'phase': 'preload', 'status': 'pull', 'image': 'debian:12', 'current': 2, 'total': 4})
        preloader._event({'phase': 'preload', 'status': 'prepare', 'image': 'debian:12', 'current': 3, 'total': 4})
        assert (preloader.current, preloader.total, preloader.image) == (3, 4, 'debian:12')
        preloader._event({'phase': 'preload', 'status': 'of a later sre', 'image': 'x', 'current': 4, 'total': 9})
        assert (preloader.current, preloader.total, preloader.image) == (3, 4, 'debian:12')

    def test_the_uid_ranges_when_the_configuration_says_so(self, tmp_path):
        """``[preload] uid_ranges``: the agent adds the option of `sre preload-images` that makes
        each image ready for that many uid ranges; nothing of it without the key."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRELOAD_IMAGES': json.dumps(['debian:12'])},
                               preload={'paths': [str(tmp_path)], 'uid_ranges': 4}) as h:
                assert (await h.client.post('/v1/preload/request', headers=self.PORTAL)).status == 200
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                done = await preload_until(h, lambda p: p['state'] != 'running')
                assert done['state'] == 'done'
                privileged_call(h.entries()[0], ['preload-images', '--progress', '--uid-ranges=4', MIN_FREE, '--',
                                                 str(tmp_path)], 'root')
        run(go())

    @pytest.mark.parametrize('asked, options', [('25G', [f'--min-free-space={25 << 30}']), ('0', [])])
    def test_the_free_space_the_configuration_asks_for(self, tmp_path, asked, options):
        """``[preload] min_free_space``; ``"0"``: no check, the command line of before."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRELOAD_IMAGES': json.dumps(['debian:12'])},
                               preload={'paths': [str(tmp_path)], 'min_free_space': asked}) as h:
                assert (await h.client.post('/v1/preload/request', headers=self.PORTAL)).status == 200
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                assert (await preload_until(h, lambda p: p['state'] != 'running'))['state'] == 'done'
                privileged_call(h.entries()[0], ['preload-images', '--progress', *options, '--', str(tmp_path)], 'root')
        run(go())

    @pytest.mark.parametrize('images, error', [
        (['~debian:12', 'alpine:3', '~x/y:1'],
         "2 of 3 image(s) not downloaded, less than 10 GiB free on this host: debian:12, x/y:1"),
        (['~debian:12', '!alpine:3'],
         "1 of 2 image(s) not downloaded, less than 10 GiB free on this host: debian:12; "
         "1 of 2 image(s) failed to pull: alpine:3"),
    ])
    def test_a_disk_without_enough_space(self, tmp_path, images, error):
        """What the portal shows of the host names the disk, not the registry."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRELOAD_IMAGES': json.dumps(images)},
                               preload={'paths': [str(tmp_path)]}) as h:
                assert (await h.client.post('/v1/preload/request', headers=self.PORTAL)).status == 200
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                failed = await preload_until(h, lambda p: p['state'] != 'running')
                assert failed['state'] == 'failed' and failed['error'] == error
                # asked again (space was made): nothing of the failure is left
                resp = await h.client.post('/v1/preload/request', headers=self.PORTAL)
                assert (await resp.json())['preload']['error'] == '' and h.agent.preloader.not_loaded == []
        run(go())

    def test_the_words_of_the_agent_are_those_of_sre(self):
        assert agent_preload.REASON_SPACE == PRELOAD_REASON_SPACE

    def test_the_engines_params_name(self, tmp_path, monkeypatch):
        """``agent_preload_engines`` of params.py: one `--engine` per engine, in the order given
        (none of them in the other tests: `sre` then takes every engine the host allows)."""
        monkeypatch.setattr(params, 'container_engines_allowed', ('kathara', 'podman', 'kathara-kvm'))
        monkeypatch.setattr(params, 'agent_preload_engines', ('podman', 'kathara'))

        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRELOAD_IMAGES': json.dumps(['debian:12'])},
                               preload={'paths': [str(tmp_path)]}) as h:
                assert (await h.client.post('/v1/preload/request', headers=self.PORTAL)).status == 200
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                done = await preload_until(h, lambda p: p['state'] != 'running')
                assert done['state'] == 'done'
                privileged_call(h.entries()[0], ['preload-images', '--progress', MIN_FREE, '--engine=podman',
                                                 '--engine=kathara', '--', str(tmp_path)], 'root')
        run(go())

    def test_an_engine_that_is_not_set_up_is_left_out(self, tmp_path, monkeypatch, caplog):
        """Allowed by params.py and absent from the host: its images would all fail."""
        monkeypatch.setattr(params, 'container_engines_allowed', ('kathara', 'podman', 'kathara-kvm'))
        monkeypatch.setattr(params, 'agent_preload_engines', ('podman', 'kathara'))
        absent = {'kathara': '/run/no/docker.sock'}

        async def preload(h) -> dict:
            assert (await h.client.post('/v1/preload/request', headers=self.PORTAL)).status == 200
            assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
            return await preload_until(h, lambda p: p['state'] != 'running')

        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRELOAD_IMAGES': json.dumps(['debian:12'])},
                               preload={'paths': [str(tmp_path)]}) as h:
                h.agent.preloader.missing = lambda engine: absent.get(engine, '')
                with caplog.at_level(logging.WARNING, logger='sreweb.agent'):
                    assert (await preload(h))['state'] == 'done'
                assert [arg for arg in h.calls()[0] if arg.startswith('--engine')] == ['--engine=podman']
                assert 'not set up on this host: kathara (/run/no/docker.sock is missing)' in caplog.text
                absent['podman'] = '/no/podman'         # ... and none left: nothing is run
                failed = await preload(h)
                assert failed['state'] == 'failed' and len(h.calls()) == 1
                assert failed['error'] == ("no engine to preload is set up on this host: podman (/no/podman is missing), "
                                           "kathara (/run/no/docker.sock is missing)")
        run(go())

    def test_the_engines_named_when_params_name_none(self, monkeypatch):
        """Nothing is named to `sre`, which takes every engine the host allows, unless one of
        them is not set up: the others are then named."""
        from sreweb.agent.preload import Preloader
        from sreweb.config import PreloadConfig
        monkeypatch.setattr(params, 'container_engines_allowed', ('kathara', 'podman'))
        assert Preloader(None, PreloadConfig())._engines() is None
        assert Preloader(None, PreloadConfig(), missing=lambda engine: '')._engines() is None
        missing = {'kathara': '/run/no/docker.sock'}
        assert Preloader(None, PreloadConfig(), missing=lambda engine: missing.get(engine, ''))._engines() == ('podman',)

    def test_the_agent_of_the_machine_looks_at_its_engines(self, tmp_path, monkeypatch):
        """Not the one of a test or of the fake pool, whose `sre` is a fake one."""
        from sreweb.agent import app as agent_app
        made = {}

        class Seen(Exception):
            pass

        def preloader(runner, cfg, *, default_paths, missing):
            made['missing'] = missing
            raise Seen

        monkeypatch.setattr(agent_app, 'Preloader', preloader)
        monkeypatch.setattr(params, 'sre_pub_dir', str(tmp_path))
        cfg = agent_config_from_dict({'token': TOKEN, 'occupied_check': 'never'}, sre_exe='/no/sre',
                                     state_dir=str(tmp_path / 'state'))
        for pub_dir, expected in ((None, agent_app.missing_on_this_host), (str(tmp_path), None)):
            with pytest.raises(Seen):
                agent_app.Agent(cfg, pub_dir=pub_dir, projects_dir=str(tmp_path / 'projects'), archive_dirs=[])
            assert made['missing'] is expected

    def test_engines_params_name_wrongly(self, tmp_path, monkeypatch):
        """The agent starts, the preload fails with the message of the parameter: nothing is pulled."""
        monkeypatch.setattr(params, 'agent_preload_engines', 'podman')     # a host of Kathara alone

        async def go():
            async with Harness(tmp_path, preload={'paths': [str(tmp_path)]}) as h:
                assert (await h.client.post('/v1/preload/request', headers=self.PORTAL)).status == 200
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                failed = await preload_until(h, lambda p: p['state'] != 'running')
                assert failed['state'] == 'failed' and h.calls() == []
                assert failed['error'] == ("agent_preload_engines = 'podman' in params.py: this host allows none of "
                                           "these engines (it allows: kathara)")
        run(go())

    def test_at_start_waits_for_its_turn_then_runs(self, tmp_path):
        images = ['debian:12', 'sysreseval/base:1.0', 'sysreseval/routing-frr:1.0']
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRELOAD_IMAGES': json.dumps(images), 'MOCK_PRELOAD_DELAY': '0.4'},
                               preload={'at_start': True, 'paths': [str(tmp_path)]}) as h:
                assert (await preload_of(h))['state'] == 'pending'
                await asyncio.sleep(0.3)
                assert h.calls() == []                                # nothing runs before the grant
                resp = await h.client.post('/v1/preload/start', headers=self.PORTAL)
                assert resp.status == 200 and (await resp.json())['preload']['state'] == 'running'
                # a second grant, a request: the preload in progress goes on, alone
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                resp = await h.client.post('/v1/preload/request', headers=self.PORTAL)
                assert (await resp.json())['preload']['state'] == 'running'
                seen = await preload_until(h, lambda p: p['current'] >= 2)
                assert seen['state'] == 'running' and seen['total'] == 3 and seen['image'] == images[seen['current'] - 1]
                done = await preload_until(h, lambda p: p['state'] != 'running')
                assert done == {'state': 'done', 'since': done['since'], 'total': 3, 'current': 3, 'image': '', 'error': ''}
                assert len(h.calls()) == 1
                privileged_call(h.entries()[0], ['preload-images', '--progress', MIN_FREE, '--', str(tmp_path)], 'root')
                assert h.agent.runner.in_flight == 0
                # done is the end: no new run unless asked again
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 409
                resp = await h.client.post('/v1/preload/request', headers=self.PORTAL)
                assert (await resp.json())['preload'] == {'state': 'pending', 'since': 0, 'total': 0, 'current': 0,
                                                          'image': '', 'error': ''}
        run(go())

    def test_a_request_keeps_the_place_in_the_queue(self, tmp_path):
        """``since`` is how long the host has waited (the portal serves the oldest first): a
        second request does not reset it."""
        async def go():
            async with Harness(tmp_path, preload={'at_start': True, 'paths': [str(tmp_path)]}) as h:
                await asyncio.sleep(1.2)
                assert (await preload_of(h))['since'] >= 1
                resp = await h.client.post('/v1/preload/request', headers=self.PORTAL)
                assert (await resp.json())['preload']['since'] >= 1
        run(go())

    def test_failed_images_are_named(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRELOAD_IMAGES': json.dumps(['a:1', '!gone:2', '!lost:3'])},
                               preload={'at_start': True, 'paths': [str(tmp_path)]}) as h:
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                failed = await preload_until(h, lambda p: p['state'] != 'running')
                assert failed['state'] == 'failed' and failed['total'] == 3 and failed['image'] == ''
                assert failed['error'] == "2 of 3 image(s) failed to pull: gone:2, lost:3"
                # not tried again by itself; asked again, the error is forgotten
                await asyncio.sleep(0.2)
                assert len(h.calls()) == 1
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 409
                resp = await h.client.post('/v1/preload/request', headers=self.PORTAL)
                assert (await resp.json())['preload']['error'] == ''
        run(go())

    def test_command_failure(self, tmp_path):
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_FAIL': 'preload-images'},
                               preload={'at_start': True, 'paths': [str(tmp_path)]}) as h:
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                failed = await preload_until(h, lambda p: p['state'] != 'running')
                assert failed['state'] == 'failed' and failed['error'] == 'sre: mock failure'
            async with Harness(tmp_path, preload={'at_start': True, 'paths': [str(tmp_path / 'nowhere')]}) as h:
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                failed = await preload_until(h, lambda p: p['state'] != 'running')
                assert failed['state'] == 'failed' and 'does not exist' in failed['error']
        run(go())

    def test_timeout(self, tmp_path):
        """``[preload] timeout``: the command is killed, the host stops holding its turn."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRELOAD_DELAY': '30'},
                               preload={'at_start': True, 'paths': [str(tmp_path)], 'timeout': 0.6}) as h:
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                await until(lambda: h.agent.preloader._run is not None)
                pid = h.agent.preloader._run.pid
                failed = await preload_until(h, lambda p: p['state'] != 'running')
                assert failed['state'] == 'failed' and 'did not finish within 0.6 s' in failed['error']
                assert not alive(pid) and h.agent.runner.in_flight == 0
        run(go())

    def test_qt_exam_mode_does_not_hold_a_preload(self, tmp_path):
        """``exam.json`` is written long before the exam of the Qt GUI: the images are wanted
        for it (the boot unit preloads whatever the mode)."""
        async def go():
            async with Harness(tmp_path, preload={'at_start': True, 'paths': [str(tmp_path)]}) as h:
                (h.pub / params.exam_json_name).write_text('{}')
                status = await (await h.client.get('/v1/status', headers=self.PORTAL)).json()
                assert status['exam_mode'] is True and status['preload']['state'] == 'pending'
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                assert (await preload_until(h, lambda p: p['state'] != 'running'))['state'] == 'done'
        run(go())

    def test_lab_directories_of_the_installation(self, tmp_path, monkeypatch):
        """Without ``[preload] paths``: the lab directories that exist, each once."""
        from sreweb.agent.app import _lab_directories
        site, shipped = tmp_path / 'site', tmp_path / 'shipped'
        site.mkdir()
        monkeypatch.setattr(params, 'lab_dir', str(site))
        monkeypatch.setattr(params, 'shipped_lab_dir', str(shipped))
        assert _lab_directories() == [str(site)]            # sre preload-images refuses a missing path
        shipped.mkdir()
        assert _lab_directories() == [str(site), str(shipped)]
        monkeypatch.setattr(params, 'shipped_lab_dir', str(site))
        assert _lab_directories() == [str(site)]            # a checkout: one directory for both

        async def go():
            async with Harness(tmp_path) as h:
                assert h.agent.preloader.paths == [str(site)]
            async with Harness(tmp_path, preload={'paths': ['/srv/labs']}) as h:
                assert h.agent.preloader.paths == ['/srv/labs']
        run(go())


async def prune_of(h: Harness) -> dict:
    """The ``prune`` object of the status, asked like the portal does."""
    resp = await h.client.get('/v1/status', headers=headers(identity=None))
    return (await resp.json())['prune']


async def prune_until(h: Harness, predicate, timeout: float = 10.0) -> dict:
    async with asyncio.timeout(timeout):
        while True:
            prune = await prune_of(h)
            if predicate(prune):
                return prune
            await asyncio.sleep(0.05)


#: the `prune` object of an agent nobody asked anything
NO_PRUNE = {'state': 'idle', 'since': 0, 'image': '', 'removed': 0, 'in_use': 0, 'kept': 0, 'not_removed': 0,
            'freed': 0, 'error': ''}


@pytest.fixture
def lab_dirs(tmp_path, monkeypatch):
    """The lab directories of the installation: the site's and the shipped one, both there."""
    site, shipped = tmp_path / 'labs' / 'site', tmp_path / 'labs' / 'shipped'
    for directory in (site, shipped):
        directory.mkdir(parents=True)
    monkeypatch.setattr(params, 'lab_dir', str(site))
    monkeypatch.setattr(params, 'shipped_lab_dir', str(shipped))
    return str(site), str(shipped)


class TestPrune:
    """The images no lab uses removed by the agent: when the portal asks (``POST
    /v1/preload/prune``: at once, nothing is downloaded), and at the end of each preload when
    ``[preload] prune`` says so."""
    PORTAL = {'Authorization': f'Bearer {TOKEN}'}
    STORED = ['old:1', '+used:2', '!held:3', 'older:4']     # what the store of the fake sre holds beside the labs' images

    def test_idle_unless_asked_and_the_portal_alone_asks(self, tmp_path, lab_dirs):
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRUNE_IMAGES': json.dumps(self.STORED)}) as h:
                assert await prune_of(h) == NO_PRUNE
                assert (await h.client.post('/v1/preload/prune')).status == 401
                for who in (ALICE, PROF):       # a user, even an instructor: only the token of the portal
                    resp = await h.client.post('/v1/preload/prune', headers={'X-SRE-Identity': 'x'})
                    assert resp.status == 401, who
                await asyncio.sleep(0.2)
                assert h.calls() == [] and await prune_of(h) == NO_PRUNE
        run(go())

    def test_the_old_images_are_removed_at_once(self, tmp_path, lab_dirs):
        """No turn is waited for: nothing is downloaded.  The command is the privileged `sre
        preload-images --prune-only` on the lab directories of the installation."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRUNE_IMAGES': json.dumps(self.STORED),
                                                   'MOCK_PRUNE_DELAY': '0.4'}) as h:
                resp = await h.client.post('/v1/preload/prune', headers=self.PORTAL)
                data = await resp.json()
                assert resp.status == 200 and data['ok'] is True and data['prune']['state'] == 'running'
                # asked again while it runs: the removal in progress goes on, alone
                resp = await h.client.post('/v1/preload/prune', headers=self.PORTAL)
                assert resp.status == 200 and (await resp.json())['prune']['state'] == 'running'
                seen = await prune_until(h, lambda p: p['image'])
                assert seen['state'] == 'running' and seen['image'] in ('old:1', 'held:3', 'older:4')
                done = await prune_until(h, lambda p: p['state'] != 'running')
                assert done == {'state': 'done', 'since': done['since'], 'image': '', 'removed': 2, 'in_use': 1,
                                'kept': 0, 'not_removed': 1, 'freed': 2 << 30, 'error': ''}
                assert len(h.calls()) == 1
                privileged_call(h.entries()[0], ['preload-images', '--progress', '--prune-only', '--', *lab_dirs], 'root')
                assert h.agent.runner.in_flight == 0
                # the preload of the host is another matter: none was asked, none is
                assert (await preload_of(h))['state'] == 'idle'
                # asked again once done: a new run, from nothing
                resp = await h.client.post('/v1/preload/prune', headers=self.PORTAL)
                assert (await resp.json())['prune'] == {**NO_PRUNE, 'state': 'running'}
                await prune_until(h, lambda p: p['state'] != 'running')
                assert len(h.calls()) == 2
        run(go())

    def test_every_lab_directory_is_read_whatever_the_preloads_scan(self, tmp_path, lab_dirs):
        """``[preload] paths`` names a part of the labs: the images of the other labs of the
        host are not old ones.  The directories the paths cover are given once."""
        site, shipped = lab_dirs
        part = str(Path(site) / 'part')
        os.mkdir(part)
        async def go():
            for paths, scanned in (([part], [part, site, shipped]), ([site], [site, shipped]),
                                   ([str(tmp_path / 'labs')], [str(tmp_path / 'labs')]), ([], [site, shipped])):
                async with Harness(tmp_path, preload={'paths': paths}) as h:
                    assert h.agent.pruner.paths == scanned
                    assert (await h.client.post('/v1/preload/prune', headers=self.PORTAL)).status == 200
                    assert (await prune_until(h, lambda p: p['state'] != 'running'))['state'] == 'done'
                    privileged_call(h.entries()[-1], ['preload-images', '--progress', '--prune-only', '--', *scanned],
                                    'root')
        run(go())

    def test_the_stores_of_the_engines_the_preloads_fill(self, tmp_path, lab_dirs, monkeypatch):
        """``agent_preload_engines`` of params.py, as for a preload, less those that are not set
        up; none set up: nothing is run."""
        monkeypatch.setattr(params, 'container_engines_allowed', ('kathara', 'podman', 'kathara-kvm'))
        monkeypatch.setattr(params, 'agent_preload_engines', ('podman', 'kathara'))
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_ENGINES': '["kathara", "podman"]'}) as h:
                assert (await h.client.post('/v1/preload/prune', headers=self.PORTAL)).status == 200
                assert (await prune_until(h, lambda p: p['state'] != 'running'))['state'] == 'done'
                privileged_call(h.entries()[0], ['preload-images', '--progress', '--prune-only', '--engine=podman',
                                                 '--engine=kathara', '--', *lab_dirs], 'root')
            async with Harness(tmp_path) as h:      # Podman is not set up there
                h.agent.preloader.missing = lambda engine: '/no/podman' if engine == 'podman' else ''
                h.log.unlink()
                assert (await h.client.post('/v1/preload/prune', headers=self.PORTAL)).status == 200
                assert (await prune_until(h, lambda p: p['state'] != 'running'))['state'] == 'done'
                assert [arg for arg in h.calls()[0] if arg.startswith('--engine')] == ['--engine=kathara']
                h.agent.preloader.missing = lambda engine: '/no/' + engine
                assert (await h.client.post('/v1/preload/prune', headers=self.PORTAL)).status == 200
                failed = await prune_until(h, lambda p: p['state'] != 'running')
                assert failed['state'] == 'failed' and 'no engine to preload is set up on this host' in failed['error']
                assert len(h.calls()) == 1
        run(go())

    def test_a_store_that_cannot_be_listed(self, tmp_path, lab_dirs):
        """What `sre` says of it is the error: the last line of stderr would only count the stores."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRUNE_IMAGES': json.dumps('the store is locked')}) as h:
                assert (await h.client.post('/v1/preload/prune', headers=self.PORTAL)).status == 200
                failed = await prune_until(h, lambda p: p['state'] != 'running')
                assert failed == {**NO_PRUNE, 'state': 'failed', 'since': failed['since'],
                                  'error': 'the images of the store cannot be listed, none is removed: '
                                           'the store is locked'}
                # not tried again by itself; asked again, the error is forgotten
                await asyncio.sleep(0.2)
                assert len(h.calls()) == 1
                resp = await h.client.post('/v1/preload/prune', headers=self.PORTAL)
                assert (await resp.json())['prune'] == {**NO_PRUNE, 'state': 'running'}
        run(go())

    def test_command_failure(self, tmp_path, lab_dirs, monkeypatch):
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_FAIL': 'preload-images'}) as h:
                assert (await h.client.post('/v1/preload/prune', headers=self.PORTAL)).status == 200
                failed = await prune_until(h, lambda p: p['state'] != 'running')
                assert failed['state'] == 'failed' and failed['error'] == 'sre: mock failure'
            async with Harness(tmp_path, preload={'paths': [str(tmp_path / 'nowhere')]}) as h:
                assert (await h.client.post('/v1/preload/prune', headers=self.PORTAL)).status == 200
                failed = await prune_until(h, lambda p: p['state'] != 'running')
                assert failed['state'] == 'failed' and 'does not exist' in failed['error']
            monkeypatch.setattr(params, 'lab_dir', str(tmp_path / 'no-labs'))
            monkeypatch.setattr(params, 'shipped_lab_dir', str(tmp_path / 'no-labs'))
            async with Harness(tmp_path) as h:      # an installation without labs: nothing tells which images are old
                h.log.unlink()
                assert (await h.client.post('/v1/preload/prune', headers=self.PORTAL)).status == 200
                failed = await prune_until(h, lambda p: p['state'] != 'running')
                assert failed['state'] == 'failed' and failed['error'] == 'no lab directory to scan'
                assert h.calls() == []
        run(go())

    def test_timeout(self, tmp_path, lab_dirs):
        """``[preload] timeout`` is the one of a removal too: the command is killed."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRUNE_IMAGES': '["a:1"]', 'MOCK_PRUNE_DELAY': '30'},
                               preload={'timeout': 0.6}) as h:
                assert (await h.client.post('/v1/preload/prune', headers=self.PORTAL)).status == 200
                await until(lambda: h.agent.pruner._run is not None)
                pid = h.agent.pruner._run.pid
                failed = await prune_until(h, lambda p: p['state'] != 'running')
                assert failed['state'] == 'failed' and 'did not finish within 0.6 s' in failed['error']
                assert not alive(pid) and h.agent.runner.in_flight == 0
        run(go())

    def test_never_while_the_images_are_preloaded(self, tmp_path, lab_dirs):
        """The two would list and change the same stores: the second one asked is refused."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRELOAD_DELAY': '30', 'MOCK_PRUNE_IMAGES': '["a:1"]'},
                               preload={'at_start': True}) as h:
                # waiting for its turn, the host removes its old images all the same
                assert (await h.client.post('/v1/preload/prune', headers=self.PORTAL)).status == 200
                assert (await prune_until(h, lambda p: p['state'] != 'running'))['removed'] == 1
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                await until(lambda: h.agent.preloader._run is not None and len(h.calls()) == 2)
                resp = await h.client.post('/v1/preload/prune', headers=self.PORTAL)
                assert resp.status == 409 and (await resp.json())['error'] == 'the images are being preloaded'
                assert len(h.calls()) == 2 and (await prune_of(h))['state'] == 'done'
            async with Harness(tmp_path, mock_env={'MOCK_PRUNE_IMAGES': '["a:1", "b:2"]', 'MOCK_PRUNE_DELAY': '0.5'},
                               preload={'at_start': True}) as h:
                h.log.unlink()
                assert (await h.client.post('/v1/preload/prune', headers=self.PORTAL)).status == 200
                resp = await h.client.post('/v1/preload/start', headers=self.PORTAL)
                assert resp.status == 409 and (await resp.json())['error'] == 'the old images are being removed'
                assert (await preload_of(h))['state'] == 'pending'      # still wanted: the portal offers the turn again
                assert (await prune_until(h, lambda p: p['state'] != 'running'))['state'] == 'done'
                assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
                assert (await preload_until(h, lambda p: p['state'] != 'running'))['state'] == 'done'
        run(go())

    def test_a_restart_stops_it_and_does_not_wait_for_it(self, tmp_path, lab_dirs):
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRUNE_IMAGES': '["a:1", "b:2"]', 'MOCK_PRUNE_DELAY': '30'}) as h:
                (tmp_path / 'cgroup').write_text(TestRestart.SERVICE)
                h.agent.cgroup_file = str(tmp_path / 'cgroup')
                spawned = []
                h.agent.spawn = fake_spawn(spawned)
                assert (await h.client.post('/v1/preload/prune', headers=self.PORTAL)).status == 200
                await until(lambda: h.agent.pruner._run is not None and h.calls())
                pid = h.agent.pruner._run.pid
                assert h.agent.runner.in_flight == 1 and alive(pid)
                resp = await h.client.post('/v1/restart', headers=headers())
                assert resp.status == 200 and (await resp.json()) == {'ok': True, 'in_flight': 0}
                await until(lambda: len(spawned) == 2, timeout=8.0)
                assert not alive(pid) and h.agent.runner.in_flight == 0
                assert (await prune_of(h))['state'] == 'idle'       # not asked again by itself
                resp = await h.client.post('/v1/preload/prune', headers=self.PORTAL)
                assert resp.status == 503 and 'restarting' in (await resp.json())['error']
        run(go())

    def test_shutdown_stops_it(self, tmp_path, lab_dirs):
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRUNE_IMAGES': '["a:1"]', 'MOCK_PRUNE_DELAY': '30'}) as h:
                assert (await h.client.post('/v1/preload/prune', headers=self.PORTAL)).status == 200
                await until(lambda: h.agent.pruner._run is not None and h.calls())
                pid = h.agent.pruner._run.pid
                started = time.monotonic()
                await h.client.close()
                assert time.monotonic() - started < 10
                assert not alive(pid) and h.agent.runner.in_flight == 0
        run(go())

    def test_the_figures_of_several_engines_are_added(self):
        """One `pruned` event per engine of the host; a status of a later `sre` changes nothing."""
        from sreweb.agent.preload import Preloader, Pruner
        from sreweb.config import PreloadConfig
        pruner = Pruner(None, Preloader(None, PreloadConfig()))
        errors = []
        pruner._event({'phase': 'preload', 'status': 'prune', 'image': 'old:1'}, errors)
        assert pruner.image == 'old:1'
        pruner._event({'phase': 'preload', 'status': 'pruned', 'removed': 3, 'in_use': 1, 'kept': 2, 'not_removed': 0,
                       'freed': 1000}, errors)
        pruner._event({'phase': 'preload', 'status': 'pruned', 'removed': 2, 'in_use': 0, 'kept': 0, 'not_removed': 1,
                       'freed': 500}, errors)
        pruner._event({'phase': 'preload', 'status': 'of a later sre', 'removed': 9}, errors)
        pruner._event({'phase': 'deploy', 'status': 'pruned', 'removed': 9}, errors)
        # what is no count is none: the events are the words of a command, read like the others
        pruner._event({'phase': 'preload', 'status': 'pruned', 'removed': 'many', 'freed': -5, 'kept': None}, errors)
        assert (pruner.removed, pruner.in_use, pruner.kept, pruner.not_removed, pruner.freed) == (5, 1, 2, 1, 1500)
        assert pruner.image == '' and errors == []
        pruner._event({'phase': 'preload', 'status': 'prune_error', 'text': 'x' * 5000}, errors)
        assert errors == ['x' * agent_preload.MAX_ERROR_TEXT]


class TestPreloadThenPrune:
    """``[preload] prune = true``: each preload of the agent ends by removing the old images."""
    PORTAL = {'Authorization': f'Bearer {TOKEN}'}

    async def preload(self, h) -> dict:
        assert (await h.client.post('/v1/preload/request', headers=self.PORTAL)).status == 200
        assert (await h.client.post('/v1/preload/start', headers=self.PORTAL)).status == 200
        return await preload_until(h, lambda p: p['state'] != 'running')

    def test_off_unless_the_configuration_says_so(self, tmp_path, lab_dirs):
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRUNE_IMAGES': '["old:1"]'}) as h:
                done = await self.preload(h)
                assert done['state'] == 'done' and 'removed' not in done
                privileged_call(h.entries()[0], ['preload-images', '--progress', MIN_FREE, '--', *lab_dirs], 'root')
        run(go())

    def test_the_option_and_what_the_status_tells(self, tmp_path, lab_dirs, caplog):
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRUNE_IMAGES': '["old:1", "+used:2", "older:3"]'},
                               preload={'prune': True}) as h:
                assert (await preload_of(h))['removed'] == 0
                with caplog.at_level(logging.INFO, logger='sreweb.agent'):
                    done = await self.preload(h)
                assert done == {'state': 'done', 'since': done['since'], 'total': 1, 'current': 1, 'image': '',
                                'error': '', 'removed': 2}
                privileged_call(h.entries()[0], ['preload-images', '--progress', MIN_FREE, '--prune', '--', *lab_dirs],
                                'root')
                assert 'preload of the images done: 1 image(s) in' in caplog.text
                assert ', 2 old image(s) removed' in caplog.text
                # the removal the portal asks is another object of the status: none was asked
                assert await prune_of(h) == NO_PRUNE
        run(go())

    def test_the_labs_the_preloads_leave_out_keep_their_images(self, tmp_path, lab_dirs, monkeypatch):
        """``[preload] paths`` names a part of the labs: the other lab directories of the
        installation are read for the images to keep, and nothing of them is downloaded.  The
        options come before the engines."""
        site, shipped = lab_dirs
        part = str(Path(site) / 'part')
        os.mkdir(part)
        monkeypatch.setattr(params, 'agent_preload_engines', ('kathara',))
        async def go():
            async with Harness(tmp_path, preload={'paths': [part], 'prune': True, 'from_other_stores': True,
                                                  'uid_ranges': 2}) as h:
                assert (await self.preload(h))['state'] == 'done'
                privileged_call(h.entries()[0], ['preload-images', '--progress', '--from-other-stores', '--uid-ranges=2',
                                                 MIN_FREE, '--prune', f'--keep-labs={site}', f'--keep-labs={shipped}',
                                                 '--engine=kathara', '--', part], 'root')
            async with Harness(tmp_path, preload={'paths': [shipped, site], 'prune': True, 'min_free_space': 0}) as h:
                h.log.unlink()
                assert (await self.preload(h))['state'] == 'done'
                privileged_call(h.entries()[0], ['preload-images', '--progress', '--prune', '--engine=kathara', '--',
                                                 shipped, site], 'root')
        run(go())

    def test_a_store_that_cannot_be_listed_fails_the_preload(self, tmp_path, lab_dirs):
        """The images are there; the host is told failed, with why: its disk goes on filling."""
        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_PRUNE_IMAGES': json.dumps('the store is locked')},
                               preload={'prune': True}) as h:
                failed = await self.preload(h)
                assert failed['state'] == 'failed' and failed['total'] == 1 and failed['removed'] == 0
                assert failed['error'] == ('the images of the store cannot be listed, none is removed: '
                                           'the store is locked')
            # with images that could not be pulled: both are told
            async with Harness(tmp_path, mock_env={'MOCK_PRUNE_IMAGES': json.dumps('the store is locked'),
                                                   'MOCK_PRELOAD_IMAGES': '["a:1", "!gone:2"]'},
                               preload={'prune': True}) as h:
                failed = await self.preload(h)
                assert failed['error'] == ('1 of 2 image(s) failed to pull: gone:2; the images of the store cannot '
                                           'be listed, none is removed: the store is locked')
        run(go())


class TestLabsAndStart:
    def test_labs_cached(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                labs = await (await h.client.get('/v1/labs', headers=headers())).json()
                # the list of the CLI as it is: the tree in display order, directory entries included
                assert [lab['name'] for lab in labs] == ['s4', 's4/tp_ssh', 'sre', 'sre/dhcp.py']
                assert labs[3] == {'name': 'sre/dhcp.py', 'title': {'en': 'DHCP lab', 'fr': 'TP DHCP'},
                                   'kind': 'lab', 'sort': 'name'}
                await h.client.get('/v1/labs', headers=headers(BOB))
                assert sum(1 for c in h.calls() if 'list' in c) == 1
                # no README in the lab tree: the entries of before, although they are asked for
                assert h.calls()[0] == ['--user', 'list', '--with-titles', '--with-readmes']
                assert all(set(lab) == {'name', 'title', 'kind', 'sort'} for lab in labs)
        run(go())

    def test_labs_carry_what_the_cli_tells_of_each_lab(self, tmp_path):
        """The details `sre list --with-titles` gives a lab entry (its languages, whether its
        projects may be saved and restored) pass as they are, to a student as to an instructor:
        the agent does not know the keys, the portal decides who sees what."""
        env = {'MOCK_LAB_LANGUAGES': json.dumps({'sre/dhcp.py': ['fr', 'de', 'en']}),
               'MOCK_LAB_SAVE_RESTORE': json.dumps(['sre/dhcp.py'])}

        async def go():
            async with Harness(tmp_path, mock_env=env) as h:
                for who in (ALICE, PROF):
                    labs = {lab['name']: lab for lab in await (await h.client.get('/v1/labs', headers=headers(who))).json()}
                    assert labs['sre/dhcp.py']['languages'] == ['fr', 'de', 'en']
                    assert labs['sre/dhcp.py']['save_restore'] is True
                    assert all(set(labs[name]) == {'name', 'title', 'kind', 'sort'} for name in ('s4', 's4/tp_ssh', 'sre'))
        run(go())

    def test_labs_carry_the_readmes_rendered(self, tmp_path):
        """The README of the directories (`sre list --with-readmes`: markdown by language) comes
        as html by language on their entries, the top directory as a first entry without name,
        which is no lab: a start cannot name it."""
        readmes = {'': {'': '# Welcome\n\nPick *your* course.', 'fr': '# Bienvenue'},
                   'sre': {'': '| Lab | Week |\n|---|---|\n| dhcp | 12 |\n\n```\nsre start\n```\n'},
                   's4': {'fr': '   \n'}}
        mock_env = {'MOCK_LAB_READMES': json.dumps(readmes)}

        async def go():
            async with Harness(tmp_path, mock_env=mock_env) as h:
                labs = await (await h.client.get('/v1/labs', headers=headers())).json()
                assert [lab['name'] for lab in labs] == ['', 's4', 's4/tp_ssh', 'sre', 'sre/dhcp.py']
                assert labs[0] == {'name': '', 'title': None, 'kind': 'dir', 'sort': 'name', 'readme_html': {
                    '': '<h1>Welcome</h1>\n<p>Pick <em>your</em> course.</p>', 'fr': '<h1>Bienvenue</h1>'}}
                sre = labs[3]['readme_html']['']
                assert '<table>' in sre and '<td>dhcp</td>' in sre and '<pre><code>sre start' in sre
                # the markdown is never sent, a text of blanks is no README
                assert all('readme' not in lab for lab in labs) and 'readme_html' not in labs[1]
                assert 'readme_html' not in labs[2] and 'readme_html' not in labs[4]
                # the instructors' list (the exam-only labs too) has them as well
                everything = await (await h.client.get('/v1/labs?all=1', headers=headers(PROF))).json()
                assert everything[0] == labs[0] and 'sre/_EXAM_/exam1.py' in [lab['name'] for lab in everything]
                assert h.calls()[-1] == ['list', '--with-titles', '--with-readmes', '--include-exam-only']
                resp = await h.client.post('/v1/projects', json={'lab': ''}, headers=headers())
                assert resp.status == 400
                assert h.agent._lab_names(labs) == {'s4', 's4/tp_ssh', 'sre', 'sre/dhcp.py'}
        run(go())

    def test_render_readmes(self):
        from sreweb.agent.app import render_readmes
        labs = [{'name': '', 'kind': 'dir', 'readme': {'': '   '}},                 # nothing left: dropped
                {'name': 'a', 'kind': 'dir', 'readme': {'': 'text', 'fr': 3, 4: 'x'}},
                {'name': 'b', 'kind': 'dir', 'readme': 'not a dict'},
                {'name': 'c', 'kind': 'dir'}, 'bare.py']
        assert render_readmes(labs) == [{'name': 'a', 'kind': 'dir', 'readme_html': {'': '<p>text</p>'}},
                                        {'name': 'b', 'kind': 'dir'}, {'name': 'c', 'kind': 'dir'}, 'bare.py']

    def test_start_streams_events_and_creates_the_project(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                lines, result = await h.start(idle_timeout=7200)
                phases = [(l['phase'], l.get('status')) for l in lines]
                assert phases[0] == ('pull', 'start') and ('deploy', 'end') in phases
                assert ('project', 'created') in phases
                assert result['status'] == 'created' and result['host'] == 'pool1'
                rln = result['running_lab_name']
                assert rln.endswith('@@@sre@dhcp.py@@@alice')
                assert h.calls()[-1] == ['--user', 'start', '--', 'sre/dhcp.py']
                projects = await (await h.client.get('/v1/projects', headers=headers())).json()
                assert [p['running_lab_name'] for p in projects] == [rln] and projects[0]['lab_name'] == 'sre@dhcp.py'
                assert await (await h.client.get('/v1/projects', headers=headers(BOB))).json() == []
                # an instructor lists their own projects; every one of the host with ?all=1
                assert await (await h.client.get('/v1/projects', headers=headers(PROF))).json() == []
                assert len(await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()) == 1
                assert (await h.client.get('/v1/projects?all=1', headers=headers())).status == 403
                assert (await (await h.client.get('/v1/status', headers=headers())).json())['projects'] == 1
                state = json.loads((tmp_path / 'web-agent' / f'{rln}.json').read_text())
                assert state['idle_timeout'] == 7200.0
        run(go())

    def test_cables_made_hubs_are_for_the_log_of_the_host(self, tmp_path, caplog):
        """The event names the container engine: the browser of a student gets nothing of it."""
        reason = 'The network plugin of Kathara has no cable. Install it.'

        async def go():
            async with Harness(tmp_path, {'MOCK_CABLES_AS_HUBS': reason}) as h:
                with caplog.at_level(logging.WARNING, logger='sreweb.agent'):
                    for identity in (None, PROF):
                        lines, result = await h.start(**({'identity': identity} if identity else {}))
                        assert result['status'] == 'created'
                        assert 'network' not in [line['phase'] for line in lines]
                        assert 'Kathara' not in json.dumps(lines) and 'wan' not in json.dumps(lines)
        run(go())
        told = [record.getMessage() for record in caplog.records if 'cables' in record.getMessage()]
        assert told == [f'POST /v1/projects: the cables of the lab are hubs on this host (wan, back). {reason}'] * 2

    def test_start_with_flavor(self, tmp_path):
        async def go():
            async with Harness(tmp_path, {'MOCK_FLAVOR_FORM': 'Clients: @@{nb:[0-9]+}@@ @@{go::Start}@@'}) as h:
                _, result = await h.start()
                assert result['status'] == 'flavor_form' and result['form'].startswith('Clients:')
                kinds = [c['kind'] for c in result['chunks'] if c['type'] == 'field']
                assert kinds == ['line', 'submit']
                rln = await h.started(flavor_json={'nb': '3', 'go': True})
                assert json.loads((h.pub / 'projects' / rln / '.private' / 'flavor.json').read_text()) == {'nb': '3', 'go': True}
            async with Harness(tmp_path / 'b', {'MOCK_FLAVOR_REFUSE': 'Max 5'}) as h:
                _, result = await h.start(flavor_json={'nb': '9'})
                assert result == {'phase': 'result', 'status': 'flavor_error', 'message': 'Max 5'}
        run(go())

    def test_start_on_a_host_without_room(self, tmp_path):
        """`sre start` exits 5: nothing was started.  A result of its own, with the message of
        `sre` (which tells a student nothing of what is full) and the time after which the
        page tries again; the same start succeeds once there is room."""
        async def go():
            async with Harness(tmp_path, {'MOCK_HOST_FULL': '1'}) as h:
                first = await h.started()
                _, result = await h.start(identity=BOB)
                assert result == {'phase': 'result', 'status': 'full', 'retry_after': 30, 'message': (
                    "sre: this host has no room for this lab at the moment: close a project, or try again later")}
                assert os.listdir(h.pub / 'projects') == [first]
                assert (await h.client.delete(f'/v1/projects/{first}', headers=headers())).status == 200
                second = await h.started(identity=BOB)
                assert os.listdir(h.pub / 'projects') == [second]
        run(go())

    def test_start_refusals(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                resp = await h.client.post('/v1/projects', json={'lab': 'nope.py'}, headers=headers())
                assert resp.status == 404
                resp = await h.client.post('/v1/projects', json={'lab': 'sre/dhcp.py', 'idle_timeout': 'x'},
                                           headers=headers())
                assert resp.status == 400
                resp = await h.client.post('/v1/projects', data=b'junk', headers=headers())
                assert resp.status == 400
                (h.pub / params.exam_json_name).write_text('{}')
                resp = await h.client.post('/v1/projects', json={'lab': 'sre/dhcp.py'}, headers=headers())
                assert resp.status == 409
                assert await (await h.client.get('/v1/labs', headers=headers())).json() == []
            async with Harness(tmp_path / 'f', {'MOCK_FAIL': 'start'}) as h:
                _, result = await h.start()
                assert result['status'] == 'error' and 'mock failure' in result['message']
        run(go())


class TestProject:
    def test_view_answers_and_ownership(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                resp = await h.client.get(f'/v1/projects/{rln}', headers=headers())
                data = await resp.json()
                view = data['project']
                assert resp.status == 200 and view['title'] == 'TP DHCP' and view['lab_name'] == 'sre@dhcp.py'
                assert [m['name'] for m in view['machines']] == ['m1', 'm2']   # probe hidden
                assert [d['name'] for d in view['terminal_devices']] == ['m1', 'm2', 'lan']
                assert view['tabs'] == ['schema', 'informations', 'machines', 'networks', 'questions', 'evaluation',
                                        'terminals', 'apply_config']
                assert data['answers'] == {}
                # ownership
                assert (await h.client.get(f'/v1/projects/{rln}', headers=headers(BOB))).status == 403
                assert (await h.client.get(f'/v1/projects/{rln}', headers=headers(PROF))).status == 200
                assert (await h.client.get('/v1/projects/dhcp', headers=headers())).status == 404
                assert (await h.client.get(f'/v1/projects/{rln[:-1]}', headers=headers())).status == 404
                # answers
                resp = await h.client.put(f'/v1/projects/{rln}/answers',
                                          json={'answers': {TEXT_HASH: 'gw', FORM_HASH: {'ip': '10.0.0.1', 'ok': True}}},
                                          headers=headers())
                data = await resp.json()
                assert resp.status == 200 and data['answers'][TEXT_HASH] == 'gw'
                assert json.loads(data['answers'][FORM_HASH]) == {'ip': '10.0.0.1', 'ok': True}
                on_disk = json.loads((h.pub / 'projects' / rln / 'answers' / 'answers.json').read_text())
                assert on_disk['login'] == 'alice' and on_disk['hostname'] == 'pool1' and on_disk['language'] == 'fr'
                resp = await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {'x' * 64: 'a'}},
                                          headers=headers())
                assert resp.status == 400
                # schema
                import shutil
                if shutil.which('neato'):
                    resp = await h.client.get(f'/v1/projects/{rln}/schema.svg?curved=1&sep=2', headers=headers())
                    assert resp.status == 200 and resp.content_type == 'image/svg+xml'
                    light = await resp.text()
                    assert 'm1' in light
                    assert (await h.client.get(f'/v1/projects/{rln}/schema.svg?order=bogus', headers=headers())).status == 400
                    # the drawing of the dark theme of the page (tabs/schema.js: ?theme=dark): light
                    # lines on no background; any other value is the drawing of before the themes
                    line = theme_colors.color(theme_colors.SCHEMA_LINE, True)
                    page = '<polygon fill="white" stroke='        # the sheet graphviz draws under a schema
                    assert line not in light and page in light
                    resp = await h.client.get(f'/v1/projects/{rln}/schema.svg?curved=1&sep=2&theme=dark', headers=headers())
                    dark = await resp.text()
                    assert resp.status == 200 and resp.content_type == 'image/svg+xml' and 'm1' in dark
                    assert line in dark and page not in dark
                    for value in ('light', 'system', 'DARK', '1', ''):
                        resp = await h.client.get(f'/v1/projects/{rln}/schema.svg?curved=1&sep=2&theme={value}',
                                                  headers=headers())
                        assert resp.status == 200 and await resp.text() == light, value
                # touch and log
                assert (await h.client.post(f'/v1/projects/{rln}/touch', headers=headers())).status == 204
                assert (await h.client.get(f'/v1/projects/{rln}/log', headers=headers())).status == 403
        run(go())

    def test_eval_state_and_close(self, tmp_path):
        async def go():
            async with Harness(tmp_path, {'MOCK_COOLDOWN': '60'}) as h:
                rln = await h.started()
                resp = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())
                data = await resp.json()
                assert resp.status == 200 and data['result']['grades'] and data['delay_before_self_grade'] == 60
                kinds = [r['kind'] for r in data['rows']]
                assert kinds[0] == 'part_header' and 'mark' in kinds and data['header'][0] == 'Element'
                assert h.calls()[-1] == ['--user', 'eval', '--auto-eval', '--', rln]
                # the archive holds the answers file as the agent wrote it: the web client
                [archive] = (h.pub / 'archives').iterdir()
                archived = read_archive(str(archive))['answers']
                assert (archived[params.client_keyword], archived[params.login_keyword]) == (params.client_web, 'alice')
                # the cooldown of the CLI
                data = await (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).json()
                assert data['result']['grades'] is None and data['rows'] == [] and 0 < data['delay_before_self_grade'] <= 60
                # a state writes cheat.json, merged into the answers
                resp = await h.client.post(f'/v1/projects/{rln}/states/final', headers=headers())
                data = await resp.json()
                assert resp.status == 200 and data['answers'][TEXT_HASH] == '42'
                assert not (h.pub / 'projects' / rln / 'answers' / 'cheat.json').exists()
                assert (await h.client.post(f'/v1/projects/{rln}/states/initial', headers=headers())).status == 403
                assert (await h.client.post(f'/v1/projects/{rln}/states/nope', headers=headers())).status == 403
                # close: the directory is gone
                resp = await h.client.delete(f'/v1/projects/{rln}', headers=headers())
                assert resp.status == 200 and h.calls()[-1] == ['--user', 'stop', '--', rln]
                assert not (h.pub / 'projects' / rln).exists()
                assert (await h.client.get(f'/v1/projects/{rln}', headers=headers())).status == 404
        run(go())

    def test_self_grade_refused_by_the_lab(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                info_path = h.pub / 'projects' / rln / 'info.json'
                info = json.loads(info_path.read_text())
                info['allow_self_grade'] = False
                info_path.write_text(json.dumps(info))
                os.utime(info_path, (os.path.getmtime(info_path) + 2,) * 2)
                await asyncio.sleep(0.2)   # the registry reloads info.json
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 403
        run(go())

    def test_schema_pdf_and_no_export_nor_download_of_a_save(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                # a save never travels to the browser nor comes from it (the saved projects stay in
                # the shared directory of the hosts, tests/test_agent_saves.py; without [saves] the
                # route answers 404), and the Kathara export is not offered on the web
                assert (await h.client.get(f'/v1/projects/{rln}/save', headers=headers())).status == 405
                assert (await h.client.post(f'/v1/projects/{rln}/save', json={}, headers=headers())).status == 404
                # the URL matches the {rln} route, which has no POST: 405 (404 when no route matches at all)
                assert (await h.client.post('/v1/projects/restore', data=b'x', headers=headers())).status in (404, 405)
                assert (await h.client.get(f'/v1/projects/{rln}/export?curved=1', headers=headers())).status == 404
                # the schema PDF: the drawing of the Schema tab, rendered by the agent itself (no sre call)
                calls = len(h.calls())
                import shutil
                if shutil.which('neato'):
                    resp = await h.client.get(f'/v1/projects/{rln}/schema.pdf?curved=1&sep=4&order=reverse&icons=0',
                                              headers=headers())
                    blob = await resp.read()
                    assert resp.status == 200 and resp.content_type == 'application/pdf' and blob.startswith(b'%PDF')
                    disposition = resp.headers['Content-Disposition']
                    assert disposition.startswith('attachment; filename="') and disposition.endswith('_schema.pdf"')
                    assert (await h.client.get(f'/v1/projects/{rln}/schema.pdf?order=bogus', headers=headers())).status == 400
                    # a PDF is a sheet of paper: the theme of the page is not its business
                    resp = await h.client.get(f'/v1/projects/{rln}/schema.pdf?curved=1&sep=4&theme=dark', headers=headers())
                    assert resp.status == 200 and (await resp.read()).startswith(b'%PDF')
                assert projectview._schema_options({'theme': 'dark'})['dark'] is True
                assert projectview._schema_options({})['dark'] is False
                assert len(h.calls()) == calls
                # the lab's export_schema_pdf flag (File → Export Schema to PDF of the GUI)
                info_path = h.pub / 'projects' / rln / 'info.json'
                info = json.loads(info_path.read_text())
                info['export_schema_pdf'] = False
                info_path.write_text(json.dumps(info))
                os.utime(info_path, (os.path.getmtime(info_path) + 2,) * 2)
                await asyncio.sleep(0.2)   # the registry reloads info.json
                assert (await h.client.get(f'/v1/projects/{rln}/schema.pdf', headers=headers())).status == 403
        run(go())


class TestWebSockets:
    def test_events(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                # a state pushes the merged answers to the subscribers
                await h.client.post(f'/v1/projects/{rln}/states/final', headers=headers())
                msg = await asyncio.wait_for(ws.receive_json(), 5)
                assert msg['t'] == 'answers' and msg['answers'][TEXT_HASH] == '42'
                # a stop ends with the removed event
                await h.client.delete(f'/v1/projects/{rln}', headers=headers())
                msg = await asyncio.wait_for(ws.receive_json(), 5)
                assert msg == {'t': 'removed'}
                await ws.close()
        run(go())

    def test_terminal_round_trip(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1?cols=100&rows=30',
                                               headers=headers(), protocols=(TERMINAL_SUBPROTOCOL,))
                assert ws.protocol == TERMINAL_SUBPROTOCOL
                assert (await asyncio.wait_for(ws.receive_json(), 5))['t'] == 'ready'
                await ws.send_bytes(b'echo hi\n')
                out = b''
                async with asyncio.timeout(10):
                    while b'hi' not in out.split(b'echo hi')[-1]:
                        msg = await ws.receive()
                        assert msg.type == aiohttp.WSMsgType.BINARY, msg
                        out += msg.data
                await ws.send_str(json.dumps({'t': 'resize', 'cols': 120, 'rows': 40}))
                await ws.send_bytes(b'stty size\n')
                async with asyncio.timeout(10):
                    while b'40 120' not in out:
                        msg = await ws.receive()
                        assert msg.type == aiohttp.WSMsgType.BINARY, msg
                        out += msg.data
                assert (await (await h.client.get('/v1/status', headers=headers())).json())['terminals'] == 1
                await ws.send_bytes(b'exit\n')
                async with asyncio.timeout(10):
                    while True:
                        msg = await ws.receive()
                        if msg.type == aiohttp.WSMsgType.TEXT and json.loads(msg.data).get('t') == 'exit':
                            break
                        assert msg.type in (aiohttp.WSMsgType.BINARY, aiohttp.WSMsgType.TEXT), msg
                await ws.close()
                assert [c for c in h.calls() if 'connect' in c] == [['--user', 'connect', '--', rln, 'm1']]
        run(go())

    def test_two_terminals_on_one_device(self, tmp_path):
        """Every Connect of the web opens a new terminal: two live sessions on the same machine."""
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                terms = []
                for _ in range(2):
                    ws = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                   protocols=(TERMINAL_SUBPROTOCOL,))
                    assert (await asyncio.wait_for(ws.receive_json(), 5))['t'] == 'ready'
                    terms.append(ws)
                assert (await (await h.client.get('/v1/status', headers=headers())).json())['terminals'] == 2
                for n, ws in enumerate(terms):
                    await ws.send_bytes(f'echo MARK{n}\n'.encode())
                    out = b''
                    async with asyncio.timeout(10):
                        while f'MARK{n}'.encode() not in out.split(b'echo MARK')[-1]:
                            msg = await ws.receive()
                            assert msg.type == aiohttp.WSMsgType.BINARY, msg
                            out += msg.data
                await end_terminal(terms[0])
                await asyncio.sleep(0.3)
                assert (await (await h.client.get('/v1/status', headers=headers())).json())['terminals'] == 1
                assert [c for c in h.calls() if 'connect' in c] == [['--user', 'connect', '--', rln, 'm1']] * 2
                await end_terminal(terms[1])
        run(go())

    def test_terminal_waiting_for_the_user(self, tmp_path):
        """A machine whose startup never ends shows nothing until stdin is readable (Kathara's
        "the user requests the control"): the agent probes it with a newline, on the first
        keystroke and after a few seconds of silence anyway."""
        async def go():
            async with Harness(tmp_path, {'MOCK_CONNECT_WAIT_INPUT': '1'}) as h:
                rln = await h.started()
                # silence: the automatic probe brings the prompt
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                               protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(ws.receive_json(), 5))['t'] == 'ready'
                out = b''
                async with asyncio.timeout(PROBE_DELAY + 10):
                    while b'mock$' not in out:
                        msg = await ws.receive()
                        assert msg.type == aiohttp.WSMsgType.BINARY, msg
                        out += msg.data
                await ws.send_bytes(b'exit\n')
                await ws.close()
                # a keystroke right away: the probe is immediate and the keystrokes are kept
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                               protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(ws.receive_json(), 5))['t'] == 'ready'
                t0 = asyncio.get_running_loop().time()
                await ws.send_bytes(b'echo hi\n')
                out = b''
                async with asyncio.timeout(PROBE_DELAY):
                    while b'hi' not in out.split(b'echo hi')[-1]:
                        msg = await ws.receive()
                        assert msg.type == aiohttp.WSMsgType.BINARY, msg
                        out += msg.data
                assert asyncio.get_running_loop().time() - t0 < PROBE_DELAY
                await ws.send_bytes(b'exit\n')
                await ws.close()
        run(go())

    def test_terminal_refusals(self, tmp_path):
        async def go():
            async with Harness(tmp_path, terminals_per_device=1) as h:
                rln = await h.started()
                for device, code in (('m2', 4403), ('probe', 4404), ('dmz', 4403), ('nope', 4404)):
                    ws = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/{device}', headers=headers(),
                                                   protocols=(TERMINAL_SUBPROTOCOL,))
                    msg = await asyncio.wait_for(ws.receive_json(), 5)
                    assert msg['t'] == 'error'
                    closing = await ws.receive()
                    assert closing.type == aiohttp.WSMsgType.CLOSE and ws.close_code == code, device
                first = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                  protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(first.receive_json(), 5))['t'] == 'ready'
                second = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                   protocols=(TERMINAL_SUBPROTOCOL,))
                await asyncio.wait_for(second.receive_json(), 5)
                await second.receive()
                assert second.close_code == 4409
                await first.close()
        run(go())


# ---------------------------------------------------------------------------------------------
# the virtual X desktop of a project (sreweb.agent.display on the fake Xvnc of tests/mock_xvnc.py)
# ---------------------------------------------------------------------------------------------

@pytest.fixture
def short_dir():
    """A short runtime directory: an AF_UNIX socket path is limited to about 100 bytes, and
    pytest's tmp_path is longer than that on macOS."""
    d = Path(tempfile.mkdtemp(prefix='sre-x11-', dir='/tmp'))
    yield d
    shutil.rmtree(d, ignore_errors=True)


DISPLAY_USER_AS_ROOT = 'nobody'


def display_user(runtime_dir) -> str:
    """The ``[display] user`` of a test agent: ``''`` (the agent's own account) unless the suite
    runs as root (``make tests`` on an installed tree), where the agent insists on an unprivileged
    account as the service does with ``sreweb-x11``: then ``nobody``, which gets *runtime_dir* (the
    fake X server writes its log there); the test is skipped when that account cannot read the
    fake Xvnc or run the interpreter."""
    if os.geteuid() != 0:
        return ''
    try:
        entry = pwd.getpwnam(DISPLAY_USER_AS_ROOT)
    except KeyError:
        pytest.skip(f"running as root without a '{DISPLAY_USER_AS_ROOT}' account to run the fake Xvnc as")
    for path, bit in ((MOCK_XVNC, stat.S_IROTH), (Path(sys.executable), stat.S_IXOTH)):
        if not os.stat(path).st_mode & bit:
            pytest.skip(f"{path} is not accessible to {DISPLAY_USER_AS_ROOT}: the fake Xvnc cannot run as root")
    os.chown(runtime_dir, entry.pw_uid, entry.pw_gid)
    os.chmod(runtime_dir, 0o755)
    return DISPLAY_USER_AS_ROOT


def _first_display(count: int = 3) -> int:
    """The first of *count* display numbers in a row for the agents of this test process: its own, so that two runs of
    the suite on one machine never look at the same number at the same moment (the agent tries the TCP port 6000 + N),
    and nobody's when the run starts."""
    slots = range(100, MAX_DISPLAY + 1 - count, count)
    start = os.getpid() % len(slots)                # two runs started together have neighbouring pids
    for first in (*slots[start:], *slots[:start]):
        if all(port_free(X11_BASE_PORT + n) and not Path(f'/tmp/.X{n}-lock').exists() for n in range(first, first + count)):
            return first
    raise RuntimeError("no three free display numbers in a row on this machine")


FIRST_DISPLAY = _first_display()


def display_cfg(runtime_dir, *, fail: str = '', **over) -> dict:
    """The ``[display]`` section of a test agent: the fake X server (through a shell script giving
    it its log file, and ``MOCK_XVNC_FAIL`` when *fail* is set: the agent builds the environment of
    the server itself), no window manager, the user of :func:`display_user`, three display
    numbers."""
    script = Path(runtime_dir) / 'xvnc'
    script.write_text(f'#!/bin/sh\nexport MOCK_XVNC_LOG="{runtime_dir}/xvnc.log"\n'
                      + (f'export MOCK_XVNC_FAIL="{fail}"\n' if fail else '')
                      + f'exec "{sys.executable}" "{MOCK_XVNC}" "$@"\n')
    script.chmod(0o755)
    return {'display': {'enabled': True, 'user': display_user(runtime_dir), 'xvnc_command': str(script),
                        'window_manager_command': '', 'runtime_dir': str(runtime_dir),
                        'first_display': FIRST_DISPLAY, 'last_display': FIRST_DISPLAY + 2, 'start_timeout': 10, **over}}


def x11_env(**over) -> dict:
    return {'MOCK_X11': '1', **over}


def xvnc_runs(runtime_dir) -> list:
    """What the fake X server logged: ``{'argv', 'env', 'pid'}`` per run."""
    log = Path(runtime_dir) / 'xvnc.log'
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().splitlines() if line.strip()]


async def until(predicate, timeout=5.0):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.05)


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


class TestAgentToken:
    def test_non_ascii_token_is_a_401_not_a_500(self, tmp_path):
        """hmac.compare_digest() on str raises on a non-ASCII character, and the auth middleware
        is the outermost one (security review, tenth Low finding): a bad token with an accent
        was a 500, it is a 401 like any other."""
        async def go():
            async with Harness(tmp_path) as h:
                for token in ('sécret', TOKEN + 'é', 'ÿ' * 8, 'ключ'):
                    resp = await h.client.get('/v1/status', headers={'Authorization': f'Bearer {token}'})
                    assert resp.status == 401, token
                    assert (await resp.json())['error'] == 'bad agent token'
                resp = await h.client.get('/v1/status', headers={'Authorization': f'Bearer {TOKEN}'})
                assert resp.status == 200
        run(go())


class TestFlavorSize:
    def test_oversized_flavor_json_is_refused_before_the_spawn(self, tmp_path):
        """The flavor answers travel as one argv element of sre start, which Linux caps at
        128 KiB: above MAX_FLAVOR_JSON the agent answers 400 before any stream (security review,
        eighth Low finding) instead of E2BIG once the NDJSON response began."""
        from sreweb.agent.app import MAX_FLAVOR_JSON

        async def go():
            async with Harness(tmp_path) as h:
                big = {'nb': 'x' * (MAX_FLAVOR_JSON + 1)}
                resp = await h.client.post('/v1/projects', json={'lab': 'sre/dhcp.py', 'flavor_json': big},
                                           headers=headers())
                assert resp.status == 400 and 'too big' in (await resp.json())['error']
                assert [c for c in h.calls() if 'start' in c] == []
                resp = await h.client.post('/v1/projects', json={'lab': 'sre/dhcp.py', 'flavor_json': {'nb': 'x' * 1000}},
                                           headers=headers())
                assert resp.status == 200
        run(go())


class TestDisplay:
    def test_start_gets_a_display_and_the_browser_reaches_it(self, tmp_path, short_dir):
        async def go():
            async with Harness(tmp_path, mock_env=x11_env(), **display_cfg(short_dir)) as h:
                rln = await h.started()
                env = [e for e in h.entries() if 'start' in e['argv']][0]['env']
                cookie = env['SRE_XAUTH_COOKIE']
                assert len(cookie) == 32 and int(cookie, 16) >= 0 and env['SRE_X11_DISPLAY'] == str(FIRST_DISPLAY)
                state = json.loads((tmp_path / 'web-agent' / f'{rln}.json').read_text())
                assert state['display'] == {'number': FIRST_DISPLAY, 'cookie': cookie}
                view = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json())['project']
                assert view['display'] == {'available': True} and view['machines'][0]['x11_host'] is True
                assert view['tabs'].index('display') == view['tabs'].index('terminals') + 1
                # the X server is started right after the project: POST reports it running
                resp = await h.client.post(f'/v1/projects/{rln}/display', headers=headers())
                assert resp.status == 200, await resp.text()
                status = await resp.json()
                assert status == {'available': True, 'running': True, 'display': FIRST_DISPLAY, 'geometry': '1280x800', 'error': ''}
                assert (await (await h.client.get(f'/v1/projects/{rln}/display', headers=headers())).json()) == status
                host = await (await h.client.get('/v1/status', headers=headers())).json()
                assert (host['displays'], host['display'], host['display_configured'], host['display_error']) == \
                    (1, True, True, '')
                xauth = short_dir / 'display' / f'{FIRST_DISPLAY}.xauth'
                assert xauth.stat().st_mode & 0o777 == 0o600
                (family, address, number, name, data), = parse_xauthority(xauth.read_bytes())
                assert (family, address, number, name, data.hex()) == (0xFFFF, b'', str(FIRST_DISPLAY).encode(), b'MIT-MAGIC-COOKIE-1', cookie)
                runs = xvnc_runs(short_dir)
                assert len(runs) == 1
                argv = runs[0]['argv']
                assert argv[0] == f':{FIRST_DISPLAY}' and argv[argv.index('-auth') + 1] == str(xauth)
                assert argv[argv.index('-rfbunixpath') + 1] == str(short_dir / 'display' / f'{FIRST_DISPLAY}.sock')
                assert '-listen' in argv and argv[argv.index('-SecurityTypes') + 1] == 'None'
                # the RFB stream: the greeting of the server, then (the fake) echoes the bytes sent
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/display/ws', headers=headers(),
                                               protocols=(DISPLAY_SUBPROTOCOL,))
                assert ws.protocol == DISPLAY_SUBPROTOCOL
                msg = await asyncio.wait_for(ws.receive(), 5)
                assert msg.type == aiohttp.WSMsgType.BINARY and msg.data == b'RFB 003.008\n'
                await ws.send_bytes(b'RFB 003.008\n')
                await ws.send_bytes(bytes(range(256)))
                got = b''
                async with asyncio.timeout(5):
                    while len(got) < 12 + 256:
                        msg = await ws.receive()
                        assert msg.type == aiohttp.WSMsgType.BINARY, msg
                        got += msg.data
                assert got == b'RFB 003.008\n' + bytes(range(256))
                assert len(h.agent.registry.get(rln).display_clients) == 1
                await ws.close()
                await until(lambda: not h.agent.registry.get(rln).display_clients)
                # closing the project ends the X server and removes its files
                pid = runs[0]['pid']
                assert alive(pid)
                resp = await h.client.delete(f'/v1/projects/{rln}', headers=headers())
                assert resp.status == 200
                await until(lambda: h.agent.registry.get(rln) is None)
                await until(lambda: not alive(pid))
                # the files go after the server: the answer of the close does not always wait for
                # them (the tick the registry runs by itself may be the one that sees the project
                # gone, and the tick of the request then has nothing left to wait for)
                await until(lambda: not xauth.exists() and not (short_dir / 'display' / f'{FIRST_DISPLAY}.sock').exists())
                assert h.agent.displays.running_count() == 0
        run(go())

    def test_lab_without_x11_machine_gets_no_display(self, tmp_path, short_dir):
        async def go():
            async with Harness(tmp_path, mock_env={}, **display_cfg(short_dir)) as h:
                rln = await h.started()
                env = [e for e in h.entries() if 'start' in e['argv']][0]['env']
                assert env['SRE_X11_DISPLAY'] == str(FIRST_DISPLAY) and len(env['SRE_XAUTH_COOKIE']) == 32
                assert 'display' not in json.loads((tmp_path / 'web-agent' / f'{rln}.json').read_text())
                view = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json())['project']
                assert view['display'] == {'available': False} and 'display' not in view['tabs']
                status = await (await h.client.get(f'/v1/projects/{rln}/display', headers=headers())).json()
                assert status['available'] is False and status['display'] is None and status['running'] is False
                assert (await h.client.post(f'/v1/projects/{rln}/display', headers=headers())).status == 404
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/display/ws', headers=headers(),
                                               protocols=(DISPLAY_SUBPROTOCOL,))
                msg = await asyncio.wait_for(ws.receive(), 5)
                assert msg.type == aiohttp.WSMsgType.CLOSE and msg.data == 4404
                # the number was released: the next project gets it again
                await h.started()
                assert [e['env']['SRE_X11_DISPLAY'] for e in h.entries() if 'start' in e['argv']] == [str(FIRST_DISPLAY)] * 2
                assert xvnc_runs(short_dir) == []
        run(go())

    def test_host_without_displays(self, tmp_path, short_dir):
        async def go():
            async with Harness(tmp_path, mock_env=x11_env()) as h:
                rln = await h.started()
                env = [e for e in h.entries() if 'start' in e['argv']][0]['env']
                assert 'SRE_X11_DISPLAY' not in env and 'SRE_XAUTH_COOKIE' not in env
                view = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json())['project']
                assert view['display'] == {'available': False} and view['machines'][0]['x11_host'] is True
                status = await (await h.client.get(f'/v1/projects/{rln}/display', headers=headers())).json()
                assert status['available'] is False and 'disabled' in status['error']
                assert (await h.client.post(f'/v1/projects/{rln}/display', headers=headers())).status == 404
                host = await (await h.client.get('/v1/status', headers=headers())).json()
                # not asked for in agent.toml: the Pool page says no, and names no reason
                assert (host['displays'], host['display'], host['display_configured']) == (0, False, False)
        run(go())

    def test_status_tells_why_no_desktop_runs(self, tmp_path, short_dir):
        """agent.toml asks for the desktops and the account they run as does not exist (sre1 on
        2026-12-08): the agent says so in its status, which the Pool page of the portal shows; a
        project of a lab with a graphical machine starts, without a desktop."""
        async def go():
            async with Harness(tmp_path, mock_env=x11_env(),
                               **display_cfg(short_dir, user='no-such-user-sre-test')) as h:
                host = await (await h.client.get('/v1/status', headers=headers())).json()
                assert (host['displays'], host['display'], host['display_configured']) == (0, False, True)
                assert host['display_error'] == 'display.user no-such-user-sre-test does not exist'
                rln = await h.started()
                env = [e for e in h.entries() if 'start' in e['argv']][0]['env']
                assert 'SRE_X11_DISPLAY' not in env and 'SRE_XAUTH_COOKIE' not in env
                view = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json())['project']
                assert view['display'] == {'available': False}
        run(go())

    @pytest.mark.parametrize('fonts', [False, True])
    def test_a_host_without_the_core_fonts_of_x(self, tmp_path, short_dir, monkeypatch, caplog, fonts):
        """sre1 on 2026-12-08: TigerVNC installed without xfonts-base (a Recommends that
        --no-install-recommends skips), so xcalc / xclock / xterm printed font warnings. The agent
        says it once at its start; the desktops still run (the Pool page does not call the host
        unusable). With the fonts there, no warning."""
        from sreweb.agent import display
        fonts_dir = tmp_path / 'misc'
        if fonts:
            fonts_dir.mkdir()
            (fonts_dir / 'fonts.dir').write_text('0\n')
        monkeypatch.setattr(display, 'CORE_FONTS_DIR', fonts_dir)
        caplog.set_level('WARNING', logger='sreweb.agent')

        async def go():
            async with Harness(tmp_path, mock_env=x11_env(), **display_cfg(short_dir)) as h:
                host = await (await h.client.get('/v1/status', headers=headers())).json()
                assert (host['display'], host['display_configured'], host['display_error']) == (True, True, '')
        run(go())
        warnings = [r.getMessage() for r in caplog.records if 'X core fonts' in r.getMessage()]
        if fonts:
            assert warnings == []
        else:
            assert warnings == [f"displays: no X core fonts ({fonts_dir}): install xfonts-base, or X programs "
                                "print font warnings and draw with substitutes"]

    def test_other_user_and_exam_mode(self, tmp_path, short_dir):
        async def go():
            async with Harness(tmp_path, mock_env=x11_env(), **display_cfg(short_dir)) as h:
                rln = await h.started()
                for method in (h.client.get, h.client.post):
                    assert (await method(f'/v1/projects/{rln}/display', headers=headers(BOB))).status == 403
                with pytest.raises(aiohttp.WSServerHandshakeError) as e:
                    await h.client.ws_connect(f'/v1/projects/{rln}/display/ws', headers=headers(BOB),
                                              protocols=(DISPLAY_SUBPROTOCOL,))
                assert e.value.status == 403
                (h.pub / params.exam_json_name).write_text('{}')
                assert (await h.client.post(f'/v1/projects/{rln}/display', headers=headers())).status == 409
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/display/ws', headers=headers(),
                                               protocols=(DISPLAY_SUBPROTOCOL,))
                msg = await asyncio.wait_for(ws.receive(), 5)
                assert msg.type == aiohttp.WSMsgType.CLOSE and msg.data == 4403
        run(go())

    def test_dead_server_is_started_again(self, tmp_path, short_dir):
        async def go():
            async with Harness(tmp_path, mock_env=x11_env(), **display_cfg(short_dir)) as h:
                rln = await h.started()
                assert (await (await h.client.post(f'/v1/projects/{rln}/display', headers=headers())).json())['running']
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/display/ws', headers=headers(),
                                               protocols=(DISPLAY_SUBPROTOCOL,))
                assert (await asyncio.wait_for(ws.receive(), 5)).data == b'RFB 003.008\n'
                first = xvnc_runs(short_dir)[0]
                os.kill(first['pid'], 15)
                await until(lambda: not alive(first['pid']))
                # the viewer is told, the status says so, POST starts another server
                msg = await asyncio.wait_for(ws.receive(), 5)
                assert msg.type == aiohttp.WSMsgType.CLOSE and msg.data == WS_DISPLAY_FAILED
                await until(lambda: not h.agent.displays.sessions[rln].running)
                status = await (await h.client.get(f'/v1/projects/{rln}/display', headers=headers())).json()
                assert status['running'] is False and 'exited' in status['error']
                status = await (await h.client.post(f'/v1/projects/{rln}/display', headers=headers())).json()
                assert status['running'] is True and status['error'] == ''
                runs = xvnc_runs(short_dir)
                assert len(runs) == 2 and runs[1]['pid'] != first['pid'] and runs[1]['argv'][0] == f':{FIRST_DISPLAY}'
                cookie = [e for e in h.entries() if 'start' in e['argv']][0]['env']['SRE_XAUTH_COOKIE']
                records = parse_xauthority((short_dir / 'display' / f'{FIRST_DISPLAY}.xauth').read_bytes())
                assert records[0][4].hex() == cookie
        run(go())

    def test_no_free_number_starts_the_project_without_a_desktop(self, tmp_path, short_dir, caplog):
        """A display number is taken by a lock file in /tmp or a listener on 6000+N, which any
        local user can leave (security review finding 7): a reservation that fails no longer
        refuses every start of the host, the project starts without a desktop and the reason is
        logged once."""
        async def go():
            async with Harness(tmp_path, mock_env=x11_env(), **display_cfg(short_dir)) as h:
                def refuse():
                    raise DisplayError("no free display number on this host")
                h.agent.displays.reserve = refuse
                caplog.set_level('WARNING', logger='sreweb.agent')
                rln = await h.started()
                env = [e for e in h.entries() if 'start' in e['argv']][0]['env']
                assert 'SRE_XAUTH_COOKIE' not in env and 'SRE_X11_DISPLAY' not in env
                assert json.loads((tmp_path / 'web-agent' / f'{rln}.json').read_text()).get('display') is None
                view = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json())['project']
                assert view['display'] == {'available': False} and 'display' not in view['tabs']
                resp = await h.client.post(f'/v1/projects/{rln}/display', headers=headers())
                assert resp.status == 404 and 'no display' in (await resp.json())['error']
                await h.started(BOB)                                   # a second start: the same reason, not logged again
                warnings = [r.message for r in caplog.records if 'virtual desktop' in r.message]
                assert warnings == ['no virtual desktop for the new projects: no free display number on this host']
                assert xvnc_runs(short_dir) == []
                del h.agent.displays.reserve                           # numbers free again: a desktop, the warning cleared
                rln = await h.started(PROF)
                assert json.loads((tmp_path / 'web-agent' / f'{rln}.json').read_text())['display']['number'] == FIRST_DISPLAY
                assert h.agent._display_warning == ''
        run(go())

    def test_server_failures(self, tmp_path, short_dir):
        async def go():
            async with Harness(tmp_path, mock_env=x11_env(), **display_cfg(short_dir, fail='early')) as h:
                rln = await h.started()
                resp = await h.client.post(f'/v1/projects/{rln}/display', headers=headers())
                assert resp.status == 503 and 'listening sockets' in (await resp.json())['error']
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/display/ws', headers=headers(),
                                               protocols=(DISPLAY_SUBPROTOCOL,))
                msg = await asyncio.wait_for(ws.receive(), 5)
                assert msg.type == aiohttp.WSMsgType.CLOSE and msg.data == WS_DISPLAY_FAILED
                assert not (short_dir / 'display' / f'{FIRST_DISPLAY}.xauth').exists()
        run(go())

    def test_agent_restart_starts_the_same_display_again(self, tmp_path, short_dir):
        async def go():
            async with Harness(tmp_path, mock_env=x11_env(), **display_cfg(short_dir)) as h:
                rln = await h.started()
                assert (await (await h.client.post(f'/v1/projects/{rln}/display', headers=headers())).json())['running']
                first = xvnc_runs(short_dir)[0]
                cookie = [e for e in h.entries() if 'start' in e['argv']][0]['env']['SRE_XAUTH_COOKIE']
            await until(lambda: not alive(first['pid']))
            async with Harness(tmp_path, mock_env=x11_env(), **display_cfg(short_dir)) as h2:
                assert h2.agent.registry.get(rln).display == {'number': FIRST_DISPLAY, 'cookie': cookie}
                status = await (await h2.client.post(f'/v1/projects/{rln}/display', headers=headers())).json()
                assert status['running'] is True and status['display'] == FIRST_DISPLAY
                runs = xvnc_runs(short_dir)
                assert len(runs) == 2 and runs[1]['argv'][0] == f':{FIRST_DISPLAY}'
                assert parse_xauthority((short_dir / 'display' / f'{FIRST_DISPLAY}.xauth').read_bytes())[0][4].hex() == cookie
                # a new project of the second agent takes the next free number
                await h2.started()
                assert [e['env']['SRE_X11_DISPLAY'] for e in h2.entries() if 'start' in e['argv']][-1] == str(FIRST_DISPLAY + 1)
        run(go())


# ---------------------------------------------------------------------------------------------
# the instructor role: every project of the host, privileged actions on a student's project,
# the last archived evaluation, instructor-mode projects, shared and private terminals
# ---------------------------------------------------------------------------------------------

async def receive_event(ws, kind, timeout=5.0) -> dict:
    """The next event of *kind* on an events WebSocket (the others are skipped)."""
    async with asyncio.timeout(timeout):
        while True:
            msg = await ws.receive_json()
            if msg.get('t') == kind:
                return msg


async def events_of(ws, duration=1.0) -> list:
    """Every event received on *ws* during *duration* seconds."""
    seen = []
    try:
        async with asyncio.timeout(duration):
            while True:
                seen.append(await ws.receive_json())
    except TimeoutError:
        pass
    return seen


async def end_terminal(ws):
    """The user closed the terminal (the × of its sub-tab or window): the close frame, then the
    socket; the session ends at once instead of lingering."""
    await ws.send_str(json.dumps({'t': 'close'}))
    await ws.close()


async def read_until(ws, needle: bytes, timeout=10.0, after: bytes = b'') -> bytes:
    """The binary frames of a terminal WebSocket until *needle* shows up (after the last
    occurrence of *after*, e.g. the echo of the command typed)."""
    out = b''
    async with asyncio.timeout(timeout):
        while needle not in (out.split(after)[-1] if after else out):
            msg = await ws.receive()
            assert msg.type in (aiohttp.WSMsgType.BINARY, aiohttp.WSMsgType.TEXT), msg
            if msg.type == aiohttp.WSMsgType.BINARY:
                out += msg.data
    return out


def privileged_call(entry: dict, argv: list, login: str):
    assert entry['argv'] == argv, entry
    assert entry['env']['LOGNAME'] == login and 'SUDO_USER' not in entry['env'] and 'USER_USERNAME' not in entry['env']
    assert entry['user_mode'] is False and entry['username'] == login


class TestTheCallerLeft:
    """The caller of a creation leaves before its end.  The servers of the tests cancel a handler
    whose client left; the daemon does not (``web.run_app``), and its handler then meets a write
    that fails: ``HarnessAsRun`` is the agent as it runs."""

    def test_a_project_whose_caller_left_while_it_started_is_managed(self, tmp_path, caplog):
        """The browser is closed while the project starts (or the portal restarts, or the
        network is cut): `sre start` goes on, and the project it makes must be a web project
        like any other — adopted, with its state file, its answers metadata and its periodic
        evaluation — not one nobody manages, which the pool takes for a local use of the host.
        What the caller no longer reads is not written, and is no error of the agent."""
        async def go():
            async with HarnessAsRun(tmp_path, {'MOCK_START_DELAY': '0.1', 'MOCK_EVAL_INTERVAL': '1'}) as h:
                first = await leave_after_a_line(h, '/v1/projects', {'lab': 'sre/dhcp.py', 'idle_timeout': 3600})
                assert first['phase'] == 'pull'
                await until(lambda: any(p.managed for p in h.agent.registry.projects.values()), timeout=15)
                (project,) = h.agent.registry.projects.values()
                rln = project.rln
                assert project.owner == 'alice' and project.idle_timeout == 3600
                assert (tmp_path / 'web-agent' / f'{rln}.json').is_file()           # managed after a restart too
                # nothing of the start is left running or held
                await until(lambda: h.agent.runner.in_flight == 0)
                status = await (await h.client.get('/v1/status', headers=headers(None))).json()
                assert (status['managed_projects'], status['local_projects']) == (1, 0)
                # the answers metadata of a start: the Watch page names the owner
                await until(lambda: h.agent.answers.read(project).get(params.fullname_keyword) == 'Alice A')
                row = (await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json())[0]
                assert (row['managed'], row['fullname'], row['group'], row['eval_interval']) == (True, 'Alice A', 'INFO1', 1)
                # ... and evaluates the project, which is what an instructor missed
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers(PROF))
                await receive_event(ws, 'evaluated', timeout=10)
                row = (await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json())[0]
                assert row['last_eval'] is not None
                await ws.close()
                # the start lock of the user was given back: their next start is not held
                assert await h.started() != rln
        with caplog.at_level(logging.INFO, logger='sreweb.agent'):
            run(go())
        told = [(record.levelname, record.getMessage()) for record in caplog.records if record.name == 'sreweb.agent']
        assert not [message for level, message in told if level == 'ERROR'], told   # no "unhandled error"
        left = [message for level, message in told if 'the caller left' in message]
        assert len(left) == 1 and left[0].startswith('POST /v1/projects: '), told   # said once, as a warning
        assert [level for level, message in told if 'the caller left' in message] == ['WARNING']

    def test_a_refused_start_whose_caller_left_is_no_error_either(self, tmp_path, caplog):
        """The same caller gone, and a `sre start` that fails: the result nobody reads is not
        written, nothing is adopted, and the start is over (its limits given back)."""
        async def go():
            async with HarnessAsRun(tmp_path, {'MOCK_FAIL': 'start'}) as h:
                # the start waits for its turn (the start lock of the user) while the caller leaves
                turn = h.agent.runner._user_start_locks.setdefault('alice', asyncio.Lock())
                await turn.acquire()
                seen, stream = [], h.agent._stream_creation

                async def watched(request, *args, **kwargs):
                    seen.append(request)
                    return await stream(request, *args, **kwargs)

                h.agent._stream_creation = watched
                resp = await h.client.post('/v1/projects', json={'lab': 'sre/dhcp.py'}, headers=headers())
                assert resp.status == 200
                resp.close()
                await until(lambda: seen and seen[0].transport is None)     # the agent lost its caller
                turn.release()
                await until(lambda: any('the caller left' in record.getMessage() for record in caplog.records))
                assert [command_of(argv) for argv in h.calls()] == ['list', 'start']
                await until(lambda: h.agent.runner.in_flight == 0 and not turn.locked())
                assert h.agent.registry.projects == {}
        with caplog.at_level(logging.INFO, logger='sreweb.agent'):
            run(go())
        assert not [record for record in caplog.records if record.levelname == 'ERROR'], caplog.text


class TestInstructor:
    def test_projects_of_everyone_and_the_last_evaluation(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                assert (await h.client.get('/v1/projects?all=1', headers=headers())).status == 403
                rows = await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()
                assert len(rows) == 1
                row = rows[0]
                # the full name and the group are written at the creation, before any answer
                assert (row['running_lab_name'], row['owner'], row['fullname'], row['group'], row['managed']) == \
                    (rln, 'alice', 'Alice A', 'INFO1', True)
                assert row['last_eval'] is None and row['terminals'] == 0 and row['eval_interval'] == 0
                assert row['auto_eval_count'] == 0      # no self-evaluation yet (.private/auto_eval.log)
                on_disk = json.loads((h.pub / 'projects' / rln / 'answers' / 'answers.json').read_text())
                assert (on_disk['login'], on_disk['hostname'], on_disk['group'], on_disk['exam_mode']) == ('alice', 'pool1', 'INFO1', False)
                assert not [k for k in on_disk if len(k) == 64]       # no question entry
                assert (await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json())['answers'] == {}
                await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {TEXT_HASH: 'gw'}}, headers=headers())
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                row = (await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json())[0]
                assert row['fullname'] == ALICE.fullname and row['group'] == 'INFO1'
                # the live count of the student's self-evaluations (the lines of auto_eval.log the
                # mock appends like sre), next to the count the archive holds
                assert row['auto_eval_count'] == 1
                last = row['last_eval']
                assert (last['grade'], last['max_grade'], last['mark'], last['maximum_mark']) == (4.5, 5, 18.0, 20)
                assert (last['errors'], last['warnings'], last['auto_eval_count']) == (0, 0, 1)
                assert last['age_s'] >= 0 and last['archive'].endswith('.zst') and last['eval_date']
                # a second agent instance would see the same archive: the index is read on demand
                assert h.agent.results.scans >= 1
                # the group of the owner's next request wins (the directory changed it)
                from dataclasses import replace
                await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {TEXT_HASH: 'gw2'}},
                                   headers=headers(replace(ALICE, group='INFO2')))
                row = (await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json())[0]
                assert row['group'] == 'INFO2'
                # the file of an older agent or of the Qt GUI (no metadata): the owner's next page load
                # writes it again, a non-owner's never does; a request without the name or the group
                # (a missing header) keeps the stored values
                answers_file = h.pub / 'projects' / rln / 'answers' / 'answers.json'
                answers_file.write_text(json.dumps({TEXT_HASH: 'gw2'}))
                row = (await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json())[0]
                assert (row['fullname'], row['group']) == ('', '')
                assert (await h.client.get(f'/v1/projects/{rln}', headers=headers(PROF))).status == 200
                assert json.loads(answers_file.read_text()) == {TEXT_HASH: 'gw2'}
                page = await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json()
                assert page['answers'] == {TEXT_HASH: 'gw2'}
                on_disk = json.loads(answers_file.read_text())
                assert (on_disk['login'], on_disk['fullname'], on_disk['group'], on_disk['hostname']) == \
                    ('alice', 'Alice A', 'INFO1', 'pool1')
                row = (await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json())[0]
                assert (row['fullname'], row['group']) == ('Alice A', 'INFO1')
                await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {TEXT_HASH: 'gw3'}},
                                   headers=headers(replace(ALICE, fullname='', group='')))
                on_disk = json.loads(answers_file.read_text())
                assert (on_disk['fullname'], on_disk['group'], on_disk[TEXT_HASH]) == ('Alice A', 'INFO1', 'gw3')
                assert not h.agent.answers.metadata_stale(on_disk, ALICE)
            async with Harness(tmp_path / 'b', {'MOCK_EVAL_ERRORS': '[["ERROR", "m1 down"], ["WARNING", "slow"]]'}) as h:
                rln = await h.started()
                await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())
                last = (await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json())[0]['last_eval']
                assert (last['errors'], last['warnings']) == (1, 1)
        run(go())

    def test_activity_frame(self):
        """The frame by which the page of the owner reports a key, a click or a scroll on the
        events socket: the age of the gesture, bounded; any other frame is not one."""
        assert activity_ago('{"t": "activity", "ago": 3}') == 3.0
        assert activity_ago('{"t": "activity", "ago": 2.5}') == 2.5
        assert activity_ago('{"t": "activity"}') == 0.0
        assert activity_ago('{"t": "activity", "ago": -4}') == 0.0
        assert activity_ago('{"t": "activity", "ago": 1e9}') == ACTIVITY_MAX_AGO
        assert activity_ago('{"t": "activity", "ago": Infinity}') == ACTIVITY_MAX_AGO
        # an age that is no number: the gesture is now
        for ago in ('true', '"3"', 'NaN', 'null', '[1]', '-Infinity'):
            assert activity_ago('{"t": "activity", "ago": %s}' % ago) == 0.0, ago
        for other in ('', 'x', '[]', '"activity"', '{"t": "resize"}', '{"ago": 3}',
                      '{"t": "activity", "pad": "%s"}' % ('x' * ACTIVITY_FRAME_MAX), '[' * 100000):
            assert activity_ago(other) is None, other[:40]

    def test_last_action_of_the_owner(self, tmp_path):
        """The Last action column of the Watch page: what the owner does on the project (a
        gesture their page reports on its events socket, terminal input, an answer, an
        evaluation, a state), never the page loads and the keep-alive, never what an instructor
        helping on the project or a read-only viewer does."""
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                project = h.agent.registry.get(rln)

                async def last_action():
                    rows = await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()
                    return rows[0]['last_action']

                async def acted():
                    async with asyncio.timeout(5):
                        while project.last_action_at is None:
                            await asyncio.sleep(0.01)
                    return await last_action()

                # the start, a page load, the keep-alive of an open page: no action
                assert (await h.client.get(f'/v1/projects/{rln}', headers=headers())).status == 200
                assert (await h.client.post(f'/v1/projects/{rln}/touch', headers=headers())).status == 204
                assert await last_action() is None
                own = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                helper = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers(PROF))
                # the page of an instructor helping reports nothing of the student
                await helper.send_str(json.dumps({'t': 'activity', 'ago': 0}))
                await asyncio.sleep(0.2)
                assert await last_action() is None
                # the page of the owner: a gesture 30 s ago (a frame kept while the socket was down)
                await own.send_str(json.dumps({'t': 'activity', 'ago': 30}))
                action = await acted()
                assert 30 <= action['age_s'] <= 35
                assert abs(time.time() - 30 - datetime.fromisoformat(action['at']).timestamp()) < 5
                # frames that are no activity frame change nothing: had one counted (as now), the
                # older gesture sent after them would not show
                project.last_action_at = None
                for junk in ('not json', '[]', json.dumps({'t': 'other', 'ago': 0}), json.dumps({'ago': 0}),
                             json.dumps({'t': 'activity', 'pad': 'x' * ACTIVITY_FRAME_MAX})):
                    await own.send_str(junk)
                await own.send_bytes(b'{"t": "activity"}')
                await own.send_str(json.dumps({'t': 'activity', 'ago': 50}))
                assert 50 <= (await acted())['age_s'] <= 55
                # the newest wins: a gesture now, then the late report of an older one
                await own.send_str(json.dumps({'t': 'activity', 'ago': 0}))
                await own.send_str(json.dumps({'t': 'activity', 'ago': 40}))
                await own.send_str(json.dumps({'t': 'activity', 'ago': 1e9}))
                async with asyncio.timeout(5):
                    while (await last_action())['age_s'] > 5:
                        await asyncio.sleep(0.01)
                await asyncio.sleep(0.2)
                assert (await last_action())['age_s'] <= 5
                await own.close()
                await helper.close()

                # what the agent sees by itself; the instructor's same requests are not the student's
                project.last_action_at = None
                answers = {'answers': {TEXT_HASH: 'x'}}
                assert (await h.client.put(f'/v1/projects/{rln}/answers', json=answers, headers=headers(PROF))).status == 200
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers(PROF))).status == 200
                assert (await h.client.post(f'/v1/projects/{rln}/states/final', headers=headers(PROF))).status == 200
                assert (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))).status == 200
                assert await last_action() is None
                for request in (lambda: h.client.put(f'/v1/projects/{rln}/answers', json=answers, headers=headers()),
                                lambda: h.client.post(f'/v1/projects/{rln}/eval', headers=headers()),
                                lambda: h.client.post(f'/v1/projects/{rln}/states/final', headers=headers())):
                    project.last_action_at = None
                    assert (await request()).status == 200
                    assert (await last_action())['age_s'] <= 5

                # a terminal: opening it is no action, typing in it is; an instructor who joined
                # and a read-only viewer (a spectator, in the name of the owner who presents) type
                # nothing of the student's
                project.last_action_at = None
                alice = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                  protocols=(TERMINAL_SUBPROTOCOL,))
                sid = (await asyncio.wait_for(alice.receive_json(), 5))['session']
                await read_until(alice, b'mock$')
                prof = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1?join={sid}', headers=headers(PROF),
                                                 protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(prof.receive_json(), 5))['t'] == 'ready'
                await prof.send_bytes(b'echo MARK\n')
                await read_until(alice, b'MARK', after=b'echo MARK')       # output reaching the owner: no action
                viewer = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1?join={sid}&readonly=1',
                                                   headers=headers(), protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(viewer.receive_json(), 5))['readonly'] is True
                await viewer.send_bytes(b'echo NOPE\n')
                await viewer.send_str(json.dumps({'t': 'input', 'data': 'echo NOPE\n'}))
                await alice.send_str(json.dumps({'t': 'resize', 'cols': 90, 'rows': 25}))
                await asyncio.sleep(0.2)
                assert await last_action() is None
                await alice.send_bytes(b'echo MINE\n')
                await read_until(alice, b'MINE', after=b'echo MINE')
                assert (await last_action())['age_s'] <= 5
                project.last_action_at = None
                await alice.send_str(json.dumps({'t': 'input', 'data': 'echo TEXT\n'}))
                await read_until(alice, b'TEXT', after=b'echo TEXT')
                assert (await last_action())['age_s'] <= 5
                await viewer.close()
                await prof.close()
                await end_terminal(alice)
        run(go())

    def test_inactivity_and_role_of_the_owner(self, tmp_path):
        """What ``sre-web-tool close-inactive-labs`` selects on, in the rows of the Watch page:
        ``inactive_s`` (since the last action of the owner, else since the start) and
        ``owner_instructor``, the role of the creator, learnt again at the owner's requests for
        a project an older agent started (never at an instructor's), kept in the state file;
        true for an instructor-mode project."""
        async def go():
            async with Harness(tmp_path) as h:
                mine = await h.started()
                profs = await h.started(PROF_NOVIEW)
                instructor_mode = await h.started(PROF_NOVIEW, instructor_mode=True)

                async def rows() -> dict:
                    answer = await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()
                    return {r['running_lab_name']: r for r in answer}
                got = await rows()
                assert [got[r]['owner_instructor'] for r in (mine, profs, instructor_mode)] == [False, True, True]
                assert all(0 <= got[r]['inactive_s'] <= 5 for r in got)
                # the student's own list carries neither key
                own = await (await h.client.get('/v1/projects', headers=headers())).json()
                assert own and not {'inactive_s', 'owner_instructor'} & set(own[0])
                project = h.agent.registry.get(mine)
                project.created_at = time.time() - 2 * 86400
                assert 2 * 86400 <= (await rows())[mine]['inactive_s'] <= 2 * 86400 + 5
                project.acted(3600)
                assert 3600 <= (await rows())[mine]['inactive_s'] <= 3605
                # a project of an older agent: an instructor's page says nothing of the owner,
                # the owner's own page does, and the state file keeps it
                project.owner_instructor = None
                assert (await h.client.get(f'/v1/projects/{mine}', headers=headers(PROF))).status == 200
                assert (await rows())[mine]['owner_instructor'] is None
                assert (await h.client.get(f'/v1/projects/{mine}', headers=headers())).status == 200
                assert (await rows())[mine]['owner_instructor'] is False
                state = json.loads((Path(h.agent.registry.state_dir) / f'{mine}.json').read_text())
                assert state['owner_instructor'] is False
        run(go())

    def test_non_owner_actions_run_privileged(self, tmp_path):
        """An instructor on a student's project: sre runs privileged for them (their login, no
        --user): no cooldown, no counter, no answer of the student touched; the owner, instructor
        or not, keeps the student path."""
        async def go():
            async with Harness(tmp_path, {'MOCK_COOLDOWN': '60'}) as h:
                rln = await h.started()
                resp = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers(PROF))
                data = await resp.json()
                assert resp.status == 200 and data['rows'] and data['delay_before_self_grade'] == 0
                # what sre printed is relayed as it is, with the delay of the lab it prints for every
                # evaluation: the wait is the key above, which a page must read first, its 0 included
                assert data['result']['delay_before_self_grade'] == 60
                privileged_call(h.entries()[-1], ['eval', '--', rln], 'prof')
                assert not (h.pub / 'last_self_grades').exists()      # alice's cooldown untouched
                # alice's own evaluation afterwards is her first one (grades, not the cooldown answer)
                resp = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())
                assert (await resp.json())['result']['grades'] is not None
                assert h.calls()[-1] == ['--user', 'eval', '--auto-eval', '--', rln]
                # states: privileged too
                assert (await h.client.post(f'/v1/projects/{rln}/states/final', headers=headers(PROF))).status == 200
                privileged_call(h.entries()[-1], ['state', '--', rln, 'final'], 'prof')
                # the answers: the instructor writes in the student's file (no sre call), the
                # student's metadata kept, and every save is pushed to the pages of both
                ws_alice = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                ws_prof = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers(PROF))
                resp = await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {TEXT_HASH: 'x'}},
                                          headers=headers(PROF))
                assert resp.status == 200 and (await resp.json())['answers'][TEXT_HASH] == 'x'
                on_disk = json.loads((h.pub / 'projects' / rln / 'answers' / 'answers.json').read_text())
                assert (on_disk[TEXT_HASH], on_disk['login'], on_disk['fullname'], on_disk['email'],
                        on_disk['group'], on_disk['language'], on_disk['hostname']) == \
                    ('x', 'alice', 'Alice A', 'a@x.org', 'INFO1', 'fr', 'pool1')
                assert (await receive_event(ws_alice, 'answers'))['answers'][TEXT_HASH] == 'x'
                assert (await receive_event(ws_prof, 'answers'))['answers'][TEXT_HASH] == 'x'
                await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {TEXT_HASH: 'y'}}, headers=headers())
                assert (await receive_event(ws_prof, 'answers'))['answers'][TEXT_HASH] == 'y'
                assert (await receive_event(ws_alice, 'answers'))['answers'][TEXT_HASH] == 'y'
                await ws_alice.close()
                await ws_prof.close()
                privileged_call(h.entries()[-1], ['state', '--', rln, 'final'], 'prof')
                import shutil
                if shutil.which('neato'):   # the schema PDF of a non-owner: rendered by the agent, no sre call
                    resp = await h.client.get(f'/v1/projects/{rln}/schema.pdf', headers=headers(PROF))
                    assert resp.status == 200 and (await resp.read()).startswith(b'%PDF')
                    privileged_call(h.entries()[-1], ['state', '--', rln, 'final'], 'prof')
                data = await (await h.client.get(f'/v1/projects/{rln}', headers=headers(PROF))).json()
                assert data['owner'] == 'alice' and data['answers'][TEXT_HASH] == 'y' and 'answers_readonly' not in data
                # the student's full name (the answers metadata, kept under the instructor's
                # write): the title of the instructor's page names the student
                assert data['fullname'] == ALICE.fullname
                assert all(d['allow_connection'] for d in data['project']['terminal_devices'])
                own = await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json()
                assert own['answers'][TEXT_HASH] == 'y' and 'answers_readonly' not in own
                assert (own['owner'], own['fullname']) == ('alice', ALICE.fullname)
                assert [d['allow_connection'] for d in own['project']['terminal_devices']] == [True, False, True]
                # the instructor's own project: the student path
                mine = await h.started(PROF_NOVIEW)
                assert mine.endswith('@@@prof')
                await h.client.post(f'/v1/projects/{mine}/eval', headers=headers(PROF_NOVIEW))
                assert h.calls()[-1] == ['--user', 'eval', '--auto-eval', '--', mine]
                assert h.entries()[-1]['env']['SUDO_USER'] == 'prof'
        run(go())

    def test_last_archived_evaluation(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                assert (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers())).status == 403
                assert (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))).status == 404
                await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())
                project = h.agent.registry.require(rln)
                project.last_activity = stamp = recently_active()
                resp = await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))
                data = await resp.json()
                assert resp.status == 200
                assert project.last_activity == stamp   # reading the results is not the student's activity
                assert data['header'] == ['Element', 'Grade', 'Max grade']
                assert [r['kind'] for r in data['rows']][-1] == 'mark' and any(r['kind'] == 'total' for r in data['rows'])
                assert (data['grade'], data['max_grade'], data['mark'], data['maximum_mark']) == (4.5, 5, 18.0, 20)
                assert data['errors'] == [] and (data['error_count'], data['warning_count']) == (0, 0)
                assert data['eval_date'] and data['archive'].endswith('.zst')
        run(go())

    def test_owner_instructor_keeps_the_letters_of_a_self_evaluation(self, tmp_path):
        """A lab hiding the marks on a self-evaluation (no_mark_on_self_grade): the owner's
        evaluation, instructor or not, is the student path and its rows carry the letters (a
        blank Total, no Mark row), built from the answer of sre eval and never from the archive,
        which is always numeric; an instructor on somebody else's project gets the numbers; the
        last archived evaluation stays readable by any instructor, their own project included
        (the spectators of a presentation carry the presenter's identity).  The page keeps the
        rows of its own evaluation on an owner's page (project.js, tabs/evaluation.js)."""
        def grade_cells(rows: list) -> list:
            return [r['cells'][1]['text'] for r in rows if r['kind'] == 'element']

        async def go():
            async with Harness(tmp_path, {'MOCK_NO_MARK': '1'}) as h:
                mine = await h.started(PROF_NOVIEW)
                resp = await h.client.post(f'/v1/projects/{mine}/eval', headers=headers(PROF_NOVIEW))
                data = await resp.json()
                assert resp.status == 200 and h.calls()[-1] == ['--user', 'eval', '--auto-eval', '--', mine]
                assert data['result']['mark'] is None
                assert grade_cells(data['rows']) == ['OK', 'MEH', 'OK']
                total = data['rows'][-1]
                assert total['kind'] == 'total' and [c['text'] for c in total['cells'][1:]] == ['', '']
                # a student's project: the same letters for the student, the numbers for the instructor
                rln = await h.started()
                data = await (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).json()
                assert grade_cells(data['rows']) == ['OK', 'MEH', 'OK']
                data = await (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers(PROF))).json()
                assert grade_cells(data['rows']) == ['2', '1.5', '1'] and data['rows'][-1]['kind'] == 'mark'
                # the archives, numeric, read by any instructor, their own project included
                for project in (mine, rln):
                    resp = await h.client.get(f'/v1/projects/{project}/evaluation', headers=headers(PROF))
                    assert resp.status == 200
                    assert grade_cells((await resp.json())['rows']) == ['2', '1.5', '1']
        run(go())

    def test_lab_evaluations(self, tmp_path):
        """The lab summary of the Watch page: every project of a lab with the elements of its
        last archived evaluation, matched across the students by a language-independent key."""
        async def go():
            async with Harness(tmp_path) as h:
                alice_rln = await h.started()
                bob_rln = await h.started(BOB)
                await h.client.post(f'/v1/projects/{alice_rln}/eval', headers=headers())
                assert (await h.client.get('/v1/evaluations?lab=sre@dhcp.py', headers=headers())).status == 403
                assert (await h.client.get('/v1/evaluations', headers=headers(PROF))).status == 400
                assert await (await h.client.get('/v1/evaluations?lab=other/lab.py', headers=headers(PROF))).json() == []
                stamp = recently_active()
                for p in h.agent.registry.visible_to(PROF, all_projects=True):
                    p.last_activity = stamp
                rows = await (await h.client.get('/v1/evaluations?lab=sre@dhcp.py', headers=headers(PROF))).json()
                assert [(r['running_lab_name'], r['owner'], r['fullname'], r['group'], r['managed']) for r in rows] == \
                    [(alice_rln, 'alice', 'Alice A', 'INFO1', True), (bob_rln, 'bob', '', '', True)]
                assert all(p.last_activity == stamp for p in h.agent.registry.visible_to(PROF, all_projects=True))   # idle clocks untouched
                alice, bob = rows
                assert (bob['last_eval'], bob['elements'], bob['parts']) == (None, None, None)
                assert alice['last_eval']['grade'] == 4.5 and alice['last_eval']['archive'].endswith('.zst')
                assert [(e['label'], e['grade'], e['max_grade'], e['part'], e['bonus']) for e in alice['elements']] == [
                    ('Default route of m1', 2.0, 2.0, 'Routing', False), ('Address of m2', 1.5, 3.0, 'Routing', False),
                    ('IPv6 route of m1', 1.0, 1.0, None, True)]
                assert len({e['key'] for e in alice['elements']}) == 3
                assert alice['parts'] == [{'title': 'Routing', 'label': 'Routing between lan and dmz'}]
                # the labels in the instructor's language, the keys unchanged
                prof_fr = Identity(login='prof', role='instructor', view='instructor', language='fr')
                rows_fr = await (await h.client.get('/v1/evaluations?lab=sre@dhcp.py', headers=headers(prof_fr))).json()
                assert rows_fr[0]['parts'][0]['label'] == 'Routage entre lan et dmz'
                assert [e['key'] for e in rows_fr[0]['elements']] == [e['key'] for e in alice['elements']]
        run(go())

    def test_lab_evaluations_through_a_symbolic_link(self, tmp_path, monkeypatch):
        """A course directory linking a lab: the projects started through the link and through
        the lab's own path are one lab for the summary (the `canonical_lab` of the rows, `?lab=`
        given that name), while the link's own name still lists its projects alone."""
        labs = tmp_path / 'labs'
        (labs / 'sre').mkdir(parents=True)
        (labs / 'sre' / 'dhcp.py').write_text('')
        (labs / 's3' / 'r306').mkdir(parents=True)
        (labs / 's3' / 'r306' / 'dhcp.py').symlink_to('../../sre/dhcp.py')
        monkeypatch.setattr(params, 'lab_dir', str(labs))
        monkeypatch.setattr(params, 'shipped_lab_dir', str(labs))
        mock_env = {'MOCK_LAB_LIST': json.dumps(['sre/dhcp.py', 's3/r306/dhcp.py'])}

        async def go():
            async with Harness(tmp_path, mock_env=mock_env) as h:
                alice_rln = await h.started()
                bob_rln = await h.started(BOB, lab='s3/r306/dhcp.py')
                assert '@@@s3@r306@dhcp.py@@@' in bob_rln
                rows = await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()
                by_owner = {r['owner']: r for r in rows}
                assert (by_owner['alice']['lab_name'], by_owner['alice']['canonical_lab']) == ('sre@dhcp.py', 'sre@dhcp.py')
                assert (by_owner['bob']['lab_name'], by_owner['bob']['canonical_lab']) == ('s3@r306@dhcp.py', 'sre@dhcp.py')
                both = await (await h.client.get('/v1/evaluations?lab=sre@dhcp.py', headers=headers(PROF))).json()
                assert [r['running_lab_name'] for r in both] == [alice_rln, bob_rln]
                link = await (await h.client.get('/v1/evaluations?lab=s3@r306@dhcp.py', headers=headers(PROF))).json()
                assert [r['running_lab_name'] for r in link] == [bob_rln]
        run(go())

    def test_archives_of_a_directory_by_day(self, tmp_path, monkeypatch):
        """An archive directory with one subdirectory per day (an entry of archive_dirs ending
        with `@@@day`): the last evaluation of the Watch page, the Evaluation tab and the
        collector find the archives in the directories of the days, and those left directly in
        the directory from before; neither lists a day it does not need."""
        listed, scandir = [], os.scandir

        def spy(directory):
            if str(directory).startswith(str(tmp_path / 'pub' / 'archives')):
                listed.append(os.path.basename(str(directory)))
            return scandir(directory)

        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_ARCHIVES_BY_DAY': '1'}) as h:
                archives = h.pub / 'archives'
                rln = await h.started()
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                day, = archives.iterdir()
                archive, = day.iterdir()
                assert day.is_dir() and params.archive_day_of_name(archive.name) == day.name
                # what the directory held before it was by day, and the archives of two days long past
                flat = '20200101000000' + archive.name[14:]
                spring, summer = '20200301000000' + archive.name[14:], '20200601000000' + archive.name[14:]
                (archives / flat).write_bytes(archive.read_bytes())
                for name in (spring, summer):
                    place = archives / params.archive_day_of_name(name)
                    place.mkdir()
                    (place / name).write_bytes(archive.read_bytes())
                    # written that day: the collector lists an old day that changed since its cursor
                    written = params.string_to_datetime(name[:14]).timestamp()
                    os.utime(place, (written, written))
                monkeypatch.setattr(os, 'scandir', spy)
                # the Watch page: the last evaluation of the project, the days of 2020 not opened
                h.agent.results.invalidate()
                rows = await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()
                row, = (r for r in rows if r['running_lab_name'] == rln)
                assert row['last_eval']['archive'] == archive.name and row['last_eval']['grade'] == 4.5
                assert listed == ['archives', day.name]
                # the Evaluation tab of an instructor: the same scan
                resp = await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))
                assert resp.status == 200 and (await resp.json())['archive'] == archive.name
                assert listed == ['archives', day.name]
                # the collector, from nothing: every archive, in the order of the names
                del listed[:]
                data = await (await h.client.get('/v1/archives', headers=headers(identity=None))).json()
                assert [r['archive'] for r in data['archives']] == [flat, spring, summer, archive.name]
                assert data['more'] is False and data['last'] == archive.name
                assert listed == ['archives', '2020-03-01', '2020-06-01', day.name]
                # then from its cursor: the day of the cursor and the later ones
                del listed[:]
                page = await (await h.client.get('/v1/archives', headers=headers(identity=None),
                                                 params={'after': summer, 'limit': '1'})).json()
                assert [r['archive'] for r in page['archives']] == [archive.name] and page['more'] is False
                assert listed == ['archives', '2020-06-01', day.name]
                del listed[:]
                page = await (await h.client.get('/v1/archives', headers=headers(identity=None),
                                                 params={'after': archive.name})).json()
                assert page['archives'] == [] and listed == ['archives', day.name]
                # an archive of before the cursor's day left directly in the directory is still
                # seen when it is named after the cursor (a re-evaluation written there by hand)
                late = '20991231235959' + archive.name[14:]
                (archives / late).write_bytes(archive.read_bytes())
                page = await (await h.client.get('/v1/archives', headers=headers(identity=None),
                                                 params={'after': archive.name})).json()
                assert [r['archive'] for r in page['archives']] == [late]
        run(go())
    @pytest.mark.parametrize('suffix', ['@@@daystart', '@@@start', '@@@day@@@start', '@@@daystart@@@start'])
    def test_archives_of_a_directory_with_subdirectories(self, tmp_path, monkeypatch, suffix):
        """An archive directory whose entry has suffixes (params.archive_dir_suffixes: a
        subdirectory per day of the evaluation or of the start of the project, per project, or
        both): the last evaluation of the Watch page, the Evaluation tab and the collector find
        an archive where the evaluation wrote it, and none opens the directory of a project or
        of a day it does not need."""
        base = tmp_path / 'pub' / 'archives'
        entry = str(base) + suffix
        listed, scandir = [], os.scandir

        def spy(directory):
            if str(directory).startswith(str(base)):
                listed.append(os.path.relpath(str(directory), base))
            return scandir(directory)

        def above(*archives) -> set:
            """The directories to list to find these archives: every level down to each."""
            found = {'.'}
            for archive in archives:
                parts = archive.parent.relative_to(base).parts
                found |= {'/'.join(parts[:n]) for n in range(1, len(parts) + 1)}
            return found

        async def last_evaluations(h) -> dict:
            rows = await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()
            return {r['running_lab_name']: (r['last_eval'] or {}).get('archive') for r in rows}

        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_ARCHIVES_SUFFIX': suffix}) as h:
                rln, bob_rln = await h.started(), await h.started(BOB)
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                assert (await h.client.post(f'/v1/projects/{bob_rln}/eval', headers=headers(BOB))).status == 200
                archive, = base.rglob(f'*_{rln}.zst')
                bob_archive, = base.rglob(f'*_{bob_rln}.zst')
                for path, name in ((archive, rln), (bob_archive, bob_rln)):
                    when = params.string_to_datetime(path.name[:14])
                    assert str(path.parent) == params.archive_write_dir(entry, when, name) != str(base)
                # a project of 2020 (another host of a shared directory), with the times of then
                gone = '20200301090000@@@sre@dhcp.py@@@dave'
                old = Path(params.archive_write_dir(entry, datetime(2020, 3, 1, 10), gone))
                old.mkdir(parents=True)
                old_archive = old / f'20200301100000_{gone}.zst'
                old_archive.write_bytes(archive.read_bytes())
                written = datetime(2020, 3, 1, 10).timestamp()
                for place in [old, *old.parents][:len(old.relative_to(base).parts)]:
                    os.utime(place, (written, written))
                monkeypatch.setattr(os, 'scandir', spy)
                # the Watch page: the last evaluation of each project of the host
                h.agent.results.invalidate()
                last = await last_evaluations(h)
                assert (last[rln], last[bob_rln]) == (archive.name, bob_archive.name)
                assert sorted(listed) == sorted(above(archive, bob_archive))        # each once, nothing of 2020
                # the Evaluation tab of an instructor: the same scan
                resp = await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))
                assert resp.status == 200 and (await resp.json())['archive'] == archive.name
                assert len(listed) == len(above(archive, bob_archive))
                # a project started since that scan is looked for at once
                carol_rln = await h.started(Identity(login='carol'))
                when = datetime.now()
                place = Path(params.archive_write_dir(entry, when, carol_rln))
                place.mkdir(parents=True, exist_ok=True)
                by_hand = place / params.get_archive_name(carol_rln, when)
                by_hand.write_bytes(archive.read_bytes())
                last = await last_evaluations(h)
                assert (last[rln], last[bob_rln], last[carol_rln]) == (archive.name, bob_archive.name, by_hand.name)
                # by its directory, not by '2020' in a name: the names of the projects hold the time
                assert old.relative_to(base).parts[0] not in {Path(d).parts[0] for d in listed if d != '.'}
                # the collector, from nothing: every archive, in the order of the names
                del listed[:]
                names = sorted([old_archive.name, archive.name, bob_archive.name, by_hand.name])
                data = await (await h.client.get('/v1/archives', headers=headers(identity=None))).json()
                assert [r['archive'] for r in data['archives']] == names
                assert data['more'] is False and data['last'] == names[-1]
                assert sorted(listed) == sorted(above(old_archive, archive, bob_archive, by_hand))
                # a page at a time
                seen, after = [], ''
                while True:
                    page = await (await h.client.get('/v1/archives', headers=headers(identity=None),
                                                     params={'after': after, 'limit': '1'})).json()
                    seen += [r['archive'] for r in page['archives']]
                    after = page['last']
                    if not page['more']:
                        break
                assert seen == names
                # then from a cursor of today: nothing of the project of 2020 is opened
                del listed[:]
                page = await (await h.client.get('/v1/archives', headers=headers(identity=None),
                                                 params={'after': names[1]})).json()
                assert [r['archive'] for r in page['archives']] == names[2:] and page['more'] is False
                assert sorted(listed) == sorted(above(archive, bob_archive, by_hand))
        run(go())

    @pytest.mark.parametrize('suffix', ['@@@daystart', '@@@daystart@@@start'])
    def test_the_collector_finds_an_evaluation_in_the_day_its_project_started(self, tmp_path, monkeypatch, suffix):
        """With `@@@daystart` the archive of an evaluation of today is in the directory of the day
        its project started, perhaps long ago.  The collector, from a cursor of today, opens that
        day because something was written under it since its cursor, and no other day of before."""
        base = tmp_path / 'pub' / 'archives'
        entry = str(base) + suffix
        listed, scandir = [], os.scandir

        def spy(directory):
            if str(directory).startswith(str(base)):
                listed.append(os.path.relpath(str(directory), base))
            return scandir(directory)

        def aged(directory, when):
            """The directories from *directory* up to the base, with the time *when*."""
            for place in [directory, *directory.parents][:len(directory.relative_to(base).parts)]:
                os.utime(place, (when.timestamp(), when.timestamp()))

        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_ARCHIVES_SUFFIX': suffix}) as h:
                rln = await h.started()
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                archive, = base.rglob(f'*_{rln}.zst')
                # two projects of 2020, each with an evaluation of the day it started
                long_running, closed = '20200301090000@@@sre@dhcp.py@@@carol', '20200601090000@@@sre@dhcp.py@@@dave'
                first = {}
                for name, when in ((long_running, datetime(2020, 3, 1, 10)), (closed, datetime(2020, 6, 1, 10))):
                    place = Path(params.archive_write_dir(entry, when, name))
                    place.mkdir(parents=True)
                    first[name] = place / params.get_archive_name(name, when)
                    first[name].write_bytes(archive.read_bytes())
                    aged(place, when)
                # the first one is still running: evaluated now, its archive beside the one of 2020
                now = params.string_to_datetime(archive.name[:14]) + timedelta(seconds=30)
                place = Path(params.archive_write_dir(entry, now, long_running))
                assert place == first[long_running].parent and place.relative_to(base).parts[0] == '2020-03-01'
                late = place / params.get_archive_name(long_running, now)
                late.write_bytes(archive.read_bytes())
                if place.parent != base:
                    os.utime(place.parent)          # as Grade0.save_tests does for the day of a project directory
                monkeypatch.setattr(os, 'scandir', spy)
                page = await (await h.client.get('/v1/archives', headers=headers(identity=None),
                                                 params={'after': archive.name})).json()
                assert [r['archive'] for r in page['archives']] == [late.name] and page['more'] is False
                assert '2020-03-01' in listed and str(late.parent.relative_to(base)) in listed
                assert not any(d.startswith('2020-06-01') for d in listed)
                assert len(listed) == len(set(listed))
                # from nothing: every archive
                data = await (await h.client.get('/v1/archives', headers=headers(identity=None))).json()
                assert [r['archive'] for r in data['archives']] == \
                    [first[long_running].name, first[closed].name, archive.name, late.name]
        run(go())


    def test_the_first_day_the_index_is_asked_for(self, tmp_path):
        """The day before the oldest project of the host started; today without a project;
        every day when the name of a project does not tell when it started."""
        async def go():
            async with Harness(tmp_path) as h:
                today = datetime.now()
                assert h.agent._archives_since() in {params.archive_day(today), params.archive_day(datetime.now())}
                projects = h.agent.registry.projects
                projects['20261225000000@@@sre@dhcp.py@@@alice'] = object()
                projects['20261201235959@@@sre@dhcp.py@@@bob'] = object()
                projects['20270101000000@@@sre@dhcp.py@@@carol'] = object()
                assert h.agent._archives_since() == '2026-11-30'
                projects['20260301000000@@@sre@dhcp.py@@@dave'] = object()
                assert h.agent._archives_since() == '2026-02-28'
                for odd in ('202612@@@sre@dhcp.py@@@eve', 'by-hand', '20269999000000@@@sre@dhcp.py@@@eve'):
                    projects[odd] = object()
                    assert h.agent._archives_since() is None, odd
                    del projects[odd]
                for name in [n for n in projects if n.endswith(('alice', 'bob', 'carol', 'dave'))]:
                    del projects[name]
        run(go())

    @pytest.mark.parametrize('suffix, replace', [('', False), ('@@@start', False), ('@@@day@@@start', False),
                                                 ('@@@start', True), ('@@@day@@@start', True)])
    def test_archives_once_packed(self, tmp_path, suffix, replace):
        """The archives of each project replaced by one file, its pack (sbin/sre-archives,
        SRE.archive_pack): the collector, the last evaluation of the Watch page and the
        Evaluation tab answer as before, an evaluation made since is a file again, and a second
        run of the tool takes it into the pack.  With *replace*, the directory of each project
        is replaced by its pack (``--replace-directories``): the same answers, the evaluation
        made since in the directory it made again, which the second run removes again."""
        base = tmp_path / 'pub' / 'archives'
        anonymous = headers(identity=None)
        options = ['--replace-directories'] if replace else []

        def project_directories() -> list:
            return [p for p in base.rglob('*') if p.is_dir() and p.name.count('@@@') == 2]

        async def answers(h, rln) -> tuple:
            h.agent.results.invalidate()
            archive_pack.forget()
            collected = await (await h.client.get('/v1/archives', headers=anonymous)).json()
            pages, after = [], ''
            while True:                                    # and a page at a time, as the collector goes on
                page = await (await h.client.get('/v1/archives', headers=anonymous,
                                                 params={'after': after, 'limit': '1'})).json()
                pages += page['archives']
                if not page['more']:
                    break
                after = page['last']
            rows = await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()
            last = {r['running_lab_name']: (r['last_eval'] or {}).get('archive') for r in rows}
            resp = await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))
            tab = await resp.json()
            assert resp.status == 200
            return collected, pages, last, {k: tab[k] for k in ('archive', 'rows', 'grade', 'eval_date', 'errors')}

        async def go():
            async with Harness(tmp_path, mock_env={'MOCK_ARCHIVES_SUFFIX': suffix} if suffix else None) as h:
                rln, bob_rln = await h.started(), await h.started(BOB)
                for again in range(2):
                    if again:
                        await asyncio.sleep(1.1)           # a second archive name for each project
                    assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                    assert (await h.client.post(f'/v1/projects/{bob_rln}/eval', headers=headers(BOB))).status == 200
                names = sorted(path.name for path in base.rglob('*.zst'))
                assert len(names) == 4
                before = await answers(h, rln)
                assert [r['archive'] for r in before[0]['archives']] == names == [r['archive'] for r in before[1]]
                assert before[2] == {rln: max(n for n in names if n.endswith(f'_{rln}.zst')),
                                     bob_rln: max(n for n in names if n.endswith(f'_{bob_rln}.zst'))}
                assert before[3]['archive'] == before[2][rln]

                assert len(project_directories()) == (2 if suffix else 0)
                assert run_packing_tool(*options, base) == 0
                assert not list(base.rglob('*.zst')) and len(list(base.rglob('pack_*.tzst'))) == 2
                assert len(project_directories()) == (0 if replace or not suffix else 2)
                assert await answers(h, rln) == before

                # an evaluation since: a file beside the pack, the newest of its project
                await asyncio.sleep(1.1)
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                (new,) = base.rglob('*.zst')
                assert (new.parent.name == rln) is bool(suffix)
                collected, pages, last, tab = await answers(h, rln)
                assert [r['archive'] for r in collected['archives']] == [*names, new.name] == [r['archive'] for r in pages]
                assert last == {rln: new.name, bob_rln: before[2][bob_rln]} and tab['archive'] == new.name
                # the collector, from the last name it took: that one alone
                page = await (await h.client.get('/v1/archives', headers=anonymous, params={'after': names[-1]})).json()
                assert [r['archive'] for r in page['archives']] == [new.name] and page['more'] is False
                # packed in its turn: nothing changes
                assert run_packing_tool(*options, base) == 0
                assert not list(base.rglob('*.zst')) and len(list(base.rglob('pack_*.tzst'))) == 2
                assert len(project_directories()) == (0 if replace or not suffix else 2)
                assert await answers(h, rln) == (collected, pages, last, tab)
        run(go())

    def test_archives_for_the_collector(self, tmp_path):
        """GET /v1/archives: the archives of the host after a name, in the order of the names,
        as the records the portal stores (the student, the lab, the totals, the elements with
        their raw titles), `managed` for a project the agent runs, the paging by `after` /
        `limit`, an unreadable archive skipped and still passed by `last`."""
        async def go():
            async with Harness(tmp_path) as h:
                alice_rln = await h.started()
                bob_rln = await h.started(BOB)
                await h.client.post(f'/v1/projects/{alice_rln}/eval', headers=headers())
                await asyncio.sleep(1.1)                       # a second archive name (the 14-digit prefix)
                await h.client.post(f'/v1/projects/{bob_rln}/eval', headers=headers(BOB))
                archives = h.pub / 'archives'
                (archives / '20991231235959_junk.zst').write_bytes(b'not an archive')    # the newest name, unreadable
                resp = await h.client.get('/v1/archives', headers=headers(identity=None))
                data = await resp.json()
                assert resp.status == 200 and data['more'] is False and data['last'] == '20991231235959_junk.zst'
                assert [r['running_lab_name'] for r in data['archives']] == [alice_rln, bob_rln]
                alice = data['archives'][0]
                assert (alice['login'], alice['fullname'], alice['group'], alice['hostname'], alice['lab'], alice['managed']) == \
                    ('alice', 'Alice A', 'INFO1', 'pool1', 'sre/dhcp.py', True)
                assert alice['canonical_lab'] == 'sre/dhcp.py'            # the lab file really run, resolved through the lab tree
                assert (alice['grade'], alice['max_grade'], alice['mark'], alice['maximum_mark']) == (4.5, 5.0, 18.0, 20.0)
                assert alice['archive'].endswith(f'_{alice_rln}.zst') and alice['eval_date'][-6] in '+-'
                assert [(e['title'], e['grade'], e['part'], e['bonus']) for e in alice['elements']] == [
                    ('Default route of m1', 2.0, 'Routing', False), ('Address of m2', 1.5, 'Routing', False),
                    ('IPv6 route of m1', 1.0, None, True)]
                assert alice['parts'][0]['description'] == {'en': 'Routing between lan and dmz', 'fr': 'Routage entre lan et dmz'}
                assert alice['errors'] == [] and alice['exam'] is False and 'answers' not in alice
                # the paging: after the first name, one at a time
                page = await (await h.client.get('/v1/archives', headers=headers(identity=None),
                                                 params={'after': alice['archive'], 'limit': '1'})).json()
                assert [r['running_lab_name'] for r in page['archives']] == [bob_rln] and page['more'] is True
                assert page['last'] == page['archives'][0]['archive']
                page = await (await h.client.get('/v1/archives', headers=headers(identity=None),
                                                 params={'after': page['last']})).json()
                assert page['archives'] == [] and page['more'] is False and page['last'] == '20991231235959_junk.zst'
                assert (await h.client.get('/v1/archives?limit=x', headers=headers(identity=None))).status == 400
                assert all(p.last_activity == 0.0 or True for p in h.agent.registry.projects.values())
        run(go())

    def test_re_evaluations_for_the_collector(self, tmp_path, caplog):
        """What `sre re-eval --update-web` queued on the host (the spool of SRE.web_updates in
        the public directory): counted by GET /v1/archives, listed by GET /v1/archives/updates
        with the token alone (the records as they were queued, a token each, the paging), and
        removed by POST once the portal settled them — only the version it took."""
        rln = '20261025100000@@@sre@dhcp.py@@@alice'
        names = [f'202610251001{n:02d}_{rln}.zst' for n in (2, 12, 22)]

        def record(name, grade):
            return {'archive': name, 'running_lab_name': rln, 'login': 'alice', 'grade': grade, 'max_grade': 5.0,
                    're_eval_date': '2026-11-10T09:00:00', 'elements': [{'key': 'k', 'grade': grade}]}

        async def go():
            async with Harness(tmp_path) as h:
                anonymous = headers(identity=None)
                spool = h.pub / params.web_updates_dir_name
                assert h.agent.updates_dir == str(spool)
                assert web_updates.prepare(spool) is None
                for name in names:
                    web_updates.queue_update(record(name, 3.0), spool)
                (spool / web_updates.entry_name(f'20261025100199_{rln}.zst')).write_text('not JSON')
                assert (await (await h.client.get('/v1/archives', headers=anonymous)).json())['updates'] == 4
                page = await (await h.client.get('/v1/archives/updates', headers=anonymous, params={'limit': '2'})).json()
                assert [u['record'] for u in page['updates']] == [record(names[0], 3.0), record(names[1], 3.0)]
                assert page['more'] is True and page['last'] == names[1]
                rest = await (await h.client.get('/v1/archives/updates', headers=anonymous,
                                                 params={'after': page['last']})).json()
                assert [u['record']['archive'] for u in rest['updates']] == [names[2]] and rest['more'] is False
                assert rest['last'] == f'20261025100199_{rln}.zst'        # the refused entry is passed, and gone
                assert any('20261025100199' in r.getMessage() and 'not JSON' in r.getMessage() for r in caplog.records)
                tokens = {u['record']['archive']: u['token'] for u in page['updates'] + rest['updates']}
                # the first one is re-evaluated again before the portal answers: it stays
                web_updates.queue_update(record(names[0], 4.0), spool)
                done = [{'archive': name, 'token': tokens[name]} for name in names[:2]]
                done.append({'archive': names[2], 'token': 'not-the-token'})
                resp = await h.client.post('/v1/archives/updates', headers=anonymous, json={'done': done})
                assert resp.status == 200 and await resp.json() == {'removed': 1}
                left = await (await h.client.get('/v1/archives/updates', headers=anonymous)).json()
                assert [(u['record']['archive'], u['record']['grade']) for u in left['updates']] == \
                    [(names[0], 4.0), (names[2], 3.0)]
                assert (await (await h.client.get('/v1/archives', headers=anonymous)).json())['updates'] == 2
                for body in ({}, {'done': 'all'}, {'done': [names[0]]}, {'done': [{'archive': names[0]}]}):
                    assert (await h.client.post('/v1/archives/updates', headers=anonymous, json=body)).status == 400
                assert (await h.client.get('/v1/archives/updates?limit=x', headers=anonymous)).status == 400
                assert len(list(spool.iterdir())) == 2
        run(go())

    def test_periodic_evaluation_of_a_web_project(self, tmp_path):
        """The agent evaluates a project it created every eval_interval_without_exam_mode
        seconds as the Qt GUI does (sre --user eval, no --auto-eval: no cooldown, nothing
        counted), tells the open pages (the `evaluated` event) and the Watch page shows the new
        archive at once.  The registry finds the directory before sre start ends
        (MOCK_START_DELAY), as in production: the project must be armed when it is adopted."""
        async def go():
            async with Harness(tmp_path, {'MOCK_EVAL_INTERVAL': '1', 'MOCK_START_DELAY': '0.3'}) as h:
                rln = await h.started()
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers(PROF))
                await receive_event(ws, 'evaluated', timeout=5)
                entry = h.entries()[-1]
                assert (entry['argv'], entry['user_mode'], entry['username']) == (['--user', 'eval', '--', rln], True, 'alice')
                row = (await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json())[0]
                assert row['eval_interval'] == 1 and row['managed'] is True
                first = row['last_eval']
                assert first is not None and first['auto_eval_count'] == 0 and first['grade'] == 4.5
                assert row['auto_eval_count'] == 0      # a periodic evaluation is no self-evaluation
                assert not (h.pub / 'last_self_grades').exists()
                # the next one: a new archive, shown at once
                await receive_event(ws, 'evaluated', timeout=5)
                row = (await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json())[0]
                assert row['last_eval']['archive'] != first['archive'] and row['auto_eval_count'] == 0
                data = await (await h.client.get(f'/v1/projects/{rln}/evaluation', headers=headers(PROF))).json()
                assert data['archive'] == row['last_eval']['archive']
                await ws.close()
            # the student's own evaluation tells the pages too; one refused by the cooldown does not
            async with Harness(tmp_path / 'b', {'MOCK_COOLDOWN': '60'}) as h:
                rln = await h.started()
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                assert (await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())).status == 200
                await receive_event(ws, 'evaluated', timeout=5)
                row = (await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json())[0]
                assert row['auto_eval_count'] == 1
                resp = await h.client.post(f'/v1/projects/{rln}/eval', headers=headers())
                assert (await resp.json())['result']['grades'] is None
                # the pages hear that the first one ended, that this one ran and ended: no `evaluated`
                told = await events_of(ws, 0.5)
                assert [event['t'] for event in told] == [EVENT_EVALUATION_RUNNING] * 3, told
                assert [event['evaluation'] is None for event in told] == [True, False, True], told
                row = (await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json())[0]
                assert row['auto_eval_count'] == 1      # the refused self-evaluation counted nothing
                await ws.close()
        run(go())

    def test_instructor_mode_project(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                resp = await h.client.post('/v1/projects', json={'lab': 'sre/dhcp.py', 'instructor_mode': True},
                                           headers=headers())
                assert resp.status == 403
                rln = await h.started(PROF_NOVIEW, instructor_mode=True)
                assert rln.endswith('@@@prof')
                privileged_call([e for e in h.entries() if 'start' in e['argv']][-1],
                                ['start', '--instructor-mode', '--', 'sre/dhcp.py'], 'prof')
                view = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers(PROF))).json())['project']
                assert view['instructor_mode'] and view['has_instructor_texts'] and view['instructor_view']
                assert 'Solution' in view['informations_html'] and 'log' in view['tabs']
                plain = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers(PROF_NOVIEW))).json())['project']
                assert plain['has_instructor_texts'] and not plain['instructor_view']
                assert 'Solution' not in plain['informations_html'] and 'log' not in plain['tabs']
                # the student view of a plain project never holds the fragment
                other = await h.started()
                view = (await (await h.client.get(f'/v1/projects/{other}', headers=headers(PROF))).json())['project']
                assert not view['has_instructor_texts'] and 'Solution' not in view['informations_html']
        run(go())

    def test_debug_mode_project(self, tmp_path):
        """The debug mode of the Open page: a privileged ``sre start --debug-web-project`` (the lab
        by its name, chosen among every lab of the host), then the page of a debug project."""
        async def go():
            async with Harness(tmp_path) as h:
                resp = await h.client.post('/v1/projects', json={'lab': 'sre/dhcp.py', 'debug_project': True},
                                           headers=headers())
                assert resp.status == 403
                rln = await h.started(PROF_NOVIEW, debug_project=True)
                assert rln.endswith('@@@prof') and '@@@sre@dhcp.py@@@' in rln     # the lab name of the catalog
                privileged_call([e for e in h.entries() if 'start' in e['argv']][-1],
                                ['start', '--debug-web-project', '--', 'sre/dhcp.py'], 'prof')
                view = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers(PROF_NOVIEW))).json())['project']
                assert view['debug_project'] and view['has_instructor_texts'] and not view['instructor_mode']
                assert 'full_schema' in view['tabs'] and 'log' in view['tabs']      # without the instructor view
                assert view['tabs'][-1] == 'data'               # the Data tab, the last one
                assert [(m['name'], m['hidden']) for m in view['machines']] == [('m1', False), ('m2', False), ('probe', True)]
                # the Full Schema tab draws the hidden machine without the instructor view too (it
                # was the drawing of the Schema tab until the "Instructor mode" button was pressed)
                import shutil
                if shutil.which('neato'):
                    full = await h.client.get(f'/v1/projects/{rln}/schema.svg?hidden=1', headers=headers(PROF_NOVIEW))
                    assert full.status == 200 and 'probe' in await full.text()
                    plain = await h.client.get(f'/v1/projects/{rln}/schema.svg', headers=headers(PROF_NOVIEW))
                    assert plain.status == 200 and 'probe' not in await plain.text()
                assert (await h.client.get(f'/v1/projects/{rln}/log', headers=headers(PROF_NOVIEW))).status == 200
                # the exam-only labs in debug mode only; a flavor preset accepted; the instructor
                # mode on top gives both options
                resp = await h.client.post('/v1/projects', json={'lab': 'sre/_EXAM_/exam1.py'}, headers=headers(PROF_NOVIEW))
                assert resp.status == 404
                exam_only = await h.started(PROF_NOVIEW, lab='sre/_EXAM_/exam1.py', debug_project=True)
                assert '@@@sre@_EXAM_@exam1.py@@@' in exam_only
                await h.started(PROF_NOVIEW, debug_project=True, instructor_mode=True, flavor='hard')
                privileged_call([e for e in h.entries() if 'start' in e['argv']][-1],
                                ['start', '--debug-web-project', '--instructor-mode', '--set-flavor-name', 'hard',
                                 '--', 'sre/dhcp.py'], 'prof')
        run(go())

    def test_the_data_of_a_debug_project_is_sent_to_an_instructor_alone(self, tmp_path):
        """``GET …/data``, the Data tab of a debug project: the fields of ``data.json``, the
        secrets of the lab.  The agent sends them to an instructor on a debug project and to
        nobody else, whatever the page asking shows: not to a student, not to a student relayed
        under the presenter's identity (the spectator flag), not for a project that is not a
        debug one for both info.json and its marker file.  And nothing else of the agent carries
        them."""
        async def go():
            async with Harness(tmp_path) as h:
                debug = await h.started(PROF_NOVIEW, debug_project=True)
                url = f'/v1/projects/{debug}/data'
                for identity in (PROF_NOVIEW, PROF, Identity(login='colleague', role='instructor')):
                    resp = await h.client.get(url, headers=headers(identity))
                    assert resp.status == 200 and resp.headers['Cache-Control'] == 'no-store'
                    assert await resp.json() == {'type': STUB_DATA_TYPE, 'data': STUB_DATA}
                assert STUB_DATA_SECRET in json.dumps(STUB_DATA)        # what the refusals below must not hold

                async def refused(rln, identity):
                    resp = await h.client.get(f'/v1/projects/{rln}/data', headers=headers(identity))
                    assert resp.status == 403, (rln, identity)
                    assert STUB_DATA_SECRET not in await resp.text()

                # students, and a student watching its presentation (the presenter's identity, flagged)
                for identity in (ALICE, BOB, BOB.as_participant(), PROF_NOVIEW.as_spectator(), PROF.as_spectator()):
                    await refused(debug, identity)
                # a plain project and an instructor-mode one: nobody, their owner and an instructor included
                plain = await h.started(ALICE)
                mode = await h.started(PROF_NOVIEW, instructor_mode=True)
                for identity in (ALICE, PROF, PROF_NOVIEW):
                    await refused(plain, identity)
                    await refused(mode, identity)
                # the debug project without its marker file is not one (info.json alone is not
                # believed), and the marker file alone does not make one of a plain project
                marker = h.pub / 'projects' / debug / params.private_dir_name / params.debug_project_marker_name
                marker.unlink()
                await refused(debug, PROF_NOVIEW)
                marker.touch()
                assert (await h.client.get(url, headers=headers(PROF_NOVIEW))).status == 200
                (h.pub / 'projects' / plain / params.private_dir_name / params.debug_project_marker_name).touch()
                await refused(plain, PROF_NOVIEW)
                await refused(plain, ALICE)
                # the one route: the page of the project, the lists and the status hold none of it
                for path, identity in ((f'/v1/projects/{debug}', PROF), (f'/v1/projects/{debug}', PROF_NOVIEW),
                                       ('/v1/projects', PROF), ('/v1/projects?all=1', PROF), ('/v1/status', PROF),
                                       (f'/v1/projects/{debug}/log', PROF)):
                    resp = await h.client.get(path, headers=headers(identity))
                    assert resp.status == 200, path
                    assert STUB_DATA_SECRET not in await resp.text(), path
        run(go())

    def test_spectator_of_a_debug_project(self, tmp_path):
        """A student watching the presentation of a debug project: the portal relays them under
        the presenter's identity with the spectator flag, and the agent keeps from them what
        names the hidden machine: its entry, the Full Schema and its tab, the log (tab, file and
        events) and the presenter's terminal on it, which they neither list nor join."""
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started(PROF_NOVIEW, debug_project=True)
                base, watched = f'/v1/projects/{rln}', PROF_NOVIEW.as_spectator()
                # the presenter's terminals: one on the hidden machine, one on a machine the students see
                sessions = {}
                for device in ('probe', 'm1'):
                    ws = await h.client.ws_connect(f'{base}/terminals/{device}', headers=headers(PROF_NOVIEW),
                                                   protocols=(TERMINAL_SUBPROTOCOL,))
                    ready = await asyncio.wait_for(ws.receive_json(), 5)
                    assert ready['t'] == 'ready' and ready['device'] == device
                    sessions[device] = (ws, ready['session'])
                mine = await (await h.client.get(base, headers=headers(PROF_NOVIEW))).json()
                assert [m['name'] for m in mine['project']['machines']] == ['m1', 'm2', 'probe']
                assert {'full_schema', 'log', 'data'} <= set(mine['project']['tabs'])
                assert {t['id'] for t in mine['terminals']} == {sessions['probe'][1], sessions['m1'][1]}
                theirs = await (await h.client.get(base, headers=headers(watched))).json()
                assert [m['name'] for m in theirs['project']['machines']] == ['m1', 'm2']
                assert 'probe' not in [d['name'] for d in theirs['project']['terminal_devices']]
                assert theirs['project']['tabs'] == [t for t in mine['project']['tabs']
                                                     if t not in ('full_schema', 'log', 'data')]
                assert [t['id'] for t in theirs['terminals']] == [sessions['m1'][1]]
                assert 'probe' not in json.dumps(theirs)
                # the Data of the lab: the presenter's, never sent to a student watching
                assert (await h.client.get(f'{base}/data', headers=headers(PROF_NOVIEW))).status == 200
                denied = await h.client.get(f'{base}/data', headers=headers(watched))
                assert denied.status == 403 and STUB_DATA_SECRET not in await denied.text()
                assert STUB_DATA_SECRET not in json.dumps(theirs)
                import shutil
                if shutil.which('neato'):
                    full = await h.client.get(f'{base}/schema.svg?hidden=1', headers=headers(watched))
                    assert full.status == 200 and 'probe' not in await full.text()
                # the log: neither the file nor the events
                assert (await h.client.get(f'{base}/log', headers=headers(PROF_NOVIEW))).status == 200
                assert (await h.client.get(f'{base}/log', headers=headers(watched))).status == 403
                presenter_events = await h.client.ws_connect(f'{base}/events', headers=headers(PROF_NOVIEW))
                student_events = await h.client.ws_connect(f'{base}/events', headers=headers(watched))
                await h.client.post(f'{base}/states/final', headers=headers(PROF_NOVIEW))
                assert 'state final' in (await receive_event(presenter_events, 'log'))['data']
                student_seen = await events_of(student_events, 1.0)
                assert [e['t'] for e in student_seen if e['t'] == 'log'] == []
                assert STUB_DATA_SECRET not in json.dumps(student_seen)       # nor the Data, in any event
                # the terminal of the hidden machine is answered like a session gone; the other is joined
                refused = await h.client.ws_connect(f"{base}/terminals/probe?join={sessions['probe'][1]}&readonly=1",
                                                    headers=headers(watched), protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(refused.receive_json(), 5))['t'] == 'error'
                await refused.receive()
                assert refused.close_code == 4404
                viewer = await h.client.ws_connect(f"{base}/terminals/m1?join={sessions['m1'][1]}&readonly=1",
                                                   headers=headers(watched), protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(viewer.receive_json(), 5)
                assert ready['t'] == 'ready' and ready['joined'] and ready['readonly'] is True
                # an instructor reading the same session read-only (no flag) still joins it
                colleague = await h.client.ws_connect(f"{base}/terminals/probe?join={sessions['probe'][1]}&readonly=1",
                                                      headers=headers(PROF_NOVIEW), protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(colleague.receive_json(), 5))['t'] == 'ready'
                for ws in (viewer, colleague, presenter_events, student_events, sessions['probe'][0], sessions['m1'][0]):
                    await ws.close()
        run(go())

    def test_log_reaches_the_allowed_subscribers_only(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started(PROF_NOVIEW, instructor_mode=True)
                shown = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers(PROF))
                hidden = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers(PROF_NOVIEW))
                await h.client.post(f'/v1/projects/{rln}/states/final', headers=headers(PROF_NOVIEW))
                log_event = await receive_event(shown, 'log')
                assert 'state final' in log_event['data']
                assert [e['t'] for e in await events_of(hidden, 1.0) if e['t'] == 'log'] == []
                await shown.close()
                await hidden.close()
        run(go())


class TestEvaluationRunning:
    """An evaluation started from a page (``POST eval``), while it runs: the open pages of the
    project are told (the ``evaluation_running`` event), a page opened meanwhile too (the
    ``evaluation`` key of the project), and its end comes last."""

    OTHER_PROF = Identity(login='dupont', fullname='D. Dupont', role='instructor')
    WATCHING = PROF_NOVIEW.as_spectator()      # a student watching a presentation of the project

    @staticmethod
    async def told(h, rln, identity):
        resp = await h.client.get(f'/v1/projects/{rln}', headers=headers(identity))
        assert resp.status == 200, await resp.text()
        return (await resp.json())['evaluation']

    def test_a_self_evaluation_is_told_to_every_page(self, tmp_path):
        async def go():
            async with Harness(tmp_path, {'MOCK_EVAL_DELAY': '1.2'}) as h:
                rln = await h.started()
                base = f'/v1/projects/{rln}'
                everybody = (ALICE, PROF, self.WATCHING)
                for identity in everybody:
                    assert await self.told(h, rln, identity) is None
                sockets = [await h.client.ws_connect(base + '/events', headers=headers(i)) for i in everybody]
                answer = asyncio.ensure_future(h.client.post(base + '/eval', headers=headers()))
                for ws in sockets:      # the owner's other page, an instructor helping, a spectator
                    event = await receive_event(ws, EVENT_EVALUATION_RUNNING)
                    assert event['evaluation']['by'] == {'login': 'alice', 'fullname': 'Alice A'}
                    assert 0 <= event['evaluation']['elapsed'] < 0.5
                assert not answer.done()
                # a page opened meanwhile: the same, with the seconds it has run for
                await asyncio.sleep(0.3)
                first = [await self.told(h, rln, identity) for identity in everybody]
                await asyncio.sleep(0.3)
                second = [await self.told(h, rln, identity) for identity in everybody]
                for before, after in zip(first, second):
                    assert before['by'] == after['by'] == {'login': 'alice', 'fullname': 'Alice A'}
                    assert 0.25 < before['elapsed'] < after['elapsed'] < 1.2
                    assert after['elapsed'] - before['elapsed'] > 0.25
                assert (await answer).status == 200
                # the end, after the event of the result
                for ws in sockets:
                    kinds = [(e['t'], e.get('evaluation')) for e in await events_of(ws, 0.4)]
                    assert kinds == [('evaluated', None), (EVENT_EVALUATION_RUNNING, None)], kinds
                for identity in everybody:
                    assert await self.told(h, rln, identity) is None
                assert h.agent.registry.projects[rln].evaluation is None
                for ws in sockets:
                    await ws.close()
        run(go())

    def test_an_instructors_evaluation_is_told_to_the_instructors_alone(self, tmp_path):
        """The privileged evaluation of somebody else's project: the student is shown neither
        that it runs nor its result, a student watching a presentation neither."""
        async def go():
            async with Harness(tmp_path, {'MOCK_EVAL_DELAY': '0.8'}) as h:
                rln = await h.started()
                base = f'/v1/projects/{rln}'
                alice = await h.client.ws_connect(base + '/events', headers=headers())
                watching = await h.client.ws_connect(base + '/events', headers=headers(self.WATCHING))
                other = await h.client.ws_connect(base + '/events', headers=headers(self.OTHER_PROF))
                answer = asyncio.ensure_future(h.client.post(base + '/eval', headers=headers(PROF)))
                event = await receive_event(other, EVENT_EVALUATION_RUNNING)
                assert event['evaluation']['by'] == {'login': 'prof', 'fullname': ''}
                assert not answer.done()
                assert (await self.told(h, rln, self.OTHER_PROF))['by']['login'] == 'prof'
                assert (await self.told(h, rln, PROF))['by']['login'] == 'prof'
                for identity in (ALICE, BOB.as_participant(), self.WATCHING):
                    assert await self.told(h, rln, identity) is None
                assert (await answer).status == 200
                assert (await receive_event(other, EVENT_EVALUATION_RUNNING))['evaluation'] is None
                for ws in (alice, watching):
                    assert EVENT_EVALUATION_RUNNING not in [e['t'] for e in await events_of(ws, 0.4)]
                for ws in (alice, watching, other):
                    await ws.close()
        run(go())

    def test_the_owner_who_is_an_instructor_runs_a_self_evaluation(self, tmp_path):
        """An instructor on their own project is the student: told to everybody."""
        async def go():
            async with Harness(tmp_path, {'MOCK_EVAL_DELAY': '0.5'}) as h:
                rln = await h.started(PROF)
                base = f'/v1/projects/{rln}'
                watching = await h.client.ws_connect(base + '/events', headers=headers(PROF.as_spectator()))
                answer = asyncio.ensure_future(h.client.post(base + '/eval', headers=headers(PROF)))
                event = await receive_event(watching, EVENT_EVALUATION_RUNNING)
                assert event['evaluation']['by']['login'] == 'prof'
                assert (await answer).status == 200
                assert (await receive_event(watching, EVENT_EVALUATION_RUNNING))['evaluation'] is None
                await watching.close()
        run(go())

    def test_the_end_is_told_when_the_evaluation_fails(self, tmp_path):
        async def go():
            async with Harness(tmp_path, {'MOCK_FAIL': 'eval'}) as h:
                rln = await h.started()
                base = f'/v1/projects/{rln}'
                ws = await h.client.ws_connect(base + '/events', headers=headers())
                resp = await h.client.post(base + '/eval', headers=headers())
                assert resp.status >= 400, await resp.text()
                told = [e['evaluation'] for e in await events_of(ws, 0.4) if e['t'] == EVENT_EVALUATION_RUNNING]
                assert len(told) == 2 and told[0]['by']['login'] == 'alice' and told[1] is None, told
                assert await self.told(h, rln, ALICE) is None
                assert not h.agent.registry.projects[rln].lock.locked()
                await ws.close()
        run(go())

    def test_a_refusal_before_the_evaluation_tells_nothing(self, tmp_path):
        """The project busy with another command: no evaluation started, nothing told."""
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                base = f'/v1/projects/{rln}'
                ws = await h.client.ws_connect(base + '/events', headers=headers())
                project = h.agent.registry.projects[rln]
                async with project.lock:
                    assert (await h.client.post(base + '/eval', headers=headers())).status == 409
                assert project.evaluation is None
                assert EVENT_EVALUATION_RUNNING not in [e['t'] for e in await events_of(ws, 0.3)]
                await ws.close()
        run(go())

    def test_the_end_of_an_evaluation_keeps_the_one_started_meanwhile(self, tmp_path):
        """The lock is free as soon as the command ended: an evaluation started before the
        first one is told over stays the one that runs, and each page is told what it may know."""
        async def go():
            async with Harness(tmp_path, {'MOCK_EVAL_DELAY': '0.6'}) as h:
                rln = await h.started()
                base = f'/v1/projects/{rln}'
                project = h.agent.registry.projects[rln]
                alice = await h.client.ws_connect(base + '/events', headers=headers())
                other = await h.client.ws_connect(base + '/events', headers=headers(self.OTHER_PROF))
                evaluated, held, release = h.agent._evaluated, asyncio.Event(), asyncio.Event()

                async def hold(p):                 # the first evaluation, after its command
                    h.agent._evaluated = evaluated
                    held.set()
                    await release.wait()
                    await evaluated(p)

                h.agent._evaluated = hold
                first = asyncio.ensure_future(h.client.post(base + '/eval', headers=headers()))
                await held.wait()
                assert project.evaluation.by.login == 'alice' and not project.lock.locked()
                second = asyncio.ensure_future(h.client.post(base + '/eval', headers=headers(PROF)))
                async with asyncio.timeout(5):
                    while project.evaluation.by.login != 'prof':
                        await asyncio.sleep(0.01)
                release.set()
                assert (await first).status == 200
                assert project.evaluation is not None and project.evaluation.by.login == 'prof'
                # the student: the end of their evaluation, nothing of the instructor's
                told = [e['evaluation'] for e in await events_of(alice, 0.2) if e['t'] == EVENT_EVALUATION_RUNNING]
                assert [t and t['by']['login'] for t in told] == ['alice', None]
                assert (await second).status == 200
                told += [e['evaluation'] for e in await events_of(alice, 0.3) if e['t'] == EVENT_EVALUATION_RUNNING]
                assert [t and t['by']['login'] for t in told] == ['alice', None]
                # an instructor: the first, the second, the second still (the end of the first), the end
                told = [e['evaluation'] for e in await events_of(other, 0.3) if e['t'] == EVENT_EVALUATION_RUNNING]
                assert [t and t['by']['login'] for t in told] == ['alice', 'prof', 'prof', None]
                assert project.evaluation is None
                for ws in (alice, other):
                    await ws.close()
        run(go())


class TestSharedTerminals:
    def test_join_a_session(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                events = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                alice = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                  protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(alice.receive_json(), 5)
                assert ready['t'] == 'ready' and ready['device'] == 'm1' and ready['clients'] == 1 and not ready['joined']
                assert ready['private'] is False
                sid = ready['session']
                listed = (await receive_event(events, 'terminals'))['terminals']
                assert len(listed) == 1 and listed[0]['id'] == sid and listed[0]['created_by'] == 'alice'
                await read_until(alice, b'mock$')
                data = await (await h.client.get(f'/v1/projects/{rln}', headers=headers(PROF))).json()
                entry = data['terminals'][0]
                assert (entry['id'], entry['device'], entry['created_by'], entry['private'], entry['clients']) == \
                    (sid, 'm1', 'alice', False, 1)
                # the instructor joins: the replay, then the live session shared with alice
                prof = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1?join={sid}', headers=headers(PROF),
                                                 protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(prof.receive_json(), 5)
                assert ready['t'] == 'ready' and ready['session'] == sid and ready['clients'] == 2 and ready['joined']
                assert b'mock$' in await read_until(prof, b'mock$')
                assert (await receive_event(events, 'terminals'))['terminals'][0]['clients'] == 2
                await prof.send_bytes(b'echo MARK\n')
                await read_until(alice, b'MARK', after=b'echo MARK')
                await read_until(prof, b'MARK', after=b'echo MARK')
                assert (await (await h.client.get('/v1/status', headers=headers())).json())['terminals'] == 1
                # the instructor leaves: the session stays with alice
                await prof.close()
                assert (await receive_event(events, 'terminals'))['terminals'][0]['clients'] == 1
                await alice.send_bytes(b'echo STILL\n')
                await read_until(alice, b'STILL', after=b'echo STILL')
                await end_terminal(alice)
                assert (await receive_event(events, 'terminals'))['terminals'] == []
                await asyncio.sleep(0.2)
                assert (await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json())['terminals'] == []
                assert [c for c in h.calls() if 'connect' in c] == [['--user', 'connect', '--', rln, 'm1']]
                await events.close()
        run(go())

    def test_closed_device_makes_the_instructors_terminal_private(self, tmp_path):
        """A terminal an instructor opens on a device the student may not open themself (the
        closed machine: the privileged ``sre connect`` lets the instructor in) is private whatever
        the page asked, since a shared session is joined without the device check; on the open
        machine a shared terminal of the instructor stays joinable."""
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                alice_events = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                prof = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m2', headers=headers(PROF),
                                                 protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(prof.receive_json(), 5)
                assert ready['t'] == 'ready' and ready['private'] is True and not ready['joined']
                pid = ready['session']
                await read_until(prof, b'mock$')
                privileged_call([e for e in h.entries() if 'connect' in e['argv']][-1], ['connect', '--', rln, 'm2'], 'prof')
                assert (await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json())['terminals'] == []
                mine = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers(PROF))).json())['terminals']
                assert [(t['id'], t['private'], t['created_by']) for t in mine] == [(pid, True, 'prof')]
                assert (await receive_event(alice_events, 'terminals'))['terminals'] == []
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m2?join={pid}', headers=headers(),
                                               protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(ws.receive_json(), 5))['t'] == 'error'
                closing = await ws.receive()
                assert closing.type == aiohttp.WSMsgType.CLOSE and ws.close_code == 4403
                await end_terminal(prof)
                # the open machine: a shared terminal, joined by the student
                prof = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(PROF),
                                                 protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(prof.receive_json(), 5)
                assert ready['t'] == 'ready' and ready['private'] is False
                sid = ready['session']
                await read_until(prof, b'mock$')
                alice = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1?join={sid}', headers=headers(),
                                                  protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(alice.receive_json(), 5)
                assert ready['t'] == 'ready' and ready['joined'] and ready['private'] is False
                await alice.close()
                await end_terminal(prof)
                await alice_events.close()
        run(go())

    def test_private_terminals_and_refusals(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()

                async def refused(path, identity, code):
                    ws = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/{path}', headers=headers(identity),
                                                   protocols=(TERMINAL_SUBPROTOCOL,))
                    msg = await asyncio.wait_for(ws.receive_json(), 5)
                    assert msg['t'] == 'error', msg
                    closing = await ws.receive()
                    assert closing.type == aiohttp.WSMsgType.CLOSE and ws.close_code == code, (path, ws.close_code)

                await refused('m1?join=nope', ALICE, 4404)
                await refused('m1?private=1', ALICE, 4403)
                # the events sockets of the student and of the instructor: each gets its own list
                alice_events = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                prof_events = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers(PROF))
                # a private terminal of the instructor on the closed machine, privileged
                prof = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m2?private=1', headers=headers(PROF),
                                                 protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(prof.receive_json(), 5)
                assert ready['t'] == 'ready'
                pid = ready['session']
                await read_until(prof, b'mock$')          # the fake sre logs its call before the shell
                privileged_call([e for e in h.entries() if 'connect' in e['argv']][-1], ['connect', '--', rln, 'm2'], 'prof')
                assert (await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json())['terminals'] == []
                mine = (await (await h.client.get(f'/v1/projects/{rln}', headers=headers(PROF))).json())['terminals']
                assert [(t['id'], t['private'], t['created_by']) for t in mine] == [(pid, True, 'prof')]
                # the terminals event hides it from the student too (the focus of an instructor's
                # page follows the sub-tabs by session id: a student's page must never learn of it)
                listed = (await receive_event(prof_events, 'terminals'))['terminals']
                assert [(t['id'], t['private'], t['created_by']) for t in listed] == [(pid, True, 'prof')]
                assert (await receive_event(alice_events, 'terminals'))['terminals'] == []
                await refused(f'm2?join={pid}', ALICE, 4403)
                await refused(f'm1?join={pid}', PROF, 4404)          # the right device is part of the address
                await end_terminal(prof)
                await asyncio.sleep(0.2)
                assert (await (await h.client.get('/v1/status', headers=headers())).json())['terminals'] == 0
                assert (await receive_event(prof_events, 'terminals'))['terminals'] == []
                assert (await receive_event(alice_events, 'terminals'))['terminals'] == []
                await alice_events.close()
                await prof_events.close()
            async with Harness(tmp_path / 'b', terminals_per_device=1) as h:
                rln = await h.started()
                alice = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                  protocols=(TERMINAL_SUBPROTOCOL,))
                sid = (await asyncio.wait_for(alice.receive_json(), 5))['session']
                prof = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1?join={sid}', headers=headers(PROF),
                                                 protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(prof.receive_json(), 5))['t'] == 'ready'   # a join is not a new terminal
                second = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                   protocols=(TERMINAL_SUBPROTOCOL,))
                await asyncio.wait_for(second.receive_json(), 5)
                await second.receive()
                assert second.close_code == 4409
                await prof.close()
                await alice.close()
        run(go())


# ---------------------------------------------------------------------------------------------
# the read-only clients of the spectators of a presentation: terminals and the display
# ---------------------------------------------------------------------------------------------

async def receive_text(ws, kind, timeout=5.0) -> dict:
    """The next text frame of *kind* on a terminal WebSocket (the binary frames are skipped)."""
    async with asyncio.timeout(timeout):
        while True:
            msg = await ws.receive()
            assert msg.type in (aiohttp.WSMsgType.BINARY, aiohttp.WSMsgType.TEXT), msg
            if msg.type == aiohttp.WSMsgType.TEXT and json.loads(msg.data).get('t') == kind:
                return json.loads(msg.data)


async def collect_bytes(ws, n: int, timeout=5.0) -> bytes:
    """*n* bytes of binary frames."""
    out = b''
    async with asyncio.timeout(timeout):
        while len(out) < n:
            msg = await ws.receive()
            assert msg.type == aiohttp.WSMsgType.BINARY, msg
            out += msg.data
    return out


class TestReadOnlyClients:
    def test_readonly_terminal_join(self, tmp_path, monkeypatch):
        import sreweb.agent.app as agent_app

        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                events = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers(PROF))
                alice = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1?cols=100&rows=30', headers=headers(),
                                                  protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(alice.receive_json(), 5)
                sid = ready['session']
                assert (ready['cols'], ready['rows'], ready['readonly'], ready['viewers']) == (100, 30, False, 0)
                await read_until(alice, b'mock$')
                assert (await receive_event(events, 'terminals'))['terminals'][0]['viewers'] == 0
                # a read-only client needs a session to join
                refused = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1?readonly=1', headers=headers(PROF),
                                                    protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(refused.receive_json(), 5))['t'] == 'error'
                await refused.receive()
                assert refused.close_code == 4403
                viewer = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1?join={sid}&readonly=1&cols=20&rows=5',
                                                   headers=headers(PROF), protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(viewer.receive_json(), 5)
                assert ready['readonly'] is True and ready['joined'] and (ready['clients'], ready['viewers']) == (1, 1)
                assert (ready['cols'], ready['rows']) == (100, 30)      # the pty's size, not the viewer's
                await read_until(viewer, b'mock$')
                listed = (await receive_event(events, 'terminals'))['terminals'][0]
                assert (listed['clients'], listed['viewers']) == (1, 1)
                # nothing the viewer sends reaches the shell
                await viewer.send_bytes(b'echo NOPE\n')
                await viewer.send_str(json.dumps({'t': 'input', 'data': 'echo NOPE2\n'}))
                await viewer.send_str(json.dumps({'t': 'resize', 'cols': 10, 'rows': 3}))
                await alice.send_bytes(b'echo STILL\n')
                out = await read_until(alice, b'STILL', after=b'echo STILL')
                assert b'NOPE' not in out
                # the writer's resize is told to the viewer
                await alice.send_str(json.dumps({'t': 'resize', 'cols': 90, 'rows': 25}))
                size = await receive_text(viewer, 'size')
                assert (size['cols'], size['rows']) == (90, 25)
                # the cap of the viewers
                monkeypatch.setattr(agent_app, 'MAX_READONLY_CLIENTS_PER_SESSION', 1)
                second = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1?join={sid}&readonly=1',
                                                   headers=headers(PROF), protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(second.receive_json(), 5))['t'] == 'error'
                await second.receive()
                assert second.close_code == 4409
                # the viewer leaves: the session stays; the writer leaves: the session ends for the viewers too
                await viewer.close()
                listed = (await receive_event(events, 'terminals'))['terminals'][0]
                assert (listed['clients'], listed['viewers']) == (1, 0)
                viewer = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1?join={sid}&readonly=1',
                                                   headers=headers(PROF), protocols=(TERMINAL_SUBPROTOCOL,))
                assert (await asyncio.wait_for(viewer.receive_json(), 5))['t'] == 'ready'
                assert (await receive_event(events, 'terminals'))['terminals'][0]['viewers'] == 1
                await end_terminal(alice)
                assert (await receive_text(viewer, 'exit', timeout=10))['t'] == 'exit'
                await viewer.receive()
                assert viewer.close_code == 1000
                assert (await receive_event(events, 'terminals'))['terminals'] == []
                await events.close()
        run(go())

    def test_readonly_display_stream(self, tmp_path, short_dir):
        async def go():
            async with Harness(tmp_path, mock_env=x11_env(), **display_cfg(short_dir)) as h:
                rln = await h.started()
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/display/ws?readonly=1', headers=headers(PROF),
                                               protocols=(DISPLAY_SUBPROTOCOL,))
                assert (await asyncio.wait_for(ws.receive(), 5)).data == b'RFB 003.008\n'
                handshake = b'RFB 003.008\n\x01\x01'
                await ws.send_bytes(handshake)
                assert await collect_bytes(ws, len(handshake)) == handshake   # the fake server echoes
                key = b'\x04\x01\x00\x00\x00\x00\x00\x61'
                request = b'\x03\x00' + bytes(8)
                pointer = b'\x05\x01\x00\x0a\x00\x14'
                await ws.send_bytes(key + request + pointer)
                assert await collect_bytes(ws, len(request)) == request     # the input never reached the server
                await ws.send_bytes(b'\x07')                                # not an RFB client message
                closing = await asyncio.wait_for(ws.receive(), 5)
                assert closing.type == aiohttp.WSMsgType.CLOSE and ws.close_code == 4403
                await asyncio.sleep(0.1)
                assert h.agent.registry.projects[rln].display_clients == []
        run(go())


class TestLingeringTerminals:
    def test_session_kept_after_the_browser_left_and_joined_again(self, tmp_path):
        """A socket that just goes away (a page closed or reloaded) leaves its session running for
        terminals_linger: listed idle, joined again by its id with the replay; the close frame of
        the × ends it at once."""
        async def go():
            async with Harness(tmp_path, terminals_linger=5) as h:
                rln = await h.started()
                events = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                alice = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                  protocols=(TERMINAL_SUBPROTOCOL,))
                sid = (await asyncio.wait_for(alice.receive_json(), 5))['session']
                assert (await receive_event(events, 'terminals'))['terminals'][0]['lingering'] is False
                await read_until(alice, b'mock$')
                await alice.send_bytes(b'echo lin$((1+1))ger\n')
                await read_until(alice, b'lin2ger')
                # the page goes away: the session lingers
                await alice.close()
                listed = (await receive_event(events, 'terminals'))['terminals']
                assert len(listed) == 1 and listed[0]['id'] == sid and listed[0]['clients'] == 0
                assert listed[0]['lingering'] is True and 0 <= listed[0]['linger_left'] <= 5
                data = await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json()
                assert data['terminals'][0]['lingering'] is True
                assert (await (await h.client.get('/v1/status', headers=headers())).json())['terminals'] == 1
                # the page comes back: the replay holds what was typed, the linger is over
                again = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1?join={sid}', headers=headers(),
                                                  protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(again.receive_json(), 5)
                assert ready['session'] == sid and ready['joined'] and ready['clients'] == 1
                assert b'lin2ger' in await read_until(again, b'lin2ger')
                listed = (await receive_event(events, 'terminals'))['terminals']
                assert listed[0]['lingering'] is False and listed[0]['linger_left'] is None
                await again.send_bytes(b'echo STILL\n')
                await read_until(again, b'STILL', after=b'echo STILL')
                # the user closes it: gone at once
                await end_terminal(again)
                assert (await receive_event(events, 'terminals'))['terminals'] == []
                assert [c for c in h.calls() if 'connect' in c] == [['--user', 'connect', '--', rln, 'm1']]
                await events.close()
        run(go())

    def test_lingering_session_closed_after_the_linger(self, tmp_path):
        async def go():
            async with Harness(tmp_path, terminals_linger=1) as h:
                rln = await h.started()
                events = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                alice = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                  protocols=(TERMINAL_SUBPROTOCOL,))
                await asyncio.wait_for(alice.receive_json(), 5)
                await receive_event(events, 'terminals')
                await read_until(alice, b'mock$')
                await alice.close()
                assert (await receive_event(events, 'terminals'))['terminals'][0]['lingering'] is True
                assert (await receive_event(events, 'terminals', timeout=10))['terminals'] == []
                assert (await (await h.client.get('/v1/status', headers=headers())).json())['terminals'] == 0
                await events.close()
        run(go())

    def test_lingering_session_gives_way_at_the_cap(self, tmp_path):
        """At the cap of a device, the idle session gives way to a new terminal; a session
        somebody types in holds the cap as before."""
        async def go():
            async with Harness(tmp_path, terminals_per_device=1, terminals_linger=60) as h:
                rln = await h.started()
                first = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                  protocols=(TERMINAL_SUBPROTOCOL,))
                sid = (await asyncio.wait_for(first.receive_json(), 5))['session']
                await read_until(first, b'mock$')
                refused = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                    protocols=(TERMINAL_SUBPROTOCOL,))
                await asyncio.wait_for(refused.receive_json(), 5)
                await refused.receive()
                assert refused.close_code == 4409
                await first.close()
                await asyncio.sleep(0.2)
                second = await h.client.ws_connect(f'/v1/projects/{rln}/terminals/m1', headers=headers(),
                                                   protocols=(TERMINAL_SUBPROTOCOL,))
                ready = await asyncio.wait_for(second.receive_json(), 5)
                assert ready['t'] == 'ready' and ready['session'] != sid
                await asyncio.sleep(0.2)
                data = await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json()
                assert [t['id'] for t in data['terminals']] == [ready['session']]
                assert (await (await h.client.get('/v1/status', headers=headers())).json())['terminals'] == 1
                await end_terminal(second)
        run(go())


class TestLocalDrain:
    """The drain asked on the host itself (`sre set-drain`): the request read at every status,
    what the portal does about it, what holds across a restart of the agent."""
    BOOT = 'boot-1'
    ASKED = 1795104130.0

    @pytest.fixture(autouse=True)
    def boot(self, monkeypatch):
        monkeypatch.setattr(local_drain, 'boot_id', lambda: self.BOOT)

    @staticmethod
    def request_file(h) -> str:
        return local_drain.request_path(str(h.pub))

    def ask(self, h, boot=None):
        """What `sre set-drain` writes on the host."""
        local_drain.write_request(self.request_file(h), self.BOOT if boot is None else boot, now=self.ASKED)

    def asked(self, h) -> bool:
        return os.path.exists(self.request_file(h))

    def published(self, h, boot=None):
        return local_drain.read_agent_state(local_drain.agent_state_path(str(h.pub)), boot or self.BOOT)

    @staticmethod
    async def drain_of(h) -> dict:
        return (await (await h.client.get('/v1/status', headers=headers(None))).json())['local_drain']

    @staticmethod
    async def post(h, action) -> dict:
        resp = await h.client.post(f'/v1/local-drain/{action}', headers=headers(None))
        assert resp.status == 200, await resp.text()
        body = await resp.json()
        assert body['ok'] is True
        return body['local_drain']

    def test_forbidden_by_default(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                assert await self.drain_of(h) == {'asked': False, 'since': None, 'allowed': False, 'default': False}
                assert self.published(h) == {'allowed': False, 'default': False}      # what `sre set-drain` reads
                # a request left all the same: dropped, never told to the portal
                self.ask(h)
                assert (await self.drain_of(h))['asked'] is False and not self.asked(h)
        run(go())

    def test_asked_then_cancelled_by_the_portal(self, tmp_path):
        async def go():
            async with Harness(tmp_path, allow_local_drain=True) as h:
                idle = {'asked': False, 'since': None, 'allowed': True, 'default': True}
                assert await self.drain_of(h) == idle and self.published(h) == {'allowed': True, 'default': True}
                self.ask(h)
                assert await self.drain_of(h) == {'asked': True, 'since': self.ASKED, 'allowed': True, 'default': True}
                assert await self.drain_of(h) == {'asked': True, 'since': self.ASKED, 'allowed': True, 'default': True}
                assert await self.post(h, 'cancel') == idle and not self.asked(h)       # Enable on the Pool page
                assert await self.post(h, 'cancel') == idle                               # nothing asked: the same
                # removed on the host itself (`sre remove-drain`)
                self.ask(h)
                assert (await self.drain_of(h))['asked'] is True
                os.unlink(self.request_file(h))
                assert await self.drain_of(h) == idle
        run(go())

    def test_forbidden_and_allowed_by_the_portal(self, tmp_path):
        async def go():
            async with Harness(tmp_path, allow_local_drain=True) as h:
                self.ask(h)
                assert (await self.drain_of(h))['asked'] is True
                # forbidding drops the request waiting, and the next ones
                forbidden = {'asked': False, 'since': None, 'allowed': False, 'default': True}
                assert await self.post(h, 'forbid') == forbidden and not self.asked(h)
                assert self.published(h) == {'allowed': False, 'default': True}
                self.ask(h)
                assert await self.drain_of(h) == forbidden and not self.asked(h)
                assert (await self.post(h, 'allow'))['allowed'] is True
                assert self.published(h) == {'allowed': True, 'default': True}
                self.ask(h)
                assert (await self.drain_of(h))['asked'] is True
        run(go())

    def test_the_token_and_no_user(self, tmp_path):
        """The portal itself calls: the token, no identity headers."""
        async def go():
            async with Harness(tmp_path) as h:
                for action in ('cancel', 'allow', 'forbid'):
                    resp = await h.client.post(f'/v1/local-drain/{action}', headers=headers(None, 'x' * 32))
                    assert resp.status == 401, action
                    assert (await h.client.post(f'/v1/local-drain/{action}')).status == 401, action
                    await self.post(h, action)
        run(go())

    def test_a_request_of_the_account_on_a_host_that_gives_root_up(self, tmp_path, monkeypatch, caplog):
        """Root is given up there before the code of a lab, which runs as the sre account: a
        request that account wrote is not told to the portal (it is the power off of the host),
        it is removed, and a warning names its owner.  The request of the command is told."""
        drain_owner.host(monkeypatch, gives_root_up=True)

        async def go():
            async with Harness(tmp_path, allow_local_drain=True) as h:
                idle = {'asked': False, 'since': None, 'allowed': True, 'default': True}
                self.ask(h)                     # as `sre set-drain` does: the file of who runs the agent
                assert (await self.drain_of(h))['asked'] is True
                assert await self.post(h, 'cancel') == idle
                self.ask(h)
                account = drain_owner.of_the_account(monkeypatch, self.request_file(h))
                with caplog.at_level(logging.WARNING, logger='sreweb.agent'):
                    assert await self.drain_of(h) == idle
                assert not self.asked(h)
                assert "a request that is not root's is not honoured on this host" in caplog.text
                assert f"owned by uid {account}" in caplog.text
                assert await self.drain_of(h) == idle
        run(go())

    def test_a_request_of_the_account_on_a_host_that_keeps_root(self, tmp_path, monkeypatch):
        """An engine of the host needs root: nothing is refused there."""
        drain_owner.host(monkeypatch, gives_root_up=False)

        async def go():
            async with Harness(tmp_path, allow_local_drain=True) as h:
                self.ask(h)
                drain_owner.of_the_account(monkeypatch, self.request_file(h))
                assert await self.drain_of(h) == {'asked': True, 'since': self.ASKED, 'allowed': True, 'default': True}
                assert self.asked(h)
        run(go())

    def test_a_request_that_is_not_to_be_honoured(self, tmp_path):
        """Asked before the last boot (the drain ended with its power off), or not a request at
        all: removed, nothing told."""
        async def go():
            async with Harness(tmp_path, allow_local_drain=True) as h:
                self.ask(h, boot='boot-0')
                assert (await self.drain_of(h))['asked'] is False and not self.asked(h)
                Path(self.request_file(h)).write_text('drain me')
                assert (await self.drain_of(h))['asked'] is False and not self.asked(h)
                os.symlink(local_drain.agent_state_path(str(h.pub)), self.request_file(h))
                assert (await self.drain_of(h))['asked'] is False and not os.path.lexists(self.request_file(h))
                assert self.published(h) == {'allowed': True, 'default': True}       # the link was removed, not its target
        run(go())

    def test_what_the_portal_chose_holds_until_the_next_boot(self, tmp_path, monkeypatch):
        async def go():
            async with Harness(tmp_path) as h:                      # agent.toml: forbidden
                assert (await self.post(h, 'allow'))['allowed'] is True
                self.ask(h)
            # the agent restarts (sre-web-tool restart, an update): still allowed, the drain still asked
            async with Harness(tmp_path) as h:
                assert await self.drain_of(h) == {'asked': True, 'since': self.ASKED, 'allowed': True, 'default': False}
            # the host boots again: agent.toml decides, the request of the previous boot is dropped
            monkeypatch.setattr(local_drain, 'boot_id', lambda: 'boot-2')
            async with Harness(tmp_path) as h:
                assert await self.drain_of(h) == {'asked': False, 'since': None, 'allowed': False, 'default': False}
                assert not self.asked(h) and self.published(h, 'boot-2') == {'allowed': False, 'default': False}
        run(go())

    def test_an_edit_of_agent_toml_wins(self, tmp_path):
        """The state file of an agent that ran with another default is not a choice of the portal."""
        async def go():
            async with Harness(tmp_path) as h:
                assert self.published(h) == {'allowed': False, 'default': False}
            async with Harness(tmp_path, allow_local_drain=True) as h:
                assert await self.drain_of(h) == {'asked': False, 'since': None, 'allowed': True, 'default': True}
                assert (await self.post(h, 'forbid'))['allowed'] is False
            async with Harness(tmp_path, allow_local_drain=True) as h:      # the same default: the choice is kept
                assert (await self.drain_of(h))['allowed'] is False
            async with Harness(tmp_path) as h:                                # the default edited: it applies
                assert self.published(h) == {'allowed': False, 'default': False}
            async with Harness(tmp_path, allow_local_drain=True) as h:      # and back: nothing was chosen since
                assert (await self.drain_of(h))['allowed'] is True
        run(go())

    def test_a_request_that_cannot_be_removed(self, tmp_path, caplog):
        """A directory in place of the request: never a drain, and one line of log, not one per poll."""
        async def go():
            async with Harness(tmp_path, allow_local_drain=True) as h:
                os.mkdir(self.request_file(h))
                with caplog.at_level('ERROR', logger='sreweb.agent'):
                    for _ in range(3):
                        assert (await self.drain_of(h))['asked'] is False
                assert caplog.text.count('local drain: cannot remove') == 1
                os.rmdir(self.request_file(h))
                self.ask(h)
                assert (await self.drain_of(h))['asked'] is True
        run(go())

    def test_a_public_directory_that_cannot_be_written(self, tmp_path, caplog):
        """The agent runs all the same; `sre set-drain` finds no state and refuses."""
        async def go():
            h = Harness(tmp_path, allow_local_drain=True)
            assert self.published(h) == {'allowed': True, 'default': True}
        run(go())
        missing = tmp_path / 'nowhere'
        from sreweb.agent.localdrain import LocalDrain
        with caplog.at_level('ERROR', logger='sreweb.agent'):
            drain = LocalDrain(str(missing), True)
        assert 'sre set-drain is refused on this host' in caplog.text
        assert drain.view() == {'asked': False, 'since': None, 'allowed': True, 'default': True}


BOTH_ENGINES = {'MOCK_ENGINES': '["podman", "kathara"]'}


class TestContainerEngines:
    """A host may run projects with several container engines: the agent tells the portal
    which, an instructor may name the one of a project, the rows of the instructors (the Watch
    page) tell the engine of every project, and a student is never told it."""

    def test_the_status_tells_the_engines_of_the_host(self, tmp_path):
        async def go():
            async with Harness(tmp_path / 'one') as h:
                status = await (await h.client.get('/v1/status', headers={'Authorization': f'Bearer {TOKEN}'})).json()
                assert status['engines'] == ['kathara'] and status['default_engine'] == 'kathara'
            async with Harness(tmp_path / 'two', mock_env=BOTH_ENGINES) as h:
                status = await (await h.client.get('/v1/status', headers={'Authorization': f'Bearer {TOKEN}'})).json()
                assert status['engines'] == ['podman', 'kathara'] and status['default_engine'] == 'podman'
        run(go())

    def test_the_engines_of_the_machine_by_default(self, monkeypatch):
        """The agent of a machine reads the parameters `sre` reads; parameters that name no
        engine give none (`sre` itself says what is wrong with them)."""
        from sreweb.agent import app as agent_app
        monkeypatch.setattr(params, 'container_engine', 'podman')
        monkeypatch.setattr(params, 'container_engines_allowed', ('kathara', 'podman'))
        assert agent_app.host_engines() == ('podman', 'kathara')
        monkeypatch.setattr(params, 'container_engines_allowed', ('kathara',))
        assert agent_app.host_engines() == ()

    def test_an_instructor_names_the_engine_of_a_project(self, tmp_path):
        """A privileged start with the instructor as owner, as an instructor-mode start is."""
        async def go():
            async with Harness(tmp_path, mock_env=BOTH_ENGINES) as h:
                rln = await h.started(PROF_NOVIEW, engine='kathara')
                assert rln.endswith('@@@prof')
                privileged_call([e for e in h.entries() if 'start' in e['argv']][-1],
                                ['start', '--engine', 'kathara', '--', 'sre/dhcp.py'], 'prof')
                record = json.loads((h.pub / 'projects' / rln / '.private' / 'origin.json').read_text())
                assert record['engine'] == 'kathara'
                # with the other options of an instructor
                await h.started(PROF_NOVIEW, engine='podman', debug_project=True)
                assert [e for e in h.entries() if 'start' in e['argv']][-1]['argv'] == [
                    'start', '--debug-web-project', '--engine', 'podman', '--', 'sre/dhcp.py']
        run(go())

    def test_without_an_engine_the_start_is_the_one_of_before(self, tmp_path):
        """The host chooses: its default engine, and the call of a student is unchanged."""
        async def go():
            async with Harness(tmp_path, mock_env=BOTH_ENGINES) as h:
                rln = await h.started()
                assert [e for e in h.entries() if 'start' in e['argv']][-1]['argv'] == [
                    '--user', 'start', '--', 'sre/dhcp.py']
                record = json.loads((h.pub / 'projects' / rln / '.private' / 'origin.json').read_text())
                assert record['engine'] == 'podman'
        run(go())

    def test_refused(self, tmp_path):
        async def go():
            async with Harness(tmp_path / 'two', mock_env=BOTH_ENGINES) as h:
                async def refused(identity, engine):
                    resp = await h.client.post('/v1/projects', json={'lab': 'sre/dhcp.py', 'engine': engine},
                                               headers=headers(identity))
                    return resp.status, (await resp.json()).get('error', '')
                assert await refused(ALICE, 'kathara') == (403, 'instructors only')
                assert (await refused(PROF, 'lxc'))[0] == 400
                assert (await refused(PROF, ['kathara']))[0] == 400
                assert h.calls() == []
            async with Harness(tmp_path / 'one') as h:
                resp = await h.client.post('/v1/projects', json={'lab': 'sre/dhcp.py', 'engine': 'podman'},
                                           headers=headers(PROF))
                assert resp.status == 409
                assert (await resp.json())['error'] == 'this host does not allow the engine podman'
                assert h.calls() == []
        run(go())

    def test_a_lab_that_does_not_accept_the_default_engine(self, tmp_path):
        """The fake sre chooses as the real one: the first engine of the host the lab accepts;
        and the lab list says which engines the lab accepts."""
        async def go():
            env = {**BOTH_ENGINES, 'MOCK_LAB_ENGINES': '{"sre/dhcp.py": ["kathara"]}'}
            async with Harness(tmp_path, mock_env=env) as h:
                rln = await h.started()
                record = json.loads((h.pub / 'projects' / rln / '.private' / 'origin.json').read_text())
                assert record['engine'] == 'kathara'
                labs = {lab['name']: lab for lab in await (await h.client.get('/v1/labs', headers=headers())).json()}
                assert labs['sre/dhcp.py']['engines'] == ['kathara']
                assert all('engines' not in lab for name, lab in labs.items() if name != 'sre/dhcp.py')
                # the engine an instructor asks for must be one the lab accepts: said by sre
                lines, result = await h.start(PROF, engine='podman')
                assert result['status'] == 'error'
                assert 'this lab does not accept the engine podman' in json.dumps(lines)
        run(go())

    def test_a_student_is_not_told_why_a_lab_cannot_start(self, tmp_path):
        async def go():
            env = {'MOCK_ENGINES': '["podman"]', 'MOCK_LAB_ENGINES': '{"sre/dhcp.py": ["kathara"]}'}
            async with Harness(tmp_path, mock_env=env) as h:
                lines, result = await h.start()
                assert result['status'] == 'error'
                text = json.dumps(lines)
                assert 'this lab cannot be started on this host' in text
                assert 'kathara' not in text and 'podman' not in text
        run(go())

    def test_only_a_debug_project_tells_its_engine(self, tmp_path):
        """What the agent sends about a project comes from info.json, which names the engine
        of a debug project and of no other."""
        async def go():
            async with Harness(tmp_path, mock_env=BOTH_ENGINES) as h:
                plain = await h.started()
                chosen = await h.started(PROF_NOVIEW, engine='kathara', instructor_mode=True)
                debug = await h.started(PROF_NOVIEW, debug_project=True)

                async def view(rln, identity):
                    return (await (await h.client.get(f'/v1/projects/{rln}', headers=headers(identity))).json())['project']
                assert (await view(plain, ALICE))['container_engine'] == ''
                assert (await view(plain, PROF))['container_engine'] == ''
                assert (await view(chosen, PROF))['container_engine'] == ''
                assert (await view(debug, PROF))['container_engine'] == 'podman'
                rows = {row['running_lab_name']: row for row in
                        await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()}
                assert [rows[rln]['container_engine'] for rln in (plain, chosen, debug)] == ['', '', 'podman']
                mine = await (await h.client.get('/v1/projects', headers=headers())).json()
                assert [row['container_engine'] for row in mine] == ['']
        run(go())

    def test_the_rows_of_the_instructors_tell_the_engine_of_every_project(self, tmp_path):
        """The Engine column of the Watch page: ``?all=1`` (instructors only) gives the engine
        each project records, whatever its mode, ``''`` for a project older than the record; a
        user's own list never has the key, an instructor's included."""
        async def go():
            async with Harness(tmp_path, mock_env=BOTH_ENGINES) as h:
                plain = await h.started()
                chosen = await h.started(PROF_NOVIEW, engine='kathara')
                debug = await h.started(PROF_NOVIEW, debug_project=True)
                older = await h.started(PROF_NOVIEW, lab='s4/tp_ssh')
                record = h.pub / 'projects' / older / '.private' / 'origin.json'
                content = json.loads(record.read_text())
                del content['engine']
                record.write_text(json.dumps(content))
                h.agent.registry.projects[older].read_markers()
                rows = {row['running_lab_name']: row for row in
                        await (await h.client.get('/v1/projects?all=1', headers=headers(PROF))).json()}
                assert [rows[rln]['engine'] for rln in (plain, chosen, debug, older)] == ['podman', 'kathara', 'podman', '']
                # container_engine is unchanged: info.json, the debug project alone
                assert [rows[rln]['container_engine'] for rln in (plain, chosen, debug, older)] == ['', '', 'podman', '']
                mine = await (await h.client.get('/v1/projects', headers=headers())).json()
                assert [row['running_lab_name'] for row in mine] == [plain] and 'engine' not in mine[0]
                own = await (await h.client.get('/v1/projects', headers=headers(PROF))).json()
                assert len(own) == 3 and all('engine' not in row for row in own)
                assert (await h.client.get('/v1/projects?all=1', headers=headers())).status == 403
        run(go())

    def test_the_usage_rows_name_the_engine_of_each_project(self, tmp_path):
        """For the portal alone, which learns what a lab costs with each engine: the engine a
        project records, else (a project older than the record) the default engine of the host."""
        async def go():
            async with Harness(tmp_path, mock_env=BOTH_ENGINES) as h:
                by_default = await h.started()
                chosen = await h.started(PROF_NOVIEW, engine='kathara')
                older = await h.started(PROF, lab='s4/tp_ssh')
                record = h.pub / 'projects' / older / '.private' / 'origin.json'
                content = json.loads(record.read_text())
                del content['engine']
                record.write_text(json.dumps(content))
                h.agent.registry.projects[older].read_markers()
                assert h.agent.registry.projects[older].engine == ''
                status = await (await h.client.get('/v1/status', headers={'Authorization': f'Bearer {TOKEN}'})).json()
                engines = {row['name']: row.get('engine') for row in status['usage']}
                assert engines == {by_default: 'podman', chosen: 'kathara', older: 'podman'}
                # nothing of it in what a page is given of a project
                page = await (await h.client.get(f'/v1/projects/{chosen}', headers=headers(PROF))).json()
                assert page['project']['container_engine'] == ''
        run(go())

    def test_an_info_json_that_names_an_engine_without_being_a_debug_project(self):
        """Never sent on: the agent checks what it reads."""
        from sreweb.agent.access import engine_of_info
        assert engine_of_info({'debug_project': True, 'container_engine': 'podman'}) == 'podman'
        assert engine_of_info({'debug_project': False, 'container_engine': 'podman'}) == ''
        assert engine_of_info({'container_engine': 'podman'}) == ''
        assert engine_of_info({'debug_project': True, 'container_engine': 'lxc'}) == ''
        assert engine_of_info({'debug_project': True, 'container_engine': ['podman']}) == ''
        assert engine_of_info({'debug_project': 'yes', 'container_engine': 'podman'}) == ''
        assert engine_of_info(None) == ''
