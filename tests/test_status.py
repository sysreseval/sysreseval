"""`sre status` (SRE/command/status.py): the version, the state of sre-agent, the local drain of
the host, the running projects with their origin, their user and their container engine (the
default engine of the tests is Kathara: what a project without a record is shown with)."""
import json
import os
import shutil
import socket
import sys
import tempfile
import time
from pathlib import Path

import pytest

from SRE import local_drain, origin, params, procscan
from SRE.command import status

ALICE = '20261118091203@@@sre@dhcp.py@@@alice'
BOB = '20261118091540@@@sre@nftables-filter1.py@@@bob'
CAROL = '20261118100111@@@sre@static_routing.py@@@carol'

PYTHON = '/opt/sre/venv/bin/python3'

#: The line of the archive directories of the fixture below.
ARCHIVES_LINE = 'archive directories: /var/lib/sre/archives'


@pytest.fixture(autouse=True)
def archives_of_the_shipped_parameters(monkeypatch):
    """The archive directories of the shipped ``params.py``, whatever the tree says (a test host
    has its own, a site may give some hosts theirs): the command prints them."""
    monkeypatch.setattr(params, 'archive_dirs', ['/var/lib/sre/archives'])
    monkeypatch.setattr(params, 'archive_dirs_by_host', {})


def make_project(name: str, origin_value: str | None = None, user: str | None = None, info: bool = True,
                 engine: str | None = None):
    """A project directory; *origin_value* ``None`` = no origin file (a project older than it);
    *engine*: the container engine its origin file records (``None``: a project older than that)."""
    directory = Path(params.sre_projects_dir) / name
    (directory / params.private_dir_name).mkdir(parents=True)
    if info:
        (directory / params.info_json_name).write_text(json.dumps(
            {'lab_name': params.get_lab_name_from_running_lab_name(name), 'lab_hash': f'hash-{name}'}))
    if origin_value is not None:
        origin.write_origin(params.origin_filename(name), origin_value,
                            user or params.get_username_from_running_lab_name(name), engine=engine)


def fake_proc(root: Path, procs: dict) -> str:
    """A /proc tree: pid → argv (``None``: a directory without ``cmdline``, a process that ended)."""
    root.mkdir()
    for pid, argv in procs.items():
        (root / str(pid)).mkdir()
        if argv is not None:
            (root / str(pid) / 'cmdline').write_bytes(b''.join(arg.encode() + b'\0' for arg in argv))
    (root / 'self').mkdir()
    (root / 'meminfo').write_text('')
    return str(root)


class TestProjectRows:
    def test_origin_and_user_of_each_project(self, tmp_pub_dir):
        make_project(BOB, params.origin_local)
        make_project(ALICE, params.origin_web)
        make_project(CAROL)
        assert status.project_rows() == [('web', 'alice', 'kathara', ALICE), ('local', 'bob', 'kathara', BOB),
                                         ('?', 'carol', 'kathara', CAROL)]

    def test_the_user_is_the_one_of_the_file(self, tmp_pub_dir):
        make_project(ALICE, params.origin_web, user='prof')
        assert status.project_rows() == [('web', 'prof', 'kathara', ALICE)]

    def test_broken_origin_file(self, tmp_pub_dir):
        make_project(ALICE)
        Path(params.origin_filename(ALICE)).write_text('{"origin": "moon"}')
        assert status.project_rows() == [('?', 'alice', 'kathara', ALICE)]

    def test_the_engine_of_each_project(self, tmp_pub_dir, monkeypatch):
        """The engine a project records, else the default engine of the host: what every command
        asks for that project."""
        make_project(ALICE, params.origin_web, engine='podman')
        make_project(BOB, params.origin_local, engine='kathara')
        make_project(CAROL, params.origin_local)
        monkeypatch.setattr(params, 'container_engine', 'podman')
        assert [row[2] for row in status.project_rows()] == ['podman', 'kathara', 'podman']

    def test_an_engine_that_cannot_be_told(self, tmp_pub_dir, monkeypatch):
        make_project(ALICE, params.origin_web, engine='podman')
        make_project(CAROL)
        monkeypatch.setattr(params, 'container_engine', 'lxc')
        assert status.project_rows() == [('web', 'alice', 'podman', ALICE), ('?', 'carol', '?', CAROL)]
        assert [project['engine'] for project in status.status_dict([], False, status.project_rows())['projects']] == \
            ['podman', None]

    def test_only_the_running_projects(self, tmp_pub_dir):
        """A directory without info.json (a start in progress or failed) and a stray file are not projects."""
        make_project(ALICE, params.origin_web)
        make_project(BOB, params.origin_local, info=False)
        (Path(params.sre_projects_dir) / 'stray').write_text('')
        assert status.project_rows() == [('web', 'alice', 'kathara', ALICE)]

    def test_no_projects_directory(self, tmp_pub_dir):
        assert status.project_rows() == []


class TestAgentPids:
    @pytest.mark.parametrize('argv', [
        [PYTHON, '-W', 'ignore', '/opt/sre/sbin/../src/sre_agent.py'],                      # sbin/sre-agent
        ['/usr/bin/python3', '-W', 'ignore', '/usr/lib/sysreseval/sre_agent.py'],           # the Debian launcher
        ['python3.13', 'src/sre_agent.py', '--config', '/tmp/agent.toml', '--pub-dir', '/tmp/pub'],
        ['python3', '-m', 'sreweb.agent', '--debug'],
    ])
    def test_the_agent(self, tmp_path, argv):
        assert status.agent_pids(fake_proc(tmp_path / 'proc', {812: argv})) == [812]

    @pytest.mark.parametrize('argv', [
        ['/bin/bash', '/opt/sre/sbin/sre-agent'],                # the wrapper before its exec
        ['vim', 'src/sre_agent.py'],
        ['grep', '-r', 'x', 'sre_agent.py'],
        [PYTHON, '-W', 'ignore', '/opt/sre/src/sre_web.py'],     # the portal
        ['python3', '-m', 'sreweb.portal'],
        ['python3', 'sreweb.agent', '-m'],
        ['python3', '/opt/sre/src/not_sre_agent.py'],
        [],                                                      # a kernel thread: empty cmdline
        None,                                                    # ended meanwhile
    ])
    def test_not_the_agent(self, tmp_path, argv):
        assert status.agent_pids(fake_proc(tmp_path / 'proc', {812: argv})) == []

    def test_sorted_among_the_other_processes(self, tmp_path):
        agent = [PYTHON, '-W', 'ignore', '/opt/sre/src/sre_agent.py']
        proc = fake_proc(tmp_path / 'proc', {1: ['/sbin/init'], 9000: agent, 77: ['sshd'], 812: agent})
        assert status.agent_pids(proc) == [812, 9000]

    def test_no_proc(self, tmp_path):
        assert status.agent_pids(str(tmp_path / 'missing')) is None


class TestAgentLine:
    def test_running(self):
        assert status.agent_line([812], True) == 'sre-agent: running (pid 812)'
        assert status.agent_line([812, 9000], True) == 'sre-agent: running (pids 812, 9000)'
        assert status.agent_line([812], False) == 'sre-agent: running (pid 812)'     # started by hand

    def test_not_running(self):
        assert status.agent_line([], True) == 'sre-agent: not running'

    def test_not_a_pool_host(self, monkeypatch):
        monkeypatch.setattr(params, 'agent_config_file', '/etc/sreweb/agent.toml')
        assert status.agent_line([], False) == 'sre-agent: not running (no /etc/sreweb/agent.toml)'

    def test_unknown_without_proc(self):
        assert status.agent_line(None, True) == 'sre-agent: unknown (no /proc)'


class TestTheEnginesOfTheHost:
    """The ``container engines:`` line and the three keys of the document: the engines
    ``params.py`` gives this host, its default one first, and those that are not set up on it."""

    @pytest.fixture(autouse=True)
    def stores(self, tmp_path, monkeypatch):
        """What each engine needs on the host, all there: the socket of Docker, the store of
        Podman, the socket of the relay of kathara-kvm.  A test removes what it wants missing."""
        paths = {'kathara': tmp_path / 'docker.sock', 'podman': tmp_path / 'podman',
                 'kathara-kvm': tmp_path / 'kvm.sock'}
        paths['kathara'].write_text('')
        paths['podman'].mkdir()
        paths['kathara-kvm'].write_text('')
        monkeypatch.setattr(params, 'docker_socket_path', str(paths['kathara']))
        monkeypatch.setattr(params, 'podman_dir', str(paths['podman']))
        monkeypatch.setattr(params, 'kvm_docker_socket', str(paths['kathara-kvm']))
        return paths

    @staticmethod
    def document(engines) -> dict:
        return {key: value for key, value in status.status_dict([], False, [], engines=engines).items()
                if key in ('engines', 'default_engine', 'engines_not_set_up')}

    def test_the_default_engine_alone(self):
        engines = status.host_engines()
        assert engines == (('kathara',), {}, '')
        assert status.engines_line(engines) == 'container engines: kathara (default)'
        assert self.document(engines) == {'engines': ['kathara'], 'default_engine': 'kathara',
                                          'engines_not_set_up': {}}

    def test_the_default_one_first_then_the_order_given(self, monkeypatch):
        monkeypatch.setattr(params, 'container_engine', 'podman')
        monkeypatch.setattr(params, 'container_engines_allowed', ('kathara-kvm', 'kathara', 'podman'))
        engines = status.host_engines()
        assert engines.names == ('podman', 'kathara-kvm', 'kathara')
        assert status.engines_line(engines) == 'container engines: podman (default), kathara-kvm, kathara'
        assert self.document(engines)['default_engine'] == 'podman'

    def test_an_engine_that_is_not_set_up(self, monkeypatch, stores):
        monkeypatch.setattr(params, 'container_engine', 'podman')
        monkeypatch.setattr(params, 'container_engines_allowed', ('podman', 'kathara-kvm'))
        stores['kathara-kvm'].unlink()
        engines = status.host_engines()
        assert status.engines_line(engines) == ("container engines: podman (default), "
                                                f"kathara-kvm (not set up: {stores['kathara-kvm']} is missing)")
        assert self.document(engines) == {'engines': ['podman', 'kathara-kvm'], 'default_engine': 'podman',
                                          'engines_not_set_up': {'kathara-kvm': str(stores['kathara-kvm'])}}

    def test_the_default_engine_not_set_up(self, monkeypatch, stores):
        monkeypatch.setattr(params, 'container_engine', 'podman')
        stores['podman'].rmdir()
        stores['podman'].write_text('')         # a file is not the store
        assert status.engines_line(status.host_engines()) == (
            f"container engines: podman (default, not set up: {stores['podman']} is missing)")

    def test_no_docker_daemon(self, stores):
        stores['kathara'].unlink()
        engines = status.host_engines()
        assert engines.missing == {'kathara': str(stores['kathara'])}
        assert status.engines_line(engines) == (
            f"container engines: kathara (default, not set up: {stores['kathara']} is missing)")

    def test_the_entries_of_the_host(self, monkeypatch):
        monkeypatch.setattr(params, 'container_engine_by_host', {socket.gethostname(): 'podman'})
        monkeypatch.setattr(params, 'container_engines_allowed_by_host',
                            {socket.gethostname(): ('kathara', 'podman')})
        assert status.host_engines().names == ('podman', 'kathara')

    def test_the_functions_a_site_writes_again(self, monkeypatch):
        monkeypatch.setattr(params, 'container_engine_of_host', lambda hostname: 'kathara-kvm')
        monkeypatch.setattr(params, 'container_engines_allowed_of_host', lambda hostname: ('podman', 'kathara-kvm'))
        assert status.host_engines().names == ('kathara-kvm', 'podman')

    def test_parameters_that_name_no_engine(self, monkeypatch):
        monkeypatch.setattr(params, 'container_engine', 'lxc')
        engines = status.host_engines()
        assert engines.names == () and engines.missing == {}
        assert status.engines_line(engines) == (
            "container engines: unknown (container_engine = 'lxc' in params.py: not a container engine "
            f"({', '.join(params.container_engines)}))")
        assert self.document(engines) == {'engines': None, 'default_engine': None, 'engines_not_set_up': None}

    def test_the_default_engine_left_out_of_the_allowed_ones(self, monkeypatch):
        monkeypatch.setattr(params, 'container_engines_allowed', ('podman',))
        line = status.engines_line(status.host_engines())
        assert line.startswith("container engines: unknown (container_engines_allowed = ('podman',) in params.py")

    WHY_KATHARA = 'container_engine is not set: kathara, the Podman engine was never set up on this host'

    @pytest.mark.parametrize('chosen, own, lines', [
        (None, 'kathara', [WHY_KATHARA]),   # an installation of before Podman was the default, updated
        (None, 'podman', []),
        ('kathara', 'podman', []),          # asked for
        ('podman', 'kathara', []),
    ])
    def test_why_a_host_runs_kathara(self, monkeypatch, chosen, own, lines):
        monkeypatch.setattr(params, 'container_engine', chosen)
        monkeypatch.setattr(params, 'default_container_engine', lambda: own)
        engines = status.host_engines()
        assert engines.names == (chosen or own,) and status.default_engine_lines(engines) == lines
        shown = status.status_lines([812], True, [], engines=engines)
        assert shown[1:2 + len(lines)] == [f'container engines: {chosen or own} (default)', *lines]
        assert not [line for line in shown[2 + len(lines):] if line.startswith('container')]
        assert self.document(engines)['default_engine'] == (chosen or own)      # --json: nothing more

    def test_parameters_that_name_no_engine_have_one_line(self, monkeypatch):
        monkeypatch.setattr(params, 'container_engine', 'lxc')
        assert status.default_engine_lines(status.host_engines()) == []

    def test_no_line_and_no_engine_without_them(self):
        assert not [line for line in status.status_lines([812], True, []) if line.startswith('container')]
        assert self.document(None) == {'engines': None, 'default_engine': None, 'engines_not_set_up': None}

    def test_the_command(self, tmp_pub_dir, tmp_path, monkeypatch, capsys, stores):
        """Right after the version, and the three keys right after it in the document."""
        monkeypatch.setattr(params, 'sre_version', '0.17.0')
        monkeypatch.setattr(params, 'agent_config_file', str(tmp_path / 'agent.toml'))  # (a pool host has one)
        monkeypatch.setattr(params, 'container_engine', 'podman')
        monkeypatch.setattr(params, 'container_engines_allowed', ('podman', 'kathara-kvm'))
        monkeypatch.setattr(status, 'agent_pids', lambda: [])
        monkeypatch.setattr(status, 'docker_reach', lambda: None)
        monkeypatch.setattr(status, 'network_checks', lambda: {})      # TestTheCablesOfTheHost
        stores['kathara-kvm'].unlink()
        status.action_status()
        assert capsys.readouterr().out.splitlines()[:4] == [
            'sre 0.17.0',
            f"container engines: podman (default), kathara-kvm (not set up: {stores['kathara-kvm']} is missing)",
            ARCHIVES_LINE,
            f"sre-agent: not running (no {params.agent_config_file})"]
        status.action_status(as_json=True)
        document = json.loads(capsys.readouterr().out)
        assert list(document)[:4] == ['sre_version', 'engines', 'default_engine', 'engines_not_set_up']
        assert self.document(status.host_engines()) == {
            'engines': ['podman', 'kathara-kvm'], 'default_engine': 'podman',
            'engines_not_set_up': {'kathara-kvm': str(stores['kathara-kvm'])}} == {
            key: document[key] for key in ('engines', 'default_engine', 'engines_not_set_up')}


class TestTheCablesOfTheHost:
    """One line per engine of the host that is set up: the network plugin of Kathara of the Docker
    daemon of kathara and of kathara-kvm (that of the virtual machine on the socket it is observed
    on, only while it runs), its version against the build of this tree, and the cable program of
    Podman; the key ``network`` of the document."""

    @pytest.fixture
    def host(self, tmp_path, monkeypatch):
        """The three engines set up; the plugin of the daemon of the host is the build of this
        tree, the virtual machine does not run, the cable program is there."""
        from fake_plugins import PluginDaemon, plugin_entry
        from SRE.engine.network_plugin import plugin_name
        daemon = PluginDaemon([plugin_entry(plugin_name(), version=str(params.network_plugin_version))])
        program = tmp_path / 'sre-cable'
        program.write_text('#!/bin/sh\n')
        program.chmod(0o755)
        (tmp_path / 'podman').mkdir()
        (tmp_path / 'kvm.sock').write_text('')
        for name, value in (('container_engine', 'kathara'),
                            ('container_engines_allowed', ('kathara', 'podman', 'kathara-kvm')),
                            ('docker_socket_path', daemon.path), ('podman_dir', str(tmp_path / 'podman')),
                            ('kvm_docker_socket', str(tmp_path / 'kvm.sock')),
                            ('kvm_observe_socket', str(tmp_path / 'observe.sock')),
                            ('cable_program', str(program))):
            monkeypatch.setattr(params, name, value)
        yield daemon
        daemon.close()

    def test_every_engine_of_the_host(self, host):
        v = params.network_plugin_version
        found = status.network_checks()
        assert list(found) == ['kathara', 'podman', 'kathara-kvm']
        assert found['kathara']['verdict'] == 'current' and found['kathara']['version'] == v
        assert found['podman'] == {'verdict': 'cable', 'path': params.cable_program}
        assert found['kathara-kvm'] == {'verdict': 'unknown', 'expected': v}
        assert [status.network_line(engine, entry) for engine, entry in found.items()] == [
            f"network plugin (kathara): {v}, the build of this sre (hub, switch, managed, cable)",
            f"cable program (podman): {params.cable_program}",
            "network plugin (kathara-kvm): not known while the virtual machine does not run"]

    def test_the_virtual_machine_that_runs(self, host, monkeypatch):
        """Asked on the socket it is observed on, never on the one of the engine."""
        from fake_plugins import PluginDaemon, plugin_entry
        from SRE.engine.network_plugin import plugin_name
        machine = PluginDaemon([plugin_entry(plugin_name(), version='2')])
        try:
            monkeypatch.setattr(params, 'kvm_observe_socket', machine.path)
            assert status.network_checks()['kathara-kvm']['verdict'] == 'older'
            assert [request.split()[1] for request in machine.requests] == ['/plugins', '/version']
        finally:
            machine.close()

    def test_a_docker_too_old_for_the_cables(self, host):
        from fake_plugins import OLD_DOCKER
        host.version = OLD_DOCKER
        entry = status.network_checks()['kathara']
        assert entry['verdict'] == 'no_cable' and entry['docker'] == '26.1.5+dfsg1'
        assert 'but Docker 26.1.5+dfsg1 is too old for a cable' in status.network_line('kathara', entry)

    def test_an_engine_not_set_up_is_left_to_the_line_of_the_engines(self, host, tmp_path):
        (tmp_path / 'podman').rmdir()
        (tmp_path / 'kvm.sock').unlink()
        assert list(status.network_checks()) == ['kathara']

    def test_parameters_that_name_no_engine(self, monkeypatch):
        monkeypatch.setattr(params, 'container_engine', 'lxc')
        assert status.network_checks() is None

    def test_the_lines(self, monkeypatch):
        monkeypatch.setattr(params, 'network_plugin_hint', 'Install it with `make network-plugin`.')
        monkeypatch.setattr(params, 'kvm_setup_hint', 'run make kvm-image')
        monkeypatch.setattr(params, 'cable_hint', 'build it with `make sre-cable`')
        modes = ['hub', 'switch', 'managed', 'cable']

        def line(engine='kathara', **entry):
            return status.network_line(engine, {'expected': 3, **entry})
        assert line(verdict='newer', version=4, modes=modes) == (
            "network plugin (kathara): 4, newer than the build of this sre (3) (hub, switch, managed, cable)")
        assert line(verdict='older', version=2, modes=modes) == (
            "network plugin (kathara): 2, older than the build of this sre (3): Install it with `make network-plugin`.")
        assert line(verdict='unversioned', version=None, modes=modes) == (
            "network plugin (kathara): no version, older than the build of this sre (3): "
            "Install it with `make network-plugin`.")
        assert line('kathara-kvm', verdict='unversioned', version=None, modes=modes) == (
            "network plugin (kathara-kvm): no version, older than the build of this sre (3): Run make kvm-image.")
        assert line(verdict='no_cable', version=None, modes=['hub']) == (
            "network plugin (kathara): no cable (hub): the cables of a lab are hubs. Install it with `make network-plugin`.")
        assert line(verdict='no_plugin') == (
            "network plugin (kathara): none: the cables of a lab are hubs, and a lab with switches is refused. "
            "Install it with `make network-plugin`.")
        old = {'docker': '26.1.5+dfsg1'}        # a Docker too old for a cable, whatever the plugin
        too_old = "Docker 26.1.5+dfsg1 is too old for a cable (28 or later is needed)"
        monkeypatch.setattr(params, 'cable_docker_hint', 'Install a later Docker.')
        assert line(verdict='no_cable', version=3, modes=modes, **old) == (
            f"network plugin (kathara): 3 (hub, switch, managed, cable), but {too_old}: the cables of a lab are hubs. "
            "Install a later Docker.")
        assert line(verdict='no_cable', version=None, modes=modes, **old) == (
            "network plugin (kathara): no version, not the build of this sre (3) (hub, switch, managed, cable), but "
            f"{too_old}: the cables of a lab are hubs. Install a later Docker.")
        assert line('kathara-kvm', verdict='no_cable', version=3, modes=modes, **old).endswith(
            f", but {too_old}: the cables of a lab are hubs. Run make kvm-image.")
        assert line(verdict='no_cable', version=None, modes=['hub'], **old) == (
            "network plugin (kathara): no cable (hub): the cables of a lab are hubs. Install it with `make network-plugin`. "
            f"{too_old}.")
        assert line(verdict='no_plugin', **old).endswith(f" Install it with `make network-plugin`. {too_old}.")
        assert line(verdict='error', error='[Errno 111] Connection refused') == (
            "network plugin (kathara): not read ([Errno 111] Connection refused)")
        assert status.network_line('podman', {'verdict': 'no_cable', 'path': '/opt/sre/bin/sre-cable'}) == (
            "cable program (podman): missing (/opt/sre/bin/sre-cable): the cables of a lab are hubs; "
            "build it with `make sre-cable`")

    def test_the_command(self, host, tmp_pub_dir, tmp_path, monkeypatch, capsys):
        """The lines right after the one of the engines; the key after its three keys."""
        monkeypatch.setattr(params, 'agent_config_file', str(tmp_path / 'agent.toml'))
        monkeypatch.setattr(status, 'agent_pids', lambda: [])
        monkeypatch.setattr(status, 'docker_reach', lambda: None)
        status.action_status()
        lines = capsys.readouterr().out.splitlines()
        assert lines[1].startswith('container engines: kathara (default), podman, kathara-kvm')
        assert [line.split(':')[0] for line in lines[2:5]] == [
            'network plugin (kathara)', 'cable program (podman)', 'network plugin (kathara-kvm)']
        assert lines[5] == ARCHIVES_LINE and lines[6].startswith('sre-agent: ')
        status.action_status(as_json=True)
        document = json.loads(capsys.readouterr().out)
        assert list(document)[:5] == ['sre_version', 'engines', 'default_engine', 'engines_not_set_up', 'network']
        assert {engine: entry['verdict'] for engine, entry in document['network'].items()} == {
            'kathara': 'current', 'podman': 'cable', 'kathara-kvm': 'unknown'}


class TestTheArchiveDirectoriesOfTheHost:
    """The ``archive directories:`` line and the two keys of the document: where this host writes
    the archives of its evaluations (``params.archive_dirs``, which ``params.py`` has already made
    the value of this host) and the entry of ``archive_dirs_by_host`` it comes from, when the host
    has one."""

    @staticmethod
    def document(archives) -> dict:
        return {key: value for key, value in status.status_dict([], False, [], archives=archives).items()
                if key in ('archive_dirs', 'archive_dirs_host')}

    def test_the_directories_of_the_site(self):
        archives = status.host_archives()
        assert archives == status.HostArchives(('/var/lib/sre/archives',), None, '')
        assert status.archives_line(archives) == ARCHIVES_LINE
        assert self.document(archives) == {'archive_dirs': ['/var/lib/sre/archives'], 'archive_dirs_host': None}

    def test_a_directory_by_day(self, monkeypatch):
        """The line says it in words; the document has the entry as ``params.py`` gives it."""
        monkeypatch.setattr(params, 'archive_dirs', ['/var/lib/sre/archives@@@day', '/home/sre-archives'])
        archives = status.host_archives()
        assert status.archives_line(archives) == (
            'archive directories: /var/lib/sre/archives (by day), /home/sre-archives')
        assert self.document(archives) == {
            'archive_dirs': ['/var/lib/sre/archives@@@day', '/home/sre-archives'], 'archive_dirs_host': None}
    @pytest.mark.parametrize('suffix, shown', [
        ('', '/srv/archives'), ('/', '/srv/archives/'), ('@@@day', '/srv/archives (by day)'),
        ('@@@daystart', '/srv/archives (by start day)'), ('@@@start', '/srv/archives (by project)'),
        ('@@@day@@@start', '/srv/archives (by day and project)'), ('@@@start@@@day', '/srv/archives (by day and project)'),
        ('@@@daystart@@@start', '/srv/archives (by start day and project)'),
        ('@@@start@@@daystart/', '/srv/archives (by start day and project)'),
        ('@@@day@@@daystart', '/srv/archives (by start day)'),
        ('@@@daystart@@@day@@@start', '/srv/archives (by start day and project)'),
        ('@@@days', '/srv/archives@@@days'), ('@@@started', '/srv/archives@@@started'),
    ])
    def test_the_layout_of_a_directory(self, monkeypatch, suffix, shown):
        """What the suffixes of an entry give, in words (the day of the evaluation or the day the
        project started, the project, both); the document has the entry as ``params.py`` gives it."""
        entries = ['/srv/archives' + suffix, '/home/sre-archives']
        monkeypatch.setattr(params, 'archive_dirs', entries)
        archives = status.host_archives()
        assert status.archives_line(archives) == f'archive directories: {shown}, /home/sre-archives'
        assert self.document(archives) == {'archive_dirs': entries, 'archive_dirs_host': None}
        assert status.archive_layout(entries[1]) == ('/home/sre-archives', '')

    def test_the_layouts_of_the_entry_of_a_host(self, monkeypatch):
        monkeypatch.setattr(params.socket, 'gethostname', lambda: 's17')
        entries = ['/srv/a@@@daystart@@@start', '/srv/b@@@start', '/srv/c']
        monkeypatch.setattr(params, 'archive_dirs', entries)
        monkeypatch.setattr(params, 'archive_dirs_by_host', {'s17': entries})
        archives = status.host_archives()
        assert status.archives_line(archives) == ("archive directories (archive_dirs_by_host['s17']): "
                                                  "/srv/a (by start day and project), /srv/b (by project), /srv/c")
        assert self.document(archives) == {'archive_dirs': entries, 'archive_dirs_host': 's17'}


    @pytest.mark.parametrize('name', ['s17.example.org', 's17'])
    def test_the_entry_of_the_host(self, monkeypatch, name):
        """Named in the label by the key of the table: the whole name of the host or its short one."""
        monkeypatch.setattr(params.socket, 'gethostname', lambda: 's17.example.org')
        monkeypatch.setattr(params, 'archive_dirs', ['/srv/archives@@@day'])    # (what params.py made of the entry)
        monkeypatch.setattr(params, 'archive_dirs_by_host', {name: ['/srv/archives@@@day'], 's16': ['/srv/s16']})
        archives = status.host_archives()
        assert archives == status.HostArchives(('/srv/archives@@@day',), name, '')
        assert status.archives_line(archives) == (
            f"archive directories (archive_dirs_by_host['{name}']): /srv/archives (by day)")
        assert self.document(archives) == {'archive_dirs': ['/srv/archives@@@day'], 'archive_dirs_host': name}

    def test_a_table_that_names_other_hosts(self, monkeypatch):
        monkeypatch.setattr(params.socket, 'gethostname', lambda: 's17.example.org')
        monkeypatch.setattr(params, 'archive_dirs_by_host', {'s16': ['/srv/s16'], 's170': ['/srv/s170']})
        archives = status.host_archives()
        assert archives.entry is None and status.archives_line(archives) == ARCHIVES_LINE
        assert self.document(archives)['archive_dirs_host'] is None

    def test_no_directory(self, monkeypatch):
        """A host that writes no archive (but those a lab asks for itself)."""
        monkeypatch.setattr(params.socket, 'gethostname', lambda: 's17')
        monkeypatch.setattr(params, 'archive_dirs', [])
        assert status.archives_line(status.host_archives()) == 'archive directories: none'
        assert self.document(status.host_archives()) == {'archive_dirs': [], 'archive_dirs_host': None}
        monkeypatch.setattr(params, 'archive_dirs_by_host', {'s17': []})
        assert status.archives_line(status.host_archives()) == "archive directories (archive_dirs_by_host['s17']): none"

    def test_directories_given_as_paths(self, monkeypatch):
        monkeypatch.setattr(params, 'archive_dirs', (Path('/srv/a'), Path('/srv/b@@@day')))
        archives = status.host_archives()
        assert status.archives_line(archives) == 'archive directories: /srv/a, /srv/b (by day)'
        assert self.document(archives)['archive_dirs'] == ['/srv/a', '/srv/b@@@day']
        json.dumps(status.status_dict([], False, [], archives=archives))        # (a document that can be written)

    def test_a_parameter_that_is_no_list(self, monkeypatch):
        """``params.py`` checks the entry of the host, not the parameter of the site: the command
        still tells the rest."""
        monkeypatch.setattr(params, 'archive_dirs', 5)
        archives = status.host_archives()
        assert archives == status.HostArchives(None, None, 'archive_dirs = 5 in params.py')
        assert status.archives_line(archives) == 'archive directories: unknown (archive_dirs = 5 in params.py)'
        assert self.document(archives) == {'archive_dirs': None, 'archive_dirs_host': None}

    def test_no_line_and_no_directory_without_them(self):
        assert not [line for line in status.status_lines([812], True, []) if line.startswith('archive')]
        assert self.document(None) == {'archive_dirs': None, 'archive_dirs_host': None}

    def test_the_line_comes_after_the_engines_and_before_the_agent(self):
        engines = status.HostEngines(('kathara', 'podman'), {}, '')
        network = {'podman': {'verdict': 'cable', 'path': '/opt/sre/bin/sre-cable'}}
        lines = status.status_lines([812], True, [], None, None, engines, network, status.host_archives())
        assert lines[1:] == ['container engines: kathara (default), podman',
                             'cable program (podman): /opt/sre/bin/sre-cable',
                             ARCHIVES_LINE, 'sre-agent: running (pid 812)', 'running projects: none']
        document = status.status_dict([812], True, [], None, None, engines, network, status.host_archives())
        assert list(document) == ['sre_version', 'engines', 'default_engine', 'engines_not_set_up', 'network',
                                  'archive_dirs', 'archive_dirs_host', 'agent', 'docker_daemon', 'projects']

    def test_the_command(self, tmp_pub_dir, tmp_path, monkeypatch, capsys):
        """The command itself, on a host that has its own entry."""
        monkeypatch.setattr(params, 'sre_version', '0.17.0')
        monkeypatch.setattr(params, 'agent_config_file', str(tmp_path / 'agent.toml'))
        docker = tmp_path / 'docker.sock'       # (the engine of the tests is set up, whatever the host)
        docker.write_text('')
        monkeypatch.setattr(params, 'docker_socket_path', str(docker))
        monkeypatch.setattr(status, 'agent_pids', lambda: [])
        monkeypatch.setattr(status, 'docker_reach', lambda: None)
        monkeypatch.setattr(status, 'network_checks', lambda: {})
        monkeypatch.setattr(params.socket, 'gethostname', lambda: 's17.example.org')
        monkeypatch.setattr(params, 'archive_dirs', ['/srv/archives@@@day', '/home/sre-archives'])
        monkeypatch.setattr(params, 'archive_dirs_by_host', {'s17': ['/srv/archives@@@day', '/home/sre-archives']})
        status.action_status()
        assert capsys.readouterr().out.splitlines() == [
            'sre 0.17.0',
            'container engines: kathara (default)',
            "archive directories (archive_dirs_by_host['s17']): /srv/archives (by day), /home/sre-archives",
            f"sre-agent: not running (no {params.agent_config_file})",
            'running projects: none']
        status.action_status(as_json=True)
        document = json.loads(capsys.readouterr().out)
        assert list(document)[4:7] == ['network', 'archive_dirs', 'archive_dirs_host']
        assert document['archive_dirs'] == ['/srv/archives@@@day', '/home/sre-archives']
        assert document['archive_dirs_host'] == 's17'


class TestStatusDict:
    ROWS = [('web', 'alice', 'podman', ALICE), ('local', 'bob', 'kathara', BOB), ('?', 'carol', 'kathara', CAROL)]

    @pytest.fixture(autouse=True)
    def version(self, monkeypatch):
        monkeypatch.setattr(params, 'sre_version', '0.17.0')
        monkeypatch.setattr(params, 'agent_config_file', '/etc/sreweb/agent.toml')

    def test_running_agent_and_projects(self):
        assert status.status_dict([812], True, self.ROWS) == {
            'sre_version': '0.17.0',
            'engines': None, 'default_engine': None, 'engines_not_set_up': None, 'network': None,
            'archive_dirs': None, 'archive_dirs_host': None,
            'agent': {'running': True, 'pids': [812], 'configured': True, 'config_file': '/etc/sreweb/agent.toml',
                      'local_drain': None},
            'docker_daemon': None,
            'projects': [
                {'running_lab_name': ALICE, 'lab_name': 'sre@dhcp.py', 'origin': 'web', 'user': 'alice',
                 'engine': 'podman'},
                {'running_lab_name': BOB, 'lab_name': 'sre@nftables-filter1.py', 'origin': 'local', 'user': 'bob',
                 'engine': 'kathara'},
                {'running_lab_name': CAROL, 'lab_name': 'sre@static_routing.py', 'origin': None, 'user': 'carol',
                 'engine': 'kathara'},
            ]}

    def test_agent_not_running(self):
        agent = status.status_dict([], False, [])['agent']
        assert agent == {'running': False, 'pids': [], 'configured': False, 'config_file': '/etc/sreweb/agent.toml',
                         'local_drain': None}
        assert status.status_dict([], True, [])['agent']['configured'] is True

    def test_unknown_without_proc(self):
        agent = status.status_dict(None, True, [])['agent']
        assert agent['running'] is None and agent['pids'] is None

    def test_no_project(self):
        assert status.status_dict([812], True, [])['projects'] == []

    def test_local_drain(self):
        """What ``local_drain.summary()`` gives goes into the agent object as it is."""
        drain = {'allowed': True, 'asked': True, 'asked_at': 1795104130.0}
        assert status.status_dict([812], True, [], drain)['agent']['local_drain'] == drain


class TestLocalDrainLine:
    def test_forbidden(self):
        assert status.local_drain_line({'allowed': False, 'asked': False, 'asked_at': None}) == 'local drain: forbidden'

    def test_allowed(self):
        line = status.local_drain_line({'allowed': True, 'asked': False, 'asked_at': None})
        assert line == 'local drain: allowed, not asked'

    def test_asked(self):
        asked_at = 1795104130.0
        line = status.local_drain_line({'allowed': True, 'asked': True, 'asked_at': asked_at})
        local = time.localtime(asked_at)
        assert line == (f"local drain: allowed, asked on {time.strftime('%Y-%m-%d', local)} "
                        f"at {time.strftime('%H:%M:%S', local)}")

    def test_the_line_comes_after_the_agent(self):
        drain = {'allowed': True, 'asked': False, 'asked_at': None}
        assert status.status_lines([812], True, [], drain)[1:] == [
            'sre-agent: running (pid 812)', 'local drain: allowed, not asked', 'running projects: none']
        assert len(status.status_lines([812], True, [])) == 3       # no line when the agent says nothing


def status_file(uids: str, gids: str, groups: str) -> str:
    """The lines of a `/proc/<pid>/status` the scan reads, among others."""
    return (f"Name:\tpython3\nUmask:\t0022\nState:\tS (sleeping)\nPid:\t1\nUid:\t{uids}\nGid:\t{gids}\n"
            f"FDSize:\t64\nGroups:\t{groups}\nVmPeak:\t  1 kB\n")


class TestTheGroupsOfTheProcesses:
    """A process keeps the groups it started with, whatever the group file says since."""

    @pytest.fixture
    def proc(self, tmp_path):
        root = tmp_path / 'proc'
        root.mkdir()

        def add(pid, uids='1100\t1100\t1100\t1100', gids='1100\t1100\t1100\t1100', groups='1100'):
            (root / str(pid)).mkdir()
            if uids is not None:
                (root / str(pid) / 'status').write_text(status_file(uids, gids, groups))
        add.root = str(root)
        (root / 'self').mkdir()
        return add

    def test_what_a_process_runs_with(self, proc):
        proc(7, uids='1100\t1101\t1102\t1103', gids='20\t21\t22\t23', groups='988 27 ')
        assert procscan.credentials(proc.root, 7) == ({1100, 1101, 1102, 1103}, {20, 21, 22, 23, 988, 27})
        proc(8, groups='')
        assert procscan.credentials(proc.root, 8) == ({1100}, {1100})

    def test_a_process_that_ended_or_cannot_be_read(self, proc):
        proc(7, uids=None)
        assert procscan.credentials(proc.root, 7) is None and procscan.credentials(proc.root, 9) is None
        (Path(proc.root) / '7' / 'status').write_text("Uid:\tx\n")
        assert procscan.credentials(proc.root, 7) is None

    def test_the_processes_of_a_user_that_have_a_group(self, proc):
        proc(40, groups='1100 988')                                     # its user manager, started before
        proc(12, gids='988\t988\t988\t988')                              # a command of before: the group itself
        proc(30)                                                        # one started since: the account's group alone
        proc(50, uids='0\t0\t0\t0', gids='0\t0\t0\t0', groups='988')      # not the account's
        proc(60, uids='0\t1100\t0\t1100', gids='0\t988\t0\t988', groups='')  # a command with its effective ids lowered
        proc(70, uids=None)                                             # ended meanwhile
        assert procscan.processes_with_group(1100, 988, proc.root) == [12, 40, 60]
        # the same processes by the groups they have (their four gids and the supplementary ones)
        assert procscan.processes_by_groups(1100, proc.root) == {
            frozenset({1100, 988}): [12, 40], frozenset({1100}): [30], frozenset({0, 988}): [60]}
        assert procscan.processes_with_group(1100, 27, proc.root) == []

    def test_no_proc(self, tmp_path):
        assert procscan.processes_with_group(1100, 988, str(tmp_path / 'absent')) is None
        assert procscan.processes_by_groups(1100, str(tmp_path / 'absent')) is None


class TestTheDockerDaemonWithinReach:
    """On a host where the commands give root up before the code of a lab, what runs as the
    account must not reach the Docker daemon of the host: who asks it is root."""

    @pytest.fixture
    def daemon(self, tmp_path, monkeypatch):
        """A host of the Podman engine with a Docker daemon: ``daemon(mode, uid, gid)`` sets
        what its socket is (the status of the file is the one given)."""
        short_dir = tempfile.mkdtemp(prefix='srest-', dir='/tmp')      # the path of a unix socket is short
        path = os.path.join(short_dir, 'docker.sock')
        listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listening.bind(path)
        monkeypatch.setattr(params, 'docker_socket_path', path)
        monkeypatch.setattr(params, 'container_engine', 'podman')
        monkeypatch.setattr(params, 'sre_user', 'sre')
        monkeypatch.setattr(params, 'sre_uid', 1100)
        monkeypatch.setattr(params, 'sre_gid', 1100)
        monkeypatch.setattr(params, 'docker_gid', 988)
        monkeypatch.setattr(status.grp, 'getgrgid', lambda gid: {988: type('g', (), {'gr_name': 'docker'})}[gid])
        proc = tmp_path / 'proc'
        proc.mkdir()
        real = os.stat

        def socket_is(mode=0o660, uid=0, gid=988):
            def stat_(file, *args, **kwargs):
                st = real(file, *args, **kwargs)
                if file != path:
                    return st
                return os.stat_result((0o140000 | mode, st.st_ino, st.st_dev, 1, uid, gid, 0, 0, 0, 0))
            monkeypatch.setattr(status.os, 'stat', stat_)
        socket_is()

        def process(pid, groups):
            (proc / str(pid)).mkdir()
            (proc / str(pid) / 'status').write_text(status_file('1100\t1100\t1100\t1100', '1100\t1100\t1100\t1100', groups))
        socket_is.process, socket_is.proc, socket_is.path = process, str(proc), path
        yield socket_is
        listening.close()
        shutil.rmtree(short_dir, ignore_errors=True)

    def reach(self, daemon, groups=(1100,), opens=None):
        """What the command tells; without *opens*, as a command that is not root does: from the
        mode and the group of the socket."""
        return status.docker_reach(daemon.proc, login_groups=list(groups), opens=opens or (lambda *asked: None))

    def test_out_of_reach(self, daemon):
        daemon.process(40, '1100')
        reach = self.reach(daemon)
        assert reach == {'socket': daemon.path, 'present': True, 'group': 'docker', 'within_reach': False,
                         'reasons': [], 'processes': []}
        assert status.docker_line(reach) == "Docker daemon: out of reach of sre"

    def test_the_account_is_a_member_of_the_group(self, daemon):
        reach = self.reach(daemon, groups=(1100, 988))
        assert reach['within_reach'] is True and reach['reasons'] == ['member'] and reach['processes'] == []
        assert status.docker_line(reach) == (
            "Docker daemon: WITHIN REACH of sre (sre is a member of the group docker): the code of a lab can do on "
            "this host what root does. Run the set-up of the engine of this host again, which takes sre out of "
            "that group.")

    def test_processes_started_before_it_left_the_group(self, daemon):
        """Its user manager, which runs any unit the account asks for: until it is restarted."""
        daemon.process(40, '988 1100')
        daemon.process(41, '1100')
        reach = self.reach(daemon)
        assert reach['within_reach'] is True and reach['reasons'] == ['processes'] and reach['processes'] == [40]
        assert "(1 process of sre started with a group that opens it: 40)" in status.docker_line(reach)
        daemon.process(52, '988')
        reach = self.reach(daemon, groups=(1100, 988))
        assert reach['reasons'] == ['member', 'processes'] and reach['processes'] == [40, 52]
        assert ("(sre is a member of the group docker; 2 of its processes started with a group that opens it: 40, 52)"
                in status.docker_line(reach))
        assert status.docker_line(reach).endswith("which takes sre out of that group.")

    def test_many_processes_are_counted_and_a_few_named(self, daemon):
        for pid in range(100, 112):
            daemon.process(pid, '988')
        line = status.docker_line(self.reach(daemon))
        assert ("12 processes of sre started with a group that opens it: 100, 101, 102, 103, 104, 105, 106, 107, ...)"
                in line)

    def test_the_group_of_the_commands_is_the_one_of_the_socket(self, daemon, monkeypatch):
        """(A site whose `sre_gid` is the group of Docker: nothing was given up.)"""
        monkeypatch.setattr(params, 'sre_gid', 988)
        reach = self.reach(daemon, groups=(988,))
        assert reach['reasons'] == ['commands', 'member']
        assert "the sre commands work with the group docker; sre is a member of the group docker" in status.docker_line(reach)

    @pytest.mark.parametrize('mode, uid', [(0o666, 0), (0o662, 0), (0o600, 1100), (0o660, 1100)])
    def test_a_socket_open_to_the_account_itself(self, daemon, mode, uid):
        daemon(mode, uid, 988)
        reach = self.reach(daemon)
        assert reach['within_reach'] is True and reach['reasons'][0] == 'socket'
        assert f"its socket {daemon.path} is open to sre" in status.docker_line(reach)
        # (nothing the set-up of an engine changes)
        assert status.docker_line(reach).endswith(
            "The owner, the group or the access list of that socket is to be changed on this host.")

    def test_a_socket_its_group_cannot_write(self, daemon):
        daemon(0o600, 0, 988)
        daemon.process(40, '988')
        assert self.reach(daemon, groups=(1100, 988))['within_reach'] is False

    def test_a_group_without_a_name(self, daemon):
        daemon(0o660, 0, 4242)
        assert self.reach(daemon, groups=(1100, 4242))['group'] == '4242'

    def test_no_docker_daemon(self, monkeypatch, tmp_path):
        monkeypatch.setattr(params, 'container_engine', 'podman')
        for path in (tmp_path / 'absent.sock', tmp_path):       # nothing there, something that is no socket
            monkeypatch.setattr(params, 'docker_socket_path', str(path))
            reach = status.docker_reach(str(tmp_path / 'proc'), login_groups=[988])
            assert reach == {'socket': str(path), 'present': False, 'group': None, 'within_reach': False,
                             'reasons': [], 'processes': []}
            assert status.docker_line(reach) == "Docker daemon: none"

    @pytest.mark.parametrize('engines, only_at_entry', [(('kathara',), True), (('podman', 'kathara'), True),
                                                        (('kathara-kvm', 'kathara'), True), (('podman',), False)])
    def test_nothing_to_tell_where_the_account_reaches_it_by_design(self, daemon, monkeypatch, engines, only_at_entry):
        monkeypatch.setattr(params, 'container_engine', engines[0])
        monkeypatch.setattr(params, 'container_engines_allowed', engines)
        monkeypatch.setattr(params, 'root_only_at_entry', only_at_entry)
        assert self.reach(daemon, groups=(1100, 988)) is None

    def test_without_proc_the_processes_are_not_known(self, daemon, tmp_path):
        for opens in (lambda *asked: None, lambda *asked: False):
            reach = status.docker_reach(str(tmp_path / 'absent'), login_groups=[1100], opens=opens)
            assert reach['processes'] is None and reach['within_reach'] is False

    # -- run by root, the command asks the kernel: the mode does not tell what an access list does

    @staticmethod
    def kernel(daemon, *open_to):
        """The kernel of a host whose Docker socket opens to the processes of 1100 that have one
        of the groups *open_to* (`True`: to all of them); `kernel.asked` is what it was asked."""
        def opens(path, uid, gid, groups):
            opens.asked.append((gid, list(groups)))
            assert (path, uid) == (daemon.path, 1100)
            return True in open_to or bool({gid, *groups} & set(open_to))
        opens.asked = []
        return opens

    def test_the_kernel_is_asked_what_the_code_of_a_lab_is_first(self, daemon):
        """The account, the group of the commands, no other group."""
        daemon.process(40, '1100')
        kernel = self.kernel(daemon)
        reach = self.reach(daemon, groups=(1100, 27), opens=kernel)
        assert reach['within_reach'] is False and reach['reasons'] == [] and reach['processes'] == []
        assert kernel.asked == [(1100, []), (1100, [1100, 27])]     # then the groups of a session; no process to ask for

    def test_a_member_of_the_group_by_the_kernel(self, daemon):
        reach = self.reach(daemon, groups=(1100, 988), opens=self.kernel(daemon, 988))
        assert reach['reasons'] == ['member']
        assert "(sre is a member of the group docker)" in status.docker_line(reach)

    def test_an_access_list_that_opens_the_socket_to_another_group_of_the_account(self, daemon):
        """`setfacl -m g:operators:rw` on the socket: the mode and the group say nothing of it."""
        daemon.process(40, '27 1100')
        reach = self.reach(daemon, groups=(1100, 27), opens=self.kernel(daemon, 27))
        assert reach['reasons'] == ['access_list', 'processes'] and reach['processes'] == [40]
        line = status.docker_line(reach)
        assert (f"(the access list of its socket {daemon.path} opens it to sre or to a group of sre; 1 of its "
                "processes started with a group that opens it: 40)") in line
        assert line.endswith("The owner, the group or the access list of that socket is to be changed on this host.")

    def test_an_access_list_that_opens_the_socket_to_the_account(self, daemon):
        """`setfacl -m u:sre:rw`: every process of the account opens it, none is named."""
        daemon.process(40, '988 1100')
        kernel = self.kernel(daemon, True)
        reach = self.reach(daemon, groups=(1100, 988), opens=kernel)
        assert reach['reasons'] == ['access_list'] and reach['processes'] == [] and kernel.asked == [(1100, [])]

    def test_an_access_list_that_shuts_the_group_of_the_socket(self, daemon):
        """The mode of a socket with an access list shows its mask where the group is: `rw` here,
        while the entry of the group itself gives nothing."""
        daemon.process(40, '988 1100')
        reach = self.reach(daemon, groups=(1100, 988), opens=self.kernel(daemon))
        assert reach['within_reach'] is False and reach['processes'] == []

    def test_the_kernel_says_why_when_the_mode_does(self, daemon, monkeypatch):
        daemon(0o666, 0, 988)
        assert self.reach(daemon, opens=self.kernel(daemon, True))['reasons'] == ['socket']
        daemon(0o660, 0, 988)
        monkeypatch.setattr(params, 'sre_gid', 988)
        assert self.reach(daemon, groups=(988,), opens=self.kernel(daemon, 988))['reasons'] == ['commands']

    def test_the_processes_are_asked_for_once_per_set_of_groups(self, daemon):
        for pid, groups in ((40, '988 1100'), (41, '1100'), (42, '1100 988'), (43, '27 1100'), (44, '988')):
            daemon.process(pid, groups)
        kernel = self.kernel(daemon, 988)
        reach = self.reach(daemon, opens=kernel)
        assert reach['reasons'] == ['processes'] and reach['processes'] == [40, 42, 44]
        # (a process with the group of the commands alone is what was asked first)
        assert sorted(kernel.asked[2:]) == [(1100, [27, 1100]), (1100, [988, 1100])]

    def test_who_is_not_root_asks_nothing(self, daemon, monkeypatch):
        monkeypatch.setattr(status.os, 'geteuid', lambda: 1000)
        monkeypatch.setattr(status.os, 'fork', lambda: pytest.fail("a process that cannot become another forked"))
        assert status._opens(daemon.path, 1100, 1100, []) is None

    @pytest.mark.skipif(sys.platform != 'linux' or os.geteuid() != 0, reason="root on Linux: a child becomes another user")
    def test_the_kernel_for_real(self, tmp_path):
        """A socket of root open to one group: who has that group opens it, whatever way."""
        short_dir = tempfile.mkdtemp(prefix='srest-', dir='/tmp')
        try:
            os.chmod(short_dir, 0o755)
            path = os.path.join(short_dir, 's')
            listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listening.bind(path)
            os.chown(path, 0, 54322)
            os.chmod(path, 0o660)
            assert status._opens(path, 54321, 54320, []) is False
            assert status._opens(path, 54321, 54322, []) is True
            assert status._opens(path, 54321, 54320, [54323, 54322]) is True
            os.chmod(path, 0o600)
            assert status._opens(path, 54321, 54322, [54322]) is False
            os.chown(path, 54321, 54322)
            assert status._opens(path, 54321, 54320, []) is True
            assert os.geteuid() == 0 and os.getgroups() is not None     # this process is who it was
            listening.close()
        finally:
            shutil.rmtree(short_dir, ignore_errors=True)

    def test_the_login_groups_of_the_account(self, monkeypatch):
        monkeypatch.setattr(params, 'sre_user', 'sre')
        monkeypatch.setattr(params, 'sre_gid', 1100)
        monkeypatch.setattr(status.os, 'getgrouplist', lambda user, gid: [gid, 988] if user == 'sre' else [])
        assert status._login_groups() == [1100, 988]

        def unknown(user, gid):
            raise KeyError(user)
        monkeypatch.setattr(status.os, 'getgrouplist', unknown)
        assert status._login_groups() == [1100]

    def test_the_line_and_the_document(self, daemon):
        reach = self.reach(daemon)
        lines = status.status_lines([812], True, [], {'allowed': False, 'asked': False, 'asked_at': None}, reach)
        assert lines[1:] == ["sre-agent: running (pid 812)", "local drain: forbidden",
                             "Docker daemon: out of reach of sre", "running projects: none"]
        assert status.status_dict([812], True, [], None, reach)['docker_daemon'] == reach
        assert status.status_dict([812], True, [])['docker_daemon'] is None
        assert not [line for line in status.status_lines([812], True, []) if line.startswith('Docker')]

    def test_the_command_says_it_on_such_a_host_only(self, daemon, tmp_pub_dir, monkeypatch, capsys):
        monkeypatch.setattr(status, 'agent_pids', lambda: [])
        monkeypatch.setattr(status, '_login_groups', lambda: [1100, 988])
        monkeypatch.setattr(status, '_opens', lambda *asked: None)      # (the socket of the fixture is not what it says)
        monkeypatch.setattr(status, 'processes_with_group', lambda uid, gid, proc='/proc': [])
        status.action_status()
        assert "\nDocker daemon: WITHIN REACH of sre (sre is a member of the group docker)" in capsys.readouterr().out
        status.action_status(as_json=True)
        assert json.loads(capsys.readouterr().out)['docker_daemon']['reasons'] == ['member']
        monkeypatch.setattr(params, 'container_engines_allowed', ('podman', 'kathara'))
        status.action_status()
        assert "Docker daemon" not in capsys.readouterr().out
        status.action_status(as_json=True)
        assert json.loads(capsys.readouterr().out)['docker_daemon'] is None


class TestTheQuestionIsAskedAsRoot:
    """Whether the account opens the socket of the Docker daemon is asked of the kernel by a
    child that becomes the account: only root can.  `sre.py` lowers root for the command; the
    action raises it for that question alone and gives it up for good before it reads the
    files of the account."""

    @pytest.fixture
    def who(self, tmp_pub_dir, monkeypatch):
        """The effective user at each step of the action, as `sre.py` leaves it: the account,
        with root in reserve."""
        seen, euid = [], {'now': 1100}

        def noted(step, answer):
            return lambda *a, **k: (seen.append((step, euid['now'])), answer)[1]
        monkeypatch.setattr(status, 'gain_privileges', lambda: euid.update(now=0))
        monkeypatch.setattr(status, 'drop_privileges_permanently', lambda: euid.update(now=1100, given_up=True))
        monkeypatch.setattr(status, 'docker_reach', noted('docker', None))
        monkeypatch.setattr(status, 'network_checks', noted('network', {}))
        monkeypatch.setattr(status, 'agent_pids', noted('agent', []))
        monkeypatch.setattr(status, 'project_rows', noted('projects', []))
        monkeypatch.setattr(local_drain, 'summary', noted('drain', None))
        monkeypatch.setattr(status, 'host_engines', noted('engines', status.HostEngines(('kathara',), {}, '')))
        monkeypatch.setattr(status, 'host_archives',
                            noted('archives', status.HostArchives(('/var/lib/sre/archives',), None, '')))
        seen.append(euid)
        return seen

    def test_asked_as_root_and_the_rest_read_as_the_account(self, who, capsys):
        status.action_status()
        euid, steps = who[0], who[1:]
        # the sockets of the Docker daemons are asked as root too
        assert steps[:2] == [('docker', 0), ('network', 0)] and euid.get('given_up') is True
        assert sorted(steps[2:]) == [('agent', 1100), ('archives', 1100), ('drain', 1100), ('engines', 1100),
                                     ('projects', 1100)]
        assert capsys.readouterr().out.splitlines()[-1] == 'running projects: none'

    def test_root_is_given_up_when_the_question_fails(self, who, monkeypatch):
        def fails():
            raise OSError("no answer")
        monkeypatch.setattr(status, 'docker_reach', fails)
        with pytest.raises(OSError):
            status.action_status()
        assert who[0] == {'now': 1100, 'given_up': True} and who[1:] == []

    def test_root_is_not_raised_in_user_mode(self, who, mock_sre_args):
        mock_sre_args.user = True
        with pytest.raises(SystemExit):
            status.action_status()
        assert who[0] == {'now': 1100} and who[1:] == []

    @pytest.mark.skipif(sys.platform != 'linux' or os.geteuid() != 0, reason="root on Linux: a child becomes another user")
    def test_the_command_asks_the_kernel_for_real(self, tmp_pub_dir, monkeypatch, capsys):
        """A real socket with the mode of a closed one, then opened to everybody: the answer of
        the command follows the kernel (the test process is root, as the command at that step).
        In a directory of its own under /tmp: the one pytest gives is closed to the other users."""
        short_dir = tempfile.mkdtemp(prefix='srest-', dir='/tmp')
        path = os.path.join(short_dir, 's')
        listener = socket.socket(socket.AF_UNIX)
        try:
            os.chmod(short_dir, 0o755)
            listener.bind(path)
            os.chown(path, 0, 54322)
            os.chmod(path, 0o660)
            monkeypatch.setattr(params, 'docker_socket_path', path)
            monkeypatch.setattr(params, 'sre_uid', 54321)
            monkeypatch.setattr(params, 'host_gives_root_up', lambda hostname=None: True)
            monkeypatch.setattr(params, 'host_account_gid', lambda hostname=None: 54320)
            monkeypatch.setattr(status, '_login_groups', lambda: [54320])
            monkeypatch.setattr(status, 'processes_by_groups', lambda uid, proc='/proc': {})
            monkeypatch.setattr(status, 'agent_pids', lambda: [])
            status.action_status(as_json=True)
            assert json.loads(capsys.readouterr().out)['docker_daemon']['within_reach'] is False
            os.chmod(path, 0o666)
            status.action_status(as_json=True)
            reach = json.loads(capsys.readouterr().out)['docker_daemon']
            assert reach['within_reach'] is True and reach['reasons'] == ['socket']
        finally:
            listener.close()
            shutil.rmtree(short_dir, ignore_errors=True)


class TestAction:
    @pytest.fixture
    def host(self, tmp_pub_dir, tmp_path, monkeypatch):
        """A pool host: an agent.toml, the agent running as pid 812."""
        config = tmp_path / 'agent.toml'
        config.write_text('')
        monkeypatch.setattr(params, 'agent_config_file', str(config))
        monkeypatch.setattr(params, 'sre_version', '0.17.0')
        monkeypatch.setattr(status, 'agent_pids', lambda: [812])
        docker = tmp_path / 'docker.sock'       # (the engine of the tests is set up, whatever the host)
        docker.write_text('')
        monkeypatch.setattr(params, 'docker_socket_path', str(docker))
        monkeypatch.setattr(status, 'network_checks', lambda: {})      # TestTheCablesOfTheHost
        return config

    def test_output(self, host, capsys):
        make_project(ALICE, params.origin_web, engine='podman')
        make_project(BOB, params.origin_local, engine='kathara')
        make_project(CAROL)
        status.action_status()
        assert capsys.readouterr().out == (
            "sre 0.17.0\n"
            "container engines: kathara (default)\n"
            "archive directories: /var/lib/sre/archives\n"
            "sre-agent: running (pid 812)\n"
            "running projects: 3\n"
            "ORIGIN  USER   ENGINE   PROJECT\n"
            f"web     alice  podman   {ALICE}\n"
            f"local   bob    kathara  {BOB}\n"
            f"?       carol  kathara  {CAROL}\n")

    def test_columns_follow_the_longest_user(self, host, capsys):
        make_project(ALICE, params.origin_web, user='guest-0123abcd')
        status.action_status()
        assert capsys.readouterr().out.splitlines()[5:] == ["ORIGIN  USER            ENGINE   PROJECT",
                                                            f"web     guest-0123abcd  kathara  {ALICE}"]

    def test_no_project(self, host, capsys, monkeypatch):
        host.unlink()
        monkeypatch.setattr(status, 'agent_pids', lambda: [])
        status.action_status()
        assert capsys.readouterr().out == ("sre 0.17.0\n"
                                           "container engines: kathara (default)\n"
                                           "archive directories: /var/lib/sre/archives\n"
                                           f"sre-agent: not running (no {host})\n"
                                           "running projects: none\n")

    def test_json_output(self, host, capsys):
        """One line of JSON: the table without its placeholders (``?`` becomes null)."""
        make_project(ALICE, params.origin_web)
        make_project(CAROL)
        status.action_status(as_json=True)
        out = capsys.readouterr().out
        assert out.count('\n') == 1
        assert json.loads(out) == {
            'sre_version': '0.17.0',
            'engines': ['kathara'], 'default_engine': 'kathara', 'engines_not_set_up': {}, 'network': {},
            'archive_dirs': ['/var/lib/sre/archives'], 'archive_dirs_host': None,
            'agent': {'running': True, 'pids': [812], 'configured': True, 'config_file': str(host),
                      'local_drain': None},
            'docker_daemon': None,
            'projects': [
                {'running_lab_name': ALICE, 'lab_name': 'sre@dhcp.py', 'origin': 'web', 'user': 'alice',
                 'engine': 'kathara'},
                {'running_lab_name': CAROL, 'lab_name': 'sre@static_routing.py', 'origin': None, 'user': 'carol',
                 'engine': 'kathara'},
            ]}

    def test_json_no_project(self, host, capsys, monkeypatch):
        host.unlink()
        monkeypatch.setattr(status, 'agent_pids', lambda: [])
        status.action_status(as_json=True)
        document = json.loads(capsys.readouterr().out)
        assert document['agent'] == {'running': False, 'pids': [], 'configured': False, 'config_file': str(host),
                                     'local_drain': None}
        assert document['projects'] == []

    def test_local_drain_of_a_pool_host(self, host, capsys, tmp_pub_dir):
        """The agent of the host published its state: the line and the JSON object are there,
        and follow the request `sre set-drain` leaves."""
        boot = local_drain.boot_id()
        local_drain.write_agent_state(local_drain.agent_state_path(), boot, allowed=True, default=True)
        status.action_status()
        assert capsys.readouterr().out.splitlines()[:5] == [
            'sre 0.17.0', 'container engines: kathara (default)', ARCHIVES_LINE, 'sre-agent: running (pid 812)',
            'local drain: allowed, not asked']
        local_drain.write_request(local_drain.request_path(), boot, now=1795104130.0)
        status.action_status(as_json=True)
        assert json.loads(capsys.readouterr().out)['agent']['local_drain'] == {
            'allowed': True, 'asked': True, 'asked_at': 1795104130.0}
        status.action_status()
        assert capsys.readouterr().out.splitlines()[4].startswith('local drain: allowed, asked on ')

    @pytest.mark.parametrize('as_json', [False, True])
    def test_privileged_only(self, host, capsys, mock_sre_args, as_json):
        make_project(ALICE, params.origin_web)
        mock_sre_args.user = True
        with pytest.raises(SystemExit) as exit_info:
            status.action_status(as_json=as_json)
        captured = capsys.readouterr()
        assert exit_info.value.code == 1 and captured.out == ''
        assert "not allowed to run this command" in captured.err
