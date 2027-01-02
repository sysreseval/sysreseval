"""What the agent tells of the cables of a lab on its host (src/sreweb/agent/network.py): the network
plugin of the Docker daemons of kathara and kathara-kvm, the cable program of Podman; the last
answer of the virtual machine kept while it does not run, for the image it was read in, across a
restart of the agent."""
import asyncio
import json
import logging
import os

import pytest

pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

from fake_plugins import OLD_DOCKER, PluginDaemon, plugin_entry  # noqa: E402
from SRE import agent_state, params  # noqa: E402
from SRE.engine import network_plugin  # noqa: E402
from sreweb.agent import network as N  # noqa: E402
from sreweb.agent.network import NetworkCheck, VM_STATE_NAME  # noqa: E402

NAME = network_plugin.plugin_name()
V = params.network_plugin_version
KATHARA, PODMAN, KVM = params.container_engine_kathara, params.container_engine_podman, \
    params.container_engine_kathara_kvm


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def daemons():
    made = []

    def make(plugins=None, **kwargs):
        made.append(PluginDaemon(plugins if plugins is not None else [], **kwargs))
        return made[-1]
    yield make
    for each in made:
        each.close()


@pytest.fixture
def machine(tmp_path):
    """The virtual machine: its stamp file, its observe socket (a daemon while it runs), the state
    directory of the agent."""
    class Machine:
        stamp = tmp_path / 'image' / 'stamp'
        state_dir = tmp_path / 'state'
        daemon = None
        socket = '/nowhere/observe.sock'

        def built(self, recipe):
            self.stamp.parent.mkdir(exist_ok=True)
            self.stamp.write_text(f"{recipe} 2026-12-16T10:00:00Z debian-20261123-2671\n")

        def runs(self, plugins):
            self.daemon = PluginDaemon(plugins)
            self.socket = self.daemon.path

        def stops(self):
            self.daemon.close()     # its directory goes: the socket of the relay with it

        def check(self, clock=None):
            return NetworkCheck((KVM,), kvm_socket=self.socket, image_stamp=str(self.stamp),
                                state_dir=str(self.state_dir), clock=clock or Clock())
    m = Machine()
    m.built('a' * 64)
    yield m
    if m.daemon is not None:
        m.daemon.close()


class TestTheDaemonOfTheHost:
    def test_the_plugin_of_kathara(self, daemons):
        d = daemons([plugin_entry(NAME, version=str(V))])
        check = NetworkCheck((KATHARA,), docker_socket=d.path)
        assert check.check() == check.status() == {KATHARA: {
            'verdict': 'current', 'expected': V, 'enabled': True, 'version': V,
            'modes': ['hub', 'switch', 'managed', 'cable'],
            'reference': 'docker.io/sysreseval/katharanp_vde@sha256:' + 'c8' * 32}}

    def test_a_docker_too_old_for_the_cables(self, daemons):
        d = daemons([plugin_entry(NAME, version=str(V))], version=OLD_DOCKER)
        entry = NetworkCheck((KATHARA,), docker_socket=d.path).check()[KATHARA]
        assert entry['verdict'] == 'no_cable' and entry['docker'] == '26.1.5+dfsg1' and entry['version'] == V

    def test_a_daemon_down_is_said_once(self, daemons, caplog):
        d = daemons([plugin_entry(NAME)])
        check = NetworkCheck((KATHARA,), docker_socket=d.path + '.none')
        with caplog.at_level(logging.INFO, logger='sreweb.agent.network'):
            for _ in range(3):
                assert check.check()[KATHARA]['verdict'] == 'error'
            check.docker_socket = d.path
            assert check.check()[KATHARA]['verdict'] == 'unversioned'
        assert [r.levelname for r in caplog.records] == ['WARNING', 'INFO']
        assert 'could not be read' in caplog.records[0].getMessage()

    def test_the_status_is_the_last_round(self, daemons):
        d = daemons([plugin_entry(NAME, modes='hub,switch,managed')])
        check = NetworkCheck((KATHARA,), docker_socket=d.path)
        assert check.status() == {}
        check.check()
        d.body = [plugin_entry(NAME, version=str(V))]
        assert check.status()[KATHARA]['verdict'] == 'no_cable'
        check.check()
        assert check.status()[KATHARA]['verdict'] == 'current'


class TestTheEnginesOfTheHost:
    def test_only_the_engines_of_the_host_with_a_source(self, daemons, tmp_path):
        d = daemons([plugin_entry(NAME, version=str(V))])
        program = tmp_path / 'sre-cable'
        program.write_text('#!/bin/sh\n')
        program.chmod(0o755)
        both = NetworkCheck((PODMAN, KATHARA), docker_socket=d.path, cable_program=str(program))
        assert list(both.check()) == [PODMAN, KATHARA]
        assert both.status()[PODMAN] == {'verdict': 'cable', 'path': str(program)}
        assert list(NetworkCheck((PODMAN,), docker_socket=d.path, cable_program=str(program)).check()) == [PODMAN]
        assert NetworkCheck((KATHARA, PODMAN)).check() == {}
        assert not NetworkCheck((KATHARA, PODMAN, KVM)).enabled
        assert NetworkCheck((KVM,), kvm_socket='/x').enabled

    def test_podman_without_its_program(self, tmp_path):
        check = NetworkCheck((PODMAN,), cable_program=str(tmp_path / 'sre-cable'))
        assert check.check() == {PODMAN: {'verdict': 'no_cable', 'path': str(tmp_path / 'sre-cable')}}


class TestTheVirtualMachine:
    def test_never_seen_and_not_running(self, machine):
        assert machine.check().check() == {KVM: {'verdict': 'unknown', 'expected': V}}
        assert not machine.state_dir.exists()

    def test_seen_then_stopped(self, machine):
        clock = Clock()
        machine.runs([plugin_entry(NAME, version=str(V))])
        check = machine.check(clock)
        seen = check.check()[KVM]
        assert seen['verdict'] == 'current' and 'seen_at' not in seen
        state = machine.state_dir / VM_STATE_NAME
        assert oct(state.stat().st_mode & 0o777) == '0o600'
        machine.stops()
        clock.now += 600
        assert check.check() == {KVM: {**seen, 'seen_at': 1_800_000_000.0}}

    def test_kept_across_a_restart_of_the_agent(self, machine):
        machine.runs([plugin_entry(NAME, version='2')])
        machine.check().check()
        machine.stops()
        assert machine.check().check()[KVM] == {
            'verdict': 'older', 'expected': V, 'enabled': True, 'version': 2,
            'modes': ['hub', 'switch', 'managed', 'cable'],
            'reference': 'docker.io/sysreseval/katharanp_vde@sha256:' + 'c8' * 32, 'seen_at': 1_800_000_000.0}

    def test_a_new_image_is_another_plugin(self, machine):
        machine.runs([plugin_entry(NAME, version=str(V))])
        check = machine.check()
        check.check()
        machine.stops()
        machine.built('b' * 64)
        assert check.check()[KVM] == {'verdict': 'unknown', 'expected': V}
        assert machine.check().check()[KVM]['verdict'] == 'unknown'

    def test_no_image_is_an_image_too(self, machine):
        """A host whose stamp file is gone (an image being made again): what was read without
        one holds while there is none."""
        machine.stamp.unlink()
        machine.runs([plugin_entry(NAME, version=str(V))])
        check = machine.check()
        check.check()
        machine.stops()
        assert check.check()[KVM]['seen_at'] == 1_800_000_000.0
        machine.built('a' * 64)
        assert check.check()[KVM]['verdict'] == 'unknown'

    def test_a_machine_that_does_not_answer_yet(self, machine, monkeypatch):
        """Its relay listens some seconds before its daemon answers: what was seen, else unknown
        with the reason."""
        def no_answer(path, timeout=None):
            raise OSError("the guest is not reached")
        machine.runs([plugin_entry(NAME, version=str(V))])
        check = machine.check()
        monkeypatch.setattr(network_plugin, 'ask_plugins', no_answer)
        assert check.check()[KVM] == {'verdict': 'unknown', 'expected': V, 'error': 'the guest is not reached'}
        monkeypatch.undo()
        check.check()
        monkeypatch.setattr(network_plugin, 'ask_plugins', no_answer)
        assert check.check()[KVM]['verdict'] == 'current' and 'seen_at' in check.status()[KVM]

    def test_the_time_is_written_again_once_an_hour(self, machine):
        clock = Clock()
        machine.runs([plugin_entry(NAME, version=str(V))])
        check = machine.check(clock)
        state = machine.state_dir / VM_STATE_NAME

        def written():
            return json.loads(state.read_text())['seen_at']
        check.check()
        clock.now += N.REMEMBER_EVERY - 1
        check.check()
        assert written() == 1_800_000_000.0
        clock.now += 1
        check.check()
        assert written() == 1_800_000_000.0 + N.REMEMBER_EVERY
        machine.daemon.body = [plugin_entry(NAME, version='9')]
        clock.now += 1
        check.check()
        assert written() == clock.now

    def test_the_state_file_is_no_project_of_the_agent(self, machine):
        machine.runs([plugin_entry(NAME, version=str(V))])
        machine.check().check()
        assert sorted(os.listdir(machine.state_dir)) == [VM_STATE_NAME]
        assert not agent_state.is_state_name(VM_STATE_NAME)

    @pytest.mark.parametrize('content', [
        b'not json', b'[]', b'{"stamp": 1}', json.dumps({'stamp': 'a' * 64, 'entry': {'verdict': 'what'},
                                                         'seen_at': 1}).encode(),
        json.dumps({'stamp': 'a' * 64, 'entry': {'verdict': 'current'}, 'seen_at': True}).encode(),
        b'{' * 100000])
    def test_a_state_file_that_does_not_read_is_left_aside(self, machine, content):
        machine.state_dir.mkdir()
        (machine.state_dir / VM_STATE_NAME).write_bytes(content)
        assert machine.check().check()[KVM]['verdict'] == 'unknown'

    def test_never_through_a_link(self, machine, tmp_path):
        good = tmp_path / 'elsewhere'
        good.write_text(json.dumps({'stamp': 'a' * 64, 'entry': {'verdict': 'current'}, 'seen_at': 1}))
        machine.state_dir.mkdir()
        (machine.state_dir / VM_STATE_NAME).symlink_to(good)
        assert machine.check().check()[KVM]['verdict'] == 'unknown'

    def test_in_memory_without_a_state_directory(self, machine):
        machine.runs([plugin_entry(NAME, version=str(V))])
        check = NetworkCheck((KVM,), kvm_socket=machine.socket, image_stamp=str(machine.stamp), clock=Clock())
        check.check()
        machine.stops()
        assert check.check()[KVM]['seen_at'] == 1_800_000_000.0
        assert not machine.state_dir.exists()

    def test_a_state_directory_that_cannot_be_written(self, machine, caplog):
        machine.state_dir.write_text('a file')
        machine.runs([plugin_entry(NAME, version=str(V))])
        check = machine.check()
        with caplog.at_level(logging.WARNING, logger='sreweb.agent.network'):
            assert check.check()[KVM]['verdict'] == 'current'
        assert 'could not be kept' in caplog.text


class TestTheTask:
    def test_asked_in_a_thread_until_stopped(self, daemons):
        d = daemons([plugin_entry(NAME, version=str(V))])
        check = NetworkCheck((KATHARA,), docker_socket=d.path, interval=0.05)

        async def scenario():
            check.start()
            for _ in range(100):
                if len(d.requests) >= 2:
                    break
                await asyncio.sleep(0.02)
            await check.stop()
            asked = len(d.requests)
            await asyncio.sleep(0.15)
            return asked
        asked = asyncio.run(scenario())
        assert asked >= 2 and len(d.requests) == asked
        assert check.status()[KATHARA]['verdict'] == 'current'

    def test_nothing_to_ask_no_task(self):
        check = NetworkCheck((KATHARA, PODMAN))

        async def scenario():
            check.start()
            return check._task
        assert asyncio.run(scenario()) is None
