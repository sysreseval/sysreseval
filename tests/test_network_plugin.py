"""What the cables of a lab need with each engine of a host (src/SRE/engine/network_plugin.py): the
network plugin of Kathara read in the answer of a Docker daemon to GET /plugins, its verdict
against the version the scripts of this tree install, the cable program of Podman.  The daemon is
a small HTTP server on a unix socket in a thread (the module is synchronous: `sre status` and a
thread of the web agent call it)."""
import contextlib
import os
import re
import shutil
import socket
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import params
from SRE.engine import network_plugin as N
from fake_plugins import OLD_DOCKER, PluginDaemon, docker_version, plugin_entry

ROOT = Path(__file__).parent.parent
SCRIPT = (ROOT / 'scripts' / 'network-plugin.sh').read_text()
NAME = N.plugin_name()
V = params.network_plugin_version
CABLE_MODES = ['hub', 'switch', 'managed', 'cable']


@pytest.fixture
def daemon():
    made = []

    def make(body=None, **kwargs):
        made.append(PluginDaemon(body, **kwargs))
        return made[-1]
    yield make
    for each in made:
        each.close()


class TestTheNameOfThePlugin:
    @pytest.mark.parametrize('machine, arch', [('x86_64', 'amd64'), ('AMD64', 'amd64'), ('aarch64', 'arm64'),
                                               ('arm64', 'arm64'), ('riscv64', 'riscv64')])
    def test_the_architecture_as_kathara_and_the_script_name_it(self, machine, arch):
        assert N.architecture(machine) == arch
        assert N.plugin_name(machine) == f"kathara/katharanp_vde:{arch}"

    def test_the_names_of_the_script(self):
        """The name the script installs the plugin under, and the two variables it reads."""
        assert re.search(r'^: "\$\{NETWORK_PLUGIN_NAME:=(\S+)\}"$', SCRIPT, re.M).group(1) == N.PLUGIN_NAME
        assert re.search(r'^: "\$\{NETWORK_PLUGIN_MODES_ENV:=(\S+)\}"$', SCRIPT, re.M).group(1) == N.MODES_ENV
        assert re.search(r'^: "\$\{NETWORK_PLUGIN_VERSION_ENV:=(\S+)\}"$', SCRIPT, re.M).group(1) == N.VERSION_ENV

    def test_the_verdicts_are_known_words(self):
        assert len(set(params.network_check_verdicts)) == len(params.network_check_verdicts) == 9


class TestTheFactsOfAPlugin:
    def test_the_build_of_this_version(self):
        assert N.plugin_facts([plugin_entry(NAME, version=str(V))], NAME) == {
            'enabled': True, 'version': V, 'modes': CABLE_MODES,
            'reference': 'docker.io/sysreseval/katharanp_vde@sha256:' + 'c8' * 32}

    def test_the_cable_build_of_before_the_number(self):
        facts = N.plugin_facts([plugin_entry(NAME, reference='docker.io/sysreseval/katharanp_vde:amd64')], NAME)
        assert facts['version'] is None and facts['modes'] == CABLE_MODES
        assert facts['reference'] == 'docker.io/sysreseval/katharanp_vde:amd64'

    def test_the_stock_plugin_declares_nothing_it_makes_hubs(self):
        facts = N.plugin_facts([plugin_entry(NAME, modes=None, enabled=False)], NAME)
        assert facts == {'enabled': False, 'version': None, 'modes': ['hub'],
                         'reference': 'docker.io/sysreseval/katharanp_vde@sha256:' + 'c8' * 32}

    def test_only_the_plugin_kathara_uses(self):
        others = [plugin_entry('kathara/katharanp:amd64'), plugin_entry('sysreseval/katharanp_vde:amd64'),
                  plugin_entry(NAME + 'x')]
        assert N.plugin_facts(others, NAME) is None
        assert N.plugin_facts([], NAME) is None
        assert N.plugin_facts(others + [plugin_entry(NAME, version='7')], NAME)['version'] == 7

    @pytest.mark.parametrize('text, version', [('3', 3), ('0', 0), ('123456789', 123456789), ('1234567890', None),
                                               ('', None), ('-1', None), ('3.0', None), (' 3', None), ('abc', None),
                                               ('３', None), ('3\n', None)])
    def test_a_version_is_a_whole_number_of_nine_digits_at_most(self, text, version):
        assert N.plugin_facts([plugin_entry(NAME, version=text)], NAME)['version'] == version

    @pytest.mark.parametrize('entry', [
        {'Name': NAME},
        {'Name': NAME, 'Settings': None, 'PluginReference': 7, 'Enabled': 'yes'},
        {'Name': NAME, 'Settings': {'Env': 'KATHARA_PLUGIN_VERSION=3'}},
        {'Name': NAME, 'Settings': {'Env': [3, None, {'a': 1}]}},
    ])
    def test_what_does_not_read_is_left_out(self, entry):
        assert N.plugin_facts([None, 'x', entry], NAME) == {'enabled': False, 'version': None, 'modes': ['hub'],
                                                            'reference': ''}

    def test_the_modes_are_cut(self):
        modes = ','.join(f'm{i}' for i in range(20)) + ',,m1, cable '
        facts = N.plugin_facts([plugin_entry(NAME, modes=modes)], NAME)
        assert facts['modes'] == [f'm{i}' for i in range(N.MAX_MODES)]

    def test_the_first_value_of_a_variable_given_twice(self):
        entry = plugin_entry(NAME, version='3')
        entry['Settings']['Env'].append('KATHARA_PLUGIN_VERSION=4')
        assert N.plugin_facts([entry], NAME)['version'] == 3


class TestTheVerdict:
    @pytest.mark.parametrize('version, modes, verdict', [
        (V, 'hub,switch,managed,cable', 'current'),
        (V + 1, 'hub,switch,managed,cable', 'newer'),
        (V - 1, 'hub,switch,managed,cable', 'older'),
        (None, 'hub,switch,managed,cable', 'unversioned'),
        (None, 'hub,switch,managed', 'no_cable'),
        (V, 'hub,switch,managed', 'no_cable'),          # whatever its version: the cables would be hubs
        (None, None, 'no_cable'),                        # the stock plugin
    ])
    def test_against_the_version_this_tree_installs(self, version, modes, verdict):
        facts = N.plugin_facts([plugin_entry(NAME, version=None if version is None else str(version), modes=modes)],
                               NAME)
        assert N.verdict(facts, V) == verdict

    def test_no_plugin(self):
        assert N.verdict(None, V) == 'no_plugin'

    def test_a_disabled_plugin_is_judged_on_what_it_is(self):
        """Kathara enables it at its first deploy."""
        facts = N.plugin_facts([plugin_entry(NAME, version=str(V), enabled=False)], NAME)
        assert N.verdict(facts, V) == 'current'


class TestADockerTooOld:
    """A Docker before 28 asks the plugin to join a network before the network namespace of the
    machine exists: no machine with a cable starts there, whatever the plugin."""

    def test_the_first_docker_that_makes_cables(self):
        """Docker 28.0 speaks the API 1.48, Docker 27.5 the API 1.47."""
        assert params.cable_docker_api == (1, 48) and params.cable_docker_version == '28'

    @pytest.mark.parametrize('version, api, old', [
        ('26.1.5+dfsg1', '1.45', '26.1.5+dfsg1'), ('27.5.1', '1.47', '27.5.1'), ('20.10.24', '1.41', '20.10.24'),
        ('28.0.0', '1.48', None), ('29.10.2', '1.57', None), ('40.0', '2.0', None), ('9.9', '1.100', None),
        ('', '1.45', 'with the API 1.45'), (None, '1.45', 'with the API 1.45'), ('x' * 900, '1.45', 'x' * N.TEXT_LIMIT),
    ])
    def test_the_version_of_its_api_decides(self, version, api, old):
        assert N.docker_too_old(docker_version(version, api)) == old

    @pytest.mark.parametrize('answer', [None, [], 'x', {}, docker_version('26.1.5', None), docker_version('26.1.5', '1'),
                                        docker_version('26.1.5', '1.x'), docker_version('26.1.5', '1.45.2'),
                                        docker_version('26.1.5', '\u0661.45'), docker_version('26.1.5', 1.45)])
    def test_a_version_that_does_not_read_decides_nothing(self, answer):
        assert N.docker_too_old(answer) is None

    def test_the_cables_would_be_hubs(self, daemon):
        d = daemon([plugin_entry(NAME, version=str(V))], version=OLD_DOCKER)
        assert N.docker_entry(d.path) == {
            'verdict': 'no_cable', 'expected': V, 'docker': '26.1.5+dfsg1', 'enabled': True, 'version': V,
            'modes': CABLE_MODES, 'reference': 'docker.io/sysreseval/katharanp_vde@sha256:' + 'c8' * 32}
        assert [request.split()[1] for request in d.requests] == ['/plugins', '/version']

    @pytest.mark.parametrize('plugins, verdict', [
        ([plugin_entry(NAME, modes='hub,switch,managed')], 'no_cable'), ([plugin_entry(NAME, modes=None)], 'no_cable'),
        ([plugin_entry(NAME)], 'no_cable'), ([], 'no_plugin')])
    def test_it_is_told_whatever_the_plugin(self, daemon, plugins, verdict):
        """Another plugin would not be enough."""
        entry = N.docker_entry(daemon(plugins, version=OLD_DOCKER).path)
        assert entry['verdict'] == verdict and entry['docker'] == '26.1.5+dfsg1'

    @pytest.mark.parametrize('version', [docker_version(), None, b'<html>', [], docker_version('26.1.5', 'x')],
                             ids=['a later one', 'a 404', 'no JSON', 'a list', 'an API that does not read'])
    def test_a_later_docker_and_one_that_does_not_say(self, daemon, version):
        entry = N.docker_entry(daemon([plugin_entry(NAME, version=str(V))], version=version).path)
        assert entry['verdict'] == 'current' and 'docker' not in entry

    def test_a_daemon_that_gives_no_plugins_is_an_error(self, daemon):
        entry = N.docker_entry(daemon([], status=500, version=OLD_DOCKER).path)
        assert entry['verdict'] == 'error' and 'docker' not in entry


class TestTheDaemon:
    def test_the_plugins_are_asked(self, daemon):
        d = daemon([plugin_entry(NAME, version=str(V))])
        assert N.ask_plugins(d.path) == [plugin_entry(NAME, version=str(V))]
        assert d.requests[0].startswith('GET /plugins HTTP/1.1\r\n')

    def test_the_entry_of_a_daemon(self, daemon):
        d = daemon([plugin_entry(NAME, version=str(V))])
        assert N.docker_entry(d.path) == {
            'verdict': 'current', 'expected': V, 'enabled': True, 'version': V, 'modes': CABLE_MODES,
            'reference': 'docker.io/sysreseval/katharanp_vde@sha256:' + 'c8' * 32}

    def test_a_daemon_without_the_plugin(self, daemon):
        assert N.docker_entry(daemon([]).path) == {'verdict': 'no_plugin', 'expected': V}

    def test_another_expected_version(self, daemon):
        assert N.docker_entry(daemon([plugin_entry(NAME, version='5')]).path, 7)['verdict'] == 'older'

    @pytest.mark.parametrize('body, status, error', [
        ([], 500, 'the daemon answered 500'),
        (b'{"not": "a list"}', 200, 'not a list'),
        (b'<html>', 200, 'Expecting value'),
        (b'\xff\xfe', 200, 'not JSON'),
    ])
    def test_an_answer_that_does_not_read(self, daemon, body, status, error):
        entry = N.docker_entry(daemon(body, status=status).path)
        assert entry['verdict'] == 'error' and error in entry['error'] and set(entry) == {'verdict', 'error',
                                                                                           'expected'}

    def test_an_answer_nested_too_deep(self, daemon, monkeypatch):
        """How deep the JSON parser goes depends on the Python (a fixed count up to 3.13, the size of
        the stack since 3.14): here it refuses, whatever the Python."""
        def refuse(text):
            raise RecursionError("maximum recursion depth exceeded")
        monkeypatch.setattr(N, 'json', SimpleNamespace(loads=refuse))      # the fake daemon keeps the real one
        entry = N.docker_entry(daemon([]).path)
        assert entry['verdict'] == 'error' and 'not JSON (RecursionError)' in entry['error']
        assert set(entry) == {'verdict', 'error', 'expected'}

    def test_lists_in_lists(self, daemon):
        """Refused by the parser of Python 3.13, read by the one of 3.14: an entry in both cases."""
        entry = N.docker_entry(daemon(b'[' * 100000 + b']' * 100000).path)
        assert entry['verdict'] in ('error', 'no_plugin')

    def test_an_answer_too_large(self, daemon, monkeypatch):
        monkeypatch.setattr(N, 'ANSWER_LIMIT', 100)
        entry = N.docker_entry(daemon([plugin_entry(NAME)] * 3).path)
        assert entry['verdict'] == 'error' and 'too large' in entry['error']

    def test_no_daemon(self):
        directory = tempfile.mkdtemp(prefix='np', dir='/tmp')
        try:
            entry = N.docker_entry(os.path.join(directory, 'docker.sock'))
        finally:
            shutil.rmtree(directory)
        assert entry['verdict'] == 'error' and entry['error'] and set(entry) == {'verdict', 'error', 'expected'}

    def test_a_daemon_that_does_not_answer(self, daemon):
        started = time.monotonic()
        entry = N.docker_entry(daemon(silent=True).path, timeout=0.3)
        assert entry['verdict'] == 'error' and 'timed out' in entry['error']
        assert time.monotonic() - started < 2

    def test_a_socket_nobody_listens_on(self, tmp_path):
        directory = tempfile.mkdtemp(prefix='np', dir='/tmp')
        try:
            path = os.path.join(directory, 's')
            with contextlib.closing(socket.socket(socket.AF_UNIX)) as s:
                s.bind(path)
            entry = N.docker_entry(path)
            assert entry['verdict'] == 'error' and entry['error']
        finally:
            shutil.rmtree(directory)

    def test_the_text_of_an_error_is_cut(self, monkeypatch):
        def fails(path, timeout):
            raise OSError('x' * 1000)
        monkeypatch.setattr(N, 'ask_plugins', fails)
        assert len(N.docker_entry('/nowhere')['error']) == N.TEXT_LIMIT


class TestTheCableProgram:
    def test_there(self, tmp_path):
        program = tmp_path / 'sre-cable'
        program.write_text('#!/bin/sh\n')
        program.chmod(0o755)
        assert N.cable_entry(str(program)) == {'verdict': 'cable', 'path': str(program)}

    @pytest.mark.parametrize('kind', ['missing', 'not executable', 'directory'])
    def test_not_there(self, tmp_path, kind):
        program = tmp_path / 'sre-cable'
        if kind == 'not executable':
            program.write_text('#!/bin/sh\n')
        elif kind == 'directory':
            program.mkdir()
        assert N.cable_entry(str(program)) == {'verdict': 'no_cable', 'path': str(program)}

    def test_the_program_of_the_parameters(self, monkeypatch, tmp_path):
        monkeypatch.setattr(params, 'cable_program', str(tmp_path / 'none'))
        assert N.cable_entry() == {'verdict': 'no_cable', 'path': str(tmp_path / 'none')}

    def test_unknown(self):
        assert N.unknown_entry() == {'verdict': 'unknown', 'expected': V}
