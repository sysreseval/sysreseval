"""
The container engine of SRE (`src/SRE/engine/`): every call the Kathara engine makes, with its
exact arguments, positional or keyword.  The commands rely on these shapes through their own
tests (`test_functional.py`, `test_wipe.py`, `test_stop_privileges.py`...); here each one is
written down once, at the place another engine will have to match.

The engine under test is the one of the process (`get_engine()`), created before any of the
stand-ins below: its methods must find `Kathara` and `Lab` when they are called.
"""
import ast
import enum
import sys
import tempfile
import types
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, call

import pytest

from SRE import params
from SRE.engine import Engine, EngineError, SwitchModesUnsupported, get_engine, kathara_engine
from SRE.engine.base import LinkReader, MachineIds, StoredImage
from SRE.engine.kathara_engine import KatharaEngine
from fake_plugins import OLD_DOCKER, docker_version


@pytest.fixture
def engine():
    return get_engine()


@pytest.fixture
def kathara_class(monkeypatch):
    """The name `Kathara` of the engine module."""
    cls = MagicMock()
    monkeypatch.setattr(kathara_engine, 'Kathara', cls)
    return cls


@pytest.fixture
def kathara(kathara_class):
    """What `Kathara.get_instance()` returns."""
    return kathara_class.get_instance.return_value


@pytest.fixture
def lab_class(monkeypatch):
    cls = MagicMock()
    monkeypatch.setattr(kathara_engine, 'Lab', cls)
    return cls


def _kathara_types(monkeypatch, modes):
    """`Kathara.types` of a Kathara whose networks have these *modes* (None: one without
    switch modes)."""
    module = types.ModuleType('Kathara.types')
    if modes is not None:
        module.LinkMode = enum.Enum('LinkMode', {mode.upper(): mode for mode in modes})
    monkeypatch.setitem(sys.modules, 'Kathara.types', module)
    monkeypatch.setattr(sys.modules['Kathara'], 'types', module, raising=False)


class TestGetEngine:
    def test_one_engine_per_process(self):
        assert get_engine() is get_engine()
        assert isinstance(get_engine(), KatharaEngine)
        assert isinstance(get_engine(), Engine)

    def test_the_kathara_engine_implements_the_whole_contract(self):
        assert KatharaEngine.__abstractmethods__ == frozenset()
        assert Engine.__abstractmethods__, "the contract lists what an engine provides"

    def test_an_engine_without_uid_ranges_has_none_to_prepare(self, engine):
        """`sre preload-images --uid-ranges`: only an engine whose projects each have a uid range
        (and a copy of the image for it) says it prepares them; the others are asked nothing."""
        assert Engine.prepares_uid_ranges is False and engine.prepares_uid_ranges is False
        assert engine.prepare_uid_ranges('sysreseval/base13:1.38', 4) == (True, '')


class TestTheKatharaOfTheEngine:
    """Every method that acts on a daemon asks one place for Kathara: an engine whose daemon is
    elsewhere gives its own there (`kathara_kvm_engine`)."""

    def test_the_kathara_of_the_process(self, engine, kathara_class, kathara):
        assert engine._kathara() is kathara
        kathara_class.get_instance.assert_called_once_with()

    def test_every_method_asks_there(self, engine, kathara_class, monkeypatch, tmp_path):
        mine = MagicMock()
        monkeypatch.setattr(engine, '_kathara', lambda: mine)
        engine.deploy('lab')
        engine.undeploy('h')
        engine.remove_leftovers('h', [])
        engine.wipe_all()
        engine.get_lab('h')
        engine.link_reader('h')
        engine.machine_status('h', 'pc1')
        engine.exec('h', 'pc1', ['ls'])
        engine.require_switch_console()
        engine.switch_exec('h', 'lan', 'vlan/print')
        engine.switch_ports('h', 'lan')
        engine.save(str(tmp_path / 'a'), 'h', True, str(tmp_path))
        engine.restore(str(tmp_path / 'a'), 'lab', str(tmp_path))
        assert {call[0] for call in mine.method_calls} >= {
            'deploy_lab', 'undeploy_lab', 'get_machines_api_objects', 'get_links_api_objects', 'wipe',
            'get_lab_from_api', 'get_machine_api_object', 'exec', 'exec_link', 'get_link_ports', 'save_lab',
            'restore_lab'}
        kathara_class.get_instance.assert_not_called()


class TestProjectDescription:
    """Describing a project asks nothing of the Docker daemon: `Kathara.get_instance()`, whose
    first call connects to it and resets the effective uid, is never called."""

    def test_new_lab(self, engine, lab_class, kathara_class):
        assert engine.new_lab('20260101000000@@@lab@@@em') is lab_class.return_value
        lab_class.assert_called_once_with(name='20260101000000@@@lab@@@em')
        kathara_class.get_instance.assert_not_called()

    def test_lab_hash(self, engine, lab_class, kathara_class):
        lab_class.return_value.hash = 'h4sh'
        assert engine.lab_hash('rln') == 'h4sh'
        lab_class.assert_called_once_with(name='rln')
        kathara_class.get_instance.assert_not_called()

    def test_set_network_mode(self, engine, kathara_class):
        lab = MagicMock()
        engine.set_network_mode(lab, 'lan', params.network_mode_managed)
        lab.get_or_new_link.assert_called_once_with('lan')
        assert lab.get_or_new_link.return_value.mode == params.network_mode_managed
        kathara_class.get_instance.assert_not_called()

    def test_a_kathara_without_switch_modes(self, engine):
        class OldLink:
            __slots__ = ()

        lab = MagicMock()
        lab.get_or_new_link.return_value = OldLink()
        with pytest.raises(SwitchModesUnsupported) as error:
            engine.set_network_mode(lab, 'lan', params.network_mode_switch)
        assert str(error.value) == (f"mode '{params.network_mode_switch}' needs a Kathara with switch modes "
                                    f"({params.kathara_hint})")

    @pytest.mark.parametrize('link_mode', [None, ('hub', 'switch', 'managed')], ids=['no switch mode', 'no cable'])
    def test_no_cable_with_the_kathara_of_before(self, engine, kathara_class, monkeypatch, link_mode):
        """The network plugin is not even asked: this Kathara could not."""
        _kathara_types(monkeypatch, link_mode)
        assert engine.why_no_cable() == f"This Kathara has no cable ({params.kathara_hint})."
        kathara_class.get_instance.assert_not_called()

    def test_no_cable_with_the_network_plugin_of_before(self, engine, kathara, monkeypatch):
        _kathara_types(monkeypatch, ('hub', 'switch', 'managed', 'cable'))
        plugin = kathara.manager.docker_link.docker_plugin
        for modes in ({'hub'}, {'hub', 'switch', 'managed'}):
            plugin.supported_link_modes.return_value = modes
            assert engine.why_no_cable() == ("The network plugin of Kathara has no cable. "
                                             f"{params.network_plugin_hint}")
        plugin.client.version.assert_not_called()
        plugin.supported_link_modes.return_value = {'hub', 'switch', 'managed', 'cable'}
        plugin.client.version.return_value = docker_version()
        assert engine.why_no_cable() is None

    def test_no_cable_with_a_docker_too_old(self, engine, kathara, monkeypatch):
        """Its daemon asks the plugin for a cable before the machine has a network namespace: the
        machine would not start (docker.io 26.1.5 of Debian 13)."""
        _kathara_types(monkeypatch, ('hub', 'switch', 'managed', 'cable'))
        plugin = kathara.manager.docker_link.docker_plugin
        plugin.supported_link_modes.return_value = {'hub', 'switch', 'managed', 'cable'}
        plugin.client.version.return_value = OLD_DOCKER
        assert engine.why_no_cable() == ("Docker 26.1.5+dfsg1 is too old for the cables of the network plugin, which need "
                                         f"Docker 28 or later. {params.cable_docker_hint}")
        assert 'docker-ce' in params.cable_docker_hint and 'Podman' in params.cable_docker_hint

    def test_add_machine(self, engine, kathara_class):
        lab = MagicMock()
        engine.add_machine(lab, 'pc1', image='sysreseval/base13:1', privileged=False, ipv6=True)
        lab.new_machine.assert_called_once_with('pc1', image='sysreseval/base13:1', privileged=False, ipv6=True)
        kathara_class.get_instance.assert_not_called()

    def test_connect_machine_without_vlan(self, engine, kathara_class):
        lab = MagicMock()
        engine.connect_machine(lab, 'pc1', 'lan', interface=2, mac=None)
        # no VLAN keyword at all: the call a Kathara without switch modes accepts
        lab.connect_machine_to_link.assert_called_once_with('pc1', 'lan', machine_iface_number=2, mac_address=None)
        kathara_class.get_instance.assert_not_called()

    def test_connect_machine_with_vlans(self, engine):
        lab = MagicMock()
        engine.connect_machine(lab, 'r1', 'lan', interface=0, mac='02:00:00:00:00:01', vlan=10,
                               tagged_vlans=(20, 30))
        lab.connect_machine_to_link.assert_called_once_with('r1', 'lan', machine_iface_number=0,
                                                            mac_address='02:00:00:00:00:01', vlan=10,
                                                            tagged_vlans=[20, 30])
        assert type(lab.connect_machine_to_link.call_args.kwargs['tagged_vlans']) is list

    def test_vlan_zero_is_a_vlan_and_an_empty_trunk_is_none(self, engine):
        lab = MagicMock()
        engine.connect_machine(lab, 'pc1', 'lan', interface=0, mac=None, vlan=0, tagged_vlans=[])
        lab.connect_machine_to_link.assert_called_once_with('pc1', 'lan', machine_iface_number=0,
                                                            mac_address=None, vlan=0)


class TestLifeOfAProject:
    def test_deploy(self, engine, kathara):
        lab = object()
        engine.deploy(lab)
        assert kathara.deploy_lab.call_args_list == [call(lab)]

    def test_undeploy_gives_the_hash_by_position(self, engine, kathara):
        engine.undeploy('h')
        assert kathara.undeploy_lab.call_args_list == [call('h')]

    def test_remove_leftovers_asks_for_the_images_by_keyword(self, engine, kathara):
        container = MagicMock()
        container.name = 'kathara_root-x_srv_h'
        kathara.get_machines_api_objects.return_value = [container]
        kathara.get_links_api_objects.return_value = []
        errors = []
        assert engine.remove_leftovers('h', errors) == ['kathara_root-x_srv_h']
        assert errors == []
        kathara.get_machines_api_objects.assert_called_once_with(lab_hash='h', all_users=True)
        kathara.get_links_api_objects.assert_called_once_with(lab_hash='h', all_users=True)
        container.remove.assert_called_once_with(v=True, force=True)
        assert kathara.undeploy_lab.call_args_list == [call(lab_hash='h')]

    def test_wipe_all(self, engine, kathara):
        engine.wipe_all()
        kathara.wipe.assert_called_once_with(all_users=True)

    def test_force_wipe(self, engine, monkeypatch):
        commands = []

        def run(command, **kwargs):
            commands.append((command, kwargs))
            return SimpleNamespace(stdout='abc\ndef\n')

        monkeypatch.setattr(kathara_engine.subprocess, 'run', run)
        engine.force_wipe()
        assert commands == [
            (["docker", "ps", "-aq", "--filter", "name=kathara_"],
             {'capture_output': True, 'text': True, 'timeout': 10}),
            (["docker", "rm", "-f", "abc", "def"], {'capture_output': True, 'timeout': 60}),
            (["docker", "network", "prune", "-f"], {'capture_output': True, 'timeout': 60}),
        ]

    def test_force_wipe_without_any_container(self, engine, monkeypatch):
        commands = []
        monkeypatch.setattr(kathara_engine.subprocess, 'run',
                            lambda command, **kwargs: commands.append(command) or SimpleNamespace(stdout=''))
        engine.force_wipe()
        assert commands == [["docker", "ps", "-aq", "--filter", "name=kathara_"],
                            ["docker", "network", "prune", "-f"]]


class TestTheLinksOfTheMachines:
    """`link_reader()`: `ip` of the host run by root in the network namespace of each machine,
    whose process is checked each time."""

    ID = 'c0ffee' * 10

    @pytest.fixture
    def machine(self, monkeypatch):
        """A container whose first process is 4321; `.cgroups` what the host says of each pid,
        `.entered` the commands run, `.reloaded` how often Docker was asked again."""
        machine = SimpleNamespace(id=self.ID, labels={'name': 'pc1'}, attrs={'State': {'Pid': 4321}},
                                  cgroups={4321: f'0::/system.slice/docker-{self.ID}.scope\n'}, entered=[], reloaded=0,
                                  answer=SimpleNamespace(returncode=0, stdout=b'2: eth0: <UP,LOWER_UP>'), now=None)

        def reload():
            machine.reloaded += 1
            if machine.now is not None:
                machine.attrs = {'State': {'Pid': machine.now}}
        machine.reload = reload
        monkeypatch.setattr(kathara_engine, 'cgroup_of', lambda pid: machine.cgroups.get(pid, ''))
        monkeypatch.setattr(kathara_engine.subprocess, 'run',
                            lambda argv, **kwargs: machine.entered.append(argv) or machine.answer)
        return machine

    @pytest.fixture
    def reader(self, engine, kathara, machine):
        kathara.get_machines_api_objects.return_value = [machine]
        reader = engine.link_reader('h')
        kathara.get_machines_api_objects.assert_called_once_with(lab_hash='h', all_users=True)
        return reader

    def test_a_machine_that_runs(self, reader, machine):
        assert reader.read(['pc1', 'ghost']) == {'pc1': '2: eth0: <UP,LOWER_UP>', 'ghost': None}
        assert machine.entered == [['nsenter', '--net=/proc/4321/ns/net', 'ip', '-o', 'link', 'show']]
        assert machine.reloaded == 0, "Docker is asked nothing while the machine runs"
        assert reader.seconds_per_machine == 0 and reader.read([]) == {}

    def test_the_process_of_another_container_is_never_entered(self, reader, machine):
        machine.cgroups[4321] = '0::/system.slice/docker-beef.scope'
        assert reader.read(['pc1']) == {'pc1': None} and machine.entered == []

    def test_a_machine_started_again(self, reader, machine):
        machine.cgroups = {5000: f'0::/docker/{self.ID}'}
        machine.now = 5000
        assert reader.read(['pc1']) == {'pc1': '2: eth0: <UP,LOWER_UP>'}
        assert machine.entered[0][1] == '--net=/proc/5000/ns/net'

    def test_a_machine_that_does_not_run_is_not_asked_about_each_time(self, reader, machine, monkeypatch):
        machine.attrs, clock = {'State': {'Pid': 0}}, [100.0]
        monkeypatch.setattr(kathara_engine.time, 'monotonic', lambda: clock[0])
        for _ in range(3):
            assert reader.read(['pc1']) == {'pc1': None}
        assert machine.reloaded == 1
        clock[0] += 11
        machine.now = 4321
        assert reader.read(['pc1']) == {'pc1': '2: eth0: <UP,LOWER_UP>'} and machine.reloaded == 2

    def test_a_machine_gone(self, reader, machine):
        def reload():
            raise RuntimeError("404: no such container")
        machine.cgroups, machine.reload = {}, reload
        assert reader.read(['pc1']) == {'pc1': None}
        machine.cgroups = {4321: self.ID}
        machine.answer = SimpleNamespace(returncode=1, stdout=b'')
        assert reader.read(['pc1']) == {'pc1': None}


class TestTheReaderOfAnyEngine:
    """`LinkReader`: the command run in each machine."""

    def test_what_each_machine_answers(self):
        def api(answer):
            run = MagicMock(side_effect=answer if isinstance(answer, Exception) else None, return_value=answer)
            return SimpleNamespace(api_object=SimpleNamespace(exec_run=run))
        machines = {'pc1': api((0, b'2: eth0: <UP>')), 'odd': api((127, b'no ip')), 'mute': api((0, b'')),
                    'gone': api(RuntimeError('stopped'))}
        reader = LinkReader(machines)
        assert reader.read(['pc1', 'odd', 'mute', 'gone', 'ghost']) == {
            'pc1': '2: eth0: <UP>', 'odd': None, 'mute': None, 'gone': None, 'ghost': None}
        machines['pc1'].api_object.exec_run.assert_called_once_with(['ip', '-o', 'link', 'show'], stderr=False)


class TestRunningProject:
    def test_get_lab(self, engine, kathara):
        assert engine.get_lab('h') is kathara.get_lab_from_api.return_value
        kathara.get_lab_from_api.assert_called_once_with(lab_hash='h')

    def test_machine_status(self, engine, kathara):
        """The status is the one of the container Kathara finds for the machine, running or
        not: one description asked of Docker.  Kathara's statistics of the machine are not
        asked: they wait for two frames of Docker's stream, a second each."""
        asked = []

        def container(**kwargs):  # keywords only, as Kathara's fakes of the other tests demand
            asked.append(kwargs)
            return SimpleNamespace(status='exited' if kwargs['machine_name'] == 'halted' else 'running')

        kathara.get_machine_api_object.side_effect = container
        assert engine.machine_status('h', 'pc1') == 'running'
        assert engine.machine_status('h', 'halted') == 'exited'
        assert asked == [{'machine_name': 'pc1', 'lab_hash': 'h'}, {'machine_name': 'halted', 'lab_hash': 'h'}]
        kathara.get_machine_stats.assert_not_called()

    def test_machine_status_of_a_machine_that_does_not_exist(self, engine, kathara):
        """Kathara raises for a machine no container of the lab has: its exception is known by
        its name, the module that defines it is not imported."""
        class MachineNotFoundError(Exception):
            pass

        kathara.get_machine_api_object.side_effect = MachineNotFoundError("Device `ghost` not found.")
        assert engine.machine_status('h', 'ghost') is None

    def test_machine_status_when_the_daemon_fails(self, engine, kathara):
        """Anything else Kathara or Docker raises is not "no such machine"."""
        kathara.get_machine_api_object.side_effect = ConnectionError('the Docker daemon does not answer')
        with pytest.raises(ConnectionError, match='does not answer'):
            engine.machine_status('h', 'pc1')

    def test_exec(self, engine, kathara):
        kathara.exec.return_value = (b'out', b'err', 3)
        assert engine.exec('h', 'pc1', ['sh', '-c', 'true']) == (b'out', b'err', 3)
        kathara.exec.assert_called_once_with('pc1', ['sh', '-c', 'true'], lab_hash='h', wait=True, stream=False)

    def test_connect_tty(self, engine, kathara, monkeypatch):
        import urllib3.response

        def close(self):
            raise ValueError('I/O operation on closed file')

        # set through monkeypatch so that the class is as before after the test
        monkeypatch.setattr(urllib3.response.HTTPResponse, 'close', close)
        engine.connect_tty('h', 'pc1', '/bin/zsh')
        kathara.connect_tty.assert_called_once_with('pc1', lab_hash='h', wait=True, shell='/bin/zsh')
        urllib3.response.HTTPResponse.close(object())  # the ValueError no longer comes out

    def test_connect_tty_with_the_shell_of_the_machine(self, engine, kathara, monkeypatch):
        import urllib3.response
        monkeypatch.setattr(urllib3.response.HTTPResponse, 'close', lambda self: None)
        engine.connect_tty('h', 'pc1', None)
        kathara.connect_tty.assert_called_once_with('pc1', lab_hash='h', wait=True, shell=None)


class TestManagedSwitches:
    def test_a_kathara_without_switch_console(self, engine, kathara_class):
        kathara_class.get_instance.return_value = SimpleNamespace()
        with pytest.raises(RuntimeError) as error:
            engine.require_switch_console()
        assert str(error.value) == f"this Kathara has no switch console ({params.kathara_hint})"

    def test_a_kathara_with_a_switch_console(self, engine, kathara_class):
        kathara_class.get_instance.return_value = SimpleNamespace(exec_link=lambda *a, **k: '')
        engine.require_switch_console()

    def test_switch_exec(self, engine, kathara):
        kathara.exec_link.return_value = 'Port 0001 ...'
        assert engine.switch_exec('h', 'lan', 'port/allprint') == 'Port 0001 ...'
        kathara.exec_link.assert_called_once_with('lan', 'port/allprint', lab_hash='h')

    def test_switch_ports(self, engine, kathara):
        assert engine.switch_ports('h', 'lan') is kathara.get_link_ports.return_value
        kathara.get_link_ports.assert_called_once_with('lan', lab_hash='h')

    def test_the_error_of_the_network_plugin_is_known_by_its_name(self, engine):
        class DockerPluginError(Exception):
            pass

        assert engine.is_network_plugin_error(DockerPluginError('no mode')) is True
        assert engine.is_network_plugin_error(RuntimeError('DockerPluginError')) is False


class TestRoot:
    def test_kathara_needs_root_for_privileged_machines(self, engine):
        assert engine.needs_root is True

    def test_what_its_machines_wrote_is_left_to_the_commands(self, engine, kathara):
        """They wrote as root: only a command that is root itself removes it."""
        assert engine.remove_files_of_machines(['/var/lib/sre/projects/x']) is None
        assert kathara.mock_calls == []


class TestIdsOfTheMachines:
    """A file a machine wrote in shared/ belongs to a user of the machines.  With Docker that
    user is the same uid on the host; with an engine that gives each project ids of its own
    it is another uid for each project, and a restore must translate."""

    def test_translation(self):
        ids = MachineIds([(0, 20131073, 65536)], [(0, 30131073, 65536)])
        assert ids.to_host(0, 0) == (20131073, 30131073) and ids.to_host(33, 4) == (20131106, 30131077)
        assert ids.to_host(65535, 65535) == (20196608, 30196608)
        assert ids.to_host(65536, 0) is None and ids.to_host(0, 65536) is None and ids.to_host(-1, 0) is None
        assert ids.to_machine(20131073, 30131073) == (0, 0) and ids.to_machine(20131106, 30131077) == (33, 4)
        # not a user of the machines: the student, the account, the root of the host, another project
        for uid in (1000, 1100, 0, 20131072, 20196609):
            assert ids.to_machine(uid, 30131073) is None, uid
        # a group the machines do not have: their group 0
        assert ids.to_machine(20131073, 1000) == (0, 0)

    def test_ids_in_several_pieces(self):
        """The subordinate ids of an account may come in several ranges."""
        ids = MachineIds([(0, 100000, 10), (10, 500000, 65526)], [(0, 100000, 65536)])
        assert ids.to_host(9, 0) == (100009, 100000) and ids.to_host(10, 0) == (500000, 100000)
        assert ids.to_machine(500005, 100001) == (15, 1)

    @pytest.mark.parametrize('value', [None, '0', 1.0, True])
    def test_what_is_not_an_id(self, value):
        ids = MachineIds([(0, 0, 2 ** 32)], [(0, 0, 2 ** 32)])
        assert ids.to_host(value, 0) is None and ids.to_host(0, value) is None and ids.to_machine(value, 0) is None

    def test_a_machine_of_kathara_has_the_ids_of_the_host(self, engine, kathara):
        ids = engine.machine_ids('h')
        assert ids.to_machine(0, 0) == (0, 0) and ids.to_machine(33, 33) == (33, 33)
        assert ids.to_host(1000, 1000) == (1000, 1000)
        assert kathara.mock_calls == []

    def test_the_machines_a_restore_with_kathara_makes_have_them_too(self, engine, kathara):
        """Nothing to choose nor to keep for the deployment: the same ids for every project.  A
        file of www-data of a saved machine goes to uid 33 of the host, which is www-data in the
        new one (it went to the student: the user of the machine could no longer read it)."""
        ids = engine.reserve_machine_ids()
        assert ids.to_host(0, 0) == (0, 0) and ids.to_host(33, 4) == (33, 4)
        assert kathara.mock_calls == []


class TestSaveAndRestore:
    def test_save(self, engine, kathara, tmp_path):
        before = tempfile.tempdir
        during = []
        kathara.save_lab.side_effect = lambda archive_path, **kwargs: during.append(tempfile.tempdir)
        engine.save('/x/kathara.tar', lab_hash='h', filesystem_diff=True, temp_dir=str(tmp_path))
        kathara.save_lab.assert_called_once_with('/x/kathara.tar', lab_hash='h', filesystem_diff=True)
        assert during == [str(tmp_path)], "Kathara writes its temporary files where it is told"
        assert tempfile.tempdir == before

    def test_restore(self, engine, kathara, tmp_path):
        before = tempfile.tempdir
        during = []
        lab = object()
        kathara.restore_lab.side_effect = lambda archive_path, lab=None: during.append(tempfile.tempdir)
        engine.restore('/x/kathara.tar', lab, temp_dir=str(tmp_path))
        kathara.restore_lab.assert_called_once_with('/x/kathara.tar', lab=lab)
        assert during == [str(tmp_path)]
        assert tempfile.tempdir == before

    def test_the_temporary_directory_is_put_back_after_a_failure(self, engine, kathara, tmp_path):
        before = tempfile.tempdir
        kathara.save_lab.side_effect = RuntimeError('daemon gone')
        with pytest.raises(RuntimeError):
            engine.save('/x/kathara.tar', lab_hash='h', filesystem_diff=False, temp_dir=str(tmp_path))
        assert tempfile.tempdir == before


class TestImagesAndProgress:
    @pytest.mark.parametrize('returncode, expected', [(0, True), (1, False)])
    def test_pull_image(self, engine, monkeypatch, returncode, expected):
        commands = []

        def run(command, **kwargs):
            commands.append((command, kwargs))
            return SimpleNamespace(returncode=returncode, stdout='manifest unknown \xe9\n'.encode())

        monkeypatch.setattr(kathara_engine.subprocess, 'run', run)
        assert engine.pull_image('sysreseval/base13:1') == (expected, 'manifest unknown \xe9\n')
        assert commands == [(['docker', 'pull', 'sysreseval/base13:1'],
                             {'stdout': kathara_engine.subprocess.PIPE, 'stderr': kathara_engine.subprocess.STDOUT})]

    def test_pull_image_without_a_docker_command(self, engine, monkeypatch):
        """The image could not be pulled, like any other: `sre preload-images` goes on with the
        next one and the next engine."""
        monkeypatch.setattr(kathara_engine.subprocess, 'run',
                            MagicMock(side_effect=FileNotFoundError(2, 'No such file or directory', 'docker')))
        pulled, said = engine.pull_image('sysreseval/base13:1')
        assert pulled is False and said == "docker cannot be run: [Errno 2] No such file or directory: 'docker'"

    @pytest.mark.parametrize('returncode, held', [(0, True), (1, False)])
    def test_has_image(self, engine, monkeypatch, returncode, held):
        commands = []

        def run(command, **kwargs):
            commands.append((command, kwargs))
            return SimpleNamespace(returncode=returncode)

        monkeypatch.setattr(kathara_engine.subprocess, 'run', run)
        assert engine.has_image('sysreseval/base13:1') is held
        nothing = kathara_engine.subprocess.DEVNULL
        assert commands == [(['docker', 'image', 'inspect', '--format', '{{.Id}}', 'sysreseval/base13:1'],
                             {'stdin': nothing, 'stdout': nothing, 'stderr': nothing})]

    def test_a_host_without_the_docker_command_holds_no_image(self, engine, monkeypatch):
        def run(command, **kwargs):
            raise FileNotFoundError(2, 'No such file or directory', 'docker')

        monkeypatch.setattr(kathara_engine.subprocess, 'run', run)
        assert engine.has_image('debian:13') is False

    def test_the_store_of_the_host_is_always_up(self, engine, monkeypatch):
        """Nothing is started by asking the daemon of the host, and nothing is run to say so."""
        monkeypatch.setattr(kathara_engine.subprocess, 'run', MagicMock(side_effect=AssertionError("a command was run")))
        assert engine.store_is_up() is True

    @pytest.mark.parametrize('said, status, directory', [
        (b'/var/lib/docker\n', 0, '/var/lib/docker'), (b'\n', 0, None), (b'', 1, None), (b'<no value>\n', 0, None)])
    def test_where_the_store_is(self, engine, monkeypatch, said, status, directory):
        commands = []
        monkeypatch.setattr(kathara_engine.subprocess, 'run', lambda command, **kwargs: commands.append(command)
                            or SimpleNamespace(returncode=status, stdout=said))
        assert engine.store_directory() == directory
        assert commands == [['docker', 'info', '--format', '{{.DockerRootDir}}']]

    def test_a_host_without_the_docker_command_has_no_store(self, engine, monkeypatch):
        monkeypatch.setattr(kathara_engine.subprocess, 'run', MagicMock(side_effect=FileNotFoundError(2, 'docker')))
        assert engine.store_directory() is None

    def test_open_image_archive(self, engine, monkeypatch):
        started = []

        def popen(command, **kwargs):
            started.append((command, kwargs))
            return 'the running command'

        monkeypatch.setattr(kathara_engine.subprocess, 'Popen', popen)
        errors = object()
        assert engine.open_image_archive('debian:13', errors) == 'the running command'
        assert started == [(['docker', 'save', 'debian:13'],
                            {'stdin': kathara_engine.subprocess.DEVNULL, 'stdout': kathara_engine.subprocess.PIPE,
                             'stderr': errors})]

    @pytest.mark.parametrize('returncode, loaded', [(0, True), (1, False)])
    def test_load_image_archive(self, engine, monkeypatch, returncode, loaded):
        commands = []

        def run(command, **kwargs):
            commands.append((command, kwargs))
            return SimpleNamespace(returncode=returncode, stdout=b'Loaded image: debian:13\n')

        monkeypatch.setattr(kathara_engine.subprocess, 'run', run)
        stream = object()
        assert engine.load_image_archive(stream) == (loaded, 'Loaded image: debian:13\n')
        assert commands == [(['docker', 'load'], {'stdin': stream, 'stdout': kathara_engine.subprocess.PIPE,
                                                  'stderr': kathara_engine.subprocess.STDOUT})]

    # ---- the images of the store, and their removal -----------------------------------------

    OLD, NEW, USED, BARE = ('sha256:' + letter * 64 for letter in 'abcd')
    LISTING = '\n'.join([
        f'{NEW}\tsysreseval/base13\t1.55\tsha256:{"1" * 64}',
        f'{OLD}\tsysreseval/base13\t1.38\t<none>',
        f'{OLD}\tsysreseval/base13\told\t<none>',
        f'{USED}\tprom/node-exporter\tlatest\tsha256:{"2" * 64}',
        f'{BARE}\t<none>\t<none>\t<none>',
        f'sha256:{"e" * 64}\tdebian\t<none>\tsha256:{"3" * 64}',     # pulled by its digest
        '']).encode()

    @staticmethod
    def docker(monkeypatch, answers):
        """`subprocess.run` answering each docker command by what *answers* has for its first
        words (a `(status, stdout, stderr)`; nothing printed and status 0 otherwise); the
        commands that were run."""
        commands = []

        def run(command, **kwargs):
            commands.append((command, kwargs))
            for words, (status, out, err) in answers.items():
                if command[1:1 + len(words)] == list(words):
                    return SimpleNamespace(returncode=status, stdout=out, stderr=err)
            return SimpleNamespace(returncode=0, stdout=b'', stderr=b'')

        monkeypatch.setattr(kathara_engine.subprocess, 'run', run)
        return commands

    def test_stored_images(self, engine, monkeypatch):
        containers = ['c' * 64, 'd' * 64]
        commands = self.docker(monkeypatch, {
            ('image', 'ls'): (0, self.LISTING, b''),
            ('container', 'ls'): (0, '\n'.join(containers).encode() + b'\n', b''),
            ('container', 'inspect'): (0, f'{self.USED}\n{self.USED}\n'.encode(), b'')})
        assert engine.stored_images() == [
            StoredImage(self.NEW, ['sysreseval/base13:1.55'], False, (f'sysreseval/base13@sha256:{"1" * 64}',)),
            StoredImage(self.OLD, ['sysreseval/base13:1.38', 'sysreseval/base13:old'], False, ()),
            StoredImage(self.USED, ['prom/node-exporter:latest'], True, (f'prom/node-exporter@sha256:{"2" * 64}',)),
            StoredImage(self.BARE, [], False, ()),
            StoredImage('sha256:' + 'e' * 64, [], False, (f'debian@sha256:{"3" * 64}',)),
        ]
        reading = {'stdin': kathara_engine.subprocess.DEVNULL, 'stdout': kathara_engine.subprocess.PIPE,
                   'stderr': kathara_engine.subprocess.PIPE}
        # the images are listed before the containers
        assert commands == [
            (['docker', 'image', 'ls', '--no-trunc', '--format', '{{.ID}}\t{{.Repository}}\t{{.Tag}}\t{{.Digest}}'],
             reading),
            (['docker', 'container', 'ls', '--all', '--quiet', '--no-trunc'], reading),
            (['docker', 'container', 'inspect', '--format', '{{.Image}}'] + containers, reading)]

    def test_a_store_without_container_is_not_asked_about_them(self, engine, monkeypatch):
        commands = self.docker(monkeypatch, {('image', 'ls'): (0, self.LISTING, b'')})
        assert [image.in_use for image in engine.stored_images()] == [False] * 5
        assert [command[1:3] for command, _ in commands] == [['image', 'ls'], ['container', 'ls']]

    def test_a_container_removed_while_the_store_is_read(self, engine, monkeypatch):
        """It is named by an error and the others are told all the same."""
        gone, there = 'c' * 64, 'd' * 64
        self.docker(monkeypatch, {
            ('image', 'ls'): (0, self.LISTING, b''),
            ('container', 'ls'): (0, f'{gone}\n{there}\n'.encode(), b''),
            ('container', 'inspect'): (1, f'{self.USED}\n'.encode(),
                                       f'Error response from daemon: No such container: {gone}\n'.encode())})
        assert [image.id for image in engine.stored_images() if image.in_use] == [self.USED]

    @pytest.mark.parametrize('failing, said, message', [
        (('image', 'ls'), b'Cannot connect to the Docker daemon at unix:///var/run/docker.sock.\n',
         r'^docker image ls: Cannot connect to the Docker daemon at unix:///var/run/docker\.sock\.$'),
        (('container', 'ls'), b'permission denied\n', r'^docker container ls: permission denied$'),
        (('container', 'ls'), b'', r'^docker container ls: exit status 1$'),
        # an image of a container that is not told is one that could be taken for unused
        (('container', 'inspect'), b'Cannot connect to the Docker daemon\n',
         r'^docker container inspect: Cannot connect to the Docker daemon$'),
    ])
    def test_a_store_that_cannot_be_read(self, engine, monkeypatch, failing, said, message):
        answers = {('image', 'ls'): (0, self.LISTING, b''),
                   ('container', 'ls'): (0, ('c' * 64 + '\n' + 'd' * 64 + '\n').encode(), b''),
                   ('container', 'inspect'): (0, f'{self.USED}\n{self.USED}\n'.encode(), b'')}
        answers[failing] = (1, f'{self.USED}\n'.encode() if failing[1] == 'inspect' else b'', said)
        self.docker(monkeypatch, answers)
        with pytest.raises(EngineError, match=message):
            engine.stored_images()

    @pytest.mark.parametrize('line', ['sha256:aa sysreseval/base13 1.55', 'a\tb\tc', '\tdebian\t12\t<none>',
                                      'a\tb\tc\td\te'])
    def test_a_listing_that_is_not_understood(self, engine, monkeypatch, line):
        self.docker(monkeypatch, {('image', 'ls'): (0, line.encode() + b'\n', b'')})
        with pytest.raises(EngineError, match='docker image ls: a line that is not understood'):
            engine.stored_images()

    def test_no_docker_command_to_read_the_store(self, engine, monkeypatch):
        monkeypatch.setattr(kathara_engine.subprocess, 'run',
                            MagicMock(side_effect=FileNotFoundError(2, 'No such file or directory', 'docker')))
        with pytest.raises(EngineError, match=r"^docker cannot be run: \[Errno 2\] No such file or directory: 'docker'$"):
            engine.stored_images()

    @pytest.mark.parametrize('status, said, answer', [
        (0, b'Untagged: sysreseval/base13:1.38\nDeleted: sha256:aa\n', (True, 'Deleted: sha256:aa')),
        (1, b'Error response from daemon: conflict: unable to remove repository reference "sysreseval/base13:1.38" '
            b'(must force) - container 0123 is using its referenced image aa\n',
         (False, 'Error response from daemon: conflict: unable to remove repository reference '
                 '"sysreseval/base13:1.38" (must force) - container 0123 is using its referenced image aa')),
        (1, b'', (False, '')),
    ])
    def test_remove_image(self, engine, monkeypatch, status, said, answer):
        commands = []

        def run(command, **kwargs):
            commands.append((command, kwargs))
            return SimpleNamespace(returncode=status, stdout=said)

        monkeypatch.setattr(kathara_engine.subprocess, 'run', run)
        assert engine.remove_image('sysreseval/base13:1.38') == answer
        # never forced: the daemon keeps what a container was made from
        assert commands == [(['docker', 'image', 'rm', '--', 'sysreseval/base13:1.38'],
                             {'stdin': kathara_engine.subprocess.DEVNULL, 'stdout': kathara_engine.subprocess.PIPE,
                              'stderr': kathara_engine.subprocess.STDOUT})]

    def test_remove_image_without_a_docker_command(self, engine, monkeypatch):
        monkeypatch.setattr(kathara_engine.subprocess, 'run',
                            MagicMock(side_effect=FileNotFoundError(2, 'No such file or directory', 'docker')))
        assert engine.remove_image('debian:12') == (
            False, "docker cannot be run: [Errno 2] No such file or directory: 'docker'")

    def test_register_progress_handlers(self, engine, monkeypatch):
        module = MagicMock()
        monkeypatch.setitem(sys.modules, 'Kathara.event.EventDispatcher', module)
        pull, deploy = object(), object()
        engine.register_progress_handlers(pull, deploy)
        assert module.EventDispatcher.get_instance.return_value.register.call_args_list == [
            call("docker_pull_started", pull, "started"),
            call("docker_pull_progress", pull, "progress"),
            call("docker_pull_ended", pull, "ended"),
            call("machines_deploy_started", deploy, "started"),
            call("machine_deployed", deploy, "update"),
            call("machines_deploy_ended", deploy, "ended"),
        ]


class TestStartUp:
    def test_capture_root_privileges(self, engine, monkeypatch):
        module = MagicMock()
        # the suite stubs part of Kathara only (conftest.py); this module is loaded on demand
        monkeypatch.setitem(sys.modules, 'Kathara.auth', MagicMock())
        monkeypatch.setitem(sys.modules, 'Kathara.auth.PrivilegeHandler', module)
        engine.capture_root_privileges()
        module.PrivilegeHandler.get_instance.assert_called_once_with()

    def test_creating_the_engine_patches_the_docker_sdk(self):
        from docker.models.containers import ContainerCollection
        KatharaEngine()
        assert getattr(ContainerCollection.create, '_sre_cgroupns_patched', False)


class TestPrivilegedCgroupNamespace:
    """Docker creates a privileged container (a machine running systemd) in a cgroup namespace
    of its own; nothing is added for the others."""

    @pytest.fixture
    def created(self, monkeypatch):
        from docker.models.containers import ContainerCollection
        calls = []

        def create(self, image, command=None, **kwargs):
            calls.append((image, command, kwargs))
            return 'container'

        monkeypatch.setattr(ContainerCollection, 'create', create)
        kathara_engine._install_privileged_cgroupns_patch()
        return calls

    def test_privileged(self, created):
        from docker.models.containers import ContainerCollection
        assert ContainerCollection.create(None, 'img', privileged=True, name='m') == 'container'
        assert created == [('img', None, {'privileged': True, 'name': 'm', 'cgroupns': 'private'})]

    def test_not_privileged(self, created):
        from docker.models.containers import ContainerCollection
        ContainerCollection.create(None, 'img', 'sh', privileged=False)
        ContainerCollection.create(None, 'img')
        assert created == [('img', 'sh', {'privileged': False}), ('img', None, {})]

    def test_a_namespace_already_chosen_is_kept(self, created):
        from docker.models.containers import ContainerCollection
        ContainerCollection.create(None, 'img', privileged=True, cgroupns='host')
        assert created == [('img', None, {'privileged': True, 'cgroupns': 'host'})]

    def test_installed_once(self, created):
        from docker.models.containers import ContainerCollection
        patched = ContainerCollection.create
        kathara_engine._install_privileged_cgroupns_patch()
        assert ContainerCollection.create is patched


SRC = Path(__file__).parent.parent / 'src'


# the programs only an engine runs (the first word of a command line)
ENGINE_COMMANDS = ('docker', 'podman', 'systemd-run', 'nsenter', 'vde_switch', 'vde_plug')


def _only_engines(node) -> bool:
    """Whether a list or tuple of a source holds nothing but names of container engines."""
    return all(isinstance(item, ast.Constant) and item.value in params.container_engines for item in node.elts)


def _engine_names(source: str, lists_of_engines: bool = False) -> list[str]:
    """What a source text takes from Kathara, the Docker SDK or the programs of an engine:
    `"<line>: <what>"` for every import of one of the two packages and every list or tuple
    starting with the name of one of the programs (a command line).  With *lists_of_engines*
    (the parameters file, where a site lists the engines of its hosts, `podman` being a
    program and an engine: `container_engines_allowed = ("podman", "kathara-kvm")`), a list or
    tuple of names of engines alone is not a command line."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            modules = [node.module or '']
        else:
            modules = []
        found += [f"{node.lineno}: import of {module}" for module in modules
                  if module.split('.')[0] in ('Kathara', 'docker')]
        if (isinstance(node, (ast.List, ast.Tuple)) and node.elts
                and isinstance(node.elts[0], ast.Constant) and node.elts[0].value in ENGINE_COMMANDS
                and not (lists_of_engines and _only_engines(node))):
            found.append(f"{node.lineno}: {node.elts[0].value} command")
    return found


class TestOnlyTheEngineNamesKatharaAndDocker:
    """Outside `src/SRE/engine/`, no file of the CLI imports Kathara or the Docker SDK, nor
    builds a command of `docker`, `podman` or the programs the Podman engine wires the networks
    with: an engine is added in that package and nowhere else.
    (`src/sreweb/agent/usage.py`, which lists the containers of a host for the web site, is
    not covered: the web agent is not part of the CLI.)"""

    def test_the_check_sees_what_it_looks_for(self):
        source = ("import os\nimport docker.errors\nfrom Kathara.manager.Kathara import Kathara\n"
                  "def f():\n    from docker.models import containers\n"
                  "    run(['docker', 'pull', image])\n    run(('docker', 'ps'))\n"
                  "    names = ['kathara', 'docker']\n    from . import docker\n"
                  "    run(['podman', 'ps'])\n    run(enter + ['vde_plug', tap])\n"
                  "    run(['systemctl', '--user', 'stop', unit])\n")
        assert _engine_names(source) == ['2: import of docker.errors', '3: import of Kathara.manager.Kathara',
                                         '5: import of docker.models', '6: docker command',
                                         '7: docker command', '10: podman command', '11: vde_plug command']

    def test_a_list_of_engines_in_the_parameters_is_no_command(self):
        """What a site (or `scripts/install.sh`) writes in params.py for a host with several
        engines; anywhere else such a list is still taken for the beginning of a command
        (`["podman"] + arguments`)."""
        source = ('container_engines_allowed = ("podman", "kathara-kvm")\n'
                  "container_engines_allowed_by_host = {'s17': ['podman'], 's16': ('podman', 'kathara')}\n"
                  "run(('podman', 'ps'))\nrun(['podman', 'kathara', image])\nrun(['podman'] + arguments)\n")
        assert _engine_names(source) == ['1: podman command', '2: podman command', '2: podman command',
                                         '3: podman command', '4: podman command', '5: podman command']
        assert _engine_names(source, lists_of_engines=True) == ['3: podman command', '4: podman command']

    def test_the_cli(self):
        engine = SRC / 'SRE' / 'engine'
        files = [SRC / 'sre.py'] + sorted(path for path in (SRC / 'SRE').rglob('*.py')
                                          if engine not in path.parents)
        assert len(files) > 50, "the files of the CLI were not found"
        parameters = SRC / 'SRE' / 'params.py'      # it runs no command, and a site lists its engines there
        assert parameters in files
        found = {str(path.relative_to(SRC)): names for path in files
                 if (names := _engine_names(path.read_text(encoding='utf-8'), lists_of_engines=path == parameters))}
        assert found == {}

    def test_the_engines_themselves_do(self):
        for engine in ('kathara_engine.py', 'podman_engine.py', 'kathara_kvm_engine.py'):
            assert _engine_names((SRC / 'SRE' / 'engine' / engine).read_text(encoding='utf-8')), engine

    def test_the_engine_of_the_virtual_machine_runs_no_docker_command(self):
        """A host of that engine has no `docker` command: it asks the daemon through Kathara
        and the Docker SDK alone."""
        names = _engine_names((SRC / 'SRE' / 'engine' / 'kathara_kvm_engine.py').read_text(encoding='utf-8'))
        assert names and not [name for name in names if name.endswith(' command')], names

    def test_the_programs_run_apart_take_nothing_of_kathara_nor_docker(self):
        """The relay of the virtual machine, the console client and the room check run by their path, in the
        guest or in a container: the standard library alone."""
        for program in ('kvm_relay.py', 'kvm_console.py', 'kvm_room.py', 'tree_changes.py'):
            tree = ast.parse((SRC / 'SRE' / 'engine' / program).read_text(encoding='utf-8'))
            imported = {alias.name.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                        for alias in node.names}
            imported |= {(node.module or '.').split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
            assert imported <= set(sys.stdlib_module_names), (program, imported - set(sys.stdlib_module_names))
