"""The network mode 'cable': two machines joined so that each sees the link state of the other.

What a lab may declare, what `sre start` does on a host that cannot make a cable (the network is a
hub, and who looks after the host is told), and what a lab that needs one gets there.  The engines
themselves: `test_engine.py`, `test_podman_engine.py`, `test_kathara_kvm_engine.py`; real cables:
`test_docker_lifecycle.py`, `test_podman_lifecycle.py`."""
import json
import os
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from SRE import engine as engine_package
from SRE import params
from SRE.command import start as start_cmd
from SRE.common import InfoLab
from SRE.command.restore import do_action_restore
from SRE.command.save import do_action_save
from SRE.command.start import do_action_start
from SRE.engine import EngineError
from SRE.engine.kathara_engine import KatharaEngine
from SRE.lib_sre import Network
from fake_plugins import OLD_DOCKER
from test_functional import functional_env, instructor_env, save_restore_env  # noqa: F401  (fixtures)
from test_switch_modes import CABLE_MACHINES, _scheme_with

CABLE_LAB = Path(__file__).parent / 'labs' / 'cable_test_lab.py'
HUB_LAB = Path(__file__).parent / 'labs' / 'cable_hub_test_lab.py'
REASON = "The network plugin of Kathara has no cable. Install it with the command."


def _cable_scheme(wan, **network_spec):
    return _scheme_with({'wan': {'mode': 'cable', **network_spec}},
                        topology={'wan': wan, 'lan': ['r1', 'pc1']}, machine_specs=CABLE_MACHINES)


class TestTheMode:
    def test_its_name_and_its_properties(self):
        assert params.network_mode_cable == 'cable' and params.network_mode_cable in params.network_modes
        assert params.cable_network_modes == ('cable-hub', 'cable')
        assert params.hub_network_modes == ('hub', 'cable-hub')         # a cable is no hub
        net = Network(name='wan', mode='cable')
        assert net.is_cable() and net.has_link_state() and not net.is_hub() and not net.is_managed()

    @pytest.mark.parametrize('mode', [mode for mode in params.network_modes if mode != 'cable'])
    def test_no_other_mode_has_a_link_state(self, mode):
        assert Network(name='lan', mode=mode).has_link_state() is False

    def test_two_machines(self):
        scheme = _cable_scheme(['r1', 'r2'], color='blue')
        assert [m.name for m in scheme.wan.get_machines()] == ['r1', 'r2'] and scheme.wan.color == 'blue'
        assert {n.name for n in scheme.get_visible_networks()} == {'wan', 'lan'}

    @pytest.mark.parametrize('wan, count', [(['r1'], '1 is'), (['r1', 'r2', 'pc1'], '3 are'),
                                            (['probe', 'r1'], '1 is')])
    def test_another_number_of_visible_machines_is_refused(self, wan, count):
        with pytest.raises(ValueError) as error:
            _cable_scheme(wan)
        assert str(error.value) == f"network 'wan': a cable joins two visible machines, {count} plugged into it"

    @pytest.mark.parametrize('wan, hidden', [(['r1', 'r2', 'probe'], 'probe'),
                                             (['probe', 'r1', 'mirror', 'r2'], 'probe, mirror')])
    def test_a_hidden_machine_is_refused(self, wan, hidden):
        """It would be a third end; the message names the mode that takes one."""
        with pytest.raises(ValueError) as error:
            _cable_scheme(wan)
        assert str(error.value) == (f"network 'wan': a cable has two ends and nothing else, the hidden {hidden} cannot "
                                    f"be plugged into it ('cable-hub' takes hidden machines)")

    def test_no_vlans(self):
        with pytest.raises(ValueError, match="'vlans' needs 'mode': 'managed'"):
            Network(name='wan', mode='cable', vlans={'r1': 10})

    def test_a_cable_nothing_is_plugged_into_is_left_alone(self):
        scheme = _scheme_with({'lan': {}, 'unused': {'mode': 'cable'}})
        assert scheme.unused.is_cable() and not scheme.unused.net_adapters


class CableEngine(KatharaEngine):
    """The stubbed Kathara engine, whose host makes cables unless `reason` says why it does not;
    it notes in `calls` what it is asked."""

    def __init__(self, reason=None):
        super().__init__()
        self.reason, self.calls = reason, []

    def why_no_cable(self):
        self.calls.append('why_no_cable')
        return self.reason

    def set_network_mode(self, lab, network, mode):
        self.calls.append(('set_network_mode', network, mode))

    def connect_machine(self, lab, machine, network, **kwargs):
        self.calls.append(('connect_machine', machine, network))

    def deploy(self, lab):
        self.calls.append('deploy')
        super().deploy(lab)

    def undeploy(self, lab_hash):
        self.calls.append('undeploy')
        super().undeploy(lab_hash)


@pytest.fixture
def host(instructor_env, monkeypatch):      # noqa: F811
    """The engine of a host that makes cables; `host.reason = REASON` for one that does not."""
    engine = CableEngine()
    monkeypatch.setattr(engine_package, '_engines', {params.container_engine_kathara: engine})
    monkeypatch.setattr(params, 'container_engine', params.container_engine_kathara)
    monkeypatch.setattr(params, 'container_engines_allowed', None)
    return engine


@pytest.fixture
def student(mock_sre_args):
    mock_sre_args.user = True


def _start(lab=CABLE_LAB):
    do_action_start(lab_cli_arg=str(lab), lab_cli_arg_is_path=True)
    return _projects()


def _projects() -> list:
    directory = Path(params.sre_projects_dir)
    return sorted(p.name for p in directory.iterdir() if '@@@' in p.name) if directory.is_dir() else []


def _lab(tmp_path, monkeypatch, line: str) -> Path:
    lab = tmp_path / 'labs' / 'needs_cables.py'
    lab.parent.mkdir(exist_ok=True)
    lab.write_text(f"{CABLE_LAB.read_text()}\n{line}\n")
    monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_path)])
    return lab


def _split(err: str) -> tuple[list, list]:
    """The events about the networks, and the plain lines, of what `sre start` wrote on stderr."""
    lines = [line for line in err.splitlines() if line.strip()]
    events = [json.loads(line) for line in lines if line.startswith('{')]
    return ([event for event in events if event.get('phase') == 'network'],
            [line for line in lines if not line.startswith('{')])


CABLES_AS_HUBS = {'phase': 'network', 'status': 'cables_as_hubs', 'networks': ['wan']}


class TestAHostThatMakesCables:
    def test_the_cable_is_asked_for_right_before_the_deployment(self, host, capsys):
        assert len(_start()) == 1
        modes = [call for call in host.calls if call[0] == 'set_network_mode']
        assert modes == [('set_network_mode', 'wan', 'cable')]      # the cable-hub is a hub: not a word of it
        assert host.calls[-3:] == ['why_no_cable', modes[0], 'deploy']
        assert _split(capsys.readouterr().err) == ([], [])

    def test_a_lab_without_cable_asks_nothing(self, host):
        _start(HUB_LAB)
        assert 'why_no_cable' not in host.calls and 'deploy' in host.calls

    def test_a_restored_project_gets_its_cables(self, save_restore_env, host, tmp_path):  # noqa: F811
        (project,) = _start()
        save = tmp_path / 'p.sre'
        do_action_save(project, output=str(save))
        host.calls.clear()
        restore = host.restore
        with patch.object(host, 'restore', side_effect=lambda *args, **kwargs: (host.calls.append('restore'),
                                                                                restore(*args, **kwargs))[1]):
            with open(save, 'rb') as source:
                do_action_restore(source)
        asked = [call for call in host.calls if call[0] != 'connect_machine']
        assert asked == ['why_no_cable', ('set_network_mode', 'wan', 'cable'), 'restore']


class TestADockerTooOld:
    """The plugin has the cable and the Docker of the host is before 28: the engine itself answers."""

    @pytest.fixture(autouse=True)
    def old_docker(self, host, monkeypatch):
        plugin = SimpleNamespace(supported_link_modes=lambda: {'hub', 'switch', 'managed', 'cable'},
                                 client=SimpleNamespace(version=lambda: OLD_DOCKER))
        kathara_types = types.ModuleType('Kathara.types')
        kathara_types.LinkMode = [SimpleNamespace(value=mode) for mode in ('hub', 'switch', 'managed', 'cable')]
        monkeypatch.setitem(sys.modules, 'Kathara.types', kathara_types)
        monkeypatch.setattr(sys.modules['Kathara'], 'types', kathara_types, raising=False)
        monkeypatch.setattr(host, '_network_plugin', lambda: plugin, raising=False)
        monkeypatch.setattr(host, 'why_no_cable', lambda: KatharaEngine.why_no_cable(host))

    def test_the_lab_starts_with_a_hub(self, host, capsys):
        assert len(_start()) == 1
        assert 'deploy' in host.calls and not [call for call in host.calls if call[0] == 'set_network_mode']
        events, (line,) = _split(capsys.readouterr().err)
        assert events == [CABLES_AS_HUBS]
        assert line.startswith("This host makes no cable: wan is a hub, where ")
        assert line.endswith(f" Docker 26.1.5+dfsg1 is too old for the cables of the network plugin, which need Docker "
                             f"28 or later. {params.cable_docker_hint}")

    def test_a_lab_that_needs_its_cables_is_not_started(self, host, tmp_path, monkeypatch):
        with pytest.raises(EngineError, match=r"^this lab needs cables, .* Docker 26\.1\.5\+dfsg1 is too old "):
            _start(_lab(tmp_path, monkeypatch, 'cables_required = True'))
        assert 'deploy' not in host.calls and _projects() == []


class TestAHostThatMakesNone:
    @pytest.fixture(autouse=True)
    def old_host(self, host):
        host.reason = REASON

    def test_the_network_is_a_hub_and_a_privileged_caller_is_told(self, host, capsys):
        assert len(_start()) == 1
        assert host.calls[-2:] == ['why_no_cable', 'deploy']
        assert not [call for call in host.calls if call[0] == 'set_network_mode']
        events, lines = _split(capsys.readouterr().err)
        assert events == [CABLES_AS_HUBS]
        assert lines == ["This host makes no cable: wan is a hub, where a machine does not see the interface at the "
                         f"other end go down. {REASON}"]

    def test_several_cables(self, host, tmp_path, monkeypatch, capsys):
        lab = _lab(tmp_path, monkeypatch, '')
        lab.write_text(lab.read_text().replace("'cable-hub'", "'cable'"))
        _start(lab)
        events, lines = _split(capsys.readouterr().err)
        assert events == [{**CABLES_AS_HUBS, 'networks': ['wan', 'back']}]
        assert lines[0].startswith("This host makes no cable: wan, back are hubs, where ")

    def test_a_student_is_told_nothing_of_the_engine(self, host, student, capsys):
        assert len(_start()) == 1
        err = capsys.readouterr().err
        assert _split(err) == ([CABLES_AS_HUBS], [])
        assert 'Kathara' not in err and 'plugin' not in err

    @pytest.mark.parametrize('user', [True, False])
    def test_the_web_agent_gets_the_reason_for_its_log(self, host, monkeypatch, mock_sre_args, capsys, user):
        monkeypatch.setattr(start_cmd, 'called_by_web_agent', lambda: True)
        mock_sre_args.user = user
        _start()
        assert _split(capsys.readouterr().err) == ([{**CABLES_AS_HUBS, 'reason': REASON}], [])

    def test_the_origin_decides_who_the_web_agent_is(self, host, monkeypatch, mock_sre_args, capsys):
        mock_sre_args.user = True
        monkeypatch.setenv(params.sre_origin_env_variable, params.origin_web)
        _start()
        (event,), _ = _split(capsys.readouterr().err)
        assert event['reason'] == REASON

    def test_a_lab_that_needs_its_cables_is_not_started(self, host, tmp_path, monkeypatch, capsys):
        lab = _lab(tmp_path, monkeypatch, 'cables_required = True')
        with pytest.raises(EngineError) as error:
            _start(lab)
        assert str(error.value) == f"this lab needs cables, which this host does not make. {REASON}"
        assert 'deploy' not in host.calls and _projects() == []
        assert _split(capsys.readouterr().err)[0] == []

    def test_a_student_is_only_told_that_it_does_not_start_here(self, host, student, tmp_path, monkeypatch):
        lab = _lab(tmp_path, monkeypatch, 'cables_required = True')
        with pytest.raises(EngineError) as error:
            _start(lab)
        assert str(error.value) == "this lab cannot be started on this host"
        assert 'deploy' not in host.calls and _projects() == []

    def test_the_attribute_says_nothing_on_a_host_that_makes_cables(self, host, tmp_path, monkeypatch):
        host.reason = None
        assert len(_start(_lab(tmp_path, monkeypatch, 'cables_required = True'))) == 1
        assert host.calls[-2:] == [('set_network_mode', 'wan', 'cable'), 'deploy']

    def test_false_is_the_default(self, host, tmp_path, monkeypatch):
        assert len(_start(_lab(tmp_path, monkeypatch, 'cables_required = False'))) == 1
        assert host.calls[-1] == 'deploy'


class TestInfoJson:
    """What is told of a cable is what is told of a cable-hub: a cable, but in a debug project."""

    @pytest.mark.parametrize('debug', [False, True])
    def test_the_networks_of_the_project(self, host, mock_sre_args, debug):
        mock_sre_args.debug_project = debug
        (project,) = _start()
        info = json.loads(Path(params.info_filename(project)).read_text())
        assert info[params.info_cable_networks_keyword] == ['back', 'wan']
        modes = {network['name']: network['mode'] for network in info['switches']}
        assert modes == ({'lan1': 'hub', 'wan': 'cable', 'back': 'cable-hub'} if debug
                         else {'lan1': 'hub', 'wan': 'cable', 'back': 'cable'})

    @pytest.mark.parametrize('line, shown', [('', True), ('show_link_states = True', True), ('show_link_states = False', False)])
    def test_whether_the_students_see_the_state_of_the_links(self, host, tmp_path, monkeypatch, line, shown):
        (project,) = _start(_lab(tmp_path, monkeypatch, line))
        info = json.loads(Path(params.info_filename(project)).read_text())
        assert info[params.show_link_states_attribute] is shown and InfoLab.from_json(json.dumps(info)).show_link_states is shown


def test_the_fixture_lab_is_where_the_live_tests_find_it():
    assert os.path.isfile(CABLE_LAB)
