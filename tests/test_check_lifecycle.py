"""`sre check` runs the lifecycle hooks save() / restore() of labs that allow save/restore."""
from pathlib import Path

import pytest

from SRE import params
from SRE.command.check import action_check

_LAB_PATH = Path(__file__).parent / 'labs' / 'functional_test_lab.py'

_HOOKS = '''

    @sre_state()
    def save(self):
        self.cmd('router', 'sync')

    @sre_state()
    def restore(self):
        self.cmd('router', 'service ssh start')
        self.file('client', '/etc/motd', 'restored')
'''


@pytest.fixture
def check_env(tmp_path, monkeypatch, mock_sre_args):
    monkeypatch.setattr(params, 'authorized_src_dir', [str(tmp_path)])
    mock_sre_args.state = None
    mock_sre_args.user = False

    def make_lab(name, transform):
        text = _LAB_PATH.read_text().replace(
            'from SRE.lib_sre import Data0, NetScheme0, Grade0',
            'from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state')
        lab = tmp_path / name
        lab.write_text(transform(text))
        mock_sre_args.path = str(lab)
        return lab

    return make_lab


def _with_hooks(text):
    marker = "    def __init__(self, data, running_lab_name):\n        super().__init__(data=data, running_lab_name=running_lab_name)\n"
    assert marker in text
    return text.replace(marker, marker + _HOOKS)


class TestCheckLifecycleHooks:

    def test_hooks_run_when_allowed(self, check_env, capsys):
        check_env('allowed.py', _with_hooks)          # fixture lab already sets allow_save_restore = True
        action_check()
        out = capsys.readouterr().out
        assert "save() produced 1 operation(s)" in out
        assert "restore() produced 2 operation(s)" in out
        assert "router: cmd 'service ssh start'" in out
        assert "client: file '/etc/motd'" in out

    def test_hooks_skipped_without_flag(self, check_env, capsys):
        check_env('not_allowed.py', lambda t: _with_hooks(t).replace('allow_save_restore = True', ''))
        action_check()
        out = capsys.readouterr().out
        assert 'save()' not in out and 'restore()' not in out
        assert 'initial() produced' in out

    def test_failing_hook_is_reported(self, check_env, capsys):
        check_env('broken.py', lambda t: _with_hooks(t).replace(
            "self.cmd('router', 'sync')", "raise RuntimeError('boom in save')"))
        with pytest.raises(RuntimeError, match='boom in save'):
            action_check()
        assert 'FAIL  NetScheme.save() raised an exception' in capsys.readouterr().out


class TestCheckDataRoundTrip:
    """`sre check` serialises Data the way `sre start` does, so a field that does not survive
    data.json is caught before any container runs."""

    def test_interface_field_survives(self, check_env, capsys):
        check_env('iface.py', lambda t: t.replace(
            'from dataclasses import dataclass', 'from dataclasses import dataclass\nfrom ipaddress import IPv4Interface'
        ).replace('    value: int = 0\n', "    value: int = 0\n    iface: IPv4Interface = IPv4Interface('10.0.0.1/24')\n"))
        action_check()
        out = capsys.readouterr().out
        assert 'Data survives the JSON/msgpack round trip' in out
        assert 'All checks passed' in out

    def test_unserialisable_field_is_reported(self, check_env, capsys):
        check_env('bad.py', lambda t: t.replace(
            'from dataclasses import dataclass', 'from dataclasses import dataclass, field'
        ).replace('    value: int = 0\n', '    value: int = 0\n    tags: set = field(default_factory=set)\n'))
        with pytest.raises(TypeError):
            action_check()
        assert 'FAIL  Data does not survive the data.json round trip' in capsys.readouterr().out


_COURSE = '''
        self.informations = (
            no_tr("## Lab\\n") + info_toc()
            + info_subtitle(tr("Routing", fr="Routage"), tag="routing")
            + tr("""
### @@sec@@ The default route

See section @@ref:checks@@.
""")
            + info_subtitle(tr("Checks"), tag="checks")
        )
'''

_QUESTION = '''
        self.question_text(title="Gateway", description=tr("See section @@ref:%s@@ of the Informations tab."))
'''


def _with_course(ref: str):
    def transform(text):
        text = text.replace(
            'from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state',
            'from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, info_subtitle, info_toc\n'
            "tr = make_tr('en')")
        marker = "    def __init__(self, data, running_lab_name):\n        super().__init__(data=data, running_lab_name=running_lab_name)\n"
        assert marker in text
        text = text.replace(marker, marker + _COURSE)
        grade_marker = "        super().grade()\n"
        assert grade_marker in text
        return text.replace(grade_marker, grade_marker + _QUESTION % ref)
    return transform


class TestCheckInformations:
    """`sre check` resolves the numbered sections of informations (SRE.informations markers) and the
    references of the questions as save_lab_info() does."""

    def test_outline_is_printed(self, check_env, capsys):
        check_env('course.py', _with_course('checks'))
        action_check()
        out = capsys.readouterr().out
        assert '         1. Routing  [routing]\n' in out
        assert '             1.1. The default route\n' in out
        assert '         2. Checks  [checks]\n' in out
        assert 'ok  informations: 3 numbered section(s), 2 tag(s)' in out
        assert 'ok  1 question(s): references to the course resolved' in out

    def test_unknown_tag_in_a_question_is_reported(self, check_env, capsys):
        check_env('course.py', _with_course('nowhere'))
        with pytest.raises(ValueError, match="unknown tag 'nowhere'"):
            action_check()
        assert "FAIL  question 'Gateway', description: unknown tag 'nowhere'" in capsys.readouterr().out

    def test_bad_course_is_reported(self, check_env, capsys):
        check_env('course.py', lambda text: _with_course('checks')(text).replace('### @@sec@@', '#### @@sec@@'))
        with pytest.raises(ValueError, match='level 3 but no level 2'):
            action_check()
        assert 'FAIL  informations: section' in capsys.readouterr().out


class TestCheckWeight:
    """`sre check` prints the weight of the lab, the figure `sre make-titles` stores for the web
    portal: the sum of the weights of its machines, or the one the module declares."""

    @pytest.fixture(autouse=True)
    def _table(self, monkeypatch):
        monkeypatch.setattr(params, 'default_machine_weight', 1.0)
        monkeypatch.setattr(params, 'image_weights', {'netdev13': 3})

    def test_the_sum_of_the_machines(self, check_env, capsys):
        frr = params.sre_docker_image('netdev13')
        check_env('weighed.py', lambda t: t.replace(
            "_machine_specs = {'router': {}, 'client': {}}",
            f"_machine_specs = {{'router': {{'image': {frr!r}}}, 'client': {{'weight': 0.5}}}}"))
        action_check()
        out = capsys.readouterr().out
        assert f"machine: router  image: {frr}  weight: 3\n" in out
        assert f"machine: client  image: {params.default_docker_image}  weight: 0.5\n" in out
        assert "ok  weight: 3.5 (2 machine(s))" in out

    def test_the_weight_the_module_declares(self, check_env, capsys):
        check_env('declared.py', lambda t: 'lab_weight = 13\n' + t)
        action_check()
        assert ("ok  weight: 13 (declared by the module with lab_weight; its 2 machine(s) sum to 2)"
                in capsys.readouterr().out)

    def test_a_bad_declared_weight_fails(self, check_env, capsys):
        check_env('bad.py', lambda t: 'lab_weight = -4\n' + t)
        with pytest.raises(ValueError, match="lab_weight = -4"):
            action_check()
        assert "FAIL  weight: lab_weight = -4" in capsys.readouterr().out

    def test_a_bad_machine_weight_fails(self, check_env, capsys):
        check_env('badmachine.py', lambda t: t.replace(
            "_machine_specs = {'router': {}, 'client': {}}",
            "_machine_specs = {'router': {'weight': 'heavy'}, 'client': {}}"))
        with pytest.raises(ValueError, match="machine 'router': invalid weight 'heavy'"):
            action_check()
        assert "FAIL  NetScheme() raised an exception" in capsys.readouterr().out


_INIT = ("    def __init__(self, data, running_lab_name):\n"
         "        super().__init__(data=data, running_lab_name=running_lab_name)\n")
_FIRST_TEST = "        route_out, route_code = self.test('router', 'ip route', step=1, timeout=10)\n"


def _with_state(name, body):
    """The fixture lab with one more state *name* whose body is the line *body*."""
    def transform(text):
        assert _INIT in text
        return text.replace(_INIT, _INIT + f"\n    @sre_state()\n    def {name}(self):\n        {body}\n")
    return transform


class TestASavableLabDoesNotWorkOnTheHost:
    """Without `save_key` a student can change anything in a save file before restoring it: the
    `Data` and the host files (`.private/files`) of the restored project are theirs.  A lab that
    uses them in what it does on the host, as the sre account, is refused by `sre check` unless
    its save files are encrypted (the fixture lab allows saving and has no key)."""

    def test_nothing_on_the_host(self, check_env, capsys):
        check_env('plain.py', lambda t: t)
        action_check()
        out = capsys.readouterr().out
        assert "ok  allow_save_restore without save_key: nothing of the lab runs on the host" in out
        assert "All checks passed." in out

    @pytest.mark.parametrize('transform, named', [
        # a command on the host, built with a value of the Data
        (_with_state('initial', "self.host_cmd(f'openssl genrsa -out ca-{self.data.value}.key 2048')"),
         "host_cmd() in initial(): 'openssl genrsa -out ca-42.key 2048'"),
        # in a state `sre check` does not run otherwise
        (_with_state('final', "self.host_cmd('make -C /srv/www')"), "host_cmd() in final(): 'make -C /srv/www'"),
        (_with_state('restore', "self.host_callback(print)"), "host_callback() in restore(): print"),
        # a file of the project's host directory copied into a machine
        (_with_state('initial', "self.cp_from_host('pki/ca.crt', 'router', '/etc/ssl/ca.crt')"),
         "cp_from_host() in initial(): pki/ca.crt -> router"),
        # a command the grade runs on the host
        (lambda t: t.replace(_FIRST_TEST, _FIRST_TEST + "        self.test_host('ls -l results', step=1)\n"),
         "test_host() in grade(): 'ls -l results'"),
    ])
    def test_refused(self, check_env, capsys, transform, named):
        check_env('host.py', transform)
        with pytest.raises(SystemExit) as failure:
            action_check()
        assert failure.value.code != 0
        captured = capsys.readouterr()
        assert "FAIL  allow_save_restore = True without save_key, in a lab that works on the host:" in captured.out
        assert named in captured.out
        assert "Set save_key" in captured.out and "All checks passed." not in captured.out
        assert "allows saving without save_key and works on the host" in captured.err

    def test_with_a_key(self, check_env, capsys):
        check_env('keyed.py', lambda t: _with_state('initial', "self.host_cmd('openssl version')")(t)
                  + '\nsave_key = "s3cret"\n')
        action_check()
        out = capsys.readouterr().out
        assert "ok  allow_save_restore with save_key" in out and "All checks passed." in out

    def test_with_the_saves_kept_in_the_saved_projects(self, check_env, capsys):
        """`allow_local_save_restore = False`: a student never holds a save file of the lab, nor
        restores one: what the lab does on the host is done with what sre saved."""
        check_env('store_only.py', lambda t: _with_state('initial', "self.host_cmd('openssl version')")(t)
                  + '\nallow_local_save_restore = False\n')
        action_check()
        out = capsys.readouterr().out
        assert ("ok  allow_save_restore with allow_local_save_restore = False: the saves stay in the saved "
                "projects, which a student cannot write") in out
        assert "All checks passed." in out and "FAIL" not in out

    def test_the_advice_names_the_three_ways(self, check_env, capsys):
        check_env('host.py', _with_state('initial', "self.host_cmd('openssl version')"))
        with pytest.raises(SystemExit):
            action_check()
        out = capsys.readouterr().out
        assert "Set save_key" in out and "allow_local_save_restore = False" in out and "do not" in out

    def test_the_parameter_of_the_local_saves_without_saving(self, check_env, capsys):
        check_env('unsaved_local.py', lambda t: t.replace('allow_save_restore = True', '')
                  + '\nallow_local_save_restore = False\n')
        action_check()
        out = capsys.readouterr().out
        assert "--  allow_local_save_restore is only read with allow_save_restore = True" in out
        assert "All checks passed." in out

    def test_a_lab_that_does_not_allow_saving(self, check_env, capsys):
        check_env('unsaved.py', lambda t: _with_state('initial', "self.host_cmd('openssl version')")(t).replace(
            'allow_save_restore = True', ''))
        action_check()
        out = capsys.readouterr().out
        assert "save_key" not in out and "All checks passed." in out

    def test_a_file_of_a_fixed_place_of_the_host_is_no_such_operation(self, check_env, capsys):
        """What a save file brings is the project's own host directory, not /etc of the host."""
        check_env('fixed.py', _with_state('initial', "self.cp_from_host('/etc/hostname', 'router', '/tmp/host')"))
        action_check()
        assert "nothing of the lab runs on the host" in capsys.readouterr().out

    def test_a_state_that_cannot_be_run_is_named(self, check_env, capsys):
        """Only `sre check <lab> <state>` judges a state: here it is said that it was not looked at."""
        check_env('broken.py', _with_state('later', "raise RuntimeError('needs a running project')"))
        action_check()
        out = capsys.readouterr().out
        assert ("--  state later() could not be run here (RuntimeError: needs a running project): "
                "what it does on the host was not looked at") in out
        assert "All checks passed." in out

    def test_a_state_named_on_the_command_line_counts_once(self, check_env, capsys, mock_sre_args):
        check_env('named.py', _with_state('final', "self.host_cmd('make')"))
        mock_sre_args.state = 'final'
        with pytest.raises(SystemExit):
            action_check()
        assert capsys.readouterr().out.count("host_cmd() in final(): 'make'") == 1

    def test_a_bad_key(self, check_env, capsys):
        check_env('badkey.py', lambda t: t + '\nsave_key = ""\n')
        with pytest.raises(SystemExit):
            action_check()
        assert "save_key must be a non-empty string" in capsys.readouterr().err


class TestTheEnginesALabAccepts:
    """The `container_engines` attribute of a lab: `sre check` says what it means and refuses a
    value that is not a list of engines (`sre start` would refuse the lab too)."""

    def test_nothing_is_said_of_a_lab_that_accepts_every_engine(self, check_env, capsys):
        check_env('plain.py', lambda t: t)
        action_check()
        assert "container_engines" not in capsys.readouterr().out

    @pytest.mark.parametrize('value, said', [
        ('("kathara",)', "ok  container_engines: a project of this lab runs with kathara only"),
        ('["podman", "kathara"]', "ok  container_engines: a project of this lab runs with podman or kathara only"),
    ])
    def test_a_lab_that_restricts_them(self, check_env, capsys, value, said):
        check_env('restricted.py', lambda t: t + f"\ncontainer_engines = {value}\n")
        action_check()
        out = capsys.readouterr().out
        assert said in out and "All checks passed." in out

    @pytest.mark.parametrize('value, said', [
        ('"kathara"', "container_engines = 'kathara': a list of container engines is expected (kathara, podman, kathara-kvm)"),
        ('("docker",)', "container_engines = ('docker',): 'docker' is not a container engine (kathara, podman, kathara-kvm)"),
        ('()', "container_engines = (): a list of container engines is expected (kathara, podman, kathara-kvm)"),
    ])
    def test_a_value_that_is_not_a_list_of_engines(self, check_env, capsys, value, said):
        check_env('bad.py', lambda t: t + f"\ncontainer_engines = {value}\n")
        with pytest.raises(SystemExit):
            action_check()
        captured = capsys.readouterr()
        assert f"FAIL  {said}" in captured.out
        assert "the container_engines attribute of the lab is not a list of container engines" in captured.err


class TestALabStartedFromTheWebSiteOnly:
    """`disable_local_run`: the check says what the lab asks for, and refuses a value that is
    no boolean (`sre start` reads its truth: a string, "False" too, would disable)."""

    def test_the_check_says_so(self, check_env, capsys):
        check_env('web_only.py', lambda t: t + '\ndisable_local_run = True\n')
        action_check()
        out = capsys.readouterr().out
        assert ("ok  disable_local_run: students start this lab from the web site only "
                "(instructors, privileged callers and exams are not concerned)") in out
        assert "All checks passed." in out and "FAIL" not in out

    @pytest.mark.parametrize('line', ['', 'disable_local_run = False'])
    def test_nothing_is_said_of_a_lab_that_does_not(self, check_env, capsys, line):
        check_env('anywhere.py', lambda t: t + f'\n{line}\n')
        action_check()
        out = capsys.readouterr().out
        assert "disable_local_run" not in out and "All checks passed." in out

    @pytest.mark.parametrize('value', ['"False"', '"yes"', '1', '0', 'None'])
    def test_a_value_that_is_no_boolean(self, check_env, capsys, value):
        check_env('odd.py', lambda t: t + f'\ndisable_local_run = {value}\n')
        with pytest.raises(SystemExit) as failure:
            action_check()
        assert failure.value.code != 0
        captured = capsys.readouterr()
        assert f"FAIL  disable_local_run = {eval(value)!r}: True or False is expected" in captured.out
        assert "the disable_local_run attribute of the lab is not a boolean" in captured.err
        assert "All checks passed." not in captured.out


class TestSelfEvaluationsInAnExam:
    """`sre check` on the number of self-evaluations a lab allows during an exam."""

    def test_a_lab_that_sets_it(self, check_env, capsys):
        check_env('some.py', lambda t: t + '\nmax_self_grades_in_exam = 3\n')
        action_check()
        out = capsys.readouterr().out
        assert "ok  max_self_grades_in_exam: 3 self-evaluation(s) during an exam" in out and "All checks passed." in out

    @pytest.mark.parametrize('line', ['', 'max_self_grades_in_exam = 0'])
    def test_nothing_is_said_of_a_lab_that_does_not(self, check_env, capsys, line):
        check_env('none.py', lambda t: t + f'\n{line}\n')
        action_check()
        assert "max_self_grades_in_exam" not in capsys.readouterr().out

    @pytest.mark.parametrize('value', ['-1', '"3"', 'True', '2.5', 'None'])
    def test_a_value_that_is_no_number(self, check_env, capsys, value):
        check_env('odd_number.py', lambda t: t + f'\nmax_self_grades_in_exam = {value}\n')
        with pytest.raises(SystemExit) as failure:
            action_check()
        assert failure.value.code != 0
        captured = capsys.readouterr()
        assert f"FAIL  max_self_grades_in_exam = {eval(value)!r}: a number (0: none) is expected" in captured.out


class TestShowLinkStates:
    """`sre check` on the attribute of a lab that does not tell the students the states."""

    def test_a_lab_that_sets_it(self, check_env, capsys):
        check_env('quiet.py', lambda t: t + '\nshow_link_states = False\n')
        action_check()
        out = capsys.readouterr().out
        assert "ok  show_link_states: the students are not told the state of the links" in out and "All checks passed." in out

    @pytest.mark.parametrize('line', ['', 'show_link_states = True'])
    def test_nothing_is_said_of_a_lab_that_does_not(self, check_env, capsys, line):
        check_env('any_lab.py', lambda t: t + f'\n{line}\n')
        action_check()
        assert "show_link_states" not in capsys.readouterr().out

    @pytest.mark.parametrize('value', ['"False"', '0', 'None'])
    def test_a_value_that_is_no_boolean(self, check_env, capsys, value):
        check_env('odd_links.py', lambda t: t + f'\nshow_link_states = {value}\n')
        with pytest.raises(SystemExit):
            action_check()
        captured = capsys.readouterr()
        assert f"FAIL  show_link_states = {eval(value)!r}: True or False is expected" in captured.out
        assert "the show_link_states attribute of the lab is not a boolean" in captured.err


class TestCablesRequired:
    """`sre check` on the attribute of a lab that needs its cables."""

    def test_a_lab_that_sets_it(self, check_env, capsys):
        check_env('needs_cables.py', lambda t: t + '\ncables_required = True\n')
        action_check()
        out = capsys.readouterr().out
        assert ("ok  cables_required: not started on a host that makes no cable (its 'cable' networks would be hubs "
                "there)") in out and "All checks passed." in out

    @pytest.mark.parametrize('line', ['', 'cables_required = False'])
    def test_nothing_is_said_of_a_lab_that_does_not(self, check_env, capsys, line):
        check_env('any_host.py', lambda t: t + f'\n{line}\n')
        action_check()
        assert "cables_required" not in capsys.readouterr().out

    @pytest.mark.parametrize('value', ['"False"', '1', 'None'])
    def test_a_value_that_is_no_boolean(self, check_env, capsys, value):
        check_env('odd_cables.py', lambda t: t + f'\ncables_required = {value}\n')
        with pytest.raises(SystemExit):
            action_check()
        captured = capsys.readouterr()
        assert f"FAIL  cables_required = {eval(value)!r}: True or False is expected" in captured.out
        assert "the cables_required attribute of the lab is not a boolean" in captured.err


_TOPOLOGY = ("    _machine_specs = {'router': {}, 'client': {}}\n"
             "    _network_specs = {'lan': {}}\n"
             "    _topology = {'lan': ['router', 'client']}\n")


def _with_topology(machine_specs, network_specs, topology):
    def transform(text):
        assert text.count(_TOPOLOGY) == 1
        return text.replace(_TOPOLOGY, f"    _machine_specs = {machine_specs!r}\n"
                                       f"    _network_specs = {network_specs!r}\n"
                                       f"    _topology = {topology!r}\n")
    return transform


class TestACableHub:
    """`sre check` on a lab with a cable-hub: the mode is printed, and a cable-hub that does not
    join two visible machines stops the check at the NetScheme."""

    def test_the_mode_is_printed(self, check_env, capsys):
        check_env('cable.py', _with_topology(
            {'router': {}, 'client': {}, 'probe': {'hidden': True}},
            {'lan': {'mode': 'cable-hub'}}, {'lan': ['router', 'client', 'probe'], 'back': ['router', 'probe']}))
        action_check()
        out = capsys.readouterr().out
        assert "network: lan  mode: cable-hub\n" in out and "network: back\n" in out
        assert "3 machine(s), 2 network(s)" in out

    def test_a_cable(self, check_env, capsys):
        check_env('realcable.py', _with_topology({'router': {}, 'client': {}}, {'lan': {'mode': 'cable'}},
                                                 {'lan': ['router', 'client']}))
        action_check()
        assert "network: lan  mode: cable\n" in capsys.readouterr().out

    def test_a_cable_with_a_hidden_machine_fails(self, check_env, capsys):
        check_env('tapped.py', _with_topology({'router': {}, 'client': {}, 'probe': {'hidden': True}},
                                              {'lan': {'mode': 'cable'}}, {'lan': ['router', 'client', 'probe']}))
        with pytest.raises(ValueError, match="network 'lan': a cable has two ends and nothing else, the hidden probe"):
            action_check()
        assert "FAIL  NetScheme() raised an exception" in capsys.readouterr().out

    @pytest.mark.parametrize('machines, said', [
        (['router', 'client', 'third'], "3 are"), (['router'], "1 is"), (['router', 'probe'], "1 is")])
    def test_another_number_of_visible_machines_fails(self, check_env, capsys, machines, said):
        check_env('badcable.py', _with_topology(
            {'router': {}, 'client': {}, 'third': {}, 'probe': {'hidden': True}},
            {'lan': {'mode': 'cable-hub'}}, {'lan': machines, 'back': ['router', 'client', 'third', 'probe']}))
        with pytest.raises(ValueError) as error:
            action_check()
        assert str(error.value) == f"network 'lan': a cable-hub joins two visible machines, {said} plugged into it"
        assert "FAIL  NetScheme() raised an exception" in capsys.readouterr().out


# -- the flavor and the attributes the titles.json of its directory gives the lab -------------------

_FLAVOR_LAB = Path(__file__).parent / 'labs' / 'flavor_test_lab.py'
_HINTS_LAB = Path(__file__).parent / 'labs' / 'hints_test_lab.py'


class TestTheSettingsOfItsDirectory:
    """`sre check` looks at the lab as it is in the directory it is named in: the attributes
    the titles.json of that directory overwrites and the flavor it gives the lab are told, and
    the lab is built and graded with them.  A faulty entry fails the check."""

    @pytest.fixture(autouse=True)
    def _table(self, monkeypatch):
        monkeypatch.setattr(params, 'default_machine_weight', 1.0)
        monkeypatch.setattr(params, 'image_weights', {})

    @pytest.fixture
    def course(self, tmp_path, monkeypatch, mock_sre_args):
        """`course.titles(...)` writes the titles.json of the directory `course/`, which holds
        `f.py` (a lab with a Flavor) and `h.py` (a lab with hints); `course.check(name)` runs
        the check of one of them and gives `(out, err)`, or raises what the check raises."""
        import json
        from types import SimpleNamespace
        monkeypatch.setattr(params, 'authorized_src_dir', [str(tmp_path)])
        mock_sre_args.state = None
        mock_sre_args.user = False
        directory = tmp_path / 'course'
        directory.mkdir()
        (directory / 'f.py').write_text(_FLAVOR_LAB.read_text())
        (directory / 'h.py').write_text(_HINTS_LAB.read_text())
        course = SimpleNamespace(directory=directory, file=directory / 'titles.json')

        def titles(text=None, **options):
            keys = {'flavors': params.titles_flavors_key, 'attributes': params.titles_attributes_key}
            course.file.write_text(text if text is not None else json.dumps(
                {'f.py': 'F', **{keys[key]: value for key, value in options.items()}}))
        course.titles = titles
        return course

    def check(self, mock_sre_args, capsys, path):
        mock_sre_args.path = str(path)
        capsys.readouterr()
        action_check()
        return capsys.readouterr()

    def failed(self, mock_sre_args, capsys, path):
        mock_sre_args.path = str(path)
        capsys.readouterr()
        with pytest.raises(SystemExit) as failure:
            action_check()
        assert failure.value.code != 0
        captured = capsys.readouterr()
        assert "All checks passed." not in captured.out
        return captured

    def test_nothing_is_said_without_file(self, course, mock_sre_args, capsys):
        out = self.check(mock_sre_args, capsys, course.directory / 'f.py').out
        assert 'titles.json' not in out and "ok  weight: 2 (2 machine(s))" in out
        assert "All checks passed." in out

    def test_nothing_is_said_of_a_file_that_sets_nothing_for_the_lab(self, course, mock_sre_args, capsys):
        course.titles(flavors={'h.py': 3, 'f.py': None}, attributes={'h.py': {'no_hints': 1}})
        out = self.check(mock_sre_args, capsys, course.directory / 'f.py').out
        assert 'titles.json' not in out and "All checks passed." in out

    def test_the_attributes_overwritten(self, course, mock_sre_args, capsys):
        course.titles(attributes={'*': {'no_hints': True, 'maximum_mark': 10},
                                  'h.py': {'delay_between_self_grade': 120, 'maximum_mark': 40}})
        out = self.check(mock_sre_args, capsys, course.directory / 'h.py').out
        assert f"ok  no_hints = True: overwritten by {course.file} (the lab file: unset)\n" in out
        assert f"ok  maximum_mark = 40: overwritten by {course.file} (the lab file: unset)\n" in out
        assert f"ok  delay_between_self_grade = 120: overwritten by {course.file} (the lab file: 0)\n" in out
        assert out.index("module imported") < out.index("no_hints = True: overwritten")
        # the lab is checked as it is there: its hints are ignored
        assert "ok  no_hints: the hints of this lab are ignored (3 question(s) with hints, 5 level(s) in all)" in out
        assert "All checks passed." in out and "FAIL" not in out

    def test_the_other_way(self, course, mock_sre_args, capsys):
        """The lab file ignores its hints, its directory does not."""
        (course.directory / 'h.py').write_text(_HINTS_LAB.read_text() + "\nno_hints = True\n")
        course.titles(attributes={'h.py': {'no_hints': False}})
        out = self.check(mock_sre_args, capsys, course.directory / 'h.py').out
        assert f"ok  no_hints = False: overwritten by {course.file} (the lab file: True)\n" in out
        assert "ok  hints: 3 question(s) with hints, 5 level(s) in all" in out
        assert "the hints of this lab are ignored" not in out

    def test_a_preset(self, course, mock_sre_args, capsys):
        course.titles(flavors={'f.py': 'big'})
        out = self.check(mock_sre_args, capsys, course.directory / 'f.py').out
        assert (f"ok  flavor: the preset 'big', given by {course.file}: the lab starts with it, without its "
                f"form, and is checked with it\n") in out
        assert "ok  weight: 5 (5 machine(s))" in out and "machine: server" in out
        assert "All checks passed." in out

    def test_a_table_of_fields(self, course, mock_sre_args, capsys):
        course.titles(flavors={'f.py': {'clients': 2}})
        out = self.check(mock_sre_args, capsys, course.directory / 'f.py').out
        assert f'ok  flavor: {{"clients": 2}}, given by {course.file}: the lab starts with it' in out
        assert "ok  weight: 3 (3 machine(s))" in out and "machine: server" not in out

    def test_a_faulty_attribute_fails(self, course, mock_sre_args, capsys):
        course.titles(attributes={'*': {'no_hints': 'yes'}})
        captured = self.failed(mock_sre_args, capsys, course.directory / 'h.py')
        assert f'FAIL  {course.file}: "@attributes", *: no_hints = \'yes\': true or false is expected\n' in captured.out
        assert "the titles.json of the directory of the lab has a faulty entry for it" in captured.err

    @pytest.mark.parametrize('flavor, fault, message', [
        (3, "3 is neither the name of a preset nor a table of field values",
         "the titles.json of the directory of the lab has a faulty entry for it"),
        ('nothing', "the Flavor of the lab has no preset named 'nothing'",
         "the titles.json of the directory of the lab gives it a flavor it does not take"),
        ({'size': 'huge'}, "size = 'huge': one of 'small', 'large' is expected",
         "the titles.json of the directory of the lab gives it a flavor it does not take"),
    ])
    def test_a_faulty_flavor_fails(self, course, mock_sre_args, capsys, flavor, fault, message):
        course.titles(flavors={'f.py': flavor})
        captured = self.failed(mock_sre_args, capsys, course.directory / 'f.py')
        assert f'FAIL  {course.file}: "@flavors", f.py: {fault}\n' in captured.out
        assert message in captured.err

    def test_a_flavor_for_a_lab_that_has_none_fails(self, course, mock_sre_args, capsys):
        course.titles(flavors={'h.py': 'big'})
        captured = self.failed(mock_sre_args, capsys, course.directory / 'h.py')
        assert f'FAIL  {course.file}: "@flavors", h.py: the lab defines no Flavor class\n' in captured.out

    @pytest.mark.parametrize('text', ['{"@flavors": {"f.py": "big"}', '["f.py"]'])
    def test_a_file_that_cannot_be_read_is_named(self, course, mock_sre_args, capsys, text):
        """The commands read nothing in it (no title either): the lab is the one of its file."""
        course.titles(text=text)
        out = self.check(mock_sre_args, capsys, course.directory / 'f.py').out
        assert f"--  {course.file} cannot be read (" in out
        assert "it gives this lab no flavor and overwrites none of its attributes" in out
        assert "ok  weight: 2 (2 machine(s))" in out and "All checks passed." in out

    def test_the_directory_is_the_one_the_lab_is_named_in(self, course, mock_sre_args, capsys, tmp_path):
        """A link to the lab in another directory: the settings of that directory, not those
        of the directory of the file."""
        other = tmp_path / 'other'
        other.mkdir()
        (other / 'linked.py').symlink_to(course.directory / 'f.py')
        course.titles(flavors={'f.py': 'big', 'linked.py': 'tiny'})
        out = self.check(mock_sre_args, capsys, other / 'linked.py').out
        assert 'titles.json' not in out and "ok  weight: 2 (2 machine(s))" in out
        (other / 'titles.json').write_text('{"@flavors": {"linked.py": {"clients": 2}}}')
        out = self.check(mock_sre_args, capsys, other / 'linked.py').out
        assert f"given by {other / 'titles.json'}" in out and "ok  weight: 3 (3 machine(s))" in out
        assert "ok  weight: 5 (5 machine(s))" in self.check(mock_sre_args, capsys, course.directory / 'f.py').out

    @pytest.mark.parametrize('named', ['tp', 'tp/srelab.py'])
    def test_a_lab_that_is_a_directory(self, course, mock_sre_args, capsys, named):
        (course.directory / 'tp').mkdir()
        (course.directory / 'tp' / 'srelab.py').write_text(_FLAVOR_LAB.read_text())
        course.titles(flavors={'tp': 'big'}, attributes={'tp': {'allow_self_grade': False}})
        out = self.check(mock_sre_args, capsys, course.directory / named).out
        assert f"ok  allow_self_grade = False: overwritten by {course.file} (the lab file: True)\n" in out
        assert "ok  flavor: the preset 'big'" in out and "ok  weight: 5 (5 machine(s))" in out


@pytest.fixture
def lessons(tmp_path, monkeypatch, mock_sre_args):
    """A lab directory `lessons/` under the lab tree, with `f.py` (a lab with a Flavor) and
    `h.py` (a lab with hints); `lessons.lab(name, more)` writes one with lines added,
    `lessons.titles(attributes)` the titles.json, `lessons.check(name)` runs the check and
    gives its output, `lessons.failed(name)` the output and the message of a check that fails."""
    import json
    from types import SimpleNamespace
    monkeypatch.setattr(params, 'authorized_src_dir', [str(tmp_path)])
    monkeypatch.setattr(params, 'lab_dir', str(tmp_path))
    monkeypatch.setattr(params, 'default_machine_weight', 1.0)
    monkeypatch.setattr(params, 'image_weights', {})
    monkeypatch.setattr(params.SRE, 'username', 'teacher')
    mock_sre_args.state = None
    mock_sre_args.user = False
    mock_sre_args.for_user = None
    directory = tmp_path / 'lessons'
    directory.mkdir()
    sources = {'f.py': _FLAVOR_LAB, 'h.py': _HINTS_LAB}
    found = SimpleNamespace(directory=directory, file=directory / 'titles.json', args=mock_sre_args)

    def lab(name, more=''):
        (directory / name).write_text(sources[name].read_text() + more)
        return directory / name

    def titles(attributes):
        found.file.write_text(json.dumps({params.titles_attributes_key: attributes}))
    found.lab, found.titles = lab, titles
    for name in sources:
        lab(name)
    return found


def _checked(lessons, capsys, name, for_user=None) -> str:
    lessons.args.path, lessons.args.for_user = str(lessons.directory / name), for_user
    capsys.readouterr()
    action_check()
    out = capsys.readouterr().out
    assert "All checks passed." in out and "FAIL" not in out
    return out


def _check_failed(lessons, capsys, name, for_user=None) -> tuple:
    lessons.args.path, lessons.args.for_user = str(lessons.directory / name), for_user
    capsys.readouterr()
    with pytest.raises(SystemExit) as failure:
        action_check()
    assert failure.value.code != 0
    captured = capsys.readouterr()
    assert "All checks passed." not in captured.out
    return captured.out, captured.err


class TestTheScriptThatAdjustsItsParameters:
    """`sre check` runs the script a lab names (``adjust_parameters``): for the caller, then as
    a student for each login of `--for-user`, and tells what each gets.  A script that cannot
    be used fails the check: no project of the lab would start."""

    NAME = params.adjust_parameters_attribute

    def script(self, lessons, answers=None, text=None, name='adjust.py'):
        from test_adjust_parameters_commands import write_script
        return write_script(lessons.directory / name, answers, lessons.directory / 'journal', text)

    def told(self, lessons) -> list:
        from test_adjust_parameters_commands import told
        return told(lessons.directory / 'journal')

    def test_a_lab_without_script_says_nothing_of_it(self, lessons, capsys):
        assert self.NAME not in _checked(lessons, capsys, 'h.py')

    def test_the_script_is_named_and_asked_for_the_caller(self, lessons, capsys):
        lessons.lab('h.py', f"\n{self.NAME} = 'adjust.py'\n")
        script = self.script(lessons, {'teacher': {'no_mark_on_self_grade': True, 'max_hint_level': 1}})
        out = _checked(lessons, capsys, 'h.py')
        assert f"  ok  {self.NAME}: {script.resolve()}, run when a project of the lab starts\n" in out
        assert f"  ok  {self.NAME}, for the caller: max_hint_level=1; no_mark_on_self_grade=true\n" in out
        assert out.index("module imported") < out.index(f"ok  {self.NAME}:") < out.index("[ 2/")
        (call,) = self.told(lessons)
        assert (call['user'], call['privileged'], call['lab'], call['restore']) == (
            'teacher', True, 'lessons/h.py', False)
        assert call['lab_file'] == str((lessons.directory / 'h.py').resolve())

    def test_nothing_adjusted(self, lessons, capsys):
        lessons.lab('h.py', f"\n{self.NAME} = 'adjust.py'\n")
        self.script(lessons, {})
        assert f"  ok  {self.NAME}, for the caller: nothing adjusted\n" in _checked(lessons, capsys, 'h.py')

    def test_for_the_students_named(self, lessons, capsys):
        """One line each, in the order given, a login named twice asked once; each is asked as
        a student who starts the lab."""
        lessons.lab('f.py', f"\n{self.NAME} = 'adjust.py'\n")
        self.script(lessons, {'alice': {'flavor': 'big', 'maximum_mark': 10},
                              'bob': {'flavor': {'size': 'large'}, 'no_mark_on_self_grade': False}})
        out = _checked(lessons, capsys, 'f.py', for_user=['bob', 'alice', 'bob', 'carol'])
        lines = [line for line in out.splitlines() if f"{self.NAME}, for" in line]
        assert lines == [
            f"  ok  {self.NAME}, for the caller: nothing adjusted",
            f"  ok  {self.NAME}, for the student 'bob': no_mark_on_self_grade=false; flavor={{\"size\": \"large\"}}",
            f"  ok  {self.NAME}, for the student 'alice': maximum_mark=10; flavor=\"big\"",
            f"  ok  {self.NAME}, for the student 'carol': nothing adjusted"]
        assert [(call['user'], call['privileged']) for call in self.told(lessons)] == [
            ('teacher', True), ('bob', False), ('alice', False), ('carol', False)]

    def test_a_script_the_students_would_see_in_the_list_of_labs(self, lessons, capsys):
        """Every ``.py`` file of the lab tree is listed as a lab: the check says under which name."""
        self.script(lessons, {}, name='tools/by_login.py')
        lessons.titles({'*': {self.NAME: 'tools/by_login.py'}})
        out = _checked(lessons, capsys, 'h.py')
        assert (f"  --  {self.NAME}: the script is a file of the lab tree, and the students see it in the list of "
                "labs as 'lessons/tools/by_login.py': a directory or a file name holding one of _EXAM_, _OLD_, "
                "_DRAFT_, _TESTS_, _HIDDEN_ keeps it out of that list\n") in out
        assert out.index(f"ok  {self.NAME}:") < out.index("in the list of labs") < out.index(f"ok  {self.NAME}, for")

    @pytest.mark.parametrize('place', ['_HIDDEN_tools/by_login.py', 'tools/_HIDDEN_by_login.py',
                                       '_DRAFT_tools/deep/by_login.py'])
    def test_a_script_kept_out_of_the_list_of_labs(self, lessons, capsys, place):
        self.script(lessons, {'alice': {'no_hints': True}}, name=place)
        lessons.titles({'*': {self.NAME: place}})
        out = _checked(lessons, capsys, 'h.py', for_user=['alice'])
        assert f"  ok  {self.NAME}, for the student 'alice': no_hints=true\n" in out
        assert 'in the list of labs' not in out

    def test_a_script_the_students_reach_through_a_link(self, lessons, capsys):
        """Its own path is hidden, a directory that links its directory is not: listed there."""
        self.script(lessons, {}, name='_HIDDEN_real/by_login.py')
        (lessons.directory.parent / 'shown').symlink_to(lessons.directory / '_HIDDEN_real')
        lessons.titles({'*': {self.NAME: '_HIDDEN_real/by_login.py'}})
        assert "see it in the list of labs as 'shown/by_login.py': " in _checked(lessons, capsys, 'h.py')

    def test_named_by_the_file_of_its_directory(self, lessons, capsys):
        """The script is the one the lab has in the directory it is checked in; what it is told
        of the attributes is what that directory leaves."""
        self.script(lessons, {'alice': {'no_hints': True}}, name='tools/by_login.py')
        lessons.titles({'*': {self.NAME: 'tools/by_login.py', 'maximum_mark': 40}})
        out = _checked(lessons, capsys, 'h.py', for_user=['alice'])
        assert f"  ok  {self.NAME}: {(lessons.directory / 'tools' / 'by_login.py').resolve()}, run when" in out
        assert f"  ok  {self.NAME}, for the student 'alice': no_hints=true\n" in out
        assert self.told(lessons)[0]['attributes']['maximum_mark'] == 40
        assert self.NAME not in self.told(lessons)[0]['attributes']

    def test_a_name_in_the_file_of_a_directory_of_links_is_relative_to_that_directory(self, lessons, capsys, tmp_path):
        """A lab that is a link to a file elsewhere: the script its titles.json names is looked
        for from the directory of that titles.json, not from the one of the lab file."""
        import json
        from test_adjust_parameters_commands import write_script
        other = tmp_path / 'other'
        other.mkdir()
        (other / 'h.py').symlink_to(lessons.directory / 'h.py')
        script = write_script(other / 'tools' / 'theirs.py', {'alice': {'no_hints': True}},
                              lessons.directory / 'journal')
        (other / 'titles.json').write_text(json.dumps(
            {params.titles_attributes_key: {'h.py': {self.NAME: 'tools/theirs.py'}}}))
        out = _checked(lessons, capsys, str(other / 'h.py'), for_user=['alice'])
        assert f"  ok  {self.NAME}: {script.resolve()}, run when a project of the lab starts\n" in out
        assert f"  ok  {self.NAME}, for the student 'alice': no_hints=true\n" in out
        assert not (lessons.directory / 'tools').exists()

    def test_the_lab_is_checked_as_its_file_and_its_directory_give_it(self, lessons, capsys):
        """The answer is told, not applied: the rest of the check is the one of the lab."""
        lessons.lab('h.py', f"\n{self.NAME} = 'adjust.py'\n")
        self.script(lessons, {'*': {'no_hints': True, 'max_hint_level': 0}})
        out = _checked(lessons, capsys, 'h.py', for_user=['alice'])
        assert "ok  hints: 3 question(s) with hints, 5 level(s) in all" in out
        assert "the hints of this lab are ignored" not in out and "max_hint_level = 0" not in out

    def test_students_named_for_a_lab_without_script(self, lessons, capsys):
        out = _checked(lessons, capsys, 'h.py', for_user=['alice'])
        assert f"  --  --for-user: this lab names no script ({self.NAME})\n" in out

    @pytest.mark.parametrize('text, fault', [
        ("import nothing_of_that_name\n", "cannot be loaded: ModuleNotFoundError"),
        ("x = 1\n", "defines no function adjust_parameters(context)"),
    ])
    def test_a_script_that_cannot_be_used_fails(self, lessons, capsys, text, fault):
        lessons.lab('h.py', f"\n{self.NAME} = 'adjust.py'\n")
        script = self.script(lessons, text=text)
        out, err = _check_failed(lessons, capsys, 'h.py')
        assert f"  FAIL  {self.NAME}: the script {script.resolve()} {fault}" in out
        assert "the script that adjusts the parameters of the lab cannot be used" in err

    def test_a_script_that_is_not_there_fails(self, lessons, capsys):
        lessons.lab('h.py', f"\n{self.NAME} = 'gone.py'\n")
        out, err = _check_failed(lessons, capsys, 'h.py')
        assert (f"  FAIL  {self.NAME}: the script {(lessons.directory / 'gone.py').resolve()} does not exist "
                f"(or is not a file)\n") in out

    def test_an_answer_that_cannot_be_used_fails(self, lessons, capsys):
        lessons.lab('h.py', f"\n{self.NAME} = 'adjust.py'\n")
        script = self.script(lessons, {'teacher': {'flavor': 'big'}})
        out, err = _check_failed(lessons, capsys, 'h.py')
        assert (f"  FAIL  {self.NAME}, for the caller: the script {script.resolve()}: flavor: the lab defines "
                f"no Flavor class\n") in out
        assert "the script that adjusts the parameters of the lab failed: no project of it would start" in err

    def test_the_fault_of_one_student_fails(self, lessons, capsys):
        """What the caller gets is fine, what bob would get is not: found before any student
        meets it."""
        lessons.lab('h.py', f"\n{self.NAME} = 'adjust.py'\n")
        script = self.script(lessons, {'bob': {'no_hints': 'yes'}})
        assert self.NAME in _checked(lessons, capsys, 'h.py', for_user=['alice'])
        out, err = _check_failed(lessons, capsys, 'h.py', for_user=['alice', 'bob', 'carol'])
        assert f"  ok  {self.NAME}, for the student 'alice': nothing adjusted\n" in out
        assert (f"  FAIL  {self.NAME}, for the student 'bob': the script {script.resolve()}: no_hints = 'yes': "
                f"true or false is expected\n") in out
        assert "'carol'" not in out and "no project of it would start" in err


class TestTheHighestLevelOfItsHints:
    """``max_hint_level`` of a lab: told with its hints; a value that is no level fails."""

    def test_nothing_is_said_without_it(self, lessons, capsys):
        assert params.max_hint_level_attribute not in _checked(lessons, capsys, 'h.py')

    @pytest.mark.parametrize('level, more', [(1, 1), (2, 1), (3, 0), (9, 0)])
    def test_a_cap(self, lessons, capsys, level, more):
        lessons.lab('h.py', f"\nmax_hint_level = {level}\n")
        out = _checked(lessons, capsys, 'h.py')
        assert (f"  ok  max_hint_level = {level}: the hints of a question are offered up to that level "
                f"({more} question(s) have more)\n") in out
        assert "ok  hints: 3 question(s) with hints, 5 level(s) in all" in out

    def test_no_level_at_all(self, lessons, capsys):
        lessons.lab('h.py', "\nmax_hint_level = 0\n")
        out = _checked(lessons, capsys, 'h.py')
        assert ("  ok  max_hint_level = 0: no level of the hints is offered to the students and none counts in "
                "the grading\n") in out

    def test_from_the_file_of_its_directory(self, lessons, capsys):
        lessons.titles({'h.py': {'max_hint_level': 2}})
        out = _checked(lessons, capsys, 'h.py')
        assert f"ok  max_hint_level = 2: overwritten by {lessons.file} (the lab file: unset)\n" in out
        assert "  ok  max_hint_level = 2: the hints of a question are offered up to that level" in out

    def test_a_lab_without_hints(self, lessons, capsys):
        lessons.lab('f.py', "\nmax_hint_level = 2\n")
        out = _checked(lessons, capsys, 'f.py')
        assert "  --  max_hint_level = 2 in a lab without hint(): there is nothing to cap\n" in out

    def test_a_lab_that_ignores_its_hints(self, lessons, capsys):
        """Nothing is offered anyway: one line, the one of `no_hints`."""
        lessons.lab('h.py', "\nmax_hint_level = 1\nno_hints = True\n")
        out = _checked(lessons, capsys, 'h.py')
        assert "the hints of this lab are ignored" in out and "max_hint_level = 1:" not in out

    @pytest.mark.parametrize('value', [-1, 1.5, '2', True])
    def test_a_value_that_is_no_level_fails(self, lessons, capsys, value):
        lessons.lab('h.py', f"\nmax_hint_level = {value!r}\n")
        out, err = _check_failed(lessons, capsys, 'h.py')
        assert f"  FAIL  max_hint_level = {value!r} of the lab: a whole number, 0 or more, is expected\n" in out
        assert "the max_hint_level attribute of the lab is not a number of levels" in err
