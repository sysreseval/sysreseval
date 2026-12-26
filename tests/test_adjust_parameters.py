"""The parameters a script of a lab adjusts when a project starts: the module
``SRE/adjust_parameters.py`` (where the script is, how it is loaded and asked, what its answer
may hold, what a project keeps of it and how that is set on a lab module again).  The commands
that use it are in ``tests/test_adjust_parameters_commands.py``."""
import ast
import datetime
import json
import os
import stat
import sys
import types
from dataclasses import FrozenInstanceError, dataclass
from pathlib import Path
from typing import Literal

import pytest

from SRE import adjust_parameters as A
from SRE import params, titles_settings
from SRE.adjust_parameters import AdjustError
from SRE.lib_sre import Flavor0

ATTRIBUTES = params.adjusted_attributes_keyword
FLAVOR = params.adjusted_flavor_keyword
SCRIPT = params.adjusted_script_keyword
NAME = params.adjust_parameters_attribute


@dataclass(slots=True)
class Flavor(Flavor0):
    size: Literal["small", "large"] = "small"
    clients: int = 1


Flavor.big = Flavor(size="large", clients=3)


def refused(call) -> str:
    """The text of the `AdjustError` *call* must raise."""
    with pytest.raises(AdjustError) as e:
        call()
    return str(e.value)


def lab(**attributes):
    """A stand-in for the module of a lab."""
    return types.SimpleNamespace(**attributes)


@pytest.fixture
def labs(tmp_path, monkeypatch):
    """A directory lab files are taken from, alone."""
    directory = tmp_path / 'labs'
    directory.mkdir()
    monkeypatch.setattr(params, 'authorized_src_dir', [str(directory)])
    return directory


def script(directory: Path, name='adjust.py', text="def adjust_parameters(context):\n    return None\n") -> Path:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def context(**changed) -> A.Context:
    values = dict(user='alice', lab='course/dhcp.py', lab_file='/labs/course/dhcp.py', origin=params.origin_local,
                  hostname='h01', privileged=False, debug_project=False, instructor_mode=False, exam=False,
                  restore=False, now=datetime.datetime(2026, 12, 26, 10, 0), attributes={}, flavor=None, module=None)
    values.update(changed)
    return A.Context(**values)


# -- the names -------------------------------------------------------------------------------------

class TestNames:
    def test_the_names_of_the_lab_file_and_of_the_project(self):
        assert (NAME, params.adjust_parameters_function) == ('adjust_parameters', 'adjust_parameters')
        assert params.adjusted_parameters_name == 'adjusted_parameters.json'
        assert (ATTRIBUTES, FLAVOR, SCRIPT) == ('attributes', 'flavor', 'script')
        assert params.archive_adjusted_parameters_keyword == 'adjusted_parameters'

    def test_the_file_of_a_project_is_in_its_private_directory(self, tmp_pub_dir):
        rln = '20261226100000@@@sre@dhcp.py@@@alice'
        assert params.adjusted_parameters_filename(rln) == (
            f"{params.private_lab_dir(rln)}/adjusted_parameters.json")

    def test_a_script_adjusts_what_a_titles_file_may_set_but_the_script(self):
        assert NAME in params.titles_attribute_kinds
        assert set(A.adjustable()) == set(params.titles_attribute_kinds) - {NAME}
        assert list(A.adjustable()) == [name for name in params.titles_attribute_kinds if name != NAME]

    def test_the_flavor_is_no_attribute(self):
        """The reserved key of an answer cannot be taken for an attribute of a lab."""
        assert FLAVOR not in params.titles_attribute_kinds

    def test_the_module_imports_params_and_the_reader_of_the_settings(self):
        """It is read by every command of a project: nothing else of ``SRE``."""
        tree = ast.parse(Path(A.__file__).read_text(encoding='utf-8'))
        ours = [node for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.level]
        assert [(node.module, [alias.name for alias in node.names]) for node in ours] == [
            (None, ['params', 'titles_settings'])]


# -- what a script is told -------------------------------------------------------------------------

class TestContext:
    def test_its_fields(self):
        assert [field for field in A.Context.__dataclass_fields__] == [
            'user', 'lab', 'lab_file', 'origin', 'hostname', 'privileged', 'debug_project', 'instructor_mode',
            'exam', 'restore', 'now', 'attributes', 'flavor', 'module']

    def test_a_script_cannot_change_it(self):
        told = context()
        with pytest.raises(FrozenInstanceError):
            told.user = 'bob'

    def test_the_attributes_of_the_lab_as_they_are(self):
        module = lab(no_hints=True, maximum_mark=10, hint_penalties=['20%', '30%'], title='A lab',
                     adjust_parameters='x.py', allow_save_restore=True)
        attributes = A.current_attributes(module)
        assert dict(attributes) == {'no_hints': True, 'maximum_mark': 10, 'hint_penalties': ['20%', '30%']}

    def test_they_are_read_only_and_copied(self):
        module = lab(hint_penalties=['20%', '30%'], no_hints=False)
        attributes = A.current_attributes(module)
        with pytest.raises(TypeError):
            attributes['no_hints'] = True
        attributes['hint_penalties'].append('40%')            # the script's own copy
        assert module.hint_penalties == ['20%', '30%']
        assert dict(A.current_attributes(lab())) == {}


# -- where the script is ---------------------------------------------------------------------------

class TestAnchored:
    """A name written in a titles.json is relative to the directory of that file."""

    def test_a_relative_name(self):
        assert A.anchored({NAME: 'tools/a.py', 'no_hints': True}, '/labs/course') == {
            NAME: '/labs/course/tools/a.py', 'no_hints': True}
        assert A.anchored({NAME: '../tools/a.py'}, '/labs/course') == {NAME: '/labs/tools/a.py'}

    def test_the_table_given_is_left_as_it_is(self):
        given = {NAME: 'a.py'}
        assert A.anchored(given, '/labs/course') == {NAME: '/labs/course/a.py'} and given == {NAME: 'a.py'}

    @pytest.mark.parametrize('value', ['/elsewhere/a.py', '', None, 3, ['a.py']])
    def test_what_is_left(self, value):
        """An absolute name, no script, and a value that is no name (told when it is checked)."""
        attributes = {NAME: value, 'no_hints': True}
        assert A.anchored(attributes, '/labs/course') is attributes

    def test_a_table_without_script(self):
        attributes = {'no_hints': True}
        assert A.anchored(attributes, '/labs/course') is attributes


class TestScriptPath:
    @pytest.mark.parametrize('value', [None, ''])
    def test_no_script(self, labs, value):
        assert A.script_path(value, str(labs)) is None

    def test_a_name_relative_to_the_directory_given(self, labs):
        path = script(labs / 'tools')
        (labs / 'course').mkdir()
        assert A.script_path('tools/adjust.py', str(labs)) == os.path.realpath(path)
        assert A.script_path('../tools/adjust.py', str(labs / 'course')) == os.path.realpath(path)

    def test_an_absolute_name(self, labs, tmp_path):
        path = script(labs)
        assert A.script_path(str(path), str(tmp_path / 'nowhere')) == os.path.realpath(path)

    @pytest.mark.parametrize('value, fault', [
        (3, 'the path of a Python script, or "" for none, is expected'),
        (['a.py'], 'the path of a Python script, or "" for none, is expected'),
        (True, 'the path of a Python script, or "" for none, is expected'),
        ('adjust', 'the path of a Python script (a name ending with .py), or "" for none, is expected'),
        ('adjust.py ', 'the path of a Python script (a name ending with .py), or "" for none, is expected'),
        (' adjust.py', 'the path of a Python script (a name ending with .py), or "" for none, is expected'),
        ('tools/.py', 'the path of a Python script (a name ending with .py), or "" for none, is expected'),
        ('a\0.py', 'the path of a Python script (a name ending with .py), or "" for none, is expected'),
    ])
    def test_a_value_that_names_no_script(self, labs, value, fault):
        script(labs)
        assert refused(lambda: A.script_path(value, str(labs))) == f"adjust_parameters = {value!r}: {fault}"

    def test_a_script_that_is_not_there(self, labs):
        missing = os.path.realpath(labs / 'missing.py')
        assert refused(lambda: A.script_path('missing.py', str(labs))) == (
            f"the script {missing} does not exist (or is not a file)")

    def test_a_directory_is_no_script(self, labs):
        (labs / 'dir.py').mkdir()
        assert 'does not exist (or is not a file)' in refused(lambda: A.script_path('dir.py', str(labs)))

    def test_a_script_outside_the_directories_of_the_labs(self, labs, tmp_path):
        outside = script(tmp_path / 'outside')
        assert refused(lambda: A.script_path(str(outside), str(labs))) == (
            f"the script {os.path.realpath(outside)} is not in a directory labs are taken from")
        assert 'is not in a directory labs are taken from' in refused(
            lambda: A.script_path('../outside/adjust.py', str(labs)))

    def test_a_link_to_a_script_outside_is_outside(self, labs, tmp_path):
        """The file is the one the link names: where the link is does not count."""
        outside = script(tmp_path / 'outside')
        (labs / 'inside.py').symlink_to(outside)
        assert refused(lambda: A.script_path('inside.py', str(labs))) == (
            f"the script {os.path.realpath(outside)} is not in a directory labs are taken from")

    def test_a_link_to_a_script_inside_is_the_script(self, labs, tmp_path):
        path = script(labs / 'tools')
        (labs / 'course').mkdir()
        (labs / 'course' / 'mine.py').symlink_to(path)
        assert A.script_path('mine.py', str(labs / 'course')) == os.path.realpath(path)

    def test_a_directory_of_the_labs_reached_through_a_link(self, tmp_path, monkeypatch):
        """The directories of the labs are compared with their links resolved too."""
        real = tmp_path / 'real'
        real.mkdir()
        (tmp_path / 'link').symlink_to(real)
        monkeypatch.setattr(params, 'authorized_src_dir', [str(tmp_path / 'link')])
        path = script(real)
        assert A.script_path(str(tmp_path / 'link' / 'adjust.py'), '/') == os.path.realpath(path)

    def test_the_directories_may_be_given(self, labs, tmp_path):
        outside = script(tmp_path / 'outside')
        assert A.script_path(str(outside), '/', authorized_dirs=[str(tmp_path / 'outside')]) == (
            os.path.realpath(outside))
        assert 'is not in a directory' in refused(
            lambda: A.script_path(str(script(labs)), '/', authorized_dirs=[str(tmp_path / 'outside')]))

    def test_a_directory_whose_name_starts_like_one_of_the_labs(self, labs, tmp_path):
        """`labs-old` is not under `labs`."""
        beside = script(tmp_path / 'labs-old')
        assert 'is not in a directory' in refused(lambda: A.script_path(str(beside), '/'))


class TestScriptOf:
    def test_a_lab_without_script(self, labs):
        assert A.script_of(lab(), str(labs / 'dhcp.py')) is None
        assert A.script_of(lab(adjust_parameters=''), str(labs / 'dhcp.py')) is None
        assert A.script_of(lab(adjust_parameters=None), str(labs / 'dhcp.py')) is None

    def test_a_name_relative_to_the_lab_file(self, labs):
        path = script(labs / 'shipped' / 'tools')
        (labs / 'shipped' / 'dhcp.py').write_text('')
        assert A.script_of(lab(adjust_parameters='tools/adjust.py'), str(labs / 'shipped' / 'dhcp.py')) == (
            os.path.realpath(path))

    def test_the_lab_file_reached_through_a_link(self, labs):
        """A lab linked in another directory means what its file wrote: the script is beside
        the file, not beside the link."""
        path = script(labs / 'shipped' / 'tools')
        (labs / 'shipped' / 'dhcp.py').write_text('')
        (labs / 'course').mkdir()
        (labs / 'course' / 'dhcp.py').symlink_to(labs / 'shipped' / 'dhcp.py')
        assert A.script_of(lab(adjust_parameters='tools/adjust.py'), str(labs / 'course' / 'dhcp.py')) == (
            os.path.realpath(path))

    def test_a_name_made_absolute_by_the_titles_file(self, labs):
        path = script(labs / 'course' / 'tools')
        (labs / 'shipped').mkdir()
        attributes = A.anchored({NAME: 'tools/adjust.py'}, str(labs / 'course'))
        assert A.script_of(lab(**attributes), str(labs / 'shipped' / 'dhcp.py')) == os.path.realpath(path)

    def test_a_faulty_name(self, labs):
        assert refused(lambda: A.script_of(lab(adjust_parameters=7), str(labs / 'dhcp.py'))).startswith(
            "adjust_parameters = 7: ")


# -- the script loaded and asked -------------------------------------------------------------------

class TestLoad:
    def test_the_function_of_the_script(self, labs):
        path = script(labs, text="def adjust_parameters(context):\n    return {'user': context.user}\n")
        function = A.load(str(path))
        assert function(context(user='bob')) == {'user': 'bob'}

    def test_the_script_is_no_module_of_the_process(self, labs):
        A.load(str(script(labs)))
        assert A.SCRIPT_MODULE_NAME not in sys.modules

    def test_each_load_runs_the_file_again(self, labs):
        path = script(labs, text="VALUE = 1\ndef adjust_parameters(context):\n    return {'value': VALUE}\n")
        assert A.load(str(path))(context()) == {'value': 1}
        path.write_text("VALUE = 2\ndef adjust_parameters(context):\n    return {'value': VALUE}\n")
        os.utime(path, (1, 1))                 # (nothing is taken from a cache by the time of the file)
        assert A.load(str(path))(context()) == {'value': 2}

    def test_a_script_that_is_no_python(self, labs):
        path = script(labs, text="def adjust_parameters(context)\n    return None\n")
        text = refused(lambda: A.load(str(path)))
        assert text.startswith(f"the script {path} cannot be loaded: SyntaxError: ")

    def test_a_script_that_fails_when_it_is_read(self, labs):
        path = script(labs, text="import os\n\nVALUE = {}['missing']\n")
        assert refused(lambda: A.load(str(os.path.realpath(path)))) == (
            f"the script {os.path.realpath(path)} cannot be loaded: KeyError: 'missing' (line 3)")

    @pytest.mark.parametrize('line', ["raise SystemExit(3)", "import sys\nsys.exit('no')"])
    def test_a_script_that_ends_the_program(self, labs, line):
        """The command goes on to its own refusal: nothing a script does ends it another way."""
        path = script(labs, text=line + "\n")
        assert refused(lambda: A.load(str(path))).startswith(f"the script {path} cannot be loaded: SystemExit: ")

    @pytest.mark.parametrize('text', ["", "def adjust(context):\n    return None\n", "adjust_parameters = {}\n",
                                      "adjust_parameters = None\n"])
    def test_a_script_without_the_function(self, labs, text):
        path = script(labs, text=text)
        assert refused(lambda: A.load(str(path))) == (
            f"the script {path} defines no function adjust_parameters(context)")

    def test_a_file_that_cannot_be_read(self, labs):
        assert refused(lambda: A.load(str(labs / 'missing.py'))).startswith(
            f"the script {labs / 'missing.py'} cannot be loaded: FileNotFoundError: ")


class TestAsk:
    def test_the_answer_as_it_comes(self, labs):
        path = script(labs, text="def adjust_parameters(context):\n    return ('anything', context.lab)\n")
        assert A.ask(A.load(str(path)), context(), str(path)) == ('anything', 'course/dhcp.py')

    def test_a_function_that_fails(self, labs):
        path = os.path.realpath(script(labs, text=(
            "def adjust_parameters(context):\n    table = {}\n    return table[context.user]\n")))
        assert refused(lambda: A.ask(A.load(path), context(), path)) == (
            f"the script {path} failed: KeyError: 'alice' (line 3)")

    def test_a_failure_in_what_the_function_calls(self, labs):
        """The line told is the one of the script, the last one the error went through."""
        path = os.path.realpath(script(labs, text=(
            "import json\n\ndef adjust_parameters(context):\n    return json.loads('{')\n")))
        text = refused(lambda: A.ask(A.load(path), context(), path))
        assert text.startswith(f"the script {path} failed: JSONDecodeError: ") and text.endswith(" (line 4)")

    def test_a_failure_in_another_function_of_the_script(self, labs):
        """Of the lines of the script the error went through, the one it comes from is told."""
        path = os.path.realpath(script(labs, text=(
            "def of(context):\n    return {}[context.user]\n\n\n"
            "def adjust_parameters(context):\n    return of(context)\n")))
        assert refused(lambda: A.ask(A.load(path), context(), path)) == (
            f"the script {path} failed: KeyError: 'alice' (line 2)")

    def test_a_function_that_ends_the_program(self, labs):
        path = script(labs, text="def adjust_parameters(context):\n    raise SystemExit(0)\n")
        assert refused(lambda: A.ask(A.load(str(path)), context(), str(path))).startswith(
            f"the script {path} failed: SystemExit: 0")

    def test_a_function_that_takes_no_context(self, labs):
        path = script(labs, text="def adjust_parameters():\n    return None\n")
        assert refused(lambda: A.ask(A.load(str(path)), context(), str(path))).startswith(
            f"the script {path} failed: TypeError: ")


# -- the answer ------------------------------------------------------------------------------------

class TestChecked:
    PATH = '/labs/adjust.py'

    def checked(self, answer, flavor_cls=Flavor):
        return A.checked(answer, flavor_cls, self.PATH)

    @pytest.mark.parametrize('answer', [None, {}])
    def test_nothing_adjusted(self, answer):
        assert self.checked(answer) == ({}, None, None)

    def test_attributes_of_each_kind(self):
        answer = {'no_hints': True, 'max_hint_level': 2, 'maximum_mark': 12.5, 'archive_dirs': ['/a', '/b'],
                  'hint_penalties': ['20%', '30%'], 'hint_transfer_period': '4h', 'delay_between_self_grade': 0}
        assert self.checked(answer) == (answer, None, None)

    def test_the_answer_is_copied(self):
        """What the script keeps of its table cannot change what was checked."""
        penalties = ['20%']
        answer = {'hint_penalties': penalties}
        attributes, _, _ = self.checked(answer)
        penalties.append('nonsense')
        answer['no_hints'] = 'x'
        assert attributes == {'hint_penalties': ['20%']}

    def test_tuples_are_read_as_lists(self):
        attributes, _, _ = self.checked({'archive_dirs': ('/a', '/b'), 'hint_penalties': ('20%', '30%')})
        assert attributes == {'archive_dirs': ['/a', '/b'], 'hint_penalties': ['20%', '30%']}

    @pytest.mark.parametrize('answer', [[], 'no_hints', 3, True, [('no_hints', True)], ('no_hints',)])
    def test_an_answer_that_is_no_table(self, answer):
        assert refused(lambda: self.checked(answer)) == (
            f"the script {self.PATH} returned {answer!r}: a table {{attribute: value}}, or None, is expected")

    def test_a_name_a_script_may_not_adjust(self):
        text = refused(lambda: self.checked({'allow_save_restore': True}))
        assert text == (f"the script {self.PATH}: 'allow_save_restore' is not a parameter a script may adjust "
                        f"(one of {', '.join(sorted(A.adjustable()))}, or flavor)")

    def test_a_script_does_not_name_another_script(self):
        assert "'adjust_parameters' is not a parameter a script may adjust" in refused(
            lambda: self.checked({'adjust_parameters': 'other.py'}))
        assert 'adjust_parameters, ' not in refused(lambda: self.checked({'adjust_parameters': ''}))

    def test_a_name_that_is_no_name(self):
        assert refused(lambda: self.checked({3: True})) == (
            f"the script {self.PATH}: 3 is not the name of an attribute")

    @pytest.mark.parametrize('name, value, fault', [
        ('no_hints', 1, "no_hints = 1: true or false is expected"),
        ('no_hints', 'yes', "no_hints = 'yes': true or false is expected"),
        ('max_hint_level', -1, "max_hint_level = -1: a whole number, 0 or more, is expected"),
        ('max_hint_level', 1.5, "max_hint_level = 1.5: a whole number, 0 or more, is expected"),
        ('max_hint_level', True, "max_hint_level = True: a whole number, 0 or more, is expected"),
        ('max_hint_level', None, "max_hint_level = None: a whole number, 0 or more, is expected"),
        ('maximum_mark', 0, "maximum_mark = 0: a number above 0 is expected"),
        ('archive_dirs', '/a', "archive_dirs = '/a': a list of non-empty strings is expected"),
    ])
    def test_a_value_that_is_not_of_its_kind(self, name, value, fault):
        assert refused(lambda: self.checked({name: value})) == f"the script {self.PATH}: {fault}"

    def test_the_faults_are_those_of_a_titles_file(self):
        for name, value in (('hint_penalties', ['20']), ('hint_transfer_period', 'soon'), ('no_hints', None)):
            assert refused(lambda: self.checked({name: value})) == (
                f"the script {self.PATH}: {titles_settings.attribute_fault(name, value)}")

    def test_nothing_of_a_faulty_answer_is_kept(self):
        with pytest.raises(AdjustError):
            self.checked({'no_hints': True, 'maximum_mark': -3})

    # -- the flavor

    def test_a_preset_by_its_name(self):
        attributes, value, built = self.checked({'flavor': 'big', 'no_hints': True})
        assert (attributes, value) == ({'no_hints': True}, 'big')
        assert built == (Flavor.big, 'big')

    def test_field_values(self):
        attributes, value, built = self.checked({'flavor': {'size': 'large'}})
        assert (attributes, value) == ({}, {'size': 'large'})
        assert built == (Flavor(size='large', clients=1), None)

    def test_an_empty_table_is_the_default_flavor(self):
        assert self.checked({'flavor': {}}) == ({}, {}, (Flavor(), None))

    def test_no_flavor(self):
        assert self.checked({'flavor': None, 'no_hints': True}) == ({'no_hints': True}, None, None)

    def test_the_table_of_the_script_is_left_as_it_is(self):
        answer = {'flavor': 'big', 'no_hints': True}
        self.checked(answer)
        assert answer == {'flavor': 'big', 'no_hints': True}

    @pytest.mark.parametrize('value, fault', [
        (3, "3 is neither the name of a preset nor a table of field values"),
        ('  ', "the name of a preset is empty"),
        ({'size': ['large']}, "size = ['large']: a string, a number, true or false is expected"),
        ('nothing', "the Flavor of the lab has no preset named 'nothing'"),
        ({'colour': 'red'}, "colour: not a field of the Flavor of the lab (its fields: size, clients)"),
        ({'size': 'medium'}, "size = 'medium': one of 'small', 'large' is expected"),
        ({'clients': '2'}, "clients = '2': a whole number is expected"),
    ])
    def test_a_flavor_the_lab_does_not_take(self, value, fault):
        assert refused(lambda: self.checked({'flavor': value})) == f"the script {self.PATH}: flavor: {fault}"

    def test_a_flavor_for_a_lab_without_one(self):
        assert refused(lambda: self.checked({'flavor': 'big'}, flavor_cls=None)) == (
            f"the script {self.PATH}: flavor: the lab defines no Flavor class")

    def test_a_faulty_attribute_is_told_before_the_flavor_is_built(self):
        assert 'no_hints' in refused(lambda: self.checked({'flavor': 'nothing', 'no_hints': 3}))


# -- what a project keeps --------------------------------------------------------------------------

class TestRecord:
    def test_nothing_to_keep(self):
        assert A.record({}, None, '/labs/a.py') is None

    def test_the_attributes_the_flavor_and_the_script(self):
        assert A.record({'no_hints': True}, 'big', '/labs/a.py') == {
            ATTRIBUTES: {'no_hints': True}, FLAVOR: 'big', SCRIPT: '/labs/a.py'}

    def test_without_flavor(self):
        assert A.record({'no_hints': True}, None, '/labs/a.py') == {
            ATTRIBUTES: {'no_hints': True}, SCRIPT: '/labs/a.py'}

    def test_a_flavor_alone(self):
        assert A.record({}, {}, '/labs/a.py') == {ATTRIBUTES: {}, FLAVOR: {}, SCRIPT: '/labs/a.py'}
        assert A.record({}, {'size': 'large'}, None) == {ATTRIBUTES: {}, FLAVOR: {'size': 'large'}}

    def test_the_attributes_are_copied(self):
        attributes = {'no_hints': True}
        kept = A.record(attributes, None, None)
        attributes['no_hints'] = False
        assert kept == {ATTRIBUTES: {'no_hints': True}}


class TestClean:
    def test_a_record_as_it_was_written(self):
        kept = {ATTRIBUTES: {'no_hints': True, 'hint_penalties': ['20%']}, FLAVOR: 'big', SCRIPT: '/labs/a.py'}
        assert A.clean(kept) == kept

    def test_any_other_key_is_dropped(self):
        assert A.clean({ATTRIBUTES: {'no_hints': True}, 'title': 'x', 'more': {'no_hints': False}}) == {
            ATTRIBUTES: {'no_hints': True}}

    def test_a_record_without_attributes(self):
        assert A.clean({FLAVOR: {'size': 'large'}}) == {ATTRIBUTES: {}, FLAVOR: {'size': 'large'}}
        assert A.clean({}) == {ATTRIBUTES: {}}

    def test_the_arrays_of_an_archive(self):
        """An archive gives its arrays back as tuples."""
        assert A.clean({ATTRIBUTES: {'archive_dirs': ('/a',), 'hint_penalties': ('20%', '30%')}}) == {
            ATTRIBUTES: {'archive_dirs': ['/a'], 'hint_penalties': ['20%', '30%']}}

    @pytest.mark.parametrize('raw, fault', [
        ([], "[] is not a table"),
        ('x', "'x' is not a table"),
        (None, "None is not a table"),
        ({ATTRIBUTES: ['no_hints']}, "attributes: ['no_hints'] is not a table"),
        ({ATTRIBUTES: {'no_hints': 'x'}}, "no_hints = 'x': true or false is expected"),
        ({ATTRIBUTES: {NAME: 'a.py'}},
         f"'adjust_parameters' is not a parameter a script may adjust "
         f"(one of {', '.join(sorted(A.adjustable()))}, or flavor)"),
        ({ATTRIBUTES: {}, FLAVOR: 3}, "flavor: 3 is neither the name of a preset nor a table of field values"),
        ({ATTRIBUTES: {}, SCRIPT: 3}, "script: 3 is not a name"),
    ])
    def test_a_faulty_record(self, raw, fault):
        assert refused(lambda: A.clean(raw)) == f"the adjusted parameters: {fault}"
        assert refused(lambda: A.clean(raw, 'the file')) == f"the file: {fault}"


class TestTheFileOfAProject:
    KEPT = {ATTRIBUTES: {'no_hints': True, 'max_hint_level': 1}, FLAVOR: {'size': 'large'}, SCRIPT: '/labs/é.py'}

    def test_written_then_read(self, tmp_path):
        path = tmp_path / 'adjusted_parameters.json'
        A.write(path, self.KEPT)
        assert A.read(path) == self.KEPT
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    def test_the_mode_whatever_the_umask(self, tmp_path):
        before = os.umask(0)
        try:
            A.write(tmp_path / 'a.json', self.KEPT)
        finally:
            os.umask(before)
        assert stat.S_IMODE((tmp_path / 'a.json').stat().st_mode) == 0o600

    def test_the_text_of_the_file(self, tmp_path):
        """One JSON document on a line, its keys in order, the letters as they are."""
        path = tmp_path / 'a.json'
        A.write(path, self.KEPT)
        assert path.read_text(encoding='utf-8') == (
            '{"attributes": {"max_hint_level": 1, "no_hints": true}, "flavor": {"size": "large"}, '
            '"script": "/labs/é.py"}\n')

    def test_a_file_that_is_there_is_not_replaced(self, tmp_path):
        path = tmp_path / 'a.json'
        path.write_text('before')
        with pytest.raises(FileExistsError):
            A.write(path, self.KEPT)
        assert path.read_text() == 'before'

    def test_nothing_is_written_through_a_link(self, tmp_path):
        target = tmp_path / 'target'
        (tmp_path / 'a.json').symlink_to(target)
        with pytest.raises(OSError):
            A.write(tmp_path / 'a.json', self.KEPT)
        assert not target.exists()

    def test_a_project_without_the_file(self, tmp_path):
        assert A.read(tmp_path / 'missing.json') is None

    def test_a_link_is_not_followed(self, tmp_path):
        target = tmp_path / 'target'
        A.write(target, self.KEPT)
        (tmp_path / 'a.json').symlink_to(target)
        assert refused(lambda: A.read(tmp_path / 'a.json')).startswith(f"{tmp_path / 'a.json'} cannot be read (")

    def test_a_fifo_is_not_waited_for(self, tmp_path):
        os.mkfifo(tmp_path / 'a.json')
        assert refused(lambda: A.read(tmp_path / 'a.json')) == f"{tmp_path / 'a.json'} is not a file"

    def test_a_directory(self, tmp_path):
        (tmp_path / 'a.json').mkdir()
        assert refused(lambda: A.read(tmp_path / 'a.json')) == f"{tmp_path / 'a.json'} is not a file"

    def test_a_file_that_cannot_be_opened(self, tmp_path, monkeypatch):
        def no_open(path, flags, *more):
            raise PermissionError(13, 'Permission denied')
        monkeypatch.setattr(A.os, 'open', no_open)
        assert refused(lambda: A.read(tmp_path / 'a.json')) == f"{tmp_path / 'a.json'} cannot be read (Permission denied)"

    def test_the_flags_the_file_is_opened_with(self, tmp_path, monkeypatch):
        seen = []
        real = os.open

        def spy(path, flags, *more):
            seen.append(flags)
            return real(path, flags, *more)
        A.write(tmp_path / 'a.json', self.KEPT)
        monkeypatch.setattr(A.os, 'open', spy)
        A.read(tmp_path / 'a.json')
        (flags,) = seen
        assert flags & os.O_NOFOLLOW and flags & os.O_NONBLOCK and flags & os.O_ACCMODE == os.O_RDONLY

    def test_a_file_at_the_limit_and_one_byte_more(self, tmp_path):
        limit = params.adjusted_parameters_max_size
        head = '{"attributes": {}, "script": "'
        (tmp_path / 'a.json').write_text(head + 'x' * (limit - len(head) - 2) + '"}')
        assert (tmp_path / 'a.json').stat().st_size == limit
        assert A.read(tmp_path / 'a.json')[ATTRIBUTES] == {}
        (tmp_path / 'b.json').write_text(head + 'x' * (limit - len(head) - 1) + '"}')
        assert refused(lambda: A.read(tmp_path / 'b.json')) == (
            f"{tmp_path / 'b.json'} holds more than {limit} bytes")

    def test_no_more_than_the_limit_is_read(self, tmp_path, monkeypatch):
        (tmp_path / 'a.json').write_bytes(b' ' * (4 * params.adjusted_parameters_max_size))
        asked = []
        real = os.read

        def spy(fd, size):
            asked.append(size)
            return real(fd, size)
        monkeypatch.setattr(A.os, 'read', spy)
        with pytest.raises(AdjustError):
            A.read(tmp_path / 'a.json')
        assert sum(asked) <= params.adjusted_parameters_max_size + 1

    @pytest.mark.parametrize('content', [b'', b'{', b'\xff\xfe{}', b'not json'])
    def test_a_file_that_is_no_json(self, tmp_path, content):
        (tmp_path / 'a.json').write_bytes(content)
        assert refused(lambda: A.read(tmp_path / 'a.json')).startswith(
            f"{tmp_path / 'a.json'} is not a JSON document (")

    @pytest.mark.parametrize('content, fault', [
        ('[]', "[] is not a table"),
        ('{"attributes": {"no_hints": 1}}', "no_hints = 1: true or false is expected"),
        ('{"attributes": {"allow_save_restore": true}}', "'allow_save_restore' is not a parameter"),
    ])
    def test_a_file_whose_content_is_faulty(self, tmp_path, content, fault):
        (tmp_path / 'a.json').write_text(content)
        assert refused(lambda: A.read(tmp_path / 'a.json')).startswith(f"{tmp_path / 'a.json'}: {fault}")

    def test_no_descriptor_is_left_open(self, tmp_path):
        A.write(tmp_path / 'a.json', self.KEPT)
        os.mkfifo(tmp_path / 'fifo')
        (tmp_path / 'bad.json').write_text('{')
        before = set(os.listdir('/dev/fd'))
        A.read(tmp_path / 'a.json')
        for name in ('fifo', 'bad.json', 'missing'):
            try:
                A.read(tmp_path / name)
            except AdjustError:
                pass
        assert set(os.listdir('/dev/fd')) == before


class TestOfArchive:
    def test_an_archive_without_the_key(self):
        assert A.of_archive({'grade_list': []}) is None
        assert A.of_archive({params.archive_adjusted_parameters_keyword: None}) is None

    def test_the_record_of_the_archive(self):
        archive = {params.archive_adjusted_parameters_keyword: {
            ATTRIBUTES: {'hint_penalties': ('20%', '30%'), 'no_hints': False}, FLAVOR: 'big', SCRIPT: '/labs/a.py'}}
        assert A.of_archive(archive) == {
            ATTRIBUTES: {'hint_penalties': ['20%', '30%'], 'no_hints': False}, FLAVOR: 'big', SCRIPT: '/labs/a.py'}

    def test_a_faulty_record(self):
        archive = {params.archive_adjusted_parameters_keyword: {ATTRIBUTES: {'no_hints': 'x'}}}
        assert refused(lambda: A.of_archive(archive)) == (
            "the adjusted parameters of the archive: no_hints = 'x': true or false is expected")
        assert refused(lambda: A.of_archive({params.archive_adjusted_parameters_keyword: 'x'}, 'here')) == (
            "here: 'x' is not a table")


# -- set on the module of a lab --------------------------------------------------------------------

class TestApply:
    def test_the_attributes_are_set(self):
        module = lab(no_hints=False, title='A lab')
        changes = A.apply(module, {ATTRIBUTES: {'no_hints': True, 'max_hint_level': 2}, FLAVOR: 'big'})
        assert (module.no_hints, module.max_hint_level, module.title) == (True, 2, 'A lab')
        assert changes == {'no_hints': (False, True), 'max_hint_level': (titles_settings.UNSET, 2)}
        assert not hasattr(module, 'flavor') and not hasattr(module, 'attributes')

    @pytest.mark.parametrize('kept', [None, {}, {ATTRIBUTES: {}}, {FLAVOR: 'big'}])
    def test_nothing_to_set(self, kept):
        module = lab(no_hints=False)
        assert A.apply(module, kept) == {} and vars(module) == {'no_hints': False}

    def test_the_attributes_of_a_record(self):
        assert A.attributes_of(None) == {} and A.attributes_of({FLAVOR: 'big'}) == {}
        kept = {ATTRIBUTES: {'no_hints': True}}
        attributes = A.attributes_of(kept)
        attributes['no_hints'] = False
        assert kept == {ATTRIBUTES: {'no_hints': True}}


class TestApplied:
    """One module for the archives of several projects: each graded with its own parameters."""

    def test_one_record_after_the_other(self):
        module = lab(no_hints=False, maximum_mark=20)
        setting = A.Applied(module)
        assert setting.set({ATTRIBUTES: {'no_hints': True, 'max_hint_level': 1}}) == {
            'no_hints': (False, True), 'max_hint_level': (titles_settings.UNSET, 1)}
        assert vars(module) == {'no_hints': True, 'maximum_mark': 20, 'max_hint_level': 1}
        # the next record starts from the module of before, not from the first record
        setting.set({ATTRIBUTES: {'maximum_mark': 10}})
        assert vars(module) == {'no_hints': False, 'maximum_mark': 10}
        setting.set(None)
        assert vars(module) == {'no_hints': False, 'maximum_mark': 20}

    def test_undone(self):
        module = lab(no_hints=False)
        setting = A.Applied(module)
        setting.set({ATTRIBUTES: {'no_hints': True, 'max_hint_level': 0}})
        setting.undo()
        assert vars(module) == {'no_hints': False}
        setting.undo()                                    # (twice changes nothing)
        assert vars(module) == {'no_hints': False}

    def test_an_attribute_the_grading_removed_meanwhile(self):
        module = lab()
        setting = A.Applied(module)
        setting.set({ATTRIBUTES: {'max_hint_level': 0}})
        del module.max_hint_level
        setting.undo()
        assert vars(module) == {}

    def test_for_the_time_of_a_block(self):
        module = lab(no_hints=False)
        with A.applied(module, {ATTRIBUTES: {'no_hints': True}}) as changes:
            assert module.no_hints is True and changes == {'no_hints': (False, True)}
        assert module.no_hints is False

    def test_the_module_is_put_back_after_an_error(self):
        module = lab(no_hints=False)
        with pytest.raises(RuntimeError):
            with A.applied(module, {ATTRIBUTES: {'no_hints': True, 'max_hint_level': 3}}):
                raise RuntimeError('grading failed')
        assert vars(module) == {'no_hints': False}


# -- on one line -----------------------------------------------------------------------------------

class TestAsText:
    @pytest.mark.parametrize('kept', [None, {}])
    def test_nothing(self, kept):
        assert A.as_text(kept) == ''

    def test_the_attributes_in_the_order_of_their_names_then_the_flavor(self):
        kept = {ATTRIBUTES: {'no_mark_on_self_grade': False, 'max_hint_level': 1, 'hint_penalties': ['20%', '30%'],
                             'hint_transfer_period': '4h'},
                FLAVOR: {'size': 'large', 'clients': 2}, SCRIPT: '/labs/a.py'}
        assert A.as_text(kept) == ('hint_penalties=["20%", "30%"]; hint_transfer_period="4h"; max_hint_level=1; '
                                   'no_mark_on_self_grade=false; flavor={"clients": 2, "size": "large"}')

    def test_a_preset_and_no_attribute(self):
        assert A.as_text({ATTRIBUTES: {}, FLAVOR: 'big'}) == 'flavor="big"'

    def test_letters_as_they_are(self):
        assert A.as_text({ATTRIBUTES: {'archive_dirs': ['/données']}}) == 'archive_dirs=["/données"]'

    def test_the_script_is_not_told(self):
        assert A.as_text({ATTRIBUTES: {'no_hints': True}, SCRIPT: '/labs/a.py'}) == 'no_hints=true'

    def test_what_is_written_reads_back_as_json(self):
        text = A.as_text({ATTRIBUTES: {'hint_penalties': {'self': ['20%'], 'exo': ['1']}}})
        assert json.loads(text.split('=', 1)[1]) == {'self': ['20%'], 'exo': ['1']}


# -- the example shipped with the labs --------------------------------------------------------------

SHIPPED_EXAMPLE = Path(__file__).parent.parent / 'lab' / 'sre' / '_HIDDEN_tools' / 'hints_by_year.py'


class Directory:
    """A stand-in for ``ldap3.Connection``: it finds the entries it was given, or fails, and notes
    what it was asked."""

    def __init__(self, departments=None, error=None):
        """*departments*: ``{login: [values of departmentNumber]}``."""
        self.departments, self.error = departments or {}, error
        self.connections, self.searches, self.entries = [], [], []

    def __call__(self, server, **options):
        self.connections.append((server, options))
        if self.error is not None:
            raise self.error
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def search(self, base, ldap_filter, attributes):
        self.searches.append((base, ldap_filter, attributes))
        self.entries = [{'departmentNumber': types.SimpleNamespace(values=values)}
                        for login, values in self.departments.items() if ldap_filter == f"(uid={login})"]
        return bool(self.entries)


class TestTheShippedExample:
    """``lab/sre/_HIDDEN_tools/hints_by_year.py``: the levels of the hints by the year of the
    student, read in a directory."""

    @pytest.fixture
    def example(self, monkeypatch):
        """``example(directory)`` is the function of the script, asking *directory*."""
        ldap3 = pytest.importorskip('ldap3')
        if not os.access(SHIPPED_EXAMPLE, os.R_OK):
            pytest.skip(f"{SHIPPED_EXAMPLE} cannot be read")

        def asking(directory):
            monkeypatch.setattr(ldap3, 'Connection', directory)
            return A.load(str(SHIPPED_EXAMPLE))
        return asking

    @pytest.mark.parametrize('values, level', [
        (['1A'], 2), (['1.A'], 2), (['1B', '2A'], 2),
        (['2A'], 1), (['2.3'], 1),
        (['3A'], None), (['G12'], None), (['A1'], None), (['1'], None), ([''], None), ([], None)])
    def test_the_level_of_each_year(self, example, values, level):
        answer = example(Directory({'alice': values}))(context())
        assert answer == (None if level is None else {'max_hint_level': level})
        assert A.checked(answer, None, str(SHIPPED_EXAMPLE)) == (answer or {}, None, None)

    def test_a_login_the_directory_does_not_know(self, example):
        assert example(Directory({'bob': ['1A']}))(context()) is None

    def test_a_directory_that_does_not_answer(self, example):
        from ldap3.core.exceptions import LDAPSocketOpenError
        directory = Directory({'alice': ['1A']}, error=LDAPSocketOpenError('no answer'))
        assert example(directory)(context()) is None and len(directory.connections) == 1

    def test_another_error_is_not_hidden(self, example):
        """A fault of the script refuses the start: it is not taken for a directory that is down."""
        function = example(Directory(error=KeyError('oops')))
        assert 'KeyError' in refused(lambda: A.ask(function, context(), str(SHIPPED_EXAMPLE)))

    @pytest.mark.parametrize('told', [{'privileged': True}, {'debug_project': True}])
    def test_the_project_of_an_instructor(self, example, told):
        directory = Directory({'alice': ['1A']})
        assert example(directory)(context(**told)) is None and directory.connections == []

    def test_what_the_directory_is_asked(self, example):
        """The login is escaped; the certificate of the server is verified; no wait without end."""
        import ssl
        directory = Directory()
        function = example(directory)
        assert function(context(user='a*)(uid=b')) is None
        settings = function.__globals__
        assert directory.searches == [(settings['SEARCH_BASE'], r'(uid=a\2a\29\28uid=b)', ['departmentNumber'])]
        (server, options), = directory.connections
        assert server.ssl and server.tls.validate == ssl.CERT_REQUIRED
        assert server.connect_timeout == options['receive_timeout'] == settings['TIMEOUT'] > 0

    def test_the_students_do_not_see_it_in_the_list_of_labs(self):
        assert any(affix in SHIPPED_EXAMPLE.parent.name for affix in params.exam_only_affix)
