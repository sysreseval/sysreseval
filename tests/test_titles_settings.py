"""The flavor and the attributes a ``titles.json`` gives to the labs of its directory: the pure
reader of the two options (``SRE/titles_settings.py``), which imports ``params`` alone and never
opens a file.  The commands that use it are in ``tests/test_titles_settings_commands.py``."""
import ast
import math
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import pytest

from SRE import params, titles_settings
from SRE.lib_sre import Flavor0
from SRE.titles_settings import (UNSET, SettingsError, apply, attribute_fault, attributes_of, build_flavor,
                                 entry_of, flavor_of, problems)

FLAVORS = params.titles_flavors_key
ATTRIBUTES = params.titles_attributes_key
ALL = params.titles_all_labs_key


def refused(call) -> str:
    """The text of the `SettingsError` *call* must raise."""
    with pytest.raises(SettingsError) as e:
        call()
    return str(e.value)


# -- the names of the options ----------------------------------------------------------------------

class TestNames:
    def test_the_keys_of_the_file(self):
        assert (FLAVORS, ATTRIBUTES, ALL) == ("@flavors", "@attributes", "*")

    def test_they_are_options_and_none_that_make_titles_computes(self):
        """A key that starts with ``@`` is no lab of the list; one that ``sre make-titles``
        computes would be written again at each run."""
        from SRE.command.make_titles import _COMPUTED_OPTIONS
        for key in (FLAVORS, ATTRIBUTES):
            assert key.startswith('@')
            assert key not in _COMPUTED_OPTIONS

    def test_the_module_imports_params_and_the_grammar_of_the_hint_penalties(self):
        """It is read by every command before the lab code: nothing of the rest of ``SRE`` but
        the module that reads the penalties of the hints, which imports ``params`` alone, the one
        that reads the messages of the hints, which imports that one and the module of the
        fragments (``params`` alone too), and the one that reads a period, which imports
        nothing of ``SRE``."""
        def ours(name):
            tree = ast.parse((Path(titles_settings.__file__).parent / name).read_text(encoding='utf-8'))
            return [(node.module, [alias.name for alias in node.names])
                    for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.level]
        assert ours('titles_settings.py') == [(None, ['hint_messages', 'hint_penalties', 'params', 'periods'])]
        assert ours('hint_penalties.py') == [(None, ['params'])]
        assert ours('hint_messages.py') == [(None, ['hint_penalties', 'params']),
                                            ('instructor_text', ['has_instructor', 'strip_instructor'])]
        assert ours('instructor_text.py') == [(None, ['params'])]
        periods = ast.parse((Path(titles_settings.__file__).parent / 'periods.py').read_text(encoding='utf-8'))
        assert [node for node in ast.walk(periods) if isinstance(node, ast.ImportFrom)] == []
        assert sorted(alias.name for node in ast.walk(periods) if isinstance(node, ast.Import)
                      for alias in node.names) == ['math', 're']

    def test_the_attributes_that_may_be_set(self):
        kinds = params.titles_attribute_kinds
        assert {name for name, kind in kinds.items() if kind == params.titles_attribute_bool} == {
            'no_hints', 'no_mark_on_self_grade', 'allow_self_grade', 'hide_potential_penalty_grades_in_self_grade',
            'eval_before_exit', 'display_marks_in_auto_evaluations', 'use_numerical_marks', 'allow_user_states',
            'flavor_form_at_startup', 'show_link_states', 'export_kathara_project', 'export_schema_pdf',
            'disable_local_run', 'hint_penalties_by_order'}
        assert {name for name, kind in kinds.items() if kind == params.titles_attribute_count} == {
            'delay_between_self_grade', 'max_self_grades_in_exam', 'eval_interval_without_exam_mode',
            'max_hint_level'}
        assert {name for name, kind in kinds.items() if kind == params.titles_attribute_positive} == {'maximum_mark'}
        assert {name for name, kind in kinds.items() if kind == params.titles_attribute_strings} == {'archive_dirs'}
        assert {name for name, kind in kinds.items() if kind == params.titles_attribute_hint_penalties} == {
            'hint_penalties'}
        assert {name for name, kind in kinds.items() if kind == params.titles_attribute_hint_messages} == {
            'hint_messages'}
        assert {name for name, kind in kinds.items() if kind == params.titles_attribute_period} == {
            'hint_transfer_period'}
        assert {name for name, kind in kinds.items() if kind == params.titles_attribute_script} == {
            'adjust_parameters'}
        assert len(kinds) == 24

    def test_the_names_of_the_attributes_that_have_a_constant(self):
        for name in (params.no_hints_attribute, params.show_link_states_attribute,
                     params.disable_local_run_attribute, params.max_self_grades_in_exam_attribute,
                     params.hint_penalties_attribute, params.hint_penalties_by_order_attribute,
                     params.max_hint_level_attribute, params.adjust_parameters_attribute,
                     params.hint_messages_attribute):
            assert name in params.titles_attribute_kinds

    @pytest.mark.parametrize('name', ['allow_save_restore', 'shared_path', 'record_sessions', 'title',
                                      'container_engines', 'weight', 'default_language', 'exam_only'])
    def test_what_may_not_be_set(self, name):
        assert name not in params.titles_attribute_kinds


# -- which entry speaks of a lab -------------------------------------------------------------------

class TestEntryOf:
    @pytest.mark.parametrize('lab_name, expected', [
        ('sre@dhcp.py', ('/opt/sre/lab/sre', 'dhcp.py')),
        ('dhcp.py', ('/opt/sre/lab', 'dhcp.py')),
        ('em@cours1@static_routing.py', ('/opt/sre/lab/em/cours1', 'static_routing.py')),
        ('sre@tp_dir', ('/opt/sre/lab/sre', 'tp_dir')),
        ('sre@tp_dir@srelab.py', ('/opt/sre/lab/sre', 'tp_dir')),
        ('@home@me@labs@x.py', ('/home/me/labs', 'x.py')),
        ('@home@me@labs@tp@srelab.py', ('/home/me/labs', 'tp')),
        ('@home@me@labs@tp@', ('/home/me/labs', 'tp')),
    ])
    def test_the_directory_and_the_name(self, lab_name, expected):
        assert entry_of(lab_name, '/opt/sre/lab') == expected

    def test_a_relative_name_follows_the_lab_directory(self):
        assert entry_of('sre@dhcp.py', '/var/lib/sre/lab') == ('/var/lib/sre/lab/sre', 'dhcp.py')

    def test_no_link_is_resolved(self, tmp_path):
        """A course directory that links a lab of another one is the directory of that lab."""
        shipped = tmp_path / 'lab' / 'sre'
        course = tmp_path / 'lab' / 'course'
        shipped.mkdir(parents=True)
        course.mkdir()
        (shipped / 'x.py').write_text('')
        (course / 'x.py').symlink_to(shipped / 'x.py')
        assert entry_of('course@x.py', str(tmp_path / 'lab')) == (str(course), 'x.py')
        assert entry_of(str(course / 'x.py').replace('/', '@'), '/elsewhere') == (str(course), 'x.py')


# -- attributes ------------------------------------------------------------------------------------

GOOD = [
    ('no_hints', True), ('no_hints', False), ('no_mark_on_self_grade', False), ('allow_self_grade', True),
    ('delay_between_self_grade', 0), ('delay_between_self_grade', 120), ('max_self_grades_in_exam', 3),
    ('eval_interval_without_exam_mode', 60), ('maximum_mark', 20), ('maximum_mark', 0.5), ('maximum_mark', 10.0),
    ('archive_dirs', []), ('archive_dirs', ['/a', '/b@@@day']),
    ('hint_transfer_period', 0), ('hint_transfer_period', 3600), ('hint_transfer_period', '4h'),
    ('hint_transfer_period', '30m'), ('hint_transfer_period', 'infinity'), ('hint_transfer_period', 0.5),
    ('max_hint_level', 0), ('max_hint_level', 2),
    ('adjust_parameters', ''), ('adjust_parameters', 'adjust.py'), ('adjust_parameters', '../tools/by group.py'),
    ('adjust_parameters', '/opt/sre/lab/tools/a.py'),
    ('hint_messages', "This hint costs {penalty}."), ('hint_messages', ""), ('hint_messages', []),
    ('hint_messages', ["First: {penalty}.", {"en": "Then {penalty}.", "fr": "Puis {penalty}."}, ""]),
    ('hint_messages', {"en": "This hint costs {penalty}.", "fr": "Cet indice coûte {penalty}."}),
]

A_PERIOD = 'a number of seconds, "90s", "30m", "4h", "2d" or "infinity" is expected'
SOME_MESSAGES = ('a text, or a list of texts (one per level of hints), is expected, a text being a string or a '
                 'table {language: string}')
NO_SCRIPT = 'the path of a Python script, or "" for none, is expected'
NO_SCRIPT_NAME = 'the path of a Python script (a name ending with .py), or "" for none, is expected'

BAD = [
    ('no_hints', 1, "true or false is expected"),
    ('no_hints', 0, "true or false is expected"),
    ('no_hints', 'true', "true or false is expected"),
    ('no_hints', None, "true or false is expected"),
    ('delay_between_self_grade', -1, "a whole number, 0 or more, is expected"),
    ('delay_between_self_grade', 1.0, "a whole number, 0 or more, is expected"),
    ('delay_between_self_grade', True, "a whole number, 0 or more, is expected"),
    ('delay_between_self_grade', '10', "a whole number, 0 or more, is expected"),
    ('maximum_mark', 0, "a number above 0 is expected"),
    ('maximum_mark', -20, "a number above 0 is expected"),
    ('maximum_mark', True, "a number above 0 is expected"),
    ('maximum_mark', '20', "a number above 0 is expected"),
    ('maximum_mark', math.inf, "a number above 0 is expected"),
    ('maximum_mark', math.nan, "a number above 0 is expected"),
    ('archive_dirs', '/a', "a list of non-empty strings is expected"),
    ('archive_dirs', ['/a', ''], "a list of non-empty strings is expected"),
    ('archive_dirs', ['/a', ' '], "a list of non-empty strings is expected"),
    ('archive_dirs', ['/a', 3], "a list of non-empty strings is expected"),
    ('archive_dirs', {'/a': 1}, "a list of non-empty strings is expected"),
    ('hint_transfer_period', True, A_PERIOD),
    ('hint_transfer_period', -1, A_PERIOD),
    ('hint_transfer_period', '4 hours', A_PERIOD),
    ('hint_transfer_period', None, A_PERIOD),
    ('hint_transfer_period', ['4h'], A_PERIOD),
    ('hint_transfer_period', math.nan, A_PERIOD),
    ('max_hint_level', -1, "a whole number, 0 or more, is expected"),
    ('max_hint_level', 1.0, "a whole number, 0 or more, is expected"),
    ('max_hint_level', True, "a whole number, 0 or more, is expected"),
    ('max_hint_level', None, "a whole number, 0 or more, is expected"),
    ('adjust_parameters', None, NO_SCRIPT),
    ('adjust_parameters', True, NO_SCRIPT),
    ('adjust_parameters', 3, NO_SCRIPT),
    ('adjust_parameters', ['a.py'], NO_SCRIPT),
    ('adjust_parameters', 'adjust', NO_SCRIPT_NAME),
    ('adjust_parameters', 'adjust.sh', NO_SCRIPT_NAME),
    ('adjust_parameters', 'adjust.PY', NO_SCRIPT_NAME),
    ('adjust_parameters', '.py', NO_SCRIPT_NAME),
    ('adjust_parameters', 'tools/.py', NO_SCRIPT_NAME),
    ('adjust_parameters', ' a.py', NO_SCRIPT_NAME),
    ('adjust_parameters', 'a.py ', NO_SCRIPT_NAME),
    ('adjust_parameters', 'a\0.py', NO_SCRIPT_NAME),
    ('hint_messages', None, f"None: {SOME_MESSAGES}"),
    ('hint_messages', 3, f"3: {SOME_MESSAGES}"),
    ('hint_messages', True, f"True: {SOME_MESSAGES}"),
    ('hint_messages', ["a", 3], f"3: {SOME_MESSAGES}"),
    ('hint_messages', [["a"]], f"['a']: {SOME_MESSAGES}"),
    ('hint_messages', {"en": 3}, "3: the text of a message is a string"),
    ('hint_messages', {"english": "a"}, '\'english\': the key of a text is its language ("en", "fr")'),
    ('hint_messages', {"self": "a", "exo": "b"}, '\'self\': a message is written once for every evaluation (the '
                                                 'scopes "self" and "exo" are those of the penalties)'),
    ('hint_messages', "x" * 401, f"a message of 401 characters ({'x' * 40!r}...): 400 at most"),
    ('hint_messages', ["a"] * 100, "a list of 100 messages: a question has at most 99 levels of hints"),
]


class TestAttributeFault:
    @pytest.mark.parametrize('name, value', GOOD)
    def test_a_value_of_its_kind(self, name, value):
        assert attribute_fault(name, value) is None

    @pytest.mark.parametrize('name, value, expected', BAD)
    def test_a_value_that_is_not(self, name, value, expected):
        assert attribute_fault(name, value) == f"{name} = {value!r}: {expected}"

    @pytest.mark.parametrize('name', ['allow_save_restore', 'title', 'No_hints', 'no_hints ', '', '*'])
    def test_a_name_that_may_not_be_set(self, name):
        fault = attribute_fault(name, True)
        assert fault.startswith(f"{name!r} is not an attribute a titles.json may set (one of ")
        assert fault.endswith(', '.join(sorted(params.titles_attribute_kinds)) + ')')

    def test_every_attribute_of_the_table_has_an_expected_text(self):
        for name in params.titles_attribute_kinds:
            assert attribute_fault(name, object()).startswith(f"{name} = ")

    def test_the_name_of_a_script(self):
        """`script_fault()`: the words alone, whatever the attribute; whether the file is there
        is not asked."""
        assert titles_settings.script_fault('no/such/file.py') is None
        assert titles_settings.script_fault('') is None
        assert titles_settings.script_fault(3) == NO_SCRIPT
        assert titles_settings.script_fault('x') == NO_SCRIPT_NAME
        assert titles_settings.SCRIPT_SUFFIX == '.py'

    def test_a_kind_nobody_knows_takes_no_value(self, monkeypatch):
        monkeypatch.setitem(params.titles_attribute_kinds, 'odd', 'no such kind')
        monkeypatch.setitem(titles_settings._EXPECTED, 'no such kind', 'nothing is expected')
        assert attribute_fault('odd', True) == "odd = True: nothing is expected"


class TestAttributesOf:
    def test_without_the_option(self):
        assert attributes_of({}, 'a.py') == {}
        assert attributes_of({'a.py': 'A title', '@sort': 'title'}, 'a.py') == {}

    def test_the_table_of_the_lab(self):
        titles = {ATTRIBUTES: {'a.py': {'no_hints': True, 'maximum_mark': 10}, 'b.py': {'no_hints': False}}}
        assert attributes_of(titles, 'a.py') == {'no_hints': True, 'maximum_mark': 10}
        assert attributes_of(titles, 'b.py') == {'no_hints': False}
        assert attributes_of(titles, 'c.py') == {}

    def test_every_lab_of_the_directory(self):
        titles = {ATTRIBUTES: {ALL: {'no_hints': True}}}
        assert attributes_of(titles, 'a.py') == attributes_of(titles, 'whatever') == {'no_hints': True}

    def test_the_table_of_the_lab_wins(self):
        titles = {ATTRIBUTES: {'a.py': {'no_hints': False, 'maximum_mark': 10},
                               ALL: {'no_hints': True, 'allow_self_grade': False}}}
        assert attributes_of(titles, 'a.py') == {'no_hints': False, 'allow_self_grade': False, 'maximum_mark': 10}
        assert attributes_of(titles, 'b.py') == {'no_hints': True, 'allow_self_grade': False}

    def test_the_one_of_every_lab_is_applied_first(self):
        """The order of the result is the order the attributes are set in."""
        titles = {ATTRIBUTES: {'a.py': {'maximum_mark': 10}, ALL: {'no_hints': True}}}
        assert list(attributes_of(titles, 'a.py')) == ['no_hints', 'maximum_mark']

    def test_null_is_no_table(self):
        assert attributes_of({ATTRIBUTES: {'a.py': None, ALL: None}}, 'a.py') == {}

    def test_a_list_is_copied(self):
        dirs = ['/a']
        result = attributes_of({ATTRIBUTES: {'a.py': {'archive_dirs': dirs}}}, 'a.py')
        assert result == {'archive_dirs': ['/a']} and result['archive_dirs'] is not dirs

    @pytest.mark.parametrize('option', [[], 'x', 3, None, True])
    def test_an_option_that_is_no_table(self, option):
        assert refused(lambda: attributes_of({ATTRIBUTES: option}, 'a.py')) == (
            '"@attributes" is not a table ({lab: value} is expected)')

    @pytest.mark.parametrize('key', ['a.py', ALL])
    @pytest.mark.parametrize('entry', [[], 'no_hints', 3, True])
    def test_an_entry_that_is_no_table(self, key, entry):
        assert refused(lambda: attributes_of({ATTRIBUTES: {key: entry}}, 'a.py')) == (
            f'"@attributes", {key}: {entry!r} is not a table ({{attribute: value}} is expected)')

    def test_a_wrong_value_names_its_table(self):
        assert refused(lambda: attributes_of({ATTRIBUTES: {'a.py': {'no_hints': 'yes'}}}, 'a.py')) == (
            '"@attributes", a.py: no_hints = \'yes\': true or false is expected')
        assert refused(lambda: attributes_of({ATTRIBUTES: {ALL: {'maximum_mark': 0}}}, 'a.py')) == (
            '"@attributes", *: maximum_mark = 0: a number above 0 is expected')

    def test_an_unknown_name_names_its_table(self):
        text = refused(lambda: attributes_of({ATTRIBUTES: {'a.py': {'allow_save_restore': True}}}, 'a.py'))
        assert text.startswith('"@attributes", a.py: \'allow_save_restore\' is not an attribute a titles.json may set')

    def test_a_fault_of_every_lab_stops_each_of_them(self):
        titles = {ATTRIBUTES: {ALL: {'no_hints': 1}, 'a.py': {'no_hints': True}}}
        for lab in ('a.py', 'b.py'):
            assert refused(lambda: attributes_of(titles, lab)).startswith('"@attributes", *: no_hints = 1')

    def test_a_fault_of_another_lab_stops_nobody_else(self):
        titles = {ATTRIBUTES: {'b.py': {'no_hints': 1}, 'a.py': {'no_hints': True}}}
        assert attributes_of(titles, 'a.py') == {'no_hints': True}
        assert attributes_of(titles, 'c.py') == {}

    def test_a_fault_that_the_lab_overwrites_still_stops_it(self):
        """Nothing of a file with a faulty entry for the lab is applied."""
        titles = {ATTRIBUTES: {ALL: {'no_hints': 'x'}, 'a.py': {'no_hints': True}}}
        assert refused(lambda: attributes_of(titles, 'a.py'))


class TestApply:
    def test_the_attributes_are_set(self):
        module = types.SimpleNamespace(no_hints=False, maximum_mark=20)
        changes = apply(module, {'no_hints': True, 'delay_between_self_grade': 5})
        assert (module.no_hints, module.maximum_mark, module.delay_between_self_grade) == (True, 20, 5)
        assert changes == {'no_hints': (False, True), 'delay_between_self_grade': (UNSET, 5)}

    def test_what_the_file_did_not_set(self):
        assert repr(UNSET) == 'unset'
        (before, after), = apply(types.SimpleNamespace(), {'no_hints': True}).values()
        assert before is UNSET and after is True

    def test_nothing_to_set(self):
        module = types.SimpleNamespace(no_hints=False)
        assert apply(module, {}) == {}
        assert vars(module) == {'no_hints': False}

    def test_a_value_that_is_the_same_is_told_too(self):
        assert apply(types.SimpleNamespace(no_hints=True), {'no_hints': True}) == {'no_hints': (True, True)}

    def test_on_a_real_module(self):
        module = types.ModuleType('srelab')
        module.no_mark_on_self_grade = True
        apply(module, {'no_mark_on_self_grade': False})
        assert module.no_mark_on_self_grade is False


# -- flavors ---------------------------------------------------------------------------------------

@dataclass(slots=True)
class Flavor(Flavor0):
    size: Literal["small", "large"] = "small"
    count: int = 1
    hosts: bool = True
    label: str = "x"
    ratio: float = 1.0
    level: Literal[1, 2] = 1
    anything: object = None

    def allowed_by_user(self):
        return False, "never for a student"


Flavor.big = Flavor(size="large", count=3)
Flavor.not_a_flavor = "large"


class TestFlavorOf:
    def test_without_the_option(self):
        assert flavor_of({}, 'a.py') is None
        assert flavor_of({'a.py': 'A title'}, 'a.py') is None

    def test_no_entry_for_the_lab(self):
        assert flavor_of({FLAVORS: {'b.py': 'big'}}, 'a.py') is None

    def test_null_is_no_flavor(self):
        assert flavor_of({FLAVORS: {'a.py': None}}, 'a.py') is None

    def test_the_name_of_a_preset(self):
        assert flavor_of({FLAVORS: {'a.py': 'big'}}, 'a.py') == 'big'

    def test_a_table_of_fields(self):
        fields = {'size': 'large', 'count': 2, 'hosts': False, 'ratio': 1.5}
        assert flavor_of({FLAVORS: {'a.py': fields}}, 'a.py') == fields

    def test_an_empty_table_is_the_default_flavor_without_form(self):
        assert flavor_of({FLAVORS: {'a.py': {}}}, 'a.py') == {}

    def test_every_lab_has_no_meaning_here(self):
        """``"*"`` is for the attributes: a flavor belongs to one lab."""
        assert flavor_of({FLAVORS: {ALL: 'big'}}, 'a.py') is None

    @pytest.mark.parametrize('option', [[], 'big', 3, None])
    def test_an_option_that_is_no_table(self, option):
        assert refused(lambda: flavor_of({FLAVORS: option}, 'a.py')) == (
            '"@flavors" is not a table ({lab: value} is expected)')

    @pytest.mark.parametrize('value, fault', [
        ('', "the name of a preset is empty"),
        ('  ', "the name of a preset is empty"),
        (3, "3 is neither the name of a preset nor a table of field values"),
        (True, "True is neither the name of a preset nor a table of field values"),
        (['big'], "['big'] is neither the name of a preset nor a table of field values"),
        ({'size': None}, "size = None: a string, a number, true or false is expected"),
        ({'size': ['large']}, "size = ['large']: a string, a number, true or false is expected"),
        ({'size': {'a': 1}}, "size = {'a': 1}: a string, a number, true or false is expected"),
        ({'ratio': math.inf}, "ratio = inf: a string, a number, true or false is expected"),
        ({3: 'x'}, "3 is not the name of a field"),
    ])
    def test_a_value_that_is_no_flavor(self, value, fault):
        assert refused(lambda: flavor_of({FLAVORS: {'a.py': value}}, 'a.py')) == f'"@flavors", a.py: {fault}'

    def test_a_fault_of_another_lab_stops_nobody_else(self):
        assert flavor_of({FLAVORS: {'b.py': 3, 'a.py': 'big'}}, 'a.py') == 'big'
        assert flavor_of({FLAVORS: {'b.py': 3}}, 'a.py') is None


class TestBuildFlavor:
    def test_a_preset_by_its_name(self):
        flavor, name = build_flavor(Flavor, 'big')
        assert flavor is Flavor.big and name == 'big'

    def test_a_table_of_fields(self):
        flavor, name = build_flavor(Flavor, {'size': 'large', 'count': 4, 'hosts': False, 'label': 'y',
                                             'ratio': 2, 'level': 2})
        assert name is None
        assert flavor == Flavor(size='large', count=4, hosts=False, label='y', ratio=2.0, level=2)
        assert type(flavor.ratio) is float

    def test_the_fields_left_out_keep_their_defaults(self):
        assert build_flavor(Flavor, {'count': 2})[0] == Flavor(count=2)
        assert build_flavor(Flavor, {})[0] == Flavor()

    def test_the_table_is_not_changed(self):
        value = {'count': 2}
        build_flavor(Flavor, value)
        assert value == {'count': 2}

    def test_allowed_by_user_is_not_asked(self):
        """The choice of who wrote the file, like a preset named by an instructor."""
        flavor, _ = build_flavor(Flavor, {'count': 2})
        assert flavor.allowed_by_user() == (False, "never for a student")

    def test_a_field_of_another_annotation_takes_the_value_as_it_is(self):
        assert build_flavor(Flavor, {'anything': 'text'})[0].anything == 'text'
        assert build_flavor(Flavor, {'anything': 3})[0].anything == 3

    def test_a_lab_without_flavor(self):
        for value in ('big', {'count': 2}, {}):
            assert refused(lambda: build_flavor(None, value)) == "the lab defines no Flavor class"

    @pytest.mark.parametrize('name', ['huge', 'size', 'not_a_flavor', 'from_form_dict', '__init__', 'Big'])
    def test_an_unknown_preset(self, name):
        assert refused(lambda: build_flavor(Flavor, name)) == f"the Flavor of the lab has no preset named {name!r}"

    def test_a_name_that_is_no_field(self):
        assert refused(lambda: build_flavor(Flavor, {'colour': 'red'})) == (
            "colour: not a field of the Flavor of the lab "
            "(its fields: size, count, hosts, label, ratio, level, anything)")
        assert refused(lambda: build_flavor(Flavor, {'zz': 1, 'count': 2, 'aa': 2})).startswith(
            "aa, zz: not fields of the Flavor of the lab (")

    def test_a_preset_is_no_field(self):
        assert refused(lambda: build_flavor(Flavor, {'big': True})).startswith("big: not a field")

    @pytest.mark.parametrize('value, fault', [
        ({'size': 'medium'}, "size = 'medium': one of 'small', 'large' is expected"),
        ({'size': 'Large'}, "size = 'Large': one of 'small', 'large' is expected"),
        ({'size': 1}, "size = 1: one of 'small', 'large' is expected"),
        ({'level': 3}, "level = 3: one of 1, 2 is expected"),
        ({'level': True}, "level = True: one of 1, 2 is expected"),
        ({'level': '1'}, "level = '1': one of 1, 2 is expected"),
        ({'count': '2'}, "count = '2': a whole number is expected"),
        ({'count': 2.0}, "count = 2.0: a whole number is expected"),
        ({'count': True}, "count = True: a whole number is expected"),
        ({'hosts': 'False'}, "hosts = 'False': true or false is expected"),
        ({'hosts': 0}, "hosts = 0: true or false is expected"),
        ({'label': 3}, "label = 3: a string is expected"),
        ({'label': True}, "label = True: a string is expected"),
        ({'ratio': 'big'}, "ratio = 'big': a number is expected"),
        ({'ratio': True}, "ratio = True: a number is expected"),
    ])
    def test_a_value_its_field_does_not_take(self, value, fault):
        assert refused(lambda: build_flavor(Flavor, value)) == fault

    def test_a_literal_of_booleans(self):
        @dataclass(slots=True)
        class Switch(Flavor0):
            on: Literal[True, 0] = True

        assert build_flavor(Switch, {'on': True})[0].on is True
        assert build_flavor(Switch, {'on': 0})[0].on == 0
        assert refused(lambda: build_flavor(Switch, {'on': False})) == "on = False: one of True, 0 is expected"
        assert refused(lambda: build_flavor(Switch, {'on': 1})) == "on = 1: one of True, 0 is expected"

    def test_a_flavor_without_field(self):
        @dataclass(slots=True)
        class Empty(Flavor0):
            pass

        assert build_flavor(Empty, {})[0] == Empty()
        assert refused(lambda: build_flavor(Empty, {'x': 1})) == (
            "x: not a field of the Flavor of the lab (its fields: none)")

    def test_a_flavor_that_refuses_its_values(self):
        @dataclass(slots=True)
        class Picky(Flavor0):
            count: int = 1

            def __post_init__(self):
                if self.count > 3:
                    raise ValueError("too many")

        assert build_flavor(Picky, {'count': 3})[0].count == 3
        assert refused(lambda: build_flavor(Picky, {'count': 4})) == (
            "the Flavor of the lab refuses these values (ValueError: too many)")

    def test_annotations_that_cannot_be_read(self):
        """A name that means nothing where the hints are resolved: no traceback, the entry is
        refused with what ``Flavor0.from_form_dict`` (the form of the lab fails the same way)
        says."""
        @dataclass
        class Odd(Flavor0):
            size: 'NoSuchName' = "small"       # noqa: F821

        assert refused(lambda: build_flavor(Odd, {'size': 'whatever'})) == (
            "the Flavor of the lab refuses these values (NameError: name 'NoSuchName' is not defined)")


# -- what make-titles says of a whole file ---------------------------------------------------------

class TestProblems:
    LABS = ['a.py', 'b.py', 'tp']

    def test_a_file_without_the_options(self):
        assert problems({}, self.LABS) == []
        assert problems({'a.py': 'A', '@sort': 'title'}, self.LABS) == []

    def test_options_without_fault(self):
        titles = {FLAVORS: {'a.py': 'big', 'tp': {'count': 2}, 'b.py': None},
                  ATTRIBUTES: {ALL: {'no_hints': True}, 'a.py': {'maximum_mark': 10}, 'b.py': None}}
        assert problems(titles, self.LABS) == []

    def test_an_option_that_is_no_table(self):
        assert problems({FLAVORS: [], ATTRIBUTES: 'x'}, self.LABS) == [
            '"@flavors" is not a table ({lab: value} is expected)',
            '"@attributes" is not a table ({lab: value} is expected)']

    def test_an_entry_that_names_no_lab(self):
        titles = {FLAVORS: {'c.py': 'big'}, ATTRIBUTES: {'d.py': {'no_hints': True}, ALL: {'no_hints': True}}}
        assert problems(titles, self.LABS) == ['"@flavors": c.py is no lab of this directory',
                                               '"@attributes": d.py is no lab of this directory']

    def test_every_lab_is_no_lab_for_a_flavor(self):
        assert problems({FLAVORS: {ALL: 'big'}}, self.LABS) == ['"@flavors": * is no lab of this directory']

    def test_the_labs_may_be_any_iterable(self):
        assert problems({FLAVORS: {'a.py': 'big'}}, iter(['a.py'])) == []

    def test_every_fault_is_told(self):
        titles = {FLAVORS: {'a.py': 3, 'b.py': '', 'gone.py': ['x']},
                  ATTRIBUTES: {ALL: {'no_hints': 1, 'title': 'x'}, 'a.py': [], 'b.py': {'maximum_mark': 0},
                               'gone.py': {'no_hints': 'x'}}}
        found = problems(titles, self.LABS)
        assert found[:4] == [
            '"@flavors", a.py: 3 is neither the name of a preset nor a table of field values',
            '"@flavors", b.py: the name of a preset is empty',
            '"@flavors": gone.py is no lab of this directory',
            '"@flavors", gone.py: [\'x\'] is neither the name of a preset nor a table of field values']
        assert found[4] == '"@attributes", *: no_hints = 1: true or false is expected'
        assert found[5].startswith('"@attributes", *: \'title\' is not an attribute a titles.json may set')
        assert found[6:] == [
            '"@attributes", a.py: [] is not a table ({attribute: value} is expected)',
            '"@attributes", b.py: maximum_mark = 0: a number above 0 is expected',
            '"@attributes": gone.py is no lab of this directory',
            '"@attributes", gone.py: no_hints = \'x\': true or false is expected']

    def test_a_script_that_is_no_script_name(self):
        """Whether the file is there needs the directory: `sre make-titles` looks."""
        name = params.adjust_parameters_attribute
        titles = {ATTRIBUTES: {ALL: {name: 'tools/a.py'}, 'a.py': {name: ''}, 'b.py': {name: 3},
                               'tp': {name: 'tools/a'}}}
        assert problems(titles, self.LABS) == [
            f'"@attributes", b.py: {name} = 3: {NO_SCRIPT}',
            f'"@attributes", tp: {name} = \'tools/a\': {NO_SCRIPT_NAME}']

    def test_what_the_lab_alone_can_tell_is_not_told_here(self):
        """An unknown preset or field needs the ``Flavor`` of the lab: `build_flavor`."""
        assert problems({FLAVORS: {'a.py': 'no_such_preset', 'b.py': {'no_such_field': 1}}}, self.LABS) == []

    def test_the_same_faults_as_the_readers(self):
        """What `problems` tells of a lab is what stops its commands."""
        titles = {FLAVORS: {'a.py': 3}, ATTRIBUTES: {'a.py': {'no_hints': 1}}}
        found = problems(titles, self.LABS)
        assert refused(lambda: flavor_of(titles, 'a.py')) in found
        assert refused(lambda: attributes_of(titles, 'a.py')) in found
