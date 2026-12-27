"""The script of a lab that adjusts the parameters of a project when it starts
(``adjust_parameters`` in the lab file or in the ``titles.json`` of its directory), in the
commands: ``sre start`` (the script run, what it is told, its answer over the lab file and the
``titles.json``, the flavor, a fault that refuses the start), every later command of the project
(the stored table set again, the script never run again), ``sre restore``, an exam, the
archives and their new grading, the highest level of the hints a lab offers
(``max_hint_level``), several projects evaluated at once.

The real commands on real projects, with the stubbed engine, on the tree of
``tests/test_titles_settings_commands.py`` (``shipped/`` holds the two fixture labs, ``course/``
links them).  The module itself is tested in ``tests/test_adjust_parameters.py``."""
import json
import os
import stat
import threading
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import msgpack
import pytest
import zstandard as zstd

from SRE import adjust_parameters, params, utils
from SRE.command import eval as eval_cmd
from SRE.command import pre_start_exam
from SRE.command import start as start_cmd
from SRE.command.check_eval import action_check_eval
from SRE.command.eval_all import action_eval_all
from SRE.command.re_eval import action_re_eval
from SRE.command.restore import do_action_restore
from SRE.command.save import do_action_save
from SRE.command.stop import action_stop
from SRE.lib_sre import Grade0
from SRE.params import SRE
from test_functional import (_fake_run_tests_on_machine, _read_archive, functional_env,  # noqa: F401  (fixtures)
                             save_restore_env)
from test_hint_command import questions
from test_titles_settings_commands import (BIG_MACHINES, DEFAULT_MACHINES, HINTS_LAB, LAB, LONG_AGO,  # noqa: F401
                                           _project_dirs, archives, data_of, env, evaluate, flavor_of, grades, info,
                                           keys_about_hints, machines, not_started, older, project, settings, shown,
                                           start, tree, without_sources)
from test_titles_settings_commands import take as take_as_the_caller

NAME = params.adjust_parameters_attribute
ATTRIBUTES = params.adjusted_attributes_keyword
FLAVOR = params.adjusted_flavor_keyword
SCRIPT = params.adjusted_script_keyword
KEY = params.archive_adjusted_parameters_keyword
ALL = params.titles_all_labs_key

SCRIPT_TEXT = '''"""A script of the tests: what it answers each login, and a journal of what it was told."""
import json
import os

LOG = {log!r}
ANSWERS = {answers!r}


def adjust_parameters(context):
    if LOG:
        with open(LOG, 'a', encoding='utf-8') as journal:
            journal.write(json.dumps({{
                'user': context.user, 'lab': context.lab, 'lab_file': context.lab_file,
                'origin': context.origin, 'hostname': context.hostname, 'privileged': context.privileged,
                'debug_project': context.debug_project, 'instructor_mode': context.instructor_mode,
                'exam': context.exam, 'restore': context.restore, 'now': context.now.isoformat(),
                'attributes': dict(context.attributes), 'flavor': context.flavor,
                'module': context.module.__name__, 'has_grade': hasattr(context.module, 'Grade'),
            }}) + '\\n')
    return ANSWERS.get(context.user, ANSWERS.get('*'))
'''


def write_script(path: Path, answers: dict | None = None, log: Path | None = None, text: str | None = None) -> Path:
    """Write the script *path*: it answers ``answers[login]``, else ``answers['*']``, else None,
    and notes each call in *log*; or is *text* as it is."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text if text is not None else SCRIPT_TEXT.format(
        log=str(log) if log is not None else None, answers=answers or {}))
    return path


def told(log: Path) -> list:
    """What the script was told at each of its calls, oldest first."""
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


def named_in_lab_file(tree, name='hints.py', value='tools/adjust.py', source=None) -> Path:      # noqa: F811
    """Make the lab file ``shipped/<name>`` name the script *value*; the script to write."""
    path = tree.shipped / name
    source = source if source is not None else (HINTS_LAB if name == 'hints.py' else LAB)
    path.write_text(source.read_text() + f"\n{NAME} = {value!r}\n")
    older(path, LONG_AGO)
    return tree.shipped / value


@contextmanager
def login(name):
    """The commands of the block are run by *name*."""
    before = SRE.username
    SRE.username = name
    try:
        yield
    finally:
        SRE.username = before


def start_as(name, lab, **kwargs) -> str:
    with login(name):
        return start(lab, user=True, **kwargs)


def take(rln, question, level) -> dict:
    """`sre --user hint`, run by the owner of the project."""
    with login(params.get_username_from_running_lab_name(rln)):
        return take_as_the_caller(rln, question, level)


def kept_file(rln) -> Path:
    return project(rln) / '.private' / params.adjusted_parameters_name


def kept(rln) -> dict | None:
    path = kept_file(rln)
    return json.loads(path.read_text()) if path.exists() else None


def self_evaluation(rln) -> dict:
    with login(params.get_username_from_running_lab_name(rln)):
        return evaluate(rln, user=True, auto_eval=True)


def last_archive(rln) -> dict:
    return _read_archive(archives(rln)[-1])


def write_back(path, archive) -> None:
    """Write *archive*, read with ``_read_archive()`` and changed, in the place of the one of *path*."""
    with open(path, 'wb') as f:
        with zstd.ZstdCompressor().stream_writer(f) as compressor:
            compressor.write(msgpack.packb(archive, use_bin_type=True))


def keys_at_any_depth(value) -> set:
    found = set()

    def walk(inner):
        if isinstance(inner, dict):
            found.update(str(key) for key in inner)
            for item in inner.values():
                walk(item)
        elif isinstance(inner, (list, tuple)):
            for item in inner:
                walk(item)
    walk(value)
    return found


# -- where the script is named ---------------------------------------------------------------------

class TestWhereTheScriptIsNamed:
    def test_in_the_lab_file(self, tree):                                              # noqa: F811
        script = write_script(named_in_lab_file(tree), {'*': {'delay_between_self_grade': 7}})
        rln = start('shipped/hints.py', user=True)
        assert info(rln)['delay_between_self_grade'] == 7
        assert kept(rln) == {ATTRIBUTES: {'delay_between_self_grade': 7}, SCRIPT: os.path.realpath(script)}

    def test_a_lab_linked_in_another_directory_means_what_its_file_wrote(self, tree):    # noqa: F811
        """The name is relative to the real directory of the lab file: `course/hints.py` is a
        link to `shipped/hints.py`, and the script is beside the file."""
        write_script(named_in_lab_file(tree), {'*': {'delay_between_self_grade': 7}})
        write_script(tree.course / 'tools' / 'adjust.py', {'*': {'delay_between_self_grade': 99}})
        assert info(start('course/hints.py', user=True))['delay_between_self_grade'] == 7

    def test_in_the_titles_file_of_the_directory(self, tree):                            # noqa: F811
        """Relative to the directory of that file; the lab of the other directory has none."""
        script = write_script(tree.course / 'tools' / 'adjust.py', {'*': {'delay_between_self_grade': 8}})
        settings(tree.course, attributes={'hints.py': {NAME: 'tools/adjust.py'}})
        rln = start('course/hints.py', user=True)
        assert info(rln)['delay_between_self_grade'] == 8
        assert kept(rln)[SCRIPT] == os.path.realpath(script)
        other = start('shipped/hints.py', user=True)
        assert info(other)['delay_between_self_grade'] == 0 and kept(other) is None

    def test_for_every_lab_of_the_directory(self, tree):                                 # noqa: F811
        write_script(tree.root / 'tools' / 'adjust.py', {'*': {'delay_between_self_grade': 9}})
        settings(tree.course, attributes={ALL: {NAME: '../tools/adjust.py'}, 'flavors.py': {
            'flavor_form_at_startup': False}})
        assert info(start('course/hints.py', user=True))['delay_between_self_grade'] == 9
        assert info(start('course/flavors.py', user=True))['delay_between_self_grade'] == 9

    def test_the_titles_file_wins_over_the_lab_file(self, tree):                         # noqa: F811
        write_script(named_in_lab_file(tree), {'*': {'delay_between_self_grade': 7}})
        write_script(tree.course / 'other.py', {'*': {'delay_between_self_grade': 8}})
        settings(tree.course, attributes={'hints.py': {NAME: 'other.py'}})
        assert info(start('course/hints.py', user=True))['delay_between_self_grade'] == 8
        assert info(start('shipped/hints.py', user=True))['delay_between_self_grade'] == 7

    def test_no_script_for_a_lab_whose_file_names_one(self, tree):                       # noqa: F811
        log = tree.root / 'journal'
        write_script(named_in_lab_file(tree), {'*': {'delay_between_self_grade': 7}}, log)
        settings(tree.course, attributes={'hints.py': {NAME: ''}})
        rln = start('course/hints.py', user=True)
        assert info(rln)['delay_between_self_grade'] == 0 and kept(rln) is None and told(log) == []

    def test_an_absolute_name(self, tree):                                               # noqa: F811
        script = write_script(tree.root / 'elsewhere' / 'a.py', {'*': {'delay_between_self_grade': 5}})
        named_in_lab_file(tree, value=str(script))
        assert info(start('course/hints.py', user=True))['delay_between_self_grade'] == 5

    def test_a_lab_started_by_its_path(self, tree):                                      # noqa: F811
        write_script(named_in_lab_file(tree), {'*': {'delay_between_self_grade': 7}})
        assert info(start(tree.course / 'hints.py', path=True))['delay_between_self_grade'] == 7

    def test_a_lab_that_is_a_directory(self, tree):                                      # noqa: F811
        directory = tree.course / 'tp'
        directory.mkdir()
        (directory / params.srelab_py_name).write_text(HINTS_LAB.read_text() + f"\n{NAME} = 'adjust.py'\n")
        write_script(directory / 'adjust.py', {'*': {'delay_between_self_grade': 6}})
        assert info(start('course/tp', user=True))['delay_between_self_grade'] == 6

    def test_a_lab_without_script_is_as_before(self, tree):                              # noqa: F811
        rln = start('course/hints.py', user=True)
        assert kept(rln) is None
        assert sorted(path.name for path in (project(rln) / '.private').iterdir()
                      if 'adjust' in path.name) == []


# -- what the script is told -----------------------------------------------------------------------

class TestWhatTheScriptIsTold:
    @pytest.fixture
    def log(self, tree):                                                                 # noqa: F811
        log = tree.root / 'journal'
        write_script(named_in_lab_file(tree), {}, log)
        return log

    def test_a_student_at_the_host(self, tree, log):                                     # noqa: F811
        import datetime
        import socket
        before = datetime.datetime.now()
        start_as('alice', 'course/hints.py')
        (call,) = told(log)
        now = datetime.datetime.fromisoformat(call.pop('now'))
        assert before <= now <= datetime.datetime.now()
        attributes = call.pop('attributes')
        assert call == {
            'user': 'alice', 'lab': 'course/hints.py', 'lab_file': os.path.realpath(tree.shipped / 'hints.py'),
            'origin': params.origin_local, 'hostname': socket.gethostname(), 'privileged': False,
            'debug_project': False, 'instructor_mode': False, 'exam': False, 'restore': False,
            'flavor': None, 'module': 'srelab', 'has_grade': True}
        assert attributes == {'allow_self_grade': True, 'delay_between_self_grade': 0}

    def test_a_privileged_caller(self, tree, log):                                       # noqa: F811
        with login('root'):
            start('course/hints.py')
        (call,) = told(log)
        assert (call['user'], call['privileged']) == ('root', True)

    def test_a_project_of_the_web_site(self, tree, log, monkeypatch):                    # noqa: F811
        monkeypatch.setenv(params.sre_origin_env_variable, params.origin_web)
        monkeypatch.delenv('SUDO_COMMAND', raising=False)
        start_as('alice', 'course/hints.py')
        assert told(log)[0]['origin'] == params.origin_web

    def test_an_exam_of_the_web_site(self, tree, log, monkeypatch):                      # noqa: F811
        """The agent starts the project of an exam of the web site by a privileged call it makes
        for the student, and says so: the script is told what it is told of an exam of the host
        (an exam, a start that is no instructor's), not what it is told of an instructor's start."""
        monkeypatch.setenv(params.sre_origin_env_variable, params.origin_web)
        monkeypatch.setenv(params.sre_exam_start_env_variable, params.sre_exam_start_env_value)
        for name in ('SUDO_COMMAND', 'SUDO_USER'):
            monkeypatch.delenv(name, raising=False)
        with login('alice'):
            start('course/hints.py')                                    # privileged: no --user
        (call,) = told(log)
        assert (call['exam'], call['user'], call['privileged'], call['origin']) == (
            True, 'alice', False, params.origin_web)

    def test_an_instructors_start_of_the_web_site_is_no_exam(self, tree, log, monkeypatch):   # noqa: F811
        """The same privileged call without the word of the agent: an instructor's own project."""
        monkeypatch.setenv(params.sre_origin_env_variable, params.origin_web)
        monkeypatch.delenv(params.sre_exam_start_env_variable, raising=False)
        for name in ('SUDO_COMMAND', 'SUDO_USER'):
            monkeypatch.delenv(name, raising=False)
        with login('prof'):
            start('course/hints.py')
        (call,) = told(log)
        assert (call['exam'], call['user'], call['privileged']) == (False, 'prof', True)

    @pytest.mark.parametrize('value', ['', '0', 'yes'])
    def test_another_value_of_the_variable_tells_nothing(self, tree, log, monkeypatch, value):   # noqa: F811
        monkeypatch.setenv(params.sre_exam_start_env_variable, value)
        for name in ('SUDO_COMMAND', 'SUDO_USER'):
            monkeypatch.delenv(name, raising=False)
        with login('prof'):
            start('course/hints.py')
        (call,) = told(log)
        assert (call['exam'], call['privileged']) == (False, True)

    def test_a_student_cannot_say_it_is_an_exam(self, tree, log, monkeypatch):           # noqa: F811
        """Through sudo (the student path) the environment is the student's: the variable tells
        nothing, as for the origin of the project."""
        monkeypatch.setenv(params.sre_exam_start_env_variable, params.sre_exam_start_env_value)
        monkeypatch.setenv('SUDO_USER', 'alice')
        monkeypatch.setenv('SUDO_COMMAND', f'{params.sre_exe} --user start course/hints.py')
        start_as('alice', 'course/hints.py')
        (call,) = told(log)
        assert (call['exam'], call['user'], call['privileged']) == (False, 'alice', False)

    def test_an_exam_of_the_host_told_by_both(self, tree, log, monkeypatch):             # noqa: F811
        """A machine of an exam of the web site has the exam file too: still an exam, still no
        instructor's start."""
        (Path(params.sre_pub_dir) / params.exam_json_name).write_text(
            json.dumps({params.exam_labs: [['course/hints.py', None]]}))
        monkeypatch.setenv(params.sre_exam_start_env_variable, params.sre_exam_start_env_value)
        for name in ('SUDO_COMMAND', 'SUDO_USER'):
            monkeypatch.delenv(name, raising=False)
        with login('alice'):
            start('course/hints.py')
        (call,) = told(log)
        assert (call['exam'], call['privileged']) == (True, False)

    def test_a_debug_project_and_instructor_mode(self, tree, log):                       # noqa: F811
        SRE.args.debug_project = True
        try:
            start('course/hints.py')
        finally:
            SRE.args.debug_project = False
        start('course/hints.py', instructor_mode=True)
        assert [(call['debug_project'], call['instructor_mode']) for call in told(log)] == [
            (True, False), (False, True)]

    def test_a_debug_project_of_the_web_site(self, tree, log):                           # noqa: F811
        """`sre start --debug-web-project` starts a debug project too."""
        SRE.args.debug_web_project = True
        try:
            start('course/hints.py')
        finally:
            SRE.args.debug_web_project = False
        assert [(call['debug_project'], call['instructor_mode']) for call in told(log)] == [(True, False)]

    def test_the_attributes_and_the_flavor_the_directory_gives(self, tree):              # noqa: F811
        """What the script reads is the lab file with the titles.json of its directory over it."""
        log = tree.root / 'journal'
        write_script(named_in_lab_file(tree, 'flavors.py'), {}, log)
        settings(tree.course, flavors={'flavors.py': {'size': 'large'}},
                 attributes={ALL: {'maximum_mark': 10}, 'flavors.py': {'no_mark_on_self_grade': False}})
        start_as('alice', 'course/flavors.py')
        (call,) = told(log)
        assert call['flavor'] == {'size': 'large'}
        assert call['attributes'] == {
            'allow_self_grade': True, 'delay_between_self_grade': 0, 'no_mark_on_self_grade': False,
            'flavor_form_at_startup': True, 'maximum_mark': 10}
        assert NAME not in call['attributes']

    def test_the_lab_as_it_is_listed(self, tree):                                        # noqa: F811
        log = tree.root / 'journal'
        write_script(tree.course / 'a.py', {}, log)
        settings(tree.course, attributes={ALL: {NAME: 'a.py'}})
        start_as('alice', 'course/hints.py')
        start(tree.course / 'hints.py', path=True)
        assert [call['lab'] for call in told(log)] == ['course/hints.py']    # (the path is the shipped lab's)
        assert told(log)[0]['lab_file'] == os.path.realpath(tree.shipped / 'hints.py')

    def test_an_exam(self, tree, log):                                                   # noqa: F811
        (Path(params.sre_pub_dir) / params.exam_json_name).write_text(
            json.dumps({params.exam_labs: [['course/hints.py', None]]}))
        with login('alice'):
            SRE.args.user = True
            try:
                pre_start_exam.action_pre_start_exam()
            finally:
                SRE.args.user = False
        (call,) = told(log)
        assert (call['exam'], call['user'], call['privileged']) == (True, 'alice', False)


# -- the answer ------------------------------------------------------------------------------------

class TestTheAnswer:
    def test_two_students_get_different_parameters(self, tree):                          # noqa: F811
        write_script(named_in_lab_file(tree), {
            'alice': {'no_mark_on_self_grade': True, 'max_hint_level': 1},
            'bob': {'no_hints': True, 'delay_between_self_grade': 12}})
        alice, bob, carol = (start_as(name, 'course/hints.py') for name in ('alice', 'bob', 'carol'))
        # alice: letters, one level of hints
        assert shown(self_evaluation(alice)) == [(None, 'OK'), (None, 'OK')]
        assert questions(alice)['gateway']['hints'] == 1 and info(alice)['delay_between_self_grade'] == 0
        # bob: numbers, no hint, a delay
        assert keys_about_hints(bob) == [] and info(bob)['delay_between_self_grade'] == 12
        assert shown(evaluate(bob)) == [(4, None), (10, None)]
        # carol: the lab as its file says
        assert questions(carol)['gateway']['hints'] == 3 and kept(carol) is None
        assert shown(self_evaluation(carol)) == [(4, None), (10, None)]

    def test_over_the_lab_file_and_the_titles_file(self, tree):                          # noqa: F811
        """The lab file says 0, its directory 30, the script 45 for alice."""
        write_script(named_in_lab_file(tree), {'alice': {'delay_between_self_grade': 45}})
        settings(tree.course, attributes={'hints.py': {'delay_between_self_grade': 30, 'maximum_mark': 10}})
        assert info(start_as('alice', 'course/hints.py'))['delay_between_self_grade'] == 45
        assert info(start_as('bob', 'course/hints.py'))['delay_between_self_grade'] == 30
        assert info(start_as('alice', 'shipped/hints.py'))['delay_between_self_grade'] == 45
        assert info(start_as('bob', 'shipped/hints.py'))['delay_between_self_grade'] == 0

    @pytest.mark.parametrize('answer', [None, {}, {'flavor': None}])
    def test_nothing_adjusted(self, tree, answer):                                       # noqa: F811
        log = tree.root / 'journal'
        write_script(named_in_lab_file(tree), {'*': answer}, log)
        rln = start_as('alice', 'course/hints.py')
        assert kept(rln) is None and len(told(log)) == 1
        assert questions(rln)['gateway']['hints'] == 3

    def test_what_the_project_keeps(self, tree):                                         # noqa: F811
        script = write_script(named_in_lab_file(tree), {'*': {
            'hint_penalties': ('20%', '30%', '40%'), 'no_mark_on_self_grade': False}})
        rln = start_as('alice', 'course/hints.py')
        assert kept(rln) == {ATTRIBUTES: {'hint_penalties': ['20%', '30%', '40%'], 'no_mark_on_self_grade': False},
                             SCRIPT: os.path.realpath(script)}
        assert stat.S_IMODE(kept_file(rln).stat().st_mode) == 0o600
        assert adjust_parameters.read(kept_file(rln)) == kept(rln)

    def test_the_answer_of_one_start_does_not_stay_for_the_next(self, tree):             # noqa: F811
        """One process, two starts: the attributes of the first project are not those the
        script of the second one reads, nor those its project gets."""
        log = tree.root / 'journal'
        write_script(named_in_lab_file(tree), {'alice': {'delay_between_self_grade': 45, 'no_hints': True}}, log)
        start_as('alice', 'course/hints.py')
        bob = start_as('bob', 'course/hints.py')
        assert told(log)[1]['attributes'] == {'allow_self_grade': True, 'delay_between_self_grade': 0}
        assert info(bob)['delay_between_self_grade'] == 0 and keys_about_hints(bob)

    def test_nothing_of_it_is_in_what_the_student_reads(self, tree):                     # noqa: F811
        script = write_script(named_in_lab_file(tree), {'*': {'no_mark_on_self_grade': True, 'max_hint_level': 2}})
        rln = start_as('alice', 'course/hints.py')
        result = self_evaluation(rln)
        for document in (info(rln), result):
            keys = keys_at_any_depth(document)
            assert not {key for key in keys if 'adjust' in key}
            assert params.max_hint_level_attribute not in keys
            assert os.path.basename(script) not in json.dumps(document)
        assert KEY in last_archive(rln)                 # (the archive, which no student reads, has it)

    def test_a_project_whose_file_cannot_be_written_does_not_start(self, tree):          # noqa: F811
        """Nothing is left of it: a project without its file would run with other parameters."""
        write_script(named_in_lab_file(tree), {'*': {'no_hints': True}})
        asked = []

        def no_write(path, kept):
            asked.append((Path(path).name, kept[ATTRIBUTES]))
            raise OSError(28, 'No space left on device')
        with patch.object(adjust_parameters, 'write', no_write), pytest.raises(OSError):
            start_as('alice', 'course/hints.py')
        assert asked == [(params.adjusted_parameters_name, {'no_hints': True})] and _project_dirs() == []

    def test_the_file_is_never_written_over_another_one(self, tree):                     # noqa: F811
        """`write()` makes the file: one that is there, or a link, is refused."""
        target = tree.root / 'target'
        target.write_text('before')
        for there in ('file', 'link'):
            path = tree.root / f'kept-{there}.json'
            path.write_text('before') if there == 'file' else path.symlink_to(target)
            with pytest.raises(FileExistsError):
                adjust_parameters.write(path, {ATTRIBUTES: {'no_hints': True}})
        assert target.read_text() == 'before'


# -- the later commands of the project -------------------------------------------------------------

class TestLaterCommands:
    def test_the_script_runs_once(self, tree):                                           # noqa: F811
        log = tree.root / 'journal'
        write_script(named_in_lab_file(tree), {'*': {'max_hint_level': 2}}, log)
        rln = start_as('alice', 'course/hints.py')
        self_evaluation(rln)
        evaluate(rln)
        take(rln, 'gateway', 1)
        SRE.args.running_lab = rln
        action_stop()
        assert len(told(log)) == 1 and not project(rln).exists()

    def test_a_running_project_keeps_its_parameters_when_the_script_changes(self, tree):  # noqa: F811
        script = write_script(named_in_lab_file(tree), {'*': {'max_hint_level': 1, 'delay_between_self_grade': 5}})
        first = start_as('alice', 'course/hints.py')
        write_script(script, {'*': {'max_hint_level': 2}})
        second = start_as('alice', 'course/hints.py')
        for rln in (first, second):
            older(project(rln) / 'info.json', LONG_AGO * 2)      # written again by the evaluation
            evaluate(rln)
        assert (questions(first)['gateway']['hints'], info(first)['delay_between_self_grade']) == (1, 5)
        assert (questions(second)['gateway']['hints'], info(second)['delay_between_self_grade']) == (2, 0)

    @pytest.mark.parametrize('after', ['removed', 'broken', 'not named'])
    def test_a_running_project_does_not_need_the_script_any_more(self, tree, after):      # noqa: F811
        script = write_script(named_in_lab_file(tree), {'*': {'max_hint_level': 1}})
        rln = start_as('alice', 'course/hints.py')
        if after == 'removed':
            script.unlink()
        elif after == 'broken':
            script.write_text("raise RuntimeError('no')\n")
        else:
            (tree.shipped / 'hints.py').write_text(HINTS_LAB.read_text())
        older(project(rln) / 'info.json', LONG_AGO * 2)
        assert grades(evaluate(rln)) == {'gateway': 4, 'all': 10}
        assert questions(rln)['gateway']['hints'] == 1
        assert take(rln, 'gateway', 1)['levels'] == 1

    def test_over_what_the_titles_file_says_later(self, tree):                           # noqa: F811
        """The file of the directory is still followed, and what the project was given wins."""
        write_script(named_in_lab_file(tree), {'*': {'delay_between_self_grade': 45}})
        rln = start_as('alice', 'course/hints.py')
        settings(tree.course, attributes={'hints.py': {'delay_between_self_grade': 30, 'maximum_mark': 10}})
        result = evaluate(rln)
        assert result['maximum_mark'] == 10 and info(rln)['delay_between_self_grade'] == 45
        # a project started without the script follows the file alone
        (tree.shipped / 'hints.py').write_text(HINTS_LAB.read_text())
        plain = start_as('bob', 'course/hints.py')
        assert info(plain)['delay_between_self_grade'] == 30

    def test_info_json_written_again_keeps_them(self, tree):                              # noqa: F811
        write_script(named_in_lab_file(tree), {'*': {'no_hints': True, 'delay_between_self_grade': 45}})
        rln = start_as('alice', 'course/hints.py')
        path = project(rln) / 'info.json'
        older(path, LONG_AGO * 2)
        inode = path.stat().st_ino
        evaluate(rln)
        assert path.stat().st_ino != inode
        assert keys_about_hints(rln) == [] and info(rln)['delay_between_self_grade'] == 45

    @pytest.mark.parametrize('content, fault', [
        ('{', 'is not a JSON document'),
        ('{"attributes": {"no_hints": "yes"}}', "no_hints = 'yes': true or false is expected"),
        ('{"attributes": {"allow_save_restore": false}}', "'allow_save_restore' is not a parameter a script may"),
    ])
    def test_a_project_whose_file_cannot_be_used(self, tree, capsys, content, fault):    # noqa: F811
        write_script(named_in_lab_file(tree), {'*': {'no_hints': True}})
        rln = start_as('alice', 'course/hints.py')
        os.chmod(kept_file(rln), 0o600)
        kept_file(rln).write_text(content)
        capsys.readouterr()
        with pytest.raises(SystemExit) as e:
            evaluate(rln)
        err = capsys.readouterr().err
        assert e.value.code == 1 and err.startswith(f"sre: adjust_parameters: {kept_file(rln)}") and fault in err
        # a student reads no more than that the project cannot be used
        for command in (lambda: self_evaluation(rln), lambda: take(rln, 'gateway', 1)):
            with pytest.raises(SystemExit):
                command()
            assert capsys.readouterr().err == f"sre: {utils.BAD_PROJECT_ADJUSTMENT}\n"

    def test_a_file_spoiled_while_an_evaluation_runs_does_not_fail_it(self, tree):       # noqa: F811
        """The command read the file and set what it says before anything ran; the evaluation reads
        it again for its archive alone: a file that cannot be used by then leaves the archive
        without the key."""
        write_script(named_in_lab_file(tree), {'*': {'no_hints': True}})
        rln = start_as('alice', 'course/hints.py')
        load_hints = Grade0.load_hints

        def spoil_then_load(grade):
            os.chmod(kept_file(rln), 0o600)
            kept_file(rln).write_text('{')
            return load_hints(grade)
        with patch.object(Grade0, 'load_hints', spoil_then_load):
            evaluate(rln)
        assert KEY not in last_archive(rln) and keys_about_hints(rln) == []

    def test_a_file_that_is_a_link_is_not_followed(self, tree, capsys):                  # noqa: F811
        write_script(named_in_lab_file(tree), {'*': {'no_hints': True}})
        rln = start_as('alice', 'course/hints.py')
        elsewhere = tree.root / 'elsewhere.json'
        kept_file(rln).rename(elsewhere)
        kept_file(rln).symlink_to(elsewhere)
        with pytest.raises(SystemExit):
            evaluate(rln)
        assert 'cannot be read' in capsys.readouterr().err

    @pytest.mark.parametrize('user', [False, True])
    def test_such_a_project_can_still_be_closed(self, tree, capsys, user):               # noqa: F811
        write_script(named_in_lab_file(tree), {'*': {'no_hints': True}})
        rln = start_as('alice', 'course/hints.py')
        os.chmod(kept_file(rln), 0o600)
        kept_file(rln).write_text('{')
        capsys.readouterr()
        with login('alice'):
            SRE.args.running_lab, SRE.args.user = rln, user
            try:
                action_stop()
            finally:
                SRE.args.user = False
        assert capsys.readouterr().err == '' and not project(rln).exists()

    def test_a_file_removed_is_a_project_without_script(self, tree):                     # noqa: F811
        write_script(named_in_lab_file(tree), {'*': {'no_hints': True}})
        rln = start_as('alice', 'course/hints.py')
        kept_file(rln).unlink()
        older(project(rln) / 'info.json', LONG_AGO * 2)
        evaluate(rln)
        assert questions(rln)['gateway']['hints'] == 3 and KEY not in last_archive(rln)


# -- a script that cannot be used ------------------------------------------------------------------

class TestAFaultyScript:
    FAULTS = [
        ("def adjust_parameters(context):\n    return {'allow_save_restore': False}\n",
         "'allow_save_restore' is not a parameter a script may adjust"),
        ("def adjust_parameters(context):\n    return {'no_hints': 'yes'}\n",
         "no_hints = 'yes': true or false is expected"),
        ("def adjust_parameters(context):\n    return ['no_hints']\n",
         "returned ['no_hints']: a table {attribute: value}, or None, is expected"),
        ("def adjust_parameters(context):\n    return {'flavor': 'big'}\n",
         "flavor: the lab defines no Flavor class"),
        ("def adjust_parameters(context):\n    raise ValueError('no group for ' + context.user)\n",
         "failed: ValueError: no group for"),
        ("def adjust_parameters(context):\n    raise SystemExit(0)\n", "failed: SystemExit: 0"),
        ("import nothing_of_that_name\n", "cannot be loaded: ModuleNotFoundError: "),
        ("def other(context):\n    return None\n", "defines no function adjust_parameters(context)"),
    ]

    @pytest.mark.parametrize('text, fault', FAULTS)
    def test_a_privileged_caller_reads_which_script_and_what(self, tree, capsys, text, fault):   # noqa: F811
        script = write_script(named_in_lab_file(tree), text=text)
        code, err = not_started(capsys, 'course/hints.py')
        assert code == 1 and err.startswith(f"sre: adjust_parameters: the script {os.path.realpath(script)}")
        assert fault in err and err.count('\n') == 1

    @pytest.mark.parametrize('text, fault', FAULTS)
    def test_a_student_reads_that_the_lab_cannot_be_used(self, tree, capsys, text, fault):       # noqa: F811
        write_script(named_in_lab_file(tree), text=text)
        with login('alice'):
            code, err = not_started(capsys, 'course/hints.py', user=True)
        assert (code, err) == (1, f"sre: {utils.BAD_ADJUSTMENT}\n")

    def test_a_script_that_is_not_there(self, tree, capsys):                             # noqa: F811
        script = named_in_lab_file(tree)
        code, err = not_started(capsys, 'course/hints.py')
        assert (code, err) == (1, f"sre: adjust_parameters: the script {os.path.realpath(script)} does not "
                                  f"exist (or is not a file)\n")

    def test_a_script_outside_the_directories_of_the_labs(self, tree, capsys, tmp_path, monkeypatch):   # noqa: F811
        monkeypatch.setattr(params, 'authorized_src_dir', [str(tree.root)])
        outside = write_script(tmp_path / 'outside' / 'a.py', {'*': {'no_hints': True}})
        named_in_lab_file(tree, value=str(outside))
        code, err = not_started(capsys, 'course/hints.py')
        assert (code, err) == (1, f"sre: adjust_parameters: the script {os.path.realpath(outside)} is not in a "
                                  f"directory labs are taken from\n")

    @pytest.mark.parametrize('value, said', [(3, 'adjust_parameters = 3: the path of a Python script'),
                                             ('adjust', "adjust_parameters = 'adjust': the path of a Python script")])
    def test_a_name_in_the_lab_file_that_names_no_script(self, tree, capsys, value, said):      # noqa: F811
        (tree.shipped / 'hints.py').write_text(HINTS_LAB.read_text() + f"\n{NAME} = {value!r}\n")
        code, err = not_started(capsys, 'course/hints.py')
        assert code == 1 and err.startswith(f"sre: adjust_parameters: {said}")

    def test_a_name_in_the_titles_file_that_names_no_script(self, tree, capsys):         # noqa: F811
        """A fault of the file of the directory, told as one."""
        path = settings(tree.course, attributes={'hints.py': {NAME: 3}})
        code, err = not_started(capsys, 'course/hints.py')
        assert (code, err) == (1, f'sre: {path}: "@attributes", hints.py: adjust_parameters = 3: the path of a '
                                  f'Python script, or "" for none, is expected\n')
        with login('alice'):
            assert not_started(capsys, 'course/hints.py', user=True) == (1, f"sre: {utils.BAD_LAB_SETTINGS}\n")

    def test_nothing_is_left_of_a_refused_start(self, tree, capsys):                     # noqa: F811
        write_script(named_in_lab_file(tree), text="def adjust_parameters(context):\n    return 3\n")
        not_started(capsys, 'course/hints.py')
        directory = Path(params.sre_projects_dir)
        assert not directory.exists() or list(directory.iterdir()) == []

    def test_the_fault_of_one_login_stops_that_login_alone(self, tree, capsys):          # noqa: F811
        write_script(named_in_lab_file(tree), {'alice': {'no_hints': 3}, 'bob': {'no_hints': True}})
        with login('alice'):
            assert not_started(capsys, 'course/hints.py', user=True)[1] == f"sre: {utils.BAD_ADJUSTMENT}\n"
        assert keys_about_hints(start_as('bob', 'course/hints.py')) == []

    def test_a_running_project_is_not_stopped_by_it(self, tree):                         # noqa: F811
        script = write_script(named_in_lab_file(tree), {'*': {'max_hint_level': 1}})
        rln = start_as('alice', 'course/hints.py')
        script.write_text("def adjust_parameters(context):\n    return 3\n")
        assert grades(evaluate(rln)) == {'gateway': 4, 'all': 10}

    def test_a_lab_whose_flavor_in_the_titles_file_is_faulty_never_asks_its_script(self, tree, capsys):   # noqa: F811
        """The script is told the flavor the directory gives the lab: a faulty one ends the start
        as it does without script, before the script is asked anything."""
        log = tree.root / 'journal'
        write_script(named_in_lab_file(tree, 'flavors.py'), {'*': {'maximum_mark': 10}}, log)
        titles = settings(tree.course, flavors={'flavors.py': 3})
        code, err = not_started(capsys, 'course/flavors.py')
        assert code == 1 and err.startswith(f"sre: {titles}: ") and told(log) == []
        with login('alice'):
            assert not_started(capsys, 'course/flavors.py', user=True)[1] == f"sre: {utils.BAD_LAB_SETTINGS}\n"
        assert told(log) == []


# -- the flavor ------------------------------------------------------------------------------------

class TestTheFlavor:
    def script(self, tree, answers, log=None):                                           # noqa: F811
        return write_script(named_in_lab_file(tree, 'flavors.py'), answers, log)

    def test_a_student_starts_with_it_without_the_form(self, tree):                      # noqa: F811
        script = self.script(tree, {'alice': {'flavor': 'big'}, 'bob': {'flavor': {'size': 'large', 'clients': 2}}})
        alice, bob = start_as('alice', 'course/flavors.py'), start_as('bob', 'course/flavors.py')
        assert machines(alice) == BIG_MACHINES and data_of(alice)['__flavor_name'] == 'big'
        assert machines(bob) == ['client1', 'client2', 'router', 'server'] and '__flavor_name' not in data_of(bob)
        assert kept(alice) == {ATTRIBUTES: {}, FLAVOR: 'big', SCRIPT: os.path.realpath(script)}
        assert kept(bob)[FLAVOR] == {'size': 'large', 'clients': 2}

    def test_a_login_without_flavor_is_asked_the_form(self, tree, capsys):               # noqa: F811
        self.script(tree, {'alice': {'flavor': 'big'}})
        with login('carol'):
            code, _ = not_started(capsys, 'course/flavors.py', user=True)
        assert code == params.exit_code_flavor_form_needed

    def test_it_takes_the_place_of_the_flavor_of_the_directory(self, tree):              # noqa: F811
        self.script(tree, {'alice': {'flavor': 'tiny'}})
        settings(tree.course, flavors={'flavors.py': 'big'})
        alice, bob = start_as('alice', 'course/flavors.py'), start_as('bob', 'course/flavors.py')
        assert flavor_of(alice)['label'] == 'preset tiny' and kept(alice)[FLAVOR] == 'tiny'
        assert machines(bob) == BIG_MACHINES and kept(bob) is None

    def test_values_a_student_may_not_choose(self, tree):                                # noqa: F811
        """As for the flavor of a directory: `allowed_by_user()` is for what a student types."""
        self.script(tree, {'*': {'flavor': {'clients': 3}}})
        assert flavor_of(start_as('alice', 'course/flavors.py'))['clients'] == 3

    def test_a_preset_named_by_the_caller_wins(self, tree):                              # noqa: F811
        """The project did not start with the flavor of the script: its record tells none."""
        script = self.script(tree, {'*': {'flavor': 'big', 'no_mark_on_self_grade': False}})
        rln = start('course/flavors.py', flavor_name='tiny')
        assert flavor_of(rln)['label'] == 'preset tiny' and data_of(rln)['__flavor_name'] == 'tiny'
        assert kept(rln) == {ATTRIBUTES: {'no_mark_on_self_grade': False}, SCRIPT: os.path.realpath(script)}

    def test_a_flavor_alone_that_was_not_used_leaves_no_file(self, tree):                # noqa: F811
        self.script(tree, {'*': {'flavor': 'big'}})
        assert kept(start('course/flavors.py', flavor_name='tiny')) is None

    def test_the_values_of_a_privileged_caller_win(self, tree):                          # noqa: F811
        self.script(tree, {'*': {'flavor': 'big'}})
        SRE.args.flavor_json = json.dumps({'clients': '2'})
        rln = start('course/flavors.py')
        assert flavor_of(rln) == {'size': 'small', 'clients': 2, 'hosts': True, 'label': 'plain'}
        assert kept(rln) is None

    @pytest.mark.parametrize('given', [{'flavor_json': '{"clients": "2"}'}, {'flavor': ['clients:2']}])
    def test_the_values_of_a_student_are_refused(self, tree, capsys, given):             # noqa: F811
        self.script(tree, {'alice': {'flavor': 'big'}})
        for name, value in given.items():
            setattr(SRE.args, name, value)
        with login('alice'):
            code, err = not_started(capsys, 'course/flavors.py', user=True)
        assert (code, err) == (1, f"sre: {start_cmd.FLAVOR_ALREADY_SET}\n")
        # a login the script gives no flavor chooses in the form, as before
        assert flavor_of(start_as('bob', 'course/flavors.py'))['clients'] == 2

    def test_a_data_version_does_not_take_it(self, tree):                                # noqa: F811
        text = LAB.read_text()
        before = "def generate(cls, flavor: Flavor = None):"
        (tree.shipped / 'versions.py').write_text(
            text.replace(before, "def generate(cls, flavor: Flavor = None, data_version=None):")
            + f"\n{NAME} = 'tools/adjust.py'\n")
        write_script(tree.shipped / 'tools' / 'adjust.py', {'*': {'flavor': 'big', 'maximum_mark': 10}})
        SRE.args.data_version = '7'
        try:
            rln = start('shipped/versions.py')
        finally:
            SRE.args.data_version = None
        assert machines(rln) == DEFAULT_MACHINES and kept(rln)[ATTRIBUTES] == {'maximum_mark': 10}
        assert FLAVOR not in kept(rln)

    def test_the_form_of_a_lab_whose_script_gives_no_flavor(self, tree, capsys):         # noqa: F811
        """The lab starts twice, once for its form and once with the values: the script is
        asked both times, and the project gets the attributes of its second answer."""
        log = tree.root / 'journal'
        self.script(tree, {'alice': {'no_mark_on_self_grade': False}}, log)
        with login('alice'):
            code, _ = not_started(capsys, 'course/flavors.py', user=True)
        assert code == params.exit_code_flavor_form_needed and len(told(log)) == 1
        SRE.args.flavor_json = json.dumps({'clients': '2'})
        rln = start_as('alice', 'course/flavors.py')
        assert len(told(log)) == 2 and flavor_of(rln)['clients'] == 2
        assert kept(rln)[ATTRIBUTES] == {'no_mark_on_self_grade': False} and FLAVOR not in kept(rln)

    def test_the_script_turns_the_form_off(self, tree):                                  # noqa: F811
        self.script(tree, {'alice': {'flavor_form_at_startup': False}})
        rln = start_as('alice', 'course/flavors.py')
        assert flavor_of(rln) == {'size': 'small', 'clients': 1, 'hosts': True, 'label': 'plain'}

    @pytest.mark.parametrize('value, fault', [
        ('nothing', "the Flavor of the lab has no preset named 'nothing'"),
        ({'size': 'medium'}, "size = 'medium': one of 'small', 'large' is expected"),
        (3, "3 is neither the name of a preset nor a table of field values"),
    ])
    def test_a_flavor_the_lab_does_not_take(self, tree, capsys, value, fault):           # noqa: F811
        script = self.script(tree, {'*': {'flavor': value}})
        code, err = not_started(capsys, 'course/flavors.py')
        assert (code, err) == (1, f"sre: adjust_parameters: the script {os.path.realpath(script)}: flavor: {fault}\n")
        # also for a caller who names a preset: no start of the lab with a script that cannot be used
        assert not_started(capsys, 'course/flavors.py', flavor_name='tiny')[0] == 1

    def test_the_preset_of_an_exam_wins(self, tree):                                     # noqa: F811
        self.script(tree, {'*': {'flavor': 'big', 'no_mark_on_self_grade': False}})
        (Path(params.sre_pub_dir) / params.exam_json_name).write_text(
            json.dumps({params.exam_labs: [['course/flavors.py', 'tiny']]}))
        pre_start_exam.action_pre_start_exam()
        (rln,) = _project_dirs()
        assert data_of(rln)['__flavor_name'] == 'tiny' and FLAVOR not in kept(rln)

    def test_the_lab_of_an_exam_takes_it(self, tree):                                    # noqa: F811
        self.script(tree, {'*': {'flavor': 'big'}})
        (Path(params.sre_pub_dir) / params.exam_json_name).write_text(
            json.dumps({params.exam_labs: [['course/flavors.py', None]]}))
        pre_start_exam.action_pre_start_exam()
        (rln,) = _project_dirs()
        assert machines(rln) == BIG_MACHINES and kept(rln)[FLAVOR] == 'big'


# -- restore ---------------------------------------------------------------------------------------

class TestRestore:
    def restored(self, rln, tmp_path, name=None) -> str:
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))
        with login(name if name is not None else params.get_username_from_running_lab_name(rln)):
            with open(out, 'rb') as f:
                return do_action_restore(f)

    def test_the_script_runs_again(self, tree, save_restore_env, tmp_path):              # noqa: F811
        log = tree.root / 'journal'
        script = write_script(named_in_lab_file(tree), {'*': {'max_hint_level': 1}}, log)
        rln = start_as('alice', 'course/hints.py')
        write_script(script, {'*': {'max_hint_level': 2, 'delay_between_self_grade': 9}}, log)
        new = self.restored(rln, tmp_path)
        assert [(call['restore'], call['user']) for call in told(log)] == [(False, 'alice'), (True, 'alice')]
        assert new != rln and kept(new)[ATTRIBUTES] == {'max_hint_level': 2, 'delay_between_self_grade': 9}
        assert (questions(new)['gateway']['hints'], info(new)['delay_between_self_grade']) == (2, 9)
        # the project of before is as it was
        assert kept(rln)[ATTRIBUTES] == {'max_hint_level': 1}

    def test_the_file_of_the_saved_project_is_not_brought_back(self, tree, save_restore_env, tmp_path):   # noqa: F811
        """A save file is the student's to write: what counts is what the script says now."""
        script = write_script(named_in_lab_file(tree), {'*': {'no_hints': True}})
        rln = start_as('alice', 'course/hints.py')
        script.write_text("def adjust_parameters(context):\n    return None\n")
        new = self.restored(rln, tmp_path)
        assert kept(new) is None and questions(new)['gateway']['hints'] == 3

    def test_the_flavor_is_the_one_of_the_saved_project(self, tree, save_restore_env, tmp_path):   # noqa: F811
        script = write_script(named_in_lab_file(tree, 'flavors.py'), {'*': {'flavor': 'big', 'maximum_mark': 10}})
        rln = start_as('alice', 'course/flavors.py')
        write_script(script, {'*': {'flavor': 'tiny', 'maximum_mark': 12}})
        new = self.restored(rln, tmp_path)
        assert machines(new) == BIG_MACHINES and data_of(new)['__flavor_name'] == 'big'
        assert kept(new) == {ATTRIBUTES: {'maximum_mark': 12}, SCRIPT: os.path.realpath(script)}

    def test_a_flavor_alone_at_a_restore_leaves_no_file(self, tree, save_restore_env, tmp_path):   # noqa: F811
        write_script(named_in_lab_file(tree, 'flavors.py'), {'*': {'flavor': 'big'}})
        rln = start_as('alice', 'course/flavors.py')
        assert kept(self.restored(rln, tmp_path)) is None

    def test_a_script_that_fails_refuses_the_restore(self, tree, save_restore_env, tmp_path, capsys):   # noqa: F811
        script = write_script(named_in_lab_file(tree), {'*': {'no_hints': True}})
        rln = start_as('alice', 'course/hints.py')
        script.write_text("def adjust_parameters(context):\n    return 3\n")
        before = _project_dirs()
        capsys.readouterr()
        with pytest.raises(SystemExit) as e:
            self.restored(rln, tmp_path)
        assert e.value.code == 1 and _project_dirs() == before
        assert capsys.readouterr().err.startswith(
            f"sre: adjust_parameters: the script {os.path.realpath(script)} returned 3")

    def test_the_modes_of_the_restored_project(self, tree, save_restore_env, tmp_path):   # noqa: F811
        """What the script is told is the new project: the debug mode the save file carries, the
        instructor mode asked for at the restore."""
        log = tree.root / 'journal'
        write_script(named_in_lab_file(tree), {}, log)
        SRE.args.debug_project = True
        try:
            rln = start('course/hints.py')
        finally:
            SRE.args.debug_project = False
        plain = start('course/hints.py')
        for saved, instructor_mode in ((rln, False), (plain, True)):
            out = tmp_path / f'{instructor_mode}.sre'
            do_action_save(saved, output=str(out))
            with open(out, 'rb') as f:
                do_action_restore(f, instructor_mode=instructor_mode)
        assert [(call['restore'], call['debug_project'], call['instructor_mode']) for call in told(log)] == [
            (False, True, False), (False, False, False), (True, True, False), (True, False, True)]


# -- an exam ---------------------------------------------------------------------------------------

class TestAnExam:
    def test_the_projects_of_an_exam_are_adjusted_too(self, tree):                       # noqa: F811
        write_script(named_in_lab_file(tree), {'alice': {'max_hint_level': 1}})
        (Path(params.sre_pub_dir) / params.exam_json_name).write_text(
            json.dumps({params.exam_labs: [['course/hints.py', None]]}))
        with login('alice'):
            SRE.args.user = True
            try:
                pre_start_exam.action_pre_start_exam()
            finally:
                SRE.args.user = False
        (rln,) = _project_dirs()
        assert params.get_username_from_running_lab_name(rln) == 'alice'
        assert questions(rln)['gateway']['hints'] == 1 and kept(rln)[ATTRIBUTES] == {'max_hint_level': 1}

    def test_a_script_that_fails_starts_no_exam_project(self, tree, capsys):             # noqa: F811
        write_script(named_in_lab_file(tree), text="def adjust_parameters(context):\n    return 3\n")
        (Path(params.sre_pub_dir) / params.exam_json_name).write_text(
            json.dumps({params.exam_labs: [['course/hints.py', None]]}))
        with pytest.raises(SystemExit):
            pre_start_exam.action_pre_start_exam()
        assert _project_dirs() == []


# -- the archives ----------------------------------------------------------------------------------

def re_eval(paths, lab, tmp_path, capsys) -> tuple:                                      # noqa: F811
    """Grade the archives *paths* again with *lab*: ``({archive name: archive}, stderr)``; the
    stderr without what it tells of the sources of the archives."""
    out = tmp_path / f'out{len(list(tmp_path.glob("out*")))}'
    out.mkdir()
    args = SRE.args
    args.srelab, args.files, args.output_dir = str(lab), [str(path) for path in paths], str(out)
    args.prefix, args.recursive, args.update_web = 're_', False, False
    capsys.readouterr()
    action_re_eval()
    graded = {path.name: _read_archive(out / f're_{path.name}') for path in paths
              if (out / f're_{path.name}').exists()}
    return graded, without_sources(capsys.readouterr().err)


def check_eval(path, capsys, lab=None) -> tuple:
    SRE.args.srelab, SRE.args.files = (str(lab) if lab is not None else None), [str(path)]
    capsys.readouterr()
    action_check_eval()
    captured = capsys.readouterr()
    return captured.out, captured.err


def graded_elements(archive) -> dict:
    return {e['title']: e['grade'] for e in archive['grade_list']}


class TestTheArchives:
    def test_the_archive_of_an_adjusted_project_tells_it(self, tree):                    # noqa: F811
        script = write_script(named_in_lab_file(tree), {'alice': {'hint_penalties': ('20%', '30%', '40%')}})
        rln = start_as('alice', 'course/hints.py')
        evaluate(rln)
        # (an archive gives its arrays back as tuples)
        assert last_archive(rln)[KEY] == {ATTRIBUTES: {'hint_penalties': ('20%', '30%', '40%')},
                                         SCRIPT: os.path.realpath(script)}

    def test_no_other_archive_has_the_key(self, tree):                                   # noqa: F811
        """A lab without script, and a login whose script adjusts nothing: the keys of before."""
        plain = start_as('alice', 'course/hints.py')
        evaluate(plain)
        write_script(named_in_lab_file(tree), {'alice': {'no_hints': False}})
        adjusted, untouched = start_as('alice', 'course/hints.py'), start_as('bob', 'course/hints.py')
        for rln in (adjusted, untouched):
            evaluate(rln)
        assert set(last_archive(adjusted)) - set(last_archive(plain)) == {KEY}
        assert set(last_archive(untouched)) == set(last_archive(plain))
        assert KEY not in last_archive(plain)

    def test_an_archive_without_it_is_written_as_before(self, tree):                     # noqa: F811
        """The same evaluation saved by a library that knows nothing of the script: the same
        archive, key for key and value for value."""
        rln = start_as('alice', 'course/hints.py')
        evaluate(rln)
        now = last_archive(rln)
        archives(rln)[-1].unlink()
        with patch.object(Grade0, 'load_adjusted_parameters', lambda self: None):
            evaluate(rln)
        before = last_archive(rln)
        for archive in (now, before):
            archive.pop(params.eval_date_keyword, None)
        assert now == before

    def test_each_archive_is_graded_again_with_the_parameters_of_its_project(self, tree, tmp_path, capsys):   # noqa: F811
        """Three projects of one lab in one run of re-eval, the one in the middle with a table:
        its key is written back as it was, the two others get none."""
        write_script(named_in_lab_file(tree), {'alice': {'no_hints': True}})
        paths, stored = {}, {}
        for name in ('bob', 'alice', 'carol'):
            rln = start_as(name, 'course/hints.py')
            if name != 'alice':
                take(rln, 'gateway', 1)
            evaluate(rln)
            paths[name], stored[name] = archives(rln)[-1], last_archive(rln)
        graded, err = re_eval([paths['bob'], paths['alice'], paths['carol']], tree.course / 'hints.py',
                              tmp_path, capsys)
        assert [graded_elements(graded[paths[name].name])['gateway'] for name in ('bob', 'alice', 'carol')] == [
            3, 4, 3]
        assert graded[paths['alice'].name][KEY] == stored['alice'][KEY] != {}
        assert KEY not in graded[paths['bob'].name] and KEY not in graded[paths['carol'].name]
        assert err.splitlines() == ["1 archive(s) graded with the parameters adjusted at the start of their "
                                    "project (adjusted_parameters)"]

    def test_the_parameters_of_an_archive_change_its_new_grade(self, tree, tmp_path, capsys):   # noqa: F811
        """The hint alice took costs nothing in her project, whose hints the script ignores,
        and one point in the lab as its file says."""
        script = write_script(named_in_lab_file(tree), {})
        rln = start_as('alice', 'course/hints.py')
        take(rln, 'gateway', 1)
        evaluate(rln)
        plain = archives(rln)[-1]
        write_script(script, {'alice': {'no_hints': True}})
        adjusted_rln = start_as('alice', 'course/hints.py')
        evaluate(adjusted_rln)
        adjusted = archives(adjusted_rln)[-1]
        # the archive of the adjusted project given the hints of the other one
        archive = _read_archive(adjusted)
        archive[params.archive_hints_keyword] = _read_archive(plain)[params.archive_hints_keyword]
        write_back(adjusted, archive)
        for order in ([plain, adjusted], [adjusted, plain]):
            graded, err = re_eval(order, tree.course / 'hints.py', tmp_path, capsys)
            assert graded_elements(graded[plain.name])['gateway'] == 3
            assert graded_elements(graded[adjusted.name])['gateway'] == 4
            assert err.startswith('1 archive(s) graded with the parameters adjusted')

    def test_nothing_is_said_when_no_archive_has_them(self, tree, tmp_path, capsys):     # noqa: F811
        rln = start_as('alice', 'course/hints.py')
        evaluate(rln)
        assert re_eval([archives(rln)[-1]], tree.course / 'hints.py', tmp_path, capsys)[1] == ''

    def test_an_archive_whose_parameters_cannot_be_used_is_skipped(self, tree, tmp_path, capsys):   # noqa: F811
        write_script(named_in_lab_file(tree), {'alice': {'no_hints': True}})
        good, bad = start_as('bob', 'course/hints.py'), start_as('alice', 'course/hints.py')
        for rln in (good, bad):
            evaluate(rln)
        archive = last_archive(bad)
        archive[KEY] = {ATTRIBUTES: {'no_hints': 'yes'}}
        write_back(archives(bad)[-1], archive)
        graded, err = re_eval([archives(bad)[-1], archives(good)[-1]], tree.course / 'hints.py', tmp_path, capsys)
        assert list(graded) == [archives(good)[-1].name]
        assert err == (f"error: {archives(bad)[-1]}: the adjusted parameters of the archive: no_hints = 'yes': "
                       f"true or false is expected\n")

    def test_check_eval_grades_with_them(self, tree, capsys):                            # noqa: F811
        script = write_script(named_in_lab_file(tree), {'alice': {'no_hints': True}})
        adjusted, plain = start_as('alice', 'course/hints.py'), start_as('bob', 'course/hints.py')
        take(plain, 'gateway', 1)
        for rln in (adjusted, plain):
            evaluate(rln)
            out, err = check_eval(archives(rln)[-1], capsys)
            assert 'identical' in out and 'DIFFERS' not in out
        # the lab graded again without the table would differ: the grade follows it
        archive = last_archive(plain)
        archive[KEY] = {ATTRIBUTES: {'no_hints': True}, SCRIPT: os.path.realpath(script)}
        write_back(archives(plain)[-1], archive)
        assert 'DIFFERS' in check_eval(archives(plain)[-1], capsys)[0]

    def test_check_eval_skips_an_archive_whose_parameters_cannot_be_used(self, tree, capsys):   # noqa: F811
        rln = start_as('alice', 'course/hints.py')
        evaluate(rln)
        archive = last_archive(rln)
        archive[KEY] = 'nonsense'
        write_back(archives(rln)[-1], archive)
        out, err = check_eval(archives(rln)[-1], capsys)
        assert 'identical' not in out and 'DIFFERS' not in out
        assert err == (f"error: {archives(rln)[-1]}: the adjusted parameters of the archive: 'nonsense' is not "
                       f"a table\n")


# -- the highest level of the hints ----------------------------------------------------------------

class TestTheHighestLevelOfTheHints:
    def capped(self, tree, level) -> str:                                                # noqa: F811
        """A project of a lab whose file caps the hints at *level*."""
        (tree.shipped / 'capped.py').write_text(
            HINTS_LAB.read_text() + f"\n{params.max_hint_level_attribute} = {level!r}\n")
        older(tree.shipped / 'capped.py', LONG_AGO)
        return start_as('alice', 'shipped/capped.py')

    def test_the_name_and_its_kind(self):
        assert params.max_hint_level_attribute == 'max_hint_level'
        assert params.titles_attribute_kinds['max_hint_level'] == params.titles_attribute_count

    def test_a_lab_that_sets_none_offers_every_level(self, tree):                        # noqa: F811
        rln = start_as('alice', 'shipped/hints.py')
        assert [questions(rln)[name]['hints'] for name in ('gateway', 'mask', 'reading')] == [3, 1, 1]

    def test_the_levels_a_student_is_offered(self, tree):                                # noqa: F811
        rln = self.capped(tree, 2)
        assert [questions(rln)[name]['hints'] for name in ('gateway', 'mask', 'reading')] == [2, 1, 1]
        assert take(rln, 'gateway', 1) == {'question': 'gateway', 'level': 1, 'levels': 2, 'revealed': True}
        assert take(rln, 'gateway', 2)['level'] == 2

    def test_a_level_above_it_is_refused(self, tree, capsys):                            # noqa: F811
        rln = self.capped(tree, 2)
        take(rln, 'gateway', 1)
        take(rln, 'gateway', 2)
        capsys.readouterr()
        with pytest.raises(SystemExit):
            take(rln, 'gateway', 3)
        assert 'this question has 2 level(s) of hints' in capsys.readouterr().err
        assert len((project(rln) / '.private' / 'hints.log').read_text().splitlines()) == 2

    def test_the_text_of_a_level_above_it_is_not_in_info_json(self, tree):               # noqa: F811
        rln = self.capped(tree, 1)
        take(rln, 'gateway', 1)
        text = (project(rln) / 'info.json').read_text()
        assert 'FIRST-HINT' in text and 'SECOND-HINT' not in text and 'THIRD-HINT' not in text

    def test_zero_offers_none(self, tree, capsys):                                       # noqa: F811
        rln = self.capped(tree, 0)
        assert [questions(rln)[name].get('hints', 0) for name in ('gateway', 'mask', 'reading')] == [0, 0, 0]
        with pytest.raises(SystemExit):
            take(rln, 'gateway', 1)
        assert 'this question has no hint' in capsys.readouterr().err

    def test_above_the_levels_of_the_lab_changes_nothing(self, tree):                    # noqa: F811
        rln = self.capped(tree, 7)
        assert [questions(rln)[name]['hints'] for name in ('gateway', 'mask', 'reading')] == [3, 1, 1]

    def test_from_the_titles_file(self, tree):                                           # noqa: F811
        settings(tree.course, attributes={ALL: {'max_hint_level': 1}})
        assert questions(start_as('alice', 'course/hints.py'))['gateway']['hints'] == 1
        assert questions(start_as('alice', 'shipped/hints.py'))['gateway']['hints'] == 3

    def test_from_the_script_for_one_student(self, tree):                                # noqa: F811
        write_script(named_in_lab_file(tree), {'alice': {'max_hint_level': 1}})
        assert questions(start_as('alice', 'course/hints.py'))['gateway']['hints'] == 1
        assert questions(start_as('bob', 'course/hints.py'))['gateway']['hints'] == 3

    def test_a_level_taken_above_it_counts_for_nothing(self, tree):                      # noqa: F811
        """The cap comes while the project runs (the file of its directory): the three levels
        the student took before count as one, in the grade, the archive and what is shown."""
        rln = start_as('alice', 'course/hints.py')
        for level in (1, 2, 3):
            take(rln, 'gateway', level)
        assert grades(evaluate(rln)) == {'gateway': 1, 'all': 7}
        # (the file of the directory must be newer than info.json for it to be written again: on
        # Linux two files written within one tick of the clock, 4 ms, have the same time)
        older(project(rln) / 'info.json')
        settings(tree.course, attributes={'hints.py': {'max_hint_level': 1}})
        assert grades(evaluate(rln)) == {'gateway': 3, 'all': 9}
        assert (questions(rln)['gateway']['hints'], questions(rln)['gateway']['hints_used']) == (1, 1)
        taken = last_archive(rln)[params.archive_hints_keyword]
        assert [(e['question'], e['level'], e['levels']) for e in taken] == [('gateway', 1, 1)]
        text = (project(rln) / 'info.json').read_text()
        assert 'FIRST-HINT' in text and 'SECOND-HINT' not in text
        # the cap gone: they count again
        settings(tree.course, attributes={})
        assert grades(evaluate(rln)) == {'gateway': 1, 'all': 7}

    def test_what_the_hints_cost_stops_at_it(self, tree):                                # noqa: F811
        """Penalties of 10, 20 and 40 % by order, capped at the second level."""
        settings(tree.course, attributes={'hints.py': {
            'hint_penalties': ['10%', '20%', '40%'], 'hint_penalties_by_order': True}})
        rln = start_as('alice', 'course/hints.py')
        for level in (1, 2, 3):
            take(rln, 'gateway', level)
        evaluate(rln)
        uncapped = {e['title']: e.get(params.hint_penalty_keyword) for e in last_archive(rln)['grade_list']}
        older(project(rln) / 'info.json')                 # the file written next is newer than it
        settings(tree.course, attributes={'hints.py': {
            'hint_penalties': ['10%', '20%', '40%'], 'hint_penalties_by_order': True, 'max_hint_level': 2}})
        evaluate(rln)
        capped = {e['title']: e.get(params.hint_penalty_keyword) for e in last_archive(rln)['grade_list']}
        # three levels taken: 40 % of the 1 point obtained; two that count: 20 % of the 2 points
        assert uncapped['gateway']['exo'] == {'kind': 'percent', 'value': 40, 'points': 0.4}
        assert capped['gateway']['exo'] == {'kind': 'percent', 'value': 20, 'points': 0.4}
        assert capped['gateway']['self'] == capped['gateway']['exo']
        # and what the student reads beside the button stops there too
        assert questions(rln)['gateway'][params.info_hint_costs_keyword]['self'] == [
            [['percent', 10, 1]], [['percent', 20, 1]]]

    def test_an_instructor_still_reads_every_level(self, tree):                          # noqa: F811
        """As with `no_hints`: the texts of a debug project are those of the lab."""
        (tree.shipped / 'capped.py').write_text(HINTS_LAB.read_text() + "\nmax_hint_level = 1\n")
        SRE.args.debug_project = True
        try:
            rln = start('shipped/capped.py')
        finally:
            SRE.args.debug_project = False
        text = (project(rln) / 'info.json').read_text()
        assert 'FIRST-HINT' in text and 'SECOND-HINT' in text and 'THIRD-HINT' in text

    @pytest.mark.parametrize('value', [-1, 1.5, '2', True])
    def test_a_value_that_is_no_level_is_no_cap(self, tree, capsys, value):              # noqa: F811
        """The lab file is the instructor's: told to a privileged caller, every level offered."""
        (tree.shipped / 'capped.py').write_text(HINTS_LAB.read_text() + f"\nmax_hint_level = {value!r}\n")
        capsys.readouterr()
        rln = start('shipped/capped.py')
        assert questions(rln)['gateway']['hints'] == 3
        assert (f"max_hint_level = {value!r} of the lab: a whole number, 0 or more, is expected; every level of "
                f"the hints is offered") in capsys.readouterr().err

    def test_the_setting_is_read_from_the_lab(self):
        module = type('Lab', (), {})()
        assert utils.lab_max_hint_level(module) == (None, None)
        module.max_hint_level = 2
        assert utils.lab_max_hint_level(module) == (2, None)
        module.max_hint_level = 0
        assert utils.lab_max_hint_level(module) == (0, None)
        module.max_hint_level = None
        assert utils.lab_max_hint_level(module) == (None, None)


# -- several projects evaluated at once ------------------------------------------------------------

class TestSeveralProjectsAtOnce:
    """`sre eval-all` (and the exam commands) import one lab module per project, each in its
    own thread, under one name of ``sys.modules``: each evaluation reads its own module."""

    def test_two_projects_of_one_lab_keep_their_own_parameters(self, tree, mock_sre_args, monkeypatch):   # noqa: F811
        write_script(named_in_lab_file(tree), {
            'alice': {'delay_between_self_grade': 11, 'max_hint_level': 1},
            'bob': {'delay_between_self_grade': 22, 'no_hints': True}})
        alice, bob = start_as('alice', 'course/hints.py'), start_as('bob', 'course/hints.py')
        for rln in (alice, bob):
            os.utime(project(rln) / 'info.json', (1, 1))            # written again by the evaluation
        # both evaluations have imported their lab before either goes on to write info.json
        both_started = threading.Barrier(2, timeout=20)
        threads = set()

        def wait_for_the_other_evaluation(username):
            threads.add(threading.get_ident())
            both_started.wait()
        monkeypatch.setattr(eval_cmd, 'set_sudo_uid_for_username', wait_for_the_other_evaluation)
        mock_sre_args.display_grades = False
        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            action_eval_all()
        assert len(threads) == 2 and not both_started.broken
        assert all((project(rln) / 'info.json').stat().st_mtime != 1 for rln in (alice, bob))
        assert info(alice)['delay_between_self_grade'] == 11 and questions(alice)['gateway']['hints'] == 1
        assert info(bob)['delay_between_self_grade'] == 22 and keys_about_hints(bob) == []
        assert last_archive(alice)[KEY][ATTRIBUTES] == {'delay_between_self_grade': 11, 'max_hint_level': 1}
        assert last_archive(bob)[KEY][ATTRIBUTES] == {'delay_between_self_grade': 22, 'no_hints': True}

    def test_the_module_of_a_thread(self):
        """`utils.lab_module()`: the entry of ``sys.modules``, but in a thread that imported a
        lab of its own when another thread imported one since."""
        import sys
        import types
        name = params.srelab_py_name.removesuffix('.py')
        mine, theirs, placed = (types.ModuleType(name) for _ in range(3))
        seen = {}
        entry_of_before = sys.modules.get(name)
        local_of_before = getattr(utils._lab_of_thread, 'module', None)

        def other_thread():
            sys.modules[name] = theirs
            utils._lab_module_imported(theirs)

        def worker():
            sys.modules[name] = mine
            utils._lab_module_imported(mine)
            seen['own'] = utils.lab_module()
            thread = threading.Thread(target=other_thread)
            thread.start()
            thread.join()
            seen['after another import'] = utils.lab_module()
            sys.modules[name] = placed                # (put there by something that is no import)
            seen['an entry nobody imported'] = utils.lab_module()

        def fresh_thread():
            seen['a thread without lab'] = utils.lab_module()
        try:
            for target in (worker, fresh_thread):
                thread = threading.Thread(target=target)
                thread.start()
                thread.join()
            sys.modules[name] = theirs
            seen['the main thread'] = utils.lab_module()
            del sys.modules[name]
            seen['no lab'] = utils.lab_module()
        finally:
            if entry_of_before is not None:
                sys.modules[name] = entry_of_before
            else:
                sys.modules.pop(name, None)
            utils._lab_of_thread.module = local_of_before
        assert seen == {'own': mine, 'after another import': mine, 'an entry nobody imported': placed,
                        'a thread without lab': placed, 'the main thread': theirs, 'no lab': None}
