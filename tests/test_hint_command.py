"""The hints of a lab in a running project: `sre hint`, what `info.json` tells a student, the
grading and the archives.

The real commands (`action_hint()`, `do_eval()`, `sre cat`, `re-eval`, `check-eval`, save and
restore) on a real project of tests/labs/hints_test_lab.py, with the stubbed engine.  The rule
these tests keep: a hint the student did not take is in no file a student reads."""
import io
import json
import os
import re
import stat
import threading
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from SRE import hints as hints_log
from SRE import params, save_archive
from SRE.command import cat
from SRE.command import hint as hint_cmd
from SRE.command.check_eval import action_check_eval
from SRE.command.eval import do_eval
from SRE.command.re_eval import action_re_eval
from SRE.command.restore import do_action_restore
from SRE.command.save import do_action_save
from SRE.instructor_text import has_instructor, hint_levels, strip_instructor, unwrap_instructor
from SRE.lib_sre import Grade0
from SRE.params import SRE
from test_functional import (_fake_run_tests_on_machine, _read_archive, functional_env,  # noqa: F401  (fixtures)
                             save_restore_env)
from test_project_engine import _start

LAB = Path(__file__).parent / 'labs' / 'hints_test_lab.py'

# what each level of the first question says, in both languages of the lab
FIRST = ('FIRST-HINT', 'PREMIER-INDICE')
SECOND = ('SECOND-HINT:', 'DEUXIEME-INDICE :', 'SECOND-HINT-AGAIN: the value is 42', 'DEUXIEME-INDICE-ENCORE')
THIRD = ('THIRD-HINT', 'TROISIEME-INDICE')
OTHERS = ('FORM-HINT', 'DUMMY-HINT')
SOLUTION = ('SOLUTION',)
EVERY_SECRET = FIRST + SECOND + THIRD + OTHERS + SOLUTION
# the line of a lab file that ignores its hints
NO_HINTS = "\nno_hints = True\n"


@pytest.fixture
def env(functional_env, mock_sre_args, monkeypatch):    # noqa: F811
    """The environment of the functional tests for `sre hint` and the instructor-mode commands;
    the projects are not debug projects (an unset flag of the MagicMock args is truthy)."""
    import SRE.command.instructor_mode as instructor_cmd
    for module in (hint_cmd, instructor_cmd):
        monkeypatch.setattr(module, 'drop_privileges_permanently_if_not_needed', lambda net_scheme: None)
        monkeypatch.setattr(module, 'set_sudo_uid_for_username', lambda username: None)
    mock_sre_args.debug_project = False
    return functional_env


def start(**kwargs) -> str:
    return _start(lab=kwargs.pop('lab', LAB), **kwargs)


def project(rln) -> Path:
    return Path(params.sre_projects_dir) / rln


def raw_info(rln) -> str:
    return (project(rln) / 'info.json').read_text()


def info(rln) -> dict:
    return json.loads(raw_info(rln))


def keys_about_hints(rln) -> list:
    """The keys of info.json, at any depth, that name the hints (the values are not looked at:
    the name of the lab holds the path of the tree the tests run in)."""
    found = []

    def walk(value):
        if isinstance(value, dict):
            found.extend(key for key in value if 'hint' in key)
            for inner in value.values():
                walk(inner)
        elif isinstance(value, list):
            for inner in value:
                walk(inner)
    walk(info(rln))
    return sorted(found)


def questions(rln) -> dict:
    """The questions of info.json by their hash."""
    return {q['question_hash']: q for q in info(rln)['questions']}


def log_of(rln) -> Path:
    return Path(params.hints_log_filename(rln))


def take(rln, question, level, user=True) -> dict:
    """Run `sre [--user] hint`; what it prints."""
    args = SRE.args
    args.running_lab, args.question, args.level, args.user = rln, question, level, user
    out = io.StringIO()
    try:
        with redirect_stdout(out):
            hint_cmd.action_hint()
    finally:
        args.user = False
    return json.loads(out.getvalue())


def refused(rln, question, level, capsys) -> str:
    """The command must exit 1, print nothing on its output and leave the project as it was."""
    before = raw_info(rln), log_of(rln).read_bytes() if log_of(rln).is_file() else None
    capsys.readouterr()
    with pytest.raises(SystemExit) as e:
        take(rln, question, level)
    assert e.value.code == 1
    assert (raw_info(rln), log_of(rln).read_bytes() if log_of(rln).is_file() else None) == before
    return capsys.readouterr().err


def evaluate(rln) -> dict:
    """Evaluate the project; the archive of that evaluation."""
    with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
        do_eval(running_lab_name=rln, print_result=False)
    return _read_archive(archives(rln)[-1])


def archives(rln) -> list:
    return sorted(path for path in Path(params.archive_dirs[0]).iterdir() if rln in path.name)


def grades(archive) -> dict:
    return {element['title']: element['grade'] for element in archive['grade_list']}


# -- what a student reads ------------------------------------------------------------------------

class TestInfoJson:
    def test_a_new_project_holds_no_hint(self, env):
        rln = start()
        raw = raw_info(rln)
        for secret in EVERY_SECRET:
            assert secret not in raw
        found = questions(rln)
        assert {h: (q.get('hints'), q.get('hints_used')) for h, q in found.items()} == {
            'gateway': (3, 0), 'mask': (1, 0), 'remark': (None, None), 'reading': (1, 0)}
        assert not any(has_instructor(q['description']) or has_instructor(q['title']) for q in found.values())
        assert found['gateway']['description'] == {'en': 'Which gateway does the client use?',
                                                   'fr': 'Quelle passerelle le client utilise-t-il ?'}
        assert info(rln)['hints_text'] == {
            'en': 'Hints taken: 0. Each hint of the first question costs one point.',
            'fr': 'Indices pris : 0. Chaque indice de la première question coûte un point.'}
        assert not log_of(rln).exists()

    def test_each_level_taken_is_there_and_no_other(self, env):
        rln = start()
        shown = ()
        for level, texts in ((1, FIRST), (2, SECOND), (3, THIRD)):
            assert take(rln, 'gateway', level) == {'question': 'gateway', 'level': level, 'levels': 3,
                                                   'revealed': True}
            shown += texts
            raw = raw_info(rln)
            assert all(text in raw for text in shown)
            assert not any(secret in raw for secret in EVERY_SECRET if secret not in shown)
            question = questions(rln)['gateway']
            assert (question['hints'], question['hints_used']) == (3, level)
            # the hints are fragments of the description, with their level: the interface draws them
            assert hint_levels(question['description']) == list(range(1, level + 1))
            assert strip_instructor(question['description'])['en'] == 'Which gateway does the client use?'
            assert info(rln)['hints_text']['en'].startswith(f'Hints taken: {level}.')
        # the questions nobody asked a hint of are as they were
        assert (questions(rln)['mask']['hints_used'], questions(rln)['reading']['hints_used']) == (0, 0)

    def test_the_levels_of_one_question_keep_their_order_in_the_text(self, env):
        rln = start()
        take(rln, 'gateway', 1)
        take(rln, 'gateway', 2)
        text = unwrap_instructor(questions(rln)['gateway']['description']['en'])
        assert text == ('Which gateway does the client use?'
                        '\n\nFIRST-HINT: look at the routing table.'
                        '\n\nSECOND-HINT: run `ip route` on the client.'
                        '\n\nSECOND-HINT-AGAIN: the value is 42.')

    def test_a_form_and_a_display_only_question(self, env):
        rln = start()
        assert take(rln, 'mask', 1) == {'question': 'mask', 'level': 1, 'levels': 1, 'revealed': True}
        assert take(rln, 'reading', 1)['revealed'] is True
        found = questions(rln)
        assert unwrap_instructor(found['mask']['description']['en']) == (
            'Prefix length: @@{mask:[0-9]+}@@\n\nFORM-HINT: between 0 and 32.\n\nNetwork: @@{network:.+}@@')
        assert 'DUMMY-HINT' in found['reading']['description']['en']
        assert not any(secret in raw_info(rln) for secret in FIRST + SECOND + THIRD + SOLUTION)

    def test_the_hashes_do_not_depend_on_the_hints(self, env, tmp_path, monkeypatch):
        """A lab given hints later keeps the answers of its students: the same hashes."""
        monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_path)])
        hashes = []
        for name, text in (('with.py', LAB.read_text()),
                           ('without.py', LAB.read_text().replace('hint(', 'drop('))):
            lab = tmp_path / name
            lab.write_text(re.sub(r',\s*hash="[a-z]+"\)', ')', text) + "\n\ndef drop(text, level=1):\n    return ''\n")
            hashes.append([q['question_hash'] for q in info(start(lab=lab))['questions']])
        assert hashes[0] == hashes[1] and 'gateway' not in hashes[0]

    def test_an_evaluation_leaves_the_hints_taken(self, env):
        rln = start()
        take(rln, 'gateway', 1)
        before = raw_info(rln)
        evaluate(rln)
        assert raw_info(rln) == before


class TestTheLog:
    def test_one_line_per_level(self, env):
        rln = start()
        take(rln, 'gateway', 1)
        take(rln, 'mask', 1)
        take(rln, 'gateway', 2)
        entries = hints_log.read_log(log_of(rln))
        assert [(e['question'], e['level']) for e in entries] == [('gateway', 1), ('mask', 1), ('gateway', 2)]
        assert all(len(e['at']) == 19 and e['at'][10] == 'T' for e in entries)      # local time, to the second
        assert [json.loads(line) for line in log_of(rln).read_text().splitlines()] == entries

    def test_the_log_is_private(self, env):
        rln = start()
        take(rln, 'gateway', 1)
        private = project(rln) / '.private'
        assert log_of(rln).parent == private and stat.S_IMODE(private.stat().st_mode) == 0o700
        for name in (params.hints_log_name, params.hints_lock_name):
            assert stat.S_IMODE((private / name).stat().st_mode) == 0o600

    def test_a_level_already_taken_changes_nothing(self, env):
        """The same request sent twice (a double click) takes one level."""
        rln = start()
        assert take(rln, 'gateway', 1)['revealed'] is True
        before = raw_info(rln), log_of(rln).read_bytes()
        assert take(rln, 'gateway', 1) == {'question': 'gateway', 'level': 1, 'levels': 3, 'revealed': False}
        take(rln, 'gateway', 2)
        assert take(rln, 'gateway', 1) == {'question': 'gateway', 'level': 2, 'levels': 3, 'revealed': False}
        assert len(log_of(rln).read_text().splitlines()) == 2 and before[1] in log_of(rln).read_bytes()

    def test_the_levels_are_taken_in_order(self, env, capsys):
        rln = start()
        assert 'take the level 1 of the hints of this question first' in refused(rln, 'gateway', 2, capsys)
        assert 'take the level 1' in refused(rln, 'gateway', 3, capsys)
        take(rln, 'gateway', 1)
        assert 'take the level 2' in refused(rln, 'gateway', 3, capsys)

    @pytest.mark.parametrize('question, level, message', [
        ('gateway', 4, 'this question has 3 level(s) of hints'),
        ('gateway', 0, 'the level of a hint is 1 or more'),
        ('gateway', -1, 'the level of a hint is 1 or more'),
        ('gateway', True, 'the level of a hint is 1 or more'),
        ('gateway', '1', 'the level of a hint is 1 or more'),
        ('remark', 1, 'this question has no hint'),
        ('nothing', 1, "no question 'nothing' in this project"),
        ('', 1, "no question '' in this project"),
    ])
    def test_what_is_refused(self, env, capsys, question, level, message):
        assert message in refused(start(), question, level, capsys)

    def test_the_project_of_another_student(self, env, capsys, monkeypatch):
        rln = start()
        monkeypatch.setattr(params.SRE, 'username', 'someone_else')
        assert "not allowed to access project" in refused(rln, 'gateway', 1, capsys)
        assert not log_of(rln).exists()

    def test_a_privileged_call_takes_a_hint_too(self, env):
        rln = start()
        assert take(rln, 'gateway', 1, user=False)['revealed'] is True

    def test_two_requests_at_once_take_one_level(self, env):
        """The check and the new line are one step: the log never holds a level twice, and
        never a level before the one below it."""
        rln = start()
        net_scheme = SimpleNamespace(running_lab_name=rln, instructor_texts=False)
        grade = Grade0(net_scheme=net_scheme)
        from SRE.common import QuestionText
        from SRE.instructor_text import hint
        question = QuestionText('T', 'D' + hint('a') + hint('b', level=2) + hint('c', level=3), question_hash='q')
        grade._questions = {'q': question}
        results, errors = [], []
        barrier = threading.Barrier(8)

        def ask(level):
            barrier.wait()
            try:
                results.append(hint_cmd.take_hint(grade, rln, 'q', level))
            except hint_cmd.HintError as e:
                errors.append(str(e))

        threads = [threading.Thread(target=ask, args=(level,)) for level in (1, 1, 1, 1, 2, 2, 3, 3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        levels = [e['level'] for e in hints_log.read_log(log_of(rln))]
        assert levels == list(range(1, len(levels) + 1)) and levels[0] == 1
        assert sum(r['revealed'] for r in results) == len(levels) and len(results) + len(errors) == 8

    def test_a_log_that_cannot_be_written(self, env, capsys):
        rln = start()
        log_of(rln).mkdir()
        assert 'the hint cannot be recorded' in refused(rln, 'gateway', 1, capsys)

    def test_lines_that_are_no_entry_are_ignored(self, env):
        rln = start()
        log_of(rln).write_text('not json\n{"question": "gateway", "level": 1, "at": "2026-12-20T10:00:00"}\n'
                               '{"question": "gateway", "level": 0}\n[1]\n{"question": "gone", "level": 2}\n')
        assert take(rln, 'gateway', 2)['revealed'] is True
        assert questions(rln)['gateway']['hints_used'] == 2

    def test_more_levels_in_the_log_than_the_question_has(self, env):
        """A lab file edited while a project runs: the count never exceeds the levels."""
        rln = start()
        log_of(rln).write_text('{"question": "mask", "level": 5, "at": ""}\n')
        assert take(rln, 'mask', 1) == {'question': 'mask', 'level': 1, 'levels': 1, 'revealed': False}
        assert questions(rln)['mask']['hints_used'] == 1


# -- instructors ---------------------------------------------------------------------------------

class TestInstructorProjects:
    def test_an_instructor_mode_project_holds_every_level(self, env):
        """Like the instructor texts: the interface of an instructor shows them all, and what
        the student of the project took is told beside."""
        rln = start(instructor_mode=True)
        found = questions(rln)
        assert hint_levels(found['gateway']['description']) == [1, 2, 3]
        text = unwrap_instructor(found['gateway']['description']['en'])
        assert all(secret in text for secret in ('FIRST-HINT', 'SECOND-HINT:', 'THIRD-HINT', 'SOLUTION'))
        assert (found['gateway']['hints'], found['gateway']['hints_used']) == (3, 0)
        take(rln, 'gateway', 1)
        assert (questions(rln)['gateway']['hints'], questions(rln)['gateway']['hints_used']) == (3, 1)
        assert hint_levels(questions(rln)['gateway']['description']) == [1, 2, 3]

    def test_a_debug_project_holds_every_level(self, env, mock_sre_args):
        mock_sre_args.debug_project = True
        rln = start()
        assert hint_levels(questions(rln)['gateway']['description']) == [1, 2, 3]
        assert questions(rln)['gateway']['hints_used'] == 0

    def test_out_of_the_instructor_mode_the_levels_not_taken_go(self, env):
        from SRE.command.instructor_mode import action_remove_instructor_mode, action_set_instructor_mode
        rln = start()
        take(rln, 'gateway', 1)
        SRE.args.running_lab = rln
        action_set_instructor_mode()
        assert all(secret in raw_info(rln) for secret in EVERY_SECRET)
        assert questions(rln)['gateway']['hints_used'] == 1
        action_remove_instructor_mode()
        raw = raw_info(rln)
        assert all(text in raw for text in FIRST)
        assert not any(secret in raw for secret in SECOND + THIRD + OTHERS + SOLUTION)


class TestTextsThatAreNoDescription:
    """A hint is a text of the description of a question: anywhere else it is shown to nobody, in
    any project.  The text of the lab about its hints is written for a lab that has hints, and
    holds nothing meant for the instructor in the project of a student."""

    MARKED = (f"{params.instructor_begin_mark};{params.instructor_args_end_mark}RAW-MARKED"
              f"{params.instructor_end_mark}")
    ELSEWHERE = (('title=tr("Remark", fr="Remarque")', 'title=tr("Remark", fr="Remarque") + hint(" TITLE-HINT")'),
                 ('fr="Configurer la route par défaut du client.")',
                  'fr="Configurer la route par défaut du client.") + hint(" INFO-HINT")'),
                 ('.format(taken=self.hints_used()))', '.format(taken=self.hints_used()) + hint(" TEXT-HINT"))'))
    NOWHERE = ('TITLE-HINT', 'INFO-HINT', 'TEXT-HINT')

    @pytest.fixture
    def variant(self, env, tmp_path, monkeypatch):
        """`variant(*replacements, **start)`: a project of the lab of these tests with pieces of
        its text replaced."""
        monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_path)])
        made = []

        def make(*replacements, **kwargs) -> str:
            text = LAB.read_text()
            for old, new in replacements:
                assert text.count(old) == 1, old
                text = text.replace(old, new)
            made.append(tmp_path / f'variant{len(made)}.py')
            made[-1].write_text(text)
            return start(lab=made[-1], **kwargs)
        return make

    @pytest.mark.parametrize('mode', ['student', 'instructor', 'debug'])
    def test_a_hint_outside_a_description_is_shown_to_nobody(self, variant, mock_sre_args, mode):
        mock_sre_args.debug_project = mode == 'debug'
        rln = variant(*self.ELSEWHERE, instructor_mode=mode == 'instructor')
        raw, written = raw_info(rln), info(rln)
        assert not any(text in raw for text in self.NOWHERE)
        assert hint_levels(written['informations']) == [] and hint_levels(written['hints_text']) == []
        # the question whose title had one has no hint; the instructor texts are where they were
        assert hint_levels(questions(rln)['remark']['title']) == [] and 'hints' not in questions(rln)['remark']
        assert ('SOLUTION' in raw) == (mode != 'student')
        assert questions(rln)['gateway']['hints'] == 3
        take(rln, 'gateway', 1)
        assert not any(text in raw_info(rln) for text in self.NOWHERE)

    def test_the_text_of_a_lab_without_hints_is_not_written(self, env, tmp_path, monkeypatch):
        monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_path)])
        lab = tmp_path / 'without.py'
        lab.write_text(LAB.read_text().replace('hint(', 'drop(') + "\n\ndef drop(text, level=1):\n    return ''\n")
        rln = start(lab=lab)
        assert keys_about_hints(rln) == []        # neither a count nor the text of the lab
        assert params.archive_hints_keyword not in evaluate(rln)

    def test_nothing_for_the_instructor_in_the_text_of_the_lab_of_a_student_project(self, variant):
        change = ('.format(taken=self.hints_used()))',
                  f'.format(taken=self.hints_used()) + {self.MARKED!r} + instructor(tr(" TEXT-SOLUTION")))')
        rln = variant(change)
        raw, text = raw_info(rln), info(rln)['hints_text']
        assert 'RAW-MARKED' not in raw and 'TEXT-SOLUTION' not in raw and not has_instructor(text)
        assert text['en'] == 'Hints taken: 0. Each hint of the first question costs one point.'
        text = info(variant(change, instructor_mode=True))['hints_text']
        assert has_instructor(text)
        assert unwrap_instructor(text['en']).endswith('costs one point.RAW-MARKED TEXT-SOLUTION')


# -- the grading and the archives ----------------------------------------------------------------

class TestEvaluation:
    def test_no_hint_taken(self, env):
        archive = evaluate(start())
        assert archive[params.archive_hints_keyword] == ()
        assert grades(archive) == {'gateway': 4, 'all': 10}

    def test_the_grade_and_the_archive(self, env):
        rln = start()
        take(rln, 'gateway', 1)
        take(rln, 'reading', 1)
        take(rln, 'gateway', 2)
        archive = evaluate(rln)
        assert grades(archive) == {'gateway': 2, 'all': 7}
        taken = archive[params.archive_hints_keyword]
        assert [(e['question'], e['level'], e['levels']) for e in taken] == [
            ('gateway', 1, 3), ('reading', 1, 1), ('gateway', 2, 3)]
        assert taken[0]['title'] == {'en': 'Gateway', 'fr': 'Passerelle'}
        assert [e['at'] for e in taken] == [e['at'] for e in hints_log.read_log(log_of(rln))]
        assert set(taken[0]) == {'question', 'level', 'at', 'title', 'levels'}
        # no text of a hint in the archive beside the question it belongs to
        take(rln, 'gateway', 3)
        assert grades(evaluate(rln)) == {'gateway': 1, 'all': 6}

    def test_a_lab_without_hints_writes_no_key(self, env):
        from test_functional import _LAB_PATH
        archive = evaluate(start(lab=_LAB_PATH))
        assert params.archive_hints_keyword not in archive
        rln = [name for name in os.listdir(params.sre_projects_dir) if 'functional' in name][0]
        assert keys_about_hints(rln) == []
        # the same question asked of a lab that has hints, so that the check above says something
        assert keys_about_hints(start()) == ['hints'] * 3 + ['hints_text'] + ['hints_used'] * 3

    def test_the_grading_reads_the_hints_once_per_evaluation(self, env):
        """Every pass of grade() sees the number the evaluation started with."""
        rln = start()
        take(rln, 'gateway', 1)
        seen = []
        real = Grade0.hints_used

        def spy(self, hash=None):
            if not seen:
                hints_log.append(log_of(rln), 'gateway', 2)         # taken while the evaluation runs
            seen.append(real(self, hash))
            return seen[-1]

        with patch.object(Grade0, 'hints_used', spy):
            archive = evaluate(rln)
        assert set(seen) == {1} and grades(archive)['gateway'] == 3
        assert [e['level'] for e in archive[params.archive_hints_keyword]] == [1]


class TestArchiveCommands:
    @pytest.fixture
    def evaluated(self, env):
        """A project with two levels taken and evaluated, a third one taken afterwards: the
        archive, which says two."""
        rln = start()
        take(rln, 'gateway', 1)
        take(rln, 'gateway', 2)
        evaluate(rln)
        take(rln, 'gateway', 3)
        return archives(rln)[-1]

    def cat(self, path, capsys, **flags) -> dict:
        capsys.readouterr()
        SRE.args = SimpleNamespace(user=False, debug=False, files=[str(path)],
                                   **{'data': False, 'tests': False, 'errors': False, 'answers': False,
                                      'grades': False, 'show_files': False, 'extract_files': False, 'hints': False,
                                      'json': True, **flags})
        cat.action_cat()
        return json.loads(capsys.readouterr().out)

    def test_cat(self, evaluated, capsys):
        fields = self.cat(evaluated, capsys)
        assert list(fields) == ['data', 'tests', 'errors', 'answers', 'grades', 'hints', 'files']
        assert [(e['question'], e['level']) for e in fields['hints']] == [('gateway', 1), ('gateway', 2)]
        assert list(self.cat(evaluated, capsys, hints=True)) == ['hints']
        assert 'hints' not in self.cat(evaluated, capsys, grades=True)

    def test_cat_prints_them_as_text(self, evaluated, capsys):
        capsys.readouterr()
        SRE.args = SimpleNamespace(user=False, debug=False, files=[str(evaluated)], data=False, tests=False,
                                   errors=False, answers=False, grades=False, show_files=False,
                                   extract_files=False, hints=True, json=False)
        cat.action_cat()
        out = capsys.readouterr().out
        assert 'hints' in out and 'gateway' in out and 'Gateway' in out

    def test_check_eval_takes_the_hints_of_the_archive(self, evaluated, mock_sre_args, capsys):
        capsys.readouterr()
        mock_sre_args.srelab = str(LAB)
        mock_sre_args.files = [str(evaluated)]
        action_check_eval()
        assert 'identical' in capsys.readouterr().out

    def test_re_eval_takes_the_hints_of_the_archive(self, evaluated, mock_sre_args, tmp_path):
        out = tmp_path / 'out'
        out.mkdir()
        mock_sre_args.srelab = str(LAB)
        mock_sre_args.files = [str(evaluated)]
        mock_sre_args.output_dir = str(out)
        mock_sre_args.prefix = 're_'
        mock_sre_args.recursive = False
        mock_sre_args.update_web = False
        action_re_eval()
        before, after = _read_archive(evaluated), _read_archive(out / f're_{evaluated.name}')
        assert grades(after) == grades(before) == {'gateway': 2, 'all': 8}
        assert after[params.archive_hints_keyword] == before[params.archive_hints_keyword]
        assert len(after[params.archive_hints_keyword]) == 2

    def test_re_eval_with_a_lab_that_changed_its_rule(self, evaluated, mock_sre_args, tmp_path):
        """The archive graded again by a lab in which a hint costs two points."""
        lab = tmp_path / 'changed.py'
        lab.write_text(LAB.read_text().replace('4 - self.hints_used("gateway")', '4 - 2 * self.hints_used("gateway")'))
        out = tmp_path / 'out'
        out.mkdir()
        mock_sre_args.srelab = str(lab)
        mock_sre_args.files = [str(evaluated)]
        mock_sre_args.output_dir = str(out)
        mock_sre_args.prefix = 're_'
        mock_sre_args.recursive = False
        mock_sre_args.update_web = False
        action_re_eval()
        assert grades(_read_archive(out / f're_{evaluated.name}')) == {'gateway': 0, 'all': 8}

    def test_re_eval_writes_the_list_of_the_archive_back(self, evaluated, mock_sre_args, tmp_path):
        """The hints of an archive are what the student did, each with the title its question had
        then: graded again by a lab whose question was renamed since, the list is what it was."""
        lab, text = tmp_path / 'renamed.py', LAB.read_text()
        assert text.count('title=tr("Gateway", fr="Passerelle")') == 1
        lab.write_text(text.replace('title=tr("Gateway", fr="Passerelle")', 'title=tr("Way out", fr="Sortie")'))
        out = tmp_path / 'out'
        out.mkdir()
        mock_sre_args.srelab = str(lab)
        mock_sre_args.files = [str(evaluated)]
        mock_sre_args.output_dir = str(out)
        mock_sre_args.prefix = 're_'
        mock_sre_args.recursive = False
        mock_sre_args.update_web = False
        action_re_eval()
        before, after = _read_archive(evaluated), _read_archive(out / f're_{evaluated.name}')
        assert after[params.archive_hints_keyword] == before[params.archive_hints_keyword]
        assert [e['title']['en'] for e in after[params.archive_hints_keyword]] == ['Gateway', 'Gateway']
        assert grades(after) == {'gateway': 2, 'all': 8}

    def test_re_eval_by_a_lab_that_ignores_its_hints_now(self, evaluated, mock_sre_args, tmp_path):
        """`no_hints = True` added since: none of the hints of the archive counts, and the list
        of what the student took stays in the archive."""
        lab = tmp_path / 'ignoring.py'
        lab.write_text(LAB.read_text() + NO_HINTS)
        out = tmp_path / 'out'
        out.mkdir()
        mock_sre_args.srelab = str(lab)
        mock_sre_args.files = [str(evaluated)]
        mock_sre_args.output_dir = str(out)
        mock_sre_args.prefix = 're_'
        mock_sre_args.recursive = False
        mock_sre_args.update_web = False
        action_re_eval()
        before, after = _read_archive(evaluated), _read_archive(out / f're_{evaluated.name}')
        assert grades(before) == {'gateway': 2, 'all': 8} and grades(after) == {'gateway': 4, 'all': 10}
        assert after[params.archive_hints_keyword] == before[params.archive_hints_keyword]
        assert [(e['question'], e['level']) for e in after[params.archive_hints_keyword]] == [
            ('gateway', 1), ('gateway', 2)]

    def test_check_eval_by_a_lab_that_ignores_its_hints_now(self, evaluated, mock_sre_args, tmp_path, capsys):
        lab = tmp_path / 'ignoring.py'
        lab.write_text(LAB.read_text() + NO_HINTS)
        capsys.readouterr()
        mock_sre_args.srelab = str(lab)
        mock_sre_args.files = [str(evaluated)]
        action_check_eval()
        out = capsys.readouterr().out
        assert 'DIFFERS' in out and "'gateway': grade 2 → 4" in out and "'all': grade 8 → 10" in out


# -- a lab that ignores its hints ----------------------------------------------------------------

class TestALabThatIgnoresItsHints:
    """`no_hints = True` in the lab file: for its students and for the grading the lab has no
    hint.  An instructor still reads them in a project of theirs, and takes none."""

    SHOWN_TO_AN_INSTRUCTOR = ('FIRST-HINT', 'SECOND-HINT:', 'SECOND-HINT-AGAIN', 'THIRD-HINT', 'FORM-HINT',
                              'DUMMY-HINT', 'SOLUTION')

    @pytest.fixture
    def lab(self, env, tmp_path, monkeypatch):
        """The lab of these tests in a file of its own (`lab.path`), which says `no_hints = True`;
        `lab.say(ignored)` writes it again with or without the line, newer than what any project
        made of it holds (a command then reads the new file and writes info.json again)."""
        monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_path)])
        lab = SimpleNamespace(path=tmp_path / 'ignoring.py', written=0)

        def say(ignored: bool):
            lab.path.write_text(LAB.read_text() + (NO_HINTS if ignored else ''))
            lab.written += 1
            later = os.stat(lab.path).st_mtime + 10 * lab.written
            os.utime(lab.path, (later, later))
        lab.say = say
        say(True)
        return lab

    def test_the_project_of_a_student_holds_no_hint(self, lab, capsys):
        rln = start(lab=lab.path)
        raw = raw_info(rln)
        assert keys_about_hints(rln) == []
        assert not any(secret in raw for secret in EVERY_SECRET)
        assert all(hint_levels(q['description']) == [] for q in info(rln)['questions'])
        # the same project of the lab that offers them, so that the checks above say something
        assert keys_about_hints(start()) == ['hints'] * 3 + ['hints_text'] + ['hints_used'] * 3

    @pytest.mark.parametrize('question', ['gateway', 'mask', 'reading', 'remark'])
    def test_no_hint_can_be_taken(self, lab, capsys, question):
        rln = start(lab=lab.path)
        assert 'this question has no hint' in refused(rln, question, 1, capsys)
        assert not log_of(rln).exists()

    @pytest.mark.parametrize('mode', ['instructor', 'debug'])
    def test_an_instructor_reads_them_and_takes_none(self, lab, mock_sre_args, capsys, mode):
        mock_sre_args.debug_project = mode == 'debug'
        rln = start(lab=lab.path, instructor_mode=mode == 'instructor')
        raw, found = raw_info(rln), questions(rln)
        assert all(text in raw for text in self.SHOWN_TO_AN_INSTRUCTOR)
        assert hint_levels(found['gateway']['description']) == [1, 2, 3]
        assert hint_levels(found['mask']['description']) == hint_levels(found['reading']['description']) == [1]
        # no count and no text of the lab: the interfaces offer nothing to take
        assert keys_about_hints(rln) == []
        assert 'this question has no hint' in refused(rln, 'gateway', 1, capsys)
        assert not log_of(rln).exists()

    def test_out_of_the_instructor_mode_no_hint_is_left(self, lab):
        from SRE.command.instructor_mode import action_remove_instructor_mode, action_set_instructor_mode
        rln = start(lab=lab.path)
        SRE.args.running_lab = rln
        action_set_instructor_mode()
        assert all(text in raw_info(rln) for text in self.SHOWN_TO_AN_INSTRUCTOR)
        action_remove_instructor_mode()
        assert not any(secret in raw_info(rln) for secret in EVERY_SECRET) and keys_about_hints(rln) == []

    def test_the_evaluation_writes_no_list(self, lab):
        archive = evaluate(start(lab=lab.path))
        assert params.archive_hints_keyword not in archive
        assert grades(archive) == {'gateway': 4, 'all': 10}

    def test_the_attribute_added_to_a_running_project_and_taken_away(self, lab, capsys):
        """The lab file is read by each command: hints taken before the line was written are
        shown no more and count no more; the log is left, and they are back with the line gone."""
        lab.say(False)
        rln = start(lab=lab.path)
        take(rln, 'gateway', 1)
        take(rln, 'reading', 1)
        take(rln, 'gateway', 2)
        assert grades(evaluate(rln)) == {'gateway': 2, 'all': 7}
        taken = log_of(rln).read_bytes()

        lab.say(True)
        archive = evaluate(rln)
        assert grades(archive) == {'gateway': 4, 'all': 10} and params.archive_hints_keyword not in archive
        assert keys_about_hints(rln) == [] and not any(secret in raw_info(rln) for secret in EVERY_SECRET)
        assert 'this question has no hint' in refused(rln, 'gateway', 3, capsys)
        assert log_of(rln).read_bytes() == taken

        lab.say(False)
        archive = evaluate(rln)
        assert grades(archive) == {'gateway': 2, 'all': 7}
        assert [(e['question'], e['level']) for e in archive[params.archive_hints_keyword]] == [
            ('gateway', 1), ('reading', 1), ('gateway', 2)]
        raw = raw_info(rln)
        assert all(text in raw for text in FIRST + SECOND) and not any(text in raw for text in THIRD)
        assert (questions(rln)['gateway']['hints'], questions(rln)['gateway']['hints_used']) == (3, 2)
        assert take(rln, 'gateway', 3)['revealed'] is True


# -- save and restore ----------------------------------------------------------------------------

class TestSaveRestore:
    def test_the_hints_taken_come_back(self, save_restore_env, env, tmp_path):
        rln = start()
        take(rln, 'gateway', 1)
        take(rln, 'gateway', 2)
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))
        with open(out, 'rb') as f:
            restored = do_action_restore(f)
        assert restored != rln
        assert hints_log.read_log(log_of(restored)) == hints_log.read_log(log_of(rln))
        assert stat.S_IMODE(log_of(restored).stat().st_mode) == 0o600
        raw = raw_info(restored)
        assert all(text in raw for text in FIRST + SECOND) and not any(secret in raw for secret in THIRD + OTHERS)
        assert questions(restored)['gateway']['hints_used'] == 2
        assert take(restored, 'gateway', 3)['revealed'] is True
        assert questions(rln)['gateway']['hints_used'] == 2           # the saved project is another one

    def test_a_project_without_hint_taken(self, save_restore_env, env, tmp_path):
        rln = start()
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))
        with open(out, 'rb') as f:
            _meta, _ = save_archive.read_header(f)
            dest = tmp_path / 'extracted'
            dest.mkdir()
            save_archive.extract_payload(f, str(dest))
        assert not (dest / params.hints_log_name).exists()
        with open(out, 'rb') as f:
            restored = do_action_restore(f)
        assert not log_of(restored).exists() and questions(restored)['gateway']['hints_used'] == 0

    def test_the_entries_of_a_save_file_are_read_one_by_one(self, save_restore_env, env, tmp_path):
        """A save file is the student's to write: only entries go into the log of the new
        project, and a level with nothing below it shows nothing more than its count allows."""
        rln = start()
        take(rln, 'gateway', 1)
        log_of(rln).write_text(log_of(rln).read_text() + 'junk\n{"question": "gateway", "level": 1, "x": "y"}\n')
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))
        with open(out, 'rb') as f:
            restored = do_action_restore(f)
        lines = [json.loads(line) for line in log_of(restored).read_text().splitlines()]
        assert [set(line) for line in lines] == [{'question', 'level', 'at'}] * 2
