"""The penalties of the hints in a running project: the real commands (`sre start`, `sre hint`,
`sre eval`, `sre cat`, `check-eval`, `re-eval`) on a real project of
tests/labs/hint_penalties_test_lab.py, with the stubbed engine.  Every grade of that lab is fixed,
so each number below is computed by hand from the penalties the lab declares:

    hint_penalties = {"self": ["10%", "20%"], "exo": ["20%", "35%", "50%"]}

and, with two levels of `gateway` and the level of `mask` taken:

    element      grade   self                 exo
    gateway      4       20 %  -> -0.8        35 %  -> -1.4
    mask         1.5     1 point -> -1        1 point -> -1          (its own list, [1, 2])
    both         3       20 + 10 % -> -0.9    35 + 20 % -> -1.65     (two questions)
    free         1       no rule                                     (its own list, [])
    plain        2       no rule                                     (names no question)
    instructor   2       (not graded there)   35 %  -> -0.7
    penalty      -1      no rule                                     (max_grade 0)
    extra        1       50 %  -> -0.5        50 %  -> -0.5          (bonus, its own list)
    zero         0       20 %  -> 0           35 %  -> 0
    total        11.5 / 14 -> 8.3             13.5 / 16 -> 8.25

Without any hint the evaluation would give 11.5 / 14 (a mark of 16.5) in a self-evaluation and
13.5 / 16 (16.9) to the instructor: what its archive tells beside the totals and the marks.
"""
import io
import json
import math
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import msgpack
import pytest
import zstandard

from SRE import hints as hints_log
from SRE import params
from SRE.command import cat
from SRE.command import eval as eval_cmd
from SRE.command.check_eval import action_check_eval
from SRE.command.re_eval import action_re_eval
from SRE.lib_sre import Grade0
from SRE.params import SRE
from test_functional import (_LAB_PATH, _fake_run_tests_on_machine, _read_archive,   # noqa: F401  (fixtures)
                             functional_env)
from test_hint_command import archives, env, info, keys_about_hints, log_of, project, take   # noqa: F401
from test_hint_command import LAB as HINTS_LAB
from test_project_engine import _start

LAB = Path(__file__).parent / 'labs' / 'hint_penalties_test_lab.py'
BY_ORDER_LAB = Path(__file__).parent / 'labs' / 'hint_penalties_by_order_test_lab.py'
SELF, EXO = params.SELF_EVAL_SCOPE, params.EXO_EVAL_SCOPE

ELEMENT_KEYS = ['title', 'max_grade', 'grade', 'grade_letter', 'description', 'scope', 'grade_part', 'bonus']
GRADES = {'gateway': 4, 'mask': 1.5, 'both': 3, 'free': 1, 'plain': 2, 'instructor': 2, 'penalty': -1, 'extra': 1,
          'zero': 0}
WITH_A_RULE = ['gateway', 'mask', 'both', 'instructor', 'extra', 'zero']


def stored(kind, value, removed):
    return {'kind': kind, 'value': value, 'points': removed}


# with two levels of the first question and the level of the second one taken
TAKEN = {
    'gateway': {'self': stored('percent', 20, 0.8), 'exo': stored('percent', 35, 1.4)},
    'mask': {'self': stored('points', 1, 1), 'exo': stored('points', 1, 1)},
    'both': {'self': stored('percent', 30, 0.9), 'exo': stored('percent', 55, 1.65)},
    'instructor': {'exo': stored('percent', 35, 0.7)},
    'extra': {'self': stored('percent', 50, 0.5), 'exo': stored('percent', 50, 0.5)},
    'zero': {'self': stored('percent', 20, 0), 'exo': stored('percent', 35, 0)},
}
NONE_TAKEN = {
    'gateway': {'self': stored('percent', 0, 0), 'exo': stored('percent', 0, 0)},
    'mask': {'self': stored('points', 0, 0), 'exo': stored('points', 0, 0)},
    'both': {'self': stored('percent', 0, 0), 'exo': stored('percent', 0, 0)},
    'instructor': {'exo': stored('percent', 0, 0)},
    'extra': {'self': stored('percent', 0, 0), 'exo': stored('percent', 0, 0)},
    'zero': {'self': stored('percent', 0, 0), 'exo': stored('percent', 0, 0)},
}


#: the keys of an archive that tell what the evaluation would have given without any hint, and
#: what they hold for the lab of the tests, whatever the hints taken
WITHOUT_HINTS = {'total_grade_without_hints_self_eval': 11.5, 'mark_without_hints_self_eval': 16.5,
                 'total_grade_without_hints_exo_eval': 13.5, 'mark_without_hints_exo_eval': 16.9}


def without_hints(archive) -> dict:
    """The keys of *archive* (or of any dict) that tell something of an evaluation without hints."""
    return {key: value for key, value in archive.items() if 'without_hints' in key}


def start(lab=LAB, **kwargs) -> str:
    return _start(lab=lab, **kwargs)


def take_three(rln):
    take(rln, 'gateway', 1)
    take(rln, 'gateway', 2)
    take(rln, 'mask', 1)


def evaluate(rln, *, user=False, auto_eval=False):
    """Run `sre [--user] eval [--auto-eval]`: `(what it prints, the archive it wrote)`."""
    args = SRE.args
    SRE.args = SimpleNamespace(running_lab=rln, user=user, debug=False, auto_eval=auto_eval, save_records=None)
    out = io.StringIO()
    try:
        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine), \
                redirect_stdout(out):
            eval_cmd.action_eval()
    finally:
        SRE.args = args
    return (json.loads(out.getvalue()) if out.getvalue() else None), _read_archive(archives(rln)[-1])


def penalties(elements) -> dict:
    """``{title: hint_penalty}`` of the elements that have the key."""
    return {e['title']: e['hint_penalty'] for e in elements if 'hint_penalty' in e}


def plain(value):
    """An archive value as JSON gives it (msgpack reads lists as tuples)."""
    return json.loads(json.dumps(value))


def questions(rln) -> dict:
    return {q['question_hash']: q for q in info(rln)['questions']}


def lab_copy(tmp_path, monkeypatch, name, transform) -> Path:
    """The lab of the tests, changed by *transform*, as a file of its own."""
    path = tmp_path / name
    path.write_text(transform(LAB.read_text()))
    monkeypatch.setattr(params, 'authorized_src_dir', [str(tmp_path), *params.authorized_src_dir])
    return path


# -- what a student reads before taking a hint -----------------------------------------------------

class TestInfoJson:
    def test_the_cost_of_each_level_of_the_questions_whose_hints_cost(self, env):
        found = questions(start())
        assert found['gateway']['hint_costs'] == {
            'self': [[['percent', 10, 3]], [['percent', 20, 3]], [['percent', 20, 3]]],
            'exo': [[['percent', 20, 4]], [['percent', 35, 4]], [['percent', 50, 4]]]}
        mask = [['percent', 10, 1], ['percent', 50, 1], ['points', 1, 1]]
        assert found['mask']['hint_costs'] == {
            'self': [mask], 'exo': [[['percent', 20, 1], ['percent', 50, 1], ['points', 1, 1]]]}
        # a question without hints, and one whose hints count on no element
        assert 'hint_costs' not in found['remark'] and 'hints' not in found['remark']
        assert 'hint_costs' not in found['reading'] and found['reading']['hints'] == 1

    def test_the_keys(self, env):
        assert keys_about_hints(start()) == ['hint_costs'] * 2 + ['hints'] * 3 + ['hints_used'] * 3

    def test_the_costs_do_not_change_with_the_hints_taken(self, env):
        rln = start()
        before = {question_hash: q.get('hint_costs') for question_hash, q in questions(rln).items()}
        take_three(rln)
        found = questions(rln)
        assert {question_hash: q.get('hint_costs') for question_hash, q in found.items()} == before
        assert (found['gateway']['hints_used'], found['mask']['hints_used']) == (2, 1)
        evaluate(rln)
        assert {question_hash: q.get('hint_costs') for question_hash, q in questions(rln).items()} == before

    def test_a_lab_without_penalties_has_the_file_of_before(self, env):
        assert keys_about_hints(start(lab=HINTS_LAB)) == ['hints'] * 3 + ['hints_text'] + ['hints_used'] * 3
        assert keys_about_hints(start(lab=_LAB_PATH)) == []

    def test_the_lab_that_links_by_order(self, env):
        found = questions(start(lab=BY_ORDER_LAB))
        both = [[['points', 0.5, 3]], [['points', 1, 3]]]
        assert found['first']['hint_costs'] == {'self': both, 'exo': both}
        one = {'self': [[['points', 0.5, 1]]], 'exo': [[['points', 0.5, 1]]]}
        assert found['second']['hint_costs'] == found['third']['hint_costs'] == one
        assert 'hint_costs' not in found['fourth'] and 'hint_costs' not in found['fifth']

    def test_a_debug_project_tells_them_too(self, env, mock_sre_args):
        mock_sre_args.debug_project = True
        assert 'hint_costs' in questions(start())['gateway']


# -- the evaluation and its archive ----------------------------------------------------------------

class TestEvaluation:
    def test_no_hint_taken(self, env):
        printed, archive = evaluate(start())
        elements = plain(archive['grade_list'])
        assert {e['title']: e['grade'] for e in elements} == GRADES
        assert penalties(elements) == NONE_TAKEN
        assert (archive['total_grade_self_eval'], archive['total_max_self_eval']) == (11.5, 14)
        assert (archive['total_grade_exo_eval'], archive['total_max_exo_eval']) == (13.5, 16)
        assert (archive['mark_self_eval'], archive['mark_exo_eval']) == (16.5, 16.9)
        # the lab has hints that cost: the archive tells what it gives without them, the same here
        assert without_hints(archive) == WITHOUT_HINTS

    def test_the_penalties_of_the_hints_taken(self, env):
        rln = start()
        take_three(rln)
        printed, archive = evaluate(rln)
        elements = plain(archive['grade_list'])
        # the grade of an element stays the grade obtained
        assert {e['title']: e['grade'] for e in elements} == GRADES
        assert penalties(elements) == TAKEN
        assert (archive['total_grade_self_eval'], archive['total_max_self_eval']) == (8.3, 14)
        assert (archive['total_grade_exo_eval'], archive['total_max_exo_eval']) == (8.25, 16)
        assert archive['mark_self_eval'] == math.ceil(10 * 20 * 8.3 / 14) / 10 == 11.9
        assert archive['mark_exo_eval'] == math.ceil(10 * 20 * 8.25 / 16) / 10 == 10.4
        assert [(e['question'], e['level']) for e in archive[params.archive_hints_keyword]] == [
            ('gateway', 1), ('gateway', 2), ('mask', 1)]

    def test_what_the_evaluation_would_have_given_without_hints(self, env):
        """The archive of a lab whose hints cost points keeps, beside its totals and marks, the
        totals and marks of the grades obtained: what the student would have without any hint."""
        rln = start()
        take_three(rln)
        archive = evaluate(rln)[1]
        assert without_hints(archive) == WITHOUT_HINTS
        assert WITHOUT_HINTS['mark_without_hints_self_eval'] == math.ceil(10 * 20 * 11.5 / 14) / 10
        assert WITHOUT_HINTS['mark_without_hints_exo_eval'] == math.ceil(10 * 20 * 13.5 / 16) / 10
        # ... which are the sums of the grades of each scope, and not the totals of the archive
        elements = plain(archive['grade_list'])
        assert sum(e['grade'] for e in elements if e['scope'] & SELF) == 11.5 != archive['total_grade_self_eval']
        assert sum(e['grade'] for e in elements if e['scope'] & EXO) == 13.5 != archive['total_grade_exo_eval']
        # one more level changes the totals, not these
        take(rln, 'gateway', 3)
        later = evaluate(rln)[1]
        assert later['total_grade_exo_eval'] == 6.9 and without_hints(later) == WITHOUT_HINTS
        # a self-evaluation of the student writes the same archive keys
        assert without_hints(evaluate(rln, user=True, auto_eval=True)[1]) == WITHOUT_HINTS

    def test_the_key_only_where_a_rule_applies(self, env):
        rln = start()
        take_three(rln)
        elements = plain(evaluate(rln)[1]['grade_list'])
        for element in elements:
            expected = ELEMENT_KEYS + (['hint_penalty'] if element['title'] in WITH_A_RULE else [])
            assert list(element) == expected, element['title']

    def test_each_level_in_turn(self, env):
        rln = start()
        seen = []
        for question, level in (('gateway', 1), ('gateway', 2), ('gateway', 3)):
            take(rln, question, level)
            archive = evaluate(rln)[1]
            found = penalties(plain(archive['grade_list']))
            seen.append((found['gateway']['self'], found['gateway']['exo'],
                         archive['total_grade_self_eval'], archive['total_grade_exo_eval']))
        assert seen == [
            # 10 % and 20 %: gateway 0.4 / 0.8, both 0.3 / 0.6, instructor 0.4
            (stored('percent', 10, 0.4), stored('percent', 20, 0.8), 10.8, 11.7),
            (stored('percent', 20, 0.8), stored('percent', 35, 1.4), 10.1, 10.35),
            # a third level beyond the list of the self-evaluations: still 20 %
            (stored('percent', 20, 0.8), stored('percent', 50, 2), 10.1, 9),
        ]

    def test_hints_that_count_on_no_element_cost_nothing(self, env):
        rln = start()
        take(rln, 'reading', 1)
        archive = evaluate(rln)[1]
        assert penalties(plain(archive['grade_list'])) == NONE_TAKEN
        assert (archive['total_grade_self_eval'], archive['total_grade_exo_eval']) == (11.5, 13.5)
        assert len(archive[params.archive_hints_keyword]) == 1

    def test_the_lab_that_links_by_order(self, env):
        rln = start(lab=BY_ORDER_LAB)
        for question, level in (('first', 1), ('first', 2), ('third', 1), ('fourth', 1)):
            take(rln, question, level)
        archive = evaluate(rln)[1]
        found = penalties(plain(archive['grade_list']))
        assert {title: penalty['exo'] for title, penalty in found.items()} == {
            'first a': stored('points', 1, 1), 'first b': stored('points', 1, 1),
            'second and third': stored('points', 0.5, 0.5), 'named': stored('points', 1, 1)}
        assert archive['total_grade_exo_eval'] == archive['total_grade_self_eval'] == 15 - 3.5
        assert without_hints(archive) == {'total_grade_without_hints_self_eval': 15, 'mark_without_hints_self_eval': 20,
                                          'total_grade_without_hints_exo_eval': 15, 'mark_without_hints_exo_eval': 20}

    def test_a_lab_without_penalties_writes_the_archive_of_before(self, env):
        for lab in (HINTS_LAB, _LAB_PATH):
            rln = start(lab=lab)
            if lab == HINTS_LAB:
                take(rln, 'gateway', 1)
            printed, archive = evaluate(rln)
            for element in plain(archive['grade_list']):
                assert list(element) == ELEMENT_KEYS
            for element in printed['grades']:
                assert list(element) == ELEMENT_KEYS
            assert type(archive['total_grade_exo_eval']) is int
            # nothing of an evaluation without hints: the hints of these labs cost nothing
            assert without_hints(archive) == {} and 'without' not in json.dumps(printed)

    def test_an_attribute_that_cannot_be_read_makes_the_hints_free(self, env, tmp_path, monkeypatch, capsys):
        lab = lab_copy(tmp_path, monkeypatch, 'broken.py', lambda text: text + '\nhint_penalties = ["20%", 1]\n')
        rln = start(lab=lab)
        take_three(rln)
        capsys.readouterr()
        archive = evaluate(rln)[1]
        said = capsys.readouterr().err
        assert "hint_penalties of the lab: ['20%', 1]: percentages and points in one list" in said
        assert "the hints are counted as free" in said
        # the elements with their own penalties still have them
        assert sorted(penalties(plain(archive['grade_list']))) == ['extra', 'mask']
        assert (archive['total_grade_self_eval'], archive['total_grade_exo_eval']) == (10, 12)
        assert without_hints(archive) == WITHOUT_HINTS
        assert 'hint_costs' not in questions(rln)['gateway'] and 'hint_costs' in questions(rln)['mask']


# -- what `sre eval` prints ------------------------------------------------------------------------

class TestWhatIsPrinted:
    def test_the_evaluation_of_the_instructor(self, env):
        rln = start()
        take_three(rln)
        printed = evaluate(rln)[0]
        # the elements graded by the instructor, each with the penalties of both scopes
        assert [e['title'] for e in printed['grades']] == list(GRADES)
        assert penalties(printed['grades']) == TAKEN
        assert (printed['mark'], printed['maximum_mark']) == (10.4, 20)
        # what the evaluation would have given without hints is kept in the archive, not printed
        assert 'without' not in json.dumps(printed)

    def test_the_self_evaluation_of_the_student(self, env):
        rln = start()
        take_three(rln)
        printed = evaluate(rln, user=True, auto_eval=True)[0]
        assert [e['title'] for e in printed['grades']] == [title for title in GRADES if title != 'instructor']
        assert penalties(printed['grades']) == {title: penalty for title, penalty in TAKEN.items()
                                                 if title != 'instructor'}
        assert {e['title']: e['grade'] for e in printed['grades']}['gateway'] == 4
        # a self-evaluation prints no mark unless the lab says so
        assert (printed['mark'], printed['maximum_mark']) == (None, None)
        # nor anything of what the student would have without the hints
        assert 'without' not in json.dumps(printed)

    def test_the_mark_of_a_self_evaluation_counts_the_penalties_of_its_scope(self, env, tmp_path, monkeypatch):
        lab = lab_copy(tmp_path, monkeypatch, 'marks.py',
                       lambda text: text + '\ndisplay_marks_in_auto_evaluations = True\n')
        rln = start(lab=lab)
        assert evaluate(rln, user=True, auto_eval=True)[0]['mark'] == 16.5
        take_three(rln)
        printed = evaluate(rln, user=True, auto_eval=True)[0]
        assert (printed['mark'], printed['maximum_mark']) == (11.9, 20)
        assert 'without' not in json.dumps(printed)

    def test_letters_carry_no_penalty_and_the_archive_keeps_them(self, env, tmp_path, monkeypatch):
        lab = lab_copy(tmp_path, monkeypatch, 'letters.py', lambda text: text + '\nno_mark_on_self_grade = True\n')
        rln = start(lab=lab)
        take_three(rln)
        printed, archive = evaluate(rln, user=True, auto_eval=True)
        assert penalties(printed['grades']) == {}
        # the letter is the one of the grade obtained
        assert {e['title']: e['grade_letter'] for e in printed['grades']} == {
            'gateway': 'OK', 'mask': 'MEH', 'both': 'OK', 'free': 'OK', 'plain': 'OK', 'penalty': 'MEH',
            'extra': 'OK', 'zero': 'FAIL'}
        assert all(e['grade'] is None for e in printed['grades']) and printed['mark'] is None
        assert penalties(plain(archive['grade_list'])) == TAKEN
        assert (archive['total_grade_self_eval'], archive['mark_self_eval']) == (8.3, 11.9)
        assert without_hints(archive) == WITHOUT_HINTS and 'without' not in json.dumps(printed)

    def test_a_debug_project_prints_every_element_and_logs_the_penalties(self, env, mock_sre_args):
        mock_sre_args.debug_project = True
        rln = start()
        take_three(rln)
        printed = evaluate(rln, user=True, auto_eval=True)[0]
        assert [e['title'] for e in printed['grades']] == list(GRADES)
        assert penalties(printed['grades']) == TAKEN
        log = Path(params.operations_log_filename(rln)).read_text()
        assert "grade - [routing] gateway : 4 / 4 (hints: self -20% = -0.8, exo -35% = -1.4)\n" in log
        assert "grade - [routing] mask : 1.5 / 2 (hints: self -1 = -1, exo -1 = -1)\n" in log
        assert "grade - instructor : 2 / 2 (exo-eval only, hints: exo -35% = -0.7)\n" in log
        assert "grade - extra : 1 / 1 (bonus, hints: self -50% = -0.5, exo -50% = -0.5)\n" in log
        assert "grade - zero : 0 / 2 (hints: self -20% = -0, exo -35% = -0)\n" in log
        # no rule: the line of before
        assert "grade - free : 1 / 1\n" in log and "grade - penalty : -1 / 0\n" in log
        # each total, then what it would be without the hints
        assert ("total - self-eval : 8.3 / 14, mark 11.9 / 20\n"
                "total - self-eval without hints : 11.5 / 14, mark 16.5 / 20\n") in log
        assert ("total - exo-eval : 8.25 / 16, mark 10.4 / 20\n"
                "total - exo-eval without hints : 13.5 / 16, mark 16.9 / 20\n") in log
        assert log.count('without hints') == 2 and 'without' not in json.dumps(printed)

    def test_the_log_of_a_debug_project_while_no_hint_is_taken(self, env, mock_sre_args):
        mock_sre_args.debug_project = True
        rln = start()
        evaluate(rln)
        log = Path(params.operations_log_filename(rln)).read_text()
        assert "grade - [routing] gateway : 4 / 4\n" in log and 'hints:' not in log
        # the lab has hints that cost: both lines are there, equal while none is taken
        assert ("total - self-eval : 11.5 / 14, mark 16.5 / 20\n"
                "total - self-eval without hints : 11.5 / 14, mark 16.5 / 20\n") in log
        assert ("total - exo-eval : 13.5 / 16, mark 16.9 / 20\n"
                "total - exo-eval without hints : 13.5 / 16, mark 16.9 / 20\n") in log

    def test_the_log_of_a_debug_project_of_a_lab_whose_hints_are_free(self, env, mock_sre_args):
        mock_sre_args.debug_project = True
        rln = start(lab=HINTS_LAB)
        take(rln, 'gateway', 1)
        evaluate(rln)
        log = Path(params.operations_log_filename(rln)).read_text()
        assert "total - exo-eval : " in log and 'without hints' not in log

    def test_a_lab_whose_marks_are_letters(self, env, mock_sre_args, tmp_path, monkeypatch):
        """The mark without hints is a letter like the mark: in the archive and in the log."""
        lab = lab_copy(tmp_path, monkeypatch, 'lettered.py',
                       lambda text: text.replace("        super().grade()\n",
                                                 "        super().grade()\n        self._use_numerical_marks = False\n"))
        assert '_use_numerical_marks = False' in lab.read_text()
        mock_sre_args.debug_project = True
        rln = start(lab=lab)
        take_three(rln)
        archive = evaluate(rln)[1]
        assert (archive['mark_self_eval'], archive['mark_exo_eval']) == ('D', 'D')
        assert without_hints(archive) == {**WITHOUT_HINTS, 'mark_without_hints_self_eval': 'A',
                                          'mark_without_hints_exo_eval': 'A'}
        log = Path(params.operations_log_filename(rln)).read_text()
        assert ("total - self-eval : 8.3 / 14, mark D\n"
                "total - self-eval without hints : 11.5 / 14, mark A\n") in log
        assert ("total - exo-eval : 8.25 / 16, mark D\n"
                "total - exo-eval without hints : 13.5 / 16, mark A\n") in log

    def test_the_log_tells_the_scope_whose_hints_cost_alone(self, env, mock_sre_args, tmp_path, monkeypatch):
        """Hints that cost in the instructor's evaluations only: one more line, after their total."""
        lab = lab_copy(tmp_path, monkeypatch, 'exo.py',
                       lambda text: text.replace('"self": ["10%", "20%"], ', '')
                       .replace('hint_penalties=[1, 2]', 'hint_penalties={"exo": [1, 2]}')
                       .replace('hint_penalties=["50%"]', 'hint_penalties={"exo": ["50%"]}'))
        assert lab.read_text().count('"self"') == 0
        mock_sre_args.debug_project = True
        rln = start(lab=lab)
        take_three(rln)
        archive = evaluate(rln)[1]
        assert without_hints(archive) == {key: value for key, value in WITHOUT_HINTS.items() if 'exo' in key}
        assert list(archive).index('total_grade_without_hints_exo_eval') > list(archive).index('mark_exo_eval')
        log = Path(params.operations_log_filename(rln)).read_text()
        assert "total - self-eval : 11.5 / 14, mark 16.5 / 20\ntotal - exo-eval : 8.25 / 16, mark 10.4 / 20\n" in log
        assert "total - exo-eval without hints : 13.5 / 16, mark 16.9 / 20\n" in log
        assert log.count('without hints') == 1


# -- the commands that read an archive -------------------------------------------------------------

@pytest.fixture
def evaluated(env):
    """A project with the three levels taken and evaluated, a fourth one taken afterwards: the
    archive, which says three."""
    rln = start()
    take_three(rln)
    evaluate(rln)
    take(rln, 'gateway', 3)
    return archives(rln)[-1]


def graded_again(path, lab, mock_sre_args, tmp_path) -> dict:
    """`sre re-eval` of the archive *path* with the lab file *lab*: the new archive."""
    out = tmp_path / 'out'
    out.mkdir(exist_ok=True)
    mock_sre_args.srelab = str(lab)
    mock_sre_args.files = [str(path)]
    mock_sre_args.output_dir = str(out)
    mock_sre_args.prefix = 're_'
    mock_sre_args.recursive = False
    mock_sre_args.update_web = False
    action_re_eval()
    return _read_archive(out / f're_{path.name}')


def compared(path, lab, mock_sre_args, capsys) -> str:
    capsys.readouterr()
    mock_sre_args.srelab = str(lab)
    mock_sre_args.files = [str(path)]
    action_check_eval()
    return capsys.readouterr().out


class TestArchiveCommands:
    def test_cat_prints_the_penalty_of_each_element(self, evaluated, capsys):
        capsys.readouterr()
        SRE.args = SimpleNamespace(user=False, debug=False, files=[str(evaluated)], data=False, tests=False,
                                   errors=False, answers=False, grades=True, show_files=False,
                                   extract_files=False, hints=False, json=True)
        cat.action_cat()
        found = json.loads(capsys.readouterr().out)['grades']
        assert penalties(found['grade_list']) == TAKEN
        assert (found['total_grade_self_eval'], found['total_grade_exo_eval']) == (8.3, 8.25)
        # what the evaluation would have given without hints, each pair after the mark of its scope
        assert without_hints(found) == WITHOUT_HINTS
        names = list(found)
        assert names[names.index('mark_self_eval') + 1:][:3] == [
            'total_grade_without_hints_self_eval', 'mark_without_hints_self_eval', 'total_grade_exo_eval']
        assert names[names.index('mark_exo_eval') + 1:][:2] == [
            'total_grade_without_hints_exo_eval', 'mark_without_hints_exo_eval']

    def test_cat_says_nothing_of_it_for_a_lab_whose_hints_are_free(self, env, capsys):
        rln = start(lab=HINTS_LAB)
        take(rln, 'gateway', 1)
        evaluate(rln)
        capsys.readouterr()
        for as_json in (True, False):
            SRE.args = SimpleNamespace(user=False, debug=False, files=[str(archives(rln)[-1])], data=False, tests=False,
                                       errors=False, answers=False, grades=True, show_files=False,
                                       extract_files=False, hints=False, json=as_json)
            cat.action_cat()
            assert 'without_hints' not in capsys.readouterr().out

    def test_cat_prints_it_as_text_too(self, evaluated, capsys):
        capsys.readouterr()
        SRE.args = SimpleNamespace(user=False, debug=False, files=[str(evaluated)], data=False, tests=False,
                                   errors=False, answers=False, grades=True, show_files=False,
                                   extract_files=False, hints=False, json=False)
        cat.action_cat()
        out = capsys.readouterr().out
        for key, value in WITHOUT_HINTS.items():
            assert f'"{key}": {value},' in out, key

    def test_check_eval_with_the_lab_as_it_was(self, evaluated, mock_sre_args, capsys):
        assert 'identical' in compared(evaluated, LAB, mock_sre_args, capsys)

    def test_check_eval_with_other_penalties(self, evaluated, mock_sre_args, tmp_path, capsys):
        lab = tmp_path / 'changed.py'
        lab.write_text(LAB.read_text().replace('"exo": ["20%", "35%", "50%"]', '"exo": ["20%", "50%"]'))
        out = compared(evaluated, lab, mock_sre_args, capsys)
        assert 'DIFFERS' in out
        assert "'gateway': hint penalty 1.4 → 2" in out             # 50 % of 4
        assert "'both': hint penalty 1.65 → 2.1" in out             # 50 + 20 % of 3
        assert "'instructor': hint penalty 0.7 → 1" in out
        assert "'mask'" not in out and "'extra'" not in out and "'zero'" not in out
        assert "total_grade: 8.25 → 6.9" in out
        assert ": grade " not in out                                # the grades obtained are those of before

    def test_check_eval_with_a_lab_that_has_no_penalties_any_more(self, evaluated, mock_sre_args, tmp_path, capsys):
        lab = tmp_path / 'free.py'
        lab.write_text(LAB.read_text().replace('hint_penalties = {', 'former = {'))
        out = compared(evaluated, lab, mock_sre_args, capsys)
        assert "'gateway': hint penalty 1.4 → 0" in out and "'instructor': hint penalty 0.7 → 0" in out
        assert "'mask'" not in out                                  # its own list
        assert "total_grade: 8.25 → 12" in out                      # 13.5 less mask 1 and extra 0.5

    def test_re_eval_with_the_lab_as_it_was(self, evaluated, mock_sre_args, tmp_path):
        before, after = _read_archive(evaluated), graded_again(evaluated, LAB, mock_sre_args, tmp_path)
        assert plain(after['grade_list']) == plain(before['grade_list'])
        assert penalties(plain(after['grade_list'])) == TAKEN
        for key in ('total_grade_self_eval', 'total_grade_exo_eval', 'total_max_self_eval', 'total_max_exo_eval',
                    'mark_self_eval', 'mark_exo_eval', *WITHOUT_HINTS):
            assert after[key] == before[key], key
        assert without_hints(after) == WITHOUT_HINTS
        # the hints of the archive, not those of the project now
        assert len(after[params.archive_hints_keyword]) == 3

    def test_re_eval_with_other_penalties(self, evaluated, mock_sre_args, tmp_path):
        lab = tmp_path / 'changed.py'
        lab.write_text(LAB.read_text().replace('hint_penalties=[1, 2])', 'hint_penalties=["10%"])'))
        after = graded_again(evaluated, lab, mock_sre_args, tmp_path)
        found = penalties(plain(after['grade_list']))
        assert found['mask'] == {'self': stored('percent', 10, 0.15), 'exo': stored('percent', 10, 0.15)}
        assert {title: penalty for title, penalty in found.items() if title != 'mask'} == {
            title: penalty for title, penalty in TAKEN.items() if title != 'mask'}
        assert (after['total_grade_self_eval'], after['total_grade_exo_eval']) == (9.15, 9.1)
        assert without_hints(after) == WITHOUT_HINTS            # other penalties, the same grades obtained

    def test_re_eval_gives_them_to_an_archive_written_before_they_existed(self, evaluated, mock_sre_args, tmp_path):
        """An archive of a lab whose hints cost points, written by an sre that did not tell what
        the evaluation gives without them: graded again, it does."""
        raw = _read_archive(evaluated)
        for key in WITHOUT_HINTS:
            del raw[key]
        older = tmp_path / 'older' / evaluated.name
        older.parent.mkdir()
        older.write_bytes(zstandard.ZstdCompressor().compress(msgpack.packb(raw, use_bin_type=True)))
        assert without_hints(_read_archive(older)) == {}
        after = graded_again(older, LAB, mock_sre_args, tmp_path)
        assert without_hints(after) == WITHOUT_HINTS
        assert (after['total_grade_self_eval'], after['total_grade_exo_eval']) == (8.3, 8.25)

    def test_re_eval_with_a_lab_that_has_no_penalties_any_more(self, evaluated, mock_sre_args, tmp_path):
        lab = tmp_path / 'free.py'
        lab.write_text(LAB.read_text().replace('hint_penalties = {', 'former = {')
                       .replace('hint_penalties=[1, 2]', 'hint_penalties=[]')
                       .replace('hint_penalties=["50%"]', 'hint_penalties=None'))
        after = graded_again(evaluated, lab, mock_sre_args, tmp_path)
        for element in plain(after['grade_list']):
            assert list(element) == ELEMENT_KEYS
        assert (after['total_grade_self_eval'], after['total_grade_exo_eval']) == (11.5, 13.5)
        assert len(after[params.archive_hints_keyword]) == 3
        # the hints are free now: the new archive tells nothing of an evaluation without them
        assert without_hints(_read_archive(evaluated)) == WITHOUT_HINTS and without_hints(after) == {}

    def test_re_eval_by_a_lab_that_ignores_its_hints_now(self, evaluated, mock_sre_args, tmp_path):
        lab = tmp_path / 'ignoring.py'
        lab.write_text(LAB.read_text() + "\nno_hints = True\n")
        after = graded_again(evaluated, lab, mock_sre_args, tmp_path)
        assert penalties(plain(after['grade_list'])) == {}
        assert (after['total_grade_self_eval'], after['total_grade_exo_eval']) == (11.5, 13.5)
        assert len(after[params.archive_hints_keyword]) == 3
        assert without_hints(after) == {}

    def test_an_archive_of_before_graded_by_a_lab_that_declares_penalties_now(self, env, mock_sre_args, tmp_path):
        """The hints lab counts its hints itself; graded again with penalties linked by order,
        the archive of a project in which two levels were taken gets them."""
        rln = start(lab=HINTS_LAB)
        take(rln, 'gateway', 1)
        take(rln, 'gateway', 2)
        before = evaluate(rln)[1]
        assert penalties(plain(before['grade_list'])) == {}
        lab = tmp_path / 'now.py'
        lab.write_text(HINTS_LAB.read_text() + '\nhint_penalties = ["10%", "25%"]\nhint_penalties_by_order = True\n')
        after = graded_again(archives(rln)[-1], lab, mock_sre_args, tmp_path)
        # the lab gives 2 of 4 itself, of which the penalty takes a quarter; the last element
        # takes the questions before it, of which no hint was taken
        nothing = {'self': stored('percent', 0, 0), 'exo': stored('percent', 0, 0)}
        assert penalties(plain(after['grade_list'])) == {
            'gateway': {'self': stored('percent', 25, 0.5), 'exo': stored('percent', 25, 0.5)}, 'all': nothing}
        assert after['total_grade_exo_eval'] == before['total_grade_exo_eval'] - 0.5
        # ... and tells what it gives without the hints: the totals of before, which had none
        assert without_hints(before) == {}
        assert without_hints(after) == {
            'total_grade_without_hints_self_eval': before['total_grade_self_eval'],
            'mark_without_hints_self_eval': before['mark_self_eval'],
            'total_grade_without_hints_exo_eval': before['total_grade_exo_eval'],
            'mark_without_hints_exo_eval': before['mark_exo_eval']}


class TestTheLogOfTheHints:
    def test_the_penalties_follow_the_log_of_the_project(self, env):
        """What counts is what the log holds when the evaluation runs."""
        rln = start()
        take(rln, 'gateway', 1)
        assert penalties(plain(evaluate(rln)[1]['grade_list']))['gateway']['exo'] == stored('percent', 20, 0.8)
        hints_log.append(log_of(rln), 'gateway', 2)
        assert penalties(plain(evaluate(rln)[1]['grade_list']))['gateway']['exo'] == stored('percent', 35, 1.4)

    def test_a_level_taken_while_the_evaluation_runs_does_not_count_in_it(self, env):
        rln = start()
        take(rln, 'gateway', 1)
        real, done = Grade0.compute_total, []

        def meanwhile(self):
            if not done:
                hints_log.append(log_of(rln), 'gateway', 2)
                done.append(True)
            return real(self)
        with patch.object(Grade0, 'compute_total', meanwhile):
            archive = evaluate(rln)[1]
        assert penalties(plain(archive['grade_list']))['gateway']['exo'] == stored('percent', 20, 0.8)
        assert [e['level'] for e in archive[params.archive_hints_keyword]] == [1]
