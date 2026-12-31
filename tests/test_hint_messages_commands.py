"""The messages of the hints in a running project: the real commands (`sre start`, `sre hint`,
`sre eval`) on a real project of tests/labs/hint_messages_test_lab.py, with the stubbed engine,
then the attribute given by the ``titles.json`` of a directory and by the script that adjusts the
parameters of a project.  The module itself is tested in tests/test_hint_messages.py.

What the lab of these tests declares:

    hint_penalties = ["20%", "40%", "60%"]
    hint_messages = [first, next]            (two texts, in English and in French)

    question   levels   its hints cost               what is read beside its button
    gateway    3        20 / 40 / 60 %               the messages of the lab
    mask       2        1 / 2 points (its own)       its own message
    resolver   2        20 / 40 %                    the sentence of sre, then its own message
    route      2        20 / 40 %                    the sentences of sre (it wants no message)
    note       1        nothing                      its own message
    reading    1        nothing                      nothing (the messages of the lab are for a cost)
    scope      1        10 % (self), 30 % (others)   the message of the lab, the amount in words

The rule these tests keep: a lab that writes no message has the files of before."""
import json
import os
from pathlib import Path

import pytest

from SRE import hint_messages as hm
from SRE import hint_penalties as hp
from SRE import params, utils
from SRE.common import TranslatedText
from test_functional import _LAB_PATH, functional_env    # noqa: F401  (fixtures)
from test_adjust_parameters_commands import (keys_at_any_depth, kept, login, named_in_lab_file,   # noqa: F401
                                             self_evaluation, start_as, write_script)
from test_adjust_parameters_commands import take as take_as_owner
from test_hint_command import LAB as HINTS_LAB
from test_hint_command import env, info, keys_about_hints, questions, raw_info, take   # noqa: F401
from test_hint_penalties_commands import BY_ORDER_LAB, evaluate, plain
from test_hint_penalties_commands import LAB as PENALTIES_LAB
from test_project_engine import _start
from test_titles_settings_commands import evaluate as evaluate_in_tree
from test_titles_settings_commands import info as info_in_tree
from test_titles_settings_commands import not_started, older, project, settings, tree   # noqa: F401
from test_titles_settings_commands import start as start_in_tree

LAB = Path(__file__).parent / 'labs' / 'hint_messages_test_lab.py'
KEY = params.info_hint_messages_keyword

FIRST = {'en': "Using this hint costs {penalty} of the points of this question.",
         'fr': "Cet indice coûte {penalty} des points de cette question."}
NEXT = {'en': "This hint brings your penalty from {penalty_now} to {penalty} (hint {level} of {levels}).",
        'fr': "Cet indice porte votre pénalité de {penalty_now} à {penalty} (indice {level} sur {levels})."}
MASK = {'en': "This question counts more: {penalty} point(s) here ({cost}).",
        'fr': "Cette question compte plus : {penalty} point(s) ici ({cost})."}
RESOLVER = {'en': "A second hint, when the first cost {now}."}
NOTE = {'en': "This hint is free."}
MESSAGES = {'gateway': [FIRST, NEXT, NEXT], 'mask': [MASK, MASK], 'resolver': [None, RESOLVER], 'note': [NOTE],
            'scope': [FIRST]}


def start(lab=LAB, **kwargs) -> str:
    return _start(lab=lab, **kwargs)


def messages(rln) -> dict:
    """``{question hash: its messages in info.json}`` of the questions that have some."""
    return {question_hash: q[KEY] for question_hash, q in questions(rln).items() if KEY in q}


def identity(text):
    return text


def read(rln, question_hash, language='en') -> str:
    """What a student reads beside the hint button of a question of the project."""
    q = questions(rln)[question_hash]

    def resolve(message):
        return TranslatedText(message).resolve_priority([language, 'en'])
    return hm.text(q, q.get('hints', 0), q.get('hints_used', 0), resolve, identity)


def lab_copy(tmp_path, monkeypatch, transform, source=LAB) -> Path:
    path = tmp_path / 'changed.py'
    path.write_text(transform(source.read_text()))
    monkeypatch.setattr(params, 'authorized_src_dir', [str(tmp_path), *params.authorized_src_dir])
    return path


def without_messages(text: str) -> str:
    """The lab of the tests less every message: its attribute and the argument of its questions."""
    head, attribute = text.split('hint_messages = [', 1)
    text = head + attribute.split(']\n', 1)[1]
    for written in ('''hash="mask",
                           hint_messages=tr("This question counts more: {penalty} point(s) here ({cost}).",
                                            fr="Cette question compte plus : {penalty} point(s) ici ({cost})."))''',
                    '''hash="resolver", hint_messages=["", tr("A second hint, when the first cost {now}.")])''',
                    '''hash="route",
                           hint_messages=[])''',
                    '''hash="note",
                           hint_messages=tr("This hint is free."))'''):
        assert written in text
        text = text.replace(written, written.split(',', 1)[0] + ')')
    assert 'hint_messages' not in text.split('"""', 2)[2]
    return text


# -- info.json -------------------------------------------------------------------------------------

class TestInfoJson:
    def test_the_messages_of_each_level_of_the_questions_that_have_some(self, env):
        assert messages(start()) == MESSAGES

    def test_the_keys(self, env):
        assert keys_about_hints(start()) == ['hint_costs'] * 5 + ['hint_messages'] * 5 + ['hints'] * 7 + \
            ['hints_used'] * 7

    def test_what_a_student_reads_before_each_level(self, env):
        rln = start()
        assert read(rln, 'gateway') == "Using this hint costs 20% of the points of this question."
        assert read(rln, 'gateway', 'fr') == "Cet indice coûte 20% des points de cette question."
        take(rln, 'gateway', 1)
        assert read(rln, 'gateway') == "This hint brings your penalty from 20% to 40% (hint 2 of 3)."
        take(rln, 'gateway', 2)
        assert read(rln, 'gateway') == "This hint brings your penalty from 40% to 60% (hint 3 of 3)."
        assert read(rln, 'gateway', 'fr') == "Cet indice porte votre pénalité de 40% à 60% (indice 3 sur 3)."
        take(rln, 'gateway', 3)
        assert read(rln, 'gateway') == "Penalty of the hints taken: -60% of the points of this question"

    def test_a_question_with_its_own_message_and_its_own_penalties(self, env):
        rln = start()
        assert read(rln, 'mask') == "This question counts more: 1 point(s) here (-1 on the grade of this question)."
        take(rln, 'mask', 1)
        assert read(rln, 'mask') == "This question counts more: 2 point(s) here (-2 on the grade of this question)."
        assert read(rln, 'mask', 'fr') == ("Cette question compte plus : 2 point(s) ici "
                                           "(-2 on the grade of this question).")

    def test_a_level_without_message_then_one_with(self, env):
        rln = start()
        assert read(rln, 'resolver') == "Penalty with this hint: -20% of the points of this question"
        take(rln, 'resolver', 1)
        assert read(rln, 'resolver') == "A second hint, when the first cost -20% of the points of this question."

    def test_a_question_that_wants_no_message_reads_the_sentences_of_sre(self, env):
        rln = start()
        assert KEY not in questions(rln)['route']
        for taken in range(3):
            q = questions(rln)['route']
            assert read(rln, 'route') == hp.cost_text(q['hint_costs'], 2, taken, identity) != ''
            if taken < 2:
                take(rln, 'route', taken + 1)

    def test_free_hints(self, env):
        rln = start()
        assert read(rln, 'note') == "This hint is free." and 'hint_costs' not in questions(rln)['note']
        assert read(rln, 'reading') == '' and KEY not in questions(rln)['reading']
        take(rln, 'note', 1)
        assert read(rln, 'note') == ''

    def test_an_amount_no_single_number_tells(self, env):
        assert read(start(), 'scope') == (
            "Using this hint costs -10% of the points of this question in a self-evaluation, -30% of the points "
            "of this question in an evaluation by the instructor of the points of this question.")

    def test_the_messages_do_not_change_with_the_hints_taken(self, env):
        rln = start()
        for question_hash, level in (('gateway', 1), ('gateway', 2), ('mask', 1), ('note', 1)):
            take(rln, question_hash, level)
        assert messages(rln) == MESSAGES
        evaluate(rln)
        assert messages(rln) == MESSAGES

    def test_no_hint_text_is_told_by_a_message(self, env):
        """A message is in the file of every student: nothing of a level that is not taken."""
        text = raw_info(start())
        for secret in ('FIRST-HINT', 'SECOND-HINT', 'THIRD-HINT', 'NOTE-HINT', 'DUMMY-HINT', 'SCOPE-HINT'):
            assert secret not in text

    @pytest.mark.parametrize('mode', ['debug', 'instructor'])
    def test_a_project_of_an_instructor_has_them_too(self, env, mock_sre_args, mode):
        mock_sre_args.debug_project = mode == 'debug'
        assert messages(start(instructor_mode=mode == 'instructor')) == MESSAGES

    def test_a_lab_that_ignores_its_hints(self, env, tmp_path, monkeypatch):
        path = lab_copy(tmp_path, monkeypatch, lambda text: text + "\nno_hints = True\n")
        assert keys_about_hints(start(lab=path)) == []

    def test_the_highest_level_the_lab_offers(self, env, tmp_path, monkeypatch):
        path = lab_copy(tmp_path, monkeypatch, lambda text: text + "\nmax_hint_level = 1\n")
        found = messages(start(lab=path))
        assert found == {'gateway': [FIRST], 'mask': [MASK], 'note': [NOTE], 'scope': [FIRST]}

    def test_an_attribute_that_cannot_be_read_shows_the_sentences_of_sre(self, env, tmp_path, monkeypatch, capsys):
        path = lab_copy(tmp_path, monkeypatch, lambda text: text + '\nhint_messages = ["a", 3]\n')
        capsys.readouterr()
        rln = start(lab=path)
        said = capsys.readouterr().err
        assert f"hint_messages of the lab: 3: {hm.EXPECTED}" in said
        assert "the usual text is shown beside the button of the hints" in said
        # the questions that have their own keep them
        assert messages(rln) == {'mask': [MASK, MASK], 'resolver': [None, RESOLVER], 'note': [NOTE]}
        assert read(rln, 'gateway') == "Penalty with this hint: -20% of the points of this question"


# -- a lab that writes no message ------------------------------------------------------------------

class TestALabWithoutMessages:
    @pytest.mark.parametrize('lab', [PENALTIES_LAB, BY_ORDER_LAB, HINTS_LAB, _LAB_PATH], ids=lambda path: path.stem)
    def test_its_file_does_not_name_them(self, env, lab):
        rln = start(lab=lab)
        assert 'hint_messages' not in raw_info(rln) and 'message' not in ' '.join(keys_about_hints(rln))
        evaluate(rln)
        assert 'hint_messages' not in raw_info(rln)

    def test_the_keys_of_the_fixture_labs_are_those_of_before(self, env):
        assert keys_about_hints(start(lab=PENALTIES_LAB)) == ['hint_costs'] * 2 + ['hints'] * 3 + ['hints_used'] * 3
        assert keys_about_hints(start(lab=HINTS_LAB)) == ['hints'] * 3 + ['hints_text'] + ['hints_used'] * 3
        assert keys_about_hints(start(lab=_LAB_PATH)) == []

    def test_it_reads_the_sentences_of_before(self, env):
        rln = start(lab=PENALTIES_LAB)
        scopes = questions(rln)['gateway']['hint_costs']
        assert read(rln, 'gateway') == hp.cost_text(scopes, 3, 0, identity) == (
            "Penalty with this hint: -10% of the points of this question in a self-evaluation, "
            "-20% of the points of this question in an evaluation by the instructor")
        take(rln, 'gateway', 1)
        assert read(rln, 'gateway') == hp.cost_text(scopes, 3, 1, identity)
        assert read(rln, 'reading') == '' == read(rln, 'remark')

    def test_the_messages_removed_leave_the_file_of_a_lab_that_never_had_some(self, env, tmp_path, monkeypatch):
        """The lab of these tests less its messages: its questions are those of the lab with
        them, less the one key."""
        with_them = questions(start())
        path = lab_copy(tmp_path, monkeypatch, without_messages)
        bare = questions(start(lab=path))
        assert all(KEY not in q for q in bare.values())
        assert {name: {key: value for key, value in q.items() if key != KEY} for name, q in with_them.items()} == bare


# -- the evaluation --------------------------------------------------------------------------------

class TestEvaluation:
    def taken(self, rln):
        for question_hash, level in (('gateway', 1), ('gateway', 2), ('mask', 1), ('note', 1), ('scope', 1)):
            take(rln, question_hash, level)

    def test_the_grades_are_those_of_the_lab_without_messages(self, env, tmp_path, monkeypatch):
        """Messages change what is read, never what is computed nor what is kept."""
        rln = start()
        self.taken(rln)
        printed, archive = evaluate(rln)
        bare = start(lab=lab_copy(tmp_path, monkeypatch, without_messages))
        self.taken(bare)
        printed_bare, archive_bare = evaluate(bare)
        assert printed['grades'] == printed_bare['grades']
        assert plain(archive['grade_list']) == plain(archive_bare['grade_list'])
        for key in ('total_grade_self_eval', 'total_grade_exo_eval', 'total_max_self_eval', 'total_max_exo_eval'):
            assert archive[key] == archive_bare[key]
        assert sorted(archive) == sorted(archive_bare)
        # 4 - 40 % ; 3 - 1 point ; 2 ; 2 ; 2 - 30 % (10 % in a self-evaluation)
        assert archive['total_grade_exo_eval'] == pytest.approx(2.4 + 2 + 2 + 2 + 1.4)
        assert archive['total_grade_self_eval'] == pytest.approx(2.4 + 2 + 2 + 2 + 1.8)

    def test_nothing_of_the_messages_in_an_archive_nor_in_what_is_printed(self, env):
        rln = start()
        self.taken(rln)
        printed, archive = evaluate(rln)
        for document in (printed, plain({key: value for key, value in archive.items() if key != 'data_json'})):
            assert not {key for key in keys_at_any_depth(document) if 'message' in key}
            # (the name of the project holds the name of the lab file)
            text = json.dumps(document).replace(LAB.name, '')
            assert 'hint_messages' not in text
            for words in ('brings your penalty', 'counts more', 'Using this hint', 'This hint is free'):
                assert words not in text

    def test_the_hints_of_the_archive_are_those_of_before(self, env):
        rln = start()
        self.taken(rln)
        archive = evaluate(rln)[1]
        for entry in plain(archive[params.archive_hints_keyword]):
            assert sorted(entry) == ['at', 'level', 'levels', 'question', 'title']


# -- the titles.json of a directory ----------------------------------------------------------------

def message_of(rln, question_hash='gateway'):
    return {q['question_hash']: q for q in info_in_tree(rln)['questions']}[question_hash].get(KEY)


class TestTheTitlesFile:
    """The lab of the hints tests declares neither penalties nor messages: its directory gives
    it both.  With the link by order its first question (three levels) costs on the element that
    follows it, its form question and its display-only block (one level each) on the last one."""
    PENALTIES = {'hint_penalties': ['25%', '50%'], 'hint_penalties_by_order': True}

    def test_the_messages_a_directory_gives_a_lab(self, tree):
        settings(tree.course, attributes={'hints.py': {
            **self.PENALTIES, 'hint_messages': ["First: {penalty}.", {"en": "Then {penalty}.", "fr": "Puis {penalty}."}]}})
        rln, shipped = start_in_tree('course/hints.py', user=True), start_in_tree('shipped/hints.py', user=True)
        then = {"en": "Then {penalty}.", "fr": "Puis {penalty}."}
        assert message_of(rln) == [{"en": "First: {penalty}."}, then, then]
        assert message_of(rln, 'mask') == message_of(rln, 'reading') == [{"en": "First: {penalty}."}]
        assert message_of(rln, 'remark') is None            # no hint: no message
        # the lab of the other directory: the file of before
        assert 'hint_messages' not in json.dumps(info_in_tree(shipped))

    def test_one_text_for_every_lab_of_the_directory(self, tree):
        settings(tree.course, attributes={'*': {**self.PENALTIES, 'hint_messages': "Cost: {penalty}."}})
        assert message_of(start_in_tree('course/hints.py', user=True)) == [{"en": "Cost: {penalty}."}] * 3

    def test_messages_without_penalties_are_shown_nowhere(self, tree):
        """A lab file whose hints cost under one name and are free under another: nothing is
        read in the free copy."""
        settings(tree.course, attributes={'hints.py': {'hint_messages': "Cost: {penalty}."}})
        assert 'hint_messages' not in json.dumps(info_in_tree(start_in_tree('course/hints.py', user=True)))

    def test_the_messages_are_for_the_questions_whose_hints_cost(self, tree):
        """Without the link by order no element of that lab names a question: the penalties
        apply to nothing, and so do the messages."""
        settings(tree.course, attributes={'hints.py': {'hint_penalties': ['25%'], 'hint_messages': "Cost: {penalty}."}})
        assert 'hint_messages' not in json.dumps(info_in_tree(start_in_tree('course/hints.py', user=True)))

    def test_no_message_for_a_lab_whose_file_has_some(self, tree):
        (tree.shipped / 'hints.py').write_text(
            HINTS_LAB.read_text() + '\nhint_penalties = ["25%"]\nhint_penalties_by_order = True\n'
                                    'hint_messages = "Cost: {penalty}."\n')
        older(tree.shipped / 'hints.py', 5000)
        settings(tree.course, attributes={'hints.py': {'hint_messages': ""}})
        assert message_of(start_in_tree('shipped/hints.py', user=True)) == [{"en": "Cost: {penalty}."}] * 3
        assert message_of(start_in_tree('course/hints.py', user=True)) is None

    @pytest.mark.parametrize('value, fault', [
        (3, f"3: {hm.EXPECTED}"),
        (["a", None], f"None: {hm.EXPECTED}"),
        ({"self": "a"}, '\'self\': a message is written once for every evaluation (the scopes "self" and "exo" '
                        'are those of the penalties)'),
        ({"en": 3}, "3: the text of a message is a string"),
    ])
    def test_messages_that_cannot_be_read(self, tree, capsys, value, fault):
        path = settings(tree.course, attributes={'hints.py': {'hint_messages': value}})
        code, err = not_started(capsys, 'course/hints.py')
        assert (code, err) == (1, f'sre: {path}: "@attributes", hints.py: hint_messages = {value!r}: {fault}\n')

    def test_a_running_project_follows_the_file(self, tree):
        rln = start_in_tree('course/hints.py', user=True)
        assert message_of(rln) is None
        older(project(rln) / 'info.json')
        settings(tree.course, attributes={'hints.py': {**self.PENALTIES, 'hint_messages': "Cost: {penalty}."}})
        evaluate_in_tree(rln)
        assert message_of(rln) == [{"en": "Cost: {penalty}."}] * 3
        older(project(rln) / 'info.json')
        settings(tree.course, attributes={'hints.py': self.PENALTIES})
        evaluate_in_tree(rln)
        assert 'hint_messages' not in json.dumps(info_in_tree(rln))
        assert 'hint_costs' in json.dumps(info_in_tree(rln))


# -- the script that adjusts the parameters of a project -------------------------------------------

class TestTheAdjustScript:
    def test_the_messages_of_one_student(self, tree):
        """A script that makes the hints of one student cost more words it for that student."""
        write_script(named_in_lab_file(tree), {'alice': {
            'hint_penalties': ['30%', '60%'], 'hint_penalties_by_order': True,
            'hint_messages': ["For you: {penalty}.", {"en": "Then {penalty}.", "fr": "Puis {penalty}."}]}})
        alice, bob = (start_as(name, 'course/hints.py') for name in ('alice', 'bob'))
        then = {"en": "Then {penalty}.", "fr": "Puis {penalty}."}
        assert message_of(alice) == [{"en": "For you: {penalty}."}, then, then]
        assert 'hint_messages' not in json.dumps(info_in_tree(bob)) and kept(bob) is None
        assert kept(alice)[params.adjusted_attributes_keyword]['hint_messages'] == ["For you: {penalty}.", then]

    def test_they_stay_at_the_next_commands(self, tree):
        write_script(named_in_lab_file(tree), {'*': {
            'hint_penalties': ['30%', '60%'], 'hint_penalties_by_order': True, 'hint_messages': "Cost: {penalty}."}})
        rln = start_as('alice', 'course/hints.py')
        take_as_owner(rln, 'gateway', 1)
        assert message_of(rln) == [{"en": "Cost: {penalty}."}] * 3
        self_evaluation(rln)
        assert message_of(rln) == [{"en": "Cost: {penalty}."}] * 3

    def test_an_answer_that_cannot_be_read_refuses_the_start(self, tree, capsys):
        script = write_script(named_in_lab_file(tree), {'*': {'hint_messages': 3}})
        code, err = not_started(capsys, 'course/hints.py')
        assert code == 1 and err.startswith(f"sre: adjust_parameters: the script {os.path.realpath(script)}")
        assert f"hint_messages = 3: 3: {hm.EXPECTED}" in err and err.count('\n') == 1
        # a student reads no more than that the lab cannot be used
        with login('alice'):
            assert not_started(capsys, 'course/hints.py', user=True) == (1, f"sre: {utils.BAD_ADJUSTMENT}\n")
