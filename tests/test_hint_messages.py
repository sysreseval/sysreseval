"""The messages of the hints (src/SRE/hint_messages.py): the words a lab writes for the text
shown beside the button of the hints of a question, in place of the sentence `sre` writes from
the costs.  What a lab writes, which message a level of a question gets, how its placeholders
are filled, what info.json holds, what `Grade0` and `sre check` do with them.  The real
commands on a real project are in tests/test_hint_messages_commands.py.

The rule these tests keep: a lab that writes no message reads the sentences of before."""
import ast
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import hint_messages as hm
from SRE import hint_penalties as hp
from SRE import params, utils
from SRE.command.check import action_check, hint_message_findings
from SRE.common import InfoLab, QuestionDummy, QuestionForm, QuestionText, TranslatedText
from SRE.instructor_text import hint, instructor, set_instructor_context
from SRE.lib_sre import Grade0

LABS = Path(__file__).parent / 'labs'
LAB = LABS / 'hint_messages_test_lab.py'
SOURCES = Path(__file__).parent.parent / 'src'
BOTH, SELF_ONLY, EXO_ONLY = params.BOTH_EVAL_SCOPE, params.SELF_EVAL_SCOPE, params.EXO_EVAL_SCOPE
NBSP = '\u00a0'


def identity(text):
    return text


def english(message):
    return TranslatedText(message).resolve_priority(['en'])


def french(message):
    return TranslatedText(message).resolve_priority(['fr', 'en'])


def costs_of(penalties, levels, scope=BOTH):
    return hp.costs([(scope, hp.parse(penalties))], levels)


#: 20, 40 and 60 % of one grade element, the same in every evaluation
PERCENT = costs_of(["20%", "40%", "60%"], 3)
#: half a point then one point of one grade element
POINTS = costs_of([0.5, 1], 2)
#: one point on each of two grade elements
TWO_ELEMENTS = hp.costs([(BOTH, hp.parse([1])), (BOTH, hp.parse([1]))], 1)
#: two grade elements that lose differently
MIXED = hp.costs([(BOTH, hp.parse(["10%"])), (BOTH, hp.parse(["50%"]))], 1)
#: another penalty in a self-evaluation than in the other evaluations
SCOPES = costs_of({"self": ["10%"], "exo": ["30%"]}, 1)
#: the instructor's evaluation alone
EXO = costs_of({"exo": ["20%", "40%"]}, 2)
#: a first level that costs nothing
LATE = costs_of([0, 1], 2)

A, B, C = {'en': 'A {penalty}'}, {'en': 'B {penalty}', 'fr': 'B-fr {penalty}'}, {'en': 'C'}


# -- the names -------------------------------------------------------------------------------------

class TestNames:
    def test_the_attribute_and_the_key_of_info_json(self):
        assert (params.hint_messages_attribute, params.info_hint_messages_keyword) == ('hint_messages',
                                                                                       'hint_messages')
        assert params.titles_attribute_kinds['hint_messages'] == params.titles_attribute_hint_messages

    def test_the_limits(self):
        assert (hm.MAX_LENGTH, hm.MAX_LEVELS) == (params.hint_message_max_length, hp.MAX_LEVELS) == (400, 99)

    def test_the_placeholders(self):
        assert hm.PLACEHOLDERS == ('penalty', 'penalty_now', 'cost', 'now', 'level', 'levels')
        assert hm.AMOUNTS == {'penalty': 1, 'penalty_now': 0}

    def test_the_module_imports_the_penalties_and_the_fragments(self):
        """`titles_settings`, read before the lab code, and the web agent use it."""
        tree = ast.parse((SOURCES / 'SRE' / 'hint_messages.py').read_text(encoding='utf-8'))
        ours = [node for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.level]
        assert [(node.module, [alias.name for alias in node.names]) for node in ours] == [
            (None, ['hint_penalties', 'params']), ('instructor_text', ['has_instructor', 'strip_instructor'])]
        assert sorted(alias.name for node in ast.walk(tree) if isinstance(node, ast.Import)
                      for alias in node.names) == ['re']


# -- what a lab writes -----------------------------------------------------------------------------

class TestGrammar:
    def test_a_text_alone_is_a_list_of_one(self):
        assert hm.parse("Cost: {penalty}.") == ({'en': "Cost: {penalty}."},)
        assert hm.parse(["Cost: {penalty}."]) == hm.parse("Cost: {penalty}.") == hm.parse(("Cost: {penalty}.",))

    def test_a_string_is_in_the_language_of_the_lab(self):
        assert hm.parse("Coût : {penalty}.", 'fr') == ({'fr': "Coût : {penalty}."},)
        assert hm.parse(["a", {"de": "b"}], 'fr') == ({'fr': 'a'}, {'de': 'b'})

    def test_a_translated_text(self):
        text = TranslatedText({'en': "Cost: {penalty}.", 'fr': "Coût : {penalty}."})
        (found,) = hm.parse(text)
        assert found == {'en': "Cost: {penalty}.", 'fr': "Coût : {penalty}."} and type(found) is dict

    def test_one_text_per_level(self):
        assert hm.parse(["a", "", {"fr": "b"}, "c"]) == ({'en': 'a'}, None, {'fr': 'b'}, {'en': 'c'})

    @pytest.mark.parametrize('value, parsed', [("", (None,)), ("  \n ", (None,)), ({}, (None,)), ([], ()), ((), ()),
                                               ({"en": ""}, (None,)), ({"en": " ", "fr": ""}, (None,)),
                                               (["", {}], (None, None))])
    def test_an_empty_text_is_no_message(self, value, parsed):
        assert hm.parse(value) == parsed and hm.is_empty(hm.parse(value))

    def test_a_language_without_text_is_left_out(self):
        assert hm.parse({"en": "a", "fr": "", "de": "  "}) == ({'en': 'a'},)

    def test_the_white_space_is_folded(self):
        assert hm.parse("  A first\n   hint:\t{penalty}.\n") == ({'en': "A first hint: {penalty}."},)

    def test_a_fragment_is_taken_out(self):
        written = "Cost: {penalty}." + hint(" SECRET") + " Really."
        assert hm.parse(written) == ({'en': "Cost: {penalty}. Really."},)
        set_instructor_context(True)
        try:
            noted = "Cost." + instructor(" NOTE")
        finally:
            set_instructor_context(False)
        assert 'NOTE' in noted and hm.parse(noted) == ({'en': "Cost."},)
        assert hm.parse(hint("only a hint")) == (None,)

    def test_whether_a_fragment_was_written(self):
        assert hm.has_fragment("a" + hint("b")) and hm.has_fragment(["a", {"fr": "x" + hint("b")}])
        assert hm.has_fragment(("a", "b" + hint("c"))) and hm.has_fragment({"en": hint("b")})
        for plain in ("a", ["a", {"fr": "b"}], [], {}, None, 3):
            assert not hm.has_fragment(plain)

    @pytest.mark.parametrize('language', ['en', 'fr', 'de', 'fil', 'pt-BR', 'zh_Hans', 'EN'])
    def test_a_language(self, language):
        assert hm.parse({language: "a"}) == ({language: 'a'},)

    def test_the_longest_message_and_the_longest_list(self):
        assert hm.parse("x" * 400) == ({'en': "x" * 400},)
        assert len(hm.parse(["a"] * 99)) == 99
        # counted once folded
        assert hm.parse("x" * 400 + "   \n") == ({'en': "x" * 400},)

    @pytest.mark.parametrize('value, said', [
        (None, f"None: {hm.EXPECTED}"),
        (3, f"3: {hm.EXPECTED}"),
        (True, f"True: {hm.EXPECTED}"),
        (1.5, f"1.5: {hm.EXPECTED}"),
        (b"a", f"b'a': {hm.EXPECTED}"),
        (["a", 3], f"3: {hm.EXPECTED}"),
        (["a", None], f"None: {hm.EXPECTED}"),
        ([["a"]], f"['a']: {hm.EXPECTED}"),
        ({"en": 3}, "3: the text of a message is a string"),
        ({"en": None}, "None: the text of a message is a string"),
        ({"en": ["a"]}, "['a']: the text of a message is a string"),
        ({3: "a"}, '3: the key of a text is its language ("en", "fr")'),
        ({"english": "a"}, '\'english\': the key of a text is its language ("en", "fr")'),
        ({"": "a"}, '\'\': the key of a text is its language ("en", "fr")'),
        ({"e": "a"}, '\'e\': the key of a text is its language ("en", "fr")'),
        ({"en ": "a"}, '\'en \': the key of a text is its language ("en", "fr")'),
        ({"self": "a"}, '\'self\': a message is written once for every evaluation (the scopes "self" and "exo" '
                        'are those of the penalties)'),
        ({"en": "a", "exo": "b"}, '\'exo\': a message is written once for every evaluation (the scopes "self" '
                                  'and "exo" are those of the penalties)'),
        ("a\x01b", "'a\\x01b': a control character in a message"),
        ("a\x7fb", "'a\\x7fb': a control character in a message"),
        ("x" * 401, f"a message of 401 characters ({'x' * 40!r}...): 400 at most"),
        (["a"] * 100, "a list of 100 messages: a question has at most 99 levels of hints"),
    ])
    def test_what_is_no_message(self, value, said):
        with pytest.raises(hm.MessageError) as error:
            hm.parse(value)
        assert str(error.value) == said == hm.fault(value)
        assert isinstance(error.value, ValueError)

    def test_no_fault_in_what_can_be_read(self):
        for value in ("a", "", [], ["a", {"fr": "b"}], {"en": "a"}, TranslatedText({'en': 'a'})):
            assert hm.fault(value) is None

    @pytest.mark.parametrize('messages, empty', [(None, True), ((), True), ((None,), True), ((None, None), True),
                                                 ((A,), False), ((None, A), False)])
    def test_messages_that_say_nothing(self, messages, empty):
        assert hm.is_empty(messages) is empty

    def test_the_message_of_a_level(self):
        messages = (A, None, C)
        assert [hm.at_level(messages, level) for level in (1, 2, 3, 4, 99)] == [A, None, C, C, C]
        assert hm.at_level(messages, 0) is None and hm.at_level(messages, -1) is None
        assert hm.at_level((), 1) is None and hm.at_level(None, 1) is None
        # a text alone holds for every level
        assert [hm.at_level((A,), level) for level in (1, 2, 3)] == [A, A, A]


# -- which message a level of a question gets ------------------------------------------------------

class TestOfQuestion:
    @pytest.mark.parametrize('lab', [None, (), (None,), (None, None)])
    def test_no_message_at_all(self, lab):
        assert hm.of_question(None, lab, PERCENT, 3) is None

    def test_those_of_the_lab_where_a_level_costs(self):
        assert hm.of_question(None, (A, B), PERCENT, 3) == [A, B, B]
        assert hm.of_question(None, (A,), POINTS, 2) == [A, A]

    @pytest.mark.parametrize('costs', [None, {}])
    def test_those_of_the_lab_are_not_for_free_hints(self, costs):
        assert hm.of_question(None, (A, B), costs, 3) is None

    def test_those_of_the_lab_level_by_level(self):
        assert hm.of_question(None, (A, B), LATE, 2) == [None, B]

    def test_a_cost_in_one_kind_of_evaluation_is_a_cost(self):
        assert hm.of_question(None, (A,), EXO, 2) == [A, A]
        assert hm.of_question(None, (A,), costs_of({"self": ["10%"]}, 1), 1) == [A]

    def test_those_of_the_question_win(self):
        assert hm.of_question((C,), (A, B), PERCENT, 3) == [C, C, C]

    @pytest.mark.parametrize('costs', [None, {}, LATE])
    def test_those_of_the_question_whatever_its_hints_cost(self, costs):
        assert hm.of_question((C, A), None, costs, 2) == [C, A]

    def test_an_empty_entry_of_the_question_is_not_the_message_of_the_lab(self):
        assert hm.of_question((None, C), (A, B), PERCENT, 3) == [None, C, C]

    @pytest.mark.parametrize('own', [(), (None,), (None, None)])
    def test_a_question_that_wants_none(self, own):
        assert hm.of_question(own, (A, B), PERCENT, 3) is None

    @pytest.mark.parametrize('levels', [0, -1])
    def test_a_question_without_levels(self, levels):
        assert hm.of_question((C,), (A,), PERCENT, levels) is None

    def test_more_messages_than_levels(self):
        assert hm.of_question(None, (A, B, C), PERCENT, 2) == [A, B]
        assert hm.of_question((A, B, C), None, None, 1) == [A]

    def test_what_is_returned_is_for_a_json_file(self):
        found = hm.of_question(None, (A, B), PERCENT, 3)
        assert json.loads(json.dumps(found)) == found
        # copies: what is written of one question is not the object of the lab
        assert found[0] is not A and found[1] is not found[2]


# -- the cost of one level (the additions to hint_penalties) ---------------------------------------

class TestTheCostOfALevel:
    def test_the_levels_that_cost(self):
        assert hp.costly_levels(PERCENT, 3) == [True, True, True]
        assert hp.costly_levels(LATE, 2) == [False, True]
        assert hp.costly_levels(EXO, 2) == [True, True]

    @pytest.mark.parametrize('costs', [None, {}, 'x', [], {'exo': 'x'}, {'exo': [[['points', 1, 1]]]}])
    def test_nothing_costs_without_costs_that_can_be_read(self, costs):
        assert hp.costly_levels(costs, 2) == [False, False]

    def test_no_level(self):
        assert hp.costly_levels(PERCENT, 0) == [] == hp.costly_levels(PERCENT, -2)

    def test_the_words_of_a_level(self):
        assert [hp.level_text(PERCENT, 3, level, identity) for level in range(5)] == [
            '', '-20% of the points of this question', '-40% of the points of this question',
            '-60% of the points of this question', '-60% of the points of this question']
        assert hp.level_text(POINTS, 2, 1, identity) == '-0.5 on the grade of this question'
        assert hp.level_text(SCOPES, 1, 1, identity) == (
            '-10% of the points of this question in a self-evaluation, '
            '-30% of the points of this question in an evaluation by the instructor')
        assert hp.level_text(LATE, 2, 1, identity) == ''

    @pytest.mark.parametrize('costs, levels', [(None, 2), ({}, 2), ('x', 2), (PERCENT, 0), (PERCENT, 9)])
    def test_no_words_without_costs_that_can_be_read(self, costs, levels):
        assert hp.level_text(costs, levels, 1, identity) == ''

    def test_the_words_are_those_of_the_sentence_of_sre(self):
        for costs, levels in ((PERCENT, 3), (POINTS, 2), (SCOPES, 1), (MIXED, 1), (TWO_ELEMENTS, 1), (EXO, 2)):
            for taken in range(levels):
                cost, now = (hp.level_text(costs, levels, level, identity) for level in (taken + 1, taken))
                assert hp.cost_text(costs, levels, taken, identity) == (
                    f"Penalty with this hint: {cost} (now: {now})" if now else f"Penalty with this hint: {cost}")

    def test_a_percentage_alone(self):
        assert [hp.amount_text(PERCENT, 3, level, identity) for level in range(5)] == ['0%', '20%', '40%', '60%', '60%']
        assert [hp.is_one_amount(PERCENT, 3, level) for level in range(5)] == [True] * 5

    def test_points_alone(self):
        assert [hp.amount_text(POINTS, 2, level, identity) for level in range(3)] == ['0', '0.5', '1']
        assert [hp.amount_text(LATE, 2, level, identity) for level in range(3)] == ['0', '0', '1']
        assert all(hp.is_one_amount(LATE, 2, level) for level in range(3))

    def test_a_percentage_of_several_elements_is_one_number(self):
        costs = hp.costs([(BOTH, hp.parse(["20%"])), (BOTH, hp.parse(["20%"]))], 1)
        assert hp.amount_text(costs, 1, 1, identity) == '20%' and hp.is_one_amount(costs, 1, 1)

    def test_a_percentage_of_elements_that_one_kind_of_evaluation_alone_grades(self):
        """Two grade elements of every evaluation and one the instructor's evaluation alone
        grades, all of them at the penalties of the lab (the DHCP lab given penalties by order:
        7 elements in a self-evaluation, 9 in the others): the percentage is the same number
        in both, as the words are one sentence."""
        rule = hp.parse(["20%", "40%"])
        costs = hp.costs([(BOTH, rule), (BOTH, rule), (EXO_ONLY, rule)], 2)
        assert costs == {'self': [[['percent', 20, 2]], [['percent', 40, 2]]],
                         'exo': [[['percent', 20, 3]], [['percent', 40, 3]]]}
        assert [hp.amount_text(costs, 2, level, identity) for level in range(3)] == ['0%', '20%', '40%']
        assert all(hp.is_one_amount(costs, 2, level) for level in range(3))
        assert hp.level_text(costs, 2, 1, identity) == '-20% of the points of this question'
        assert hm.fill("{penalty_now} to {penalty}", costs, 2, 1, identity) == "20% to 40%"

    def test_points_of_elements_that_one_kind_of_evaluation_alone_grades(self):
        """One point of one element in a self-evaluation, of each of two in the others: not the
        same penalty, and the words say so."""
        rule = hp.parse([1])
        costs = hp.costs([(BOTH, rule), (EXO_ONLY, rule)], 1)
        assert not hp.is_one_amount(costs, 1, 1)
        assert hp.amount_text(costs, 1, 1, identity) == hp.level_text(costs, 1, 1, identity) == (
            '-1 on the grade of this question in a self-evaluation, -1 on each of the 2 graded elements of this '
            'question in an evaluation by the instructor')
        # points of one element in both
        assert hp.amount_text(costs_of([1], 1), 1, 1, identity) == '1' and hp.is_one_amount(costs_of([1], 1), 1, 1)

    def test_percentages_that_differ_between_the_evaluations(self):
        costs = hp.costs([(SELF_ONLY, hp.parse(["20%"])), (EXO_ONLY, hp.parse(["30%"]))], 1)
        assert not hp.is_one_amount(costs, 1, 1)
        same = hp.costs([(SELF_ONLY, hp.parse(["20%"])), (EXO_ONLY, hp.parse(["20%"]))], 1)
        assert hp.amount_text(same, 1, 1, identity) == '20%' and hp.is_one_amount(same, 1, 1)

    @pytest.mark.parametrize('costs, words', [
        (TWO_ELEMENTS, '-1 on each of the 2 graded elements of this question'),
        (MIXED, '-10% (graded elements: 1), -50% (graded elements: 1)'),
        (SCOPES, '-10% of the points of this question in a self-evaluation, '
                 '-30% of the points of this question in an evaluation by the instructor'),
        (costs_of({"exo": ["20%"]}, 1), 'nothing in a self-evaluation, -20% of the points of this question in an '
                                        'evaluation by the instructor'),
    ])
    def test_what_one_number_does_not_tell_is_written_as_words(self, costs, words):
        assert hp.amount_text(costs, 1, 1, identity) == words == hp.level_text(costs, 1, 1, identity)
        assert not hp.is_one_amount(costs, 1, 1)

    def test_no_penalty_yet_where_the_evaluations_differ(self):
        """Nothing is taken: 0 % in both kinds of evaluations, one number."""
        assert hp.amount_text(SCOPES, 1, 0, identity) == '0%' and hp.is_one_amount(SCOPES, 1, 0)
        # two kinds of penalties: no unit to write a zero in
        both_kinds = hp.costs([(BOTH, hp.parse(["10%"])), (BOTH, hp.parse([1]))], 1)
        assert hp.amount_text(both_kinds, 1, 0, identity) == 'nothing' and not hp.is_one_amount(both_kinds, 1, 0)

    @pytest.mark.parametrize('costs, levels', [(None, 2), ({}, 2), ('x', 2), (PERCENT, 0), (PERCENT, 9)])
    def test_free_hints_have_no_amount(self, costs, levels):
        assert hp.amount_text(costs, levels, 1, identity) == 'nothing'
        assert not hp.is_one_amount(costs, levels, 1)

    def test_the_amount_is_written_in_the_language_of_the_reader(self):
        catalog = {"{value}%": "{value}" + NBSP + "%", "nothing": "rien"}
        assert hp.amount_text(PERCENT, 3, 2, lambda text: catalog.get(text, text)) == '40' + NBSP + '%'
        assert hp.amount_text(None, 3, 2, lambda text: catalog.get(text, text)) == 'rien'
        # points have no unit to translate
        assert hp.amount_text(POINTS, 2, 1, lambda text: catalog.get(text, text)) == '0.5'

    def test_only_the_known_texts_are_translated(self):
        asked = set()

        def record(text):
            asked.add(text)
            return text
        for costs, levels in ((PERCENT, 3), (POINTS, 2), (TWO_ELEMENTS, 1), (MIXED, 1), (SCOPES, 1), (EXO, 2),
                              (None, 1)):
            for level in range(levels + 1):
                hp.amount_text(costs, levels, level, record)
                hp.level_text(costs, levels, level, record)
        assert asked <= set(hp.TEXTS) and {"{value}%", "nothing"} <= asked
        assert hp.TEXTS[-1] == "{value}%"


# -- the placeholders ------------------------------------------------------------------------------

EVERY = "{penalty} | {penalty_now} | {cost} | {now} | {level} | {levels}"


class TestPlaceholders:
    def test_each_of_them_before_each_level(self):
        assert hm.fill(EVERY, PERCENT, 3, 0, identity) == (
            "20% | 0% | -20% of the points of this question | nothing | 1 | 3")
        assert hm.fill(EVERY, PERCENT, 3, 1, identity) == (
            "40% | 20% | -40% of the points of this question | -20% of the points of this question | 2 | 3")
        assert hm.fill(EVERY, PERCENT, 3, 2, identity) == (
            "60% | 40% | -60% of the points of this question | -40% of the points of this question | 3 | 3")

    def test_points(self):
        assert hm.fill(EVERY, POINTS, 2, 1, identity) == (
            "1 | 0.5 | -1 on the grade of this question | -0.5 on the grade of this question | 2 | 2")

    def test_free_hints(self):
        assert hm.fill(EVERY, None, 2, 0, identity) == "nothing | nothing | nothing | nothing | 1 | 2"

    def test_a_level_that_costs_nothing(self):
        assert hm.fill(EVERY, LATE, 2, 0, identity) == "0 | 0 | nothing | nothing | 1 | 2"

    def test_an_amount_that_is_no_single_number(self):
        words = ('-10% of the points of this question in a self-evaluation, '
                 '-30% of the points of this question in an evaluation by the instructor')
        assert hm.fill("{penalty} | {penalty_now} | {cost}", SCOPES, 1, 0, identity) == f"{words} | 0% | {words}"

    def test_the_fixed_words_are_translated(self):
        catalog = {"{value}%": "{value}" + NBSP + "%", "nothing": "rien",
                   "-{value}% of the points of this question": "-{value}" + NBSP + "% des points de cette question"}
        assert hm.fill(EVERY, PERCENT, 3, 0, lambda text: catalog.get(text, text)) == (
            f"20{NBSP}% | 0{NBSP}% | -20{NBSP}% des points de cette question | rien | 1 | 3")

    @pytest.mark.parametrize('text', ["{foo}", "{}", "{0}", "{a-b}", "{ penalty }", "{Penalty}", "{penalty!r}",
                                      "{penalty:>5}", "{levels.real}", "{", "}", "{{", "100 %", "{penalty"])
    def test_what_is_no_placeholder_stays_as_written(self, text):
        assert hm.fill(text, PERCENT, 3, 0, identity) == text

    def test_no_escape(self):
        assert hm.fill("{{penalty}} {penalty}{level}", PERCENT, 3, 0, identity) == "{20%} 20%1"

    def test_a_value_is_not_filled_again(self):
        assert hm.fill("{now} {level}", None, 3, 0, lambda text: "{level}" if text == "nothing" else text) == (
            "{level} 1")

    def test_a_text_without_placeholder(self):
        assert hm.fill("This hint is free.", None, 1, 0, identity) == "This hint is free."

    def test_the_names_between_braces(self):
        assert hm.placeholders("a {penalty} b {level} {penalty} {x} {0} {}") == ['penalty', 'level', 'x']
        assert hm.placeholders({'en': "{cost} {y}", 'fr': "{now} {cost}"}) == ['cost', 'y', 'now']
        assert hm.placeholders("none") == [] == hm.placeholders({}) == hm.placeholders(None)

    def test_those_that_are_no_placeholder(self):
        assert hm.unknown_placeholders("{penalty} {points} {Level} {levels} {points}") == ['points', 'Level']
        assert hm.unknown_placeholders({'en': EVERY, 'fr': EVERY}) == []


# -- the text beside the button --------------------------------------------------------------------

def question(costs=None, messages=None) -> dict:
    """The entry of a question in info.json, with what it holds of its hints."""
    found = {'question_hash': 'q', 'title': {'en': 'Q'}}
    if costs is not None:
        found[params.info_hint_costs_keyword] = costs
    if messages is not None:
        found[params.info_hint_messages_keyword] = messages
    return found


FIRST = {'en': "A first hint: {penalty}.", 'fr': "Un premier indice : {penalty}."}
NEXT = {'en': "From {penalty_now} to {penalty} (hint {level} of {levels}).",
        'fr': "De {penalty_now} à {penalty} (indice {level} sur {levels})."}


class TestText:
    def text(self, found, levels, taken, resolve=english, translate=identity):
        return hm.text(found, levels, taken, resolve, translate)

    def test_the_message_of_the_next_level(self):
        found = question(PERCENT, [FIRST, NEXT, NEXT])
        assert self.text(found, 3, 0) == "A first hint: 20%."
        assert self.text(found, 3, 1) == "From 20% to 40% (hint 2 of 3)."
        assert self.text(found, 3, 2) == "From 40% to 60% (hint 3 of 3)."

    def test_once_every_level_is_taken_the_sentence_of_sre(self):
        found = question(PERCENT, [FIRST, NEXT, NEXT])
        assert self.text(found, 3, 3) == "Penalty of the hints taken: -60% of the points of this question"
        assert self.text(question(None, [C]), 1, 1) == ''

    def test_a_level_without_message_reads_the_sentence_of_sre(self):
        found = question(PERCENT, [None, NEXT, None])
        assert self.text(found, 3, 0) == "Penalty with this hint: -20% of the points of this question"
        assert self.text(found, 3, 1) == "From 20% to 40% (hint 2 of 3)."
        assert self.text(found, 3, 2) == ("Penalty with this hint: -60% of the points of this question "
                                          "(now: -40% of the points of this question)")

    @pytest.mark.parametrize('costs, levels', [(PERCENT, 3), (POINTS, 2), (SCOPES, 1), (MIXED, 1), (TWO_ELEMENTS, 1),
                                               (EXO, 2), (LATE, 2), (None, 2), ({}, 1), ('x', 1)])
    def test_a_question_without_message_reads_the_sentences_of_before(self, costs, levels):
        """The default: what `hint_penalties.cost_text()` writes, at every count."""
        for taken in range(-1, levels + 2):
            assert self.text(question(costs), levels, taken) == hp.cost_text(costs, levels, taken, identity)

    def test_in_the_language_of_the_reader(self):
        found = question(PERCENT, [FIRST, NEXT, NEXT])
        catalog = {"{value}%": "{value}" + NBSP + "%"}
        assert self.text(found, 3, 1, french, lambda text: catalog.get(text, text)) == (
            f"De 20{NBSP}% à 40{NBSP}% (indice 2 sur 3).")

    def test_a_language_the_message_does_not_have(self):
        assert self.text(question(PERCENT, [{'en': "Only English: {penalty}."}] * 3), 3, 0, french) == (
            "Only English: 20%.")

    def test_a_message_for_free_hints(self):
        assert self.text(question(None, [{'en': "This hint is free."}]), 1, 0) == "This hint is free."
        assert self.text(question(None, [{'en': "It costs {penalty}: {cost}."}]), 1, 0) == (
            "It costs nothing: nothing.")

    def test_a_name_that_is_no_placeholder_is_shown_as_written(self):
        assert self.text(question(PERCENT, [{'en': "{points} and {penalty}"}] * 3), 3, 0) == "{points} and 20%"

    @pytest.mark.parametrize('messages', ['x', 3, {}, {'en': 'a'}, [], [3], [None], ['text'], [['a']], [{}],
                                          [{'en': 3}], [{3: 'a'}], [{'en': 'x' * 401}], [{'en': 'a', 'fr': None}]])
    def test_messages_that_are_not_what_info_json_holds(self, messages):
        found = question(PERCENT, messages)
        assert self.text(found, 3, 0) == "Penalty with this hint: -20% of the points of this question"

    def test_a_list_shorter_than_the_levels(self):
        found = question(PERCENT, [FIRST])
        assert self.text(found, 3, 0) == "A first hint: 20%."
        assert self.text(found, 3, 1) == hp.cost_text(PERCENT, 3, 1, identity)

    @pytest.mark.parametrize('resolved', ['', '   ', None, 3, ['a']])
    def test_a_message_that_resolves_to_nothing(self, resolved):
        found = question(PERCENT, [FIRST] * 3)
        assert self.text(found, 3, 0, lambda message: resolved) == hp.cost_text(PERCENT, 3, 0, identity)

    def test_a_fragment_left_in_the_file_is_never_shown(self):
        found = question(PERCENT, [{'en': "Cost: {penalty}." + hint(" SECRET")}] * 3)
        assert self.text(found, 3, 0) == "Cost: 20%."

    def test_a_fragment_is_taken_out_before_the_resolver(self):
        """The resolver of a front-end shows an instructor the fragments of a text (it takes
        their marks away and keeps their words): it is given a message without any."""
        from SRE.instructor_text import unwrap_instructor
        given = []

        def for_an_instructor(message):
            given.append(dict(message))
            return unwrap_instructor(TranslatedText(message).resolve_priority(['en']))
        written = {'en': "Cost: {penalty}." + hint(" SECRET"), 'fr': hint("SECRET-ONLY")}
        found = question(PERCENT, [written] * 3)
        assert self.text(found, 3, 0, for_an_instructor) == "Cost: 20%."
        assert given == [{'en': "Cost: {penalty}."}]
        assert hm.clean([written], 1) == [{'en': "Cost: {penalty}."}] == hm.stored([written])
        assert hm.clean([{'fr': hint("SECRET-ONLY")}], 1) == [None] and hm.stored([{'fr': hint("X")}]) is None

    def test_the_white_space_of_what_is_shown(self):
        assert self.text(question(None, [{'en': "  two\n  lines "}]), 1, 0) == "two lines"

    def test_counts_out_of_range(self):
        found = question(PERCENT, [FIRST, NEXT, NEXT])
        assert self.text(found, 3, -2) == self.text(found, 3, 0)
        assert self.text(found, 3, 9) == self.text(found, 3, 3)
        assert self.text(found, 0, 0) == '' == self.text(found, -1, 0)

    @pytest.mark.parametrize('found', [None, 'x', [], 3])
    def test_what_is_no_question(self, found):
        assert self.text(found, 2, 0) == ''

    def test_the_messages_as_they_are_read(self):
        assert hm.clean([A, None, 'x', {'en': 3}, B], 4) == [A, None, None, None]
        assert hm.clean([A], 3) == [A, None, None]
        assert hm.clean('x', 2) == [None, None] and hm.clean(None, 0) == [] == hm.clean([A], -1)

    def test_the_messages_as_they_are_kept(self):
        assert hm.stored([A, None, B]) == [A, None, B]
        assert hm.stored([A, 'x', {'en': 3}]) == [A, None, None]
        for nothing in (None, 'x', {}, [], [None, None], ['x'], [{}]):
            assert hm.stored(nothing) is None


# -- info.json -------------------------------------------------------------------------------------

class TestInfoJson:
    def info(self, questions) -> InfoLab:
        return InfoLab(lab_name='lab', lab_hash='h', title='T', informations='', export_kathara_project=False,
                       allow_self_grade=True, machines=[], questions=questions, delay_between_self_grade=0,
                       eval_interval_without_exam_mode=0, eval_before_exit=False, user_allowed_states={})

    def question(self, messages=None, hints=2, cls=QuestionText):
        q = cls('Gateway', 'Which?' + hint(' a') + hint(' b', 2), order=100, question_hash='gateway')
        q.hints, q.hints_used, q.hint_messages = hints, 1, messages
        return q

    def test_a_new_question_has_none(self):
        for cls in (QuestionText, QuestionForm, QuestionDummy):
            assert cls('T', 'D', question_hash='h', order=1).hint_messages is None

    @pytest.mark.parametrize('cls', [QuestionText, QuestionForm, QuestionDummy])
    def test_the_messages_of_a_question(self, cls):
        (stored,) = self.info([self.question([A, B], cls=cls)]).to_dict()['questions']
        assert stored['hint_messages'] == [A, B] and (stored['hints'], stored['hints_used']) == (2, 1)

    @pytest.mark.parametrize('messages', [None, []])
    def test_no_key_without_messages(self, messages):
        (stored,) = self.info([self.question(messages)]).to_dict()['questions']
        assert 'hint_messages' not in stored and stored['hints'] == 2

    def test_no_key_for_a_question_without_hints(self):
        (stored,) = self.info([self.question([A, B], hints=0)]).to_dict()['questions']
        assert 'hint_messages' not in stored and 'hints' not in stored

    def test_the_file_of_a_lab_without_messages_is_the_one_of_before(self):
        """Not a key more: the text of the file names no message."""
        assert 'hint_messages' not in self.info([self.question(), self.question(hints=0)]).to_json()

    def test_the_messages_come_back(self):
        info = InfoLab.from_json(self.info([self.question([A, None]), self.question()]).to_json())
        assert [q.hint_messages for q in info.questions] == [[A, None], None]
        assert info.to_dict()['questions'][0]['hint_messages'] == [A, None]

    @pytest.mark.parametrize('messages', ['x', 3, {}, [], [None], ['x'], [{}]])
    def test_messages_that_are_no_list_of_messages(self, messages):
        text = json.loads(self.info([self.question([A, B])]).to_json())
        text['questions'][0]['hint_messages'] = messages
        (q,) = InfoLab.from_json(json.dumps(text)).questions
        assert q.hint_messages is None


# -- the grading object ----------------------------------------------------------------------------

def lab(body):
    class Lab(Grade0):
        def grade(self):
            super().grade()
            body(self)
    return Lab


def levels(count, text="Which?"):
    for level in range(1, count + 1):
        text += hint(f" hint {level}", level)
    return text


def graded(body, *, messages=None, penalties=None, no_hints=False, max_level=None, language='en', **attributes):
    """The grading object of a lab whose attributes are those given, after one grade() that runs
    *body*."""
    grade = lab(body)(net_scheme=SimpleNamespace(running_lab_name='x', instructor_texts=False))
    module = SimpleNamespace(no_hints=no_hints, default_language=language, **attributes)
    if messages is not None:
        module.hint_messages = messages
    if penalties is not None:
        module.hint_penalties = penalties
    if max_level is not None:
        module.max_hint_level = max_level
    grade._default_language = language
    utils.set_hint_settings(grade, module)
    grade.reset_before_grade()
    grade.grade()
    return grade


def for_info(grade) -> dict:
    """``{question hash: the messages info.json would hold}`` of the questions that have some."""
    costs = grade._hint_costs()
    found = {q.question_hash: grade._hint_messages_for(q, costs.get(q.question_hash))
             for q in grade.get_questions_ordered()}
    return {question_hash: messages for question_hash, messages in found.items() if messages is not None}


def one_question(count=2, element=True, **question):
    def body(self):
        self.question_text(title="Gateway", description=levels(count), hash="gateway", **question)
        if element:
            self.add_grade_element(title='a', max_grade=4, grade=3, hints="gateway")
    return body


class TestGrade:
    def test_a_grade_has_no_messages_by_itself(self):
        grade = Grade0(net_scheme=SimpleNamespace(running_lab_name='x', instructor_texts=False))
        assert grade._hint_messages is None and grade._hint_messages_of == {}
        assert grade._hint_messages_with_fragment == set()

    def test_a_lab_that_writes_none(self):
        grade = graded(one_question(), penalties=["20%", "40%"])
        assert for_info(grade) == {} and grade._hint_messages is None and grade._hint_messages_of == {}

    def test_the_messages_of_the_lab_where_the_hints_cost(self):
        grade = graded(one_question(3), messages=["A {penalty}", "B {penalty}"], penalties=["20%", "40%", "60%"])
        assert for_info(grade) == {'gateway': [{'en': 'A {penalty}'}, {'en': 'B {penalty}'}, {'en': 'B {penalty}'}]}

    def test_the_messages_of_the_lab_where_the_hints_are_free(self):
        assert for_info(graded(one_question(), messages="A")) == {}
        assert for_info(graded(one_question(element=False), messages="A", penalties=["20%"])) == {}

    def test_the_messages_of_a_question(self):
        grade = graded(one_question(hint_messages=["C", "D"]), messages="A", penalties=["20%", "40%"])
        assert for_info(grade) == {'gateway': [{'en': 'C'}, {'en': 'D'}]}
        assert grade._hint_messages_of == {'gateway': ({'en': 'C'}, {'en': 'D'})}

    def test_the_messages_of_a_question_whose_hints_are_free(self):
        assert for_info(graded(one_question(element=False, hint_messages="Free."))) == {
            'gateway': [{'en': 'Free.'}, {'en': 'Free.'}]}

    @pytest.mark.parametrize('none', [[], "", [""], ()])
    def test_a_question_that_wants_none(self, none):
        grade = graded(one_question(hint_messages=none), messages="A", penalties=["20%", "40%"])
        assert for_info(grade) == {} and 'gateway' in grade._hint_messages_of

    def test_each_kind_of_question(self):
        def body(self):
            self.question_text(title="Text", description=levels(1), hash="text", hint_messages="T")
            self.question_form(title="Form", description=levels(1, "Value: @@{v:[0-9]+}@@"), hash="form",
                               hint_messages="F")
            self.question_dummy(title="Dummy", description=levels(1), hash="dummy", hint_messages="D")
            self.question_text(title="Plain", description=levels(1), hash="plain")
        grade = graded(body)
        assert for_info(grade) == {'text': [{'en': 'T'}], 'form': [{'en': 'F'}], 'dummy': [{'en': 'D'}]}

    def test_a_translated_message_of_a_question(self):
        written = TranslatedText({'en': "Cost {penalty}", 'fr': "Coût {penalty}"})
        grade = graded(one_question(1, hint_messages=written), penalties=["20%"])
        assert for_info(grade) == {'gateway': [{'en': "Cost {penalty}", 'fr': "Coût {penalty}"}]}

    def test_a_string_is_in_the_language_of_the_lab(self):
        grade = graded(one_question(1, hint_messages="Propre"), messages="Du TP", penalties=["20%"], language='fr')
        assert grade._hint_messages == ({'fr': 'Du TP'},) and for_info(grade) == {'gateway': [{'fr': 'Propre'}]}

    @pytest.mark.parametrize('method', ['question_text', 'question_form', 'question_dummy'])
    @pytest.mark.parametrize('value, said', [(3, f"3: {hm.EXPECTED}"),
                                             ({"self": "a"}, "'self': a message is written once"),
                                             (["a", None], f"None: {hm.EXPECTED}")])
    def test_messages_of_a_question_that_cannot_be_read(self, method, value, said):
        def body(self):
            getattr(self, method)(title="Gateway", description=levels(1), hash="gateway", hint_messages=value)
        with pytest.raises(ValueError) as error:
            graded(body)
        assert str(error.value).startswith(f"hint_messages of the question 'Gateway': {said}")
        assert not isinstance(error.value, hm.MessageError)

    def test_a_lab_that_ignores_its_hints(self):
        grade = graded(one_question(hint_messages="C"), messages="A", penalties=["20%"], no_hints=True)
        assert for_info(grade) == {} and grade._hint_messages is None

    def test_the_highest_level_the_lab_offers(self):
        grade = graded(one_question(3), messages=["A", "B", "C"], penalties=["20%", "40%", "60%"], max_level=2)
        assert for_info(grade) == {'gateway': [{'en': 'A'}, {'en': 'B'}]}
        assert for_info(graded(one_question(3, hint_messages="C"), max_level=0)) == {}

    def test_a_fragment_in_the_messages_of_a_question(self):
        grade = graded(one_question(1, hint_messages="Cost." + hint(" SECRET")))
        assert for_info(grade) == {'gateway': [{'en': 'Cost.'}]}
        assert grade._hint_messages_with_fragment == {'gateway'}
        assert graded(one_question(1, hint_messages="Cost."))._hint_messages_with_fragment == set()

    def test_another_pass_starts_from_nothing(self):
        grade = graded(one_question(1, hint_messages="Cost." + hint(" SECRET")))
        grade.reset_before_grade()
        assert grade._hint_messages_of == {} and grade._hint_messages_with_fragment == set()
        # what the lab says stays: the command that grades set it once
        grade = graded(one_question(1), messages="A", penalties=["20%"])
        grade.reset_before_grade()
        assert grade._hint_messages == ({'en': 'A'},)

    def test_the_grades_are_those_of_a_lab_without_messages(self):
        """Messages change what is read, never what is computed."""
        def totals(**settings):
            grade = graded(one_question(2, **settings.pop('question', {})), penalties=["20%", "40%"], **settings)
            grade._hints = [{'question': 'gateway', 'level': 1, 'at': 'T'}]
            grade.compute_total()
            return ([g.to_dict() for g in grade.get_grade_list()], grade._total_grade_self_eval,
                    grade._total_grade_exo_eval, grade._hint_costs())
        assert totals() == totals(messages="A {penalty}") == totals(question={'hint_messages': ["C", "D"]})
        assert totals()[1] == 2.4


# -- what the lab says -----------------------------------------------------------------------------

class TestSettings:
    def grade(self):
        return Grade0(net_scheme=SimpleNamespace(running_lab_name='x', instructor_texts=False))

    def test_a_lab_that_sets_nothing(self):
        assert utils.lab_hint_messages(SimpleNamespace()) == (None, None)
        grade = self.grade()
        utils.set_hint_settings(grade, SimpleNamespace())
        assert grade._hint_messages is None

    def test_the_attribute(self):
        module = SimpleNamespace(hint_messages=["A", {"fr": "B"}])
        assert utils.lab_hint_messages(module) == (({'en': 'A'}, {'fr': 'B'}), None)
        grade = self.grade()
        utils.set_hint_settings(grade, module)
        assert grade._hint_messages == ({'en': 'A'}, {'fr': 'B'})

    def test_a_string_is_in_the_language_of_the_lab(self):
        module = SimpleNamespace(hint_messages="Coût", default_language='fr')
        assert utils.lab_hint_messages(module) == (({'fr': 'Coût'},), None)

    @pytest.mark.parametrize('value', [None, "", [], [""], {}, ["", {}]])
    def test_messages_that_say_nothing(self, value):
        assert utils.lab_hint_messages(SimpleNamespace(hint_messages=value)) == (None, None)

    def test_a_lab_that_ignores_its_hints(self):
        module = SimpleNamespace(hint_messages="A", no_hints=True)
        assert utils.lab_hint_messages(module) == (None, None)

    def test_an_attribute_that_cannot_be_read_shows_the_usual_text_and_says_so(self, capsys):
        module = SimpleNamespace(hint_messages=["A", 3])
        messages, fault = utils.lab_hint_messages(module)
        assert messages is None and fault == f"hint_messages of the lab: 3: {hm.EXPECTED}"
        grade = self.grade()
        capsys.readouterr()
        utils.set_hint_settings(grade, module)
        assert grade._hint_messages is None
        said = capsys.readouterr().err
        assert fault in said and "the usual text is shown beside the button of the hints" in said

    def test_nothing_is_said_of_an_attribute_that_can_be_read(self, capsys):
        capsys.readouterr()
        utils.set_hint_settings(self.grade(), SimpleNamespace(hint_messages="A"))
        assert capsys.readouterr().err == ''

    def test_the_faults_of_the_other_attributes_are_still_told(self, capsys):
        capsys.readouterr()
        grade = self.grade()
        utils.set_hint_settings(grade, SimpleNamespace(hint_messages="A", hint_penalties=["20%", 1]))
        assert "the hints are counted as free" in capsys.readouterr().err
        assert grade._hint_messages == ({'en': 'A'},) and grade._hint_penalties is None


# -- sre check -------------------------------------------------------------------------------------

def findings(body, **settings):
    written = settings.get('messages')
    grade = graded(body, **settings)
    declared = None if written is None else hm.parse(written, settings.get('language', 'en'))
    return hint_message_findings(grade, declared=declared, written=written,
                                 no_hints=settings.get('no_hints', False),
                                 default_language=settings.get('language', 'en'))


def two_questions(**second):
    def body(self):
        self.question_text(title="First", description=levels(2), hash="first")
        self.add_grade_element(title='a', max_grade=4, grade=3, hints="first")
        self.question_text(title="Second", description=levels(2), hash="second", **second)
        self.add_grade_element(title='b', max_grade=4, grade=3, hints="second")
    return body


class TestFindings:
    def test_a_lab_without_messages_hears_nothing(self):
        assert findings(one_question()) == ([], [])
        assert findings(one_question(), penalties=["20%", "40%"]) == ([], [])
        assert findings(one_question(), penalties=["20%"], no_hints=True) == ([], [])
        assert findings(one_question(), messages=[""], penalties=["20%"]) == ([], [])

    def test_what_a_student_reads_before_each_level(self):
        notes, lines = findings(one_question(), messages="Cost: {penalty}, now {penalty_now}.",
                                penalties=["20%", "40%"])
        assert notes == []
        assert lines == ["beside the hint button of 'Gateway': before level 1: 'Cost: 20%, now 0%.'; "
                         "before level 2: 'Cost: 40%, now 20%.'"]

    def test_the_questions_that_read_the_same_are_one_line(self):
        notes, lines = findings(two_questions(), messages="Cost: {penalty}.", penalties=["20%", "40%"])
        assert notes == []
        assert lines == ["beside the hint button of 'First' and 1 other question(s): "
                         "before level 1: 'Cost: 20%.'; before level 2: 'Cost: 40%.'"]

    def test_a_question_with_its_own_message_has_its_line(self):
        lines = findings(two_questions(hint_messages=["", "Twice: {now}."]), messages="Cost: {penalty}.",
                         penalties=["20%", "40%"])[1]
        assert lines == [
            "beside the hint button of 'First': before level 1: 'Cost: 20%.'; before level 2: 'Cost: 40%.'",
            "beside the hint button of 'Second': before level 1: 'Penalty with this hint: -20% of the points of "
            "this question'; before level 2: 'Twice: -20% of the points of this question.'"]

    def test_a_level_with_nothing_to_read(self):
        lines = findings(one_question(element=False, hint_messages=["", "Free."]))[1]
        assert lines == ["beside the hint button of 'Gateway': before level 1: nothing; before level 2: 'Free.'"]

    def test_in_the_language_of_the_lab(self):
        written = TranslatedText({'en': "Cost: {penalty}.", 'fr': "Coût : {penalty}."})
        lines = findings(one_question(1), messages=written, penalties=["20%"], language='fr')[1]
        assert lines == ["beside the hint button of 'Gateway': before level 1: 'Coût : 20%.'"]
        # a message without that language: its first one
        lines = findings(one_question(1), messages={"de": "Kosten: {penalty}."}, penalties=["20%"], language='fr')[1]
        assert lines == ["beside the hint button of 'Gateway': before level 1: 'Kosten: 20%.'"]

    def test_messages_of_the_lab_where_nothing_costs(self):
        notes, lines = findings(one_question(), messages="Cost: {penalty}.")
        assert lines == []
        assert notes == ["hint_messages is set and no hint of the lab costs anything (hint_penalties): a message "
                         "of the lab is shown before a level that costs something, so none is shown"]

    def test_more_messages_than_any_question_has_levels(self):
        notes = findings(one_question(), messages=["A", "B", "C"], penalties=["20%"])[0]
        assert notes == ["hint_messages: 3 messages, and no question has more than 2 level(s) of hints: the "
                         "messages beyond are shown nowhere"]
        assert findings(one_question(), messages=["A", "B"], penalties=["20%"])[0] == []

    def test_a_name_of_the_lab_that_is_no_placeholder(self):
        notes = findings(one_question(), messages=["{points} {penalty}", "{Level} {points}"], penalties=["20%"])[0]
        assert notes == ["hint_messages: {points}, {Level} is no placeholder, it is shown as written (the "
                         "placeholders: {penalty}, {penalty_now}, {cost}, {now}, {level}, {levels})"]

    def test_a_fragment_in_a_message_of_the_lab(self):
        notes, lines = findings(one_question(1), messages="Cost." + hint(" SECRET"), penalties=["20%"])
        assert notes == ["hint_messages: a hint() or instructor() text in a message is taken out of it (a message "
                         "is read by every student)"]
        assert lines == ["beside the hint button of 'Gateway': before level 1: 'Cost.'"]

    def test_messages_of_a_question_without_hints(self):
        def body(self):
            self.question_text(title="Plain", description="No hint.", hash="plain", hint_messages="A")
        assert findings(body) == (["question 'Plain': hint_messages on a question without hint(): shown nowhere"],
                                  [])

    def test_more_messages_than_the_question_has_levels(self):
        notes = findings(one_question(2, element=False, hint_messages=["A", "B", "C"]))[0]
        assert notes == ["question 'Gateway': 3 messages for 2 level(s) of hints: the messages beyond are shown "
                         "nowhere"]

    def test_the_levels_are_those_the_lab_offers(self):
        notes = findings(one_question(3, element=False, hint_messages=["A", "B", "C"]), max_level=1)[0]
        assert notes == ["question 'Gateway': 3 messages for 1 level(s) of hints: the messages beyond are shown "
                         "nowhere"]

    def test_a_name_of_a_question_that_is_no_placeholder(self):
        notes = findings(one_question(1, element=False, hint_messages="{free}"))[0]
        assert notes == ["question 'Gateway': {free} is no placeholder, it is shown as written (the placeholders: "
                         "{penalty}, {penalty_now}, {cost}, {now}, {level}, {levels})"]

    def test_a_fragment_in_a_message_of_a_question(self):
        notes = findings(one_question(1, element=False, hint_messages="Free." + hint(" SECRET")))[0]
        assert notes == ["question 'Gateway': a hint() or instructor() text in a message is taken out of it (a "
                         "message is read by every student)"]

    def test_an_amount_no_single_number_tells(self):
        notes, lines = findings(one_question(1), messages="Cost: {penalty}.",
                                penalties={"self": ["10%"], "exo": ["30%"]})
        assert notes == ["question 'Gateway', before level 1: no single number tells {penalty} there (free hints, "
                         "another penalty in a self-evaluation than in the other evaluations, or several grade "
                         "elements that lose points): it is written as the words of {cost}"]
        assert lines[0].startswith("beside the hint button of 'Gateway': before level 1: 'Cost: -10% of the points")

    def test_an_amount_for_free_hints(self):
        notes = findings(one_question(2, element=False, hint_messages="{penalty_now} then {penalty}"))[0]
        assert notes == [
            "question 'Gateway', before level 1, 2: no single number tells {penalty_now} there (free hints, another "
            "penalty in a self-evaluation than in the other evaluations, or several grade elements that lose "
            "points): it is written as the words of {cost}",
            "question 'Gateway', before level 1, 2: no single number tells {penalty} there (free hints, another "
            "penalty in a self-evaluation than in the other evaluations, or several grade elements that lose "
            "points): it is written as the words of {cost}"]

    def test_an_element_that_the_instructor_alone_grades(self):
        """A question whose hints cost the same percentage on an element of every evaluation and
        on one the instructor's evaluation alone grades (found live on the DHCP lab given
        penalties by order): the amount is a number, and nothing is remarked."""
        def body(self):
            self.question_text(title="Gateway", description=levels(2), hash="gateway")
            self.add_grade_element(title='a', max_grade=4, grade=3, hints="gateway")
            self.add_grade_element(title='b', max_grade=4, grade=3, hints="gateway", scope=params.EXO_EVAL_SCOPE)
        notes, lines = findings(body, messages="From {penalty_now} to {penalty}.", penalties=["20%", "40%"])
        assert notes == []
        assert lines == ["beside the hint button of 'Gateway': before level 1: 'From 0% to 20%.'; "
                         "before level 2: 'From 20% to 40%.'"]

    def test_the_amount_of_the_levels_taken_is_judged_at_its_own_level(self):
        """``{penalty_now}`` before level 2 is the penalty of level 1: one number in this lab, while
        the penalty of level 2 is not."""
        penalties = {"self": ["10%", "20%"], "exo": ["10%", "30%"]}
        notes, lines = findings(one_question(), messages="Until now: {penalty_now}.", penalties=penalties)
        assert notes == []
        assert lines == ["beside the hint button of 'Gateway': before level 1: 'Until now: 0%.'; "
                         "before level 2: 'Until now: 10%.'"]
        notes = findings(one_question(), messages="Then: {penalty}.", penalties=penalties)[0]
        assert notes == ["question 'Gateway', before level 2: no single number tells {penalty} there (free hints, "
                         "another penalty in a self-evaluation than in the other evaluations, or several grade "
                         "elements that lose points): it is written as the words of {cost}"]

    def test_the_words_of_the_cost_are_always_right(self):
        assert findings(one_question(1), messages="{cost} {now} {level} {levels}",
                        penalties={"self": ["10%"], "exo": ["30%"]})[0] == []

    def test_a_lab_that_ignores_its_hints(self):
        expected = (["hint_messages in a lab that ignores its hints (no_hints = True): no message is shown"], [])
        # (the helper gives `graded` a lab without the attribute: what a lab that ignores them is given)
        grade = graded(one_question(hint_messages="C"), no_hints=True)
        assert hint_message_findings(grade, declared=None, no_hints=True) == expected
        grade = graded(one_question(), no_hints=True)
        assert hint_message_findings(grade, declared=hm.parse("A"), written="A", no_hints=True) == expected


class TestCheckCommand:
    @pytest.fixture
    def check(self, tmp_path, monkeypatch, mock_sre_args, capsys):
        monkeypatch.setattr(params, 'authorized_src_dir', [str(tmp_path)])
        mock_sre_args.state = None
        mock_sre_args.user = False

        def run(transform=lambda text: text, source=LAB):
            lab_file = tmp_path / 'lab.py'
            lab_file.write_text(transform(source.read_text()))
            mock_sre_args.path = str(lab_file)
            capsys.readouterr()
            try:
                action_check()
            except SystemExit as e:
                return e.code, capsys.readouterr()
            return 0, capsys.readouterr()
        return run

    def test_the_lab_of_the_tests(self, check):
        code, said = check()
        assert code == 0 and "All checks passed." in said.out and "FAIL" not in said.out
        for line in (
                "beside the hint button of 'Gateway': before level 1: 'Using this hint costs 20% of the points of "
                "this question.'; before level 2: 'This hint brings your penalty from 20% to 40% (hint 2 of 3).'; "
                "before level 3: 'This hint brings your penalty from 40% to 60% (hint 3 of 3).'",
                "beside the hint button of 'Mask': before level 1: 'This question counts more: 1 point(s) here "
                "(-1 on the grade of this question).'; before level 2: 'This question counts more: 2 point(s) here "
                "(-2 on the grade of this question).'",
                "beside the hint button of 'Resolver': before level 1: 'Penalty with this hint: -20% of the points "
                "of this question'; before level 2: 'A second hint, when the first cost -20% of the points of this "
                "question.'",
                "beside the hint button of 'Note': before level 1: 'This hint is free.'",
                "--  question 'Scope', before level 1: no single number tells {penalty} there",
                "ok  hint messages: the lab wrote the text shown beside the button of the hints (5 wording(s))"):
            assert line in said.out, line
        # the question that wants no message, and the free one the lab has no message for
        assert "button of 'Route'" not in said.out and "button of 'Reading'" not in said.out

    def test_in_the_default_language_of_the_lab(self, check):
        code, said = check(lambda text: text + "\ndefault_language = 'fr'\n")
        assert code == 0 and "All checks passed." in said.out
        assert ("beside the hint button of 'Passerelle': before level 1: 'Cet indice coûte 20% des points de cette "
                "question.'; before level 2: 'Cet indice porte votre pénalité de 20% à 40% (indice 2 sur 3).'; "
                "before level 3: 'Cet indice porte votre pénalité de 40% à 60% (indice 3 sur 3).'") in said.out
        assert "--  question 'Portée', before level 1: no single number tells {penalty} there" in said.out
        assert "Using this hint" not in said.out

    @pytest.mark.parametrize('name', ['hint_penalties_test_lab.py', 'hint_penalties_by_order_test_lab.py',
                                      'hints_test_lab.py'])
    def test_a_lab_without_messages_hears_nothing(self, check, name):
        code, said = check(source=LABS / name)
        assert code == 0 and "All checks passed." in said.out
        assert "hint messages" not in said.out and "hint_messages" not in said.out
        assert "beside the hint button" not in said.out

    @pytest.mark.parametrize('written, said_of_it', [
        ('3', f"3: {hm.EXPECTED}"),
        ('["a", None]', f"None: {hm.EXPECTED}"),
        ('{"self": "a"}', "'self': a message is written once for every evaluation"),
        ('"x" * 500', "a message of 500 characters")])
    def test_messages_that_cannot_be_read_fail(self, check, written, said_of_it):
        code, said = check(lambda text: text + f"\nhint_messages = {written}\n")
        assert code == 1 and "All checks passed." not in said.out
        assert f"FAIL  hint_messages: {said_of_it}" in said.out
        assert "the hint_messages attribute of the lab does not give the messages of its hints" in said.err

    def test_messages_of_a_question_that_cannot_be_read_fail(self, check, capsys):
        """As any error of grade(): the check fails with the error of the lab."""
        with pytest.raises(ValueError) as error:
            check(lambda text: text.replace('hint_messages=[])', 'hint_messages=3)'))
        assert str(error.value) == f"hint_messages of the question {{'en': 'Route', 'fr': 'Route'}}: 3: {hm.EXPECTED}"
        said = capsys.readouterr().out
        assert "FAIL  Grade() / grade() raised an exception" in said and "All checks passed." not in said

    def test_messages_where_nothing_costs_are_a_remark(self, check):
        code, said = check(lambda text: text + '\nhint_messages = "Cost: {penalty}."\n',
                           source=LABS / 'hints_test_lab.py')
        assert code == 0 and "All checks passed." in said.out
        assert "--  hint_messages is set and no hint of the lab costs anything (hint_penalties)" in said.out
        assert "ok  hint messages" not in said.out

    def test_a_lab_given_messages(self, check):
        """The lab of the penalties tests, given one message: its two questions that cost read
        it, each with its own numbers."""
        code, said = check(lambda text: text + '\nhint_messages = "Cost: {cost}."\n',
                           source=LABS / 'hint_penalties_test_lab.py')
        assert code == 0 and "All checks passed." in said.out
        assert "beside the hint button of 'Gateway': before level 1: 'Cost: -10% of the points" in said.out
        assert "beside the hint button of 'Mask': before level 1: 'Cost: " in said.out
        assert "ok  hint messages: the lab wrote the text shown beside the button of the hints (2 wording(s))" \
            in said.out

    def test_a_lab_that_ignores_its_hints(self, check):
        code, said = check(lambda text: text + "\nno_hints = True\n")
        assert code == 0 and "All checks passed." in said.out
        assert "--  hint_messages in a lab that ignores its hints (no_hints = True): no message is shown" in said.out
        assert "ok  hint messages" not in said.out and "beside the hint button" not in said.out
