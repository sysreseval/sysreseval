"""The penalties of the hints (src/SRE/hint_penalties.py): what a lab writes, what an evaluation
computes and stores with each grade element, what info.json tells of the cost of a hint, and
what `Grade0` does with them (the link between a grade element and the hints of its questions,
the totals and the marks).  The real commands on a real project are in
tests/test_hint_penalties_commands.py."""
import ast
import json
import math
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import hint_penalties as hp
from SRE import hints as hints_log
from SRE import params, utils
from SRE.command.check import action_check, hint_penalty_findings
from SRE.common import GradeElement, InfoLab, QuestionText
from SRE.instructor_text import hint
from SRE.lib_sre import Grade0

LAB = Path(__file__).parent / 'labs' / 'hint_penalties_test_lab.py'
BY_ORDER_LAB = Path(__file__).parent / 'labs' / 'hint_penalties_by_order_test_lab.py'
SOURCES = Path(__file__).parent.parent / 'src'
SELF, EXO, BOTH = params.SELF_EVAL_SCOPE, params.EXO_EVAL_SCOPE, params.BOTH_EVAL_SCOPE


def percent(*values):
    return (hp.PERCENT, values)


def points(*values):
    return (hp.IN_POINTS, values)


def stored(kind, value, removed):
    return {'kind': kind, 'value': value, 'points': removed}


# -- what a lab writes -----------------------------------------------------------------------------

class TestGrammar:
    def test_a_list_holds_for_both_scopes(self):
        assert hp.parse(["20%", "35%", "50%"]) == {'self': percent(20, 35, 50), 'exo': percent(20, 35, 50)}
        assert hp.parse([0.5, 1]) == {'self': points(0.5, 1), 'exo': points(0.5, 1)}
        assert hp.parse((1, 2)) == hp.parse([1, 2])

    def test_a_table_gives_one_list_per_scope(self):
        assert hp.parse({"self": ["10%"], "exo": [0.5, 1]}) == {'self': percent(10), 'exo': points(0.5, 1)}
        # a scope left out is free
        assert hp.parse({"exo": ["20%"]}) == {'self': None, 'exo': percent(20)}
        assert hp.parse({"self": [1]}) == {'self': points(1), 'exo': None}
        assert hp.parse({}) == {'self': None, 'exo': None}

    def test_an_empty_list_is_free(self):
        assert hp.parse([]) == {'self': None, 'exo': None}
        assert hp.parse({"self": [], "exo": ["5%"]}) == {'self': None, 'exo': percent(5)}

    @pytest.mark.parametrize('written, read', [
        ("20%", 20), (" 20 % ", 20), ("12.5%", 12.5), ("0%", 0), ("100%", 100), ("33.333%", 33.33)])
    def test_a_percentage(self, written, read):
        assert hp.parse([written])['self'] == percent(read)

    @pytest.mark.parametrize('written, read', [(0, 0), (1, 1), (0.5, 0.5), (2.0, 2), (0.333, 0.33)])
    def test_points(self, written, read):
        (value,) = hp.parse([written])['exo'][1]
        assert value == read and type(value) is type(read)

    def test_the_names_are_those_of_the_parameters(self):
        assert (hp.SELF, hp.EXO) == (params.hint_penalty_self_keyword, params.hint_penalty_exo_keyword) == (
            'self', 'exo')
        assert hp.SCOPES == (('self', SELF), ('exo', EXO))
        assert (hp.KIND, hp.VALUE, hp.POINTS) == ('kind', 'value', 'points')
        assert hp.KINDS == ('percent', 'points')
        assert (params.hint_penalty_keyword, params.info_hint_costs_keyword) == ('hint_penalty', 'hint_costs')
        assert (params.hint_penalties_attribute, params.hint_penalties_by_order_attribute) == (
            'hint_penalties', 'hint_penalties_by_order')

    @pytest.mark.parametrize('value, said', [
        ("20%", "'20%': a list of penalties is expected"),
        (20, "20: a list of penalties is expected"),
        (None, "None: a list of penalties is expected"),
        (True, "True: a list of penalties is expected"),
        (["20"], "'20': a percentage is written \"20%\", points as a number"),
        (["-5%"], "'-5%': a percentage is written \"20%\", points as a number"),
        (["twenty%"], "'twenty%': a percentage is written"),
        (["101%"], "'101%': a percentage is 100 at most"),
        ([-1], "-1: a penalty is a percentage (\"20%\") or a number of points, 0 or more"),
        ([True], "True: a penalty is a percentage"),
        ([None], "None: a penalty is a percentage"),
        ([[1]], "[1]: a penalty is a percentage"),
        ([float('nan')], "nan: a penalty is a percentage"),
        ([float('inf')], "inf: a penalty is a percentage"),
        (["20%", 1], "['20%', 1]: percentages and points in one list"),
        (["35%", "20%"], "['35%', '20%']: the penalty of a level is the whole penalty once that level is taken"),
        ([1, 0.5], "[1, 0.5]: the penalty of a level is the whole penalty"),
        ({"self": ["10%"], "other": [1]}, "'other': the scopes of a table of penalties are \"self\" and \"exo\""),
        ({"self": "10%"}, "'10%': a list of penalties is expected"),
        ({1: [1]}, "1: the scopes of a table of penalties"),
        ([1] * 100, "a list of 100 penalties: a question has at most 99 levels of hints"),
    ])
    def test_what_is_no_penalty(self, value, said):
        with pytest.raises(hp.PenaltyError) as error:
            hp.parse(value)
        assert str(error.value).startswith(said)
        assert hp.fault(value) == str(error.value)

    def test_the_error_is_a_value_error(self):
        assert issubclass(hp.PenaltyError, ValueError)

    def test_what_can_be_read_has_no_fault(self):
        for value in (["20%"], [], {}, {"exo": [1, 1]}, [0, 0, 1], [1] * 99):
            assert hp.fault(value) is None

    def test_equal_levels_are_no_decrease(self):
        assert hp.parse(["20%", "20%"])['self'] == percent(20, 20)

    def test_free(self):
        assert hp.is_free(None) and hp.is_free({}) and hp.is_free(hp.parse([])) and hp.is_free(hp.parse({}))
        assert not hp.is_free(hp.parse([1])) and not hp.is_free(hp.parse({"exo": ["1%"]}))
        # a list of zeros is a list: the element has a rule, which removes nothing
        assert not hp.is_free(hp.parse([0]))

    def test_the_highest_level_is_the_one_of_the_hints(self):
        from SRE.instructor_text import MAX_HINT_LEVEL
        assert hp.MAX_LEVELS == MAX_HINT_LEVEL

    def test_the_module_imports_params_alone(self):
        """`titles_settings` checks an attribute with it and the web agent writes a text with
        it: nothing of the rest of SRE, and nothing of the lab."""
        tree = ast.parse((SOURCES / 'SRE' / 'hint_penalties.py').read_text(encoding='utf-8'))
        imports = [node for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))]
        assert sorted((getattr(node, 'module', None), getattr(node, 'level', 0),
                       tuple(alias.name for alias in node.names)) for node in imports) == [
            (None, 0, ('math',)), (None, 0, ('re',)), (None, 1, ('params',))]


# -- what an evaluation computes -------------------------------------------------------------------

class TestComputation:
    def test_the_value_of_a_level_is_the_whole_penalty(self):
        scale = percent(20, 35, 50)
        assert [hp.at_level(scale, level) for level in range(0, 6)] == [0, 20, 35, 50, 50, 50]
        assert hp.at_level(scale, -1) == 0

    def test_a_percentage_of_the_grade_obtained(self):
        assert hp.entry(percent(20, 35, 50), [2], 3) == stored('percent', 35, 1.05)
        assert hp.entry(percent(20, 35, 50), [1], 4) == stored('percent', 20, 0.8)
        assert hp.entry(percent(20, 35, 50), [3], 1) == stored('percent', 50, 0.5)

    def test_points(self):
        assert hp.entry(points(0.5, 1), [1], 3) == stored('points', 0.5, 0.5)
        assert hp.entry(points(0.5, 1), [2], 3) == stored('points', 1, 1)
        assert hp.entry(points(0.5, 1), [7], 3) == stored('points', 1, 1)

    def test_no_hint_taken(self):
        assert hp.entry(percent(20), [0], 3) == stored('percent', 0, 0)
        assert hp.entry(points(1), [0, 0], 3) == stored('points', 0, 0)
        assert hp.entry(points(1), [], 3) == stored('points', 0, 0)

    def test_several_questions_add_up(self):
        assert hp.entry(percent(20, 35), [1, 2], 2) == stored('percent', 55, 1.1)
        assert hp.entry(points(0.5, 1), [1, 2, 0], 4) == stored('points', 1.5, 1.5)

    def test_never_more_than_the_grade(self):
        assert hp.entry(points(1, 2), [2], 1.5) == stored('points', 2, 1.5)
        assert hp.entry(percent(60), [1, 1], 2) == stored('percent', 100, 2)
        assert hp.entry(percent(100), [1], 0.5) == stored('percent', 100, 0.5)

    @pytest.mark.parametrize('grade', [0, -1, -0.5, None, 'OK', float('nan')])
    def test_nothing_is_taken_from_nothing(self, grade):
        assert hp.entry(percent(50), [1], grade) == stored('percent', 50, 0)
        assert hp.entry(points(1), [1], grade) == stored('points', 1, 0)

    def test_a_grade_a_lab_gave_as_true_or_false(self):
        assert hp.entry(percent(50), [1], True) == stored('percent', 50, 0.5)
        assert hp.entry(points(2), [1], True) == stored('points', 2, 1)
        assert hp.entry(points(2), [1], False) == stored('points', 2, 0)

    def test_to_the_hundredth_and_whole_numbers_as_such(self):
        found = hp.entry(percent(33.33), [1], 1)
        assert found == stored('percent', 33.33, 0.33) and type(found['points']) is float
        found = hp.entry(percent(50), [1], 4)
        assert found['points'] == 2 and type(found['points']) is int and type(found['value']) is int
        assert hp.entry(percent(12.5), [1], 0.4)['points'] == 0.05

    def test_which_elements_can_lose_points(self):
        assert hp.gives_points(1) and hp.gives_points(0.5) and hp.gives_points(True)
        for maximum in (0, -1, None, 'x', float('nan'), False):
            assert not hp.gives_points(maximum)


# -- what is read back -----------------------------------------------------------------------------

PENALTY = {'self': stored('percent', 10, 0.3), 'exo': stored('percent', 35, 1.05)}
ELEMENT = {'title': 'a', 'grade': 3, 'max_grade': 4, 'scope': BOTH, 'hint_penalty': PENALTY}


class TestReaders:
    def test_the_entry_of_a_scope(self):
        assert hp.entry_of(PENALTY, SELF) == stored('percent', 10, 0.3)
        assert hp.entry_of(PENALTY, EXO) == stored('percent', 35, 1.05)
        assert hp.of_element(ELEMENT, EXO) is PENALTY['exo']
        assert hp.entry_of({'exo': stored('points', 1, 1)}, SELF) is None

    @pytest.mark.parametrize('penalty', [
        None, 'x', 3, [], {}, {'exo': None}, {'exo': 'x'}, {'exo': {}}, {'exo': stored('other', 1, 1)},
        {'exo': {'kind': 'percent', 'value': 1}}, {'exo': {'kind': 'percent', 'points': 1}},
        {'exo': stored('percent', '1', 1)}, {'exo': stored('percent', 1, None)},
        {'exo': stored('percent', True, 1)}, {'exo': stored('percent', -1, 1)},
        {'exo': stored('percent', 1, -1)}, {'exo': stored('points', float('nan'), 1)}])
    def test_what_is_no_entry(self, penalty):
        assert hp.entry_of(penalty, EXO) is None
        assert hp.removed(penalty, EXO) == 0
        assert hp.clean(penalty) is None
        assert hp.of_element({'grade': 1, 'hint_penalty': penalty}, EXO) is None

    def test_an_element_that_is_no_dict(self):
        for element in (None, 'x', [], 3):
            assert hp.of_element(element, EXO) is None and hp.points(element, EXO) == 0
            assert hp.final(element, EXO) is None

    def test_the_points_removed_and_the_grade_that_counts(self):
        assert (hp.removed(PENALTY, SELF), hp.removed(PENALTY, EXO)) == (0.3, 1.05)
        assert (hp.points(ELEMENT, SELF), hp.points(ELEMENT, EXO)) == (0.3, 1.05)
        assert (hp.final(ELEMENT, SELF), hp.final(ELEMENT, EXO)) == (2.7, 1.95)
        plain = {'title': 'b', 'grade': 2.5, 'max_grade': 3}
        assert hp.points(plain, EXO) == 0 and hp.final(plain, EXO) == 2.5

    def test_the_grade_of_an_element_without_a_number(self):
        for grade in (None, 'OK'):
            assert hp.final({'grade': grade, 'hint_penalty': PENALTY}, EXO) is None
        assert hp.final({'hint_penalty': PENALTY}, EXO) is None

    def test_after(self):
        assert hp.after(3, 1.05) == 1.95 and hp.after(0.3, 0.1) == 0.2      # not 0.19999999999999998
        # nothing removed: the grade itself, whatever it is
        for grade in (3, 2.5, True, None, 0.1 + 0.2):
            assert hp.after(grade, 0) is grade
        assert hp.after(None, 1) is None

    def test_clean_keeps_the_three_keys_of_each_entry(self):
        dirty = {'self': dict(stored('percent', 10, 0.3), more=1), 'exo': 'x', 'other': stored('points', 1, 1)}
        assert hp.clean(dirty) == {'self': stored('percent', 10, 0.3)}
        assert hp.clean(PENALTY) == PENALTY and hp.clean(PENALTY) is not PENALTY

    def test_the_copy_a_report_keeps(self):
        assert hp.with_penalty({'title': 'a'}, ELEMENT) == {'title': 'a', 'hint_penalty': PENALTY}
        # nothing is added for an element without a rule: its copy is the one of before
        for element in ({'title': 'a'}, {'title': 'a', 'hint_penalty': None}, {'title': 'a', 'hint_penalty': 'x'},
                        None, 'x'):
            assert hp.with_penalty({'title': 'a'}, element) == {'title': 'a'}

    def test_whether_a_table_has_the_columns(self):
        assert hp.has_rule([{'grade': 1}, ELEMENT], EXO) and hp.has_rule([ELEMENT], SELF)
        exo_only = {'grade': 1, 'hint_penalty': {'exo': stored('points', 0, 0)}}
        assert hp.has_rule([exo_only], EXO) and not hp.has_rule([exo_only], SELF)
        for elements in ([], None, [{'grade': 1}], [None, 'x']):
            assert not hp.has_rule(elements, EXO)

    def test_the_points_removed_in_an_evaluation(self):
        other = {'grade': 2, 'hint_penalty': {'exo': stored('points', 0.5, 0.5)}}
        letter = {'grade': None, 'hint_penalty': {'exo': stored('points', 9, 9)}}
        assert hp.removed_in([ELEMENT, other, {'grade': 1}, letter], EXO) == 1.55
        assert hp.removed_in([ELEMENT, other], SELF) == 0.3
        # a rule and no hint taken: 0, not the None of an evaluation without a rule
        untouched = {'grade': 2, 'hint_penalty': {'exo': stored('points', 0, 0)}}
        assert hp.removed_in([untouched], EXO) == 0 and hp.removed_in([untouched], EXO) is not None
        assert hp.removed_in([{'grade': 1}], EXO) is None and hp.removed_in([], EXO) is None
        assert hp.removed_in(None, EXO) is None
        whole = hp.removed_in([dict(ELEMENT, hint_penalty={'exo': stored('points', 1, 1)})] * 2, EXO)
        assert whole == 2 and type(whole) is int

    def test_the_cell_of_a_table(self):
        assert hp.cell_text(stored('percent', 35, 1.05)) == '-35%'
        assert hp.cell_text(stored('percent', 12.5, 0.1)) == '-12.5%'
        assert hp.cell_text(stored('points', 0.5, 0.5)) == '-0.5'
        assert hp.cell_text(stored('points', 2, 1.5)) == '-2'       # what the levels give, not what the grade had
        assert hp.cell_text(stored('points', 1.0, 1.0)) == '-1'
        # no rule, and a rule while no hint is taken
        assert hp.cell_text(None) == '' and hp.cell_text(stored('percent', 0, 0)) == ''

    def test_the_cell_of_a_total(self):
        assert hp.removed_text(1.6) == '-1.6' and hp.removed_text(2.0) == '-2' and hp.removed_text(0.30000000000000004) == '-0.3'
        assert hp.removed_text(0) == '' and hp.removed_text(None) == ''

    def test_the_note_of_the_operations_log(self):
        assert hp.log_note(PENALTY) == 'hints: self -10% = -0.3, exo -35% = -1.05'
        assert hp.log_note({'exo': stored('points', 2, 1.5)}) == 'hints: exo -2 = -1.5'
        assert hp.log_note({'self': stored('percent', 0, 0), 'exo': stored('percent', 20, 0)}) == 'hints: exo -20% = -0'
        for penalty in (None, {}, {'self': stored('percent', 0, 0), 'exo': stored('points', 0, 0)}):
            assert hp.log_note(penalty) is None

    def test_numbers_as_text(self):
        assert (hp.fmt(2), hp.fmt(2.0), hp.fmt(0.5), hp.fmt(12.25)) == ('2', '2', '0.5', '12.25')


# -- what the hints of a question cost -------------------------------------------------------------

def identity(text):
    return text


class TestCosts:
    def test_one_element(self):
        assert hp.costs([(BOTH, hp.parse(["20%", "35%", "50%"]))], 3) == {
            'self': [[['percent', 20, 1]], [['percent', 35, 1]], [['percent', 50, 1]]],
            'exo': [[['percent', 20, 1]], [['percent', 35, 1]], [['percent', 50, 1]]]}

    def test_a_list_shorter_than_the_levels_keeps_its_last_value(self):
        assert hp.costs([(BOTH, hp.parse([0.5]))], 3)['exo'] == [[['points', 0.5, 1]]] * 3

    def test_a_list_longer_than_the_levels_is_cut(self):
        assert hp.costs([(BOTH, hp.parse([1, 2, 3]))], 2)['self'] == [[['points', 1, 1]], [['points', 2, 1]]]

    def test_the_elements_that_lose_the_same_are_counted_together(self):
        same = hp.parse(["10%", "20%"])
        found = hp.costs([(BOTH, same), (BOTH, same), (BOTH, hp.parse([1]))], 2)
        assert found['self'] == [[['percent', 10, 2], ['points', 1, 1]], [['percent', 20, 2], ['points', 1, 1]]]
        assert found['exo'] == found['self']

    def test_per_scope(self):
        scales = hp.parse({"self": ["10%"], "exo": ["20%", "35%"]})
        found = hp.costs([(BOTH, scales), (EXO, scales), (SELF, hp.parse([1]))], 2)
        assert found == {'self': [[['percent', 10, 1], ['points', 1, 1]], [['percent', 10, 1], ['points', 1, 1]]],
                         'exo': [[['percent', 20, 2]], [['percent', 35, 2]]]}
        # an element graded in one scope costs nothing in the other
        assert hp.costs([(EXO, hp.parse([1]))], 1) == {'exo': [[['points', 1, 1]]]}
        assert hp.costs([(SELF, hp.parse({"exo": [1]}))], 1) is None

    def test_a_level_that_costs_nothing_has_no_group(self):
        assert hp.costs([(BOTH, hp.parse([0, 1]))], 2)['exo'] == [[], [['points', 1, 1]]]

    def test_hints_that_cost_nothing(self):
        assert hp.costs([], 3) is None
        assert hp.costs([(BOTH, hp.parse([0, 0]))], 2) is None
        assert hp.costs([(BOTH, hp.parse([1]))], 0) is None

    def test_it_is_plain_json(self):
        found = hp.costs([(BOTH, hp.parse(["12.5%", "35%"]))], 2)
        assert json.loads(json.dumps(found)) == found


GATEWAY = {'self': [[['percent', 10, 3]], [['percent', 20, 3]], [['percent', 20, 3]]],
           'exo': [[['percent', 20, 4]], [['percent', 35, 4]], [['percent', 50, 4]]]}
SAME = {'self': [[['percent', 20, 1]], [['percent', 35, 1]]], 'exo': [[['percent', 20, 1]], [['percent', 35, 1]]]}


class TestCostText:
    def text(self, costs, levels, taken, translate=identity):
        return hp.cost_text(costs, levels, taken, translate)

    def test_before_each_level_and_once_all_are_taken(self):
        assert self.text(SAME, 2, 0) == "Penalty with this hint: -20% of the points of this question"
        assert self.text(SAME, 2, 1) == ("Penalty with this hint: -35% of the points of this question "
                                         "(now: -20% of the points of this question)")
        assert self.text(SAME, 2, 2) == "Penalty of the hints taken: -35% of the points of this question"

    def test_points_on_one_element_and_on_several(self):
        one = {'self': [[['points', 0.5, 1]]], 'exo': [[['points', 0.5, 1]]]}
        assert self.text(one, 1, 0) == "Penalty with this hint: -0.5 on the grade of this question"
        three = {'self': [[['points', 1, 3]]], 'exo': [[['points', 1, 3]]]}
        assert self.text(three, 1, 0) == ("Penalty with this hint: -1 on each of the 3 graded elements of this "
                                          "question")
        assert self.text(three, 1, 1) == ("Penalty of the hints taken: -1 on each of the 3 graded elements of this "
                                          "question")

    def test_elements_that_lose_different_things(self):
        mixed = {'self': [[['percent', 10, 1], ['percent', 50, 1], ['points', 1, 2]]],
                 'exo': [[['percent', 10, 1], ['percent', 50, 1], ['points', 1, 2]]]}
        assert self.text(mixed, 1, 0) == ("Penalty with this hint: -10% (graded elements: 1), -50% (graded "
                                          "elements: 1), -1 (graded elements: 2)")

    def test_a_cost_that_depends_on_who_evaluates(self):
        assert self.text(GATEWAY, 3, 0) == (
            "Penalty with this hint: -10% of the points of this question in a self-evaluation, "
            "-20% of the points of this question in an evaluation by the instructor")
        assert self.text(GATEWAY, 3, 3) == (
            "Penalty of the hints taken: -20% of the points of this question in a self-evaluation, "
            "-50% of the points of this question in an evaluation by the instructor")

    def test_free_in_one_scope(self):
        exo = {'exo': [[['percent', 20, 1]]]}
        assert self.text(exo, 1, 0) == ("Penalty with this hint: nothing in a self-evaluation, -20% of the points "
                                        "of this question in an evaluation by the instructor")
        assert self.text({'self': [[['points', 1, 1]]]}, 1, 1) == (
            "Penalty of the hints taken: -1 on the grade of this question in a self-evaluation, nothing in an "
            "evaluation by the instructor")

    def test_a_first_level_that_is_free(self):
        costs = {'self': [[], [['points', 1, 1]]], 'exo': [[], [['points', 1, 1]]]}
        assert self.text(costs, 2, 0) == ''
        assert self.text(costs, 2, 1) == "Penalty with this hint: -1 on the grade of this question"

    @pytest.mark.parametrize('costs', [None, {}, 'x', [], {'other': [[['points', 1, 1]]]},
                                       {'exo': 'x'}, {'exo': [[['points', 1, 1]]]},         # one level for two
                                       {'exo': [[['points', 1]], []]}, {'exo': [[['other', 1, 1]], []]},
                                       {'exo': [[['points', 0, 1]], []]}, {'exo': [[['points', 1, 0]], []]},
                                       {'exo': [[['points', '1', 1]], []]}, {'exo': [[['points', 1, True]], []]},
                                       {'exo': ['x', []]}, {'exo': [['x'], []]}])
    def test_costs_that_are_not_what_info_json_holds(self, costs):
        assert self.text(costs, 2, 0) == ''

    def test_a_scope_that_cannot_be_read_is_left_out(self):
        costs = {'self': 'x', 'exo': [[['points', 1, 1]]]}
        assert self.text(costs, 1, 0).endswith("-1 on the grade of this question in an evaluation by the instructor")

    def test_counts_out_of_range(self):
        assert self.text(SAME, 0, 0) == '' and self.text(SAME, -1, 0) == ''
        assert self.text(SAME, 2, 9) == self.text(SAME, 2, 2) and self.text(SAME, 2, -3) == self.text(SAME, 2, 0)

    def test_only_the_known_texts_are_translated(self):
        asked = set()

        def record(text):
            asked.add(text)
            return text
        one = {'self': [[['points', 0.5, 1]]], 'exo': [[['points', 0.5, 1]]]}
        three = {'self': [[['points', 1, 3]]], 'exo': [[['points', 1, 3]]]}
        mixed = {'exo': [[['percent', 10, 1], ['points', 1, 2]]]}
        for costs, levels in ((SAME, 2), (GATEWAY, 3), (one, 1), (three, 1), (mixed, 1)):
            for taken in range(levels + 1):
                hp.cost_text(costs, levels, taken, record)
        # (the last text is the amount alone, for a message a lab wrote: tests/test_hint_messages.py)
        assert asked == set(hp.TEXTS) - {"{value}%"} and len(hp.TEXTS) == len(set(hp.TEXTS)) == 11

    def test_the_translation_is_what_is_shown(self):
        french = {"Penalty with this hint: {cost} (now: {now})": "Pénalité avec cet indice : {cost} (actuelle : {now})",
                  "-{value}% of the points of this question": "-{value} % des points de cette question"}
        assert self.text(SAME, 2, 1, lambda text: french.get(text, text)) == (
            "Pénalité avec cet indice : -35 % des points de cette question "
            "(actuelle : -20 % des points de cette question)")

    def test_the_qt_view_keeps_every_literal(self):
        """The Qt view translates through its own ``self.tr("...")`` literals, which
        pyside6-lupdate collects: every text of the model must be one of them."""
        source = (SOURCES / 'sysreseval' / 'view' / 'questions_view.py').read_text(encoding='utf-8')
        for text in hp.TEXTS:
            assert f'self.tr("{text}")' in source, text

    @pytest.mark.parametrize('language', ['fr', 'de'])
    def test_the_catalog_of_the_web_site_has_every_text(self, language):
        import gettext
        catalog = gettext.translation('sreweb', str(SOURCES.parent / 'locale'), languages=[language])
        for text in hp.TEXTS:
            translated = catalog.gettext(text)
            assert translated != text, text
            # the fields of the text are those of the original
            assert sorted(_fields(translated)) == sorted(_fields(text)), text


def _fields(text) -> list:
    import string
    return [name for _, name, _, _ in string.Formatter().parse(text) if name]


# -- the grade element -----------------------------------------------------------------------------

class TestGradeElement:
    def test_no_key_without_a_rule(self):
        element = GradeElement(title='a', max_grade=2, grade=1)
        assert element.hint_penalty is None
        assert list(element.to_dict()) == ['title', 'max_grade', 'grade', 'grade_letter', 'description', 'scope',
                                           'grade_part', 'bonus']
        assert json.loads(element.to_json()) == element.to_dict() or 'hint_penalty' not in element.to_dict()

    def test_the_penalty_is_stored_with_the_element(self):
        element = GradeElement(title='a', max_grade=4, grade=3, hint_penalty=PENALTY)
        assert element.to_dict()['hint_penalty'] == PENALTY and list(element.to_dict())[-1] == 'hint_penalty'
        back = GradeElement.from_dict(element.to_dict())
        assert back == element and back.hint_penalty == PENALTY
        assert GradeElement.unpack(element.pack()) == element

    def test_an_element_of_before_is_read(self):
        old = {'title': 'a', 'max_grade': 2, 'grade': 1, 'grade_letter': None, 'description': '', 'scope': BOTH,
               'grade_part': None, 'bonus': False}
        assert GradeElement.from_dict(old).hint_penalty is None
        assert GradeElement.from_dict(old).to_dict() == old

    def test_a_letter_carries_no_penalty(self):
        letter = GradeElement(title='a', max_grade=4, grade=3, hint_penalty=PENALTY).to_grade_letter()
        assert letter.hint_penalty is None and letter.grade_letter == 'MEH'
        assert 'hint_penalty' not in letter.to_dict()


# -- the questions of info.json --------------------------------------------------------------------

class TestInfoJson:
    def info(self, questions) -> InfoLab:
        return InfoLab(lab_name='lab', lab_hash='h', title='T', informations='', export_kathara_project=False,
                       allow_self_grade=True, machines=[], questions=questions, delay_between_self_grade=0,
                       eval_interval_without_exam_mode=0, eval_before_exit=False, user_allowed_states={})

    def question(self, costs=None, hints=2):
        q = QuestionText('Gateway', 'Which?' + hint(' a') + hint(' b', 2), order=100, question_hash='gateway')
        q.hints, q.hints_used, q.hint_costs = hints, 1, costs
        return q

    def test_the_costs_of_a_question_whose_hints_cost(self):
        (stored_question,) = self.info([self.question(SAME)]).to_dict()['questions']
        assert stored_question['hint_costs'] == SAME
        assert (stored_question['hints'], stored_question['hints_used']) == (2, 1)

    def test_no_key_for_hints_that_are_free(self):
        for costs in (None, {}):
            (stored_question,) = self.info([self.question(costs)]).to_dict()['questions']
            assert 'hint_costs' not in stored_question and stored_question['hints'] == 2

    def test_no_key_for_a_question_without_hints(self):
        (stored_question,) = self.info([self.question(SAME, hints=0)]).to_dict()['questions']
        assert 'hint_costs' not in stored_question and 'hints' not in stored_question

    def test_the_costs_come_back(self):
        info = InfoLab.from_json(self.info([self.question(SAME), self.question()]).to_json())
        assert [q.hint_costs for q in info.questions] == [SAME, None]
        assert info.to_dict()['questions'][0]['hint_costs'] == SAME

    @pytest.mark.parametrize('costs', ['x', [], 3, {}])
    def test_costs_that_are_no_table(self, costs):
        text = json.loads(self.info([self.question(SAME)]).to_json())
        text['questions'][0]['hint_costs'] = costs
        (q,) = InfoLab.from_json(json.dumps(text)).questions
        assert q.hint_costs is None


# -- the grading object ----------------------------------------------------------------------------

def lab(body):
    class Lab(Grade0):
        def grade(self):
            super().grade()
            body(self)
    return Lab


def two_levels(text="Which?"):
    return text + hint(" a") + hint(" b", 2)


@pytest.fixture
def graded(tmp_pub_dir):
    """`graded(body, taken, penalties=, by_order=, no_hints=)`: the grade of a project in which
    the levels *taken* (`{question hash: levels}`) were taken, after one grade() that runs
    *body* and one compute_total(); *penalties*: what the attribute of the lab holds."""
    def make(body, taken=None, penalties=None, by_order=False, no_hints=False, total=True):
        rln = '20261220100000@@@lab@@@alice'
        os.makedirs(params.private_lab_dir(rln), exist_ok=True)
        entries = [hints_log.entry(question, level, 'T') for question, levels in (taken or {}).items()
                   for level in range(1, levels + 1)]
        Path(params.hints_log_filename(rln)).write_text(''.join(json.dumps(e) + '\n' for e in entries))
        grade = lab(body)(net_scheme=SimpleNamespace(running_lab_name=rln, instructor_texts=False))
        module = SimpleNamespace(no_hints=no_hints, hint_penalties_by_order=by_order)
        if penalties is not None:
            module.hint_penalties = penalties
        utils.set_hint_settings(grade, module)
        grade.load_hints()
        grade.reset_before_grade()
        grade.grade()
        if total:
            grade.compute_total()
        return grade
    return make


def penalties_of(grade) -> dict:
    return {g.title: g.hint_penalty for g in grade.get_grade_list()}


def one_question(**element):
    def body(self):
        self.question_text(title="Gateway", description=two_levels(), hash="gateway")
        self.add_grade_element(title='a', **{'max_grade': 4, 'grade': 3, **element})
    return body


class TestGrade:
    def test_free_unless_the_lab_says_otherwise(self, graded):
        grade = graded(one_question(hints="gateway"), {'gateway': 2})
        assert penalties_of(grade) == {'a': None}
        assert (grade._total_grade_self_eval, grade._total_grade_exo_eval) == (3, 3)
        assert grade._hint_costs() == {}

    def test_the_penalties_of_the_lab_on_the_element_that_names_the_question(self, graded):
        grade = graded(one_question(hints="gateway"), {'gateway': 2}, penalties=["20%", "35%"])
        assert penalties_of(grade) == {'a': {'self': stored('percent', 35, 1.05), 'exo': stored('percent', 35, 1.05)}}
        assert (grade._total_grade_self_eval, grade._total_grade_exo_eval) == (1.95, 1.95)
        # the grade of the element stays the grade obtained
        assert grade.get_grade_list()[0].grade == 3

    def test_no_hint_taken_the_rule_is_there_and_removes_nothing(self, graded):
        grade = graded(one_question(hints="gateway"), penalties=["20%", "35%"])
        assert penalties_of(grade) == {'a': {'self': stored('percent', 0, 0), 'exo': stored('percent', 0, 0)}}
        assert (grade._total_grade_self_eval, grade._total_grade_exo_eval) == (3, 3)
        assert type(grade._total_grade_self_eval) is int       # the sum of before, not a rounded one

    def test_an_element_that_names_no_question_is_free(self, graded):
        grade = graded(one_question(), {'gateway': 2}, penalties=["20%", "35%"])
        assert penalties_of(grade) == {'a': None} and grade._total_grade_exo_eval == 3

    def test_the_question_registered_last(self, graded):
        def body(self):
            self.question_text(title="Gateway", description=two_levels())
            self.add_grade_element(title='a', max_grade=4, grade=3, hints=self.last_question_hash)
        grade = graded(body, penalties=[1])
        (question_hash,) = grade._questions
        grade = graded(body, {question_hash: 1}, penalties=[1])
        assert penalties_of(grade)['a']['exo'] == stored('points', 1, 1)

    def test_the_penalties_of_one_element(self, graded):
        grade = graded(one_question(hints="gateway", hint_penalties=[0.5, 1]), {'gateway': 1}, penalties=["50%"])
        assert penalties_of(grade)['a'] == {'self': stored('points', 0.5, 0.5), 'exo': stored('points', 0.5, 0.5)}
        # without penalties of the lab too
        grade = graded(one_question(hints="gateway", hint_penalties={"exo": ["10%"]}), {'gateway': 1})
        assert penalties_of(grade)['a'] == {'exo': stored('percent', 10, 0.3)}
        assert (grade._total_grade_self_eval, grade._total_grade_exo_eval) == (3, 2.7)

    @pytest.mark.parametrize('free', [[], {}, {"self": []}])
    def test_an_element_that_is_free_whatever_the_lab_says(self, graded, free):
        grade = graded(one_question(hints="gateway", hint_penalties=free), {'gateway': 2}, penalties=["50%"])
        assert penalties_of(grade) == {'a': None} and grade._total_grade_exo_eval == 3

    def test_one_list_per_scope(self, graded):
        grade = graded(one_question(hints="gateway"), {'gateway': 2},
                       penalties={"self": ["10%"], "exo": ["20%", "35%"]})
        assert penalties_of(grade)['a'] == {'self': stored('percent', 10, 0.3), 'exo': stored('percent', 35, 1.05)}
        assert (grade._total_grade_self_eval, grade._total_grade_exo_eval) == (2.7, 1.95)

    def test_a_scope_the_lab_leaves_out_is_free(self, graded):
        grade = graded(one_question(hints="gateway"), {'gateway': 2}, penalties={"exo": [1]})
        assert penalties_of(grade)['a'] == {'exo': stored('points', 1, 1)}
        assert (grade._total_grade_self_eval, grade._total_grade_exo_eval) == (3, 2)

    @pytest.mark.parametrize('scope, names', [(SELF, ['self']), (EXO, ['exo']), (BOTH, ['self', 'exo'])])
    def test_only_the_scopes_the_element_is_graded_in(self, graded, scope, names):
        grade = graded(one_question(hints="gateway", scope=scope), {'gateway': 1}, penalties=[1])
        assert list(penalties_of(grade)['a']) == names

    def test_an_element_graded_in_a_scope_that_is_free(self, graded):
        grade = graded(one_question(hints="gateway", scope=SELF), {'gateway': 1}, penalties={"exo": [1]})
        assert penalties_of(grade) == {'a': None}

    def test_several_questions_add_up(self, graded):
        def body(self):
            self.question_text(title="One", description=two_levels(), hash="one")
            self.question_text(title="Two", description=two_levels(), hash="two")
            self.add_grade_element(title='a', max_grade=4, grade=4, hints=["one", "two"])
        grade = graded(body, {'one': 1, 'two': 2}, penalties=["20%", "35%"])
        assert penalties_of(grade)['a']['exo'] == stored('percent', 55, 2.2)
        grade = graded(body, {'one': 2, 'two': 2}, penalties=["60%", "70%"])
        assert penalties_of(grade)['a']['exo'] == stored('percent', 100, 4)
        assert grade._total_grade_exo_eval == 0

    def test_a_question_named_twice_counts_once(self, graded):
        grade = graded(one_question(hints=["gateway", "gateway"]), {'gateway': 1}, penalties=[1])
        assert penalties_of(grade)['a']['exo'] == stored('points', 1, 1)

    def test_several_elements_of_one_question(self, graded):
        def body(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=4, grade=4, hints="gateway")
            self.add_grade_element(title='b', max_grade=2, grade=1, hints="gateway")
        grade = graded(body, {'gateway': 1}, penalties=[0.5])
        assert [p['exo']['points'] for p in penalties_of(grade).values()] == [0.5, 0.5]
        assert grade._total_grade_exo_eval == 4

    def test_never_below_zero(self, graded):
        grade = graded(one_question(hints="gateway", grade=0.5), {'gateway': 2}, penalties=[1, 2])
        assert penalties_of(grade)['a']['exo'] == stored('points', 2, 0.5)
        assert grade._total_grade_exo_eval == 0

    @pytest.mark.parametrize('obtained', [0, -1])
    def test_nothing_is_taken_from_a_grade_of_zero_or_below(self, graded, obtained):
        grade = graded(one_question(hints="gateway", grade=obtained), {'gateway': 2}, penalties=["50%"])
        assert penalties_of(grade)['a']['exo'] == stored('percent', 50, 0)
        assert grade._total_grade_exo_eval == obtained

    @pytest.mark.parametrize('maximum', [0, -1])
    def test_an_element_that_only_takes_points_off_has_no_rule(self, graded, maximum):
        grade = graded(one_question(hints="gateway", grade=-1, max_grade=maximum), {'gateway': 2}, penalties=["50%"])
        assert penalties_of(grade) == {'a': None} and grade._hint_costs() == {}

    def test_a_bonus_element(self, graded):
        grade = graded(one_question(hints="gateway", bonus=True, grade=1, max_grade=1), {'gateway': 1},
                       penalties=["50%"])
        assert penalties_of(grade)['a']['exo'] == stored('percent', 50, 0.5)
        assert (grade._total_grade_exo_eval, grade._total_max_exo_eval) == (0.5, 0)

    def test_a_question_without_hints_gives_no_rule(self, graded):
        def body(self):
            self.question_text(title="Plain", description="No hint.", hash="plain")
            self.add_grade_element(title='a', max_grade=4, grade=3, hints="plain")
        assert penalties_of(graded(body, penalties=[1])) == {'a': None}

    def test_a_hash_that_is_no_question(self, graded):
        grade = graded(one_question(hints="gone"), {'gone': 2, 'gateway': 2}, penalties=[1])
        assert penalties_of(grade) == {'a': None}
        grade = graded(one_question(hints=["gone", "gateway"]), {'gone': 2, 'gateway': 2}, penalties=[1, 2])
        assert penalties_of(grade)['a']['exo'] == stored('points', 2, 2)

    def test_more_levels_in_the_log_than_the_question_has(self, graded):
        grade = graded(one_question(hints="gateway"), {'gateway': 9}, penalties=[1, 2, 3])
        assert penalties_of(grade)['a']['exo'] == stored('points', 2, 2)

    def test_a_level_beyond_the_list(self, graded):
        grade = graded(one_question(hints="gateway"), {'gateway': 2}, penalties=["10%"])
        assert penalties_of(grade)['a']['exo'] == stored('percent', 10, 0.3)

    def test_a_lab_that_ignores_its_hints(self, graded):
        grade = graded(one_question(hints="gateway", hint_penalties=[1]), {'gateway': 2}, penalties=["50%"],
                       no_hints=True)
        assert penalties_of(grade) == {'a': None} and grade._hint_penalties is None
        assert grade._total_grade_exo_eval == 3 and grade._hint_costs() == {}

    def test_the_grade_set_after_the_element_is_registered(self, graded):
        def body(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=4, hints="gateway")
            self.set_grade('a', 2)
        grade = graded(body, {'gateway': 1}, penalties=["50%"])
        assert penalties_of(grade)['a']['exo'] == stored('percent', 50, 1)
        # computed again from the grades as they are
        grade.set_grade('a', 4)
        grade.compute_total()
        assert penalties_of(grade)['a']['exo'] == stored('percent', 50, 2) and grade._total_grade_exo_eval == 2

    def test_no_penalty_before_the_totals(self, graded):
        grade = graded(one_question(hints="gateway"), {'gateway': 1}, penalties=["50%"], total=False)
        assert penalties_of(grade) == {'a': None}

    def test_a_total_from_which_hints_removed_points_is_a_sum_of_hundredths(self, graded):
        def body(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            for title in 'abc':
                self.add_grade_element(title=title, max_grade=2, grade=1.2, hints="gateway")
        grade = graded(body, {'gateway': 1}, penalties=[0.1])
        assert grade._total_grade_exo_eval == 3.3 and grade._total_grade_self_eval == 3.3
        # and a total nothing was removed from is the sum of before, to the last digit
        untouched = graded(body, penalties=[0.1])
        assert untouched._total_grade_exo_eval == 1.2 + 1.2 + 1.2 != 3.6

    def test_the_marks_follow_the_totals(self, graded):
        grade = graded(one_question(hints="gateway", grade=4), {'gateway': 1},
                       penalties={"self": ["25%"], "exo": ["50%"]})
        assert (grade.mark_self_eval(), grade.mark_exo_eval()) == (15, 10)

    def test_a_mark_capped_by_a_bonus_counts_the_penalty_first(self, graded):
        def body(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=4, grade=4, hints="gateway")
            self.add_grade_element(title='extra', max_grade=1, grade=1, bonus=True)
        assert graded(body, penalties=[1]).mark_exo_eval() == 20
        assert graded(body, {'gateway': 1}, penalties=[1]).mark_exo_eval() == 20        # 3 + 1 of 4
        assert graded(body, {'gateway': 2}, penalties=[1, 2]).mark_exo_eval() == 15

    @pytest.mark.parametrize('hints', [3, ['gateway', 3], [''], '', [None], b'gateway', {'gateway'},
                                       {'gateway': 1}])
    def test_hints_that_name_no_hash(self, graded, hints):
        with pytest.raises(TypeError) as error:
            graded(one_question(hints=hints))
        assert str(error.value) == (f"hints of the grade element 'a': the hash of a question, or a list of "
                                    f"hashes, is expected, got {hints!r}")

    @pytest.mark.parametrize('hints', [(), []])
    def test_hints_that_name_none(self, graded, hints):
        grade = graded(one_question(hints=hints), {'gateway': 1}, penalties=[1], by_order=True)
        assert penalties_of(grade) == {'a': None}

    @pytest.mark.parametrize('value', ["20%", [-1], ["20%", 1], {"other": [1]}])
    def test_penalties_of_an_element_that_cannot_be_read(self, graded, value):
        with pytest.raises(ValueError) as error:
            graded(one_question(hints="gateway", hint_penalties=value))
        assert str(error.value) == f"hint_penalties of the grade element 'a': {hp.fault(value)}"

    def test_the_costs_of_the_questions(self, graded):
        def body(self):
            self.question_text(title="One", description=two_levels(), hash="one")
            self.add_grade_element(title='a', max_grade=4, grade=4, hints="one")
            self.add_grade_element(title='b', max_grade=4, grade=4, hints="one", hint_penalties=[1])
            self.question_text(title="Two", description=two_levels() + hint(" c", 3), hash="two")
            self.add_grade_element(title='c', max_grade=4, grade=4, hints="two", scope=EXO)
            self.question_text(title="Free", description=two_levels(), hash="free")
            self.add_grade_element(title='d', max_grade=4, grade=4)
        grade = graded(body, penalties={"self": ["10%"], "exo": ["20%", "35%"]})
        assert grade._hint_costs() == {
            'one': {'self': [[['percent', 10, 1], ['points', 1, 1]]] * 2,
                    'exo': [[['percent', 20, 1], ['points', 1, 1]], [['percent', 35, 1], ['points', 1, 1]]]},
            'two': {'exo': [[['percent', 20, 1]], [['percent', 35, 1]], [['percent', 35, 1]]]}}

    def test_what_sre_check_is_told(self, graded):
        def body(self):
            self.question_text(title="One", description=two_levels(), hash="one")
            self.add_grade_element(title='a', max_grade=4, hints="one")
            self.add_grade_element(title='b', max_grade=2, scope=EXO, hint_penalties=[1])
            self.add_grade_element(title='c', max_grade=0, hints=())
        assert graded(body).hint_penalty_links() == [
            {'title': 'a', 'scope': BOTH, 'max_grade': 4, 'questions': ('one',), 'named': True, 'own': None},
            {'title': 'b', 'scope': EXO, 'max_grade': 2, 'questions': (), 'named': False, 'own': hp.parse([1])},
            {'title': 'c', 'scope': BOTH, 'max_grade': 0, 'questions': (), 'named': True, 'own': None}]
        assert graded(body, by_order=True).hint_penalty_links()[1]['questions'] == ('one',)


# -- what the evaluation would have given without any hint -----------------------------------------

WITHOUT_HINTS_KEYS = ('total_grade_without_hints_self_eval', 'mark_without_hints_self_eval',
                      'total_grade_without_hints_exo_eval', 'mark_without_hints_exo_eval')


def without_hints(grade) -> tuple:
    """The total and the mark of the self-evaluations, then those of the other evaluations, had
    no hint been taken."""
    return (grade._total_grade_without_hints_self_eval, grade.mark_without_hints_self_eval(),
            grade._total_grade_without_hints_exo_eval, grade.mark_without_hints_exo_eval())


class TestTheTotalsWithoutHints:
    """Beside its totals and marks, which count the penalties of the hints, a grade keeps the
    totals and the marks of the grades obtained: per scope, and only for a scope in which a
    grade element has a penalty rule."""

    def test_the_names_of_the_archive_keys(self):
        assert (params.archive_total_without_hints_self_keyword, params.archive_mark_without_hints_self_keyword,
                params.archive_total_without_hints_exo_keyword,
                params.archive_mark_without_hints_exo_keyword) == WITHOUT_HINTS_KEYS

    def test_nothing_before_the_totals(self, graded):
        fresh = Grade0(net_scheme=SimpleNamespace(running_lab_name='x', instructor_texts=False))
        assert without_hints(fresh) == (None, None, None, None) and fresh._without_hints_for_archive() == {}
        grade = graded(one_question(hints="gateway"), {'gateway': 1}, penalties=["50%"], total=False)
        assert without_hints(grade) == (None, None, None, None)

    def test_a_lab_whose_hints_are_free_has_none(self, graded):
        grade = graded(one_question(hints="gateway"), {'gateway': 2})
        assert without_hints(grade) == (None, None, None, None)
        assert grade._without_hints_for_archive() == {}

    def test_the_sum_of_the_grades_obtained(self, graded):
        grade = graded(one_question(hints="gateway"), {'gateway': 2}, penalties=["20%", "35%"])
        # 3 of 4 obtained, of which the hints leave 1.95
        assert (grade._total_grade_exo_eval, grade.mark_exo_eval()) == (1.95, 9.8)
        assert without_hints(grade) == (3, 15, 3, 15)
        assert type(grade._total_grade_without_hints_exo_eval) is int       # a plain sum, not a rounded one
        assert grade._without_hints_for_archive() == dict(zip(WITHOUT_HINTS_KEYS, (3, 15, 3, 15)))
        assert list(grade._without_hints_for_archive()) == list(WITHOUT_HINTS_KEYS)

    def test_no_hint_taken_they_are_the_totals(self, graded):
        grade = graded(one_question(hints="gateway"), penalties=["20%", "35%"])
        assert without_hints(grade) == (3, 15, 3, 15) == (
            grade._total_grade_self_eval, grade.mark_self_eval(), grade._total_grade_exo_eval, grade.mark_exo_eval())

    @pytest.mark.parametrize('penalties, expected', [
        ({"exo": ["50%"]}, (None, None, 3, 15)),
        ({"self": ["50%"]}, (3, 15, None, None)),
        ({"self": [], "exo": [1]}, (None, None, 3, 15)),
    ])
    def test_each_scope_by_itself(self, graded, penalties, expected):
        """Hints that cost in one kind of evaluation only: nothing is told of the other."""
        grade = graded(one_question(hints="gateway"), {'gateway': 1}, penalties=penalties)
        assert without_hints(grade) == expected
        told = grade._without_hints_for_archive()
        assert told == {key: value for key, value in zip(WITHOUT_HINTS_KEYS, expected) if value is not None}
        assert len(told) == 2

    def test_an_element_graded_in_one_scope_gives_the_rule_to_that_scope_alone(self, graded):
        def body(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=4, grade=3, hints="gateway", scope=EXO)
            self.add_grade_element(title='b', max_grade=2, grade=2)
        grade = graded(body, {'gateway': 1}, penalties=["50%"])
        # 5 of 6 for the instructor, 16.7 once rounded up to the tenth; 'b' alone in a self-evaluation
        assert without_hints(grade) == (None, None, 5, 16.7)
        assert (grade._total_grade_self_eval, grade._total_grade_exo_eval) == (2, 3.5)

    def test_every_element_of_the_scope_counts(self, graded):
        """The total is the one of the whole scope: the elements without a rule, those that only
        take points off and those nothing was obtained for are in it."""
        def body(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=4, grade=3, hints="gateway")
            self.add_grade_element(title='plain', max_grade=2, grade=2)
            self.add_grade_element(title='penalty', max_grade=0, grade=-1)
            self.add_grade_element(title='nothing', max_grade=2, grade=0, hints="gateway")
        grade = graded(body, {'gateway': 2}, penalties=["20%", "50%"])
        assert (grade._total_grade_exo_eval, grade._total_max_exo_eval) == (2.5, 8)
        assert without_hints(grade) == (4, 10, 4, 10)

    def test_penalties_in_points_and_a_link_by_order(self, graded):
        grade = graded(by_order_body, EVERY_LEVEL, penalties=[0.5, 1], by_order=True)
        assert (grade._total_grade_exo_eval, grade._total_max_exo_eval) == (11, 15)
        assert without_hints(grade) == (15, 20, 15, 20)
        # the same lab without the link: one element names a question, which is enough
        assert without_hints(graded(by_order_body, EVERY_LEVEL, penalties=[0.5, 1])) == (15, 20, 15, 20)

    def test_the_penalties_of_one_element_are_a_rule(self, graded):
        grade = graded(one_question(hints="gateway", hint_penalties=[1, 2]), {'gateway': 2})
        assert grade._total_grade_exo_eval == 1 and without_hints(grade) == (3, 15, 3, 15)

    @pytest.mark.parametrize('element', [{}, {'hints': "gateway", 'hint_penalties': []}, {'hints': ()},
                                         {'hints': "gateway", 'max_grade': 0, 'grade': -1}])
    def test_no_element_with_a_rule(self, graded, element):
        """The lab declares penalties and no element takes them: nothing to tell."""
        grade = graded(one_question(**element), {'gateway': 2}, penalties=["20%", "35%"])
        assert penalties_of(grade) == {'a': None}
        assert without_hints(grade) == (None, None, None, None) and grade._without_hints_for_archive() == {}

    def test_a_lab_that_ignores_its_hints(self, graded):
        grade = graded(one_question(hints="gateway", hint_penalties=[1]), {'gateway': 2}, penalties=["50%"],
                       no_hints=True)
        assert without_hints(grade) == (None, None, None, None) and grade._without_hints_for_archive() == {}

    def test_a_bonus_counts_and_the_mark_is_capped(self, graded):
        def body(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=4, grade=4, hints="gateway")
            self.add_grade_element(title='extra', max_grade=1, grade=1, bonus=True)
        grade = graded(body, {'gateway': 2}, penalties=[1, 2])
        assert (grade._total_grade_exo_eval, grade.mark_exo_eval()) == (3, 15)
        # 5 of 4 obtained: the total as it is, the mark never above the maximum
        assert without_hints(grade) == (5, 20, 5, 20)

    def test_a_scope_with_bonus_elements_alone_has_a_total_and_no_mark(self, graded):
        grade = graded(one_question(hints="gateway", bonus=True, grade=1, max_grade=1), {'gateway': 1},
                       penalties=["50%"])
        assert (grade._total_grade_exo_eval, grade._total_max_exo_eval, grade.mark_exo_eval()) == (0.5, 0, None)
        assert without_hints(grade) == (1, None, 1, None)
        assert grade._without_hints_for_archive() == dict(zip(WITHOUT_HINTS_KEYS, (1, None, 1, None)))

    def test_the_mark_is_rounded_up_to_the_tenth_like_the_other_marks(self, graded):
        def body(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=14, grade=8.3, hints="gateway")
        grade = graded(body, {'gateway': 1}, penalties=["50%"])
        assert without_hints(grade)[2:] == (8.3, 11.9) and math.ceil(10 * 20 * 8.3 / 14) / 10 == 11.9

    def test_the_marks_of_a_lab_graded_in_letters(self, graded):
        grade = graded(one_question(hints="gateway"), {'gateway': 2}, penalties=["20%", "35%"])
        grade._use_numerical_marks = False
        assert (grade.mark_exo_eval(), grade.mark_self_eval()) == ('F', 'F')            # 1.95 of 4
        assert without_hints(grade) == (3, 'B', 3, 'B')                                 # 3 of 4

    def test_the_maximum_mark_of_the_lab(self, graded):
        grade = graded(one_question(hints="gateway"), {'gateway': 2}, penalties=["20%", "35%"])
        grade._maximum_mark = 10
        assert without_hints(grade) == (3, 7.5, 3, 7.5)

    def test_computed_again_with_the_totals(self, graded):
        def body(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=4, hints="gateway")
            self.set_grade('a', 2)
        grade = graded(body, {'gateway': 1}, penalties=["50%"])
        assert without_hints(grade) == (2, 10, 2, 10)
        grade.set_grade('a', 4)
        assert without_hints(grade)[0] == 2                    # until the totals are computed again
        grade.compute_total()
        assert without_hints(grade) == (4, 20, 4, 20) and grade._total_grade_exo_eval == 2

    def test_a_rule_that_goes_takes_the_totals_with_it(self, graded):
        """The totals of an evaluation say nothing of the one before it."""
        grade = graded(one_question(hints="gateway"), {'gateway': 1}, penalties=["50%"])
        assert without_hints(grade) == (3, 15, 3, 15)
        grade._hint_penalties = None
        grade.compute_total()
        assert without_hints(grade) == (None, None, None, None) and grade._total_grade_exo_eval == 3


def by_order_body(self):
    self.add_grade_element(title='before', max_grade=1, grade=1)
    self.question_text(title="First", description=two_levels(), hash="first")
    self.add_grade_element(title='first a', max_grade=2, grade=2)
    self.add_grade_element(title='first b', max_grade=3, grade=3)
    self.question_text(title="Second", description="Two?" + hint(" a"), hash="second")
    self.question_text(title="Third", description="Three?" + hint(" a"), hash="third")
    self.add_grade_element(title='second and third', max_grade=4, grade=4)
    self.question_text(title="Fourth", description="Four?" + hint(" a"), hash="fourth")
    self.add_grade_element(title='named', max_grade=2, grade=2, hints="first")
    self.add_grade_element(title='none', max_grade=2, grade=2, hints=())
    self.question_text(title="Fifth", description="No hint.", hash="fifth")
    self.add_grade_element(title='fifth', max_grade=1, grade=1)


EVERY_LEVEL = {'first': 2, 'second': 1, 'third': 1, 'fourth': 1}


class TestByOrder:
    def removed(self, grade) -> dict:
        return {title: penalty and penalty['exo']['points'] for title, penalty in penalties_of(grade).items()}

    def test_off_by_default(self, graded):
        grade = graded(by_order_body, EVERY_LEVEL, penalties=[0.5, 1])
        assert self.removed(grade) == {'before': None, 'first a': None, 'first b': None, 'second and third': None,
                                       'named': 1, 'none': None, 'fifth': None}
        assert grade._hint_penalties_by_order is False

    def test_an_element_takes_the_questions_registered_just_before_it(self, graded):
        grade = graded(by_order_body, EVERY_LEVEL, penalties=[0.5, 1], by_order=True)
        assert self.removed(grade) == {'before': None, 'first a': 1, 'first b': 1, 'second and third': 1,
                                       'named': 1, 'none': None, 'fifth': None}
        # two questions in a row: their one element takes both
        assert penalties_of(grade)['second and third']['exo'] == stored('points', 1, 1)
        assert grade._total_grade_exo_eval == 15 - 4
        # the question an element names itself is not the one before it: the fourth stays free
        assert sorted(grade._hint_costs()) == ['first', 'second', 'third']

    def test_one_level_of_one_question(self, graded):
        grade = graded(by_order_body, {'third': 1}, penalties=[0.5, 1], by_order=True)
        assert self.removed(grade) == {'before': None, 'first a': 0, 'first b': 0, 'second and third': 0.5,
                                       'named': 0, 'none': None, 'fifth': None}

    def test_the_run_of_questions_starts_again_after_an_element(self, graded):
        def body(self):
            self.question_text(title="One", description=two_levels(), hash="one")
            self.add_grade_element(title='a', max_grade=1, grade=1)
            self.question_text(title="Two", description=two_levels(), hash="two")
            self.add_grade_element(title='b', max_grade=1, grade=1)
        grade = graded(body, {'one': 1}, penalties=[0.5], by_order=True)
        assert self.removed(grade) == {'a': 0.5, 'b': 0}
        assert [link['questions'] for link in grade.hint_penalty_links()] == [('one',), ('two',)]

    def test_with_the_penalties_of_one_element_alone(self, graded):
        def body(self):
            self.question_text(title="One", description=two_levels(), hash="one")
            self.add_grade_element(title='a', max_grade=1, grade=1, hint_penalties=["50%"])
            self.add_grade_element(title='b', max_grade=1, grade=1)
        grade = graded(body, {'one': 1}, by_order=True)
        assert self.removed(grade) == {'a': 0.5, 'b': None}
        assert self.removed(graded(body, {'one': 1})) == {'a': None, 'b': None}

    def test_registered_again_at_each_pass(self, graded):
        """grade() runs once per step: what a pass registered is not carried into the next."""
        grade = graded(by_order_body, EVERY_LEVEL, penalties=[0.5, 1], by_order=True)
        first = grade.hint_penalty_links()
        grade.reset_before_grade()
        grade.grade()
        assert grade.hint_penalty_links() == first


class TestWhetherAHintCosts:
    """``Grade0._hints_have_a_cost()``: what `sre transfer-hints` asks before a project takes the
    hints its student took in another project of the lab.  It is asked of the lab as grade()
    registered it, not of the hints taken."""

    def test_free_without_penalties(self, graded):
        assert graded(one_question(hints="gateway"), {'gateway': 2})._hints_have_a_cost() is False
        assert graded(one_question())._hints_have_a_cost() is False

    @pytest.mark.parametrize('taken', [None, {'gateway': 1}, {'gateway': 2}])
    def test_the_penalties_of_the_lab_on_an_element_that_names_a_question(self, graded, taken):
        assert graded(one_question(hints="gateway"), taken, penalties=["20%", "35%"])._hints_have_a_cost() is True

    def test_the_penalties_of_one_element(self, graded):
        assert graded(one_question(hints="gateway", hint_penalties=[1]))._hints_have_a_cost() is True

    def test_penalties_that_no_element_takes(self, graded):
        assert graded(one_question(), penalties=["20%", "35%"])._hints_have_a_cost() is False
        assert graded(one_question(hints=()), penalties=["20%"], by_order=True)._hints_have_a_cost() is False

    def test_by_order(self, graded):
        assert graded(one_question(), penalties=["20%"], by_order=True)._hints_have_a_cost() is True
        assert graded(one_question(), by_order=True)._hints_have_a_cost() is False

    @pytest.mark.parametrize('penalties', [[0], [0, 0], ["0%"], {"self": [0], "exo": ["0%"]}])
    def test_penalties_of_nothing(self, graded, penalties):
        assert graded(one_question(hints="gateway"), penalties=penalties)._hints_have_a_cost() is False

    def test_one_question_among_several_is_enough(self, graded):
        def body(self):
            self.question_text(title="One", description=two_levels(), hash="one")
            self.add_grade_element(title='a', max_grade=1, grade=1)
            self.question_text(title="Two", description=two_levels(), hash="two")
            self.add_grade_element(title='b', max_grade=1, grade=1, hints="two", hint_penalties=["50%"])
        grade = graded(body)
        assert sorted(grade._hint_costs()) == ['two'] and grade._hints_have_a_cost() is True

    @pytest.mark.parametrize('penalties', [{"exo": ["20%"]}, {"self": ["20%"]}])
    def test_in_one_kind_of_evaluation_alone(self, graded, penalties):
        """A penalty in the instructor's evaluation alone is a cost, and so is one in the
        self-evaluations alone."""
        assert graded(one_question(hints="gateway"), penalties=penalties)._hints_have_a_cost() is True

    def test_a_penalty_for_an_evaluation_the_element_is_not_graded_in(self, graded):
        element = one_question(hints="gateway", scope=params.SELF_EVAL_SCOPE)
        assert graded(element, penalties={"exo": ["20%"]})._hints_have_a_cost() is False
        assert graded(element, penalties={"self": ["20%"]})._hints_have_a_cost() is True

    def test_only_a_level_the_lab_does_not_offer_costs(self, graded):
        """A first level for nothing and a second one that costs: with ``max_hint_level = 1``
        the student can take nothing that costs."""
        grade = graded(one_question(hints="gateway"), penalties=["0%", "50%"])
        assert grade._hints_have_a_cost() is True
        grade._max_hint_level = 1
        grade.reset_before_grade()
        grade.grade()
        assert grade._hints_have_a_cost() is False

    def test_a_lab_that_ignores_its_hints(self, graded):
        grade = graded(one_question(hints="gateway", hint_penalties=[1]), penalties=["50%"], no_hints=True)
        assert grade._hints_have_a_cost() is False

    def test_what_no_point_can_be_taken_from(self, graded):
        assert graded(one_question(hints="gateway", grade=-1, max_grade=0), penalties=["50%"])._hints_have_a_cost() is False

        def plain(self):
            self.question_text(title="Plain", description="No hint.", hash="plain")
            self.add_grade_element(title='a', max_grade=4, grade=3, hints="plain")
        assert graded(plain, penalties=[1])._hints_have_a_cost() is False

    def test_a_lab_that_counts_the_hints_itself(self, graded):
        """``hints_used()`` in grade(), the way of before ``hint_penalties``: the grade follows
        the hints taken, so they cost."""
        def by_hand(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=4, grade=max(0, 4 - self.hints_used("gateway")))
        grade = graded(by_hand)
        assert grade._hint_costs() == {} and grade._hints_have_a_cost() is True
        assert graded(by_hand, {'gateway': 2})._hints_have_a_cost() is True

    def test_asked_again_at_each_pass(self, graded):
        """What a pass of grade() told is not carried into the next one."""
        calls = []

        def body(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=4, grade=4 if calls else 4 - self.hints_used("gateway"))
            calls.append(1)
        grade = graded(body)
        assert grade._hints_have_a_cost() is True
        grade.reset_before_grade()
        grade.grade()
        assert grade._hints_have_a_cost() is False

    def test_a_text_about_the_hints_is_not_a_cost(self, graded):
        def body(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=4, grade=4)
            self.set_hints_text("The hints are there to help you.")
        assert graded(body)._hints_have_a_cost() is False


# -- what the lab says, given to the grading object ------------------------------------------------

class TestSettings:
    def grade(self):
        return Grade0(net_scheme=SimpleNamespace(running_lab_name='x', instructor_texts=False))

    def test_a_grade_has_no_penalties_by_itself(self):
        grade = self.grade()
        assert (grade._hint_penalties, grade._hint_penalties_by_order, grade._no_hints) == (None, False, False)

    def test_a_lab_that_sets_nothing(self):
        assert utils.lab_hint_penalties(SimpleNamespace()) == (None, None)
        grade = self.grade()
        utils.set_hint_settings(grade, SimpleNamespace())
        assert (grade._hint_penalties, grade._hint_penalties_by_order, grade._no_hints) == (None, False, False)

    def test_the_attributes(self):
        module = SimpleNamespace(hint_penalties=["20%"], hint_penalties_by_order=True)
        assert utils.lab_hint_penalties(module) == (hp.parse(["20%"]), None)
        grade = self.grade()
        utils.set_hint_settings(grade, module)
        assert grade._hint_penalties == hp.parse(["20%"]) and grade._hint_penalties_by_order is True

    @pytest.mark.parametrize('value', [[], {}, {"self": []}, None])
    def test_penalties_that_are_free(self, value):
        assert utils.lab_hint_penalties(SimpleNamespace(hint_penalties=value)) == (None, None)

    def test_a_lab_that_ignores_its_hints(self):
        module = SimpleNamespace(hint_penalties=["20%"], no_hints=True)
        assert utils.lab_hint_penalties(module) == (None, None)
        grade = self.grade()
        utils.set_hint_settings(grade, module)
        assert grade._no_hints is True and grade._hint_penalties is None

    def test_an_attribute_that_cannot_be_read_makes_the_hints_free_and_says_so(self, capsys):
        module = SimpleNamespace(hint_penalties=["20%", 1])
        penalties, fault = utils.lab_hint_penalties(module)
        assert penalties is None
        assert fault == f"hint_penalties of the lab: {hp.fault(['20%', 1])}"
        grade = self.grade()
        capsys.readouterr()
        utils.set_hint_settings(grade, module)
        assert grade._hint_penalties is None
        said = capsys.readouterr().err
        assert fault in said and "the hints are counted as free" in said

    def test_nothing_is_said_of_an_attribute_that_can_be_read(self, capsys):
        capsys.readouterr()
        utils.set_hint_settings(self.grade(), SimpleNamespace(hint_penalties=["20%"]))
        assert capsys.readouterr().err == ''

    @pytest.mark.parametrize('value, read', [(True, True), (False, False), (1, True), (0, False), ('', False)])
    def test_the_link_by_order_is_a_truth(self, value, read):
        grade = self.grade()
        utils.set_hint_settings(grade, SimpleNamespace(hint_penalties_by_order=value))
        assert grade._hint_penalties_by_order is read

    def test_every_command_that_grades_gives_them(self):
        """One helper sets what the lab says of its hints: a command that sets `_no_hints`
        itself would grade without the penalties."""
        for name in ('eval.py', 're_eval.py', 'check_eval.py', 'hint.py'):
            source = (SOURCES / 'SRE' / 'command' / name).read_text(encoding='utf-8')
            assert 'set_hint_settings(grade, module_rvlab)' in source, name
            assert '_no_hints =' not in source, name
        library = (SOURCES / 'SRE' / 'lib_sre.py').read_text(encoding='utf-8')
        assert 'set_hint_settings(self, ' in library
        assert library.count('._no_hints = ') == 1          # the default of a new grade


# -- sre check -------------------------------------------------------------------------------------

def findings(body, graded, **kwargs):
    declared = kwargs.pop('declared', None)
    grade = graded(body, penalties=declared, by_order=kwargs.pop('by_order', False), total=False)
    return hint_penalty_findings(grade, declared=None if declared is None else hp.parse(declared), **kwargs)


class TestFindings:
    def test_a_lab_without_penalties_hears_nothing(self, graded):
        assert findings(one_question(), graded) == ([], [], [])
        assert findings(one_question(hints="gateway"), graded) == ([], [], [])

    def test_the_cost_of_each_level(self, graded):
        failures, notes, lines = findings(one_question(hints="gateway"), graded, declared=["20%", "35%"])
        assert (failures, notes) == ([], [])
        assert lines == ["hints of 'Gateway': level 1: -20% on 1 element(s); level 2: -35% on 1 element(s)"]

    def test_a_cost_per_scope(self, graded):
        lines = findings(one_question(hints="gateway"), graded, declared={"exo": [1, 2]})[2]
        assert lines == ["hints of 'Gateway': level 1: self free, exo -1 on 1 element(s); "
                         "level 2: self free, exo -2 on 1 element(s)"]

    def test_a_hash_that_is_no_question_fails(self, graded):
        failures = findings(one_question(hints="gone"), graded, declared=[1])[0]
        assert failures == ["grade element 'a': hints= names 'gone', which is the hash of no question"]
        # also in a lab without penalties: the name is wrong all the same
        assert findings(one_question(hints="gone"), graded)[0] == failures

    def test_a_question_without_hints_fails(self, graded):
        def body(self):
            self.question_text(title="Plain", description="No hint.", hash="plain")
            self.add_grade_element(title='a', max_grade=4, hints="plain")
        assert findings(body, graded, declared=[1])[0] == [
            "grade element 'a': hints= names the question 'Plain', which has no hint()"]

    def test_by_order_a_question_without_hints_is_no_failure(self, graded):
        def body(self):
            self.question_text(title="Plain", description="No hint.", hash="plain")
            self.add_grade_element(title='a', max_grade=4)
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='b', max_grade=4)
        failures, notes, lines = findings(body, graded, declared=[1, 2], by_order=True)
        assert (failures, notes) == ([], []) and len(lines) == 1

    def test_penalties_that_apply_to_nothing(self, graded):
        notes = findings(one_question(), graded, declared=[1])[1]
        assert notes == ["hint_penalties is set and the hints of no question count on a grade element "
                         "(add_grade_element(..., hints=), or hint_penalties_by_order = True): every hint is free"]

    def test_by_order_without_penalties(self, graded):
        notes = findings(one_question(), graded, by_order=True)[1]
        assert notes == ["hint_penalties_by_order = True without hint_penalties: every hint is free"]

    def test_a_list_shorter_than_the_levels(self, graded):
        notes = findings(one_question(hints="gateway"), graded, declared=["20%"])[1]
        assert notes == ["question 'Gateway': 2 levels of hints, and the penalties of 'a' have fewer values "
                         "(the last one holds for the levels beyond)"]

    def test_an_element_without_points(self, graded):
        notes = findings(one_question(hints="gateway", max_grade=0), graded, declared=[1, 2])[1]
        assert notes[0] == ("grade element 'a': it gives no points (max_grade 0), the hints cost nothing on it")

    def test_by_order_an_element_without_points_is_not_told(self, graded):
        """The element that takes points off, registered after the questions of a part: it
        names nothing itself, so there is nothing to tell its author."""
        def body(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=4)
            self.add_grade_element(title='late', max_grade=0, grade=-1)
        failures, notes, lines = findings(body, graded, declared=[1, 2], by_order=True)
        assert (failures, notes) == ([], [])
        assert lines == ["hints of 'Gateway': level 1: -1 on 1 element(s); level 2: -2 on 1 element(s)"]

    def test_a_level_that_costs_nothing_beside_one_that_costs(self, graded):
        lines = findings(one_question(hints="gateway"), graded, declared=[0, 1])[2]
        assert lines == ["hints of 'Gateway': level 1: free; level 2: -1 on 1 element(s)"]
        lines = findings(one_question(hints="gateway"), graded, declared={"self": [0, 1], "exo": [1, 2]})[2]
        assert lines == ["hints of 'Gateway': level 1: self free, exo -1 on 1 element(s); "
                         "level 2: self -1 on 1 element(s), exo -2 on 1 element(s)"]

    def test_questions_whose_hints_stay_free(self, graded):
        def body(self):
            self.question_text(title="One", description=two_levels(), hash="one")
            self.add_grade_element(title='a', max_grade=4, hints="one")
            self.question_text(title="Two", description=two_levels(), hash="two")
            self.question_text(title="Plain", description="No hint.", hash="plain")
        notes = findings(body, graded, declared=[1, 2])[1]
        assert notes == ["the hints of 1 question(s) are free while others cost (no grade element with penalties "
                         "takes them): 'Two'"]

    def test_a_lab_that_counts_the_hints_itself_as_well(self, graded):
        def body(self):
            self.question_text(title="Gateway", description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=4, grade=4 - self.hints_used("gateway"), hints="gateway")
        notes = findings(body, graded, declared=[1, 2])[1]
        assert notes == ["the lab counts the hints taken itself (hints_used()) and declares penalties: check that a "
                         "hint does not cost twice"]
        # a lab that counts them itself and declares nothing is the lab of before
        assert findings(body, graded) == ([], [], [])

    def test_penalties_in_a_lab_that_ignores_its_hints(self, graded):
        failures, notes, lines = findings(one_question(hints="gateway"), graded, declared=[1, 2], no_hints=True)
        assert (failures, lines) == ([], [])
        assert notes == ["hint_penalties in a lab that ignores its hints (no_hints = True): they cost nothing"]

    def test_the_title_of_a_question_in_the_language_of_the_lab(self, graded):
        def body(self):
            self.question_text(title={'en': 'Gateway', 'fr': 'Passerelle'}, description=two_levels(), hash="gateway")
            self.add_grade_element(title='a', max_grade=4, hints="gateway")
        assert findings(body, graded, declared=[1, 2], default_language='fr')[2][0].startswith(
            "hints of 'Passerelle': ")


class TestCheckCommand:
    @pytest.fixture
    def check(self, tmp_path, monkeypatch, mock_sre_args, capsys):
        monkeypatch.setattr(params, 'authorized_src_dir', [str(tmp_path)])
        mock_sre_args.state = None
        mock_sre_args.user = False

        def run(transform=lambda text: text, source=LAB):
            lab = tmp_path / 'lab.py'
            lab.write_text(transform(source.read_text()))
            mock_sre_args.path = str(lab)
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
        assert ("hints of 'Gateway': level 1: self -10% on 3 element(s), exo -20% on 4 element(s); "
                "level 2: self -20% on 3 element(s), exo -35% on 4 element(s); "
                "level 3: self -20% on 3 element(s), exo -50% on 4 element(s)") in said.out
        assert ("hints of 'Mask': level 1: self -10% on 1 element(s), -50% on 1 element(s), -1 on 1 element(s), "
                "exo -20% on 1 element(s), -50% on 1 element(s), -1 on 1 element(s)") in said.out
        assert "--  grade element 'penalty': it gives no points (max_grade 0), the hints cost nothing on it" in said.out
        assert "--  question 'Gateway': 3 levels of hints, and the penalties of 'gateway', 'both', 'instructor', 'zero'" in said.out
        assert "--  the hints of 1 question(s) are free while others cost" in said.out and "'Reading'" in said.out
        assert "ok  hint penalties: the hints of 2 question(s) cost points" in said.out
        assert "hint_penalties_by_order" not in said.out

    def test_the_lab_that_links_by_order(self, check):
        code, said = check(source=BY_ORDER_LAB)
        assert code == 0 and "All checks passed." in said.out and "FAIL" not in said.out
        assert "hints of 'First': level 1: -0.5 on 3 element(s); level 2: -1 on 3 element(s)" in said.out
        assert "hints of 'Second': level 1: -0.5 on 1 element(s)" in said.out
        assert "hints of 'Third': level 1: -0.5 on 1 element(s)" in said.out
        assert "'Fourth'" in said.out and "hints of 'Fourth'" not in said.out
        assert ("ok  hint penalties: the hints of 3 question(s) cost points (hint_penalties_by_order: a grade "
                "element takes the questions registered just before it)") in said.out

    def test_a_lab_without_penalties_hears_nothing(self, check):
        code, said = check(source=Path(__file__).parent / 'labs' / 'hints_test_lab.py')
        assert code == 0 and "hint penalties" not in said.out and "hint_penalties" not in said.out
        assert "hints of '" not in said.out

    @pytest.mark.parametrize('written, said_of_it', [
        ('"20%"', "'20%': a list of penalties is expected"),
        ('["20%", 1]', "['20%', 1]: percentages and points in one list"),
        ('{"all": [1]}', "'all': the scopes of a table of penalties"),
        ('[2, 1]', "[2, 1]: the penalty of a level is the whole penalty")])
    def test_penalties_that_cannot_be_read_fail(self, check, written, said_of_it):
        code, said = check(lambda text: text + f"\nhint_penalties = {written}\n")
        assert code == 1 and "All checks passed." not in said.out
        assert f"FAIL  hint_penalties: {said_of_it}" in said.out
        assert "the hint_penalties attribute of the lab does not give the" in said.err

    @pytest.mark.parametrize('written, shown', [('"yes"', "'yes'"), ('1', '1'), ('None', 'None')])
    def test_the_link_by_order_is_true_or_false(self, check, written, shown):
        code, said = check(lambda text: text + f"\nhint_penalties_by_order = {written}\n")
        assert code == 1 and "All checks passed." not in said.out
        assert f"FAIL  hint_penalties_by_order = {shown}: True or False is expected" in said.out
        assert "the hint_penalties_by_order attribute of the lab is not a boolean" in said.err

    def test_a_hash_that_is_no_question_fails(self, check):
        code, said = check(lambda text: text.replace('grade_part=part, hints="gateway")',
                                                     'grade_part=part, hints="gatewya")'))
        assert code == 1 and "All checks passed." not in said.out
        assert "FAIL  grade element 'gateway': hints= names 'gatewya', which is the hash of no question" in said.out

    def test_penalties_of_an_element_that_cannot_be_read_fail(self, check, capsys):
        """As any error of grade(): the check fails with the error of the lab."""
        with pytest.raises(ValueError) as error:
            check(lambda text: text.replace('hint_penalties=[1, 2])', 'hint_penalties=[2, 1])'))
        assert str(error.value).startswith("hint_penalties of the grade element 'mask': [2, 1]: the penalty of a "
                                           "level is the whole penalty")
        said = capsys.readouterr().out
        assert "FAIL  Grade() / grade() raised an exception" in said and "All checks passed." not in said

    def test_penalties_that_apply_to_nothing_are_a_remark(self, check):
        code, said = check(lambda text: text + '\nhint_penalties = ["10%"]\n',
                           source=Path(__file__).parent / 'labs' / 'hints_test_lab.py')
        assert code == 0 and "All checks passed." in said.out
        assert "--  hint_penalties is set and the hints of no question count on a grade element" in said.out
        assert "ok  hint penalties" not in said.out

    def test_the_lab_of_before_linked_by_order(self, check):
        """The lab of the hints tests counts its hints itself; with penalties and the link by
        order its first question costs on the element that follows it: the check says both."""
        code, said = check(lambda text: text + '\nhint_penalties = ["10%"]\nhint_penalties_by_order = True\n',
                           source=Path(__file__).parent / 'labs' / 'hints_test_lab.py')
        assert code == 0 and "All checks passed." in said.out
        assert "hints of 'Gateway': level 1: -10% on 1 element(s)" in said.out
        assert "--  the lab counts the hints taken itself (hints_used()) and declares penalties" in said.out

    def test_a_lab_that_ignores_its_hints(self, check):
        code, said = check(lambda text: text + "\nno_hints = True\n")
        assert code == 0 and "All checks passed." in said.out
        assert "--  hint_penalties in a lab that ignores its hints (no_hints = True): they cost nothing" in said.out
        assert "ok  hint penalties" not in said.out and "hints of 'Gateway'" not in said.out

    def test_the_check_computes_no_total(self):
        """The check registers the elements and reads how they are linked; the penalties are
        computed by an evaluation."""
        source = (SOURCES / 'SRE' / 'command' / 'check.py').read_text(encoding='utf-8')
        assert 'compute_total' not in source


class TestMathIsTheOneOfTheNotes:
    """The numbers a student is told (20 %, 35 %, 50 %; 0.5 point, 1 point), computed as the
    documentation says: the value of a level is the whole penalty once that level is taken."""

    @pytest.mark.parametrize('taken, value, removed', [(0, 0, 0), (1, 20, 0.6), (2, 35, 1.05), (3, 50, 1.5)])
    def test_percentages(self, taken, value, removed):
        assert hp.entry(hp.parse(["20%", "35%", "50%"])['exo'], [taken], 3) == stored('percent', value, removed)
        assert math.isclose(3 - removed, hp.after(3, removed))

    @pytest.mark.parametrize('taken, value', [(0, 0), (1, 0.5), (2, 1), (3, 1)])
    def test_points(self, taken, value):
        assert hp.entry(hp.parse([0.5, 1])['self'], [taken], 3) == stored('points', value, value)
