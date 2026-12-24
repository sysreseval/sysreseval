"""Tests of src/SRE/evaluation_table.py, the Qt-free model of the Evaluations table: the rows
of the GUI view (tests/test_gui_evaluations_view.py checks the same cells through Qt) and of
the web front-end.  ELEMENTS / PARTS are the fixtures of the GUI test."""
import json
from pathlib import Path

from SRE import evaluation_table as et
from SRE import params
from SRE.evaluation_table import (
    GRADE_FAIL_COLOR, GRADE_MEH_COLOR, GRADE_OK_COLOR, KIND_ELEMENT, KIND_MARK,
    KIND_PART_HEADER, KIND_PART_TOTAL, KIND_SEPARATOR, KIND_TOTAL, KIND_TOTAL_EXO,
    KIND_TOTAL_SELF, SEPARATOR_COLOR, TOTAL_COLOR, ZEBRA_COLOR, Cell, Row,
    build_evaluation_rows, grade_color, group_by_part, header_labels, hint_columns, rows_to_json,
)

VIEW_SOURCE = Path(__file__).parent.parent / 'src' / 'sysreseval' / 'view' / 'evaluations_view.py'

PARTS = [{'title': 'p1', 'description': 'Part one'}]
ELEMENTS = [
    {'title': 'plain', 'description': 'Plain element', 'grade': 3, 'max_grade': 4, 'grade_part': 'p1',
     'scope': params.BOTH_EVAL_SCOPE, 'bonus': False},
    {'title': 'extra', 'description': 'Extra element', 'grade': 2, 'max_grade': 2, 'grade_part': 'p1',
     'scope': params.BOTH_EVAL_SCOPE, 'bonus': True},
    {'title': 'legacy', 'description': 'Legacy element', 'grade': 1, 'max_grade': 1, 'grade_part': None,
     'scope': params.BOTH_EVAL_SCOPE},   # an element dict without the bonus key
]

FRENCH = {'Total for {part}': 'Total pour {part}', 'Total': 'Total', 'Mark': 'Note',
          'Bonus': 'Bonus', 'OK': 'OK', 'Element': 'Élément', 'Grade': 'Note',
          'Max grade': 'Note maximale', 'Scope': 'Portée'}


def identity(text):
    return text


def french(text):
    return FRENCH.get(text, text)


def build(elements=ELEMENTS, parts=PARTS, **kwargs):
    kwargs.setdefault('lang_priority', ['en'])
    kwargs.setdefault('translate', identity)
    return build_evaluation_rows(elements, parts, **kwargs)


def texts(rows):
    return [[c.text for c in r.cells] for r in rows]


def row(rows, label):
    return next(r for r in rows if r.cells[0].text == label)


class TestStudentTable:
    def test_bonus_in_the_max_column(self):
        rows = build(mark=20.0, maximum_mark=20)
        assert texts(rows) == [
            ['Part one'],
            ['Plain element', '3', '4'],
            ['Extra element', '2', '2 (Bonus)'],
            ['Total for Part one', '5', '4'],
            [''],
            ['Legacy element', '1', '1'],
            ['Total', '6', '5'],
            ['Mark', '20.0 / 20', ''],
        ]
        assert [r.kind for r in rows] == [KIND_PART_HEADER, KIND_ELEMENT, KIND_ELEMENT, KIND_PART_TOTAL,
                                          KIND_SEPARATOR, KIND_ELEMENT, KIND_TOTAL, KIND_MARK]

    def test_bonus_max_left_out_of_the_subtotal_and_the_total(self):
        rows = build()
        assert [c.text for c in row(rows, 'Total for Part one').cells] == ['Total for Part one', '5', '4']
        assert [c.text for c in row(rows, 'Total').cells] == ['Total', '6', '5']

    def test_bonus_only_part(self):
        bonus = [dict(ELEMENTS[1])]
        rows = build(bonus, PARTS)
        assert [c.text for c in row(rows, 'Total for Part one').cells] == ['Total for Part one', '2', '0']
        assert [c.text for c in row(rows, 'Total').cells] == ['Total', '2', '0']

    def test_mark_row(self):
        assert texts(build())[-1] == ['Total', '6', '5']          # no mark: no Mark row
        assert texts(build(mark=12.5))[-1] == ['Mark', '12.5', '']  # no maximum: the mark alone
        assert texts(build(mark=0, maximum_mark=20))[-1] == ['Mark', '0 / 20', '']

    def test_letter_grades_empty_the_total(self):
        letters = [dict(e, grade=None, max_grade=None, grade_letter=letter)
                   for e, letter in zip(ELEMENTS, ('OK', 'MEH', 'FAIL'))]
        rows = build(letters)
        assert texts(rows) == [
            ['Part one'],
            ['Plain element', 'OK', ''],
            ['Extra element', 'MEH', '(Bonus)'],
            [''],
            ['Legacy element', 'FAIL', ''],
            ['Total', '', ''],
        ]
        assert [c.color for c in row(rows, 'Plain element').cells] == [None, GRADE_OK_COLOR, None]
        assert [c.color for c in row(rows, 'Extra element').cells] == [ZEBRA_COLOR, GRADE_MEH_COLOR, ZEBRA_COLOR]
        assert [c.color for c in row(rows, 'Legacy element').cells] == [None, GRADE_FAIL_COLOR, None]

    def test_one_letter_among_numbers_empties_the_total(self):
        mixed = ELEMENTS[:2] + [dict(ELEMENTS[2], grade=None, max_grade=None, grade_letter='OK')]
        rows = build(mixed)
        assert [c.text for c in row(rows, 'Total for Part one').cells] == ['Total for Part one', '5', '4']
        assert [c.text for c in row(rows, 'Total').cells] == ['Total', '', '']

    def test_unknown_letter_is_shown_raw_without_color(self):
        rows = build([dict(ELEMENTS[0], grade=None, max_grade=None, grade_letter='XX')])
        assert [c.text for c in row(rows, 'Plain element').cells] == ['Plain element', 'XX', '']
        assert row(rows, 'Plain element').cells[1].color is None

    def test_translated_texts(self):
        rows = build(mark=20.0, maximum_mark=20, translate=french)
        assert [c.text for c in row(rows, 'Extra element').cells] == ['Extra element', '2', '2 (Bonus)']
        assert [c.text for c in row(rows, 'Total pour Part one').cells] == ['Total pour Part one', '5', '4']
        assert texts(rows)[-2:] == [['Total', '6', '5'], ['Note', '20.0 / 20', '']]
        letters = build([dict(ELEMENTS[0], grade=None, max_grade=None, grade_letter='OK')],
                        translate=lambda t: {'OK': 'Bien'}.get(t, t))
        assert [c.text for c in row(letters, 'Plain element').cells] == ['Plain element', 'Bien', '']

    def test_unknown_part_is_ungrouped(self):
        elements = ELEMENTS + [{'title': 'lost', 'description': 'Lost element', 'grade': 1, 'max_grade': 2,
                                'grade_part': 'no such part'}]
        rows = build(elements)
        assert texts(rows) == [
            ['Part one'],
            ['Plain element', '3', '4'],
            ['Extra element', '2', '2 (Bonus)'],
            ['Total for Part one', '5', '4'],
            [''],
            ['Legacy element', '1', '1'],
            ['Lost element', '1', '2'],
            ['Total', '7', '7'],
        ]

    def test_empty_part_and_no_trailing_separator(self):
        parts = [{'title': 'empty', 'description': 'Nothing'}, *PARTS, {'title': 'last', 'description': 'Last'}]
        rows = build(ELEMENTS[:2], parts)
        assert [r.kind for r in rows] == [KIND_PART_HEADER, KIND_ELEMENT, KIND_ELEMENT, KIND_PART_TOTAL,
                                          KIND_TOTAL]
        rows = build(ELEMENTS, parts)
        assert [r.kind for r in rows].count(KIND_SEPARATOR) == 1
        assert rows[-2].kind == KIND_ELEMENT       # the ungrouped elements come last, then Total

    def test_no_elements(self):
        assert texts(build([], PARTS)) == [['Total', '', '']]
        assert texts(build([], [], mark=0, maximum_mark=20)) == [['Total', '', ''], ['Mark', '0 / 20', '']]

    def test_part_without_numeric_grade_has_no_subtotal(self):
        letters = [dict(e, grade=None, max_grade=None, grade_letter='OK') for e in ELEMENTS[:2]]
        rows = build(letters + ELEMENTS[2:])
        assert [r.kind for r in rows] == [KIND_PART_HEADER, KIND_ELEMENT, KIND_ELEMENT, KIND_SEPARATOR,
                                          KIND_ELEMENT, KIND_TOTAL]

    def test_part_header_and_separator_rows(self):
        rows = build()
        header = rows[0]
        assert header.kind == KIND_PART_HEADER and header.span and header.bold
        assert header.cells == [Cell('Part one', TOTAL_COLOR, 'center')]
        separator = rows[4]
        assert separator.kind == KIND_SEPARATOR and separator.span and not separator.bold
        assert separator.cells == [Cell('', SEPARATOR_COLOR)]
        total = row(rows, 'Total')
        assert total.bold and not total.span
        assert [c.color for c in total.cells] == [TOTAL_COLOR] * 3

    def test_zebra_restarts_in_every_group(self):
        elements = [dict(ELEMENTS[0], title=f'e{i}', description=f'E{i}', bonus=False) for i in range(3)] + \
                   [dict(ELEMENTS[2], title=f'u{i}', description=f'U{i}') for i in range(2)]
        rows = build(elements)
        shades = [r.cells[0].color for r in rows if r.kind == KIND_ELEMENT]
        assert shades == [None, ZEBRA_COLOR, None, None, ZEBRA_COLOR]
        assert [c.color for c in row(rows, 'E1').cells] == [ZEBRA_COLOR, GRADE_MEH_COLOR, ZEBRA_COLOR]

    def test_colors(self):
        elements = [dict(ELEMENTS[2], title=t, description=t, grade=g, max_grade=m)
                    for t, g, m in (('full', 4, 4), ('partial', 2.5, 4), ('zero', 0, 4),
                                    ('penalty', 0, 0), ('penalised', -1, 0), ('nomax', 1, None),
                                    ('nograde', None, 3))]
        rows = build(elements, [])
        assert [(r.cells[0].text, r.cells[1].text, r.cells[2].text, r.cells[1].color)
                for r in rows if r.kind == KIND_ELEMENT] == [
            ('full', '4', '4', GRADE_OK_COLOR),
            ('partial', '2.5', '4', GRADE_MEH_COLOR),
            ('zero', '0', '4', GRADE_FAIL_COLOR),
            ('penalty', '0', '0', GRADE_OK_COLOR),
            ('penalised', '-1', '0', GRADE_FAIL_COLOR),
            ('nomax', '1', '', ZEBRA_COLOR),
            ('nograde', '', '3', None),
        ]
        assert [c.text for c in row(rows, 'Total').cells] == ['Total', '6.5', '15']

    def test_language_priority(self):
        parts = [{'title': 'p', 'description': {'en': 'Part', 'fr': 'Partie'}}]
        elements = [{'title': {'en': 'T', 'fr': 'Titre'}, 'description': '', 'grade': 1, 'max_grade': 1,
                     'grade_part': 'p'}]
        assert texts(build(elements, parts, lang_priority=['fr', 'en']))[:3] == [
            ['Partie'], ['Titre', '1', '1'], ['Total for Partie', '1', '1']]
        assert texts(build(elements, parts, lang_priority=['en']))[:3] == [
            ['Part'], ['T', '1', '1'], ['Total for Part', '1', '1']]
        assert texts(build(elements, parts, lang_priority=['de']))[0] == ['Part']   # first available


class TestDebugTable:
    def test_bonus_in_the_max_column(self):
        rows = build(debug=True, mark=20.0, maximum_mark=20)
        assert texts(rows) == [
            ['Part one'],
            ['Plain element', 'both', '3', '3', '4'],
            ['Extra element', 'both', '2', '2', '2 (Bonus)'],
            ['Total for Part one', '', '5', '5', '4'],
            [''],
            ['Legacy element', 'both', '1', '1', '1'],
            ['Total (self)', '', '6', '', '5'],
            ['Total (exo)', '', '', '6', '5'],
            ['Mark', '', '20.0 / 20', '', ''],
        ]
        assert [r.kind for r in rows[-3:]] == [KIND_TOTAL_SELF, KIND_TOTAL_EXO, KIND_MARK]

    def test_bonus_of_one_scope_only(self):
        elements = [dict(ELEMENTS[0]), dict(ELEMENTS[1], scope=params.SELF_EVAL_SCOPE)]
        rows = build(elements, debug=True)
        assert [c.text for c in row(rows, 'Extra element').cells] == ['Extra element', 'self', '2', '', '2 (Bonus)']
        assert [c.text for c in row(rows, 'Total for Part one').cells] == ['Total for Part one', '', '5', '3', '4']
        assert [c.text for c in row(rows, 'Total (self)').cells] == ['Total (self)', '', '5', '', '4']
        assert [c.text for c in row(rows, 'Total (exo)').cells] == ['Total (exo)', '', '', '3', '4']

    def test_subtotal_max_of_two_scopes(self):
        elements = [dict(ELEMENTS[0], scope=params.SELF_EVAL_SCOPE),
                    dict(ELEMENTS[2], grade_part='p1', scope=params.EXO_EVAL_SCOPE)]
        rows = build(elements, debug=True)
        assert [c.text for c in row(rows, 'Total for Part one').cells] == ['Total for Part one', '', '3', '1', '4 / 1']
        only_self = build(elements[:1], debug=True)
        assert [c.text for c in row(only_self, 'Total for Part one').cells] == ['Total for Part one', '', '3', '', '4']
        assert [c.text for c in row(only_self, 'Total (exo)').cells] == ['Total (exo)', '', '', '0', '0']

    def test_scope_cells_and_colors(self):
        elements = [dict(ELEMENTS[0], scope=params.SELF_EVAL_SCOPE),
                    dict(ELEMENTS[1], scope=params.EXO_EVAL_SCOPE, bonus=False),
                    dict(ELEMENTS[2], scope=None),       # a missing scope means both
                    dict(ELEMENTS[2], title='odd', description='Odd scope', scope=5)]
        rows = build(elements, debug=True)
        assert [c.text for c in row(rows, 'Plain element').cells] == ['Plain element', 'self', '3', '', '4']
        assert [c.color for c in row(rows, 'Plain element').cells] == [None, None, GRADE_MEH_COLOR, None, None]
        assert [c.text for c in row(rows, 'Extra element').cells] == ['Extra element', 'exo', '', '2', '2']
        assert [c.color for c in row(rows, 'Extra element').cells] == [ZEBRA_COLOR] * 3 + [GRADE_OK_COLOR, ZEBRA_COLOR]
        assert [c.text for c in row(rows, 'Legacy element').cells] == ['Legacy element', 'both', '1', '1', '1']
        assert [c.text for c in row(rows, 'Odd scope').cells] == ['Odd scope', '5', '1', '', '1']

    def test_no_elements(self):
        assert texts(build([], [], debug=True)) == [['Total (self)', '', '0', '', '0'],
                                                    ['Total (exo)', '', '', '0', '0']]

    def test_header_labels(self):
        assert header_labels(debug=True, translate=identity) == ['Element', 'Scope', 'self Grade',
                                                                 'exo Grade', 'Max grade']
        assert header_labels(debug=False, translate=identity) == ['Element', 'Grade', 'Max grade']
        assert header_labels(debug=False, translate=french) == ['Élément', 'Note', 'Note maximale']


class TestGradeColor:
    def test_letters(self):
        assert grade_color('OK', None, None) == GRADE_OK_COLOR
        assert grade_color('MEH', None, None) == GRADE_MEH_COLOR
        assert grade_color('FAIL', None, None) == GRADE_FAIL_COLOR
        assert grade_color('XX', 4, 4) is None     # the letter wins over the numbers

    def test_numbers(self):
        assert grade_color(None, 4, 4) == GRADE_OK_COLOR
        assert grade_color(None, 5, 4) == GRADE_OK_COLOR
        assert grade_color(None, 0, 0) == GRADE_OK_COLOR
        assert grade_color(None, 0.5, 4) == GRADE_MEH_COLOR
        assert grade_color(None, 0, 4) == GRADE_FAIL_COLOR
        assert grade_color(None, -1, 0) == GRADE_FAIL_COLOR
        assert grade_color(None, None, 4) is None
        assert grade_color(None, 4, None) is None


class TestGroupByPart:
    def test_order_and_unknown_parts(self):
        parts = [{'title': 'b'}, {'title': 'a'}]
        elements = [{'grade_part': 'a', 'title': '1'}, {'grade_part': None, 'title': '2'},
                    {'grade_part': 'b', 'title': '3'}, {'grade_part': 'zz', 'title': '4'}, {'title': '5'}]
        groups = group_by_part(elements, parts)
        assert [(p and p['title'], [e['title'] for e in items]) for p, items in groups] == [
            ('b', ['3']), ('a', ['1']), (None, ['2', '4', '5'])]

    def test_duplicate_part_title_keeps_the_first(self):
        parts = [{'title': 'p', 'description': 'First'}, {'title': 'p', 'description': 'Second'}]
        groups = group_by_part([{'grade_part': 'p', 'title': 'e'}], parts)
        assert [(p and p['description'], len(items)) for p, items in groups] == [('First', 1), (None, 0)]
        assert texts(build([{'grade_part': 'p', 'title': 'e', 'grade': 1, 'max_grade': 1}], parts)) == [
            ['First'], ['e', '1', '1'], ['Total for First', '1', '1'], ['Total', '1', '1']]


class TestJson:
    def test_rows_to_json(self):
        rows = build(debug=True, mark=20.0, maximum_mark=20)
        data = rows_to_json(rows)
        text = json.dumps(data)
        assert json.loads(text) == data
        assert data[0] == {'kind': 'part_header', 'bold': True, 'span': True, 'cells': [
            {'text': 'Part one', 'color': TOTAL_COLOR, 'align': 'center', 'role': 'total'}]}
        assert data[1] == {'kind': 'element', 'bold': False, 'span': False, 'cells': [
            {'text': 'Plain element', 'color': None, 'align': 'left', 'role': None},
            {'text': 'both', 'color': None, 'align': 'left', 'role': None},
            {'text': '3', 'color': GRADE_MEH_COLOR, 'align': 'left', 'role': 'meh'},
            {'text': '3', 'color': GRADE_MEH_COLOR, 'align': 'left', 'role': 'meh'},
            {'text': '4', 'color': None, 'align': 'left', 'role': None}]}
        rebuilt = [Row(d['kind'], [Cell(**c) for c in d['cells']], d['bold'], d['span']) for d in data]
        assert rebuilt == rows
        assert {d['kind'] for d in data} <= set(et.ROW_KINDS)


class TestRoles:
    """What the background of a cell says, for a front-end that draws the colours of its own
    theme: ``color`` stays the colour of the light theme, the one of before the themes."""

    ROLES = {GRADE_OK_COLOR: 'ok', GRADE_MEH_COLOR: 'meh', GRADE_FAIL_COLOR: 'fail',
             TOTAL_COLOR: 'total', ZEBRA_COLOR: 'zebra', SEPARATOR_COLOR: 'separator'}

    def test_one_role_per_colour(self):
        assert et.ROLE_OF_COLOR == self.ROLES
        assert len(set(self.ROLES)) == len(set(self.ROLES.values())) == 6

    def test_every_coloured_cell_of_a_table_has_the_role_of_its_colour(self):
        letters = [dict(e, grade=None, max_grade=None, grade_letter=letter)
                   for e, letter in zip(ELEMENTS, ('OK', 'MEH', 'FAIL'))]
        zero = [dict(ELEMENTS[0], grade=0), dict(ELEMENTS[0], title='second', grade=4)]
        seen = set()
        for rows in (build(debug=False, mark=10, maximum_mark=20), build(debug=True),
                     build(letters, PARTS), build(zero, PARTS), build(zero + ELEMENTS, PARTS)):
            for row in rows:
                for cell in row.cells:
                    assert cell.role == self.ROLES.get(cell.color), (row.kind, cell)
                    seen.add(cell.role)
        assert seen == set(self.ROLES.values()) | {None}

    def test_a_cell_without_colour_has_no_role_and_a_given_role_is_kept(self):
        assert Cell('x').role is None and Cell('x', '#123456').role is None
        assert Cell('x', GRADE_OK_COLOR).role == 'ok'
        assert Cell('x', GRADE_OK_COLOR, role='fail').role == 'fail'
        assert Cell('x', None, 'left', 'zebra').role == 'zebra'

    def test_the_colours_are_those_of_before_the_themes(self):
        assert (GRADE_OK_COLOR, GRADE_MEH_COLOR, GRADE_FAIL_COLOR, TOTAL_COLOR, ZEBRA_COLOR, SEPARATOR_COLOR) == (
            '#a8f0a8', '#f0e8a8', '#f0a8a8', '#dde8f5', '#f0f0f0', '#000000')


def stored(kind, value, removed):
    return {'kind': kind, 'value': value, 'points': removed}


SELF, EXO, BOTH = params.SELF_EVAL_SCOPE, params.EXO_EVAL_SCOPE, params.BOTH_EVAL_SCOPE
# grade elements of a lab whose hints cost points (SRE.hint_penalties): a percentage that differs
# with who evaluates, points, an element without a rule, one graded by the instructor alone, and
# a bonus whose question had no hint taken
HINTED = [
    {'title': 'a', 'description': 'A', 'grade': 4, 'max_grade': 4, 'grade_part': 'p1', 'scope': BOTH, 'bonus': False,
     'hint_penalty': {'self': stored('percent', 20, 0.8), 'exo': stored('percent', 35, 1.4)}},
    {'title': 'b', 'description': 'B', 'grade': 1.5, 'max_grade': 2, 'grade_part': 'p1', 'scope': BOTH, 'bonus': False,
     'hint_penalty': {'self': stored('points', 1, 1), 'exo': stored('points', 1, 1)}},
    {'title': 'c', 'description': 'C', 'grade': 2, 'max_grade': 2, 'grade_part': 'p1', 'scope': BOTH},
    {'title': 'd', 'description': 'D', 'grade': 2, 'max_grade': 2, 'grade_part': None, 'scope': EXO,
     'hint_penalty': {'exo': stored('percent', 35, 0.7)}},
    {'title': 'e', 'description': 'E', 'grade': 1, 'max_grade': 1, 'grade_part': None, 'scope': BOTH, 'bonus': True,
     'hint_penalty': {'self': stored('percent', 0, 0), 'exo': stored('percent', 0, 0)}},
]
# what a student is sent of them: the elements of the self-evaluations
OWN = [e for e in HINTED if e['scope'] & SELF]


def roles(rows):
    return [[c.role for c in r.cells] for r in rows]


class TestHintColumns:
    def test_which_tables_have_them(self):
        assert hint_columns(HINTED) and hint_columns(HINTED, scope=EXO) and hint_columns(HINTED, debug=True)
        assert not hint_columns(ELEMENTS) and not hint_columns(ELEMENTS, debug=True) and not hint_columns([])
        # a rule in one scope alone: the table of that scope, and the debug table
        exo_only = [HINTED[2], HINTED[3]]
        assert not hint_columns(exo_only) and not hint_columns(exo_only, scope=SELF)
        assert hint_columns(exo_only, scope=EXO) and hint_columns(exo_only, debug=True)
        # a rule while no hint is taken is a rule
        assert hint_columns([HINTED[4]])

    def test_the_header(self):
        assert header_labels(debug=False, translate=identity, hint_columns=True) == [
            'Element', 'Grade', 'Hints', 'Final grade', 'Max grade']
        assert header_labels(debug=True, translate=identity, hint_columns=True) == [
            'Element', 'Scope', 'self Grade', 'self Hints', 'self Final', 'exo Grade', 'exo Hints', 'exo Final',
            'Max grade']
        # without them, the headers of before
        assert header_labels(debug=False, translate=identity) == ['Element', 'Grade', 'Max grade']
        assert header_labels(debug=False, translate=identity, hint_columns=False) == ['Element', 'Grade', 'Max grade']
        assert header_labels(debug=True, translate=identity) == [
            'Element', 'Scope', 'self Grade', 'exo Grade', 'Max grade']

    def test_the_table_of_a_student(self):
        rows = build(OWN, mark=16.8, maximum_mark=20)
        assert texts(rows) == [
            ['Part one'],
            ['A', '4', '-20%', '3.2', '4'],
            ['B', '1.5', '-1', '0.5', '2'],
            ['C', '2', '', '2', '2'],
            ['Total for Part one', '7.5', '-1.8', '5.7', '8'],
            [''],
            ['E', '1', '', '1', '1 (Bonus)'],
            ['Total', '8.5', '-1.8', '6.7', '8'],
            ['Mark', '', '', '16.8 / 20', ''],
        ]
        assert [r.kind for r in rows] == [KIND_PART_HEADER, KIND_ELEMENT, KIND_ELEMENT, KIND_ELEMENT,
                                          KIND_PART_TOTAL, KIND_SEPARATOR, KIND_ELEMENT, KIND_TOTAL, KIND_MARK]

    def test_the_penalties_of_the_other_evaluations(self):
        """The table made from an archive reads the penalties of the instructor's evaluations."""
        assert texts(build(HINTED, scope=EXO, mark=10.4, maximum_mark=20)) == [
            ['Part one'],
            ['A', '4', '-35%', '2.6', '4'],
            ['B', '1.5', '-1', '0.5', '2'],
            ['C', '2', '', '2', '2'],
            ['Total for Part one', '7.5', '-2.4', '5.1', '8'],
            [''],
            ['D', '2', '-35%', '1.3', '2'],
            ['E', '1', '', '1', '1 (Bonus)'],
            ['Total', '10.5', '-3.1', '7.4', '10'],
            ['Mark', '', '', '10.4 / 20', ''],
        ]

    def test_the_final_grade_has_the_colour_of_what_is_left(self):
        rows = build(OWN)
        assert roles(rows)[1:4] == [[None, 'ok', None, 'meh', None],
                                    ['zebra', 'meh', 'zebra', 'meh', 'zebra'],
                                    [None, 'ok', None, 'ok', None]]
        # nothing left of the grade
        lost = [dict(HINTED[0], hint_penalty={'self': stored('percent', 100, 4)})]
        (element,) = [r for r in build(lost, []) if r.kind == KIND_ELEMENT]
        assert [c.text for c in element.cells] == ['A', '4', '-100%', '0', '4']
        assert [c.role for c in element.cells] == [None, 'ok', None, 'fail', None]

    def test_every_row_has_the_columns_of_the_header(self):
        for kwargs in ({}, {'scope': EXO}, {'debug': True}):
            debug = kwargs.get('debug', False)
            width = len(header_labels(debug=debug, translate=identity, hint_columns=True))
            for r in build(HINTED, mark=1, maximum_mark=20, **kwargs):
                assert r.span or len(r.cells) == width, (kwargs, r.kind)

    def test_the_debug_table(self):
        rows = build(HINTED, debug=True, mark=10.4, maximum_mark=20)
        assert texts(rows) == [
            ['Part one'],
            ['A', 'both', '4', '-20%', '3.2', '4', '-35%', '2.6', '4'],
            ['B', 'both', '1.5', '-1', '0.5', '1.5', '-1', '0.5', '2'],
            ['C', 'both', '2', '', '2', '2', '', '2', '2'],
            ['Total for Part one', '', '7.5', '-1.8', '5.7', '7.5', '-2.4', '5.1', '8'],
            [''],
            ['D', 'exo', '', '', '', '2', '-35%', '1.3', '2'],
            ['E', 'both', '1', '', '1', '1', '', '1', '1 (Bonus)'],
            ['Total (self)', '', '8.5', '-1.8', '6.7', '', '', '', '8'],
            ['Total (exo)', '', '', '', '', '10.5', '-3.1', '7.4', '10'],
            ['Mark', '', '', '', '10.4 / 20', '', '', '', ''],
        ]
        assert roles(rows)[1] == [None, None, 'ok', None, 'meh', 'ok', None, 'meh', None]
        # the scope an element is not graded in stays empty, in its three columns
        assert roles(rows)[6] == [None, None, None, None, None, 'ok', None, 'meh', None]

    def test_the_debug_table_of_a_rule_in_one_scope(self):
        rows = build([HINTED[2], HINTED[3]], [], debug=True)
        assert texts(rows) == [
            ['C', 'both', '2', '', '2', '2', '', '2', '2'],
            ['D', 'exo', '', '', '', '2', '-35%', '1.3', '2'],
            ['Total (self)', '', '2', '', '2', '', '', '', '2'],
            ['Total (exo)', '', '', '', '', '4', '-0.7', '3.3', '4'],
        ]

    def test_no_hint_taken(self):
        """The columns are there for a lab whose hints cost: the final grade is the grade."""
        untouched = [dict(e, hint_penalty={'self': stored('percent', 0, 0)}) for e in OWN[:2]]
        assert texts(build(untouched, [])) == [
            ['A', '4', '', '4', '4'], ['B', '1.5', '', '1.5', '2'], ['Total', '5.5', '', '5.5', '6']]

    def test_a_table_without_a_rule_is_the_one_of_before(self):
        """A penalty of the other scope, or one that cannot be read, adds no column."""
        plain = [{k: v for k, v in e.items() if k != 'hint_penalty'} for e in OWN]
        expected = texts(build(plain, mark=1, maximum_mark=20))
        assert all(len(row) in (1, 3) for row in expected)
        for penalty in (None, {}, 'x', {'exo': stored('percent', 35, 1.4)}, {'self': stored('other', 1, 1)},
                        {'self': {'kind': 'percent'}}):
            elements = [dict(e, hint_penalty=penalty) for e in plain]
            assert texts(build(elements, mark=1, maximum_mark=20)) == expected, penalty

    def test_letters_have_no_penalty_cell(self):
        """Letters carry no penalty (GradeElement.to_grade_letter()); a table that got them
        with one all the same shows the letters, and empty cells."""
        letters = [dict(e, grade=None, max_grade=None, grade_letter='OK') for e in OWN]
        assert texts(build(letters, [])) == [
            ['A', 'OK', '', '', ''], ['B', 'OK', '', '', ''], ['C', 'OK', '', '', ''], ['E', 'OK', '', '', '(Bonus)'],
            ['Total', '', '', '', '']]

    def test_a_letter_that_still_holds_a_number(self):
        """The cells of the hints go by what is shown: a letter has none, whatever the element
        holds beside it."""
        lettered = [dict(e, grade_letter='MEH') for e in OWN[:2]]
        assert texts(build(lettered, [])) == [
            ['A', 'MEH', '', '', ''], ['B', 'MEH', '', '', ''], ['Total', '', '', '', '']]

    def test_a_part_graded_by_the_instructor_alone(self):
        """Debug table: the part has no grade of a self-evaluation, so none of its three
        columns of that scope has a number, the final grade included."""
        rows = build([dict(HINTED[3], grade_part='p1'), dict(HINTED[0], grade_part=None)], debug=True)
        assert texts(rows)[:3] == [
            ['Part one'],
            ['D', 'exo', '', '', '', '2', '-35%', '1.3', '2'],
            ['Total for Part one', '', '', '', '', '2', '-0.7', '1.3', '2'],
        ]

    def test_a_part_without_a_number_has_no_total(self):
        for debug in (False, True):
            rows = build([dict(HINTED[2], grade=None, grade_part='p1'), dict(HINTED[0], grade_part=None)], debug=debug)
            assert [r.kind for r in rows][:3] == [KIND_PART_HEADER, KIND_ELEMENT, KIND_SEPARATOR]
            assert all(cell == '' for cell in texts(rows)[1][2 if debug else 1:-1])

    def test_a_sum_of_hundredths(self):
        """Three times a tenth is not 0.3 for a computer: what the hints removed, and the sum of
        the final grades, are written to the hundredth."""
        assert 0.1 + 0.1 + 0.1 != 0.3
        elements = [dict(HINTED[0], title=str(n), grade=1.5, hint_penalty={'self': stored('points', 0.1, 0.1)})
                    for n in range(3)]
        assert texts(build(elements, []))[-1] == ['Total', '4.5', '-0.3', '4.2', '12']
        assert texts(build(elements, [], debug=True))[-2] == ['Total (self)', '', '4.5', '-0.3', '4.2', '', '', '', '12']

    def test_the_translated_header(self):
        french = dict(FRENCH, **{'Hints': 'Indices', 'Final grade': 'Note finale'})
        assert header_labels(debug=False, translate=lambda text: french.get(text, text), hint_columns=True) == [
            'Élément', 'Note', 'Indices', 'Note finale', 'Note maximale']

    def test_the_json_of_a_row(self):
        (first,) = [r for r in rows_to_json(build(OWN[:1], [])) if r['kind'] == KIND_ELEMENT]
        assert [c['text'] for c in first['cells']] == ['A', '4', '-20%', '3.2', '4']
        assert [c.get('role') for c in first['cells']] == [None, 'ok', None, 'meh', None]


class TestTranslateContract:
    def test_only_known_texts_are_translated(self):
        asked = set()

        def record(text):
            asked.add(text)
            return text

        letters = [dict(e, grade=None, max_grade=None, grade_letter=letter)
                   for e, letter in zip(ELEMENTS, ('OK', 'MEH', 'FAIL'))]
        for debug in (False, True):
            build(ELEMENTS, PARTS, debug=debug, mark=1, maximum_mark=2, translate=record)
            build(letters, PARTS, debug=debug, translate=record)
            build(HINTED, PARTS, debug=debug, mark=1, maximum_mark=2, translate=record)
            header_labels(debug=debug, translate=record)
            header_labels(debug=debug, translate=record, hint_columns=True)
        assert asked == set(et.TEXTS)

    def test_the_texts_of_a_table_without_hint_columns_are_those_of_before(self):
        asked = set()

        def record(text):
            asked.add(text)
            return text
        for debug in (False, True):
            build(ELEMENTS, PARTS, debug=debug, mark=1, maximum_mark=2, translate=record)
            header_labels(debug=debug, translate=record)
        assert not asked & {'Hints', 'Final grade', 'self Hints', 'self Final', 'exo Hints', 'exo Final'}

    def test_the_qt_view_keeps_every_literal(self):
        """The Qt view translates through its own ``self.tr("...")`` literals, which
        pyside6-lupdate collects: every text of the model must be one of them."""
        source = VIEW_SOURCE.read_text()
        for text in et.TEXTS:
            assert f'self.tr("{text}")' in source, text

    def test_no_qt_import(self):
        source = (Path(__file__).parent.parent / 'src' / 'SRE' / 'evaluation_table.py').read_text()
        assert 'PySide6' not in source and 'sysreseval' not in source
