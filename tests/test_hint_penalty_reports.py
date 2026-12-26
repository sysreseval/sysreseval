"""The penalties of the hints in what is made from the archives: the record the web portal keeps
of an archive (`archive_summary`), `sre sheet`, `sre outline` and the reports of the web site
(`sre report`).  An archive of a lab whose hints cost points (`hint_penalties`) tells, per grade
element with a rule, what was removed in each scope; the reports read the penalties of the
evaluations by the instructor (the scope of the totals they show).  The reports of every other
archive are what they were.

The evaluation written below, with the penalties of an evaluation by the instructor:

    element    score   hints    final   max
    gateway    4       -35%     2.6     4       (part routing)
    mask       1.5     -1       0.5     2       (part routing)
    plain      2                2       2       (no rule)
    extra      1                1       1       (a bonus; a rule, no hint taken)
    own        3                                (graded in the self-evaluations alone)
    total      8.5     -2.4     6.1     8

The last class is about what such an archive tells of its evaluation without any hint (four
keys: a total and a mark per scope): two columns of the two spreadsheets, and nothing in the
PDF reports, which are given to the students.
"""
import datetime
import gettext
import io
import json
import zipfile
from pathlib import Path

import msgpack
import pytest
import zstandard as zstd

from archive_helpers import LAB, archive_name, rln
from SRE import params
from SRE.archive_summary import archive_record, lab_elements, raw_from_record, read_archive
from SRE.command import outline, report, sheet
from test_hint_reports import (FIRST, MASK, NO_KEY, SECOND, SHEET_HEADER, SUMMARY_HEADER, after, args,   # noqa: F401
                               cells, numbers, pdf_of, records_of, source_messages, tables)
from test_hint_reports import write as write_plain

SELF, EXO, BOTH = params.SELF_EVAL_SCOPE, params.EXO_EVAL_SCOPE, params.BOTH_EVAL_SCOPE
PARTS = [{'title': 'routing', 'description': {'en': 'Routing', 'fr': 'Routage'}}]


def stored(kind, value, removed):
    return {'kind': kind, 'value': value, 'points': removed}


def elements(gateway=35, mask=1, *, rules=True) -> list:
    """The grade elements of one evaluation: *gateway* percent removed from the first one in an
    evaluation by the instructor (20 in a self-evaluation when any), *mask* points from the
    second; without *rules*, those of a lab whose hints are free."""
    found = [
        {'title': 'gateway', 'description': {'en': 'Gateway', 'fr': 'Passerelle'}, 'grade': 4, 'max_grade': 4,
         'grade_part': 'routing', 'scope': BOTH, 'bonus': False,
         'hint_penalty': {'self': stored('percent', 20 if gateway else 0, 0.8 if gateway else 0),
                          'exo': stored('percent', gateway, round(4 * gateway / 100, 2))}},
        {'title': 'mask', 'description': 'Mask', 'grade': 1.5, 'max_grade': 2, 'grade_part': 'routing',
         'scope': BOTH, 'bonus': False,
         'hint_penalty': {'self': stored('points', mask, min(mask, 1.5)), 'exo': stored('points', mask, min(mask, 1.5))}},
        {'title': 'plain', 'description': 'Plain', 'grade': 2, 'max_grade': 2, 'grade_part': None, 'scope': BOTH,
         'bonus': False},
        {'title': 'extra', 'description': 'Extra', 'grade': 1, 'max_grade': 1, 'grade_part': None, 'scope': BOTH,
         'bonus': True, 'hint_penalty': {'self': stored('percent', 0, 0), 'exo': stored('percent', 0, 0)}},
        {'title': 'own', 'description': 'Own', 'grade': 3, 'max_grade': 3, 'grade_part': None, 'scope': SELF,
         'bonus': False, 'hint_penalty': {'self': stored('percent', 20, 0.6)}},
    ]
    if not rules:
        for element in found:
            element.pop('hint_penalty', None)
    return found


def write(root: Path, at: str, hints=NO_KEY, *, gateway=35, mask=1, rules=True, login='bob', lab=LAB,
          start='20260910100000', parts=PARTS, mark=True, without=None) -> str:
    """One archive of *login* evaluated at *at*, with the totals an evaluation computes: the
    grades less what the hints removed.  *without*: the keys that tell what the evaluation
    would have given without any hint, as they are."""
    listed = elements(gateway, mask, rules=rules)
    removed = (round(4 * gateway / 100, 2) + min(mask, 1.5)) if rules else 0
    total = round(8.5 - removed, 6)
    running = rln(start_ts=start, lab=lab, user=login)
    raw = {params.running_lab_name_keyword: running, params.eval_date_keyword: at,
           'answers': {params.login_keyword: login, params.hostname_keyword: 'hb'},
           'errors': [], 'grade_parts': parts, 'grade_list': listed,
           'total_grade_exo_eval': total, 'total_max_exo_eval': 8,
           'total_grade_self_eval': 9.7, 'total_max_self_eval': 11}
    if mark:
        raw.update({'mark_exo_eval': round(20 * total / 8, 1), 'maximum_mark': 20})
    if hints is not NO_KEY:
        raw[params.archive_hints_keyword] = hints
    raw.update(without or {})
    path = Path(root) / archive_name(running, at.replace('-', '').replace(':', '').replace('T', ''))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(zstd.ZstdCompressor().compress(msgpack.packb(raw, use_bin_type=True)))
    return str(path)


@pytest.fixture
def three(tmp_path):
    """bob's project evaluated three times: no hint, then two levels of the first question and
    the one of the second, then one level more (the best total is the first evaluation's)."""
    root = tmp_path / 'archives'
    write(root, '2026-09-10T10:01:00', [], gateway=0, mask=0)
    write(root, '2026-09-10T10:20:00', [FIRST, SECOND, MASK], gateway=35, mask=1)
    write(root, '2026-09-10T10:30:00', [FIRST, SECOND, MASK], gateway=50, mask=1)
    return root


@pytest.fixture
def one(tmp_path):
    """One evaluation, with hints taken: the one the docstring of this file shows."""
    root = tmp_path / 'one'
    write(root, '2026-09-10T10:20:00', [FIRST, SECOND, MASK])
    return root


# -- the record of an archive ----------------------------------------------------------------------

class TestRecord:
    def test_the_penalty_of_each_element(self, one):
        (path,) = sorted(one.glob('*.zst'))
        raw = read_archive(str(path))
        record = json.loads(json.dumps(archive_record(raw, str(path))))
        found = {e['title']: e.get('hint_penalty') for e in record['elements']}
        assert found == {
            'gateway': {'self': stored('percent', 20, 0.8), 'exo': stored('percent', 35, 1.4)},
            'mask': {'self': stored('points', 1, 1), 'exo': stored('points', 1, 1)},
            'plain': None,
            'extra': {'self': stored('percent', 0, 0), 'exo': stored('percent', 0, 0)},
            'own': {'self': stored('percent', 20, 0.6)},
        }
        # an element without a rule is the one of before: no key at all
        plain = next(e for e in record['elements'] if e['title'] == 'plain')
        assert 'hint_penalty' not in plain
        assert (record['grade'], record['max_grade'], record['mark']) == (6.1, 8, 15.2)

    def test_back_from_a_record(self, one):
        (path,) = sorted(one.glob('*.zst'))
        raw = read_archive(str(path))
        rebuilt = raw_from_record(json.loads(json.dumps(archive_record(raw, str(path)))))
        assert {e['title']: e.get('hint_penalty') for e in rebuilt['grade_list']} == {
            e['title']: e.get('hint_penalty') for e in elements()}
        assert sheet._record_of_raw(rebuilt)['hint_penalty'] == sheet._record_of_raw(raw)['hint_penalty'] == 2.4
        assert 'hint_penalty' not in next(e for e in rebuilt['grade_list'] if e['title'] == 'plain')

    def test_a_lab_whose_hints_are_free_has_the_record_of_before(self, tmp_path):
        path = write(tmp_path, '2026-09-10T10:20:00', [FIRST], rules=False)
        raw = read_archive(path)
        record = archive_record(raw, path)
        assert not any('hint_penalty' in e for e in record['elements'])
        assert not any('hint_penalty' in e for e in raw_from_record(json.loads(json.dumps(record)))['grade_list'])
        assert sheet._record_of_raw(raw)['hint_penalty'] is None

    def test_no_hint_taken_is_not_a_lab_whose_hints_are_free(self, tmp_path):
        """0 points removed under a rule, and no rule: a number and nothing."""
        none_taken = read_archive(write(tmp_path / 'a', '2026-09-10T10:20:00', [], gateway=0, mask=0))
        free = read_archive(write(tmp_path / 'b', '2026-09-10T10:20:00', [], rules=False))
        assert sheet._record_of_raw(none_taken)['hint_penalty'] == 0
        assert sheet._record_of_raw(free)['hint_penalty'] is None

    @pytest.mark.parametrize('penalty', ['junk', 7, [], {}, {'exo': 'x'}, {'exo': {'kind': 'other', 'value': 1, 'points': 1}},
                                         {'exo': {'kind': 'percent', 'value': '35', 'points': 1.4}},
                                         {'exo': {'kind': 'percent', 'value': 35}}, {'other': stored('percent', 35, 1.4)}])
    def test_what_is_no_penalty_is_left_out(self, tmp_path, penalty):
        path = write(tmp_path, '2026-09-10T10:20:00', [FIRST], rules=False)
        raw = read_archive(path)
        raw['grade_list'] = [dict(e, hint_penalty=penalty) for e in raw['grade_list']]
        assert not any('hint_penalty' in e for e in archive_record(raw, path)['elements'])
        assert sheet._record_of_raw(raw)['hint_penalty'] is None

    def test_one_scope_that_can_be_read_is_kept(self, tmp_path):
        path = write(tmp_path, '2026-09-10T10:20:00', [FIRST], rules=False)
        raw = read_archive(path)
        raw['grade_list'] = [dict(raw['grade_list'][0], hint_penalty={'self': 'x', 'exo': stored('percent', 35, 1.4),
                                                                      'more': 1})]
        (element,) = archive_record(raw, path)['elements']
        assert element['hint_penalty'] == {'exo': stored('percent', 35, 1.4)}

    def test_the_elements_of_the_lab_summary(self, one):
        """What the Watch page matches across the projects of a lab keeps the penalty too."""
        (path,) = sorted(one.glob('*.zst'))
        found, _parts = lab_elements(read_archive(str(path)), lang_priority=['en'])
        assert {e['label']: e.get('hint_penalty') for e in found} == {
            'Gateway': {'self': stored('percent', 20, 0.8), 'exo': stored('percent', 35, 1.4)},
            'Mask': {'self': stored('points', 1, 1), 'exo': stored('points', 1, 1)},
            'Plain': None, 'Extra': {'self': stored('percent', 0, 0), 'exo': stored('percent', 0, 0)}}


# -- sre sheet -------------------------------------------------------------------------------------

class TestSheet:
    def sheet_of(self, root, **options) -> dict:
        out = io.BytesIO()
        sheet.build_sheet(sheet._collect_archives(args(root, recursive=True)), out, **options)
        return tables(out.getvalue())

    def test_a_column_after_the_hints(self, three):
        main = self.sheet_of(three)[LAB]
        assert main[0] == (SHEET_HEADER[:7] + ['hints', 'hint_penalty'] + SHEET_HEADER[7:]
                           + ['gateway', 'mask', 'plain', 'extra'])
        assert [(row[5], row[7], row[8], row[9], row[10], row[11]) for row in main[1:]] == [
            ('2026-09-10T10:01:00', '0', '0', '8.5', '8', '21.2'),
            ('2026-09-10T10:20:00', '3', '2.4', '6.1', '8', '15.2'),
            ('2026-09-10T10:30:00', '3', '3', '5.5', '8', '13.8')]

    def test_the_columns_of_the_elements_keep_the_grade_obtained(self, three):
        main = self.sheet_of(three)[LAB]
        assert [row[13:] for row in main[1:]] == [['4', '1.5', '2', '1']] * 3

    def test_a_lab_whose_hints_are_free_has_the_sheet_of_before(self, tmp_path):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], rules=False)
        found = self.sheet_of(tmp_path)
        assert found[LAB][0][:9] == SHEET_HEADER[:7] + ['hints', 'total_grade']
        assert not any('hint_penalty' in row for table in found.values() for row in table)

    def test_a_lab_without_hints_has_the_sheet_of_before(self, tmp_path):
        write_plain(tmp_path, '2026-09-10T10:05:00', 3.0)
        found = self.sheet_of(tmp_path)
        assert found[LAB][0] == SHEET_HEADER + ['gateway']
        assert not any('hint_penalty' in row for table in found.values() for row in table)

    def test_an_archive_of_before_the_lab_declared_penalties(self, tmp_path):
        """One lab, an archive without a rule and one with: the column, and an empty cell."""
        write(tmp_path, '2026-09-10T10:05:00', [FIRST], rules=False)
        write(tmp_path, '2026-09-10T10:20:00', [FIRST, SECOND, MASK])
        main = self.sheet_of(tmp_path)[LAB]
        assert main[0][7:9] == ['hints', 'hint_penalty']
        assert [row[7:10] for row in main[1:]] == [['1', '', '8.5'], ['3', '2.4', '6.1']]

    def test_each_lab_by_itself(self, tmp_path):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST, SECOND, MASK])
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], rules=False, lab='lab@free.py')
        found = self.sheet_of(tmp_path)
        assert 'hint_penalty' in found[LAB][0] and 'hint_penalty' not in found['lab@free.py'][0]
        # the two other sheets of a lab have the columns of before
        assert found[f'Sessions {LAB}'][0] == ['login', 'hostname', 'max score', 'sum of maxima', 'gateway', 'mask',
                                               'plain', 'extra']
        assert found[f'Questions {LAB}'][0] == ['question', 'max_grade', 'maximum grade', 'average',
                                                'number of projects', 'projects grade 0']

    def test_the_best_score_of_a_session_counts_the_penalties(self, three):
        """`max score` is the best total, which counts them; the columns of the elements (and
        `sum of maxima`, a formula that adds them) the best grades obtained."""
        (row,) = self.sheet_of(three)[f'Sessions {LAB}'][1:]
        assert row[:3] == ['bob', 'hb', '8.5'] and row[4:] == ['4', '1.5', '2', '1']

    def test_a_session_whose_every_evaluation_had_hints(self, tmp_path):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST, SECOND, MASK])
        (row,) = self.sheet_of(tmp_path)[f'Sessions {LAB}'][1:]
        # the best total after the hints, beside the grades obtained
        assert row[2] == '6.1' and row[4:] == ['4', '1.5', '2', '1']

    def test_the_questions_sheet_reads_the_grades_obtained(self, three):
        rows = self.sheet_of(three)[f'Questions {LAB}']
        assert rows[1] == ['gateway', '4', '4', '4.0', '3', '0']
        assert rows[2] == ['mask', '2', '1.5', '1.5', '3', '0']


# -- sre outline -----------------------------------------------------------------------------------

def grade_table(cells: list, width: int, first='Element', mark='Mark') -> list:
    """The rows of the grade table of a report, from its header (whose first cell is *first*) to
    its *mark* row; the header row of a part is one cell."""
    rows, at = [], cells.index(first)
    while True:
        if cells[at] in ('Routing', 'Routage'):
            rows.append([cells[at]])
            at += 1
        elif cells[at] == mark and rows[1:]:
            rows.append(cells[at:at + 2])
            return rows
        else:
            rows.append(cells[at:at + width])
            at += width


class TestOutlinePdf:
    def test_the_two_columns_of_the_grade_table(self, one, tmp_path, cells):
        pdf_of(one, tmp_path / 'bob.pdf')
        assert grade_table(cells, 5) == [
            ['Element', 'Score', 'Hints', 'Final', 'Max'],
            ['Routing'],
            ['Gateway', '4', '-35%', '2.6', '4'],
            ['Mask', '1.5', '-1', '0.5', '2'],
            ['Total for Routing', '5.5', '-2.4', '3.1', '6'],
            ['Plain', '2', '', '2', '2'],
            ['Extra', '1', '', '1', '1 (Bonus)'],
            ['Total', '8.5', '-2.4', '6.1', '8'],
            ['Mark', '15.2 / 20'],
        ]
        # the element of the self-evaluations is not in a report
        assert 'Own' not in cells

    def test_the_best_evaluation_is_the_best_total_after_the_hints(self, three, tmp_path, cells):
        pdf_of(three, tmp_path / 'bob.pdf')
        assert grade_table(cells, 5)[2:] == [
            ['Gateway', '4', '', '4', '4'],
            ['Mask', '1.5', '', '1.5', '2'],
            ['Total for Routing', '5.5', '', '5.5', '6'],
            ['Plain', '2', '', '2', '2'],
            ['Extra', '1', '', '1', '1 (Bonus)'],
            ['Total', '8.5', '', '8.5', '8'],
            ['Mark', '21.2 / 20'],
        ]
        assert after(cells, 'Evaluation History', 16) == [
            'Evaluation Time', 'Hints', 'Score', 'Max',
            '10:01:00', '0', '8.5', '8', '10:20:00', '3', '6.1', '8', '10:30:00', '3', '5.5', '8']

    def test_without_parts(self, tmp_path, cells):
        write(tmp_path / 'a', '2026-09-10T10:20:00', [FIRST, SECOND, MASK], parts=[])
        pdf_of(tmp_path / 'a', tmp_path / 'bob.pdf')
        assert grade_table(cells, 5) == [
            ['Element', 'Score', 'Hints', 'Final', 'Max'],
            ['Gateway', '4', '-35%', '2.6', '4'], ['Mask', '1.5', '-1', '0.5', '2'],
            ['Plain', '2', '', '2', '2'], ['Extra', '1', '', '1', '1 (Bonus)'],
            ['Total', '8.5', '-2.4', '6.1', '8'], ['Mark', '15.2 / 20']]

    def test_the_bonus_word_before_the_label(self, one, tmp_path, cells):
        pdf_of(one, tmp_path / 'bob.pdf', bonus_in_prefix=True)
        assert ['Bonus: Extra', '1', '', '1', '1'] in grade_table(cells, 5)

    def test_in_french_and_in_german(self, one, tmp_path, cells):
        pdf_of(one, tmp_path / 'bob.pdf', lang='fr')
        table = grade_table(cells, 5, first='Élément', mark='Note')
        assert table[0] == ['Élément', 'Note', 'Indices', 'Finale', 'Max']
        assert table[2] == ['Passerelle', '4', '-35%', '2.6', '4']
        assert table[4] == ['Total pour Routage', '5.5', '-2.4', '3.1', '6']
        assert table[-2:] == [['Total', '8.5', '-2.4', '6.1', '8'], ['Note', '15.2 / 20']]
        cells.clear()
        pdf_of(one, tmp_path / 'bob-de.pdf', lang='de')
        table = grade_table(cells, 5, mark='Note')
        assert table[0] == ['Element', 'Punktzahl', 'Hinweise', 'Endpunkte', 'Max.']
        assert table[4] == ['Summe für Routing', '5.5', '-2.4', '3.1', '6']
        assert table[-2] == ['Summe', '8.5', '-2.4', '6.1', '8']

    def test_a_lab_whose_hints_are_free_has_the_table_of_before(self, tmp_path, cells):
        write(tmp_path / 'a', '2026-09-10T10:20:00', [FIRST], rules=False)
        pdf_of(tmp_path / 'a', tmp_path / 'bob.pdf')
        assert grade_table(cells, 3) == [
            ['Element', 'Score', 'Max'],
            ['Routing'],
            ['Gateway', '4', '4'], ['Mask', '1.5', '2'], ['Total for Routing', '5.5', '6'],
            ['Plain', '2', '2'], ['Extra', '1', '1 (Bonus)'],
            ['Total', '8.5', '8'], ['Mark', '21.2 / 20']]
        assert 'Final' not in cells

    def test_a_lab_without_hints_has_the_table_of_before(self, tmp_path, cells):
        write_plain(tmp_path / 'a', '2026-09-10T10:05:00', 3.0)
        pdf_of(tmp_path / 'a', tmp_path / 'bob.pdf')
        start = cells.index('Element')
        assert cells[start:start + 9] == ['Element', 'Score', 'Max', 'gateway', '3.0', '4.0', 'Total', '3.0', '4.0']
        assert 'Final' not in cells and 'Hints' not in cells

    def test_a_rule_of_the_self_evaluations_alone_adds_no_column(self, tmp_path, cells):
        root = tmp_path / 'a'
        path = Path(write(root, '2026-09-10T10:20:00', [FIRST], rules=False))
        raw = read_archive(str(path))
        raw['grade_list'] = [dict(e, hint_penalty={'self': stored('percent', 20, 0.8)}) for e in raw['grade_list']]
        path.write_bytes(zstd.ZstdCompressor().compress(msgpack.packb(raw, use_bin_type=True)))
        pdf_of(root, tmp_path / 'bob.pdf')
        assert grade_table(cells, 3)[0] == ['Element', 'Score', 'Max'] and 'Final' not in cells

    def test_an_evaluation_without_mark(self, tmp_path, cells):
        write(tmp_path / 'a', '2026-09-10T10:20:00', [FIRST, SECOND, MASK], mark=False)
        pdf_of(tmp_path / 'a', tmp_path / 'bob.pdf')
        start = cells.index('Total')
        assert cells[start:start + 5] == ['Total', '8.5', '-2.4', '6.1', '8'] and 'Mark' not in cells

    def test_the_columns_fill_the_width_of_the_page(self, one, tmp_path, monkeypatch):
        """The widths of the cells of each row of the grade table add up to the page: the
        label gives its room to the two columns."""
        rows: list = []

        class Recording(outline.SrePDF):
            def cell(self, w=None, h=None, text='', *a, **kw):
                rows.append((round(self.get_y(), 2), w, str(text)))
                return super().cell(w, h, text, *a, **kw)
        monkeypatch.setattr(outline, 'SrePDF', Recording)
        pdf_of(one, tmp_path / 'bob.pdf')
        first = next(i for i, (_, _, text) in enumerate(rows) if text == 'Element')
        last = next(i for i, (_, _, text) in enumerate(rows) if text == 'Mark')
        by_line: dict = {}
        for y, width, text in rows[first:last + 2]:
            by_line.setdefault(y, []).append(width)
        assert len(by_line) == 9
        assert {round(sum(widths), 3) for widths in by_line.values()} == {outline._PAGE_W}
        header = by_line[rows[first][0]]
        assert header[1:] == [18, 18, 18, 28]           # "1 (Bonus)" needs the wider Max column


class TestOutlineSummary:
    def summary_of(self, root, tmp_path, **options) -> list:
        out = tmp_path / 'summary.ods'
        outline.build_outline(outline._collect_archives(args(root, recursive=True)), pdf_dir=None,
                              summary_path=out, lang='en', **options)
        (rows,) = tables(out).values()
        return rows

    def test_a_column_after_the_hints(self, three, tmp_path):
        write(three, '2026-09-10T10:40:00', [FIRST, SECOND, MASK], login='alice')
        rows = self.summary_of(three, tmp_path)
        assert rows[0] == SUMMARY_HEADER + ['hints', 'hint_penalty']
        assert [(row[0], row[3], row[6], row[8], row[9]) for row in rows[1:]] == [
            ('alice', '6.1', '15.2', '3', '2.4'), ('bob', '8.5', '21.2', '0', '0')]

    def test_before_the_name_and_the_email(self, one, tmp_path):
        rows = self.summary_of(one, tmp_path, user_info={'bob': {'name': 'Bob B', 'email': 'bob@example.org'}})
        assert rows[0] == SUMMARY_HEADER + ['hints', 'hint_penalty', 'name', 'email']
        assert rows[1][8:] == ['3', '2.4', 'Bob B', 'bob@example.org']

    def test_a_lab_whose_hints_are_free_has_the_summary_of_before(self, tmp_path):
        write(tmp_path / 'a', '2026-09-10T10:20:00', [FIRST], rules=False)
        rows = self.summary_of(tmp_path / 'a', tmp_path)
        assert rows[0] == SUMMARY_HEADER + ['hints'] and len(rows[1]) == len(SUMMARY_HEADER) + 1

    def test_a_lab_whose_hints_are_free_beside_one_that_declares_penalties(self, one, tmp_path):
        write(one, '2026-09-10T10:20:00', [FIRST], rules=False, lab='lab@free.py', login='alice')
        rows = self.summary_of(one, tmp_path)
        assert rows[0][8:] == ['hints', 'hint_penalty']
        assert [(row[0], row[8], row[9]) for row in rows[1:]] == [('alice', '1', ''), ('bob', '3', '2.4')]

    @pytest.mark.parametrize('lang, names', [('fr', ['indices', 'pénalité_indices']),
                                             ('de', ['hinweise', 'hinweis_abzug'])])
    def test_the_name_of_the_column_is_translated(self, one, tmp_path, monkeypatch, lang, names):
        catalog = gettext.translation('sre', localedir=str(Path(__file__).parent.parent / 'locale'), languages=[lang])
        monkeypatch.setattr(outline, '_', catalog.gettext)
        assert self.summary_of(one, tmp_path)[0][-2:] == names


# -- the reports of the web site -------------------------------------------------------------------

class TestWebReports:
    def test_the_spreadsheet_of_the_records_is_the_one_of_the_files(self, three):
        from_files = io.BytesIO()
        sheet.build_sheet(sheet._collect_archives(args(three)), from_files, merge_hosts=True)
        got = tables(report.generate_report('sheet', records_of(three)))
        assert numbers(got) == numbers(tables(from_files.getvalue()))
        assert got[LAB][0][7:9] == ['hints', 'hint_penalty']
        assert [float(row[8]) for row in got[LAB][1:]] == [0, 2.4, 3]

    def test_the_summary_of_the_records_is_the_one_of_the_files(self, three, tmp_path):
        out = tmp_path / 'files.ods'
        outline.build_outline(outline._collect_archives(args(three)), pdf_dir=None, summary_path=out, merge_hosts=True)
        got = tables(report.generate_report('summary', records_of(three)))
        assert numbers(got) == numbers(tables(out))
        (rows,) = got.values()
        assert rows[0][-2:] == ['hints', 'hint_penalty'] and float(rows[1][-1]) == 0

    def test_the_pdf_of_the_records(self, one, cells):
        data = report.generate_report('outline', records_of(one), lang='en')
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            assert [name for name in z.namelist() if name.endswith('.pdf')] == ['bob__x.pdf']
        assert grade_table(cells, 5) == [
            ['Element', 'Score', 'Hints', 'Final', 'Max'],
            ['Routing'],
            ['Gateway', '4', '-35%', '2.6', '4'],
            ['Mask', '1.5', '-1', '0.5', '2'],
            ['Total for Routing', '5.5', '-2.4', '3.1', '6'],
            ['Plain', '2', '', '2', '2'],
            ['Extra', '1', '', '1', '1 (Bonus)'],
            ['Total', '8.5', '-2.4', '6.1', '8'],
            ['Mark', '15.2 / 20'],
        ]

    def test_light_records_have_no_penalty(self, three, cells):
        """The portal sends the evaluations that are not the best of their group without their
        elements: nothing fails, and the best one has its columns."""
        records = records_of(three)
        for record in records[1:]:
            for key in ('hints', 'elements', 'parts', 'errors'):
                record.pop(key, None)
        report.generate_report('outline', records, lang='en')
        assert grade_table(cells, 5)[0] == ['Element', 'Score', 'Hints', 'Final', 'Max']
        got = tables(report.generate_report('sheet', records))
        assert [row[8] for row in got[LAB][1:]] == ['0', '', '']


# -- what the evaluation would have given without any hint -----------------------------------------

def told(exo_total=8.5, exo_mark=19.9, self_total=11.5, self_mark=18.7) -> dict:
    """The four keys of an archive; figures that are nowhere else in the reports of this file,
    the total of the instructor's evaluations apart (8.5, the sum of the grades obtained)."""
    return {'total_grade_without_hints_self_eval': self_total, 'mark_without_hints_self_eval': self_mark,
            'total_grade_without_hints_exo_eval': exo_total, 'mark_without_hints_exo_eval': exo_mark}


SHEET_COLUMNS = ['total_grade_without_hints', 'mark_without_hints']
SUMMARY_COLUMNS = ['grade_without_hints', 'mark_without_hints']
#: the header of the main sheet of a lab whose hints cost points, up to the columns of the elements
COSTLY_SHEET_HEADER = SHEET_HEADER[:7] + ['hints', 'hint_penalty'] + SHEET_HEADER[7:]


def four(root: Path, telling=True) -> Path:
    """bob's three evaluations of the fixture ``three`` and alice's one evaluation of the same
    lab; with *telling*, each tells what it would have given without hints (another figure
    each time, to know which one a report shows)."""
    def keys(*figures):
        return told(*figures) if telling else None
    write(root, '2026-09-10T10:01:00', [], gateway=0, mask=0, without=keys(7.5, 17.9))
    write(root, '2026-09-10T10:20:00', [FIRST, SECOND, MASK], gateway=35, mask=1, without=keys(8.5, 19.9))
    write(root, '2026-09-10T10:30:00', [FIRST, SECOND, MASK], gateway=50, mask=1, without=keys(8.25, 19.4))
    write(root, '2026-09-10T10:40:00', [FIRST, SECOND, MASK], login='alice', without=keys(8, 18.8))
    return root


@pytest.fixture
def telling(tmp_path):
    """The four evaluations, each telling it."""
    return four(tmp_path / 'telling')


@pytest.fixture
def pdf_text(monkeypatch):
    """Every piece of text a report draws, in order (fpdf hands each one to normalize_text),
    and a creation date that makes two reports of the same content the same bytes."""
    pieces: list[str] = []

    class Recording(outline.SrePDF):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.set_creation_date(datetime.datetime(2026, 9, 10, 12, 0, tzinfo=datetime.timezone.utc))

        def normalize_text(self, text):
            pieces.append(str(text))
            return super().normalize_text(text)

    monkeypatch.setattr(outline, 'SrePDF', Recording)
    return pieces


class TestTheGradeWithoutHints:
    """`sre sheet` and `sre outline -o` show, for a lab one of whose archives tells it, the total
    and the mark the evaluation would have given without any hint (the instructor's scope, as
    their other totals).  The PDF reports show nothing of it."""

    def sheet_of(self, root, **options) -> dict:
        out = io.BytesIO()
        sheet.build_sheet(sheet._collect_archives(args(root, recursive=True)), out, **options)
        return tables(out.getvalue())

    def summary_of(self, root, tmp_path, **options) -> list:
        out = tmp_path / 'summary.ods'
        outline.build_outline(outline._collect_archives(args(root, recursive=True)), pdf_dir=None,
                              summary_path=out, lang='en', **options)
        (rows,) = tables(out).values()
        return rows

    # -- sre sheet -----------------------------------------------------------------------------

    def test_two_columns_of_the_sheet_after_the_marks(self, telling):
        main = self.sheet_of(telling)[LAB]
        assert main[0] == COSTLY_SHEET_HEADER + SHEET_COLUMNS + ['gateway', 'mask', 'plain', 'extra']
        at = len(COSTLY_SHEET_HEADER)
        assert [(row[0], row[5], row[9], row[11], row[at], row[at + 1]) for row in main[1:]] == [
            ('alice', '2026-09-10T10:40:00', '6.1', '15.2', '8', '18.8'),
            ('bob', '2026-09-10T10:01:00', '8.5', '21.2', '7.5', '17.9'),
            ('bob', '2026-09-10T10:20:00', '6.1', '15.2', '8.5', '19.9'),
            ('bob', '2026-09-10T10:30:00', '5.5', '13.8', '8.25', '19.4')]
        # the columns of the elements are where the header says
        assert [row[at + 2:] for row in main[1:]] == [['4', '1.5', '2', '1']] * 4

    def test_the_other_sheets_of_the_lab_are_those_of_before(self, telling, tmp_path):
        """The same evaluations without the four keys: the same Sessions and Questions sheets,
        and a main sheet that differs by the two columns alone."""
        with_them, before = self.sheet_of(telling), self.sheet_of(four(tmp_path / 'before', telling=False))
        assert sorted(with_them) == sorted(before) == sorted([LAB, f'Questions {LAB}', f'Sessions {LAB}'])
        assert with_them[f'Questions {LAB}'] == before[f'Questions {LAB}']
        assert with_them[f'Sessions {LAB}'] == before[f'Sessions {LAB}']
        at = len(COSTLY_SHEET_HEADER)
        assert [row[:at] + row[at + 2:] for row in with_them[LAB]] == before[LAB]

    def test_a_lab_whose_archives_do_not_tell_it_has_the_sheet_of_before(self, three, tmp_path):
        """Hints that cost, in archives written before the evaluations told it: no column."""
        main = self.sheet_of(three)[LAB]
        assert main[0] == COSTLY_SHEET_HEADER + ['gateway', 'mask', 'plain', 'extra']
        write(tmp_path / 'free', '2026-09-10T10:20:00', [FIRST], rules=False)
        write_plain(tmp_path / 'plain', '2026-09-10T10:05:00', 3.0)
        for root in (three, tmp_path / 'free', tmp_path / 'plain'):
            assert not any('without' in cell for table in self.sheet_of(root).values() for row in table
                           for cell in row)

    def test_an_archive_of_before_beside_one_that_tells_it(self, tmp_path):
        """One lab, an archive of before and one that tells it: the columns, and empty cells."""
        write(tmp_path, '2026-09-10T10:05:00', [FIRST, SECOND, MASK])
        write(tmp_path, '2026-09-10T10:20:00', [FIRST, SECOND, MASK], without=told())
        main = self.sheet_of(tmp_path)[LAB]
        at = len(COSTLY_SHEET_HEADER)
        assert main[0][at:at + 2] == SHEET_COLUMNS
        assert [row[at:at + 3] for row in main[1:]] == [['', '', '4'], ['8.5', '19.9', '4']]

    def test_each_lab_by_itself(self, tmp_path):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST, SECOND, MASK], without=told())
        write(tmp_path, '2026-09-10T10:20:00', [FIRST, SECOND, MASK], lab='lab@before.py')
        found = self.sheet_of(tmp_path)
        assert found[LAB][0][-6:-4] == SHEET_COLUMNS
        assert found['lab@before.py'][0] == COSTLY_SHEET_HEADER + ['gateway', 'mask', 'plain', 'extra']

    def test_the_scope_of_the_sheet_is_the_instructors(self, tmp_path):
        """Hints that cost in the self-evaluations alone: the sheet, whose totals are those of
        the instructor's evaluations, has no such column."""
        own = {key: value for key, value in told().items() if 'self' in key}
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=own)
        assert self.sheet_of(tmp_path)[LAB][0] == COSTLY_SHEET_HEADER + ['gateway', 'mask', 'plain', 'extra']

    @pytest.mark.parametrize('mark, cell', [('B', 'B'), (None, ''), (20, '20'), (0, '0')])
    def test_the_mark_of_a_lab_graded_in_letters_or_without_mark(self, tmp_path, mark, cell):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=told(8.5, mark))
        main = self.sheet_of(tmp_path)[LAB]
        at = len(COSTLY_SHEET_HEADER)
        assert main[1][at:at + 2] == ['8.5', cell]

    def test_a_total_of_zero_is_shown(self, tmp_path):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=told(0, 0))
        main = self.sheet_of(tmp_path)[LAB]
        at = len(COSTLY_SHEET_HEADER)
        assert main[0][at:at + 2] == SHEET_COLUMNS and main[1][at:at + 2] == ['0', '0']

    @pytest.mark.parametrize('lang, name', [('fr', 'note_sans_indices'), ('de', 'note_ohne_hinweise')])
    def test_the_name_of_the_mark_column_of_the_sheet_is_translated(self, telling, monkeypatch, lang, name):
        """As `mark` beside `total_grade`: the name of the total is the one of every language."""
        catalog = gettext.translation('sre', localedir=str(Path(__file__).parent.parent / 'locale'), languages=[lang])
        monkeypatch.setattr(sheet, '_', catalog.gettext)
        header = self.sheet_of(telling)[LAB][0]
        assert header[len(COSTLY_SHEET_HEADER):][:2] == ['total_grade_without_hints', name]

    # -- sre outline, the summary ----------------------------------------------------------------

    def test_two_columns_of_the_summary_after_the_penalty(self, telling, tmp_path):
        rows = self.summary_of(telling, tmp_path)
        assert rows[0] == SUMMARY_HEADER + ['hints', 'hint_penalty'] + SUMMARY_COLUMNS
        # of the best evaluation of each student: the best total after the hints
        assert [(row[0], row[3], row[4][11:], row[9], row[10], row[11]) for row in rows[1:]] == [
            ('alice', '6.1', '10:40:00', '2.4', '8', '18.8'), ('bob', '8.5', '10:01:00', '0', '7.5', '17.9')]

    def test_before_the_name_and_the_email(self, telling, tmp_path):
        rows = self.summary_of(telling, tmp_path, user_info={'bob': {'name': 'Bob B', 'email': 'bob@example.org'}})
        assert rows[0] == SUMMARY_HEADER + ['hints', 'hint_penalty'] + SUMMARY_COLUMNS + ['name', 'email']
        assert rows[2][8:] == ['0', '0', '7.5', '17.9', 'Bob B', 'bob@example.org']

    def test_the_rest_of_the_summary_is_the_one_of_before(self, telling, tmp_path):
        with_them = self.summary_of(telling, tmp_path)
        before = self.summary_of(four(tmp_path / 'before', telling=False), tmp_path)
        assert [row[:-2] for row in with_them] == before

    def test_a_summary_of_archives_that_do_not_tell_it_is_the_one_of_before(self, three, tmp_path):
        assert self.summary_of(three, tmp_path)[0] == SUMMARY_HEADER + ['hints', 'hint_penalty']
        write(tmp_path / 'free', '2026-09-10T10:20:00', [FIRST], rules=False)
        assert self.summary_of(tmp_path / 'free', tmp_path)[0] == SUMMARY_HEADER + ['hints']

    def test_a_lab_that_does_not_tell_it_beside_one_that_does(self, telling, tmp_path):
        write(telling, '2026-09-10T10:20:00', [FIRST, SECOND, MASK], lab='lab@before.py', login='carol')
        rows = self.summary_of(telling, tmp_path)
        assert rows[0][8:] == ['hints', 'hint_penalty'] + SUMMARY_COLUMNS
        assert [(row[0], row[9], row[10], row[11]) for row in rows[1:]] == [
            ('carol', '2.4', '', ''), ('alice', '2.4', '8', '18.8'), ('bob', '0', '7.5', '17.9')]

    def test_the_best_evaluation_alone_decides(self, tmp_path):
        """The columns are those of the rows the summary shows: a best evaluation of before,
        a later one that tells it: no column."""
        write(tmp_path, '2026-09-10T10:01:00', [], gateway=0, mask=0)
        write(tmp_path, '2026-09-10T10:20:00', [FIRST, SECOND, MASK], without=told())
        assert self.summary_of(tmp_path, tmp_path)[0] == SUMMARY_HEADER + ['hints', 'hint_penalty']

    def test_one_row_per_project_instance(self, telling, tmp_path):
        write(telling, '2026-09-10T11:05:00', [FIRST], gateway=20, mask=0, start='20260910110000',
              without=told(8.5, 20))
        rows = self.summary_of(telling, tmp_path, separate_instances=True)
        assert rows[0][-4:] == ['hints', 'hint_penalty'] + SUMMARY_COLUMNS
        assert [(row[0], row[3][11:], row[-2], row[-1]) for row in rows[1:]] == [
            ('alice', '10:00:00', '8', '18.8'), ('bob', '10:00:00', '7.5', '17.9'), ('bob', '11:00:00', '8.5', '20')]

    @pytest.mark.parametrize('mark, cell', [('B', 'B'), (None, ''), (20, '20')])
    def test_the_mark_of_the_summary_of_a_lab_graded_in_letters_or_without_mark(self, tmp_path, mark, cell):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=told(8.5, mark))
        assert self.summary_of(tmp_path, tmp_path)[1][-2:] == ['8.5', cell]

    @pytest.mark.parametrize('lang, names', [('fr', ['points_sans_indices', 'note_sans_indices']),
                                             ('de', ['punkte_ohne_hinweise', 'note_ohne_hinweise'])])
    def test_the_names_of_the_summary_columns_are_translated(self, telling, tmp_path, monkeypatch, lang, names):
        catalog = gettext.translation('sre', localedir=str(Path(__file__).parent.parent / 'locale'), languages=[lang])
        monkeypatch.setattr(outline, '_', catalog.gettext)
        assert self.summary_of(telling, tmp_path)[0][-2:] == names

    # -- the reports of the web site -------------------------------------------------------------

    def test_the_spreadsheet_of_the_records_is_the_one_of_the_files(self, telling):
        from_files = io.BytesIO()
        sheet.build_sheet(sheet._collect_archives(args(telling)), from_files, merge_hosts=True)
        got = tables(report.generate_report('sheet', records_of(telling)))
        assert numbers(got) == numbers(tables(from_files.getvalue()))
        at = len(COSTLY_SHEET_HEADER)
        assert got[LAB][0][at:at + 2] == SHEET_COLUMNS
        assert [(float(row[at]), float(row[at + 1])) for row in got[LAB][1:]] == [
            (8, 18.8), (7.5, 17.9), (8.5, 19.9), (8.25, 19.4)]

    def test_the_summary_of_the_records_is_the_one_of_the_files(self, telling, tmp_path):
        out = tmp_path / 'files.ods'
        outline.build_outline(outline._collect_archives(args(telling)), pdf_dir=None, summary_path=out,
                              merge_hosts=True)
        got = tables(report.generate_report('summary', records_of(telling)))
        assert numbers(got) == numbers(tables(out))
        (rows,) = got.values()
        assert rows[0][-2:] == SUMMARY_COLUMNS
        assert [(row[0], float(row[-2]), float(row[-1])) for row in rows[1:]] == [('alice', 8, 18.8), ('bob', 7.5, 17.9)]

    def test_light_records_give_the_same_summary(self, telling):
        """The portal sends the evaluations that are not the best of their group without their
        details: the columns come from the best ones, which are whole."""
        records = records_of(telling)
        whole = tables(report.generate_report('summary', records))
        best = {'2026-09-10T10:01:00', '2026-09-10T10:40:00'}
        for record in records:
            if record['eval_date'][:19] not in best:
                for key in ('hints', 'elements', 'parts', 'errors', 'grade_without_hints', 'mark_without_hints',
                            'self_grade_without_hints', 'self_mark_without_hints'):
                    record.pop(key, None)
        assert sum('grade_without_hints' in record for record in records) == 2
        assert tables(report.generate_report('summary', records)) == whole
        (rows,) = whole.values()
        assert rows[0][-2:] == SUMMARY_COLUMNS

    # -- the PDF reports -------------------------------------------------------------------------

    def one_evaluation(self, root, **options) -> Path:
        write(root, '2026-09-10T10:20:00', [FIRST, SECOND, MASK], **options)
        return root

    def test_the_pdf_report_is_the_one_of_an_archive_that_tells_nothing(self, tmp_path, pdf_text):
        """What a student is given holds none of it: the same pieces of text, and the same
        bytes, as the report of the same evaluation without the four keys."""
        texts, files = [], []
        for name, without in (('telling', told()), ('before', None)):
            out = tmp_path / f'{name}.pdf'
            del pdf_text[:]
            pdf_of(self.one_evaluation(tmp_path / name, without=without), out)
            texts.append(list(pdf_text))
            files.append(out.read_bytes())
        assert texts[0] == texts[1] and len(texts[0]) > 20 and 'Gateway' in texts[0]
        assert files[0] == files[1]
        # none of the figures that only these keys hold, nor a word about them
        drawn = '\n'.join(texts[0])
        assert '19.9' not in drawn and '18.7' not in drawn and '11.5' not in drawn
        assert 'ithout' not in drawn

    def test_two_reports_of_other_evaluations_do_differ(self, tmp_path, pdf_text):
        """The comparison above can tell two reports apart."""
        found = []
        for name, gateway in (('a', 35), ('b', 50)):
            out = tmp_path / f'{name}.pdf'
            del pdf_text[:]
            pdf_of(self.one_evaluation(tmp_path / name, gateway=gateway), out)
            found.append((list(pdf_text), out.read_bytes()))
        assert found[0][0] != found[1][0] and found[0][1] != found[1][1]

    @pytest.mark.parametrize('lang', ['fr', 'de'])
    def test_the_pdf_report_in_french_and_in_german(self, tmp_path, pdf_text, lang):
        found = []
        for name, without in (('telling', told()), ('before', None)):
            out = tmp_path / f'{name}.pdf'
            del pdf_text[:]
            pdf_of(self.one_evaluation(tmp_path / name, without=without), out, lang=lang)
            found.append((list(pdf_text), out.read_bytes()))
        assert found[0] == found[1]
        drawn = '\n'.join(found[0][0])
        assert '19.9' not in drawn and 'sans indices' not in drawn and 'ohne Hinweise' not in drawn

    def test_the_pdf_reports_of_the_web_site(self, tmp_path, pdf_text):
        """`sre report outline`: the same reports and manifest from records that tell it and
        from records that do not; its summary alone has the two columns."""
        archives = []
        for name, without in (('telling', told()), ('before', None)):
            del pdf_text[:]
            data = report.generate_report('outline', records_of(self.one_evaluation(tmp_path / name, without=without)),
                                          lang='en')
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                archives.append(({member: z.read(member) for member in z.namelist()}, list(pdf_text)))
        (telling_files, telling_text), (before_files, before_text) = archives
        assert telling_text == before_text and '19.9' not in '\n'.join(telling_text)
        assert sorted(telling_files) == sorted(before_files) and 'bob__x.pdf' in telling_files
        assert telling_files['bob__x.pdf'] == before_files['bob__x.pdf']
        (summary,) = [name for name in telling_files if name.endswith('.ods')]
        (rows,) = tables(telling_files[summary]).values()
        (before_rows,) = tables(before_files[summary]).values()
        assert rows[0] == before_rows[0] + SUMMARY_COLUMNS and rows[1] == before_rows[1] + ['8.5', '19.9']

    def test_the_manifest_of_the_reports_says_nothing_of_it(self, tmp_path):
        """The manifest the Moodle dialog reads (the mark put in the grade book) is unchanged."""
        found = []
        for name, without in (('telling', told()), ('before', None)):
            data = report.generate_report('outline', records_of(self.one_evaluation(tmp_path / name, without=without)),
                                          lang='en', manifest=True)
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                (member,) = [m for m in z.namelist() if m.endswith('.json')]
                found.append(z.read(member))
        assert found[0] == found[1] and b'without' not in found[0] and b'19.9' not in found[0]
