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
"""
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
          start='20260910100000', parts=PARTS, mark=True) -> str:
    """One archive of *login* evaluated at *at*, with the totals an evaluation computes: the
    grades less what the hints removed."""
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
