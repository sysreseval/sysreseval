"""The hints a student took, in what is made from the archives: the record the web portal keeps
of an archive (`archive_summary`), `sre sheet`, `sre outline` and the reports of the web site
(`sre report`).  An archive tells them under its `hints` key when its lab has hints (an empty list
when none was taken); the reports of every other archive are what they were."""
import io
import json
import types
import zipfile
from pathlib import Path

import msgpack
import pytest
import zstandard as zstd
from odf import teletype
from odf.opendocument import load as load_ods
from odf.table import Table, TableRow

from archive_helpers import LAB, archive_name, rln
from SRE import params
from SRE.archive_summary import archive_record, raw_from_record, read_archive
from SRE.command import outline, report, sheet

GATEWAY = {'en': 'Gateway', 'fr': 'Passerelle'}
FIRST = {'question': 'gateway', 'level': 1, 'at': '2026-09-10T10:02:00', 'title': GATEWAY, 'levels': 3}
SECOND = {'question': 'gateway', 'level': 2, 'at': '2026-09-10T10:12:30', 'title': GATEWAY, 'levels': 3}
MASK = {'question': 'mask', 'level': 1, 'at': '2026-09-10T10:13:00', 'title': 'Mask', 'levels': 1}
GONE = {'question': '0f3a9c', 'level': 1, 'at': '2026-09-10T10:14:00'}           # a question the lab lost
# taken in another project of the lab, and given to this one
ELSEWHERE = {'question': 'gateway', 'level': 2, 'at': '2026-09-10T09:40:00', 'from': rln(start_ts='20260910093000'),
             'title': GATEWAY, 'levels': 3}
NO_KEY = object()

SHEET_HEADER = ['login', 'fullname', 'email', 'hostname', 'project_start', 'eval_date', 'errors',
                'total_grade', 'total_max', 'mark', 'maximum_mark']
SUMMARY_HEADER = ['login', 'hostname', 'project', 'best_grade', 'best_grade_time', 'max_points', 'mark', 'maximum_mark']


@pytest.fixture(autouse=True)
def source_messages(monkeypatch):
    """The column names asserted below are the source ones wherever the tests run."""
    for module in (report, outline, sheet):
        monkeypatch.setattr(module, '_', lambda text: text)


def write(root: Path, at: str, grade: float, hints=NO_KEY, *, login='bob', lab=LAB, start='20260910100000') -> str:
    """One archive of *login* evaluated at *at* (ISO), with the hints taken by then."""
    running = rln(start_ts=start, lab=lab, user=login)
    raw = {params.running_lab_name_keyword: running, params.eval_date_keyword: at,
           'answers': {params.login_keyword: login, params.hostname_keyword: 'hb'},
           'errors': [], 'grade_parts': [],
           'grade_list': [{'title': 'gateway', 'description': '', 'grade': grade, 'max_grade': 4.0}],
           'total_grade_exo_eval': grade, 'total_max_exo_eval': 4.0}
    if hints is not NO_KEY:
        raw[params.archive_hints_keyword] = hints
    path = Path(root) / archive_name(running, at.replace('-', '').replace(':', '').replace('T', ''))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(zstd.ZstdCompressor().compress(msgpack.packb(raw, use_bin_type=True)))
    return str(path)


def args(*files, recursive=False):
    return types.SimpleNamespace(files=[str(f) for f in files], recursive=recursive)


def records_of(root: Path) -> list:
    """The records of every archive of *root* as the portal sends them (through JSON)."""
    found = [archive_record(read_archive(str(p)), str(p)) for p in sorted(Path(root).glob('*.zst'))]
    return json.loads(json.dumps(found, default=str))


def tables(data) -> dict:
    """``{table name: [[cell text, ...], ...]}`` of an ODS given as bytes or as a path."""
    doc = load_ods(io.BytesIO(data) if isinstance(data, bytes) else str(data))
    return {table.getAttribute('name'): [[teletype.extractText(c) for c in tr.childNodes]
                                         for tr in table.getElementsByType(TableRow)]
            for table in doc.spreadsheet.getElementsByType(Table)}


def numbers(found: dict) -> dict:
    """The tables with their numbers as numbers: a record of the portal gives 3 where the file
    has 3.0."""
    def value(text):
        try:
            return float(text)
        except ValueError:
            return text
    return {name: [[value(cell) for cell in row] for row in rows] for name, rows in found.items()}


@pytest.fixture
def three(tmp_path):
    """bob's project evaluated three times: no hint, one hint, then three (the best grade is the
    second evaluation's)."""
    root = tmp_path / 'archives'
    write(root, '2026-09-10T10:01:00', 1.0, [])
    write(root, '2026-09-10T10:05:00', 3.0, [FIRST])
    write(root, '2026-09-10T10:20:00', 2.0, [FIRST, SECOND, MASK])
    return root


# -- the record of an archive ----------------------------------------------------------------------

class TestRecord:
    def test_the_hints_of_an_archive(self, tmp_path):
        path = write(tmp_path, '2026-09-10T10:20:00', 2.0, [FIRST, SECOND, GONE])
        raw = read_archive(path)
        assert isinstance(raw['hints'], tuple)                  # as msgpack gives them to every reader
        record = archive_record(raw, path)
        assert record['hints'] == [FIRST, SECOND, GONE]
        through_json = json.loads(json.dumps(record))
        rebuilt = raw_from_record(through_json)
        assert rebuilt['hints'] == [FIRST, SECOND, GONE]
        assert sheet._record_of_raw(rebuilt)['hints'] == sheet._record_of_raw(raw)['hints'] == 3
        assert outline._record_of_raw(rebuilt)['hints'] == outline._record_of_raw(raw)['hints'] == [FIRST, SECOND, GONE]

    def test_the_project_a_hint_was_taken_in(self, tmp_path):
        """A hint taken in another project of the lab and given to this one names that project."""
        path = write(tmp_path, '2026-09-10T10:20:00', 2.0, [FIRST, ELSEWHERE])
        raw = read_archive(path)
        record = archive_record(raw, path)
        assert record['hints'] == [FIRST, ELSEWHERE] and 'from' not in record['hints'][0]
        rebuilt = raw_from_record(json.loads(json.dumps(record)))
        assert rebuilt['hints'] == [FIRST, ELSEWHERE]
        assert outline._record_of_raw(rebuilt)['hints'] == outline._record_of_raw(raw)['hints'] == [FIRST, ELSEWHERE]
        # a name that is none is left out, the hint stays
        raw = read_archive(write(tmp_path / 'b', '2026-09-10T10:20:00', 2.0, [dict(ELSEWHERE, **{'from': 7})]))
        assert archive_record(raw, 'x')['hints'] == [{k: v for k, v in ELSEWHERE.items() if k != 'from'}]

    def test_no_hint_taken_is_not_a_lab_without_hints(self, tmp_path):
        none_taken = read_archive(write(tmp_path / 'a', '2026-09-10T10:20:00', 2.0, []))
        no_hints = read_archive(write(tmp_path / 'b', '2026-09-10T10:20:00', 2.0))
        assert archive_record(none_taken, 'x')['hints'] == []
        assert raw_from_record(archive_record(none_taken, 'x'))['hints'] == []
        assert 'hints' not in archive_record(no_hints, 'x')
        assert 'hints' not in raw_from_record(archive_record(no_hints, 'x'))
        assert sheet._record_of_raw(none_taken)['hints'] == 0 and sheet._record_of_raw(no_hints)['hints'] is None
        assert outline._record_of_raw(none_taken)['hints'] == [] and outline._record_of_raw(no_hints)['hints'] is None

    @pytest.mark.parametrize('stored, kept', [
        ('junk', []), (7, []), (None, []), ({'question': 'q', 'level': 1}, []),
        (['junk', {'question': 'q'}, {'question': 'q', 'level': 0}, FIRST, {'question': 'q', 'level': '2'}], [FIRST]),
        ([{'question': 'q', 'level': 1, 'at': 5, 'title': ['x'], 'levels': 'many', 'more': 1}],
         [{'question': 'q', 'level': 1, 'at': ''}])])
    def test_what_is_no_hint_is_left_out(self, tmp_path, stored, kept):
        raw = read_archive(write(tmp_path, '2026-09-10T10:20:00', 2.0, stored))
        assert archive_record(raw, 'x')['hints'] == kept
        assert outline._record_of_raw(raw)['hints'] == kept and sheet._record_of_raw(raw)['hints'] == len(kept)

    def test_a_record_of_before_has_no_hints(self):
        """What the portal stored before the hints existed: nothing is invented."""
        record = {'running_lab_name': rln(), 'eval_date': '2026-09-10T10:20:00+02:00', 'grade': 2.0, 'max_grade': 4.0}
        assert 'hints' not in raw_from_record(record)


# -- sre sheet -------------------------------------------------------------------------------------

class TestSheet:
    def sheet_of(self, root, **options) -> dict:
        out = io.BytesIO()
        sheet.build_sheet(sheet._collect_archives(args(root, recursive=True)), out, **options)
        return tables(out.getvalue())

    def test_a_column_after_the_errors(self, three):
        main = self.sheet_of(three)[LAB]
        assert main[0] == SHEET_HEADER[:7] + ['hints'] + SHEET_HEADER[7:] + ['gateway']
        assert [(row[5], row[6], row[7], row[8]) for row in main[1:]] == [
            ('2026-09-10T10:01:00', '0', '0', '1.0'), ('2026-09-10T10:05:00', '0', '1', '3.0'),
            ('2026-09-10T10:20:00', '0', '3', '2.0')]

    def test_a_lab_without_hints_has_the_sheet_of_before(self, tmp_path):
        write(tmp_path, '2026-09-10T10:05:00', 3.0)
        found = self.sheet_of(tmp_path)
        assert found[LAB][0] == SHEET_HEADER + ['gateway']
        assert found[LAB][1][6:9] == ['0', '3.0', '4.0']
        assert not any('hints' in row for table in found.values() for row in table)

    def test_an_archive_of_before_the_lab_had_hints(self, tmp_path):
        """One lab, an archive without the key and one with it: the column, and an empty cell."""
        write(tmp_path, '2026-09-10T10:05:00', 3.0)
        write(tmp_path, '2026-09-10T10:20:00', 2.0, [FIRST])
        main = self.sheet_of(tmp_path)[LAB]
        assert main[0][7] == 'hints' and [row[7] for row in main[1:]] == ['', '1']

    def test_each_lab_by_itself(self, tmp_path):
        write(tmp_path, '2026-09-10T10:05:00', 3.0, [FIRST])
        write(tmp_path, '2026-09-10T10:05:00', 3.0, lab='lab@plain.py')
        found = self.sheet_of(tmp_path)
        assert 'hints' in found[LAB][0] and 'hints' not in found['lab@plain.py'][0]
        # the two other sheets of a lab do not change
        assert found[f'Sessions {LAB}'][0] == ['login', 'hostname', 'max score', 'sum of maxima', 'gateway']
        assert found[f'Questions {LAB}'][0][0] == 'question' and 'hints' not in found[f'Questions {LAB}'][0]


# -- sre outline -----------------------------------------------------------------------------------

@pytest.fixture
def cells(monkeypatch):
    """Every text handed to SrePDF.cell, in order."""
    texts: list[str] = []

    class Recording(outline.SrePDF):
        def cell(self, w=None, h=None, text='', *args, **kwargs):
            texts.append(str(text))
            return super().cell(w, h, text, *args, **kwargs)

    monkeypatch.setattr(outline, 'SrePDF', Recording)
    return texts


def pdf_of(root, out: Path, lang='en', **options) -> None:
    outline._make_pdf(outline._collect_archives(args(root, recursive=True)), out, forced_lang=lang, **options)
    assert out.read_bytes().startswith(b'%PDF')


def after(cells: list, text: str, count: int) -> list:
    start = cells.index(text)
    return cells[start + 1:start + 1 + count]


class TestOutlinePdf:
    def test_the_hints_of_the_best_evaluation(self, three, tmp_path, cells):
        pdf_of(three, tmp_path / 'bob.pdf')
        assert cells.count('Hints taken') == 1
        assert after(cells, 'Hints taken', 6) == ['Question', 'Level', 'Time', 'Gateway', '1 / 3', '10:02:00']
        # the two hints taken after the best evaluation are not its hints
        assert '2 / 3' not in cells and 'Mask' not in cells
        assert cells.index('Total') < cells.index('Hints taken') < cells.index('Evaluation History')

    def test_every_hint_of_it(self, tmp_path, cells):
        write(tmp_path / 'a', '2026-09-10T10:20:00', 2.0, [FIRST, SECOND, MASK, GONE])
        pdf_of(tmp_path / 'a', tmp_path / 'bob.pdf')
        assert after(cells, 'Hints taken', 15) == ['Question', 'Level', 'Time',
                                                    'Gateway', '1 / 3', '10:02:00', 'Gateway', '2 / 3', '10:12:30',
                                                    'Mask', '1 / 1', '10:13:00', '0f3a9c', '1', '10:14:00']

    def test_in_the_language_of_the_report(self, three, tmp_path, cells):
        pdf_of(three, tmp_path / 'bob.pdf', lang='fr')
        assert after(cells, 'Indices pris', 6) == ['Question', 'Niveau', 'Heure', 'Passerelle', '1 / 3', '10:02:00']
        assert 'Indices' in cells and 'Hints' not in cells
        cells.clear()
        pdf_of(three, tmp_path / 'bob-de.pdf', lang='de')
        assert after(cells, 'Genutzte Hinweise', 5) == ['Frage', 'Stufe', 'Zeit', 'Gateway', '1 / 3']
        assert 'Hinweise' in cells

    def test_no_hint_taken(self, tmp_path, cells):
        write(tmp_path / 'a', '2026-09-10T10:20:00', 2.0, [])
        pdf_of(tmp_path / 'a', tmp_path / 'bob.pdf')
        assert after(cells, 'Hints taken', 1) == ['(no hint taken)'] and 'Question' not in cells
        cells.clear()
        pdf_of(tmp_path / 'a', tmp_path / 'bob-fr.pdf', lang='fr')
        assert after(cells, 'Indices pris', 1) == ['(aucun indice pris)']

    def test_a_lab_without_hints_has_the_report_of_before(self, tmp_path, cells):
        write(tmp_path / 'a', '2026-09-10T10:05:00', 3.0)
        write(tmp_path / 'a', '2026-09-10T10:20:00', 2.0)
        pdf_of(tmp_path / 'a', tmp_path / 'bob.pdf')
        assert not {'Hints taken', 'Hints', 'Question', 'Level', '(no hint taken)'} & set(cells)
        assert after(cells, 'Evaluation History', 3) == ['Evaluation Time', 'Score', 'Max']

    def test_a_hint_of_another_day_shows_its_day(self, tmp_path, cells):
        """A hint taken the day before the one evaluation: its time alone would read as today's."""
        before = dict(FIRST, at='2026-09-09T23:50:00')
        write(tmp_path / 'a', '2026-09-10T10:20:00', 2.0, [before, SECOND])
        pdf_of(tmp_path / 'a', tmp_path / 'bob.pdf')
        assert after(cells, 'Hints taken', 9)[3:] == ['Gateway', '1 / 3', '2026-09-09 23:50:00',
                                                      'Gateway', '2 / 3', '2026-09-10 10:12:30']

    def test_a_hint_taken_in_another_project_is_marked(self, tmp_path, cells):
        write(tmp_path / 'a', '2026-09-10T10:20:00', 2.0, [FIRST, ELSEWHERE, MASK])
        pdf_of(tmp_path / 'a', tmp_path / 'bob.pdf')
        assert after(cells, 'Hints taken', 13) == [
            'Question', 'Level', 'Time', 'Gateway', '1 / 3', '10:02:00', 'Gateway', '2 / 3', '09:40:00 *',
            'Mask', '1 / 1', '10:13:00', '* taken in another project of this lab']
        assert cells.count('* taken in another project of this lab') == 1
        cells.clear()
        pdf_of(tmp_path / 'a', tmp_path / 'bob-fr.pdf', lang='fr')
        assert '09:40:00 *' in cells and '* pris dans un autre projet de ce lab' in cells
        cells.clear()
        pdf_of(tmp_path / 'a', tmp_path / 'bob-de.pdf', lang='de')
        assert '* in einem anderen Projekt dieses Labors genutzt' in cells

    def test_no_mark_without_such_a_hint(self, three, tmp_path, cells):
        pdf_of(three, tmp_path / 'bob.pdf')
        assert not any('*' in text for text in cells)

    def test_a_marked_hint_without_a_time(self, tmp_path, cells):
        write(tmp_path / 'a', '2026-09-10T10:20:00', 2.0, [{'question': 'q', 'level': 1, 'from': 'p'}])
        pdf_of(tmp_path / 'a', tmp_path / 'bob.pdf')
        assert after(cells, 'Hints taken', 7)[3:] == ['q', '1', ' *', '* taken in another project of this lab']

    def test_a_hint_without_a_time(self, tmp_path, cells):
        write(tmp_path / 'a', '2026-09-10T10:20:00', 2.0, [{'question': 'q', 'level': 1}])
        pdf_of(tmp_path / 'a', tmp_path / 'bob.pdf')
        assert after(cells, 'Hints taken', 6)[3:] == ['q', '1', '']

    def test_the_history_counts_them(self, three, tmp_path, cells):
        pdf_of(three, tmp_path / 'bob.pdf')
        assert after(cells, 'Evaluation History', 16) == [
            'Evaluation Time', 'Hints', 'Score', 'Max',
            '10:01:00', '0', '1.0', '4.0', '10:05:00', '1', '3.0', '4.0', '10:20:00', '3', '2.0', '4.0']

    def test_evaluations_are_merged_only_with_the_same_hints(self, tmp_path, cells):
        root = tmp_path / 'a'
        write(root, '2026-09-10T10:01:00', 3.0, [])
        write(root, '2026-09-10T10:02:00', 3.0, [])
        write(root, '2026-09-10T10:03:00', 3.0, [FIRST])          # the same grade, one hint more
        write(root, '2026-09-10T10:04:00', 3.0, [FIRST])
        pdf_of(root, tmp_path / 'bob.pdf')
        assert after(cells, 'Evaluation History', 12)[4:] == [
            '10:01:00 - 10:02:00 (2 evaluations)', '0', '3.0', '4.0',
            '10:03:00 - 10:04:00 (2 evaluations)', '1', '3.0', '4.0']

    def test_an_evaluation_of_before_the_lab_had_hints(self, tmp_path, cells):
        root = tmp_path / 'a'
        write(root, '2026-09-10T10:01:00', 3.0)
        write(root, '2026-09-10T10:02:00', 3.0, [])
        pdf_of(root, tmp_path / 'bob.pdf')
        # the best evaluation is the earliest of the two: it tells no hints, the history does
        assert 'Hints taken' not in cells
        assert after(cells, 'Evaluation History', 12)[4:] == ['10:01:00', '', '3.0', '4.0', '10:02:00', '0', '3.0', '4.0']

    def test_without_the_history(self, three, tmp_path, cells):
        pdf_of(three, tmp_path / 'bob.pdf', no_timeline=True)
        assert 'Hints taken' in cells and 'Hints' not in cells and 'Evaluation History' not in cells

    def test_beside_the_remaining_time(self, tmp_path, cells, monkeypatch):
        root = tmp_path / 'a'
        write(root, '2026-09-10T10:01:00', 3.0, [FIRST])
        records = outline._collect_archives(args(root))
        records[0]['exam_time_remaining'] = 600
        outline._make_pdf(records, tmp_path / 'bob.pdf', forced_lang='en', show_remaining=True)
        assert after(cells, 'Evaluation History', 5) == ['Evaluation Time', 'Time Remaining', 'Hints', 'Score', 'Max']


class TestOutlineSummary:
    def summary_of(self, root, tmp_path, **options) -> list:
        out = tmp_path / 'summary.ods'
        outline.build_outline(outline._collect_archives(args(root, recursive=True)), pdf_dir=None,
                              summary_path=out, lang='en', **options)
        (rows,) = tables(out).values()
        return rows

    def test_a_column_with_the_hints_of_the_best_evaluation(self, three, tmp_path):
        write(three, '2026-09-10T10:30:00', 4.0, [], login='alice')
        rows = self.summary_of(three, tmp_path)
        assert rows[0] == SUMMARY_HEADER + ['hints']
        assert [(row[0], row[3], row[8]) for row in rows[1:]] == [('alice', '4.0', '0'), ('bob', '3.0', '1')]

    def test_before_the_name_and_the_email(self, three, tmp_path):
        rows = self.summary_of(three, tmp_path, user_info={'bob': {'name': 'Bob B', 'email': 'bob@example.org'}})
        assert rows[0] == SUMMARY_HEADER + ['hints', 'name', 'email']
        assert rows[1][8:] == ['1', 'Bob B', 'bob@example.org']

    def test_a_lab_without_hints_has_the_summary_of_before(self, tmp_path):
        write(tmp_path / 'a', '2026-09-10T10:05:00', 3.0)
        rows = self.summary_of(tmp_path / 'a', tmp_path)
        assert rows[0] == SUMMARY_HEADER and len(rows[1]) == len(SUMMARY_HEADER)

    def test_a_lab_without_hints_beside_one_that_has(self, three, tmp_path):
        write(three, '2026-09-10T10:05:00', 3.0, lab='lab@plain.py', login='alice')
        rows = self.summary_of(three, tmp_path)
        assert rows[0][8] == 'hints'
        assert [(row[0], row[8]) for row in rows[1:]] == [('alice', ''), ('bob', '1')]


# -- the reports of the web site -------------------------------------------------------------------

class TestWebReports:
    def test_the_spreadsheet_of_the_records_is_the_one_of_the_files(self, three):
        from_files = io.BytesIO()
        sheet.build_sheet(sheet._collect_archives(args(three)), from_files, merge_hosts=True)
        got = tables(report.generate_report('sheet', records_of(three)))
        assert numbers(got) == numbers(tables(from_files.getvalue()))
        assert got[LAB][0][7] == 'hints' and [row[7] for row in got[LAB][1:]] == ['0', '1', '3']

    def test_the_summary_of_the_records_is_the_one_of_the_files(self, three, tmp_path):
        out = tmp_path / 'files.ods'
        outline.build_outline(outline._collect_archives(args(three)), pdf_dir=None, summary_path=out, merge_hosts=True)
        got = tables(report.generate_report('summary', records_of(three)))
        assert numbers(got) == numbers(tables(out))
        (rows,) = got.values()
        assert rows[0][-1] == 'hints' and rows[1][-1] == '1'

    def test_the_pdf_of_the_records(self, three, cells):
        data = report.generate_report('outline', records_of(three), lang='en')
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            assert [name for name in z.namelist() if name.endswith('.pdf')] == ['bob__x.pdf']
        assert after(cells, 'Hints taken', 6) == ['Question', 'Level', 'Time', 'Gateway', '1 / 3', '10:02:00']
        assert after(cells, 'Evaluation History', 4) == ['Evaluation Time', 'Hints', 'Score', 'Max']

    def test_light_records_have_no_hints(self, three, cells):
        """The portal sends the evaluations that are not the best of their group without their
        details: their cell of the history is empty, nothing fails."""
        records = records_of(three)
        for record in (records[0], records[2]):
            for key in ('hints', 'elements', 'parts', 'errors'):
                record.pop(key, None)
        report.generate_report('outline', records, lang='en')
        assert after(cells, 'Hints taken', 6)[3:] == ['Gateway', '1 / 3', '10:02:00']
        assert after(cells, 'Evaluation History', 16)[4:] == [
            '10:01:00', '', '1', '4', '10:05:00', '1', '3', '4', '10:20:00', '', '2', '4']
