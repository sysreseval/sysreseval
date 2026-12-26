"""The parameters the script of a lab adjusted when a project started (`adjust_parameters`), in
what is made from the archives: `sre sheet`, the summary of `sre outline` and the reports of the
web site (`sre report`).  An archive of such a project has the key `adjusted_parameters`
(``{attributes, flavor, script}``); the two spreadsheets show it in one column, as one line of
text, for a lab one of whose rows has it.  The spreadsheets of every other lab are what they
were, and no PDF report shows anything of it: the reports are given to the students.

The archives are those of `test_hint_penalty_reports.py` (a lab whose hints cost points), with
the key added: bob's project started with one table, alice's with another one and a flavor.
"""
import gettext
import io
import json
import zipfile
from pathlib import Path

import pytest

from archive_helpers import LAB
from SRE import params
from SRE.command import outline, report, sheet
from test_hint_penalty_reports import (COSTLY_SHEET_HEADER, SHEET_COLUMNS, SUMMARY_COLUMNS, pdf_text,   # noqa: F401
                                       told, write)
from test_hint_reports import (FIRST, MASK, SECOND, SUMMARY_HEADER, args, numbers, pdf_of, records_of,   # noqa: F401
                               source_messages, tables)

KEY = 'adjusted_parameters'
SCRIPT = '/opt/sre/lab/course/tools/adjust.py'
BOB = {'attributes': {'no_mark_on_self_grade': False, 'max_hint_level': 1, 'hint_penalties': ['20%', '35%']},
       'script': SCRIPT}
ALICE = {'attributes': {'no_hints': True}, 'flavor': {'size': 'large'}, 'script': SCRIPT}
BOB_TEXT = 'hint_penalties=["20%", "35%"]; max_hint_level=1; no_mark_on_self_grade=false'
ALICE_TEXT = 'no_hints=true; flavor={"size": "large"}'
ELEMENTS = ['gateway', 'mask', 'plain', 'extra']
SUMMARY_COSTLY = SUMMARY_HEADER + ['hints', 'hint_penalty']


def adjusted(table, **more) -> dict:
    """The keys an archive has besides those of `write()`: the table of its project, and
    whatever else (what the evaluation would have given without hints)."""
    return {KEY: table, **more}


def projects(root: Path, bob=BOB, alice=ALICE, carol=True) -> Path:
    """bob's project evaluated three times, alice's once, and carol's once: the script
    adjusted nothing for her project (its archive has no key).  *bob* / *alice*: the table of
    their project, ``None`` for none."""
    def keys(table):
        return None if table is None else adjusted(table)
    write(root, '2026-09-10T10:01:00', [], gateway=0, mask=0, without=keys(bob))
    write(root, '2026-09-10T10:20:00', [FIRST, SECOND, MASK], gateway=35, mask=1, without=keys(bob))
    write(root, '2026-09-10T10:30:00', [FIRST, SECOND, MASK], gateway=50, mask=1, without=keys(bob))
    write(root, '2026-09-10T10:40:00', [FIRST, SECOND, MASK], login='alice', without=keys(alice))
    if carol:
        write(root, '2026-09-10T10:50:00', [FIRST], gateway=20, mask=0, login='carol')
    return root


@pytest.fixture
def started(tmp_path):
    return projects(tmp_path / 'started')


@pytest.fixture
def plain(tmp_path):
    """The same evaluations of projects the script adjusted nothing for."""
    return projects(tmp_path / 'plain', bob=None, alice=None)


def sheet_of(root, **options) -> dict:
    out = io.BytesIO()
    sheet.build_sheet(sheet._collect_archives(args(root, recursive=True)), out, **options)
    return tables(out.getvalue())


def summary_of(root, tmp_path, **options) -> list:
    out = tmp_path / 'summary.ods'
    outline.build_outline(outline._collect_archives(args(root, recursive=True)), pdf_dir=None,
                          summary_path=out, lang='en', **options)
    (rows,) = tables(out).values()
    return rows


def without_column(rows: list, at: int) -> list:
    return [row[:at] + row[at + 1:] for row in rows]


class TestSheet:
    """`sre sheet`: one column, after the marks and before the elements."""

    def test_the_name_of_the_key(self):
        assert params.archive_adjusted_parameters_keyword == KEY

    def test_a_column_before_the_elements(self, started):
        main = sheet_of(started)[LAB]
        at = len(COSTLY_SHEET_HEADER)
        assert main[0] == COSTLY_SHEET_HEADER + [KEY] + ELEMENTS
        assert [(row[0], row[5][11:], row[at]) for row in main[1:]] == [
            ('alice', '10:40:00', ALICE_TEXT), ('bob', '10:01:00', BOB_TEXT), ('bob', '10:20:00', BOB_TEXT),
            ('bob', '10:30:00', BOB_TEXT), ('carol', '10:50:00', '')]

    def test_the_rest_of_the_sheets_is_what_it_was(self, started, plain):
        """Every other cell of every sheet of the file: those of the same evaluations of
        projects the script adjusted nothing for."""
        with_it, before = sheet_of(started), sheet_of(plain)
        assert list(with_it) == list(before)
        at = len(COSTLY_SHEET_HEADER)
        assert without_column(with_it[LAB], at) == before[LAB]
        assert {name: rows for name, rows in with_it.items() if name != LAB} == \
            {name: rows for name, rows in before.items() if name != LAB}
        assert not any(KEY in cell for rows in before.values() for row in rows for cell in row)

    def test_after_the_columns_of_the_grade_without_hints(self, tmp_path):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=adjusted(BOB, **told(8.5, 19.9)))
        main = sheet_of(tmp_path)[LAB]
        at = len(COSTLY_SHEET_HEADER)
        assert main[0] == COSTLY_SHEET_HEADER + SHEET_COLUMNS + [KEY] + ELEMENTS
        assert main[1][at:at + 3] == ['8.5', '19.9', BOB_TEXT]

    def test_each_lab_by_itself(self, tmp_path):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=adjusted(BOB))
        write(tmp_path, '2026-09-10T10:25:00', [FIRST], lab='lab@other.py', login='dan')
        found = sheet_of(tmp_path)
        assert KEY in found[LAB][0] and found['lab@other.py'][0] == COSTLY_SHEET_HEADER + ELEMENTS

    @pytest.mark.parametrize('stored', ['broken', {'attributes': {'no_hints': 'yes'}}, {'attributes': {}}, {}, None])
    def test_a_key_that_tells_nothing_adds_no_column(self, tmp_path, stored):
        """No record, a record that is not one, a record without attribute nor flavor."""
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=adjusted(stored))
        assert sheet_of(tmp_path)[LAB][0] == COSTLY_SHEET_HEADER + ELEMENTS

    def test_a_flavor_alone(self, tmp_path):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=adjusted({'attributes': {}, 'flavor': 'big'}))
        main = sheet_of(tmp_path)[LAB]
        assert main[1][len(COSTLY_SHEET_HEADER)] == 'flavor="big"'

    @pytest.mark.parametrize('lang', ['fr', 'de'])
    def test_the_column_is_named_by_the_key_of_the_archive_in_every_language(self, started, monkeypatch, lang):
        """As `hints` and `hint_penalty` of that sheet: the columns a program reads."""
        catalog = gettext.translation('sre', localedir=str(Path(__file__).parent.parent / 'locale'), languages=[lang])
        monkeypatch.setattr(sheet, '_', catalog.gettext)
        assert sheet_of(started)[LAB][0][len(COSTLY_SHEET_HEADER)] == KEY

    def test_one_row_per_project_instance(self, started):
        """The Sessions sheet is not concerned; the main one is the same."""
        assert sheet_of(started, separate_instances=True)[LAB] == sheet_of(started)[LAB]


class TestOutlineSummary:
    """The summary of `sre outline`: one column after those of the hints, with the table of the
    project of the best evaluation of each row."""

    def test_a_column_after_the_hints(self, started, tmp_path):
        rows = summary_of(started, tmp_path)
        assert rows[0] == SUMMARY_COSTLY + [KEY]
        assert [(row[0], row[4][11:], row[-1]) for row in rows[1:]] == [
            ('alice', '10:40:00', ALICE_TEXT), ('bob', '10:01:00', BOB_TEXT), ('carol', '10:50:00', '')]

    def test_the_rest_of_the_summary_is_what_it_was(self, started, plain, tmp_path):
        assert [row[:-1] for row in summary_of(started, tmp_path)] == summary_of(plain, tmp_path)
        assert summary_of(plain, tmp_path)[0] == SUMMARY_COSTLY

    def test_after_the_grade_without_hints_and_before_the_name(self, tmp_path):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=adjusted(BOB, **told(8.5, 19.9)))
        rows = summary_of(tmp_path, tmp_path, user_info={'bob': {'name': 'Bob B', 'email': 'bob@example.org'}})
        assert rows[0] == SUMMARY_COSTLY + SUMMARY_COLUMNS + [KEY, 'name', 'email']
        assert rows[1][-5:] == ['8.5', '19.9', BOB_TEXT, 'Bob B', 'bob@example.org']

    def test_the_best_evaluation_alone_decides(self, tmp_path):
        """The columns are those of the rows the summary shows.  Two projects of bob, the
        better evaluation in the one the script adjusted nothing for: no column."""
        write(tmp_path, '2026-09-10T10:01:00', [], gateway=0, mask=0)
        write(tmp_path, '2026-09-10T11:20:00', [FIRST, SECOND, MASK], start='20260910110000', without=adjusted(BOB))
        assert summary_of(tmp_path, tmp_path)[0] == SUMMARY_COSTLY
        # one row per project: the second project has its table
        rows = summary_of(tmp_path, tmp_path, separate_instances=True)
        assert rows[0][-3:] == ['hints', 'hint_penalty', KEY]
        assert [(row[3][11:], row[-1]) for row in rows[1:]] == [('10:00:00', ''), ('11:00:00', BOB_TEXT)]

    def test_two_projects_of_one_student_with_two_tables(self, tmp_path):
        """A script may answer otherwise from one start to the next: each row its own."""
        write(tmp_path, '2026-09-10T10:20:00', [FIRST, SECOND, MASK], without=adjusted(BOB))
        write(tmp_path, '2026-09-10T11:20:00', [FIRST, SECOND, MASK], start='20260910110000', without=adjusted(ALICE))
        rows = summary_of(tmp_path, tmp_path, separate_instances=True)
        assert [(row[3][11:], row[-1]) for row in rows[1:]] == [('10:00:00', BOB_TEXT), ('11:00:00', ALICE_TEXT)]

    @pytest.mark.parametrize('stored', ['broken', {'attributes': {'no_hints': 'yes'}}, {'attributes': {}}, None])
    def test_a_key_that_tells_nothing_adds_no_column(self, tmp_path, stored):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=adjusted(stored))
        assert summary_of(tmp_path, tmp_path)[0] == SUMMARY_COSTLY

    @pytest.mark.parametrize('lang, name', [('fr', 'paramètres_ajustés'), ('de', 'angepasste_parameter')])
    def test_the_name_of_the_column_is_translated(self, started, tmp_path, monkeypatch, lang, name):
        catalog = gettext.translation('sre', localedir=str(Path(__file__).parent.parent / 'locale'), languages=[lang])
        monkeypatch.setattr(outline, '_', catalog.gettext)
        rows = summary_of(started, tmp_path)
        assert rows[0][-1] == name and rows[2][-1] == BOB_TEXT           # the text of a cell is not translated


class TestWebReports:
    """`sre report`: the same spreadsheets from the records the portal keeps."""

    def test_the_record_of_an_archive_has_the_table(self, started):
        by_login = {(record['login'], record['eval_date'][11:19]): record.get(KEY) for record in records_of(started)}
        assert by_login == {('alice', '10:40:00'): ALICE, ('bob', '10:01:00'): BOB, ('bob', '10:20:00'): BOB,
                            ('bob', '10:30:00'): BOB, ('carol', '10:50:00'): None}
        assert sum(KEY in record for record in records_of(started)) == 4

    def test_the_spreadsheet_of_the_records_is_the_one_of_the_files(self, started):
        from_files = io.BytesIO()
        sheet.build_sheet(sheet._collect_archives(args(started)), from_files, merge_hosts=True)
        got = tables(report.generate_report('sheet', records_of(started)))
        assert numbers(got) == numbers(tables(from_files.getvalue()))
        at = len(COSTLY_SHEET_HEADER)
        assert got[LAB][0][at] == KEY
        assert [row[at] for row in got[LAB][1:]] == [ALICE_TEXT, BOB_TEXT, BOB_TEXT, BOB_TEXT, '']

    def test_the_summary_of_the_records_is_the_one_of_the_files(self, started, tmp_path):
        out = tmp_path / 'files.ods'
        outline.build_outline(outline._collect_archives(args(started)), pdf_dir=None, summary_path=out,
                              merge_hosts=True)
        got = tables(report.generate_report('summary', records_of(started)))
        assert numbers(got) == numbers(tables(out))
        (rows,) = got.values()
        assert rows[0][-1] == KEY
        assert [(row[0], row[-1]) for row in rows[1:]] == [('alice', ALICE_TEXT), ('bob', BOB_TEXT), ('carol', '')]

    def test_light_records_give_the_same_summary(self, started):
        """The portal sends the evaluations that are not the best of their group without their
        details: the column comes from the best ones, which are whole."""
        records = records_of(started)
        whole = tables(report.generate_report('summary', records))
        best = {'2026-09-10T10:01:00', '2026-09-10T10:40:00', '2026-09-10T10:50:00'}
        for record in records:
            if record['eval_date'][:19] not in best:
                for key in ('hints', 'elements', 'parts', 'errors', KEY):
                    record.pop(key, None)
        assert sum(KEY in record for record in records) == 2
        assert tables(report.generate_report('summary', records)) == whole
        (rows,) = whole.values()
        assert rows[0][-1] == KEY and rows[2][-1] == BOB_TEXT

    def test_a_record_whose_table_is_no_record_adds_no_column(self, plain):
        records = records_of(plain)
        for record in records:
            record[KEY] = {'attributes': {'no_hints': 'yes'}}
        (rows,) = tables(report.generate_report('summary', records)).values()
        assert rows[0] == SUMMARY_COSTLY
        assert KEY not in tables(report.generate_report('sheet', records))[LAB][0]


class TestThePdfReports:
    """What a student is given holds nothing of it."""

    #: pieces of the tables above that no report of these evaluations draws otherwise
    WORDS = ('djust', 'max_hint_level', 'no_mark_on_self_grade', 'hint_penalties', 'no_hints', 'flavor', 'large',
             SCRIPT, 'ajust', 'angepasst')

    def one_evaluation(self, root, table) -> Path:
        write(root, '2026-09-10T10:20:00', [FIRST, SECOND, MASK],
              without=None if table is None else adjusted(table))
        return root

    @pytest.mark.parametrize('lang', ['en', 'fr', 'de'])
    @pytest.mark.parametrize('table', [BOB, ALICE], ids=['attributes', 'a flavor'])
    def test_the_report_is_the_one_of_a_project_nothing_was_adjusted_for(self, tmp_path, pdf_text, lang, table):
        """The same pieces of text, and the same bytes, as the report of the same evaluation
        without the key."""
        found = []
        for name, stored in (('adjusted', table), ('plain', None)):
            out = tmp_path / f'{name}.pdf'
            del pdf_text[:]
            pdf_of(self.one_evaluation(tmp_path / name, stored), out, lang=lang)
            found.append((list(pdf_text), out.read_bytes()))
        assert found[0] == found[1] and len(found[0][0]) > 20
        drawn = '\n'.join(found[0][0])
        assert not [word for word in self.WORDS if word in drawn]

    def test_the_pdf_reports_of_the_web_site(self, tmp_path, pdf_text):
        """`sre report outline`: the same reports from records that tell it and from records
        that do not; its summary alone has the column."""
        archives = []
        for name, stored in (('adjusted', BOB), ('plain', None)):
            del pdf_text[:]
            data = report.generate_report('outline', records_of(self.one_evaluation(tmp_path / name, stored)), lang='en')
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                archives.append(({member: z.read(member) for member in z.namelist()}, list(pdf_text)))
        (adjusted_files, adjusted_text), (plain_files, plain_text) = archives
        assert adjusted_text == plain_text
        assert not [word for word in self.WORDS if word in '\n'.join(adjusted_text)]
        assert sorted(adjusted_files) == sorted(plain_files) and 'bob__x.pdf' in adjusted_files
        assert adjusted_files['bob__x.pdf'] == plain_files['bob__x.pdf']
        (summary,) = [name for name in adjusted_files if name.endswith('.ods')]
        (rows,) = tables(adjusted_files[summary]).values()
        (plain_rows,) = tables(plain_files[summary]).values()
        assert rows[0] == plain_rows[0] + [KEY] and rows[1] == plain_rows[1] + [BOB_TEXT]

    def test_the_manifest_of_the_reports_says_nothing_of_it(self, tmp_path):
        """The manifest the Moodle dialog reads is unchanged."""
        found = []
        for name, stored in (('adjusted', BOB), ('plain', None)):
            data = report.generate_report('outline', records_of(self.one_evaluation(tmp_path / name, stored)),
                                          lang='en', manifest=True)
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                (member,) = [m for m in z.namelist() if m.endswith('.json')]
                found.append(z.read(member))
        assert found[0] == found[1]
        assert KEY not in json.loads(found[0]) and b'max_hint_level' not in found[0]
