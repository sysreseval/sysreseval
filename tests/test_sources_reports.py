"""The sources an archive records (the lab file and the files of ``lib/`` that graded it, each
named by the id git gives its content: ``sources``, ``re_eval_sources``, ``start_sources``) in
what is read from the archives: `sre cat`, `sre sheet` and the summary of `sre outline`, which
show the sources that gave the grade in one column, as one short text, for a lab one of whose
rows has them.  The spreadsheets of every other lab are what they were; no PDF report shows
anything of it (the reports are given to the students), and the reports of the web site, made
from the records the portal keeps, have no such column.

The archives are those of `test_hint_penalty_reports.py`, with the keys added.
"""
import gettext
import io
import json
import zipfile
from pathlib import Path

import pytest

from archive_helpers import LAB
from SRE import archive_summary, params, source_ids
from SRE.command import cat, outline, report, sheet
from test_adjust_parameters_reports import (ALICE, ALICE_TEXT, ELEMENTS, SUMMARY_COSTLY, sheet_of, summary_of,
                                            without_column)
from test_cat import args_for
from test_cat import write_archive as write_one
from test_hint_penalty_reports import (COSTLY_SHEET_HEADER, SHEET_COLUMNS, SUMMARY_COLUMNS, pdf_text,   # noqa: F401
                                       told, write)
from test_hint_reports import (FIRST, MASK, SECOND, args, numbers, pdf_of, records_of, source_messages,   # noqa: F401
                               tables)

KEY = 'sources'
AGAIN = 're_eval_sources'
STARTED = 'start_sources'
ADJUSTED = params.archive_adjusted_parameters_keyword


def block(lab='a', version=None, **more) -> dict:
    """The sources of an evaluation: the id of the lab file is the letter *lab* forty times."""
    return source_ids.block_of(lab * 40, {'dhcp.py': 'b' * 40, 'dhcp_probe.py': 'c' * 40}, file='sre/dhcp.py',
                               version=version, **more)


FIRST_SOURCES = block('a')
FIXED = block('d', version='2026-12 b')
FIRST_TEXT = FIRST_SOURCES['digest']
FIXED_TEXT = f"2026-12 b ({FIXED['digest']})"


def sources(evaluated, *again, started=None) -> dict:
    """The keys of an archive evaluated with *evaluated*, then graded again with each of
    *again*, whose project was started with *started* (a block)."""
    keys = {KEY: evaluated}
    if again:
        keys[AGAIN] = list(again)
    if started is not None:
        keys[STARTED] = started['digest']
    return keys


def projects(root: Path, bob=FIRST_SOURCES, alice=FIXED, carol=True) -> Path:
    """bob's project evaluated three times, alice's once after a fix of the lab, and carol's
    once: its archive records no sources (written before they were).  *bob* / *alice*: the
    sources of their evaluations, ``None`` for none."""
    def keys(evaluated):
        return None if evaluated is None else sources(evaluated, started=evaluated)
    write(root, '2026-09-10T10:01:00', [], gateway=0, mask=0, without=keys(bob))
    write(root, '2026-09-10T10:20:00', [FIRST, SECOND, MASK], gateway=35, mask=1, without=keys(bob))
    write(root, '2026-09-10T10:30:00', [FIRST, SECOND, MASK], gateway=50, mask=1, without=keys(bob))
    write(root, '2026-09-10T10:40:00', [FIRST, SECOND, MASK], login='alice', without=keys(alice))
    if carol:
        write(root, '2026-09-10T10:50:00', [FIRST], gateway=20, mask=0, login='carol')
    return root


@pytest.fixture
def recorded(tmp_path):
    return projects(tmp_path / 'recorded')


@pytest.fixture
def plain(tmp_path):
    """The same evaluations in archives that record no sources."""
    return projects(tmp_path / 'plain', bob=None, alice=None)


class TestTheNames:
    def test_the_keys_of_an_archive(self):
        assert (params.archive_sources_keyword, params.archive_re_eval_sources_keyword,
                params.archive_start_sources_keyword) == (KEY, AGAIN, STARTED)


class TestOneCell:
    """`archive_summary.sources_text()`: what the two spreadsheets show."""

    def test_the_digest_of_the_evaluation(self):
        assert archive_summary.sources_text(sources(FIRST_SOURCES)) == FIRST_TEXT

    def test_after_the_version_the_lab_says(self):
        assert archive_summary.sources_text(sources(FIXED)) == FIXED_TEXT

    def test_those_of_the_last_re_evaluation(self):
        """The grade the archive stores is the one of its last grading."""
        assert archive_summary.sources_text(sources(FIRST_SOURCES, block('e'), FIXED)) == FIXED_TEXT
        assert archive_summary.sources_text({AGAIN: [FIXED]}) == FIXED_TEXT

    def test_through_an_archive_file(self, tmp_path):
        """Read back, the lists of an archive are tuples."""
        path = write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=sources(FIRST_SOURCES, FIXED))
        assert archive_summary.sources_text(archive_summary.read_archive(path)) == FIXED_TEXT

    @pytest.mark.parametrize('raw', [{}, {KEY: None}, {KEY: 'broken'}, {KEY: {'lab': {}}}, {AGAIN: ['broken']},
                                     {STARTED: 'a' * 12}])
    def test_none_for_an_archive_that_tells_none(self, raw):
        assert archive_summary.sources_text(raw) is None

    def test_the_record_of_the_web_site_has_none(self, recorded):
        """What the agent sends the portal of an archive is what it was."""
        found = records_of(recorded)
        assert len(found) == 5 and not any({KEY, AGAIN, STARTED} & set(record) for record in found)
        assert not any(FIRST_TEXT in json.dumps(record) or 'a' * 40 in json.dumps(record) for record in found)


class TestCat:
    """`sre cat --grades`: the three keys, last, as the archive has them."""

    def grades_of(self, path, monkeypatch, capsys) -> dict:
        monkeypatch.setattr(params.SRE, 'args', args_for([path], json=True, grades=True))
        cat.action_cat()
        return json.loads(capsys.readouterr().out)['grades']

    def test_after_the_grades_of_before(self, tmp_path, monkeypatch, capsys):
        before = list(self.grades_of(write_one(tmp_path / 'a.zst'), monkeypatch, capsys))
        assert not {KEY, AGAIN, STARTED} & set(before)
        keys = {**sources(FIRST_SOURCES, FIXED, started=FIRST_SOURCES), ADJUSTED: ALICE}
        grades = self.grades_of(write_one(tmp_path / 'b.zst', **keys), monkeypatch, capsys)
        assert list(grades) == before + [ADJUSTED, KEY, AGAIN, STARTED]
        assert grades[KEY] == FIRST_SOURCES and grades[AGAIN] == [FIXED] and grades[STARTED] == FIRST_TEXT

    @pytest.mark.parametrize('keys', [{KEY: FIRST_SOURCES}, {STARTED: FIRST_TEXT}, {AGAIN: [FIXED]},
                                      {KEY: FIRST_SOURCES, STARTED: FIRST_TEXT}])
    def test_the_keys_the_archive_has_alone(self, tmp_path, monkeypatch, capsys, keys):
        before = list(self.grades_of(write_one(tmp_path / 'a.zst'), monkeypatch, capsys))
        grades = self.grades_of(write_one(tmp_path / 'b.zst', **keys), monkeypatch, capsys)
        assert list(grades) == before + [key for key in (KEY, AGAIN, STARTED) if key in keys]

    @pytest.mark.parametrize('stored', [None, 'broken', {}, ['x']])
    def test_printed_as_they_are(self, tmp_path, monkeypatch, capsys, stored):
        """`sre cat` shows what the archive holds: nothing is checked nor left out."""
        grades = self.grades_of(write_one(tmp_path / 'a.zst', **{KEY: stored, AGAIN: stored, STARTED: stored}),
                                monkeypatch, capsys)
        assert list(grades)[-3:] == [KEY, AGAIN, STARTED]
        assert grades[KEY] == grades[AGAIN] == grades[STARTED] == stored

    def test_the_text_output_has_them_too(self, tmp_path, monkeypatch, capsys):
        for path, there in ((write_one(tmp_path / 'a.zst', **sources(FIRST_SOURCES, started=FIRST_SOURCES)), True),
                            (write_one(tmp_path / 'b.zst'), False)):
            for flags in ({'grades': True}, {}):                    # the grades alone, and every field
                monkeypatch.setattr(params.SRE, 'args', args_for([path], **flags))
                cat.action_cat()
                out = capsys.readouterr().out
                assert (f'"{KEY}": {{\n    "lab": {{\n      "file": "sre/dhcp.py",\n      "id": "{"a" * 40}"' in out) \
                    is there
                assert (f'"dhcp_probe.py": "{"c" * 40}"' in out) is there
                assert (f'"{STARTED}": "{FIRST_TEXT}"' in out) is there
                assert (f'"{KEY}":' in out) is there

    @pytest.mark.parametrize('flags', [{'data': True}, {'tests': True}, {'errors': True}, {'answers': True},
                                       {'show_files': True}])
    def test_no_other_field_has_them(self, tmp_path, monkeypatch, capsys, flags):
        with_them = write_one(tmp_path / 'a.zst', **sources(FIRST_SOURCES, FIXED, started=FIRST_SOURCES))
        before = write_one(tmp_path / 'b.zst')
        found = []
        for path in (with_them, before):
            monkeypatch.setattr(params.SRE, 'args', args_for([path], json=True, **flags))
            cat.action_cat()
            found.append(capsys.readouterr().out)
        assert found[0] == found[1]


class TestSheet:
    """`sre sheet`: one column, after the marks and before the elements."""

    def test_a_column_before_the_elements(self, recorded):
        main = sheet_of(recorded)[LAB]
        at = len(COSTLY_SHEET_HEADER)
        assert main[0] == COSTLY_SHEET_HEADER + [KEY] + ELEMENTS
        assert [(row[0], row[5][11:], row[at]) for row in main[1:]] == [
            ('alice', '10:40:00', FIXED_TEXT), ('bob', '10:01:00', FIRST_TEXT), ('bob', '10:20:00', FIRST_TEXT),
            ('bob', '10:30:00', FIRST_TEXT), ('carol', '10:50:00', '')]

    def test_the_rest_of_the_sheets_is_what_it_was(self, recorded, plain):
        """Every other cell of every sheet of the file: those of the same evaluations in
        archives that record no sources."""
        with_it, before = sheet_of(recorded), sheet_of(plain)
        assert list(with_it) == list(before)
        assert without_column(with_it[LAB], len(COSTLY_SHEET_HEADER)) == before[LAB]
        assert {name: rows for name, rows in with_it.items() if name != LAB} == \
            {name: rows for name, rows in before.items() if name != LAB}
        assert not any(cell == KEY for rows in before.values() for row in rows for cell in row)

    def test_after_the_adjusted_parameters(self, tmp_path):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST],
              without={**sources(FIRST_SOURCES), ADJUSTED: ALICE, **told(8.5, 19.9)})
        main = sheet_of(tmp_path)[LAB]
        at = len(COSTLY_SHEET_HEADER)
        assert main[0] == COSTLY_SHEET_HEADER + SHEET_COLUMNS + [ADJUSTED, KEY] + ELEMENTS
        assert main[1][at:at + 4] == ['8.5', '19.9', ALICE_TEXT, FIRST_TEXT]

    def test_an_archive_graded_again_tells_its_last_grading(self, tmp_path):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=sources(FIRST_SOURCES, FIXED, started=FIRST_SOURCES))
        write(tmp_path, '2026-09-10T10:25:00', [FIRST], login='dan', without={AGAIN: [FIRST_SOURCES]})
        main = sheet_of(tmp_path)[LAB]
        assert [(row[0], row[len(COSTLY_SHEET_HEADER)]) for row in main[1:]] == [('bob', FIXED_TEXT),
                                                                                  ('dan', FIRST_TEXT)]

    def test_each_lab_by_itself(self, tmp_path):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=sources(FIRST_SOURCES))
        write(tmp_path, '2026-09-10T10:25:00', [FIRST], lab='lab@other.py', login='dan')
        found = sheet_of(tmp_path)
        assert KEY in found[LAB][0] and found['lab@other.py'][0] == COSTLY_SHEET_HEADER + ELEMENTS

    @pytest.mark.parametrize('keys', [{KEY: 'broken'}, {KEY: {'lab': {'id': 'x'}}}, {KEY: None}, {AGAIN: []},
                                      {STARTED: 'a' * 12}])
    def test_keys_that_tell_nothing_add_no_column(self, tmp_path, keys):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=keys)
        assert sheet_of(tmp_path)[LAB][0] == COSTLY_SHEET_HEADER + ELEMENTS

    @pytest.mark.parametrize('lang', ['fr', 'de'])
    def test_the_column_is_named_by_the_key_of_the_archive_in_every_language(self, recorded, monkeypatch, lang):
        """As `hints` and `adjusted_parameters` of that sheet: the columns a program reads."""
        catalog = gettext.translation('sre', localedir=str(Path(__file__).parent.parent / 'locale'), languages=[lang])
        monkeypatch.setattr(sheet, '_', catalog.gettext)
        assert sheet_of(recorded)[LAB][0][len(COSTLY_SHEET_HEADER)] == KEY

    def test_one_row_per_project_instance(self, recorded):
        assert sheet_of(recorded, separate_instances=True)[LAB] == sheet_of(recorded)[LAB]


class TestOutlineSummary:
    """The summary of `sre outline`: one column, the last one before the names, with the
    sources that gave the best evaluation of each row its grade."""

    def test_a_column_after_the_hints(self, recorded, tmp_path):
        rows = summary_of(recorded, tmp_path)
        assert rows[0] == SUMMARY_COSTLY + [KEY]
        assert [(row[0], row[4][11:], row[-1]) for row in rows[1:]] == [
            ('alice', '10:40:00', FIXED_TEXT), ('bob', '10:01:00', FIRST_TEXT), ('carol', '10:50:00', '')]

    def test_the_rest_of_the_summary_is_what_it_was(self, recorded, plain, tmp_path):
        assert [row[:-1] for row in summary_of(recorded, tmp_path)] == summary_of(plain, tmp_path)
        assert summary_of(plain, tmp_path)[0] == SUMMARY_COSTLY

    def test_after_the_adjusted_parameters_and_before_the_name(self, tmp_path):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST],
              without={**sources(FIRST_SOURCES), ADJUSTED: ALICE, **told(8.5, 19.9)})
        rows = summary_of(tmp_path, tmp_path, user_info={'bob': {'name': 'Bob B', 'email': 'bob@example.org'}})
        assert rows[0] == SUMMARY_COSTLY + SUMMARY_COLUMNS + [ADJUSTED, KEY, 'name', 'email']
        assert rows[1][-6:] == ['8.5', '19.9', ALICE_TEXT, FIRST_TEXT, 'Bob B', 'bob@example.org']

    def test_the_best_evaluation_alone_decides(self, tmp_path):
        """The columns are those of the rows the summary shows: the better evaluation of bob
        is in an archive that records none."""
        write(tmp_path, '2026-09-10T10:01:00', [], gateway=0, mask=0)
        write(tmp_path, '2026-09-10T11:20:00', [FIRST, SECOND, MASK], start='20260910110000',
              without=sources(FIRST_SOURCES))
        assert summary_of(tmp_path, tmp_path)[0] == SUMMARY_COSTLY
        rows = summary_of(tmp_path, tmp_path, separate_instances=True)
        assert rows[0][-1] == KEY
        assert [(row[3][11:], row[-1]) for row in rows[1:]] == [('10:00:00', ''), ('11:00:00', FIRST_TEXT)]

    @pytest.mark.parametrize('keys', [{KEY: 'broken'}, {KEY: None}, {AGAIN: ['broken']}, {STARTED: 'a' * 12}])
    def test_keys_that_tell_nothing_add_no_column(self, tmp_path, keys):
        write(tmp_path, '2026-09-10T10:20:00', [FIRST], without=keys)
        assert summary_of(tmp_path, tmp_path)[0] == SUMMARY_COSTLY

    @pytest.mark.parametrize('lang, name', [('fr', 'sources'), ('de', 'quellen')])
    def test_the_name_of_the_column_is_translated(self, recorded, tmp_path, monkeypatch, lang, name):
        catalog = gettext.translation('sre', localedir=str(Path(__file__).parent.parent / 'locale'), languages=[lang])
        monkeypatch.setattr(outline, '_', catalog.gettext)
        rows = summary_of(recorded, tmp_path)
        assert rows[0][-1] == name and rows[2][-1] == FIRST_TEXT          # the text of a cell is not translated


class TestWebReports:
    """`sre report`, from the records the portal keeps: they hold no sources, and the
    spreadsheets of the web site are what they were."""

    def test_the_spreadsheet_of_the_records(self, recorded, plain):
        got = tables(report.generate_report('sheet', records_of(recorded)))
        assert got == tables(report.generate_report('sheet', records_of(plain)))
        assert got[LAB][0] == COSTLY_SHEET_HEADER + ELEMENTS

    def test_the_summary_of_the_records(self, recorded, plain):
        got = tables(report.generate_report('summary', records_of(recorded)))
        assert got == tables(report.generate_report('summary', records_of(plain)))
        (rows,) = got.values()
        assert rows[0] == SUMMARY_COSTLY

    def test_the_same_numbers_as_the_files(self, recorded):
        """The spreadsheet of the files has the column more, nothing else differs."""
        from_files = io.BytesIO()
        sheet.build_sheet(sheet._collect_archives(args(recorded)), from_files, merge_hosts=True)
        files = numbers(tables(from_files.getvalue()))
        got = numbers(tables(report.generate_report('sheet', records_of(recorded))))
        assert {**files, LAB: without_column(files[LAB], len(COSTLY_SHEET_HEADER))} == got


class TestThePdfReports:
    """What a student is given holds nothing of it."""

    #: pieces of the keys above that no report of these evaluations draws otherwise
    WORDS = (FIRST_TEXT, FIXED['digest'], 'a' * 40, 'b' * 40, 'd' * 40, 'dhcp_probe', '2026-12 b', 'sre/dhcp.py',
             'quellen')

    def one_evaluation(self, root, keys) -> Path:
        write(root, '2026-09-10T10:20:00', [FIRST, SECOND, MASK], without=keys)
        return root

    @pytest.mark.parametrize('lang', ['en', 'fr', 'de'])
    @pytest.mark.parametrize('keys', [sources(FIRST_SOURCES, started=FIRST_SOURCES),
                                      sources(FIRST_SOURCES, FIXED, started=FIRST_SOURCES)],
                             ids=['evaluated', 'graded again'])
    def test_the_report_is_the_one_of_an_archive_without_them(self, tmp_path, pdf_text, lang, keys):
        """The same pieces of text, and the same bytes."""
        found = []
        for name, stored in (('recorded', keys), ('plain', None)):
            out = tmp_path / f'{name}.pdf'
            del pdf_text[:]
            pdf_of(self.one_evaluation(tmp_path / name, stored), out, lang=lang)
            found.append((list(pdf_text), out.read_bytes()))
        assert found[0] == found[1] and len(found[0][0]) > 20
        drawn = '\n'.join(found[0][0])
        assert not [word for word in self.WORDS if word in drawn]

    def test_the_pdf_reports_of_the_web_site(self, tmp_path, pdf_text):
        """`sre report outline`: the same files, summary included."""
        archives = []
        for name, stored in (('recorded', sources(FIRST_SOURCES, FIXED, started=FIRST_SOURCES)), ('plain', None)):
            del pdf_text[:]
            data = report.generate_report('outline', records_of(self.one_evaluation(tmp_path / name, stored)),
                                          lang='en')
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                archives.append(({member: z.read(member) for member in z.namelist()}, list(pdf_text)))
        (with_files, with_text), (plain_files, plain_text) = archives
        assert with_text == plain_text and not [word for word in self.WORDS if word in '\n'.join(with_text)]
        assert sorted(with_files) == sorted(plain_files) and 'bob__x.pdf' in with_files
        assert with_files['bob__x.pdf'] == plain_files['bob__x.pdf']
        (summary,) = [name for name in with_files if name.endswith('.ods')]
        assert tables(with_files[summary]) == tables(plain_files[summary])

    def test_the_reports_of_sre_outline(self, tmp_path, pdf_text):
        """`sre outline -d`: the same PDF of each student; the summary alone has the column."""
        made = {}
        for name, stored in (('recorded', sources(FIXED)), ('plain', None)):
            root = self.one_evaluation(tmp_path / name, stored)
            pdf_dir, summary = tmp_path / f'{name}-pdf', tmp_path / f'{name}.ods'
            del pdf_text[:]
            outline.build_outline(outline._collect_archives(args(root, recursive=True)), pdf_dir=str(pdf_dir),
                                  summary_path=summary, lang='en')
            made[name] = ({path.name: path.read_bytes() for path in sorted(pdf_dir.iterdir())}, list(pdf_text),
                          tables(summary))
        assert made['recorded'][0] == made['plain'][0] and made['recorded'][0]
        assert made['recorded'][1] == made['plain'][1]
        assert not [word for word in self.WORDS if word in '\n'.join(made['recorded'][1])]
        (rows,), (plain_rows,) = made['recorded'][2].values(), made['plain'][2].values()
        assert rows[0] == plain_rows[0] + [KEY] and rows[1] == plain_rows[1] + [FIXED_TEXT]
