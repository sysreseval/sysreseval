"""The archive file of an evaluation on the Archives page, in a headless Chrome (``web_browser.py``;
skipped without Google Chrome / Chromium, ``SRE_TEST_CHROME`` names one) on the real pages of
``web/`` served by the portal of test_web_portal.py (proxy mode behind an identity proxy, the
archives table a fake database answering by statement, ``[archives] directory`` a directory of
real archive files): the button of the dialog of an evaluation, the dialog of the file with its
six tabs (the commands and their outputs, the answers, the data, the errors, the grades, the
saved files), a download, a file moved or removed while the page is open, and the page of a
portal without the files; the dialog of an evaluation whose hints cost points; the column of
what an evaluation would have given without any hint, in the table and in the summary of a lab;
the re-evaluations: where the results of an evaluation came from, in its dialog, and the notice
of the page when the portal refused the re-evaluations of a host."""
import contextlib
import json
from pathlib import Path

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_portal as P                                          # noqa: E402  (the harness of the portal)
from test_web_accessdb import FakeServer, Down                       # noqa: E402  (the fake database)
from test_web_archive_files import archive, write, NAME, RLN         # noqa: E402  (a real archive file)
from test_web_archives import page_of                                # noqa: E402  (what JSON_VALUE answers)
from web_browser import Browser, IdentityProxy, find_chrome         # noqa: E402
from SRE.archive_summary import archive_record, read_archive         # noqa: E402
from sreweb.portal.archives import COLUMNS, row_of_record            # noqa: E402

CHROME = find_chrome()
pytestmark = pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)")

WEB = Path(__file__).resolve().parents[1] / 'web'            # the real pages, not the stubs of the harness
PROF = P.who('prof', 'Prof Essor', groups=P.TEACHERS)        # an instructor, the identity of the browser
DB = {'host': 'db.example.org', 'user': 'sre_web', 'name': 'sre'}
ROW_ID = 5

DETAIL, FILE = 'dialog.archive-detail', 'dialog.archive-file'


class ArchivesServer(FakeServer):
    """The archives table as far as the page reads it: one row (``row``: its columns, without
    the id; *more*: other rows, older, whose ids follow), listed without their details (what
    the statement of a page reads out of them through ``JSON_VALUE`` answered as the server
    does), read whole by its id, all read whole for the summary of a lab; its lab for the
    suggestions."""

    def __init__(self, row: tuple, more=()):
        super().__init__(table_exists=True)
        self.row = row
        self.rows = [(ROW_ID, *row), *((ROW_ID - 1 - i, *other) for i, other in enumerate(more))]

    def dispatch(self, cursor, sql, args) -> bool:
        if not sql.startswith('SELECT'):
            return False
        if sql.startswith('SELECT DISTINCT'):
            cursor.description = [('value',)]
            cursor._rows = [('sre/dhcp.py',)] if 'canonical_lab' in sql else []
        elif ', t.details FROM' in sql:
            cursor.description = [(name,) for name in ('id', *COLUMNS)]
            by_id = 'WHERE t.id = %s' in sql
            cursor._rows = [row for row in self.rows if not by_id or (args and args[0] == row[0])]
        elif sql.startswith('SELECT t.id'):
            names, rows = page_of(self.rows, sql)
            cursor.description = [(name,) for name in names]
            cursor._rows = rows
        else:
            return False
        return True


def texts(selector: str) -> str:
    return f"[...document.querySelectorAll({json.dumps(selector)})].map((e) => e.textContent)"


def count(selector: str) -> str:
    return f"document.querySelectorAll({json.dumps(selector)}).length"


#: the page shows its one evaluation: a row with an id, which the row "Loading…" it starts with has not
ONE_EVALUATION = f"{count('#archives tbody tr[data-id]')} === 1"


def text(selector: str) -> str:
    return f"(document.querySelector({json.dumps(selector)}) || {{textContent: null}}).textContent"


async def tab(page, name: str):
    """Show the tab *name* of the dialog of the file."""
    await page.click(f'{FILE} .tabbar [data-tab="{name}"]')
    await page.wait_for(f"document.querySelector('{FILE} .tabbar [data-tab=\"{name}\"]').getAttribute('aria-selected') === 'true'",
                        what=f"the tab {name} selected")


async def open_file(page):
    """From the page: the dialog of the evaluation of the row, then the dialog of its file."""
    await page.wait_for(ONE_EVALUATION, what="the row of the evaluation")
    await page.click('#archives tbody tr td:nth-child(2)')
    await page.wait_for(f"{count(DETAIL + '[open] table.evaluation tr')} > 1", what="the dialog of the evaluation")
    await page.click(f'{DETAIL} .archive-file-open')
    await page.wait_for(count(f'{FILE}[open]'), what="the dialog of the archive file")


@contextlib.asynccontextmanager
async def browser_of(tmp_path, *, files: bool = True, raw=None, more=(), portal=None, refused=None):
    """The harness (proxy mode, the real web directory, the archives table of one row whose file
    (the archive *raw*, else the one of ``archive()``) is in the directory given to the portal
    when *files*), the identity proxy making the browser an instructor, and the browser:
    ``(the path of the archive file, browser, url)``.  *more*: the archives of other rows of
    the table, older (each with its own ``running_lab_name``; no file).  *portal*: what the
    portal wrote in the details of the row when it replaced it by a re-evaluation; *refused*:
    ``{host: count}``, the re-evaluations the collector of the portal has just refused."""
    directory = tmp_path / 'archive-files'
    path = write(directory / 'current' / 'a12' / NAME, raw)
    others = [row_of_record('a01', archive_record(other, f"20261122143015_{other['running_lab_name']}.zst"))
              for other in more]
    server = ArchivesServer(row_of_record('a01', archive_record(read_archive(str(path)), str(path)), portal=portal),
                            others)
    over = {**P.PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': DB},
            'archives': {'poll_interval': '1h', **({'directory': str(directory)} if files else {})}}
    h = P.Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(server.connect, (Down,)))
    h.web_dir = WEB
    async with h:
        for host, number in (refused or {}).items():
            h.portal.archives.collector._note_refused(host, number)
        proxy = IdentityProxy(f'http://127.0.0.1:{h.client.port}', PROF)
        await proxy.start()
        try:
            async with Browser(CHROME) as browser:
                yield path, browser, proxy.url
        finally:
            await proxy.close()


#: what the dialog of the evaluation lists of the hints the student had taken
HINTS_BOX = f"""(() => {{ const box = document.querySelector('{DETAIL}[open] .evaluation-hints-taken');
  const heading = box.querySelector('h3'), note = box.querySelector('p');
  return {{shown: !box.hidden, heading: heading ? heading.textContent : '', note: note ? note.textContent : '',
          rows: [...box.querySelectorAll('tbody tr')].map((tr) => [...tr.children].map((td) => td.textContent))}}; }})()"""
TAKEN = [{'question': 'cfc14058', 'level': 1, 'at': '2026-11-22T14:01:02', 'title': {'en': 'Gateway', 'fr': 'Passerelle'},
          'levels': 2},
         {'question': 'cfc14058', 'level': 2, 'at': '2026-11-22T14:09:30', 'title': {'en': 'Gateway', 'fr': 'Passerelle'},
          'levels': 2},
         {'question': 'e8773696', 'level': 1, 'at': '2026-11-22T14:20:00', 'title': 'Plan', 'levels': 1}]


class TestTheHintsOfAnEvaluation:
    @pytest.mark.parametrize('over, expected', [
        ({'hints': TAKEN}, {'shown': True, 'heading': 'Hints taken', 'note': '', 'rows': [
            ['Gateway', '1 / 2', '2026-11-22 14:01:02'], ['Gateway', '2 / 2', '2026-11-22 14:09:30'],
            ['Plan', '1 / 1', '2026-11-22 14:20:00']]}),
        ({'hints': []}, {'shown': True, 'heading': 'Hints taken', 'note': 'No hint taken.', 'rows': []}),
        ({}, {'shown': False, 'heading': '', 'note': '', 'rows': []}),
    ], ids=['taken', 'none taken', 'a lab without hints'])
    def test_the_dialog_of_an_evaluation(self, tmp_path, over, expected):
        async def go():
            async with browser_of(tmp_path, raw=archive(**over)) as (path, browser, url):
                page = await browser.page(f'{url}/archives')
                await page.wait_for(ONE_EVALUATION, what="the row of the evaluation")
                await page.click('#archives tbody tr td:nth-child(2)')
                await page.wait_for(f"{count(DETAIL + '[open] table.evaluation tr')} > 1", what="the dialog of the evaluation")
                assert await page.evaluate(HINTS_BOX) == expected
                if over.get('hints'):
                    await page.click(f'{DETAIL} .archive-file-open')
                    await page.wait_for(count(f'{FILE}[open]'), what="the dialog of the archive file")
                    await page.wait_for(f"{count(FILE + ' .tabbar [role=tab]')} === 7", what="the seven tabs")
                    assert 'Hints (3)' in await page.evaluate(texts(f'{FILE} .tabbar [role=tab]'))
                assert page.errors == []
        P.run(go())


#: the table of the dialog of the evaluation: its header, the texts of its rows, the roles of the
#: cells of the row of an element, whether it is drawn as a table of many columns
EVALUATION = f"""(() => {{ const table = document.querySelector('{DETAIL}[open] table.evaluation');
  const rows = [...table.querySelectorAll('tbody tr')];
  const roles = (tr) => [...tr.children].map((td) => [...td.classList].filter((c) => c.startsWith('ev-')).join(' '));
  return {{header: [...table.querySelectorAll('thead th')].map((th) => th.textContent),
          rows: rows.map((tr) => [...tr.children].map((td) => td.textContent)),
          roles: roles(rows[1]), many: table.classList.contains('many-columns'),
          fits: table.getBoundingClientRect().right <= table.parentElement.getBoundingClientRect().right + 0.5}}; }})()"""


def graded(title: str, grade: float, maximum: float, penalty=None) -> dict:
    """A grade element of an archive; *penalty*: its ``hint_penalty``."""
    element = {'title': title, 'max_grade': maximum, 'grade': grade, 'grade_letter': None, 'description': '',
               'scope': 3, 'grade_part': 'Part 1', 'bonus': False}
    return element if penalty is None else {**element, 'hint_penalty': penalty}


def removed(kind: str, value: float, points: float) -> dict:
    return {'kind': kind, 'value': value, 'points': points}


class TestThePenaltiesOfTheHints:
    """An evaluation of a lab whose hints cost points: the archive keeps, per grade element,
    what they removed in each kind of evaluation; the dialog shows the instructor's."""

    GRADES = [graded('Gateway', 4.0, 4.0, {'self': removed('percent', 20, 0.8), 'exo': removed('percent', 35, 1.4)}),
              graded('Mask', 1.5, 2.0, {'self': removed('points', 1, 1), 'exo': removed('points', 1, 1)}),
              graded('Untouched', 2.0, 2.0, {'self': removed('percent', 0, 0), 'exo': removed('percent', 0, 0)}),
              graded('No rule', 0.0, 2.0)]
    TOTALS = {'total_grade_self_eval': 5.7, 'total_max_self_eval': 10.0, 'mark_self_eval': 11.4,
              'total_grade_exo_eval': 5.1, 'total_max_exo_eval': 10.0, 'mark_exo_eval': 10.2}

    async def table(self, tmp_path, grades):
        async with browser_of(tmp_path, raw=archive(grade_list=grades, **self.TOTALS)) as (path, browser, url):
            page = await browser.page(f'{url}/archives')
            await page.wait_for(ONE_EVALUATION, what="the row of the evaluation")
            await page.click('#archives tbody tr td:nth-child(2)')
            await page.wait_for(f"{count(DETAIL + '[open] table.evaluation tr')} > 1", what="the dialog of the evaluation")
            found = await page.evaluate(EVALUATION)
            assert page.errors == []
            return found

    def test_the_two_columns_of_the_dialog(self, tmp_path):
        found = P.run(self.table(tmp_path, self.GRADES))
        assert found == {
            'header': ['Element', 'Grade', 'Hints', 'Final grade', 'Max grade'],
            'rows': [['Part 1'],
                     ['Gateway', '4', '-35%', '2.6', '4'],
                     ['Mask', '1.5', '-1', '0.5', '2'],
                     ['Untouched', '2', '', '2', '2'],
                     ['No rule', '0', '', '0', '2'],
                     ['Total for Part 1', '7.5', '-2.4', '5.1', '10'],
                     ['Total', '7.5', '-2.4', '5.1', '10'],
                     ['Mark', '', '', '10.2 / 20.0', '']],
            # the full grade in green, what is left of it in yellow
            'roles': ['', 'ev-ok', '', 'ev-meh', ''],
            'many': False, 'fits': True}

    def test_no_column_for_penalties_of_the_self_evaluations_alone(self, tmp_path):
        own = [graded('Gateway', 4.0, 4.0, {'self': removed('percent', 20, 0.8)}), graded('No rule', 0.0, 2.0)]
        found = P.run(self.table(tmp_path, own))
        assert found['header'] == ['Element', 'Grade', 'Max grade']
        assert found['rows'][1] == ['Gateway', '4', '4']


#: the Grade without hints column of the table: its header (shown or not, its text, the header
#: before it), the cell of each row with its tooltip, and whether every row has a cell per header
WITHOUT_HINTS = """(() => { const th = document.getElementById('archives-without-hints');
  const heads = [...document.querySelectorAll('#archives thead th')], at = heads.indexOf(th);
  const rows = [...document.querySelectorAll('#archives tbody tr')];
  return {shown: !th.hidden && getComputedStyle(th).display !== 'none', header: th.textContent,
          after: heads[at - 1].textContent, before: heads[at + 1].textContent,
          cells: rows.map((tr) => [tr.children[at].textContent, tr.children[at].title,
                                   getComputedStyle(tr.children[at]).display !== 'none']),
          aligned: rows.every((tr) => tr.children.length === heads.length),
          logins: rows.map((tr) => tr.children[2].textContent)}; })()"""
#: the matrix of the summary of a lab: its first header row, its rows and its statistics rows
MATRIX = """(() => { const table = document.querySelector('#archives-summary table.matrix');
  const cells = (tr) => [...tr.children].map((td) => td.textContent);
  return {head: cells(table.querySelector('thead tr')), rows: [...table.querySelectorAll('tbody tr')].map(cells),
          stats: [...table.querySelectorAll('tfoot tr')].map(cells),
          titles: [...table.querySelectorAll('tbody td.without-hints')].map((td) => td.title)}; })()"""
BOB_FREE = '20261122140000@@@sre@dhcp.py@@@carol'


class TestTheGradeWithoutHints:
    """An evaluation of a lab whose hints cost points tells what it would have given without any
    hint: a column of the table, there only while a row of the page has the value, and a column
    of the summary of a lab."""

    #: bob's evaluation: 7.5 obtained of 10, 5.1 left by the hints (the elements of the class above)
    COSTLY = {'grade_list': TestThePenaltiesOfTheHints.GRADES, **TestThePenaltiesOfTheHints.TOTALS,
              'total_grade_without_hints_self_eval': 7.5, 'mark_without_hints_self_eval': 15.0,
              'total_grade_without_hints_exo_eval': 7.5, 'mark_without_hints_exo_eval': 15.0}

    @staticmethod
    def free(login: str, **over) -> dict:
        """An evaluation of the same lab by another student, which tells nothing of hints."""
        raw = archive(running_lab_name=f'20261122140000@@@sre@dhcp.py@@@{login}', **over)
        raw['answers'] = {**raw['answers'], 'login': login, 'fullname': login.capitalize()}
        return raw

    def test_the_column_of_the_table(self, tmp_path):
        async def go():
            costs = self.free('dave', **{**self.COSTLY, 'total_grade_without_hints_exo_eval': 10,
                                         'mark_without_hints_exo_eval': 20.0})
            async with browser_of(tmp_path, raw=archive(**self.COSTLY), more=[self.free('carol'), costs]) as (_p, browser, url):
                page = await browser.page(f'{url}/archives')
                await page.wait_for(f"{count('#archives tbody tr')} === 3", what="the three rows")
                found = await page.evaluate(WITHOUT_HINTS)
                assert found == {
                    'shown': True, 'header': 'Grade without hints', 'after': 'Mark', 'before': 'Errors',
                    # the grade obtained of the maximum, the mark as the tooltip; nothing for an
                    # evaluation that tells none
                    'cells': [['7.5 / 10', 'Mark without hints: 15 / 20', True], ['', '', True],
                              ['10 / 10', 'Mark without hints: 20 / 20', True]],
                    'aligned': True, 'logins': ['bob', 'carol', 'dave']}
                # the grade and the mark of the row are those after the hints, as before (the last
                # cell: the levels of hints taken, which this evaluation does not tell)
                assert await page.evaluate(texts('#archives tbody tr:first-child td.num')) == \
                    ['5.1 / 10', '10.2 / 20', '7.5 / 10', '2 / 1', '', '']
                # a row still opens its evaluation, whose table tells nothing more than before
                await page.click('#archives tbody tr td.without-hints')
                await page.wait_for(f"{count(DETAIL + '[open] table.evaluation tr')} > 1", what="the dialog of the evaluation")
                assert (await page.evaluate(EVALUATION))['header'] == ['Element', 'Grade', 'Hints', 'Final grade', 'Max grade']
                assert page.errors == []
        P.run(go())

    def test_no_column_while_no_evaluation_of_the_page_tells_it(self, tmp_path):
        """The table of a site whose hints are free is the one of before; so is the page of
        evaluations whose hints cost points in the self-evaluations alone."""
        async def go():
            own = self.free('carol', total_grade_without_hints_self_eval=7.5, mark_without_hints_self_eval=15.0)
            async with browser_of(tmp_path, more=[own]) as (_path, browser, url):
                page = await browser.page(f'{url}/archives')
                await page.wait_for(f"{count('#archives tbody tr')} === 2", what="the two rows")
                found = await page.evaluate(WITHOUT_HINTS)
                assert found['shown'] is False and found['aligned'] is True
                assert found['cells'] == [['', '', False], ['', '', False]]
                shown = "[...document.querySelectorAll('#archives thead th')].filter((th) => getComputedStyle(th).display !== 'none')"
                assert await page.evaluate(f"{shown}.map((th) => th.textContent.trim())") == [
                    '', 'Time', 'Login', 'Name', 'Group', 'Lab', 'Host', 'Project start', 'Grade', 'Mark', 'Errors',
                    'Self-evaluations', 'Exam']
                assert page.errors == []
        P.run(go())

    def test_the_summary_of_the_lab(self, tmp_path):
        async def go():
            async with browser_of(tmp_path, raw=archive(**self.COSTLY), more=[self.free('carol')]) as (_p, browser, url):
                page = await browser.page(f'{url}/archives?view=summary&lab=sre%2Fdhcp.py')
                await page.wait_for(count('#archives-summary table.matrix tfoot tr'), what="the matrix of the lab")
                found = await page.evaluate(MATRIX)
                assert found['head'] == ['Owner', 'Name', 'Part 1', 'Total', 'Mark', 'Total without hints']
                assert [row[0] for row in found['rows']] == ['bob', 'carol']
                assert [row[-3:] for row in found['rows']] == [['5.1 / 10', '10.2 / 20', '7.5 / 10'], ['1 / 2', '10 / 20', '']]
                assert found['titles'] == ['Mark without hints: 15 / 20', '']
                # the maximum, and the average over the evaluations that tell it; no success count
                assert [row[-3:] for row in found['stats']] == [['10', '20', '10'], ['3.1', '10.1', '7.5'], ['', '', '']]
                assert page.errors == []
        P.run(go())

    def test_no_column_in_the_summary_of_a_lab_whose_hints_are_free(self, tmp_path):
        async def go():
            async with browser_of(tmp_path, more=[self.free('carol')]) as (_path, browser, url):
                page = await browser.page(f'{url}/archives?view=summary&lab=sre%2Fdhcp.py')
                await page.wait_for(count('#archives-summary table.matrix tfoot tr'), what="the matrix of the lab")
                found = await page.evaluate(MATRIX)
                assert found['head'] == ['Owner', 'Name', 'Part 1', 'Total', 'Mark'] and found['titles'] == []
                assert all(len(row) == 5 for row in found['rows']) and [len(row) for row in found['stats']] == [4, 4, 4]
                assert page.errors == []
        P.run(go())


#: the Hints column of the table: its header (shown or not, its text, its tooltip, the headers
#: around it), the cell of each row (its text, whether it is drawn, its classes), whether every
#: row has a cell per header, and whether the numbers of the column end where the header does
HINTS_COLUMN = """(() => { const th = document.getElementById('archives-hints');
  const heads = [...document.querySelectorAll('#archives thead th')], at = heads.indexOf(th);
  const rows = [...document.querySelectorAll('#archives tbody tr')];
  const drawn = (element) => getComputedStyle(element).display !== 'none';
  return {shown: !th.hidden && drawn(th), header: th.textContent, title: th.title,
          after: heads[at - 1].textContent, before: heads[at + 1].textContent,
          cells: rows.map((tr) => [tr.children[at].textContent, drawn(tr.children[at]), tr.children[at].className]),
          aligned: rows.every((tr) => tr.children.length === heads.length),
          under: rows.every((tr) => Math.abs(tr.children[at].getBoundingClientRect().right
                                             - th.getBoundingClientRect().right) < 1),
          logins: rows.map((tr) => tr.children[2].textContent)}; })()"""
#: the matrix of the summary of a lab with its Hints column: the first header row, the tooltip of
#: the header of the column (null without it), the rows and the statistics rows
HINTS_MATRIX = """(() => { const table = document.querySelector('#archives-summary table.matrix');
  const cells = (tr) => [...tr.children].map((td) => td.textContent);
  const th = table.querySelector('thead th.hints');
  return {head: cells(table.querySelector('thead tr')), title: th ? th.title : null,
          rows: [...table.querySelectorAll('tbody tr')].map(cells),
          stats: [...table.querySelectorAll('tfoot tr')].map(cells)}; })()"""
HINTS_TITLE = 'The levels of hints the student had taken when the evaluation ran'


class TestTheHintsColumn:
    """How many levels of hints the student had taken when each evaluation ran: a column of the
    table, there only while a row of the page is of a lab with hints, and a column of the summary
    of a lab.  The number is the length of the list the dialog of the evaluation shows."""

    free = staticmethod(TestTheGradeWithoutHints.free)

    def test_the_column_of_the_table(self, tmp_path):
        async def go():
            others = [self.free('carol', hints=[]), self.free('dave'), self.free('erin', hints=TAKEN[:1])]
            async with browser_of(tmp_path, raw=archive(hints=TAKEN), more=others) as (_path, browser, url):
                page = await browser.page(f'{url}/archives')
                await page.wait_for(f"{count('#archives tbody tr')} === 4", what="the four rows")
                found = await page.evaluate(HINTS_COLUMN)
                assert found == {
                    'shown': True, 'header': 'Hints', 'title': HINTS_TITLE, 'after': 'Self-evaluations', 'before': 'Exam',
                    # the levels taken; 0 for a lab with hints none of which was taken; nothing for
                    # a lab without hints
                    'cells': [['3', True, 'num hints'], ['0', True, 'num hints'], ['', True, 'num hints'],
                              ['1', True, 'num hints']],
                    'aligned': True, 'under': True, 'logins': ['bob', 'carol', 'dave', 'erin']}
                # the other numbers of the row are those of before
                assert await page.evaluate(texts('#archives tbody tr:first-child td.num')) == \
                    ['1 / 2', '10 / 20', '', '2 / 1', '', '3']
                # the cell opens the evaluation as the others do: the hints it counts are listed there
                await page.click('#archives tbody tr td.hints')
                await page.wait_for(f"{count(DETAIL + '[open] table.evaluation tr')} > 1", what="the dialog of the evaluation")
                box = await page.evaluate(HINTS_BOX)
                assert box['shown'] is True and len(box['rows']) == 3
                assert page.errors == []
        P.run(go())

    def test_no_column_while_no_evaluation_of_the_page_tells_its_hints(self, tmp_path):
        """The table of a site whose labs have no hints is the one of before."""
        async def go():
            async with browser_of(tmp_path, more=[self.free('carol')]) as (_path, browser, url):
                page = await browser.page(f'{url}/archives')
                await page.wait_for(f"{count('#archives tbody tr')} === 2", what="the two rows")
                found = await page.evaluate(HINTS_COLUMN)
                assert found['shown'] is False and found['aligned'] is True
                assert found['cells'] == [['', False, 'num hints'], ['', False, 'num hints']]
                shown = "[...document.querySelectorAll('#archives thead th')].filter((th) => getComputedStyle(th).display !== 'none')"
                assert await page.evaluate(f"{shown}.map((th) => th.textContent.trim())") == [
                    '', 'Time', 'Login', 'Name', 'Group', 'Lab', 'Host', 'Project start', 'Grade', 'Mark', 'Errors',
                    'Self-evaluations', 'Exam']
                assert page.errors == []
        P.run(go())

    def test_the_column_beside_the_grade_without_hints(self, tmp_path):
        """A lab whose hints cost points has both columns, each at its place."""
        async def go():
            costly = {**TestTheGradeWithoutHints.COSTLY, 'hints': TAKEN[:2]}
            async with browser_of(tmp_path, raw=archive(**costly), more=[self.free('carol')]) as (_path, browser, url):
                page = await browser.page(f'{url}/archives')
                await page.wait_for(f"{count('#archives tbody tr')} === 2", what="the two rows")
                found = await page.evaluate(HINTS_COLUMN)
                assert found['shown'] is True and found['aligned'] is True and found['under'] is True
                assert [cell[0] for cell in found['cells']] == ['2', '']
                assert (await page.evaluate(WITHOUT_HINTS))['cells'][0][0] == '7.5 / 10'
                assert await page.evaluate(texts('#archives tbody tr:first-child td.num')) == \
                    ['5.1 / 10', '10.2 / 20', '7.5 / 10', '2 / 1', '', '2']
                assert page.errors == []
        P.run(go())

    def test_the_summary_of_the_lab(self, tmp_path):
        async def go():
            others = [self.free('carol', hints=[]), self.free('dave')]
            async with browser_of(tmp_path, raw=archive(hints=TAKEN), more=others) as (_path, browser, url):
                page = await browser.page(f'{url}/archives?view=summary&lab=sre%2Fdhcp.py')
                await page.wait_for(count('#archives-summary table.matrix tfoot tr'), what="the matrix of the lab")
                found = await page.evaluate(HINTS_MATRIX)
                assert found['head'] == ['Owner', 'Name', 'Part 1', 'Total', 'Mark', 'Hints'] and found['title'] == HINTS_TITLE
                assert [row[0] for row in found['rows']] == ['bob', 'carol', 'dave']
                # the levels taken when each evaluation ran; nothing for the one that tells no hints
                assert [row[-3:] for row in found['rows']] == [['1 / 2', '10 / 20', '3'], ['1 / 2', '10 / 20', '0'],
                                                               ['1 / 2', '10 / 20', '']]
                # no maximum (an archive does not tell how many levels its lab offers); the average
                # over the evaluations that tell their hints; no success count
                assert [row[-3:] for row in found['stats']] == [['2', '20', ''], ['1', '10', '1.5'], ['', '', '']]
                # a row still opens its evaluation
                await page.click('#archives-summary table.matrix tbody tr td.hints')
                await page.wait_for(f"{count(DETAIL + '[open] table.evaluation tr')} > 1", what="the dialog of the evaluation")
                assert len((await page.evaluate(HINTS_BOX))['rows']) == 3
                assert page.errors == []
        P.run(go())

    def test_the_summary_beside_the_total_without_hints(self, tmp_path):
        async def go():
            costly = {**TestTheGradeWithoutHints.COSTLY, 'hints': TAKEN[:2]}
            async with browser_of(tmp_path, raw=archive(**costly), more=[self.free('carol', hints=[])]) as (_p, browser, url):
                page = await browser.page(f'{url}/archives?view=summary&lab=sre%2Fdhcp.py')
                await page.wait_for(count('#archives-summary table.matrix tfoot tr'), what="the matrix of the lab")
                found = await page.evaluate(HINTS_MATRIX)
                assert found['head'] == ['Owner', 'Name', 'Part 1', 'Total', 'Mark', 'Total without hints', 'Hints']
                assert [row[-2:] for row in found['rows']] == [['7.5 / 10', '2'], ['', '0']]
                assert [row[-2:] for row in found['stats']] == [['10', ''], ['7.5', '1'], ['', '']]
                assert all(len(row) == len(found['rows'][0]) - 1 for row in found['stats'])
                assert page.errors == []
        P.run(go())

    def test_no_column_in_the_summary_of_a_lab_without_hints(self, tmp_path):
        async def go():
            async with browser_of(tmp_path, more=[self.free('carol')]) as (_path, browser, url):
                page = await browser.page(f'{url}/archives?view=summary&lab=sre%2Fdhcp.py')
                await page.wait_for(count('#archives-summary table.matrix tfoot tr'), what="the matrix of the lab")
                found = await page.evaluate(HINTS_MATRIX)
                assert found['head'] == ['Owner', 'Name', 'Part 1', 'Total', 'Mark'] and found['title'] is None
                assert all(len(row) == 5 for row in found['rows']) and [len(row) for row in found['stats']] == [4, 4, 4]
                assert page.errors == []
        P.run(go())


class TestArchiveFile:
    def test_the_sections_of_the_file(self, tmp_path):
        async def go():
            async with browser_of(tmp_path) as (path, browser, url):
                page = await browser.page(f'{url}/archives')
                await open_file(page)
                await page.wait_for(f"{count(FILE + ' .tabbar [role=tab]')} === 6", what="the six tabs")
                # the name of the file, where it was found, its size
                assert await page.evaluate(text(f'{FILE} h2')) == NAME
                caption = await page.evaluate(text(f'{FILE} .evaluation-caption'))
                assert caption.startswith('current/a12 · ') and ' B · ' in caption
                assert await page.evaluate(f"document.querySelector('{FILE} .archive-file-warning').hidden") is True
                assert await page.evaluate(texts(f'{FILE} .tabbar [role=tab]')) == \
                    ['Tests (4)', 'Answers', 'Data', 'Errors (3)', 'Grades', 'Files (2)']
                # the commands of each machine and step, unfolded (few of them), with their outcome
                assert await page.evaluate(texts(f'{FILE} details.archive-tests > summary strong')) == ['lan', 'pc1', 'r1']
                assert await page.evaluate(f"[...document.querySelectorAll('{FILE} details.archive-tests')].map((d) => d.open)") == \
                    [True, True, True]
                summaries = await page.evaluate(texts(f'{FILE} details.archive-tests > summary'))
                assert summaries[1] == 'pc1 — step 2 (1 command(s), 1 with a non-zero exit code)'
                assert summaries[2] == 'r1 — step 1 (2 command(s), 1 with a non-zero exit code)'
                assert await page.evaluate(texts(f'{FILE} .archive-command-line code')) == \
                    ['$ vlan/print', '$ ping -c1 10.0.1.1', '$ ip -br addr show eth0', '$ systemctl is-active isc-dhcp-server']
                assert await page.evaluate(texts(f'{FILE} .archive-code')) == ['exit 0', 'timeout', 'exit 0', 'exit 3']
                assert await page.evaluate(f"[...document.querySelectorAll('{FILE} .archive-code')].map((e) => e.className)") == \
                    ['archive-code ok', 'archive-code timeout', 'archive-code ok', 'archive-code error']
                assert await page.evaluate(texts(f'{FILE} pre.archive-output')) == ['ok', 'eth0 UP 10.0.1.1/24\n', 'inactive\n']
                assert await page.evaluate(texts(f'{FILE} .archive-no-output')) == ['(no output)']
                # Fold all / Unfold all
                await page.click(f'{FILE} .archive-file-tools button')
                assert await page.evaluate(f"[...document.querySelectorAll('{FILE} details.archive-tests')].some((d) => d.open)") is False
                assert await page.evaluate(text(f'{FILE} .archive-file-tools button')) == 'Unfold all'
                # the dialog stays in the window, over the dialog of the evaluation; its pane scrolls
                box = await page.evaluate(
                    f"(() => {{ const d = document.querySelector('{FILE}').getBoundingClientRect();"
                    f" const p = document.querySelector('{FILE} .archive-file-pane').getBoundingClientRect();"
                    " return {top: d.top, bottom: d.bottom, height: innerHeight, pane: [p.top, p.bottom]}; })()")
                assert 0 <= box['top'] < box['bottom'] <= box['height']
                assert box['top'] < box['pane'][0] < box['pane'][1] < box['bottom']
                assert await page.evaluate(count(f'{DETAIL}[open]')) == 1
                # the answers: who answered, then each answer under the hash of its question
                await tab(page, 'answers')
                assert await page.evaluate(texts(f'{FILE} table.archive-answers th[scope=row]')) == \
                    ['login', 'fullname', 'hostname', 'client', 'cfc14058', 'e8773696']
                assert await page.evaluate(texts(f'{FILE} table.archive-answers td pre')) == \
                    ['bob', 'Bob Test', 'a12', 'web', '{\n  "vlan": 10\n}', 'a text']
                # the data of the lab and the grades, as sre cat prints them
                await tab(page, 'data')
                assert json.loads(await page.evaluate(text(f'{FILE} pre.archive-json'))) == \
                    {'secret': 'x7', 'ips': {'r1': '10.0.1.1/24'}}
                await tab(page, 'grades')
                grades = json.loads(await page.evaluate(text(f'{FILE} pre.archive-json')))
                assert grades['running_lab_name'] == RLN and grades['grade_list'][0]['max_grade'] == 2.0
                # the errors first, then the warnings; a text with translations in the language of the page
                await tab(page, 'errors')
                assert await page.evaluate(texts(f'{FILE} .evaluation-errors li')) == \
                    ['[ERROR] pc1 unreachable', '[ERROR] an old entry', '[WARNING] slow']
                # the saved files, one of them downloaded: what the browser is given to save
                await tab(page, 'files')
                assert await page.evaluate(texts(f'{FILE} table.archive-saved tbody td:first-child')) == \
                    ['capture.pcap', 'notes.txt']
                assert await page.evaluate(texts(f'{FILE} table.archive-saved tbody td.number')) == ['6 B', '6 B']
                # (the link clicked and its blob are recorded instead of a file being written: the
                # policy of the page lets no script read a blob: address back)
                await page.evaluate(
                    "(() => { window.saved = []; window.blobs = []; const make = URL.createObjectURL;"
                    " URL.createObjectURL = (blob) => { window.blobs.push(blob); return make.call(URL, blob); };"
                    " HTMLAnchorElement.prototype.click = function () {"
                    " window.saved.push({name: this.download, href: this.href, inDialog: !!this.closest('dialog')}); }; })()")
                await page.click(f'{FILE} table.archive-saved tbody tr:nth-child(2) button')
                await page.wait_for("window.saved.length === 1", what="the saved file handed to the browser")
                saved = await page.evaluate("window.saved[0]")
                assert saved['name'] == 'notes.txt' and saved['href'].startswith('blob:') and saved['inDialog'] is True
                assert await page.evaluate("window.blobs[0].text()") == 'hello\n'
                # ... and the archive itself
                await page.click(f'{FILE} .buttons button:first-child')
                await page.wait_for("window.saved.length === 2", what="the archive handed to the browser")
                assert await page.evaluate("window.saved[1].name") == NAME
                assert await page.evaluate("window.blobs[1].size") == path.stat().st_size
                assert await page.evaluate(f"document.querySelector('{FILE} .archive-file-status').hidden") is True
                # Close: back to the dialog of the evaluation
                await page.click(f'{FILE} .buttons button:last-child')
                await page.wait_for(f"{count(FILE)} === 0 && {count(DETAIL + '[open]')} === 1", what="the dialog of the file closed")
                assert not page.errors
        P.run(go())

    def test_a_file_moved_then_removed_while_the_page_is_open(self, tmp_path):
        async def go():
            async with browser_of(tmp_path) as (path, browser, url):
                page = await browser.page(f'{url}/archives')
                await open_file(page)
                await page.wait_for(f"({text(FILE + ' .evaluation-caption')} || '').startsWith('current/a12')", what="the file found")
                await page.click(f'{FILE} .buttons button:last-child')
                # the nightly rotation: the directory renamed
                (path.parents[1]).rename(path.parents[2] / '2026-11-22')
                moved = path.parents[2] / '2026-11-22' / 'a12' / NAME
                await page.click(f'{DETAIL} .archive-file-open')
                await page.wait_for(f"({text(FILE + ' .evaluation-caption')} || '').startsWith('2026-11-22/a12')",
                                    what="the file found where it was moved")
                assert await page.evaluate(count(f'{FILE} .tabbar [role=tab]')) == 6
                await page.click(f'{FILE} .buttons button:last-child')
                # the file purged: said so, with a Retry button; a download says so in the dialog too
                kept = moved.read_bytes()
                moved.unlink()
                write(moved.parent / ('20261122100000_' + RLN + '.zst'))       # the directory still holds archives
                await page.click(f'{DETAIL} .archive-file-open')
                await page.wait_for(f"({text(FILE + ' .evaluation-caption')} || '').startsWith('Error')", what="the error shown")
                assert await page.evaluate(text(f'{FILE} .evaluation-caption')) == \
                    'Error: the archive file is not in the archives directory'
                assert await page.evaluate(f"[...document.querySelectorAll('{FILE} .buttons button')]"
                                           ".map((b) => [b.textContent, b.hidden, b.disabled])") == \
                    [['Download the archive', False, True], ['Retry', False, False], ['Close', False, False]]
                assert await page.evaluate(count(f'{FILE} .tabbar [role=tab]')) == 0
                # the file is back: Retry shows it
                moved.write_bytes(kept)
                await page.click(f'{FILE} .buttons button:nth-child(2)')
                await page.wait_for(f"{count(FILE + ' .tabbar [role=tab]')} === 6", what="the file shown after Retry")
                assert await page.evaluate(f"document.querySelector('{FILE} .buttons button:nth-child(2)').hidden") is True
                # removed between the view and a download: the error is in the dialog
                moved.unlink()
                await page.click(f'{FILE} .buttons button:first-child')
                await page.wait_for(f"!document.querySelector('{FILE} .archive-file-status').hidden", what="the download refused")
                assert await page.evaluate(text(f'{FILE} .archive-file-status')) == \
                    'Error: the archive file is not in the archives directory'
                assert not page.errors
        P.run(go())

    def test_no_button_without_the_files(self, tmp_path):
        """A portal without ``[archives] directory``: the dialog of an evaluation as before."""
        async def go():
            async with browser_of(tmp_path, files=False) as (_path, browser, url):
                page = await browser.page(f'{url}/archives')
                assert await page.evaluate("document.getElementById('archives').dataset.files") == 'false'
                await page.wait_for(ONE_EVALUATION, what="the row of the evaluation")
                await page.click('#archives tbody tr td:nth-child(2)')
                await page.wait_for(f"{count(DETAIL + '[open] table.evaluation tr')} > 1", what="the dialog of the evaluation")
                assert await page.evaluate(count(f'{DETAIL} .archive-file-open')) == 0
                assert await page.evaluate(texts(f'{DETAIL} .buttons button')) == ['Close']
                assert not page.errors
        P.run(go())


class TestTheReEvaluations:
    """`sre re-eval --update-web`: the dialog of an evaluation says that its results are those of
    a re-evaluation, since when and from which pool host (the row itself goes on naming the host
    that reported the evaluation); the page tells that the portal refused the re-evaluations of
    a host, and why."""

    AT = 1794300000
    CAPTION = f"document.querySelector('{DETAIL}[open] .evaluation-caption').textContent"
    NOTICE = """(() => { const notice = document.querySelector('#archives-notice');
      return {hidden: notice.hidden, text: notice.textContent, error: notice.classList.contains('error')}; })()"""

    async def caption(self, tmp_path, **kwargs) -> tuple:
        """The caption of the dialog of the row, the title of the dialog, and two dates as the
        browser writes them: the one the portal applied a re-evaluation at, the one of the host."""
        async with browser_of(tmp_path, **kwargs) as (path, browser, url):
            page = await browser.page(f'{url}/archives')
            await page.wait_for(ONE_EVALUATION, what="the row of the evaluation")
            await page.click('#archives tbody tr td:nth-child(2)')
            await page.wait_for(f"{count(DETAIL + '[open] table.evaluation tr')} > 1", what="the dialog of the evaluation")
            caption = await page.evaluate(self.CAPTION)
            title = await page.evaluate(text(f'{DETAIL}[open] h2'))
            dates = await page.evaluate(f"[new Date({self.AT} * 1000).toLocaleString(), "
                                        "new Date(2026, 11, 1, 8, 30, 0).toLocaleString()]")
            assert page.errors == []
            return caption, title, dates

    def test_the_host_and_the_time_the_portal_wrote(self, tmp_path):
        async def go():
            caption, title, (applied, _) = await self.caption(
                tmp_path, raw=archive(re_eval_date='2026-12-01T08:30:00.250000'),
                portal={'updated_from': 'a02', 'updated_at': self.AT})
            parts = caption.split(' — ')
            assert parts[2] == f're-evaluated {applied} from the host a02' and parts[0].startswith('Evaluation of ')
            assert parts[1].startswith('project started ') and len(parts) == 4        # then the errors
            assert title.endswith(' — a01')                    # the row is still the one of the host that reported it
        P.run(go())

    def test_a_row_replaced_before_the_portal_wrote_it(self, tmp_path):
        async def go():
            caption, _, (_, graded_again) = await self.caption(tmp_path, raw=archive(re_eval_date='2026-12-01T08:30:00.250000'))
            assert caption.split(' — ')[2] == f're-evaluated {graded_again}'
        P.run(go())

    def test_an_evaluation_never_replaced(self, tmp_path):
        async def go():
            caption, _, _ = await self.caption(tmp_path)
            assert 're-evaluated' not in caption and len(caption.split(' — ')) == 3
        P.run(go())

    def test_the_notice_of_the_page(self, tmp_path):
        async def go():
            async with browser_of(tmp_path, refused={'b02': 1, 'a02': 3}) as (path, browser, url):
                page = await browser.page(f'{url}/archives')
                await page.wait_for(ONE_EVALUATION, what="the row of the evaluation")
                assert await page.evaluate(self.NOTICE) == {
                    'hidden': False, 'error': True,
                    'text': 'Re-evaluations were refused in the last hour: a02 (3), b02 (1). A host replaces only the '
                            'evaluations it reported itself, unless [archives] update_hosts of web.toml names it.'}
                assert page.errors == []
        P.run(go())

    def test_no_notice_when_nothing_was_refused(self, tmp_path):
        async def go():
            async with browser_of(tmp_path) as (path, browser, url):
                page = await browser.page(f'{url}/archives')
                await page.wait_for(ONE_EVALUATION, what="the row of the evaluation")
                assert await page.evaluate(self.NOTICE) == {'hidden': True, 'text': '', 'error': False}
        P.run(go())
