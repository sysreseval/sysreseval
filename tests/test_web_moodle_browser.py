"""The Moodle dialog of the Archives page in a headless Chrome (``web_browser.py``; skipped
without Google Chrome / Chromium, ``SRE_TEST_CHROME`` names one) on the real pages of ``web/``
served by the portal of test_web_portal.py (proxy mode behind an identity proxy; the archives
table a fake database answering by statement; the reports made by the fake ``sre`` behind the
real agent) and a fake Moodle server (``fake_moodle.py``) on another loopback port: another
origin, as a real one is.

What is shown here: each report reaches the participant of its own login, with the grade brought
to the maximum of the assignment; a report matched by the name alone, or by nobody, is sent only
once the instructor ticked or chose; what the student already had is kept (the comment, the grade
when none is sent) or replaced (the file); Stop, Resume, a connection Moodle ended, a server that
does not answer, the assignments that cannot take the reports; and what must never happen: the
Moodle password or a token sent to the portal, kept in the browser, or a page other than an
instructor's Archives page reaching the Moodle server.

The files mode (``TestFiles``): the grading worksheet given to the dialog and the two files it
gives back, which the fake Moodle then reads by the rules of the real one (each report and each
grade with the participant of its own login), without one request to a Moodle server and without
anything of the worksheet sent to the portal.

A host that tells otherwise (``TestAHostThatTellsOtherwise``): the zip of the reports and its
manifest are written by one host of the pool; when the manifest does not say what the portal
expects of the rows of its table (another mark, another address, a report missing), nothing of
that zip is used, in either mode, and the portal is told."""
import asyncio
import base64
import contextlib
import csv
import io
import json
import logging
import socket
import zipfile
from pathlib import Path

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_portal as P                                          # noqa: E402  (the harness of the portal)
from fake_moodle import FORMAT_HTML, FORMAT_PLAIN, NO_GRADE, REST_PATH, TOKEN_PATH, UPLOAD_PATH, FakeMoodle  # noqa: E402
from test_web_accessdb import FakeServer, Down                       # noqa: E402  (the fake database)
from test_web_archives import record as agent_record                 # noqa: E402  (a record of the agent)
from web_browser import Browser, IdentityProxy, find_chrome         # noqa: E402
from sreweb.portal.archives import COLUMNS, row_of_record            # noqa: E402
from sreweb.portal.routes import CSP                                 # noqa: E402  (the policy of every page)

CHROME = find_chrome()
pytestmark = pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)")

WEB = Path(__file__).resolve().parents[1] / 'web'            # the real pages, not the stubs of the harness
PROF = P.who('prof', 'Prof Essor', groups=P.TEACHERS)        # an instructor, the identity of the browser
BOB = P.who('bob', 'Bob B')                                  # a student
DB = {'host': 'db.example.org', 'user': 'sre_web', 'name': 'sre'}
#: The Moodle password of the instructor: a value nothing else holds, with what a form encodes.
PASSWORD = 'S3cret pass/word+é&=%41'

D = 'dialog.moodle'
PRIMARY = f'{D} .buttons button.primary'
_RLN, _ID = 1 + COLUMNS.index('rln'), 0


class ReportsServer(FakeServer):
    """The archives table as far as the page and a report read it (``rows``: the id, then the
    columns): the rows listed without their details, the rows of given ids or of their projects,
    with the details when the statement asks for them; the labs for the suggestions."""

    def __init__(self, rows: list):
        super().__init__(table_exists=True)
        self.rows = rows

    def dispatch(self, cursor, sql, args) -> bool:
        if sql.startswith('SELECT DISTINCT'):
            lab = 1 + COLUMNS.index('canonical_lab')
            cursor.description = [('value',)]
            cursor._rows = sorted({(row[lab],) for row in self.rows}) if 'canonical_lab' in sql else []
            return True
        if not sql.startswith('SELECT t.id'):
            return False
        args = list(args or [])
        rows = self.rows
        if ' IN (' in sql:
            ids = set(args[:-1] if sql.rstrip().endswith('LIMIT %s') else args)
            if 't.rln IN' in sql:
                projects = {row[_RLN] for row in rows if row[_ID] in ids}
                rows = [row for row in rows if row[_RLN] in projects]
            else:
                rows = [row for row in rows if row[_ID] in ids]
        elif 't.id = %s' in sql:
            rows = [row for row in rows if row[_ID] == args[0]]
        names = ['id', *COLUMNS]
        if 't.details FROM' not in sql:
            names, rows = names[:-1], [row[:-1] for row in rows]
            if 'JSON_VALUE' in sql:
                names, rows = [*names, 'exam_time_remaining'], [(*row, None) for row in rows]
        cursor.description = [(name,) for name in names]
        cursor._rows = sorted(rows, key=lambda row: (row[_RLN], row[_ID]))
        return True


def evaluation(row_id: int, login: str, *, lab: str = 'sre/dhcp.py', **over) -> tuple:
    """A row of the archives table, its id first: the one evaluation of the project of *login*
    on *lab* (``over``: the record of the agent it comes from)."""
    rln = f"2026102510{row_id:04d}@@@{lab.replace('/', '@')}@@@{login}"
    record = agent_record(archive=f'2026102511{row_id:04d}_{rln}.zst', running_lab_name=rln, lab=lab, login=login, **over)
    return (row_id, *row_of_record('a01', record))


def the_class() -> list:
    """Five students of one lab: what the archives know of each decides who gets the report."""
    return [evaluation(1, 'alice', fullname='Alice A', email='a@x.org', mark=6.7),
            evaluation(2, 'bob', fullname='Bob B', email='', mark=15.0, grade=2.25),
            evaluation(3, 'carol', fullname='Carol C', email='', mark=20.0, grade=3.0),
            evaluation(4, 'dave', fullname='Dave D', email='', mark=0.0, grade=0.0),
            evaluation(5, 'erin', fullname='Erin E', email='erin@x.org', mark=None, maximum_mark=None)]


def school(moodle: FakeMoodle, **assignment) -> tuple:
    """The same class as Moodle knows it, in a course with one assignment graded out of 10 that
    has feedback comments: ``({name: user id}, course id, assignment id)``.  Alice has the e-mail
    address of her archives (in another case, under another name), Bob his login as user name,
    Carol nothing but her name, Dave is David there, Erin another user name but her address; Zoé
    has no report."""
    ids = {'alice': moodle.add_user('Alice Martin', email='A@X.ORG'),
           'bob': moodle.add_user('Robert B', username='bob'),
           'carol': moodle.add_user('Carol C'),
           'david': moodle.add_user('David Dupont', email='david@x.org'),
           'erin': moodle.add_user('Erin E', email='erin@x.org', username='eerin'),
           'zoe': moodle.add_user('Zoé Sansrapport', email='zoe@x.org')}
    course = moodle.add_course('Réseaux', 'R1')
    assign = moodle.add_assignment(course, 'TP dhcp', ids.values(), **{'grade': 10, 'comments': True, **assignment})
    return ids, course, assign


def pdf(login: str, lab: str = 'dhcp') -> tuple:
    """``(name, content)`` of the report of *login* as the fake ``sre`` writes it: the content
    names whose it is."""
    return f'{login}__{lab}.pdf', f'%PDF-1.4 mock {login}__{lab}'.encode()


def files_of(moodle: FakeMoodle, assignment: int, user: int) -> list:
    record = moodle.feedback(assignment, user)
    return [] if record is None else [(f['filename'], f['content']) for f in record['files']]


def count(selector: str) -> str:
    return f"document.querySelectorAll({json.dumps(selector)}).length"


def text(selector: str) -> str:
    return f"(document.querySelector({json.dumps(selector)}) || {{textContent: null}}).textContent"


def texts(selector: str) -> str:
    return f"[...document.querySelectorAll({json.dumps(selector)})].map((e) => e.textContent)"


def shown(selector: str) -> str:
    """Whether the element is there and not hidden."""
    return f"(() => {{ const e = document.querySelector({json.dumps(selector)}); return Boolean(e) && !e.hidden; }})()"


def set_value(selector: str, value: str) -> str:
    """Give a select or a text field its value as the instructor does (the page is told)."""
    return (f"(() => {{ const e = document.querySelector({json.dumps(selector)}); "
            f"if (!e) throw new Error('no element {selector}'); e.value = {json.dumps(value)}; "
            "e.dispatchEvent(new Event(e.tagName === 'SELECT' ? 'change' : 'input', {bubbles: true})); return e.value; })()")


#: The rows of the students step, as the instructor reads them.
ROWS = f"""[...document.querySelectorAll('{D} table.moodle-students tbody tr[data-login]')].map((tr) => {{
  const cells = tr.children;
  const box = cells[0].querySelector('input');
  const pick = cells[2].querySelector('select');
  const grade = cells[3].querySelector('input');
  return {{login: tr.dataset.login, status: tr.dataset.status, ticked: box.checked, locked: box.disabled,
          participant: pick ? pick.value : cells[2].textContent.trim(),
          choices: pick ? [...pick.options].map((o) => o.textContent) : null,
          grade: grade ? grade.value : cells[3].textContent.trim(),
          note: grade ? cells[3].querySelector('span').textContent : '',
          held: cells[4].textContent, result: cells[5] ? cells[5].textContent : null}};
}})"""


async def rows_of(page) -> dict:
    return {row['login']: row for row in await page.evaluate(ROWS)}


async def column(page, key: str) -> list:
    return [row[key] for row in await page.evaluate(ROWS)]


async def open_dialog(page, evaluations: int):
    """Every evaluation of the page selected, then the Moodle button."""
    await page.wait_for(f"{count('#archives tbody tr')} === {evaluations}", what="the evaluations of the page")
    if not await page.evaluate("document.getElementById('archives-select-all').checked"):
        await page.click('#archives-select-all')
    await page.wait_for("!document.getElementById('archives-moodle').disabled", what="the Moodle button enabled")
    await page.click('#archives-moodle')
    await page.wait_for(count(f'{D}[open]'), what="the Moodle dialog")


async def step(page) -> str:
    return await page.evaluate(f"document.querySelector('{D} .moodle-steps [aria-current=step]').dataset.step")


async def idle(page, what: str = "the dialog at rest"):
    """Nothing asked to Moodle is still awaited (Back is disabled meanwhile; the first step has no
    Back: its Connect button is)."""
    await page.wait_for(f"(() => {{ const back = document.querySelector('{D} .buttons button'); "
                        f"return !(back.hidden ? document.querySelector('{PRIMARY}') : back).disabled; }})()", what=what)


async def connect(page, password: str = PASSWORD):
    """The password typed in its field, then the Connect button."""
    await page.evaluate(f"document.querySelector('{D} input[name=password]').focus()")
    await page.insert_text(password)
    assert await page.evaluate(f"document.querySelector('{D} input[name=password]').value") == password
    await page.click(PRIMARY)


async def choose(page, course: int, assignment: int):
    await page.wait_for(f"{count(D + ' select[name=course] option')} > 1", what="the courses of the instructor")
    await page.evaluate(set_value(f'{D} select[name=course]', str(course)))
    await page.wait_for(f"{count(D + ' select[name=assignment] option')} > 1", what="the assignments of the course")
    await page.evaluate(set_value(f'{D} select[name=assignment]', str(assignment)))


async def to_students(page, reports: int):
    """Next on the assignment step, to the table of *reports* rows."""
    await page.wait_for(f"!document.querySelector('{PRIMARY}').disabled", what="Next allowed (reports ready, an assignment)")
    await page.click(PRIMARY)
    await page.wait_for(f"{count(D + ' tr[data-login]')} === {reports}", what="the rows of the students")


async def send(page, timeout: float = 20.0):
    """Send (or Resume), to its end."""
    assert await page.evaluate(text(PRIMARY)) in ('Send', 'Resume')
    await page.click(PRIMARY)
    await page.wait_for(f"{text(PRIMARY)} !== 'Stop'", timeout=timeout, what="the end of the sending")


async def to_the_table(page, moodle, course: int, assignment: int, *, evaluations: int = 5, reports: int = 5):
    """From the Archives page to the table of the students: the three steps."""
    await open_dialog(page, evaluations)
    await connect(page)
    await choose(page, course, assignment)
    await to_students(page, reports)


@contextlib.asynccontextmanager
async def site(tmp_path, moodle: FakeMoodle, rows: list, *, servers: list | None = None, files: bool = False):
    """The portal (proxy mode, the real web directory, the archives table of *rows*, ``[moodle]``
    naming the fake server or *servers*, with the files mode when *files*), the identity proxy
    making the browser the instructor, and the browser: ``(harness, proxy, browser)``."""
    database = ReportsServer(rows)
    if servers is None:
        servers = [{'name': 'Fake Moodle', 'url': moodle.url}]
    over = {**P.PROXY_OVER, 'access_log': {'file': str(tmp_path / 'access.log'), 'journal': False, 'database': DB},
            'archives': {'poll_interval': '1h'}, 'moodle': {'servers': servers, 'files': files}}
    h = P.Harness(tmp_path, auth_mode='proxy', web_over=over, db_connect=(database.connect, (Down,)))
    h.web_dir = WEB
    async with h:
        proxy = IdentityProxy(f'http://127.0.0.1:{h.client.port}', PROF)
        await proxy.start()
        try:
            async with Browser(CHROME) as browser:
                yield h, proxy, browser
        finally:
            await proxy.close()


def dead_url() -> str:
    """The address of a loopback port nobody listens on."""
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return f'http://127.0.0.1:{s.getsockname()[1]}'


class TestSending:
    def test_reports_and_grades_reach_their_students(self, tmp_path):
        """The whole way, and what it leaves behind: nothing of the Moodle account on the portal."""
        async def go():
            async with FakeMoodle() as moodle:
                moodle.password = PASSWORD
                ids, course, assign = school(moodle)
                # what two students already have there: Alice a comment (plain text), a grade and a file,
                # Erin a grade
                moodle.set_feedback(assign, ids['alice'], grade=4.0, files=[('old.pdf', b'old')], comment='Vu & <b>ok</b>',
                                    comment_format=FORMAT_PLAIN)
                moodle.set_feedback(assign, ids['erin'], grade=8.0)
                async with site(tmp_path, moodle, the_class()) as (h, proxy, browser):
                    page = await browser.page(f'{proxy.url}/archives')
                    await open_dialog(page, 5)
                    # step 1: the server of web.toml, the login of the portal proposed, no password; one way only
                    assert await step(page) == 'connect'
                    assert await page.evaluate(shown(f'{D} .moodle-modes')) is False
                    assert await page.evaluate(texts(f'{D} .moodle-steps li')) == ['Connect', 'Assignment', 'Students']
                    assert await page.evaluate(texts(f'{D} select[name=server] option')) == ['Fake Moodle']
                    assert await page.evaluate(f"document.querySelector('{D} input[name=username]').value") == 'prof'
                    await page.wait_for(f"{text(D + ' .moodle-reports')} === '5 report(s) ready (sre/dhcp).'",
                                        what="the reports of the selection")
                    assert moodle.calls == []                                     # nothing asked before the click
                    await connect(page)
                    await page.wait_for(f"{count(D + ' select[name=course] option')} > 1", what="the courses")
                    assert await step(page) == 'assignment'
                    assert await page.evaluate(f"document.querySelector('{D} input[name=password]').value") == ''
                    # step 2: the course, its assignment
                    assert await page.evaluate(texts(f'{D} select[name=course] option')) == ['Choose a course…', 'Réseaux']
                    await choose(page, course, assign)
                    assert await page.evaluate(texts(f'{D} select[name=assignment] option')) == ['Choose an assignment…', 'TP dhcp']
                    await to_students(page, 5)
                    # step 3: who gets what; nothing sent yet
                    assert await step(page) == 'students'
                    assert await page.evaluate(text(f'{D} .moodle-step[data-step=students] > p.muted')) == 'TP dhcp: graded out of 10.'
                    rows = await rows_of(page)
                    assert list(rows) == ['alice', 'bob', 'carol', 'dave', 'erin']
                    assert rows['alice']['participant'] == 'Alice Martin (same e-mail address)'
                    assert rows['bob']['participant'] == 'Robert B (same user name)'
                    assert rows['erin']['participant'] == 'Erin E (same e-mail address)'
                    # the name alone: proposed, not ticked; nobody for Dave; neither is offered a participant taken
                    free = ['— nobody —', 'Carol C', 'David Dupont <david@x.org>', 'Zoé Sansrapport <zoe@x.org>']
                    assert (rows['carol']['participant'], rows['carol']['choices']) == (str(ids['carol']), free)
                    assert (rows['dave']['participant'], rows['dave']['choices']) == ('', free[:1] + free[2:])
                    assert [r['ticked'] for r in rows.values()] == [True, True, False, False, True]
                    assert [r['locked'] for r in rows.values()] == [False, False, False, True, False]
                    # the mark out of 20 brought to the 10 of the assignment; none for Erin
                    assert [r['grade'] for r in rows.values()] == ['3.35', '7.5', '10', '0', '']
                    assert rows['erin']['note'] == 'no mark: the file alone' and rows['alice']['note'] == ''
                    assert [r['held'] for r in rows.values()] == ['4', '', '', '', '8']
                    assert await page.evaluate(text(f'{D} .moodle-counts')) == \
                        '3 of 5 report(s) ticked · 1 without participant · 2 participant(s) of the assignment without report'
                    assert moodle.called('upload') == [] and moodle.called('mod_assign_save_grade') == []

                    # Send: the three reports matched for sure, and nothing for the two others
                    await send(page)
                    rows = await rows_of(page)
                    assert [r['status'] for r in rows.values()] == ['verified', 'verified', '', '', 'verified']
                    assert rows['alice']['result'] == 'Sent and verified' and rows['carol']['result'] == ''
                    assert await page.evaluate(text(f'{D} .progress-box .label')) == '3 sent and verified'
                    assert moodle.feedback(assign, ids['carol']) is None and moodle.feedback(assign, ids['david']) is None
                    assert moodle.feedback(assign, ids['zoe']) is None
                    # (nothing left to send among the ticked rows)
                    assert await page.evaluate(text(PRIMARY)) == 'Resume' and \
                        await page.evaluate(f"document.querySelector('{PRIMARY}').disabled") is True
                    # the instructor ticks Carol, whose name is the same, and chooses David for Dave
                    await page.click(f'{D} tr[data-login="carol"] input[type=checkbox]')
                    await page.evaluate(set_value(f'{D} tr[data-login="dave"] select', str(ids['david'])))
                    rows = await rows_of(page)
                    assert rows['dave']['choices'] == ['— nobody —', 'David Dupont <david@x.org>', 'Zoé Sansrapport <zoe@x.org>']
                    assert rows['carol']['choices'] == ['— nobody —', 'Carol C', 'Zoé Sansrapport <zoe@x.org>']
                    assert (rows['dave']['ticked'], rows['carol']['ticked']) == (True, True)
                    assert await page.evaluate(text(f'{D} .moodle-counts')) == \
                        '5 of 5 report(s) ticked · 1 participant(s) of the assignment without report'
                    await send(page)
                    assert await column(page, 'status') == ['verified'] * 5
                    assert await column(page, 'held') == ['3.35', '7.5', '10', '0', '8']
                    assert await column(page, 'locked') == [True] * 5
                    assert await page.evaluate(text(f'{D} .progress-box .label')) == '5 sent and verified'
                    grading = await page.evaluate(f"document.querySelector('{D} .moodle-step[data-step=students] a').href")
                    assert grading == f"{moodle.url}/mod/assign/view.php?id={moodle.assignments[assign]['cmid']}&action=grading"

                    # in Moodle: each participant has the report of their own login, alone, and the grade
                    for login, name in (('alice', 'alice'), ('bob', 'bob'), ('carol', 'carol'), ('dave', 'david'), ('erin', 'erin')):
                        assert files_of(moodle, assign, ids[name]) == [pdf(login)], login
                        assert moodle.feedback(assign, ids[name])['saves'] == 1, login           # once: Resume sent the others
                    assert moodle.feedback(assign, ids['zoe']) is None
                    grades = {name: moodle.feedback(assign, ids[name])['grade'] for name in ('alice', 'bob', 'carol', 'david', 'erin')}
                    # (Erin's report has no mark: the grade she had stays)
                    assert grades == {'alice': 3.35, 'bob': 7.5, 'carol': 10.0, 'david': 0.0, 'erin': 8.0}
                    # the comment Alice had is as it was stored, the others have none
                    alice = moodle.feedback(assign, ids['alice'])
                    assert (alice['comment'], alice['format']) == ('Vu & <b>ok</b>', FORMAT_PLAIN)
                    assert (moodle.feedback(assign, ids['bob'])['comment'], moodle.feedback(assign, ids['bob'])['format']) == \
                        ('', FORMAT_HTML)
                    assert page.errors == []

                    # -- what never left the browser for the portal --------------------------------
                    secrets = [PASSWORD, *moodle.issued]
                    assert len(moodle.issued) == 2 and moodle.called('token')[0]['password'] == PASSWORD
                    for secret in secrets:
                        assert proxy.sent(secret) == [], secret
                    log = (tmp_path / 'access.log').read_text(encoding='utf-8')
                    kept = await page.evaluate("JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage), "
                                               "document.cookie, location.href, performance.getEntries().map((e) => e.name)])")
                    for secret in secrets:
                        assert secret not in log and secret not in kept
                    # the portal was asked the page, its scripts, what the reports must say and the reports,
                    # once each, with the manifest and one report per student; the log says a report was made
                    posts = [(path, json.loads(body)) for method, path, _, body in proxy.requests if method == 'POST']
                    assert [path for path, _ in posts] == ['/api/archives/report/expected', '/api/archives/report']
                    assert set(posts[0][1]) == {'ids', 'options'} and sorted(posts[0][1]['ids']) == [1, 2, 3, 4, 5]
                    assert posts[0][1]['options']['separate_instances'] is False and 'manifest' not in posts[0][1]['options']
                    assert posts[1][1]['kind'] == 'outline' and posts[1][1]['ids'] == posts[0][1]['ids']
                    assert posts[1][1]['options'] == {**posts[0][1]['options'], 'manifest': True}
                    assert len(posts[1][1]['expected']) == 64
                    reports = [line for line in map(P.parse_line, log.splitlines()) if line['event'] == 'report']
                    assert [(line['kind'], line['status']) for line in reports] == [('expected', '200'), ('outline', '200')]
                    assert 'manifest' in reports[1]['options'].split(',') and reports[1]['host'] == 'a01'
                    assert not [path for path in proxy.paths if 'moodle' in path and not path.startswith('/static/js/moodle_')]
                    # Moodle got plain forms from another origin: no cookie, no address of the page, no preflight
                    assert moodle.preflights == [] and len(moodle.calls) > 20
                    for call in moodle.calls:
                        assert call['path'] in (TOKEN_PATH, REST_PATH, UPLOAD_PATH)
                        assert 'cookie' not in call['headers'] and 'referer' not in call['headers'], call['function']
                        assert call['headers']['origin'] == proxy.url
                        assert call['headers']['content-type'].split(';')[0] in (
                            'application/x-www-form-urlencoded', 'multipart/form-data'), call['function']
                    # one token request, and the token in the body of the others
                    assert len(moodle.called('token')) == 1
                    assert {call['params'].get('wstoken') or call['params'].get('token') for call in moodle.calls[1:]} == \
                        {moodle.issued[0]}
        P.run(go())

    def test_grades_typed_emptied_and_refused(self, tmp_path):
        """The grade of a row is the instructor's to change: a number of the assignment's range
        (a comma accepted), nothing for the file alone; anything else and nothing is sent."""
        async def go():
            async with FakeMoodle() as moodle:
                moodle.password = PASSWORD
                ids, course, assign = school(moodle, comments=False)
                async with site(tmp_path, moodle, the_class()[:2]) as (h, proxy, browser):
                    page = await browser.page(f'{proxy.url}/archives')
                    await to_the_table(page, moodle, course, assign, evaluations=2, reports=2)
                    await page.evaluate(set_value(f'{D} tr[data-login="alice"] input[type=text]', '12'))
                    rows = await rows_of(page)
                    assert rows['alice']['note'] == 'a number from 0 to 10'
                    assert await page.evaluate(f"document.querySelector('{D} tr[data-login=\"alice\"] input[type=text]').className") == \
                        'invalid'
                    await page.click(PRIMARY)
                    await page.wait_for(shown(f'{D} .moodle-error'), what="the refusal")
                    assert await page.evaluate(text(f'{D} .moodle-error')) == 'A grade to send is not a number the assignment accepts.'
                    assert await page.evaluate(text(PRIMARY)) == 'Send'
                    assert moodle.called('upload') == [] and moodle.called('mod_assign_save_grade') == []
                    # a grade of her own for Alice, none for Bob
                    await page.evaluate(set_value(f'{D} tr[data-login="alice"] input[type=text]', ' 9,25 '))
                    await page.evaluate(set_value(f'{D} tr[data-login="bob"] input[type=text]', ''))
                    rows = await rows_of(page)
                    assert (rows['alice']['note'], rows['bob']['note']) == ('', 'no mark: the file alone')
                    await send(page)
                    assert await page.evaluate(shown(f'{D} .moodle-error')) is False
                    assert await column(page, 'status') == ['verified', 'verified']
                    assert await column(page, 'held') == ['9.25', '']
                    assert moodle.feedback(assign, ids['alice'])['grade'] == 9.25
                    assert moodle.feedback(assign, ids['bob'])['grade'] == NO_GRADE
                    assert files_of(moodle, assign, ids['alice']) == [pdf('alice')]
                    assert files_of(moodle, assign, ids['bob']) == [pdf('bob')]
                    # no comment asked nor sent to an assignment without comments
                    saved = moodle.called('mod_assign_save_grade')
                    assert [sorted(call['plugindata']) for call in saved] == [['files_filemanager']] * 2
                    assert [call['grade'] for call in saved] == ['9.25', '-1']
        P.run(go())

    def test_a_grade_moodle_did_not_keep(self, tmp_path):
        """Moodle saves a file and drops its grade without a word in some cases: what it holds is
        read back after each student, and the row says what is there."""
        async def go():
            async with FakeMoodle() as moodle:
                moodle.password = PASSWORD
                ids, course, assign = school(moodle)
                moodle.drop_grades = True
                async with site(tmp_path, moodle, the_class()[:2]) as (h, proxy, browser):
                    page = await browser.page(f'{proxy.url}/archives')
                    await to_the_table(page, moodle, course, assign, evaluations=2, reports=2)
                    await send(page)
                    rows = await rows_of(page)
                    assert [r['status'] for r in rows.values()] == ['failed', 'failed']
                    assert rows['alice']['result'] == 'Failed: Moodle holds no grade'
                    assert await page.evaluate(text(f'{D} .progress-box .label')) == '0 sent and verified, 2 failed'
                    assert await page.evaluate(text(PRIMARY)) == 'Resume'
                    # the rows that failed are sent again by Resume
                    moodle.drop_grades = False
                    await send(page)
                    assert await column(page, 'status') == ['verified', 'verified']
                    assert await column(page, 'result') == ['Sent and verified'] * 2
                    assert (moodle.feedback(assign, ids['alice'])['grade'], moodle.feedback(assign, ids['alice'])['saves']) == (3.35, 2)
                    assert files_of(moodle, assign, ids['alice']) == [pdf('alice')]
        P.run(go())

    def test_stop_resume_and_close(self, tmp_path):
        """Stop ends after the student in hand, Resume sends the others; a dialog closed during a
        sending does the same, and the connection is still there for the next dialog."""
        async def go():
            async with FakeMoodle() as moodle:
                moodle.password = PASSWORD
                ids, course, assign = school(moodle)
                async with site(tmp_path, moodle, the_class()) as (h, proxy, browser):
                    page = await browser.page(f'{proxy.url}/archives')
                    await to_the_table(page, moodle, course, assign)
                    moodle.delay = 0.3                       # a student takes more than a second
                    await page.click(PRIMARY)
                    await page.wait_for(f"{count(D + ' tr[data-status=sending]')} === 1", what="a student being sent")
                    assert await page.evaluate(text(PRIMARY)) == 'Stop'
                    # nothing of the table can be changed meanwhile
                    assert await column(page, 'locked') == [True] * 5
                    assert await page.evaluate(f"document.querySelector('{D} select[name=lab]').disabled") is True
                    assert await page.evaluate(f"document.querySelector('{D} .buttons button').disabled") is True      # Back
                    await page.click(PRIMARY)
                    assert await page.evaluate(f"document.querySelector('{PRIMARY}').disabled") is True
                    await page.wait_for(f"{text(PRIMARY)} === 'Resume'", what="the sending stopped")
                    assert await column(page, 'status') == ['verified', '', '', '', '']
                    assert files_of(moodle, assign, ids['alice']) == [pdf('alice')] and moodle.feedback(assign, ids['bob']) is None
                    assert len(moodle.called('upload')) == 1
                    # Resume, then the dialog closed while Bob is sent: Bob is finished, Erin not begun
                    await page.click(PRIMARY)
                    await page.wait_for(f"{count(D + ' tr[data-login=bob][data-status=sending]')} === 1", what="Bob being sent")
                    await page.click(f'{D} .buttons button:last-child')
                    await page.wait_for(f"{count(D)} === 0", what="the dialog closed")      # (its close event comes a task later)
                    for _ in range(100):
                        if len(moodle.called('mod_assign_get_submission_status')) >= 4:
                            break
                        await asyncio.sleep(0.1)
                    await asyncio.sleep(1.0)
                    assert files_of(moodle, assign, ids['bob']) == [pdf('bob')] and moodle.feedback(assign, ids['bob'])['grade'] == 7.5
                    assert moodle.feedback(assign, ids['erin']) is None and len(moodle.called('upload')) == 2
                    # the next dialog is connected already: no password asked, no token asked again
                    moodle.delay = 0.0
                    await page.click('#archives-moodle')
                    await page.wait_for(f"{count(D + ' select[name=course] option')} > 1", what="the courses of the open connection")
                    assert await step(page) == 'assignment' and len(moodle.called('token')) == 1
                    await choose(page, course, assign)
                    await to_students(page, 5)
                    # what Moodle holds is shown; this dialog knows nothing of what the other sent
                    assert await column(page, 'held') == ['3.35', '7.5', '', '', '']
                    # Back to the first step: connected, as whom, and Disconnect forgets it
                    await page.click(f'{D} .buttons button')
                    await page.click(f'{D} .buttons button')
                    assert await step(page) == 'connect'
                    assert await page.evaluate(text(f'{D} .moodle-connected span')) == 'Connected to Fake Moodle as Prof Essor.'
                    assert await page.evaluate(shown(f'{D} form.moodle-form')) is False
                    await page.click(f'{D} .moodle-connected button')
                    assert await page.evaluate(shown(f'{D} form.moodle-form')) is True
                    assert await page.evaluate(text(PRIMARY)) == 'Connect'
                    calls = len(moodle.calls)
                    await page.click(PRIMARY)                 # no password: nothing asked
                    assert await page.evaluate(text(f'{D} .moodle-error')) == 'Give your Moodle login and password.'
                    assert len(moodle.calls) == calls
        P.run(go())

    def test_moodle_ends_the_connection(self, tmp_path):
        """A token Moodle no longer accepts stops the sending at once and asks for the password
        again; the table is as it was, and Resume goes on."""
        async def go():
            async with FakeMoodle() as moodle:
                moodle.password = PASSWORD
                ids, course, assign = school(moodle)
                async with site(tmp_path, moodle, the_class()) as (h, proxy, browser):
                    page = await browser.page(f'{proxy.url}/archives')
                    await to_the_table(page, moodle, course, assign)
                    await page.evaluate(set_value(f'{D} tr[data-login="dave"] select', str(ids['david'])))
                    await page.evaluate(set_value(f'{D} tr[data-login="bob"] input[type=text]', '6'))
                    moodle.revoke()
                    await page.click(PRIMARY)
                    await page.wait_for(f"{count(D + ' .moodle-steps [data-step=connect][aria-current=step]')} === 1",
                                        what="the first step again")
                    assert await page.evaluate(text(f'{D} .moodle-error')) == \
                        'The connection to Moodle is over, connect again (Invalid token - token not found).'
                    assert await page.evaluate(shown(f'{D} form.moodle-form')) is True
                    assert moodle.called('upload') == [] and moodle.called('mod_assign_save_grade') == []
                    # one student was tried, not the four others
                    assert len(moodle.called('mod_assign_get_submission_status')) == 1
                    await connect(page)
                    await page.wait_for(f"{count(D + ' .moodle-steps [data-step=students][aria-current=step]')} === 1",
                                        what="the table again")
                    await idle(page)
                    rows = await rows_of(page)
                    assert [r['status'] for r in rows.values()] == ['failed', '', '', '', '']
                    assert rows['alice']['result'] == 'Failed: Invalid token - token not found'
                    assert rows['dave']['participant'] == str(ids['david']) and rows['bob']['grade'] == '6'
                    assert await page.evaluate(shown(f'{D} .moodle-error')) is False
                    await send(page)
                    assert await column(page, 'status') == ['verified', 'verified', '', 'verified', 'verified']
                    assert moodle.feedback(assign, ids['bob'])['grade'] == 6.0 and files_of(moodle, assign, ids['david']) == [pdf('dave')]
                    assert len(moodle.called('token')) == 2 and len(moodle.issued) == 4
        P.run(go())


class TestConnection:
    def test_a_wrong_password_is_tried_once(self, tmp_path):
        """One request per click, Moodle's own words, the field emptied: an account is locked
        after a few wrong passwords.  Enter in the form connects like the button."""
        async def go():
            async with FakeMoodle() as moodle:
                moodle.password = PASSWORD
                ids, course, assign = school(moodle)
                async with site(tmp_path, moodle, the_class()) as (h, proxy, browser):
                    page = await browser.page(f'{proxy.url}/archives')
                    await open_dialog(page, 5)
                    await connect(page, 'not the password')
                    await page.wait_for(shown(f'{D} .moodle-error'), what="Moodle's refusal")
                    assert await page.evaluate(text(f'{D} .moodle-error')) == 'Moodle answered: Invalid login, please try again'
                    await idle(page)
                    assert await step(page) == 'connect' and await page.evaluate(text(PRIMARY)) == 'Connect'
                    assert await page.evaluate(f"document.querySelector('{D} input[name=password]').value") == ''
                    await asyncio.sleep(0.5)
                    assert moodle.wrong_passwords == 1 and [call['function'] for call in moodle.calls] == ['token']
                    assert proxy.sent('not the password') == []
                    # another login, the password, Enter
                    await page.evaluate(set_value(f'{D} input[name=username]', ' prof '))
                    await page.evaluate(f"document.querySelector('{D} input[name=password]').focus()")
                    await page.insert_text(PASSWORD)
                    await page.press_enter()
                    await page.wait_for(f"{count(D + ' select[name=course] option')} > 1", what="the courses")
                    assert await step(page) == 'assignment' and await page.evaluate(shown(f'{D} .moodle-error')) is False
                    assert [call['function'] for call in moodle.calls] == [
                        'token', 'token', 'core_webservice_get_site_info', 'core_enrol_get_users_courses']
                    assert moodle.called('token')[1] == {'username': 'prof', 'password': PASSWORD, 'service': 'moodle_mobile_app'}
        P.run(go())

    def test_a_server_that_does_not_answer_or_lacks_the_service(self, tmp_path):
        async def go():
            async with FakeMoodle() as moodle:
                moodle.password = PASSWORD
                ids, course, assign = school(moodle)
                servers = [{'name': 'Nobody there', 'url': dead_url()}, {'name': 'Fake Moodle', 'url': moodle.url}]
                async with site(tmp_path, moodle, the_class(), servers=servers) as (h, proxy, browser):
                    page = await browser.page(f'{proxy.url}/archives')
                    await open_dialog(page, 5)
                    assert await page.evaluate(texts(f'{D} select[name=server] option')) == ['Nobody there', 'Fake Moodle']
                    await connect(page)
                    await page.wait_for(shown(f'{D} .moodle-error'), what="the error of the connection")
                    message = await page.evaluate(text(f'{D} .moodle-error'))
                    assert message.startswith('The Moodle server does not answer (') and moodle.calls == []
                    await idle(page)
                    assert await step(page) == 'connect'
                    assert await page.evaluate(f"document.querySelector('{D} input[name=password]').value") == ''
                    # a Moodle whose mobile service lacks a function the sending needs: said at once
                    moodle.functions.remove('mod_assign_save_grade')
                    await page.evaluate(set_value(f'{D} select[name=server]', '1'))
                    await connect(page)
                    await page.wait_for(f"{text(D + ' .moodle-error')}.includes('mod_assign_save_grade')", what="what lacks")
                    assert await page.evaluate(text(f'{D} .moodle-error')) == \
                        'This Moodle server does not offer what the sending needs (mod_assign_save_grade).'
                    await idle(page)
                    assert await step(page) == 'connect' and await page.evaluate(shown(f'{D} form.moodle-form')) is True
                    # with it, the same dialog connects
                    moodle.functions.append('mod_assign_save_grade')
                    await connect(page)
                    await choose(page, course, assign)
                    await to_students(page, 5)
                    assert await page.evaluate(shown(f'{D} .moodle-error')) is False
        P.run(go())


class TestAssignment:
    def test_the_assignments_of_a_course(self, tmp_path):
        """An assignment that cannot take the reports says why and goes no further; the link to
        Moodle's own form, Refresh after it; an assignment without a grade in points takes the
        files alone."""
        async def go():
            async with FakeMoodle() as moodle:
                moodle.password = PASSWORD
                ids, course, assign = school(moodle)
                people = list(ids.values())
                no_files = moodle.add_assignment(course, 'Sans fichiers', people, feedback_files=False)
                blind = moodle.add_assignment(course, 'Anonyme', people, blindmarking=True)
                team = moodle.add_assignment(course, 'En groupes', people, teamsubmission=True)
                workflow = moodle.add_assignment(course, 'Par étapes', people, markingworkflow=True)
                scale = moodle.add_assignment(course, 'Barème', people, grade=-3)
                other = moodle.add_course('Autre cours')
                async with site(tmp_path, moodle, the_class()[:2]) as (h, proxy, browser):
                    page = await browser.page(f'{proxy.url}/archives')
                    await open_dialog(page, 2)
                    await connect(page)
                    await page.wait_for(f"{count(D + ' select[name=course] option')} > 1", what="the courses")
                    assert await page.evaluate(texts(f'{D} select[name=course] option')) == ['Choose a course…', 'Autre cours', 'Réseaux']
                    assert await page.evaluate(f"document.querySelector('{D} select[name=assignment]').disabled") is True
                    assert await page.evaluate(shown(f'{D} .moodle-create')) is False
                    await page.evaluate(set_value(f'{D} select[name=course]', str(course)))
                    await page.wait_for(f"{count(D + ' select[name=assignment] option')} === 7", what="the six assignments")
                    assert sorted(await page.evaluate(texts(f'{D} select[name=assignment] option'))) == sorted([
                        'Choose an assignment…', 'TP dhcp', 'Barème', 'Sans fichiers — the feedback type "Feedback files" is not enabled',
                        'Anonyme — anonymous submissions are on', 'En groupes — students submit in groups',
                        'Par étapes — the marking workflow is on'])
                    await page.wait_for(f"{text(D + ' .moodle-reports')}.includes('ready')", what="the reports")
                    for refused, reason in ((no_files, 'the feedback type "Feedback files" is not enabled'),
                                            (blind, 'anonymous submissions are on'), (team, 'students submit in groups'),
                                            (workflow, 'the marking workflow is on')):
                        await page.evaluate(set_value(f'{D} select[name=assignment]', str(refused)))
                        assert await page.evaluate(text(f'{D} .moodle-problem')) == f'This assignment cannot take the reports: {reason}.'
                        assert await page.evaluate(f"document.querySelector('{PRIMARY}').disabled") is True
                    await page.evaluate(set_value(f'{D} select[name=assignment]', str(assign)))
                    assert await page.evaluate(shown(f'{D} .moodle-problem')) is False
                    assert await page.evaluate(f"document.querySelector('{PRIMARY}').disabled") is False
                    # the link to the form of Moodle, in another tab that learns nothing of this one
                    link = await page.evaluate(f"(() => {{ const a = document.querySelector('{D} .moodle-create a'); "
                                               "return [a.href, a.target, a.rel]; })()")
                    assert link == [f'{moodle.url}/course/modedit.php?add=assign&course={course}&section=0', '_blank',
                                    'noopener noreferrer']
                    # an assignment made meanwhile is listed by Refresh, the choice kept
                    made = moodle.add_assignment(course, 'TP du jour', people)
                    await page.click(f'{D} .moodle-step[data-step=assignment] button')
                    await page.wait_for(f"{count(D + ' select[name=assignment] option')} === 8", what="the new assignment")
                    assert await page.evaluate(f"document.querySelector('{D} select[name=assignment]').value") == str(assign)
                    assert 'TP du jour' in await page.evaluate(texts(f'{D} select[name=assignment] option'))
                    # a course without assignment
                    await page.evaluate(set_value(f'{D} select[name=course]', str(other)))
                    await idle(page)
                    assert await page.evaluate(texts(f'{D} select[name=assignment] option')) == ['(no assignment)']
                    assert await page.evaluate(f"document.querySelector('{PRIMARY}').disabled") is True
                    assert (await page.evaluate(f"document.querySelector('{D} .moodle-create a').href")).endswith(f'course={other}&section=0')
                    # a scale: no grade to send, the files go
                    await choose(page, course, scale)
                    await to_students(page, 2)
                    assert await page.evaluate(text(f'{D} .moodle-step[data-step=students] > p.muted')) == \
                        'Barème: no grade in points there, the files alone are sent.'
                    assert await column(page, 'grade') == ['the file alone'] * 2
                    await send(page)
                    assert await column(page, 'status') == ['verified', 'verified']
                    assert files_of(moodle, scale, ids['alice']) == [pdf('alice')]
                    assert moodle.feedback(scale, ids['alice'])['grade'] == NO_GRADE
                    assert moodle.feedback(made, ids['alice']) is None and moodle.feedback(assign, ids['alice']) is None
        P.run(go())

    def test_one_lab_per_sending(self, tmp_path):
        """A selection of two labs: one is sent (an assignment holds one grade per student), and
        one report per student whatever the option of the page says."""
        async def go():
            async with FakeMoodle() as moodle:
                moodle.password = PASSWORD
                ids, course, assign = school(moodle, comments=False)
                rows = [*the_class()[:2],
                        evaluation(6, 'alice', lab='sre/dns.py', fullname='Alice A', email='a@x.org', mark=18.0, grade=2.7),
                        evaluation(7, 'alice', lab='sre/dns.py', fullname='Alice A', email='a@x.org', mark=12.0, grade=1.8)]
                async with site(tmp_path, moodle, rows) as (h, proxy, browser):
                    page = await browser.page(f'{proxy.url}/archives')
                    await page.wait_for(f"{count('#archives tbody tr')} === 4", what="the evaluations")
                    await page.click('#archives-selection input[name=separate_instances]')
                    await open_dialog(page, 4)
                    await page.wait_for(f"{text(D + ' .moodle-reports')} === '3 report(s) ready, of 2 labs.'", what="the reports")
                    await connect(page)
                    await choose(page, course, assign)
                    await to_students(page, 2)
                    assert await page.evaluate(shown(f'{D} label.moodle-lab')) is True
                    assert await page.evaluate(texts(f'{D} select[name=lab] option')) == ['sre/dhcp (2)', 'sre/dns (1)']
                    assert await column(page, 'login') == ['alice', 'bob']
                    assert await page.evaluate(text(f'{D} .moodle-step[data-step=students] > p.muted')) == \
                        'TP dhcp: graded out of 10. One report per student is sent, whatever the option of the page.'
                    # the other lab: Alice's two projects of it are one report, with her best mark
                    await page.evaluate(set_value(f'{D} select[name=lab]', 'sre/dns'))
                    assert await column(page, 'login') == ['alice'] and await column(page, 'grade') == ['9']
                    await send(page)
                    assert await column(page, 'status') == ['verified']
                    assert files_of(moodle, assign, ids['alice']) == [pdf('alice', 'dns')]
                    assert moodle.feedback(assign, ids['alice'])['grade'] == 9.0 and moodle.feedback(assign, ids['bob']) is None
                    # the lab of a sending that began is not changed
                    assert await page.evaluate(f"document.querySelector('{D} select[name=lab]').disabled") is True
                    body = next(json.loads(body) for method, path, _, body in proxy.requests if path == '/api/archives/report')
                    assert body['options']['separate_instances'] is False and body['options']['manifest'] is True
        P.run(go())


# ---------------------------------------------------------------------------------------------
# the files mode
# ---------------------------------------------------------------------------------------------

#: What the browser is given to save is recorded instead of written: the link clicked, its blob.
SAVE_HOOK = ("(() => { window.saved = []; window.blobs = []; const make = URL.createObjectURL;"
             " URL.createObjectURL = (blob) => { window.blobs.push(blob); return make.call(URL, blob); };"
             " HTMLAnchorElement.prototype.click = function () {"
             " window.saved.push({name: this.download, href: this.href, inDialog: !!this.closest('dialog')}); }; })()")
SHEET = f'{D} input[name=worksheet]'
SHEET_BOX = f'{D} .moodle-sheet'
ERROR = f'{D} .moodle-error'
NOT_CSV = ('This file is not a worksheet as Moodle writes it (a CSV text in UTF-8): download it again from the '
           'assignment and give it without opening it in a spreadsheet.')
NO_IDENTIFIERS = 'This file is not the grading worksheet of a Moodle assignment: no column of participant identifiers in it.'


def give_file(name: str, data: bytes) -> str:
    """Put a file in the worksheet field as a file chosen by the instructor is (the page is told)."""
    return ("(() => { const input = document.querySelector(%s);"
            " const bytes = Uint8Array.from(atob(%s), (c) => c.charCodeAt(0));"
            " const data = new DataTransfer(); data.items.add(new File([bytes], %s, {type: 'text/csv'}));"
            " input.files = data.files; input.dispatchEvent(new Event('change', {bubbles: true}));"
            " return input.files.length; })()"
            % (json.dumps(SHEET), json.dumps(base64.b64encode(data).decode('ascii')), json.dumps(name)))


async def saved_file(page, index: int) -> tuple:
    """``(name, content)`` of the *index*-th file handed to the browser (``SAVE_HOOK``)."""
    await page.wait_for(f"window.saved.length > {index}", what="a file handed to the browser")
    saved = await page.evaluate(f"window.saved[{index}]")
    assert saved['href'].startswith('blob:') and saved['inDialog'] is True
    content = await page.evaluate(
        f"window.blobs[{index}].arrayBuffer().then((b) => {{ let s = ''; "
        "for (const x of new Uint8Array(b)) { s += String.fromCharCode(x); } return btoa(s); })")
    return saved['name'], base64.b64decode(content)


def table_of(data: bytes, delimiter: str = ',') -> list:
    """The rows of a worksheet."""
    return list(csv.reader(io.StringIO(data.decode('utf-8').removeprefix('\ufeff'), newline=''), delimiter=delimiter))


def written(rows: list) -> bytes:
    out = io.StringIO(newline='')
    csv.writer(out, lineterminator='\n').writerows(rows)
    return out.getvalue().encode('utf-8')


async def column_choice(page, key: str) -> str:
    """The name of the worksheet column the dialog takes for *key*."""
    return await page.evaluate(f"(() => {{ const s = document.querySelector('{D} select[name=column-{key}]'); "
                               "return s.selectedOptions[0].textContent; })()")


async def give_worksheet(page, name: str, data: bytes):
    """A worksheet given, up to the box of its columns."""
    assert await page.evaluate(give_file(name, data)) == 1
    await page.wait_for(shown(SHEET_BOX), what="the worksheet read")


async def next_step(page, expected: str):
    await page.wait_for(f"!document.querySelector('{PRIMARY}').disabled", what=f"Next allowed, to {expected}")
    assert await page.evaluate(text(PRIMARY)) == 'Next'
    await page.click(PRIMARY)
    await page.wait_for(f"document.querySelector('{D} .moodle-steps [aria-current=step]').dataset.step === '{expected}'",
                        what=f"the step {expected}")


class TestFiles:
    def test_the_two_files_reach_their_students(self, tmp_path):
        """The whole way with a worksheet in French: the reports matched on its columns, the two
        files, and Moodle reading them; nothing asked to a Moodle server, nothing of the worksheet
        sent to the portal."""
        async def go():
            async with FakeMoodle() as moodle:
                moodle.identity = ['email', 'username']
                ids, course, assign = school(moodle)
                # what two students already have there: Alice a comment, a grade and a file, Erin a grade
                moodle.set_feedback(assign, ids['alice'], grade=4.0, files=[('old.pdf', b'old')], comment='Vu & <b>ok</b>',
                                    comment_format=FORMAT_PLAIN)
                moodle.set_feedback(assign, ids['erin'], grade=8.0)
                sheet = moodle.worksheet(assign, 'fr')
                numbers = {name: moodle.unique_id(assign, user) for name, user in ids.items()}
                header = table_of(sheet)[0]
                assert header[:3] == ['Identifiant', 'Nom complet', 'Adresse de courriel'] and header[5] == 'Note'
                async with site(tmp_path, moodle, the_class(), files=True) as (h, proxy, browser):
                    page = await browser.page(f'{proxy.url}/archives')
                    await open_dialog(page, 5)
                    # the two ways of this site; the direct one first
                    assert await page.evaluate(shown(f'{D} .moodle-modes')) is True
                    assert await page.evaluate(texts(f'{D} .moodle-modes button')) == ['Direct sending', 'With files']
                    assert await page.evaluate(texts(f'{D} .moodle-modes button[aria-selected=true]')) == ['Direct sending']
                    assert await step(page) == 'connect'
                    await page.click(f'{D} .moodle-modes button[data-mode=files]')
                    assert await step(page) == 'worksheet'
                    assert await page.evaluate(texts(f'{D} .moodle-steps li')) == ['Worksheet', 'Students', 'Files']
                    assert await page.evaluate(texts(f'{D} .moodle-modes button[aria-selected=true]')) == ['With files']
                    assert await page.evaluate(shown(f'{D} .moodle-step[data-step=connect]')) is False
                    await page.wait_for(f"{text(D + ' .moodle-reports')} === '5 report(s) ready (sre/dhcp).'",
                                        what="the reports of the selection")
                    # no worksheet: no next step
                    assert await page.evaluate(f"document.querySelector('{PRIMARY}').disabled") is True
                    assert await page.evaluate(shown(SHEET_BOX)) is False
                    before = len(proxy.requests)

                    # step 1: the worksheet, its columns found by their French names
                    await give_worksheet(page, 'Notes-TP dhcp.csv', sheet)
                    assert await page.evaluate(text(f'{D} .moodle-sheet-summary')) == \
                        '6 participant(s) in the worksheet, graded out of 10.'
                    assert [await column_choice(page, key) for key in ('fullname', 'email', 'username', 'grade')] == \
                        [header[1], header[2], header[3], 'Note']
                    # (the identifiers are no choice: every other column is)
                    assert await page.evaluate(texts(f'{D} select[name=column-grade] option')) == ['\u2014 none \u2014', *header[1:]]

                    # step 2: who gets what
                    await next_step(page, 'students')
                    await page.wait_for(f"{count(D + ' tr[data-login]')} === 5", what="the rows of the students")
                    assert await page.evaluate(text(f'{D} .moodle-step[data-step=students] > p.muted')) == \
                        'Notes-TP dhcp.csv: graded out of 10.'
                    assert await page.evaluate(texts(f'{D} table.moodle-students thead th')) == \
                        ['', 'Student', 'Participant in Moodle', 'Grade to send', 'In Moodle']
                    rows = await rows_of(page)
                    assert list(rows) == ['alice', 'bob', 'carol', 'dave', 'erin']
                    assert rows['alice']['participant'] == 'Alice Martin (same e-mail address)'
                    assert rows['bob']['participant'] == 'Robert B (same user name)'
                    assert rows['erin']['participant'] == 'Erin E (same e-mail address)'
                    free = ['\u2014 nobody \u2014', 'Carol C', 'David Dupont <david@x.org>', 'Zo\u00e9 Sansrapport <zoe@x.org>']
                    assert (rows['carol']['participant'], rows['carol']['choices']) == (str(numbers['carol']), free)
                    assert (rows['dave']['participant'], rows['dave']['choices']) == ('', free[:1] + free[2:])
                    assert [r['ticked'] for r in rows.values()] == [True, True, False, False, True]
                    assert [r['grade'] for r in rows.values()] == ['3.35', '7.5', '10', '0', '']
                    assert rows['erin']['note'] == 'no mark: the file alone'
                    # the grades the worksheet holds, read with their comma
                    assert [r['held'] for r in rows.values()] == ['4', '', '', '', '8']
                    assert [r['result'] for r in rows.values()] == [None] * 5
                    assert await page.evaluate(text(f'{D} .moodle-counts')) == \
                        '3 of 5 report(s) ticked \u00b7 1 without participant \u00b7 2 participant(s) of the assignment without report'
                    notes = f'{D} .moodle-step[data-step=students] > p.muted:not(.moodle-counts)'
                    assert await page.evaluate(f"[...document.querySelectorAll({json.dumps(notes)})]"
                                               ".filter((p) => !p.hidden).map((p) => p.textContent.slice(0, 26))") == \
                        ['Notes-TP dhcp.csv: graded ', 'Nothing is sent from here:']
                    # the instructor ticks Carol, chooses David for Dave, and types a grade with a comma for Bob
                    await page.click(f'{D} tr[data-login="carol"] input[type=checkbox]')
                    await page.evaluate(set_value(f'{D} tr[data-login="dave"] select', str(numbers['david'])))
                    await page.evaluate(set_value(f'{D} tr[data-login="bob"] td.moodle-grade input', '8,25'))
                    assert await column(page, 'ticked') == [True] * 5

                    # step 3: the two files
                    await page.evaluate(SAVE_HOOK)
                    await next_step(page, 'files')
                    assert await page.evaluate(shown(PRIMARY)) is False
                    assert await page.evaluate(text(f'{D} .moodle-files-summary')) == \
                        '4 grade(s) written in the worksheet, 5 report(s) in the zip.'
                    await page.click(f'{D} button[data-file=worksheet]')
                    name, filled = await saved_file(page, 0)
                    assert name == 'Notes-TP dhcp-grades.csv'
                    await page.click(f'{D} button[data-file=zip]')
                    name, archive = await saved_file(page, 1)
                    assert name == 'feedback-dhcp.zip'
                    assert page.errors == []

                    # the worksheet: the one given, with four grades written, a point as their decimal sign
                    old, new = table_of(sheet), table_of(filled)
                    at = header.index('Note')
                    by_number = {row[0]: row for row in new[1:]}
                    assert {name: by_number[f'Participant{number}'][at] for name, number in numbers.items()} == \
                        {'alice': '3.35', 'bob': '8.25', 'carol': '10', 'david': '0', 'erin': '8,00', 'zoe': ''}
                    assert [row[:at] + row[at + 1:] for row in new] == [row[:at] + row[at + 1:] for row in old]
                    assert filled.startswith('\ufeff'.encode()) and filled.count(b'\n') == sheet.count(b'\n')
                    # the zip: each report under the name Moodle reads its participant from
                    with zipfile.ZipFile(io.BytesIO(archive)) as z:
                        assert z.testzip() is None
                        assert sorted(z.namelist()) == sorted([
                            f"Alice Martin_{numbers['alice']}_assignsubmission_file_alice__dhcp.pdf",
                            f"Robert B_{numbers['bob']}_assignsubmission_file_bob__dhcp.pdf",
                            f"Carol C_{numbers['carol']}_assignsubmission_file_carol__dhcp.pdf",
                            f"David Dupont_{numbers['david']}_assignsubmission_file_dave__dhcp.pdf",
                            f"Erin E_{numbers['erin']}_assignsubmission_file_erin__dhcp.pdf"])

                    # in Moodle, as the dialog says: the worksheet first, with the box ticked, then the zip
                    assert moodle.calls == [] and moodle.preflights == []
                    assert moodle.import_worksheet(assign, filled, 'fr', ignore_modified=True) == {'grades': 4, 'comments': 0}
                    assert moodle.import_feedback_zip(assign, archive) == {'users': 5, 'added': 5, 'updated': 0}
                    grades = {name: moodle.feedback(assign, ids[name])['grade'] for name in ('alice', 'bob', 'carol', 'david', 'erin')}
                    assert grades == {'alice': 3.35, 'bob': 8.25, 'carol': 10.0, 'david': 0.0, 'erin': 8.0}
                    # each participant has the report of their own login; the file Alice had stays, and her comment
                    assert files_of(moodle, assign, ids['alice']) == [('old.pdf', b'old'), pdf('alice')]
                    for login, name in (('bob', 'bob'), ('carol', 'carol'), ('dave', 'david'), ('erin', 'erin')):
                        assert files_of(moodle, assign, ids[name]) == [pdf(login)], login
                    assert moodle.feedback(assign, ids['zoe']) is None
                    assert moodle.feedback(assign, ids['alice'])['comment'] == 'Vu & <b>ok</b>'

                    # -- what never left the browser ------------------------------------------------
                    # no Moodle server was asked anything
                    assert moodle.calls == [] and moodle.preflights == []
                    # the portal was asked what the reports must say and the reports, once, and nothing since
                    # the worksheet was given
                    posts = [(path, json.loads(body)) for method, path, _, body in proxy.requests if method == 'POST']
                    assert [path for path, _ in posts] == ['/api/archives/report/expected', '/api/archives/report']
                    assert posts[1][1]['options']['manifest'] is True and 'manifest' not in posts[0][1]['options']
                    assert [(method, path) for method, path, _, body in proxy.requests[before:] if method != 'GET' or body] == []
                    # ... and nothing of the worksheet is in any request or WebSocket frame it received
                    for value in ('Zo\u00e9 Sansrapport', 'zoe@x.org', 'David Dupont', 'david@x.org', 'Robert B', 'Identifiant',
                                  'Notes-TP dhcp', 'assignsubmission', *[f'Participant{n}' for n in numbers.values()],
                                  *[str(n) for n in numbers.values()]):
                        assert proxy.sent(value) == [], value
                    kept = await page.evaluate("JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage), "
                                               "document.cookie, location.href])")
                    assert 'zoe@x.org' not in kept and str(numbers['zoe']) not in kept

                    # Back, and the direct way again: nothing of the worksheet's table there
                    await page.click(f'{D} .buttons button')
                    assert await step(page) == 'students'
                    await page.click(f'{D} .moodle-modes button[data-mode=direct]')
                    assert await step(page) == 'connect' and await page.evaluate(count(f'{D} tr[data-login]')) == 0
                    # the way chosen last is the one the dialog opens with
                    await page.click(f'{D} .moodle-modes button[data-mode=files]')
                    await page.evaluate(f"[...document.querySelectorAll('{D} .buttons button')].pop().click()")
                    await page.wait_for(f"{count(D)} === 0", what="the dialog closed")
                    await open_dialog(page, 5)
                    assert await step(page) == 'worksheet'
                    assert await page.evaluate(f"document.querySelector('{SHEET}').files.length") == 0
        P.run(go())

    def test_a_site_with_the_files_mode_alone(self, tmp_path):
        """``files = true`` without a server: one way, no Moodle server the page may reach; a
        worksheet in a language whose column names are not known, the column of the user names
        named by the instructor; an assignment without points; files that are no worksheet."""
        async def go():
            data = FakeMoodle()                 # the content of a Moodle: what its files hold, how it reads them
            data.identity = ['email', 'username']
            ids, course, assign = school(data)
            scale = data.add_assignment(course, 'Avis', ids.values(), grade=-3)
            rows = table_of(data.worksheet(assign, 'fr'))
            rows[0] = ['Identificador', 'Nombre completo', 'Direcci\u00f3n de correo', 'Nombre de usuario', 'Estado',
                       'Calificaci\u00f3n', 'Calificaci\u00f3n m\u00e1xima', 'La calificaci\u00f3n puede ser cambiada',
                       '\u00daltima modificaci\u00f3n (calificaci\u00f3n)', 'Comentarios de retroalimentaci\u00f3n']
            spanish = written(rows)
            numbers = {name: data.unique_id(assign, user) for name, user in ids.items()}
            async with FakeMoodle() as moodle:
                async with site(tmp_path, moodle, the_class(), servers=[], files=True) as (h, proxy, browser):
                    async with aiohttp.ClientSession() as session:
                        async with session.get(f'{proxy.url}/archives') as resp:
                            assert resp.status == 200 and resp.headers['Content-Security-Policy'] == CSP
                    page = await browser.page(f'{proxy.url}/archives')
                    # the policy of every page: a Moodle server is out of reach
                    answer = await page.evaluate(FETCH % json.dumps(moodle.url + TOKEN_PATH))
                    assert answer.startswith('refused: ') and moodle.calls == [] and moodle.preflights == []
                    await open_dialog(page, 5)
                    assert await page.evaluate(shown(f'{D} .moodle-modes')) is False
                    assert await step(page) == 'worksheet'
                    assert await page.evaluate(texts(f'{D} .moodle-steps li')) == ['Worksheet', 'Students', 'Files']
                    assert await page.evaluate(shown(f'{D} .buttons button')) is False          # no step before

                    # files that are no worksheet: said, and no next step
                    for name, content, message in (
                            ('report.pdf', b'%PDF-1.4 \xff\xfe\x00 binary', NOT_CSV),
                            ('notes.csv', written(rows).decode().encode('utf-16'), NOT_CSV),
                            ('list.csv', b'Name,Group,Grade\nAlice,A,12\nBob,B,13\n', NO_IDENTIFIERS),
                            ('cut.csv', written([rows[0], rows[1], rows[2] + ['x'], *rows[3:]]),
                             'The row 3 of this file has not the columns of the first one: it is not a worksheet as Moodle '
                             'writes it.')):
                        assert await page.evaluate(give_file(name, content)) == 1
                        await page.wait_for(f"{text(ERROR)} === {json.dumps(message)}", what=f"{name} refused")
                        assert await page.evaluate(shown(SHEET_BOX)) is False
                        assert await page.evaluate(f"document.querySelector('{PRIMARY}').disabled") is True

                    # a worksheet whose column names are not known: found by what the columns hold, but the user names
                    await give_worksheet(page, 'calificaciones.csv', spanish)
                    assert await page.evaluate(shown(ERROR)) is False
                    assert await page.evaluate(text(f'{D} .moodle-sheet-summary')) == \
                        '6 participant(s) in the worksheet, graded out of 10.'
                    assert [await column_choice(page, key) for key in ('fullname', 'email', 'username', 'grade')] == \
                        ['Nombre completo', 'Direcci\u00f3n de correo', '\u2014 none \u2014', 'Calificaci\u00f3n']
                    await next_step(page, 'students')
                    rows_shown = await rows_of(page)
                    assert rows_shown['alice']['participant'] == 'Alice Martin (same e-mail address)'
                    assert rows_shown['bob']['participant'] == ''                         # nobody: no user name to go by
                    assert [r['ticked'] for r in rows_shown.values()] == [True, False, False, False, True]
                    # the instructor names the column: Bob is found
                    await page.click(f'{D} .buttons button')
                    assert await step(page) == 'worksheet'
                    await page.evaluate(set_value(f'{D} select[name=column-username]', '3'))
                    await next_step(page, 'students')
                    rows_shown = await rows_of(page)
                    assert rows_shown['bob']['participant'] == 'Robert B (same user name)'
                    assert [r['ticked'] for r in rows_shown.values()] == [True, True, False, False, True]
                    await page.evaluate(SAVE_HOOK)
                    await next_step(page, 'files')
                    assert await page.evaluate(text(f'{D} .moodle-files-summary')) == \
                        '2 grade(s) written in the worksheet, 3 report(s) in the zip.'
                    await page.click(f'{D} button[data-file=worksheet]')
                    name, filled = await saved_file(page, 0)
                    assert name == 'calificaciones-grades.csv'
                    grades = {row[0]: row[5] for row in table_of(filled)[1:]}
                    assert grades == {f"Participant{numbers['alice']}": '3.35', f"Participant{numbers['bob']}": '7.5',
                                      f"Participant{numbers['carol']}": '', f"Participant{numbers['david']}": '',
                                      f"Participant{numbers['erin']}": '', f"Participant{numbers['zoe']}": ''}
                    await page.click(f'{D} button[data-file=zip]')
                    name, archive = await saved_file(page, 1)
                    assert data.import_feedback_zip(assign, archive) == {'users': 3, 'added': 3, 'updated': 0}
                    for login in ('alice', 'bob', 'erin'):
                        assert files_of(data, assign, ids[login]) == [pdf(login)], login
                    assert data.feedback(assign, ids['carol']) is None and data.feedback(assign, ids['david']) is None

                    # another worksheet, of an assignment graded with a scale: the reports alone
                    await page.click(f'{D} .buttons button')
                    await page.click(f'{D} .buttons button')
                    assert await step(page) == 'worksheet'
                    await give_worksheet(page, 'Avis.csv', data.worksheet(scale, 'en'))
                    assert await page.evaluate(text(f'{D} .moodle-sheet-summary')) == \
                        '6 participant(s) in the worksheet; no grade in points there: the zip of the reports alone is made.'
                    await next_step(page, 'students')
                    assert await page.evaluate(text(f'{D} .moodle-step[data-step=students] > p.muted')) == \
                        'Avis.csv: no grade in points there, the files alone are sent.'
                    assert set(await column(page, 'grade')) == {'the file alone'}
                    assert await column(page, 'ticked') == [True, True, False, False, True]
                    await next_step(page, 'files')
                    assert await page.evaluate(text(f'{D} .moodle-files-summary')) == \
                        '3 report(s) in the zip; no grade to write: the worksheet is not needed.'
                    assert await page.evaluate(shown(f'{D} button[data-file=worksheet]')) is False
                    assert await page.evaluate(shown(f'{D} button[data-file=zip]')) is True
                    await page.click(f'{D} button[data-file=zip]')
                    name, archive = await saved_file(page, 2)
                    assert data.import_feedback_zip(scale, archive) == {'users': 3, 'added': 3, 'updated': 0}
                    assert files_of(data, scale, ids['bob']) == [pdf('bob')]
                    assert page.errors == []
                    # nothing but the reports (what they must say, then the files) was asked to the portal,
                    # and no Moodle server anything
                    assert [path for method, path, _, _ in proxy.requests if method == 'POST'] == [
                        '/api/archives/report/expected', '/api/archives/report']
                    assert moodle.calls == [] and moodle.preflights == []
        P.run(go())


#: What the fake ``sre`` of the host tells in its manifest in place of the truth.
OTHERWISE = 'MOCK_REPORT_MANIFEST'
REFUSED = ('The reports built by the host a01 do not say what the Archives table says, for {n} report(s) ({first}). '
           'Nothing can be sent. Try again; if it happens again, tell the administrator of the site.')
REPORTS_LINE = f'{D} .moodle-reports'
RETRY = f'{D} .moodle-reports-line button'


class TestAHostThatTellsOtherwise:
    """The reports and their manifest are built by one host of the pool, from the records the
    portal sent it.  What the dialog uses (who each report is for, the mark) is what the portal
    said of its own rows; a zip whose manifest says anything else is refused whole."""

    @staticmethod
    async def refused(page, first: str, n: int = 1):
        """The line of the reports says the refusal, and offers to try again."""
        await page.wait_for(f"document.querySelector('{REPORTS_LINE}').classList.contains('error')", what="the reports refused")
        assert await page.evaluate(text(REPORTS_LINE)) == REFUSED.format(n=n, first=first)
        assert await page.evaluate(shown(RETRY)) is True and await page.evaluate(text(RETRY)) == 'Retry'

    @staticmethod
    async def retry(page, proxy, attempt: int):
        """Retry, until the portal was asked the reports for the *attempt*-th time and answered."""
        await page.click(RETRY)
        await page.wait_for(f"!{text(REPORTS_LINE)}.startsWith('Preparing')", what="the reports asked again")
        asked = [path for method, path, _, _ in proxy.requests if method == 'POST' and path == '/api/archives/report']
        assert len(asked) == attempt

    @staticmethod
    async def told(caplog, lines: int) -> list:
        """What the portal logged of the refusals of the page, once it has *lines* of them."""
        def logged():
            return [r.message for r in caplog.records if 'refused the PDF reports' in r.message]
        async with asyncio.timeout(10):
            while len(logged()) < lines:
                await asyncio.sleep(0.02)
        return logged()

    @staticmethod
    def commands(tmp_path) -> list:
        """The commands the fake ``sre`` of the host was run for (its log is made by the first)."""
        log = tmp_path / 'sre.log'
        return [json.loads(line)['argv'][0] for line in log.read_text().splitlines()] if log.exists() else []

    def test_another_mark_then_other_students(self, tmp_path, caplog):
        """Direct sending.  The host gives Bob the best mark: nothing can be sent, whatever the
        instructor does, and nothing reaches Moodle.  Then it also sends Alice's report to
        another address, renames Carol, raises Dave's total and forgets Erin: the same.  Once it
        tells the truth again, the sending is the usual one, with the marks of the table."""
        line = 'report: the page of prof refused the PDF reports built by a01: its manifest did not agree with the ' \
               'evaluations of the archives table for %d report(s)'

        async def go():
            async with FakeMoodle() as moodle:
                moodle.password = PASSWORD
                ids, course, assign = school(moodle)
                async with site(tmp_path, moodle, the_class()) as (h, proxy, browser):
                    host = h.agent.runner.extra_env
                    host[OTHERWISE] = json.dumps({'bob': {'mark': 20.0}})
                    page = await browser.page(f'{proxy.url}/archives')
                    with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                        await open_dialog(page, 5)
                        await self.refused(page, 'bob: 20 / 20 instead of 15 / 20')
                        assert await self.told(caplog, 1) == [line % 1]
                        # the instructor goes on: connected, the assignment chosen, and no next step
                        await connect(page)
                        await choose(page, course, assign)
                        await idle(page)
                        assert await page.evaluate(f"document.querySelector('{D} select[name=assignment]').value") == str(assign)
                        assert await step(page) == 'assignment'
                        assert await page.evaluate(f"document.querySelector('{PRIMARY}').disabled") is True
                        await page.evaluate(f"document.querySelector('{PRIMARY}').click()")
                        assert await step(page) == 'assignment' and await page.evaluate(count(f'{D} tr[data-login]')) == 0
                        # asked again, the host says the same; then more
                        await self.retry(page, proxy, 2)
                        await self.refused(page, 'bob: 20 / 20 instead of 15 / 20')
                        host[OTHERWISE] = json.dumps({'alice': {'email': 'mallory@x.org'}, 'bob': {'mark': 20.0},
                                                      'carol': {'fullname': 'Carol Other'}, 'dave': {'grade': 3.0}, 'erin': None})
                        await self.retry(page, proxy, 3)
                        await self.refused(page, 'alice: mallory@x.org instead of a@x.org; bob: 20 / 20 instead of 15 / 20; '
                                                 'carol: Carol Other instead of Carol C', n=5)
                        assert await self.told(caplog, 3) == [line % 1, line % 1, line % 5]
                    assert await page.evaluate(f"document.querySelector('{PRIMARY}').disabled") is True
                    # Moodle was asked who is in the course and nothing else: no file, no grade
                    assert moodle.called('upload') == [] and moodle.called('mod_assign_save_grade') == []
                    assert all(moodle.feedback(assign, user) is None for user in ids.values())
                    # what the page told the portal of the three refusals: the host and a count
                    posts = [(path, json.loads(body)) for method, path, _, body in proxy.requests if method == 'POST']
                    assert [body for path, body in posts if path == '/api/archives/report/disagreement'] == [
                        {'host': 'a01', 'count': 1}, {'host': 'a01', 'count': 1}, {'host': 'a01', 'count': 5}]
                    assert [path for path, _ in posts if not path.endswith('/disagreement')] == \
                        ['/api/archives/report/expected', '/api/archives/report'] * 3

                    # the host tells the truth again: the usual sending, with the marks of the table
                    del host[OTHERWISE]
                    await self.retry(page, proxy, 4)
                    await page.wait_for(f"{text(REPORTS_LINE)} === '5 report(s) ready (sre/dhcp).'", what="the reports")
                    assert await page.evaluate(f"document.querySelector('{REPORTS_LINE}').classList.contains('error')") is False
                    assert await page.evaluate(shown(RETRY)) is False
                    await to_students(page, 5)
                    assert await column(page, 'grade') == ['3.35', '7.5', '10', '0', '']
                    await send(page)
                    assert (await rows_of(page))['bob']['status'] == 'verified'
                    assert moodle.feedback(assign, ids['bob'])['grade'] == 7.5 and files_of(moodle, assign, ids['bob']) == [pdf('bob')]
                    assert files_of(moodle, assign, ids['alice']) == [pdf('alice')]
                    assert page.errors == []
            log = [P.parse_line(l) for l in (tmp_path / 'access.log').read_text(encoding='utf-8').splitlines()]
            told = [(l['host'], l['count']) for l in log if l['event'] == 'report' and l.get('kind') == 'disagreement']
            assert told == [('a01', '1'), ('a01', '1'), ('a01', '5')]
        P.run(go())

    def test_evaluations_that_changed_between_the_two_requests(self, tmp_path):
        """Bob's project is evaluated again, better, each time the page has just been told what
        the reports must say: the portal has no report built that is not the one it described
        (409, no host asked), the dialog asks both again, three times, then says so.  Asked once
        more with nothing new, the reports are those of the last evaluations."""
        async def go():
            async with FakeMoodle() as moodle:
                moodle.password = PASSWORD
                ids, course, assign = school(moodle)
                rows = the_class()
                bob = rows[1][_RLN]
                later = [(10 + n, *row_of_record('a01', agent_record(
                    archive=f'2026102512000{n}_{bob}.zst', running_lab_name=bob, lab='sre/dhcp.py', login='bob', fullname='Bob B',
                    email='', eval_date=f'2026-10-25T12:00:0{n}+02:00', grade=grade, mark=mark)))
                    for n, (grade, mark) in enumerate(((2.5, 16.0), (2.75, 18.0), (3.0, 20.0)))]
                async with site(tmp_path, moodle, rows) as (h, proxy, browser):
                    routes, read, seen = h.portal.routes, h.portal.routes._report_page, []

                    async def read_then_evaluated_again(*args, **kwargs):
                        page = await read(*args, **kwargs)
                        seen.append(page['count'])
                        if len(seen) % 2 and later:            # the rows of a description were just read
                            rows.append(later.pop(0))
                        return page

                    routes._report_page = read_then_evaluated_again
                    page = await browser.page(f'{proxy.url}/archives')
                    await open_dialog(page, 5)
                    await page.wait_for(f"document.querySelector('{REPORTS_LINE}').classList.contains('error')", what="the reports given up")
                    assert await page.evaluate(text(REPORTS_LINE)) == \
                        'The reports could not be prepared: the evaluations changed since the reports were described: ask again'
                    asked = [path for method, path, _, _ in proxy.requests if method == 'POST']
                    assert asked == ['/api/archives/report/expected', '/api/archives/report'] * 3 and seen == [5, 6, 6, 7, 7, 8]
                    assert 'report' not in self.commands(tmp_path)                 # no host built anything
                    # nothing new this time
                    await self.retry(page, proxy, 4)
                    await page.wait_for(f"{text(REPORTS_LINE)} === '5 report(s) ready (sre/dhcp).'", what="the reports")
                    assert seen == [5, 6, 6, 7, 7, 8, 8, 8]
                    assert self.commands(tmp_path).count('report') == 1
                    await connect(page)
                    await choose(page, course, assign)
                    await to_students(page, 5)
                    assert await column(page, 'grade') == ['3.35', '10', '10', '0', '']       # Bob: his last, best mark
                    await send(page)
                    assert moodle.feedback(assign, ids['bob'])['grade'] == 10.0 and page.errors == []
            log = [P.parse_line(l) for l in (tmp_path / 'access.log').read_text(encoding='utf-8').splitlines()]
            assert [(l['kind'], l['status']) for l in log if l['event'] == 'report'] == \
                [('expected', '200'), ('outline', '409')] * 3 + [('expected', '200'), ('outline', '200')]
        P.run(go())

    def test_another_address_with_files(self, tmp_path, caplog):
        """With files.  The host sends Alice's report to Erin's address: the worksheet is read,
        and there is no next step, so no file to hand to Moodle; then the usual two files."""
        async def go():
            async with FakeMoodle() as moodle:
                moodle.identity = ['email', 'username']
                ids, course, assign = school(moodle)
                sheet = moodle.worksheet(assign, 'fr')
                async with site(tmp_path, moodle, the_class(), servers=[], files=True) as (h, proxy, browser):
                    host = h.agent.runner.extra_env
                    host[OTHERWISE] = json.dumps({'alice': {'email': 'erin@x.org'}})
                    page = await browser.page(f'{proxy.url}/archives')
                    with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                        await open_dialog(page, 5)
                        assert await step(page) == 'worksheet'
                        await self.refused(page, 'alice: erin@x.org instead of a@x.org')
                        assert len(await self.told(caplog, 1)) == 1
                    await give_worksheet(page, 'Notes-TP dhcp.csv', sheet)
                    assert await page.evaluate(text(f'{D} .moodle-sheet-summary')) == \
                        '6 participant(s) in the worksheet, graded out of 10.'
                    assert await page.evaluate(f"document.querySelector('{PRIMARY}').disabled") is True
                    await page.evaluate(f"document.querySelector('{PRIMARY}').click()")
                    assert await step(page) == 'worksheet' and await page.evaluate("window.saved ? window.saved.length : 0") == 0
                    # the truth again: Alice's report goes to Alice
                    del host[OTHERWISE]
                    await self.retry(page, proxy, 2)
                    await page.wait_for(f"{text(REPORTS_LINE)} === '5 report(s) ready (sre/dhcp).'", what="the reports")
                    await next_step(page, 'students')
                    await page.wait_for(f"{count(D + ' tr[data-login]')} === 5", what="the rows of the students")
                    rows = await rows_of(page)
                    assert rows['alice']['participant'] == 'Alice Martin (same e-mail address)'
                    assert rows['erin']['participant'] == 'Erin E (same e-mail address)'
                    assert page.errors == [] and moodle.calls == []
        P.run(go())


FETCH = ("fetch(%s, {method: 'POST', mode: 'cors', credentials: 'omit', "
         "body: new URLSearchParams({username: 'x', password: 'y', service: 'moodle_mobile_app'})})"
         ".then((r) => r.text(), (e) => 'refused: ' + e.message)")


class TestOtherPages:
    def test_only_the_archives_page_of_an_instructor_reaches_moodle(self, tmp_path):
        """The security policy of every other page keeps the browser from the Moodle servers: a
        script of a student's page, or of another page of an instructor, cannot ask one anything
        (the request is not made at all)."""
        async def go():
            async with FakeMoodle() as moodle:
                async with site(tmp_path, moodle, the_class()) as (h, proxy, browser):
                    student = IdentityProxy(f'http://127.0.0.1:{h.client.port}', BOB)
                    await student.start()
                    try:
                        ask = FETCH % json.dumps(moodle.url + TOKEN_PATH)
                        for url in (f'{student.url}/projects', f'{student.url}/open', f'{proxy.url}/projects',
                                    f'{proxy.url}/watch', f'{proxy.url}/pool'):
                            page = await browser.page(url)
                            answer = await page.evaluate(ask)
                            assert answer.startswith('refused: '), url
                            assert 'moodle' not in (await page.evaluate('document.documentElement.outerHTML')).lower(), url
                            await page.close()
                        await asyncio.sleep(0.3)
                        assert moodle.calls == [] and moodle.preflights == []
                        # the student is not given the Archives page, nor the address of a server
                        async with aiohttp.ClientSession() as session:
                            async with session.get(f'{student.url}/archives') as resp:
                                assert resp.status == 403 and moodle.url not in await resp.text()
                        # the instructor's Archives page: the same request is made, and answered
                        page = await browser.page(f'{proxy.url}/archives')
                        answer = json.loads(await page.evaluate(ask))
                        assert answer['errorcode'] == 'invalidlogin' and [call['function'] for call in moodle.calls] == ['token']
                        # ... to the servers of web.toml alone
                        async with FakeMoodle() as other:
                            elsewhere = await page.evaluate(FETCH % json.dumps(other.url + TOKEN_PATH))
                            assert elsewhere.startswith('refused: ') and other.calls == [] and other.preflights == []
                    finally:
                        await student.close()
        P.run(go())
