"""The exam mode of the web front-end as a student's browser lives it: a headless Chrome
(``web_browser.py``; skipped without Google Chrome / Chromium, ``SRE_TEST_CHROME`` names one)
on the real pages of ``web/`` served by the portal of test_web_portal.py (proxy mode behind an
identity proxy, a real agent on the fake ``sre``, the fake database of test_web_exams.py),
the instructor acting through the API: the countdown and the hidden projects before the start,
the automatic start of the exam project and the opening of its page, the page during the exam
(no Close button, no Evaluation tab; with a lab that allows a number of self-evaluations, the
tab with what is left of them), time added then taken, the end banner and Continue, time
added after the end (the page of the still running project comes back; a closed project is
started again), a lab added then one removed during the exam.  Real clock: short exams, every
wait bounded."""
import asyncio
import contextlib
import json
import re
import time
from datetime import datetime
from pathlib import Path

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")
from aiohttp import web                                       # noqa: E402

import test_web_portal as P                                   # noqa: E402  (the harness of the portal)
import test_web_presentation as T                             # noqa: E402  (start_project)
import test_web_exams as X                                    # noqa: E402  (the fake database, api(), the labs)
import test_web_terminal_browser as TB                        # noqa: E402  (the terminals of a page)
from web_browser import Browser, IdentityProxy, find_chrome  # noqa: E402
from sreweb.config import AccessLogConfig                    # noqa: E402
from sreweb.portal.accesslog import AccessLog, parse_line    # noqa: E402

CHROME = find_chrome()
pytestmark = pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)")

WEB = Path(__file__).resolve().parents[1] / 'web'            # the real pages, not the stubs of the harness
DHCP, SSH = X.DHCP, X.SSH
ALICE = P.who('alice', 'Alice A', group='INFO1')
PROF = P.who('prof', groups=P.TEACHERS)
api = X.api
run = T.run
# the first automatic start of a page waits up to START_JITTER (5 s) of projects.js, the mock
# start a few tenths of a second, the reconcile loop of the portal runs every 5 s
START_WAIT = 25.0
SYNC_WAIT = 20.0      # one retry of the portal (15 s) after a sync refused by the agent, plus a tick

# -- what the page shows, as JavaScript expressions ---------------------------------------------

BOUND = "document.body.classList.contains('exam-bound')"
PHASE = "([...document.body.classList].find((c) => /^exam-(waiting|starting|active|ended)$/.test(c)) || '').slice(5)"
BAR = "(document.getElementById('exam-bar') && !document.getElementById('exam-bar').hidden) ? document.getElementById('exam-bar').textContent : ''"
COUNTDOWN = "(document.querySelector('#exam-bar .countdown') || {textContent: ''}).textContent"
OVERLAY = "document.getElementById('exam-ended') !== null"
NOTE = "(document.getElementById('exam-note') && !document.getElementById('exam-note').hidden) ? document.getElementById('exam-note').textContent : ''"
# the cards of the Projects page: {rln, exam, open, close, note}
CARDS = """[...document.querySelectorAll('#projects .card')].map((c) => ({
    rln: c.querySelector('h2').title, exam: c.classList.contains('exam'),
    open: Boolean(c.querySelector('a.button.primary')), close: Boolean(c.querySelector('button.danger')),
    note: (c.querySelector('.actions .muted') || {textContent: ''}).textContent}))"""
CARDS_LOADED = "document.querySelector('#projects .card, #no-project:not([hidden])') !== null"
LOGO = "!document.getElementById('no-project').hidden"
OPEN_LINK_HIDDEN = ("(() => { const a = document.querySelector('a[href=\"/open\"]'); "
                    "return a === null || getComputedStyle(a).display === 'none'; })()")
ON_PROJECT_PAGE = "window.location.pathname.startsWith('/projects/a01/')"
# every dialog put in the page from now on is noted in window.__dialogs (its classes)
WATCH_DIALOGS = """(() => {
    window.__dialogs = [];
    new MutationObserver((records) => {
        for (const record of records) {
            for (const node of record.addedNodes) {
                if (node.nodeType === 1 && (node.matches('dialog') || node.querySelector('dialog'))) {
                    window.__dialogs.push(node.className || node.tagName);
                }
            }
        }
    }).observe(document.documentElement, {childList: true, subtree: true});
    return true;
})()"""
ON_PROJECTS_PAGE = "window.location.pathname === '/projects'"
TABS = "[...document.querySelectorAll('#tabbar [role=tab]')].map((b) => b.dataset.tab)"
TABBAR_SHOWN = "!document.getElementById('tabbar').hidden && document.querySelectorAll('#tabbar [role=tab]').length > 0"
CLOSE_HIDDEN = "document.getElementById('close-project').hidden"
RLN = "document.body.dataset.rln || ''"


def seconds(countdown: str) -> int:
    """The seconds of a HH:MM:SS countdown."""
    m = re.fullmatch(r'(\d+):(\d\d):(\d\d)', countdown.strip())
    assert m, f"not a countdown: {countdown!r}"
    return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3))


def epoch(iso: str | None) -> float | None:
    return None if iso is None else datetime.fromisoformat(iso).timestamp()


def same_time(iso: str | None, at: float | None) -> bool:
    """The agent's times are whole seconds, the portal's keep the milliseconds."""
    return (iso is None) == (at is None) and (at is None or abs(epoch(iso) - at) < 1.0)


@contextlib.asynccontextmanager
async def student_browser(tmp_path, identity=ALICE, mock_env=None, proxy_class=IdentityProxy, **proxy_options):
    """The harness (proxy mode, the fake database, the real web directory), the identity proxy
    making the browser *identity*, and the browser: ``(h, browser, url)``; *mock_env*: the
    settings of the fake sre.  ``h.proxy`` is the proxy (a *proxy_class* made with
    *proxy_options*)."""
    server = X.FakeExamsServer()
    h = X.harness(tmp_path, server, host_over={'max_projects': 6}, mock_env=mock_env)
    h.web_dir = WEB
    async with h:
        proxy = h.proxy = proxy_class(f'http://127.0.0.1:{h.client.port}', identity, **proxy_options)
        await proxy.start()
        try:
            async with Browser(CHROME) as browser:
                yield h, browser, proxy.url
        finally:
            await proxy.close()


async def exam_state(h, headers=ALICE) -> dict:
    return (await api(h, 'GET', '/api/exam', headers))[1]['exam']


async def agent_exam(h, rln, headers=PROF) -> dict | None:
    """The exam object the agent holds for a project (its view), through the portal."""
    status, data = await api(h, 'GET', f'/api/projects/a01/{rln}', headers)
    assert status == 200, data
    return data['project'].get('exam')


async def until(check, timeout: float, what: str):
    """Poll an async *check* until it returns a true value, and return it."""
    deadline = time.monotonic() + timeout
    while True:
        value = await check()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"timeout waiting for {what}: last value {value!r}")
        await asyncio.sleep(0.25)


async def countdown_follows(page, end_at: float, timeout: float = 8.0, tolerance: float = 3.0) -> int:
    """Wait until the countdown of the bar is within *tolerance* seconds of *end_at*."""
    deadline = time.monotonic() + timeout
    while True:
        text = await page.evaluate(COUNTDOWN)
        left = seconds(text) if text.strip() else None
        if left is not None and abs(left - (end_at - time.time())) <= tolerance:
            return left
        if time.monotonic() >= deadline:
            raise AssertionError(f"the countdown {text!r} does not follow the end {end_at - time.time():.0f} s away")
        await asyncio.sleep(0.25)


async def create_exam(h, **over) -> dict:
    body = {'title': 'Partiel', 'audience': ['alice'], 'labs': [DHCP], 'duration': 2, **over}
    status, exam = await api(h, 'POST', '/api/exams', PROF, body)
    assert status == 201, exam
    return exam


async def act(h, xid, action, body) -> dict:
    status, data = await api(h, 'POST', f'/api/exams/{xid}/{action}', PROF, body)
    assert status in (200, 202), data         # 202: a close running in the background
    return data


def access_lines(tmp_path) -> list:
    """The lines of the connection log, the oldest first.  The portal changes file at midnight
    (the file of the day that ends becomes ``access.log.<date>``): a test that runs across
    midnight has its first lines there."""
    files = sorted(tmp_path.glob('access.log.*')) + [tmp_path / 'access.log']
    return [parse_line(line) for file in files for line in file.read_text().splitlines()]


class TestAccessLines:
    def test_a_run_across_midnight(self, tmp_path):
        """The real log, with the time to change file come between two lines, as at midnight:
        the line of before is in the file of the day before, and both are read, in their order."""
        access = AccessLog(AccessLogConfig(file=str(tmp_path / 'access.log'), journal=False), [])
        access.open()
        try:
            access.record('start', login='alice', lab=SSH)
            access._handler.rolloverAt = int(time.time())      # midnight has come
            access.record('start', login='alice', lab=DHCP)
        finally:
            access.close()
        day_before = [p for p in tmp_path.iterdir() if p.name != 'access.log']
        assert len(day_before) == 1 and re.fullmatch(r'access\.log\.\d{4}-\d{2}-\d{2}', day_before[0].name)
        assert [parse_line(line).get('lab') for line in day_before[0].read_text().splitlines()] == [SSH]
        assert [parse_line(line).get('lab') for line in (tmp_path / 'access.log').read_text().splitlines()] == [DHCP]
        assert [(line['event'], line.get('lab')) for line in access_lines(tmp_path)] == [('start', SSH), ('start', DHCP)]

    def test_a_log_of_one_day(self, tmp_path):
        access = AccessLog(AccessLogConfig(file=str(tmp_path / 'access.log'), journal=False), [])
        access.open()
        try:
            access.record('start', login='alice', lab=SSH)
            access.record('start', login='alice', lab=DHCP)
        finally:
            access.close()
        assert [p.name for p in tmp_path.iterdir()] == ['access.log']
        assert [line.get('lab') for line in access_lines(tmp_path)] == [SSH, DHCP]


# ---------------------------------------------------------------------------------------------


class TestStudentFlow:
    def test_scheduled_exam(self, tmp_path):
        """Before the start: the countdown, the other project hidden; at the pre-start the
        project starts by itself (no Open link yet); at the start the page opens it (no Close
        button, no Evaluation tab, the time left); End now: the banner, the page shut down, the
        agent's exam ended; Continue: the usual page, the exam project hidden."""
        async def go():
            async with student_browser(tmp_path) as (h, browser, url):
                rln_ssh = await T.start_project(h, ALICE, lab=SSH)         # alice works on tp_ssh before
                page = await browser.page(url + '/projects')
                await page.wait_for(CARDS_LOADED, what="the cards")
                cards = await page.evaluate(CARDS)
                assert [(c['rln'], c['exam'], c['open'], c['close']) for c in cards] == [(rln_ssh, False, True, True)]
                assert not await page.evaluate(BOUND)
                # the exam: in 16 s, the countdown from 30 s before, the project started 9 s before
                # (the page waits up to 5.5 s before its first start, the mock start takes a second)
                t0 = time.time()
                exam = await create_exam(h, start_after=t0 + 16, lead=0.5, pre_start=0.15)
                xid = exam['id']
                await page.wait_for(f"{PHASE} === 'waiting'", what="the waiting phase")
                bar = await page.evaluate(BAR)
                assert 'Partiel' in bar and 'starts in' in bar and 'your other projects are hidden' in bar
                assert bar.endswith('— your terminals are recorded')
                assert 8 <= seconds(await page.evaluate(COUNTDOWN)) <= 16
                await page.wait_for(f"{CARDS}.length === 0", what="the other project hidden")
                assert 'prepared shortly before' in await page.evaluate(NOTE)
                assert await page.evaluate(OPEN_LINK_HIDDEN)
                # the pre-start: the exam project started by the page, without Open link until the
                # start (the phase and the cards read together: the start may come meanwhile)
                seen = await page.wait_for(f"({CARDS}.length === 1 && {CARDS}[0].exam) ? {{phase: {PHASE}, card: {CARDS}[0]}} : null",
                                           START_WAIT, what="the automatic start")
                card = seen['card']
                assert card['exam'] and not card['close']
                if seen['phase'] in ('waiting', 'starting'):
                    assert not card['open'] and 'Available when the exam starts' in card['note']
                else:
                    assert seen['phase'] == 'active' and card['open']
                rln = card['rln']
                assert rln != rln_ssh and '@@@sre@dhcp.py@@@alice' in rln
                # the start: the project page opens by itself
                await page.wait_for(ON_PROJECT_PAGE, START_WAIT, what="the project page")
                await page.wait_for(f"{PHASE} === 'active' && {TABBAR_SHOWN}", what="the active exam on the project page")
                assert await page.evaluate(RLN) == rln
                bar = await page.evaluate(BAR)
                assert bar.endswith('— your terminals are recorded')
                assert 'time left' in bar and 90 <= seconds(await page.evaluate(COUNTDOWN)) <= 121
                assert await page.evaluate(CLOSE_HIDDEN)
                tabs = await page.evaluate(TABS)
                assert 'schema' in tabs and 'questions' in tabs and 'evaluation' not in tabs and 'apply_config' not in tabs
                state = await exam_state(h)
                assert state['phase'] == 'active' and state['started_at'] is not None
                assert state['end_at'] == state['started_at'] + 120
                # the agent holds the exam object from the project's creation, without end time
                # until the reconcile pass of the portal (5 s) tells it the student's clock
                view = await until(lambda: _agent_end(h, rln, state['end_at']), SYNC_WAIT,
                                   "the agent's exam object with the end time")
                assert view['id'] == str(xid) and not view['ended']
                # an instructor unticks the box during the exam: her page is told, the agent too
                status, _ = await api(h, 'PUT', f'/api/exams/{xid}', PROF, {'record_sessions': False})
                assert status == 200
                await page.wait_for(f"!({BAR}).includes('recorded') && ({BAR}).includes('time left')",
                                    what="the bar without the recording")
                await until(lambda: _agent_records(h, rln, False), SYNC_WAIT, "the agent told")
                status, _ = await api(h, 'PUT', f'/api/exams/{xid}', PROF, {'record_sessions': True})
                assert status == 200
                await page.wait_for(f"({BAR}).endsWith('your terminals are recorded')", what="the bar telling it again")
                # End now: the banner, the page shut down, the agent ends the exam
                await act(h, xid, 'end', {'all': True})
                await page.wait_for(f"{OVERLAY} && document.getElementById('tabbar').hidden", what="the end banner")
                assert 'is over' in await page.evaluate("document.querySelector('#exam-ended .exam-ended-title').textContent")
                view = await until(lambda: _ended(h, rln), SYNC_WAIT, "the agent's exam ended")
                assert view['ended_at'] is not None
                assert 'recorded' not in await page.evaluate(BAR)
                # Continue: the usual page, the exam project hidden, the exam gone from the page
                await page.click('#exam-ended button')
                await page.wait_for(f"{ON_PROJECTS_PAGE} && !{BOUND} && {CARDS_LOADED}", what="the usual Projects page")
                cards = await page.evaluate(CARDS)
                assert [(c['rln'], c['exam'], c['open']) for c in cards] == [(rln_ssh, False, True)]
                assert not await page.evaluate(OVERLAY) and await page.evaluate(BAR) == ''
                assert (await exam_state(h)) is None
                assert js_errors(page) == [], page.errors
                # the log: the automatic start carries the exam, the dismiss is logged
                lines = access_lines(tmp_path)
                starts = [l for l in lines if l['event'] == 'start' and l.get('login') == 'alice']
                assert (starts[0].get('lab'), starts[0].get('exam'), starts[0]['status']) == (SSH, None, '200')
                assert {l.get('lab') for l in starts[1:]} == {DHCP} and exam_starts(starts[1:], xid) == ['200']
                assert [l['status'] for l in lines if l['event'] == 'exam_dismiss'] == ['200']
        run(go())

    def test_a_lab_with_a_form_is_started_without_it(self, tmp_path):
        """The lab of the exam asks a Flavor form when a student starts it.  As an exam project
        it is started by the page like any other: the page names the lab alone, no dialog is
        ever shown, and sre is given no flavor (the project starts with what the exam and the
        directory of the lab say)."""
        async def go():
            async with student_browser(tmp_path, mock_env={'MOCK_FLAVOR_FORM': 'x'}) as (h, browser, url):
                # outside an exam the lab does ask its form
                resp = await h.client.post('/api/projects', json={'lab': DHCP}, headers={**ALICE, **P.CSRF})
                assert json.loads((await resp.text()).splitlines()[-1])['status'] == 'flavor_form'
                page = await browser.page(url + '/projects')
                await page.wait_for(CARDS_LOADED, what="the cards")
                assert await page.evaluate(WATCH_DIALOGS)
                spy = X.Spy(h.portal.relay)
                # the exam in 14 s, its project started 9 s before: the page stays on the cards
                exam = await create_exam(h, start_after=time.time() + 14, lead=0.5, pre_start=0.15)
                seen = await page.wait_for(f"({CARDS}.length === 1 && {CARDS}[0].exam) ? {CARDS}[0] : null",
                                           START_WAIT, what="the automatic start")
                rln = seen['rln']
                assert '@@@sre@dhcp.py@@@alice' in rln
                assert await page.evaluate("window.__dialogs") == []
                assert await page.evaluate("document.querySelectorAll('dialog').length") == 0
                login, body = spy.starts[-1]
                assert login == 'alice' and body['exam']['id'] == str(exam['id'])
                assert 'flavor_json' not in body and 'flavor' not in body
                calls = [json.loads(line) for line in (tmp_path / 'sre.log').read_text().splitlines()]
                start = [call for call in calls if 'start' in call['argv']][-1]
                assert start['argv'] == ['start', '--', DHCP] and start['user_mode'] is False
                assert not (h.pub / 'projects' / rln / '.private' / 'flavor.json').exists()
                assert js_errors(page) == [], page.errors
                starts = [l for l in access_lines(tmp_path) if l['event'] == 'start']
                assert (starts[0].get('exam'), starts[0].get('result'), starts[0].get('flavor_ignored')) == (
                    None, 'flavor_form', None)
                # the start of the exam, made once and first (what may follow it: exam_starts)
                assert exam_starts(starts[1:], exam['id']) == ['200']
                assert (starts[1].get('result'), starts[1].get('flavor_ignored')) == ('created', None)
        run(go())


    def test_an_older_project_of_the_lab_is_not_the_exam_project(self, tmp_path):
        """The student already has a project of the lab of the exam (a lab that is not
        exam-only).  The page of the exam hides it like their other projects, starts the exam
        project by itself and opens that one; the older one cannot be opened by its address
        meanwhile, and is back after Continue."""
        async def go():
            async with student_browser(tmp_path) as (h, browser, url):
                older = await T.start_project(h, ALICE, lab=DHCP)
                page = await browser.page(url + '/projects')
                await page.wait_for(CARDS_LOADED, what="the cards")
                cards = await page.evaluate(CARDS)
                assert [(c['rln'], c['exam'], c['open']) for c in cards] == [(older, False, True)]
                # the exam in 14 s, its project started 9 s before
                exam = await create_exam(h, start_after=time.time() + 14, lead=0.5, pre_start=0.15)
                xid = exam['id']
                await page.wait_for(f"{BOUND} && {CARDS}.every((c) => c.rln !== '{older}')", what="the older project hidden")
                seen = await page.wait_for(f"({CARDS}.length === 1 && {CARDS}[0].exam) ? {CARDS}[0] : null",
                                           START_WAIT, what="the automatic start")
                mine = seen['rln']
                assert mine != older and '@@@sre@dhcp.py@@@alice' in mine and not seen['close']
                # the start: the page opens the exam project, not the older one
                await page.wait_for(ON_PROJECT_PAGE, START_WAIT, what="the project page")
                await page.wait_for(f"{PHASE} === 'active' && {TABBAR_SHOWN}", what="the active exam on the project page")
                assert await page.evaluate(RLN) == mine
                # the address of the older one leads to the exam project: its page, or its
                # card on the Projects page (a page loaded during the exam may open it by itself)
                other = await browser.page(url + f'/projects/a01/{older}', new_window=True)
                shown = await other.wait_for(
                    f"{ON_PROJECT_PAGE} ? ({RLN}) : (({ON_PROJECTS_PAGE} && {CARDS}.length === 1) ? {CARDS}[0].rln : '')",
                    START_WAIT, what="the project the address of the older one leads to")
                assert shown == mine
                await other.close()
                assert sorted(h.agent.registry.projects) == sorted([older, mine])
                assert h.agent.registry.projects[older].exam is None
                # End now, Continue: the older project is back, the exam project is the hidden one
                await act(h, xid, 'end', {'all': True})
                await page.wait_for(f"{OVERLAY} && document.getElementById('tabbar').hidden", what="the end banner")
                await page.click('#exam-ended button')
                await page.wait_for(f"{ON_PROJECTS_PAGE} && !{BOUND} && {CARDS_LOADED}", what="the usual Projects page")
                cards = await page.evaluate(CARDS)
                assert [(c['rln'], c['exam'], c['open'], c['close']) for c in cards] == [(older, False, True, True)]
                assert js_errors(page) == [], page.errors
                starts = [l for l in access_lines(tmp_path) if l['event'] == 'start']
                assert (starts[0].get('exam'), starts[0]['status']) == (None, '200')
                assert exam_starts(starts[1:], xid) == ['200']
        run(go())

    def test_a_second_page_during_the_start_makes_no_second_project(self, tmp_path):
        """The exam project is being deployed (a class starts at once: a start takes longer
        than the start slot of a user) when the student opens the Projects page again, in
        another window.  That page finds no project of the lab in its list and asks for one
        too: it is refused, and both pages open the one project once it runs."""
        async def go():
            # a start of ten seconds: longer than the wait of a page before its first start
            async with student_browser(tmp_path, mock_env={'MOCK_START_DELAY': '1.5'}) as (h, browser, url):
                spy = X.Spy(h.portal.relay)
                first = await browser.page(url + '/projects')
                await first.wait_for(CARDS_LOADED, what="the cards")
                exam = await create_exam(h, lead=0.5)                   # at once
                await X.until(lambda: spy.starts, timeout=START_WAIT)   # the page asked for its project
                second = await browser.page(url + '/projects', new_window=True)
                opened = []
                for page in (first, second):
                    await page.wait_for(f"{ON_PROJECT_PAGE} && ({RLN}) !== ''", 2 * START_WAIT, what="the exam project opened")
                    opened.append(await page.evaluate(RLN))
                assert opened[0] == opened[1] and list(h.agent.registry.projects) == [opened[0]]
                assert P.creations(tmp_path) == 1 and len(spy.starts) == 1
                starts = [l for l in access_lines(tmp_path) if l['event'] == 'start']
                # the line of a request is written when it ends: the refusal of the second page,
                # which came while the start ran, is before the line of that start
                assert exam_starts(starts, exam['id']) == ['409', '200']
                assert js_errors(first) == [] and js_errors(second) == [], (first.errors, second.errors)
        run(go())


class HoldingProxy(IdentityProxy):
    """An identity proxy that holds the requests of one path (``hold``; ``None``: no request)
    until ``release`` is set; ``held`` counts them.  A page whose request does not come back
    learns nothing of what the answer would have told it."""

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.hold = None
        self.held = 0
        self.release = asyncio.Event()

    async def _handle(self, request):
        if self.hold is not None and request.path == self.hold:
            self.held += 1
            await self.release.wait()
        return await super()._handle(request)


class SilentPresenceProxy(IdentityProxy):
    """An identity proxy whose presence socket carries nothing: the browser opens it, the
    portal never hears of it, and none of its pushes reaches the page."""

    async def _handle(self, request):
        if request.path != '/api/presence/ws':
            return await super()._handle(request)
        self.paths.append(request.path)
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for _ in ws:
            pass
        return ws


SAID_BY_THE_EXAM = 'Connection closed by the rules of your exam.'
# the Reconnect button of the docked terminal shown / of the window
HOST_RECONNECT = '.terminal-host .terminal-box:not([hidden]) .status button'
WINDOW_RECONNECT = '.terminal-window .terminal-box .status button'


def shown(selector: str) -> str:
    return f"(() => {{ const e = document.querySelector({selector!r}); return Boolean(e) && !e.hidden; }})()"


async def sessions_of(h, rln) -> list:
    """The terminal sessions of a project as its agent lists them to an instructor: ``(clients,
    lingering)`` of each."""
    status, data = await api(h, 'GET', f'/api/projects/a01/{rln}', PROF)
    assert status == 200, data
    return sorted((s['clients'], s['lingering']) for s in data['terminals'])


@pytest.mark.skipif(not TB.XTERM.is_file(), reason="xterm.js is not vendored: run `make xterm`")
class TestSocketsClosedByTheExam:
    """The portal closes what a student has open on a project that their exam no longer
    allows; the page is told by the close itself."""

    def test_a_page_that_does_not_learn_the_exam_is_told_by_its_terminals(self, tmp_path):
        """A page of another project whose question about the exam never comes back (a page
        that does not follow the exam, as a script stopped in the browser): it stayed, with its
        terminals, usable during the whole exam.  Its terminals are closed and say why,
        Reconnect leads nowhere, and after the exam it joins the same shells."""
        async def go():
            async with student_browser(tmp_path, proxy_class=HoldingProxy) as (h, browser, url):
                proxy = h.proxy
                rln = await T.start_project(h, ALICE, lab=SSH)
                page = await TB.project_page(browser, url, rln)
                await page.click('#tabbar [data-tab="terminals"]')      # the first terminal opens by itself, docked
                await page.wait_for(f"{TB.HOST_STATUS} === 'Connected.'", timeout=TB.SHELL_WAIT, what="the docked terminal")
                await TB.type_command(page, '.terminal-host .xterm-screen', TB.HOST_TEXT, 'V=4711; echo got$((40+2))', 'got42')
                await page.evaluate(TB.OPEN_WINDOW)
                await page.wait_for(f"{TB.WINDOWS} === 1 && {TB.WINDOW_STATUS} === 'Connected.'", timeout=TB.SHELL_WAIT,
                                    what="the terminal of the window")
                assert await sessions_of(h, rln) == [(1, False), (1, False)]
                # from now on the page learns nothing of its exam; the exam takes alice at once
                proxy.hold = '/api/exam'
                exam = await create_exam(h, duration=30)
                await page.wait_for(f"{TB.HOST_STATUS} === {SAID_BY_THE_EXAM!r} && {TB.WINDOW_STATUS} === {SAID_BY_THE_EXAM!r}",
                                    10.0, what="both terminals closed by the exam")
                assert proxy.held >= 1                                  # it asked, and waits
                assert await page.evaluate(ON_PROJECT_PAGE) and not await page.evaluate(BOUND)
                assert await page.evaluate(shown(HOST_RECONNECT)) and await page.evaluate(shown(WINDOW_RECONNECT))
                # the host was asked nothing: both shells wait there, without a browser
                await until(lambda: _lingering(h, rln), 10.0, "the two sessions kept by the agent")
                # Reconnect is refused, in the docked terminal and in the window
                for button, status in ((HOST_RECONNECT, TB.HOST_STATUS), (WINDOW_RECONNECT, TB.WINDOW_STATUS)):
                    await page.click(button)
                    await page.wait_for(f"{status} === 'Disconnected.' && {shown(button)}", 10.0,
                                        what=f"the refused reconnection of {button}")
                assert await sessions_of(h, rln) == [(0, True), (0, True)]
                # the exam over (she never started its project): the page is answered, and
                # Reconnect joins the shell that was left
                await act(h, exam['id'], 'end', {'all': True})
                proxy.hold = None
                proxy.release.set()
                await page.click(HOST_RECONNECT)
                await page.wait_for(f"{TB.HOST_STATUS} === 'Connected.'", timeout=TB.SHELL_WAIT, what="the docked terminal again")
                await TB.type_command(page, '.terminal-host .xterm-screen', TB.HOST_TEXT, 'echo again$((V+1))', 'again4712')
                await page.click(WINDOW_RECONNECT)
                await page.wait_for(f"{TB.WINDOW_STATUS} === 'Connected.'", timeout=TB.SHELL_WAIT, what="the window again")
                assert await sessions_of(h, rln) == [(1, False), (1, False)]
                assert await page.evaluate(ON_PROJECT_PAGE)
                assert js_errors(page) == [], page.errors
        run(go())

    def test_the_closed_socket_tells_a_page_that_no_push_reached(self, tmp_path):
        """The page of another project whose presence socket carries nothing (the push of the
        exam is lost): it learnt its exam at the next poll, a minute later.  The close of its
        events socket makes it ask at once, and it leaves for the Projects page, which starts
        the exam project."""
        async def go():
            async with student_browser(tmp_path, proxy_class=SilentPresenceProxy) as (h, browser, url):
                rln = await T.start_project(h, ALICE, lab=SSH)
                page = await TB.project_page(browser, url, rln)
                await asyncio.sleep(1.0)                                # the page is settled: its first questions are asked
                asked = h.proxy.paths.count('/api/exam')
                exam = await create_exam(h, duration=30)
                await page.wait_for(ON_PROJECTS_PAGE, 15.0, what="the Projects page, long before the next poll")
                assert h.proxy.paths.count('/api/exam') > asked
                seen = await page.wait_for(f"({CARDS}.length === 1 && {CARDS}[0].exam) ? {CARDS}[0] : null",
                                           START_WAIT, what="the automatic start of the exam project")
                assert seen['rln'] != rln and h.agent.registry.projects[rln].exam is None
                assert exam_starts([l for l in access_lines(tmp_path) if l['event'] == 'start'][1:], exam['id']) == ['200']
                assert js_errors(page) == [], page.errors
        run(go())


async def _lingering(h, rln) -> bool:
    return await sessions_of(h, rln) == [(0, True), (0, True)]


def exam_starts(lines, exam_id) -> list:
    """The statuses of the start lines of the connection log, all of the exam *exam_id*, up to
    the start that was made.  A page may ask once more for the lab it has just started, when
    the exam tells it something before its list of projects is read again, or when a list it
    had asked for before the start ended comes back after it (the page reads its list every
    five seconds): that request comes after the start has ended and is refused (409), so the
    lines after the start are refusals, which this checks and leaves out.  A test compares the
    start lines of an exam through this, never as a whole list."""
    assert {line.get('exam') for line in lines} == {str(exam_id)}, lines
    statuses = [line['status'] for line in lines]
    assert statuses.count('200') == 1, statuses
    made = statuses.index('200')
    assert set(statuses[made + 1:]) <= {'409'}, statuses
    return statuses[:made + 1]


async def _ended(h, rln):
    view = await agent_exam(h, rln)
    return view if view and view['ended'] else None


async def _agent_records(h, rln, recorded):
    view = await agent_exam(h, rln)
    return view if view and view['record_sessions'] is recorded else None


async def _resumed(h, rln):
    view = await agent_exam(h, rln)
    return view if view and not view['ended'] else None


# the bar of the Evaluation tab: the text of the button, or of what stands in its place
EVALUATION_TAB = '#tabbar [role=tab][data-tab=evaluation]'
EVAL_BUTTON = '.evaluation-bar button.primary'
EVAL_BAR = ("(() => { const bar = document.querySelector('.evaluation-bar'); if (!bar) { return null; } "
            "const button = bar.querySelector('button'); "
            "return button.hidden ? bar.querySelector('.evaluation-status').textContent : '[' + button.textContent + ']'; })()")
GRADES = "document.querySelectorAll('table.evaluation tbody tr').length"


def self_evaluations(tmp_path) -> int:
    """How many times the agent ran `sre --user eval --auto-eval`."""
    calls = [json.loads(line)['argv'] for line in (tmp_path / 'sre.log').read_text().splitlines()]
    return sum('--auto-eval' in argv for argv in calls)


class TestSelfEvaluations:
    def test_a_limited_number(self, tmp_path):
        """The lab allows two self-evaluations during an exam: the button says how many are left
        on every page of the student, is gone with the last one, and the table stays; a page
        loaded again knows it; nothing is asked of sre once none is left."""
        async def go():
            env = {'MOCK_MAX_SELF_GRADES_IN_EXAM': '2', 'MOCK_EVAL_DELAY': '1'}
            async with student_browser(tmp_path, mock_env=env) as (h, browser, url):
                h.portal.cfg.limits.eval_interval = 0
                await create_exam(h, duration=10, eval_interval=600)
                page = await browser.page(url + '/projects')
                await page.wait_for(ON_PROJECT_PAGE, START_WAIT, what="the project page")
                await page.wait_for(f"{PHASE} === 'active' && {TABBAR_SHOWN}", what="the active exam")
                tabs = await page.evaluate(TABS)
                assert 'evaluation' in tabs and 'apply_config' not in tabs
                rln = await page.evaluate(RLN)
                state = await exam_state(h)
                await until(lambda: _agent_end(h, rln, state['end_at']), SYNC_WAIT, "the agent told of the clock")
                await page.click(EVALUATION_TAB)
                await page.wait_for(f"{EVAL_BAR} === '[Start evaluation (2 of 2 left)]'", what="the two evaluations")
                second = await browser.page(await page.evaluate('window.location.href'))
                await second.wait_for(TABBAR_SHOWN, what="the second page")
                await second.click(EVALUATION_TAB)
                for left in ('[Start evaluation (1 of 2 left)]', 'No evaluation left in this exam'):
                    await page.click(EVAL_BUTTON)
                    await page.wait_for(f"{EVAL_BAR}.startsWith('Evaluation started at')", what="the evaluation running")
                    for which in (page, second):
                        await which.wait_for(f"{EVAL_BAR} === {json.dumps(left)}", what=left)
                assert await page.evaluate(GRADES) > 0              # the grades of the last one
                # behind the back of the page: refused, without a run of sre
                runs = self_evaluations(tmp_path)
                status, answer = await api(h, 'POST', f'/api/projects/a01/{rln}/eval', ALICE)
                assert status == 200 and answer['result'] == {'grades': None} and answer['exam_self_evals']['left'] == 0
                assert runs == 2 and self_evaluations(tmp_path) == 2
                # the page loaded again.  The tab bar of the page of before is shown until the new
                # document comes: the mark is on the old one alone, so the wait is for the new one
                await page.evaluate("(() => { window.__old_page = true; window.location.reload(); return true; })()")
                await page.wait_for(f"!window.__old_page && {TABBAR_SHOWN}", what="the page loaded again")
                await page.click(EVALUATION_TAB)
                await page.wait_for(f"{EVAL_BAR} === 'No evaluation left in this exam'", what="none left")
                assert js_errors(page) == [] and js_errors(second) == [], (page.errors, second.errors)
        run(go())


class TestTimeChanges:
    def test_add_take_end_and_resume(self, tmp_path):
        """During the exam, +2 min then -2 min for everybody: the countdown of the page and the
        agent's end follow within seconds; -3 min for the student: over, the banner; +3 min: the
        exam resumed, the page of the still running project comes back; End now, Continue; the
        project closed, then +5 min: the exam resumed, a new project started by the page."""
        async def go():
            async with student_browser(tmp_path) as (h, browser, url):
                exam = await create_exam(h)                       # 2 minutes, from now
                xid = exam['id']
                page = await browser.page(url + '/projects')
                await page.wait_for(ON_PROJECT_PAGE, START_WAIT, what="the automatic start and the project page")
                await page.wait_for(f"{PHASE} === 'active' && {TABBAR_SHOWN}", what="the active exam")
                rln = await page.evaluate(RLN)
                state = await exam_state(h)
                end0 = state['end_at']
                assert end0 == state['started_at'] + 120
                await countdown_follows(page, end0)
                # +2 minutes for everybody: the page and the agent follow
                await act(h, xid, 'adjust', {'all': True, 'extra_minutes': 2})
                assert (await exam_state(h))['end_at'] == end0 + 120
                await countdown_follows(page, end0 + 120)
                view = await until(lambda: _agent_end(h, rln, end0 + 120), SYNC_WAIT, "the agent's end moved")
                assert not view['ended']
                # -2 minutes: back
                await act(h, xid, 'adjust', {'all': True, 'extra_minutes': -2})
                assert (await exam_state(h))['end_at'] == end0
                await countdown_follows(page, end0)
                await until(lambda: _agent_end(h, rln, end0), SYNC_WAIT, "the agent's end back")
                # -3 minutes for alice: over now
                await act(h, xid, 'adjust', {'logins': ['alice'], 'extra_minutes': -3})
                assert (await exam_state(h))['phase'] == 'ended'
                await page.wait_for(f"{OVERLAY} && document.getElementById('tabbar').hidden", what="the end banner")
                assert await page.evaluate(RLN) == rln
                view = await until(lambda: _ended(h, rln), SYNC_WAIT, "the agent's exam ended")
                assert view['ended_at'] is not None
                # +3 minutes for alice: the exam resumes, the page of the still running project comes back
                await act(h, xid, 'adjust', {'logins': ['alice'], 'extra_minutes': 3})
                state = await exam_state(h)
                assert state['phase'] == 'active' and state['end_at'] == end0
                await page.wait_for(f"{PHASE} === 'active' && !{OVERLAY} && {TABBAR_SHOWN}", what="the page back")
                assert await page.evaluate(RLN) == rln and await page.evaluate(CLOSE_HIDDEN)
                await countdown_follows(page, end0)
                view = await until(lambda: _resumed(h, rln), SYNC_WAIT, "the agent's exam resumed")
                assert view['ended_at'] is None and same_time(view['end_at'], end0)
                assert (await api(h, 'GET', f'/api/projects/a01/{rln}', ALICE))[0] == 200
                # End now for everybody, Continue: the usual page (no project of hers)
                await act(h, xid, 'end', {'all': True})
                await page.wait_for(OVERLAY, what="the end banner")
                await page.click('#exam-ended button')
                await page.wait_for(f"{ON_PROJECTS_PAGE} && !{BOUND} && {LOGO}", what="the usual Projects page")
                # the project closed by the instructor, then +5 minutes for everybody: the exam
                # resumes and the page starts a new project
                closing = (await act(h, xid, 'close-projects', {'all': True}))['closing']    # 202: in the background
                assert closing['total'] == 1 and closing['running'] is True
                await until(lambda: _gone(h, rln), SYNC_WAIT, "the project closed")
                await act(h, xid, 'adjust', {'all': True, 'extra_minutes': 5})
                state = await exam_state(h)
                assert state['phase'] == 'active' and state['end_at'] == end0 + 300
                await page.wait_for(f"{ON_PROJECT_PAGE} && {RLN} !== {json.dumps(rln)}", START_WAIT,
                                    what="a new project started and opened")
                await page.wait_for(f"{PHASE} === 'active' && {TABBAR_SHOWN}", what="the active exam on the new project")
                rln2 = await page.evaluate(RLN)
                assert rln2 != rln and '@@@sre@dhcp.py@@@alice' in rln2
                await countdown_follows(page, end0 + 300)
                view = await until(lambda: _agent_end(h, rln2, end0 + 300), SYNC_WAIT,
                                   "the new project's exam object with the end time")
                assert view['id'] == str(xid) and not view['ended']
                assert js_errors(page) == [], page.errors
                lines = access_lines(tmp_path)
                starts = [l for l in lines if l['event'] == 'start' and l.get('login') == 'alice' and l['status'] == '200']
                assert [l.get('exam') for l in starts] == [str(xid), str(xid)]
                edits = [l['action'] for l in lines if l['event'] == 'exam_edit']
                assert edits == ['create', 'adjust', 'adjust', 'adjust', 'adjust', 'end', 'close', 'adjust']
        run(go())


async def _agent_end(h, rln, end_at):
    view = await agent_exam(h, rln)
    return view if view and same_time(view['end_at'], end_at) else None


async def _gone(h, rln):
    rows = (await api(h, 'GET', '/api/projects', PROF))[1]
    return rln not in [r['running_lab_name'] for r in rows]


class TestLabsChange:
    def test_lab_added_then_removed(self, tmp_path):
        """A lab added during the exam: the page of the exam project goes to the Projects page,
        which starts the new project; both cards open.  The first lab removed: its project is
        hidden from the student and refused, the agent is told it is no exam project any more."""
        async def go():
            async with student_browser(tmp_path) as (h, browser, url):
                exam = await create_exam(h, duration=5)
                xid = exam['id']
                page = await browser.page(url + '/projects')
                await page.wait_for(ON_PROJECT_PAGE, START_WAIT, what="the automatic start and the project page")
                await page.wait_for(f"{PHASE} === 'active' && {TABBAR_SHOWN}", what="the active exam")
                rln_dhcp = await page.evaluate(RLN)
                # tp_ssh added: the page goes to the Projects page, which starts it
                await act(h, xid, 'labs', {'all': True, 'labs': [DHCP, SSH]})
                await page.wait_for(ON_PROJECTS_PAGE, what="the Projects page")
                await page.wait_for(f"{CARDS}.length === 2 && {CARDS}.every((c) => c.exam && c.open)", START_WAIT,
                                    what="the two exam projects")
                cards = await page.evaluate(CARDS)
                rln_ssh = next(c['rln'] for c in cards if c['rln'] != rln_dhcp)
                assert '@@@s4@tp_ssh@@@alice' in rln_ssh and not any(c['close'] for c in cards)
                assert (await page.evaluate(PHASE)) == 'active' and 'only its projects are available' in await page.evaluate(NOTE)
                view = await until(lambda: agent_exam(h, rln_ssh), SYNC_WAIT, "the exam object of the new project")
                assert view['id'] == str(xid) and view['started_at'] is not None
                state = await exam_state(h)
                assert [l['lab'] for l in state['labs']] == [DHCP, SSH]
                # the DHCP lab removed: its project hidden and refused, a plain project for the agent
                await act(h, xid, 'labs', {'all': True, 'labs': [SSH]})
                await page.wait_for(f"{CARDS}.length === 1 && {CARDS}[0].rln === {json.dumps(rln_ssh)}", SYNC_WAIT,
                                    what="the tp_ssh card alone")
                assert (await page.evaluate(PHASE)) == 'active'
                status, data = await api(h, 'GET', f'/api/projects/a01/{rln_dhcp}', ALICE)
                assert status == 403 and 'exam' in data['error']
                await until(lambda: _plain(h, rln_dhcp), SYNC_WAIT, "the DHCP project without exam")
                assert (await agent_exam(h, rln_ssh))['id'] == str(xid)
                rows = (await api(h, 'GET', '/api/projects', ALICE))[1]
                assert [r['running_lab_name'] for r in rows] == [rln_ssh]
                assert js_errors(page) == [], page.errors
        run(go())


async def _plain(h, rln):
    return (await agent_exam(h, rln)) is None


def js_errors(page) -> list:
    """The uncaught exceptions of the page but the fetches a navigation of the page itself
    aborted (the polls in flight when the page goes to the project)."""
    return [e for e in page.errors if 'Failed to fetch' not in e and 'NetworkError' not in e and 'AbortError' not in e]
