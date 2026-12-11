"""The evaluation that runs, in the Evaluation tab of the project page as a browser lives it: a
headless Chrome (``web_browser.py``; skipped without Google Chrome / Chromium, ``SRE_TEST_CHROME``
names one) on the real pages of ``web/`` served by the portal of test_web_portal.py (proxy mode
behind an identity proxy, a real agent on the fake ``sre``, whose ``eval`` lasts
``MOCK_EVAL_DELAY`` seconds).  From the click the button is hidden and *Evaluation started at
HH:MM:SS, running for N s* counts in its place, on the page that clicked and on every other open
page of the project (the owner's other page, an instructor's, a page opened meanwhile), then the
countdown of the lab or the button; an instructor's own evaluation of a student's project is not
shown to the student, and no countdown follows it."""
import asyncio
import contextlib
import re
from pathlib import Path
from urllib.parse import quote

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_portal as P                                   # noqa: E402  (the harness of the portal)
import test_web_presentation as T                             # noqa: E402  (start_project)
from web_browser import Browser, IdentityProxy, find_chrome  # noqa: E402

CHROME = find_chrome()
WEB = Path(__file__).resolve().parents[1] / 'web'            # the real pages, not the stubs of the harness
pytestmark = pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)")
ALICE = P.who('alice', 'Alice A', group='INFO1')
PROF = P.who('prof', 'Pr. Of', groups=P.TEACHERS)
run = T.run
EVAL_WAIT = 20.0      # the fake evaluation and its answer through the portal

OWN = re.compile(r'^Evaluation started at (\d\d):(\d\d):(\d\d), running for (\d+) s$')
BY_ALICE = re.compile(r'^Evaluation started at (\d\d):(\d\d):(\d\d) by Alice A, running for (\d+) s$')
WAIT = re.compile(r'^Next evaluation allowed in (\d+) s$')

# -- what the page shows, as JavaScript expressions ---------------------------------------------

TABBAR_SHOWN = "!document.getElementById('tabbar').hidden && document.querySelectorAll('#tabbar [role=tab]').length > 0"
EVALUATION_TAB = '#tabbar [data-tab="evaluation"]'
START = '.evaluation-bar button.primary'
# the bar of the Evaluation tab: whether its button is shown (and greyed), the text in its place
BAR = """(() => { const bar = document.querySelector('.evaluation-bar'); if (!bar) { return null; }
  const button = bar.querySelector('button'), status = bar.querySelector('.evaluation-status');
  return {button: !button.hidden, disabled: button.disabled, status: status.hidden ? null : status.textContent}; })()"""
STATUS = f"(({BAR}) || {{status: null}}).status"
RUNNING = f"/^Evaluation started at /.test({STATUS} || '')"
BUTTON_BACK = f"(() => {{ const bar = {BAR}; return !!bar && bar.button && bar.status === null; }})()"
ROWS = "document.querySelectorAll('table.evaluation tbody tr').length"
# every state the bar goes through from now on, one word each, the repeats left out: 'button',
# 'running' (the evaluation that runs), 'wait' (the countdown)
WATCH_BAR = """(() => { const bar = document.querySelector('.evaluation-bar');
  const button = bar.querySelector('button'), status = bar.querySelector('.evaluation-status');
  window.__bar = [];
  const note = () => { const text = status.hidden ? '' : status.textContent;
    const word = !button.hidden ? 'button' : text.startsWith('Evaluation started at ') ? 'running'
               : text.startsWith('Next evaluation allowed in ') ? 'wait' : 'nothing';
    if (window.__bar[window.__bar.length - 1] !== word) { window.__bar.push(word); } };
  new MutationObserver(note).observe(bar, {attributes: true, childList: true, characterData: true, subtree: true});
  return true; })()"""
BAR_STATES = "window.__bar"
# whether the pane of the Evaluation tab is the one shown
PANE_SHOWN = "!document.querySelector('.evaluation-bar').closest('[role=tabpanel]').hidden"
# the click on the button and, in the same turn of the page, what the bar shows
CLICK_AND_BAR = f"(() => {{ document.querySelector({'.evaluation-bar button.primary'!r}).click(); return {BAR}; }})()"
# the page sends its evaluation request late: another page has the time to start one first
HOLD_EVAL_REQUEST = """(() => { const real = window.fetch.bind(window);
  window.fetch = async (input, init) => {
    if ((init || {}).method === 'POST' && /\\/eval(\\?|$)/.test(String(input))) {
      await new Promise((resolve) => window.setTimeout(resolve, %d)); }
    return real(input, init); };
  return true; })()"""
TOASTS = "[...document.querySelectorAll('#toasts .toast')].map((t) => t.textContent)"


@contextlib.asynccontextmanager
async def browsing(tmp_path, *identities, mock_env=None):
    """The harness (proxy mode, the real web directory, the fake ``sre`` with *mock_env*), one
    identity proxy per identity and the browser: ``(h, browser, {login: url})``."""
    h = P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER, mock_env=mock_env)
    h.web_dir = WEB
    async with h:
        proxies = []
        try:
            urls = {}
            for headers in identities:
                proxy = IdentityProxy(f'http://127.0.0.1:{h.client.port}', headers)
                await proxy.start()
                proxies.append(proxy)
                urls[headers['X-Remote-User']] = proxy.url
            async with Browser(CHROME) as browser:
                yield h, browser, urls
        finally:
            for proxy in proxies:
                await proxy.close()


async def evaluation_tab(browser, url, rln):
    """A page of the project, on its Evaluation tab, its bar watched."""
    page = await browser.page(f'{url}/projects/a01/{quote(rln, safe="")}')
    await page.wait_for(TABBAR_SHOWN, what="the tab bar of the project page")
    await page.click(EVALUATION_TAB)
    await page.wait_for(f"({BAR}) !== null", what="the bar of the Evaluation tab")
    await page.evaluate(WATCH_BAR)
    return page


def started_at(found) -> int:
    """The start time of a message, in seconds of the day."""
    hours, minutes, seconds = (int(found.group(i)) for i in (1, 2, 3))
    return hours * 3600 + minutes * 60 + seconds


def apart(first: int, second: int) -> int:
    """The seconds between two times of the day (the shorter way round midnight)."""
    gap = abs(first - second) % 86400
    return min(gap, 86400 - gap)


class TestRunningEvaluation:
    def test_every_page_of_the_project_shows_the_evaluation_that_runs(self, tmp_path):
        async def scenario():
            env = {'MOCK_EVAL_DELAY': '6', 'MOCK_COOLDOWN': '30'}
            async with browsing(tmp_path, ALICE, PROF, mock_env=env) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                owner = await evaluation_tab(browser, urls['alice'], rln)
                second = await evaluation_tab(browser, urls['alice'], rln)      # another page of the owner
                helper = await evaluation_tab(browser, urls['prof'], rln)       # an instructor helping
                for page in (owner, second, helper):
                    assert await page.evaluate(BAR) == {'button': True, 'disabled': False, 'status': None}
                # a page of the owner on another tab (the first one); its events socket is open
                unopened = await browser.page(f'{urls["alice"]}/projects/a01/{quote(rln, safe="")}')
                await unopened.wait_for(TABBAR_SHOWN, what="the tab bar of the project page")
                project = h.agent.registry.get(rln)
                async with asyncio.timeout(10):
                    while len(project.subscribers) < 4:
                        await asyncio.sleep(0.05)
                assert await unopened.evaluate(PANE_SHOWN) is False
                await unopened.evaluate(WATCH_BAR)

                # the page that clicked: with the click itself (no word of the agent awaited), its
                # button hidden (never greyed), from 0
                bar = await owner.evaluate(CLICK_AND_BAR)
                mine = OWN.match(bar['status'] or '')
                assert mine and bar['button'] is False and bar['disabled'] is False, bar
                assert int(mine.group(4)) == 0, bar
                # the other pages of the project: told by the agent, with who started it
                await second.wait_for(RUNNING, what="the message of the owner's other page")
                await helper.wait_for(RUNNING, what="the message of the instructor's page")
                other = OWN.match(await second.evaluate(STATUS))
                named = BY_ALICE.match(await helper.evaluate(STATUS))
                assert other and named, (await second.evaluate(STATUS), await helper.evaluate(STATUS))
                assert (await second.evaluate(BAR))['button'] is False and (await helper.evaluate(BAR))['button'] is False
                # the same evaluation: the same start, each on the clock of its page
                assert apart(started_at(mine), started_at(other)) <= 1
                assert apart(started_at(mine), started_at(named)) <= 1

                # the count goes up by itself, on every page
                for page, pattern in ((owner, OWN), (second, OWN), (helper, BY_ALICE)):
                    await page.wait_for(f"/running for [2-9] s$/.test({STATUS} || '')", timeout=5,
                                        what="two seconds counted")
                    assert pattern.match(await page.evaluate(STATUS))

                # its Evaluation tab shown for the first time meanwhile: the evaluation the page
                # was told of, counted while the tab was not shown
                assert await unopened.evaluate(PANE_SHOWN) is False
                await unopened.click(EVALUATION_TAB)
                bar = await unopened.evaluate(BAR)
                found = OWN.match(bar['status'] or '')
                assert found and int(found.group(4)) >= 2 and bar['button'] is False, bar
                assert apart(started_at(mine), started_at(found)) <= 1
                assert await unopened.evaluate(PANE_SHOWN) is True

                # a page opened meanwhile: the evaluation with the seconds it has already run for
                late = await evaluation_tab(browser, urls['alice'], rln)
                found = OWN.match(await late.evaluate(STATUS) or '')
                assert found and int(found.group(4)) >= 2, await late.evaluate(BAR)
                assert apart(started_at(mine), started_at(found)) <= 1

                # the end.  The page that clicked: its table and the countdown, the button never in between
                await owner.wait_for(f"/^Next evaluation allowed in /.test({STATUS} || '')", timeout=EVAL_WAIT,
                                     what="the countdown after the result")
                bar = await owner.evaluate(BAR)
                assert WAIT.match(bar['status']) and bar['button'] is False, bar
                assert 25 <= int(WAIT.match(bar['status']).group(1)) <= 30
                assert await owner.evaluate(ROWS) > 1
                assert await owner.evaluate(BAR_STATES) == ['running', 'wait']
                # the other pages: their button back (an instructor has no wait; the owner's other
                # pages are told no result)
                for page in (second, helper, unopened, late):
                    await page.wait_for(BUTTON_BACK, timeout=EVAL_WAIT, what="the button back")
                for page in (second, helper, unopened, late):
                    assert await page.evaluate(BAR_STATES) == ['running', 'button']
                # the instructor's page shows the new archived evaluation by itself
                await helper.wait_for(f"{ROWS} > 1", what="the last archived evaluation")
                for page in (owner, second, helper, unopened, late):
                    assert page.errors == [], page.errors
        run(scenario())

    def test_an_instructors_evaluation_is_not_shown_to_the_student(self, tmp_path):
        async def scenario():
            async with browsing(tmp_path, ALICE, PROF, mock_env={'MOCK_EVAL_DELAY': '2.5'}) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                owner = await evaluation_tab(browser, urls['alice'], rln)
                helper = await evaluation_tab(browser, urls['prof'], rln)
                await helper.click(START)
                await helper.wait_for(RUNNING, what="the message of the instructor's page")
                assert OWN.match(await helper.evaluate(STATUS))             # their own click: nobody named
                await helper.wait_for(f"/running for [1-9] s$/.test({STATUS} || '')", timeout=5,
                                      what="a second counted")
                assert await owner.evaluate(BAR) == {'button': True, 'disabled': False, 'status': None}
                await helper.wait_for(BUTTON_BACK, timeout=EVAL_WAIT, what="the button back")
                assert await helper.evaluate(BAR_STATES) == ['running', 'button']
                assert await helper.evaluate(ROWS) > 1
                # the student's page: nothing moved, from the click to the end
                assert await owner.evaluate(BAR_STATES) == []
                assert await owner.evaluate(BAR) == {'button': True, 'disabled': False, 'status': None}
                assert owner.errors == [] and helper.errors == [], (owner.errors, helper.errors)
        run(scenario())

    def test_no_countdown_after_an_instructors_evaluation(self, tmp_path):
        """A lab with a wait between two self-evaluations: an instructor's evaluation of a student's
        project is followed by none.  sre prints the delay of the lab in that result as in every
        other, and the agent answers that the wait is 0: the button is back at the end, and the
        student's own evaluation afterwards is their first.  (A second click of the instructor within
        ``[limits] eval_interval`` of the portal is another matter: refused there, as anybody's.)"""
        async def scenario():
            env = {'MOCK_EVAL_DELAY': '1', 'MOCK_COOLDOWN': '30'}
            async with browsing(tmp_path, ALICE, PROF, mock_env=env) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                helper = await evaluation_tab(browser, urls['prof'], rln)
                bar = await helper.evaluate(CLICK_AND_BAR)
                assert OWN.match(bar['status'] or '') and bar['button'] is False, bar
                await helper.wait_for(f"!({RUNNING})", timeout=EVAL_WAIT, what="the end of the evaluation")
                assert await helper.evaluate(BAR) == {'button': True, 'disabled': False, 'status': None}
                assert await helper.evaluate(BAR_STATES) == ['running', 'button']
                assert await helper.evaluate(ROWS) > 1
                # the student: nothing of the instructor's evaluations counted against theirs
                owner = await evaluation_tab(browser, urls['alice'], rln)
                await owner.click(START)
                await owner.wait_for(f"/^Next evaluation allowed in /.test({STATUS} || '')", timeout=EVAL_WAIT,
                                     what="the countdown after the student's evaluation")
                assert await owner.evaluate(BAR_STATES) == ['running', 'wait']
                assert await owner.evaluate(ROWS) > 1              # grades: no refusal
                assert owner.errors == [] and helper.errors == [], (owner.errors, helper.errors)
        run(scenario())

    def test_a_click_that_loses_to_another_evaluation(self, tmp_path):
        """Two clicks at the same moment: the page whose request finds the project busy goes on
        showing the evaluation that runs, the other one's, instead of its button."""
        async def scenario():
            async with browsing(tmp_path, ALICE, PROF, mock_env={'MOCK_EVAL_DELAY': '5'}) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                owner = await evaluation_tab(browser, urls['alice'], rln)
                helper = await evaluation_tab(browser, urls['prof'], rln)
                await helper.evaluate(HOLD_EVAL_REQUEST % 1500)
                bar = await helper.evaluate(CLICK_AND_BAR)         # its own, as far as it knows
                assert OWN.match(bar['status'] or '') and bar['button'] is False, bar
                await owner.click(START)                           # the one that gets the project
                await owner.wait_for(RUNNING, what="the message of the owner's page")
                # the request of the instructor's page, sent at last, is refused: the project is busy
                await helper.wait_for(f"{TOASTS}.length > 0", what="the refusal told")
                assert await helper.evaluate(TOASTS) == ['The project is busy, try again later.']
                bar = await helper.evaluate(BAR)
                assert BY_ALICE.match(bar['status'] or '') and bar['button'] is False, bar
                assert await helper.evaluate(BAR_STATES) == ['running']
                # then as every page of the project
                await helper.wait_for(BUTTON_BACK, timeout=EVAL_WAIT, what="the button back")
                await owner.wait_for(BUTTON_BACK, timeout=EVAL_WAIT, what="the owner's button back")
                assert await helper.evaluate(BAR_STATES) == ['running', 'button']
                assert await owner.evaluate(BAR_STATES) == ['running', 'button']
                assert owner.errors == [] and helper.errors == [], (owner.errors, helper.errors)
        run(scenario())

    def test_a_refused_evaluation_gives_the_countdown(self, tmp_path):
        """A page that does not know the wait of the lab (opened after the evaluation): its click
        is refused by the cooldown, and the countdown follows the message."""
        async def scenario():
            async with browsing(tmp_path, ALICE, mock_env={'MOCK_COOLDOWN': '30'}) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                owner = await evaluation_tab(browser, urls['alice'], rln)
                await owner.click(START)
                await owner.wait_for(f"/^Next evaluation allowed in /.test({STATUS} || '')", timeout=EVAL_WAIT,
                                     what="the countdown after the result")
                table = await owner.evaluate(ROWS)
                assert table > 1
                fresh = await evaluation_tab(browser, urls['alice'], rln)
                assert await fresh.evaluate(BAR) == {'button': True, 'disabled': False, 'status': None}
                await fresh.click(START)
                await fresh.wait_for(f"/^Next evaluation allowed in /.test({STATUS} || '')", timeout=EVAL_WAIT,
                                     what="the countdown of a refused evaluation")
                states = await fresh.evaluate(BAR_STATES)
                assert states in (['running', 'wait'], ['wait']), states      # the button never back
                assert await fresh.evaluate(ROWS) == 0                         # a refusal brings no table
                assert await owner.evaluate(ROWS) == table
                assert owner.errors == [] and fresh.errors == [], (owner.errors, fresh.errors)
        run(scenario())
