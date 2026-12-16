"""The floating terminal windows of the project page as a browser lives them: a headless Chrome
(``web_browser.py``; skipped without Google Chrome / Chromium, ``SRE_TEST_CHROME`` names one, and
without the vendored xterm.js of ``make xterm``) on the real pages of ``web/`` served by the
portal of test_web_portal.py (proxy mode behind an identity proxy, a real agent on the fake
``sre``, whose ``connect`` is a /bin/sh on a pty).  The Connect button of the Machines tab opens
a window over the page (the tab kept), what is typed in it reaches the shell, the window is
dragged by its title bar, docked into the Terminals tab and popped out again with the same shell
(the xterm survives its move in the DOM); the windows of a presenter float on the spectator's
page, read-only, at the same relative place, and follow a drag."""
import asyncio
import contextlib
import json
import time
from pathlib import Path
from urllib.parse import quote

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_portal as P                                   # noqa: E402  (the harness of the portal)
import test_web_presentation as T                             # noqa: E402  (start_project, present)
from web_browser import Browser, IdentityProxy, find_chrome  # noqa: E402

CHROME = find_chrome()
WEB = Path(__file__).resolve().parents[1] / 'web'            # the real pages, not the stubs of the harness
XTERM = WEB / 'static' / 'vendor' / 'xterm' / 'xterm.js'
pytestmark = [pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)"),
              pytest.mark.skipif(not XTERM.is_file(), reason="xterm.js is not vendored: run `make xterm`")]
ALICE = P.who('alice', 'Alice A', group='INFO1')
PROF = P.who('prof', 'Pr. Of', groups=P.TEACHERS)
run = T.run
SHELL_WAIT = 15.0     # the mock `sre connect`, the pty, the first prompt
HOLD = 2.0            # what the proxy holds a terminal's socket, in the test of the session being opened

# -- what the page shows, as JavaScript expressions ---------------------------------------------

TABBAR_SHOWN = "!document.getElementById('tabbar').hidden && document.querySelectorAll('#tabbar [role=tab]').length > 0"
ON_PROJECT_PAGE = "window.location.pathname.startsWith('/projects/a01/')"
SELECTED_TAB = "(document.querySelector('#tabbar [role=tab][aria-selected=\"true\"]') || {dataset: {}}).dataset.tab || ''"
WINDOWS = "document.querySelectorAll('#panes .terminal-windows .terminal-window').length"
SUBTABS = "document.querySelectorAll('.terminal-tabs [role=tab]').length"
WINDOW_STATUS = "(document.querySelector('.terminal-window .terminal-box .status span') || {textContent: ''}).textContent"
WINDOW_TEXT = "(document.querySelector('.terminal-window .xterm-rows') || {textContent: ''}).textContent"
HOST_TEXT = ("[...document.querySelectorAll('.terminal-host .terminal-box:not([hidden]) .xterm-rows')]"
             ".map((e) => e.textContent).join('\\n')")
HOST_STATUS = ("(document.querySelector('.terminal-host .terminal-box:not([hidden]) .status span') "
               "|| {textContent: ''}).textContent")
HOST_TOP = "document.querySelector('.terminal-host').getBoundingClientRect().top"
# the Join buttons of the live terminals bar: the largest number the page ever showed since the
# watch was set (the panes are watched: the Terminals tab is created when first shown), and the
# bar's text now
WATCH_JOIN_BUTTONS = """(() => { window.__joinButtons = 0;
  new MutationObserver(() => { window.__joinButtons = Math.max(window.__joinButtons,
      document.querySelectorAll('.live-sessions button').length); })
    .observe(document.getElementById('panes'), {childList: true, subtree: true});
  return true; })()"""
JOIN_BUTTONS_SEEN = "window.__joinButtons"
LIVE_TEXT = "(document.querySelector('.live-sessions') || {textContent: ''}).textContent"
# what the mouse presses of the page landed on (recorded from the first call on, once per
# document): the message of a click that did not give the focus names what it hit
RECORD_MOUSEDOWNS = """(() => { if (!window.__mousedowns) { window.__mousedowns = [];
    document.addEventListener('mousedown', (ev) => { const t = ev.target;
      window.__mousedowns.push((t.tagName || '?') + '.' + (typeof t.className === 'string' ? t.className : '')
                               + ' ' + JSON.stringify((t.textContent || '').trim().slice(0, 40))); }, true); }
  return true; })()"""
LAST_MOUSEDOWN = "(window.__mousedowns || []).slice(-1)[0] || null"
# the rect of the (first) window relative to the panes, with the panes' size and the page coordinates
RECT = """(() => { const w = document.querySelector('.terminal-window'); const p = document.getElementById('panes');
  if (!w || !p) { return null; } const r = w.getBoundingClientRect(), a = p.getBoundingClientRect();
  return {x: r.left - a.left, y: r.top - a.top, w: r.width, h: r.height, aw: a.width, ah: a.height,
          left: r.left, top: r.top}; })()"""
def point_in(selector: str) -> str:
    """A point of the element at *selector* where a click reaches it: its centre, else a corner
    (a floating window may cover the centre of the terminal docked under it: it did on the Linux
    font metrics, where the dragged window of the second test hid the sub-tab's shell)."""
    return (f"(() => {{ const e = document.querySelector({selector!r}); if (!e) {{ return null; }} "
            f"const r = e.getBoundingClientRect(), d = 12; "
            f"const points = [[r.left + r.width / 2, r.top + r.height / 2], [r.left + d, r.top + d], "
            f"[r.right - d, r.top + d], [r.left + d, r.bottom - d], [r.right - d, r.bottom - d]]; "
            f"for (const [x, y] of points) {{ const at = document.elementFromPoint(x, y); "
            f"if (at && e.contains(at)) {{ return {{x, y}}; }} }} return null; }})()")
# the first open device of the "New terminal…" select (a sub-tab)
OPEN_SUBTAB = ("(() => { const s = document.querySelector('select.new-terminal:not(.new-window)'); "
               "const o = [...s.options].find((o) => o.value && !o.disabled); s.value = o.value; "
               "s.dispatchEvent(new Event('change')); return true; })()")
# every terminal of the page connected (a terminal takes the keyboard focus when its socket opens)
ALL_CONNECTED = ("[...document.querySelectorAll('.terminal-box .status span')]"
                 ".every((s) => s.textContent === 'Connected.')")
# the first open device of the "New window…" select (a floating window)
OPEN_WINDOW = ("(() => { const s = document.querySelector('select.new-terminal.new-window'); "
               "const o = [...s.options].find((o) => o.value && !o.disabled); s.value = o.value; "
               "s.dispatchEvent(new Event('change')); return true; })()")
# the marks of the active terminal: each sub-tab (title, selected, background, line, border) and
# each window (title, active, background of its title bar, border), with the colours of the
# variables of the sheet as the page computes them, and whether the keyboard focus is in the
# docked terminal shown
MARKS = """(() => { const probe = (name, property) => { const e = document.createElement('div');
    e.style.setProperty(property, `var(${name})`); document.body.append(e);
    const value = getComputedStyle(e).getPropertyValue(property); e.remove(); return value; };
  const shown = document.querySelector('.terminal-host .terminal-box:not([hidden])');
  return {selectedBg: probe('--selected-bg', 'background-color'), accent: probe('--accent', 'color'),
    hostFocused: !!(shown && shown.contains(document.activeElement)),
    tabs: [...document.querySelectorAll('.terminal-tabs [role=tab]')].map((b) => { const s = getComputedStyle(b);
      return {title: b.firstChild.textContent, selected: b.getAttribute('aria-selected') === 'true',
              bg: s.backgroundColor, shadow: s.boxShadow, border: s.borderTopColor}; }),
    windows: [...document.querySelectorAll('.terminal-window')].map((w) => ({
      title: w.querySelector('.terminal-window-title .title').textContent, active: w.classList.contains('active'),
      bar: getComputedStyle(w.querySelector('.terminal-window-title')).backgroundColor,
      border: getComputedStyle(w).borderTopColor}))}; })()"""
# a point of the title bar of the first window, left of its title (a window opened after it in
# the cascade starts 28 px to the right)
TITLE_POINT = """(() => { const r = document.querySelector('.terminal-window .terminal-window-title').getBoundingClientRect();
  return {x: r.left + 14, y: r.top + r.height / 2}; })()"""


def active_windows_are(*titles: str) -> str:
    """Whether the windows marked active are those of *titles* (none: no window marked)."""
    return (f"JSON.stringify([...document.querySelectorAll('.terminal-window.active .terminal-window-title .title')]"
            f".map((e) => e.textContent)) === {json.dumps(json.dumps(list(titles), separators=(',', ':')))}")


# the titles of the windows and of the sub-tabs
TITLES = ("({windows: [...document.querySelectorAll('.terminal-window .terminal-window-title .title')].map((e) => e.textContent), "
          "tabs: [...document.querySelectorAll('.terminal-tabs [role=tab]')].map((b) => b.firstChild.textContent)})")
# a spectator's page is in the iframe of the presentation overlay: the read-only window there
SPECTATOR_WINDOW = """(() => { const f = document.querySelector('#presentation-overlay iframe');
  if (!f || !f.contentDocument) { return null; } const d = f.contentDocument;
  const w = d.querySelector('.terminal-window.readonly'); const p = d.getElementById('panes');
  if (!w || !p) { return null; } const r = w.getBoundingClientRect(), a = p.getBoundingClientRect();
  return {x: (r.left - a.left) / a.width, y: (r.top - a.top) / a.height, w: r.width / a.width, h: r.height / a.height,
          status: (w.querySelector('.status span') || {textContent: ''}).textContent,
          buttons: w.querySelectorAll('.terminal-window-title button').length, windows: d.querySelectorAll('.terminal-window').length,
          subtabs: d.querySelectorAll('.terminal-tabs [role=tab]').length, active: w.classList.contains('active')}; })()"""
# a point of the spectator's docked terminal where a click reaches it (the iframe covers the
# whole page: its coordinates are those of the page)
SPECTATOR_HOST_POINT = """(() => { const f = document.querySelector('#presentation-overlay iframe');
  const d = f && f.contentDocument; const e = d && d.querySelector('.terminal-host .terminal-box:not([hidden]) .xterm-screen');
  if (!e) { return null; } const r = e.getBoundingClientRect(), k = 12;
  for (const [x, y] of [[r.right - k, r.top + k], [r.right - k, r.bottom - k], [r.left + r.width / 2, r.top + r.height / 2],
                        [r.left + k, r.bottom - k], [r.left + k, r.top + k]]) {
    const at = d.elementFromPoint(x, y); if (at && e.contains(at)) { return {x, y}; } } return null; })()"""


@contextlib.asynccontextmanager
async def browsing(tmp_path, *identities, hold_terminals: float = 0.0):
    """The harness (proxy mode, the real web directory), one identity proxy per identity and the
    browser: ``(h, browser, {login: url})``.  *hold_terminals*: the seconds the proxies hold what
    the agent sends on a terminal's socket (its ``ready`` frame first), so that the ``terminals``
    event of the project's events socket reaches the page before it."""
    h = P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER, host_over={'max_projects': 6})
    h.web_dir = WEB
    async with h:
        proxies = []
        try:
            urls = {}
            delays = {'/terminals/': hold_terminals} if hold_terminals else None
            for headers in identities:
                proxy = IdentityProxy(f'http://127.0.0.1:{h.client.port}', headers, ws_delays=delays)
                await proxy.start()
                proxies.append(proxy)
                urls[headers['X-Remote-User']] = proxy.url
            async with Browser(CHROME) as browser:
                yield h, browser, urls
        finally:
            for proxy in proxies:
                await proxy.close()


async def project_page(browser, url, rln):
    page = await browser.page(f'{url}/projects/a01/{quote(rln, safe="")}')
    await page.wait_for(TABBAR_SHOWN, what="the tab bar of the project page")
    return page


def focused_in(selector: str) -> str:
    """Whether the keyboard focus is in the terminal box holding the element at *selector*."""
    return (f"(() => {{ const e = document.querySelector({selector!r}); const b = e && e.closest('.terminal-box'); "
            f"return !!(b && b.contains(document.activeElement)); }})()")


# every terminal of the page, for the message of a failed wait: where it is, its status, the
# keyboard focus, its rows and the text of its non-empty rows
TERMINALS = """(() => { const a = document.activeElement;
  const boxes = [...document.querySelectorAll('.terminal-box')].map((b) => ({
    where: b.closest('.terminal-window') ? 'window' : (b.closest('.terminal-host') ? 'host' : 'other'),
    hidden: b.hidden, status: (b.querySelector('.status span') || {textContent: ''}).textContent, focused: b.contains(a),
    rows: b.querySelectorAll('.xterm-rows > div').length,
    text: [...b.querySelectorAll('.xterm-rows > div')].map((r) => r.textContent.trimEnd()).filter((t) => t).join('|').slice(-300)}));
  return {active: a ? a.tagName + '.' + a.className : null, boxes}; })()"""


async def type_command(page, screen_selector: str, text_expression: str, command: str, output: str):
    """Click in the xterm at *screen_selector*, type *command* + Enter, wait for *output* in the
    text of the terminal (an output the command line itself does not contain).  The keystrokes go
    to the focused element and a terminal drops them while its socket is not open, so the click
    is checked to have given the focus to that terminal, again once the prompt of its shell has
    come (another terminal connecting meanwhile takes the focus), before anything is typed.  A
    click that did not give the focus fails, naming what the mouse press landed on (something
    that came under the mouse between the choice of the point and the press) and every terminal."""
    await page.evaluate(RECORD_MOUSEDOWNS)
    for _ in range(2):
        at = await page.wait_for(point_in(screen_selector), what=f"a visible point of the terminal {screen_selector}")
        await page.click_at(at['x'], at['y'])
        try:
            await page.wait_for(focused_in(screen_selector), what=f"the keyboard focus in the terminal {screen_selector}")
        except AssertionError as e:
            raise AssertionError(f"{e}; the press at {at} landed on {await page.evaluate(LAST_MOUSEDOWN)}; the live "
                                 f"terminals bar: {await page.evaluate(LIVE_TEXT)!r}; the terminals: "
                                 f"{await page.evaluate(TERMINALS)}") from None
        await page.wait_for(f"({text_expression}).includes('$')", timeout=SHELL_WAIT, what="the prompt of the shell")
        if await page.evaluate(focused_in(screen_selector)):
            break
    await page.insert_text(command)
    await page.press_enter()
    try:
        await page.wait_for(f"({text_expression}).includes({output!r})", timeout=SHELL_WAIT, what=f"the output {output!r}")
    except AssertionError as e:
        raise AssertionError(f"{e}; the terminals: {await page.evaluate(TERMINALS)}") from None


async def press(page, selector: str):
    """A mouse press and release on a visible point of the element at *selector*."""
    at = await page.wait_for(point_in(selector), what=f"a visible point of {selector}")
    await page.click_at(at['x'], at['y'])


async def until(check, timeout: float, what: str):
    deadline = time.monotonic() + timeout
    while True:
        value = await check()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"timeout waiting for {what}: last value {value!r}")
        await asyncio.sleep(0.25)


def no_errors(page):
    assert page.errors == [], page.errors


class TestFloatingTerminals:
    def test_connect_opens_a_window_dragged_docked_and_popped_out(self, tmp_path):
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await project_page(browser, urls['alice'], rln)
                await page.click('#tabbar [data-tab="machines"]')
                await page.click('.machines button.connect')
                # a window over the page, the Machines tab kept, no sub-tab
                assert await page.wait_for(f'{WINDOWS} === 1', what="one floating window") is True
                await page.wait_for(f"{WINDOW_STATUS} === 'Connected.'", timeout=SHELL_WAIT, what="the terminal connected")
                assert await page.evaluate(SELECTED_TAB) == 'machines'
                assert await page.evaluate(SUBTABS) == 0
                rect = await page.evaluate(RECT)
                assert 0 <= rect['x'] and 0 <= rect['y'] and rect['x'] + rect['w'] <= rect['aw'] + 1 \
                    and rect['y'] + rect['h'] <= rect['ah'] + 1, rect
                # the shell answers what is typed in the window
                await type_command(page, '.terminal-window .xterm-screen', WINDOW_TEXT, 'echo flo$((1+1))ating', 'flo2ating')
                # dragged by its title bar
                x0, y0 = rect['left'] + rect['w'] / 2, rect['top'] + 10
                await page.drag(x0, y0, x0 + 150, y0 + 90)
                moved = await page.evaluate(RECT)
                assert abs(moved['x'] - rect['x'] - 150) <= 2 and abs(moved['y'] - rect['y'] - 90) <= 2, (rect, moved)
                assert moved['w'] == rect['w'] and moved['h'] == rect['h']
                # docked: the same shell in a sub-tab of the Terminals tab, shown
                await page.click('.terminal-window button.dock')
                assert await page.evaluate(WINDOWS) == 0
                assert await page.evaluate(SELECTED_TAB) == 'terminals'
                assert await page.evaluate(SUBTABS) == 1
                assert 'flo2ating' in await page.evaluate(HOST_TEXT)           # the screen survived the move
                await type_command(page, '.terminal-host .xterm-screen', HOST_TEXT, 'echo do$((2+2))cked', 'do4cked')
                # popped out again
                await page.click('.terminal-tabs .popout')
                assert await page.evaluate(WINDOWS) == 1
                assert await page.evaluate(SUBTABS) == 0
                await type_command(page, '.terminal-window .xterm-screen', WINDOW_TEXT, 'echo po$((3+3))pped', 'po6pped')
                assert 'do4cked' in await page.evaluate(WINDOW_TEXT)
                # closed by its ×: the session ends on the agent
                await page.click('.terminal-window button.close')
                assert await page.evaluate(WINDOWS) == 0
                await until(lambda: terminals_gone(h, rln), 10.0, "the session closed on the agent")
                no_errors(page)
        run(scenario())

    def test_terminals_come_back_after_leaving_the_page(self, tmp_path):
        """The agent keeps the sessions after the page left: back on the project, the window and
        the sub-tab are there, where they were, with their screens (nothing opened on top); the ×
        of each ends its session."""
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await project_page(browser, urls['alice'], rln)
                await page.click('#tabbar [data-tab="machines"]')
                await page.click('.machines button.connect')
                await page.wait_for(f"{WINDOW_STATUS} === 'Connected.'", timeout=SHELL_WAIT, what="the window's terminal")
                await type_command(page, '.terminal-window .xterm-screen', WINDOW_TEXT, 'echo win$((1))dow', 'win1dow')
                rect = await page.evaluate(RECT)
                x0, y0 = rect['left'] + rect['w'] / 2, rect['top'] + 10
                await page.drag(x0, y0, x0 + 200, y0 + 120)
                before = await page.evaluate(RECT)
                # a sub-tab from the select of the Terminals tab
                await page.click('#tabbar [data-tab="terminals"]')
                await page.evaluate(OPEN_SUBTAB)
                await page.wait_for(f'{SUBTABS} === 1', what="one sub-tab")
                await type_command(page, '.terminal-host .xterm-screen', HOST_TEXT, 'echo sub$((1))tab', 'sub1tab')
                titles = await page.evaluate(TITLES)
                # away (the page goes to the browser's back/forward cache, its sockets closed by
                # the page itself), and back with the Back button: the same page, its sessions
                # joined again
                await page.goto(f"{urls['alice']}/projects")
                await until(lambda: lingering(h, rln, 2), 10.0, "both sessions kept on the agent")
                await page.evaluate('history.back(); true')
                await page.wait_for(f"{ON_PROJECT_PAGE} && {WINDOWS} === 1 && {SUBTABS} === 1", timeout=SHELL_WAIT,
                                    what="the page back from the cache")
                await page.wait_for(f"{WINDOW_STATUS} === 'Connected.'", timeout=SHELL_WAIT, what="the window joined again")
                await until(lambda: attached(h, rln, 2), 10.0, "both sessions attached again")
                await type_command(page, '.terminal-window .xterm-screen', WINDOW_TEXT, 'echo ba$((1))ck', 'ba1ck')
                # away again, and back by a fresh load of the page: the terminals resumed from the
                # agent's list, where they were
                await page.goto(f"{urls['alice']}/projects")
                await until(lambda: lingering(h, rln, 2), 10.0, "both sessions kept on the agent again")
                await page.goto(f'{urls["alice"]}/projects/a01/{quote(rln, safe="")}')
                await page.wait_for(TABBAR_SHOWN, what="the tab bar")
                await page.wait_for(f'{WINDOWS} === 1 && {SUBTABS} === 1', timeout=SHELL_WAIT,
                                    what="the window and the sub-tab back")
                await page.wait_for(f"{WINDOW_STATUS} === 'Connected.'", timeout=SHELL_WAIT, what="the window joined")
                assert await page.evaluate(TITLES) == titles
                after = await page.evaluate(RECT)
                for key, size in (('x', 'aw'), ('w', 'aw'), ('y', 'ah'), ('h', 'ah')):
                    assert abs(after[key] / after[size] - before[key] / before[size]) <= 0.02, (key, before, after)
                await page.wait_for(f"({WINDOW_TEXT}).includes('ba1ck')", timeout=SHELL_WAIT, what="the replay")
                await page.click('#tabbar [data-tab="terminals"]')
                assert await page.evaluate(SUBTABS) == 1                     # no terminal opened on top
                await page.wait_for(f"({HOST_TEXT}).includes('sub1tab')", timeout=SHELL_WAIT, what="the sub-tab's replay")
                sessions = await terminals_of(h, rln)
                assert len(sessions) == 2 and all(s['clients'] == 1 and not s['lingering'] for s in sessions), sessions
                await type_command(page, '.terminal-window .xterm-screen', WINDOW_TEXT, 'echo ba$((2))ck', 'ba2ck')
                # the × of each: the sessions end on the agent
                await page.click('.terminal-window button.close')
                await page.click('.terminal-tabs .close')
                await until(lambda: terminals_gone(h, rln), 10.0, "no session left on the agent")
                no_errors(page)
        run(scenario())

    def test_a_terminal_being_opened_is_not_offered_to_join(self, tmp_path):
        """The agent announces a new session on the events socket of the project and answers
        ``ready`` on the terminal's own socket: when the announcement comes first (the proxy holds
        the terminal's socket here), the page does not list the terminal it is opening among the
        live terminals to join.  That bar pushed the docked terminal down for a moment: a click
        made then landed on the bar and took the keyboard focus out of the terminal."""
        async def scenario():
            async with browsing(tmp_path, ALICE, hold_terminals=HOLD) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await project_page(browser, urls['alice'], rln)
                await page.evaluate(WATCH_JOIN_BUTTONS)
                await page.click('#tabbar [data-tab="terminals"]')       # the first terminal opens by itself
                await page.wait_for(f'{SUBTABS} === 1', what="one sub-tab")
                top = await page.evaluate(HOST_TOP)
                # the agent has the session, the page has been told of it, its ready frame is held
                await until(lambda: attached(h, rln, 1), 10.0, "the session on the agent")
                await asyncio.sleep(0.3)
                assert await page.evaluate(HOST_STATUS) == 'Connecting…'      # the hold was long enough
                assert await page.evaluate(LIVE_TEXT) == ''
                assert await page.evaluate(HOST_TOP) == top                   # the terminal did not move
                await page.wait_for(f"{HOST_STATUS} === 'Connected.'", timeout=SHELL_WAIT, what="the sub-tab's terminal")
                assert await page.evaluate(JOIN_BUTTONS_SEEN) == 0
                assert await page.evaluate(SUBTABS) == 1
                await type_command(page, '.terminal-host .xterm-screen', HOST_TEXT, 'echo ope$((1))ned', 'ope1ned')
                await page.click('.terminal-tabs .close')
                await until(lambda: terminals_gone(h, rln), 10.0, "no session left on the agent")
                no_errors(page)
        run(scenario())

    def test_the_active_terminal_is_marked(self, tmp_path):
        """The sub-tab shown is tinted with an accent line (the white of before on an almost white
        bar was hard to find), and the window of the terminal last gone to is marked active: a
        window opened, pressed or popped out.  A press in the docked terminal leaves no window
        marked, also after a window was dragged by its title bar: the drag keeps the keyboard
        focus in the docked terminal, so the press there gives no focusin.  A terminal takes the
        keyboard focus when its socket opens (terminal.js), so the test presses nothing before
        every terminal is connected."""
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await project_page(browser, urls['alice'], rln)
                await page.click('#tabbar [data-tab="terminals"]')       # the first terminal opens by itself
                await page.wait_for(f'{SUBTABS} === 1', what="one sub-tab")
                await page.evaluate(OPEN_SUBTAB)
                await page.wait_for(f'{SUBTABS} === 2', what="two sub-tabs")
                marks = await page.evaluate(MARKS)
                first, second = marks['tabs']
                assert second['selected'] and not first['selected'], marks
                assert second['bg'] == marks['selectedBg'] != first['bg'], marks
                assert marks['accent'] in second['shadow'] and marks['accent'] not in first['shadow'], marks
                assert second['border'] == marks['accent'] != first['border'], marks
                # the other sub-tab chosen: the marks follow
                await page.click('.terminal-tabs [role=tab]')
                marks = await page.evaluate(MARKS)
                first, second = marks['tabs']
                assert first['selected'] and first['bg'] == marks['selectedBg'] and marks['accent'] in first['shadow'], marks
                assert not second['selected'] and second['bg'] != marks['selectedBg'], marks
                # two windows: the one opened last is the active one (each waited for until its
                # socket is open: a terminal takes the keyboard focus then, and with it the mark)
                for n in (1, 2):
                    await page.evaluate(OPEN_WINDOW)
                    await page.wait_for(f'{WINDOWS} === {n} && {ALL_CONNECTED}', timeout=SHELL_WAIT,
                                        what=f"{n} window(s), every terminal connected")
                marks = await page.evaluate(MARKS)
                one, two = marks['windows']
                assert not one['active'] and two['active'], marks
                assert two['bar'] == marks['selectedBg'] != one['bar'], marks
                assert two['border'] == marks['accent'] != one['border'], marks
                # a press in the first window (the second covers its lower right part)
                await press(page, '.terminal-window .xterm-screen')
                await page.wait_for(active_windows_are(one['title']), what=f"the window {one['title']} active")
                # a press in the docked terminal: no window marked
                await press(page, '.terminal-host .terminal-box:not([hidden]) .xterm-screen')
                await page.wait_for(active_windows_are(), what="no window active")
                await page.wait_for(f'({MARKS}).hostFocused', what="the keyboard focus in the docked terminal")
                # the first window dragged by its title bar (left of the second window): active,
                # while the keyboard focus stays in the docked terminal
                at = await page.evaluate(TITLE_POINT)
                await page.drag(at['x'], at['y'], at['x'] + 300, at['y'] + 150)
                marks = await page.evaluate(MARKS)
                assert [w['title'] for w in marks['windows'] if w['active']] == [one['title']], marks
                assert marks['hostFocused'], marks
                # a press in the docked terminal again: no window marked, with no focusin
                await press(page, '.terminal-host .terminal-box:not([hidden]) .xterm-screen')
                await page.wait_for(active_windows_are(), what="no window active after the drag")
                # the second window docked, then popped out again: the mark follows it
                await press(page, '.terminal-window:last-of-type .xterm-screen')
                await page.wait_for(active_windows_are(two['title']), what=f"the window {two['title']} active")
                await page.evaluate(f"[...document.querySelectorAll('.terminal-window')].find((w) => "
                                    f"w.querySelector('.terminal-window-title .title').textContent === {two['title']!r})"
                                    f".querySelector('button.dock').click()")
                await page.wait_for(f'{WINDOWS} === 1 && {SUBTABS} === 3', what="the window docked")
                marks = await page.evaluate(MARKS)
                assert [t['title'] for t in marks['tabs'] if t['selected']] == [two['title']], marks
                assert not any(w['active'] for w in marks['windows']), marks
                await page.click('.terminal-tabs [role=tab][aria-selected="true"] .popout')
                await page.wait_for(f'{WINDOWS} === 2 && {SUBTABS} === 2', what="the sub-tab popped out")
                await page.wait_for(active_windows_are(two['title']), what=f"the window {two['title']} active again")
                no_errors(page)
        run(scenario())

    def test_presenter_windows_float_on_the_spectator_page(self, tmp_path):
        async def scenario():
            async with browsing(tmp_path, PROF, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, PROF)
                pres = await T.present(h, PROF, rln, ['alice'])        # before the page loads: resume()
                prof = await project_page(browser, urls['prof'], rln)
                alice = await browser.page(f"{urls['alice']}/projects")
                await alice.wait_for("document.querySelector('#presentation-overlay iframe') !== null", timeout=15.0,
                                     what="the presentation overlay on the student's page")
                await prof.click('#tabbar [data-tab="machines"]')
                await prof.click('.machines button.connect')
                await prof.wait_for(f"{WINDOW_STATUS} === 'Connected.'", timeout=SHELL_WAIT, what="the presenter's terminal")
                # the view published carries the geometry of the window
                async def published():
                    resp = await h.client.get(f"/api/presentations/{pres['id']}", headers=PROF)
                    data = await resp.json()
                    open_ = ((data.get('view') or {}).get('terminals') or {}).get('open') or []
                    return open_[0].get('floating') if open_ and open_[0].get('floating') else None
                floating = await until(published, 10.0, "the floating geometry in the presenter's view")
                assert all(0 <= floating[k] <= 1 for k in ('x', 'y', 'w', 'h')) and floating['w'] > 0.2, floating
                rect = await prof.evaluate(RECT)
                assert abs(floating['w'] * rect['aw'] - rect['w']) <= 2 and abs(floating['x'] * rect['aw'] - rect['x']) <= 2
                # the spectator's read-only window at the same relative place, connected, no button
                async def mirrored():
                    seen = await alice.evaluate(SPECTATOR_WINDOW)
                    return seen if seen and seen['status'] == 'Connected.' else None
                seen = await until(mirrored, SHELL_WAIT, "the read-only window on the spectator's page")
                assert seen['buttons'] == 0 and seen['windows'] == 1 and seen['subtabs'] == 0, seen
                for key in ('x', 'y', 'w', 'h'):
                    assert abs(seen[key] - floating[key]) <= 0.02, (key, seen, floating)
                # a drag follows
                x0, y0 = rect['left'] + rect['w'] / 2, rect['top'] + 10
                await prof.drag(x0, y0, x0 + 120, y0 + 60)
                moved = await prof.evaluate(RECT)
                target = {'x': moved['x'] / moved['aw'], 'y': moved['y'] / moved['ah']}
                async def followed():
                    seen = await alice.evaluate(SPECTATOR_WINDOW)
                    return seen if seen and abs(seen['x'] - target['x']) <= 0.02 and abs(seen['y'] - target['y']) <= 0.02 else None
                await until(followed, 10.0, "the spectator's window following the drag")
                # the mark of the active terminal follows the presenter: the window, marked on
                # both pages
                async def spectator_marked(expected: bool, what: str):
                    async def check():
                        seen = await alice.evaluate(SPECTATOR_WINDOW)
                        return bool(seen) and seen['active'] is expected
                    await until(check, 10.0, what)
                assert (await prof.evaluate(MARKS))['windows'][0]['active']
                await spectator_marked(True, "the spectator's window marked")
                # the presenter opens a docked terminal in the Terminals tab (nothing opens by
                # itself while a window exists): the active one, so no window marked on either page
                await prof.click('#tabbar [data-tab="terminals"]')
                await prof.evaluate(OPEN_SUBTAB)
                await prof.wait_for(f'{SUBTABS} === 1 && {ALL_CONNECTED}', timeout=SHELL_WAIT, what="the presenter's sub-tab")
                await prof.wait_for(active_windows_are(), what="no window of the presenter marked")
                await spectator_marked(False, "the spectator's window no longer marked")
                # a press in the presenter's window marks it again on both pages
                await press(prof, '.terminal-window .xterm-screen')
                await prof.wait_for(f"{active_windows_are('m1')}", what="the presenter's window marked")
                await spectator_marked(True, "the spectator's window marked again")
                # the spectator's own press in its docked terminal moves nothing: its mark is the
                # presenter's
                at = await until(lambda: alice.evaluate(SPECTATOR_HOST_POINT), SHELL_WAIT,
                                 "a visible point of the spectator's docked terminal")
                await alice.click_at(at['x'], at['y'])
                await asyncio.sleep(0.5)
                assert (await alice.evaluate(SPECTATOR_WINDOW))['active'] is True
                # a press in the presenter's docked terminal: no window marked on either page
                await press(prof, '.terminal-host .terminal-box:not([hidden]) .xterm-screen')
                await prof.wait_for(active_windows_are(), what="no window of the presenter marked after the press")
                await spectator_marked(False, "the spectator's window no longer marked after the press")
                no_errors(prof)
                no_errors(alice)
        run(scenario())


async def terminals_of(h, rln) -> list:
    """The live sessions of the project as the agent lists them to the student."""
    resp = await h.client.get(f'/api/projects/a01/{quote(rln, safe="")}', headers=ALICE)
    data = await resp.json()
    return (data.get('terminals') or []) if resp.status == 200 else []


async def terminals_gone(h, rln) -> bool:
    return not await terminals_of(h, rln)


async def lingering(h, rln, n: int) -> bool:
    """Whether the project has exactly *n* sessions, all kept without a browser."""
    sessions = await terminals_of(h, rln)
    return len(sessions) == n and all(s.get('lingering') and s.get('clients') == 0 for s in sessions)


async def attached(h, rln, n: int) -> bool:
    """Whether the project has exactly *n* sessions, each with one browser typing in it."""
    sessions = await terminals_of(h, rln)
    return len(sessions) == n and all(not s.get('lingering') and s.get('clients') == 1 for s in sessions)
