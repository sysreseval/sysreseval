"""The floating terminal windows of the project page as a browser lives them: a headless Chrome
(``web_browser.py``; skipped without Google Chrome / Chromium, ``SRE_TEST_CHROME`` names one, and
without the vendored xterm.js of ``make xterm``) on the real pages of ``web/`` served by the
portal of test_web_portal.py (proxy mode behind an identity proxy, a real agent on the fake
``sre``, whose ``connect`` is a /bin/sh on a pty).  The Connect button of the Machines tab opens
a window over the page (the tab kept), what is typed in it reaches the shell, the window is
dragged by its title bar, docked into the Terminals tab and popped out again with the same shell
(the xterm survives its move in the DOM); the windows of a presenter float on the spectator's
page, read-only, at the same relative place, and follow a drag.  The keys that copy and paste in a
terminal (``TestCopyAndPaste``), on a page given the platform of a Linux browser or of a Mac, and
the same keys in the other tabs of the page (``TestCopyCutAndPasteOutsideTheTerminals``).  A
terminal opened when the user has as many sockets as the portal allows (``TestOneSocketTooMany``)."""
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
from sreweb.portal import socketlimits as SL                  # noqa: E402
from sreweb.portal.accesslog import parse_line                # noqa: E402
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
async def browsing(tmp_path, *identities, hold_terminals: float = 0.0, web_over: dict | None = None):
    """The harness (proxy mode, the real web directory), one identity proxy per identity and the
    browser: ``(h, browser, {login: url})``.  *hold_terminals*: the seconds the proxies hold what
    the agent sends on a terminal's socket (its ``ready`` frame first), so that the ``terminals``
    event of the project's events socket reaches the page before it.  ``h.proxies[login]`` is the
    proxy of an identity (``frames``: what its browser sent on its WebSockets).  *web_over*: more
    settings of the portal."""
    h = P.Harness(tmp_path, auth_mode='proxy', web_over={**P.PROXY_OVER, **(web_over or {})},
                  host_over={'max_projects': 6})
    h.web_dir = WEB
    h.proxies = {}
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
                h.proxies[headers['X-Remote-User']] = proxy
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


# -- copy and paste in a terminal ---------------------------------------------------------------
# Two things are not the page's and are put in place of the real ones, by a script run before the
# page's own:
#   - the clipboard: an object of the page in place of navigator.clipboard, so that no test
#     touches the clipboard of the machine (a headless Chrome shares the user's on macOS);
#   - the browser's own action for a key (BROWSER_PASTES): on Windows and Linux, Ctrl+Shift+V and
#     Ctrl+V paste, i.e. the browser sends a paste event to the focused element unless the page
#     cancelled the keydown.  The key events themselves are real ones (Input.dispatchKeyEvent).
# What a real browser does with these keys is checked by hand, with a window (the notes of the
# web front-end say on which browsers).
LINUX, MAC = 'Linux x86_64', 'MacIntel'
RECORD_KEYDOWNS = """window.__keydowns = [];
  window.addEventListener('keydown', (ev) => window.__keydowns.push(ev), true);"""
FAKE_CLIPBOARD = """(() => { window.__clip = {text: 'of before', writes: [], reads: 0, refuses: false, refused: []};
  Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {
    writeText: (text) => {
      if (window.__clip.refuses) { window.__clip.refused.push(text);
                                   return Promise.reject(new DOMException('refused', 'NotAllowedError')); }
      window.__clip.writes.push(text); window.__clip.text = text; return Promise.resolve(); },
    readText: () => { window.__clip.reads += 1; return Promise.resolve(window.__clip.text); }}});
  """ + RECORD_KEYDOWNS + " })()"
# a page served without TLS: no navigator.clipboard, and the copy command of the browser noted
# with the field it would copy from (refused, as the browser answers it, once __refuseCommand)
NO_CLIPBOARD = """(() => { Object.defineProperty(navigator, 'clipboard', {configurable: true, value: undefined});
  window.__commands = [];
  document.execCommand = (command) => { const a = document.activeElement;
    window.__commands.push({command, field: a.tagName, inBody: a.parentElement === document.body,
                            selected: (a.value || '').slice(a.selectionStart, a.selectionEnd)});
    return !window.__refuseCommand; };
  """ + RECORD_KEYDOWNS + " })()"
LAST_KEY_CANCELLED = "window.__keydowns[window.__keydowns.length - 1].defaultPrevented"
BROWSER_PASTES = """(() => { const ev = window.__keydowns[window.__keydowns.length - 1];
  if (ev.defaultPrevented) { return false; }
  const data = new DataTransfer(); data.setData('text/plain', window.__clip.text);
  document.activeElement.dispatchEvent(new ClipboardEvent('paste', {clipboardData: data, bubbles: true, cancelable: true}));
  return true; })()"""
CLIP = "window.__clip"
# the messages shown in the corner of the page
TOASTS = ("[...document.querySelectorAll('#toasts .toast')]"
          ".map((t) => ({text: t.textContent, error: t.classList.contains('error')}))")
NOT_COPIED = 'Selection not copied (the mouse button was held too long for the browser): press {key}.'
REFUSED = 'The browser refused to copy the selection.'
DOCKED = '.terminal-host .terminal-box:not([hidden]) .xterm-screen'
COPY_KEYS_CONTROL = ("(() => { const e = document.querySelector('.ctrl-bar .copy-keys'); "
                     "return e ? {tag: e.tagName, text: e.tagName === 'SELECT' ? e.options[e.selectedIndex].text "
                     ": e.textContent, value: e.value || null} : null; })()")
STORED_SETTINGS = "JSON.parse(window.localStorage.getItem('sreweb.settings') || '{}')"


def choose_copy_keys(value: str) -> str:
    return (f"(() => {{ const s = document.querySelector('select.copy-keys'); s.value = {value!r}; "
            f"s.dispatchEvent(new Event('change')); return true; }})()")


def row_of(word: str) -> str:
    """A point in the second character of the row of the docked terminal that shows *word* alone."""
    return (f"(() => {{ const row = [...document.querySelectorAll('.terminal-host .terminal-box:not([hidden]) "
            f".xterm-rows > div')].find((r) => r.textContent.trim() === {word!r}); if (!row) {{ return null; }} "
            f"const r = row.getBoundingClientRect(); return {{x: r.left + 12, y: r.top + r.height / 2}}; }})()")


async def scripted_page(browser, address: str, platform: str, script: str):
    """The page at *address* as a browser of *platform* loads it (navigator.platform), with
    *script* run in each of its documents before their modules."""
    page = await browser.page()
    agent = await page.evaluate('navigator.userAgent')
    await browser.send('Emulation.setUserAgentOverride', {'userAgent': agent, 'platform': platform},
                       session_id=page.session_id)
    await browser.send('Page.addScriptToEvaluateOnNewDocument', {'source': script}, session_id=page.session_id)
    await page.goto(address)
    assert await page.evaluate('navigator.platform') == platform
    return page


async def clipboard_page(browser, url, rln, platform: str, script: str = FAKE_CLIPBOARD):
    """The project page as a browser of *platform* loads it, with *script* run before its
    modules, on its Terminals tab with the first terminal connected."""
    page = await scripted_page(browser, f'{url}/projects/a01/{quote(rln, safe="")}', platform, script)
    await page.wait_for(TABBAR_SHOWN, what="the tab bar of the project page")
    await page.click('#tabbar [data-tab="terminals"]')            # the first terminal opens by itself
    await page.wait_for(f'{SUBTABS} === 1', what="one sub-tab")
    await page.wait_for(f"{HOST_STATUS} === 'Connected.'", timeout=SHELL_WAIT, what="the terminal connected")
    return page


async def press_ctrl(page, letter: str, *, shift: bool = False):
    """Ctrl + *letter* (with Shift) pressed and released in the focused element."""
    code = ord(letter.upper())
    params = {'modifiers': 2 | (8 if shift else 0), 'key': letter.upper() if shift else letter.lower(),
              'code': f'Key{letter.upper()}', 'windowsVirtualKeyCode': code, 'nativeVirtualKeyCode': code}
    for kind in ('rawKeyDown', 'keyUp'):
        await page.browser.send('Input.dispatchKeyEvent', {'type': kind, **params}, session_id=page.session_id)


async def mouse_button(page, kind: str, x: float, y: float, count: int = 1, *, shift: bool = False):
    await page.browser.send('Input.dispatchMouseEvent', {'type': kind, 'x': x, 'y': y, 'button': 'left',
                                                         'clickCount': count, 'modifiers': 8 if shift else 0},
                            session_id=page.session_id)


async def select_word(page, word: str):
    """A double click on *word*, alone on its row of the docked terminal: xterm.js selects it."""
    at = await page.wait_for(row_of(word), what=f"the row {word!r} of the terminal")
    for count in (1, 2):
        await mouse_button(page, 'mousePressed', at['x'], at['y'], count)
        await mouse_button(page, 'mouseReleased', at['x'], at['y'], count)
    return at


class Typed:
    """What the browser of *login* sent to the shells (the binary frames of its terminal
    sockets, as the proxy saw them), from a mark on."""

    def __init__(self, h, login: str = 'alice'):
        self.proxy = h.proxies[login]
        self.start = 0

    def all(self) -> list:
        return [frame for frame in self.proxy.frames if isinstance(frame, bytes)]

    def mark(self):
        self.start = len(self.all())

    def since(self) -> list:
        return self.all()[self.start:]

    async def settled(self, wait: float = 0.4) -> list:
        """What was sent since the mark, once nothing more comes."""
        await asyncio.sleep(wait)
        return self.since()

    async def some(self, what: str) -> list:
        await until(lambda: _now(bool(self.since())), 5.0, what)
        return await self.settled()


async def _now(value):
    return value


def pasted(frames: list) -> bytes:
    """The bytes of *frames* without the marks of a bracketed paste (a shell may ask for them)."""
    return b''.join(frames).replace(b'\x1b[200~', b'').replace(b'\x1b[201~', b'')


class TestCopyAndPaste:
    """The keys that copy and paste in a terminal, on Windows and Linux (the page told it runs
    on Linux) and on a Mac.  Before: Ctrl+Shift+C copied and left the browser its own action for
    the key, which is to open its developer tools; Ctrl+Shift+V pasted twice, once by the
    browser's paste event and once by the page reading the clipboard."""

    def test_ctrl_shift_c_copies_and_takes_the_key_from_the_browser(self, tmp_path):
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await clipboard_page(browser, urls['alice'], rln, LINUX)
                typed = Typed(h)
                assert await page.evaluate(COPY_KEYS_CONTROL) == {'tag': 'SELECT', 'value': 'shift',
                                                                  'text': 'Copy / paste: Ctrl+Shift+C / V'}
                await type_command(page, DOCKED, HOST_TEXT, 'echo se$((6+6))lect', 'se12lect')
                await select_word(page, 'se12lect')
                typed.mark()
                await press_ctrl(page, 'c', shift=True)
                await page.wait_for(f'{CLIP}.writes.length === 1', what="the selection copied")
                assert await page.evaluate(f'[{CLIP}.text, {CLIP}.writes, {CLIP}.reads]') == [
                    'se12lect', ['se12lect'], 0]
                assert await page.evaluate(LAST_KEY_CANCELLED) is True         # the developer tools stay closed
                assert await typed.settled() == []                             # and the shell got nothing
                # nothing selected (a click in the terminal): nothing copied, the key still the page's
                await press(page, DOCKED)
                await press_ctrl(page, 'c', shift=True)
                assert await page.evaluate(LAST_KEY_CANCELLED) is True
                assert await typed.settled() == []
                assert await page.evaluate(f'{CLIP}.writes') == ['se12lect']
                assert await page.evaluate("window.__keydowns.filter((ev) => ev.keyCode === 67)"
                                           ".map((ev) => ev.defaultPrevented)") == [True, True]
                no_errors(page)
        run(scenario())

    @pytest.mark.parametrize('platform, by_the_browser', [(LINUX, True), (MAC, False)])
    def test_ctrl_shift_v_pastes_once(self, tmp_path, platform, by_the_browser):
        """On Windows and Linux the key is the browser's "paste as plain text": the page leaves
        it to the browser and reads nothing.  On a Mac it is no key of the browser: the page
        takes it and reads the clipboard."""
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await clipboard_page(browser, urls['alice'], rln, platform)
                typed = Typed(h)
                control = await page.evaluate(COPY_KEYS_CONTROL)
                if platform == MAC:               # the keys of the browser there, nothing to choose
                    assert control == {'tag': 'SPAN', 'text': 'Copy / paste: ⌘C / ⌘V', 'value': None}
                else:
                    assert control['tag'] == 'SELECT'
                await type_command(page, DOCKED, HOST_TEXT, 'echo re$((1+1))ady', 're2ady')
                await page.evaluate(f"{CLIP}.text = 'echo pa$((5+5))ste'")
                typed.mark()
                await press_ctrl(page, 'v', shift=True)
                assert await page.evaluate(BROWSER_PASTES) is by_the_browser
                frames = await typed.some("the text pasted")
                assert pasted(frames) == b'echo pa$((5+5))ste', frames          # once
                assert await page.evaluate(f'{CLIP}.reads') == (0 if by_the_browser else 1)
                await page.press_enter()
                await page.wait_for(f"({HOST_TEXT}).includes('pa10ste')", timeout=SHELL_WAIT, what="the pasted command run")
                assert 'pa10steecho' not in await page.evaluate(HOST_TEXT)
                no_errors(page)
        run(scenario())

    def test_ctrl_c_and_ctrl_v_when_the_user_chose_them(self, tmp_path):
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await clipboard_page(browser, urls['alice'], rln, LINUX)
                typed = Typed(h)
                await type_command(page, DOCKED, HOST_TEXT, 'echo se$((6+6))lect', 'se12lect')
                # as the page comes: Ctrl+C is the terminal's, text selected or not
                await select_word(page, 'se12lect')
                typed.mark()
                await press_ctrl(page, 'c')
                assert await typed.some("the interrupt") == [b'\x03']
                assert await page.evaluate(f'{CLIP}.writes') == []
                # chosen in the bar: kept for the next pages of this browser
                await page.evaluate(choose_copy_keys('plain'))
                assert (await page.evaluate(STORED_SETTINGS))['terminal_copy_keys'] == 'plain'
                assert (await page.evaluate(COPY_KEYS_CONTROL))['text'] == 'Copy / paste: Ctrl+C / V'
                # Ctrl+C with text selected copies it and sends nothing; the selection is gone,
                # so the next one interrupts
                await select_word(page, 'se12lect')
                typed.mark()
                await press_ctrl(page, 'c')
                await page.wait_for(f'{CLIP}.writes.length === 1', what="the selection copied")
                assert await page.evaluate(f'{CLIP}.writes') == ['se12lect']
                assert await page.evaluate(LAST_KEY_CANCELLED) is True
                assert await typed.settled() == []
                await press_ctrl(page, 'c')
                assert await typed.some("the interrupt") == [b'\x03']
                assert await page.evaluate(f'{CLIP}.writes') == ['se12lect']
                # Ctrl+V pastes, once, by the browser's own paste
                await page.evaluate(f"{CLIP}.text = 'echo pl$((7+7))ain'")
                typed.mark()
                await press_ctrl(page, 'v')
                assert await page.evaluate(BROWSER_PASTES) is True
                assert pasted(await typed.some("the text pasted")) == b'echo pl$((7+7))ain'
                assert await page.evaluate(f'{CLIP}.reads') == 0
                await page.press_enter()
                await page.wait_for(f"({HOST_TEXT}).includes('pl14ain')", timeout=SHELL_WAIT, what="the pasted command run")
                # Ctrl+Shift+C / Ctrl+Shift+V go on working beside them
                await select_word(page, 'pl14ain')
                await press_ctrl(page, 'c', shift=True)
                await page.wait_for(f'{CLIP}.writes.length === 2', what="the selection copied")
                assert await page.evaluate(f'{CLIP}.text') == 'pl14ain'
                # back to the keys of before: Ctrl+V is a key of the programs again
                await page.evaluate(choose_copy_keys('shift'))
                typed.mark()
                await press_ctrl(page, 'v')
                assert await page.evaluate(BROWSER_PASTES) is False        # xterm.js took the key
                assert await typed.some("the key sent") == [b'\x16']
                no_errors(page)
        run(scenario())

    def test_copy_on_selection(self, tmp_path):
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await clipboard_page(browser, urls['alice'], rln, LINUX)
                await type_command(page, DOCKED, HOST_TEXT, 'echo se$((6+6))lect', 'se12lect')
                # as the page comes: a selection copies nothing
                await select_word(page, 'se12lect')
                await asyncio.sleep(0.4)
                assert await page.evaluate(f'{CLIP}.writes') == []
                await page.click('.ctrl-bar label.copy-on-select input')
                assert (await page.evaluate(STORED_SETTINGS))['terminal_copy_on_select'] is True
                at = await select_word(page, 'se12lect')
                await page.wait_for(f'{CLIP}.writes.length === 1', what="the selection copied by itself")
                assert await page.evaluate(f'{CLIP}.writes') == ['se12lect']       # once for the double click
                # a selection dragged and released outside the terminal, over the bar of the tab
                bar = await page.evaluate("(() => { const r = document.querySelector('.terminals .ctrl-bar')"
                                          ".getBoundingClientRect(); return {x: r.left + 40, y: r.top + r.height / 2}; })()")
                await page.drag(at['x'] - 10, at['y'], bar['x'], bar['y'], steps=6)
                await page.wait_for(f'{CLIP}.writes.length === 2', what="the dragged selection copied")
                assert (await page.evaluate(f'{CLIP}.text')).strip()
                # a press alone selects nothing and copies nothing
                await press(page, DOCKED)
                await asyncio.sleep(0.4)
                assert await page.evaluate(f'{CLIP}.writes.length') == 2
                no_errors(page)
        run(scenario())

    def test_copy_without_the_clipboard_of_the_page(self, tmp_path):
        """A site served without TLS: the page has no navigator.clipboard.  The text goes
        through a field of its own and the browser's copy command, and the keyboard is given
        back to the terminal."""
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await clipboard_page(browser, urls['alice'], rln, LINUX, NO_CLIPBOARD)
                assert await page.evaluate('navigator.clipboard === undefined') is True
                await type_command(page, DOCKED, HOST_TEXT, 'echo se$((6+6))lect', 'se12lect')
                await select_word(page, 'se12lect')
                await press_ctrl(page, 'c', shift=True)
                await page.wait_for('window.__commands.length === 1', what="the copy command")
                assert await page.evaluate('window.__commands') == [
                    {'command': 'copy', 'field': 'TEXTAREA', 'inBody': True, 'selected': 'se12lect'}]
                assert await page.evaluate(LAST_KEY_CANCELLED) is True
                assert await page.evaluate("document.querySelectorAll('body > textarea').length") == 0
                assert await page.evaluate(focused_in(DOCKED)) is True
                await type_command(page, DOCKED, HOST_TEXT, 'echo st$((8+8))ill', 'st16ill')      # the keyboard is the shell's
                assert await page.evaluate(TOASTS) == []
                # the command refused by the browser: said, and the keyboard still the terminal's
                await page.evaluate('window.__refuseCommand = true')
                await select_word(page, 'st16ill')
                await press_ctrl(page, 'c', shift=True)
                await page.wait_for(f'{TOASTS}.length === 1', what="the refusal told")
                assert await page.evaluate(TOASTS) == [{'text': REFUSED, 'error': True}]
                assert await page.evaluate("document.querySelectorAll('body > textarea').length") == 0
                assert await page.evaluate(focused_in(DOCKED)) is True
                no_errors(page)
        run(scenario())

    def test_a_selection_that_took_too_long_is_not_copied_by_itself(self, tmp_path):
        """A browser lets a page write the clipboard only for a few seconds after the press of
        a key or of a mouse button (5 s, measured with real Chromium and Firefox windows for
        Linux), and the release of the button does not count.  When a selection took longer,
        Firefox refuses the write and Chrome asks the user to let the site see the clipboard:
        the page does not try (nothing asked, nothing pending), says that nothing was copied
        and names the key, which copies.  The mouse button is really held here, past the
        browser's own delay."""
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await clipboard_page(browser, urls['alice'], rln, LINUX)
                await type_command(page, DOCKED, HOST_TEXT, 'echo se$((6+6))lect', 'se12lect')
                await page.click('.ctrl-bar label.copy-on-select input')
                at = await page.wait_for(row_of('se12lect'), what="the row of the word")
                # held for a second: copied when the button is released
                await page.mouse('mousePressed', at['x'] - 10, at['y'])
                await page.mouse('mouseMoved', at['x'] + 200, at['y'])
                await asyncio.sleep(1)
                assert await page.evaluate('navigator.userActivation.isActive') is True
                await page.mouse('mouseReleased', at['x'] + 200, at['y'])
                await page.wait_for(f'{CLIP}.writes.length === 1', what="the selection copied by itself")
                assert (await page.evaluate(f'{CLIP}.text')).strip() == 'se12lect'
                assert await page.evaluate(TOASTS) == []
                # held past the delay of the browser
                await page.mouse('mousePressed', at['x'] - 10, at['y'])
                await page.mouse('mouseMoved', at['x'] + 200, at['y'])
                await asyncio.sleep(5.6)
                assert await page.evaluate('navigator.userActivation.isActive') is False
                await page.mouse('mouseReleased', at['x'] + 200, at['y'])
                await page.wait_for(f'{TOASTS}.length === 1', what="the selection not copied, told")
                assert await page.evaluate(TOASTS) == [
                    {'text': NOT_COPIED.format(key='Ctrl+Shift+C'), 'error': False}]
                assert await page.evaluate(f'[{CLIP}.writes.length, {CLIP}.refused]') == [1, []]      # not even tried
                # the key copies it
                await press_ctrl(page, 'c', shift=True)
                await page.wait_for(f'{CLIP}.writes.length === 2', what="the key copying")
                assert await page.evaluate(f'{TOASTS}.length') == 1
                no_errors(page)
        run(scenario())

    @pytest.mark.parametrize('platform, key', [(LINUX, 'Ctrl+Shift+C'), (MAC, '⌘C')])
    def test_a_copy_the_browser_refuses_is_told(self, tmp_path, platform, key):
        """A write of the clipboard that the browser refuses (a browser that does not say
        whether the page was just used answers so to a selection that took too long, and a
        browser's settings may refuse any write): the page says that the selection was not
        copied and names the key that copies; a copy key the browser refuses is told too.
        Nothing is said of a copy that was taken."""
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await clipboard_page(browser, urls['alice'], rln, platform)
                await type_command(page, DOCKED, HOST_TEXT, 'echo se$((6+6))lect', 'se12lect')
                await type_command(page, DOCKED, HOST_TEXT, 'echo st$((8+8))ill', 'st16ill')
                await page.click('.ctrl-bar label.copy-on-select input')
                await select_word(page, 'se12lect')
                await page.wait_for(f'{CLIP}.writes.length === 1', what="the selection copied by itself")
                await asyncio.sleep(0.3)
                assert await page.evaluate(TOASTS) == []
                # the browser refuses from now on
                await page.evaluate(f'{CLIP}.refuses = true')
                await select_word(page, 'st16ill')
                await page.wait_for(f'{TOASTS}.length === 1', what="the selection not copied, told")
                assert await page.evaluate(TOASTS) == [{'text': NOT_COPIED.format(key=key), 'error': False}]
                assert await page.evaluate(f'[{CLIP}.text, {CLIP}.writes, {CLIP}.refused]') == [
                    'se12lect', ['se12lect'], ['st16ill']]
                # the key, refused too
                await press_ctrl(page, 'c', shift=True)
                await page.wait_for(f'{TOASTS}.length === 2', what="the refused key told")
                assert (await page.evaluate(TOASTS))[1] == {'text': REFUSED, 'error': True}
                assert await page.evaluate(LAST_KEY_CANCELLED) is True
                # and taken again: the key copies, nothing more is said
                await page.evaluate(f'{CLIP}.refuses = false')
                await press_ctrl(page, 'c', shift=True)
                await page.wait_for(f'{CLIP}.writes.length === 2', what="the key copying")
                await asyncio.sleep(0.3)
                assert await page.evaluate(f'[{CLIP}.text, {TOASTS}.length]') == ['st16ill', 2]
                # a browser that does not say whether the page was just used is asked to copy
                await page.evaluate("Object.defineProperty(navigator, 'userActivation', {configurable: true, "
                                    "value: undefined}) && true")
                await select_word(page, 'se12lect')
                await page.wait_for(f'{CLIP}.writes.length === 3', what="the selection copied by itself")
                assert await page.evaluate(f'[{CLIP}.text, {TOASTS}.length]') == ['se12lect', 2]
                no_errors(page)
        run(scenario())


# ---------------------------------------------------------------------------------------------
# the same keys in the rest of the project page
# ---------------------------------------------------------------------------------------------

# The browser's own copy and cut commands, which the page runs outside its terminals: noted with
# what they would take (the selection of the focused text field, else the one of the page) and
# answered as a browser answers them: true, the cut text taken out of its field with an input
# event; false once __refuseCommand.  The real commands would write the clipboard of the
# machine, which no test touches.  With the clipboard of the page that the terminals use.
PAGE_COMMANDS = """(() => { window.__commands = [];
  document.execCommand = (command) => { const a = document.activeElement;
    const field = Boolean(a) && (a.tagName === 'TEXTAREA' || a.tagName === 'INPUT') && typeof a.selectionStart === 'number';
    const selected = field ? a.value.slice(a.selectionStart, a.selectionEnd) : String(document.getSelection());
    window.__commands.push({command, selected, field: field ? a.tagName : null});
    if (window.__refuseCommand) { return false; }
    if (command === 'cut' && field) { a.setRangeText('', a.selectionStart, a.selectionEnd, 'end');
                                      a.dispatchEvent(new Event('input', {bubbles: true})); }
    return true; }; })();
""" + FAKE_CLIPBOARD
COMMANDS = "window.__commands"
SELECTED = "String(document.getSelection())"
CUT_REFUSED = 'The browser refused to cut the selection.'
ANSWER = 'textarea.answer'
COPY_ON_SELECT = '.ctrl-bar label.copy-on-select input'
# the overlay of a presentation on the page of a spectator: the project page of the presenter in
# a frame that covers the page (its coordinates are those of the page)
SPECTATOR = "document.querySelector('#presentation-overlay iframe')"


def word_at(word: str, document: str = 'document') -> str:
    """A point in the middle of *word*, where the text of the lab (the course text, a question,
    the text of a form) shows it in the pane on screen."""
    return (f"(() => {{ const d = {document}; if (!d) {{ return null; }} "
            f"for (const root of d.querySelectorAll('#panes .content')) {{ "
            f"const walker = d.createTreeWalker(root, NodeFilter.SHOW_TEXT); let node; "
            f"while ((node = walker.nextNode())) {{ const i = node.data.indexOf({word!r}); if (i < 0) {{ continue; }} "
            f"const range = d.createRange(); range.setStart(node, i); range.setEnd(node, i + {len(word)}); "
            f"const r = range.getBoundingClientRect(); "
            f"if (r.width) {{ return {{x: r.left + r.width / 2, y: r.top + r.height / 2}}; }} }} }} return null; }})()")


def select_in(selector: str, start: int, end: int) -> str:
    """The characters *start* to *end* of the field at *selector* selected, the keyboard in it:
    what is selected."""
    return (f"(() => {{ const a = document.querySelector({selector!r}); a.focus(); a.setSelectionRange({start}, {end}); "
            f"return a.value.slice(a.selectionStart, a.selectionEnd); }})()")


def text_start_of(selector: str) -> str:
    """A point in the first word of the text of the field at *selector*."""
    return (f"(() => {{ const r = document.querySelector({selector!r}).getBoundingClientRect(); "
            f"return {{x: r.left + 24, y: r.top + Math.min(18, r.height / 2)}}; }})()")


async def double_click(page, at: dict, clicks: int = 2):
    """A double click at a point: the browser selects the word there (three clicks: its block)."""
    for count in range(1, clicks + 1):
        await mouse_button(page, 'mousePressed', at['x'], at['y'], count)
        await mouse_button(page, 'mouseReleased', at['x'], at['y'], count)


async def keys_page(browser, url, rln, tab: str):
    """The project page as a Linux browser loads it, on its *tab*, the browser's copy and cut
    commands noted."""
    page = await scripted_page(browser, f'{url}/projects/a01/{quote(rln, safe="")}', LINUX, PAGE_COMMANDS)
    await page.wait_for(TABBAR_SHOWN, what="the tab bar of the project page")
    await page.click(f'#tabbar [data-tab="{tab}"]')
    return page


async def answers_held(h, rln) -> dict:
    """The answers of the project as the agent holds them."""
    resp = await h.client.get(f'/api/projects/a01/{quote(rln, safe="")}', headers=ALICE)
    return (await resp.json()).get('answers') or {}


class TestCopyCutAndPasteOutsideTheTerminals:
    """The keys of the terminals in the other tabs of the project page, as the Edit menu of the
    Qt GUI has them for every view: Ctrl+Shift+C copies what is selected and no longer opens the
    developer tools of the browser, Ctrl+Shift+X cuts in an answer field (a text field of
    Firefox took the key to switch the direction of its text), Ctrl+Shift+V stays the browser's
    own paste.  The copy and the cut are the browser's own commands (noted here in place of
    being run).  And the copy of a selection of the lab's text when the user chose it.  What
    the real browsers do with these keys was checked by hand, with real windows and keys (the
    notes of the web front-end say on which)."""

    def test_ctrl_shift_c_copies_the_text_of_the_page(self, tmp_path):
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await keys_page(browser, urls['alice'], rln, 'informations')
                word = await page.wait_for(word_at('machines'), what="the word in the course text")
                await double_click(page, word)
                assert await page.evaluate(SELECTED) == 'machines'
                await asyncio.sleep(0.3)
                assert await page.evaluate(COMMANDS) == []                      # a selection copies nothing as the page comes
                await press_ctrl(page, 'c', shift=True)
                assert await page.evaluate(COMMANDS) == [{'command': 'copy', 'selected': 'machines', 'field': None}]
                assert await page.evaluate(LAST_KEY_CANCELLED) is True          # the developer tools stay closed
                assert await page.evaluate(f'[{CLIP}.writes, {CLIP}.reads]') == [[], 0]
                # nothing to cut in the text of the page, and the paste key is the browser's: left alone
                for letter in 'xv':
                    await press_ctrl(page, letter, shift=True)
                    assert await page.evaluate(LAST_KEY_CANCELLED) is False, letter
                assert await page.evaluate(f'[{COMMANDS}.length, {CLIP}.reads]') == [1, 0]
                # nothing selected: the key is taken from the browser all the same, and a browser
                # that answers false to a copy of nothing is not reported
                await page.evaluate("(() => { document.getSelection().removeAllRanges(); "
                                    "window.__refuseCommand = true; return true; })()")
                await press_ctrl(page, 'c', shift=True)
                assert await page.evaluate(LAST_KEY_CANCELLED) is True
                assert (await page.evaluate(COMMANDS))[1:] == [{'command': 'copy', 'selected': '', 'field': None}]
                assert await page.evaluate(TOASTS) == []
                # a selection the browser refuses to copy: told
                await double_click(page, word)
                await press_ctrl(page, 'c', shift=True)
                await page.wait_for(f'{TOASTS}.length === 1', what="the refused copy told")
                assert await page.evaluate(TOASTS) == [{'text': REFUSED, 'error': True}]
                assert await page.evaluate(LAST_KEY_CANCELLED) is True
                # the screen of the Display tab: its keys go to the remote desktop, the page takes none
                assert await page.evaluate(
                    "(() => { const e = document.createElement('div'); e.className = 'display-screen'; e.tabIndex = 0; "
                    "document.body.append(e); e.focus(); return document.activeElement === e; })()") is True
                await press_ctrl(page, 'c', shift=True)
                assert await page.evaluate(LAST_KEY_CANCELLED) is False
                assert await page.evaluate(f'[{COMMANDS}.length, {TOASTS}.length]') == [3, 1]
                no_errors(page)
        run(scenario())

    def test_the_three_keys_in_an_answer_field(self, tmp_path):
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await keys_page(browser, urls['alice'], rln, 'questions')
                await press(page, ANSWER)
                await page.wait_for(f'document.activeElement === document.querySelector({ANSWER!r})',
                                    what="the keyboard in the answer field")
                await page.insert_text('alpha beta gamma')

                async def held(text):
                    return (await answers_held(h, rln)).get(P.TEXT_HASH) == text
                await until(lambda: held('alpha beta gamma'), 5.0, "the typed answer held by the agent")
                value = f'document.querySelector({ANSWER!r}).value'
                # Ctrl+Shift+C: the selection of the field copied, the field as it was
                assert await page.evaluate(select_in(ANSWER, 6, 10)) == 'beta'
                await press_ctrl(page, 'c', shift=True)
                assert await page.evaluate(COMMANDS) == [{'command': 'copy', 'selected': 'beta', 'field': 'TEXTAREA'}]
                assert await page.evaluate(LAST_KEY_CANCELLED) is True
                assert await page.evaluate(value) == 'alpha beta gamma'
                # Ctrl+Shift+X: cut, and the answer saved as a typed change is
                await press_ctrl(page, 'x', shift=True)
                assert (await page.evaluate(COMMANDS))[1:] == [{'command': 'cut', 'selected': 'beta', 'field': 'TEXTAREA'}]
                assert await page.evaluate(LAST_KEY_CANCELLED) is True          # Firefox's text direction stays
                assert await page.evaluate(value) == 'alpha  gamma'
                await until(lambda: held('alpha  gamma'), 5.0, "the cut answer held by the agent")
                # Ctrl+Shift+V: the browser's own paste, the page reads nothing and runs nothing
                await press_ctrl(page, 'v', shift=True)
                assert await page.evaluate(LAST_KEY_CANCELLED) is False
                assert await page.evaluate(f'[{COMMANDS}.length, {CLIP}.reads]') == [2, 0]
                # nothing selected: both keys still taken from the browser, and nothing said of
                # a browser that answers false
                await page.evaluate('window.__refuseCommand = true')
                assert await page.evaluate(select_in(ANSWER, 0, 0)) == ''
                for letter in 'xc':
                    await press_ctrl(page, letter, shift=True)
                    assert await page.evaluate(LAST_KEY_CANCELLED) is True, letter
                assert [c['command'] for c in (await page.evaluate(COMMANDS))[2:]] == ['cut', 'copy']
                assert await page.evaluate(TOASTS) == []
                # a selection the browser refuses to cut, then to copy: told, the field as it was
                assert await page.evaluate(select_in(ANSWER, 0, 5)) == 'alpha'
                await press_ctrl(page, 'x', shift=True)
                await page.wait_for(f'{TOASTS}.length === 1', what="the refused cut told")
                await press_ctrl(page, 'c', shift=True)
                await page.wait_for(f'{TOASTS}.length === 2', what="the refused copy told")
                assert await page.evaluate(TOASTS) == [{'text': CUT_REFUSED, 'error': True}, {'text': REFUSED, 'error': True}]
                assert await page.evaluate(value) == 'alpha  gamma'
                # a field the user may not change: its text is copied, never cut
                await page.evaluate(f"(() => {{ window.__refuseCommand = false; "
                                    f"document.querySelector({ANSWER!r}).readOnly = true; return true; }})()")
                assert await page.evaluate(select_in(ANSWER, 0, 5)) == 'alpha'
                await press_ctrl(page, 'x', shift=True)
                assert await page.evaluate(LAST_KEY_CANCELLED) is False
                await press_ctrl(page, 'c', shift=True)
                assert await page.evaluate(LAST_KEY_CANCELLED) is True
                assert (await page.evaluate(COMMANDS))[6:] == [{'command': 'copy', 'selected': 'alpha', 'field': 'TEXTAREA'}]
                assert await page.evaluate(value) == 'alpha  gamma'
                # Ctrl+C, Ctrl+X and Ctrl+V are the browser's own: the page takes none of them
                # (events of the page: real keys would run the browser's commands)
                await page.evaluate(f"document.querySelector({ANSWER!r}).readOnly = false")
                assert await page.evaluate(select_in(ANSWER, 0, 5)) == 'alpha'
                assert await page.evaluate(
                    "[67, 88, 86].map((keyCode) => { const ev = new KeyboardEvent('keydown', {keyCode, ctrlKey: true, "
                    "bubbles: true, cancelable: true}); document.activeElement.dispatchEvent(ev); "
                    "return [ev.keyCode, ev.defaultPrevented]; })") == [[67, False], [88, False], [86, False]]
                assert await page.evaluate(f'[{COMMANDS}.length, {CLIP}.reads, {CLIP}.writes, {TOASTS}.length]') == [
                    7, 0, [], 2]
                no_errors(page)
        run(scenario())

    def test_a_terminal_keeps_its_own_keys(self, tmp_path):
        """The terminal copies its selection itself: the page does not copy a second time.  A
        terminal has nothing to cut: the cut key only loses the browser's own action there
        (Firefox switched the direction of the terminal's hidden input field)."""
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await clipboard_page(browser, urls['alice'], rln, LINUX, PAGE_COMMANDS)
                typed = Typed(h)
                await type_command(page, DOCKED, HOST_TEXT, 'echo se$((6+6))lect', 'se12lect')
                await select_word(page, 'se12lect')
                typed.mark()
                await press_ctrl(page, 'c', shift=True)
                await page.wait_for(f'{CLIP}.writes.length === 1', what="the selection copied by the terminal")
                assert await page.evaluate(LAST_KEY_CANCELLED) is True
                await press_ctrl(page, 'x', shift=True)
                assert await page.evaluate(LAST_KEY_CANCELLED) is True
                assert await typed.settled() == []                              # nothing for the shell
                assert await page.evaluate(f'[{CLIP}.writes, {CLIP}.reads, {COMMANDS}]') == [['se12lect'], 0, []]
                # the paste key is left to the browser there too
                await press_ctrl(page, 'v', shift=True)
                assert await page.evaluate(LAST_KEY_CANCELLED) is False
                assert await page.evaluate(f'[{CLIP}.reads, {COMMANDS}]') == [0, []]
                await type_command(page, DOCKED, HOST_TEXT, 'echo st$((8+8))ill', 'st16ill')      # the keyboard is the shell's
                no_errors(page)
        run(scenario())

    def test_copy_on_selection_in_the_text_of_the_lab(self, tmp_path):
        """The setting of the Terminals tab also copies what the mouse selects in the course
        text, in a question and in the text of a form.  Never in an answer field (a text
        selected there to be replaced by a paste would take the place of what is to be pasted),
        nor in the rest of the page."""
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await keys_page(browser, urls['alice'], rln, 'terminals')
                await page.wait_for(f"{HOST_STATUS} === 'Connected.'", timeout=SHELL_WAIT, what="the terminal connected")
                await page.click(COPY_ON_SELECT)
                assert (await page.evaluate(STORED_SETTINGS))['terminal_copy_on_select'] is True
                # the course text: a double click, then a drag
                await page.click('#tabbar [data-tab="informations"]')
                word = await page.wait_for(word_at('machines'), what="the word in the course text")
                await double_click(page, word)
                await page.wait_for(f'{COMMANDS}.length === 1', what="the selection copied by itself")
                assert await page.evaluate(COMMANDS) == [{'command': 'copy', 'selected': 'machines', 'field': None}]
                await page.drag(word['x'] - 60, word['y'], word['x'] + 40, word['y'], steps=5)
                await page.wait_for(f'{COMMANDS}.length === 2', what="the dragged selection copied")
                dragged = (await page.evaluate(COMMANDS))[1]
                assert dragged['command'] == 'copy' and 'machines' in dragged['selected'] != 'machines', dragged
                # a click on the text just selected: the browser keeps the selection until the
                # button is released, and it is not copied a second time; nor is a click elsewhere
                assert 'machines' in await page.evaluate(SELECTED)
                await page.click_at(word['x'], word['y'])
                await asyncio.sleep(0.3)
                assert await page.evaluate(f'[{SELECTED}, {COMMANDS}.length]') == ['', 2]
                await page.click_at(word['x'], word['y'])
                await asyncio.sleep(0.3)
                assert await page.evaluate(f'[{SELECTED}, {COMMANDS}.length]') == ['', 2]
                # a click with Shift extends the selection from there
                await mouse_button(page, 'mousePressed', word['x'] + 40, word['y'], shift=True)
                await mouse_button(page, 'mouseReleased', word['x'] + 40, word['y'], shift=True)
                await page.wait_for(f'{COMMANDS}.length === 3', what="the selection extended with Shift copied")
                assert (await page.evaluate(COMMANDS))[2]['selected'].strip()
                # three clicks: the word at the second, its paragraph at the third
                await page.click_at(word['x'], word['y'] + 300)
                await double_click(page, word, clicks=3)
                await page.wait_for(f'{COMMANDS}.length === 5', what="the word, then the paragraph copied")
                copied = [c['selected'] for c in (await page.evaluate(COMMANDS))[3:]]
                assert copied[0] == 'machines' and copied[1].startswith('A stub project of') and len(copied[1]) > 40, copied
                await page.evaluate(f'{COMMANDS}.splice(2)')
                # a question, and not its answer field
                await page.click('#tabbar [data-tab="questions"]')
                await double_click(page, await page.wait_for(word_at('address'), what="the word in the question"))
                await page.wait_for(f'{COMMANDS}.length === 3', what="the selection of the question copied")
                assert (await page.evaluate(COMMANDS))[2] == {'command': 'copy', 'selected': 'address', 'field': None}
                await press(page, ANSWER)
                await page.insert_text('alpha beta gamma')
                await double_click(page, await page.evaluate(text_start_of(ANSWER)))
                assert await page.wait_for(
                    f"(() => {{ const a = document.querySelector({ANSWER!r}); "
                    f"return a.value.slice(a.selectionStart, a.selectionEnd); }})()", what="a word selected in the answer")
                await asyncio.sleep(0.3)
                assert await page.evaluate(f'{COMMANDS}.length') == 3
                # the text of a form, and not its fields
                await page.evaluate("document.querySelectorAll('.question-list button')[1].click() || true")
                await double_click(page, await page.wait_for(word_at('Address'), what="the word in the form"))
                await page.wait_for(f'{COMMANDS}.length === 4', what="the selection of the form's text copied")
                assert (await page.evaluate(COMMANDS))[3] == {'command': 'copy', 'selected': 'Address', 'field': None}
                field = '.question-panel input[type="text"]'
                await press(page, field)
                await page.insert_text('alpha beta gamma')
                await double_click(page, await page.evaluate(text_start_of(field)))
                assert await page.wait_for(
                    f"(() => {{ const a = document.querySelector({field!r}); "
                    f"return a.value.slice(a.selectionStart, a.selectionEnd); }})()", what="a word selected in the field")
                await asyncio.sleep(0.3)
                assert await page.evaluate(f'{COMMANDS}.length') == 4
                # the rest of the page: the title of the project
                title = await page.evaluate("(() => { const r = document.getElementById('project-title')"
                                            ".getBoundingClientRect(); return {x: r.left + 12, y: r.top + r.height / 2}; })()")
                await double_click(page, title)
                assert await page.wait_for(SELECTED, what="a word of the title selected")
                await asyncio.sleep(0.3)
                assert await page.evaluate(f'[{COMMANDS}.length, {TOASTS}]') == [4, []]
                # a selection the browser refuses to copy (it took too long, measured in the
                # real ones): said, with the key that copies
                await page.evaluate('window.__refuseCommand = true')
                await double_click(page, await page.wait_for(word_at('Address'), what="the word in the form"))
                await page.wait_for(f'{TOASTS}.length === 1', what="the selection not copied, told")
                assert await page.evaluate(TOASTS) == [{'text': NOT_COPIED.format(key='Ctrl+Shift+C'), 'error': False}]
                # the setting taken back: nothing is copied by itself any more
                await page.evaluate('window.__refuseCommand = false')
                await page.click('#tabbar [data-tab="terminals"]')
                await page.click(COPY_ON_SELECT)
                await page.click('#tabbar [data-tab="informations"]')
                await double_click(page, await page.wait_for(word_at('machines'), what="the word in the course text"))
                assert await page.wait_for(f"{SELECTED} === 'machines'", what="the word selected")
                await asyncio.sleep(0.3)
                assert await page.evaluate(f'[{COMMANDS}.length, {TOASTS}.length]') == [5, 1]
                no_errors(page)
        run(scenario())

    def test_a_spectator_copies_with_the_key_only(self, tmp_path):
        """On the page of a spectator of a presentation the selection may be the presenter's:
        nothing is copied by itself there, whatever the spectator chose for their own pages.
        The copy key works as everywhere."""
        async def scenario():
            async with browsing(tmp_path, PROF, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, PROF)
                await T.present(h, PROF, rln, ['alice'])              # before the pages load
                prof = await project_page(browser, urls['prof'], rln)
                chosen = ("window.localStorage.setItem('sreweb.settings', JSON.stringify({terminal_copy_on_select: true}));"
                          + PAGE_COMMANDS)
                alice = await scripted_page(browser, f"{urls['alice']}/projects", LINUX, chosen)
                await alice.wait_for(f'{SPECTATOR} !== null', timeout=15.0, what="the presentation overlay")
                await prof.click('#tabbar [data-tab="informations"]')
                frame = f'({SPECTATOR}.contentWindow)'
                word = await alice.wait_for(word_at('machines', f'{SPECTATOR}.contentDocument'), timeout=15.0,
                                            what="the course text on the spectator's page")
                assert await alice.evaluate(f"[{frame}.document.body.dataset.presentation !== '', "
                                            f"JSON.parse({frame}.localStorage.getItem('sreweb.settings'))"
                                            f".terminal_copy_on_select]") == [True, True]
                await double_click(alice, word)
                assert await alice.wait_for(f"String({frame}.getSelection()) === 'machines'", what="the word selected")
                await asyncio.sleep(0.4)
                assert await alice.evaluate(f'{frame}.__commands') == []
                await press_ctrl(alice, 'c', shift=True)
                assert await alice.evaluate(f'{frame}.__commands') == [
                    {'command': 'copy', 'selected': 'machines', 'field': None}]
                assert await alice.evaluate(f'{frame}.__keydowns[{frame}.__keydowns.length - 1].defaultPrevented') is True
                no_errors(alice)
                no_errors(prof)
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


TOO_MANY = 'Too many connections are open with your account: close a page or a terminal.'
WINDOW_RECONNECT = '.terminal-window .terminal-box .status button'
WINDOW_RECONNECT_SHOWN = ("(() => { const b = document.querySelector('.terminal-window .terminal-box .status button'); "
                          "return Boolean(b) && !b.hidden; })()")


class TestOneSocketTooMany:
    """The portal counts the sockets a user keeps open ([limits] max_sockets_per_user): the
    terminal that is one too many is told why, in its own box."""

    def test_a_terminal_over_the_limit_says_why_and_opens_once_another_is_closed(self, tmp_path):
        """The page of a project holds two sockets, its presence and the events of the project.
        With a limit of three its first terminal opens and the next one does not: its window
        says why and offers Reconnect, which is refused while nothing was closed, and opens the
        terminal once the first one is."""
        def refused() -> int:
            lines = [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]
            return sum(1 for l in lines if l['event'] == 'terminal_close' and l.get('too_many') == '1')

        async def held(count: int):
            deadline = time.monotonic() + 10.0
            while h.portal.sockets.count((SL.KIND_STUDENT, 'alice')) != count:
                assert time.monotonic() < deadline, (count, h.portal.sockets.count((SL.KIND_STUDENT, 'alice')))
                await asyncio.sleep(0.05)

        async def scenario():
            nonlocal h
            over = {'limits': {'start_interval': 0, 'max_sockets_per_user': 3}, **P.TestAccessLog.over(tmp_path)}
            async with browsing(tmp_path, ALICE, web_over=over) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await project_page(browser, urls['alice'], rln)
                await page.click('#tabbar [data-tab="terminals"]')      # the first terminal opens by itself, docked
                await page.wait_for(f"{HOST_STATUS} === 'Connected.'", timeout=SHELL_WAIT, what="the docked terminal")
                await type_command(page, '.terminal-host .xterm-screen', HOST_TEXT, 'echo fi$((1+1))rst', 'fi2rst')
                await held(3)
                # one more, in a window: refused, and told why where the user looks
                await page.evaluate(OPEN_WINDOW)
                await page.wait_for(f"{WINDOWS} === 1 && {WINDOW_STATUS} === {TOO_MANY!r} && {WINDOW_RECONNECT_SHOWN}",
                                    timeout=10.0, what="the window told why its terminal did not open")
                assert refused() == 1
                await held(3)
                # Reconnect while nothing was closed: asked again, refused again
                await page.click(WINDOW_RECONNECT)
                await until(lambda: _now(refused() == 2), 10.0, "the second refusal in the connection log")
                await page.wait_for(f"{WINDOW_STATUS} === {TOO_MANY!r} && {WINDOW_RECONNECT_SHOWN}", timeout=10.0,
                                    what="the window told again")
                # what was open is untouched
                await type_command(page, '.terminal-host .xterm-screen', HOST_TEXT, 'echo st$((2+2))ill', 'st4ill')
                assert await page.evaluate(ON_PROJECT_PAGE)
                # the first terminal closed: the same button opens the second
                await page.click('.terminal-tabs .close')
                await held(2)
                await page.click(WINDOW_RECONNECT)
                await page.wait_for(f"{WINDOW_STATUS} === 'Connected.'", timeout=SHELL_WAIT, what="the window connected")
                await type_command(page, '.terminal-window .xterm-screen', WINDOW_TEXT, 'echo se$((3+3))cond', 'se6cond')
                await held(3)
                assert refused() == 2
                no_errors(page)
        h = None
        run(scenario())
