"""The theme of the pages (light, dark, the colour scheme of the browser) as a browser draws it:
a headless Chrome (``web_browser.py``; skipped without Google Chrome / Chromium,
``SRE_TEST_CHROME`` names one) on the real pages of ``web/`` served by the portal of
test_web_portal.py.  A page is light until another theme is chosen (the look of before the
themes); the select of the top bar changes the page at once, without a reload, with or without
a user (the sign-in page); the choice is kept by the portal for the next pages and followed by
the other pages of the browser; ``system`` follows the colour scheme of the browser while it
changes.  On a project page (proxy mode behind an identity proxy, a real agent on the fake
``sre``) the cells of an evaluation, the schema the agent draws and the terminals follow."""
import shutil

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_portal as P                                   # noqa: E402  (the harness of the portal)
import test_web_presentation as T                             # noqa: E402  (start_project)
import test_web_terminal_browser as TB                        # noqa: E402  (browsing, project_page)
import test_theme_colors as C                                 # noqa: E402  (the variables of the two sheets)
from web_browser import Browser, find_chrome                  # noqa: E402
from SRE import theme_colors                                  # noqa: E402

CHROME = find_chrome()
pytestmark = pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)")
run = T.run
EVAL_WAIT = 20.0      # the fake `sre eval`, its archive, the table
SYSTEM_MEDIA = '(prefers-color-scheme: dark)'


def css(value: str) -> str:
    """A colour of a style sheet as ``getComputedStyle`` gives it."""
    return 'rgb(%d, %d, %d)' % theme_colors.rgb(value)


def sheet(dark: bool) -> dict:
    return C.DARK if dark else C.LIGHT


# -- what the page shows, as JavaScript expressions ---------------------------------------------

READY = "document.getElementById('theme-select') !== null && document.readyState === 'complete'"
STATE = """(() => ({theme: document.documentElement.dataset.theme, media: document.getElementById('theme-dark').media,
  select: document.getElementById('theme-select').value, bg: getComputedStyle(document.body).backgroundColor,
  text: getComputedStyle(document.body).color, scheme: getComputedStyle(document.documentElement).colorScheme,
  mark: window.__mark || null}))()"""
BG = "getComputedStyle(document.body).backgroundColor"
# the page as the portal serves it now: what the next page will be
SERVED = ("fetch(window.location.href, {credentials: 'same-origin'}).then((r) => r.text()).then((t) => "
          "[(t.match(/<html[^>]*data-theme=\"(\\w+)\"/) || [])[1], (t.match(/id=\"theme-dark\"[^>]*media=\"([^\"]*)\"/) || [])[1]])")
# what theme.js says to the modules that ask (the terminals, the schema): heard from now on
LISTEN = ("import(new URL('static/js/theme.js', document.querySelector('script[src*=\"/static/js/base.js\"]').src"
          ".replace(/static\\/js\\/base\\.js.*$/, '')).href).then((m) => { window.__heard = []; "
          "m.onChange((dark) => window.__heard.push(dark)); return [m.current(), m.isDark()]; })")
# probes of what only the sheets decide: an instructor fragment in the colours of its host (the
# class) and one in the colours of its lab (none), a dialog
PROBES = """(() => { document.body.insertAdjacentHTML('beforeend',
  '<div class="content"><span id="probe-class" class="instructor" style="color:#123456;background-color:#abcdef">x</span>'
  + '<span id="probe-own" style="color:#123456;background-color:#abcdef">y</span></div><dialog class="modal" id="probe-dialog">d</dialog>');
  return true; })()"""
PROBED = """(() => { const of = (id) => { const s = getComputedStyle(document.getElementById(id)); return [s.color, s.backgroundColor]; };
  return {cls: of('probe-class'), own: of('probe-own'), dialog: of('probe-dialog')}; })()"""
# the cells of the evaluation table: class, inline background, the colours drawn
CELLS = """[...document.querySelectorAll('table.evaluation tbody td')].map((td) => { const s = getComputedStyle(td);
  return [td.className, td.style.backgroundColor, s.backgroundColor, s.color]; })"""
# the sheet graphviz draws under a schema ('white'; none on the drawing of the dark theme), the
# colour of the lines, and the schema requests of the page
SCHEMA = """(() => { const svg = document.querySelector('.schema-view svg'); if (!svg) { return null; }
  const page = svg.querySelector('g.graph > polygon');
  const edge = svg.querySelector('g.edge path');
  return {page: page ? page.getAttribute('fill') : 'none', edge: edge ? edge.getAttribute('stroke') : null,
          asked: performance.getEntriesByType('resource').map((e) => e.name).filter((n) => n.includes('/schema.svg'))}; })()"""
# the docked terminal: its scheme (the class of the box), the background of its xterm, the select
TERMINAL = """(() => { const box = document.querySelector('.terminal-host .terminal-box'); if (!box) { return null; }
  const select = [...document.querySelectorAll('select')].find((s) => [...s.options].some((o) => o.value === 'white_on_black'));
  return {scheme: ['black_on_white', 'white_on_black'].filter((name) => box.classList.contains(name)),
          bg: getComputedStyle(box.querySelector('.xterm-wrap')).backgroundColor,
          options: [...select.options].map((o) => o.value), chosen: select.value}; })()"""


def choose(name: str) -> str:
    return (f"(() => {{ const s = document.getElementById('theme-select'); s.value = {name!r}; "
            f"s.dispatchEvent(new Event('change')); return true; }})()")


def terminal_colours(name: str) -> str:
    return ("(() => { const s = [...document.querySelectorAll('select')].find((s) => [...s.options].some("
            f"(o) => o.value === 'white_on_black')); s.value = {name!r}; s.dispatchEvent(new Event('change')); return true; }})()")


def drawn(dark: bool) -> dict:
    """What STATE gives of a page drawn light or dark, whatever the theme chosen."""
    return {'bg': css(sheet(dark)['--bg']), 'text': css(sheet(dark)['--text']), 'scheme': 'dark' if dark else 'light'}


async def state(page) -> dict:
    return await page.evaluate(STATE)


async def expect(page, theme: str, dark: bool, mark=None):
    """The page shows *theme*, drawn dark or light; *mark*: what the page kept since it was loaded."""
    await page.wait_for(f"{BG} === {drawn(dark)['bg']!r}", what=f"the {'dark' if dark else 'light'} page")
    assert await state(page) == {'theme': theme, 'select': theme, 'mark': mark,
                                 'media': {'light': 'not all', 'dark': 'all', 'system': SYSTEM_MEDIA}[theme], **drawn(dark)}


async def prefers(browser, page, scheme: str):
    """The colour scheme the browser prefers (what the desktop of a user tells it)."""
    await browser.send('Emulation.setEmulatedMedia', {'features': [{'name': 'prefers-color-scheme', 'value': scheme}]},
                       session_id=page.session_id)


async def served(page, theme: str):
    """The portal now serves the pages of this browser in *theme* (the cookie reached it)."""
    media = {'light': 'not all', 'dark': 'all', 'system': SYSTEM_MEDIA}[theme]
    await page.wait_for(f"({SERVED}).then((s) => s[0] === {theme!r} && s[1] === {media!r})", what=f"the pages served {theme}")


class TestWithoutUser:
    """The sign-in page (anonymous mode: nobody is signed in): the theme is the browser's."""

    def test_light_then_dark_at_once_and_kept(self, tmp_path):
        async def scenario():
            h = P.Harness(tmp_path)
            h.web_dir = TB.WEB
            async with h, Browser(CHROME) as browser:
                url = f'http://127.0.0.1:{h.client.port}/login'
                page = await browser.page(url)
                await page.wait_for(READY, what="the sign-in page")
                await expect(page, 'light', False)             # the look of before the themes
                await page.evaluate("window.__mark = 'same page'")
                await page.evaluate(PROBES)
                light = await page.evaluate(PROBED)
                # a light page keeps the pair an instructor fragment carries (the one of its host)
                assert light['cls'] == light['own'] == [css('#123456'), css('#abcdef')]
                assert light['dialog'] == [css(C.LIGHT['--dialog-text']), css(C.LIGHT['--dialog-bg'])]
                await page.evaluate(choose('dark'))
                await expect(page, 'dark', True, mark='same page')        # no reload
                dark = await page.evaluate(PROBED)
                assert dark['cls'] == [css(C.DARK['--instructor-text']), css(C.DARK['--instructor-text-bg'])]
                assert dark['own'] == light['own']             # the colours a lab names are the lab's
                assert dark['dialog'] == [css(C.DARK['--dialog-text']), css(C.DARK['--dialog-bg'])]
                # the cookie is the portal's (HttpOnly): the page cannot read it, the next page is dark
                await served(page, 'dark')
                assert 'sreweb_theme' not in await page.evaluate('document.cookie')
                await page.goto(url)
                await page.wait_for(READY, what="the sign-in page again")
                await expect(page, 'dark', True)
                await page.evaluate(choose('light'))
                await expect(page, 'light', False)
                await served(page, 'light')
                assert page.errors == [], page.errors
        run(scenario())

    def test_system_follows_the_browser(self, tmp_path):
        async def scenario():
            h = P.Harness(tmp_path)
            h.web_dir = TB.WEB
            async with h, Browser(CHROME) as browser:
                page = await browser.page(f'http://127.0.0.1:{h.client.port}/login')
                await page.wait_for(READY, what="the sign-in page")
                await prefers(browser, page, 'light')
                assert await page.evaluate(LISTEN) == ['light', False]
                await page.evaluate(PROBES)
                await page.evaluate(choose('system'))
                await expect(page, 'system', False)
                assert await page.evaluate('window.__heard') == []          # drawn as it was: nothing to follow
                await prefers(browser, page, 'dark')
                await expect(page, 'system', True)
                await page.wait_for('window.__heard.length === 1', what="the modules told of the dark page")
                probed = await page.evaluate(PROBED)
                assert probed['cls'] == [css(C.DARK['--instructor-text']), css(C.DARK['--instructor-text-bg'])]
                assert probed['own'] == [css('#123456'), css('#abcdef')]
                await prefers(browser, page, 'light')
                await expect(page, 'system', False)
                # the sheets follow at once, the event of the media query comes with a later frame:
                # a theme chosen before it would replace the query, and the modules, last told
                # "dark", would rightly hear nothing of a page that is dark again
                await page.wait_for('window.__heard.length === 2', what="the modules told of the light page")
                assert (await page.evaluate(PROBED))['cls'] == [css('#123456'), css('#abcdef')]
                # a theme chosen no longer follows the browser
                await page.evaluate(choose('dark'))
                await expect(page, 'dark', True)
                await prefers(browser, page, 'dark')
                await page.evaluate(choose('light'))
                await expect(page, 'light', False)
                assert await page.evaluate('window.__heard') == [True, False, True, False]
                await served(page, 'light')
                # ... and the page served for `system` is drawn in the scheme of the browser from the start
                await page.evaluate(choose('system'))
                await served(page, 'system')
                await page.goto(f'http://127.0.0.1:{h.client.port}/login')
                await page.wait_for(READY, what="the sign-in page again")
                await expect(page, 'system', True)
                assert page.errors == [], page.errors
        run(scenario())

    def test_the_other_pages_of_the_browser_follow(self, tmp_path):
        async def scenario():
            h = P.Harness(tmp_path)
            h.web_dir = TB.WEB
            async with h, Browser(CHROME) as browser:
                url = f'http://127.0.0.1:{h.client.port}/login'
                first, second = await browser.page(url), await browser.page(url)
                for page in (first, second):
                    await page.wait_for(READY, what="the sign-in page")
                await second.evaluate("window.__mark = 'second'")
                await first.evaluate(choose('dark'))
                await expect(first, 'dark', True)
                await expect(second, 'dark', True, mark='second')         # told, not reloaded
                await second.evaluate(choose('light'))
                await expect(first, 'light', False)
                assert first.errors == [] and second.errors == [], (first.errors, second.errors)
        run(scenario())


class TestProjectPage:
    def test_evaluation_schema_and_terminal_follow_the_theme(self, tmp_path):
        neato = shutil.which('neato') is not None
        xterm = TB.XTERM.is_file()

        async def scenario():
            async with TB.browsing(tmp_path, TB.ALICE) as (h, browser, urls):
                rln = await T.start_project(h, TB.ALICE)
                page = await TB.project_page(browser, urls['alice'], rln)
                await expect(page, 'light', False)
                await page.evaluate("window.__mark = 'project'")
                # -- light: what the page always showed --
                await page.click('#tabbar [data-tab="evaluation"]')
                await page.click('.evaluation-bar button.primary')
                await page.wait_for("document.querySelectorAll('table.evaluation tbody td[class*=\"ev-\"]').length > 0",
                                    timeout=EVAL_WAIT, what="the table of the evaluation")
                cells = await page.evaluate(CELLS)
                roles = self.check_cells(cells, dark=False)
                assert 'total' in roles and roles & {'ok', 'meh', 'fail'}, cells
                if neato:
                    await page.click('#tabbar [data-tab="schema"]')
                    schema = await page.wait_for(SCHEMA, what="the schema")
                    assert schema['page'] == 'white' and schema['edge'] == 'black'
                    assert len(schema['asked']) == 1 and 'theme=' not in schema['asked'][0]
                if xterm:
                    await page.click('#tabbar [data-tab="terminals"]')
                    await page.evaluate(TB.OPEN_SUBTAB)
                    terminal = await page.wait_for(TERMINAL, what="a terminal")
                    assert terminal == {'scheme': ['black_on_white'], 'bg': css('#ffffff'), 'chosen': 'theme',
                                        'options': ['theme', 'black_on_white', 'white_on_black']}
                # -- dark, without a reload --
                await page.evaluate(choose('dark'))
                await expect(page, 'dark', True, mark='project')
                after = await page.evaluate(CELLS)
                assert [cell[:2] for cell in after] == [cell[:2] for cell in cells]     # the same table
                assert self.check_cells(after, dark=True) == roles
                if neato:
                    await page.wait_for(f"(({SCHEMA}) || {{}}).page !== 'white'", what="the schema of the dark theme")
                    schema = await page.evaluate(SCHEMA)
                    line = theme_colors.color(theme_colors.SCHEMA_LINE, True)
                    assert schema['page'] in ('none', 'transparent') and schema['edge'] == line
                    assert len(schema['asked']) == 2 and 'theme=dark' in schema['asked'][1]
                if xterm:
                    await page.wait_for(f"({TERMINAL}).scheme[0] === 'white_on_black'", what="the terminal white on black")
                    assert (await page.evaluate(TERMINAL))['bg'] == css('#000000')
                    # a scheme chosen for the terminals wins over the theme
                    await page.evaluate(terminal_colours('black_on_white'))
                    await page.wait_for(f"({TERMINAL}).scheme[0] === 'black_on_white'", what="the terminal black on white")
                    await page.evaluate(terminal_colours('theme'))
                    await page.wait_for(f"({TERMINAL}).scheme[0] === 'white_on_black'", what="the terminal following again")
                # -- and back --
                await page.evaluate(choose('light'))
                await expect(page, 'light', False, mark='project')
                assert await page.evaluate(CELLS) == cells
                if neato:
                    await page.wait_for(f"(({SCHEMA}) || {{}}).page === 'white'", what="the schema of the light theme")
                    asked = (await page.evaluate(SCHEMA))['asked']
                    assert len(asked) == 3 and 'theme=' not in asked[2]
                if xterm:
                    await page.wait_for(f"({TERMINAL}).scheme[0] === 'black_on_white'", what="the terminal black on white")
                TB.no_errors(page)
        run(scenario())

    @staticmethod
    def check_cells(cells, dark: bool) -> set:
        """Every cell with a role is drawn in the colour of the theme for it, by its class alone;
        returns the roles met."""
        roles = set()
        for classes, inline, background, text in cells:
            names = [name[len('ev-'):] for name in classes.split() if name.startswith('ev-')]
            assert inline == '' and len(names) <= 1, (classes, inline)
            assert text == css(sheet(dark)['--text']), (classes, text)
            if names:
                roles.add(names[0])
                assert background == css(theme_colors.color('grade_' + names[0], dark)), (classes, background)
        return roles
