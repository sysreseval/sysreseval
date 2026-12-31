"""The hints of a lab on the project page, as a browser lives them: a headless Chrome
(``web_browser.py``; skipped without Google Chrome / Chromium, ``SRE_TEST_CHROME`` names one) on
the real pages of ``web/`` served by the portal of test_web_portal.py (proxy mode behind an
identity proxy, a real agent on the fake ``sre`` whose stub lab has hints: ``MOCK_HINTS``).  Above
the text of a question that has hints a button shows them one level at a time, in the colours of a
hint; the browser is not sent the text of a level before its student takes it; a lab that says
what its hints cost is asked about first; the Evaluation tab tells what was taken; an instructor
reads the hints taken and takes none, and the Watch page counts them.  When the hints of the
lab cost points (``MOCK_HINT_PENALTIES``), the cost of the next level is told beside the button and
the evaluation tables have the columns of the penalty and of the final grade."""
import asyncio
import contextlib
import json
import re
import time
from pathlib import Path
from urllib.parse import quote

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import mock_sre                                               # noqa: E402
import test_web_portal as P                                   # noqa: E402  (the harness of the portal)
import test_web_presentation as T                             # noqa: E402  (start_project)
from SRE import params, theme_colors                          # noqa: E402
from SRE.instructor_text import HINT_CLASS                    # noqa: E402
from web_browser import Browser, IdentityProxy, find_chrome  # noqa: E402

CHROME = find_chrome()
WEB = Path(__file__).resolve().parents[1] / 'web'            # the real pages, not the stubs of the harness
pytestmark = pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)")
ALICE = P.who('alice', 'Alice A', group='INFO1')
PROF = P.who('prof', 'Pr. Of', groups=P.TEACHERS)
run = T.run
FIRST, SECRET, FORM = mock_sre.HINT_FIRST, mock_sre.HINT_SECRET, mock_sre.HINT_FORM


def rgb(colour: str) -> str:
    """``#rrggbb`` as a browser writes a computed colour."""
    return 'rgb({}, {}, {})'.format(*(int(colour[i:i + 2], 16) for i in (1, 3, 5)))


LIGHT_PAIR = [rgb(params.hint_text_color), rgb(params.hint_background_color)]
DARK_PAIR = [rgb(theme_colors.color(theme_colors.HINT_TEXT, True)), rgb(theme_colors.color(theme_colors.HINT_BG, True))]

# -- what the page shows, as JavaScript expressions ---------------------------------------------

TABBAR_SHOWN = "!document.getElementById('tabbar').hidden && document.querySelectorAll('#tabbar [role=tab]').length > 0"
QUESTIONS_TAB = '#tabbar [data-tab="questions"]'
EVALUATION_TAB = '#tabbar [data-tab="evaluation"]'
HINT_BUTTON = '.question-panel .hint-bar button.hint-button'
ANSWER = '.question-panel textarea.answer'
# the bar of the hints of the question shown: null without one
BAR = f"""(() => {{ const b = document.querySelector({HINT_BUTTON!r}); if (!b) {{ return null; }}
  const e = b.parentElement.querySelector('.hint-error');
  return {{text: b.textContent, disabled: b.disabled, title: b.title, error: e.hidden ? '' : e.textContent}}; }})()"""
# where that bar is: the first thing of the panel of the question, at its top, over the text of the
# question (the places compared with each other: the heights are those of the font of the machine)
BAR_PLACE = """(() => { const panel = document.querySelector('.question-panel');
  const bar = panel.querySelector('.hint-bar'), text = panel.querySelector('.question-text');
  if (!bar || !text) { return null; }
  const b = bar.getBoundingClientRect(), t = text.getBoundingClientRect(), p = panel.getBoundingClientRect();
  return {first: panel.firstElementChild === bar, at_the_top: b.height > 0 && Math.abs(b.top - p.top) < 1,
          above: b.bottom <= t.top + 0.5 && t.height > 0}; })()"""
PLACED = {'first': True, 'at_the_top': True, 'above': True}
# the hints drawn in the text of the question shown: their texts and the colours of the first
HINTS_SHOWN = f"""(() => {{ const spans = [...document.querySelectorAll('.question-panel .question-text span.{HINT_CLASS}')];
  const style = spans.length ? getComputedStyle(spans[0]) : null;
  return {{texts: spans.map((s) => s.textContent.trim()), colours: style ? [style.color, style.backgroundColor] : null}}; }})()"""
QUESTION_TEXT = "document.querySelector('.question-panel .question-text').textContent"
# what the Evaluation tab says of the hints: null when it says nothing
EVALUATION_HINTS = """(() => { const e = document.querySelector('.evaluation-hints');
  if (!e || e.hidden) { return null; }
  const style = getComputedStyle(e);
  return {text: e.textContent.trim(), colours: [style.color, style.backgroundColor]}; })()"""
DIALOG = """(() => { const d = document.querySelector('dialog.hint-dialog'); if (!d || !d.open) { return null; }
  const text = d.querySelector('.hints-text'), style = getComputedStyle(text);
  return {title: d.querySelector('h2').textContent, text: text.textContent.trim(),
          colours: [style.color, style.backgroundColor],
          buttons: [...d.querySelectorAll('.buttons button')].map((b) => b.textContent),
          focus: document.activeElement ? document.activeElement.textContent : ''}; })()"""
# the Hints column of the Watch page: whether it is shown, and the cell of each row under it
WATCH_HINTS = """(() => { const heads = [...document.querySelectorAll('#watch thead th')];
  const at = heads.findIndex((th) => th.dataset.sort === 'hints');
  if (at < 0) { return null; }
  return {shown: !heads[at].hidden, title: heads[at].textContent,
          cells: [...document.querySelectorAll('#watch tbody tr[data-rln]')]
            .map((tr) => ({owner: tr.children[2].textContent, text: tr.children[at].textContent,
                           shown: !tr.children[at].hidden}))}; })()"""

# the evaluation of a project in the dialog of the Watch page: null until its table is drawn, then
# what it lists of the hints the student had taken
WATCH_ROW = '#watch tbody tr[data-rln] td:nth-child(3)'
# the left and right edges of the table of the evaluation and of the table of the hints taken
TABLE_EDGES = """['table.evaluation', '.evaluation-hints-taken table'].map((selector) => {
  const box = document.querySelector('dialog.watch-detail[open] ' + selector).getBoundingClientRect();
  return [Math.round(box.left), Math.round(box.right)]; })"""
HINTS_TAKEN = """(() => { const d = document.querySelector('dialog.watch-detail[open]');
  if (!d || d.querySelectorAll('table.evaluation tr').length < 2) { return null; }
  const box = d.querySelector('.evaluation-hints-taken'), heading = box.querySelector('h3'), note = box.querySelector('p');
  return {shown: !box.hidden, heading: heading ? heading.textContent : '', note: note ? note.textContent : '',
          rows: [...box.querySelectorAll('tbody tr')].map((tr) => [...tr.children].map((td) => td.textContent))}; })()"""


# no question open and the button of the hints ready for a click (it is disabled while a hint is
# being asked for, the question before it included)
ASKABLE = f"({DIALOG}) === null && document.querySelector('dialog.hint-dialog') === null && (({BAR}) || {{}}).disabled === false"


async def press_escape(page):
    """A real Escape key, as the browser gives it to the dialog on top.  The key also puts the
    page of a headless Chrome in the background (``document.visibilityState`` is ``hidden`` from
    the key on, measured on macOS), where the browser draws no frame, and the ``close`` event of
    a dialog comes with a frame: the page is brought back to the front, as a user's is."""
    for kind in ('rawKeyDown', 'keyUp'):
        await page.browser.send('Input.dispatchKeyEvent', {'type': kind, 'key': 'Escape', 'code': 'Escape',
                                                           'windowsVirtualKeyCode': 27, 'nativeVirtualKeyCode': 27},
                                session_id=page.session_id)
    await page.browser.send('Page.bringToFront', session_id=page.session_id)
    await page.wait_for("document.visibilityState === 'visible'", what="the page in front again")


def colours_are(pair: list) -> str:
    """Whether the hints shown are drawn in *pair* (text, background)."""
    return f"JSON.stringify(({HINTS_SHOWN}).colours) === {json.dumps(json.dumps(pair, separators=(',', ':')))}"


def choose_theme(name: str) -> str:
    return (f"(() => {{ const s = document.getElementById('theme-select'); s.value = {name!r}; "
            f"s.dispatchEvent(new Event('change')); return true; }})()")


@contextlib.asynccontextmanager
async def browsing(tmp_path, *identities, mock_env=None, web=None, **harness):
    """The harness (proxy mode, the real web directory, the fake ``sre`` with hints and
    *mock_env*; *web*: more of its ``web.toml``, *harness*: more arguments of the harness), one
    identity proxy per identity, keeping what the portal answers, and the browser:
    ``(h, browser, {login: proxy})``."""
    h = P.Harness(tmp_path, auth_mode='proxy', web_over={**P.PROXY_OVER, **(web or {})},
                  mock_env={'MOCK_HINTS': '1', **(mock_env or {})}, **harness)
    h.web_dir = WEB
    async with h:
        proxies = {}
        try:
            for headers in identities:
                proxy = IdentityProxy(f'http://127.0.0.1:{h.client.port}', headers, keep_answers=True)
                await proxy.start()
                proxies[headers['X-Remote-User']] = proxy
            async with Browser(CHROME) as browser:
                yield h, browser, proxies
        finally:
            for proxy in proxies.values():
                await proxy.close()


async def questions_tab(browser, proxy, rln, host='a01'):
    """A page of the project, on its Questions tab (the first question shown: the text one)."""
    page = await browser.page(f'{proxy.url}/projects/{host}/{quote(rln, safe="")}')
    await page.wait_for(TABBAR_SHOWN, what="the tab bar of the project page")
    await page.click(QUESTIONS_TAB)
    await page.wait_for(f"({BAR}) !== null", what="the bar of the hints of the first question")
    return page


def hint_posts(proxy) -> list:
    return [body for method, path, _, body in proxy.requests if method == 'POST' and path.split('?')[0].endswith('/hints')]


class TestTheHintsOfAQuestion:
    def test_a_student_shows_them_one_level_at_a_time(self, tmp_path):
        async def go():
            async with browsing(tmp_path, ALICE) as (h, browser, proxies):
                proxy = proxies['alice']
                rln = await T.start_project(h, ALICE)
                page = await questions_tab(browser, proxy, rln)
                assert await page.evaluate(BAR) == {'text': 'Show hint 1 of 2', 'disabled': False, 'title': '', 'error': ''}
                assert await page.evaluate(BAR_PLACE) == PLACED
                assert (await page.evaluate(HINTS_SHOWN))['texts'] == []
                # the browser was sent no hint: nothing to find in the page, its scripts or its sockets
                assert proxy.answers and proxy.received('Gateway of m1')          # (the proxy does keep the answers)
                for text in (FIRST, SECRET, FORM):
                    assert proxy.received(text) == [], text
                # an answer being typed, the caret in it
                await page.click(ANSWER)
                await page.evaluate(f"document.querySelector({ANSWER!r}).focus() || true")
                await page.insert_text('the gateway is 10.0.0.254')
                # the first level
                await page.click(HINT_BUTTON)
                shown = await page.wait_for(f"({HINTS_SHOWN}).texts.length === 1 && {HINTS_SHOWN}", what="the first hint")
                assert shown == {'texts': [FIRST], 'colours': LIGHT_PAIR}
                # the event of the agent may show the hint before the answer of its request, which gives the button back
                await page.wait_for(ASKABLE, what="the button back after the first hint")
                assert await page.evaluate(BAR) == {'text': 'Show hint 2 of 2', 'disabled': False, 'title': '', 'error': ''}
                assert await page.evaluate(BAR_PLACE) == PLACED               # the panel was drawn again
                assert proxy.received(FIRST) and proxy.received(SECRET) == []
                # what was being typed is still there, and so is the text of the question
                assert await page.evaluate(f"document.querySelector({ANSWER!r}).value") == 'the gateway is 10.0.0.254'
                assert 'gateway' in (await page.evaluate(QUESTION_TEXT)).lower()
                # the same pair on a dark page: that of the theme
                await page.evaluate(choose_theme('dark'))
                await page.wait_for(colours_are(DARK_PAIR), what="the hint in the colours of the dark theme")
                await page.evaluate(choose_theme('light'))
                await page.wait_for(colours_are(LIGHT_PAIR), what="the hint in the colours of the lab again")
                # the second level, then no button to press
                await page.click(HINT_BUTTON)
                shown = await page.wait_for(f"({HINTS_SHOWN}).texts.length === 2 && {HINTS_SHOWN}", what="the second hint")
                assert shown['texts'] == [FIRST, SECRET]
                assert await page.evaluate(BAR) == {'text': 'All hints shown', 'disabled': True, 'title': '', 'error': ''}
                assert len(hint_posts(proxy)) == 2
                await page.click(HINT_BUTTON)                 # a disabled button: nothing is asked
                await asyncio.sleep(0.3)
                assert len(hint_posts(proxy)) == 2
                # the other question has its own hints
                await page.evaluate("document.querySelectorAll('.question-list button')[1].click() || true")
                await page.wait_for(f"(({BAR}) || {{}}).text === 'Show hint 1 of 1' && {ASKABLE}", what="the bar of the form")
                assert await page.evaluate(BAR_PLACE) == PLACED
                assert (await page.evaluate(HINTS_SHOWN))['texts'] == [] and proxy.received(FORM) == []
                await page.click(HINT_BUTTON)
                shown = await page.wait_for(f"({HINTS_SHOWN}).texts.length === 1 && {HINTS_SHOWN}", what="the hint of the form")
                assert shown == {'texts': [FORM], 'colours': LIGHT_PAIR}
                assert await page.evaluate("document.querySelectorAll('.question-panel input').length") >= 2   # still a form
                # the Evaluation tab: this lab says nothing of its hints, the page counts them
                await page.click(EVALUATION_TAB)
                told = await page.wait_for(EVALUATION_HINTS, what="the hints in the Evaluation tab")
                assert told == {'text': 'Hints taken: 3 of 3', 'colours': LIGHT_PAIR}
                # a page opened afterwards shows what was taken
                again = await questions_tab(browser, proxy, rln)
                assert (await again.evaluate(HINTS_SHOWN))['texts'] == [FIRST, SECRET]
                assert (await again.evaluate(BAR))['disabled'] is True
                assert page.errors == [] and again.errors == []
        run(go())

    def test_every_page_of_the_project_follows(self, tmp_path):
        async def go():
            async with browsing(tmp_path, ALICE) as (h, browser, proxies):
                rln = await T.start_project(h, ALICE)
                first = await questions_tab(browser, proxies['alice'], rln)
                second = await questions_tab(browser, proxies['alice'], rln)
                await second.click(EVALUATION_TAB)
                assert (await second.wait_for(EVALUATION_HINTS, what="the count"))['text'] == 'Hints taken: 0 of 3'
                await first.click(HINT_BUTTON)
                await first.wait_for(f"({HINTS_SHOWN}).texts.length === 1", what="the hint on the page that asked")
                # the other page: its Evaluation tab, and its question once back on it
                await second.wait_for(f"(({EVALUATION_HINTS}) || {{}}).text === 'Hints taken: 1 of 3'", what="the count follows")
                await second.click(QUESTIONS_TAB)
                await second.wait_for(f"({HINTS_SHOWN}).texts.length === 1", what="the hint on the other page")
                assert (await second.evaluate(BAR))['text'] == 'Show hint 2 of 2'
        run(go())

    def test_a_hint_taken_elsewhere_leaves_the_answer_being_typed(self, tmp_path):
        """A hint taken on another page of the project, or in the Qt GUI, draws the question
        again on this one: the answer field is a new one, with the keyboard, the text and the
        caret of the one it replaces."""
        async def go():
            async with browsing(tmp_path, ALICE) as (h, browser, proxies):
                rln = await T.start_project(h, ALICE)
                page = await questions_tab(browser, proxies['alice'], rln)
                await page.evaluate(
                    f"(() => {{ const a = document.querySelector({ANSWER!r}); a.focus(); a.value = '10.0.0.254'; "
                    "a.dispatchEvent(new Event('input', {bubbles: true})); a.setSelectionRange(3, 6); "
                    "window.answerBefore = a; return true; })()")
                resp = await h.client.post(f'/api/projects/a01/{quote(rln, safe="")}/hints',
                                           json={'question': P.TEXT_HASH, 'level': 1}, headers={**ALICE, **P.CSRF})
                assert resp.status == 200, await resp.text()
                await page.wait_for(f"({HINTS_SHOWN}).texts.length === 1", what="the hint taken elsewhere")
                field = await page.evaluate(
                    f"(() => {{ const a = document.querySelector({ANSWER!r}); "
                    "return {focused: document.activeElement === a, value: a.value, "
                    "caret: [a.selectionStart, a.selectionEnd], drawn_again: a !== window.answerBefore}; })()")
                assert field == {'focused': True, 'value': '10.0.0.254', 'caret': [3, 6], 'drawn_again': True}
                assert page.errors == []
        run(go())

    def test_a_refusal_is_told_beside_the_button(self, tmp_path):
        async def go():
            async with browsing(tmp_path, ALICE, mock_env={'MOCK_FAIL': 'hint'}) as (h, browser, proxies):
                rln = await T.start_project(h, ALICE)
                page = await questions_tab(browser, proxies['alice'], rln)
                await page.click(HINT_BUTTON)
                bar = await page.wait_for(f"(({BAR}) || {{}}).error && {BAR}", what="the refusal")
                assert bar['error'].startswith('The hint could not be shown: ') and 'mock failure' in bar['error']
                assert bar['text'] == 'Show hint 1 of 2' and bar['disabled'] is False       # to be asked again
                assert await page.evaluate(BAR_PLACE) == PLACED               # the bar alone was drawn again
                assert (await page.evaluate(HINTS_SHOWN))['texts'] == []
                # the message is that of its question
                await page.evaluate("document.querySelectorAll('.question-list button')[1].click() || true")
                await page.wait_for(f"(({BAR}) || {{}}).text === 'Show hint 1 of 1'", what="the bar of the form")
                assert (await page.evaluate(BAR))['error'] == ''
        run(go())


# -- the hints of the other copies of a lab -------------------------------------------------------

# two starts of one student in a row, on a pool of two hosts with room (each on a fake sre of its own)
# two hosts, the stub lab of both with hints that cost points (a project takes the hints of another
# copy only where they do), and the same with free hints
COPIES = {'web': {'limits': {'start_interval': 0, 'eval_interval': 0}}, 'host_over': {'max_projects': 9},
          'mock_env': {'MOCK_HINT_PENALTIES': '1'}, 'second': {'MOCK_HINTS': '1', 'MOCK_HINT_PENALTIES': '1'}}
FREE_COPIES = {**COPIES, 'mock_env': {}, 'second': {'MOCK_HINTS': '1'}}
# what the Evaluation tab says of the hints: the count, and under it the levels taken in another project
EVALUATION_COUNTS = """(() => { const e = document.querySelector('.evaluation-hints');
  if (!e || e.hidden) { return null; }
  const note = e.querySelector('p.hints-elsewhere');
  return {count: e.firstChild.textContent.trim(), elsewhere: note ? note.textContent : '',
          below: note ? note.getBoundingClientRect().top >= e.getBoundingClientRect().top : null}; })()"""
ELSEWHERE = 'Taken in another project of this lab: {count}'


def note_place(selector: str) -> str:
    """Where the note about the other projects is drawn: its font size and the one of the box it
    is in, its height, and the room between it and what is above it in that box."""
    return ("(() => { const note = document.querySelector(" + json.dumps(selector) + ");"
            " if (!note) { return null; }"
            " const size = (e) => parseFloat(getComputedStyle(e).fontSize);"
            " const above = document.createRange(); above.selectNode(note.previousSibling);"
            " const box = note.getBoundingClientRect();"
            " return {size: size(note), around: size(note.parentElement), height: box.height,"
            "         gap: box.top - above.getBoundingClientRect().bottom}; })()")
A_TIME = r'\d{4}-\d\d-\d\d \d\d:\d\d:\d\d'


async def start_copy(h, identity) -> tuple:
    """A project of the lab started by *identity*: ``(host, running lab name)``."""
    resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**identity, **P.CSRF})
    assert resp.status == 200, await resp.text()
    result = [json.loads(line) for line in (await resp.text()).splitlines()][-1]
    assert result['status'] == 'created', result
    return result['host'], result['running_lab_name']


async def another_second(rln):
    """Wait until the clock has left the second *rln* was started in: the name of a project
    holds that second, and a row of the Watch page is found by the name of its project."""
    while time.strftime('%Y%m%d%H%M%S') <= rln.split('@@@')[0]:
        await asyncio.sleep(0.05)


def given_hints(h, host: str) -> list:
    """The projects the fake sre of *host* was asked to give hints of another copy to."""
    log = (h.tmp if host == 'a01' else h.second_dir) / 'sre.log'
    calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    return [entry['argv'][-1] for entry in calls if 'transfer-hints' in entry['argv']]


class TestTheHintsOfTheOtherCopies:
    """A student runs two copies of a lab whose hints cost points: the hints taken in one are
    taken in the other (the portal passes them on, ``test_web_hint_transfer.py``), and its open
    page follows without a reload.  Where the hints are free, each copy is like a new project."""

    def test_a_hint_taken_in_one_copy_is_shown_on_the_page_of_the_other(self, tmp_path):
        async def go():
            async with browsing(tmp_path, ALICE, PROF, **COPIES) as (h, browser, proxies):
                proxy = proxies['alice']
                one = await start_copy(h, ALICE)
                await another_second(one[1])
                two = await start_copy(h, ALICE)
                assert (one[0], two[0]) == ('a01', 'a02') and one[1] != two[1]
                first = await questions_tab(browser, proxy, one[1], one[0])
                second = await questions_tab(browser, proxy, two[1], two[0])
                for page in (first, second):
                    assert (await page.evaluate(BAR))['text'] == 'Show hint 1 of 2'
                    assert (await page.evaluate(HINTS_SHOWN))['texts'] == []
                assert proxy.received(FIRST) == [] and proxy.received(SECRET) == []
                await second.click(EVALUATION_TAB)
                told = await second.wait_for(EVALUATION_COUNTS, what="the count of the second copy")
                assert told == {'count': 'Hints taken: 0 of 3', 'elsewhere': '', 'below': None}
                # the first level, taken in the first copy ...
                await first.click(HINT_BUTTON)
                await first.wait_for(f"({HINTS_SHOWN}).texts.length === 1", what="the hint on the page that asked")
                # ... is taken in the second: its page says so, and where it was taken
                told = await second.wait_for(f"(({EVALUATION_COUNTS}) || {{}}).elsewhere && {EVALUATION_COUNTS}",
                                             what="the hint of the other copy counted on the page of the second")
                assert told == {'count': 'Hints taken: 1 of 3', 'elsewhere': ELSEWHERE.format(count=1), 'below': True}
                place = await second.evaluate(note_place('.evaluation-hints p.hints-elsewhere'))
                # a note of the count above it: close under it, not a paragraph of its own
                assert place['gap'] < place['height'] / 2, place
                assert (await second.evaluate(EVALUATION_HINTS))['colours'] == LIGHT_PAIR
                await second.click(QUESTIONS_TAB)
                shown = await second.wait_for(f"({HINTS_SHOWN}).texts.length === 1 && {HINTS_SHOWN}",
                                              what="the hint of the other copy in the question of the second")
                assert shown == {'texts': [FIRST], 'colours': LIGHT_PAIR}
                await second.wait_for(ASKABLE, what="the button of the second copy")
                assert (await second.evaluate(BAR))['text'] == 'Show hint 2 of 2'
                # the level nobody took was sent to no page
                assert proxy.received(SECRET) == []
                # the copy it was taken in counts it as its own
                await first.click(EVALUATION_TAB)
                told = await first.wait_for(EVALUATION_COUNTS, what="the count of the first copy")
                assert told == {'count': 'Hints taken: 1 of 3', 'elsewhere': '', 'below': None}
                # the second level, taken in the second copy, goes back to the first
                await second.click(HINT_BUTTON)
                await second.wait_for(f"({HINTS_SHOWN}).texts.length === 2", what="the second hint")
                told = await first.wait_for(f"(({EVALUATION_COUNTS}) || {{}}).elsewhere && {EVALUATION_COUNTS}",
                                            what="the hint of the second copy counted on the page of the first")
                assert told == {'count': 'Hints taken: 2 of 3', 'elsewhere': ELSEWHERE.format(count=1), 'below': True}
                await first.click(QUESTIONS_TAB)
                shown = await first.wait_for(f"({HINTS_SHOWN}).texts.length === 2 && {HINTS_SHOWN}",
                                             what="both hints in the question of the first")
                assert shown['texts'] == [FIRST, SECRET]
                assert (await first.evaluate(BAR))['text'] == 'All hints shown'
                assert first.errors == [] and second.errors == []
                # the evaluation of the second copy, as an instructor reads it on the Watch page:
                # the hint that came from the other copy is marked, the copy's own is not
                resp = await h.client.post(f'/api/projects/{two[0]}/{quote(two[1], safe="")}/eval',
                                           headers={**ALICE, **P.CSRF})
                assert resp.status == 200, await resp.text()
                watch = await browser.page(f"{proxies['prof'].url}/watch")
                await watch.wait_for(f"(({WATCH_HINTS}) || {{cells: []}}).cells.length === 2", what="both copies")
                assert [cell['text'] for cell in (await watch.evaluate(WATCH_HINTS))['cells']] == ['2 / 3', '2 / 3']
                await watch.click(f'#watch tbody tr[data-rln="{two[1]}"] td:nth-child(3)')
                taken = await watch.wait_for(f"(({HINTS_TAKEN}) || {{rows: []}}).rows.length === 2 && {HINTS_TAKEN}",
                                             timeout=20, what="the hints of the evaluation of the second copy")
                given, own = taken['rows']
                assert given[:2] == ['Gateway of m1', '1 / 2'] and re.fullmatch(A_TIME + r' \*', given[2])
                assert own[:2] == ['Gateway of m1', '2 / 2'] and re.fullmatch(A_TIME, own[2])
                assert (taken['shown'], taken['heading']) == (True, 'Hints taken')
                assert taken['note'] == '* taken in another project of this lab'
                place = await watch.evaluate(note_place('dialog.watch-detail[open] p.hints-elsewhere'))
                assert place['size'] < place['around'], place       # a note: smaller than the text of the dialog
                assert watch.errors == []
        run(go())

    def test_free_hints_taken_in_one_copy_wait_for_their_button_in_the_other(self, tmp_path):
        """No hint costs anything in the lab: what the student took in one copy is not shown
        in the other one, whose button still offers the first level."""
        async def go():
            async with browsing(tmp_path, ALICE, PROF, **FREE_COPIES) as (h, browser, proxies):
                proxy = proxies['alice']
                one = await start_copy(h, ALICE)
                await another_second(one[1])
                two = await start_copy(h, ALICE)
                assert (one[0], two[0]) == ('a01', 'a02') and one[1] != two[1]
                first = await questions_tab(browser, proxy, one[1], one[0])
                second = await questions_tab(browser, proxy, two[1], two[0])
                # both levels, taken in the first copy
                for count in (1, 2):
                    await first.wait_for(ASKABLE, what="the button of the first copy")
                    await first.click(HINT_BUTTON)
                    await first.wait_for(f"({HINTS_SHOWN}).texts.length === {count}", what=f"hint {count} of the first copy")
                # the second copy was given them (the portal knows no cost) and took none
                async with asyncio.timeout(10):
                    while given_hints(h, 'a02').count(two[1]) < 2:
                        await asyncio.sleep(0.05)
                await h.portal.hints.settled()
                await asyncio.sleep(0.5)                # the time an event would take to reach the page
                assert await second.evaluate(BAR) == {'text': 'Show hint 1 of 2', 'disabled': False, 'title': '', 'error': ''}
                assert (await second.evaluate(HINTS_SHOWN))['texts'] == []
                assert FIRST not in await second.evaluate(QUESTION_TEXT)
                await second.click(EVALUATION_TAB)
                told = await second.wait_for(EVALUATION_COUNTS, what="the count of the second copy")
                assert told == {'count': 'Hints taken: 0 of 3', 'elsewhere': '', 'below': None}
                # after a reload too: the page is told nothing more by the server.  The tab bar of
                # the page of before is shown until the new document comes: the mark is on the old
                # one alone, so the wait is for the new one
                await second.evaluate("(() => { window.__old_page = true; location.reload(); return true; })()")
                await second.wait_for(f"!window.__old_page && {TABBAR_SHOWN}", what="the tab bar after the reload")
                await second.click(QUESTIONS_TAB)
                await second.wait_for(f"({BAR}) !== null", what="the bar of the hints after the reload")
                assert (await second.evaluate(BAR))['text'] == 'Show hint 1 of 2'
                assert (await second.evaluate(HINTS_SHOWN))['texts'] == []
                # its student presses the button: the first level, taken there
                await second.click(HINT_BUTTON)
                shown = await second.wait_for(f"({HINTS_SHOWN}).texts.length === 1 && {HINTS_SHOWN}",
                                              what="the hint its student asked for")
                assert shown['texts'] == [FIRST]
                await second.wait_for(ASKABLE, what="the button of the second copy")
                assert (await second.evaluate(BAR))['text'] == 'Show hint 2 of 2'
                await second.click(EVALUATION_TAB)
                told = await second.wait_for(f"(({EVALUATION_COUNTS}) || {{}}).count === 'Hints taken: 1 of 3' "
                                             f"&& {EVALUATION_COUNTS}", what="its own hint counted")
                assert told == {'count': 'Hints taken: 1 of 3', 'elsewhere': '', 'below': None}
                assert first.errors == [] and second.errors == []
                # the Watch page counts in each copy the hints taken there
                watch = await browser.page(f"{proxies['prof'].url}/watch")
                await watch.wait_for(f"(({WATCH_HINTS}) || {{cells: []}}).cells.length === 2", what="both copies")
                told = ("(() => { const heads = [...document.querySelectorAll('#watch thead th')];"
                        " const at = heads.findIndex((th) => th.dataset.sort === 'hints');"
                        " return Object.fromEntries([...document.querySelectorAll('#watch tbody tr[data-rln]')]"
                        "   .map((tr) => [tr.dataset.rln, tr.children[at].textContent])); })()")
                # the hint of the second copy is a second old: the page may list the rows of before it
                counts = await watch.wait_for(f"(({told})[{json.dumps(two[1])}] === '1 / 3') && {told}",
                                              timeout=20, what="the hint of the second copy counted")
                assert counts == {one[1]: '2 / 3', two[1]: '1 / 3'}
                assert watch.errors == []
        run(go())


class TestALabThatSaysWhatItsHintsCost:
    def test_the_student_is_asked_first(self, tmp_path):
        async def go():
            async with browsing(tmp_path, ALICE, mock_env={'MOCK_HINTS_TEXT': '1'}) as (h, browser, proxies):
                proxy = proxies['alice']
                rln = await T.start_project(h, ALICE)
                page = await questions_tab(browser, proxy, rln)
                await page.click(HINT_BUTTON)
                dialog = await page.wait_for(DIALOG, what="the question before the hint")
                assert dialog['title'] == 'Show hint 1 of 2?'
                assert dialog['text'] == 'Hints taken: 0. Each hint costs half a point of its question.'
                assert dialog['colours'] == LIGHT_PAIR
                assert dialog['buttons'] == ['Cancel', 'Show the hint'] and dialog['focus'] == 'Cancel'
                assert hint_posts(proxy) == []
                # cancelled: nothing asked, nothing shown
                await page.click('dialog.hint-dialog .hint-cancel')
                await page.wait_for(ASKABLE, what="the dialog closed, the button back")
                await asyncio.sleep(0.3)
                assert hint_posts(proxy) == [] and proxy.received(FIRST) == []
                assert await page.evaluate(BAR) == {'text': 'Show hint 1 of 2', 'disabled': False, 'title': '', 'error': ''}
                # Escape cancels too
                await page.click(HINT_BUTTON)
                await page.wait_for(DIALOG, what="the question again")
                await press_escape(page)
                await page.wait_for(ASKABLE, what="the dialog closed by Escape, the button back")
                assert hint_posts(proxy) == []
                # asked for
                await page.click(HINT_BUTTON)
                await page.wait_for(DIALOG, what="the question a third time")
                await page.click('dialog.hint-dialog .hint-show')
                shown = await page.wait_for(f"({HINTS_SHOWN}).texts.length === 1 && {HINTS_SHOWN}", what="the first hint")
                assert shown['texts'] == [FIRST] and len(hint_posts(proxy)) == 1
                assert await page.evaluate(DIALOG) is None
                # the next question names the next level and what the lab says now (once the button is back,
                # as after the first level above)
                await page.wait_for(ASKABLE, what="the button back after the first hint")
                await page.click(HINT_BUTTON)
                dialog = await page.wait_for(DIALOG, what="the question before the second hint")
                assert dialog['title'] == 'Show hint 2 of 2?'
                assert dialog['text'] == 'Hints taken: 1. Each hint costs half a point of its question.'
                await page.click('dialog.hint-dialog .hint-cancel')
                # the Evaluation tab shows the text of the lab, not a count of the page
                await page.click(EVALUATION_TAB)
                told = await page.wait_for(EVALUATION_HINTS, what="the text of the lab in the Evaluation tab")
                assert told == {'text': 'Hints taken: 1. Each hint costs half a point of its question.',
                                'colours': LIGHT_PAIR}
                assert page.errors == []
        run(go())


class TestInstructors:
    def test_an_instructor_reads_the_hints_taken_and_the_watch_page_counts_them(self, tmp_path):
        async def go():
            async with browsing(tmp_path, ALICE, PROF) as (h, browser, proxies):
                rln = await T.start_project(h, ALICE)
                student = await questions_tab(browser, proxies['alice'], rln)
                helper = await questions_tab(browser, proxies['prof'], rln)
                # the button of a helper tells the level and cannot be pressed
                bar = await helper.evaluate(BAR)
                assert (bar['text'], bar['disabled']) == ('Show hint 1 of 2', True)
                assert bar['title'] == 'The hints of a project are taken by its student.'
                await helper.click(HINT_BUTTON)
                await asyncio.sleep(0.3)
                assert hint_posts(proxies['prof']) == []
                # even asked without the page, the hint is refused: the instructor is sent none
                refused = await helper.evaluate(
                    "fetch(window.location.pathname.replace('/projects/', '/api/projects/') + '/hints', "
                    "{method: 'POST', headers: {'Content-Type': 'application/json', 'X-Requested-With': 'sre-web'}, "
                    f"body: JSON.stringify({{question: {P.TEXT_HASH!r}, level: 1}})}}).then((r) => r.status)")
                assert refused == 403
                for text in (FIRST, SECRET, FORM):
                    assert proxies['prof'].received(text) == [], text
                # the Watch page before any hint: the column, 0 of the 3 levels of the lab
                watch = await browser.page(f"{proxies['prof'].url}/watch")
                rows = await watch.wait_for(f"(({WATCH_HINTS}) || {{cells: []}}).cells.length === 1 && {WATCH_HINTS}",
                                            what="the project on the Watch page")
                assert rows == {'shown': True, 'title': 'Hints', 'cells': [{'owner': 'alice', 'text': '0 / 3', 'shown': True}]}
                # the student takes one: the helper's page shows it, the Watch page counts it
                await student.click(HINT_BUTTON)
                await student.wait_for(f"({HINTS_SHOWN}).texts.length === 1", what="the hint on the student's page")
                shown = await helper.wait_for(f"({HINTS_SHOWN}).texts.length === 1 && {HINTS_SHOWN}",
                                              what="the hint on the helper's page")
                assert shown == {'texts': [FIRST], 'colours': LIGHT_PAIR}
                assert (await helper.evaluate(BAR))['text'] == 'Show hint 2 of 2'
                assert proxies['prof'].received(SECRET) == []
                await watch.wait_for(f"(({WATCH_HINTS}).cells[0] || {{}}).text === '1 / 3'", timeout=20,
                                     what="the hint counted on the Watch page")
                assert student.errors == [] and helper.errors == [] and watch.errors == []
        run(go())

    def test_the_evaluation_of_the_watch_page_lists_the_hints_taken(self, tmp_path):
        async def go():
            async with browsing(tmp_path, ALICE, PROF) as (h, browser, proxies):
                rln = await T.start_project(h, ALICE)
                base = f'/api/projects/a01/{quote(rln, safe="")}'
                # an evaluation before any hint: the lab has hints, the student took none
                assert (await h.client.post(f'{base}/eval', headers={**ALICE, **P.CSRF})).status == 200
                watch = await browser.page(f"{proxies['prof'].url}/watch")
                await watch.wait_for(f"(({WATCH_HINTS}) || {{cells: []}}).cells.length === 1", what="the project")
                await watch.click(WATCH_ROW)
                taken = await watch.wait_for(HINTS_TAKEN, timeout=20, what="the evaluation of the project")
                assert taken == {'shown': True, 'heading': 'Hints taken', 'note': 'No hint taken.', 'rows': []}
                # the student takes one, an instructor evaluates: the dialog follows the new archive
                resp = await h.client.post(f'{base}/hints', json={'question': P.TEXT_HASH, 'level': 1},
                                           headers={**ALICE, **P.CSRF})
                assert resp.status == 200, await resp.text()
                # (the name of an archive tells its second: an evaluation in the second of the one
                # before would write the same file, and the page would have nothing new to read)
                await asyncio.sleep(1.1)
                assert (await h.client.post(f'{base}/eval', headers={**PROF, **P.CSRF})).status == 200
                taken = await watch.wait_for(f"(({HINTS_TAKEN}) || {{rows: []}}).rows.length === 1 && {HINTS_TAKEN}",
                                             timeout=20, what="the hint of the new evaluation")
                (row,) = taken['rows']
                assert row[:2] == ['Gateway of m1', '1 / 2'] and re.fullmatch(r'\d{4}-\d\d-\d\d \d\d:\d\d:\d\d', row[2])
                assert (taken['shown'], taken['heading'], taken['note']) == (True, 'Hints taken', '')
                # the table sits under the table of the evaluation, as wide
                evaluation, hints = await watch.evaluate(TABLE_EDGES)
                assert evaluation == hints and evaluation[0] < evaluation[1]
                assert watch.errors == []
        run(go())

    def test_the_summary_of_the_lab_tells_the_hints_of_each_project(self, tmp_path):
        """The summary of a lab on the Watch page has a last column *Hints*: the levels the
        student of each project has taken now, of those the lab offers, as the table of the page
        tells them (no evaluation tells them: a hint taken while the dialog is open is shown at
        the next poll, without a new evaluation), the levels of the lab as its maximum, the
        average over the projects."""
        async def go():
            async with browsing(tmp_path, ALICE, BOB, PROF, web=EVALUATED_AT_WILL,
                                host_over={'max_projects': 6}) as (h, browser, proxies):
                rln = await T.start_project(h, ALICE)
                base = f'/api/projects/a01/{quote(rln, safe="")}'
                assert (await h.client.post(f'{base}/eval', headers={**PROF, **P.CSRF})).status == 200
                watch = await browser.page(f"{proxies['prof'].url}/watch")
                await watch.wait_for(f"(({WATCH_HINTS}) || {{cells: []}}).cells.length === 1", what="the project")
                assert await watch.evaluate("document.querySelector('#watch th[data-sort=\"hints\"]').title") == TAKEN_NOW
                await watch.click('#watch tbody tr[data-rln] td.lab')
                summary = await watch.wait_for(SUMMARY, timeout=20, what="the summary of the lab")
                assert summary['head'][:2] == ['Owner', 'Name'] and summary['head'][-3:] == ['Total', 'Mark', 'Hints']
                assert summary['hints'] == TAKEN_NOW and summary['tips'] == []
                assert [row[-3:] for row in summary['rows']] == [['4.5 / 5', '18 / 20', '0 / 3']]
                # the levels of the lab, the average of those taken, no success count
                assert [row[-3:] for row in summary['stats']] == [['5', '20', '3'], ['4.5', '18', '0'], ['', '', '']]
                assert all(len(row) == len(summary['rows'][0]) - 1 for row in summary['stats'])
                # the student takes a hint, nobody evaluates: the open dialog follows the table
                resp = await h.client.post(f'{base}/hints', json={'question': P.TEXT_HASH, 'level': 1},
                                           headers={**ALICE, **P.CSRF})
                assert resp.status == 200, await resp.text()
                summary = await watch.wait_for(f"((({SUMMARY}) || {{rows: [[]]}}).rows[0].slice(-1)[0] === '1 / 3') && {SUMMARY}",
                                               timeout=20, what="the hint taken, in the open summary")
                assert [row[-3:] for row in summary['rows']] == [['4.5 / 5', '18 / 20', '1 / 3']]
                assert [row[-1] for row in summary['stats']] == ['3', '1', '']
                assert (await watch.evaluate(WATCH_HINTS))['cells'] == [{'owner': 'alice', 'text': '1 / 3', 'shown': True}]
                # a second project, never evaluated: its hints are told all the same, and count
                # in the average
                await another_second(rln)
                await T.start_project(h, BOB)
                summary = await watch.wait_for(f"((({SUMMARY}) || {{rows: []}}).rows.length === 2) && {SUMMARY}",
                                               timeout=20, what="the second project in the open summary")
                rows = {row[0]: row for row in summary['rows']}
                assert rows['alice'][-3:] == ['4.5 / 5', '18 / 20', '1 / 3'] and rows['bob'][-3:] == ['', '', '0 / 3']
                assert [row[-1] for row in summary['stats']] == ['3', '0.5', '']
                assert watch.errors == []
        run(go())

    def test_no_column_in_the_summary_of_a_lab_without_hints(self, tmp_path):
        async def go():
            async with browsing(tmp_path, ALICE, PROF, mock_env={'MOCK_HINTS': ''}) as (h, browser, proxies):
                rln = await T.start_project(h, ALICE)
                assert (await h.client.post(f'/api/projects/a01/{quote(rln, safe="")}/eval',
                                            headers={**PROF, **P.CSRF})).status == 200
                watch = await browser.page(f"{proxies['prof'].url}/watch")
                await watch.wait_for(f"(({WATCH_HINTS}) || {{cells: []}}).cells.length === 1", what="the project")
                await watch.click('#watch tbody tr[data-rln] td.lab')
                summary = await watch.wait_for(SUMMARY, timeout=20, what="the summary of the lab")
                assert summary['head'][:2] == ['Owner', 'Name'] and summary['head'][-2:] == ['Total', 'Mark']
                assert summary['hints'] is None and 'Hints' not in summary['head']
                assert len(summary['stats'][0]) == len(summary['rows'][0]) - 1
                assert watch.errors == []
        run(go())

    def test_no_column_on_the_watch_page_without_a_lab_that_has_hints(self, tmp_path):
        async def go():
            async with browsing(tmp_path, ALICE, PROF, mock_env={'MOCK_HINTS': ''}) as (h, browser, proxies):
                rln = await T.start_project(h, ALICE)
                watch = await browser.page(f"{proxies['prof'].url}/watch")
                rows = await watch.wait_for(f"(({WATCH_HINTS}) || {{cells: []}}).cells.length === 1 && {WATCH_HINTS}",
                                            what="the project on the Watch page")
                assert rows == {'shown': False, 'title': 'Hints', 'cells': [{'owner': 'alice', 'text': '', 'shown': False}]}
                # and its project page has neither button nor note
                page = await browser.page(f"{proxies['alice'].url}/projects/a01/{quote(rln, safe='')}")
                await page.wait_for(TABBAR_SHOWN, what="the tab bar of the project page")
                await page.click(QUESTIONS_TAB)
                await page.wait_for("document.querySelector('.question-panel .question-text') !== null", what="the question")
                assert await page.evaluate(BAR) is None
                await page.click(EVALUATION_TAB)
                await page.wait_for("document.querySelector('.evaluation-bar') !== null", what="the Evaluation tab")
                assert await page.evaluate(EVALUATION_HINTS) is None
                # nor does the evaluation of the project say anything of hints
                assert (await h.client.post(f'/api/projects/a01/{quote(rln, safe="")}/eval',
                                            headers={**ALICE, **P.CSRF})).status == 200
                await watch.click(WATCH_ROW)
                taken = await watch.wait_for(HINTS_TAKEN, timeout=20, what="the evaluation of the project")
                assert taken == {'shown': False, 'heading': '', 'note': '', 'rows': []}
                assert page.errors == [] and watch.errors == []
        run(go())


# -- hints that cost points ----------------------------------------------------------------------

COSTLY = {'MOCK_HINT_PENALTIES': '1'}
# what the bar tells of the cost of the hints of the question shown: null without the bar
COST = f"""(() => {{ const button = document.querySelector({HINT_BUTTON!r}); if (!button) {{ return null; }}
  const bar = button.parentElement, cost = bar.querySelector('.hint-cost'), kids = [...bar.children];
  if (!cost) {{ return {{text: null}}; }}
  return {{text: cost.hidden ? '' : cost.textContent,
          between: kids.indexOf(cost) === kids.indexOf(button) + 1
                   && kids.indexOf(cost) < kids.indexOf(bar.querySelector('.hint-error')),
          smaller: parseFloat(getComputedStyle(cost).fontSize) < parseFloat(getComputedStyle(button).fontSize) - 0.5}}; }})()"""
COST_TEXT = f"(({COST}) || {{}}).text"
# an evaluation table: its header, the texts of its rows, the class of a table of many columns, and
# whether it fits in what holds it
TABLE = """((selector) => { const table = document.querySelector(selector);
  if (!table || table.querySelectorAll('tbody tr').length < 2) { return null; }
  const holder = table.parentElement;
  return {header: [...table.querySelectorAll('thead th')].map((th) => th.textContent),
          rows: [...table.querySelectorAll('tbody tr')].map((tr) => [...tr.children].map((td) => td.textContent)),
          many: table.classList.contains('many-columns'),
          fits: table.getBoundingClientRect().right <= holder.getBoundingClientRect().right + 0.5}; })"""
OWN_TABLE = f"{TABLE}('table.evaluation')"
# the number cells of the evaluation table whose text is on more than one line
ON_ONE_LINE = """[...document.querySelectorAll('table.evaluation tbody td.num')].filter((td) => {
  if (!td.textContent) { return false; }
  const range = document.createRange(); range.selectNodeContents(td);
  return new Set([...range.getClientRects()].map((rect) => Math.round(rect.top))).size !== 1; })
  .map((td) => td.textContent)"""
WATCH_TABLE = f"{TABLE}('dialog.watch-detail[open] table.evaluation')"
EVALUATE = '.evaluation-bar button.primary'
# the role of the cells of the row of an element, by its first cell
ROLES_OF = """((label) => { const row = [...document.querySelectorAll('table.evaluation tbody tr')]
    .find((tr) => tr.children[0].textContent === label);
  return [...row.children].map((td) => [...td.classList].filter((c) => c.startsWith('ev-')).join(' ')); })"""

# the Grade without hints column of the Watch page: null under a template without it; else whether
# it is shown, its header and the one before it, its sort, and per project the owner, the grade and
# the mark of the last evaluation, the cell of the column and its tooltip
WATCH_WITHOUT_HINTS = """(() => { const heads = [...document.querySelectorAll('#watch thead th')];
  const at = heads.findIndex((th) => th.dataset.sort === 'grade_without_hints');
  if (at < 0) { return null; }
  const seen = (e) => !e.hidden && getComputedStyle(e).display !== 'none';
  return {shown: seen(heads[at]), title: heads[at].textContent, after: heads[at - 1].textContent,
          sorted: heads[at].getAttribute('aria-sort'),
          aligned: [...document.querySelectorAll('#watch tbody tr[data-rln]')].every((tr) => tr.children.length === heads.length),
          rows: [...document.querySelectorAll('#watch tbody tr[data-rln]')]
            .map((tr) => ({owner: tr.children[2].textContent, grade: tr.children[at - 2].textContent,
                           mark: tr.children[at - 1].textContent, text: tr.children[at].textContent,
                           tip: tr.children[at].title, shown: seen(tr.children[at])}))}; })()"""
WITHOUT_HINTS_HEADER = '#watch th[data-sort="grade_without_hints"]'
# the matrix of the summary of a lab (the dialog of the Watch page): null until it is drawn
SUMMARY = """(() => { const table = document.querySelector('dialog.watch-summary[open] table.matrix');
  if (!table || !table.querySelector('tfoot tr')) { return null; }
  const cells = (tr) => [...tr.children].map((td) => td.textContent);
  return {head: cells(table.querySelector('thead tr')), rows: [...table.querySelectorAll('tbody tr')].map(cells),
          stats: [...table.querySelectorAll('tfoot tr')].map(cells),
          tips: [...table.querySelectorAll('tbody td.without-hints')].map((td) => td.title),
          hints: (table.querySelector('thead th.hints') || {title: null}).title}; })()"""
#: the tooltip of the header of the Hints column, in the table of the Watch page and in the summary
TAKEN_NOW = 'The levels of hints the student has taken, of those the lab offers'
BOB = P.who('bob', 'Bob B', group='INFO1')
EVALUATED_AT_WILL = {'limits': {'start_interval': 0, 'eval_interval': 0}}
OWN_AND_THEIRS = ("-{own}% of the points of this question in a self-evaluation, "
                  "-{theirs}% of the points of this question in an evaluation by the instructor")
FIRST_COST = "Penalty with this hint: " + OWN_AND_THEIRS.format(own=10, theirs=20)
SECOND_COST = ("Penalty with this hint: " + OWN_AND_THEIRS.format(own=20, theirs=50)
               + " (now: " + OWN_AND_THEIRS.format(own=10, theirs=20) + ")")
ALL_TAKEN_COST = "Penalty of the hints taken: " + OWN_AND_THEIRS.format(own=20, theirs=50)
FORM_COST = "Penalty with this hint: -0.5 on the grade of this question"
PART = 'Routing between lan and dmz'


class TestHintsThatCostPoints:
    """The stub lab whose hints cost points: 10 then 20 % of *Default route of m1* (2 points) in
    a self-evaluation, 20 then 50 % in the instructor's; half a point of *Address of m2* (1.5 of
    3) for the hint of the form."""

    def test_the_cost_beside_the_button_and_in_the_evaluation(self, tmp_path):
        async def go():
            async with browsing(tmp_path, ALICE, mock_env=COSTLY) as (h, browser, proxies):
                proxy = proxies['alice']
                rln = await T.start_project(h, ALICE)
                page = await questions_tab(browser, proxy, rln)
                assert await page.evaluate(COST) == {'text': FIRST_COST, 'between': True, 'smaller': True}
                assert await page.evaluate(BAR_PLACE) == PLACED
                # a cost alone asks no question: the hint comes at the click
                await page.click(HINT_BUTTON)
                await page.wait_for(f"({HINTS_SHOWN}).texts.length === 1", what="the first hint")
                assert await page.evaluate(DIALOG) is None and len(hint_posts(proxy)) == 1
                await page.wait_for(f"{COST_TEXT} === {json.dumps(SECOND_COST)} && {ASKABLE}",
                                    what="the cost of the second level and the penalty of the first")
                await page.click(HINT_BUTTON)
                await page.wait_for(f"({HINTS_SHOWN}).texts.length === 2", what="the second hint")
                await page.wait_for(f"{COST_TEXT} === {json.dumps(ALL_TAKEN_COST)}", what="what the hints taken cost")
                assert (await page.evaluate(BAR))['text'] == 'All hints shown'
                # the other question has its own cost
                await page.evaluate("document.querySelectorAll('.question-list button')[1].click() || true")
                await page.wait_for(f"(({BAR}) || {{}}).text === 'Show hint 1 of 1'", what="the bar of the form")
                assert await page.evaluate(COST) == {'text': FORM_COST, 'between': True, 'smaller': True}
                # the self-evaluation: what the hints removed, and the grade that is left
                await page.click(EVALUATION_TAB)
                await page.wait_for(f"document.querySelector({EVALUATE!r}) !== null", what="the Evaluation tab")
                await page.click(EVALUATE)
                table = await page.wait_for(OWN_TABLE, timeout=20, what="the table of the evaluation")
                assert table == {
                    'header': ['Element', 'Grade', 'Hints', 'Final grade', 'Max grade'],
                    'rows': [[PART],
                             ['Default route of m1', '2', '-20%', '1.6', '2'],
                             ['Address of m2', '1.5', '', '1.5', '3'],
                             [f'Total for {PART}', '3.5', '-0.4', '3.1', '5'],
                             [''],
                             ['IPv6 route of m1', '1', '', '1', '1 (Bonus)'],
                             ['Total', '4.5', '-0.4', '4.1', '5'],
                             ['Mark', '', '', '16.4 / 20', '']],
                    'many': False, 'fits': True}
                # the colour of the final grade is its own: the full grade, less a fifth
                roles = await page.evaluate(f"{ROLES_OF}('Default route of m1')")
                assert (roles[1], roles[3]) == ('ev-ok', 'ev-meh')
                assert page.errors == []
        run(go())

    def test_the_watch_page_tells_the_grade_without_hints(self, tmp_path):
        """What the last evaluation of a project would have given without any hint: a column of
        the Watch page after the mark, there as soon as an evaluation tells it, the mark as its
        tooltip, sorted by its header; and a column of the summary of the lab."""
        async def go():
            async with browsing(tmp_path, ALICE, BOB, PROF, mock_env=COSTLY, web=EVALUATED_AT_WILL,
                                host_over={'max_projects': 6}) as (h, browser, proxies):
                rln = await T.start_project(h, ALICE)
                base = f'/api/projects/a01/{quote(rln, safe="")}'
                watch = await browser.page(f"{proxies['prof'].url}/watch")
                found = await watch.wait_for(f"(({WATCH_WITHOUT_HINTS}) || {{rows: []}}).rows.length === 1 && {WATCH_WITHOUT_HINTS}",
                                             what="the project on the Watch page")
                # no evaluation yet: nothing tells the value, the table is the one of before
                assert found == {'shown': False, 'title': 'Grade without hints', 'after': 'Mark', 'sorted': 'none',
                                 'aligned': True,
                                 'rows': [{'owner': 'alice', 'grade': '', 'mark': '', 'text': '', 'tip': '', 'shown': False}]}
                # an evaluation with no hint taken: the lab has hints that cost, the evaluation
                # tells the value, equal to the grade
                assert (await h.client.post(f'{base}/eval', headers={**PROF, **P.CSRF})).status == 200
                found = await watch.wait_for(f"({WATCH_WITHOUT_HINTS}).shown && {WATCH_WITHOUT_HINTS}", timeout=20,
                                             what="the column of the grade without hints")
                assert found['rows'] == [{'owner': 'alice', 'grade': '4.5 / 5', 'mark': '18 / 20', 'text': '4.5 / 5',
                                          'tip': 'Mark without hints: 18 / 20', 'shown': True}]
                assert await watch.evaluate(f"document.querySelector({WITHOUT_HINTS_HEADER!r}).title") == \
                    ('What the last evaluation would have given if the student had taken no hint '
                     '(a lab whose hints cost points)')
                # the two hints of the text question, then an evaluation: half of the two points of
                # its element is removed from the grade; the grade without hints stays
                for level in (1, 2):
                    resp = await h.client.post(f'{base}/hints', json={'question': P.TEXT_HASH, 'level': level},
                                               headers={**ALICE, **P.CSRF})
                    assert resp.status == 200, await resp.text()
                await asyncio.sleep(1.1)                       # one archive name per second
                assert (await h.client.post(f'{base}/eval', headers={**PROF, **P.CSRF})).status == 200
                found = await watch.wait_for(f"({WATCH_WITHOUT_HINTS}).rows[0].grade === '3.5 / 5' && {WATCH_WITHOUT_HINTS}",
                                             timeout=20, what="the evaluation after the hints")
                assert found['rows'] == [{'owner': 'alice', 'grade': '3.5 / 5', 'mark': '14 / 20', 'text': '4.5 / 5',
                                          'tip': 'Mark without hints: 18 / 20', 'shown': True}]
                # a second student, never evaluated: a blank cell; the header sorts, the best first
                # and a project that tells nothing last, then the other way
                await another_second(rln)
                await T.start_project(h, BOB)
                await watch.wait_for(f"({WATCH_WITHOUT_HINTS}).rows.length === 2", timeout=20, what="the second project")
                await watch.click(WITHOUT_HINTS_HEADER)
                found = await watch.evaluate(WATCH_WITHOUT_HINTS)
                assert found['sorted'] == 'descending' and found['aligned'] is True
                assert [(row['owner'], row['text'], row['tip']) for row in found['rows']] == [
                    ('alice', '4.5 / 5', 'Mark without hints: 18 / 20'), ('bob', '', '')]
                await watch.click(WITHOUT_HINTS_HEADER)
                found = await watch.evaluate(WATCH_WITHOUT_HINTS)
                assert found['sorted'] == 'ascending' and [row['owner'] for row in found['rows']] == ['bob', 'alice']
                # the column is there while a project of the pool tells the value, whatever the
                # filter leaves in the table (as the Hints column): it does not come and go while
                # the instructor types
                for text, owners in (('bob', ['bob']), ('', ['bob', 'alice'])):
                    await watch.evaluate(f"(() => {{ const input = document.getElementById('watch-filter'); "
                                         f"input.value = {text!r}; input.dispatchEvent(new Event('input')); return true; }})()")
                    found = await watch.evaluate(WATCH_WITHOUT_HINTS)
                    assert found['shown'] is True and found['aligned'] is True
                    assert [(row['owner'], row['shown']) for row in found['rows']] == [(owner, True) for owner in owners]
                # the summary of the lab: one more column after the mark, then the hints of each
                # project (the lab has three levels: alice took two, bob none)
                await watch.click('#watch tbody tr[data-rln] td.lab')
                summary = await watch.wait_for(SUMMARY, timeout=20, what="the summary of the lab")
                assert summary['head'][:2] == ['Owner', 'Name']
                assert summary['head'][-4:] == ['Total', 'Mark', 'Total without hints', 'Hints']
                rows = {row[0]: row for row in summary['rows']}
                assert rows['alice'][-4:] == ['3.5 / 5', '14 / 20', '4.5 / 5', '2 / 3']
                assert rows['bob'][-4:] == ['', '', '', '0 / 3']
                assert sorted(summary['tips']) == ['', 'Mark without hints: 18 / 20']
                assert [row[-4:] for row in summary['stats']] == [['5', '20', '5', '3'], ['3.5', '14', '4.5', '1'],
                                                                  ['', '', '', '']]
                assert watch.errors == []
        run(go())

    def test_no_such_column_for_a_lab_whose_hints_are_free(self, tmp_path):
        """A lab with hints that cost nothing: its evaluations tell no grade without hints, the
        Watch page and the summary of the lab are those of before, hints taken or not."""
        async def go():
            async with browsing(tmp_path, ALICE, PROF, web=EVALUATED_AT_WILL) as (h, browser, proxies):
                rln = await T.start_project(h, ALICE)
                base = f'/api/projects/a01/{quote(rln, safe="")}'
                resp = await h.client.post(f'{base}/hints', json={'question': P.TEXT_HASH, 'level': 1},
                                           headers={**ALICE, **P.CSRF})
                assert resp.status == 200, await resp.text()
                assert (await h.client.post(f'{base}/eval', headers={**PROF, **P.CSRF})).status == 200
                watch = await browser.page(f"{proxies['prof'].url}/watch")
                found = await watch.wait_for(f"((({WATCH_WITHOUT_HINTS}) || {{rows: []}}).rows[0] || {{}}).grade === '4.5 / 5'"
                                             f" && {WATCH_WITHOUT_HINTS}", timeout=20, what="the evaluated project")
                assert found == {'shown': False, 'title': 'Grade without hints', 'after': 'Mark', 'sorted': 'none',
                                 'aligned': True,
                                 'rows': [{'owner': 'alice', 'grade': '4.5 / 5', 'mark': '18 / 20', 'text': '', 'tip': '',
                                           'shown': False}]}
                await watch.click('#watch tbody tr[data-rln] td.lab')
                summary = await watch.wait_for(SUMMARY, timeout=20, what="the summary of the lab")
                # (the lab has hints: its summary tells those the student has taken, and no more)
                assert summary['head'][-3:] == ['Total', 'Mark', 'Hints'] and summary['tips'] == []
                assert summary['rows'][0][-3:] == ['4.5 / 5', '18 / 20', '1 / 3']
                assert len(summary['stats'][0]) == len(summary['rows'][0]) - 1
                assert watch.errors == []
        run(go())

    def test_a_lab_whose_hints_are_free_tells_no_cost(self, tmp_path):
        async def go():
            async with browsing(tmp_path, ALICE) as (h, browser, proxies):
                rln = await T.start_project(h, ALICE)
                page = await questions_tab(browser, proxies['alice'], rln)
                assert await page.evaluate(COST) == {'text': '', 'between': True, 'smaller': True}
                await page.click(HINT_BUTTON)
                await page.wait_for(f"({HINTS_SHOWN}).texts.length === 1 && {ASKABLE}", what="the first hint")
                assert await page.evaluate(COST_TEXT) == ''
                await page.click(EVALUATION_TAB)
                await page.wait_for(f"document.querySelector({EVALUATE!r}) !== null", what="the Evaluation tab")
                await page.click(EVALUATE)
                table = await page.wait_for(OWN_TABLE, timeout=20, what="the table of the evaluation")
                assert table['header'] == ['Element', 'Grade', 'Max grade']
                assert table['rows'][1] == ['Default route of m1', '2', '2'] and table['rows'][-1] == ['Mark', '18.0 / 20', '']
        run(go())

    def test_the_question_of_a_lab_that_says_something_tells_the_cost_too(self, tmp_path):
        async def go():
            env = {**COSTLY, 'MOCK_HINTS_TEXT': '1'}
            async with browsing(tmp_path, ALICE, mock_env=env) as (h, browser, proxies):
                proxy = proxies['alice']
                rln = await T.start_project(h, ALICE)
                page = await questions_tab(browser, proxy, rln)
                await page.click(HINT_BUTTON)
                await page.wait_for(DIALOG, what="the question before the hint")
                told = await page.evaluate(
                    "(() => { const d = document.querySelector('dialog.hint-dialog'); "
                    "const costs = [...d.querySelectorAll('.hint-cost')]; "
                    "return {costs: costs.map((c) => c.textContent), in_the_text: costs.every((c) => !!c.closest('.hints-text')), "
                    "markup: costs.map((c) => c.children.length)}; })()")
                assert told == {'costs': [FIRST_COST], 'in_the_text': True, 'markup': [0]}
                assert hint_posts(proxy) == []
                await page.click('dialog.hint-dialog .hint-show')
                await page.wait_for(f"({HINTS_SHOWN}).texts.length === 1 && {ASKABLE}", what="the first hint")
                await page.click(HINT_BUTTON)
                await page.wait_for(DIALOG, what="the question before the second hint")
                assert await page.evaluate("document.querySelector('dialog.hint-dialog .hint-cost').textContent") == SECOND_COST
                await page.click('dialog.hint-dialog .hint-cancel')
                assert page.errors == []
        run(go())

    def test_the_instructor_reads_the_penalties_of_their_evaluations(self, tmp_path):
        """The evaluation of a project in the dialog of the Watch page: the last archived one,
        with the penalties of an evaluation by the instructor."""
        async def go():
            async with browsing(tmp_path, ALICE, PROF, mock_env=COSTLY) as (h, browser, proxies):
                rln = await T.start_project(h, ALICE)
                base = f'/api/projects/a01/{quote(rln, safe="")}'
                for level in (1, 2):
                    resp = await h.client.post(f'{base}/hints', json={'question': P.TEXT_HASH, 'level': level},
                                               headers={**ALICE, **P.CSRF})
                    assert resp.status == 200, await resp.text()
                assert (await h.client.post(f'{base}/eval', headers={**ALICE, **P.CSRF})).status == 200
                watch = await browser.page(f"{proxies['prof'].url}/watch")
                await watch.wait_for(f"(({WATCH_HINTS}) || {{cells: []}}).cells.length === 1", what="the project")
                await watch.click(WATCH_ROW)
                table = await watch.wait_for(WATCH_TABLE, timeout=20, what="the evaluation of the project")
                assert table == {
                    'header': ['Element', 'Grade', 'Hints', 'Final grade', 'Max grade'],
                    'rows': [[PART],
                             ['Default route of m1', '2', '-50%', '1', '2'],
                             ['Address of m2', '1.5', '', '1.5', '3'],
                             [f'Total for {PART}', '3.5', '-1', '2.5', '5'],
                             [''],
                             ['IPv6 route of m1', '1', '', '1', '1 (Bonus)'],
                             ['Total', '4.5', '-1', '3.5', '5'],
                             # (the maximum mark of an archive is a float: "20.0", as without penalties)
                             ['Mark', '', '', '14.0 / 20.0', '']],
                    'many': False, 'fits': True}
                assert watch.errors == []
        run(go())

    def test_the_nine_columns_of_a_debug_project(self, tmp_path):
        """An instructor's debug project: the grade, the penalty and the final grade of each
        kind of evaluation, in a table that still fits in the tab."""
        async def go():
            async with browsing(tmp_path, PROF, mock_env=COSTLY) as (h, browser, proxies):
                rln = await T.start_project(h, PROF, debug_project=True)
                page = await questions_tab(browser, proxies['prof'], rln)
                assert await page.evaluate(COST_TEXT) == FIRST_COST
                await page.click(HINT_BUTTON)
                await page.wait_for(f"{COST_TEXT} === {json.dumps(SECOND_COST)}", what="the cost of the second level")
                await page.click(EVALUATION_TAB)
                await page.wait_for(f"document.querySelector({EVALUATE!r}) !== null", what="the Evaluation tab")
                await page.click(EVALUATE)
                table = await page.wait_for(OWN_TABLE, timeout=20, what="the table of the evaluation")
                assert table['header'] == ['Element', 'Scope', 'self Grade', 'self Hints', 'self Final',
                                           'exo Grade', 'exo Hints', 'exo Final', 'Max grade']
                assert (table['many'], table['fits']) == (True, True)
                rows = {row[0]: row for row in table['rows']}
                assert rows['Default route of m1'] == ['Default route of m1', 'both', '2', '-10%', '1.8', '2', '-20%', '1.6', '2']
                assert rows['Address of m2'] == ['Address of m2', 'both', '1.5', '', '1.5', '1.5', '', '1.5', '3']
                assert rows['Total (self)'] == ['Total (self)', '', '4.5', '-0.2', '4.3', '', '', '', '5']
                assert rows['Total (exo)'] == ['Total (exo)', '', '', '', '', '4.5', '-0.4', '4.1', '5']
                # the six columns of the grades and of the hints are narrower than the 90 px of a
                # table of three or five columns, and as wide as each other but for the one that
                # holds the mark, which is as wide as the mark needs: no number is on two lines
                assert rows['Mark'] == ['Mark', '', '', '', '17.2 / 20', '', '', '', '']
                widths = await page.evaluate(
                    "[...document.querySelector('table.evaluation tbody tr:nth-child(2)').children]"
                    ".slice(2, 8).map((td) => Math.round(td.getBoundingClientRect().width))")
                assert len(widths) == 6 and max(widths) < 90
                assert len(set(widths[:2] + widths[3:])) == 1 and widths[2] >= widths[0]
                assert await page.evaluate(ON_ONE_LINE) == []
                assert page.errors == []
        run(go())


# -- a lab that wrote the text shown beside the button of its hints --------------------------------

WORDED = {**COSTLY, 'MOCK_HINT_MESSAGES': '1'}
FIRST_MESSAGE = "Before you take this hint: " + OWN_AND_THEIRS.format(own=10, theirs=20) + "."
SECOND_MESSAGE = ("Hint 2 of 2: " + OWN_AND_THEIRS.format(own=20, theirs=50) + ". Until now: "
                  + OWN_AND_THEIRS.format(own=10, theirs=20) + ".")
FORM_MESSAGE = "Penalty of this hint, in points: 0.5."


class TestTheMessageOfTheLab:
    """The stub lab that wrote its messages (``MOCK_HINT_MESSAGES``): two for the hints of its
    text question, one that its form question gives itself."""

    def test_the_message_of_each_level_beside_the_button(self, tmp_path):
        async def go():
            async with browsing(tmp_path, ALICE, mock_env=WORDED) as (h, browser, proxies):
                proxy = proxies['alice']
                rln = await T.start_project(h, ALICE)
                page = await questions_tab(browser, proxy, rln)
                # where the cost of a lab without messages is, drawn the same way
                assert await page.evaluate(COST) == {'text': FIRST_MESSAGE, 'between': True, 'smaller': True}
                assert await page.evaluate(BAR_PLACE) == PLACED
                # a message alone asks no question: the hint comes at the click
                await page.click(HINT_BUTTON)
                await page.wait_for(f"({HINTS_SHOWN}).texts.length === 1", what="the first hint")
                assert await page.evaluate(DIALOG) is None and len(hint_posts(proxy)) == 1
                await page.wait_for(f"{COST_TEXT} === {json.dumps(SECOND_MESSAGE)} && {ASKABLE}",
                                    what="the message of the second level")
                await page.click(HINT_BUTTON)
                await page.wait_for(f"({HINTS_SHOWN}).texts.length === 2", what="the second hint")
                # every level taken: the sentence of a lab without messages
                await page.wait_for(f"{COST_TEXT} === {json.dumps(ALL_TAKEN_COST)}", what="what the hints taken cost")
                # the other question has its own message
                await page.evaluate("document.querySelectorAll('.question-list button')[1].click() || true")
                await page.wait_for(f"(({BAR}) || {{}}).text === 'Show hint 1 of 1'", what="the bar of the form")
                assert await page.evaluate(COST) == {'text': FORM_MESSAGE, 'between': True, 'smaller': True}
                # the browser was sent the sentences: no message of the lab as its file holds them
                assert proxy.received(FORM_MESSAGE)                     # (the proxy does keep the answers)
                # (the modules of the pages have placeholders of their own: what tells of the project)
                for raw in ('hint_messages', '{cost}', '{now}', '{penalty}', '{levels}', 'Avant de prendre'):
                    assert [path for path in proxy.received(raw) if not path.startswith('/static/')] == [], raw
                assert page.errors == []
        run(go())

    def test_the_question_of_a_lab_that_says_something_tells_the_message(self, tmp_path):
        async def go():
            async with browsing(tmp_path, ALICE, mock_env={**WORDED, 'MOCK_HINTS_TEXT': '1'}) as (h, browser, proxies):
                proxy = proxies['alice']
                rln = await T.start_project(h, ALICE)
                page = await questions_tab(browser, proxy, rln)
                await page.click(HINT_BUTTON)
                await page.wait_for(DIALOG, what="the question before the hint")
                told = await page.evaluate(
                    "(() => { const d = document.querySelector('dialog.hint-dialog'); "
                    "const costs = [...d.querySelectorAll('.hint-cost')]; "
                    "return {costs: costs.map((c) => c.textContent), markup: costs.map((c) => c.children.length)}; })()")
                assert told == {'costs': [FIRST_MESSAGE], 'markup': [0]}
                assert hint_posts(proxy) == []
                await page.click('dialog.hint-dialog .hint-cancel')
                assert page.errors == []
        run(go())
