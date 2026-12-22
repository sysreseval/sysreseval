"""The hints of a lab on the project page, as a browser lives them: a headless Chrome
(``web_browser.py``; skipped without Google Chrome / Chromium, ``SRE_TEST_CHROME`` names one) on
the real pages of ``web/`` served by the portal of test_web_portal.py (proxy mode behind an
identity proxy, a real agent on the fake ``sre`` whose stub lab has hints: ``MOCK_HINTS``).  Above
the text of a question that has hints a button shows them one level at a time, in the colours of a
hint; the browser is not sent the text of a level before its student takes it; a lab that says
what its hints cost is asked about first; the Evaluation tab tells what was taken; an instructor
reads the hints taken and takes none, and the Watch page counts them."""
import asyncio
import contextlib
import json
import re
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
async def browsing(tmp_path, *identities, mock_env=None):
    """The harness (proxy mode, the real web directory, the fake ``sre`` with hints and
    *mock_env*), one identity proxy per identity, keeping what the portal answers, and the
    browser: ``(h, browser, {login: proxy})``."""
    h = P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER, mock_env={'MOCK_HINTS': '1', **(mock_env or {})})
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


async def questions_tab(browser, proxy, rln):
    """A page of the project, on its Questions tab (the first question shown: the text one)."""
    page = await browser.page(f'{proxy.url}/projects/a01/{quote(rln, safe="")}')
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
