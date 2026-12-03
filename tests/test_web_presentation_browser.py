"""The presenter's mouse pointer and selection on a spectator's page, as a browser lives them: a
headless Chrome (``web_browser.py``; skipped without Google Chrome / Chromium, ``SRE_TEST_CHROME``
names one, and without the vendored xterm.js of ``make xterm``) on the real pages of ``web/``
served by the portal of test_web_portal.py (proxy mode behind an identity proxy, a real agent on
the fake ``sre``, whose ``connect`` is a /bin/sh on a pty).  An instructor presents a project to
a student, each page in a window of its own (two computers: a hidden tab draws no xterm row):
the arrow labelled with the instructor's name follows their mouse over the Informations text on
the student's page, the text they select there is highlighted on the student's page; in a
floating terminal the student's read-only terminal has the instructor's grid, the arrow points at
the same cell and the text selected is selected on the same row; the pointer goes when the mouse
leaves the panes, the selection when the instructor clicks.

And an instructor of the audience, who is not kept under the presentation as a student is: the
Leave button of the presented page gives their own page back, a notice bar brings the
presentation back, in every tab of their browser, while the student stays covered."""
import asyncio
import json
from urllib.parse import quote

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_portal as P                                   # noqa: E402  (who, CSRF)
import test_web_presentation as T                             # noqa: E402  (start_project, present)
from test_web_terminal_browser import (browsing, project_page, point_in, type_command, until, no_errors,   # noqa: E402
                                       WINDOW_STATUS, WINDOW_TEXT, SHELL_WAIT, PROF, ALICE, CHROME, XTERM)

pytestmark = [pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)"),
              pytest.mark.skipif(not XTERM.is_file(), reason="xterm.js is not vendored: run `make xterm`")]
run = T.run

PARAGRAPH = '#panes .pane:not([hidden]) .content p'       # the paragraph of the mock lab's Informations text
SPECTATOR_DOC = "document.querySelector('#presentation-overlay iframe').contentDocument"
PRESENTED_PAGE_SHOWN = (f"(() => {{ const f = document.querySelector('#presentation-overlay iframe'); const d = f && {SPECTATOR_DOC}; "
                        f"return Boolean(d && d.querySelectorAll('#tabbar [role=tab]').length > 0); }})()")
OUTPUT = 'sel1ect'                                         # what the command typed in the terminal prints
PROF2 = P.who('prof2', 'Pr. Two', groups=P.TEACHERS)      # a second instructor: followed, or in an audience
OVERLAY = "Boolean(document.getElementById('presentation-overlay'))"
# the Leave button of the presented page: true when shown, false when hidden, null without one
LEAVE = (f"(() => {{ const f = document.querySelector('#presentation-overlay iframe'); const d = f && {SPECTATOR_DOC}; "
         f"const b = d && d.getElementById('leave-presentation'); return b ? !b.hidden : null; }})()")
LEFT = "window.localStorage.getItem('sreweb.presentation.left')"


def notice_of(element_id: str) -> str:
    """A notice bar of an instructor's page (base.html): ``{hidden, text, href}``, null without one."""
    return (f"(() => {{ const n = document.getElementById({element_id!r}); if (!n) {{ return null; }} "
            f"const a = n.querySelector('a'); "
            f"return {{hidden: n.hidden, text: n.querySelector('.text').textContent, href: a ? a.getAttribute('href') : null}}; }})()")


def notice_shown(element_id: str, path: str) -> str:
    """The notice bar shown on the page at *path* (its state, else null)."""
    return (f"(() => {{ const n = {notice_of(element_id)}; "
            f"return window.location.pathname === {path!r} && n && !n.hidden ? n : null; }})()")


def rect_of(selector: str) -> str:
    return (f"(() => {{ const e = document.querySelector({selector!r}); if (!e) {{ return null; }} "
            f"const r = e.getBoundingClientRect(); "
            f"return {{left: r.left, top: r.top, right: r.right, bottom: r.bottom, width: r.width, height: r.height}}; }})()")


def terminal_state(document: str, selector: str) -> str:
    """The terminal box at *selector* of *document* (a JavaScript expression): the number of rows
    of its grid, the rect of the row showing OUTPUT, the rects of the selection xterm draws, its
    non-empty rows (for the message of a failed wait), whether it has the keyboard focus, and the
    tip of the presenter's pointer of that document when it is shown."""
    return f"""(() => {{ const d = {document}; const box = d && d.querySelector({selector!r}); if (!box) {{ return null; }}
  const rect = (e) => {{ const r = e.getBoundingClientRect(); return {{left: r.left, top: r.top, width: r.width, height: r.height}}; }};
  const rows = [...box.querySelectorAll('.xterm-rows > div')];
  const output = rows.find((r) => r.textContent.includes({OUTPUT!r}));
  const pointer = d.getElementById('presenter-pointer');
  return {{rows: rows.length, row: output ? rect(output) : null,
          selection: [...box.querySelectorAll('.xterm-selection div')].map(rect).filter((r) => r.height > 0),
          text: rows.map((r, i) => i + ':' + r.textContent.trimEnd()).filter((t) => !t.endsWith(':')),
          focus: Boolean(box.querySelector('.xterm.focus')),
          pointer: pointer && !pointer.hidden ? {{x: pointer.getBoundingClientRect().left, y: pointer.getBoundingClientRect().top}} : null}};
}})()"""


PRESENTER_TERMINAL = terminal_state('document', '.terminal-window')
SPECTATOR_TERMINAL = terminal_state(SPECTATOR_DOC, '.terminal-window.readonly')
# the presenter's pointer on the student's page (its tip is the top-left corner of the element),
# the paragraph of the Informations text there, and the text highlighted as the presenter's
# selection ('' without one)
SPECTATOR_POINTER = f"""(() => {{ const d = {SPECTATOR_DOC}; if (!d) {{ return null; }}
  const p = d.getElementById('presenter-pointer'); if (!p) {{ return null; }}
  const r = p.getBoundingClientRect(); const para = d.querySelector({PARAGRAPH!r});
  const pr = para ? para.getBoundingClientRect() : null;
  return {{hidden: p.hidden, x: r.left, y: r.top, label: (p.querySelector('.label') || {{textContent: ''}}).textContent,
          para: pr ? {{left: pr.left, top: pr.top, right: pr.right, bottom: pr.bottom}} : null}}; }})()"""
SPECTATOR_HIGHLIGHT = f"""(() => {{ const d = {SPECTATOR_DOC}; if (!d) {{ return null; }} const w = d.defaultView;
  if (w.CSS && w.CSS.highlights) {{ const h = w.CSS.highlights.get('presenter-selection');
    return h ? [...h].map((r) => r.toString()).join('|') : ''; }}
  return d.getSelection().toString(); }})()"""


class TestPresenterPointerAndSelection:
    def test_pointer_and_selection_follow_the_presenter(self, tmp_path):
        async def scenario():
            async with browsing(tmp_path, PROF, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, PROF)
                await T.present(h, PROF, rln, ['alice'])              # before the page loads: resume()
                prof = await project_page(browser, urls['prof'], rln)
                alice = await browser.page(f"{urls['alice']}/projects", new_window=True)
                await alice.wait_for(PRESENTED_PAGE_SHOWN, timeout=15.0, what="the presented page on the student's page")
                visible = "document.visibilityState === 'visible'"
                assert await prof.evaluate(visible) and await alice.evaluate(visible)

                async def terminals():
                    return f"the presenter's terminal {await prof.evaluate(PRESENTER_TERMINAL)}, " \
                           f"the student's {await alice.evaluate(SPECTATOR_TERMINAL)}"

                # the pointer over a paragraph of the Informations text: the arrow with the name, on
                # the same paragraph of the student's page
                await prof.click('#tabbar [data-tab="informations"]')
                at = await prof.wait_for(point_in(PARAGRAPH), what="a visible point of the Informations paragraph")
                await prof.hover(at['x'], at['y'])

                async def pointed():
                    seen = await alice.evaluate(SPECTATOR_POINTER)
                    if not seen or seen['hidden'] or not seen['para']:
                        return None
                    para = seen['para']
                    inside = para['left'] - 4 <= seen['x'] <= para['right'] + 4 and para['top'] - 4 <= seen['y'] <= para['bottom'] + 4
                    return seen if inside else None
                seen = await until(pointed, 10.0, "the presenter's pointer over the paragraph on the student's page")
                assert seen['label'] == 'Pr. Of', seen
                # the text selected in the paragraph (a drag over its first line): highlighted on the
                # student's page, the same text
                r = await prof.evaluate(rect_of(PARAGRAPH))
                y = r['top'] + min(r['height'] / 4, 8)
                await prof.drag(r['left'] + 2, y, r['left'] + r['width'] / 2, y)
                expected = await prof.wait_for("document.getSelection().toString()", what="a selection on the presenter's page")
                assert expected.strip(), expected

                async def highlighted():
                    return await alice.evaluate(SPECTATOR_HIGHLIGHT) == expected
                await until(highlighted, 10.0, f"the highlight of {expected!r} on the student's page")
                # a floating terminal: the student's read-only one has the same grid (the pty has the
                # size of the presenter's terminal)
                await prof.click('#tabbar [data-tab="machines"]')
                await prof.click('.machines button.connect')
                await prof.wait_for(f"{WINDOW_STATUS} === 'Connected.'", timeout=SHELL_WAIT, what="the presenter's terminal")
                await type_command(prof, '.terminal-window .xterm-screen', WINDOW_TEXT, 'echo sel$((1))ect', OUTPUT)

                async def same_grid():
                    a, b = await alice.evaluate(SPECTATOR_TERMINAL), await prof.evaluate(PRESENTER_TERMINAL)
                    return a is not None and b is not None and a['row'] is not None and a['rows'] == b['rows']
                try:
                    await until(same_grid, SHELL_WAIT, "the grid of the presenter's terminal on the student's page")
                except AssertionError as e:
                    raise AssertionError(f"{e}; {await terminals()}") from None
                # the pointer over the output row: on the same row and column of the student's terminal
                row = (await prof.evaluate(PRESENTER_TERMINAL))['row']
                ry = row['top'] + row['height'] / 2
                fx = 0.04                                             # of the row's width: within its first cells
                await prof.hover(row['left'] + row['width'] * fx, ry)

                async def pointed_in_terminal():
                    seen = await alice.evaluate(SPECTATOR_TERMINAL)
                    if not seen or not seen['row'] or not seen['pointer']:
                        return None
                    r, p = seen['row'], seen['pointer']
                    on_row = r['top'] - 2 <= p['y'] <= r['top'] + r['height'] + 2
                    return seen if on_row and abs((p['x'] - r['left']) / r['width'] - fx) <= 0.02 else None
                try:
                    await until(pointed_in_terminal, 10.0, "the pointer on the output row of the student's terminal")
                except AssertionError as e:
                    raise AssertionError(f"{e}; {await terminals()}") from None
                # the text selected on the output row: selected on the same row of the student's
                # terminal, in the colour of an unfocused terminal; the page's highlight gone
                await prof.drag(row['left'] + 1, ry, row['left'] + row['width'] * 0.3, ry)
                await prof.wait_for("document.querySelectorAll('.terminal-window .xterm-selection div').length > 0",
                                    what="a selection in the presenter's terminal")

                async def mirrored():
                    seen = await alice.evaluate(SPECTATOR_TERMINAL)
                    if not seen or not seen['selection'] or not seen['row']:
                        return None
                    return seen if abs(seen['selection'][0]['top'] - seen['row']['top']) <= 2 else None
                try:
                    seen = await until(mirrored, SHELL_WAIT, "the selection on the output row of the student's terminal")
                except AssertionError as e:
                    raise AssertionError(f"{e}; {await terminals()}") from None
                assert seen['focus'] is False, seen
                assert await alice.evaluate(SPECTATOR_HIGHLIGHT) == ''        # the latest selection wins
                # the mouse away from the panes: the pointer hidden; a click in the terminal: the
                # selection gone
                title = await prof.evaluate(rect_of('#project-title'))
                await prof.hover(title['left'] + 5, title['top'] + title['height'] / 2)

                async def hidden():
                    seen = await alice.evaluate(SPECTATOR_POINTER)
                    return seen is not None and seen['hidden']
                await until(hidden, 10.0, "the pointer hidden on the student's page")
                await prof.click_at(row['left'] + row['width'] * 0.6, ry)

                async def cleared():
                    seen = await alice.evaluate(SPECTATOR_TERMINAL)
                    return seen is not None and not seen['selection']
                await until(cleared, 10.0, "the selection gone from the student's terminal")
                no_errors(prof)
                no_errors(alice)
        run(scenario())


class TestInstructorInTheAudience:
    def test_an_instructor_may_leave_and_come_back(self, tmp_path):
        async def scenario():
            async with browsing(tmp_path, PROF, PROF2, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, PROF)
                pid = (await T.present(h, PROF, rln, ['alice', 'prof2']))['id']     # before the page loads: resume()
                prof = await project_page(browser, urls['prof'], rln)
                two = await browser.page(f"{urls['prof2']}/watch", new_window=True)
                alice = await browser.page(f"{urls['alice']}/projects", new_window=True)
                notice = notice_of('presentation-notice')

                async def watching(n: int):
                    resp = await h.client.get(f'/api/presentations/{pid}', headers=PROF)
                    return (await resp.json())['connected'] == n

                # both are covered by the presented project; the Leave button is the instructor's
                await two.wait_for(PRESENTED_PAGE_SHOWN, timeout=15.0, what="the presented page on the instructor's page")
                await alice.wait_for(PRESENTED_PAGE_SHOWN, timeout=15.0, what="the presented page on the student's page")
                await two.wait_for(f"{LEAVE} === true", what="the Leave button of the presented page of an instructor")
                assert await alice.evaluate(LEAVE) is None and await alice.evaluate(notice) is None
                assert (await two.evaluate(notice))['hidden'] and await two.evaluate(LEFT) is None
                await until(lambda: watching(2), 10.0, "two spectators watching")
                # they leave: their own page is back, the notice names the presenter
                await two.evaluate(f"{SPECTATOR_DOC}.getElementById('leave-presentation').click()")
                seen = await two.wait_for(notice_shown('presentation-notice', '/watch'), what="the notice of the presentation")
                assert 'Pr. Of' in seen['text'] and not await two.evaluate(OVERLAY), seen
                assert not await two.evaluate("document.body.classList.contains('has-presentation')")
                assert await two.evaluate(LEFT) == pid
                await until(lambda: watching(1), 10.0, "the student alone watching")
                # free to go elsewhere: another page is not covered, and shows the notice too
                await two.goto(f"{urls['prof2']}/projects")
                await two.wait_for(notice_shown('presentation-notice', '/projects'), what="the notice on another page")
                await asyncio.sleep(1.0)
                assert not await two.evaluate(OVERLAY) and await two.evaluate("window.location.pathname") == '/projects'
                # a page opened in another tab meanwhile: told of the presentation, left there too
                other = await browser.page(f"{urls['prof2']}/open", new_window=True)
                await other.wait_for(notice_shown('presentation-notice', '/open'), what="the notice in another tab")
                assert not await other.evaluate(OVERLAY)
                # they come back: the presentation again, in both tabs
                await two.click('#presentation-notice button')
                await two.wait_for(PRESENTED_PAGE_SHOWN, timeout=15.0, what="the presented page again")
                await other.wait_for(PRESENTED_PAGE_SHOWN, timeout=15.0, what="the presented page in the other tab")
                assert (await two.evaluate(notice))['hidden'] and await two.evaluate(LEFT) is None
                # ... and leave again, from the other tab: both tabs are free
                await other.wait_for(f"{LEAVE} === true", what="the Leave button in the other tab")
                await other.evaluate(f"{SPECTATOR_DOC}.getElementById('leave-presentation').click()")
                await other.wait_for(notice_shown('presentation-notice', '/open'), what="the notice back in the other tab")
                await two.wait_for(notice_shown('presentation-notice', '/projects'), what="the notice back in the first tab")
                assert not await two.evaluate(OVERLAY) and not await other.evaluate(OVERLAY)
                # the student never left
                assert await alice.evaluate(PRESENTED_PAGE_SHOWN) and await alice.evaluate(LEAVE) is None
                # the presentation ends: the notices go, the student's page is back
                resp = await h.client.delete(f'/api/presentations/{pid}', headers={**PROF, **P.CSRF})
                assert resp.status == 200, await resp.text()
                gone = f"(() => {{ const n = {notice}; return Boolean(n && n.hidden) && !{OVERLAY}; }})()"
                await two.wait_for(gone, what="the notice gone with the presentation")
                await other.wait_for(gone, what="the notice gone in the other tab")
                await alice.wait_for(f"!{OVERLAY}", what="the student's page uncovered")
                assert await two.evaluate(LEFT) is None                   # nothing kept of a presentation over
                for page in (prof, two, other, alice):
                    no_errors(page)
        run(scenario())


# -- a debug project presented to a student ------------------------------------------------------

def on_student_page(body: str) -> str:
    """*body* (a JavaScript expression of ``d``, the document of the presented page) on the page
    of a student under a presentation; null while the presented page is not there."""
    return (f"(() => {{ const f = document.querySelector('#presentation-overlay iframe'); const d = f && f.contentDocument; "
            f"return d ? {body} : null; }})()")


def of_document(d: str) -> dict:
    """What a project page shows, as expressions of its document *d*: the ids of its tab bar, the
    tab shown, the names of its Machines table, its floating terminals as [title, status]."""
    return {
        'tabs': f"[...{d}.querySelectorAll('#tabbar [role=tab]')].map((b) => b.dataset.tab)",
        'tab': f"(({d}.querySelector('#tabbar [role=tab][aria-selected=\"true\"]') || {{dataset: {{}}}}).dataset.tab || '')",
        'machines': f"[...{d}.querySelectorAll('.machines tbody tr td:first-child')].map((c) => c.textContent)",
        'windows': (f"[...{d}.querySelectorAll('.terminal-window')].map((w) => ["
                    f"(w.querySelector('.terminal-window-title .title') || {{textContent: ''}}).textContent, "
                    f"(w.querySelector('.status span') || {{textContent: ''}}).textContent])"),
    }


PRESENTER = of_document('document')
STUDENT = {key: on_student_page(expression) for key, expression in of_document('d').items()}
# the presenter's pointer on the student's page and the Machines button of the student's tab bar
STUDENT_POINTER = on_student_page("""(() => { const p = d.getElementById('presenter-pointer');
  const b = d.querySelector('#tabbar [data-tab="machines"]'); if (!p || !b) { return null; }
  const r = p.getBoundingClientRect(), br = b.getBoundingClientRect();
  return {hidden: p.hidden, x: r.left, y: r.top, button: {left: br.left, top: br.top, right: br.right, bottom: br.bottom}}; })()""")


class TestDebugProject:
    """A debug project shows its instructor the hidden machines of the lab.  Presented to a
    student, it shows them none: their page has no Full Schema nor Log tab and stays where it was
    while the presenter is on one, its Machines table has no row for the hidden machine, the
    presenter's terminal on it gives no window there (one on another machine does), and the
    presenter's pointer over a button of the tab bar is on the button of the same tab, the two
    bars not having the same buttons."""

    def test_a_student_never_gets_the_hidden_machine(self, tmp_path):
        async def scenario():
            async with browsing(tmp_path, PROF, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, PROF, debug_project=True)
                pid = (await T.present(h, PROF, rln, ['alice']))['id']
                prof = await project_page(browser, urls['prof'], rln)
                alice = await browser.page(f"{urls['alice']}/projects", new_window=True)
                await alice.wait_for(PRESENTED_PAGE_SHOWN, timeout=15.0, what="the presented page on the student's page")

                async def view() -> dict:
                    return (await (await h.client.get(f'/api/presentations/{pid}', headers=PROF)).json()).get('view') or {}

                async def published(tab: str):
                    return (await view()).get('tab') == tab

                # the tab bars: the student's has neither Full Schema nor Log, nor the Data tab
                tabs = await prof.evaluate(PRESENTER['tabs'])
                assert {'full_schema', 'log', 'data'} <= set(tabs), tabs
                assert await alice.evaluate(STUDENT['tabs']) == [t for t in tabs if t not in ('full_schema', 'log', 'data')]
                # the Machines tab: no row for the hidden machine on the student's page
                await prof.click('#tabbar [data-tab="machines"]')
                await alice.wait_for(f"{STUDENT['tab']} === 'machines'", what="the Machines tab on the student's page")
                assert await prof.evaluate(PRESENTER['machines']) == ['m1', 'm2', 'probe']
                assert await alice.evaluate(STUDENT['machines']) == ['m1', 'm2']
                # the pointer over the Machines button: on the Machines button of the student's bar,
                # which is not at the same place there (no Full Schema button before it)
                button = await prof.evaluate(rect_of('#tabbar [data-tab="machines"]'))
                await prof.hover(button['left'] + button['width'] / 2, button['top'] + button['height'] / 2)

                async def on_the_button():
                    seen = await alice.evaluate(STUDENT_POINTER)
                    if not seen or seen['hidden']:
                        return None
                    b = seen['button']
                    return seen if b['left'] <= seen['x'] <= b['right'] and b['top'] <= seen['y'] <= b['bottom'] else None
                await until(on_the_button, 10.0, "the presenter's pointer on the Machines button of the student's page")
                # the presenter goes to the Full Schema, then to the Log and to the Data: the student's
                # page stays where it was, and the pointer, over a button the student has not, is gone
                for tab in ('full_schema', 'log', 'data'):
                    await prof.click(f'#tabbar [data-tab="{tab}"]')
                    button = await prof.evaluate(rect_of(f'#tabbar [data-tab="{tab}"]'))
                    await prof.hover(button['left'] + button['width'] / 2, button['top'] + button['height'] / 2)
                    await until(lambda tab=tab: published(tab), 10.0, f"the tab {tab} in the presenter's view")
                    await alice.wait_for(on_student_page("d.getElementById('presenter-pointer').hidden"),
                                         what=f"no pointer on the student's page over the {tab} button")
                    for _ in range(4):
                        assert await alice.evaluate(STUDENT['tab']) == 'machines'
                        await asyncio.sleep(0.25)
                # a terminal on the hidden machine, then one on m1: the student gets the second alone
                await prof.click('#tabbar [data-tab="machines"]')
                await prof.click('.machines tbody tr:nth-child(3) button.connect')

                async def presenter_windows(n: int):
                    seen = await prof.evaluate(PRESENTER['windows'])
                    return seen if len(seen) == n and all(status == 'Connected.' for _, status in seen) else None
                assert [title for title, _ in await until(lambda: presenter_windows(1), SHELL_WAIT,
                                                          "the presenter's terminal on the hidden machine")] == ['probe']
                # the pointer back on the Machines button, then in the terminal of probe: gone again
                # on the student's page, which has no such terminal
                button = await prof.evaluate(rect_of('#tabbar [data-tab="machines"]'))
                await prof.hover(button['left'] + button['width'] / 2, button['top'] + button['height'] / 2)
                await until(on_the_button, 10.0, "the presenter's pointer back on the Machines button")
                at = await prof.wait_for(point_in('.terminal-window .xterm-screen'), what="a point of the terminal of probe")
                await prof.hover(at['x'], at['y'])
                await alice.wait_for(on_student_page("d.getElementById('presenter-pointer').hidden"),
                                     what="no pointer on the student's page while the presenter's is in the terminal of probe")
                assert await alice.evaluate(STUDENT['windows']) == []
                await prof.click('.machines tbody tr:nth-child(1) button.connect')
                await until(lambda: presenter_windows(2), SHELL_WAIT, "the presenter's two terminals")

                async def student_window():
                    seen = await alice.evaluate(STUDENT['windows'])
                    return seen if seen and all(status == 'Connected.' for _, status in seen) else None
                assert await until(student_window, SHELL_WAIT, "the terminal of m1 on the student's page") == [['m1', 'Connected.']]
                # nothing of the hidden machine in what the presenter's page published
                told = await view()
                assert [o['device'] for o in told['terminals']['open']] == ['m1'], told
                assert 'probe' not in json.dumps(told)
                await asyncio.sleep(1.0)        # no window comes later
                assert await alice.evaluate(STUDENT['windows']) == [['m1', 'Connected.']]
                assert await alice.evaluate(STUDENT['machines']) == ['m1', 'm2']
                for page in (prof, alice):
                    no_errors(page)
        run(scenario())

    def test_nothing_of_the_data_tab_reaches_a_student(self, tmp_path):
        """The Data tab of a debug project (the secrets of the lab) while the project is presented.
        The presenter's page shows the Data.  The student's page has no such tab and stays where
        it was, holds nothing of the Data and is refused when it asks for it itself; and the
        presenter's page publishes nothing of that pane: no scroll, no selection, no pointer."""
        data_view = '#panes .pane:not([hidden]) pre.data-view'
        shown = (f"(() => {{ const v = document.querySelector({data_view!r}); "
                 f"return v && v.textContent ? v.textContent : null; }})()")

        async def scenario():
            async with browsing(tmp_path, PROF, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, PROF, debug_project=True)
                pid = (await T.present(h, PROF, rln, ['alice']))['id']
                prof = await project_page(browser, urls['prof'], rln)
                alice = await browser.page(f"{urls['alice']}/projects", new_window=True)
                await alice.wait_for(PRESENTED_PAGE_SHOWN, timeout=15.0, what="the presented page on the student's page")
                presentation = h.portal.presentations.get(pid)

                async def view() -> dict:
                    return (await (await h.client.get(f'/api/presentations/{pid}', headers=PROF)).json()).get('view') or {}

                await prof.click('#tabbar [data-tab="machines"]')
                await alice.wait_for(f"{STUDENT['tab']} === 'machines'", what="the Machines tab on the student's page")
                # the Data tab on the presenter's page: the Data of the lab
                await prof.click('#tabbar [data-tab="data"]')
                text = await prof.wait_for(shown, what="the Data of the lab on the presenter's page")
                assert json.loads(text) == P.STUB_DATA and P.STUB_DATA_SECRET in text
                # the mouse over the button of the tab: a place of the tab bar, published as such
                button = await prof.evaluate(rect_of('#tabbar [data-tab="data"]'))
                await prof.hover(button['left'] + button['width'] / 2, button['top'] + button['height'] / 2)

                async def over_the_button():
                    return (await view()).get('tab') == 'data' and (presentation.pointer or {}).get('button') == 'data'
                await until(over_the_button, 10.0, "the Data tab and the pointer over its button in the presenter's view")
                # then in the text, all of it selected and scrolled: nothing of the pane is published
                await prof.evaluate(f"(() => {{ const v = document.querySelector({data_view!r}); "
                                    f"window.getSelection().selectAllChildren(v); v.scrollTop = 30; return true; }})()")
                at = await prof.wait_for(point_in(data_view), what="a point of the Data text")
                await prof.hover(at['x'], at['y'])

                async def nothing_of_the_pane():
                    return presentation.pointer is None
                await until(nothing_of_the_pane, 10.0, "no pointer published while the mouse is in the Data text")
                for _ in range(6):                  # past the delays of the publication
                    await asyncio.sleep(0.25)
                    told = await view()
                    assert told.get('tab') == 'data' and told.get('selection') is None and told.get('scroll') is None, told
                    assert presentation.pointer is None
                    assert P.STUB_DATA_SECRET not in json.dumps(told)
                    assert await alice.evaluate(STUDENT['tab']) == 'machines'
                assert await prof.evaluate("window.getSelection().toString().length") > 0      # it was selected
                # the student's page: no such tab, no pointer, nothing of the Data in its document
                assert 'data' not in await alice.evaluate(STUDENT['tabs'])
                assert await alice.evaluate(on_student_page("d.getElementById('presenter-pointer').hidden"))
                assert await alice.evaluate(on_student_page(f"!d.documentElement.innerHTML.includes({P.STUB_DATA_SECRET!r})"))
                assert not await alice.evaluate(f"document.documentElement.innerHTML.includes({P.STUB_DATA_SECRET!r})")
                # and the request written by hand in the student's browser is refused
                path = f"/api/projects/a01/{quote(rln, safe='')}/data"
                for query in ('', f'?presentation={pid}', '?view=instructor'):
                    status, holds = await alice.evaluate(
                        f"fetch({path + query!r}).then((r) => r.text().then((t) => [r.status, t.includes({P.STUB_DATA_SECRET!r})]))")
                    assert (status, holds) == (403, False), query
                for page in (prof, alice):
                    no_errors(page)
        run(scenario())
