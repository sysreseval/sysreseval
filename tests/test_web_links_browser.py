"""The *Link state* column of the Networks tab as a browser lives it: a headless Chrome
(``web_browser.py``; skipped without Google Chrome / Chromium, ``SRE_TEST_CHROME`` names one) on the
real pages of ``web/`` served by the portal, a real agent on the fake ``sre``, whose ``links`` gives
the states the test writes."""
import asyncio
import json
from urllib.parse import quote

import pytest

pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_presentation as T                             # noqa: E402  (start_project)
from sreweb.agent import links                                # noqa: E402
from test_web_presentation_browser import on_student_page      # noqa: E402
from test_web_evaluation_browser import ALICE, CHROME, PROF, TABBAR_SHOWN, browsing, run   # noqa: E402

pytestmark = pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)")

NETWORKS_TAB = '#tabbar [data-tab="networks"]'
MACHINES_TAB = '#tabbar [data-tab="machines"]'
HEADERS = "[...document.querySelectorAll('table.networks th')].map((th) => th.textContent)"
# {network: ["machine interface word [class]", …]}
CELLS = """Object.fromEntries([...document.querySelectorAll('table.networks tbody tr')].map((tr) =>
  [tr.children[0].textContent, [...tr.querySelectorAll('.link')].map((line) => {
    const [machine, name, state] = [...line.children];
    return `${machine.textContent} ${name.textContent} ${state.textContent}`.trim()
      + (state.textContent ? ` [${state.className.replace('link-state ', '')}]` : ''); })]))"""
CLOSE_TO = """(() => { const cell = document.querySelector('.link-state.%s');
  return cell && getComputedStyle(cell).backgroundColor; })()"""

UP = {'m1': {'eth0': 'up', 'eth1': 'up'}, 'm2': {'eth0': 'up'}}
CUT = {'m1': {'eth0': 'down', 'eth1': 'missing'}, 'm2': {'eth0': 'no-carrier'}}


UNKNOWN = {'lan': ['m1 eth0', 'm2 eth0'], 'dmz': ['m1 eth1']}


def shows(cells) -> str:
    return f"JSON.stringify({CELLS}) === {json.dumps(json.dumps(cells, separators=(',', ':'), ensure_ascii=False))}"


async def open_networks(browser, url, rln):
    page = await browser.page(f'{url}/projects/a01/{quote(rln, safe="")}')
    await page.wait_for(TABBAR_SHOWN, what="the tab bar of the project page")
    await page.click(NETWORKS_TAB)
    return page


def set_states(h, rln, states):
    path = h.agent.registry.get(rln).path / '.private' / 'links.json'
    path.write_text(json.dumps(states))


async def nothing_followed(h):
    async with asyncio.timeout(10):
        while h.agent.links._watches or h.agent.links._ending:
            await asyncio.sleep(0.05)


class TestLinkStates:
    @pytest.fixture(autouse=True)
    def short_grace(self, monkeypatch):
        monkeypatch.setattr(links, 'GRACE', 0.3)

    def test_the_column_follows_the_links(self, tmp_path):
        async def scenario():
            async with browsing(tmp_path, ALICE, PROF) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                student = await open_networks(browser, urls['alice'], rln)
                helper = await open_networks(browser, urls['prof'], rln)
                assert await student.evaluate(HEADERS) == ['Name', 'Type', 'Connection', 'Link state']
                # m2 is closed to the students: its line has no state on the student's page
                await student.wait_for(shows({'lan': ['m1 eth0 up [up]', 'm2 eth0'], 'dmz': ['m1 eth1 up [up]']}),
                                       what="the states on the student's page")
                await helper.wait_for(shows({'lan': ['m1 eth0 up [up]', 'm2 eth0 up [up]'], 'dmz': ['m1 eth1 up [up]']}),
                                      what="the states on the instructor's page")
                set_states(h, rln, CUT)
                await student.wait_for(shows({'lan': ['m1 eth0 down [down]', 'm2 eth0'],
                                              'dmz': ['m1 eth1 missing [missing]']}), what="the link cut")
                await helper.wait_for(shows({'lan': ['m1 eth0 down [down]', 'm2 eth0 no carrier [no-carrier]'],
                                             'dmz': ['m1 eth1 missing [missing]']}), what="the link cut")
                assert await helper.evaluate(CLOSE_TO % 'no-carrier') == 'rgb(240, 232, 168)'
                assert await helper.evaluate(CLOSE_TO % 'down') == 'rgb(240, 200, 200)'

                # the page in front on another tab, the other one in the background: nothing runs
                # any more, and no old state stays
                assert await student.evaluate('document.hidden') is True
                await helper.click(MACHINES_TAB)
                await student.wait_for(shows(UNKNOWN), what="the states forgotten")
                await nothing_followed(h)
                set_states(h, rln, UP)
                # the student's page comes back to the front, its Networks tab still shown
                await browser.send('Page.bringToFront', session_id=student.session_id)
                known = {'lan': ['m1 eth0 up [up]', 'm2 eth0'], 'dmz': ['m1 eth1 up [up]']}
                await student.wait_for(shows(known), what="followed again in front")
                await student.click(MACHINES_TAB)
                await student.wait_for(shows(UNKNOWN), what="the tab left")
                await nothing_followed(h)
                await student.click(NETWORKS_TAB)
                await student.wait_for(shows(known), what="followed again on the tab")
        run(scenario())

    def test_a_lab_that_does_not_show_them(self, tmp_path):
        async def scenario():
            async with browsing(tmp_path, ALICE, PROF) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                project = h.agent.registry.get(rln)
                path = project.path / 'info.json'
                path.write_text(json.dumps({**json.loads(path.read_text()), 'show_link_states': False}))
                async with asyncio.timeout(10):
                    while project.info.get('show_link_states') is not False:
                        await asyncio.sleep(0.05)
                student = await open_networks(browser, urls['alice'], rln)
                helper = await open_networks(browser, urls['prof'], rln)
                await helper.wait_for(shows({'lan': ['m1 eth0 up [up]', 'm2 eth0 up [up]'], 'dmz': ['m1 eth1 up [up]']}),
                                      what="the states on the instructor's page")
                assert await student.evaluate(HEADERS) == ['Name', 'Type', 'Connection']
                assert await student.evaluate(CELLS) == {'lan': [], 'dmz': []}
        run(scenario())

    def test_the_events_socket_lost(self, tmp_path):
        """The states are blanked when nothing tells them, and asked for again on the new socket."""
        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, ALICE)
                page = await open_networks(browser, urls['alice'], rln)
                known = {'lan': ['m1 eth0 up [up]', 'm2 eth0'], 'dmz': ['m1 eth1 up [up]']}
                await page.wait_for(shows(known), what="the states")
                await page.evaluate("""(() => { window.__seen = [];
                  new MutationObserver(() => window.__seen.push(document.querySelectorAll('.link-state.up').length))
                    .observe(document.querySelector('table.networks'), {subtree: true, childList: true, attributes: true});
                  return true; })()""")
                for ws in list(h.agent._event_sockets):
                    await ws.close()
                await page.wait_for("window.__seen.includes(0)", what="the states blanked")
                await page.wait_for(shows(known), what="the states again")
        run(scenario())

    def test_the_audience_of_a_presentation(self, tmp_path):
        """A debug project presented to a student: the presenter sees every machine, the page of
        the student the states of those a student may open, and no line of the hidden one."""
        async def scenario():
            async with browsing(tmp_path, PROF, ALICE) as (h, browser, urls):
                rln = await T.start_project(h, PROF, debug_project=True)
                await T.present(h, PROF, rln, ['alice'])
                prof = await open_networks(browser, urls['prof'], rln)
                alice = await browser.page(f"{urls['alice']}/projects", new_window=True)
                await prof.wait_for(shows({'lan': ['m1 eth0 up [up]', 'm2 eth0 up [up]', 'probe eth0 up [up]'],
                                           'dmz': ['m1 eth1 up [up]', 'probe eth1 up [up]']}), what="the presenter's column")
                told = {'lan': ['m1 eth0 up [up]', 'm2 eth0 up [up]'], 'dmz': ['m1 eth1 up [up]']}
                await alice.wait_for(on_student_page(f"({shows(told).replace('document', 'd')})"), timeout=15.0,
                                     what="the column on the student's page")
                set_states(h, rln, {**CUT, 'probe': {'eth0': 'down'}})
                cut = {'lan': ['m1 eth0 down [down]', 'm2 eth0 no carrier [no-carrier]'], 'dmz': ['m1 eth1 missing [missing]']}
                await alice.wait_for(on_student_page(f"({shows(cut).replace('document', 'd')})"),
                                     what="the link cut on the student's page")
        run(scenario())

    def test_a_place_of_the_presenters_page_on_the_students(self, tmp_path):
        """The line of a hidden machine and the row of a hidden network are not on the student's
        page: a place after them moves up, a place in them is nowhere."""
        project = {'link_states': True, 'debug_project': True,
                   'switches': [{'name': 'mgmt', 'hidden': True}, {'name': 'lan'}],
                   'machines': [{'name': name, 'hidden': name.startswith('h'),
                                 'interfaces': [{'network': network, 'interface_name': 'eth0'}]}
                                for name, network in (('h0', 'mgmt'), ('m1', 'lan'), ('h1', 'lan'), ('m2', 'lan'))]}
        paths = [[0, 1, 1, 3, 0, 0, 2], [0, 1, 1, 3, 0, 2, 2], [0, 1, 1, 3, 0, 1, 2], [0, 1, 0, 3, 0, 0, 0], [0, 1, 1, 1],
                 [0, 0, 0, 3], [0]]

        async def scenario():
            async with browsing(tmp_path, ALICE) as (h, browser, urls):
                page = await browser.page(f"{urls['alice']}/projects")
                found = await page.evaluate(f"""import('/static/js/tabs/networks.js').then((m) => {{
                  const tab = m.createNetworksTab({{spectator: false}});
                  tab.update({json.dumps(project)});
                  return {json.dumps(paths)}.map((path) => tab.spectatorPath(path)); }})""")
                assert found == [[0, 1, 0, 3, 0, 0, 2], [0, 1, 0, 3, 0, 1, 2], None, None, [0, 1, 0, 1], [0, 0, 0, 3], [0]]
        run(scenario())
