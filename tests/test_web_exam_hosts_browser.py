"""The machines of an exam in the browsers (a headless Chrome, ``web_browser.py``; skipped
without Google Chrome / Chromium): the Exams page of an instructor — the Machines fieldset of
the form (the checkboxes grouped by room, the two delays), the machines table of the detail,
minutes and Close for a checked machine, the projects of a student in the members table (the
one a host lists though the portal did not start it there), a session a machine claims and the
two buttons that say where the student takes the exam — and the pages of a student logged
in at the keyboard of a machine of their exam (the bar naming the workstation, no automatic
start).  The real pages of ``web/`` served by the portal of test_web_portal.py, a real agent on
the fake ``sre`` behind: ``exam.json`` in its pub directory is what the Qt GUI would read."""
import contextlib
import json
import time

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_exam_browser as B                             # noqa: E402  (the expressions, until())
import test_web_exam_hosts as H                               # noqa: E402  (the local session, the exam file)
import test_web_exams as X                                    # noqa: E402
from SRE import params                                        # noqa: E402
from web_browser import Browser, IdentityProxy               # noqa: E402

pytestmark = pytest.mark.skipif(B.CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)")

ALICE, PROF = B.ALICE, B.PROF
api = X.api
run = B.run
LOCAL = "document.body.classList.contains('exam-local')"
MACHINE_ROWS = """[...document.querySelectorAll('#exam-machines tbody tr')].map((tr) => ({
    name: tr.dataset.machine, phase: (tr.className.match(/phase-(\\w+)/) || [])[1] || '',
    cells: [...tr.cells].map((td) => td.textContent.trim()),
    checkbox: tr.querySelector('input[type=checkbox]').disabled ? 'disabled' : 'enabled'}))"""
EXAM_ROWS = "[...document.querySelectorAll('#exams tbody tr[data-id]')].map((tr) => [...tr.cells].map((td) => td.textContent.trim()))"
#: The projects cell of each row of the members table: its text, and for each project its
#: link, whether it is told as not started by the portal, and the explanation under the mouse.
MEMBER_PROJECTS = """Object.fromEntries([...document.querySelectorAll('#exam-members tbody tr[data-login]')].map((tr) => {
    const cell = tr.querySelector('.projects');
    return [tr.dataset.login, {
        phase: (tr.className.match(/phase-(\\w+)/) || [])[1] || '',
        text: cell.textContent.replace(/\\s+/g, ' ').trim(),
        projects: [...cell.querySelectorAll('a')].map((a) => ({
            href: decodeURIComponent(new URL(a.href).pathname), title: a.title, text: a.textContent,
            untaken: a.parentElement.classList.contains('untaken'),
            why: a.parentElement.classList.contains('untaken') ? a.parentElement.title : '',
            color: getComputedStyle(a.parentElement).color}))}];
}))"""


#: The phase cell of each row of the members table: its text, what a machine claims of the
#: student and what an instructor said, each with the explanation under the mouse.
MEMBER_PLACES = """Object.fromEntries([...document.querySelectorAll('#exam-members tbody tr[data-login]')].map((tr) => {
    const cell = tr.querySelector('td.phase');
    const claim = cell.querySelector('.claim'), web = cell.querySelector('.placed-web');
    return [tr.dataset.login, {
        text: cell.textContent.replace(/\\s+/g, ' ').trim(),
        claim: claim ? claim.textContent : '', why: claim ? claim.title : '',
        web: web ? web.textContent : '', said: web ? web.title : '',
        colors: [getComputedStyle(cell).color, claim ? getComputedStyle(claim).color : '']}];
}))"""
#: The two buttons: shown or not, usable or not, the explanation of the first.
PLACE = """(() => {
    const box = document.getElementById('exam-place');
    const machine = document.getElementById('exam-place-machine'), web = document.getElementById('exam-place-web');
    return {shown: getComputedStyle(box).display !== 'none', machine: !machine.disabled, web: !web.disabled,
            labels: [machine.textContent, web.textContent], title: machine.title};
})()"""
TOASTS = "[...document.querySelectorAll('#toasts .toast')].map((t) => [t.textContent, t.classList.contains('error')])"


@contextlib.asynccontextmanager
async def browsing(tmp_path, identity, **harness_over):
    """The harness (proxy mode, the fake database, the real web directory) and a browser that
    is *identity*: ``(h, browser, url)``."""
    h = X.harness(tmp_path, X.FakeExamsServer(), **harness_over)
    h.web_dir = B.WEB
    async with h:
        proxy = IdentityProxy(f'http://127.0.0.1:{h.client.port}', identity)
        await proxy.start()
        try:
            async with Browser(B.CHROME) as browser:
                yield h, browser, proxy.url
        finally:
            await proxy.close()


class TestInstructor:
    def test_an_exam_on_a_machine_from_the_page(self, tmp_path):
        """New exam with the machine a01 and no audience: the agent writes ``exam.json``, the
        detail lists the machine; five minutes for it, then Close."""
        async def go():
            async with browsing(tmp_path, PROF) as (h, browser, url):
                page = await browser.page(url + '/exams')
                await page.evaluate("window.confirm = () => true")
                await page.click('#exams-new')
                await page.wait_for("document.querySelector('#exam-hosts input[value=\"a01\"]') !== null "
                                    "&& document.querySelector('#exam-labs input[value=\"sre/dhcp.py\"]') !== null",
                                    what="the machines and the labs of the form")
                # the machines by room, the delays of [exams]
                groups = await page.evaluate("[...document.querySelectorAll('#exam-hosts .exam-host-group')]"
                                             ".map((g) => g.textContent.trim())")
                assert groups == ['aa01']                               # the group "a", its machine a01
                assert await page.evaluate("[document.getElementById('exam-host-lead').value, "
                                           "document.getElementById('exam-host-release').value]") == ['10', '10']
                # machines without an end-before time: refused before the request
                await page.evaluate("""(() => {
                    document.getElementById('exam-title').value = 'Partiel en salle';
                    document.getElementById('exam-duration').value = '30';
                    document.querySelector('#exam-hosts .exam-host-all input').click();     // every machine of "a"
                    document.querySelector('#exam-labs input[value="sre/dhcp.py"]').click();
                    return true; })()""")
                assert await page.evaluate("document.querySelector('#exam-hosts input[value=\"a01\"]').checked")
                await page.click('#exam-form-submit')
                await page.wait_for("!document.getElementById('exam-form-error').hidden", what="the error of the form")
                assert 'end-before time is required when machines' in \
                    await page.evaluate("document.getElementById('exam-form-error').textContent")
                assert not H.exam_file(h).exists()
                assert await page.evaluate("document.getElementById('exam-record-sessions').checked")
                await page.click('#exam-record-sessions')               # not recorded, at the machine either
                await page.evaluate("""(() => {
                    const pad = (n) => String(n).padStart(2, '0');
                    const d = new Date(Date.now() + 2 * 3600 * 1000);
                    document.getElementById('exam-end-before').value =
                        `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
                    document.getElementById('exam-host-release').value = '3';
                    return true; })()""")
                await page.click('#exam-form-submit')
                await page.wait_for("!document.getElementById('exam-detail').hidden "
                                    f"&& {MACHINE_ROWS}.length === 1 && {MACHINE_ROWS}[0].phase === 'starting'",
                                    15, what="the machine of the new exam")
                data = H.stored(h)
                assert data[params.exam_web][params.exam_web_title] == 'Partiel en salle'
                assert data[params.exam_duration] == 30 and data[params.exam_labs] == [['sre/dhcp.py', None]]
                assert data[params.exam_record_sessions] is False
                row = (await page.evaluate(MACHINE_ROWS))[0]
                assert row['name'] == 'a01' and row['cells'][1] == 'a01' and row['cells'][4].startswith('starting')
                assert row['checkbox'] == 'enabled'
                assert not await page.evaluate("document.getElementById('exam-machines-section').hidden")
                summary = await page.evaluate("document.getElementById('exam-detail-summary').textContent")
                assert '1 machine(s), locked 10 min before, released 3 min after the end' in summary
                assert 'terminals not recorded' in summary
                # edited: the box as it was saved; ticked, the machine is told
                await page.click('#exam-edit')
                await page.wait_for("document.getElementById('exam-form').open && "
                                    "document.querySelector('#exam-hosts input[value=\"a01\"]') !== null", what="the form")
                assert not await page.evaluate("document.getElementById('exam-record-sessions').checked")
                await page.click('#exam-record-sessions')
                await page.click('#exam-form-submit')
                await B.until(lambda: _recorded(h), 10, "the file of the machine asking for the recordings")
                await page.wait_for("document.getElementById('exam-detail-summary').textContent"
                                    ".includes('terminals recorded')", what="the summary")
                assert H.stored(h)[params.exam_duration] == 30
                listed = await page.evaluate(EXAM_ROWS)
                assert listed[0][0] == 'Partiel en salle' and listed[0][8] == 'a01' and listed[0][7] == '0'
                # nothing selected: the buttons of the selection are off; the machine checked: on
                assert await page.evaluate("document.getElementById('exam-extend-selected').disabled")
                await page.click('#exam-machines tbody input[type=checkbox]')
                await page.wait_for("!document.getElementById('exam-extend-selected').disabled", what="the selection")
                assert await page.evaluate("document.getElementById('exam-labs-selected').disabled")   # no member
                await page.click('#exam-extend-selected')
                await B.until(lambda: _duration(h, 35), 10, "five more minutes in the file of the machine")
                await page.wait_for(f"{MACHINE_ROWS}[0].cells[8] === '+5'", what="the extra minutes of the machine")
                # closed: the file removed by the agent, the row closed for good
                await page.click('#exam-close-projects')
                await B.until(lambda: _gone(h), 15, "the exam file removed")
                await page.wait_for(f"{MACHINE_ROWS}[0].phase === 'closed' && {MACHINE_ROWS}[0].checkbox === 'disabled'",
                                    15, what="the machine closed")
                assert await page.evaluate("document.getElementById('exam-extend-selected').disabled")
                assert page.errors == []
        run(go())


    def test_a_project_the_portal_did_not_start_is_told(self, tmp_path):
        """A host lists a project of a student with the exam, which the portal did not start
        there (here: made at the second agent directly).  It is no exam project — her clock
        waits for her own —, and the members table says so beside its link; the project the
        portal starts for her is a plain link."""
        async def go():
            async with browsing(tmp_path, PROF, second={}) as (h, browser, url):
                status, exam = await api(h, 'POST', '/api/exams', PROF, {
                    'title': 'Partiel', 'audience': {'logins': ['alice']}, 'labs': [X.DHCP], 'duration': 90})
                assert status == 201, exam
                xid = exam['id']
                async with aiohttp.ClientSession() as session:
                    body = {'lab': X.DHCP, 'exam': {'id': str(xid), 'title': 'Partiel', 'started_at': None,
                                                    'end_at': None, 'eval_interval': 60}}
                    resp = await session.post(f'http://127.0.0.1:{h.second_server.port}/v1/projects', json=body,
                                              headers=X.A.headers(X.A.ALICE))
                    assert resp.status == 200, await resp.text()
                    stray = json.loads((await resp.text()).splitlines()[-1])['running_lab_name']
                page = await browser.page(url + '/exams')
                await page.wait_for(f"{EXAM_ROWS}.length === 1", what="the exam in the list")
                await page.click('#exams tbody tr[data-id]')
                seen = await page.wait_for(f"(({MEMBER_PROJECTS}).alice || {{projects: []}}).projects.length === 1 "
                                           f"? ({MEMBER_PROJECTS}).alice : null", 15, what="the project a02 lists")
                assert seen['phase'] == 'starting'                      # no clock from it
                assert seen['text'] == f'{X.DHCP} (not started by the portal)'
                told = seen['projects'][0]
                assert told['untaken'] and told['href'] == f'/projects/a02/{stray}' and told['title'] == stray
                assert told['why'] == ('a02 lists this project as one of the exam; the portal started none there: '
                                       'it is not taken as an exam project.')
                member = h.portal.exams.get(xid).members.get('alice')
                assert member is None or (member.recorded() == [] and member.started_at is None)
                # her own start, by the portal: a plain link beside, and her clock
                mine = await X.T.start_project(h, ALICE, lab=X.DHCP)
                seen = await page.wait_for(f"(({MEMBER_PROJECTS}).alice || {{projects: []}}).projects.length === 2 "
                                           f"? ({MEMBER_PROJECTS}).alice : null", 15, what="her exam project")
                by_host = {p['href'].split('/')[2]: p for p in seen['projects']}
                assert by_host['a01']['href'] == f'/projects/a01/{mine}' and not by_host['a01']['untaken']
                assert by_host['a02']['untaken'] and by_host['a02']['color'] != by_host['a01']['color']
                assert seen['text'].count('(not started by the portal)') == 1
                await page.wait_for(f"({MEMBER_PROJECTS}).alice.phase === 'active'", 15, what="her clock")
                assert page.errors == []
        run(go())


    def test_a_session_a_machine_claims_and_where_the_student_takes_the_exam(self, tmp_path):
        """The machine a01 reports a session of alice, and no request of hers ever came from
        it: the members table says *claimed by a01* beside her phase and nothing changed for
        her.  *On the web site* keeps her there; *At the workstation* puts her at a01 and names
        bob, whom no machine claims.  An exam on no machine shows neither button."""
        async def go():
            async with browsing(tmp_path, PROF, agent_over={'occupied_check': 'sessions'}) as (h, browser, url):
                h.agent.run_command = H.local_session('alice')
                h.agent._occupancy = None
                status, exam = await api(h, 'POST', '/api/exams', PROF, {
                    'title': 'Partiel', 'audience': {'logins': ['alice', 'bob']}, 'labs': [X.DHCP], 'duration': 60,
                    'end_before': time.time() + 7200, 'hosts': ['a01']})
                assert status == 201, exam
                xid = exam['id']
                status, other = await api(h, 'POST', '/api/exams', PROF, {
                    'title': 'Rattrapage', 'audience': {'logins': ['zoe']}, 'labs': [X.DHCP], 'duration': 60})
                assert status == 201, other
                await h.portal.pool.refresh()
                page = await browser.page(url + '/exams')
                await page.evaluate("(window.asked = [], window.confirm = (question) => window.asked.push(question) > 0, true)")
                await page.wait_for(f"{EXAM_ROWS}.length === 2", what="the exams in the list")
                await page.click(f'#exams tbody tr[data-id="{xid}"]')
                seen = await page.wait_for(f"(({MEMBER_PLACES}).alice || {{}}).claim ? {MEMBER_PLACES} : null", 15,
                                           what="what a01 claims of alice")
                assert seen['alice']['claim'] == 'claimed by a01' and seen['alice']['text'].endswith(' claimed by a01')
                assert seen['alice']['why'] == (
                    'This workstation reports a session of this member at its keyboard, and no request of theirs came '
                    'from it: nothing changed for them. Check, then choose At the workstation or On the web site.')
                assert seen['alice']['colors'][0] != seen['alice']['colors'][1]         # told apart from the phase
                assert (seen['bob']['claim'], seen['bob']['web']) == ('', '')
                assert h.portal.exams.get(xid).members.get('alice') is None             # nothing changed for her
                # the two buttons: for the checked members
                place = await page.evaluate(PLACE)
                assert place == {'shown': True, 'machine': False, 'web': False, 'title': 'no member selected',
                                 'labels': ['At the workstation', 'On the web site']}
                await page.click('#exam-members tbody tr[data-login="alice"] input[type=checkbox]')
                place = await page.wait_for(f"({PLACE}).web ? {PLACE} : null", what="the buttons for a checked member")
                assert place['machine'] and place['title'].startswith('The selected members take the exam at the workstation')
                # on the web site
                await page.click('#exam-place-web')
                seen = await page.wait_for(f"(({MEMBER_PLACES}).alice || {{}}).web ? {MEMBER_PLACES} : null", 15,
                                           what="alice kept on the web site")
                assert (seen['alice']['web'], seen['alice']['claim']) == ('(kept on the web site)', '')
                assert seen['alice']['said'] == ('An instructor said so: a workstation that reports a session of this '
                                                 'member does not move them. Reported now by a01.')
                member = h.portal.exams.get(xid).members['alice']
                assert (member.web, member.local) == (True, '')
                # at the workstation, for alice and bob: she is put at a01, he is named
                await page.click('#exam-members tbody tr[data-login="bob"] input[type=checkbox]')
                await page.click('#exam-place-machine')
                seen = await page.wait_for(f"(({MEMBER_PLACES}).alice || {{}}).text === 'at a01' ? {MEMBER_PLACES} : null",
                                           15, what="alice at a01")
                assert (seen['alice']['claim'], seen['alice']['web']) == ('', '')
                assert 'a01' not in seen['bob']['text'] and (seen['bob']['claim'], seen['bob']['web']) == ('', '')
                assert (member.web, member.local) == (False, 'a01')
                assert await page.evaluate(TOASTS) == [
                    ['Not moved (no workstation reports their session, or several do): bob', True]]
                assert await page.evaluate("window.asked") == [
                    'Do 1 member(s) take the exam on the web site? A workstation that reports their session will no '
                    'longer move them.',
                    'Do 2 member(s) take the exam at the workstation that reports their session? Their exam projects '
                    'of the web site will be closed.']
                # an exam on no machine: nobody to place
                await page.click('#exam-detail-close')
                await page.click(f'#exams tbody tr[data-id="{other["id"]}"]')
                await page.wait_for("document.querySelector(\"#exam-members tbody tr[data-login='zoe']\") !== null",
                                    what="the members of the other exam")
                assert (await page.evaluate(PLACE))['shown'] is False
                assert page.errors == []
        run(go())


async def _duration(h, minutes) -> bool:
    return H.exam_file(h).exists() and H.stored(h)[params.exam_duration] == minutes


async def _recorded(h) -> bool:
    return H.exam_file(h).exists() and H.stored(h)[params.exam_record_sessions] is True


async def _gone(h) -> bool:
    return not H.exam_file(h).exists()


class TestStudent:
    def test_a_student_at_the_machine_is_sent_to_it(self, tmp_path):
        """Alice is logged in at the keyboard of a01, a machine of her exam: her pages say so,
        show no project and start none; the machine closed, her usual pages are back."""
        async def go():
            async with browsing(tmp_path, ALICE, agent_over={'occupied_check': 'sessions'}) as (h, browser, url):
                h.agent.run_command = H.local_session('alice')
                h.agent._occupancy = None
                spy = X.Spy(h.portal.relay)
                status, exam = await api(h, 'POST', '/api/exams', PROF, H.body(audience=['alice']))
                assert status == 201 and H.exam_file(h).exists()
                await h.portal.pool.refresh()
                page = await browser.page(url + '/projects')
                await page.wait_for(LOCAL, what="the exam taken at the workstation")
                bar = await page.evaluate(B.BAR)
                assert 'Partiel' in bar and 'you take it on the workstation a01' in bar and 'recorded' not in bar
                assert await page.evaluate(B.COUNTDOWN) == ''
                assert 'You take the exam on the workstation a01' in await page.evaluate(B.NOTE)
                assert await page.evaluate(B.CARDS) == [] and await page.evaluate(B.OPEN_LINK_HIDDEN)
                # past the jitter of the automatic starts: nothing was started for her
                await page.wait_for("new Promise((resolve) => setTimeout(() => resolve(true), 7000))", 12,
                                    what="the delay of an automatic start")
                assert spy.starts == [] and await page.evaluate(LOCAL)
                # the Open page is refused like any page out of the exam
                await page.goto(url + '/open')
                await page.wait_for(B.ON_PROJECTS_PAGE, what="the Open page sent back")
                # the exam closed on the machine: unbound
                status, _ = await api(h, 'POST', f"/api/exams/{exam['id']}/close-projects", PROF, {'hosts': ['a01']})
                assert status == 200
                await page.wait_for(f"!{B.BOUND}", what="the usual pages back")
                assert await page.evaluate(B.BAR) == ''
                assert page.errors == []
        run(go())
