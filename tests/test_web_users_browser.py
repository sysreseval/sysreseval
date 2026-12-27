"""The Users page of the instructors in a headless Chrome (``web_browser.py``; skipped without
Google Chrome / Chromium, ``SRE_TEST_CHROME`` names one) on the real pages of ``web/`` served by
the portal of test_web_portal.py: proxy mode behind one identity proxy per user, the site of
test_web_users.py (the model of the database, a fake directory, a real agent on the fake
``sre``), a student whose browser shows her running project.

The list (who is listed, the search, the role, the group and the Show select, the sort, the
green row of who is connected), one user (opened by a click, Previous / Next through the list
shown, the Back button of the browser, a pasted link, a login nobody has), the five tabs with
the dialogs of the Watch and Archives pages, the client addresses that an administrator alone is
shown and sent, and a site without database nor directory."""
import asyncio
import contextlib
import json
from pathlib import Path
from types import SimpleNamespace as ns

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_portal as P                                          # noqa: E402  (the harness of the portal)
import test_web_presentation as T                                    # noqa: E402  (start_project)
import test_web_users as UT                                          # noqa: E402  (the site and its users)
from web_browser import Browser, IdentityProxy, find_chrome         # noqa: E402

CHROME = find_chrome()
pytestmark = pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)")

WEB = Path(__file__).resolve().parents[1] / 'web'            # the real pages, not the stubs of the harness
ADDRESSES = (UT.ADDRESS, *UT.OTHER_ADDRESSES)                # where the browsers of alice are and were


def texts(selector: str) -> str:
    return f"[...document.querySelectorAll({json.dumps(selector)})].map((e) => e.textContent)"


def count(selector: str) -> str:
    return f"document.querySelectorAll({json.dumps(selector)}).length"


def text(selector: str) -> str:
    return f"(document.querySelector({json.dumps(selector)}) || {{textContent: null}}).textContent"


def chosen(selector: str, value: str) -> str:
    """The option *value* of a select chosen as a user does."""
    return (f"(() => {{ const s = document.querySelector({json.dumps(selector)}); s.value = {json.dumps(value)}; "
            "s.dispatchEvent(new Event('change', {bubbles: true})); return s.value; })()")


def typed(selector: str, value: str) -> str:
    """*value* in a text field, as typed."""
    return (f"(() => {{ const i = document.querySelector({json.dumps(selector)}); i.value = {json.dumps(value)}; "
            "i.dispatchEvent(new Event('input', {bubbles: true})); return i.value; })()")


#: the logins of the rows of the list, in the order shown; those of the green rows
LOGINS = "[...document.querySelectorAll('#users tbody tr[data-login]')].map((tr) => tr.dataset.login)"
GREEN = "[...document.querySelectorAll('#users tbody tr.row-open')].map((tr) => tr.dataset.login)"
#: the headers of the list that are shown
HEADERS = "[...document.querySelectorAll('#users thead th')].filter((th) => !th.hidden).map((th) => th.textContent)"
#: everything the page shows
SHOWN = "document.querySelector('main').innerText"
SEARCH = "window.location.search"
VIEW = "!document.getElementById('user-view').hidden && document.getElementById('users-list').hidden"
LIST = "document.getElementById('user-view').hidden && !document.getElementById('users-list').hidden"
TAB = "document.querySelector('#user-tabs [aria-selected=\"true\"]').dataset.tab"


def cells(login: str) -> str:
    """The cells shown of the row of *login* in the list."""
    return (f"[...document.querySelector('#users tbody tr[data-login={json.dumps(login)}]').children]"
            ".filter((td) => !td.hidden).map((td) => td.textContent)")


def pane(tab: str, selector: str = '') -> str:
    """A selector inside the pane of the tab *tab* of the view."""
    return f'#user-panes [data-tab="{tab}"] {selector}'.strip()


def headers_of(table: str) -> str:
    """The headers shown of a table of the view."""
    return f"[...document.querySelectorAll({json.dumps(table + ' thead th')})].filter((th) => !th.hidden).map((th) => th.textContent)"


async def rows(page, expected: list, what: str = ''):
    """Wait until the list shows the logins *expected*, in that order."""
    try:
        await page.wait_for(f"JSON.stringify({LOGINS}) === {json.dumps(json.dumps(expected, separators=(",", ":")))}",
                            what=what or f"the rows {expected}")
    except AssertionError:
        assert await page.evaluate(LOGINS) == expected, what       # the message shows the rows there are
        raise


async def open_user(page, login: str):
    await page.click(f'#users tbody tr[data-login="{login}"] td:nth-child(2)')
    await page.wait_for(VIEW, what=f"the view of {login}")
    await page.wait_for(f"{count('#user-card .who')} === 1", what="the card")


async def tab(page, name: str):
    await page.click(f'#user-tabs [data-tab="{name}"]')
    await page.wait_for(f"{TAB} === '{name}' && !document.querySelector({json.dumps(pane(name))}).hidden",
                        what=f"the tab {name}")


@contextlib.asynccontextmanager
async def site(tmp_path, *, database: bool = True, who=(UT.PROF,)):
    """The site of test_web_users.py on the real pages (without *database*: a portal with neither
    database nor directory), alice with a running project, evaluated once, that her browser
    shows, and one identity proxy per user of *who*: ``h`` (the harness), ``server`` (the model
    of the database), ``browser``, ``url`` and ``proxy`` (per login), ``rln`` (her project)."""
    if database:
        server, h = UT.full_site(tmp_path, mock_env={'MOCK_HINTS': '1'})
    else:
        server, h = None, UT.site(tmp_path)
    h.web_dir = WEB
    async with h:
        rln = await T.start_project(h, UT.ALICE)
        resp = await h.client.post(f'/api/projects/a01/{rln}/eval', headers={**UT.ALICE, **P.CSRF})
        assert resp.status == 200, await resp.text()
        proxies = {}
        try:
            for identity in (UT.ALICE, *who):
                proxy = IdentityProxy(f'http://127.0.0.1:{h.client.port}', identity, keep_answers=True)
                await proxy.start()
                proxies[identity['X-Remote-User']] = proxy
            async with Browser(CHROME) as browser:
                student = await browser.page(f"{proxies['alice'].url}/projects/a01/{rln}")
                for _ in range(100):        # until the portal counts her browser
                    live = await UT.get(h, '/api/user/alice/live')
                    if live['browsers']:
                        break
                    await asyncio.sleep(0.1)
                assert live['browsers'], "the browser of alice is not connected"
                yield ns(h=h, server=server, browser=browser, rln=rln, proxy=proxies, student=student,
                         url={login: proxy.url for login, proxy in proxies.items()})
        finally:
            for proxy in proxies.values():
                await proxy.close()


class TestTheList:
    def test_who_is_listed_and_how(self, tmp_path):
        """The users the site has a trace of, the connected ones first and green, then the last
        seen first; the search, the role, the Show and Group selects, the sort; the address of
        the page follows each of them."""
        async def go():
            async with site(tmp_path) as s:
                page = await s.browser.page(f"{s.url['prof']}/users")
                # alice and the instructor who looks are connected; the others by when they were last seen
                await rows(page, ['alice', 'prof', 'bobby', 'Bob', 'bob', 'carol'])
                assert await page.evaluate(GREEN) == ['alice', 'prof']
                assert await page.evaluate(HEADERS) == ['Login', 'Name', 'Group', 'Role', 'Connected', 'Projects',
                                                        'Last session', 'Labs', 'Last evaluation']
                assert await page.evaluate(text('#users-count')) == '6 user(s)'
                alice = await page.evaluate(cells('alice'))
                assert alice[:6] == ['alice', 'Alice A', '1A', 'student', '1 browser(s)', '1']
                assert alice[6] == 'now' and alice[7] == '2' and alice[8] != ''
                bob = await page.evaluate(cells('bob'))
                assert bob[:6] == ['bob', 'Bob B', '1A', 'student', '', ''] and bob[6] != '' and bob[7] == '1'
                # Bob is another user than bob: a row of their own, with what the site saw of them
                assert (await page.evaluate(cells('Bob')))[:2] == ['Bob', 'Bob Majuscule']
                assert (await page.evaluate(cells('prof')))[3] == 'instructor'
                # what was typed in the login field, a login that is none and who never came are not listed
                shown = await page.evaluate(SHOWN)
                assert UT.TYPED not in shown and 'not a login' not in shown and 'dave' not in shown
                assert await page.evaluate(SEARCH) == ''

                # the search: every word, in the login, the name or a group, whatever the case
                await page.evaluate(typed('#users-filter', 'bob'))
                await rows(page, ['bobby', 'Bob', 'bob'])
                assert await page.evaluate(text('#users-count')) == '3 of 6 user(s)'
                assert await page.evaluate(SEARCH) == '?q=bob'
                await page.evaluate(typed('#users-filter', 'BOB 2b'))
                await rows(page, ['bobby'])
                await page.evaluate(typed('#users-filter', 'martin'))
                await rows(page, [])
                assert 'No user matches the filter.' in await page.evaluate(text('#users tbody'))
                await page.evaluate(typed('#users-filter', ''))
                await rows(page, ['alice', 'prof', 'bobby', 'Bob', 'bob', 'carol'])

                # the role the site last saw
                assert await page.evaluate(chosen('#users-role', 'instructor')) == 'instructor'
                await rows(page, ['prof'])
                assert await page.evaluate(SEARCH) == '?role=instructor'
                # carol was evaluated at a workstation and never opened the site: it never saw her role
                await page.evaluate(chosen('#users-role', 'student'))
                await rows(page, ['alice', 'bobby', 'Bob', 'bob'])
                await page.evaluate(chosen('#users-role', ''))

                # a header sorts: the logins in order, then in the other one
                await page.click('#users th[data-sort="login"]')
                await rows(page, ['alice', 'Bob', 'bob', 'bobby', 'carol', 'prof'])
                assert await page.evaluate(SEARCH) == '?sort=login&asc=1'
                await page.click('#users th[data-sort="login"]')
                await rows(page, ['prof', 'carol', 'bobby', 'Bob', 'bob', 'alice'])
                await page.click('#users th[data-sort="labs"]')            # numbers: the most first
                await rows(page, ['alice', 'Bob', 'bob', 'bobby', 'carol', 'prof'])
                assert await page.evaluate(SEARCH) == '?sort=labs'

                # Show: everybody the directory lists as well (dave never came), then who is connected
                assert await page.evaluate(texts('#users-show option')) == ['Users seen', 'Connected now', 'Everybody']
                await page.evaluate(chosen('#users-show', 'all'))
                await page.wait_for(f"{LOGINS}.includes('dave')", what="dave, whom the directory alone knows")
                assert sorted(await page.evaluate(LOGINS)) == ['Bob', 'alice', 'bob', 'bobby', 'carol', 'dave', 'prof']
                assert (await page.evaluate(cells('dave')))[:6] == ['dave', 'Dave D', '2B', '', '', '']
                assert await page.evaluate(SEARCH) == '?show=all&sort=labs'
                await page.evaluate(chosen('#users-show', 'connected'))
                await page.wait_for(f"{count('#users tbody tr[data-login]')} === 2", what="the connected users")
                assert sorted(await page.evaluate(LOGINS)) == ['alice', 'prof']
                assert sorted(await page.evaluate(GREEN)) == ['alice', 'prof']

                # Group: the members of one group, asked of the portal
                await page.evaluate(chosen('#users-show', 'all'))
                await page.wait_for(f"{LOGINS}.includes('dave')", what="everybody again")
                groups = await page.evaluate(texts('#users-group optgroup option'))
                assert {'1A', '2B', 'etudiants', 'TP lundi'} <= set(groups)
                await page.evaluate(chosen('#users-group', 'department:2B'))
                await page.wait_for(f"{LOGINS}.includes('carol') && !{LOGINS}.includes('alice')", what="the group 2B")
                assert sorted(await page.evaluate(LOGINS)) == ['bobby', 'carol', 'dave']
                assert await page.evaluate(SEARCH) == '?group=department%3A2B&show=all&sort=labs'
                await page.evaluate(chosen('#users-group', 'custom:TP lundi'))
                await page.wait_for(f"JSON.stringify({LOGINS}) === '[\"alice\"]'", what="the custom group")
                # the address reproduces the page: the same list in a new tab
                again = await s.browser.page(f"{s.url['prof']}/users" + await page.evaluate(SEARCH))
                await rows(again, ['alice'])
                assert await again.evaluate("document.getElementById('users-group').value") == 'custom:TP lundi'
                assert await again.evaluate("document.getElementById('users-show').value") == 'all'
                assert page.errors == [] and again.errors == []
                assert s.server.unknown == []
        P.run(go())

    def test_the_live_columns_follow_the_site(self, tmp_path):
        """Who is connected and their projects are followed without a reload: the student who
        closes her browser is no longer green; under Connected now her row goes."""
        async def go():
            async with site(tmp_path) as s:
                page = await s.browser.page(f"{s.url['prof']}/users?show=connected")
                await page.wait_for(f"{count('#users tbody tr[data-login]')} === 2", what="the connected users")
                assert sorted(await page.evaluate(LOGINS)) == ['alice', 'prof']
                await s.student.close()
                # the page polls every 10 s: the row of alice goes by itself
                await page.wait_for(f"JSON.stringify({LOGINS}) === '[\"prof\"]'", timeout=25.0,
                                    what="alice gone from the connected users")
                assert await page.evaluate(text('#users-count')) == '1 user(s)'
                assert page.errors == []
        P.run(go())


class TestOneUser:
    def test_open_walk_and_come_back(self, tmp_path):
        """A click on a row opens the user in place of the list; Previous and Next walk the list
        shown; the Back button of the browser returns to the list as it was; a pasted link opens
        the same view; a login nobody has says so."""
        async def go():
            async with site(tmp_path) as s:
                page = await s.browser.page(f"{s.url['prof']}/users")
                await rows(page, ['alice', 'prof', 'bobby', 'Bob', 'bob', 'carol'])
                await page.evaluate(typed('#users-filter', 'bob'))
                await rows(page, ['bobby', 'Bob', 'bob'])
                length = await page.evaluate('window.history.length')
                await open_user(page, 'bob')
                assert await page.evaluate(SEARCH) == '?user=bob&q=bob'
                assert await page.evaluate('window.history.length') == length + 1
                assert await page.evaluate(text('#user-card h2')) == 'Bob B (bob)'
                # (the address is the one his last evaluation told)
                await page.wait_for(f"{text('#user-card .who')}.includes('@')", what="the address of bob")
                assert await page.evaluate(text('#user-card .who')) == 'student · 1A · etudiants · a@x.org'
                assert await page.evaluate(text('#user-position')) == '3 of 3'
                assert await page.evaluate("document.getElementById('user-next').disabled") is True
                # the labs of bob alone: neither those of Bob nor those of bobby
                await page.wait_for(f"{count(pane('overview', 'table.user-labs tbody tr[data-lab]'))} === 1",
                                    what="the lab of bob")
                assert await page.evaluate(texts(pane('overview', 'table.user-labs tbody td.lab'))) == ['sre/dhcp.py']
                # Previous / Next: the neighbours in the list shown, the address replaced
                await page.click('#user-previous')
                await page.wait_for(f"{text('#user-card h2')} === 'Bob Majuscule (Bob)'", what="the card of Bob")
                assert await page.evaluate(SEARCH) == '?user=Bob&q=bob'
                assert await page.evaluate(text('#user-position')) == '2 of 3'
                await page.wait_for(f"JSON.stringify({texts(pane('overview', 'table.user-labs tbody td.lab'))}) === "
                                    "'[\"sre/dns.py\"]'", what="the lab of Bob")
                await page.click('#user-previous')
                await page.wait_for(f"{text('#user-card h2')} === 'Bobby T (bobby)'", what="the card of bobby")
                assert await page.evaluate("document.getElementById('user-previous').disabled") is True
                assert await page.evaluate(text('#user-position')) == '1 of 3'
                await tab(page, 'connections')
                await page.click('#user-next')
                await page.wait_for(f"{text('#user-card h2')} === 'Bob Majuscule (Bob)'", what="the card of Bob")
                assert await page.evaluate(TAB) == 'connections'       # the tab is kept from a user to the next
                assert await page.evaluate(SEARCH) == '?user=Bob&tab=connections&q=bob'
                assert await page.evaluate('window.history.length') == length + 1
                # Back: the list as it was
                await page.evaluate('window.history.back()')
                await page.wait_for(LIST, what="the list again")
                await rows(page, ['bobby', 'Bob', 'bob'])
                assert await page.evaluate("document.getElementById('users-filter').value") == 'bob'
                assert await page.evaluate(SEARCH) == '?q=bob'
                # ‹ Users does the same
                await open_user(page, 'bobby')
                await page.click('#user-back')
                await page.wait_for(LIST, what="the list by the link")
                assert await page.evaluate(SEARCH) == '?q=bob'
                await rows(page, ['bobby', 'Bob', 'bob'])

                # a link: the same user, the same tab, the same neighbours
                link = await s.browser.page(f"{s.url['prof']}/users?user=Bob&tab=groups&q=bob")
                await link.wait_for(VIEW, what="the view from a link")
                await link.wait_for(f"{text('#user-card h2')} === 'Bob Majuscule (Bob)'", what="the card of Bob")
                assert await link.evaluate(TAB) == 'groups'
                await link.wait_for(f"{text('#user-position')} === '2 of 3'", what="the place in the list")
                await link.click('#user-next')
                await link.wait_for(f"{text('#user-card h2')} === 'Bob B (bob)'", what="the card of bob")
                # no list was shown before in this tab: ‹ Users shows it without leaving the page
                await link.click('#user-back')
                await link.wait_for(LIST, what="the list from a link")
                await rows(link, ['bobby', 'Bob', 'bob'])
                assert await link.evaluate(SEARCH) == '?q=bob'

                # nobody of that login; and what is no login is no user at all
                await link.goto(f"{s.url['prof']}/users?user=nobody")
                await link.wait_for(f"{count('#user-card .status.unknown')} === 1", what="the card of nobody")
                assert await link.evaluate(text('#user-card .status.unknown')) == 'Nobody of that login is known to the site.'
                assert await link.evaluate(text('#user-position')) == 'not in the list shown'
                await link.goto(f"{s.url['prof']}/users?user=not%20a%20login")
                await link.wait_for(f"{LIST} && {count('#users tbody tr[data-login]')} === 6", what="the list")
                assert page.errors == [] and link.errors == []
                assert s.server.unknown == []
        P.run(go())

    def test_the_five_tabs(self, tmp_path):
        """What each tab shows of a student who works: what she does now and her labs; her
        projects with the dialog of the Watch page; her evaluations with the dialog of the
        Archives page; her time and her sessions; her groups."""
        async def go():
            async with site(tmp_path) as s:
                page = await s.browser.page(f"{s.url['prof']}/users?user=alice")
                await page.wait_for(VIEW, what="the view of alice")
                await page.wait_for(f"{count('#user-card .status.connected')} === 1", what="alice connected")
                card = await page.evaluate("document.getElementById('user-card').innerText")
                assert 'Alice A (alice)' in card and 'student · 1A · etudiants, TP lundi · alice@example.org' in card
                assert 'Connected: 1 browser(s)' in card
                await page.wait_for(f"{text('#user-card .counts')}.includes('Evaluations')", what="the counts")
                assert await page.evaluate(text('#user-card .counts')) == 'Running projects: 1 · Labs: 2 · Evaluations: 4'
                assert await page.evaluate("document.querySelector('#user-tabs [data-tab=\"projects\"]').dataset.count") == '1'

                # Overview: now, and the labs
                assert await page.evaluate(TAB) == 'overview'
                await page.wait_for(f"{count(pane('overview', 'table.clients tbody tr'))} === 1", what="her browser")
                assert 'Address' not in await page.evaluate(headers_of(pane('overview', 'table.clients')))
                assert await page.evaluate(count(pane('overview', 'table.user-running tbody tr'))) == 1
                await page.wait_for(f"{count(pane('overview', 'table.user-labs tbody tr[data-lab]'))} === 2",
                                    what="her labs")
                labs = await page.evaluate(
                    f"[...document.querySelectorAll({json.dumps(pane('overview', 'table.user-labs tbody tr'))})]"
                    ".map((tr) => [...tr.children].map((td) => td.textContent))")
                # the lab evaluated last first; three evaluations of two projects in the other one
                assert [row[0] for row in labs] == ['sre/dns.py', 'sre/dhcp.py']
                assert labs[1][2:4] == ['2', '3'] and labs[0][2:4] == ['1', '1']
                assert labs[1][1] != '' and labs[0][1] == ''          # the project she runs is of sre/dhcp.py

                # a lab opens her evaluations of it
                await page.click(pane('overview', 'table.user-labs tbody tr[data-lab="sre/dns.py"] td.lab'))
                await page.wait_for(f"{TAB} === 'evaluations'", what="the Evaluations tab")
                await page.wait_for(f"{count(pane('evaluations', 'table.user-evaluations tbody tr[data-id]'))} === 1",
                                    what="her evaluation of the lab")
                assert await page.evaluate(SEARCH) == '?user=alice&tab=evaluations&lab=sre%2Fdns.py'
                # every lab, every evaluation: hers alone, the newest first
                await page.evaluate(chosen(pane('evaluations', 'select[name="lab"]'), ''))
                await page.evaluate(chosen(pane('evaluations', 'select[name="show"]'), 'all'))
                await page.wait_for(f"{count(pane('evaluations', 'table.user-evaluations tbody tr[data-id]'))} === 4",
                                    what="her four evaluations")
                ids = await page.evaluate(
                    f"[...document.querySelectorAll({json.dumps(pane('evaluations', 'tbody tr[data-id]'))})]"
                    ".map((tr) => tr.dataset.id)")
                assert ids == ['4', '3', '2', '1']
                assert await page.evaluate(SEARCH) == '?user=alice&tab=evaluations'
                # a row opens the dialog of the Archives page
                await page.click(pane('evaluations', 'tbody tr[data-id="3"] td:nth-child(2)'))
                await page.wait_for(f"{count('dialog.archive-detail[open] table.evaluation tr')} > 1",
                                    what="the dialog of the evaluation")
                assert 'Gateway' in await page.evaluate(text('dialog.archive-detail[open] .evaluation-hints-taken'))
                await page.evaluate("document.querySelector('dialog.archive-detail[open]').close()")
                link = await page.evaluate(
                    f"document.querySelector({json.dumps(pane('evaluations', 'a[href*=\"/archives\"]'))}).getAttribute('href')")
                assert link == '/archives?student=alice&show=all'

                # Projects: her running project as the Watch page lists it, and its dialog
                await tab(page, 'projects')
                await page.wait_for(f"{count(pane('projects', 'table.user-projects tbody tr[data-rln]'))} === 1",
                                    what="her running project")
                assert await page.evaluate(
                    f"document.querySelector({json.dumps(pane('projects', 'table.user-projects tbody tr'))}).dataset.rln") == s.rln
                await page.click(pane('projects', 'table.user-projects tbody tr[data-rln] td:nth-child(1)'))
                await page.wait_for(f"{count('dialog.watch-detail[open] table.evaluation tr')} > 1",
                                    what="the dialog of the project")
                await page.evaluate("document.querySelector('dialog.watch-detail[open]').close()")

                # Connections: the time and the sessions of a period, without any address
                await tab(page, 'connections')
                await page.wait_for(f"{count(pane('connections', 'table.user-sessions tbody tr[data-id]'))} === 3",
                                    what="her sessions of 30 days")
                assert await page.evaluate(count(pane('connections', 'table.user-sessions tbody tr.row-open'))) == 1
                heads = await page.evaluate(headers_of(pane('connections', 'table.user-sessions')))
                assert heads == ['Start time', 'End time', 'Duration', 'Requests', 'Projects', 'Closed by']
                assert await page.evaluate(count(pane('connections', 'table.user-totals tr'))) > 2
                assert await page.evaluate(
                    f"document.querySelector({json.dumps(pane('connections', 'a[href*=\"/history\"]'))}).hidden") is True
                # a week: her open session alone
                await page.evaluate(chosen(pane('connections', 'select'), '7'))
                await page.wait_for(f"{count(pane('connections', 'table.user-sessions tbody tr[data-id]'))} === 2",
                                    what="her sessions of a week")

                # Groups and exams
                await tab(page, 'groups')
                await page.wait_for(f"{count(pane('groups', 'table.user-custom tbody tr'))} === 1", what="her custom group")
                shown = await page.evaluate(f"document.querySelector({json.dumps(pane('groups'))}).innerText")
                assert '1A' in shown and 'etudiants' in shown and 'TP lundi' in shown and 'The Monday group' in shown
                assert await page.evaluate(SEARCH) == '?user=alice&tab=groups'
                # nothing of what the page showed or was sent holds an address
                for name in ('overview', 'projects', 'evaluations', 'connections', 'groups'):
                    await tab(page, name)
                    seen = await page.evaluate(SHOWN)
                    assert not [address for address in ADDRESSES if address in seen], name
                assert not [(address, s.proxy['prof'].received(address)) for address in ADDRESSES
                            if s.proxy['prof'].received(address)]
                assert page.errors == []
                assert s.server.unknown == []
        P.run(go())


class TestTheAddresses:
    def test_an_administrator_alone_sees_where_a_user_connects_from(self, tmp_path):
        async def go():
            async with site(tmp_path, who=(UT.PROF, UT.ADMIN)) as s:
                page = await s.browser.page(f"{s.url['admin']}/users?user=alice")
                await page.wait_for(VIEW, what="the view of alice")
                await page.wait_for(f"{count(pane('overview', 'table.clients tbody tr'))} === 1", what="her browser")
                assert 'Address' in await page.evaluate(headers_of(pane('overview', 'table.clients')))
                assert UT.ADDRESS in await page.evaluate(text(pane('overview', 'table.clients tbody')))
                await tab(page, 'connections')
                await page.wait_for(f"{count(pane('connections', 'table.user-sessions tbody tr[data-id]'))} === 3",
                                    what="her sessions")
                assert 'Address' in await page.evaluate(headers_of(pane('connections', 'table.user-sessions')))
                sessions = await page.evaluate(text(pane('connections', 'table.user-sessions tbody')))
                assert UT.ADDRESS in sessions and UT.OTHER_ADDRESSES[1] in sessions
                events = pane('connections', 'a[href*="/history"]')
                assert await page.evaluate(f"document.querySelector({json.dumps(events)}).hidden") is False
                assert await page.evaluate(f"document.querySelector({json.dumps(events)}).getAttribute('href')") == \
                    '/history?view=events&login=alice'
                assert s.proxy['admin'].received(UT.ADDRESS)

                # another instructor: the same tabs, no column, no link, and nothing sent
                other = await s.browser.page(f"{s.url['prof']}/users?user=alice&tab=connections")
                await other.wait_for(f"{count(pane('connections', 'table.user-sessions tbody tr[data-id]'))} === 3",
                                     what="her sessions, for another instructor")
                assert 'Address' not in await other.evaluate(headers_of(pane('connections', 'table.user-sessions')))
                assert await other.evaluate(f"document.querySelector({json.dumps(events)}).hidden") is True
                await tab(other, 'overview')
                await other.wait_for(f"{count(pane('overview', 'table.clients tbody tr'))} === 1", what="her browser")
                assert 'Address' not in await other.evaluate(headers_of(pane('overview', 'table.clients')))
                assert s.proxy['prof'].answers and not [address for address in ADDRESSES
                                                        if s.proxy['prof'].received(address)]
                assert page.errors == [] and other.errors == []
        P.run(go())


class TestASiteWithoutDatabase:
    def test_the_page_says_what_is_missing(self, tmp_path):
        """With neither database nor directory the page lists who is there now (the reverse
        proxy tells the department of each); the columns of what the site does not keep are
        hidden, and the tabs say what to set."""
        async def go():
            async with site(tmp_path, database=False) as s:
                page = await s.browser.page(f"{s.url['prof']}/users")
                await rows(page, ['alice', 'prof'])
                assert await page.evaluate(HEADERS) == ['Login', 'Name', 'Group', 'Role', 'Connected', 'Projects']
                assert await page.evaluate(texts('#users-show option')) == ['Users seen', 'Connected now']
                assert (await page.evaluate(cells('alice'))) == ['alice', 'Alice A', '1A', 'student', '1 browser(s)', '1']
                await open_user(page, 'alice')
                await page.wait_for(f"{count(pane('overview', 'table.user-running tbody tr'))} === 1",
                                    what="her running project")
                missing = 'set [access_log.database] in web.toml'
                await page.wait_for(f"!document.querySelector({json.dumps(pane('overview', '.user-note'))}).hidden",
                                    what="the note of the labs")
                assert missing in await page.evaluate(text(pane('overview', '.user-note')))
                # the lab she runs is listed all the same
                assert await page.evaluate(texts(pane('overview', 'table.user-labs tbody td.lab'))) == ['sre/dhcp.py']
                await tab(page, 'evaluations')
                await page.wait_for(f"!document.querySelector({json.dumps(pane('evaluations', '.user-note'))}).hidden",
                                    what="the note of the evaluations")
                assert missing in await page.evaluate(text(pane('evaluations', '.user-note')))
                await tab(page, 'connections')
                await page.wait_for(f"!document.querySelector({json.dumps(pane('connections', '.user-note'))}).hidden",
                                    what="the note of the connections")
                assert missing in await page.evaluate(text(pane('connections', '.user-note')))
                await tab(page, 'projects')
                await page.wait_for(f"{count(pane('projects', 'table.user-projects tbody tr[data-rln]'))} === 1",
                                    what="her running project")
                assert 'Saved projects' not in await page.evaluate(SHOWN)       # no [saves]
                await tab(page, 'groups')
                assert page.errors == []
        P.run(go())
