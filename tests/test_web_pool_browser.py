"""The Pool page of the instructors in a headless Chrome (``web_browser.py``; skipped without
Google Chrome / Chromium, ``SRE_TEST_CHROME`` names one) on the real pages of ``web/`` served by
the portal of test_web_portal.py (proxy mode behind an identity proxy, a real agent on the fake
``sre``): a host the configuration disables is enabled with its button and is still enabled on
the page of a portal started again on the same state file; a state file that cannot be written
is said in red in the status line, for as long as it lasts; the Priority column (group:order), the
dialog that changes the two numbers of a host, or the group, the order or both of the selected
hosts, the column sorted, the priorities back after a restart; Enable cancelling a drain, from the row (in place of Drain) and from the bar, and
not once the power off of the host is sent; a drain the host asked for itself, its flag, Enable
cancelling it, the local drains forbidden and allowed from the bar; a host whose saved projects
are configured and unusable, its flag and the agent's reason; the X11 column (the virtual
desktops of a host: not asked for, unusable with the agent's reason, running); the CPU column (the cores the
projects of a host are counted for / those they may use); the Capacity column (the whole host) and
the Usable capacity one, its dialog for a host and for the selection, the values set by hand in
bold, Reset to initial settings and its dialog; the costs of the labs are no longer on
this page (the Costs table… button of the Open page: test_web_open_browser.py); Group priority…
and its dialog: the hosts associated with users and user groups made, changed, reserved and
removed, the flags of their hosts, the associations still there on a portal started again."""
import asyncio
import contextlib
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_portal as P                                   # noqa: E402  (the harness of the portal)
import test_web_groups as G                                   # noqa: E402  (a source of user groups: a fake directory)
from web_browser import Browser, IdentityProxy, find_chrome  # noqa: E402

CHROME = find_chrome()
pytestmark = pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)")

WEB = Path(__file__).resolve().parents[1] / 'web'            # the real pages, not the stubs of the harness
PROF = P.who('prof', 'Prof Essor', groups=P.TEACHERS)        # the instructor, the identity of the browser
ADMIN = 'a' * 32
QUIET_POOL = {'poll_interval': 0.1, 'min_hosts_up': 0, 'spare_projects': 0}   # no automatic wake
POLL = 15.0                                                   # the page polls the pool every 5 s

# -- what the page shows, as JavaScript expressions ---------------------------------------------

ROW = "document.querySelector('#pool tbody tr[data-host=\"a01\"]')"
STATE = f"({ROW} ? {ROW}.querySelector('td.state').textContent : '')"
ENABLE = '#pool tbody tr[data-host="a01"] td.actions button.ok'
STATUS = "document.getElementById('pool-status').textContent"
UNSAVED = "document.getElementById('pool-status').classList.contains('unsaved')"
STATUS_COLOR = "getComputedStyle(document.getElementById('pool-status')).color"
MUTED_COLOR = "getComputedStyle(document.getElementById('pool-count')).color"
# the priorities: the button of a row's cell, the dialog and its two fields (the group, focused
# first, and the order), the rows in the order shown
DIALOG = "document.querySelector('dialog.pool-priority')"
DIALOG_OPEN = f"Boolean({DIALOG} && {DIALOG}.open)"
DIALOG_TITLE = f"{DIALOG}.querySelector('h2').textContent"
GROUP_FIELD = f"{DIALOG}.querySelector('input[name=\"group\"]')"
ORDER_FIELD = f"{DIALOG}.querySelector('input[name=\"order\"]')"
FIELD_FOCUSED = f"document.activeElement === {GROUP_FIELD}"
VALUES = f"[{GROUP_FIELD}.value, {ORDER_FIELD}.value]"
CANCEL = 'dialog.pool-priority .buttons button[type="button"]'
ORDER = "Array.from(document.querySelectorAll('#pool tbody tr[data-host]')).map((tr) => tr.dataset.host).join(' ')"
BULK = '#pool-selection button[data-action="priority"]'
BULK_DISABLED = f"document.querySelector('{BULK}').disabled"
RENDER = "document.getElementById('pool-filter').dispatchEvent(new Event('input'))"   # the table drawn again, as a poll does
# per row, [the first cell is tinted, the State cell is tinted, the State cell has a colour]: every
# other row of the table is lightly tinted, the State cell too, over its colour
STRIPES = ("[...document.querySelectorAll('#pool tbody tr[data-host]')].map((tr) => { "
           "const first = getComputedStyle(tr.children[0]), state = getComputedStyle(tr.querySelector('td.state')); "
           "return [first.backgroundImage !== 'none', state.backgroundImage !== 'none', "
           "state.backgroundColor !== 'rgba(0, 0, 0, 0)']; })")


# the load of a host: the CPU cell of a01
CPU = f"({ROW} ? {ROW}.querySelector('td.cpu').textContent : null)"


def cell(name: str) -> str:
    """The selector of the button of the Priority cell of host *name*."""
    return f'#pool tbody tr[data-host="{name}"] td.priority button'


def shown(name: str) -> str:
    """The priority the row of host *name* shows, as a JavaScript expression ('' without row)."""
    return f"(document.querySelector('{cell(name)}') || {{textContent: ''}}).textContent"


# the drain: the buttons of the Actions cell of a01 (Enable / Disable, Wake, Drain, Power off), the
# checkbox of its row and the buttons of the bar
CHECKBOX = '#pool tbody tr[data-host="a01"] td.select input'
BAR_ENABLE = '#pool-selection button[data-action="enable"]'
BAR_DRAIN = '#pool-selection button[data-action="drain"]'
BAR_ALLOW = '#pool-selection button[data-action="allow-local-drain"]'
BAR_PRUNE = '#pool-selection button[data-action="prune-images"]'
# the messages shown in a corner of the page, the last one's text ('' without any)
TOAST = "(Array.from(document.querySelectorAll('#toasts .toast')).pop() || {textContent: ''}).textContent"
TOAST_IS_ERROR = "Array.from(document.querySelectorAll('#toasts .toast')).pop().classList.contains('error')"
BAR_FORBID = '#pool-selection button[data-action="forbid-local-drain"]'
FLAGS = f"({ROW} ? {ROW}.querySelector('td.flags').textContent : null)"
FLAGS_TITLE = f"{ROW}.querySelector('td.flags').title"
# the Last error cell of a01 and its tooltip (the whole text)
ERROR = f"({ROW} ? {ROW}.querySelector('td.error').textContent : null)"
ERROR_TITLE = f"{ROW}.querySelector('td.error').title"
ERROR_WIDTH = 60                                              # ERROR_WIDTH of pool.js and of the tool


# the capacity of the whole host and the share of it its projects may fill: the cells of a row, the
# dialog of the share and its field, the button of the bar, Reset to initial settings and its dialog
CAPACITY = f"({ROW} ? {ROW}.querySelector('td.capacity').textContent : null)"
CAPACITY_TITLE = f"{ROW}.querySelector('td.capacity').title"
USABLE_DIALOG = "document.querySelector('dialog.pool-usable')"
USABLE_OPEN = f"Boolean({USABLE_DIALOG} && {USABLE_DIALOG}.open)"
USABLE_TITLE = f"{USABLE_DIALOG}.querySelector('h2').textContent"
PERCENT_FIELD = f"{USABLE_DIALOG}.querySelector('input[name=\"percent\"]')"
PERCENT_FOCUSED = f"document.activeElement === {PERCENT_FIELD}"
USABLE_CANCEL = 'dialog.pool-usable .buttons button[type="button"]'
BULK_USABLE = '#pool-selection button[data-action="usable-capacity"]'
RESET = '#pool-reset'
RESET_DISABLED = "document.getElementById('pool-reset').disabled"
RESET_TOOLTIP = "document.getElementById('pool-reset').title"
RESET_DIALOG = "document.querySelector('dialog.pool-reset')"
RESET_OPEN = f"Boolean({RESET_DIALOG} && {RESET_DIALOG}.open)"
RESET_LINES = f"Array.from({RESET_DIALOG}.querySelectorAll('li')).map((li) => li.textContent)"
RESET_CANCEL = 'dialog.pool-reset .buttons button:not(.primary)'
RESET_CONFIRM = 'dialog.pool-reset .buttons button.primary'


def usable_cell(name: str) -> str:
    """The selector of the button of the Usable capacity cell of host *name*."""
    return f'#pool tbody tr[data-host="{name}"] td.usable button'


def usable(name: str) -> str:
    """The share the row of host *name* shows, as a JavaScript expression ('' without row)."""
    return f"(document.querySelector('{usable_cell(name)}') || {{textContent: ''}}).textContent"


def by_hand(selector: str) -> str:
    """``[marked as set by hand, drawn in bold, tooltip]`` of the button of a setting."""
    return (f"(() => {{ const b = document.querySelector('{selector}'); "
            f"return [b.classList.contains('by-hand'), getComputedStyle(b).fontWeight === '700', b.title]; }})()")


def action(n: int) -> str:
    """The selector of the *n*-th button of the Actions cell of a01."""
    return f'#pool tbody tr[data-host="a01"] td.actions button:nth-child({n})'


def button(selector: str) -> str:
    """``[text, disabled, tooltip]`` of a button, as a JavaScript expression (null without it)."""
    return (f"(() => {{ const b = document.querySelector('{selector}'); "
            f"return b ? [b.textContent, b.disabled, b.title] : null; }})()")


def is_button(selector: str, text: str, *, disabled: bool = False, title: str = '') -> str:
    """Whether the button shows *text*, is *disabled* and has the tooltip *title*: a JavaScript
    expression to wait for."""
    wanted = json.dumps([text, disabled, title], separators=(',', ':'))
    return f"JSON.stringify({button(selector)}) === {json.dumps(wanted)}"


@contextlib.asynccontextmanager
async def browser_of(tmp_path, state, host_over=None, agent_over=None, mock_env=None):
    """The harness (proxy mode, the real web directory, its only host disabled by the
    configuration unless *host_over* says otherwise, the state file *state*, *agent_over* in the
    agent.toml of its agent, *mock_env*: the ``MOCK_*`` variables of its fake ``sre``), the
    identity proxy making the browser the instructor, and the browser: ``(h, browser, url)``."""
    over = {**P.PROXY_OVER, 'admin': {'token': ADMIN, 'state_file': str(state)}, 'pool': QUIET_POOL}
    h = P.Harness(tmp_path, auth_mode='proxy', web_over=over, agent_over=agent_over, mock_env=mock_env,
                  host_over={'enabled': False} if host_over is None else host_over)
    h.web_dir = WEB
    async with h:
        proxy = IdentityProxy(f'http://127.0.0.1:{h.client.port}', PROF)
        await proxy.start()
        try:
            async with Browser(CHROME) as browser:
                yield h, browser, proxy.url
        finally:
            await proxy.close()


class TestPoolPage:
    def test_cpu_of_the_host(self, tmp_path, monkeypatch):
        """The CPU cell of a host: the cores its projects are counted for / those they may use
        (its processors by ``cpu_target``).  The page lists no cost of a lab any more, and never
        asks them: they are the Costs table… button of the Open page."""
        from sreweb.agent import app as agent_app
        monkeypatch.setattr(agent_app, '_mem_available_mb', lambda path=None: 12000)
        monkeypatch.setattr(agent_app, '_mem_total_mb', lambda path=None: 16000)
        monkeypatch.setattr(agent_app.os, 'cpu_count', lambda: 8)
        asked = []

        async def go():
            async with browser_of(tmp_path, tmp_path / 'state' / 'pool.json', host_over={}) as (h, browser, url):
                pool = h.portal.pool
                costs_view = pool.costs_view
                pool.costs_view = lambda: (asked.append(1), costs_view())[1]
                pool.costs.declare([{'name': 'sre/dhcp.py', 'weight': 15}])
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{CPU} === '0.0 / 5.6'", what="the CPU cell of the host")    # 8 cores, 70 %
                assert await page.evaluate("document.querySelectorAll('table').length") == 1
                assert await page.evaluate("document.querySelector('#pool-costs-box, details') === null")
                assert 'sre/dhcp.py' not in await page.evaluate("document.body.textContent")
                assert asked == []                          # the page was polled once: it drew the CPU cell
        P.run(go())

    def test_virtual_machine_of_a_host(self, tmp_path, monkeypatch):
        """A host that runs some labs in a virtual machine (the kathara-kvm engine): the tooltip
        of its Flags cell tells what the machine may take, what it holds of the host and what it
        has left for projects; with ``capacity = "resources"``, a machine that takes no more
        project is *vm full* in the row and in the status line."""
        import shutil
        import subprocess
        import sys
        import tempfile
        from fake_docker import FakeVirtualMachine
        from sreweb.agent import app as agent_app
        monkeypatch.setattr(agent_app, '_mem_available_mb', lambda path=None: 12000)
        monkeypatch.setattr(agent_app, '_mem_total_mb', lambda path=None: 16000)
        monkeypatch.setattr(agent_app.os, 'cpu_count', lambda: 8)
        engines = {'MOCK_ENGINES': json.dumps(['podman', 'kathara-kvm']),
                   'MOCK_LAB_ENGINES': json.dumps({'s4/tp_ssh': ['kathara', 'kathara-kvm']})}
        short = tempfile.mkdtemp(prefix='sre-vm-', dir='/tmp')          # a unix socket path is limited

        async def go():
            # 1800 MiB at most, 1024 of them the guest's: one project of a lab never seen (512 MiB)
            vm = FakeVirtualMachine(short, memory_mb=1800)
            async with browser_of(tmp_path, tmp_path / 'state' / 'pool.json', host_over={}, mock_env=engines,
                                  agent_over={'usage': vm.config(interval=0)}) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                down = 'virtual machine: not running (1.8 GiB at most), 0.8 GiB left for projects'
                await page.wait_for(f"{ROW} && {FLAGS_TITLE} === {json.dumps(down)}", what="the machine, down")
                assert 'vm full' not in await page.evaluate(FLAGS)
                # a project of the lab only the machine runs, started on the host itself
                env = {'PATH': '/usr/bin:/bin', 'SRE_PUB_DIR': str(h.pub), 'LOGNAME': 'root', 'SUDO_USER': 'bob',
                       'USER_USERNAME': 'bob', **engines}
                started = subprocess.run([sys.executable, '-W', 'ignore', str(P.MOCK), '--user', 'start', 's4/tp_ssh'],
                                         capture_output=True, env=env, timeout=60)
                assert started.returncode == 0, started.stderr.decode()
                vm.holds(guest_mb=900, qemu_mb=40)
                running = 'virtual machine: 0.9 of 1.8 GiB held, 0.3 GiB left for projects'
                await page.wait_for(f"{FLAGS_TITLE} === {json.dumps(running)}", timeout=POLL, what="the machine, running")
                # the hosts judged by their number of projects: the machine is shown, and decides nothing
                assert 'vm full' not in await page.evaluate(FLAGS)
                assert 'vm full' not in await page.evaluate(STATUS)
                h.portal.pool.capacity = 'resources'
                await page.wait_for(f"{FLAGS}.includes('vm full')", timeout=POLL, what="the flag of a full machine")
                await page.wait_for(f"{STATUS}.includes('vm full: a01')", timeout=POLL, what="the status line")
                assert await page.evaluate(FLAGS_TITLE) == running
        try:
            P.run(go())
        finally:
            shutil.rmtree(short, ignore_errors=True)

    def test_usable_capacity_of_a_host(self, tmp_path, monkeypatch):
        """The share of a host its projects may fill (``total_usable_capacity``): its Usable
        capacity cell, no flag, and the cores of the CPU cell are those of the share; changed
        with ``sre-web-tool usable-capacity``, the row follows at the next poll."""
        from sreweb.agent import app as agent_app
        monkeypatch.setattr(agent_app, '_mem_available_mb', lambda path=None: 12000)
        monkeypatch.setattr(agent_app, '_mem_total_mb', lambda path=None: 16000)
        monkeypatch.setattr(agent_app.os, 'cpu_count', lambda: 8)

        async def go():
            async with browser_of(tmp_path, tmp_path / 'state' / 'pool.json',
                                  host_over={'total_usable_capacity': 50}) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{CPU} === '0.0 / 2.8'", what="the CPU cell of half the host")   # 8 cores, 70 %
                assert await page.evaluate(usable('a01')) == '50 %' and 'capacity' not in await page.evaluate(FLAGS)
                h.portal.pool.set_total_usable_capacity('a01', 100)
                await page.wait_for(f"{CPU} === '0.0 / 5.6'", timeout=POLL, what="the CPU cell of the whole host")
                assert await page.evaluate(usable('a01')) == '100 %'
        P.run(go())

    def test_capacity_usable_share_and_reset(self, tmp_path, monkeypatch):
        """The Capacity cell is what the whole host holds, whatever its share; the Usable
        capacity cell opens a dialog that changes the share (a percentage from 1 to 100); a
        value that is not the one of the configuration is in bold, its tooltip naming the
        configured one; Usable capacity… of the bar sets the selected hosts; Reset to initial
        settings lists what changes, and puts the priority and the share of every host back."""
        from sreweb.agent import app as agent_app
        from sreweb.config import check_priority
        monkeypatch.setattr(agent_app, '_mem_available_mb', lambda path=None: 12000)
        monkeypatch.setattr(agent_app, '_mem_total_mb', lambda path=None: 16000)
        monkeypatch.setattr(agent_app.os, 'cpu_count', lambda: 8)
        state = tmp_path / 'state' / 'pool.json'
        token = {'Authorization': f'Bearer {ADMIN}'}

        async def fill(page, value: str):
            """*value* in the field of the dialog in place of what it shows ('' empties it)."""
            await page.evaluate(f"({PERCENT_FIELD}.focus(), {PERCENT_FIELD}.select())")
            if value:
                await page.insert_text(value)
            else:
                await page.evaluate(f"({PERCENT_FIELD}.value = '')")

        async def shares(page, **wanted):
            await page.wait_for(' && '.join(f"{usable(name)} === '{value} %'" for name, value in wanted.items()),
                                timeout=POLL, what=f"the shares {wanted}")

        async def go():
            over = {'priority': '0:1', 'total_usable_capacity': 80}
            async with browser_of(tmp_path, state, host_over=over) as (h, browser, url):
                for name in ('b02', 'b03'):       # two more hosts, down: a share is set on any host
                    body = {'name': name, 'url': 'http://127.0.0.1:9', 'token': P.TOKEN}
                    assert (await h.client.post('/api/pool/hosts', json=body, headers=token)).status == 201
                page = await browser.page(f'{url}/pool')
                await shares(page, a01=80, b02=100, b03=100)
                # the whole host: 16000 MiB less the 1024 of the reserve, 8 processors by 70 %; the
                # tooltip tells the part its projects may fill; a host that is down tells nothing
                await page.wait_for(f"{CAPACITY} === '14.6 GiB · 5.6 cores'", what="the capacity of the host")
                assert await page.evaluate(CAPACITY_TITLE) == '80 % usable: 11.7 GiB · 4.5 cores'
                assert await page.evaluate("document.querySelector('#pool tbody tr[data-host=\"b02\"] td.capacity').textContent") == ''
                # nothing was set by hand: nothing in bold, nothing to reset
                marked, bold, tooltip = await page.evaluate(by_hand(usable_cell('a01')))
                assert (marked, bold) == (False, False) and 'set by hand' not in tooltip
                assert await page.evaluate(RESET_DISABLED) is True
                assert await page.evaluate(RESET_TOOLTIP) == 'Every host has the priority and the usable capacity of the configuration'
                assert await page.evaluate(f"document.querySelector('{BULK_USABLE}').disabled") is True
                # the dialog of a row: the share of the host, kept open and focused when the table is drawn again
                await page.click(usable_cell('a01'))
                await page.wait_for(f"{USABLE_OPEN} && {PERCENT_FOCUSED}", what="the dialog of a01")
                assert 'a01' in await page.evaluate(USABLE_TITLE) and await page.evaluate(f"{PERCENT_FIELD}.value") == '80'
                assert await page.evaluate(f"getComputedStyle({USABLE_DIALOG}).width") == '440px'
                await page.evaluate(RENDER)
                assert await page.evaluate(f"{USABLE_OPEN} && {PERCENT_FOCUSED}") is True
                # what is no percentage from 1 to 100 is not taken
                for bad in ('101', '0', '-5', '12.5', ''):
                    await fill(page, bad)
                    await page.press_enter()
                    assert await page.evaluate(USABLE_OPEN) is True, bad
                assert h.portal.pool.runtime['a01'].total_usable_capacity == 80
                await fill(page, '50')
                await page.press_enter()
                await page.wait_for(f"{USABLE_DIALOG} === null", what="the dialog closed")
                await shares(page, a01=50)
                assert json.loads(state.read_text())['total_usable_capacity'] == {'a01': {'value': 50, 'configured': 80}}
                # the capacity is still the whole host's, its tooltip and the CPU cell follow the share
                assert await page.evaluate(CAPACITY) == '14.6 GiB · 5.6 cores'
                assert await page.evaluate(CAPACITY_TITLE) == '50 % usable: 7.3 GiB · 2.8 cores'
                assert await page.evaluate(CPU) == '0.0 / 2.8' and 'capacity' not in await page.evaluate(FLAGS)
                # set by hand: in bold, the tooltip names the value of the configuration; not the priority
                marked, bold, tooltip = await page.evaluate(by_hand(usable_cell('a01')))
                assert (marked, bold) == (True, True) and tooltip.endswith('set by hand, the configuration says 80 %')
                assert (await page.evaluate(by_hand(cell('a01'))))[:2] == [False, False]
                assert (await page.evaluate(by_hand(usable_cell('b02'))))[:2] == [False, False]
                # cancelled: nothing changes
                await page.click(usable_cell('b02'))
                await page.wait_for(f"{USABLE_OPEN} && {PERCENT_FOCUSED}", what="the dialog of b02")
                await page.insert_text('7')
                await page.click(USABLE_CANCEL)
                await page.wait_for(f"{USABLE_DIALOG} === null", what="the dialog cancelled")
                assert h.portal.pool.runtime['b02'].total_usable_capacity == 100
                # the column sorted: the smallest share first, then the largest
                await page.click('#pool th[data-sort="total_usable_capacity"]')
                assert await page.evaluate(ORDER) == 'a01 b02 b03'
                await page.click('#pool th[data-sort="total_usable_capacity"]')
                assert await page.evaluate(ORDER) == 'b03 b02 a01'
                await page.click('#pool th[data-sort="name"]')
                # the bar: the share is shown first only when the selected hosts have the same
                await page.click('#pool-select-all')
                await page.click(BULK_USABLE)
                await page.wait_for(f"{USABLE_OPEN} && {PERCENT_FOCUSED}", what="the dialog of the selection")
                assert '3' in await page.evaluate(USABLE_TITLE) and await page.evaluate(f"{PERCENT_FIELD}.value") == ''
                await page.insert_text('60')
                await page.press_enter()
                await page.wait_for(f"{USABLE_DIALOG} === null", what="the dialog of the selection closed")
                await shares(page, a01=60, b02=60, b03=60)
                assert json.loads(state.read_text())['total_usable_capacity'] == {
                    'a01': {'value': 60, 'configured': 80}, 'b02': {'value': 60, 'configured': 100},
                    'b03': {'value': 60, 'configured': 100}}
                await page.click(BULK_USABLE)
                await page.wait_for(f"{USABLE_OPEN} && {PERCENT_FOCUSED}", what="the dialog of the selection again")
                assert await page.evaluate(f"{PERCENT_FIELD}.value") == '60'
                await page.click(USABLE_CANCEL)
                await page.wait_for(f"{USABLE_DIALOG} === null", what="the dialog of the selection cancelled")
                # a priority set by hand too (as sre-web-tool priority does): in bold at the next poll
                h.portal.pool.set_priority('b02', check_priority('2:3', 'priority'))
                await page.wait_for(f"{shown('b02')} === '2:3'", timeout=POLL, what="the priority of b02")
                marked, bold, tooltip = await page.evaluate(by_hand(cell('b02')))
                assert (marked, bold) == (True, True) and tooltip.endswith('set by hand, the configuration says 0:0')
                # Reset to initial settings: its dialog lists what changes on each host; Cancel changes nothing
                assert await page.evaluate(RESET_DISABLED) is False
                assert await page.evaluate(RESET_TOOLTIP) == ('The priority or the usable capacity of 3 host(s) was changed: '
                                                              'back to the values of the configuration')
                await page.click(RESET)
                await page.wait_for(RESET_OPEN, what="the dialog of the reset")
                assert await page.evaluate(RESET_LINES) == [
                    'a01: usable capacity 60 % → 80 %',
                    'b02: priority 2:3 → 0:0, usable capacity 60 % → 100 %',
                    'b03: usable capacity 60 % → 100 %']
                assert await page.evaluate(f"getComputedStyle({RESET_DIALOG}).width") == '520px'
                await page.click(RESET_CANCEL)
                await page.wait_for(f"{RESET_DIALOG} === null", what="the dialog of the reset cancelled")
                assert h.portal.pool.runtime['b02'].priority == (2, 3) and h.portal.pool.runtime['a01'].total_usable_capacity == 60
                # confirmed: every host has the values of the configuration again, nothing is left in the file
                await page.click(RESET)
                await page.wait_for(RESET_OPEN, what="the dialog of the reset again")
                await page.click(RESET_CONFIRM)
                await page.wait_for(f"{RESET_DIALOG} === null", what="the dialog of the reset closed")
                await shares(page, a01=80, b02=100, b03=100)
                await page.wait_for(f"{shown('b02')} === '0:0' && {shown('a01')} === '0:1'", what="the priorities back")
                saved = json.loads(state.read_text())
                assert saved['priority'] == {} and saved['total_usable_capacity'] == {}
                assert await page.evaluate(RESET_DISABLED) is True
                for selector in (usable_cell('a01'), usable_cell('b02'), cell('b02')):
                    assert (await page.evaluate(by_hand(selector)))[:2] == [False, False], selector
                assert page.errors == []
        P.run(go())

    def test_enabled_host_kept_and_unsaved_state_told(self, tmp_path):
        state = tmp_path / 'state' / 'pool.json'

        async def go():
            async with browser_of(tmp_path / 'first', state) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{STATE} === 'disabled'", what="the host disabled by the configuration")
                assert await page.evaluate(UNSAVED) is False and 'NOT saved' not in await page.evaluate(STATUS)
                await page.click(ENABLE)
                await page.wait_for(f"{STATE} === 'up'", what="the host enabled")
                assert json.loads(state.read_text())['enabled'] == ['a01']
                # the state file cannot be written: the status line says it, in red, at the next poll
                h.portal.pool.state_error = 'Read-only file system'
                await page.wait_for(UNSAVED, timeout=POLL, what="the status line of an unsaved state")
                status = await page.evaluate(STATUS)
                assert 'the changes are NOT saved' in status and status.endswith('Read-only file system')
                assert await page.evaluate(STATUS_COLOR) != await page.evaluate(MUTED_COLOR)
                h.portal.pool.state_error = ''
                await page.wait_for(f"!{UNSAVED}", timeout=POLL, what="the status line of a saved state")
                assert 'NOT saved' not in await page.evaluate(STATUS)
            # the portal started again on the same configuration and state file: still enabled
            async with browser_of(tmp_path / 'again', state) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{ROW} !== null", what="the row of the host")
                assert await page.evaluate(STATE) == 'up'
        P.run(go())

    def test_priority_of_a_host_and_of_the_selection(self, tmp_path):
        """The Priority cell (group:order) opens a dialog that survives the table being drawn
        again; the two numbers typed are saved by the portal and shown; the column sorts on the
        group, then the order; Priority… of the bar sets the group, the order or both on every
        selected host, each keeping the number left empty; a portal started again shows them."""
        state = tmp_path / 'state' / 'pool.json'
        token = {'Authorization': f'Bearer {ADMIN}'}

        async def fill(page, field: str, value: str):
            """*value* in a field of the dialog in place of what it shows ('' empties it)."""
            await page.evaluate(f"({field}.focus(), {field}.select())")
            if value:
                await page.insert_text(value)         # the field is selected: the text replaces what it showed
            else:
                await page.evaluate(f"({field}.value = '')")

        async def set_in_dialog(page, group, order):
            """The group and the order typed in the open dialog (None: the field as it is), then Enter."""
            await page.wait_for(f"{DIALOG_OPEN} && {FIELD_FOCUSED}", what="the dialog, its first field focused")
            if group is not None:
                await fill(page, GROUP_FIELD, group)
            if order is not None:
                await fill(page, ORDER_FIELD, order)
            await page.press_enter()
            await page.wait_for(f"{DIALOG} === null", what="the dialog closed")

        async def go():
            async with browser_of(tmp_path / 'first', state, host_over={'priority': '0:1'}) as (h, browser, url):
                for name in ('b02', 'b03'):       # two more hosts, down: a priority is set on any host
                    body = {'name': name, 'url': 'http://127.0.0.1:9', 'token': P.TOKEN}
                    assert (await h.client.post('/api/pool/hosts', json=body, headers=token)).status == 201
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{shown('b03')} === '0:0'", what="the rows of the three hosts")
                assert await page.evaluate(shown('a01')) == '0:1' and await page.evaluate(shown('b02')) == '0:0'
                assert await page.evaluate(BULK_DISABLED) is True
                # every other row is lightly tinted, its State cell included, which keeps its colour
                assert await page.evaluate(ORDER) == 'a01 b02 b03'
                assert await page.evaluate(STRIPES) == [[False, False, True], [True, True, True], [False, False, True]]
                # the dialog of a row: the two numbers of the host, kept open and focused when the table is drawn again
                await page.click(cell('a01'))
                await page.wait_for(f"{DIALOG_OPEN} && {FIELD_FOCUSED}", what="the dialog of a01")
                assert 'a01' in await page.evaluate(DIALOG_TITLE) and await page.evaluate(VALUES) == ['0', '1']
                await page.evaluate(RENDER)
                assert await page.evaluate(f"{DIALOG_OPEN} && {FIELD_FOCUSED}") is True
                await set_in_dialog(page, '2', '4')
                await page.wait_for(f"{shown('a01')} === '2:4'", what="the new priority of a01")
                assert json.loads(state.read_text())['priority'] == {'a01': {'value': '2:4', 'configured': '0:1'}}
                # cancelled: nothing changes; a number out of the range is not taken, nor a field left
                # empty (one host: both numbers are asked)
                await page.click(cell('b02'))
                await page.wait_for(DIALOG_OPEN, what="the dialog of b02")
                await page.click(CANCEL)
                await page.wait_for(f"{DIALOG} === null", what="the dialog cancelled")
                await page.click(cell('b02'))
                await page.wait_for(f"{DIALOG_OPEN} && {FIELD_FOCUSED}", what="the dialog of b02 again")
                await page.insert_text('10000')
                await page.press_enter()
                assert await page.evaluate(DIALOG_OPEN) is True and await page.evaluate(shown('b02')) == '0:0'
                await fill(page, GROUP_FIELD, '1')
                await fill(page, ORDER_FIELD, '')
                await page.press_enter()
                assert await page.evaluate(DIALOG_OPEN) is True and await page.evaluate(shown('b02')) == '0:0'
                await page.click(CANCEL)
                await page.wait_for(f"{DIALOG} === null", what="the dialog cancelled again")
                assert h.portal.pool.runtime['b02'].priority == (0, 0)
                # negative numbers; the order alone, the group kept
                await page.click(cell('b03'))
                await set_in_dialog(page, '-1', '9')
                await page.wait_for(f"{shown('b03')} === '-1:9'", what="the new priority of b03")
                await page.click(cell('b02'))
                await set_in_dialog(page, None, '-2')
                await page.wait_for(f"{shown('b02')} === '0:-2'", what="the new priority of b02")
                # the column sorted on the group, then the order: the lowest first, then the highest first
                assert await page.evaluate(ORDER) == 'a01 b02 b03'                 # by name
                await page.click('#pool th[data-sort="priority"]')
                assert await page.evaluate(ORDER) == 'b03 b02 a01'
                await page.click('#pool th[data-sort="priority"]')
                assert await page.evaluate(ORDER) == 'a01 b02 b03'
                # the bar: a number is shown first only when the selected hosts share it, and a field
                # left empty leaves that number of each host: the group alone for all of them
                await page.click('#pool-select-all')
                assert await page.evaluate(BULK_DISABLED) is False
                await page.click(BULK)
                await page.wait_for(f"{DIALOG_OPEN} && {FIELD_FOCUSED}", what="the dialog of the selection")
                assert '3' in await page.evaluate(DIALOG_TITLE) and await page.evaluate(VALUES) == ['', '']
                await set_in_dialog(page, '5', None)
                await page.wait_for(' && '.join(f"{shown(name)} === '{value}'" for name, value in
                                                (('a01', '5:4'), ('b02', '5:-2'), ('b03', '5:9'))),
                                    what="the group of the three hosts, their orders kept")
                saved = json.loads(state.read_text())['priority']
                assert saved == {'a01': {'value': '5:4', 'configured': '0:1'},
                                 'b02': {'value': '5:-2', 'configured': '0:0'},
                                 'b03': {'value': '5:9', 'configured': '0:0'}}
                # the selection again: the group they share is shown first, not the order; the order alone
                await page.click(BULK)
                await page.wait_for(f"{DIALOG_OPEN} && {FIELD_FOCUSED}", what="the dialog of the selection again")
                assert await page.evaluate(VALUES) == ['5', '']
                await set_in_dialog(page, None, '7')
                await page.wait_for(' && '.join(f"{shown(name)} === '5:7'" for name in ('a01', 'b02', 'b03')),
                                    what="the priority of the three hosts")
                # both numbers are shared now; nothing asked (both fields emptied) changes nothing
                await page.click(BULK)
                await page.wait_for(f"{DIALOG_OPEN} && {FIELD_FOCUSED}", what="the dialog of the selection, third time")
                assert await page.evaluate(VALUES) == ['5', '7']
                await set_in_dialog(page, '', '')
                assert [str(h.portal.pool.runtime[name].priority) for name in ('a01', 'b02', 'b03')] == ['5:7'] * 3
                assert page.errors == []
            # the portal started again on the same configuration and state file
            async with browser_of(tmp_path / 'again', state, host_over={'priority': '0:1'}) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{shown('b03')} === '5:7'", what="the rows of the three hosts")
                assert await page.evaluate(shown('a01')) == '5:7' and await page.evaluate(shown('b02')) == '5:7'
        P.run(go())

    def test_enable_cancels_a_drain(self, tmp_path):
        """The row of a draining host has Enable in place of Drain, and the Enable of the bar
        applies to it: both cancel the drain; neither does once the power off is sent."""
        state = tmp_path / 'state' / 'pool.json'

        async def go():
            async with browser_of(tmp_path / 'first', state, host_over={}) as (h, browser, url):
                runtime = h.portal.pool.runtime['a01']
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{STATE} === 'up'", what="the host up")
                assert await page.evaluate(button(action(1))) == ['Disable', False, '']
                assert await page.evaluate(button(action(3))) == ['Drain', False, '']
                # the row: Drain, then Enable in its place (green, as the Enable of a disabled host)
                await page.click(action(3))
                await page.wait_for(is_button(action(3), 'Enable', title='cancels the drain'),
                                    what="Enable in place of Drain")
                assert await page.evaluate(STATE) == 'draining'
                assert list(json.loads(state.read_text())['drain']) == ['a01']
                assert await page.evaluate(button(action(1))) == ['Disable', False, '']
                assert await page.evaluate(f"document.querySelector('{action(3)}').className") == 'ok'
                await page.click(action(3))
                await page.wait_for(is_button(action(3), 'Drain'), what="Drain back in the row")
                assert await page.evaluate(STATE) == 'up' and runtime.drain is False
                assert json.loads(state.read_text())['drain'] == {}
                # the bar: its Enable skips an enabled host, unless it drains
                await page.click(CHECKBOX)
                await page.wait_for(f"!document.querySelector('{BAR_DRAIN}').disabled", what="Drain of the bar")
                assert (await page.evaluate(button(BAR_ENABLE)))[1] is True
                await page.click(BAR_DRAIN)
                await page.wait_for(f"{STATE} === 'draining' && !document.querySelector('{BAR_ENABLE}').disabled",
                                    what="Enable of the bar for the draining host")
                assert runtime.drain is True
                await page.click(BAR_ENABLE)
                await page.wait_for(f"{STATE} === 'up'", what="the drain cancelled from the bar")
                assert runtime.drain is False and json.loads(state.read_text())['drain'] == {}
                # the power off is sent: the host is going down, its drain is not cancelled any more
                runtime.drain, runtime.power_off_sent = True, time.monotonic()
                await page.wait_for(is_button(action(3), 'Enable', disabled=True, title='power off sent'),
                                    timeout=POLL, what="Enable disabled once the power off is sent")
                assert (await page.evaluate(button(BAR_ENABLE)))[1] is True
                assert page.errors == []
        P.run(go())

    def test_drain_of_a_disabled_host(self, tmp_path):
        """A disabled host is never powered off, so Drain does not apply to it: unless its agent
        says a drain powers it off all the same (``allow_power_off_when_disabled``); the Enable
        of a disabled host that drains says that it cancels the drain."""
        async def go():
            # the agent does not say so: as before
            async with browser_of(tmp_path / 'first', tmp_path / 'state1' / 'pool.json') as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{STATE} === 'disabled'", what="the host disabled")
                await page.wait_for(is_button(action(4), 'Power off', disabled=True,
                                              title='the agent does not allow it (allow_power_off)'),
                                    what="the status of the agent on the page")
                assert await page.evaluate(button(action(1))) == ['Enable', False, '']
                assert await page.evaluate(button(action(3))) == ['Drain', True, 'the host is disabled']
                await page.click(CHECKBOX)
                await page.wait_for(f"!document.querySelector('{BAR_ENABLE}').disabled", what="Enable of the bar")
                assert await page.evaluate(button(BAR_DRAIN)) == ['Drain', True, 'applies to none of the selected hosts']
                assert page.errors == []
            # it does: Drain applies to the disabled host, from the row and from the bar
            state = tmp_path / 'state2' / 'pool.json'
            async with browser_of(tmp_path / 'second', state,
                                  agent_over={'allow_power_off_when_disabled': True}) as (h, browser, url):
                runtime = h.portal.pool.runtime['a01']
                page = await browser.page(f'{url}/pool')
                await page.wait_for(is_button(action(3), 'Drain'), what="Drain of the disabled host")
                assert await page.evaluate(STATE) == 'disabled'
                assert await page.evaluate(button(action(1))) == ['Enable', False, '']
                await page.click(action(3))
                await page.wait_for(is_button(action(3), 'Drain', disabled=True, title='already draining'),
                                    what="the disabled host draining")
                assert await page.evaluate(STATE) == 'disabled' and await page.evaluate(FLAGS) == 'drain'
                assert runtime.drain is True and runtime.enabled is False
                assert list(json.loads(state.read_text())['drain']) == ['a01']
                # its Enable cancels the drain (and enables the host): the tooltip says so
                assert await page.evaluate(button(action(1))) == ['Enable', False, 'cancels the drain']
                await page.click(action(1))
                await page.wait_for(f"{STATE} === 'up'", what="the host enabled")
                assert runtime.drain is False and await page.evaluate(button(action(3))) == ['Drain', False, '']
                # disabled again: the Drain of the bar applies to it
                await page.click(action(1))
                await page.wait_for(f"{STATE} === 'disabled'", what="the host disabled again")
                await page.click(CHECKBOX)
                await page.wait_for(f"!document.querySelector('{BAR_DRAIN}').disabled", what="Drain of the bar")
                await page.click(BAR_DRAIN)
                await page.wait_for(f"{FLAGS} === 'drain'", what="the disabled host drained from the bar")
                assert await page.evaluate(STATE) == 'disabled' and runtime.drain is True
                assert page.errors == []
        P.run(go())

    def test_local_drain(self, tmp_path):
        """A drain the host asked for itself (`sre set-drain` there, here its request file): the
        flag, Enable in place of Drain, which cancels it on the agent, and the two buttons of the
        bar that forbid and allow the local drains of the selected hosts."""
        from SRE import local_drain
        state = tmp_path / 'state' / 'pool.json'

        async def go():
            async with browser_of(tmp_path / 'first', state, host_over={},
                                  agent_over={'allow_local_drain': True}) as (h, browser, url):
                request = local_drain.request_path(str(h.pub))
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{FLAGS} === 'local drain allowed'", what="the host allowed to drain itself")
                assert await page.evaluate(STATE) == 'up'
                assert await page.evaluate(button(action(3))) == ['Drain', False, '']
                # the bar: Forbid applies to the selected host, Allow does not (it is allowed already)
                await page.click(CHECKBOX)
                await page.wait_for(f"!document.querySelector('{BAR_FORBID}').disabled", what="Forbid of the bar")
                assert await page.evaluate(button(BAR_ALLOW)) == [
                    'Allow local drain', True, 'applies to none of the selected hosts']
                # the host asks for its drain: seen at a poll of the page
                local_drain.write_request(request, local_drain.boot_id())
                await page.wait_for(f"{FLAGS} === 'local drain'", timeout=POLL, what="the flag of the local drain")
                assert await page.evaluate(STATE) == 'draining'
                assert await page.evaluate(FLAGS_TITLE) == 'drain asked on the host itself (sre set-drain)'
                assert await page.evaluate(button(action(3))) == ['Enable', False, 'cancels the drain']
                # the drain of the host, not one of the portal: nothing of it in the state file
                assert h.portal.pool.runtime['a01'].drain is False
                assert not state.exists() or json.loads(state.read_text())['drain'] == {}
                # Enable of the row cancels it, on the agent
                await page.click(action(3))
                await page.wait_for(is_button(action(3), 'Drain'), what="Drain back in the row")
                assert await page.evaluate(STATE) == 'up' and await page.evaluate(FLAGS) == 'local drain allowed'
                assert not os.path.exists(request)
                # forbidden from the bar (the agent.toml of the host allows it: the flag says so), then allowed
                await page.click(BAR_FORBID)
                await page.wait_for(f"{FLAGS} === 'local drain forbidden'", what="the local drain forbidden")
                assert await page.evaluate(button(BAR_FORBID)) == [
                    'Forbid local drain', True, 'applies to none of the selected hosts']
                assert h.agent.local_drain.allowed is False
                local_drain.write_request(request, local_drain.boot_id())      # refused by the agent
                await page.wait_for(RENDER + f", {FLAGS} === 'local drain forbidden'", what="the page drawn again")
                await asyncio.sleep(0.5)
                assert not os.path.exists(request) and await page.evaluate(STATE) == 'up'
                await page.click(BAR_ALLOW)
                await page.wait_for(f"{FLAGS} === 'local drain allowed'", what="the local drain allowed again")
                assert h.agent.local_drain.allowed is True
                assert page.errors == []
        P.run(go())

    def test_prune_old_images(self, tmp_path):
        """Prune old images of the bar: asked to be confirmed, then the host removes its old
        images at once: its flag, the image in the tooltip, the button that no longer applies,
        the status line; at the end a message with what was removed, which stays in the tooltip."""
        state = tmp_path / 'state' / 'pool.json'
        mock_env = {'MOCK_PRUNE_IMAGES': json.dumps(['old:1', '+used:2', '!held:3', 'older:4']),
                    'MOCK_PRUNE_DELAY': '2.5'}

        async def go():
            async with browser_of(tmp_path / 'first', state, host_over={}, mock_env=mock_env) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{STATE} === 'up'", what="the host up")
                assert await page.evaluate(FLAGS) == '' and await page.evaluate(FLAGS_TITLE) == ''
                assert await page.evaluate(button(BAR_PRUNE)) == ['Prune old images', True, 'no host selected']
                assert await page.evaluate(f"document.querySelector('{BAR_PRUNE}').className") == 'danger'
                await page.click(CHECKBOX)
                await page.wait_for(f"!document.querySelector('{BAR_PRUNE}').disabled", what="Prune old images of the bar")
                # the question names the host and what goes; refused, nothing is asked of the host
                await page.evaluate("window.asked = []; window.confirm = (text) => { window.asked.push(text); return false; }")
                await page.click(BAR_PRUNE)
                await asyncio.sleep(0.5)
                asked = await page.evaluate("window.asked")
                assert len(asked) == 1 and asked[0].startswith('Remove the old images of a01? Every image that no lab ')
                assert h.agent.pruner.state == 'idle' and await page.evaluate(FLAGS) == ''
                # confirmed: the host removes them at once
                await page.evaluate("window.confirm = () => true")
                await page.click(BAR_PRUNE)
                await page.wait_for(f"{FLAGS} === 'removing old images'", what="the flag of the removal")
                assert await page.evaluate(button(BAR_PRUNE)) == [
                    'Prune old images', True, 'applies to none of the selected hosts']
                await page.wait_for(f"{STATUS}.includes('old images: being removed on 1 host(s), 0 failed')",
                                    timeout=POLL, what="the status line")
                await page.wait_for(f"['old:1', 'held:3', 'older:4'].includes({FLAGS_TITLE})", timeout=POLL,
                                    what="the image being removed in the tooltip")
                # the end: a message, the flag gone, the figures left in the tooltip of the cell
                figures = '2 old image(s) removed, 2.0 GiB freed, 1 not removed'
                await page.wait_for(f"{TOAST} === 'a01: {figures}'", timeout=POLL + 10, what="the message of the end")
                assert await page.evaluate(TOAST_IS_ERROR) is False
                assert await page.evaluate(FLAGS) == '' and await page.evaluate(FLAGS_TITLE) == figures
                assert not (await page.evaluate(STATUS)).count('old images')
                assert await page.evaluate(button(BAR_PRUNE)) == [
                    'Prune old images', False, 'applies to 1 of the 1 selected host(s)']
                assert page.errors == []
        P.run(go())

    def test_prune_old_images_that_fails(self, tmp_path):
        """A host whose store cannot be listed: the flag stays, with why in the tooltip, and the
        message of the end is an error.  A host that preloads is not asked."""
        state = tmp_path / 'state' / 'pool.json'
        mock_env = {'MOCK_PRUNE_IMAGES': json.dumps('the store is locked'), 'MOCK_PRELOAD_DELAY': '30'}
        why = 'the images of the store cannot be listed, none is removed: the store is locked'

        async def go():
            async with browser_of(tmp_path / 'first', state, host_over={}, mock_env=mock_env) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{STATE} === 'up'", what="the host up")
                await page.evaluate("window.confirm = () => true")
                await page.click(CHECKBOX)
                await page.wait_for(f"!document.querySelector('{BAR_PRUNE}').disabled", what="Prune old images of the bar")
                await page.click(BAR_PRUNE)
                await page.wait_for(f"{FLAGS} === 'prune failed'", timeout=POLL, what="the flag of the failure")
                assert await page.evaluate(FLAGS_TITLE) == why
                await page.wait_for(f"{TOAST} === 'a01: {why}'", what="the message of the failure")
                assert await page.evaluate(TOAST_IS_ERROR) is True
                await page.wait_for(f"{STATUS}.includes('old images: being removed on 0 host(s), 1 failed')",
                                    timeout=POLL, what="the status line")
                # the host preloads: the button does not apply to it (its agent would refuse)
                h.agent.preloader.request()
                assert h.agent.preloader.start()
                await page.wait_for(f"{FLAGS}.startsWith('preloading')", timeout=POLL, what="the host preloading")
                assert await page.evaluate(button(BAR_PRUNE)) == [
                    'Prune old images', True, 'applies to none of the selected hosts']
                assert page.errors == []
        P.run(go())

    def test_saves_unusable(self, tmp_path):
        """A host whose agent.toml names a directory of the saved projects it cannot use (here a
        directory whose marker was never created): the flag, and what its agent found in the Last
        error cell (cut, the whole text in its tooltip) and in the tooltip of the flags, one line
        per flag that has something to say; all gone once the marker exists."""
        from SRE import local_drain
        from sreweb import savestore as store
        from test_agent_saves import store_user
        state = tmp_path / 'state' / 'pool.json'
        directory = tmp_path / 'saves'
        directory.mkdir()
        marker = directory / store.MARKER
        saves = {'dir': str(directory), 'user': store_user(), 'min_free_mb': 0}

        async def go():
            async with browser_of(tmp_path / 'first', state, host_over={},
                                  agent_over={'allow_local_drain': True, 'saves': saves}) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{FLAGS} === 'local drain allowed, saves unusable'",
                                    what="the flag of the unusable saves")
                assert await page.evaluate(STATE) == 'up'
                # what the agent found, as the portal keeps it: the file first
                reason = 'saves: ' + h.portal.pool.status['a01'].saves_error
                assert reason.startswith(f'saves: {marker}: not found (')
                assert await page.evaluate(ERROR_TITLE) == reason and await page.evaluate(FLAGS_TITLE) == reason
                assert await page.evaluate(ERROR) == reason[:ERROR_WIDTH - 1] + '…'
                # a host that can save still takes projects: its buttons are the usual ones
                assert await page.evaluate(button(action(3))) == ['Drain', False, '']
                # another flag with something to say: one line each, in the order of the flags
                local_drain.write_request(local_drain.request_path(str(h.pub)), local_drain.boot_id())
                await page.wait_for(f"{FLAGS} === 'local drain, saves unusable'", timeout=POLL,
                                    what="the two flags")
                assert await page.evaluate(FLAGS_TITLE) == f'drain asked on the host itself (sre set-drain)\n{reason}'
                assert await page.evaluate(ERROR_TITLE) == reason
                # the marker created (once, by the administrator): the agent sees it at its next
                # check, the page at its next poll
                marker.touch()
                assert await h.agent.saves.refresh() is True
                await page.wait_for(f"{FLAGS} === 'local drain'", timeout=POLL, what="the saves usable")
                assert await page.evaluate(f"[{ERROR}, {ERROR_TITLE}]") == ['', '']
                assert await page.evaluate(FLAGS_TITLE) == 'drain asked on the host itself (sre set-drain)'
                assert page.errors == []
        P.run(go())

    def test_no_saves_flag_without_a_directory(self, tmp_path):
        """A host whose agent has no directory of the saved projects is not meant to save: no
        flag, and the Last error cell of an unreachable host is still the error of its poll."""
        state = tmp_path / 'state' / 'pool.json'

        async def go():
            async with browser_of(tmp_path / 'first', state, host_over={}) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{STATE} === 'up'", what="the host up")
                assert await page.evaluate(f"[{FLAGS}, {FLAGS_TITLE}, {ERROR}, {ERROR_TITLE}]") == ['', '', '', '']
                row = h.portal.pool.summary()[0]
                assert (row['saves_configured'], row['saves_error']) == (False, 'not configured')
                assert page.errors == []
        P.run(go())


X11 = f"({ROW} ? {ROW}.querySelector('td.x11').textContent : null)"
X11_TITLE = f"{ROW}.querySelector('td.x11').title"
X11_CLASS = f"{ROW}.querySelector('td.x11').className"
X11_HEADER = "document.querySelector('#pool thead th[data-sort=\"x11\"]').textContent"
# how the X11 cell looks: [its background among the colours of the sheet, its alignment, whether its text
# is muted]; the X11 classes are also the yes / no of the Machines tab (green / red, centred), which must
# not show through
X11_LOOK = (f"(() => {{ const td = {ROW}.querySelector('td.x11'), probe = document.createElement('span'); "
            "document.body.append(probe); "
            "const colour = (name) => { probe.style.backgroundColor = `var(${name})`; "
            "return getComputedStyle(probe).backgroundColor; }; "
            "const known = {[colour('--ok-bg')]: 'ok', [colour('--fail-bg')]: 'fail', 'rgba(0, 0, 0, 0)': 'none'}; "
            "probe.style.color = 'var(--muted)'; const muted = getComputedStyle(probe).color; probe.remove(); "
            "const style = getComputedStyle(td); "
            "return [known[style.backgroundColor] || style.backgroundColor, style.textAlign, style.color === muted]; })()")
NO_SUCH_USER = 'no-such-user-sre-test'


def desktops(runtime_dir, user=None) -> dict:
    """The ``[display]`` of the agent.toml of a test agent that asks for the desktops: *user* (by
    default the account running the tests, ``nobody`` as root, where the agent insists on an
    unprivileged one), an X server and no window manager.  The X server is the interpreter of the
    tests: the agent only looks for it at its start, no desktop is started here."""
    if user is None:
        user = ''
        if os.geteuid() == 0:
            import pwd
            try:
                pwd.getpwnam('nobody')
            except KeyError:
                pytest.skip("running as root without a 'nobody' account for the desktops")
            user = 'nobody'
    return {'enabled': True, 'user': user, 'xvnc_command': sys.executable, 'window_manager_command': '',
            'runtime_dir': str(runtime_dir)}


@pytest.fixture
def short_dir():
    """A short runtime directory for the desktops of the agent (its sockets would live there)."""
    d = Path(tempfile.mkdtemp(prefix='sre-x11-', dir='/tmp'))
    yield d
    shutil.rmtree(d, ignore_errors=True)


class TestX11:
    """The X11 column: whether the graphical machines of the projects of a host get a virtual
    desktop (the Display tab), and why not when its agent.toml asks for them and its agent cannot
    run them (sre1 on 2026-12-08: the account sreweb-x11 missing, nothing told anywhere)."""

    def test_desktops_not_asked_for(self, tmp_path):
        """An agent.toml without [display]: no, muted, nothing in Last error."""
        async def go():
            async with browser_of(tmp_path, tmp_path / 'state' / 'pool.json', host_over={}) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{X11} === 'no'", what="the X11 cell of a host without desktops")
                assert await page.evaluate(X11_HEADER) == 'X11'
                assert await page.evaluate(X11_CLASS) == 'x11 no'
                assert await page.evaluate(X11_LOOK) == ['none', 'left', True]      # muted, not red
                assert await page.evaluate(X11_TITLE) == 'virtual desktops disabled in the agent.toml of the host'
                assert await page.evaluate(f"[{FLAGS}, {ERROR}, {ERROR_TITLE}]") == ['', '', '']
                row = h.portal.pool.summary()[0]
                assert (row['display'], row['display_configured'], row['displays']) == (False, False, 0)
                assert page.errors == []
        P.run(go())

    def test_desktops_unusable(self, tmp_path, short_dir):
        """agent.toml asks for the desktops and the account they run as does not exist: unusable,
        red, the reason of the agent and the hint of the restart as the tooltip, the reason in Last
        error (after the one of the saves, which cannot be used either), no flag."""
        from sreweb import savestore as store
        from test_agent_saves import store_user
        directory = tmp_path / 'saves'
        directory.mkdir()                                     # no marker: the saves are unusable too
        over = {'display': desktops(short_dir, user=NO_SUCH_USER),
                'saves': {'dir': str(directory), 'user': store_user(), 'min_free_mb': 0}}

        async def go():
            async with browser_of(tmp_path / 'first', tmp_path / 'state' / 'pool.json', host_over={},
                                  agent_over=over) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{X11} === 'unusable'", what="the X11 cell of a host whose desktops cannot run")
                reason = f'display.user {NO_SUCH_USER} does not exist'
                assert h.portal.pool.status['a01'].display_error == reason
                assert await page.evaluate(X11_CLASS) == 'x11 unusable'
                assert await page.evaluate(X11_LOOK) == ['fail', 'left', False]
                assert await page.evaluate(X11_TITLE) == \
                    f'{reason}\nchecked when the agent started: restart it once fixed'
                saves = 'saves: ' + h.portal.pool.status['a01'].saves_error
                assert saves.startswith(f'saves: {directory / store.MARKER}: not found (')
                both = f'{saves}; x11: {reason}'
                assert await page.evaluate(ERROR_TITLE) == both
                assert await page.evaluate(ERROR) == both[:ERROR_WIDTH - 1] + '…'
                # the column tells it: the flags only have the saves (which have no column)
                assert await page.evaluate(FLAGS) == 'saves unusable'
                assert page.errors == []
        P.run(go())

    def test_desktops_running(self, tmp_path, short_dir):
        """agent.toml asks for the desktops and the agent can run them: yes, green, how many run."""
        async def go():
            async with browser_of(tmp_path, tmp_path / 'state' / 'pool.json', host_over={},
                                  agent_over={'display': desktops(short_dir)}) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{X11} === 'yes'", what="the X11 cell of a host with desktops")
                assert await page.evaluate(X11_CLASS) == 'x11 yes'
                assert await page.evaluate(X11_LOOK) == ['ok', 'left', False]
                assert await page.evaluate(X11_TITLE) == 'virtual desktops running: 0'
                assert await page.evaluate(f"[{FLAGS}, {ERROR}]") == ['', '']
                assert page.errors == []
        P.run(go())


ENGINES = "document.querySelector('#pool tbody tr[data-host=\"a01\"] td.engines')"


class TestEngines:
    def test_the_engines_of_a_host(self, tmp_path):
        """The Engines cell of a host: the container engines it may run a project with, the
        default one first and in bold; nothing for an agent that does not tell them."""
        async def go():
            env = {'MOCK_ENGINES': '["podman", "kathara"]'}
            async with browser_of(tmp_path, tmp_path / 'state' / 'pool.json', host_over={},
                                  mock_env=env) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{ENGINES} && {ENGINES}.textContent === 'podman, kathara'", what="the Engines cell")
                assert await page.evaluate(f"[...{ENGINES}.querySelectorAll('strong')].map((e) => e.textContent)") == ['podman']
                assert await page.evaluate(f"getComputedStyle({ENGINES}.querySelector('strong')).fontWeight") == '700'
                assert await page.evaluate(f"{ENGINES}.title") == 'Default engine: podman'
                # one cell per title, the new one after the version of the agent
                titles = await page.evaluate("[...document.querySelectorAll('#pool thead th')].map((th) => th.textContent.trim())")
                assert len(titles) == 20 and titles[titles.index('Version') + 1] == 'Engines'
                assert titles[titles.index('Engines') + 1] == 'X11'      # then whether its projects get a desktop
                assert titles[titles.index('X11') + 1] == 'Network'      # then what the cables of a lab need
                assert await page.evaluate("document.querySelectorAll('#pool tbody tr[data-host=\"a01\"] td').length") == 20
                assert await page.evaluate(f"[...{ENGINES}.parentNode.children].indexOf({ENGINES})") == titles.index('Engines')
                # an agent that does not tell its engines (an older one): an empty cell
                h.agent.engines = ()
                await h.portal.pool.refresh()
                await page.wait_for(f"{ENGINES} && {ENGINES}.textContent === ''", what="the empty Engines cell")
                assert await page.evaluate(f"{ENGINES}.title") == ''
        P.run(go())

    def test_one_engine(self, tmp_path):
        async def go():
            async with browser_of(tmp_path, tmp_path / 'state' / 'pool.json', host_over={}) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{ENGINES} && {ENGINES}.textContent === 'kathara'", what="the Engines cell")
                # the column sorts like the others
                await page.click('#pool th[data-sort="engines"]')
                await page.wait_for(f"{ENGINES} && {ENGINES}.textContent === 'kathara'", what="the row after the sort")
        P.run(go())


# -- the Network column: what the cables of a lab need with each engine of a host ------------------

NETWORK = "document.querySelector('#pool tbody tr[data-host=\"a01\"] td.network')"
# the pieces of the cell: [text, class]
NETWORK_PIECES = f"({NETWORK} ? [...{NETWORK}.querySelectorAll('span.net')].map((s) => [s.textContent, s.className]) : null)"
# the background of each piece against the colours of the sheet
NETWORK_COLOURS = (f"(() => {{ const probe = document.createElement('span'); document.body.append(probe); "
                   "const colour = (name) => { probe.style.backgroundColor = `var(${name})`; "
                   "return getComputedStyle(probe).backgroundColor; }; "
                   "const known = {[colour('--ok-bg')]: 'ok', [colour('--debug-bg')]: 'old', [colour('--fail-bg')]: 'hubs'}; "
                   f"const found = [...{NETWORK}.querySelectorAll('span.net')].map((s) => "
                   "known[getComputedStyle(s).backgroundColor] || 'none'); probe.remove(); return found; })()")


class TestNetwork:
    """The Network column: per engine of a host, the network plugin of Kathara of its Docker daemon
    (kathara) and of its virtual machine (kathara-kvm), its version against the build the sre of
    the host installs, and the cable program of Podman."""

    def test_what_the_cables_need_on_a_host(self, tmp_path, short_dir):
        from fake_docker import FakeDocker, FakeVirtualMachine
        from fake_plugins import OLD_DOCKER, docker_version, first_check_over, plugin_entry
        from SRE import params
        from SRE.engine.network_plugin import plugin_name
        name, v = plugin_name(), params.network_plugin_version
        program = tmp_path / 'sre-cable'
        program.write_text('#!/bin/sh\n')
        program.chmod(0o755)

        async def poll(h):
            await asyncio.to_thread(h.agent.network.check)
            await h.portal.pool.refresh()

        async def go():
            docker, vm = FakeDocker(short_dir), FakeVirtualMachine(short_dir)
            docker.plugins = [plugin_entry(name, version=str(v))]
            # (another order than the portal's own, kathara, podman, kathara-kvm: the cell follows the host's)
            env = {'MOCK_ENGINES': '["podman", "kathara-kvm", "kathara"]'}
            usage = {'docker_socket': docker.socket, 'kvm_socket': vm.socket, 'interval': '0s'}
            async with docker, browser_of(tmp_path, tmp_path / 'state' / 'pool.json', host_over={}, mock_env=env,
                                          agent_over={'usage': usage}) as (h, browser, url):
                await first_check_over(h.agent.network)
                h.agent.network.cable_program = str(program)
                await poll(h)
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{NETWORK_PIECES} && {NETWORK_PIECES}.length === 3", what="the Network cell")
                header = await page.evaluate("document.querySelector('#pool thead th[data-sort=\"network\"]').title")
                assert header.startswith('What the cables of a lab need with each engine of the host, else they are hubs: ')
                # in the order of the Engines column
                assert await page.evaluate(NETWORK_PIECES) == [
                    ['podman: sre-cable', 'net ok'], ['kathara-kvm: ?', 'net unknown'], [f'kathara: {v}', 'net ok']]
                assert await page.evaluate(f"{NETWORK}.textContent") == f'podman: sre-cable, kathara-kvm: ?, kathara: {v}'
                assert await page.evaluate(NETWORK_COLOURS) == ['ok', 'none', 'ok']
                assert (await page.evaluate(f"{NETWORK}.title")).split('\n') == [
                    f'podman: cable program {program}',
                    'kathara-kvm: not known until the virtual machine of the host runs',
                    f'kathara: network plugin {v}, the build the sre of the host installs',
                    '  modes: hub, switch, managed, cable',
                    '  installed from docker.io/sysreseval/katharanp_vde@sha256:' + 'c8' * 32]
                # a Docker too old for the cable of the plugin
                docker.version = OLD_DOCKER
                await poll(h)
                await page.wait_for(f"{NETWORK}.textContent.includes('kathara: no cable')", what="the cell of an old Docker")
                assert (await page.evaluate(NETWORK_PIECES))[2] == ['kathara: no cable', 'net hubs']
                assert ('kathara: Docker 26.1.5+dfsg1 is too old for the cable of the network plugin: the cables of a lab '
                        'are hubs') in (await page.evaluate(f"{NETWORK}.title")).split('\n')
                docker.version = docker_version()
                # a build without a version number on the host, no plugin in the machine, no cable program
                docker.plugins = [plugin_entry(name, reference='docker.io/sysreseval/katharanp_vde:amd64')]
                vm.plugins = []
                program.unlink()
                await vm.start()
                try:
                    await poll(h)
                finally:
                    await vm.stop()
                await page.wait_for(f"{NETWORK}.textContent.includes('no plugin')", what="the cell after the changes")
                assert await page.evaluate(NETWORK_PIECES) == [
                    ['podman: no sre-cable', 'net hubs'], ['kathara-kvm: no plugin', 'net hubs'],
                    ['kathara: no version', 'net old']]
                assert await page.evaluate(NETWORK_COLOURS) == ['hubs', 'hubs', 'old']
                title = (await page.evaluate(f"{NETWORK}.title")).split('\n')
                assert ('kathara: network plugin without a version number (built before plugins had one), '
                        f'older than the build {v} the sre of the host installs') in title
                assert f'podman: no cable program ({program}): the cables of a lab are hubs' in title
                assert 'kathara-kvm: no network plugin of Kathara: the cables of a lab are hubs' in title
                # the machine down: its last answer, and when it was read
                await poll(h)
                await page.wait_for(f"{NETWORK}.title.includes('seen in the virtual machine on ')",
                                    what="the last answer of the virtual machine")
                assert (await page.evaluate(NETWORK_PIECES))[1] == ['kathara-kvm: no plugin', 'net hubs']
                # the column sorts like the others
                await page.click('#pool th[data-sort="network"]')
                await page.wait_for(f"{NETWORK_PIECES} && {NETWORK_PIECES}.length === 3", what="the row after the sort")
                # an agent older than the key: an empty cell
                h.agent.network.status = lambda: None
                await h.portal.pool.refresh()
                await page.wait_for(f"{NETWORK} && {NETWORK}.textContent === ''", what="the empty Network cell")
                assert await page.evaluate(f"{NETWORK}.title") == ''
        P.run(go())


# -- Group priority…: the hosts associated with users and user groups ------------------------------

GROUPS_BUTTON = '#pool-groups'
# the dialog of the associations: its rows as the texts of their first four cells (users, hosts,
# reserved, created by), the ids of the rows, the line of an empty list, its buttons
LIST = "document.querySelector('dialog.pool-groups')"
LIST_OPEN = f"Boolean({LIST} && {LIST}.open)"
LIST_ROWS = (f"[...{LIST}.querySelectorAll('tbody tr[data-id]')].map((tr) => "
             "[...tr.children].slice(0, 4).map((td) => td.textContent))")
LIST_IDS = f"[...{LIST}.querySelectorAll('tbody tr[data-id]')].map((tr) => tr.dataset.id)"
LIST_EMPTY = f"({LIST}.querySelector('tbody td.muted') || {{textContent: ''}}).textContent"
LIST_NEW = 'dialog.pool-groups .buttons button.primary'
LIST_CLEAR = 'dialog.pool-groups .buttons button.danger'
LIST_CLOSE = 'dialog.pool-groups .buttons button:not(.primary):not(.danger)'
# the form of one association: what it shows
FORM = "document.querySelector('dialog.pool-group-form')"
FORM_OPEN = f"Boolean({FORM} && {FORM}.open)"
FORM_STATE = (f"(() => {{ const f = {FORM}, error = f.querySelector('.form-error'); return {{"
              "title: f.querySelector('h2').textContent, "
              "logins: [...f.querySelectorAll('.chip')].map((chip) => chip.firstChild.textContent), "
              "groups: [...f.querySelectorAll('select[name=\"groups\"] option')].map((o) => [o.value, o.selected]), "
              "hosts: [...f.querySelectorAll('.exam-host input')].map((box) => [box.value, box.checked]), "
              "reserved: f.querySelector('input[name=\"restricted\"]').checked, "
              "error: error.hidden ? '' : error.textContent, "
              "save: f.querySelector('button[type=\"submit\"]').textContent}; })()")
FORM_ERROR = f"(() => {{ const e = {FORM} && {FORM}.querySelector('.form-error'); return e && !e.hidden ? e.textContent : ''; }})()"
FORM_SAVE = 'dialog.pool-group-form button[type="submit"]'
FORM_RESERVE = 'dialog.pool-group-form input[name="restricted"]'
# the confirmation of Remove all
CLEAR = "document.querySelector('dialog.pool-groups-clear')"
CLEAR_OPEN = f"Boolean({CLEAR} && {CLEAR}.open)"
CLEAR_CANCEL = 'dialog.pool-groups-clear .buttons button:not(.danger)'
CLEAR_CONFIRM = 'dialog.pool-groups-clear .buttons button.danger'
# the requests of the page for the list (one per poll, and after each change)
LIST_READS = ("performance.getEntriesByType('resource')"
              ".filter((entry) => entry.name.endsWith('/api/pool/group-priorities')).length")
# the bold line under the summary of the pool that counts them: [text, hidden, font weight]
GROUP_COUNT = ("(() => { const p = document.getElementById('pool-group-count'); "
               "return [p.textContent, p.hidden, getComputedStyle(p).fontWeight]; })()")
# a script run before the page's own: its requests for the list fail while window.failGroups is true
FAIL_GROUPS = """
window.failGroups = true;
const realFetch = window.fetch;
window.fetch = (input, init) => {
  const url = String(input instanceof Request ? input.url : input);
  if (window.failGroups && url.endsWith('/api/pool/group-priorities')) {
    return Promise.reject(new TypeError('the list of the group priorities refused by the test'));
  }
  return realFetch(input, init);
};
"""


def group_count(n: int) -> str:
    """Whether the bold line says *n* group priorities and is shown: an expression to wait for."""
    return (f"(() => {{ const p = document.getElementById('pool-group-count'); "
            f"return !p.hidden && p.textContent === 'Group priorities: {n}'; }})()")


def flags(name: str) -> str:
    """``[text, tooltip]`` of the Flags cell of host *name*, as a JavaScript expression (null without row)."""
    return (f"(() => {{ const td = document.querySelector('#pool tbody tr[data-host=\"{name}\"] td.flags'); "
            f"return td ? [td.textContent, td.title] : null; }})()")


def has_flags(name: str, text: str, title: str = '') -> str:
    """Whether the Flags cell of host *name* shows *text* with the tooltip *title*: an expression to wait for."""
    wanted = json.dumps([text, title], separators=(',', ':'))
    return f"JSON.stringify({flags(name)}) === {json.dumps(wanted)}"


def has_rows(rows: list) -> str:
    """Whether the dialog lists exactly *rows*: an expression to wait for."""
    return f"{LIST_OPEN} && JSON.stringify({LIST_ROWS}) === {json.dumps(json.dumps(rows, separators=(',', ':')))}"


def row_button(id_: str, kind: str) -> str:
    """The selector of the Edit (``kind`` = 'edit') or Remove button of the association *id_*."""
    which = 'button.danger' if kind == 'remove' else 'button:not(.danger)'
    return f'dialog.pool-groups tr[data-id="{id_}"] td.actions {which}'


def host_box(name: str) -> str:
    """The selector of the checkbox of host *name* in the form."""
    return f'dialog.pool-group-form .exam-host input[value="{name}"]'


def pick_group(key: str, chosen: bool = True) -> str:
    """Select (or not) the user group *key* in the form, as a JavaScript statement."""
    return (f"(() => {{ const o = [...{FORM}.querySelectorAll('select[name=\"groups\"] option')]"
            f".find((option) => option.value === {json.dumps(key)}); o.selected = {json.dumps(chosen)}; }})()")


@contextlib.asynccontextmanager
async def groups_browser(tmp_path, state):
    """The harness with two hosts that are up (a01, a02), the state file *state* and the fake
    directory of test_web_groups.py as the source of the user groups (the departments 1A and 2B,
    the groups etudiants and profs), the identity proxy making the browser the instructor, and
    the browser: ``(h, browser, url)``."""
    over = {**G.web_over(tmp_path, database=False), 'admin': {'token': ADMIN, 'state_file': str(state)},
            'pool': QUIET_POOL}
    h = P.Harness(tmp_path, auth_mode='proxy', web_over=over, directory_listing=G.FakeListing(), second={})
    h.web_dir = WEB
    async with h:
        proxy = IdentityProxy(f'http://127.0.0.1:{h.client.port}', PROF)
        await proxy.start()
        try:
            async with Browser(CHROME) as browser:
                yield h, browser, proxy.url
        finally:
            await proxy.close()


class TestGroupPriority:
    """Group priority… of the toolbar: the dialog of the hosts associated with users and user
    groups, and what the table of the hosts says of them."""

    def test_associations_made_changed_reserved_and_removed(self, tmp_path):
        """A new association takes the hosts selected in the table, the logins typed and the
        user groups chosen; its hosts get the flag *group priority*, *reserved for groups* once
        it reserves them, with its users in the tooltip; what the portal refuses is said in the
        form; a poll that brings nothing new does not draw the list again; a user group nobody
        lists and a host gone are marked; an association is removed alone, all of them after a
        confirmation; a portal started again still has them."""
        state = tmp_path / 'state' / 'pool.json'
        token = {'Authorization': f'Bearer {ADMIN}'}
        catalog = ['department:1A', 'department:2B', 'directory:etudiants', 'directory:profs']
        first = ['1A, carol', 'a02', 'No', 'prof']
        reserved = ['1A, carol', 'a01, a02', 'Yes', 'prof']
        second = ['etudiants', 'a02, b03', 'No', 'prof']
        third = ['gone', 'a01', 'No', '']
        both = 'reserved for: 1A, carol\nreserved for: etudiants'

        async def saved() -> list:
            """The associations of the state file, as [users, hosts, reserved]."""
            entries = json.loads(state.read_text()).get('group_priority', [])
            return [[entry['groups'] + entry['logins'], entry['hosts'], entry['restricted']] for entry in entries]

        async def go():
            async with groups_browser(tmp_path / 'first', state) as (h, browser, url):
                body = {'name': 'b03', 'url': 'http://127.0.0.1:9', 'token': P.TOKEN}     # a third host, down
                assert (await h.client.post('/api/pool/hosts', json=body, headers=token)).status == 201
                page = await browser.page(f'{url}/pool')
                await page.wait_for(f"{flags('b03')} !== null && {STATE.replace('a01', 'a02')} === 'up'",
                                    what="the rows of the three hosts")
                assert [await page.evaluate(flags(name)) for name in ('a01', 'a02')] == [['', ''], ['', '']]
                # the bold line under the summary: none yet, said all the same
                assert await page.evaluate(GROUP_COUNT) == ['Group priorities: 0', False, '700']
                assert await page.evaluate("document.getElementById('pool-group-count').title") \
                    == 'Hosts associated with users and user groups: their projects go to these hosts first'
                # the dialog: nothing yet, nothing to remove
                await page.click('#pool tbody tr[data-host="a02"] td.select input')
                await page.click(GROUPS_BUTTON)
                await page.wait_for(LIST_OPEN, what="the dialog of the group priorities")
                assert await page.evaluate(LIST_EMPTY) == 'No group priority yet.'
                assert await page.evaluate(LIST_ROWS) == []
                assert await page.evaluate(button(LIST_CLEAR)) == ['Remove all', True, '']
                # a new association: the user groups of the site, the host selected in the table ticked
                await page.click(LIST_NEW)
                await page.wait_for(FORM_OPEN, what="the form of a new association")
                assert await page.evaluate(FORM_STATE) == {
                    'title': 'New group priority', 'logins': [], 'groups': [[key, False] for key in catalog],
                    'hosts': [['a01', False], ['a02', True], ['b03', False]], 'reserved': False, 'error': '',
                    'save': 'Create'}
                assert await page.evaluate(f"document.activeElement === {FORM}.querySelector('input.group-login')")
                # nobody named, then no host: said in the form, nothing asked
                await page.click(FORM_SAVE)
                assert await page.evaluate(FORM_ERROR) == 'Name at least one user or one user group.'
                await page.insert_text('carol')            # the login field has the focus
                await page.press_enter()
                await page.evaluate(pick_group('department:1A'))
                await page.click(host_box('a02'))
                await page.click(FORM_SAVE)
                assert await page.evaluate(FORM_ERROR) == 'Choose at least one host.'
                assert len(h.portal.pool.group_priorities) == 0
                await page.click(host_box('a02'))
                await page.click(FORM_SAVE)
                await page.wait_for(f"{FORM} === null && {has_rows([first])}", what="the association listed")
                await page.wait_for(group_count(1), what="one group priority counted")
                assert await page.evaluate(button(LIST_CLEAR)) == ['Remove all', False, '']
                (entry,) = h.portal.pool.group_priorities.to_list()
                assert (entry['logins'], entry['groups'], entry['hosts'], entry['restricted'], entry['created_by']) \
                    == (['carol'], ['department:1A'], ['a02'], False, 'prof')
                assert await saved() == [[['department:1A', 'carol'], ['a02'], False]]
                # its host says so, with its users in the tooltip; the other hosts say nothing
                await page.wait_for(has_flags('a02', 'group priority', 'first for: 1A, carol'), what="the flag of a02")
                assert await page.evaluate(flags('a01')) == ['', '']
                # a poll that brings nothing new leaves the list as it is drawn
                await page.evaluate(f"{LIST}.querySelector('tbody tr').dataset.mark = 'kept'")
                reads = await page.evaluate(LIST_READS)
                await page.wait_for(f"{LIST_READS} > {reads}", timeout=POLL, what="one more poll of the page")
                await page.evaluate("new Promise((done) => setTimeout(done, 200))")
                assert await page.evaluate(f"{LIST}.querySelector('tbody tr').dataset.mark") == 'kept'
                # changed: the form shows it; a login the portal refuses is said in the form, which stays
                (id_,) = await page.evaluate(LIST_IDS)
                assert id_ == entry['id']
                await page.click(row_button(id_, 'edit'))
                await page.wait_for(FORM_OPEN, what="the form of the association")
                assert await page.evaluate(FORM_STATE) == {
                    'title': 'Change a group priority', 'logins': ['carol'],
                    'groups': [[key, key == 'department:1A'] for key in catalog],
                    'hosts': [['a01', False], ['a02', True], ['b03', False]], 'reserved': False, 'error': '',
                    'save': 'Save'}
                await page.click(FORM_RESERVE)
                await page.click(host_box('a01'))
                await page.evaluate(f"{FORM}.querySelector('input.group-login').focus()")
                await page.insert_text('x!y')
                await page.press_enter()
                await page.click(FORM_SAVE)
                await page.wait_for(f"{FORM_ERROR} !== ''", what="the refusal of the portal")
                assert await page.evaluate(FORM_ERROR) == "invalid login 'x!y'"
                assert await page.evaluate(button(FORM_SAVE)) == ['Save', False, '']
                assert await saved() == [[['department:1A', 'carol'], ['a02'], False]]
                await page.evaluate(f"[...{FORM}.querySelectorAll('.chip')].find((chip) => "
                                    "chip.firstChild.textContent === 'x!y').querySelector('button').click()")
                await page.click(FORM_SAVE)
                await page.wait_for(f"{FORM} === null && {has_rows([reserved])}", what="the association changed")
                assert await page.evaluate(LIST_IDS) == [id_]
                assert await saved() == [[['department:1A', 'carol'], ['a01', 'a02'], True]]
                for name in ('a01', 'a02'):
                    await page.wait_for(has_flags(name, 'reserved for groups', 'reserved for: 1A, carol'),
                                        what=f"the flag of {name}")
                # a second one, for a group of the directory, on a host of the first and one that is down
                await page.click(LIST_NEW)
                await page.wait_for(FORM_OPEN, what="the form of a second association")
                await page.evaluate(pick_group('directory:etudiants'))
                await page.click(host_box('b03'))
                await page.click(FORM_SAVE)
                await page.wait_for(f"{FORM} === null && {has_rows([reserved, second])}", what="two associations")
                await page.wait_for(group_count(2), what="two group priorities counted")
                # a reserved host takes the users of each of its associations: one line each
                await page.wait_for(has_flags('a02', 'reserved for groups', both), what="the two lines of a02")
                await page.wait_for(has_flags('b03', 'group priority', 'first for: etudiants'), what="the flag of b03")
                assert await page.evaluate(flags('a01')) == ['reserved for groups', 'reserved for: 1A, carol']
                # made elsewhere (the API with the token) for a user group no page lists: shown at the next
                # poll, the group marked; a host that left the pool is marked too
                resp = await h.client.post('/api/pool/group-priorities', headers=token,
                                           json={'groups': ['custom:gone'], 'hosts': ['a01']})
                assert resp.status == 201, await resp.text()
                assert (await h.client.delete('/api/pool/hosts/b03', headers=token)).status == 200
                await page.wait_for(has_rows([reserved, second, third]), timeout=POLL, what="the third association")
                await page.wait_for(group_count(3), what="the one made elsewhere counted")
                unknown = f"[...{LIST}.querySelectorAll('td.users .unknown')].map((span) => [span.textContent, span.title])"
                assert await page.evaluate(unknown) == [
                    ['gone', 'not among the user groups of the Groups page: nobody is a member of it']]
                await page.wait_for(f"{LIST}.querySelectorAll('td.hosts.missing').length === 1", timeout=POLL,
                                    what="the host gone marked")
                missing = f"(() => {{ const td = {LIST}.querySelector('td.hosts.missing'); return [td.textContent, td.title]; }})()"
                assert await page.evaluate(missing) == ['a02, b03', 'a02, b03\nnot in the pool any more: b03']
                # ... and in the form of its association
                ids = await page.evaluate(LIST_IDS)
                await page.click(row_button(ids[1], 'edit'))
                await page.wait_for(FORM_OPEN, what="the form of the second association")
                assert await page.evaluate(f"[...{FORM}.querySelectorAll('.exam-host.unknown input')].map((b) => b.value)") \
                    == ['b03']
                await page.click('dialog.pool-group-form .buttons button[type="button"]')        # Cancel
                await page.wait_for(f"{FORM} === null", what="the form cancelled")
                # the first one removed alone: its hosts are no longer reserved
                await page.click(row_button(id_, 'remove'))
                await page.wait_for(has_rows([second, third]), what="two associations left")
                await page.wait_for(group_count(2), what="two group priorities left counted")
                await page.wait_for(has_flags('a01', 'group priority', 'first for: gone'), what="a01 no longer reserved")
                await page.wait_for(has_flags('a02', 'group priority', 'first for: etudiants'), what="a02 no longer reserved")
                assert await saved() == [[['directory:etudiants'], ['a02', 'b03'], False], [['custom:gone'], ['a01'], False]]
                await page.click(LIST_CLOSE)
                await page.wait_for(f"{LIST} === null", what="the dialog closed")
                assert page.errors == []
            # the portal started again on the same state file: the associations are still there
            async with groups_browser(tmp_path / 'again', state) as (h, browser, url):
                page = await browser.page(f'{url}/pool')
                await page.wait_for(has_flags('a02', 'group priority', 'first for: etudiants'), what="the flag of a02")
                await page.wait_for(has_flags('a01', 'group priority', 'first for: gone'), what="the flag of a01")
                await page.wait_for(group_count(2), what="the two of before the restart counted")
                await page.click(GROUPS_BUTTON)
                await page.wait_for(has_rows([second, third]), what="the associations of before the restart")
                # Remove all asks first, Cancel focused; cancelled, nothing changes
                await page.click(LIST_CLEAR)
                await page.wait_for(CLEAR_OPEN, what="the confirmation")
                assert await page.evaluate(f"document.activeElement === document.querySelector('{CLEAR_CANCEL}')")
                assert '(2)' in await page.evaluate(f"{CLEAR}.querySelector('p').textContent")
                await page.click(CLEAR_CANCEL)
                await page.wait_for(f"{CLEAR} === null", what="the confirmation cancelled")
                assert await page.evaluate(LIST_ROWS) == [second, third] and len(h.portal.pool.group_priorities) == 2
                # confirmed: no association, no flag, nothing in the state file
                await page.click(LIST_CLEAR)
                await page.wait_for(CLEAR_OPEN, what="the confirmation again")
                await page.click(CLEAR_CONFIRM)
                await page.wait_for(f"{CLEAR} === null && {LIST_EMPTY} === 'No group priority yet.'",
                                    what="every association removed")
                await page.wait_for(group_count(0), what="no group priority counted")
                assert await page.evaluate(GROUP_COUNT) == ['Group priorities: 0', False, '700']
                assert await page.evaluate(button(LIST_CLEAR)) == ['Remove all', True, '']
                for name in ('a01', 'a02'):
                    await page.wait_for(has_flags(name, ''), what=f"no flag on {name}")
                assert len(h.portal.pool.group_priorities) == 0 and await saved() == []
                assert page.errors == []
        P.run(go())

    def test_the_count_waits_for_the_list(self, tmp_path):
        """The bold line that counts the group priorities says nothing while the list was never
        read (a first request that failed must not say 0 when there are some), the table of the
        hosts being drawn all the same; it says how many at the first poll that reads it."""
        state = tmp_path / 'state' / 'pool.json'
        token = {'Authorization': f'Bearer {ADMIN}'}

        async def go():
            async with groups_browser(tmp_path / 'pool', state) as (h, browser, url):
                resp = await h.client.post('/api/pool/group-priorities', headers=token,
                                           json={'logins': ['carol'], 'hosts': ['a01']})
                assert resp.status == 201, await resp.text()
                page = await browser.page()
                await browser.send('Page.addScriptToEvaluateOnNewDocument', {'source': FAIL_GROUPS},
                                   session_id=page.session_id)
                await page.goto(f'{url}/pool')
                await page.wait_for(f"{STATE} === 'up'", what="the rows of the hosts")
                # the list refused: no line; the rows of the hosts drawn, the flag of a01 too (it comes
                # with the row) but without the users of its association (they come with the list)
                assert await page.evaluate(GROUP_COUNT) == ['', True, '700']
                assert await page.evaluate(flags('a01')) == ['group priority', '']
                # the list given at the next poll: counted, the users of the association in the tooltip
                await page.evaluate('window.failGroups = false')
                await page.wait_for(group_count(1), timeout=POLL, what="the group priority counted")
                await page.wait_for(has_flags('a01', 'group priority', 'first for: carol'), what="the flag of a01")
                assert page.errors == []
        P.run(go())
