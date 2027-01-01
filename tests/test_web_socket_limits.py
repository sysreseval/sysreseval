"""The sockets one user keeps open, and the file descriptors of the portal
(``src/sreweb/portal/socketlimits.py``, ``Portal.socket_middleware``).

Each open WebSocket of a page costs the portal a file descriptor, two when it is relayed to a
host; with no count, one session could take them all and the portal accepted nobody.  The
registry alone; then the real portal with a real agent on the fake ``sre``: the six socket
routes counted, a student at the limit refused in the form of each route, the others
untouched; the limit of open files the process gives itself; the units."""
import asyncio
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")
pytest.importorskip('aiohttp_jinja2', reason="aiohttp_jinja2 is not installed: the web front-end needs it: run `make venv`")

import test_web_portal as P                                   # noqa: E402  (the harness of the portal)
import test_web_presentation as T                             # noqa: E402  (a project, a presentation)
import test_web_focus as F                                    # noqa: E402  (a focus)
import shipped_examples                                       # noqa: E402  (the example files, their secrets set)
from sreweb.config import ConfigError, LimitsConfig, load_web_config, web_config_from_dict   # noqa: E402
from sreweb.identity import Identity                          # noqa: E402
from sreweb.portal import __main__ as portal_main             # noqa: E402
from sreweb.portal import focus as FO                         # noqa: E402
from sreweb.portal import presentation as PR                  # noqa: E402
from sreweb.portal import session as S                        # noqa: E402
from sreweb.portal import socketlimits as SL                  # noqa: E402
from sreweb.portal.accesslog import parse_line                # noqa: E402

TREE = Path(__file__).resolve().parent.parent
SRC = TREE / 'src'
TERM, DISPLAY = P.TERMINAL_SUBPROTOCOL, P.DISPLAY_SUBPROTOCOL
ALICE, BOB, PROF = P.who('alice', group='INFO1'), P.who('bob', group='INFO1'), P.who('prof', groups=P.TEACHERS)
STUDENT, INSTRUCTOR, ADDRESS = SL.KIND_STUDENT, SL.KIND_INSTRUCTOR, SL.KIND_ADDRESS
REFUSED = {'error': SL.TOO_MANY_TEXT, 'status': 429}
run = P.run


def limits(tmp_path, **numbers) -> dict:
    """The settings of a portal in proxy mode with these socket limits and a connection log."""
    return {**P.PROXY_OVER, 'limits': {'start_interval': 0, **numbers}, **P.TestAccessLog.over(tmp_path)}


async def until(condition, timeout=10.0):
    async with asyncio.timeout(timeout):
        while not condition():
            await asyncio.sleep(0.02)


async def presence(h, user: dict, **kw):
    return await h.client.ws_connect('/api/presence/ws', params={'page': '/projects'}, headers=user, **kw)


async def refused_before_the_upgrade(h, path: str, user: dict, **kw) -> tuple:
    """A WebSocket the portal refuses before the upgrade: the status, and the JSON document a
    plain client reads."""
    with pytest.raises(aiohttp.WSServerHandshakeError) as refused:
        await h.client.ws_connect(path, headers=user, **kw)
    plain = await h.client.get(path, headers={**user, 'Upgrade': 'websocket', 'Connection': 'Upgrade',
                                             'Sec-WebSocket-Version': '13',
                                             'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ=='})
    assert plain.status == refused.value.status
    return refused.value.status, await plain.json()


async def closed_at_once(h, path: str, user: dict, protocol: str) -> tuple:
    """A WebSocket the portal accepts and closes at once: the subprotocol it took, the code and
    the text of its CLOSE frame, which is its first frame."""
    ws = await h.client.ws_connect(path, headers=user, protocols=(protocol,))
    msg = await asyncio.wait_for(ws.receive(), 5)
    assert msg.type == aiohttp.WSMsgType.CLOSE, msg
    await ws.close()
    return ws.protocol, msg.data, msg.extra


def log_lines(tmp_path) -> list:
    return [parse_line(l) for l in (tmp_path / 'access.log').read_text().splitlines()]


class TestRegistry:
    def test_whose_count_a_socket_goes_to(self):
        key = SL.SocketLimits.key_of
        assert key(Identity(login='alice'), '10.0.0.5') == (STUDENT, 'alice')
        assert key(Identity(login='prof', role='instructor'), '10.0.0.5') == (INSTRUCTOR, 'prof')
        # an instructor who looks at the pages as a student is still an instructor
        assert key(Identity(login='prof', role='instructor', view='student'), '10.0.0.5') == (INSTRUCTOR, 'prof')
        # a guest of anonymous mode: the address, whatever the pseudonym
        assert key(Identity(login='guest-1a2b3c4d', anonymous=True), '10.0.0.5') == (ADDRESS, '10.0.0.5')
        assert key(Identity(login='guest-99999999', anonymous=True), '10.0.0.5') == (ADDRESS, '10.0.0.5')

    def test_a_student_at_the_limit(self):
        sockets = SL.SocketLimits(per_user=2)
        alice, bob, prof = Identity(login='alice'), Identity(login='bob'), Identity(login='prof', role='instructor')
        with sockets.hold(alice, 'a') as first, sockets.hold(alice, 'b') as second:
            assert first is not None and second is not None and first is not second
            assert sockets.count((STUDENT, 'alice')) == 2 and len(sockets) == 2
            # the third is refused, from any address, and holds nothing: when its block ends,
            # the two that are open are still counted
            with sockets.hold(alice, 'c') as third:
                assert third is None and sockets.count((STUDENT, 'alice')) == 2
            assert sockets.count((STUDENT, 'alice')) == 2
            # nobody else is concerned: another student, an instructor of the same login
            with sockets.hold(bob, 'a') as other, sockets.hold(Identity(login='alice', role='instructor'), 'a') as same:
                assert other is not None and same is not None and len(sockets) == 4
            with sockets.hold(prof, 'a') as one, sockets.hold(prof, 'a') as two, sockets.hold(prof, 'a') as three:
                assert None not in (one, two, three)            # no limit for an instructor here
        assert len(sockets) == 0 and sockets._slots == {}
        # one closed: one more may open, and no more
        with sockets.hold(alice, 'a'):
            with sockets.hold(alice, 'a') as second:
                assert second is not None
            with sockets.hold(alice, 'a') as again:
                assert again is not None
                with sockets.hold(alice, 'a') as third:
                    assert third is None

    def test_each_kind_has_its_limit_and_zero_is_none(self):
        alice, prof = Identity(login='alice'), Identity(login='prof', role='instructor')
        guest, other = Identity(login='guest-1', anonymous=True), Identity(login='guest-2', anonymous=True)

        def opened(sockets, identity, address, count) -> int:
            """How many of *count* sockets asked at once get a slot."""
            blocks = [sockets.hold(identity, address) for _ in range(count)]
            slots = [block.__enter__() for block in blocks]
            for block in blocks:
                block.__exit__(None, None, None)
            return sum(slot is not None for slot in slots)
        sockets = SL.SocketLimits(per_user=1, per_instructor=2, per_address=3)
        assert opened(sockets, alice, 'a', 5) == 1
        assert opened(sockets, prof, 'a', 5) == 2
        assert opened(sockets, guest, '10.0.0.5', 5) == 3
        # the guests of one address share its count, another address has its own
        with sockets.hold(guest, '10.0.0.5'), sockets.hold(other, '10.0.0.5'):
            assert opened(sockets, other, '10.0.0.5', 5) == 1
            assert opened(sockets, other, '10.0.0.6', 5) == 3
        assert len(sockets) == 0
        # 0 = no limit, and the count is still kept
        sockets = SL.SocketLimits()
        assert sockets.limits == {STUDENT: 0, INSTRUCTOR: 0, ADDRESS: 0}
        for identity in (alice, prof, guest):
            assert opened(sockets, identity, 'a', 300) == 300
        with sockets.hold(alice, 'a'), sockets.hold(alice, 'a'):
            assert sockets.count((STUDENT, 'alice')) == 2

    def test_a_slot_is_given_back_whatever_ends_its_socket(self):
        sockets = SL.SocketLimits(per_user=1)
        alice = Identity(login='alice')
        with pytest.raises(RuntimeError):
            with sockets.hold(alice, 'a'):
                raise RuntimeError('the handler failed')
        assert len(sockets) == 0

        async def go():
            started = asyncio.Event()

            async def handler():
                with sockets.hold(alice, 'a') as slot:
                    assert slot is not None
                    started.set()
                    await asyncio.sleep(3600)
            task = asyncio.ensure_future(handler())
            await started.wait()
            assert len(sockets) == 1
            task.cancel()               # the browser left: the handler of its socket is cancelled
            with pytest.raises(asyncio.CancelledError):
                await task
            assert len(sockets) == 0
        run(go())
        with sockets.hold(alice, 'a') as slot:
            assert slot is not None

    def test_the_log_tells_a_user_at_the_limit_once_a_minute(self, caplog):
        clock = T.Clock(1000.0)
        sockets = SL.SocketLimits(per_user=1, per_address=1, clock=clock)
        alice, guest = Identity(login='alice'), Identity(login='guest-1', anonymous=True)

        def told() -> list:
            return [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
            with sockets.hold(alice, 'a'), sockets.hold(guest, '10.0.0.5'):
                for _ in range(50):
                    with sockets.hold(alice, 'a') as refused:
                        assert refused is None
                    clock.now += 1
                assert told() == ["sockets: the student alice has 1 open, the limit ([limits] max_sockets_per_user): "
                                  "a new one is refused"]
                clock.now += 10                 # a minute after the first
                with sockets.hold(alice, 'a'), sockets.hold(guest, '10.0.0.5'):
                    pass
                assert len(told()) == 3 and told()[1] == told()[0]
                assert told()[2] == ("sockets: the address 10.0.0.5 has 1 open, the limit ([limits] "
                                     "max_sockets_per_address): a new one is refused")
            # nothing is kept about a user who has no socket left
            assert sockets._warned == {} and sockets._slots == {}
            with sockets.hold(alice, 'a'):
                with sockets.hold(alice, 'a'):
                    pass
            assert len(told()) == 4


class TestThroughThePortal:
    def test_each_of_the_six_socket_routes_holds_a_slot(self, tmp_path):
        """The presence of a page, the events of a project, a terminal, the display, a
        presentation and a focus: each counted for who opened it, for as long as it is open."""
        runtime_dir = Path(tempfile.mkdtemp(prefix='sre-x11-', dir='/tmp'))   # short: an AF_UNIX path

        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=limits(tmp_path), mock_env={'MOCK_X11': '1'},
                                 agent_over=P.TestDisplayThroughThePortal.display_over(runtime_dir)) as h:
                sockets = h.portal.sockets
                assert sockets.limits == {STUDENT: 100, INSTRUCTOR: 0, ADDRESS: 0}      # the defaults

                def counts() -> tuple:
                    return (sockets.count((STUDENT, 'alice')), sockets.count((STUDENT, 'bob')),
                            sockets.count((INSTRUCTOR, 'prof')))
                rln = await T.start_project(h, ALICE)
                own = await T.start_project(h, PROF)
                base = f'/api/projects/a01/{rln}'
                assert counts() == (0, 0, 0)        # a request that is no socket holds nothing
                opened = [await presence(h, ALICE)]
                assert counts() == (1, 0, 0)
                opened.append(await h.client.ws_connect(base + '/events', headers=ALICE))
                assert counts() == (2, 0, 0)
                opened.append(await h.client.ws_connect(base + '/terminals/m1', headers=ALICE, protocols=(TERM,)))
                await T.receive_text(opened[-1], 'ready')
                assert counts() == (3, 0, 0)
                resp = await h.client.post(base + '/display', headers={**ALICE, **P.CSRF})
                assert resp.status == 200, await resp.text()
                opened.append(await h.client.ws_connect(base + '/display/ws', headers=ALICE, protocols=(DISPLAY,)))
                assert (await asyncio.wait_for(opened[-1].receive(), 5)).data == b'RFB 003.008\n'
                assert counts() == (4, 0, 0)
                # a focus: the instructor's page and the student's
                focus = await F.focus(h, PROF, rln)
                opened.append(await h.client.ws_connect(f"/api/focus/{focus['id']}/ws", headers=PROF))
                opened.append(await h.client.ws_connect(f"/api/focus/{focus['id']}/ws", headers=ALICE))
                assert counts() == (5, 0, 1)
                # a presentation: the presenter's page and a spectator's, who also reads the
                # events of the presented project (as a spectator: counted as himself)
                opened.append(await presence(h, BOB))
                shown = await T.present(h, PROF, own, {'logins': ['bob']})
                opened.append(await h.client.ws_connect(f"/api/presentations/{shown['id']}/ws", headers=PROF))
                opened.append(await h.client.ws_connect(f"/api/presentations/{shown['id']}/ws", headers=BOB))
                opened.append(await h.client.ws_connect(f'/api/projects/a01/{own}/events', headers=BOB,
                                                        params={'presentation': shown['id']}))
                assert counts() == (5, 3, 2) and len(sockets) == 10
                # each given back when its socket closes; the last opened first: a focus ends
                # with the page of its student, and closes its own sockets then
                for place, ws in reversed(list(enumerate(opened))):
                    before = len(sockets)
                    await ws.close()
                    try:
                        await until(lambda: len(sockets) == before - 1, 5)
                    except TimeoutError:
                        raise AssertionError(f'socket {place}: {before} open before its close, {counts()} after')
                assert counts() == (0, 0, 0) and sockets._slots == {}
        try:
            run(go())
        finally:
            shutil.rmtree(runtime_dir, ignore_errors=True)

    def test_a_student_at_the_limit_is_refused_in_the_form_of_each_route(self, tmp_path, caplog):
        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=limits(tmp_path, max_sockets_per_user=3)) as h:
                sockets = h.portal.sockets
                rln = await T.start_project(h, ALICE)
                base = f'/api/projects/a01/{rln}'
                page = await presence(h, ALICE)
                events = await h.client.ws_connect(base + '/events', headers=ALICE)
                term = await h.client.ws_connect(base + '/terminals/m1', headers=ALICE, protocols=(TERM,))
                session = (await T.receive_text(term, 'ready'))['session']
                assert sockets.count((STUDENT, 'alice')) == 3
                # the sockets a page opens again by itself: 429 before the upgrade, whatever
                # they name (the handler is not asked: a presentation that does not exist)
                for path in ('/api/presence/ws?page=/projects', base + '/events', '/api/presentations/none/ws',
                             '/api/focus/none/ws'):
                    assert await refused_before_the_upgrade(h, path, ALICE) == (429, REFUSED), path
                # a terminal and the display, which show why they closed: accepted, with the
                # subprotocol the page asked for, and closed at once with the code and the reason
                assert await closed_at_once(h, base + '/terminals/m1', ALICE, TERM) == (TERM, SL.WS_TOO_MANY,
                                                                                       SL.TOO_MANY_TEXT)
                assert await closed_at_once(h, f'{base}/terminals/m1?join={session}', ALICE, TERM) == (
                    TERM, SL.WS_TOO_MANY, SL.TOO_MANY_TEXT)
                assert await closed_at_once(h, base + '/display/ws', ALICE, DISPLAY) == (DISPLAY, SL.WS_TOO_MANY,
                                                                                        SL.TOO_MANY_TEXT)
                # none of it was counted, and the three that are open still work; a request that
                # asks for no socket is served as before
                assert sockets.count((STUDENT, 'alice')) == 3 and len(sockets) == 3
                assert (await h.client.get('/api/projects', headers=ALICE)).status == 200
                assert (await h.client.get(base, headers=ALICE)).status == 200
                await term.send_bytes(b'echo $((40+2))x\n')
                async with asyncio.timeout(5):
                    seen = b''
                    while b'42x' not in seen:
                        msg = await term.receive()
                        seen += msg.data if msg.type == aiohttp.WSMsgType.BINARY else b''
                # nobody else is concerned: another student, an instructor in her terminal
                others = [await presence(h, BOB) for _ in range(3)]
                assert (await refused_before_the_upgrade(h, '/api/presence/ws', BOB))[0] == 429
                helper = await h.client.ws_connect(f'{base}/terminals/m1?join={session}', headers=PROF, protocols=(TERM,))
                assert (await T.receive_text(helper, 'ready'))['joined'] is True
                others += [helper] + [await presence(h, PROF) for _ in range(6)]
                assert sockets.count((INSTRUCTOR, 'prof')) == 7
                # one closed: one more opens, and only one
                await events.close()
                await until(lambda: sockets.count((STUDENT, 'alice')) == 2)
                second = await h.client.ws_connect(base + '/terminals/m1', headers=ALICE, protocols=(TERM,))
                assert (await T.receive_text(second, 'ready'))['session'] != session
                assert (await refused_before_the_upgrade(h, base + '/events', ALICE))[0] == 429
                for ws in [page, term, second] + others:
                    await ws.close()
                await until(lambda: len(sockets) == 0)
        with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
            run(go())
        # the log of the portal: one line per user at the limit, however often they tried
        told = [r.getMessage() for r in caplog.records if r.getMessage().startswith('sockets: ')]
        assert told == ["sockets: the student alice has 3 open, the limit ([limits] max_sockets_per_user): a new one "
                        "is refused",
                        "sockets: the student bob has 3 open, the limit ([limits] max_sockets_per_user): a new one "
                        "is refused"]
        # the connection log: the close line of a refused events socket has the status, the one
        # of a terminal or a display says it was one too many (its code is the client's answer),
        # and a refused socket that has no event is a denied call (the presence of a page is
        # not in that log, refused or not)
        lines = [l for l in log_lines(tmp_path) if l['login'] == 'alice']
        closes = [(l['event'], l.get('status'), l.get('too_many')) for l in lines if l['event'].endswith('_close')]
        assert closes[:6] == [('project_close', '429', None)] * 2 + [('terminal_close', None, '1')] * 2 \
            + [('display_close', None, '1')] + [('project_close', None, None)]
        assert ('project_close', '429', None) in closes[6:]
        assert sum(1 for l in lines if l['event'].endswith('_open')) == len(closes)
        denied = [(l['path'], l['status']) for l in lines if l['event'] == 'denied']
        assert denied == [('/api/presentations/none/ws', '429')] * 2 + [('/api/focus/none/ws', '429')] * 2
        assert not [l for l in log_lines(tmp_path) if l.get('path') == '/api/presence/ws']

    def test_a_socket_its_handler_refuses_gives_its_slot_back(self, tmp_path):
        """The count is taken before the handler says who may open what: a socket it refuses
        was counted for a moment, not longer."""
        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=limits(tmp_path, max_sockets_per_user=2)) as h:
                sockets = h.portal.sockets
                rln = await T.start_project(h, BOB)
                own = await T.start_project(h, PROF)
                base = f'/api/projects/a01/{rln}'
                shown = await T.present(h, PROF, own, {'logins': ['bob']})
                focus = await F.focus(h, PROF, rln)
                for _ in range(4):
                    # somebody else's project, a presentation and a focus she is not in: 403
                    for path, protocols in ((base + '/events', ()), (base + '/terminals/m1', (TERM,)),
                                            (base + '/display/ws', (DISPLAY,)),
                                            (f"/api/presentations/{shown['id']}/ws", ()),
                                            (f"/api/focus/{focus['id']}/ws", ())):
                        with pytest.raises(aiohttp.WSServerHandshakeError) as refused:
                            await h.client.ws_connect(path, headers=ALICE, protocols=protocols)
                        assert refused.value.status == 403, path
                    # a presentation and a focus that are over: accepted, and closed with their code
                    for path, code in (('/api/presentations/none/ws', PR.WS_PRESENTATION_ENDED),
                                       ('/api/focus/none/ws', FO.WS_FOCUS_ENDED)):
                        ws = await h.client.ws_connect(path, headers=ALICE)
                        msg = await asyncio.wait_for(ws.receive(), 5)
                        assert (msg.type, msg.data) == (aiohttp.WSMsgType.CLOSE, code), path
                        await ws.close()
                await until(lambda: len(sockets) == 0)
                # a request that asks for no socket, on a socket route or elsewhere, holds nothing
                assert (await h.client.get('/api/presence/ws', headers=ALICE)).status == 400
                assert (await h.client.get('/api/projects', headers={**ALICE, 'Upgrade': 'h2c'})).status == 200
                assert len(sockets) == 0
                # nor does a request in the name of nobody
                with pytest.raises(aiohttp.WSServerHandshakeError) as refused:
                    await h.client.ws_connect('/api/presence/ws')
                assert refused.value.status == 401 and len(sockets) == 0
                # the name of the protocol in capitals is the same request to the server: counted too
                opened = [await presence(h, ALICE), await presence(h, {**ALICE, 'Upgrade': 'WebSocket'})]
                assert sockets.count((STUDENT, 'alice')) == 2
                assert (await refused_before_the_upgrade(h, '/api/presence/ws', ALICE))[0] == 429
                with pytest.raises(aiohttp.WSServerHandshakeError) as refused:
                    await presence(h, {**ALICE, 'Upgrade': 'WebSocket'})
                assert refused.value.status == 429
                for ws in opened:
                    await ws.close()
        run(go())

    def test_a_request_from_another_origin_is_refused_for_its_origin(self, tmp_path):
        """The origin check comes first: at the limit or not, a page of another site gets 403
        and learns nothing of the count."""
        async def go():
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=limits(tmp_path, max_sockets_per_user=1)) as h:
                elsewhere = {**ALICE, 'Origin': 'https://elsewhere.example'}
                with pytest.raises(aiohttp.WSServerHandshakeError) as refused:
                    await h.client.ws_connect('/api/presence/ws', headers=elsewhere)
                assert refused.value.status == 403
                page = await presence(h, ALICE)
                with pytest.raises(aiohttp.WSServerHandshakeError) as refused:
                    await h.client.ws_connect('/api/presence/ws', headers=elsewhere)
                assert refused.value.status == 403
                assert (await refused_before_the_upgrade(h, '/api/presence/ws', ALICE))[0] == 429
                await page.close()
        run(go())

    def test_an_instructor_has_a_limit_of_their_own(self, tmp_path):
        async def go():
            over = limits(tmp_path, max_sockets_per_user=2, max_sockets_per_instructor=4)
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over) as h:
                sockets = h.portal.sockets
                opened = [await presence(h, PROF) for _ in range(4)] + [await presence(h, ALICE) for _ in range(2)]
                assert (await refused_before_the_upgrade(h, '/api/presence/ws', PROF)) == (429, REFUSED)
                assert (await refused_before_the_upgrade(h, '/api/presence/ws', ALICE)) == (429, REFUSED)
                assert (sockets.count((INSTRUCTOR, 'prof')), sockets.count((STUDENT, 'alice'))) == (4, 2)
                for ws in opened:
                    await ws.close()
            # by default an instructor has none: more than a student may open
            over = limits(tmp_path / 'default', max_sockets_per_user=2)
            async with P.Harness(tmp_path / 'default', auth_mode='proxy', web_over=over) as h:
                opened = [await presence(h, PROF) for _ in range(12)]
                assert h.portal.sockets.count((INSTRUCTOR, 'prof')) == 12
                for ws in opened:
                    await ws.close()
        run(go())

    def test_anonymous_mode_counts_per_address(self, tmp_path):
        """A pseudonym costs one request: two guests behind one address share its count, a
        guest of another address has their own; by default nothing is counted there."""
        async def guest(h, name: str) -> dict:
            h.client.session.cookie_jar.clear()
            await h.login(name)
            cookie = [c for c in h.client.session.cookie_jar if c.key == S.COOKIE_NAME][0].value
            h.client.session.cookie_jar.clear()
            return {'Cookie': f'{S.COOKIE_NAME}={cookie}'}

        async def go():
            over = {'trusted_proxies': ['127.0.0.1', '::1'],
                    'limits': {'max_sockets_per_user': 1, 'max_sockets_per_address': 3}}
            async with P.Harness(tmp_path / 'on', web_over=over) as h:
                sockets = h.portal.sockets
                first, second = await guest(h, 'A'), await guest(h, 'B')
                room, home = {'X-Forwarded-For': '10.0.1.7'}, {'X-Forwarded-For': '10.0.1.8'}
                opened = [await presence(h, {**first, **room}), await presence(h, {**first, **room}),
                          await presence(h, {**second, **room})]
                assert sockets.count((ADDRESS, '10.0.1.7')) == 3
                for who in (first, second):
                    assert (await refused_before_the_upgrade(h, '/api/presence/ws', {**who, **room}))[0] == 429
                # the same guest from another address
                opened.append(await presence(h, {**second, **home}))
                assert sockets.count((ADDRESS, '10.0.1.8')) == 1 and len(sockets) == 4
                for ws in opened:
                    await ws.close()
            # the default: the limit of a student is not the limit of a guest, who has none
            async with P.Harness(tmp_path / 'off', web_over={'limits': {'max_sockets_per_user': 1}}) as h:
                who = await guest(h, 'A')
                opened = [await presence(h, who) for _ in range(5)]
                assert h.portal.sockets.count((ADDRESS, '127.0.0.1')) == 5
                for ws in opened:
                    await ws.close()
        run(go())

    def test_under_a_sub_path_the_refusal_keeps_the_form_of_its_route(self, tmp_path):
        async def go():
            over = {**limits(tmp_path, max_sockets_per_user=1), 'base_path': '/my-sre'}
            async with P.Harness(tmp_path, auth_mode='proxy', web_over=over) as h:
                resp = await h.client.post('/my-sre/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**ALICE, **P.CSRF})
                assert resp.status == 200, await resp.text()
                rln = [json.loads(l) for l in (await resp.text()).splitlines()][-1]['running_lab_name']
                base = f'/my-sre/api/projects/a01/{rln}'
                page = await h.client.ws_connect('/my-sre/api/presence/ws', headers=ALICE)
                assert await refused_before_the_upgrade(h, base + '/events', ALICE) == (429, REFUSED)
                assert await closed_at_once(h, base + '/terminals/m1', ALICE, TERM) == (TERM, SL.WS_TOO_MANY,
                                                                                       SL.TOO_MANY_TEXT)
                assert await closed_at_once(h, base + '/display/ws', ALICE, DISPLAY) == (DISPLAY, SL.WS_TOO_MANY,
                                                                                        SL.TOO_MANY_TEXT)
                await page.close()
        run(go())


class TestSettings:
    def test_the_defaults(self, tmp_path):
        cfg = LimitsConfig()
        assert (cfg.max_sockets_per_user, cfg.max_sockets_per_instructor, cfg.max_sockets_per_address) == (100, 0, 0)
        # the example file tells the same numbers
        example = load_web_config(shipped_examples.usable_file(tmp_path, 'web.toml')).limits
        assert (example.max_sockets_per_user, example.max_sockets_per_instructor,
                example.max_sockets_per_address) == (100, 0, 0)

    @pytest.mark.parametrize('name', ['max_sockets_per_user', 'max_sockets_per_instructor', 'max_sockets_per_address'])
    def test_a_limit_is_an_integer_that_is_not_negative(self, name):
        def load(value):
            return web_config_from_dict({'secret': P.SECRET, 'limits': {name: value}}).limits
        assert getattr(load(0), name) == 0 and getattr(load(250), name) == 250
        for value in (-1, True, 1.5, '100', None, [100]):
            with pytest.raises(ConfigError) as refused:
                load(value)
            assert f'limits.{name} must be an integer, 0 or more (0 = no limit)' in str(refused.value)


CHILD = '''\
"""Run by tests/test_web_socket_limits.py in a process of its own: the limits of open files
before and after raise_descriptor_limit(), as JSON."""
import json
import resource
import sys

sys.path.insert(0, sys.argv[1])
from sreweb.portal.socketlimits import raise_descriptor_limit

soft, hard, wanted = (int(value) for value in sys.argv[2:5])
resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
answer = raise_descriptor_limit(wanted)
print(json.dumps({'answer': answer, 'now': resource.getrlimit(resource.RLIMIT_NOFILE)}))
'''


class TestDescriptors:
    @staticmethod
    def child(tmp_path, soft: int, hard: int, wanted: int) -> dict:
        """The limits of a process started with *soft* and *hard* that asks for *wanted*."""
        script = tmp_path / 'descriptors_child.py'
        script.write_text(CHILD)
        done = subprocess.run([sys.executable, str(script), str(SRC), str(soft), str(hard), str(wanted)],
                              capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stderr
        return json.loads(done.stdout)

    def test_the_soft_limit_is_raised_to_what_is_wanted_or_to_the_hard_one(self, tmp_path):
        pytest.importorskip('resource')
        # low, with room above: raised to what is wanted, the hard limit untouched
        assert self.child(tmp_path, 300, 900, 600) == {'answer': [300, 600], 'now': [600, 900]}
        # the hard limit is lower than what is wanted: raised to it
        assert self.child(tmp_path, 300, 500, 600) == {'answer': [300, 500], 'now': [500, 500]}
        # already as high, or higher: left as it is, never lowered
        assert self.child(tmp_path, 600, 900, 600) == {'answer': [600, 600], 'now': [600, 900]}
        assert self.child(tmp_path, 800, 900, 600) == {'answer': [800, 800], 'now': [800, 900]}

    def test_what_the_portal_asks_for_is_what_its_units_give(self):
        assert SL.DESCRIPTORS_WANTED == 65536
        for unit in (TREE / 'scripts' / 'etc' / 'sre-web.service', TREE / 'debian' / 'sysreseval-web.sysreseval-web.service'):
            if not unit.exists():       # a tree without the Debian packaging
                continue
            lines = unit.read_text().splitlines()
            service = lines[lines.index('[Service]'):lines.index('[Install]')]
            assert f'LimitNOFILE={SL.DESCRIPTORS_WANTED}' in service, unit
        compose = (TREE / 'scripts' / 'etc' / 'web-setup' / 'docker-compose.yml.in').read_text()
        portal = compose.split('  portal:\n', 1)[1].split('  proxy:\n', 1)[0]
        assert (f'    ulimits:\n      nofile:\n        soft: {SL.DESCRIPTORS_WANTED}\n'
                f'        hard: {SL.DESCRIPTORS_WANTED}\n') in portal

    def test_what_the_log_says_at_start(self):
        assert SL.describe_descriptors(1024, 65536) == ('file descriptors: at most 65536 (raised from 1024)', False)
        assert SL.describe_descriptors(65536, 65536) == ('file descriptors: at most 65536', False)
        assert SL.describe_descriptors(None, None) == ('file descriptors: no limit', False)
        assert SL.describe_descriptors(SL.DESCRIPTORS_LOW, SL.DESCRIPTORS_LOW)[1] is False
        text, low = SL.describe_descriptors(1024, 1024)
        assert low is True and text.startswith('file descriptors: at most 1024: ') and 'LimitNOFILE' in text
        text, low = SL.describe_descriptors(256, 2048)
        assert low is True and text.startswith('file descriptors: at most 2048 (raised from 256): ')

    @pytest.mark.parametrize('limits, level', [((1024, 65536), logging.INFO), ((1024, 1024), logging.WARNING)])
    def test_the_portal_raises_its_limit_when_it_starts(self, tmp_path, monkeypatch, caplog, limits, level):
        """``sre-web`` itself, its server replaced: the limit is asked for once, before it
        serves, and told in its log; a portal made by a test asks for nothing."""
        config = tmp_path / 'web.toml'
        config.write_text(f'secret = "{P.SECRET}"\n[access_log]\nfile = "{tmp_path}/access.log"\njournal = false\n')
        web_dir = tmp_path / 'web'
        (web_dir / 'templates').mkdir(parents=True)
        calls = []
        monkeypatch.setattr(portal_main, 'raise_descriptor_limit', lambda: calls.append('raised') or limits)
        monkeypatch.setattr(portal_main.web, 'run_app', lambda app, **kw: calls.append('served'))
        monkeypatch.setattr(logging, 'basicConfig', lambda **kw: None)      # the logging of the test run is kept
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            assert portal_main.main(['--config', str(config), '--web-dir', str(web_dir)]) == 0
        assert calls == ['raised', 'served']
        told = [(r.levelno, r.getMessage()) for r in caplog.records if r.getMessage().startswith('file descriptors')]
        assert told == [(level, SL.describe_descriptors(*limits)[0])]

    def test_a_portal_made_by_a_test_changes_no_limit(self, tmp_path, monkeypatch):
        resource = pytest.importorskip('resource')
        before = resource.getrlimit(resource.RLIMIT_NOFILE)

        async def go():
            async with P.Harness(tmp_path) as h:
                await h.login('A')
        run(go())
        assert resource.getrlimit(resource.RLIMIT_NOFILE) == before
