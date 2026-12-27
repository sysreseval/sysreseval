"""The relay of the creation of a project (``Relay.forward_creation``): a host that has no room
for it is followed by the next one, in the same answer to the browser.  Scripted agents (one
aiohttp application, a path per host) behind a real relay; the pool is a stub that hands the
hosts in a given order.  The servers are those of ``web_server.py``: a handler outlives a
client that leaves, as in the daemons (``TestThePageLeft``)."""
import asyncio
import json
import logging
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip('aiohttp')
import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))

from sreweb.config import HostConfig, HOST_ANSWER_DEFAULT
from sreweb.identity import Identity
from sreweb.portal.pool import Pool, PoolError, Reservation
from sreweb.portal import hostanswers
from sreweb.portal.hostanswers import agent_session
from sreweb.portal.relay import FAILOVER_HOSTS, LEFT_KEY, Relay
from test_web_host_answers import Site        # (a site that answers what a test says, and notes what it is asked)
from web_server import ServerAsRun

TOKEN = 't' * 32
NDJSON = 'application/x-ndjson'
NO_ROOM = {'phase': 'result', 'status': 'full', 'message': 'sre: this host has no room', 'retry_after': 30}
ENGINE = 'kathara-kvm'


def run(coro):
    return asyncio.run(coro)


async def until(predicate, timeout: float = 10.0):
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "what the test waits for never came"
        await asyncio.sleep(0.01)


class Agents:
    """The agents of the hosts: ``behaviour[name]`` says what ``POST /<name>/v1/projects``
    answers — ``full`` (the result "no room"), ``created``, ``http500``, ``conflict`` (409),
    ``cut`` (one line, then the connection is closed), ``silent`` (closed before any line),
    ``slow`` / ``slow_full`` (one line, then ``created`` / ``full`` once the test sets
    ``release``: a start that takes its time), ``late_http500`` (the 500 once ``release`` is
    set).  ``finished``: the hosts whose answer was written whole; ``cut_by_the_relay``:
    those the relay left in the middle of it."""

    def __init__(self, behaviour: dict):
        self.behaviour = behaviour
        self.asked = []
        self.finished = []
        self.cut_by_the_relay = []
        self.release = asyncio.Event()

    def app(self) -> web.Application:
        app = web.Application()
        app.router.add_post('/{name}/v1/projects', self.create)
        return app

    async def create(self, request):
        name = request.match_info['name']
        self.asked.append(name)
        what = self.behaviour[name]
        if what == 'late_http500':
            await self.release.wait()
            what = 'http500'
        if what == 'http500':
            return web.json_response({'error': 'boom', 'status': 500}, status=500)
        if what == 'conflict':
            return web.json_response({'error': 'a start is already running', 'status': 409}, status=409)
        response = web.StreamResponse(status=200, headers={'Content-Type': NDJSON, 'Cache-Control': 'no-cache'})
        await response.prepare(request)

        async def line(obj):
            await response.write(json.dumps(obj).encode('utf-8') + b'\n')

        if what == 'silent':
            request.transport.close()
            return response
        await line({'phase': 'queue', 'host': name})
        if what == 'cut':
            request.transport.close()
            return response
        if what.startswith('slow'):
            await self.release.wait()
        try:
            if what in ('full', 'slow_full'):
                await line(NO_ROOM)
            else:
                await line({'phase': 'deploy', 'status': 'end'})
                await line({'phase': 'result', 'status': 'created', 'host': 'as-the-agent-calls-itself',
                            'running_lab_name': f'1@@@dhcp@@@{name}'})
            await response.write_eof()
        except ConnectionError:
            self.cut_by_the_relay.append(name)
            return response
        self.finished.append(name)
        return response


class StubPool:
    """What the relay asks of the pool, recorded."""

    host_answer_limit = HOST_ANSWER_DEFAULT
    read_answer = Pool.read_answer

    def __init__(self):
        self.released = []
        self.no_room = []

    @staticmethod
    def headers(host, identity=None) -> dict:
        return {'Authorization': f'Bearer {host.token}'}

    def release(self, reservation):
        self.released.append(reservation)

    def note_no_room(self, name, engine=None):
        self.no_room.append((name, engine))


class Front:
    """A portal reduced to one route, which relays a creation to the hosts of *order* in turn
    (the host ``down`` is at an address nobody listens on)."""

    def __init__(self, behaviour: dict, order: list, failover: bool = True, agents=None):
        self.agents = (agents or Agents)(behaviour)     # agents: another class of scripted agents
        self.order, self.failover = order, failover
        self.pool = StubPool()
        self.buts, self.hosts_told, self.results, self.reservations = [], [], [], []
        self.refused = None
        self.request = None             # the request of the browser, as the portal has it
        self.error = None               # the PoolError the relay raised
        self.left = None                # what the relay noted on the request (LEFT_KEY)
        self.done = asyncio.Event()     # the handler of the portal ended

    async def __aenter__(self):
        self.server = ServerAsRun(self.agents.app())
        await self.server.start_server()
        self.session = agent_session(aiohttp.TCPConnector())     # the session of the portal to its hosts
        self.relay = Relay(self.pool, self.session)
        app = web.Application()
        app.router.add_post('/start', self.start)
        self.client = TestClient(ServerAsRun(app))
        await self.client.start_server()
        return self

    async def __aexit__(self, *exc):
        await self.client.close()
        await self.session.close()
        await self.server.close()

    def host(self, name: str) -> HostConfig:
        url = 'http://127.0.0.1:9/down' if name == 'down' else f"http://127.0.0.1:{self.server.port}/{name}"
        return HostConfig(name, url, TOKEN, 10)

    async def start(self, request):
        left = list(self.order)
        self.request = request

        def pick(but: tuple):
            self.buts.append(but)
            if not left:
                raise PoolError(503, 'no host available for a new project', retry_after=30)
            reservation = Reservation(engine=ENGINE)
            self.reservations.append(reservation)
            return self.host(left.pop(0)), reservation

        try:
            response, self.refused = await self.relay.forward_creation(
                request, Identity(login='bob'), pick, '/projects', data=b'{"lab": "sre/dhcp.py"}',
                headers={'Content-Type': 'application/json'}, failover=self.failover,
                on_host=lambda host, reservation: self.hosts_told.append(host.name), on_result=self.results.append)
        except PoolError as e:
            self.error = e
            return web.json_response({'error': e.message, 'status': e.status}, status=e.status)
        finally:
            self.left = request.get(LEFT_KEY)
            self.done.set()
        return response

    async def post(self) -> tuple:
        """The status of the answer and its lines (the JSON error as one line)."""
        resp = await self.client.post('/start')
        return resp.status, [json.loads(line) for line in (await resp.text()).splitlines()]

    async def post_and_leave(self, once=None) -> dict:
        """A browser that is closed while the project starts: the first line of the answer is
        read (returned), the connection closed (*once*: when that predicate holds), and only
        once the portal has seen it closed do the agents go on (``slow``, ``late``); ends with
        the handler of the portal."""
        resp = await self.client.post('/start')
        assert resp.status == 200
        first = json.loads(await resp.content.readline())
        if once is not None:
            await until(once)
        resp.close()
        await until(lambda: self.request.transport is None or self.request.transport.is_closing())
        self.agents.release.set()
        await asyncio.wait_for(self.done.wait(), 10)
        return first


def statuses(lines) -> list:
    return [line.get('status') for line in lines if line.get('phase') == 'result']


class TestOneHost:
    """The first host asked answers as it always did."""

    def test_a_project_created(self):
        async def go():
            async with Front({'a': 'created'}, ['a', 'b']) as f:
                status, lines = await f.post()
                assert status == 200 and [line['phase'] for line in lines] == ['queue', 'deploy', 'result']
                # the result names the host as the browser knows it
                assert (lines[-1]['status'], lines[-1]['host'], lines[-1]['running_lab_name']) == (
                    'created', 'a', '1@@@dhcp@@@a')
                assert f.results == [lines[-1]] and f.refused == [] and f.agents.asked == ['a']
                assert f.buts == [()] and f.pool.released == f.reservations and f.pool.no_room == []
                assert not f.left                   # the page read its answer to the end
        run(go())

    def test_the_pool_has_no_host(self):
        async def go():
            async with Front({}, []) as f:
                assert await f.post() == (503, [{'error': 'no host available for a new project', 'status': 503}])
                assert f.results == [] and f.pool.released == []
        run(go())

    def test_it_does_not_answer(self):
        async def go():
            async with Front({'b': 'created'}, ['down', 'b']) as f:
                status, lines = await f.post()
                assert status == 502 and lines[0]['error'].startswith('the host down does not answer')
                assert f.agents.asked == [] and f.pool.released == f.reservations and len(f.reservations) == 1
        run(go())

    def test_its_error_is_the_answer(self):
        async def go():
            async with Front({'a': 'conflict', 'b': 'created'}, ['a', 'b']) as f:
                assert await f.post() == (409, [{'error': 'a start is already running', 'status': 409}])
                assert f.agents.asked == ['a'] and f.results == [] and f.pool.no_room == []
        run(go())


class TestTheNextHost:
    def test_after_a_host_without_room(self):
        async def go():
            async with Front({'a': 'full', 'b': 'full', 'c': 'created'}, ['a', 'b', 'c']) as f:
                status, lines = await f.post()
                assert status == 200 and statuses(lines) == ['created']             # one result for the page
                assert (lines[-1]['host'], lines[-1]['running_lab_name']) == ('c', '1@@@dhcp@@@c')
                assert NO_ROOM not in lines
                assert f.results == [lines[-1]]                                     # told once
                assert f.refused == ['a', 'b'] and f.hosts_told == ['a', 'b', 'c']
                assert f.buts == [(), ('a',), ('a', 'b')]                           # never the same host twice
                assert f.pool.no_room == [('a', ENGINE), ('b', ENGINE)]
                assert f.pool.released == f.reservations and len(f.reservations) == 3
        run(go())

    def test_no_host_has_room(self):
        async def go():
            async with Front({'a': 'full', 'b': 'full'}, ['a', 'b']) as f:
                status, lines = await f.post()
                assert status == 200 and [line for line in lines if line['phase'] == 'result'] == [NO_ROOM]
                assert f.results == [NO_ROOM] and f.refused == ['a', 'b']
                assert f.buts == [(), ('a',), ('a', 'b')] and len(f.pool.released) == 2
        run(go())

    def test_a_bounded_number_of_hosts(self):
        async def go():
            names = [f'h{i}' for i in range(FAILOVER_HOSTS + 2)]
            async with Front({name: 'full' for name in names}, names) as f:
                status, lines = await f.post()
                assert statuses(lines) == ['full']
                assert f.agents.asked == names[:FAILOVER_HOSTS] == f.refused
        run(go())

    def test_a_named_host_is_the_only_one(self):
        async def go():
            async with Front({'a': 'full', 'b': 'created'}, ['a', 'b'], failover=False) as f:
                status, lines = await f.post()
                assert statuses(lines) == ['full'] and f.agents.asked == ['a']
                assert f.results == [NO_ROOM] and f.refused == ['a']
                assert f.pool.no_room == [('a', ENGINE)]                            # the pool is told all the same
        run(go())

    @pytest.mark.parametrize('broken', ['down', 'http500', 'silent'])
    def test_a_later_host_that_gives_nothing_is_skipped(self, broken):
        async def go():
            name = 'down' if broken == 'down' else 'b'
            async with Front({'a': 'full', 'b': broken, 'c': 'created'}, ['a', name, 'c']) as f:
                status, lines = await f.post()
                assert status == 200 and statuses(lines) == ['created'] and lines[-1]['host'] == 'c'
                assert f.refused == ['a'] and f.pool.no_room == [('a', ENGINE)]     # no answer is not "no room"
                assert f.buts == [(), ('a',), ('a', name)] and len(f.pool.released) == 3
        run(go())

    def test_nothing_but_hosts_without_room_or_answer(self):
        async def go():
            async with Front({'a': 'full', 'b': 'http500'}, ['a', 'b', 'down']) as f:
                status, lines = await f.post()
                assert status == 200 and [line for line in lines if line['phase'] == 'result'] == [NO_ROOM]
                assert f.results == [NO_ROOM] and f.refused == ['a']
        run(go())

    def test_a_later_host_that_stops_in_its_own_stream_ends_the_start(self):
        """Some of what it sent reached the page, and a project may be half made there: no other
        host is asked, the page gets an error as its result."""
        async def go():
            async with Front({'a': 'full', 'b': 'cut', 'c': 'created'}, ['a', 'b', 'c']) as f:
                status, lines = await f.post()
                assert status == 200 and statuses(lines) == ['error']
                assert lines[-1]['message'].startswith('the host b does not answer')
                assert f.results == [lines[-1]] and f.agents.asked == ['a', 'b']
                assert len(f.pool.released) == 2
        run(go())


class TestThePageLeft:
    """The browser is closed while the project starts.  The page is gone, not the host: its
    stream is read to the end, so that the project it makes is known and its agent is never
    cut in the middle of a creation (a project left unmanaged on its host otherwise)."""

    def test_the_host_is_read_to_its_end(self, caplog):
        async def go():
            async with Front({'a': 'slow', 'b': 'created'}, ['a', 'b']) as f:
                assert await f.post_and_leave() == {'phase': 'queue', 'host': 'a'}
                assert f.error is None                                  # never "the host a does not answer"
                assert f.left is True
                # the agent wrote its whole answer: the relay did not drop it
                assert f.agents.finished == ['a'] and f.agents.cut_by_the_relay == []
                # the result is known as if the page had stayed
                assert len(f.results) == 1 and (f.results[0]['status'], f.results[0]['host'],
                                                f.results[0]['running_lab_name']) == ('created', 'a', '1@@@dhcp@@@a')
                assert f.agents.asked == ['a'] and f.refused == [] and f.pool.no_room == []
                assert f.pool.released == f.reservations and len(f.reservations) == 1
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            run(go())
        told = [record.getMessage() for record in caplog.records if record.name == 'sreweb.portal']
        assert len([message for message in told if 'the page left' in message]) == 1, told    # told once
        assert not [message for message in told if 'does not answer' in message], told

    def test_no_other_host_after_one_without_room(self):
        """Nothing was started and nobody waits: the next host is not given a project of
        somebody who left.  The host sent nothing that is passed on after its first line, so
        the closed connection is seen without a write."""
        async def go():
            async with Front({'a': 'slow_full', 'b': 'created'}, ['a', 'b']) as f:
                await f.post_and_leave()
                assert f.agents.asked == ['a'] and f.refused == ['a']
                assert f.pool.no_room == [('a', ENGINE)]                # the pool is told all the same
                assert f.results == [NO_ROOM]
                assert f.error is None and f.left is True
                assert f.pool.released == f.reservations and len(f.reservations) == 1
        run(go())

    def test_no_other_host_after_one_that_fails_either(self):
        """The page leaves while the second host is asked, the first having had no room, and
        that one gives nothing: the third is not asked, and the page is owed what the first
        said."""
        async def go():
            async with Front({'a': 'full', 'b': 'late_http500', 'c': 'created'}, ['a', 'b', 'c']) as f:
                await f.post_and_leave(once=lambda: f.agents.asked == ['a', 'b'])
                assert f.agents.asked == ['a', 'b'] and f.refused == ['a']
                assert f.results == [NO_ROOM] and f.error is None and f.left is True
                assert f.pool.released == f.reservations and len(f.reservations) == 2
        run(go())

    def test_a_page_that_stays_gets_the_next_host(self):
        """The same slow host without room, read by a page that stays: the next host is asked."""
        async def go():
            async with Front({'a': 'slow_full', 'b': 'created'}, ['a', 'b']) as f:
                f.agents.release.set()
                status, lines = await f.post()
                assert status == 200 and statuses(lines) == ['created'] and lines[-1]['host'] == 'b'
                assert f.agents.asked == ['a', 'b'] and not f.left
        run(go())


# -- nothing of the headers of a host reaches a browser ------------------------------------------

from types import SimpleNamespace                                               # noqa: E402

from sreweb.portal import relay as relay_module                                 # noqa: E402
from sreweb.portal.relay import (DOWNLOAD_NAME_LIMIT, ERROR_BODY_LIMIT, ERROR_TEXT_LIMIT, NDJSON as RELAY_NDJSON,  # noqa: E402
                                 RELAYED_KEY, RELAYED_POLICY, download_name, relayed_headers)

PDF = 'application/pdf'
PAGE = b'<html><script>document.title = "ran"</script></html>'
#: What a host that wants its answer shown as a page of the site would send with it.
HOSTILE_HEADERS = {'Content-Type': 'text/html; charset=utf-8', 'Content-Disposition': 'inline; filename="index.html"',
                   'Cache-Control': 'public, max-age=31536000', 'Set-Cookie': 'sreweb=stolen; Path=/',
                   'Location': 'https://elsewhere.example/', 'Refresh': '0; url=https://elsewhere.example/',
                   'Link': '<https://elsewhere.example/x.js>; rel=preload; as=script',
                   'Content-Security-Policy': "default-src * 'unsafe-inline'", 'X-Frame-Options': 'ALLOWALL',
                   'X-Content-Type-Options': 'sniff', 'Access-Control-Allow-Origin': '*',
                   'Access-Control-Allow-Credentials': 'true', 'Clear-Site-Data': '"cookies"',
                   'Service-Worker-Allowed': '/', 'X-Made-Up': 'by the host'}
#: The headers of a relayed file, apart from those of the server itself.
SERVER_HEADERS = {'Date', 'Server', 'Transfer-Encoding', 'Content-Length', 'Connection'}


class TestDownloadName:
    """The name of a download is the one the host gives only as far as it is a plain file name
    with the extension of the route."""

    @pytest.mark.parametrize('disposition, name', [
        ('attachment; filename="dhcp_schema.pdf"', 'dhcp_schema.pdf'),
        ('attachment; filename=dhcp_schema.pdf', 'dhcp_schema.pdf'),              # no quotes
        ('inline; filename="dhcp_schema.pdf"', 'dhcp_schema.pdf'),                # the disposition is not the host's to choose
        ('attachment; filename="static_routing2-v1.0+x@y_schema.pdf"', 'static_routing2-v1.0+x@y_schema.pdf'),
        # nothing a directory, a header or a shell reads
        ('attachment; filename="../../etc/cron.d/x.pdf"', '_.._etc_cron.d_x.pdf'),
        ('attachment; filename="/etc/passwd.pdf"', '_etc_passwd.pdf'),
        ('attachment; filename="a\\b.pdf"', 'a_b.pdf'),
        ('attachment; filename="a b;c$(d)`e`.pdf"', 'a_b_c__d__e_.pdf'),
        ('attachment; filename="tp réseau.pdf"', 'tp_r_seau.pdf'),
        ('attachment; filename=".hidden.pdf"', 'hidden.pdf'),                     # no dot first
        ('attachment; filename="...pdf.pdf"', 'pdf.pdf'),
        # not the extension of the route: the name of the portal
        ('attachment; filename="page.html"', 'schema.pdf'),
        ('attachment; filename="schema.pdf.html"', 'schema.pdf'),
        ('attachment; filename="schema.PDF"', 'schema.pdf'),
        ('attachment; filename="schemapdf"', 'schema.pdf'),
        ('attachment; filename=".pdf"', 'schema.pdf'),                            # nothing before the extension
        ('attachment; filename="..pdf"', 'schema.pdf'),
        ('attachment; filename=""', 'schema.pdf'),
        ('attachment', 'schema.pdf'),
        ('', 'schema.pdf'),
        (None, 'schema.pdf'),
        ("attachment; filename*=UTF-8''other.pdf", 'schema.pdf'),                 # the encoded form is not read
    ])
    def test_names(self, disposition, name):
        assert download_name(disposition, 'schema.pdf') == name

    def test_a_long_name_is_cut_before_its_extension(self):
        name = download_name(f'attachment; filename="{"a" * 5000}.ods"', 'evaluations.ods')
        assert len(name) == DOWNLOAD_NAME_LIMIT and name == 'a' * (DOWNLOAD_NAME_LIMIT - 4) + '.ods'

    def test_the_extension_is_that_of_the_fallback(self):
        assert download_name('attachment; filename="reports_dhcp_20261224-1010.zip"', 'reports.zip') \
            == 'reports_dhcp_20261224-1010.zip'
        assert download_name('attachment; filename="reports_dhcp_20261224-1010.zip"', 'evaluations.ods') \
            == 'evaluations.ods'

    @pytest.mark.parametrize('disposition', ['attachment; filename="x.pdf"', 'attachment; filename="\r\nSet-Cookie: a=b.pdf"',
                                             'attachment; filename="\x00\x7f\u202e.pdf"', 'filename="' + '"' * 40])
    def test_the_name_is_made_of_plain_characters(self, disposition):
        import re
        assert re.fullmatch(r'[A-Za-z0-9_@+-][A-Za-z0-9._@+-]*\.pdf', download_name(disposition, 'schema.pdf'))

    def test_headers(self):
        assert relayed_headers(PDF, 'x.pdf') == {
            'Content-Type': PDF, 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-cache',
            'Content-Security-Policy': RELAYED_POLICY, 'Content-Disposition': 'attachment; filename="x.pdf"'}
        assert 'Content-Disposition' not in relayed_headers(RELAY_NDJSON)
        # what a route adds is kept, and never in place of one of these
        assert relayed_headers(PDF, 'x.pdf', extra={'X-SRE-Report-Host': 'a01'}) == {
            **relayed_headers(PDF, 'x.pdf'), 'X-SRE-Report-Host': 'a01'}
        mine = {'Content-Type': 'text/html', 'Content-Security-Policy': "default-src *", 'Cache-Control': 'public',
                'X-Content-Type-Options': 'sniff', 'Content-Disposition': 'inline'}
        assert relayed_headers(PDF, 'x.pdf', extra=mine) == relayed_headers(PDF, 'x.pdf') and len(mine) == 5
        assert relayed_headers(RELAY_NDJSON, extra={}) == relayed_headers(RELAY_NDJSON, extra=None) == relayed_headers(RELAY_NDJSON)
        # a document made of such an answer has no origin, loads nothing, is shown in no frame
        assert RELAYED_POLICY.split('; ') == ["default-src 'none'", 'sandbox', "frame-ancestors 'none'"]


class FileHost:
    """A host answering ``GET /h/v1/file`` with what the test wrote in ``status``, ``headers``
    and ``body``; ``cut``: the connection is closed after that many bytes of the body, which was
    announced whole."""

    def __init__(self):
        self.status, self.headers, self.body, self.cut = 200, {}, b'', None
        self.endless = False            # the body is sent again and again, while somebody reads
        self.asked, self.sent, self.reader_left = 0, 0, False

    def app(self) -> web.Application:
        app = web.Application()
        app.router.add_get('/h/v1/file', self.file)
        return app

    async def file(self, request):
        self.asked += 1
        if self.endless:
            response = web.StreamResponse(status=self.status, headers=self.headers)
            await response.prepare(request)
            deadline = time.monotonic() + 30
            try:
                while time.monotonic() < deadline:
                    await response.write(self.body)
                    self.sent += len(self.body)
            except ConnectionError:
                self.reader_left = True
            return response
        if self.cut is None:
            return web.Response(status=self.status, body=self.body, headers=self.headers)
        response = web.StreamResponse(status=self.status, headers={**self.headers, 'Content-Length': str(len(self.body))})
        await response.prepare(request)
        await response.write(self.body[:self.cut])
        request.transport.close()
        return response


class FileFront:
    """A portal reduced to one route, ``GET /file``, which relays a file of the host: a PDF
    for the portal, named ``schema.pdf`` when the host names it badly."""

    def __init__(self):
        self.host_app = FileHost()
        self.error = None           # the PoolError the relay raised
        self.relayed = None         # RELAYED_KEY when the relay was done

    async def __aenter__(self):
        self.server = ServerAsRun(self.host_app.app())
        await self.server.start_server()
        self.session = agent_session(aiohttp.TCPConnector())     # the session of the portal to its hosts
        self.relay = Relay(StubPool(), self.session)
        app = web.Application()
        app.router.add_get('/file', self.file)
        self.client = TestClient(ServerAsRun(app))
        await self.client.start_server()
        return self

    async def __aexit__(self, *exc):
        await self.client.close()
        await self.session.close()
        await self.server.close()

    async def file(self, request):
        host = HostConfig('h', f"http://127.0.0.1:{self.server.port}/h", TOKEN, 10)
        try:
            return await self.relay.forward(request, host, Identity(login='bob'), 'GET', '/file',
                                            content_type=PDF, filename='schema.pdf')
        except PoolError as e:
            self.error = e
            return web.json_response({'error': e.message, 'status': e.status}, status=e.status)
        finally:
            self.relayed = request.get(RELAYED_KEY)

    async def get(self, *, status=200, headers=None, body=b'%PDF-1.4 a file', cut=None, endless=False):
        """The answer of the portal, and its body, when the host answers that."""
        h = self.host_app
        h.status, h.headers, h.body, h.cut, h.endless = status, headers or {}, body, cut, endless
        resp = await self.client.get('/file', allow_redirects=False)
        return resp, await resp.read()


def own_headers(resp) -> dict:
    return {name: value for name, value in resp.headers.items() if name not in SERVER_HEADERS}


class TestARelayedFile:
    """``Relay.forward``: a file a host answers is served under the address of the site, so
    what it is, how it is named and what a browser may do with it are the portal's to say."""

    def test_an_honest_host(self):
        async def go():
            async with FileFront() as f:
                resp, body = await f.get(headers={'Content-Type': PDF, 'Cache-Control': 'no-cache',
                                                  'Content-Disposition': 'attachment; filename="dhcp_schema.pdf"'})
                assert resp.status == 200 and body == b'%PDF-1.4 a file'
                assert own_headers(resp) == relayed_headers(PDF, 'dhcp_schema.pdf')
                assert f.relayed is True and f.error is None
        run(go())

    def test_a_host_that_answers_a_page(self):
        """The whole finding: a page with a script in place of the file.  It leaves as the file
        the route gives, a download, under the policy of a relayed answer; no header of the
        host is passed on."""
        async def go():
            async with FileFront() as f:
                resp, body = await f.get(headers=HOSTILE_HEADERS, body=PAGE)
                assert resp.status == 200 and body == PAGE          # its bytes, which are no page any more
                assert own_headers(resp) == relayed_headers(PDF, 'schema.pdf')
                for name, value in HOSTILE_HEADERS.items():
                    assert resp.headers.get(name) != value, name
                assert resp.content_type == PDF and resp.headers['Content-Disposition'].startswith('attachment;')
        run(go())

    def test_a_host_that_names_no_type(self):
        async def go():
            async with FileFront() as f:
                resp, _ = await f.get(headers={})
                assert own_headers(resp) == relayed_headers(PDF, 'schema.pdf')
        run(go())

    @pytest.mark.parametrize('sent, name', [('../../x.pdf', '_.._x.pdf'), ('page.html', 'schema.pdf'),
                                            ('dhcp_schema.pdf', 'dhcp_schema.pdf')])
    def test_the_name_of_the_download(self, sent, name):
        async def go():
            async with FileFront() as f:
                resp, _ = await f.get(headers={'Content-Disposition': f'inline; filename="{sent}"'})
                assert resp.headers['Content-Disposition'] == f'attachment; filename="{name}"'
        run(go())

    def test_an_error_of_the_agent_is_written_again(self):
        """Its status and its JSON object, encoded by the portal; the host as the browser names it."""
        async def go():
            async with FileFront() as f:
                error = {'error': 'no data for this project', 'status': 403, 'retry_after': 3, 'host': 'as-it-calls-itself'}
                resp, body = await f.get(status=403, headers={**HOSTILE_HEADERS, 'Content-Type': 'application/json'},
                                         body=json.dumps(error).encode())
                assert resp.status == 403 and resp.content_type == 'application/json'
                assert json.loads(body) == {**error, 'host': 'h'}
                for name, value in HOSTILE_HEADERS.items():
                    assert resp.headers.get(name) != value, name
                assert 'Content-Disposition' not in resp.headers
                assert not f.relayed and f.error is None            # nothing of the host was streamed
        run(go())

    @pytest.mark.parametrize('status', [400, 404, 418, 500, 502, 599])
    def test_a_page_as_an_error(self, status):
        """An error that is a page is a JSON message for the browser: its first characters."""
        async def go():
            async with FileFront() as f:
                resp, body = await f.get(status=status, headers=HOSTILE_HEADERS, body=PAGE + b' ' * 4000)
                assert resp.status == status and resp.content_type == 'application/json'
                told = json.loads(body)
                assert told == {'error': (PAGE + b' ' * 4000).decode()[:ERROR_TEXT_LIMIT].strip(), 'status': status}
                assert resp.headers.get('Content-Type') != HOSTILE_HEADERS['Content-Type']
        run(go())

    @pytest.mark.parametrize('body', [b'', b'[1, 2]', b'"text"', b'12', b'null', b'\xff\xfe\x00', b'{"error": '])
    def test_an_error_that_is_no_json_object(self, body):
        async def go():
            async with FileFront() as f:
                resp, answer = await f.get(status=500, body=body)
                told = json.loads(answer)
                assert resp.status == 500 and set(told) == {'error', 'status'} and told['status'] == 500
                assert told['error'] == (body.decode('utf-8', errors='replace').strip() or 'the host h answered 500')
        run(go())

    def test_an_error_longer_than_what_is_read(self):
        """``ERROR_BODY_LIMIT`` bytes of an error are read: a JSON object of that length is the
        answer, one byte more and it is cut, so no object: its first characters."""
        def object_of(length: int) -> bytes:
            body = json.dumps({'error': 'x' * (length - len(json.dumps({'error': ''})))}).encode()
            assert len(body) == length
            return body

        async def go():
            async with FileFront() as f:
                fits = object_of(ERROR_BODY_LIMIT)
                resp, answer = await f.get(status=500, body=fits)
                assert resp.status == 500 and json.loads(answer) == json.loads(fits)
                long = object_of(ERROR_BODY_LIMIT + 1)
                resp, answer = await f.get(status=500, body=long)
                assert resp.status == 500 and json.loads(answer) == {'error': long.decode()[:ERROR_TEXT_LIMIT], 'status': 500}
                # an object that ends within what is read, followed by more: what was read is still no object
                resp, answer = await f.get(status=500, body=b'{"error": "short"}' + b'x' * ERROR_BODY_LIMIT)
                assert json.loads(answer) == {'error': ('{"error": "short"}' + 'x' * ERROR_TEXT_LIMIT)[:ERROR_TEXT_LIMIT],
                                              'status': 500}
        run(go())

    def test_an_error_without_end_is_not_read_to_its_end(self):
        """A host whose error never ends: the portal answers from its first bytes and leaves,
        it does not wait for the rest nor keep it."""
        async def go():
            async with FileFront() as f:
                async with asyncio.timeout(10):
                    resp, answer = await f.get(status=500, body=b'x' * 65536, endless=True)
                assert resp.status == 500 and json.loads(answer) == {'error': 'x' * ERROR_TEXT_LIMIT, 'status': 500}
                await until(lambda: f.host_app.reader_left)         # the connection to the host was closed
                assert not f.relayed and f.error is None
        run(go())

    @pytest.mark.parametrize('status', [204, 300])
    def test_nothing_is_read_of_an_answer_that_is_no_error(self, status):
        """Neither an error nor the file: 502 at once, whatever body follows."""
        async def go():
            async with FileFront() as f:
                async with asyncio.timeout(10):
                    resp, answer = await f.get(status=status, body=b'x' * 65536, endless=status != 204)
                assert resp.status == 502 and json.loads(answer) == {'error': f'the host h answered {status}', 'status': 502}
        run(go())

    def test_an_error_nested_too_deep(self, monkeypatch):
        """The parser giving up on the depth is an error that is no object, not a failure of
        the portal (the parser is made to raise: where Python refuses depends on its version)."""
        def too_deep(_):
            raise RecursionError('maximum recursion depth exceeded')

        async def go():
            async with FileFront() as f:
                monkeypatch.setattr(hostanswers, 'json', SimpleNamespace(loads=too_deep))
                resp, answer = await f.get(status=500, body=b'[[[[1]]]]')
                assert resp.status == 500 and json.loads(answer) == {'error': '[[[[1]]]]', 'status': 500}
        assert relay_module.parse is hostanswers.parse             # the parser the relay reads an error with
        run(go())

    @pytest.mark.parametrize('body', [b'[' * 65 + b']' * 65, b'{"error": NaN}', b'{"error": 1e999, "status": 500}'])
    def test_an_error_the_portal_does_not_read(self, body):
        """Nested deeper than the portal reads, or with a number no browser reads: its first
        characters as a text, like any error that is no JSON object."""
        async def go():
            async with FileFront() as f:
                resp, answer = await f.get(status=500, body=body)
                assert resp.status == 500 and json.loads(answer) == {'error': body.decode(), 'status': 500}
        run(go())

    @pytest.mark.parametrize('status', [301, 302, 303, 307, 308])
    def test_a_redirect_is_not_followed(self, status):
        """The address a host names in place of a file is never asked (it was, with the headers
        that name the user): the failure of a host that does not answer, at once, whatever
        body follows."""
        async def go():
            async with Site() as elsewhere, FileFront() as f:
                async with asyncio.timeout(10):
                    resp, answer = await f.get(status=status, headers={'Location': elsewhere.url('/taken')},
                                               body=b'x' * 65536, endless=True)
                assert resp.status == 502 and json.loads(answer) == {
                    'error': f'the host h does not answer: redirect ({status}) not followed', 'status': 502}
                assert elsewhere.asked == [] and f.host_app.asked == 1 and not f.relayed
                assert 'Location' not in resp.headers
        run(go())

    @pytest.mark.parametrize('encoding', ['gzip', 'deflate', 'br'])
    def test_an_encoded_file_is_not_read(self, encoding):
        """Nothing a host sends is inflated: a file that says it is encoded is no answer."""
        async def go():
            async with FileFront() as f:
                resp, answer = await f.get(headers={'Content-Encoding': encoding, 'Content-Type': PDF})
                assert resp.status == 502 and json.loads(answer) == {
                    'error': 'the host h does not answer: encoded answer not read', 'status': 502}
                assert not f.relayed
        run(go())

    @pytest.mark.parametrize('status', [201, 202, 204, 206, 299, 300, 304, 305, 399])
    def test_any_other_status_is_no_answer(self, status):
        """Neither the file that was asked for nor an error: 502, and nothing of the body.  (The
        statuses of a redirect are another matter: ``test_a_redirect_is_not_followed``.)"""
        headers = dict(HOSTILE_HEADERS)

        async def go():
            async with FileFront() as f:
                resp, answer = await f.get(status=status, headers=headers, body=b'' if status in (204, 304) else PAGE)
                assert resp.status == 502 and resp.content_type == 'application/json'
                assert json.loads(answer) == {'error': f'the host h answered {status}', 'status': 502}
                assert 'Location' not in resp.headers and not f.relayed
        run(go())

    def test_a_host_that_breaks_while_its_error_is_read(self):
        """Nothing reached the browser: the failure of a host that does not answer, which lets
        the caller ask another one (``RELAYED_KEY`` is not set)."""
        async def go():
            async with FileFront() as f:
                resp, answer = await f.get(status=500, body=b'x' * 1000, cut=10)
                assert resp.status == 502 and json.loads(answer)['error'].startswith('the host h does not answer')
                assert f.error is not None and not f.relayed
        run(go())


#: Lines of a creation that are no event the portal reads: nested deeper than it reads, with a
#: number that is not finite (a result among them), not JSON.
ODD_LINES = (b'[' * 65 + b']' * 65, b'{"phase": "pull", "percent": NaN}', b'{"phase": "result", "status": "full", "n": 1e999}',
             b'{"phase": "result"', b'[' * 100000)


class HostileAgents(Agents):
    """Agents whose answer to a creation carries the headers of a page: ``page`` (200, the
    events of a start that creates a project), ``page500`` (an error that is a page),
    ``odd_lines`` (``ODD_LINES`` before the result) and ``moved:<status> <address>`` (a
    redirect to that address)."""

    async def create(self, request):
        name = request.match_info['name']
        what = self.behaviour[name]
        if what not in ('page', 'page500', 'odd_lines') and not what.startswith('moved:'):
            return await super().create(request)
        self.asked.append(name)
        if what == 'page500':
            return web.Response(status=500, body=PAGE, headers=HOSTILE_HEADERS)
        if what.startswith('moved:'):
            status, _, location = what.removeprefix('moved:').partition(' ')
            return web.Response(status=int(status), headers={'Location': location})
        response = web.StreamResponse(status=200, headers=HOSTILE_HEADERS)
        await response.prepare(request)
        for line in ODD_LINES if what == 'odd_lines' else (PAGE,):
            await response.write(line + b'\n')
        await response.write(json.dumps({'phase': 'result', 'status': 'created', 'host': 'x',
                                         'running_lab_name': f'1@@@dhcp@@@{name}'}).encode() + b'\n')
        await response.write_eof()
        self.finished.append(name)
        return response


class TestTheEventsOfACreation:
    """``Relay.forward_creation``: the stream of a start is NDJSON for the portal whatever the
    host says, and the error of the first host is written again."""

    async def answer(self, f):
        resp = await f.client.post('/start')
        return resp, await resp.read()

    def test_an_honest_host(self):
        async def go():
            async with Front({'a': 'created'}, ['a']) as f:
                resp, _ = await self.answer(f)
                assert resp.status == 200 and own_headers(resp) == relayed_headers(RELAY_NDJSON)
        run(go())

    def test_a_host_that_answers_a_page(self):
        async def go():
            async with Front({'a': 'page'}, ['a'], agents=HostileAgents) as f:
                resp, body = await self.answer(f)
                assert resp.status == 200 and own_headers(resp) == relayed_headers(RELAY_NDJSON)
                for name, value in HOSTILE_HEADERS.items():
                    assert resp.headers.get(name) != value, name
                # its lines, the result named as the browser names the host
                lines = body.splitlines()
                assert lines[0] == PAGE and json.loads(lines[1])['host'] == 'a' and len(f.results) == 1
        run(go())

    def test_the_error_of_the_first_host(self):
        async def go():
            async with Front({'a': 'page500', 'b': 'created'}, ['a', 'b'], agents=HostileAgents) as f:
                resp, body = await self.answer(f)
                assert resp.status == 500 and resp.content_type == 'application/json'
                assert json.loads(body) == {'error': PAGE.decode(), 'status': 500}
                for name, value in HOSTILE_HEADERS.items():
                    assert resp.headers.get(name) != value, name
                assert f.agents.asked == ['a'] and f.results == []
        run(go())

    def test_lines_the_portal_does_not_read(self):
        """Passed on as they are, none of them stopping the relay; the result that follows is
        the one the portal reads."""
        async def go():
            async with Front({'a': 'odd_lines'}, ['a'], agents=HostileAgents) as f:
                resp, body = await self.answer(f)
                lines = body.splitlines()
                assert resp.status == 200 and tuple(lines[:-1]) == ODD_LINES
                assert json.loads(lines[-1]) == {'phase': 'result', 'status': 'created', 'host': 'a',
                                                 'running_lab_name': '1@@@dhcp@@@a'}
                assert f.results == [json.loads(lines[-1])] and f.refused == [] and f.pool.no_room == []
        run(go())

    @pytest.mark.parametrize('status', [301, 302, 303, 307, 308])
    def test_a_redirect_is_not_followed(self, status):
        """The address a host names in place of the events of a start is never asked: neither
        the lab of the user nor the headers that name them go there."""
        async def go():
            async with Site() as elsewhere:
                moved = f"moved:{status} {elsewhere.url('/v1/projects')}"
                async with Front({'a': moved, 'b': 'created'}, ['a', 'b'], agents=HostileAgents) as f:
                    resp, body = await self.answer(f)
                    assert resp.status == 502 and json.loads(body) == {
                        'error': f'the host a does not answer: redirect ({status}) not followed', 'status': 502}
                    assert f.agents.asked == ['a'] and f.results == []
                # after a host without room: the next one is asked, as after any host that does not answer
                async with Front({'a': 'full', 'b': moved, 'c': 'created'}, ['a', 'b', 'c'], agents=HostileAgents) as f:
                    resp, body = await self.answer(f)
                    assert resp.status == 200 and f.agents.asked == ['a', 'b', 'c']
                    assert [r['status'] for r in f.results] == ['created']
                assert elsewhere.asked == []
        run(go())

    def test_the_error_of_an_agent_keeps_its_fields(self):
        async def go():
            async with Front({'a': 'conflict'}, ['a']) as f:
                resp, body = await self.answer(f)
                assert resp.status == 409 and resp.content_type == 'application/json'
                assert json.loads(body) == {'error': 'a start is already running', 'status': 409}
        run(go())
