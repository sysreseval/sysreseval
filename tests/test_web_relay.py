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

from sreweb.config import HostConfig
from sreweb.identity import Identity
from sreweb.portal.pool import PoolError, Reservation
from sreweb.portal.relay import FAILOVER_HOSTS, LEFT_KEY, Relay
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

    def __init__(self, behaviour: dict, order: list, failover: bool = True):
        self.agents = Agents(behaviour)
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
        self.session = aiohttp.ClientSession()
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
