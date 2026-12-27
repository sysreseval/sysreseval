"""What the agents of the pool hosts answer, as the portal takes it (``sreweb.portal.hostanswers``;
the security review of 2026-12-24, findings A5 to A8): the reader of a JSON answer (a limit on
its size, on its nesting, no number that is not finite) and the client session of the portal to
the agents (no redirect followed, the opening of a WebSocket included, no cookie, nothing
inflated), on real aiohttp servers of the loopback.  The portal itself in front of a host that
answers what it likes is in ``test_web_hostile_host.py``."""
import asyncio
import gzip
import json
import sys
import threading
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip('aiohttp')
import aiohttp                                                  # noqa: E402
from aiohttp import web                                         # noqa: E402
from aiohttp.abc import AbstractResolver                        # noqa: E402
from aiohttp.test_utils import TestServer                       # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))

from fake_host_answers import Body, FakeAnswer, nested          # noqa: E402
from sreweb.portal import hostanswers as H                      # noqa: E402

REDIRECTS = (301, 302, 303, 307, 308)
JSON = 'application/json'


def run(coro):
    return asyncio.run(coro)


def refused(raw: bytes) -> str:
    """Why ``parse`` refuses *raw*."""
    with pytest.raises(H.AnswerError) as caught:
        H.parse(raw)
    return caught.value.kind


class Loopback(AbstractResolver):
    """Every name is the loopback: two hosts of one domain on one machine."""

    async def resolve(self, host, port=0, family=0):
        return [{'hostname': host, 'host': '127.0.0.1', 'port': port, 'family': 2, 'proto': 0, 'flags': 0}]

    async def close(self):
        pass


class Site:
    """An aiohttp application whose every path is answered by ``answer(request)``; ``asked``:
    ``(method, path, headers, body)`` of each request it got."""

    def __init__(self, answer=None):
        self.answer = answer or (lambda request: web.json_response({'from': 'the site'}))
        self.asked = []
        self.server = None

    def make_app(self) -> web.Application:
        app = web.Application()
        app.router.add_route('*', '/{tail:.*}', self.handle)
        return app

    async def __aenter__(self):
        self.server = TestServer(self.make_app())
        await self.server.start_server()
        return self

    async def __aexit__(self, *exc):
        await self.server.close()

    def url(self, path: str = '/', name: str = '127.0.0.1') -> str:
        return f"http://{name}:{self.server.port}{path}"

    async def handle(self, request):
        self.asked.append((request.method, request.path, dict(request.headers), await request.read()))
        answer = self.answer(request)
        return await answer if asyncio.iscoroutine(answer) else answer


def session_of(**connector):
    return H.agent_session(aiohttp.TCPConnector(limit=0, **connector))


class TestParse:
    def test_a_document(self):
        document = {'rows': [{'a': 1, 'b': [1.5, 'x', None, True]}], 'more': False}
        assert H.parse(json.dumps(document).encode()) == document
        assert H.parse(b' [] ') == [] and H.parse(b'"text"') == 'text' and H.parse(b'3') == 3

    @pytest.mark.parametrize('raw', [b'', b'   ', b'{', b'[1,]', b"{'a': 1}", b'\xff\xfe[\x001\x00]\x00',
                                     '[1]'.encode('utf-16'), b'\xef\xbb\xbf[1]', b'[1] [2]', b'\x80',
                                     b'[' + b'1' * 5000 + b']'])
    def test_what_is_not_json(self, raw):
        """Not UTF-8, another encoding of JSON, a byte order mark, no document, two documents,
        a number of more digits than Python reads."""
        assert refused(raw) == H.NOT_JSON

    @pytest.mark.parametrize('number', ['NaN', 'Infinity', '-Infinity', '1e999', '-1e999'])
    @pytest.mark.parametrize('around', ['%s', '[%s]', '{"a": {"b": [1, 2.5, %s]}}', '[[], {}, "x", [[%s]]]'])
    def test_a_number_that_is_not_finite(self, number, around):
        """Python reads them, and writes them again as words no browser reads: a page that is
        given one fails for everybody who is shown the list."""
        assert refused((around % number).encode()) == H.NOT_FINITE

    def test_numbers_that_are_finite(self):
        assert H.parse(b'[1e308, -1e308, 5e-324, 0.0, -0.0, 12345678901234567890]')[:2] == [1e308, -1e308]

    @pytest.mark.parametrize('kind', ['list', 'object', 'mixed'])
    def test_the_nesting_allowed(self, kind):
        """``MAX_DEPTH`` containers one in the other are taken, one more is not: counted the
        same for lists and for objects."""
        assert H.parse(nested(H.MAX_DEPTH, kind=kind)) is not None
        assert refused(nested(H.MAX_DEPTH + 1, kind=kind)) == H.TOO_DEEP
        assert refused(nested(H.MAX_DEPTH + 1, inner='[]' if kind == 'list' else '{}', kind=kind)) == H.TOO_DEEP

    def test_the_depth_is_the_deepest_branch(self):
        wide = b'[' + b','.join([nested(3)] * 1000 + [nested(H.MAX_DEPTH - 1)]) + b']'
        assert len(H.parse(wide)) == 1001
        assert refused(b'[' + b','.join([nested(3)] * 1000 + [nested(H.MAX_DEPTH)]) + b']') == H.TOO_DEEP
        assert refused(b'{"a": 1, "b": {"c": ' + nested(H.MAX_DEPTH - 1) + b'}}') == H.TOO_DEEP

    def test_a_scalar_is_no_level(self):
        assert H.MAX_DEPTH == 64
        H.check(0)
        H.check([])
        H.check({'a': 'x' * 100000})

    def test_the_check_does_not_recurse(self):
        """A document far deeper than Python's recursion limit is refused, not a
        ``RecursionError``: the check goes level by level."""
        document = []
        for _ in range(sys.getrecursionlimit() * 20):
            document = [document]
        with pytest.raises(H.AnswerError) as caught:
            H.check(document)
        assert caught.value.kind == H.TOO_DEEP
        while document:             # (taken apart level by level: nothing here counts on how Python frees it)
            document = document.pop()

    def test_the_parser_gives_up_on_the_nesting(self, monkeypatch):
        """Up to Python 3.13 the parser refuses a deep document itself (``RecursionError``);
        since 3.14 it reads it and the check refuses it: the same refusal either way."""
        def loads(text):
            raise RecursionError('maximum recursion depth exceeded')
        monkeypatch.setattr(H, 'json', SimpleNamespace(loads=loads))
        assert refused(b'[[]]') == H.TOO_DEEP

    def test_text_that_is_never_closed(self):
        assert refused(b'[' * 200000) in (H.NOT_JSON, H.TOO_DEEP)

    def test_what_is_kept_of_a_refused_answer(self):
        raw = b'<html>' + b'x' * 100000
        with pytest.raises(H.AnswerError) as caught:
            H.parse(raw)
        assert caught.value.head == raw[:H.HEAD_BYTES] and isinstance(caught.value, ValueError)
        with pytest.raises(H.AnswerError) as caught:
            H.parse(nested(H.MAX_DEPTH + 1) + b' ' * 100000)
        assert len(caught.value.head) == H.HEAD_BYTES and str(caught.value) == 'JSON nested deeper than 64 levels'
        with pytest.raises(H.AnswerError) as caught:
            H.parse(b'[NaN]')
        assert caught.value.head == b'[NaN]' and str(caught.value) == 'JSON with a number that is not finite'


class TestReadJson:
    def test_an_answer(self):
        async def go():
            return await H.read_json(FakeAnswer(200, {'a': [1, 2]}), 1000)
        assert run(go()) == {'a': [1, 2]}

    def test_the_limit_is_the_last_byte_taken(self):
        body = b'[' + b' ' * 998 + b']'

        async def go(limit, declared):
            answer = FakeAnswer(200, raw=body, declared=declared)
            try:
                return await H.read_json(answer, limit), answer.content.asked
            except H.AnswerError as e:
                return e, answer.content.asked
        for declared in (True, False):
            assert run(go(1000, declared)) == ([], 1000)
            assert run(go(5000, declared)) == ([], 1000)
        # a declared length over the limit: not a byte is read
        error, asked = run(go(999, True))
        assert (error.kind, str(error), asked, error.head) == (H.TOO_LONG, 'answer longer than 999 bytes', 0, b'')
        # no length declared: one byte more than the limit is read, and no other
        error, asked = run(go(999, False))
        assert (error.kind, asked, error.head) == (H.TOO_LONG, 1000, b'')
        error, asked = run(go(10, False))
        assert (error.kind, asked) == (H.TOO_LONG, 11)

    def test_the_setting_is_named(self):
        async def go():
            await H.read_json(FakeAnswer(200, raw=b'[1, 2, 3]'), 4, setting=H.HOST_ANSWER_SETTING)
        with pytest.raises(H.AnswerError, match=r'^answer longer than 4 bytes \(\[limits\] max_host_answer\)$'):
            run(go())

    def test_no_limit(self):
        body = b'[' + b' ' * 500000 + b']'

        async def go():
            return await H.read_json(FakeAnswer(200, raw=body, declared=False), 0)
        assert run(go()) == []

    @pytest.mark.parametrize('kind, taken', [('application/json', True), ('application/problem+json', True),
                                             ('application/vnd.api+json', True), ('text/plain', False),
                                             ('text/json', False), ('application/octet-stream', False),
                                             ('application/jsonp', False), ('text/html+json', False), ('', False)])
    def test_the_declared_type(self, kind, taken):
        async def go():
            return await H.read_json(FakeAnswer(200, {'a': 1}, content_type=kind), 1000)
        if taken:
            assert run(go()) == {'a': 1}
        else:
            with pytest.raises(H.AnswerError) as caught:
                run(go())
            assert caught.value.kind == H.NOT_JSON_TYPE and caught.value.head == b'{"a": 1}'

    def test_a_long_answer_that_is_not_json_is_refused_for_its_length(self):
        async def go():
            await H.read_json(FakeAnswer(200, raw=b'x' * 2000, content_type='text/html'), 1000)
        with pytest.raises(H.AnswerError) as caught:
            run(go())
        assert caught.value.kind == H.TOO_LONG

    def test_a_large_document_is_parsed_in_a_thread(self, monkeypatch):
        """Above ``PARSE_IN_THREAD`` the document is parsed and checked outside the thread of
        the event loop; a small one is not worth a thread."""
        threads = []
        parse = H.parse

        def noting(raw):
            threads.append(threading.current_thread())
            return parse(raw)
        monkeypatch.setattr(H, 'parse', noting)

        async def go(size):
            body = b'[' + b' ' * (size - 2) + b']'
            return await H.read_json(FakeAnswer(200, raw=body), 16 << 20), threading.current_thread()
        document, loop_thread = run(go(H.PARSE_IN_THREAD))
        assert document == [] and threads == [loop_thread]
        document, loop_thread = run(go(H.PARSE_IN_THREAD + 1))
        assert document == [] and len(threads) == 2 and threads[1] is not loop_thread

    def test_a_refusal_in_the_thread_is_the_same_refusal(self):
        async def go():
            await H.read_json(FakeAnswer(200, raw=nested(H.MAX_DEPTH + 1) + b' ' * H.PARSE_IN_THREAD), 16 << 20)
        with pytest.raises(H.AnswerError) as caught:
            run(go())
        assert caught.value.kind == H.TOO_DEEP

    def test_the_answer_to_an_order(self):
        async def go(*args, **kwargs):
            return await H.read_object(FakeAnswer(*args, **kwargs))
        assert run(go(200, {'ok': True})) == {'ok': True}
        assert run(go(409, {'error': 'busy'})) == {'error': 'busy'}
        assert run(go(200, [1, 2])) == {} and run(go(200, 'text')) == {} and run(go(200, None)) == {}
        assert run(go(500, raw=b'<html>Internal Server Error', content_type='text/html')) == {}
        assert run(go(500, Body(b'<html>Internal Server Error'))) == {} and run(go(200, b'{"ok": 1}')) == {'ok': 1}
        assert run(go(200, raw=b'{"error": NaN}')) == {} and run(go(200, raw=nested(H.MAX_DEPTH + 1))) == {}
        assert run(go(200, raw=b'{"error": "' + b'x' * H.ACK_LIMIT + b'"}')) == {}
        assert H.ACK_LIMIT == 64 * 1024 and H.STATUS_ANSWER_LIMIT == 1 << 20

    def test_why_an_order_was_refused(self):
        assert H.refusal_of({'error': 'the host is in exam mode'}, 409) == 'the host is in exam mode'
        assert H.refusal_of({}, 409) == '409' and H.refusal_of({'error': ''}, 500) == '500'
        assert H.refusal_of({'error': ['x']}, 500) == '500' and H.refusal_of({'error': '   '}, 502) == '502'
        assert H.refusal_of({'error': 'x' * 5000}, 500) == 'x' * H.ERROR_TEXT

    def test_the_text_of_an_error(self):
        async def go(raw, *limit):
            answer = FakeAnswer(500, raw=raw, content_type='text/plain')
            return await H.read_text(answer, *limit), answer.content.asked
        assert run(go(b'  500 Internal Server Error\n')) == ('500 Internal Server Error', 28)
        assert run(go(b'x' * 100000)) == ('x' * 300, 1200)
        assert run(go(b'x' * 100000, 200)) == ('x' * 200, 800)
        assert run(go('é'.encode() * 1000, 10)) == ('é' * 10, 40)
        text, asked = run(go(b'\xff\xfe\x00 not text', 50))
        assert asked == 12 and 'not text' in text
        assert H.text_of(b'') == '' and H.text_of(b'abc', 2) == 'ab'


class TestTheSession:
    def test_an_answer_of_an_agent(self):
        async def go():
            async with Site() as site, session_of() as session:
                async with session.get(site.url('/v1/status')) as resp:
                    document = await H.read_json(resp, 1000)
                async with session.post(site.url('/v1/x'), json={'a': 1}) as resp:
                    again = await H.read_object(resp)
                return document, again, site.asked
        document, again, asked = run(go())
        assert document == again == {'from': 'the site'}
        assert [(method, path, body) for method, path, headers, body in asked] == [
            ('GET', '/v1/status', b''), ('POST', '/v1/x', b'{"a": 1}')]
        # no encoding is asked for
        assert [headers.get('Accept-Encoding') for method, path, headers, body in asked] == ['identity', 'identity']

    @pytest.mark.parametrize('status', REDIRECTS)
    @pytest.mark.parametrize('method', ['GET', 'POST', 'PUT', 'DELETE'])
    def test_no_redirect_is_followed(self, status, method):
        """Whatever the method and the status: the address the host names is never asked, the
        call fails, and its message does not hold that address."""
        async def go():
            async with Site() as elsewhere:
                def moved(request):
                    return web.Response(status=status, headers={'Location': elsewhere.url('/taken')})
                async with Site(moved) as host, session_of() as session:
                    extra = {} if method in ('GET', 'DELETE') else {'json': {'answer': 'typed'}}
                    with pytest.raises(H.HostRedirect) as caught:
                        async with session.request(method, host.url('/v1/x'), headers={'X-SRE-Login': 'alice'},
                                                   **extra):
                            pass
                    # the session still works, the host was asked once
                    async with session.get(elsewhere.url('/ok')) as resp:
                        assert resp.status == 200
                    return str(caught.value), host.asked, elsewhere.asked, elsewhere.url('')
        message, asked, taken, address = run(go())
        assert message == f'redirect ({status}) not followed' and isinstance(H.HostRedirect(), aiohttp.ClientError)
        assert [a[:2] for a in asked] == [(method, '/v1/x')]
        assert [a[:2] for a in taken] == [('GET', '/ok')] and address not in message

    @pytest.mark.parametrize('status', REDIRECTS)
    def test_no_redirect_is_followed_when_a_websocket_opens(self, status):
        """aiohttp follows a redirect at the opening of a WebSocket and has no option against
        it: the session refuses it all the same."""
        async def go():
            async with Site() as elsewhere:
                def moved(request):
                    return web.Response(status=status, headers={'Location': elsewhere.url('/taken')})
                async with Site(moved) as host, session_of() as session:
                    with pytest.raises(H.HostRedirect):
                        await session.ws_connect(host.url('/v1/projects/x/events'), headers={'X-SRE-Login': 'alice'})
                    return host.asked, elsewhere.asked
        asked, taken = run(go())
        assert [a[:2] for a in asked] == [('GET', '/v1/projects/x/events')] and taken == []

    def test_a_plain_session_follows_them(self):
        """The control of the two tests above: what they refuse does happen without the session
        of the portal, with the headers of the request, and its body for a 307."""
        async def go():
            async with Site() as elsewhere:
                def moved(request):
                    return web.Response(status=307, headers={'Location': elsewhere.url('/taken')})
                async with Site(moved) as host, aiohttp.ClientSession() as session:
                    async with session.put(host.url('/v1/x'), headers={'X-SRE-Login': 'alice'}, json={'a': 'typed'}):
                        pass
                    with pytest.raises(aiohttp.ClientError):    # the other site is no WebSocket
                        await session.ws_connect(host.url('/v1/ws'))
                    return elsewhere.asked
        taken = run(go())
        assert [(method, path, headers.get('X-SRE-Login'), body) for method, path, headers, body in taken[:1]] == [
            ('PUT', '/taken', 'alice', b'{"a": "typed"}')]
        assert [a[:2] for a in taken[1:]] == [('GET', '/taken')]

    def test_a_redirect_without_an_address(self):
        async def go():
            async with Site(lambda request: web.Response(status=302)) as host, session_of() as session:
                with pytest.raises(H.HostRedirect):
                    async with session.get(host.url('/v1/x')):
                        pass
        run(go())

    @pytest.mark.parametrize('status', [300, 304, 305])
    def test_the_other_statuses_are_answers(self, status):
        async def go():
            def answer(request):
                return web.Response(status=status, headers={'Location': 'http://127.0.0.1:9/'})
            async with Site(answer) as host, session_of() as session:
                async with session.get(host.url('/v1/x')) as resp:
                    return resp.status
        assert run(go()) == status

    @pytest.mark.parametrize('encoding, packed', [('gzip', gzip.compress), ('deflate', zlib.compress),
                                                  ('GZip', gzip.compress), (' gzip ', gzip.compress),
                                                  ('br', lambda raw: raw), ('zstd', lambda raw: raw),
                                                  ('identity, gzip', gzip.compress), ('x-made-up', lambda raw: raw)])
    def test_an_encoded_answer_is_not_read(self, encoding, packed):
        """16 MiB that travel as 16 KiB: refused on its headers, never inflated."""
        body = packed(b'[' + b'0,' * (8 << 20) + b'0]')

        async def go():
            def answer(request):
                return web.Response(body=body, headers={'Content-Encoding': encoding, 'Content-Type': JSON})
            async with Site(answer) as host, session_of() as session:
                with pytest.raises(H.EncodedAnswer, match='^encoded answer not read$'):
                    async with session.get(host.url('/v1/status')) as resp:
                        await H.read_json(resp, 1 << 30)
                with pytest.raises(H.EncodedAnswer):
                    await session.ws_connect(host.url('/v1/ws'))
        run(go())
        assert isinstance(H.EncodedAnswer(), aiohttp.ClientError)

    def test_an_answer_that_names_no_encoding(self):
        async def go():
            def answer(request):
                return web.Response(body=b'[1]', headers={'Content-Encoding': request.query['e'], 'Content-Type': JSON})
            async with Site(answer) as host, session_of() as session:
                found = []
                for encoding in ('identity', 'Identity', ' identity '):
                    async with session.get(host.url('/v1/x'), params={'e': encoding}) as resp:
                        found.append(await H.read_json(resp, 100))
                return found, session.auto_decompress
        found, inflates = run(go())
        assert found == [[1], [1], [1]]
        assert inflates is False        # and were an encoding to pass, its bytes would stay as they came

    def test_no_cookie_is_kept_nor_sent(self):
        """Two hosts named under one domain: the cookie one of them sets for the domain is not
        sent to the other, nor back to itself."""
        cookies = ['big=' + 'x' * 3000 + '; Domain=pool.test; Path=/', 'mine=1; Path=/']

        async def go(make_session):
            def answer(request):
                response = web.json_response({})
                for cookie in cookies:
                    response.headers.add('Set-Cookie', cookie)
                return response
            async with Site(answer) as first, Site() as second, make_session() as session:
                for site, name in ((first, 'a01.pool.test'), (second, 'a02.pool.test'), (first, 'a01.pool.test')):
                    async with session.get(site.url('/v1/status', name)) as resp:
                        assert resp.status == 200
                return ([h.get('Cookie') for m, p, h, b in first.asked + second.asked], len(session.cookie_jar))
        sent, kept = run(go(lambda: session_of(resolver=Loopback())))
        assert sent == [None, None, None] and kept == 0
        # the control: a plain session sends the cookie of the domain to the other host
        sent, kept = run(go(lambda: aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=Loopback()))))
        assert sent[0] is None and 'big=' in sent[1] and 'mine=1' in sent[1] and 'big=' in sent[2] and kept == 2
        assert 'mine' not in sent[2]

    def test_an_answer_without_end_is_left(self):
        """A host that never stops sending: the reader stops at its limit, and the connection
        is closed under the host (it is not read to its end, nor kept for another call)."""
        cut = asyncio.Event()

        async def go():
            async def endless(request):
                response = web.StreamResponse(headers={'Content-Type': JSON})
                await response.prepare(request)
                try:
                    while True:
                        await response.write(b' ' * 65536)
                finally:
                    cut.set()

            async with Site(endless) as host, session_of() as session:
                with pytest.raises(H.AnswerError) as caught:
                    async with session.get(host.url('/v1/projects')) as resp:
                        await H.read_json(resp, 1 << 20)
                await asyncio.wait_for(cut.wait(), 10)
                return caught.value.kind
        assert run(go()) == H.TOO_LONG

    @pytest.mark.parametrize('status, headers, refusal', [(307, {'Location': '/elsewhere'}, H.HostRedirect),
                                                         (200, {'Content-Encoding': 'gzip'}, H.EncodedAnswer)])
    def test_an_answer_that_is_refused_is_closed_at_once(self, status, headers, refusal):
        """A redirect or an encoded answer whose body never ends: its connection is closed under
        the host when the call fails, not when Python forgets the answer (the test keeps the
        exception of the call, and with it the answer, until the host has seen the cut).
        aiohttp 3.14.5 closes such an answer itself; 3.11.16 and 3.14.0 leave it open, and the
        hook of the session is what closes it there."""
        cut = asyncio.Event()

        async def go():
            async def endless(request):
                response = web.StreamResponse(status=status, headers={'Content-Type': JSON, **headers})
                await response.prepare(request)
                try:
                    while True:
                        await response.write(b' ' * 65536)
                finally:
                    cut.set()

            async with Site(endless) as host, session_of() as session:
                with pytest.raises(aiohttp.ClientError) as caught:
                    await session.get(host.url('/v1/status'))
                await asyncio.wait_for(cut.wait(), 10)
                return type(caught.value)
        assert run(go()) is refusal

    def test_a_declared_length_over_the_limit(self):
        async def go():
            def answer(request):
                return web.Response(body=b'[' + b' ' * 200000 + b']', content_type=JSON)
            async with Site(answer) as host, session_of() as session:
                async with session.get(host.url('/v1/labs')) as resp:
                    declared = resp.content_length
                    with pytest.raises(H.AnswerError) as caught:
                        await H.read_json(resp, 100000)
                async with session.get(host.url('/v1/labs')) as resp:
                    return declared, caught.value.kind, await H.read_json(resp, 1 << 20)
        assert run(go()) == (200002, H.TOO_LONG, [])
