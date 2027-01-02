"""Relaying a browser request to the agent of a host: the identity headers are added, the
answer comes back (JSON, a byte stream, an NDJSON stream) or, for a WebSocket, the two sockets
are piped frame by frame.

**Nothing of the headers of a host reaches a browser.**  What a host answers is served from the
address of the site, so the portal, not the host, says what it is: the content type is the one
of the route (``forward(content_type=)``, ``NDJSON`` for a creation), a file is a download
(``attachment``) named by the portal from the name the host gives (``download_name``), it is
not kept by a browser, and it carries ``RELAYED_POLICY``.  An answer that is not the expected
200 is not passed on either: the portal writes its own JSON error from it (``_refusal``).  A
host could otherwise answer a page with a script in place of the drawing of a schema, which
the browser of whoever opened that address would run as the site's.

What a host answers is read as ``hostanswers.py`` tells: a JSON answer up to a limit and never
nested deeper than it allows, no redirect followed (the opening of a WebSocket included), no
encoded body.  A file and the events of a creation are passed on as they come, not kept."""
import asyncio
import contextlib
import inspect
import json
import logging
import re

import aiohttp
from aiohttp import web, WSMsgType

from .accesslog import WS_KEY
from .hostanswers import AnswerError, TOO_LONG, parse, read_at_most, text_of
from .pool import Pool, PoolError
from .examsockets import WS_EXAM_REFUSED, close_text
from ..agent.runner import RESULT_ERROR, RESULT_FULL
from ..config import HostConfig
from ..identity import Identity, request_key

log = logging.getLogger('sreweb.portal')

#: The security policy of an answer whose bytes are those of a host (a relayed file, the events
#: of a creation): a document a browser would make of it has no origin (``sandbox``: no script,
#: no cookie, no request as the user), loads nothing and is shown in no frame.  The pages read
#: these answers with ``fetch`` or save them, which no policy of the answer changes.
RELAYED_POLICY = "default-src 'none'; sandbox; frame-ancestors 'none'"
#: The content type of the events of a creation.
NDJSON = 'application/x-ndjson'
#: The most that is read of an answer of a host that is an error (its JSON object is a line).
ERROR_BODY_LIMIT = 64 * 1024
#: The most that is kept of an error of a host that is no JSON object, shown as a message.
ERROR_TEXT_LIMIT = 500
#: The longest name of a download, and what a name given by a host is made of: any other
#: character becomes ``_``.
DOWNLOAD_NAME_LIMIT = 128
_NAME_OF_DISPOSITION = re.compile(r'filename="([^"]*)"|filename=([^;"\s]+)')
_NOT_IN_A_NAME = re.compile(r'[^A-Za-z0-9._@+-]')
RELAY_TIMEOUT = aiohttp.ClientTimeout(total=None, sock_connect=10, sock_read=None)
#: The hosts one creation asks at most (``Relay.forward_creation``) before the page is given
#: the "no room" answer of the last one: each host that refuses takes about a second.
FAILOVER_HOSTS = 4
#: Set on the request by :meth:`Relay.forward` once the status and headers of the agent's answer
#: are sent to the browser: a caller trying another host on a ``PoolError`` must not from then on.
RELAYED_KEY = request_key('relayed')
#: Set on the request once the browser stopped listening to the answer of a creation (the page
#: was closed while its project started): nothing more is written to it, the stream of the host
#: is read to its end all the same, and the ``start`` line of the connection log says ``left=1``.
LEFT_KEY = request_key('left')


def download_name(disposition: str | None, fallback: str) -> str:
    """The name of a download: the one the host gives (the ``filename`` of its
    ``Content-Disposition``) made safe, or *fallback*.  Safe: every character that is no ASCII
    letter, digit nor one of ``._@+-`` becomes ``_`` (no directory, no quote, nothing a header
    or a shell reads), no dot first, ``DOWNLOAD_NAME_LIMIT`` characters at most; and the name
    must end with the extension of *fallback*, which is the one of the content type the portal
    gives: a host does not choose what the file is taken for."""
    extension = '.' + fallback.rpartition('.')[2]
    found = _NAME_OF_DISPOSITION.search(disposition or '')
    name = _NOT_IN_A_NAME.sub('_', (found.group(1) or found.group(2) or '') if found else '').lstrip('.')
    if not name.endswith(extension):        # (a name has no dot first: it is never the extension alone)
        return fallback
    stem = name[:-len(extension)]
    return stem[:DOWNLOAD_NAME_LIMIT - len(extension)] + extension


def relayed_headers(content_type: str, filename: str = '', extra: dict | None = None) -> dict:
    """The headers of an answer whose bytes are those of a host, every one of them the
    portal's: the content type of the route, read as nothing else (``nosniff``), not kept by
    the browser, with ``RELAYED_POLICY``; with *filename*, a download of that name.  *extra*:
    headers the route adds, the portal's own words too (none of them replaces one of these)."""
    headers = dict(extra or {})
    headers.update({'Content-Type': content_type, 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-cache',
                    'Content-Security-Policy': RELAYED_POLICY})
    if filename:
        headers['Content-Disposition'] = f'attachment; filename="{filename}"'
    return headers


async def _refusal(upstream, host: HostConfig) -> web.Response:
    """What the browser is told when the agent of *host* answered anything but the 200 that was
    asked for: a JSON error the portal writes, as for every other call (``Routes._relay_json``),
    never the bytes nor the headers of the host.  An error (400 to 599) keeps its status and
    its JSON object (the message of the agent, ``retry_after``…), the host named as the browser
    knows it; a body that is no JSON object the portal takes (not JSON, nested too deep, with a
    number that is not finite, or longer than the ``ERROR_BODY_LIMIT`` bytes that are read of
    it) gives its first characters as the message.
    Any other status is no answer to the request: 502, and nothing of its body is read."""
    if not 400 <= upstream.status <= 599:
        return web.json_response({'error': f"the host {host.name} answered {upstream.status}", 'status': 502}, status=502)
    raw = await read_at_most(upstream.content, ERROR_BODY_LIMIT)
    try:
        body = parse(raw)
    except AnswerError:
        body = None
    if not isinstance(body, dict):
        text = text_of(raw, ERROR_TEXT_LIMIT)
        body = {'error': text or f"the host {host.name} answered {upstream.status}", 'status': upstream.status}
    elif 'host' in body:
        body['host'] = host.name
    return web.json_response(body, status=upstream.status)


def page_left(request: web.Request) -> bool:
    """Whether the browser has left the answer of a creation: a write to it failed, or its
    connection is closed (seen without writing: a host that has no room sends nothing that
    is passed on)."""
    if not request.get(LEFT_KEY) and (request.transport is None or request.transport.is_closing()):
        _note_left(request)
    return bool(request.get(LEFT_KEY))


def _note_left(request: web.Request):
    request[LEFT_KEY] = True
    log.info("%s %s: the page left before the end of the answer", request.method, request.path)


async def _to_page(request: web.Request, send):
    """Send a piece of the answer of a creation to the browser — *send*: the call that does it
    (``prepare``, a line, the end) — unless the page has left.  A connection found closed is
    the page leaving, noted once (``LEFT_KEY``), and never the failure of a host: aiohttp
    raises a ``ClientError`` there too (``ClientConnectionResetError``), which the relay
    would otherwise take for an agent that does not answer."""
    if request.get(LEFT_KEY):
        return
    try:
        await send()
    except ConnectionError:
        _note_left(request)


class Relay:
    def __init__(self, pool: Pool, session: aiohttp.ClientSession):
        self.pool = pool
        self.session = session

    def _url(self, host: HostConfig, path: str) -> str:
        return f"{host.url}/v1{path}"

    async def json(self, host: HostConfig, identity: Identity, method: str, path: str, *, json=None,
                   params=None, timeout: float = 60.0) -> tuple[int, object]:
        """A JSON call: ``(status, body)``, the body being the JSON document of the agent, read
        up to ``[limits] max_host_answer`` (``Pool.read_answer``).  An error of the agent (400
        to 599) whose body is not JSON the portal takes gives ``{'error': its first
        characters, 'status': …}``; any other answer that is not taken (too long, not JSON,
        nested too deep), like a host that does not answer or answers a redirect, raises
        ``PoolError`` (502): nothing of it is passed on as an answer."""
        try:
            async with self.session.request(method, self._url(host, path), headers=self.pool.headers(host, identity),
                                            json=json, params=params,
                                            timeout=aiohttp.ClientTimeout(total=timeout)) as resp:
                if resp.status == 204:
                    return 204, None
                try:
                    return resp.status, await self.pool.read_answer(resp)
                except AnswerError as e:
                    if e.kind == TOO_LONG or not 400 <= resp.status <= 599:
                        raise PoolError(502, f"the answer of the host {host.name} is not taken: {e}")
                    text = text_of(e.head, ERROR_TEXT_LIMIT)
                    return resp.status, {'error': text or f"agent answered {resp.status}", 'status': resp.status}
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            raise PoolError(502, f"the host {host.name} does not answer: {e or type(e).__name__}")

    async def forward(self, request: web.Request, host: HostConfig, identity: Identity, method: str, path: str,
                      *, content_type: str, filename: str, data=None, params=None, headers=None,
                      extra=None) -> web.StreamResponse:
        """Relay a request whose answer is a file (the drawing of a schema, its PDF, a report)
        and stream it back as a download: *content_type* is what the route gives, whatever the
        host says, *filename* the name of the download when the host gives none that will do
        (``download_name``); the other headers are ``relayed_headers``, with *extra* (what the
        route itself tells of the answer).  *headers* are sent with
        the identity headers (the content type of a body).  An answer that is not 200 is the
        error the portal writes of it (``_refusal``).  A connection failure raises ``PoolError``
        before anything reached the browser; ``RELAYED_KEY`` tells when the answer began (a
        failure after that ends the connection: ``Portal.error_middleware``).

        A ``HEAD`` request (every ``GET`` route takes one) gets the status and the headers of
        the ``GET`` and no body: nothing of the file of the host is read.  What is written to
        a stream is sent whatever the method, and a body after the headers of a ``HEAD`` is
        read, by whoever keeps the connection, as the start of the next answer."""
        sent = dict(self.pool.headers(host, identity))
        if headers:
            sent.update(headers)
        try:
            async with self.session.request(method, self._url(host, path), headers=sent,
                                            data=data, params=params, timeout=RELAY_TIMEOUT) as upstream:
                if upstream.status != 200:
                    return await _refusal(upstream, host)
                name = download_name(upstream.headers.get('Content-Disposition'), filename)
                response = web.StreamResponse(status=200, headers=relayed_headers(content_type, name, extra))
                request[RELAYED_KEY] = True
                await response.prepare(request)
                if request.method != 'HEAD':
                    async for chunk in upstream.content.iter_any():
                        await response.write(chunk)
                await response.write_eof()
                return response
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            raise PoolError(502, f"the host {host.name} does not answer: {e or type(e).__name__}")

    async def forward_creation(self, request: web.Request, identity: Identity, pick, path: str, *, data=None,
                               headers=None, on_host=None, on_result=None, failover: bool = True) -> tuple:
        """Relay the creation of a project (a start, a restore: ``POST`` *path*, an NDJSON
        stream) to a host that has room for it; ``(response, refused)``, *refused* being the
        names of the hosts that had none.

        *pick(but)* gives ``(host, reservation)`` as ``Pool.pick`` does, *but* being the hosts
        this request already tried; the reservation is released here.  A host whose agent ends
        the stream with the result ``full`` (the virtual machine of its kathara-kvm engine
        holds no more: nothing was started there) is told to the pool, which leaves it out for
        a minute (``Pool.note_no_room``), and the next one is asked, in the same answer to the
        browser: the page sees one stream and one result.  It ends with the first result that
        is not ``full``; with the ``full`` of the last host when the pool has no other one, or
        once ``FAILOVER_HOSTS`` were asked (each refusal takes about a second); the page then
        shows the message and tries again later, as it did when one host was asked.

        A host that does not answer, or answers an HTTP error, once another one has been asked
        is skipped the same way (a warning; nothing of it reached the page).  Before that —
        the first host — it is the failure it always was: a ``PoolError``, or the error of
        the agent with its status, written again by the portal (``_refusal``).  Without
        *failover* (an instructor named the host) one host is asked and its answer is the
        answer.

        A page that leaves before the end (the browser closed while the project started) is
        not a host that fails: nothing more is written to it (``LEFT_KEY``), but the stream of
        the host is read to its end, so that the project it makes is known like any other
        (*on_result*, the reservation held until the start really ends) and its agent is not
        cut in the middle of a creation.  Only a host that had no room is not followed by
        another one then: nothing was started, and nobody waits.

        *on_host(host, reservation)*: called for each host asked, before it is (the connection
        log; awaited when it is a coroutine function: what must be kept before a start leaves);
        *on_result(result)*: called once, with the result line the page is given."""
        response = None
        refused: list[str] = []
        tried: list[str] = []
        last = None             # the `full` result to end with when no host took the project
        while len(tried) < (FAILOVER_HOSTS if failover else 1):
            try:
                host, reservation = pick(tuple(tried))
            except PoolError:
                if response is None:
                    raise           # no host to ask at all: the answer of the pool
                break
            try:
                if on_host is not None:
                    noted = on_host(host, reservation)
                    if inspect.isawaitable(noted):
                        await noted
                response, held, failure = await self._relay_creation(request, host, identity, path, data, headers,
                                                                     response, on_result)
            finally:
                self.pool.release(reservation)
            tried.append(host.name)
            if held is None and not failure:
                return response, refused
            left = page_left(request)
            if held is not None:
                refused.append(host.name)
                self.pool.note_no_room(host.name, reservation.engine)
                last = held
            else:
                # only after a host that had no room: `last` is what that one said
                log.warning("start: %s%s", failure, "" if left else ", the next host is asked")
            if left:
                break               # nothing was started and nobody waits: no other host is asked
        # every host asked had no room (or, after the first, did not answer): the page is told
        # what the last of them said
        if on_result is not None:
            try:
                on_result(last)
            except Exception:
                log.exception("on_result failed")
        await _to_page(request, lambda: response.write(json.dumps(last).encode('utf-8') + b'\n'))
        await _to_page(request, response.write_eof)
        return response, refused

    async def _relay_creation(self, request, host: HostConfig, identity: Identity, path: str, data, headers,
                              response, on_result) -> tuple:
        """One host of ``forward_creation``: ``(response, held, failure)``.  *response*: the
        answer to the browser when it has begun (another host was asked first), else ``None``.
        *held*: the ``full`` result of this host, kept back (not written, not given to
        *on_result*, the answer left open); *failure*: why this host gave nothing, when the
        answer had begun with another one.  Both ``None``: the stream was relayed to its end,
        line by line, the ``result`` line naming the host as the browser knows it
        (``host.name``), not as the agent calls itself, and given to *on_result*.  Everything
        written to the browser goes through ``_to_page``: the errors caught here are those of
        the agent's side alone."""
        request_headers = self.pool.headers(host, identity)
        request_headers.update(headers or {})
        began = response is not None
        wrote = False           # a line of this host reached the page
        try:
            async with self.session.request('POST', self._url(host, path), headers=request_headers, data=data,
                                            timeout=RELAY_TIMEOUT) as upstream:
                if upstream.status != 200:
                    if began:
                        return response, None, f"the host {host.name} answered {upstream.status}"
                    # the error the portal writes of it, never the bytes nor the headers of the host
                    response = await _refusal(upstream, host)
                    await _to_page(request, lambda: response.prepare(request))
                    await _to_page(request, response.write_eof)
                    return response, None, None
                if response is None:
                    # the events of the creation: the portal's headers, whatever the host sent
                    response = web.StreamResponse(status=200, headers=relayed_headers(NDJSON))
                    await _to_page(request, lambda: response.prepare(request))
                async for line in upstream.content:
                    text = line.rstrip(b'\r\n')
                    if not text:
                        continue
                    try:
                        obj = parse(text)
                    except AnswerError:     # not an event the portal reads: passed on as it is
                        obj = None
                    if isinstance(obj, dict) and obj.get('phase') == 'result':
                        if 'host' in obj:
                            obj['host'] = host.name
                            text = json.dumps(obj).encode('utf-8')
                        if obj.get('status') == RESULT_FULL:
                            return response, obj, None
                        if on_result is not None:
                            try:
                                on_result(obj)
                            except Exception:
                                log.exception("on_result failed")
                    await _to_page(request, lambda: response.write(text + b'\n'))
                    wrote = True
                await _to_page(request, response.write_eof)
                return response, None, None
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            why = f"the host {host.name} does not answer: {e or type(e).__name__}"
            if not began:
                raise PoolError(502, why)       # the first host asked: the failure it always was
            if not wrote:
                return response, None, why      # nothing of this host reached the page: the next one
            # it stopped in the middle of its own stream, a project maybe half made there: no
            # other host is asked after it
            final = {'phase': 'result', 'status': RESULT_ERROR, 'message': why}
            if on_result is not None:
                try:
                    on_result(final)
                except Exception:
                    log.exception("on_result failed")
            with contextlib.suppress(RuntimeError):
                await _to_page(request, lambda: response.write(json.dumps(final).encode('utf-8') + b'\n'))
                await _to_page(request, response.write_eof)
            return response, None, None

    async def websocket(self, request: web.Request, host: HostConfig, identity: Identity, path: str, *,
                        protocols=(), params=None, heartbeat: float = 30.0,
                        upstream: bool = True, grant=None, watch=None) -> web.WebSocketResponse:
        """Pipe a WebSocket of the browser to the same path on the agent, frame by frame.  The
        socket is kept in ``request[WS_KEY]`` for the connection log (the handler is cancelled
        when the browser leaves).  With *upstream* false the frames of the browser are discarded
        (a spectator of a presentation: nothing of theirs reaches the agent).  *grant*: the
        access of somebody who is neither the owner nor an instructor — a participant of a
        shared project (``sharing.Grant``), a spectator of a presentation
        (``presentation.SpectatorGrant``) —, held for as long as the socket is open; when it is
        revoked — the participant removed, the sharing over; the presentation ended, the student
        out of its audience — the browser side is closed with the code and the text of the grant
        (``grant.closing``: ``WS_SHARE_ENDED``, ``WS_PRESENTATION_ENDED``).  *watch*: the socket
        of a student on a project of theirs (``examsockets.Watch``); when their exam no longer
        allows it, the browser side is closed with ``WS_EXAM_REFUSED`` and the reason as its text."""
        ws = web.WebSocketResponse(protocols=protocols, heartbeat=heartbeat, max_msg_size=1 << 20)
        request[WS_KEY] = ws
        try:
            agent_ws = await self.session.ws_connect(self._url(host, path), headers=self.pool.headers(host, identity),
                                                     protocols=protocols, params=params, heartbeat=heartbeat,
                                                     max_msg_size=1 << 20)
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            await ws.prepare(request)
            await ws.close(code=4502, message=f"the host {host.name} does not answer".encode())
            log.warning("ws to %s failed: %s", host.name, e)
            return ws
        await ws.prepare(request)
        if watch is not None and watch.refused.is_set():
            # the exam refused the project while the two handshakes were made: nothing is piped
            with contextlib.suppress(Exception):
                await agent_ws.close()
            await ws.close(code=WS_EXAM_REFUSED, message=close_text(watch.reason))
            return ws
        if grant is not None and not grant.hold():
            # the access ended while the two handshakes were made: nothing is piped
            with contextlib.suppress(Exception):
                await agent_ws.close()
            code, text = grant.closing
            await ws.close(code=code, message=text.encode())
            return ws

        async def pump(src, dst, close_code_default=1000, forward=True):
            try:
                async for msg in src:
                    if msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.CLOSED, WSMsgType.ERROR):
                        break
                    if not forward:
                        continue
                    if msg.type == WSMsgType.BINARY:
                        await dst.send_bytes(msg.data)
                    elif msg.type == WSMsgType.TEXT:
                        await dst.send_str(msg.data)
            except (aiohttp.ClientError, ConnectionResetError, asyncio.CancelledError):
                pass
            finally:
                with contextlib.suppress(Exception):
                    await dst.close(code=getattr(src, 'close_code', None) or close_code_default)

        down = asyncio.ensure_future(pump(agent_ws, ws))
        up = asyncio.ensure_future(pump(ws, agent_ws, forward=upstream))
        # what ends the socket from the portal's side: the task that waits for it -> the close
        # code and its text, read when it happens
        cuts = {}
        if grant is not None:
            cuts[asyncio.ensure_future(grant.revoked.wait())] = lambda: (grant.closing[0], grant.closing[1].encode())
        if watch is not None:
            cuts[asyncio.ensure_future(watch.refused.wait())] = lambda: (WS_EXAM_REFUSED, close_text(watch.reason))
        try:
            await asyncio.wait({down, up, *cuts}, return_when=asyncio.FIRST_COMPLETED)
            for cut, told in cuts.items():
                if cut.done() and not cut.cancelled():
                    # the browser side first, with the code that tells the page why: a pump
                    # ending would close it with the code of the agent's side
                    code, message = told()
                    with contextlib.suppress(Exception):
                        await ws.close(code=code, message=message)
                    break
        finally:
            for cut in cuts:
                cut.cancel()
            if grant is not None:
                grant.release()
            for task in (down, up):
                if not task.done():
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await task
            with contextlib.suppress(Exception):
                await agent_ws.close()
            with contextlib.suppress(Exception):
                await ws.close()
        return ws
