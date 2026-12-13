"""Relaying a browser request to the agent of a host: the identity headers are added, the
answer comes back as it is (JSON, a byte stream, an NDJSON stream) or, for a WebSocket, the two
sockets are piped frame by frame."""
import asyncio
import contextlib
import json
import logging

import aiohttp
from aiohttp import web, WSMsgType

from .accesslog import WS_KEY
from .pool import Pool, PoolError
from .sharing import WS_SHARE_ENDED
from ..agent.runner import RESULT_ERROR, RESULT_FULL
from ..config import HostConfig
from ..identity import Identity, request_key

log = logging.getLogger('sreweb.portal')

#: Headers of the agent's answer copied to the browser.
COPIED_HEADERS = ('Content-Type', 'Content-Disposition', 'Cache-Control')
#: Response headers never copied (hop-by-hop or set by this server).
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
        """A JSON call: ``(status, body)`` (the body a dict, or ``{'error': ...}``)."""
        try:
            async with self.session.request(method, self._url(host, path), headers=self.pool.headers(host, identity),
                                            json=json, params=params,
                                            timeout=aiohttp.ClientTimeout(total=timeout)) as resp:
                if resp.status == 204:
                    return 204, None
                try:
                    return resp.status, await resp.json()
                except (ValueError, aiohttp.ContentTypeError):
                    text = await resp.text()
                    return resp.status, {'error': text[:500] or f"agent answered {resp.status}", 'status': resp.status}
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            raise PoolError(502, f"the host {host.name} does not answer: {e or type(e).__name__}")

    async def forward(self, request: web.Request, host: HostConfig, identity: Identity, method: str, path: str,
                      *, data=None, params=None, headers=None) -> web.StreamResponse:
        """Relay a request and stream the answer back whatever its kind (JSON, NDJSON, a file);
        *headers* are sent with the identity headers (the content type of a body).  A connection
        failure raises ``PoolError`` before anything reached the browser; ``RELAYED_KEY`` tells
        when the answer began."""
        sent = dict(self.pool.headers(host, identity))
        if headers:
            sent.update(headers)
        try:
            async with self.session.request(method, self._url(host, path), headers=sent,
                                            data=data, params=params, timeout=RELAY_TIMEOUT) as upstream:
                copied = {k: upstream.headers[k] for k in COPIED_HEADERS if k in upstream.headers}
                response = web.StreamResponse(status=upstream.status, headers=copied)
                request[RELAYED_KEY] = True
                await response.prepare(request)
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
        the first host — it is the failure it always was: a ``PoolError``, or the answer of
        the agent as it is.  Without *failover* (an instructor named the host) one host is
        asked and its answer is the answer.

        A page that leaves before the end (the browser closed while the project started) is
        not a host that fails: nothing more is written to it (``LEFT_KEY``), but the stream of
        the host is read to its end, so that the project it makes is known like any other
        (*on_result*, the reservation held until the start really ends) and its agent is not
        cut in the middle of a creation.  Only a host that had no room is not followed by
        another one then: nothing was started, and nobody waits.

        *on_host(host, reservation)*: called for each host asked (the connection log);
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
                    on_host(host, reservation)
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
                    copied = {k: upstream.headers[k] for k in COPIED_HEADERS if k in upstream.headers}
                    response = web.StreamResponse(status=upstream.status, headers=copied)
                    body = await upstream.read()
                    await _to_page(request, lambda: response.prepare(request))
                    await _to_page(request, lambda: response.write(body))
                    await _to_page(request, response.write_eof)
                    return response, None, None
                if response is None:
                    copied = {k: upstream.headers[k] for k in COPIED_HEADERS if k in upstream.headers}
                    response = web.StreamResponse(status=200, headers=copied)
                    await _to_page(request, lambda: response.prepare(request))
                async for line in upstream.content:
                    text = line.rstrip(b'\r\n')
                    if not text:
                        continue
                    try:
                        obj = json.loads(text)
                    except ValueError:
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
                        upstream: bool = True, grant=None) -> web.WebSocketResponse:
        """Pipe a WebSocket of the browser to the same path on the agent, frame by frame.  The
        socket is kept in ``request[WS_KEY]`` for the connection log (the handler is cancelled
        when the browser leaves).  With *upstream* false the frames of the browser are discarded
        (a spectator of a presentation: nothing of theirs reaches the agent).  *grant*: the
        access of a participant of a shared project (``sharing.Grant``), held for as long as
        the socket is open; when it is revoked — the participant removed, the sharing over —
        the browser side is closed with ``WS_SHARE_ENDED``."""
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
        if grant is not None and not grant.hold():
            # the participation ended while the two handshakes were made: nothing is piped
            with contextlib.suppress(Exception):
                await agent_ws.close()
            await ws.close(code=WS_SHARE_ENDED, message=b'the sharing has ended')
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
        cut = asyncio.ensure_future(grant.revoked.wait()) if grant is not None else None
        try:
            await asyncio.wait({down, up} | ({cut} if cut is not None else set()), return_when=asyncio.FIRST_COMPLETED)
            if cut is not None and cut.done() and not cut.cancelled():
                # the browser side first, with the code that tells the page why: a pump ending
                # would close it with the code of the agent's side
                with contextlib.suppress(Exception):
                    await ws.close(code=WS_SHARE_ENDED, message=b'the sharing has ended')
        finally:
            if cut is not None:
                cut.cancel()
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
