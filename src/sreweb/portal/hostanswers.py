"""What the agents of the pool hosts answer, as the portal takes it.

A pool host is a machine students work on: what its agent answers may be anything, by a fault
(a half-upgraded agent, a full disk) or because somebody holds the host.  Every call of the
portal to an agent goes through one client session, made here (``agent_session``), and every
JSON answer is read here (``read_json``), so that whatever one host answers costs the portal a
bounded amount of memory and of time, leads it nowhere else, and is never held against the
other hosts:

- **no redirect is followed**, the opening of a WebSocket included: a 301, 302, 303, 307 or
  308 is the failure of the call (``HostRedirect``).  A host could otherwise send the portal,
  with the identity headers of the user and the body of the request, to any address the
  portal reaches;
- **no cookie is kept nor sent**: the hosts are often named under one domain, and a cookie
  one of them sets for that domain would be sent to all the others;
- **nothing is inflated**: the portal asks for no encoding, never decodes one, and an answer
  that names one is the failure of the call (``EncodedAnswer``): a few kilobytes on the wire
  are a few kilobytes in memory;
- a JSON answer is **read up to a limit** (``read_json``: beyond it nothing more is read and
  the connection is closed), must be UTF-8, is refused when it is **nested deeper than**
  ``MAX_DEPTH`` or holds a number that is not finite (``NaN``, ``1e999``): what the portal
  writes again for a browser from it can then always be written, and read by a browser.

``AnswerError`` is a ``ValueError`` and the two others are ``aiohttp.ClientError``: a call that
already took "the host does not answer" for these two families takes a refused answer the same
way.  The limits: ``STATUS_ANSWER_LIMIT`` for the status of a host, ``ACK_LIMIT`` for the answer
to an order (a power off, a restart, a preload), and ``[limits] max_host_answer`` of web.toml
(``Pool.host_answer_limit``, read through ``Pool.read_answer``) for the lists and for what is
relayed to a browser.

Not bounded here: the bytes of a file or of the events of a creation, which the portal relays
without keeping them (``relay.py``), and the frames of a WebSocket (bounded by their own
``max_msg_size``).  This module imports nothing of ``SRE``."""
import asyncio
import json
import math

import aiohttp

#: The most that is read of the status of a host (``GET /v1/status``: a few kilobytes).
STATUS_ANSWER_LIMIT = 1 << 20
#: The most that is read of the answer to an order (``{"ok": true}``, or a refusal).
ACK_LIMIT = 64 * 1024
#: How a message names the setting the third limit comes from (``config.HOST_ANSWER_DEFAULT``).
HOST_ANSWER_SETTING = '[limits] max_host_answer'
#: The deepest nesting taken: a list in an object is 2.  The answers of an agent stay under 20;
#: Python writes and copies a document this deep without coming near its recursion limit.
MAX_DEPTH = 64
#: Above this size a document is parsed and checked in a thread.  The parser itself does not
#: let the event loop run (about 15 ms per MiB): the size limit is what bounds that time.
PARSE_IN_THREAD = 256 * 1024
#: The characters kept of an answer that is an error, for a log line.
ERROR_TEXT = 300
#: What is kept of a refused answer for whoever shows its first characters (``AnswerError.head``).
HEAD_BYTES = 4096

#: Why an answer was refused (``AnswerError.kind``).
TOO_LONG, NOT_JSON_TYPE, NOT_JSON, TOO_DEEP, NOT_FINITE = 'size', 'type', 'syntax', 'depth', 'number'


class HostRedirect(aiohttp.ClientError):
    """A host answered a redirect: the portal follows none."""


class EncodedAnswer(aiohttp.ClientError):
    """A host answered an encoded (compressed) body: the portal asks for none and reads none."""


class AnswerError(ValueError):
    """The answer of a host is not taken: *kind* tells why, ``head`` holds its first bytes (none
    for an answer that is too long: nothing of it is kept)."""

    def __init__(self, message: str, kind: str, raw: bytes = b''):
        super().__init__(message)
        self.kind = kind
        self.head = bytes(raw[:HEAD_BYTES])


async def _refuse_redirect(session, context, params):
    """Before aiohttp follows a redirect (any request of the session; the opening of a
    WebSocket has no option to refuse one): the answer is closed, the call fails.  The message
    never holds the address the host named."""
    params.response.close()
    raise HostRedirect(f"redirect ({params.response.status}) not followed")


async def _refuse_encoding(session, context, params):
    """When the headers of an answer are there: one that names an encoding is closed, and the
    call fails."""
    encoding = params.response.headers.get('Content-Encoding', '').strip().lower()
    if encoding and encoding != 'identity':
        params.response.close()
        raise EncodedAnswer("encoded answer not read")


def agent_session(connector) -> aiohttp.ClientSession:
    """The client session of the portal to the agents of the hosts, the only one: no cookie, no
    redirect followed, no encoding asked nor decoded (the module docstring).  To be made inside
    the running loop."""
    trace = aiohttp.TraceConfig()
    trace.on_request_redirect.append(_refuse_redirect)
    trace.on_request_end.append(_refuse_encoding)
    return aiohttp.ClientSession(connector=connector, cookie_jar=aiohttp.DummyCookieJar(), auto_decompress=False,
                                 headers={'Accept-Encoding': 'identity'}, trace_configs=[trace])


async def read_at_most(stream, limit: int) -> bytes:
    """The first *limit* bytes of *stream*; what follows is not read."""
    chunks, size = [], 0
    while size < limit:
        chunk = await stream.read(limit - size)
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b''.join(chunks)


def _too_long(limit: int, setting: str) -> AnswerError:
    return AnswerError(f"answer longer than {limit} bytes" + (f" ({setting})" if setting else ''), TOO_LONG)


async def read_body(resp, limit: int, setting: str = '') -> bytes:
    """The body of the answer *resp*, *limit* bytes at most (0: no limit): a longer one raises
    ``AnswerError`` — before a byte is read when the host declares its length, else once one
    byte more than the limit has come; the rest is never read (leaving the answer closes its
    connection).  *setting*: the setting the limit comes from, named in the message."""
    if limit <= 0:
        return await resp.read()
    declared = resp.content_length
    if declared is not None and declared > limit:
        raise _too_long(limit, setting)
    raw = await read_at_most(resp.content, limit + 1)
    if len(raw) > limit:
        raise _too_long(limit, setting)
    return raw


def check(document):
    """Refuse (``AnswerError``) a parsed JSON *document* nested deeper than ``MAX_DEPTH`` or
    holding a number that is not finite.  Level by level, without recursion."""
    level, nesting = [document], 0
    while level:
        below = []
        for value in level:
            kind = type(value)
            if kind is dict:
                below.extend(value.values())
            elif kind is list:
                below.extend(value)
            elif kind is float:
                if not math.isfinite(value):
                    raise AnswerError("JSON with a number that is not finite", NOT_FINITE)
                continue
            else:
                continue
            if nesting >= MAX_DEPTH:
                raise AnswerError(f"JSON nested deeper than {MAX_DEPTH} levels", TOO_DEEP)
        level, nesting = below, nesting + 1


def parse(raw: bytes):
    """The JSON document of *raw* (UTF-8), checked (``check``); ``AnswerError`` for anything
    else, with the first bytes of *raw*."""
    try:
        document = json.loads(raw.decode('utf-8'))
    except RecursionError:
        raise AnswerError(f"JSON nested deeper than {MAX_DEPTH} levels", TOO_DEEP, raw) from None
    except ValueError:              # not UTF-8, not JSON, a number of too many digits
        raise AnswerError("answer that is not JSON", NOT_JSON, raw) from None
    try:
        check(document)
    except AnswerError as e:
        raise AnswerError(str(e), e.kind, raw) from None
    return document


def is_json(resp) -> bool:
    """Whether *resp* declares a JSON body (``application/json``, ``application/…+json``)."""
    kind = resp.content_type or ''
    return kind == 'application/json' or (kind.startswith('application/') and kind.endswith('+json'))


async def read_json(resp, limit: int, *, setting: str = ''):
    """The JSON document the agent answered in *resp*, read through ``read_body`` (*limit*,
    *setting*) and ``parse``; ``AnswerError`` when the answer is too long, not declared as
    JSON, not JSON, nested too deep or holds a number that is not finite."""
    raw = await read_body(resp, limit, setting)
    if not is_json(resp):
        raise AnswerError("answer that is not declared as JSON", NOT_JSON_TYPE, raw)
    if len(raw) > PARSE_IN_THREAD:
        return await asyncio.to_thread(parse, raw)
    return parse(raw)


async def read_object(resp, limit: int = ACK_LIMIT) -> dict:
    """The JSON object of a short answer (the answer to an order, a refusal with its
    ``error``); ``{}`` for anything else: the caller goes by the status."""
    try:
        document = await read_json(resp, limit)
    except AnswerError:
        return {}
    return document if isinstance(document, dict) else {}


def refusal_of(body: dict, status: int) -> str:
    """Why an agent refused an order, for a message: the ``error`` of its answer (``read_object``)
    when it is a text, its first ``ERROR_TEXT`` characters, else the status."""
    error = body.get('error')
    return error[:ERROR_TEXT].strip() if isinstance(error, str) and error.strip() else str(status)


def text_of(raw: bytes, limit: int = ERROR_TEXT) -> str:
    """The first *limit* characters of *raw* as text, whatever its bytes."""
    return raw[:4 * limit].decode('utf-8', errors='replace')[:limit].strip()


async def read_text(resp, limit: int = ERROR_TEXT) -> str:
    """The first *limit* characters of an answer that is an error, for a log line; no more
    than four bytes per character are read of it."""
    return text_of(await read_at_most(resp.content, 4 * limit), limit)
