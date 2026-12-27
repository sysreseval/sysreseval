"""The answer of an agent for the tests that give the portal a fake session in place of its
client session to the hosts: what ``sreweb.portal.hostanswers`` reads of an answer (the status,
the declared type and length, the body as a stream of bytes), with no server behind it.

``FakeAnswer(status, data)`` answers the JSON text of *data*, as an agent would send it: what
the portal makes of it went through the real reader (the limits, the nesting, the numbers).
*data* given as bytes, or ``raw=``, is the body itself; a ``Body`` is a body with its declared
type; ``content_type=`` is another declared type."""
import json


class Body:
    """A body that is not the JSON text of a value: its bytes and the type it declares."""

    def __init__(self, raw: bytes, content_type: str = 'text/html'):
        self.raw, self.content_type = raw, content_type


def nested(depth: int, inner='0', kind: str = 'list') -> bytes:
    """The JSON text of *inner* inside *depth* containers: lists, objects, or one of each in turn."""
    opening = {'list': ['['], 'object': ['{"k":'], 'mixed': ['[', '{"k":']}[kind]
    closing = {'[': ']', '{"k":': '}'}
    used = [opening[level % len(opening)] for level in range(depth)]
    return (''.join(used) + inner + ''.join(closing[o] for o in reversed(used))).encode()


class FakeStream:
    """The body of a ``FakeAnswer``: ``read(n)`` gives at most *n* bytes, ``b''`` at the end."""

    def __init__(self, body: bytes):
        self.body, self.at = body, 0
        self.asked = 0              # the bytes asked for in all (a reader that stops early asks less)

    async def read(self, n: int = -1) -> bytes:
        end = len(self.body) if n is None or n < 0 else min(len(self.body), self.at + n)
        chunk, self.at = self.body[self.at:end], end
        self.asked += len(chunk)
        return chunk


class FakeAnswer:
    def __init__(self, status, data=None, *, raw: bytes | None = None, content_type: str = 'application/json',
                 declared: bool = True):
        self.status, self.data = status, data
        if isinstance(data, Body):
            raw, content_type = data.raw, data.content_type
        elif isinstance(data, bytes):
            raw = data
        self.body = raw if raw is not None else json.dumps(data).encode('utf-8')
        self.content_type = content_type
        self.content_length = len(self.body) if declared else None
        self.headers = {'Content-Type': content_type}
        self.content = FakeStream(self.body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def read(self) -> bytes:
        return await self.content.read()
