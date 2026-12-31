#!/usr/bin/env python3
"""web.py: the small server under your programs.

    from web import Answer, run

    def answer(request):
        return Answer(200, {"Content-Type": "text/plain; charset=utf-8"}, "hello\n")

    run(9000, answer)

run() calls answer(request) for each request, in a thread of its own, and sends the Answer as it is.  It adds Date and
Content-Length, and leaves the body out where HTTP has none (HEAD, 204, 304).  Every other header is yours to write.

request.method      "GET", "POST"...
request.path        "/a page": what comes before the "?", decoded
request.query       {"name": "value"}: what comes after the "?", decoded
request.headers     request.headers.get("Accept"): a text, None when the header is missing; the case does not matter
request.body        bytes
request.form        {"name": "value"}: the fields of an HTML form, decoded
request.cookies     {"name": "value"}

Answer(status, headers, body)
    headers         a dictionary, or a list of pairs ("Name", "value") when a name comes twice
    body            a text (sent in UTF-8), bytes, a generator of pieces (each one is sent at once, then the connection
                    closes); with the status 101, a function called with the connection: read(n), write(data)
"""
import http.server
import socketserver
import sys
import traceback
import types
from urllib.parse import parse_qsl, unquote, urlsplit


class Request:
    def __init__(self, method, target, headers, body):
        address = urlsplit(target)
        self.method, self.path, self.headers, self.body = method, unquote(address.path), headers, body
        self.query = dict(parse_qsl(address.query, keep_blank_values=True))

    @property
    def form(self):
        return dict(parse_qsl(self.body.decode("utf-8", "replace"), keep_blank_values=True))

    @property
    def cookies(self):
        pairs = (part.partition("=") for part in (self.headers.get("Cookie") or "").split(";"))
        return {name.strip(): value.strip() for name, _, value in pairs if name.strip()}


class Answer:
    def __init__(self, status=200, headers=(), body=b""):
        self.status = status
        self.headers = list(headers.items()) if isinstance(headers, dict) else list(headers)
        self.body = body.encode() if isinstance(body, str) else body


class Connection:
    """What a function given with the status 101 receives."""

    def __init__(self, reader, writer):
        self._reader, self._writer = reader, writer

    def read(self, size):
        """Exactly this number of bytes, less when the other side is gone."""
        return self._reader.read(size)

    def write(self, data):
        self._writer.write(data)
        self._writer.flush()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle_one(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            answer = self.server.answer(Request(self.command, self.path, self.headers, body))
            if not isinstance(answer, Answer):
                raise TypeError(f"answer() returned {answer!r}, not an Answer")
        except Exception:  # noqa: BLE001 - a program that fails on one request goes on with the next one
            traceback.print_exc()
            answer = Answer(500, {"Content-Type": "text/plain"}, "the program failed: look at its terminal\n")
        print(self.command, self.path, answer.status, file=sys.stderr, flush=True)
        self.send(answer)

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = handle_one

    def send(self, answer):
        self.send_response_only(answer.status)
        self.send_header("Date", self.date_time_string())
        for name, value in answer.headers:
            self.send_header(name, str(value))
        body = answer.body
        if callable(body) or isinstance(body, types.GeneratorType):
            self.close_connection = True
            if answer.status != 101:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()
            if callable(body):
                body(Connection(self.rfile, self.wfile))
            elif self.command != "HEAD":
                for piece in body:
                    self.wfile.write(piece.encode() if isinstance(piece, str) else piece)
                    self.wfile.flush()
            return
        if answer.status not in (204, 304):
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD" and answer.status not in (204, 304):
            self.wfile.write(body)

    def handle(self):
        try:
            super().handle()
        except OSError:                         # the client left
            pass

    def log_message(self, *_):
        pass


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 64

    def server_bind(self):                      # without looking for the name of the machine
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "", self.server_address[1]


def run(port, answer):
    """Serves for ever, on every address of this machine."""
    server = Server(("", int(port)), Handler)
    server.answer = answer
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
