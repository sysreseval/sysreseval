#!/usr/bin/env python3
"""The partner of the programs of the HTTP lab (``lab/sre/_DRAFT_misc/http.py``).

Usage: webprog_probe.py judge PLAN DIRECTORY   (the evaluation: runs the programs of DIRECTORY, prints facts)
       webprog_probe.py site PLAN              (the machine ``site`` of the lab: its web sites, and the difficult
                                                clients of ``try-server``, asked for over HTTP)

``PLAN`` is a JSON file written by the lab (``webprog.make_plan()``).

**judge** starts each program of a student under an unprivileged account, on a port of its own, and is its partner: a
client that signs in, comes back with an old copy of a page or belongs to a page of another site; a server that is
busy, cuts its answers or loses them.  It reads the requests written by hand as a strict server does.  It prints one
JSON object of facts, ``{check: facts}``.  **Never a verdict**: ``webprog.Report`` draws it.

**site** serves the names of the lab (``www``, ``api``, ``depot``, ``news``) with the same reader and the same servers,
and plays the scenes of **judge** against the server of a student, telling in words what happened.

``netprog_probe.py`` (the tool of the sockets lab) must be beside this file: it runs the programs.  Python's standard
library only.  Runs on Linux; also on macOS for the tests of the repository.
"""
import base64
import concurrent.futures
import contextlib
import functools
import gzip
import hashlib
import html.parser
import http
import http.client
import io
import json
import os
import random
import re
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
from email.utils import formatdate, parsedate_to_datetime
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit

import netprog_probe
from netprog_probe import WAIT, Listener, NotServing, Program, Target

BASH = shutil.which("bash") or "/bin/bash"
FORM = "application/x-www-form-urlencoded"
JSON = "application/json"
PATCH = "application/merge-patch+json"
TEXT = "text/plain; charset=utf-8"
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"   # RFC 6455
SILENCE = 2                                     # seconds: a server that says nothing is given up by the clients
LONGEST = 1 << 20                               # bytes of a body
CONTROL_PORT = 8008                             # of ``site``: the scenes of try-server


# ---------------------------------------------------------------------------
# reading HTTP as a strict server
# ---------------------------------------------------------------------------


class Request:
    """One request: ``problem`` says why it is refused, None for a right one."""

    def __init__(self):
        self.method = self.target = self.version = ""
        self.headers, self.body, self.problem = [], b"", None

    def get(self, name, default=None):
        """A header; the values of a header that comes twice are joined."""
        found = [value for key, value in self.headers if key.lower() == name.lower()]
        return ", ".join(found) if found else default

    @property
    def path(self):
        return urlsplit(self.target).path

    @property
    def query(self):
        return dict(parse_qsl(urlsplit(self.target).query, keep_blank_values=True))

    @property
    def form(self):
        return dict(parse_qsl(self.body.decode("utf-8", "replace"), keep_blank_values=True))

    @property
    def json(self):
        with contextlib.suppress(ValueError):
            return json.loads(self.body)
        return None

    @property
    def media_type(self):
        return (self.get("Content-Type") or "").partition(";")[0].strip().lower()

    @property
    def closes(self):
        return self.version != "HTTP/1.1" or "close" in (self.get("Connection") or "").lower()

    def facts(self):
        return {"method": self.method, "target": self.target, "version": self.version, "headers": self.headers[:40],
                "body": self.body.decode("utf-8", "backslashreplace")[:2000], "problem": self.problem}


def _line(stream, number):
    """A line of the head without its end, and what is wrong with this end."""
    line = stream.readline(16384)
    if line.endswith(b"\r\n"):
        return line[:-2], None
    if line.endswith(b"\n"):
        return line[:-1], f"line {number} ends with LF alone: in HTTP a line ends with CR LF"
    return line, (f"the request stops in line {number}, which has no end" if line else
                  "the request stops after its headers: the empty line that ends them is missing")


def _chunks(stream, limit):
    data = b""
    while True:
        size = int(stream.readline(100).partition(b";")[0].strip() or b"0", 16)
        if size + len(data) > limit:
            raise ValueError("too long")
        data += stream.read(size)
        stream.readline(100)
        if not size:
            return data


def _read_body(request, stream):
    if "chunked" in (request.get("Transfer-Encoding") or "").lower():
        try:
            request.body = _chunks(stream, LONGEST)
        except ValueError as error:
            request.problem = f"the pieces of the body cannot be read ({error})"
        return
    length = request.get("Content-Length")
    if length is None:                          # no body: what follows, if anything does, is another request
        return
    if not re.fullmatch(r"\d{1,9}", length) or int(length) > LONGEST:
        request.problem = f"Content-Length: {length} is not a size that can be read"
        return
    request.body = stream.read(int(length))
    if len(request.body) < int(length):
        request.problem = f"Content-Length says {length} bytes, and only {len(request.body)} came"


def read_request(stream):
    """The next request of a binary stream, None at its end.  A problem ends the reading: the rest has no meaning."""
    line = b"\r\n"
    while line in (b"\r\n", b"\n"):             # RFC 9112: empty lines before a request are ignored
        line = stream.readline(16384)
    if not line:
        return None
    request, stream_head = Request(), io.BytesIO(line)
    first, request.problem = _line(stream_head, 1)
    text = first.decode("latin-1")
    found = re.fullmatch(r"([A-Z]+) (\S+) (HTTP/\d\.\d)", text)
    if not found:
        request.problem = f"line 1 must be METHOD TARGET HTTP/1.1, with one space between them: {text[:120]!r}"
        return request
    request.method, request.target, request.version = found.groups()
    if any(byte < 33 or byte > 126 for byte in request.target.encode("latin-1")):
        request.problem = "the target holds bytes that are not ASCII: they must be percent-encoded"
    if request.version not in ("HTTP/1.1", "HTTP/1.0"):
        request.problem = f"{request.version} is not spoken here"
    number = 2
    while not request.problem:
        line, request.problem = _line(stream, number)
        if request.problem or not line:
            break
        name, colon, value = line.decode("utf-8", "replace").partition(":")
        if not colon or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            request.problem = f"line {number} must be Name: value, without a space before the colon: {name[:60]!r}"
        request.headers.append([name, value.strip()])
        number += 1
    if not request.problem and request.version == "HTTP/1.1" and not request.get("Host"):
        request.problem = "HTTP/1.1 wants a header Host"
    if not request.problem:
        _read_body(request, stream)
    return request


def read_file(data):
    """The requests of a file, as a server reads them on one connection; and how many bytes are left at the end."""
    stream, requests = io.BytesIO(data), []
    while (request := read_request(stream)) is not None and len(requests) < 10:
        requests.append(request.facts())
        if request.problem:
            break
    return {"requests": requests, "left": len(data) - stream.tell(), "size": len(data)}


class WebServer:
    """A strict server.  ``handle(request)`` returns ``(status, headers, body)``; or bytes, sent as they are before the
    connection is cut; or None: the connection is cut without a word.  ``seen``: the requests, when *keep*."""

    def __init__(self, handle, keep=True):
        self.handle, self.keep, self.seen, self.start = handle, keep, [], time.monotonic()

    def talk(self, connection, address):
        connection.settimeout(60)
        with connection.makefile("rb") as stream:
            while (request := read_request(stream)) is not None:
                request.client, request.at = address[0], time.monotonic() - self.start
                if self.keep:
                    self.seen.append(request)
                reply = (400, {}, f"400: {request.problem}\n") if request.problem else self.handle(request)
                if isinstance(reply, tuple):
                    connection.sendall(message(request, *reply))
                elif reply:
                    connection.sendall(reply)
                if not isinstance(reply, tuple) or request.problem or request.closes:
                    return


def message(request, status, headers, body=b""):
    """The bytes of an answer."""
    if not isinstance(body, bytes):
        text = isinstance(body, str)
        headers = {"Content-Type": TEXT if text else JSON, **headers}
        body = (body if text else json.dumps(body, ensure_ascii=False, indent=1) + "\n").encode()
    lines = [f"HTTP/1.1 {status} {http.HTTPStatus(status).phrase}", f"Date: {formatdate(usegmt=True)}"]
    lines += [f"{name}: {value}" for name, value in headers.items()]
    if status not in (204, 304):
        lines.append(f"Content-Length: {len(body)}")
    if request.closes or request.problem:
        lines.append("Connection: close")
    silent = request.method == "HEAD" or status in (204, 304)
    return "\r\n".join([*lines, "", ""]).encode() + (b"" if silent else body)


# ---------------------------------------------------------------------------
# a client, a visitor with cookies, a page in a browser
# ---------------------------------------------------------------------------


class Reply:
    def __init__(self, status=None, headers=(), body=b"", error=None):
        self.status, self.headers, self.body, self.error = status, list(headers), body, error

    def get(self, name, default=None):
        found = [value for key, value in self.headers if key.lower() == name.lower()]
        return ", ".join(found) if found else default

    def all(self, name):
        return [value for key, value in self.headers if key.lower() == name.lower()]

    @property
    def text(self):
        return self.body.decode("utf-8", "backslashreplace")

    @property
    def json(self):
        with contextlib.suppress(ValueError):
            found = json.loads(self.body)
            return found if isinstance(found, dict) else {}
        return {}

    def facts(self, size=400):
        names = {name.lower() for name, _ in self.headers} - {"set-cookie", "date", "server"}
        return {"status": self.status, "headers": {name: self.get(name)[:400] for name in sorted(names)},
                "cookies": [value[:400] for value in self.all("Set-Cookie")], "body": self.text[:size],
                "size": len(self.body), "sha256": hashlib.sha256(self.body).hexdigest(), "error": self.error}


def _raw_reply(peer, body=True):
    """The next answer on a connection, exactly where it begins."""
    lines = []
    while line := peer.line():
        lines.append(line)
    found = re.match(r"HTTP/1\.1 (\d{3})", lines[0]) if lines else None
    if not found:
        return Reply(error=f"not the beginning of an answer: {lines[:1]}")
    headers = [(name.strip(), value.strip()) for name, _, value in (line.partition(":") for line in lines[1:])]
    reply = Reply(int(found[1]), headers)
    if body and re.fullmatch(r"\d{1,7}", reply.get("Content-Length", "")):
        reply.body = peer.read(int(reply.get("Content-Length")))
    return reply


def _shown(headers):
    return "".join(f"\n      {name}: {value}" for name, value in headers)


def _shown_body(text):
    """A body as a student reads it: a long one by its beginning and its end."""
    text = text.strip()
    if not text:
        return ""
    return f"\n      {text!r}" if len(text) <= 300 else f"\n      {text[:80]!r} ... {text[-180:]!r}"


class Caller:
    """A client that sends one request per connection.  Nothing here raises: a failure is a reply without status."""

    def __init__(self, target, name="client"):
        self.target, self.name = target, name

    def tell(self, text):
        self.target.tell(f"{self.name}: {text}")

    def connect(self):
        return http.client.HTTPConnection(self.target.host, self.target.port,
                                          timeout=WAIT if self.target.patient else 0.5)

    def on(self, connection, method, path, headers=None, body=None):
        """One request on a connection that stays open."""
        headers = dict(headers or {})
        body = body.encode() if isinstance(body, str) else body
        sent = body.decode()[:200].strip().replace("\n", "\n      ") if body else ""
        self.tell(f"{method} {path}{_shown(headers.items())}" + (f"\n      {sent}" if sent else ""))
        try:
            connection.putrequest(method, path, skip_accept_encoding=True, skip_host="Host" in headers)
            for name, value in headers.items():
                connection.putheader(name, value.encode())
            if body is not None:
                connection.putheader("Content-Length", str(len(body)))
            connection.endheaders(body)
            answer = connection.getresponse()
            reply = Reply(answer.status, answer.getheaders(), answer.read(4 * LONGEST))
        except (OSError, http.client.HTTPException) as error:
            if isinstance(error, TimeoutError):
                self.target.patient = False
            reply = Reply(error=f"{type(error).__name__}: {error}"[:300])
            self.tell(f"-> no answer that can be read ({reply.error})")
            return reply
        kept = [(name, value) for name, value in reply.headers if name.lower() not in ("date", "server")]
        self.tell(f"-> {reply.status} {answer.reason}{_shown(kept)}{_shown_body(reply.text)}")
        return reply

    def ask(self, method, path, headers=None, body=None):
        connection = self.connect()
        try:
            return self.on(connection, method, path, headers, body)
        finally:
            connection.close()


def read_cookie(value):
    """``Set-Cookie`` → its name, its value and its attributes (their names in lower case)."""
    first, *rest = value.split(";")
    name, _, content = first.partition("=")
    attributes = {}
    for part in rest:
        key, _, setting = part.partition("=")
        attributes[key.strip().lower()] = setting.strip()
    return {"name": name.strip(), "value": content.strip(), "attributes": attributes}


def cookie_life(cookie):
    """The seconds a cookie lives, None for the session of the browser."""
    attributes = cookie["attributes"]
    if re.fullmatch(r"-?\d+", attributes.get("max-age", "")):
        return int(attributes["max-age"])
    if attributes.get("expires"):
        with contextlib.suppress(ValueError, TypeError):
            return round(parsedate_to_datetime(attributes["expires"]).timestamp() - time.time())
        return 0
    return None


class Visitor(Caller):
    """A client that keeps its cookies, as a browser does on a site without TLS."""

    def __init__(self, target, name="visitor", jar=None):
        super().__init__(target, name)
        self.jar = dict(jar or {})

    def ask(self, method, path, headers=None, body=None):
        headers = dict(headers or {})
        if self.jar:
            headers["Cookie"] = "; ".join(f"{name}={value}" for name, value in self.jar.items())
        reply = super().ask(method, path, headers, body)
        for cookie in map(read_cookie, reply.all("Set-Cookie")):
            life, attributes = cookie_life(cookie), cookie["attributes"]
            if life is not None and life <= 0:
                self.jar.pop(cookie["name"], None)
            elif "secure" not in attributes and (attributes.get("path") or "/") in ("/", path):
                self.jar[cookie["name"]] = cookie["value"]
        return reply

    def submit(self, path, fields, headers=None):
        return self.ask("POST", path, {"Content-Type": FORM, **(headers or {})}, urlencode(fields))


SAFE_HEADERS = {"accept", "accept-language", "content-language"}
SAFE_TYPES = {FORM, "multipart/form-data", "text/plain"}
READABLE = {"cache-control", "content-language", "content-length", "content-type", "expires", "last-modified", "pragma"}


def _names(value):
    return [name.strip().lower() for name in (value or "").split(",") if name.strip()]


class Browser(Caller):
    """The script of a page of *origin* that calls a server of another origin: the rules of the Fetch standard."""

    def __init__(self, target, origin, cookie=None):
        super().__init__(target, f"page of {origin}")
        self.origin, self.cookie = origin, cookie

    def _refusal(self, reply, credentials):
        """Why the browser keeps an answer from the page; None when the page reads it."""
        if reply.status is None:
            return "no answer"
        allowed = reply.all("Access-Control-Allow-Origin")
        if not allowed:
            return "no Access-Control-Allow-Origin"
        if len(allowed) > 1:
            return "Access-Control-Allow-Origin comes twice"
        if allowed[0] == "*" and not credentials:
            return None
        if allowed[0] != self.origin:
            return f"Access-Control-Allow-Origin is {allowed[0]!r}" + (" with credentials" if allowed[0] == "*" else "")
        if credentials and reply.get("Access-Control-Allow-Credentials") != "true":
            return "Access-Control-Allow-Credentials is not true"
        return None

    def _preflight(self, method, path, unsafe, credentials):
        asked = {"Origin": self.origin, "Access-Control-Request-Method": method}
        if unsafe:
            asked["Access-Control-Request-Headers"] = ",".join(sorted(unsafe))
        reply = Caller.ask(self, "OPTIONS", path, asked)
        why = self._refusal(reply, credentials)
        methods = [name.strip() for name in (reply.get("Access-Control-Allow-Methods") or "").split(",")]
        headers = _names(reply.get("Access-Control-Allow-Headers"))
        if not why and not 200 <= reply.status < 300:
            why = f"the status {reply.status} is not a success"
        if not why and method not in ("GET", "HEAD", "POST", *methods) and (credentials or "*" not in methods):
            why = f"{method} is not in Access-Control-Allow-Methods"
        if not why:
            missing = [name for name in sorted(unsafe) if name not in headers
                       and (credentials or "*" not in headers or name == "authorization")]
            why = f"{missing[0]} is not in Access-Control-Allow-Headers" if missing else None
        return reply, why

    def fetch(self, method, path, headers=None, body=None, credentials=False):
        """What the page gets: ``read`` (whether it reads the answer), ``sent`` (whether the request left)."""
        headers = dict(headers or {})
        unsafe = {name.lower() for name, value in headers.items() if name.lower() not in SAFE_HEADERS
                  and not (name.lower() == "content-type" and value.partition(";")[0].strip().lower() in SAFE_TYPES)}
        facts = {"read": False, "sent": False, "preflight": None}
        if method not in ("GET", "HEAD", "POST") or unsafe:
            reply, why = self._preflight(method, path, unsafe, credentials)
            facts["preflight"] = reply.facts(100)
            if why:
                self.tell(f"=> blocked, the {method} is not sent: {why}")
                return {**facts, "why": why}
        headers = {**headers, "Origin": self.origin}
        if credentials and self.cookie:
            headers["Cookie"] = self.cookie
        reply = Caller.ask(self, method, path, headers, body)
        facts |= {"sent": True, "answer": reply.facts(200)}
        why = self._refusal(reply, credentials)
        if why:
            self.tell(f"=> the page does not get the answer: {why}")
            return {**facts, "why": why}
        exposed = _names(reply.get("Access-Control-Expose-Headers"))
        names = [name.lower() for name, _ in reply.headers]
        facts["names"] = sorted({name for name in names if name in READABLE or name in exposed
                                 or "*" in exposed and not credentials})
        self.tell(f"=> the page reads the answer; the headers it sees: {', '.join(facts['names']) or 'none'}")
        return {**facts, "read": True, "why": None}


def cache_policy(headers):
    """What the caches may do with an answer: ``private`` and ``shared`` (whether this kind of cache may keep it),
    ``fresh`` (the seconds it is used without asking), as RFC 9111 says; *headers*: ``{name in lower case: value}``."""
    control = {}
    for part in (headers.get("cache-control") or "").split(","):
        name, _, value = part.strip().partition("=")
        control[name.lower()] = value.strip('"')
    keep = "no-store" not in control
    fresh = 0
    if re.fullmatch(r"\d+", control.get("max-age", "")):
        fresh = int(control["max-age"])
    elif headers.get("expires"):
        with contextlib.suppress(ValueError, TypeError):
            fresh = max(0, round(parsedate_to_datetime(headers["expires"]).timestamp() - time.time()))
    told = "no-cache" in control or "max-age" in control or bool(headers.get("expires")) or not keep
    shared = int(control["s-maxage"]) if re.fullmatch(r"\d+", control.get("s-maxage", "")) else fresh
    if "no-cache" in control:
        fresh = shared = 0
    return {"private": keep, "shared": keep and "private" not in control, "fresh": fresh, "fresh_shared": shared,
            "told": told}


# ---------------------------------------------------------------------------
# what the project holds: also read by webprog.py and by the lab
# ---------------------------------------------------------------------------


def record_names(plan):
    """The records of the list of part 6, page by page."""
    draw = random.Random(plan["seed"] + 1)
    names = [f"{word} {number}" for word in plan["theme"]["words"] for number in range(2, 5)]
    draw.shuffle(names)
    return [names[:4], names[4:7], names[7:11]]


def sync_lists(plan):
    """The two lists of the check of ``sync.sh``: the file, and what the server holds before."""
    draw = random.Random(plan["seed"] + 2)
    codes = draw.sample([f"{a}{b}{n}" for a in "bcdfgh" for b in "aeiou" for n in range(10, 99)], 8)
    places = plan["theme"]["places"]
    odd = ("L'Étoile \"du\" Nord", "Rock & Roll", "50 % off", "Back\\slash", "  two  spaces", "Zoë's", "plain")
    file = [{"code": code, "name": name, "seats": draw.randint(2, 9), "place": draw.choice(places), "state": "ready"}
            for code, name in zip(codes, odd)]
    server = [dict(item) for item in file[:5]]
    server[1]["seats"] += 1                         # two that differ, two of the file that are not there, one too many
    server[3]["name"] = "Backslash"
    server.append({"code": codes[7], "name": "Old one", "seats": 4, "place": places[0], "state": "broken"})
    return file, server


def www_files(plan):
    """The files that ``files.py`` serves: ``{name: bytes}``."""
    word = plan["theme"]["words"][0]
    pixel = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5E"
                             "rkJggg==")
    return {"index.html": f"<!doctype html>\n<title>{word}</title>\n<link rel=stylesheet href=style.css>\n"
                          f"<h1>{word}: déjà là</h1>\n<img src=logo.png width=80>\n".encode(),
            "notes.txt": "Été comme hiver, ouvert à midi.\n".encode(), "logo.png": pixel,
            "style.css": b"h1 { color: teal }\n"}


REDIRECTED = "/hooks/2"


def notify_reply(plan):
    """What the server of ``notify.py`` answers, in ISO 8859-1."""
    return f"reçu à {plan['theme']['places'][0]}"


def reply_of(plan, text):
    """What ``ws.py`` answers to a text."""
    return f"{plan['ws']['word']} {text[::-1]}"


def range_content():
    """What ``ranges.py`` serves: ten bytes per line."""
    return b"".join(b"line %04d\n" % number for number in range(200))


# ---------------------------------------------------------------------------
# the scenes: the clients of the servers of the students
# ---------------------------------------------------------------------------


def _login(plan, visitor, login, password=None):
    accounts = {account[0]: account[1] for account in plan["members"]["accounts"]}
    return visitor.submit("/login", {"login": login, "password": accounts[login] if password is None else password})


def members_session(target, plan):
    """Two people sign in, each one sees their own page; a stranger, a wrong password, a session that nobody opened."""
    ana, bob = (account[0] for account in plan["members"]["accounts"][:2])
    first, second = Visitor(target, ana, {"theme": "dark"}), Visitor(target, bob)
    facts = {"stranger": Caller(target, "stranger").ask("GET", "/me").facts(),
             "wrong": _login(plan, Visitor(target, "impostor"), ana, "not the password").facts(),
             "login": _login(plan, first, ana).facts(), "login2": _login(plan, second, bob).facts(),
             "first": first.ask("GET", "/me").facts(), "second": second.ask("GET", "/me").facts()}
    made_up = Visitor(target, "impostor", {plan["members"]["cookie"]: "0123456789abcdef0123456789abcdef"})
    return {**facts, "unknown": made_up.ask("GET", "/me").facts()}


def members_cookies(target, plan):
    """The same person signs in three times: the cookies."""
    login = plan["members"]["accounts"][0][0]
    cookies = [read_cookie(value) for number in range(3)
               for value in _login(plan, Visitor(target, f"{login} {number + 1}"), login).all("Set-Cookie")]
    return {"login": login, "cookies": [{**cookie, "life": cookie_life(cookie)} for cookie in cookies[:6]]}


def members_logout(target, plan):
    """One person, two devices; the phone signs out, then somebody uses a copy of its cookie."""
    login = plan["members"]["accounts"][1][0]
    phone, laptop = Visitor(target, "phone"), Visitor(target, "laptop")
    _login(plan, phone, login)
    _login(plan, laptop, login)
    copy = Visitor(target, "copy of the phone's cookie", phone.jar)
    before = copy.ask("GET", "/me").facts()
    out = phone.submit("/logout", {})
    return {"before": before, "out": out.facts(), "copy": copy.ask("GET", "/me").facts(),
            "laptop": laptop.ask("GET", "/me").facts(), "jar": sorted(phone.jar)}


def basic(login, password):
    return {"Authorization": "Basic " + base64.b64encode(f"{login}:{password}".encode()).decode()}


def gate_basic(target, plan):
    """The report, behind a name and a password: without them, with wrong ones, with nonsense, with the right ones."""
    plain, colon = plan["gate"]["accounts"][:2]
    client = Caller(target)
    cases = {"none": {}, "wrong": basic(plain[0], "nothing"), "unknown": basic("nobody", plain[1]),
             "nonsense": {"Authorization": "Basic =nonsense="}, "word": {"Authorization": "Basic"},
             "scheme": {"Authorization": "Bearer " + "a" * 20}, "plain": basic(*plain), "colon": basic(*colon)}
    return {case: client.ask("GET", "/report", headers).facts() for case, headers in cases.items()}


def _token(plan, client, number):
    return client.ask("POST", "/token", basic(*plan["gate"]["accounts"][number]), b"")


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def gate_token(target, plan):
    """Two people ask for a token, then use it; the one of the administrator can do more."""
    client = Caller(target)
    given, admin = _token(plan, client, 0), _token(plan, client, 2)     # the third account is the administrator
    mine, other = (reply.json.get("access_token") for reply in (given, admin))
    return {"given": given.facts(), "admin": admin.facts(), "tokens": [mine, other],
            "read": client.ask("GET", "/items", bearer(mine)).facts(),
            "none": client.ask("GET", "/items").facts(),
            "unknown": client.ask("GET", "/items", bearer("made-up-token")).facts(),
            "refused": client.ask("DELETE", "/items", bearer(mine)).facts(),
            "anonymous": client.ask("DELETE", "/items").facts(),
            "done": client.ask("DELETE", "/items", bearer(other)).facts()}


def gate_expiry(target, plan, lifetime=2):
    """A token at once, then after its life.  (Start gate.py with a short one: gate.py PORT 2.)"""
    client = Caller(target)
    for _ in range(3):
        start = time.monotonic()
        given = _token(plan, client, 0)
        token = given.json.get("access_token")
        first = client.ask("GET", "/items", bearer(token)).facts()
        if time.monotonic() - start < lifetime * 0.8:       # else: this machine is slow, the token may be over already
            break
    if first["status"] == 200:
        time.sleep(max(0.0, start + lifetime + 0.7 - time.monotonic()))
    return {"first": first, "told": given.json.get("expires_in"),
            "late": client.ask("GET", "/items", bearer(token)).facts()}


def cached_tags(target, plan, change=None):
    """A page asked for again and again with If-None-Match."""
    client = Caller(target)
    first = client.ask("GET", "/")
    tag = first.get("ETag") or '"none"'
    weak = tag if tag.startswith("W/") else f"W/{tag}"
    asked = {"same": tag, "weak": weak, "list": f'"abc", {tag}, "d,e"', "star": "*", "other": '"something-else"'}
    facts = {"first": first.facts(), "again": client.ask("GET", "/").facts()}
    facts |= {case: client.ask("GET", "/", {"If-None-Match": value}).facts() for case, value in asked.items()}
    if change:
        facts["changed_body"] = change()
        facts["changed"] = client.ask("GET", "/").facts()
        facts["old"] = client.ask("GET", "/", {"If-None-Match": tag}).facts()
    return facts


def cached_policies(target, plan):
    """What the caches are told: the page, the script whose name changes, the page of one person."""
    client = Caller(target)
    paths = {"page": "/", "script": plan["cached"]["script"], "me": plan["cached"]["private"]}
    return {name: client.ask("GET", path).facts() for name, path in paths.items()}


def cached_update(target, plan):
    """Two people read the page, both change it: the second one would erase the work of the first."""
    ana, bob = Caller(target, "ana"), Caller(target, "bob")
    first = ana.ask("GET", "/")
    tag = first.get("ETag") or '"none"'
    page = {"Content-Type": "text/html; charset=utf-8"}
    facts = {"right": ana.ask("PUT", "/", {**page, "If-Match": tag}, "<p>by ana</p>\n").facts()}
    facts["after"] = ana.ask("GET", "/").facts()
    facts["lost"] = bob.ask("PUT", "/", {**page, "If-Match": tag}, "<p>by bob</p>\n").facts()
    facts["blind"] = bob.ask("PUT", "/", page, "<p>by bob</p>\n").facts()
    return {**facts, "end": bob.ask("GET", "/").facts()}


def _origins(plan):
    """The origins that must be refused: others, and those that look like the right one."""
    good = plan["cors"]["allowed"][0]
    host = urlsplit(good).hostname
    return [plan["cors"]["other"], f"{good}.evil.example", f"http://evil{host}:8000", f"http://{host}",
            good.replace("http:", "https:"), "null"]


def cors_read(target, plan):
    """Pages of the allowed origins read the stock, an error, and a header of the answer."""
    facts = {"plain": Caller(target, "curl, no Origin").ask("GET", "/stock").facts()}
    for number, origin in enumerate(plan["cors"]["allowed"]):
        page = Browser(target, origin)
        facts[f"stock{number}"] = page.fetch("GET", "/stock")
        facts[f"missing{number}"] = page.fetch("GET", "/stock/none")
    return facts


def cors_others(target, plan):
    """Pages of other origins: some look like an allowed one."""
    return {"reads": [[origin, Browser(target, origin).fetch("GET", "/stock")] for origin in _origins(plan)]}


def cors_preflight(target, plan):
    """A page changes the stock with PUT, JSON and a header of its own, then tries DELETE; another origin tries PUT."""
    good, item = plan["cors"]["allowed"][1], plan["cors"]["item"]
    headers = {"Content-Type": JSON, plan["cors"]["token"]: "a1"}
    page = Browser(target, good)
    return {"put": page.fetch("PUT", f"/stock/{item}", headers, '{"left": 41}'),
            "after": Caller(target).ask("GET", f"/stock/{item}").facts(),
            "delete": page.fetch("DELETE", f"/stock/{item}"),
            "other": Browser(target, plan["cors"]["other"]).fetch("PUT", f"/stock/{item}", headers, '{"left": 13}'),
            "end": Caller(target).ask("GET", f"/stock/{item}").facts()}


def cors_cookies(target, plan):
    """Pages that send the cookies of the visitor (credentials: "include")."""
    cookie = "visitor=Zoe"
    good, other = plan["cors"]["allowed"][0], plan["cors"]["other"]
    return {"me": Browser(target, good, cookie).fetch("GET", "/me", credentials=True),
            "put": Browser(target, good, cookie).fetch("PUT", f"/stock/{plan['cors']['item']}", {"Content-Type": JSON},
                                                       '{"left": 40}', credentials=True),
            "other": Browser(target, other, cookie).fetch("GET", "/me", credentials=True)}


# -- WebSocket ------------------------------------------------------------------------------------------------------


def ws_accept(key):
    return base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()


class Frames:
    """The client side of a WebSocket."""

    def __init__(self, target, name="client"):
        self.peer = target.peer(name)
        self.peer.tell = lambda text: None          # the frames are told here, in words
        self.tell = lambda text: target.tell(f"{name}: {text}")
        self.reply, self.accept = Reply(), None

    def open(self, path="/chat"):
        key = base64.b64encode(os.urandom(16)).decode()
        self.accept = ws_accept(key)
        self.tell(f"GET {path}, Upgrade: websocket, Sec-WebSocket-Key: {key}")
        self.peer.send((f"GET {path} HTTP/1.1\r\nHost: {self.peer.target.host}\r\nUpgrade: websocket\r\n"
                        f"Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n").encode())
        self.reply = _raw_reply(self.peer, body=False)
        self.tell(f"-> {self.reply.status}{_shown(self.reply.headers)}" if self.reply.status else "-> no answer")
        return self.reply.status == 101

    def send(self, kind, payload):
        mask, size = os.urandom(4), len(payload)
        head = bytes([0x80 | kind]) + (bytes([0x80 | size]) if size < 126 else struct.pack("!BH", 0x80 | 126, size))
        masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        self.tell(f"frame of kind {kind}, {size} bytes: {netprog_probe.shown(payload)}")
        self.peer.send(head + mask + masked)

    def receive(self):
        """The next frame: ``[kind, final, masked, payload]``, None when there is none."""
        head = self.peer.read(2)
        if len(head) < 2:
            self.tell("-> no frame" + (", the connection is closed" if self.peer.over else ""))
            return None
        size = head[1] & 0x7F
        if size > 125:
            extended = self.peer.read(2 if size == 126 else 8)
            size = int.from_bytes(extended, "big") if extended else 0
        mask = self.peer.read(4) if head[1] & 0x80 else b""
        payload = self.peer.read(min(size, LONGEST))
        self.tell(f"-> frame of kind {head[0] & 15}, {size} bytes: {netprog_probe.shown(payload)}"
                  + (" (masked: a server must not)" if mask else ""))
        return [head[0] & 15, bool(head[0] & 0x80), bool(mask), payload.decode("utf-8", "backslashreplace")]

    def closed(self):
        """Whether the server ends the connection."""
        self.peer.everything()
        return self.peer.over

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.peer.close()


def ws_open(target, plan):
    """The opening handshake."""
    with Frames(target) as client:
        client.open()
        return {"answer": client.reply.facts(), "accept": client.accept}


def ws_messages(target, plan):
    """Texts of several sizes, answered one by one."""
    texts = ["hello", "déjà vu", "x" * 125, "a longer text " * 30, ""]
    with Frames(target) as client:
        got = []
        if client.open():
            for text in texts:
                client.send(1, text.encode())
                got.append(client.receive())
        return {"asked": texts, "got": got}


def ws_control(target, plan):
    """A ping between two texts, then the end of the conversation."""
    with Frames(target) as client:
        if not client.open():
            return {}
        client.send(9, b"are you there")
        pong = client.receive()
        client.send(1, b"after")
        after = client.receive()
        client.send(8, struct.pack("!H", 1000))
        end = client.receive()
        return {"pong": pong, "after": after, "end": end and end[0], "closed": client.closed()}


# -- the other bonuses ----------------------------------------------------------------------------------------------


def ranges_parts(target, plan):
    """The whole file, then parts of it."""
    client, size = Caller(target), len(range_content())
    asked = {"start": "bytes=0-99", "middle": "bytes=500-1249", "open": f"bytes={size - 300}-", "last": "bytes=-70",
             "beyond": f"bytes={size - 50}-{size + 500}"}
    return {"whole": client.ask("GET", "/file").facts(),
            **{case: client.ask("GET", "/file", {"Range": value}).facts() for case, value in asked.items()}}


def ranges_refused(target, plan):
    """A part that begins after the end."""
    return {"after": Caller(target).ask("GET", "/file", {"Range": f"bytes={len(range_content())}-"}).facts()}


def ranges_changed(target, plan):
    """A download that goes on: If-Range with the version of the file, then with an older one."""
    client = Caller(target)
    tag = client.ask("HEAD", "/file").get("ETag") or '"none"'
    return {case: client.ask("GET", "/file", {"Range": "bytes=1000-", "If-Range": value}).facts()
            for case, value in (("same", tag), ("old", '"older"'))}


NEWS = ["first", "second\nin two lines", "third", "fourth"]


class Reader:
    """A page that listens to events."""

    def __init__(self, target, name="page", last=None):
        self.caller, self.peer = Caller(target, name), target.peer(name)
        self.peer.tell = lambda text: None
        last = f"Last-Event-ID: {last}\r\n" if last else ""
        self.caller.tell(f"GET /news {last.strip()}")
        self.peer.send(f"GET /news HTTP/1.1\r\nHost: {target.host}\r\nAccept: text/event-stream\r\n{last}\r\n".encode())
        lines = []
        while line := self.peer.line():
            lines.append(line)
        self.caller.tell("-> " + ("\n      ".join(lines) or "no answer"))
        self.head = [line.lower() for line in lines]

    def event(self):
        """The next event: ``{"id": ..., "data": ...}``, None when nothing comes."""
        found, data = {}, []
        while (line := self.peer.line()) is not None:
            if not line and data:
                self.caller.tell(f"-> event {found.get('id')}: {data}")
                return {**found, "data": "\n".join(data)}
            name, _, value = line.partition(":")
            value = value.removeprefix(" ")
            if name == "data":
                data.append(value)
            elif name in ("id", "event"):
                found[name] = value
        self.caller.tell("-> no whole event" + (f", only {data}" if data else ""))
        return None


def events_stream(target, plan):
    """News published while a page listens, then a page that lost the connection and comes back."""
    office, reader = Caller(target, "newsroom"), Reader(target)
    facts = {"head": reader.head, "live": []}
    for text in NEWS[:2]:                       # the second one is published once the first one was received
        office.ask("POST", "/publish", {"Content-Type": TEXT}, text)
        facts["live"].append(reader.event())
        if not facts["live"][-1]:
            break
    reader.peer.close()
    office.ask("POST", "/publish", {"Content-Type": TEXT}, NEWS[2])
    last = (facts["live"][-1] or {}).get("id")
    back = Reader(target, "page, back", last)
    facts["back"] = [back.event()]
    office.ask("POST", "/publish", {"Content-Type": TEXT}, NEWS[3])
    facts["back"].append(back.event() if facts["back"][0] else None)
    back.peer.close()
    return facts


def speak_cases(plan):
    """``{Accept-Language: the language to answer}`` for the three languages of the project."""
    first, second, third = plan["speak"]["languages"]
    return {None: first, second: second, f"{third}-CH": third, f"xx, {second};q=0.3, {third};q=0.8": third,
            f"{first};q=0.2,{second}": second, f"{second};q=0, {third};q=0.1": third, f"{second};q=0": first,
            "xx": first, "*": first, f"{third.upper()};q=0.9, xx;q=1.0": third}


def speak_languages(target, plan):
    """The page asked for in several languages."""
    client = Caller(target)
    return {"got": [[asked, client.ask("GET", "/", {"Accept-Language": asked} if asked else {}).facts()]
                    for asked in speak_cases(plan)]}


def speak_encodings(target, plan):
    """The page asked for with several Accept-Encoding."""
    client, facts = Caller(target), {}
    for case, asked in (("none", None), ("gzip", "gzip, deflate, br"), ("refused", "gzip;q=0, br"), ("other", "br"),
                        ("low", "br;q=1.0, gzip;q=0.5")):
        reply = client.ask("GET", "/", {"Accept-Encoding": asked} if asked else {})
        facts[case] = reply.facts()
        with contextlib.suppress(OSError, EOFError, ValueError):
            facts[case]["opened"] = gzip.decompress(reply.body).decode("utf-8", "replace")[:400]
    return facts


# -- the servers to repair ------------------------------------------------------------------------------------------


class Page(html.parser.HTMLParser):
    """The links and the forms of a page."""

    def __init__(self, text):
        super().__init__()
        self.links, self.forms = [], []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        found = dict(attrs)
        if tag == "a" and found.get("href"):
            self.links.append(found["href"])
        elif tag == "form":
            self.forms.append({"method": (found.get("method") or "get").upper(), "action": found.get("action") or "",
                               "fields": {}, "text": None})
        elif self.forms and tag in ("input", "textarea", "button") and found.get("name"):
            if tag == "textarea" or tag == "input" and (found.get("type") or "text") == "text":
                self.forms[-1]["text"] = found["name"]
            else:
                self.forms[-1]["fields"][found["name"]] = found.get("value") or ""


def _use_form(visitor, form, text=None):
    """Sends a form as a browser does, follows the redirection; what a reload of the page would send again."""
    fields = {**form["fields"], **({form["text"]: text} if text is not None and form["text"] else {})}
    path = urljoin("/", form["action"])
    if form["method"] == "GET":
        again = ("GET", f"{path}?{urlencode(fields)}", {}, None)
    else:
        again = (form["method"], path, {"Content-Type": FORM}, urlencode(fields))
    reply = visitor.ask(*again)
    if reply.status in (301, 302, 303) and reply.get("Location"):
        place = urlsplit(reply.get("Location"))
        again = ("GET", place.path + (f"?{place.query}" if place.query else "") or "/", {}, None)
        reply = visitor.ask(*again)
    return reply, again


def guestbook_scene(target, plan):
    """Somebody signs, then reloads the page; a robot follows every link; one message is deleted."""
    visitor, texts = Visitor(target), ["Très belle journée à la mer", "Grüße aus Köln"]
    facts = {"texts": texts}

    def count():
        reply = visitor.ask("GET", "/")
        return [reply.text.count(text) for text in texts], reply

    for text in texts:
        signs = [form for form in Page(count()[1].text).forms if form["text"]]
        if not signs:
            return {**facts, "error": "no form to sign"}
        _, again = _use_form(visitor, signs[0], text)
        if text == texts[0]:
            visitor.tell("reloads the page")
            visitor.ask(*again)
    facts["signed"], reply = count()
    facts["whole"], facts["type"] = reply.text.rstrip().endswith("</html>"), reply.get("Content-Type")
    robot = Caller(target, "robot")
    for link in Page(reply.text).links[:20]:
        robot.ask("GET", quote(urljoin("/", link), safe="/?=&%"))
    facts["crawled"], reply = count()
    deletes = [form for form in Page(reply.text).forms if not form["text"]]
    if deletes:
        _use_form(visitor, deletes[0])
    facts["deleted"], _ = count()
    return facts


def files_scene(target, plan):
    """Every file with its type, a name that does not exist, and HEAD then GET on one connection."""
    client = Caller(target)
    facts = {"files": {name: client.ask("GET", f"/{name}").facts() for name in sorted(www_files(plan))},
             "missing": client.ask("GET", "/nothing-here.html").facts()}
    with target.peer("client, on one connection") as peer:      # http.client would throw away a body it does not expect
        peer.send(f"HEAD /index.html HTTP/1.1\r\nHost: {target.host}\r\n\r\n".encode())
        facts["head"] = _raw_reply(peer, body=False).facts()
        peer.send(f"GET /notes.txt HTTP/1.1\r\nHost: {target.host}\r\n\r\n".encode())
        facts["next"] = _raw_reply(peer).facts()
    return facts


SCENES = {                                      # {kind of try-server: its scenes, in order}
    "members": (members_session, members_cookies, members_logout),
    "gate": (gate_basic, gate_token, gate_expiry),
    "cached": (cached_tags, cached_policies, cached_update),
    "cors": (cors_read, cors_others, cors_preflight, cors_cookies),
    "ws": (ws_open, ws_messages, ws_control),
    "ranges": (ranges_parts, ranges_refused, ranges_changed),
    "events": (events_stream,),
    "speak": (speak_languages, speak_encodings),
    "guestbook": (guestbook_scene,),
    "files": (files_scene,),
}


# ---------------------------------------------------------------------------
# the servers for the clients of the students
# ---------------------------------------------------------------------------


class Collection:
    """The API of part 2: objects with a code, in memory and in a file.  ``fail(request)`` may answer in its place."""

    FIELDS = {"name": str, "seats": int, "place": str, "state": str}

    def __init__(self, name, items, path=None, fail=None):
        self.name, self.path, self.fail = name, path, fail or (lambda request: None)
        self.first = {item["code"]: {key: item[key] for key in self.FIELDS} for item in items}
        self.items, self.writes, self.lock = json.loads(json.dumps(self.first)), [], threading.Lock()
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
            if path:
                with open(path) as file:
                    kept = json.load(file)
                self.items, self.writes = kept["items"], kept["writes"]

    def _save(self):
        if self.path:
            with open(f"{self.path}.new", "w") as file:
                json.dump({"items": self.items, "writes": self.writes[-400:]}, file)
            os.replace(f"{self.path}.new", self.path)

    def _wrong(self, fields, code=None):
        """What is wrong with the fields of an object, None when nothing is."""
        if not isinstance(fields, dict):
            return "a JSON object is wanted"
        for key, value in fields.items():
            if key == "code":
                if value != code:
                    return "the code is the one of the address, it cannot be given here"
            elif key not in self.FIELDS:
                return f"no field {key!r}: the fields are {', '.join(self.FIELDS)}"
            elif not isinstance(value, self.FIELDS[key]) or isinstance(value, bool):
                return f"{key!r} must be a {'number' if self.FIELDS[key] is int else 'text'}, not {json.dumps(value)}"
        return None

    def _shown(self, code):
        # the code last: the order of the keys of an object means nothing in JSON
        return {**dict(reversed(self.items[code].items())), "code": code}

    def handle(self, request):
        with self.lock:
            reply = self.fail(request) or self._answer(request)
            if request.method not in ("GET", "HEAD"):
                self.writes.append([request.method, request.path, reply[0]])
                self._save()
            return reply

    def _answer(self, request):
        parts = request.path.strip("/").split("/")
        if parts == ["reset"]:
            if request.method != "POST":
                return 405, {"Allow": "POST"}, "to go back to the beginning: POST\n"
            self.items, self.writes = json.loads(json.dumps(self.first)), []
            return 204, {}, b""
        if parts == [""]:
            return 200, {}, {"collection": f"/{self.name}", "fields": {key: "number" if kind is int else "text" for
                                                                      key, kind in self.FIELDS.items()}}
        if parts[0] != self.name or len(parts) > 2:
            return 404, {}, {"error": f"nothing at {request.path}"}
        return self._one(request, parts[1]) if len(parts) == 2 else self._all(request)

    def _all(self, request):
        if request.method in ("GET", "HEAD"):
            wanted = request.query
            return 200, {}, [self._shown(code) for code in sorted(self.items, reverse=True)
                             if all(str(self.items[code].get(key)) == value for key, value in wanted.items())]
        if request.method != "POST":
            return 405, {"Allow": "GET, HEAD, POST"}, {"error": f"{request.method} is not for the whole collection"}
        if request.media_type != JSON:
            return 415, {"Accept": JSON}, {"error": f"the body must be {JSON}"}
        if wrong := self._wrong(request.json):
            return 422, {}, {"error": wrong}
        codes = (hashlib.sha1(f"{len(self.writes)} {number}".encode()).hexdigest()[:4] for number in range(1000))
        code = next(code for code in codes if code not in self.items)
        self.items[code] = request.json
        return 201, {"Location": f"/{self.name}/{code}"}, self._shown(code)

    def _one(self, request, code):
        there, method = code in self.items, request.method
        if method not in ("GET", "HEAD", "PUT", "PATCH", "DELETE"):
            return 405, {"Allow": "GET, HEAD, PUT, PATCH, DELETE"}, {"error": f"{method} is not for one object"}
        if not there and method != "PUT":
            return 404, {}, {"error": f"nothing at {request.path}"}
        if method in ("GET", "HEAD"):
            return 200, {}, self._shown(code)
        if method == "DELETE":
            del self.items[code]
            return 204, {}, b""
        wanted = JSON if method == "PUT" else PATCH
        if request.media_type != wanted:
            return 415, {"Accept": wanted}, {"error": f"the body of a {method} must be {wanted}"}
        fields = request.json
        removed = [key for key, value in fields.items() if value is None] if isinstance(fields, dict) else []
        kept = {key: value for key, value in fields.items() if value is not None} if method == "PATCH" and \
            isinstance(fields, dict) else fields
        if wrong := self._wrong(kept, code):
            return 422, {}, {"error": wrong}
        kept = {key: value for key, value in kept.items() if key != "code"}
        if method == "PATCH":
            kept = {key: value for key, value in (self.items[code] | kept).items() if key not in removed}
        self.items[code] = kept
        return (200 if there else 201), {}, self._shown(code)


class Report:
    """The document that ``fresh.sh`` keeps up to date: an ETag and nothing else.  ``broken``: the next answers fail."""

    def __init__(self, plan):
        self.draw, self.number, self.broken = random.Random(plan["seed"] + 3), 0, 0
        self.change()

    def change(self):
        self.number += 1
        lines = [f"{hour:02d}:00  {self.draw.randint(100, 999)}" for hour in range(24)]
        self.body = ("\n".join([f"report {self.number}", *lines]) + "\n").encode()
        self.tag = '"r' + hashlib.sha1(self.body).hexdigest()[:8] + '"'

    def handle(self, request):
        if self.broken:
            self.broken -= 1
            return 500, {}, "500: the report cannot be made at the moment\n"
        tags = re.findall(r'(?:W/)?("[^"]*")', request.get("If-None-Match") or "")
        if self.tag in tags:
            return 304, {"ETag": self.tag}, b""
        return 200, {"ETag": self.tag, "Content-Type": TEXT}, self.body


class Records:
    """The list of part 6, in pages.  *script*: ``{page: [trouble, ...]}``, one trouble per request of that page:
    ``busy`` (429 with Retry-After), ``down`` (503), ``cut`` (an answer that stops), ``mute`` (no answer)."""

    def __init__(self, plan, script=None):
        self.pages, self.plan = record_names(plan), plan
        self.script = {page: list(troubles) for page, troubles in (script or {}).items()}

    def handle(self, request):
        after = request.query.get("after", "")
        starts = {"": 0, **{self._key(page): page for page in range(1, len(self.pages))}}
        if after not in starts or request.path.endswith("/gone"):
            return 404, {}, {"error": "no such list"}
        page = starts[after]
        trouble = self.script[page].pop(0) if self.script.get(page) else None
        if trouble == "busy":
            return 429, {"Retry-After": self.plan["harvest"]["wait"]}, {"error": "too many requests"}
        if trouble == "down":
            return 503, {}, {"error": "back in a moment"}
        if trouble == "mute":
            time.sleep(SILENCE + 10)
            return None
        links = [f'<{request.path}>; rel="first"']
        if page + 1 < len(self.pages):
            links.append(f'<{request.path}?after={self._key(page + 1)}>; rel="next"')
        reply = 200, {"Link": ", ".join(links)}, {"items": [{"name": name} for name in self.pages[page]]}
        return message(request, *reply)[:-25] if trouble == "cut" else reply

    def _key(self, page):
        return hashlib.sha1(f"{self.plan['seed']} {page}".encode()).hexdigest()[:6]


class Orders:
    """The orders of ``order.py``.  *troubles*: what happens to the first requests: ``lost`` (the order is taken, the
    answer is lost), ``down`` (503, nothing is taken)."""

    def __init__(self, plan, troubles=()):
        self.plan, self.troubles, self.orders, self.keys = plan, list(troubles), [], {}
        self.lock, self.first = threading.Lock(), 1000 + plan["seed"] % 8000

    def handle(self, request):
        if request.method == "GET":
            return 200, {}, self.orders[-20:]
        if request.method != "POST":
            return 405, {"Allow": "GET, POST"}, {"error": "POST an order"}
        if request.media_type != JSON:
            return 415, {"Accept": JSON}, {"error": f"the body must be {JSON}"}
        item, key = (request.json or {}).get("item") if isinstance(request.json, dict) else None, \
            request.get("Idempotency-Key")
        if item not in self.plan["harvest"]["items"]:
            return 422, {}, {"error": f"nothing called {item!r} to order"}
        with self.lock:
            trouble = self.troubles.pop(0) if self.troubles else None
            if trouble == "down":
                return 503, {}, {"error": "back in a moment"}
            if key is None or key not in self.keys:
                self.orders.append({"number": self.first + len(self.orders), "item": item})
                if key is not None:
                    self.keys[key] = self.orders[-1]
            order = self.keys.get(key) or self.orders[-1]
        return None if trouble == "lost" else (201, {}, order)


class Hook:
    """The server of ``notify.py``: it moved, it answers in ISO 8859-1, or it fails."""

    def __init__(self, plan):
        self.plan = plan

    def handle(self, request):
        if request.path.endswith("/broken"):
            return 500, {}, "500: the message was not kept\n"
        if not request.path.endswith(REDIRECTED):
            return 307, {"Location": REDIRECTED}, "moved\n"
        if request.method != "POST":
            return 405, {"Allow": "POST"}, "405: a message is sent with POST\n"
        if not isinstance(request.json, dict) or not isinstance(request.json.get("text"), str):
            return 400, {}, '400: {"text": "..."} is wanted\n'
        return 200, {"Content-Type": "text/plain; charset=iso-8859-1"}, notify_reply(self.plan).encode("latin-1")


# ---------------------------------------------------------------------------
# judge: the files of the student
# ---------------------------------------------------------------------------


class Judge(netprog_probe.Judge):
    @contextlib.contextmanager
    def directory_for_all(self):
        """A temporary directory where the account of the programs may write."""
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o777)
            yield directory

    def script(self, name, *arguments, limit=10.0):
        """One run of a shell script to its end."""
        self.there(name)
        with Program(self.path(name), *arguments, interpreter=BASH) as program:
            return program.ended(limit)

    # -- parts 1, 2

    def request_file(self, name):
        self.there(f"raw/{name}")
        with open(self.path(f"raw/{name}"), "rb") as file:
            return read_file(file.read(100000))

    def sync(self):
        """``sync.sh`` twice in front of the same server, then in front of servers that fail."""
        file, server = sync_lists(self.plan)
        name, facts = self.plan["theme"]["name"], {}
        with self.directory_for_all() as directory:
            path = os.path.join(directory, "wanted list.json")
            with open(path, "w") as out:
                json.dump(file, out, ensure_ascii=False, indent=2)
            os.chmod(path, 0o644)
            there = Collection(name, server)
            with Listener(WebServer(there.handle).talk) as listener:
                url = f"http://127.0.0.1:{listener.port}/{name}"
                for run in ("first", "second"):
                    there.writes.clear()
                    facts[run] = self.script("sync.sh", path, url)
                    facts[run] |= {"items": {code: dict(item) for code, item in there.items.items()},
                                   "writes": there.writes[:40]}

            def unreadable(request):
                return (503, {}, {"error": "maintenance"}) if request.method == "GET" else None

            def read_only(request):
                return (500, {}, {"error": "the disk is full"}) if request.method in ("PUT", "POST", "PATCH") else None

            for case, fail in (("unreadable", unreadable), ("read_only", read_only)):
                broken = Collection(name, server, fail=fail)
                with Listener(WebServer(broken.handle).talk) as listener:
                    facts[case] = self.script("sync.sh", path, f"http://127.0.0.1:{listener.port}/{name}")
                    facts[case]["writes"] = broken.writes[:40]
        return facts

    # -- part 3, 4

    def gate_expiry(self):
        return self.scene("gate.py", functools.partial(gate_expiry, lifetime=2), 2)

    def fresh(self):
        """``fresh.sh`` six times: a new report, the same one, another one, an error, the same one, no file any more."""
        report, runs = Report(self.plan), []
        server = WebServer(report.handle)
        with self.directory_for_all() as directory, Listener(server.talk) as listener:
            path = os.path.join(directory, "report.txt")

            def run(case):
                server.seen.clear()
                facts = self.script("fresh.sh", f"http://127.0.0.1:{listener.port}/report", path)
                data = None
                with contextlib.suppress(OSError), open(path, "rb") as file:
                    data = file.read(100000)
                asked = [bool(request.get("If-None-Match")) for request in server.seen[:5]]
                known = [bool(request.get("If-None-Match") and report.tag in request.get("If-None-Match"))
                         for request in server.seen[:5]]
                runs.append({**facts, "case": case, "right": data == report.body, "conditional": asked, "known": known})

            run("new")
            run("same")
            report.change()
            run("changed")
            report.broken = 9
            run("error")
            report.broken = 0
            run("after")
            with contextlib.suppress(OSError):
                os.remove(path)
            run("gone")
        return {"runs": runs}

    @contextlib.contextmanager
    def page_file(self):
        """The page of ``cached.py``, and how to change it: another content of the same size."""
        with self.directory_for_all() as directory:
            path, number = os.path.join(directory, "page.html"), 0

            def change():
                nonlocal number
                number += 1
                text = f"<p>version {number}</p>\n"
                with open(path, "w") as file:
                    file.write(text)
                os.chmod(path, 0o666)
                return text

            change()
            yield path, change

    def cached(self, play, changes=False):
        with self.page_file() as (path, change):
            return self.scene("cached.py", play, path, **({"change": change} if changes else {}))

    # -- part 6

    def harvest(self, script, path="/records"):
        """``harvest.py`` in front of a list with troubles: what it printed, the requests and their times."""
        server = WebServer(Records(self.plan, script).handle)
        with Listener(server.talk) as listener:
            facts = self.client("harvest.py", f"http://127.0.0.1:{listener.port}{path}", limit=20)
        return {**facts, "requests": [[round(request.at, 2), request.target] for request in server.seen[:20]]}

    def order(self, troubles, item=None):
        """``order.py`` in front of a server that loses an answer, or refuses."""
        orders = Orders(self.plan, troubles)
        server = WebServer(orders.handle)
        with Listener(server.talk) as listener:
            facts = self.client("order.py", f"http://127.0.0.1:{listener.port}/orders",
                                item or self.plan["harvest"]["items"][0], limit=12)
        seen = [[round(request.at, 2), request.method, request.get("Idempotency-Key"), request.json]
                for request in server.seen[:20]]
        return {**facts, "requests": seen, "orders": orders.orders[:20]}

    # -- part 7

    def files(self):
        with self.directory_for_all() as directory:
            for name, data in www_files(self.plan).items():
                with open(os.path.join(directory, name), "wb") as file:
                    file.write(data)
                os.chmod(os.path.join(directory, name), 0o644)
            return self.scene("repair/files.py", files_scene, directory)

    def notify(self, path):
        server = WebServer(Hook(self.plan).handle)
        with Listener(server.talk) as listener:
            facts = self.client("repair/notify.py", f"http://127.0.0.1:{listener.port}{path}", "déjà vu", limit=8)
        seen = [[request.method, request.path, request.media_type, request.json] for request in server.seen[:10]]
        return {**facts, "requests": seen}

    def checks(self):
        """``{name: function}``, the longest ones first."""
        part, scene = functools.partial, self.scene
        tries = self.plan["harvest"]["tries"]
        found = {"harvest_again": part(self.harvest, {0: ["down"], 1: ["mute", "cut"], 2: ["down"] * (tries - 1)}),
                 "harvest_down": part(self.harvest, {1: ["down"] * 50}),
                 "gate_expiry": self.gate_expiry, "sync": self.sync, "fresh": self.fresh,
                 "harvest_wait": part(self.harvest, {0: ["busy"], 2: ["busy"]}),
                 "order_lost": part(self.order, ["lost", "down"]), "harvest_pages": part(self.harvest, {}),
                 "harvest_gone": part(self.harvest, {}, "/records/gone"),
                 "order_plain": part(self.order, []), "order_refused": part(self.order, [], "something else"),
                 "gate_basic": part(scene, "gate.py", gate_basic), "gate_token": part(scene, "gate.py", gate_token),
                 "cached_tags": part(self.cached, cached_tags, True),
                 "cached_policies": part(self.cached, cached_policies),
                 "cached_update": part(self.cached, cached_update), "files": self.files,
                 "guestbook": part(scene, "repair/guestbook.py", guestbook_scene),
                 "notify": part(self.notify, "/hooks/1"), "notify_broken": part(self.notify, "/hooks/broken")}
        for kind in ("members", "cors", "ws", "ranges", "events", "speak"):
            for play in SCENES[kind]:
                found[play.__name__] = part(scene, f"{kind}.py", play)
        for name in ("page", "form", "two"):
            found[name] = part(self.request_file, f"{name}.http")
        return found

    def run(self, only=None, workers=12):
        """Every check: ``{name: facts}``; what went wrong in one of them is told in its ``error``."""
        def one(check):
            try:
                return check()
            except NotServing as error:
                return {"error": str(error)}
            except Exception as error:  # noqa: BLE001 - one check must never cost the facts of the others
                return {"error": f"{type(error).__name__}: {error}"}

        chosen = {name: check for name, check in self.checks().items() if only is None or name in only}
        with concurrent.futures.ThreadPoolExecutor(workers) as pool:
            return dict(zip(chosen, pool.map(one, chosen.values())))


# ---------------------------------------------------------------------------
# site: the web sites of the lab, and try-server
# ---------------------------------------------------------------------------


class Www:
    """``www``: the pages of part 1 and the trail."""

    def __init__(self, plan):
        self.plan = plan

    def handle(self, request):
        plan, method, path = self.plan, request.method, request.path
        trail = plan["trail"]
        if path == trail["start"]:
            return 302, {"Location": trail["door"]}, "302: not here\n"
        if path == trail["door"]:
            if method != "POST":
                return 405, {"Allow": "POST"}, "405: not this way\n"
            if request.media_type != JSON or not isinstance(request.json, dict):
                return 415, {"Accept": JSON}, "415: I cannot read this\n"
            return 201, {"Location": trail["room"], trail["header"]: trail["words"][0]}, "201: something is there now\n"
        if path == trail["room"]:
            wanted = [part.partition(";")[0].strip() for part in (request.get("Accept") or "*/*").split(",")]
            if trail["type"] not in wanted:
                return 406, {}, f"406: this exists only as {trail['type']}\n"
            return 200, {"Content-Type": trail["type"]}, f"word;{trail['words'][1]}\n".encode()
        if path == plan["page"]["path"]:
            if request.query != plan["page"]["fields"]:
                return 404, {}, f"404: nothing for {json.dumps(request.query, ensure_ascii=False)}\n"
            return 200, {}, "The page about " + ", ".join(f"{k} = {v}" for k, v in request.query.items()) + "\n"
        if path == plan["form"]["path"]:
            if method != "POST":
                return 405, {"Allow": "POST"}, "405: this address takes a form\n"
            if request.media_type != FORM:
                return 415, {"Accept": FORM}, "415: this is not the body of a form\n"
            return 200, {}, "Received:\n" + "".join(f"  {k} = {v}\n" for k, v in request.form.items())
        if path == plan["two"]["head"]:
            return 200, {"Content-Type": "image/jpeg"}, b"\xff\xd8\xff" + bytes(20000)
        if path in ("/", plan["two"]["get"]):
            return 200, {}, f"{plan['domain']}: {path}\nopen from 9:00 to 17:00\n"
        return 404, {}, f"404: nothing at {path}\n"


class News:
    """``news``: a report for ``fresh.sh``, a list and orders for the clients of part 6, the hook of ``notify.py``."""

    def __init__(self, plan):
        self.plan, self.report, self.hook = plan, Report(plan), Hook(plan)
        self.records, self.orders = {}, Orders(plan, ["lost", "down", None] * 300)

    def handle(self, request):
        path = request.path
        if path == "/report":
            return self.report.handle(request)
        if path == "/report/change" and request.method == "POST":
            self.report.change()
            return 200, {}, "another report\n"
        if path == "/report/break" and request.method == "POST":
            self.report.broken = 1
            return 200, {}, "the next request gets an error\n"
        if path in ("/records", "/records/gone"):
            if not request.query or request.client not in self.records:     # a new run: the same troubles again
                self.records[request.client] = Records(self.plan, {1: ["busy"], 2: ["down", "cut"]})
            return self.records[request.client].handle(request)
        if path == "/records/down":
            return 503, {}, {"error": "back in a moment"}
        if path == "/orders":
            return self.orders.handle(request)
        if path.startswith("/hooks/"):
            return self.hook.handle(request)
        return 404, {}, f"404: nothing at {path}\n"


def play_scenes(plan, connection, request):
    """``GET /KIND/PORT``: the scenes of that kind played to the caller, told as they go."""
    found = re.fullmatch(r"/([a-z]+)/([0-9]{1,5})", request.path)
    if not found or found[1] not in SCENES:
        connection.sendall(message(request, 404, {}, "no such kind\n"))
        return
    connection.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: {TEXT}\r\nConnection: close\r\n\r\n".encode())

    def tell(text):
        connection.sendall(f"{text}\n".encode())

    target = Target(request.client, int(found[2]), lambda text: tell(f"   {text}"))
    try:
        socket.create_connection((target.host, target.port), timeout=WAIT).close()
    except (OSError, OverflowError) as error:
        tell(f"nothing listens on port {target.port} of your machine ({error}): start your program first, in another "
             "terminal")
        return
    for play in SCENES[found[1]]:
        tell(f"\n-- {' '.join(play.__doc__.split())}")
        play(target, plan)


def site(plan, port=80, control=CONTROL_PORT, state="/var/lib/webprog"):
    """Runs the web sites until it is killed."""
    os.makedirs(state, exist_ok=True)
    name, domain = plan["theme"]["name"], plan["domain"]
    sites = {f"www.{domain}": Www(plan), f"news.{domain}": News(plan),
             f"api.{domain}": Collection(name, plan["api"]["items"], f"{state}/api.json"),
             f"depot.{domain}": Collection(name, sync_lists({**plan, "seed": plan["seed"] + 50})[1])}

    def handle(request):
        host = (request.get("Host") or "").partition(":")[0].lower()
        if host not in sites:
            return 421, {}, f"421: no site called {host!r} here, only {', '.join(sorted(sites))}\n"
        return sites[host].handle(request)

    def direct(connection, address):
        connection.settimeout(120)
        with connection.makefile("rb") as stream:
            if (request := read_request(stream)) and not request.problem:
                request.client = address[0]
                play_scenes(plan, connection, request)

    listeners = [Listener(WebServer(handle, keep=False).talk, "", port), Listener(direct, "", control)]
    print("listening", *(listener.port for listener in listeners), flush=True)
    threading.Event().wait()


def main(argv):
    if len(argv) not in (3, 4) or argv[1] not in ("judge", "site"):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[2]) as file:
        plan = json.load(file)
    if argv[1] == "site":
        site(plan)
        return 0
    started = time.monotonic()
    facts = Judge(plan, argv[3]).run()
    facts["seconds"] = round(time.monotonic() - started, 1)
    print(json.dumps(facts, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
