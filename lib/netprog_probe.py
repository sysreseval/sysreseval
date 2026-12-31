#!/usr/bin/env python3
"""The partner of the programs of the sockets lab (``lab/sre/_DRAFT_misc/sockets.py``).

Usage: netprog_probe.py judge PLAN DIRECTORY   (the evaluation: runs the programs of DIRECTORY, prints facts)
       netprog_probe.py hub PLAN               (the machine ``hub`` of the lab: servers for the students' clients, and
                                                the difficult clients of ``try-server``, asked for over HTTP)

``PLAN`` is a JSON file written by the lab (``netprog.make_plan()``): the words, ports and delays of the project.

**judge** starts each program of a student under an unprivileged account, once per check, on a port of its own, and is
its partner: a client that is slow, cuts its messages or leaves in the middle; a server that sends its answer in pieces
or loses datagrams.  A program that dies in one check is started again for the next one: a mistake costs what it
concerns.  It prints one JSON object of facts, ``{check: facts}``: what was received, how the program ended.  **Never a
verdict**: ``netprog.Report`` draws it.

**hub** plays the same scenes against the server a student has started, and tells what happened in words.

Python's standard library only.  Runs on Linux; also on macOS for the tests of the repository.
"""
import concurrent.futures
import contextlib
import functools
import hashlib
import http.server
import json
import os
import random
import re
import resource
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

WAIT = 3.0                                      # seconds: what a program has to answer in, on a busy host too
START = 5.0                                     # a server has to listen
KEPT = 1500                                     # characters kept of what a program prints
ACCOUNT = "runner"                              # the programs run under it, when it exists and the tool is root
RESET = struct.pack("ii", 1, 0)                 # SO_LINGER: close() sends a reset
CROWD, MANY = 40, 200                           # clients of the room, of the server with one thread
LINE = 900                                      # characters of a long message of the room


# ---------------------------------------------------------------------------
# what the programs have to answer: also read by netprog.py and by the lab
# ---------------------------------------------------------------------------


def calc_answer(plan, line):
    """What ``calc.py`` answers to a line."""
    p, words = plan["calc"], line.split()
    with contextlib.suppress(KeyError, ValueError, IndexError):
        name = {word: name for name, word in p["words"].items()}[words[0]]
        a, b = int(words[1]), int(words[2])
        return f"{p['reply']} {dict(add=a + b, sub=a - b, mul=a * b, max=max(a, b), min=min(a, b))[name]}"
    return f"{p['reply']} ?"


def frame(plan, kind, payload=b"", size=None):
    """One message of ``digest.py``: the header, then the payload; *size*: another size than the real one."""
    p = plan["digest"]
    values = {"kind": p[kind], "size": len(payload) if size is None else size}
    return struct.pack(p["layout"], *(values[name] for name in p["fields"])) + payload


def digest_payloads(plan):
    """The payloads of the checks of ``digest.py``: ``{check: [bytes, ...]}``."""
    draw, limit = random.Random(plan["seed"]), plan["digest"]["limit"]
    word = lambda size: bytes(draw.choice(b"abcdefghijkmnopqrstuvwxyz ") for _ in range(size))  # noqa: E731
    return {"one": [word(40)], "cut": [word(300)], "together": [word(20), word(31), word(12), word(200)],
            "sizes": [b"", bytes(range(256)) + b"\r\n\0\n", draw.randbytes(limit - 100)], "left": [word(50)],
            "limit": [word(30)]}


def digest_of(plan, payload):
    return hashlib.new(plan["digest"]["hash"], payload).digest()


def loop_answer(line):
    """What ``loop.py`` answers to ``3 word``: the word three times."""
    number, _, word = line.partition(" ")
    return " ".join([word] * int(number)) if number.isdigit() else "?"


def tls_answer(plan, line):
    return f"{plan['tls']['reply']} {line[::-1]}"


def sensor_answer(plan, text):
    """What ``sensors.py`` answers to ``name value value ...``."""
    name, *values = text.split()
    return f"{name} {len(values)} {sum(int(value) for value in values)}"


def documents(plan):
    """The documents of the evaluation: ``{name: bytes}``; line ends of two kinds, null bytes, no text encoding."""
    draw = random.Random(plan["seed"] + 1)
    p = plan["fetch"]
    text = "".join(f"{draw.choice(('north', 'south', 'east', 'west'))} {draw.random():.4f}\r\n" for _ in range(400))
    return {"map.bin": text.encode() + b"\0\xff\xfe\n" + p["no"].encode() + b" 12\n" + draw.randbytes(9000) + b"\n"}


def upload_files(plan):
    """The files of the checks of ``upload.py``: ``{name: bytes}``."""
    draw = random.Random(plan["seed"] + 2)
    return {"notes.txt": b"one\r\ntwo\r\nthree\r\n" * 40, "photo.bin": draw.randbytes(5_000_000), "empty": b""}


# ---------------------------------------------------------------------------
# talking to a server
# ---------------------------------------------------------------------------


class Target:
    """Where the server to talk to is, for the clients of one scene.  *tell*: called with each thing that happens
    (``try-server``).  A silence of a whole ``WAIT`` where something had to come decides the scene: the clients are
    less patient for the rest of it (a server that never answers would last many times ``WAIT``)."""

    def __init__(self, host, port, tell=None):
        self.host, self.port, self.tell, self.patient = host, port, tell or (lambda text: None), True

    def peer(self, name="client", **options):
        return Peer(self, name, **options)


def shown(data):
    """Bytes as a student reads them, not too long."""
    text = data if isinstance(data, str) else data.decode("utf-8", "backslashreplace")
    text = text.replace("\r", "\\r").replace("\n", "\\n").replace("\0", "\\x00")
    return f"'{text}'" if len(text) <= 70 else f"'{text[:50]}...' ({len(data)} bytes)"


class Peer:
    """One TCP client.  Nothing here raises: a refused connection is a client that receives nothing."""

    def __init__(self, target, name="client", rcvbuf=None, wait=WAIT, context=None, server_name=None):
        self.target, self.name, self.tell, self.wait, self.kept, self.over = target, name, target.tell, wait, b"", False
        self.socket = socket.socket()
        self.socket.settimeout(wait)
        self.error = None
        try:
            if rcvbuf:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
            self.socket.connect((target.host, target.port))
            self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if context:
                self.socket = context.wrap_socket(self.socket, server_hostname=server_name)
        except OSError as error:
            self.error, self.over = type(error).__name__, True
            self.say(f"cannot connect to {target.host} port {target.port} ({error})")
            self.tell = lambda text: None       # nothing more to tell of a client that is not there

    def say(self, text):
        self.tell(f"{self.name}: {text}")

    def _ended(self):
        return f"the connection broke ({self.error})" if self.error else "the server closed the connection"

    def send(self, data, quiet=False):
        """Sends bytes, or a line given as a string."""
        data = data.encode() + b"\n" if isinstance(data, str) else data
        if self.over and self.error:
            return False
        try:
            self.socket.sendall(data)
        except OSError as error:
            self.say(f"cannot send ({error})")
            return False
        if not quiet:
            self.say(f"sent {shown(data)}")
        return True

    def _patience(self):
        return self.wait if self.target.patient else min(self.wait, 0.5)

    def _more(self, end):
        """Receives once before the time *end*: whether something came."""
        if self.over:
            return False
        try:
            self.socket.settimeout(max(0.01, end - time.monotonic()))
            data = self.socket.recv(1 << 20)
        except TimeoutError:
            return False
        except OSError as error:
            self.over, self.error = True, type(error).__name__
            return False
        self.kept += data
        self.over = not data
        return bool(data)

    def read(self, size, wait=None):
        """The next *size* bytes, less when the server closes or says nothing more."""
        end = time.monotonic() + (wait or self._patience())
        while len(self.kept) < size and self._more(end):
            pass
        if len(self.kept) < size and not wait and not self.over:
            self.target.patient = False
        data, self.kept = self.kept[:size], self.kept[size:]
        return data

    def line(self, wait=None, quiet=False):
        """The next line, without its end; None when there is none."""
        seconds = wait or self._patience()
        end = time.monotonic() + seconds
        while b"\n" not in self.kept and self._more(end):
            pass
        if b"\n" not in self.kept:
            if not quiet:
                rest = f", only {shown(self.kept)} without the end of the line" if self.kept else ""
                self.say((self._ended() if self.over else f"nothing received for {seconds:.2g} s") + rest)
            if not wait and not self.over:
                self.target.patient = False
            return None
        line, self.kept = self.kept.split(b"\n", 1)
        if not quiet:
            self.say(f"received {shown(line)}")
        return line.decode("utf-8", "backslashreplace").rstrip("\r")

    def everything(self, wait=None):
        """All the bytes until the server closes, and whether it closed."""
        seconds = wait or self._patience()
        end = time.monotonic() + seconds
        while self._more(end):
            pass
        data, self.kept = self.kept, b""
        silence = f"and nothing more for {seconds:.2g} s: the connection is open"
        self.say(f"received {shown(data)}, " + (f"then {self._ended()}" if self.over else silence))
        return data, self.over and self.error is None

    def ask(self, line):
        self.send(line)
        return self.line()

    def close(self, reset=False):
        with contextlib.suppress(OSError):
            if reset:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, RESET)
            self.socket.close()
        self.over = True
        if not self.error:
            self.say("leaves with a reset" if reset else "leaves")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        with contextlib.suppress(OSError):
            self.socket.close()


@functools.cache
def buffered(rcvbuf=4096):
    """How many bytes a server can send to a client that never reads (*rcvbuf*: its receive buffer) before it is
    blocked: measured here, since it depends on the settings of the machine."""
    with socket.create_server(("127.0.0.1", 0)) as listener, socket.socket() as client:
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        client.connect(listener.getsockname())
        server, _ = listener.accept()
        with server:
            server.setblocking(False)
            sent = quiet = 0
            while quiet < 6:
                try:
                    sent, quiet = sent + server.send(b"x" * LINE), 0
                except BlockingIOError:
                    quiet += 1
                    time.sleep(0.02)
    return sent


# ---------------------------------------------------------------------------
# the scenes played to a server: (target, plan) -> facts
# ---------------------------------------------------------------------------


def _lines(plan, number, shift=0):
    """Lines for ``calc.py``, not the same from one scene to the next."""
    draw = random.Random(plan["seed"] + shift)
    words = list(plan["calc"]["words"].values())
    return [f"{draw.choice(words)} {draw.randint(2, 99)} {draw.randint(2, 99)}" for _ in range(number)]


def calc_basic(target, plan):
    """A client asks three times, then leaves."""
    lines = _lines(plan, 3)
    with target.peer("client") as peer:
        return {"asked": lines, "got": [peer.ask(line) for line in lines]}


def calc_next(target, plan):
    """A second client arrives while the first one is there; the first one leaves."""
    lines = _lines(plan, 3, 1)
    with target.peer("first") as first, target.peer("second") as second:
        got = [first.ask(lines[0])]
        second.send(lines[1])
        first.close()
        got.append(second.line())
        second.close()
    with target.peer("third") as third:
        got.append(third.ask(lines[2]))
    return {"asked": lines, "got": got}


def calc_reset(target, plan):
    """Clients that leave badly: with a reset, or without a word.  Then an ordinary one."""
    lines = _lines(plan, 3, 2)
    with target.peer("brutal") as brutal:
        brutal.send(lines[0])
        brutal.close(reset=True)
    with target.peer("mute") as mute:
        mute.close()
    with target.peer("polite") as polite:
        first = polite.ask(lines[1])
        polite.close(reset=True)
    time.sleep(0.1)
    with target.peer("ordinary") as peer:
        return {"asked": lines[1:], "got": [first, peer.ask(lines[2])]}


class Member(Peer):
    """Somebody in the room."""

    def __init__(self, target, name, joined=(), **options):
        super().__init__(target, name, **options)
        self.send(name)
        for other in joined:                    # the arrival is announced to the others: it is over
            other.until(lambda line: name in line)

    def until(self, wanted, wait=None, quiet=False):
        """The lines received up to one that is *wanted*: the last one is None when it did not come."""
        lines, end = [], time.monotonic() + (wait or self._patience())
        while True:
            lines.append(self.line(max(0.01, end - time.monotonic()), quiet=quiet))
            if lines[-1] is None and not wait and not self.over:
                self.target.patient = False
            if lines[-1] is None or wanted(lines[-1]):
                return lines


def _people(target, first, second, *names):
    """Members who came one after the other, all of them in the room."""
    members = [Member(target, first)]
    time.sleep(0.3)                             # nobody is there to tell that the first one is in...
    members.append(Member(target, second))
    end, met = time.monotonic() + members[0].wait, False
    while not met and time.monotonic() < end:   # ...a slow server may have taken the second one before the first
        for member, other in (members, reversed(members)):
            line = member.line(0.05, quiet=True)
            if line is not None:
                member.say(f"received {shown(line)}")
                met = met or other.name in line
    target.patient = target.patient and met
    for name in names:
        members.append(Member(target, name, members))
    return members


def _marks(plan):
    return lambda line: line.startswith(plan["room"]["mark"] + " ")


def _said(member, plan, wait=None, quiet=False):
    """The next line that is not an announcement."""
    return member.until(lambda line: not _marks(plan)(line), wait, quiet)[-1]


def room_relay(target, plan):
    """Three people talk: each message goes to the two others."""
    ana, bob, cleo = _people(target, "ana", "bob", "cleo")
    with ana, bob, cleo:
        ana.send("good morning")
        got = {"bob": [_said(bob, plan)], "cleo": [_said(cleo, plan)]}
        bob.send("hello ana")
        got["cleo"].append(_said(cleo, plan))
        got["ana"] = [_said(ana, plan)]         # its own message would come first
    return {"got": got}


def room_silent(target, plan):
    """Somebody connects and never says who they are.  Two others come and talk."""
    with target.peer("silent"):
        time.sleep(0.2)
        ana, bob = _people(target, "ana", "bob")
        with ana, bob:
            ana.send("is anybody here?")
            return {"got": _said(bob, plan)}


def room_moves(target, plan):
    """People arrive and leave, one of them with a reset.  The others are told, and go on."""
    ana, bob = _people(target, "ana", "bob")
    with ana, bob:
        cleo = Member(target, "cleo")
        came = ana.until(lambda line: "cleo" in line)[-1]
        bob.until(lambda line: "cleo" in line)
        cleo.close()
        left = [member.until(lambda line: "cleo" in line)[-1] for member in (ana, bob)]
        bob.close(reset=True)
        left.append(ana.until(lambda line: "bob" in line)[-1])
        dan = Member(target, "dan", [ana])
        with dan:
            ana.send("who is left?")
            return {"came": came, "left": left, "after": _said(dan, plan)}


def room_crowd(target, plan):
    """Forty people."""
    quiet = Target(target.host, target.port)
    first = Member(quiet, "p0")
    time.sleep(0.3)
    others = [Member(quiet, f"p{number}") for number in range(1, CROWD)]
    end = time.monotonic() + 2 * WAIT
    came, line = 0, ""
    while came < CROWD - 1 and line is not None:
        line = first.line(max(0.01, end - time.monotonic()), quiet=True)
        came += line is not None
    first.send("hello everybody", quiet=True)
    wanted = plan["room"]["says"].format(name="p0", text="hello everybody")
    end = time.monotonic() + WAIT
    got = sum(_said(member, plan, max(0.05, end - time.monotonic()), True) == wanted for member in others)
    for member in (first, *others):
        member.close()
    target.tell(f"{CROWD} people are there; one of them speaks: {got} of the {CROWD - 1} others receive it")
    return {"received": got}


def room_stuck(target, plan):
    """One member never reads what it is sent.  Two others talk for a long time."""
    ana, bob = _people(target, "ana", "bob")
    stuck = Member(target, "stuck", [ana, bob], rcvbuf=4096)
    number = buffered() * 13 // 10 // LINE + 20
    received, slowest, text = 0, 0.0, "x" * (LINE - 20)
    with ana, bob, stuck:
        for number_sent in range(1, number + 1):
            start = time.monotonic()
            wanted = plan["room"]["says"].format(name="ana", text=f"{number_sent} {text}")
            ana.send(f"{number_sent} {text}", quiet=True)
            if bob.until(lambda line: line == wanted, quiet=True)[-1] is None:
                break
            received, slowest = received + 1, max(slowest, time.monotonic() - start)
    target.tell(f"ana says {number} long messages, 'stuck' reads none of them: bob receives {received} of them, "
                f"the slowest after {slowest:.1f} s")
    return {"sent": number, "received": received, "slowest": round(slowest, 2)}


def _frames(peer, plan, number, quiet=False):
    """The next messages of ``digest.py``: ``[[kind, payload in hexadecimal], ...]``."""
    p, found = plan["digest"], []
    size = struct.calcsize(p["layout"])
    for _ in range(number):
        header = peer.read(size)
        if len(header) < size:
            peer.say(f"received {len(header)} bytes where a header of {size} was expected")
            break
        values = dict(zip(p["fields"], struct.unpack(p["layout"], header)))
        payload = peer.read(min(values["size"], 4096)) if values["size"] else b""
        found.append([values["kind"], payload.hex()])
        peer.say(f"received kind {values['kind']}, size {values['size']}, payload {payload.hex()[:40]}")
    return found


def _digest(target, plan, name, *sendings, number=1, pause=0.12):
    """A client that sends pieces: the answers."""
    with target.peer(name) as peer:
        for index, piece in enumerate(sendings):
            if index:
                time.sleep(pause)
            peer.send(piece, quiet=True)
            peer.say(f"sent {len(piece)} bytes: {piece[:16].hex(' ')}{' ...' if len(piece) > 16 else ''}")
        return _frames(peer, plan, number)


def digest_one(target, plan):
    """One message."""
    return {"got": _digest(target, plan, "client", frame(plan, "ask", digest_payloads(plan)["one"][0]))}


def digest_cut(target, plan):
    """One message in small pieces: the header is cut, the payload too."""
    data = frame(plan, "ask", digest_payloads(plan)["cut"][0])
    size = struct.calcsize(plan["digest"]["layout"])
    pieces = [data[:1], data[1:size - 1], data[size - 1:size + 40], data[size + 40:-1], data[-1:]]
    return {"got": _digest(target, plan, "slow", *pieces)}


def digest_together(target, plan):
    """Four messages in one sending."""
    data = b"".join(frame(plan, "ask", payload) for payload in digest_payloads(plan)["together"])
    return {"got": _digest(target, plan, "hurried", data, number=4)}


def digest_sizes(target, plan):
    """An empty message, one with every byte, a large one: three clients."""
    return {"got": [found for name, payload in zip(("empty", "binary", "large"), digest_payloads(plan)["sizes"])
                    for found in _digest(target, plan, name, frame(plan, "ask", payload)) or [None]]}


def digest_left(target, plan):
    """Two clients leave in the middle of a message.  Then an ordinary one."""
    data = frame(plan, "ask", digest_payloads(plan)["left"][0])
    for name, size, reset in (("gone", len(data) - 10, False), ("gone too", 2, True)):
        with target.peer(name) as peer:
            peer.send(data[:size])
            time.sleep(0.1)
            peer.close(reset=reset)
    return {"got": _digest(target, plan, "ordinary", data)}


def digest_limit(target, plan):
    """A header that announces more than the limit, and nothing after it.  Then an ordinary client."""
    announced = plan["digest"]["limit"] * 7
    with target.peer("greedy") as peer:
        header = frame(plan, "ask", size=announced)
        peer.send(header, quiet=True)
        peer.say(f"sent a header that announces {announced} bytes")
        found = _frames(peer, plan, 1)
        closed = not peer.read(1) and peer.over
        peer.say("the server closed the connection" if closed else "the connection is still open")
    return {"got": found, "closed": closed,
            "after": _digest(target, plan, "ordinary", frame(plan, "ask", digest_payloads(plan)["limit"][0]))}


class Customer:
    """A UDP client of ``stock.py``."""

    def __init__(self, target, plan, name="client"):
        self.address, self.plan = (target.host, target.port), plan
        self.say = lambda text: target.tell(f"{name}: {text}")
        self.socket = socket.socket(type=socket.SOCK_DGRAM)
        self.socket.settimeout(WAIT)

    def ask(self, number, item):
        """What the server answers to one request: the text after the number, None when nothing (right) came."""
        request = f"{number} {self.plan['udp']['verb']} {item}"
        try:
            self.socket.sendto(request.encode(), self.address)
            self.say(f"sent '{request}'")
            answer = self.socket.recvfrom(2048)[0].decode("utf-8", "backslashreplace")
        except OSError as error:
            self.say(f"nothing received ({error})")
            return None
        self.say(f"received {shown(answer)}")
        head, _, value = answer.strip().partition(" ")
        return value if head == str(number) else None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.socket.close()


def stock_basic(target, plan):
    """A client takes the same thing twice (two requests), then something that does not exist."""
    draw = random.Random(plan["seed"] + 4)
    item = draw.choice(sorted(plan["udp"]["stock"]))
    with Customer(target, plan) as client:
        return {"got": [client.ask(number, name) for number, name in ((101, item), (102, item), (103, "unicorn"))]}


def stock_once(target, plan):
    """A request comes again: at once, then after another one."""
    item = random.Random(plan["seed"] + 5).choice(sorted(plan["udp"]["stock"]))
    with Customer(target, plan) as client:
        return {"got": [client.ask(number, item) for number in (201, 201, 202, 201, 203)]}


def stock_two(target, plan):
    """Two clients use the same number."""
    item = random.Random(plan["seed"] + 6).choice(sorted(plan["udp"]["stock"]))
    with Customer(target, plan, "first") as first, Customer(target, plan, "second") as second:
        return {"got": [first.ask(301, item), second.ask(301, item)]}


def loop_crowd(target, plan, look=lambda: None):
    """Two hundred clients at the same time."""  # look: called while they are all there
    quiet = Target(target.host, target.port)
    peers = [quiet.peer(f"c{number}") for number in range(MANY)]
    for number, peer in enumerate(peers):
        peer.send(f"2 w{number}", quiet=True)
    end = time.monotonic() + 2 * WAIT
    got = sum(peer.line(max(0.05, end - time.monotonic()), quiet=True) == f"w{number} w{number}"
              for number, peer in enumerate(peers))
    seen = look()
    for peer in peers:
        peer.close()
    target.tell(f"{MANY} clients are connected and send one line each: {got} of them receive their answer")
    return {"answered": got, "process": seen}


def loop_cut(target, plan):
    """A line in two pieces; another client is served in between."""
    with target.peer("slow") as slow, target.peer("other") as other:
        slow.send(b"3 pea")
        between = other.ask("2 plum")
        time.sleep(0.1)
        slow.send(b"ch\n2 fig\n")
        return {"got": [slow.line(), slow.line()], "between": between}


def loop_lazy(target, plan):
    """A client asks for a very long answer and does not read it.  Others are served; then it reads."""
    number = buffered() * 2 // 1000 + 200
    word = "z" * 999
    with target.peer("lazy", rcvbuf=4096) as lazy:
        lazy.send(f"{number} {word}")
        time.sleep(0.3)
        others = []
        for name in ("second", "third"):
            with target.peer(name) as peer:
                others.append(peer.ask("2 kiwi"))
        start = time.monotonic()
        line = lazy.line(2 * WAIT, quiet=True)
        lazy.say(f"reads at last: {len(line or '')} characters of {number * 1000 - 1}")
    return {"others": others, "expected": number * 1000 - 1, "received": len(line or ""),
            "right": line == " ".join([word] * number), "seconds": round(time.monotonic() - start, 1)}


def _context(plan, name):
    """A client context that trusts the authority *name*."""
    return ssl.create_default_context(cadata=plan["tls"]["authorities"][name])


def tls_basic(target, plan, authority="judge", server_name="localhost"):
    """A client over TLS, which checks the certificate."""
    with target.peer("client", context=_context(plan, authority), server_name=server_name) as peer:
        text = "over a safe line"
        return {"asked": text, "got": peer.ask(text), "error": peer.error}


def tls_failed(target, plan, authority="judge", server_name="localhost"):
    """Clients whose TLS session does not begin: no TLS at all, one that leaves, one that refuses the certificate.
    Then an ordinary one."""
    with target.peer("plain") as peer:
        peer.send("hello?")
        peer.everything(0.5)
    with target.peer("gone") as peer:
        peer.close(reset=True)
    with target.peer("distrustful", context=ssl.create_default_context(), server_name=server_name):
        pass
    return tls_basic(target, plan, authority, server_name)


def status_scene(target, plan):
    """Two monitoring clients, one after the other: they send nothing and read until the end."""
    found = []
    for name in ("first", "second"):
        with target.peer(name) as peer:
            data, closed = peer.everything()
            found.append({"text": data.decode("utf-8", "replace")[:300], "closed": closed})
    return {"got": found}


def sensors_scene(target, plan):
    """Three sensors: a short message, a long one, then the first one again."""
    draw = random.Random(plan["seed"] + 8)
    texts = [" ".join([name, *(str(draw.randint(100, 999)) for _ in range(number))])
             for name, number in (("roof", 3), ("cellar", 200), ("roof", 5))]
    sockets = [socket.socket(type=socket.SOCK_DGRAM) for _ in range(2)]
    got = []
    for index, text in enumerate(texts):
        sender, name = sockets[index % 2], ("roof", "cellar")[index % 2]
        sender.settimeout(WAIT)
        try:
            sender.sendto(text.encode(), (target.host, target.port))
            target.tell(f"{name}: sent {shown(text)}")
            got.append(sender.recvfrom(2048)[0].decode("utf-8", "backslashreplace").strip())
            target.tell(f"{name}: received {shown(got[-1])}")
        except OSError as error:
            got.append(None)
            target.tell(f"{name}: nothing received ({error})")
    for sender in sockets:
        sender.close()
    return {"asked": texts, "got": got}


def report_scene(target, plan):
    """A client asks for a report and reads it to the end."""
    with target.peer("client", wait=WAIT + plan["service"]["seconds"]) as peer:
        here = peer.socket.getsockname() if not peer.error else ("", 0)
        peer.send("evaluation")
        data, closed = peer.everything()
        return {"text": data.decode("utf-8", "replace")[:600], "closed": closed, "address": here[0], "port": here[1]}


def report_text(plan, name="evaluation"):
    """What the given program of the service sends."""
    lines = plan["service"]["lines"]
    return "".join(f"{name} {number}/{lines}\n" for number in range(1, lines + 1))


def activation_scene(target, plan):
    """A client connects and reads one line: the program may not be running yet."""
    with target.peer("client", wait=2 * WAIT) as peer:
        return {"got": peer.line()}


# what try-server plays: {kind: scenes}
SCENES = {
    "calc": (calc_basic, calc_next, calc_reset), "room": (room_relay, room_silent, room_moves, room_crowd, room_stuck),
    "digest": (digest_one, digest_cut, digest_together, digest_sizes, digest_left, digest_limit),
    "stock": (stock_basic, stock_once, stock_two), "loop": (loop_crowd, loop_cut, loop_lazy),
    "tls": (tls_basic, tls_failed), "status": (status_scene,), "sensors": (sensors_scene,),
    "service": (report_scene,), "activation": (activation_scene,),
}


# ---------------------------------------------------------------------------
# servers for the clients of the students
# ---------------------------------------------------------------------------


class Listener:
    """A TCP server that runs *talk(connection, address)* in a thread per client."""

    def __init__(self, talk, host="127.0.0.1", port=0):
        self.talk, self.socket = talk, socket.create_server((host, port), backlog=64)
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                connection, address = self.socket.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(connection, address), daemon=True).start()

    def _one(self, connection, address):
        with contextlib.suppress(OSError), connection:
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.talk(connection, address)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        with contextlib.suppress(OSError):
            self.socket.shutdown(socket.SHUT_RDWR)
        self.socket.close()


def first_line(connection, wait=10):
    """The request of a client: its first line, what came of it when the end is missing."""
    connection.settimeout(wait)
    data = b""
    with contextlib.suppress(OSError):
        while b"\n" not in data and len(data) < 4096:
            piece = connection.recv(4096)
            if not piece:
                break
            data += piece
    return data


def until_gone(connection, wait):
    """Waits until the client leaves."""
    connection.settimeout(wait)
    with contextlib.suppress(OSError):
        while connection.recv(4096):
            pass


def in_pieces(connection, pieces, pause):
    for index, piece in enumerate(pieces):
        if index:
            time.sleep(pause)
        connection.sendall(piece)


class Documents:
    """The document server.  ``modes``: ``{name: "whole" | "cut" | "gone" | "mute"}``, what happens to that document;
    another name is refused.  Notes the requests it received."""

    def __init__(self, plan, files, modes, pause=0.45, stay=20.0):
        self.p, self.files, self.modes, self.pause, self.stay = plan["fetch"], files, modes, pause, stay
        self.requests = []

    def talk(self, connection, _address):
        request = first_line(connection)
        self.requests.append(request.decode("utf-8", "backslashreplace"))
        p, words = self.p, request.decode("utf-8", "replace").split()
        if words[:1] == [p["list"]]:
            data = "".join(f"{name}\n" for name in self.modes).encode()
            in_pieces(connection, [data[:5], data[5:-4], data[-4:]], self.pause / 2)
            return                              # the end of the list is the end of the connection
        name = words[1] if len(words) == 2 and words[0] == p["get"] else None
        mode = self.modes.get(name, "refused")
        if mode == "mute":
            until_gone(connection, self.stay)
        elif mode == "refused":
            connection.sendall(f"{p['no']} {p['reason']}\n".encode())
            until_gone(connection, self.stay)
        elif mode != "gone":
            data = f"{p['ok']} {len(self.files[name])}\n".encode() + self.files[name]
            size, head = len(data), data.index(b"\n") + 1
            if mode == "cut":                   # its first line comes whole: another check cuts it
                in_pieces(connection, [data[:head + 100], data[head + 100:size // 2]], 0.1)
                return
            cuts = [0, 3, head + 100, size // 3, size // 2, size - 700, size - 1, size]
            in_pieces(connection, [data[a:b] for a, b in zip(cuts, cuts[1:])], self.pause)
            until_gone(connection, self.stay)


def receive_upload(connection, wait=8.0):
    """The bytes of an ``upload.py``, and whether their end was told.  It begins to read late: what fits in the buffers
    of the kernel is less than a large file."""
    time.sleep(0.4)
    connection.settimeout(wait)
    digest, size = hashlib.sha256(), 0
    try:
        while data := connection.recv(1 << 18):
            digest.update(data)
            size += len(data)
    except OSError:
        return size, digest.hexdigest(), False
    with contextlib.suppress(OSError):
        connection.sendall(f"received {size}\n".encode())
    return size, digest.hexdigest(), True


class Clerk:
    """A UDP server for ``ask.py``.  *rule(count, number, item, reply)* decides for each datagram; ``reply(text)``
    answers, ``reply(text, other=True)`` from another port.  Notes what it received: ``[seconds, port, text]``."""

    def __init__(self, plan, rule, host="127.0.0.1", port=0):
        self.plan, self.rule, self.seen, self.counts = plan, rule, [], {}
        self.socket, self.other = (socket.socket(type=socket.SOCK_DGRAM) for _ in range(2))
        self.socket.bind((host, port))
        self.other.bind((host, 0))
        self.port, self.start = self.socket.getsockname()[1], time.monotonic()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                data, address = self.socket.recvfrom(2048)
            except OSError:
                return
            if len(self.seen) < 100:
                self.seen.append([round(time.monotonic() - self.start, 2), address[1],
                                  data.decode("utf-8", "backslashreplace")])
            words = data.decode("utf-8", "replace").split()
            if len(words) != 3 or words[1] != self.plan["udp"]["verb"]:
                continue

            def reply(text, other=False, address=address):
                with contextlib.suppress(OSError):
                    (self.other if other else self.socket).sendto(text.encode(), address)

            key = (address, words[0])
            self.counts[key] = self.counts.get(key, 0) + 1
            if len(self.counts) > 1000:
                self.counts.clear()
            self.rule(self.counts[key], words[0], words[2], reply)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.socket.close()
        self.other.close()


# ---------------------------------------------------------------------------
# judge: the programs of the student
# ---------------------------------------------------------------------------


def listening(port, udp=False):
    """Whether a program listens on this port of this machine; looked up, so that the server sees no client."""
    if os.path.isdir("/proc/net"):
        for name in (("udp", "udp6") if udp else ("tcp", "tcp6")):
            with contextlib.suppress(OSError), open(f"/proc/net/{name}") as table:
                for line in table.readlines()[1:]:
                    words = line.split()
                    if int(words[1].rsplit(":", 1)[1], 16) == port and words[3] == ("07" if udp else "0A"):
                        return True
        return False
    found = _lookup.read()                      # macOS: the tests
    if found is not None:
        return ("udp" if udp else "tcp", port) in found
    with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as trial:
        try:                                    # nothing to ask: the port is tried, so taken for an instant from
            trial.bind(("", port))              # the very program that is waited for
        except OSError:
            time.sleep(0.05)
            return True
    return False


def listed(text):
    """The ``(protocol, port)`` that take what comes, in what ``lsof -nP -i -FPnT`` printed: a TCP socket that
    listens, a UDP socket that is bound and has no peer."""
    found, protocol, name, state = set(), "", "", ""
    for line in [*text.splitlines(), "f"]:
        if line[:1] in ("p", "f"):              # the next socket: the one before is whole
            port = name.rpartition(":")[2]
            if port.isdigit() and "->" not in name and (protocol == "UDP" or state == "LISTEN"):
                found.add((protocol.lower(), int(port)))
            protocol = name = state = ""
        elif line[:1] == "P":
            protocol = line[1:]
        elif line[:1] == "n":
            name = line[1:]
        elif line.startswith("TST="):
            state = line[4:]
    return found


_ports = iter(random.sample(range(20000, 30000), 3000))
_ports_lock = threading.Lock()


class Lookup:
    """Who listens on this machine, asked of the system where there is no ``/proc/net``.

    To try the port instead takes it, for an instant, from the program that is about to bind it: the program is told
    that the address is in use.  One reading serves every scene that waits, and a scene takes only a reading begun
    after its question: a server just stopped is not taken for the one that starts on its port.  ``read()`` gives
    ``None`` where the command does not tell a socket of the tool itself."""

    COMMAND = ("/usr/sbin/lsof", "-nP", "-i", "-FPnT")

    def __init__(self):
        self.lock, self.works, self.begun, self.found = threading.Lock(), None, 0.0, frozenset()

    def ask(self):
        with _ports_lock:                       # as for a program; and no copy of this process is made to start it
            process = subprocess.Popen(self.COMMAND, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, close_fds=False)
        try:
            return listed(process.communicate(timeout=20)[0].decode(errors="replace"))
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()

    def read(self):
        asked = time.monotonic()
        with self.lock:
            try:
                if self.works is None:
                    with socket.socket() as ours:
                        ours.bind(("127.0.0.1", 0))
                        ours.listen()
                        self.works = ("tcp", ours.getsockname()[1]) in self.ask()
                if self.works and self.begun <= asked:
                    begun = time.monotonic()
                    self.found, self.begun = self.ask(), begun
            except (OSError, subprocess.SubprocessError):
                self.works = False
            return self.found if self.works else None


_lookup = Lookup()


def free_port():
    """A port nobody uses, outside the range of the clients."""
    with _ports_lock:
        for port in _ports:
            with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
                with contextlib.suppress(OSError):
                    tcp.bind(("", port))
                    udp.bind(("", port))
                    return port
    raise OSError("no free port")


def _account():
    """How to run a program without the rights of root."""
    if os.geteuid() == 0:
        with contextlib.suppress(ImportError, KeyError):
            import pwd
            entry = pwd.getpwnam(ACCOUNT)
            return {"user": entry.pw_uid, "group": entry.pw_gid, "extra_groups": []}
    return {}


class Program:
    """One run of a program of the student.  *interpreter*: what runs it, Python by default."""

    def __init__(self, path, *arguments, interpreter=None):
        self.out, self.err = tempfile.TemporaryFile(), tempfile.TemporaryFile()
        environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp", "LANG": "C.UTF-8",
                       "PYTHONDONTWRITEBYTECODE": "1"}
        self.start = time.monotonic()
        with _ports_lock:                       # a child holds a copy of every socket until it runs its program
            self.process = subprocess.Popen([interpreter or sys.executable, path, *map(str, arguments)],
                                            stdin=subprocess.DEVNULL, stdout=self.out, stderr=self.err,
                                            cwd=os.path.dirname(path) or ".", env=environment, start_new_session=True,
                                            **_account())
        self.pid = self.process.pid

    def ended(self, limit):
        """How it ended within *limit* seconds: ``status`` None when it did not."""
        try:
            status = self.process.wait(max(0.01, limit))
        except subprocess.TimeoutExpired:
            status = None
        return {"status": status, "seconds": round(time.monotonic() - self.start, 1), **self.printed()}

    def printed(self):
        texts = {}
        for name, file, keep in (("out", self.out, slice(None, KEPT)), ("err", self.err, slice(-KEPT, None))):
            file.seek(0)
            texts[name] = file.read()[keep].decode("utf-8", "backslashreplace")
        return texts

    def output(self):
        self.out.seek(0)
        return self.out.read()

    def threads(self):
        """The threads of the process, and the processes it started."""
        if os.path.isdir("/proc/self/task"):
            with contextlib.suppress(OSError):
                tasks = os.listdir(f"/proc/{self.pid}/task")
                children = 0
                for task in tasks:
                    with contextlib.suppress(OSError), open(f"/proc/{self.pid}/task/{task}/children") as file:
                        children += len(file.read().split())
                return [len(tasks), children]
            return None
        lines = subprocess.run(["ps", "-M", "-p", str(self.pid)], capture_output=True, text=True).stdout.splitlines()
        return [len(lines) - 1, 0]

    def stop(self):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(self.pid, signal.SIGKILL)
        self.process.wait()

    def close(self):
        self.stop()
        self.out.close()
        self.err.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class NotServing(Exception):
    """A server that did not start."""


class Judge:
    def __init__(self, plan, directory):
        self.plan, self.directory = plan, directory
        self.address = plan.get("address") or "127.0.0.1"       # of this machine on the network of the lab

    def path(self, name):
        return os.path.join(self.directory, name)

    def there(self, name):
        if not os.path.isfile(self.path(name)):
            raise NotServing(f"no file {name}")

    def program(self, name, *arguments):
        """One run of a program of the student.  The names are those of the Python programs: a tool for another language
        runs its own ones here (``netprog_c_probe.py``)."""
        self.there(name)
        return Program(self.path(name), *arguments)

    def noted(self, name, program, facts):
        """The facts of a run that ends, with what another tool has to add."""
        return facts

    @contextlib.contextmanager
    def server(self, name, *arguments, udp=False, port=None):
        """A server of the student, listening: ``(program, port)``."""
        port = port or free_port()
        with self.program(name, port, *arguments) as program:
            end = time.monotonic() + START
            while not listening(port, udp):
                if program.process.poll() is not None or time.monotonic() > end:
                    how = program.ended(0)
                    raise NotServing(f"does not listen (status {how['status']}): {how['err'][-600:]}")
                time.sleep(0.02)
            yield program, port

    def scene(self, name, play, *arguments, udp=False, host="127.0.0.1", **options):
        """One scene played to a fresh run of a server."""
        with self.server(name, *arguments, udp=udp) as (program, port):
            facts = play(Target(host, port), self.plan, **options)
            if (status := program.process.poll()) is not None:
                facts["died"] = [status, program.printed()["err"][-600:]]
            return self.noted(name, program, facts)

    def client(self, name, *arguments, limit=8.0):
        """One run of a client to its end."""
        with self.program(name, *arguments) as program:
            facts = program.ended(limit)
            facts["sha256"], facts["size"] = hashlib.sha256(program.output()).hexdigest(), len(program.output())
            return self.noted(name, program, facts)

    # -- part 1 ---------------------------------------------------------------------------------------------------

    def fetch(self, mode):
        """``fetch.py`` with one server: the end of the program and what the server was asked."""
        files = documents(self.plan)
        name = next(iter(files))
        if mode == "absent":
            return self.client("fetch.py", "127.0.0.1", free_port(), name, limit=8)
        modes = {"list": {"atlas.txt": "whole", "bridge.txt": "whole", "coast.bin": "whole", "dune.txt": "whole"},
                 "refused": {}}.get(mode, {name: mode})
        server = Documents(self.plan, files, modes)
        with Listener(server.talk) as listener:
            arguments = [] if mode == "list" else ["ghost.txt"] if mode == "refused" else [name]
            facts = self.client("fetch.py", "127.0.0.1", listener.port, *arguments, limit=8)
        return {**facts, "requests": server.requests[:5]}

    # -- part 2 ---------------------------------------------------------------------------------------------------

    def calc_restart(self):
        """``calc.py`` killed with a client connected, then started again on the same port."""
        lines = _lines(self.plan, 2, 3)
        with self.server("calc.py") as (program, port):
            client = Target("127.0.0.1", port).peer()
            got = [client.ask(lines[0])]
            program.stop()
        try:
            with self.server("calc.py", port=port) as (_program, port), Target("127.0.0.1", port).peer() as peer:
                got.append(peer.ask(lines[1]))
        except NotServing as error:
            return {"asked": lines, "got": got, "error": str(error)}
        finally:
            client.close()
        return {"asked": lines, "got": got}

    def calc_busy(self):
        """``calc.py`` on a port that another program holds."""
        port = free_port()
        with socket.socket() as other:
            other.bind(("", port))
            other.listen()
            return {**self.client("calc.py", port, limit=WAIT), "port": port}

    # -- part 5 ---------------------------------------------------------------------------------------------------

    def ask(self, mode):
        """``ask.py`` with one server: what it printed, the datagrams it sent."""
        p, item = self.plan["udp"], "lamps"
        draw = random.Random(self.plan["seed"] + 7)
        value, wrong, stranger = (str(number) for number in draw.sample(range(100, 999), 3))

        def rule(count, number, _item, reply):
            if mode == "answer" or mode == "again" and count == p["tries"]:
                reply(f"{number} {value}")
            elif mode == "foreign" and count == 1:
                other = int(number) + 1 if number.isdigit() else 1
                reply(f"{other} {wrong}")
                reply(f"{number} {stranger}", other=True)
                time.sleep(0.15)
                reply(f"{number} {value}")

        with Clerk(self.plan, rule) as clerk:
            facts = self.client("ask.py", "127.0.0.1", clerk.port, item, limit=p["tries"] * p["delay"] + 5)
            time.sleep(0.05)
            return {**facts, "item": item, "value": value, "seen": clerk.seen[:12], "count": len(clerk.seen)}

    # -- part 6 ---------------------------------------------------------------------------------------------------

    def service_stop(self, busy):
        """The program of the service: SIGTERM while a report is being sent, or while nobody is there."""
        p = self.plan["service"]
        with self.server(p["file"]) as (program, port):
            with Target("127.0.0.1", port).peer(wait=WAIT + p["seconds"]) as peer:
                peer.send("evaluation")
                text = peer.line() if busy else peer.everything()[0].decode("utf-8", "replace")
                if not busy:
                    peer.close()
                    time.sleep(0.2)
                os.kill(program.pid, signal.SIGTERM)
                sent = time.monotonic()
                if busy:
                    text = (text or "") + "\n" + peer.everything()[0].decode("utf-8", "replace")
                facts = program.ended(p["seconds"] + WAIT)
                return {**facts, "text": text[:600], "after": round(time.monotonic() - sent, 1)}

    def remote(self, play, port):
        """A scene played to a service of the machine ``prod``."""
        return play(Target(self.plan["prod"], port), self.plan) if self.plan.get("prod") else {}

    # -- part 7 ---------------------------------------------------------------------------------------------------

    def upload(self):
        """``upload.py`` with three files."""
        self.there("repair/upload.py")
        facts = {}
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o755)
            for name, data in upload_files(self.plan).items():
                path, seen = os.path.join(directory, name), []
                with open(path, "wb") as file:
                    file.write(data)
                os.chmod(path, 0o644)
                with Listener(lambda connection, _address: seen.append(receive_upload(connection))) as listener:
                    run = self.client("repair/upload.py", "127.0.0.1", listener.port, path, limit=6)
                    end = time.monotonic() + 1
                    while not seen and time.monotonic() < end:
                        time.sleep(0.02)
                facts[name] = {**run, "received": list(seen[0]) if seen else None}
                if run["status"] != 0:
                    break
        return facts

    # -- the bonuses ----------------------------------------------------------------------------------------------

    def loop_crowd(self):
        with self.server("loop.py") as (program, port):
            return loop_crowd(Target("127.0.0.1", port), self.plan, look=program.threads)

    def tls_files(self, directory):
        """The certificates of the evaluation, as files: ``{name: path}``."""
        paths = {}
        for name, text in {**self.plan["tls"]["certificates"], **self.plan["tls"]["authorities"]}.items():
            paths[name] = os.path.join(directory, f"{name}.pem")
            with open(paths[name], "w") as file:
                file.write(text)
            os.chmod(paths[name], 0o644)
        os.chmod(directory, 0o755)
        return paths

    def tls_server(self, play):
        with tempfile.TemporaryDirectory() as directory:
            paths = self.tls_files(directory)
            return self.scene("tls_server.py", play, paths["localhost"], paths["localhost_key"])

    def tls_client(self):
        """``tls_client.py`` with a right server, one whose name is another, one of an unknown authority."""
        facts = {}
        with tempfile.TemporaryDirectory() as directory:
            paths = self.tls_files(directory)
            for case, certificate, authority in (("right", "localhost", "judge"), ("name", "dev", "lab"),
                                                 ("stranger", "localhost", "lab")):
                seen = []
                with Listener(tls_talk(self.plan, paths[certificate], paths[f"{certificate}_key"], seen)) as listener:
                    facts[case] = {**self.client("tls_client.py", "localhost", listener.port, paths[authority],
                                                 "a word", limit=8), "seen": seen}
        return facts

    # -- everything -----------------------------------------------------------------------------------------------

    def checks(self):
        """``{name: function}``, the longest ones first."""
        plan, scene = self.plan, self.scene
        found = {f"ask_{mode}": functools.partial(self.ask, mode) for mode in ("mute", "again", "answer", "foreign")}
        found |= {f"fetch_{mode}": functools.partial(self.fetch, mode)
                  for mode in ("whole", "mute", "list", "refused", "cut", "gone", "absent")}
        found["service_busy"] = functools.partial(self.service_stop, True)
        found["service_idle"] = functools.partial(self.service_stop, False)
        found["service"] = functools.partial(self.remote, report_scene, plan["service"]["port"])
        found["activation"] = functools.partial(self.remote, activation_scene, plan["activation"]["port"])
        found["upload"] = self.upload
        for play in SCENES["room"]:
            found[play.__name__] = functools.partial(scene, "room.py", play)
        found["calc_basic"] = functools.partial(scene, "calc.py", calc_basic, host=self.address)
        found["calc_next"] = functools.partial(scene, "calc.py", calc_next)
        found["calc_reset"] = functools.partial(scene, "calc.py", calc_reset)
        found["calc_restart"], found["calc_busy"] = self.calc_restart, self.calc_busy
        for play in SCENES["digest"]:
            found[play.__name__] = functools.partial(scene, "digest.py", play)
        for play in SCENES["stock"]:
            found[play.__name__] = functools.partial(scene, "stock.py", play, udp=True)
        found["status"] = functools.partial(scene, "repair/status.py", status_scene, host=self.address)
        found["sensors"] = functools.partial(scene, "repair/sensors.py", sensors_scene, udp=True)
        found["loop_crowd"] = self.loop_crowd
        found["loop_cut"] = functools.partial(scene, "loop.py", loop_cut)
        found["loop_lazy"] = functools.partial(scene, "loop.py", loop_lazy)
        found["tls_basic"] = functools.partial(self.tls_server, tls_basic)
        found["tls_failed"] = functools.partial(self.tls_server, tls_failed)
        found["tls_client"] = self.tls_client
        return found

    def run(self, only=None, workers=12):
        """Every check: ``{name: facts}``; what went wrong in one of them is told in its ``error``."""
        buffered()                              # measured before the machine is busy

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


def tls_talk(plan, certificate, key, seen=None):
    """What a TLS server does with a client: one line, one answer."""
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certificate, key)

    def talk(connection, _address):
        connection.settimeout(8)
        with context.wrap_socket(connection, server_side=True) as safe:
            line = first_line(safe, 8).decode("utf-8", "replace").strip()
            if seen is not None:
                seen.append(line)
            safe.sendall(f"{tls_answer(plan, line)}\n".encode())
    return talk


# ---------------------------------------------------------------------------
# hub: the servers for the students' tests, and try-server
# ---------------------------------------------------------------------------


def hub_documents(plan):
    """The documents of ``hub``: two whole ones, one that is cut, one that never comes."""
    draw = random.Random(plan["seed"] + 9)
    lines = "".join(f"{hour:02d}:00  {draw.uniform(0.2, 9.8):4.1f} m\n" for hour in range(24)) * 12
    return ({"tides.txt": lines.encode(), "photo.bin": draw.randbytes(30000), "broken.bin": draw.randbytes(20000),
             "mute.txt": b""}, {"tides.txt": "whole", "photo.bin": "whole", "broken.bin": "cut", "mute.txt": "mute"})


def hub_rules(plan):
    """The UDP servers of ``hub``: ``{name: rule}``."""
    tries, value = plan["udp"]["tries"], "57"

    def plain(_count, number, _item, reply):
        reply(f"{number} {value}")

    def deaf(count, number, _item, reply):
        if count >= tries:
            reply(f"{number} {value}")

    def mixed(count, number, _item, reply):
        if count == 1:
            reply(f"{int(number) + 1 if number.isdigit() else 1} 11")
            reply(f"{number} 22", other=True)
            time.sleep(0.2)
        reply(f"{number} {value}")

    return {"stock": plain, "deaf": deaf, "mixed": mixed, "mute": lambda *_: None}


class Control(http.server.BaseHTTPRequestHandler):
    """``GET /KIND/PORT``: the scenes of that kind played to the caller, told line by line."""
    plan, scenes = {}, SCENES

    def do_GET(self):  # noqa: N802
        found = re.fullmatch(r"/([a-z]+)/([0-9]{1,5})", self.path)
        if not found or found[1] not in self.scenes:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()

        def tell(text):
            self.wfile.write(f"{text}\n".encode())
            self.wfile.flush()

        target = Target(self.client_address[0], int(found[2]), lambda text: tell(f"   {text}"))
        with contextlib.suppress(OSError):
            for play in self.scenes[found[1]]:
                tell(f"\n-- {' '.join(play.__doc__.split())}")
                options = {"authority": "lab", "server_name": "dev"} if found[1] == "tls" else {}
                play(target, self.plan, **options)

    def log_message(self, *_):
        pass


def hub(plan, documents=Documents, scenes=SCENES):
    """Runs the servers of ``hub`` until it is killed.  *documents*: the class of the document server, *scenes*: what
    ``try-server`` plays."""
    ports, keep = plan["hub"], []
    files, modes = hub_documents(plan)
    keep.append(Listener(documents(plan, files, modes, pause=0.2, stay=60).talk, "", ports["documents"]))

    def upload(connection, _address):
        receive_upload(connection, 60)

    keep.append(Listener(upload, "", ports["upload"]))
    for name, rule in hub_rules(plan).items():
        keep.append(Clerk(plan, rule, "", ports[name]))
    directory = tempfile.mkdtemp()
    for name, text in plan["tls"]["certificates"].items():
        with open(os.path.join(directory, f"{name}.pem"), "w") as file:
            file.write(text)
    for service, certificate in (("tls", "hub"), ("tls_name", "dev"), ("tls_stranger", "localhost")):
        talk = tls_talk(plan, os.path.join(directory, f"{certificate}.pem"),
                        os.path.join(directory, f"{certificate}_key.pem"))
        keep.append(Listener(talk, "", ports[service]))
    Control.plan, Control.scenes = plan, scenes
    http.server.ThreadingHTTPServer(("", ports["control"]), Control).serve_forever()


def main(argv, judge=Judge, hub=hub):
    if len(argv) not in (3, 4) or argv[1] not in ("judge", "hub"):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[2]) as file:
        plan = json.load(file)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = 4096 if hard == resource.RLIM_INFINITY else min(4096, hard)
    if soft < wanted:
        resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
    if argv[1] == "hub":
        hub(plan)
        return 0
    started = time.monotonic()
    facts = judge(plan, argv[3]).run()
    facts["seconds"] = round(time.monotonic() - started, 1)
    print(json.dumps(facts, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
