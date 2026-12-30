"""Sockets: clients and servers in Python (TCP, UDP, threads, framing, a service, faults to find).

What the lab teaches: the socket interface as a program uses it.  A stream has no messages, a peer is slow, silent, or
leaves in the middle; the program must go on, or say what went wrong.

Machines, all on one switch: ``dev`` (base13), where the students write their programs, in ``/root/sockets``; ``hub``
(base13, no terminal), given: the servers that the clients of the students call, and ``try-server``, which plays
difficult clients against their servers; ``prod`` (init13, a real systemd), where a program becomes a service.  Hidden:
``judge`` (base13), where the evaluation runs copies of the programs.

Parts: 1 ``fetch.py``, a client of a text protocol, 14 - 2 ``calc.py``, a server for one client at a time, 16 -
3 ``room.py``, a chat room, threads, 20 - 4 ``digest.py``, binary messages, 18 - 5 ``ask.py`` and ``stock.py``, UDP with
lost datagrams, 18 - 6 a given program made a service, 16 - 7 three given programs with one fault each, 15 = 117.
Bonuses: ``tls`` +6, ``loop`` +6 (200 clients, one thread), ``activation`` +4 (the port held by systemd).

Grading: by what the programs do in front of a partner that cuts its messages, stops reading and disappears
(``lib/netprog_probe.py``, run once per evaluation on ``judge``; it prints facts, ``netprog.Report`` reads them).  Any
way of writing a program is accepted.  Each one runs alone, on a port of its own, under an account without rights, for
a limited time.  The service of part 6 is asked for one report where it runs; the signals are sent to the copy.

Independence: a skeleton holds the protocol and the names of the steps; what works at the start (part 6, the tickets) is
the smallest server of the course and nothing more.

States: ``initial``; ``solve_part1`` ... ``solve_part7``, ``solve_bonus_tls``, ``solve_bonus_loop``,
``solve_bonus_activation``, each the solution of its part alone; ``final``, all of them.  ``save`` / ``restore`` keep
the programs, the account and the units.  No form: every point is something that a program or a service does.

Written in English first, its French in ``_TRANSLATIONS['fr']``; identifiers and the files of the machines in English.
"""
import ast
import json
import re
from dataclasses import dataclass, field

import netprog
from SRE.lib_sre import (Data0, NetScheme0, Grade0, TranslatedText, sre_state, make_tr, no_tr, hint, instructor,
                         info_subtitle, info_toc)
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from state_helpers import WAIT_FOR_SYSTEMD_CMD

default_language = "en"
tr = make_tr(default_language)

title = tr("Sockets: clients and servers in Python (TCP, UDP, threads, framing, service)",
           fr="Sockets : clients et serveurs en Python (TCP, UDP, threads, délimitation des messages, service)")
lab_version = "1.1"

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 60
eval_interval_without_exam_mode = 300
eval_before_exit = True
allow_save_restore = True
# the export replays `initial`: it would give away the faults of part 7 and the tool of the evaluation
export_kathara_project = False

BASE = sre_docker_image("base13")
SYSTEMD_MACHINE = {"image": sre_docker_image("init13"), "privileged": True, "entrypoint": "/sbin/init"}
MACHINES = ("dev", "hub", "prod", "judge")
VISIBLE = ("dev", "hub", "prod")

DIRECTORY = netprog.DIRECTORY
GIVEN = f"{DIRECTORY}/given"                            # the files as they were at the start
PROD_GIVEN = "/root/given"
JUDGE_TIMEOUT = 100                                     # an evaluation takes less than 20 s; programs that hang, more

# ---------------------------------------------------------------------------
# The programs: what the students receive, and the solutions
# ---------------------------------------------------------------------------
# QQnameQQ: a word, a number or a table drawn for the project (fill())

_MAIN = '''

if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
'''

SKELETONS = {
    "fetch.py": '''#!/usr/bin/env python3
"""fetch.py HOST PORT [NAME]: a document of a server, or the list of its documents.

The client sends one line.  What the server answers:
- to "QQgetQQ NAME": "QQokQQ N", a newline, then the N bytes of the document; the connection stays open.
  Or, when it refuses: "QQnoQQ", the reason, a newline.
- to "QQlistQQ": one name per line, then it closes the connection.

Exit status: 0; 3 the server refuses; 4 no server, or silent for 2 seconds, or an answer that is not whole.
"""
import socket
import sys

SILENCE = 2                             # seconds without receiving anything


class Refused(Exception):
    """The server does not give this document."""


def document(server, name):
    """Asks a connected server for one document: its bytes."""
    raise NotImplementedError("step 2: send the request, read the first line, then exactly N bytes")


def names(server):
    """Asks a connected server for the list: its bytes."""
    raise NotImplementedError("step 3: read until the server closes")


def main(host, port, name=""):
    try:
        raise NotImplementedError("step 1: a connected socket with a time-out, then data = document() or names()")
    except Refused as reason:
        print(reason, file=sys.stderr)
        return 3
    except (OSError, EOFError) as error:
        print(f"{host} port {port}: {error}", file=sys.stderr)
        return 4
    sys.stdout.buffer.write(data)
    return 0
''' + _MAIN,
    "calc.py": '''#!/usr/bin/env python3
"""calc.py PORT: a server that computes, for one client at a time.

A client sends a line, for example "QQexampleQQ"; the server answers "QQexample_answerQQ" and a newline.  The client may
then send another line, and so on until it leaves.  Then comes the turn of the next client.

Exit status 4 when the port cannot be used.
"""
import socket
import sys

OPERATIONS = QQoperationsQQ


def compute(line):
    """The answer to one line."""
    try:
        word, a, b = line.split()
        return f"QQresultQQ {OPERATIONS[word](int(a), int(b))}"
    except (ValueError, KeyError):
        return "QQresultQQ ?"


def listen(port):
    """A socket that listens on this port, on every address of the machine."""
    raise NotImplementedError("step 1: create, bind, listen")


def serve(client):
    """The conversation with one client, until it leaves."""
    raise NotImplementedError("step 2: a line, an answer, the next line...")


def main(port):
    raise NotImplementedError("step 3: one client after the other, whatever the last one did; step 4: a port in use")
''' + _MAIN,
    "room.py": '''#!/usr/bin/env python3
"""room.py PORT: a room where people talk.

The first line of a client is a name, each other line a message.
- a message goes to all the others, not to its author:  QQsaysQQ
- when somebody arrives, all the others receive:        QQcameQQ
- when somebody leaves, all the others receive:         QQleftQQ
"""
import socket
import sys
import threading

members = {}                            # socket: name
lock = threading.Lock()                 # held by the thread that uses members


def tell(text, author=None):
    """Sends a line to every member but its author."""
    raise NotImplementedError("step 3: a member that no longer reads must not block the others")


def member(client):
    """The life of one client, in a thread of its own."""
    raise NotImplementedError("step 2: the name, the messages, the end")


def main(port):
    raise NotImplementedError("step 1: accept a client, start its thread, accept the next one")
''' + _MAIN,
    "digest.py": '''#!/usr/bin/env python3
"""digest.py PORT: a server that computes the QQhashQQ digest of what it receives.

Every message, in both directions, is a header and then a payload.  The header, in network byte order:
QQheaderQQ
A client sends messages of kind ASK; each one is answered by a message of kind ANSWER, whose payload is the digest.
A size above LIMIT is answered by a message of kind ERROR without payload, and the connection is closed at once.
"""
import hashlib
import socket
import struct
import sys

ASK, ANSWER, ERROR = QQaskQQ, QQanswerQQ, QQerrorQQ
LIMIT = QQlimitQQ                          # bytes


def digest(payload):
    return hashlib.QQhashQQ(payload).digest()


def receive(client, size):
    """Exactly this number of bytes; EOFError when the client leaves before."""
    raise NotImplementedError("step 1: as many recv() as it takes")


def serve(client):
    """The messages of one client, until it leaves."""
    raise NotImplementedError("step 2: a header, a payload, an answer, the next header...")


def main(port):
    raise NotImplementedError("step 3: one client after the other")
''' + _MAIN,
    "ask.py": '''#!/usr/bin/env python3
"""ask.py HOST PORT ITEM: takes one ITEM from a stock kept by a UDP server, prints how many are left.

Request:  "NUMBER QQverbQQ ITEM"      NUMBER: chosen by the client, another one for each run
Answer:   "NUMBER LEFT"           the same NUMBER; LEFT: what to print
Without an answer after DELAY seconds, the same request is sent again; TRIES requests in all.

Exit status 4 without any answer.
"""
import random
import socket
import sys
import time

DELAY, TRIES = QQdelayQQ, QQtriesQQ


def ask(host, port, item):
    """What the server answers after the number; TimeoutError when no answer comes."""
    raise NotImplementedError("step 1: one request, one answer; step 2: send again; step 3: refuse other answers")


def main(host, port, item):
    try:
        print(ask(host, int(port), item))
    except OSError as error:
        print(f"{host} port {port}: {error}", file=sys.stderr)
        return 4
    return 0
''' + _MAIN,
    "stock.py": '''#!/usr/bin/env python3
"""stock.py PORT: the UDP server of ask.py (see there for the request and the answer).

A request that comes again (same client, same number) receives the same answer again, and takes nothing more.
"""
import socket
import sys

STOCK = QQstockQQ


def take(item):
    """Takes one item from the stock: what is left, as text.  Called twice, it takes two."""
    if STOCK.get(item, 0) < 1:
        return "none"
    STOCK[item] -= 1
    return str(STOCK[item])


def main(port):
    raise NotImplementedError("step 4: receive, take, answer; step 5: remember what was answered")
''' + _MAIN,
    "loop.py": '''#!/usr/bin/env python3
"""loop.py PORT: a server for hundreds of clients, without a thread for each of them.

A client sends lines; "3 pear" is answered by "pear pear pear" and a newline.  An answer may be very long.
"""
import socket
import sys


def answer(line):
    number, _, word = line.partition(" ")
    return " ".join([word] * int(number)) if number.isdigit() else "?"


def main(port):
    raise NotImplementedError("one loop that waits for all the sockets at the same time")
''' + _MAIN,
    "tls_server.py": '''#!/usr/bin/env python3
"""tls_server.py PORT CERTIFICATE KEY: receives one line over TLS from each client, answers with answer(line)."""
import socket
import ssl
import sys


def answer(line):
    return f"QQechoQQ {line[::-1]}"


def main(port, certificate, key):
    raise NotImplementedError("one client after the other; a TLS session that fails must not stop the server")
''' + _MAIN,
    "tls_client.py": '''#!/usr/bin/env python3
"""tls_client.py HOST PORT AUTHORITY TEXT: sends one line over TLS, prints the answer.

AUTHORITY: the file with the certificate of the authority to trust.
Exit status 4 when the server cannot be reached or cannot be trusted; nothing is sent to it then.
"""
import socket
import ssl
import sys


def ask(host, port, authority, text):
    """The line that the server answers."""
    raise NotImplementedError("connect, open the TLS session, send a line, receive a line")


def main(host, port, authority, text):
    try:
        print(ask(host, int(port), authority, text))
    except OSError as error:
        print(f"{host} port {port}: {error}", file=sys.stderr)
        return 4
    return 0
''' + _MAIN,
}


def _unfinished(source: str) -> list:
    """The names of the functions a skeleton leaves to write, in their order."""
    return [node.name for node in ast.parse(source).body
            if isinstance(node, ast.FunctionDef) and "NotImplementedError" in ast.get_source_segment(source, node)]


def _solution(name: str, *functions: str) -> str:
    """The skeleton of a program with the functions given in place of those it leaves to write."""
    source = SKELETONS[name]
    unfinished = _unfinished(source)
    start = source.index(f"\ndef {unfinished[0]}(")
    after = [ast.get_source_segment(source, node) + "\n" for node in ast.parse(source).body
             if isinstance(node, ast.FunctionDef) and node.name not in unfinished
             and source.index(f"\ndef {node.name}(") > start]
    return source[:start] + "\n" + "\n\n".join([*functions, *after]) + _MAIN


FETCH = ('''def receive(server):
    """What comes next; an error when nothing will come any more."""
    piece = server.recv(65536)
    if not piece:
        raise EOFError("the server closed the connection before the end")
    return piece
''', '''def document(server, name):
    """Asks a connected server for one document: its bytes."""
    server.sendall(f"QQgetQQ {name}\\n".encode())
    data = b""
    while b"\\n" not in data:
        data += receive(server)
    line, data = data.split(b"\\n", 1)          # the first bytes of the document may be there already
    word, _, rest = line.decode().partition(" ")
    if word != "QQokQQ":
        raise Refused(rest)
    while len(data) < int(rest):
        data += receive(server)
    return data
''', '''def names(server):
    """Asks a connected server for the list: its bytes."""
    server.sendall(b"QQlistQQ\\n")
    data = b""
    while piece := server.recv(65536):
        data += piece
    return data
''', '''def main(host, port, name=""):
    try:
        with socket.create_connection((host, int(port)), timeout=SILENCE) as server:
            data = document(server, name) if name else names(server)
    except Refused as reason:
        print(reason, file=sys.stderr)
        return 3
    except (OSError, EOFError) as error:
        print(f"{host} port {port}: {error}", file=sys.stderr)
        return 4
    sys.stdout.buffer.write(data)
    return 0
''')

CALC = ('''def listen(port):
    """A socket that listens on this port, on every address of the machine."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("", port))
    server.listen()
    return server
''', '''def serve(client):
    """The conversation with one client, until it leaves."""
    data = b""
    while piece := client.recv(4096):
        data += piece
        while b"\\n" in data:
            line, data = data.split(b"\\n", 1)
            client.sendall(f"{compute(line.decode(errors='replace'))}\\n".encode())
''', '''def main(port):
    try:
        server = listen(int(port))
    except OSError as error:
        print(f"port {port}: {error}", file=sys.stderr)
        return 4
    while True:
        client, address = server.accept()
        try:
            with client:
                serve(client)
        except OSError as error:                # this client left badly: the next one, please
            print(f"{address[0]}: {error}", file=sys.stderr)
''')

ROOM = ('''def tell(text, author=None):
    """Sends a line to every member but its author."""
    data = f"{text}\\n".encode()
    with lock:
        for client in members:
            if client is not author:
                try:
                    if client.send(data, socket.MSG_DONTWAIT) < len(data):
                        raise BlockingIOError
                except OSError:
                    drop(client)
''', '''def drop(client):
    """A member that is gone, or that no longer reads: recv() ends in its thread, which does the rest."""
    try:
        client.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
''', '''def lines(client):
    """The lines of a client, one by one, until it leaves."""
    data = b""
    try:
        while piece := client.recv(4096):
            *whole, data = (data + piece).split(b"\\n")
            for line in whole:
                yield line.decode(errors="replace")
    except OSError:
        pass
''', '''def member(client):
    """The life of one client, in a thread of its own."""
    name = None
    with client:
        for line in lines(client):
            if name is None:
                name = line
                with lock:
                    members[client] = name
                tell(f"QQcame_codeQQ", client)
            else:
                tell(f"QQsays_codeQQ", client)
        if name is not None:
            with lock:
                del members[client]
            tell(f"QQleft_codeQQ")
''', '''def main(port):
    with socket.create_server(("", int(port))) as server:
        while True:
            client, _ = server.accept()
            threading.Thread(target=member, args=(client,), daemon=True).start()
''')

DIGEST = ('''HEADER = struct.Struct("QQlayoutQQ")
''', '''def receive(client, size):
    """Exactly this number of bytes; EOFError when the client leaves before."""
    data = b""
    while len(data) < size:
        piece = client.recv(size - len(data))
        if not piece:
            raise EOFError("the client left")
        data += piece
    return data
''', '''def serve(client):
    """The messages of one client, until it leaves."""
    while True:
        QQfieldsQQ = HEADER.unpack(receive(client, HEADER.size))
        if size > LIMIT:
            client.sendall(HEADER.pack(QQpack_errorQQ))
            return
        answer = digest(receive(client, size))
        client.sendall(HEADER.pack(QQpack_answerQQ) + answer)
''', '''def main(port):
    with socket.create_server(("", int(port))) as server:
        while True:
            client, _ = server.accept()
            try:
                with client:
                    serve(client)
            except (OSError, EOFError):         # the client left: the next one
                pass
''')

ASK = ('''def ask(host, port, item):
    """What the server answers after the number; TimeoutError when no answer comes."""
    number = str(random.randrange(1, 10 ** 9))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.connect((host, port))            # from now on, only the datagrams of this server are received
        for _ in range(TRIES):
            client.send(f"{number} QQverbQQ {item}".encode())
            end = time.monotonic() + DELAY
            while (left := end - time.monotonic()) > 0:
                client.settimeout(left)
                try:
                    head, _, answer = client.recv(2048).decode(errors="replace").partition(" ")
                except TimeoutError:
                    break
                if head == number:
                    return answer
    raise TimeoutError(f"no answer to {TRIES} requests")
''',)

STOCK = ('''def main(port):
    answers = {}                                # (address, number): what was answered
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("", int(port)))
        while True:
            data, address = server.recvfrom(2048)
            words = data.decode(errors="replace").split()
            if len(words) != 3 or words[1] != "QQverbQQ":
                continue
            number, _, item = words
            if (address, number) not in answers:
                answers[address, number] = take(item)
            server.sendto(f"{number} {answers[address, number]}".encode(), address)
''',)

LOOP = ('''def main(port):
    selector = selectors.DefaultSelector()
    server = socket.create_server(("", int(port)), backlog=200)
    server.setblocking(False)
    selector.register(server, selectors.EVENT_READ)
    while True:
        for key, events in selector.select():
            if key.fileobj is server:
                client, _ = server.accept()
                client.setblocking(False)
                selector.register(client, selectors.EVENT_READ, {"in": b"", "out": b""})
            elif not serve(key.fileobj, key.data, events):
                selector.unregister(key.fileobj)
                key.fileobj.close()
            else:
                wanted = selectors.EVENT_READ | (selectors.EVENT_WRITE if key.data["out"] else 0)
                selector.modify(key.fileobj, wanted, key.data)
''', '''def serve(client, kept, events):
    """Does what is possible now with one client; False when it is gone."""
    try:
        if events & selectors.EVENT_READ:
            piece = client.recv(65536)
            if not piece:
                return False
            *lines, kept["in"] = (kept["in"] + piece).split(b"\\n")
            for line in lines:
                kept["out"] += f"{answer(line.decode(errors='replace'))}\\n".encode()
        if events & selectors.EVENT_WRITE:
            sent = client.send(kept["out"])     # as much as fits, the rest at the next turn
            kept["out"] = kept["out"][sent:]
        return True
    except OSError:
        return False
''')

TLS_SERVER = ('''def main(port, certificate, key):
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certificate, key)
    with socket.create_server(("", int(port))) as server:
        while True:
            client, address = server.accept()
            try:
                with context.wrap_socket(client, server_side=True) as safe:
                    line = safe.recv(4096).decode(errors="replace").strip()
                    safe.sendall(f"{answer(line)}\\n".encode())
            except OSError as error:            # ssl.SSLError is one of them
                print(f"{address[0]}: {error}", file=sys.stderr)
''',)

TLS_CLIENT = ('''def ask(host, port, authority, text):
    """The line that the server answers."""
    context = ssl.create_default_context(cafile=authority)
    with socket.create_connection((host, port), timeout=5) as plain:
        with context.wrap_socket(plain, server_hostname=host) as server:
            server.sendall(f"{text}\\n".encode())
            return server.recv(4096).decode().strip()
''',)

SOLUTIONS = {
    "fetch.py": _solution("fetch.py", *FETCH), "calc.py": _solution("calc.py", *CALC),
    "room.py": _solution("room.py", *ROOM), "digest.py": _solution("digest.py", *DIGEST),
    "ask.py": _solution("ask.py", *ASK), "stock.py": _solution("stock.py", *STOCK),
    "loop.py": _solution("loop.py", *LOOP).replace("import socket\n", "import selectors\nimport socket\n", 1),
    "tls_server.py": _solution("tls_server.py", *TLS_SERVER), "tls_client.py": _solution("tls_client.py", *TLS_CLIENT),
}
PARTS = {"part1": ("fetch.py",), "part2": ("calc.py",), "part3": ("room.py",), "part4": ("digest.py",),
         "part5": ("ask.py", "stock.py"), "bonus_tls": ("tls_server.py", "tls_client.py"), "bonus_loop": ("loop.py",)}

# -- the programs of prod: they work, but not as a service ---------------------------------------------------------

SERVICE = '''#!/usr/bin/env python3
"""QQserviceQQ.py PORT: sends a report to each client, one after the other; a report takes some time."""
import socket
import sys
import time

LINES, PAUSE = QQlinesQQ, QQpauseQQ


def report(client, address):
    name = client.recv(100).decode(errors="replace").strip()
    for number in range(1, LINES + 1):
        time.sleep(PAUSE)
        client.sendall(f"{name} {number}/{LINES}\\n".encode())
    print("report sent to", address[0], address[1])


def main(port):
    server = socket.create_server(("", int(port)))
    while True:
        client, address = server.accept()
        with client:
            report(client, address)
''' + _MAIN

SERVICE_MAIN = '''def main(port):
    server = socket.create_server(("", int(port)))
    signal.signal(signal.SIGTERM, lambda number, frame: server.close())
    while True:
        try:
            client, address = server.accept()
        except OSError:                         # the socket was closed by the signal
            return 0
        with client:
            report(client, address)
'''
SERVICE_SOLUTION = (SERVICE[:SERVICE.index("def main(")].replace("address[1])", "address[1], flush=True)")
                    .replace("import socket\n", "import signal\nimport socket\n") + SERVICE_MAIN + _MAIN)

SERVICE_UNIT = '''[Unit]
Description=The reports of QQserviceQQ

[Service]
ExecStart=/usr/bin/python3 /opt/QQserviceQQ/QQserviceQQ.py QQservice_portQQ
User=QQaccountQQ
Restart=on-failure

[Install]
WantedBy=multi-user.target
'''

ACTIVATED = '''#!/usr/bin/env python3
"""QQactivatedQQ.py PORT: sends one line to each client."""
import os
import socket
import sys

TEXT = "QQtextQQ"


def main(port):
    server = socket.create_server(("", int(port)))
    while True:
        client, _ = server.accept()
        with client:
            client.sendall(f"{TEXT}\\n".encode())
''' + _MAIN

ACTIVATED_MAIN = '''def main(port=None):
    if os.environ.get("LISTEN_FDS") == "1":
        server = socket.socket(fileno=3)        # opened by systemd, already listening
    else:
        server = socket.create_server(("", int(port)))
    while True:
        client, _ = server.accept()
        with client:
            client.sendall(f"{TEXT}\\n".encode())
'''
ACTIVATED_SOLUTION = ACTIVATED[:ACTIVATED.index("def main(")] + ACTIVATED_MAIN + _MAIN
SOCKET_UNIT = '''[Unit]
Description=The port of QQactivatedQQ

[Socket]
ListenStream=QQactivated_portQQ

[Install]
WantedBy=sockets.target
'''
ACTIVATED_UNIT = '''[Unit]
Description=One line of QQactivatedQQ

[Service]
ExecStart=/usr/bin/python3 /opt/QQactivatedQQ/QQactivatedQQ.py
'''

# -- the programs to repair: right, then the change that makes each fault ------------------------------------------

REPAIRED = {
    "upload": '''#!/usr/bin/env python3
"""upload.py HOST PORT FILE: sends a file, prints what the server says of it.

The server reads until the end of what the client sends, then answers "received N" (N: the number of bytes).
"""
import socket
import sys


def main(host, port, path):
    with open(path, "rb") as file:
        data = file.read()
    with socket.create_connection((host, int(port)), timeout=3) as server:
        server.sendall(data)
        server.shutdown(socket.SHUT_WR)
        print(server.recv(1024).decode().strip())
    return 0
''' + _MAIN,
    "status": '''#!/usr/bin/env python3
"""status.py PORT: tells the monitoring how this machine is.

A client sends nothing: it connects, and reads until the server closes the connection.
"""
import os
import socket
import sys


def state():
    return f"host {socket.gethostname()}\\nload {os.getloadavg()[0]:.2f}\\nprocessors {os.cpu_count()}\\n"


def main(port):
    server = socket.create_server(("", int(port)))
    while True:
        client, _ = server.accept()
        client.sendall(state().encode())
        client.close()
''' + _MAIN,
    "sensors": '''#!/usr/bin/env python3
"""sensors.py PORT: collects the measures of sensors, over UDP.

A sensor sends its name and its measures in one datagram, "roof 12 15 11"; it receives its name, the number of measures
and their sum, "roof 3 38".  A datagram holds up to 1400 bytes.
"""
import socket
import sys


def answer(text):
    name, *values = text.split()
    return f"{name} {len(values)} {sum(int(value) for value in values)}"


def main(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("", int(port)))
    while True:
        data, address = server.recvfrom(1400)
        server.sendto(answer(data.decode()).encode(), address)
''' + _MAIN,
}
FAULTS = {                                      # {program: {fault: (right text, wrong text)}}
    "upload": {"partial": ("server.sendall(data)", "server.send(data)"),
               "end": ("        server.shutdown(socket.SHUT_WR)\n", ""),
               "text": ('open(path, "rb") as file:\n        data = file.read()',
                        'open(path) as file:\n        data = file.read().encode()')},
    "status": {"local": ('create_server(("", int(port)))', 'create_server(("127.0.0.1", int(port)))'),
               "open": ("        client.close()\n", ""),
               "wait": ("        client.sendall(state()", "        client.recv(1024)\n        client.sendall(state()")},
    "sensors": {"short": ("recvfrom(1400)", "recvfrom(140)"),
                "first": ("        server.sendto(answer(data.decode()).encode(), address)",
                          "        server.connect(address)\n        server.send(answer(data.decode()).encode())"),
                "port": (".encode(), address)", ".encode(), (address[0], 5005))")},
}


def broken(program: str, fault: str) -> str:
    """A program to repair, with one of its faults."""
    right, wrong = FAULTS[program][fault]
    source = REPAIRED[program]
    if source.count(right) != 1:
        raise ValueError(f"{program}: {right!r} is there {source.count(right)} times")
    return source.replace(right, wrong)


_OPERATIONS = {"add": "a + b", "sub": "a - b", "mul": "a * b", "max": "max(a, b)", "min": "min(a, b)"}
_KIND = {"!BI": "1 byte", "!IB": "1 byte", "!HI": "2 bytes", "!IH": "2 bytes"}


def words(plan: dict) -> dict:
    """What the marks of the programs and of the texts stand for in this project."""
    p, room, digest, udp = (plan[key] for key in ("fetch", "room", "digest", "udp"))
    word = next(iter(plan["calc"]["words"].values()))
    example = f"{word} 6 7"
    lines = {"kind": f"- kind: {_KIND[digest['layout']]}", "size": "- size of the payload in bytes: 4 bytes"}
    pack = lambda **values: ", ".join(values[name] for name in digest["fields"])  # noqa: E731
    says = room["says"].format(name="{name}", text="{line}")
    return {
        "get": p["get"], "list": p["list"], "ok": p["ok"], "no": p["no"],
        "example": example, "example_answer": netprog.calc_answer(plan, example), "result": plan["calc"]["reply"],
        "operations": "{" + ",\n              ".join(
            f'"{word}": lambda a, b: {_OPERATIONS[name]}' for name, word in plan["calc"]["words"].items()) + "}",
        "says": room["says"].format(name="NAME", text="MESSAGE"), "came": f"{room['mark']} NAME {room['came']}",
        "left": f"{room['mark']} NAME {room['left']}", "says_code": says,
        "came_code": f"{room['mark']} {{name}} {room['came']}", "left_code": f"{room['mark']} {{name}} {room['left']}",
        "header": "\n".join(lines[name] for name in digest["fields"]), "layout": digest["layout"],
        "fields": ", ".join(digest["fields"]), "pack_error": pack(kind="ERROR", size="0"),
        "pack_answer": pack(kind="ANSWER", size="len(answer)"),
        "hash": digest["hash"], "limit": digest["limit"], "ask": digest["ask"], "answer": digest["answer"],
        "error": digest["error"], "verb": udp["verb"], "delay": udp["delay"], "tries": udp["tries"],
        "stock": json.dumps(udp["stock"]), "echo": plan["tls"]["reply"],
        "service": plan["service"]["name"], "service_port": plan["service"]["port"],
        "account": plan["service"]["account"], "lines": plan["service"]["lines"], "pause": plan["service"]["pause"],
        "activated": plan["activation"]["name"], "activated_port": plan["activation"]["port"],
        "text": netprog.activation_text(plan),
    }


def fill(plan: dict, text: str) -> str:
    """A program, or a piece of one, with the words of the project."""
    known = words(plan)
    return re.sub(r"QQ([a-z_]+?)QQ", lambda found: str(known[found[1]]), text)

# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    network: str = ""
    addresses: dict = field(default_factory=dict)       # {machine: address}
    plan: dict = field(default_factory=dict)            # the protocols, ports, delays and faults (netprog.make_plan)

    @classmethod
    def generate(cls):
        network = random_ipv4networks(24, from_private_network=True)[0]
        data = cls(network=str(network))
        data.addresses = {m: str(a.ip) for m, a in zip(MACHINES, random_ipv4s(network, len(MACHINES)))}
        data.plan = netprog.make_plan(data.addresses["judge"], data.addresses["prod"])
        data.plan["tls"].update(netprog.make_tls())
        return data

    @property
    def service(self) -> str:
        """The name of the service of part 6."""
        return self.plan["service"]["name"]

    @property
    def activated(self) -> str:
        """The name of the service of the bonus ``activation``."""
        return self.plan["activation"]["name"]


def given_programs(d: Data) -> dict:
    """``{path under DIRECTORY: text}``: what the students find on ``dev``."""
    return {**{name: fill(d.plan, text) for name, text in SKELETONS.items()},
            **{f"repair/{name}.py": broken(name, d.plan["repair"][name]) for name in REPAIRED}}


class _FrenchNumber(float):
    """A number in a French text: written by the format spec of the text, with a decimal comma."""
    def __format__(self, spec: str) -> str:
        return super().__format__(spec).replace(".", ",")


def _in_prose(value: float) -> dict:
    """A number with decimals for :func:`_by_language`."""
    return {"en": value, "fr": _FrenchNumber(value)}


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict gives one value per language."""
    return TranslatedText({lang: version.format(**{name: value[lang] if isinstance(value, dict) else value
                                                   for name, value in values.items()})
                           for lang, version in text.items()})


def _code(text: str, language: str = "") -> str:
    """A block of code, outside the texts to translate; the indentation of its first line is kept."""
    body = text.strip("\n")
    return no_tr(f"\n```{language}\n{body}\n```\n")


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "dev": {"image": BASE, "color": "lightblue", "weight": 4},
        "hub": {"image": BASE, "color": "lightyellow", "weight": 5, "allow_connection": False},
        "prod": {**SYSTEMD_MACHINE, "color": "lightgreen", "weight": 12},
        "judge": {"image": BASE, "hidden": True, "allow_connection": False, "weight": 8},   # 42 MiB in an evaluation
    }
    _network_specs = {"lan": {"mode": "switch", "color": "lightyellow"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = self._informations()

    # -- the course ----------------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("What a socket is"), tag="socket")
            + tr("""
A **socket** is the end of a conversation inside a program. The kernel does the work of TCP, UDP and IP; the program
gets an object on which it writes and reads bytes, much like a file.

```
   program A                                       program B
   socket  <---- 192.0.2.1:40312  TCP  192.0.2.2:5000 ---->  socket
```

A socket is created with a family and a type:

| in Python | meaning |
|---|---|
| `socket.AF_INET`, `socket.AF_INET6` | IPv4, IPv6 |
| `socket.SOCK_STREAM` | TCP: a **stream** of bytes, in order, nothing lost |
| `socket.SOCK_DGRAM` | UDP: separate **datagrams**, each one may be lost, doubled or late |

An address is a pair `(host, port)`, for example `("192.0.2.2", 5000)`. The host may be a name; `""` means *every
address of this machine* and is used by servers. A TCP connection is known by four values: the address and the port of
each side. This is why a server can talk to a thousand clients on its single port.

Sockets carry **bytes**, never text. `"héllo".encode()` makes bytes from a text, `data.decode()` makes a text from
bytes (UTF-8 when nothing else is said).
""")
            + info_subtitle(tr("A TCP client"), tag="client")
            + tr("""
```python
import socket

with socket.create_connection(("192.0.2.2", 5000), timeout=5) as server:
    server.sendall(b"time?\\n")
    data = server.recv(4096)
print(data.decode())
```

- `create_connection()` finds the address of a name, creates the socket and connects it. Without it, the three steps are
  `socket.socket()`, `settimeout()` and `connect()`.
- `sendall(data)` returns when the kernel has taken all the bytes. `send(data)` may take **only a part** of them and
  returns how many: the rest is for you to send. With a time-out on the socket and a few megabytes to send, this
  happens.
- `recv(4096)` waits until something is there, then returns **at least one byte and at most 4096**.
- `with` closes the socket at the end of the block, also after an error.
- The time-out holds for each operation, not for the whole conversation: five seconds *without anything*.
""")
            + info_subtitle(tr("TCP carries bytes, not messages"), tag="stream")
            + tr("""
This is the most common fault of network programs. TCP keeps the order of the bytes and forgets how they were sent:

```
  sender:    send("one\\n")   send("two\\n")   send("three\\n")
  receiver:  recv() -> "on"   recv() -> "e\\ntwo\\nth"   recv() -> "ree\\n"
```

On one machine, with short messages, a `recv()` often returns exactly what a `send()` sent. The program seems right, and
breaks on a real network, or with a longer message. So the two programs need a rule that says **where a message ends**:

| rule | how to read |
|---|---|
| a mark, often the end of the line | read until the mark is there; what comes after it belongs to the next message |
| a length, sent first | read exactly this number of bytes |
| the end of the connection | read until `recv()` returns `b""` |

`recv()` returns `b""` in one case only: the other side closed its half of the connection, and nothing will ever come
again. It is not an empty message. A loop that forgets this case turns for ever, at full speed.

The usual shape keeps what was received and not used yet:

```python
def first_word(sock):
    data = b""
    while b" " not in data:
        piece = sock.recv(4096)
        if not piece:
            raise EOFError("closed before the end of the word")
        data += piece
    word, rest = data.split(b" ", 1)
    return word, rest
```

`rest` must not be thrown away: it is the beginning of what follows.

**Closing one half.** A client that sends until the end, then waits for an answer, cannot close its socket: it would not
receive the answer. `sock.shutdown(socket.SHUT_WR)` says "I have sent everything" and leaves the other direction open.
""")
            + info_subtitle(tr("A TCP server"), tag="server")
            + tr("""
```python
import socket

server = socket.create_server(("", 5000))
while True:
    client, address = server.accept()
    with client:
        client.sendall(b"hello\\n")
```

There are two kinds of sockets here. `server` **listens**: no byte ever goes through it. Each `accept()` waits for a
client and returns a **new socket** connected to that one client, with its address. `create_server()` does in one call
what is written in full like this:

```python
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(("", 5000))
server.listen()
```

(and it sets one option more: section @@ref:port@@).

This server deals with **one client at a time**. The connections of the others are not refused: the kernel accepts them
and keeps them in a queue until the next `accept()`. They wait.

A server must live longer than its clients. An exception that comes from *one* client must be caught inside the loop,
and the next client is served. Caught outside, or not caught, it ends the server for everybody.
""")
            + info_subtitle(tr("The port of a server"), tag="port")
            + tr("""
**The address.** `bind(("", 5000))` receives the clients that come by any address of the machine.
`bind(("127.0.0.1", 5000))` receives those of the same machine only; the others get *Connection refused*, and every test
made on the machine itself succeeds.

**A port in use.** Two programs cannot listen on the same port: the second `bind()` raises
`OSError: [Errno 98] Address already in use`. Ports below 1024 are for root.

**The minute after.** Stop a server that had clients, start it again: the same error may come, though no program listens
any more. The side that closes a connection first keeps it in the state `TIME-WAIT` for 60 seconds, in case a late
packet comes, and this old connection holds the port. `ss -tan` shows it. For a server it is of no use, and one option
set **before** `bind()` allows the port to be taken again:

```python
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
```

The old connection must have been made with the option too: after you add the line, the first restart may still fail.
The option never allows two programs to listen at the same time. `create_server()` sets it by itself.
""")
            + info_subtitle(tr("When the other side misbehaves"), tag="errors")
            + tr("""
A program on a network talks to programs written by others, over cables that people unplug. What a TCP program sees:

| what happened | what your program gets |
|---|---|
| nobody listens on this port | `ConnectionRefusedError`, at once |
| the machine does not answer at all | `TimeoutError` after your time-out; without one, an error after 3 s to 2 min |
| the other side closed, or its program ended | `recv()` returns `b""` |
| the same, with bytes that it had not read | `ConnectionResetError` from `recv()` |
| you write to a connection that is gone | `BrokenPipeError` or `ConnectionResetError`, often at the second write only |
| the other side is there and says nothing | nothing: `recv()` waits, for ever without a time-out |

All these exceptions are kinds of `OSError`; `EOFError` is not, and `b""` is no exception at all: your code must look
for it.

**The exit status.** Other programs call yours. `sys.exit(0)` says that all went well, another number says what went
wrong; error messages go to the *standard error*, `print(..., file=sys.stderr)`, so that they never mix with the result.
An exception that nobody catches gives the status 1 and a *traceback*, which is for programmers.
""")
            + info_subtitle(tr("Several clients at the same time"), tag="threads")
            + tr("""
While `recv()` waits for one client, the program does nothing else. The simplest way out is one **thread** per client:
each one has its own conversation, and waits alone.

```python
import threading

def talk(client):
    with client:
        ...

while True:
    client, address = server.accept()
    threading.Thread(target=talk, args=(client,), daemon=True).start()
```

`accept()` must be alone in the main loop: whatever waits there makes everybody wait. `daemon=True` lets the program end
without waiting for its threads.

Threads share the variables of the program. When one adds to a dictionary while another goes through it, Python raises
`RuntimeError: dictionary changed size during iteration`. A **lock** is held by one thread at a time:

```python
lock = threading.Lock()

with lock:
    clients[client] = name
```

Hold it for a short time: all the other threads wait for it. Whatever happens, a client that is gone must leave the
shared dictionary; the end of its thread is the right place.
""")
            + info_subtitle(tr("Somebody who does not read"), tag="slow")
            + tr("""
Bytes sent wait in two places: the send buffer of your kernel and the receive buffer of the other one. When a program
stops reading, both fill up, after some megabytes at most, and from then on `sendall()` **waits**. The thread that sends
is stuck, and everybody who waits for it too, in particular if it holds a lock.

What a server can do for a client that does not read:

- not wait: `client.send(data, socket.MSG_DONTWAIT)` returns at once. It takes what fits; it raises `BlockingIOError`
  when nothing fits;
- wait a little: `settimeout()` on the socket. It holds for `recv()` as well, which may not be what you want for a
  client that has nothing to say;
- give each client a queue (`queue.Queue`) and a second thread that empties it.

Then comes a choice: keep the client and lose messages, or put it out. A client that has fallen far behind is usually
put out. `client.shutdown(socket.SHUT_RDWR)` ends the conversation from any thread: the `recv()` that waits in another
thread returns `b""`. A `close()` does not wake it up.
""")
            + info_subtitle(tr("Binary messages"), tag="binary")
            + tr("""
Text protocols are easy to read, binary ones easy to cut: a **header** of a fixed size says what follows and how long it
is.

```
  +--------+--------+--------------------------+
  | type   | length |  payload, "length" bytes |
  +--------+--------+--------------------------+
```

The module `struct` turns numbers into bytes and back:

```python
import struct

header = struct.Struct("!HH")           # two numbers of 2 bytes
header.size                             # 4
header.pack(3, 700)                     # b'\\x00\\x03\\x02\\xbc'
header.unpack(b"\\x00\\x03\\x02\\xbc")      # (3, 700)
```

| letter | size | | letter | size |
|---|---|---|---|---|
| `B` | 1 byte | | `I` | 4 bytes |
| `H` | 2 bytes | | `Q` | 8 bytes |

The `!` is important. A number of several bytes can be written from either end; on a network the big end comes first
(*network byte order*). Without the `!`, Python uses the order of the processor, the other one on a PC, and it may add
empty bytes between the fields.

A payload may hold any byte, a newline or a zero, and may be empty: only its length says where it ends. A length sent by
somebody else is not to be trusted: a program that reserves memory for the size announced can be killed by one message
of a few bytes. A protocol sets a limit, and the server checks it **before** it reads the payload.
""")
            + info_subtitle(tr("UDP: datagrams"), tag="udp")
            + tr("""
No connection, no stream: each `sendto()` is one datagram, and each `recvfrom()` returns one, whole, with the address of
its sender.

```python
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
    server.bind(("", 5001))
    while True:
        data, address = server.recvfrom(2048)
        server.sendto(b"received: " + data, address)
```

- `recvfrom(10)` of a datagram of 100 bytes gives 10 bytes, and **the 90 others are lost**. Give the largest size of the
  protocol; about 1400 bytes go through any usual network in one packet.
- One socket serves all the clients: `address` says to whom the answer goes, port included.
- `connect(address)` sends nothing. It fixes the other side: `send()` and `recv()` can be used, and datagrams that come
  from **anybody else** are thrown away by the kernel. Good for a client, wrong for a server.

**A datagram can be lost**, the question or the answer, and nobody says so. The client sets a time-out and asks again.
Two problems follow:

- *the answer is late*, or comes from an earlier question. So each request carries a number, copied in the answer, and
  the client drops the answers with another number. Then it goes on waiting, for **the time that was left**;
- *the answer was lost, not the question*: the server receives the same request twice. For "what time is it?", no
  matter. For "take ten euros from my account", it must not be done twice: the server remembers which requests it has
  done, **by client and number**, and sends the same answer again.

The client must send the *same* number when it asks again: with a new one, the server sees a new request.
""")
            + info_subtitle(tr("Looking at a program from outside"), tag="look")
            + tr("""
A network program that "does not work" is doing something: look before you change it.

| command | what it shows |
|---|---|
| `ss -tlnp`, `ss -ulnp` | the ports that listen, TCP and UDP: on which address, which program |
| `ss -tnp` | the connections; `Recv-Q`: bytes the program has not read, `Send-Q`: bytes the other side has not taken |
| `nc HOST PORT` | a client by hand: what you type is sent line by line; `nc -u` for UDP, `nc -l PORT` for a server |
| `strace -f -e trace=network python3 PROGRAM ...` | every call to the kernel about sockets, its bytes and its result |
| `tcpdump -n -i any -A port 5000` | the packets: who sent what, and who ended the connection |

In the output of `strace`, a line without a result is where the program waits:

```
accept4(3, {sa_family=AF_INET, sin_port=htons(40312), sin_addr=inet_addr("192.0.2.1")}, [16], SOCK_CLOEXEC) = 4
recvfrom(4,
```

Then compare with what the program *should* do at this point: who must speak now? Who must close? The answer is in the
protocol, not in the code.
""")
            + info_subtitle(tr("From a program to a service"), tag="service")
            + tr("""
A server started in a terminal dies with it. **systemd** starts it at boot, watches it and keeps what it prints. A unit,
`/etc/systemd/system/clock.service`:

```
[Unit]
Description=The time for everybody

[Service]
ExecStart=/usr/bin/python3 /opt/clock/clock.py 5002
User=clock

[Install]
WantedBy=multi-user.target
```

`systemctl daemon-reload` reads the units again after a change, `systemctl enable --now clock` starts the service now
and at each boot, `systemctl status clock` says how it is.

**An account of its own.** Without `User=`, the service runs as root, and a fault in it opens the whole machine. A
system account is enough: `useradd --system --no-create-home --shell /usr/sbin/nologin clock`.

**The journal.** What the program prints goes to the journal: `journalctl -u clock`, with `-f` to follow it. In a
terminal Python writes each line at once; into a pipe or the journal it keeps the text until there are some kilobytes.
The lines appear hours later, and those that were kept are lost when the program is killed. `print(..., flush=True)`
sends a line at once; so does the variable `PYTHONUNBUFFERED=1` for the whole program (`Environment=` in the unit).

**The end.** `systemctl stop` sends the signal **SIGTERM** and waits up to 90 seconds before it kills. By default
SIGTERM ends a program where it stands, in the middle of a sentence. A program can ask for a function of its own
instead:

```python
import signal

def stop(number, frame):
    ...

signal.signal(signal.SIGTERM, stop)
```

Python calls it in the main thread, between two instructions; a call that was waiting, such as `accept()`, `recv()` or
`sleep()`, is interrupted for that, **then goes on waiting** if the function returns normally. If the function raises an
exception, the exception comes out of the call. If it closes a listening socket, the `accept()` that would go on fails
with an `OSError`.

**A crash.** `Restart=on-failure` starts the program again when it ended with an error or was killed by another signal
than those of a normal stop.
""")
            + info_subtitle(tr("TLS"), tag="tls")
            + tr("""
TLS is a layer over a connected TCP socket. The settings are in a **context**, and the socket is wrapped:

```python
import ssl

context = ssl.create_default_context(cafile="authority.pem")
with socket.create_connection(("clock.example", 5003), timeout=5) as plain:
    with context.wrap_socket(plain, server_hostname="clock.example") as safe:
        safe.sendall(b"time?\\n")
```

`wrap_socket()` does the whole handshake. The client then knows two things, or gets an exception: the certificate is
signed by an authority it trusts (`cafile`), and it was made for the name it wanted (`server_hostname`). Both are
checked by `create_default_context()`. `ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)` checks them too, but trusts nobody
until authorities are loaded; `check_hostname = False` or `verify_mode = ssl.CERT_NONE`, seen in many examples, make the
encryption useless: one talks in secret with anybody.

A server shows a certificate and has its private key:

```python
context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
context.load_cert_chain("server.pem", "server.key")
safe = context.wrap_socket(client, server_side=True)
```

Here too the handshake happens in `wrap_socket()`, with a client that may speak no TLS, refuse the certificate or leave.
It then raises `ssl.SSLError`, or another error of the connection; `ssl.SSLError` is a kind of `OSError`. The bytes
inside TLS are a stream like any other.
""")
            + info_subtitle(tr("One loop for all the clients"), tag="loop")
            + tr("""
Thousands of threads that wait cost memory. The kernel can wait for many sockets at once and say **which ones are
ready**. The module `selectors` asks it:

```python
import selectors

selector = selectors.DefaultSelector()
selector.register(server, selectors.EVENT_READ)
while True:
    for key, events in selector.select():
        ...                             # key.fileobj is a socket that is ready, key.data what you attached to it
```

A listening socket is ready to read when a client waits for `accept()`. The rule is that **nothing else may wait**: the
sockets are set to `setblocking(False)`, a `recv()` is done only when the selector says so, and each client has its own
buffer, since its line may come in three pieces while others are served.

Sending needs the same care: `send()` takes what fits. The rest stays in a second buffer of this client, and the
selector is asked for `EVENT_WRITE` on its socket, as long as there is something to send. A socket with free space is
always ready to write: asked for without need, the loop turns at full speed.

**asyncio** is this loop, written once for all, with functions that look like ordinary ones. `await` marks the places
where a function lets the others work:

```python
import asyncio

async def talk(reader, writer):
    writer.write(b"hello\\n")
    await writer.drain()                # waits, alone, until the client has read enough
    writer.close()

async def main():
    async with await asyncio.start_server(talk, "", 5004) as server:
        await server.serve_forever()

asyncio.run(main())
```

A long computation, or a `time.sleep()`, stops everybody: there is one thread.
""")
            + info_subtitle(tr("A port held by systemd"), tag="activation")
            + tr("""
systemd can listen in place of the program and start it when the first client comes: **socket activation**. The machine
starts faster, a program that is seldom used takes no memory, and a restart loses no client: they wait in the queue of a
socket that was never closed.

There are two units with the same name. `clock.socket` holds the port and is the one to enable:

```
[Socket]
ListenStream=5002

[Install]
WantedBy=sockets.target
```

`clock.service` is an ordinary service, without an `[Install]` section: the socket starts it. The program does not
create a socket: it inherits one that already listens, as the **file descriptor 3** (0, 1 and 2 are the standard input,
output and error). systemd sets `LISTEN_FDS` to the number of sockets it gives:

```python
server = socket.socket(fileno=3)
```

This socket is an IPv6 one that takes IPv4 clients as well. If the program still calls `bind()` on the same port, the
port is in use: by systemd.
""")
        )

    # -- the states ------------------------------------------------------------------------------

    def _start_network(self):
        """The addresses, the names, the servers of ``hub``."""
        d = self.data
        names = "".join(f"{d.addresses[m]} {m}\n" for m in VISIBLE)
        for m in MACHINES:
            self.cmd(m, f"ip addr replace {d.addresses[m]}/24 dev eth0")
            self.file(m, "/etc/hosts", f"127.0.0.1 localhost\n{names}")

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        self._start_network()
        for m in ("hub", "judge"):
            self.file(m, netprog.PROBE_PATH, netprog.probe_source(), permissions=0o700)
            self.file(m, netprog.PLAN_PATH, netprog.plan_text(d.plan), permissions=0o600)
        self.cmd("judge", netprog.ACCOUNT_CMD)
        self.cmd("hub", netprog.START_HUB_CMD, step=2)
        for m in ("dev", "prod"):
            self.file(m, netprog.TRY_PATH, netprog.try_server_script(d.plan), permissions=0o755)

        self.cmd("dev", f"mkdir -p {DIRECTORY}/repair {DIRECTORY}/tls {DIRECTORY}/samples {GIVEN}/repair")
        for path, text in given_programs(d).items():
            for directory in (DIRECTORY, GIVEN):
                self.file("dev", f"{directory}/{path}", text, permissions=0o755)
        tls = d.plan["tls"]
        for name, text, mode in (("authority.pem", tls["authorities"]["lab"], 0o644),
                                 ("dev.pem", tls["certificates"]["dev"], 0o644),
                                 ("dev.key", tls["certificates"]["dev_key"], 0o600)):
            self.file("dev", f"{DIRECTORY}/tls/{name}", text, permissions=mode)
        self.cmd("dev", f"cd {DIRECTORY}/samples && seq 1 20 > numbers.txt && head -c 5000000 /dev/urandom > photo.bin")

        self.cmd("prod", f"mkdir -p {PROD_GIVEN}")
        for name, text in ((d.service, SERVICE), (d.activated, ACTIVATED)):
            for directory in (f"/opt/{name}", PROD_GIVEN):
                self.file("prod", f"{directory}/{name}.py", fill(d.plan, text), permissions=0o755)

    @sre_state(user_allowed=False)
    def restore(self):
        """The addresses and the servers of ``hub``; the units of the students, which the boot of the machine read
        before their files were back."""
        d = self.data
        self._start_network()
        self.cmd("hub", netprog.START_HUB_CMD, step=2)
        self.cmd("prod", WAIT_FOR_SYSTEMD_CMD, step=2, timeout=60)
        self.cmd("prod", f"systemctl daemon-reload; for unit in {d.service}.service {d.activated}.socket; do "
                         'if systemctl is-enabled --quiet "$unit"; then systemctl restart "$unit"; fi; done; true',
                 step=3, timeout=60, allow_error=True)

    # one helper per part, used by its solve_ state and by final

    def _programs(self, *names):
        for name in names:
            self.file("dev", f"{DIRECTORY}/{name}", fill(self.data.plan, SOLUTIONS[name]), permissions=0o755)

    def _solve_part1(self):
        self._programs(*PARTS["part1"])

    def _solve_part2(self):
        self._programs(*PARTS["part2"])

    def _solve_part3(self):
        self._programs(*PARTS["part3"])

    def _solve_part4(self):
        self._programs(*PARTS["part4"])

    def _solve_part5(self):
        self._programs(*PARTS["part5"])

    def _solve_part6(self):
        d = self.data
        self.file("prod", f"/opt/{d.service}/{d.service}.py", fill(d.plan, SERVICE_SOLUTION), permissions=0o755)
        self.file("prod", f"/etc/systemd/system/{d.service}.service", fill(d.plan, SERVICE_UNIT))
        account = d.plan["service"]["account"]
        self.cmd("prod", f"id {account} >/dev/null 2>&1 || {account_cmd(d)}")
        self.cmd("prod", WAIT_FOR_SYSTEMD_CMD, timeout=60)
        self.cmd("prod", f"systemctl daemon-reload && systemctl enable {d.service} && systemctl restart {d.service}",
                 step=2, timeout=60)

    def _solve_part7(self):
        for name, text in REPAIRED.items():
            self.file("dev", f"{DIRECTORY}/repair/{name}.py", text, permissions=0o755)

    def _solve_bonus_tls(self):
        self._programs(*PARTS["bonus_tls"])

    def _solve_bonus_loop(self):
        self._programs(*PARTS["bonus_loop"])

    def _solve_bonus_activation(self):
        d = self.data
        self.file("prod", f"/opt/{d.activated}/{d.activated}.py", fill(d.plan, ACTIVATED_SOLUTION), permissions=0o755)
        self.file("prod", f"/etc/systemd/system/{d.activated}.socket", fill(d.plan, SOCKET_UNIT))
        self.file("prod", f"/etc/systemd/system/{d.activated}.service", fill(d.plan, ACTIVATED_UNIT))
        self.cmd("prod", WAIT_FOR_SYSTEMD_CMD, timeout=60)
        self.cmd("prod", f"systemctl daemon-reload && systemctl stop {d.activated}.service && "
                         f"systemctl enable {d.activated}.socket && systemctl restart {d.activated}.socket",
                 step=3, timeout=60)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (fetch.py)", fr="Partie 1 : solution (fetch.py)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (calc.py)", fr="Partie 2 : solution (calc.py)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (room.py)", fr="Partie 3 : solution (room.py)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (digest.py)", fr="Partie 4 : solution (digest.py)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (ask.py, stock.py)",
                                                  fr="Partie 5 : solution (ask.py, stock.py)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the service of prod)",
                                                  fr="Partie 6 : solution (le service de prod)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Part 7: solution (the three programs repaired)",
                                                  fr="Partie 7 : solution (les trois programmes réparés)"))
    def solve_part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (tls_server.py, tls_client.py)",
                                                  fr="Bonus : solution (tls_server.py, tls_client.py)"))
    def solve_bonus_tls(self):
        self._solve_bonus_tls()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (loop.py)", fr="Bonus : solution (loop.py)"))
    def solve_bonus_loop(self):
        self._solve_bonus_loop()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (a port held by systemd)",
                                                  fr="Bonus : solution (un port tenu par systemd)"))
    def solve_bonus_activation(self):
        self._solve_bonus_activation()

    @sre_state(user_allowed=False, description=tr("Every part and every bonus.",
                                                  fr="Toutes les parties et tous les bonus."))
    def final(self):
        """Every grade element at its maximum, bonuses included."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_part7()
        self._solve_bonus_tls()
        self._solve_bonus_loop()
        self._solve_bonus_activation()


def account_cmd(d: Data) -> str:
    return f"useradd --system --no-create-home --shell /usr/sbin/nologin {d.plan['service']['account']}"


# ---------------------------------------------------------------------------
# The tickets of part 7
# ---------------------------------------------------------------------------


def ticket(d: Data, program: str):
    """``(what the user of the program says, what a look from outside shows, where the fault is)`` for the fault that
    this project drew."""
    return {
        "upload": {
            "partial": lambda: (
                tr("*\"Small files arrive. For the photo, the server says that it received much less than the file "
                   "holds, and the program is happy with it.\"*"),
                tr("Compare the size of `samples/photo.bin` with the number that the server gives, then find in "
                   "`strace -f -e trace=network` how many bytes the program gave to the kernel, and how many calls "
                   "it made. Section @@ref:client@@ says what such a call returns."),
                tr("`send()` takes what fits and returns how many bytes that was; the program does not look at it. "
                   "`sendall()` goes on until the last byte.")),
            "end": lambda: (
                tr("*\"It never works. The program waits three seconds and stops with an error, whatever the file. "
                   "The people of the server say that they got everything and were waiting for the rest.\"*"),
                tr("With `strace -f -e trace=network`, look at the last call before the error: the program waits "
                   "for the answer. The server waits too: for what? The protocol is at the top of the file. Section"
                   " @@ref:stream@@ ends with this very case."),
                tr("The server reads until the end of what the client sends, and the client never says that it has "
                   "finished. `shutdown(socket.SHUT_WR)` says so, and leaves the other direction open for the "
                   "answer.")),
            "text": lambda: (
                tr("*\"The list of numbers arrives, the photo does not: the program stops with an error before it "
                   "sends anything.\"*"),
                tr("Read the last line of the traceback, then the line of the program it names. Section "
                   "@@ref:socket@@: what is a photo, bytes or a text?"),
                tr("The file is opened as a text: Python tries to read UTF-8 characters in a photo. `\"rb\"` reads "
                   "the bytes as they are, for every kind of file.")),
        },
        "status": {
            "local": lambda: (
                tr("*\"On `dev` it answers. From the monitoring, on another machine: connection refused. And there "
                   "is no firewall.\"*"),
                tr("`ss -tlnp` on `dev` shows the address on which each port listens. Compare with the other "
                   "servers of the machine, and with section @@ref:port@@."),
                tr("The program listens on 127.0.0.1, which only the machine itself can reach. `\"\"` is every "
                   "address.")),
            "open": lambda: (
                tr("*\"The three lines come, then the monitoring goes on waiting and never shows them.\"*"),
                tr("`nc localhost PORT` shows the lines and does not end. `ss -tnp` shows the connection still open"
                   " after that. Who must close it? The top of the file says how a client knows that it has read "
                   "everything."),
                tr("The program never closes the connection, and the client reads until the end. `client.close()` "
                   "after the lines, or `with client:` around them.")),
            "wait": lambda: (
                tr("*\"The monitoring connects, and nothing comes. Yet when I try with `nc` and press Enter, the "
                   "lines are there.\"*"),
                tr("Run the program with `strace -f -e trace=network` and connect without typing anything: the last"
                   " line has no result, the program waits there. What does the protocol say of what a client "
                   "sends?"),
                tr("The program waits for a request before it answers, and a client of this protocol sends nothing."
                   " The `recv()` has no place here.")),
        },
        "sensors": {
            "short": lambda: (
                tr("*\"`roof` is right. `cellar`, which sends a long list of measures, always gets a number of "
                   "measures that is too small, and a wrong sum.\"*"),
                tr("Send a long datagram and look at the `recvfrom` line of `strace -f -e trace=network`: compare "
                   "the number of bytes returned with what `tcpdump` says was sent. Section @@ref:udp@@ says what "
                   "becomes of the end."),
                tr("`recvfrom()` is called with a size smaller than the largest datagram of the protocol: the rest "
                   "of the datagram is lost.")),
            "first": lambda: (
                tr("*\"The first sensor that speaks gets its answers. All the others are ignored until we restart "
                   "the program.\"*"),
                tr("`ss -unap` on `dev`, before and after the first datagram: the socket has got a *peer*. Section "
                   "@@ref:udp@@ says what this does to the datagrams of the others."),
                tr("`connect()` ties the socket to one address: from then on the kernel throws away the datagrams "
                   "of everybody else. A server answers with `sendto()`, to the address that `recvfrom()` gave.")),
            "port": lambda: (
                tr("*\"No sensor ever gets an answer. The program seems to work: it receives the measures, and "
                   "`tcpdump` even shows answers going out.\"*"),
                tr("In `tcpdump -n -i any udp`, compare the port from which a sensor sends with the port to which "
                   "the answer goes. Section @@ref:udp@@ says where the right one is known."),
                tr("The answer goes to a fixed port of the sensor's machine. A client sends from any port: the "
                   "answer goes to the whole address that `recvfrom()` gave, port included.")),
        },
    }[program][d.plan["repair"][program]]()


def repair_lines(d: Data, program: str):
    """The lines to change in a program to repair, as they are and as they must be; the line above, to find them."""
    now = broken(program, d.plan["repair"][program]).split("\n")
    right = REPAIRED[program].split("\n")
    first = next(n for n, pair in enumerate(zip(now, right)) if pair[0] != pair[1])
    last = next(n for n, pair in enumerate(zip(reversed(now), reversed(right))) if pair[0] != pair[1])
    last = min(last, len(now) - first, len(right) - first)      # a line added or removed beside one that looks the same
    return (tr("\nThese lines of the program:\n") + _code("\n".join(now[first - 1:len(now) - last]), "python")
            + tr("\nmust become:\n") + _code("\n".join(right[first - 1:len(right) - last]), "python"))


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


class Grade(Grade0):
    def _elements(self, part, report, elements, bonus=False):
        """The grade elements of a part: ``(name of the verdict, points, description)``."""
        for name, points, description in elements:
            self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, bonus=bonus,
                                   grade=points * int(getattr(report, name)()), description=description)

    def grade(self):
        d = self.get_data()
        self.section_fmt = [("R", 1), ("N", 2)]             # II. for a part with one question, V.1. and V.2. for two
        hub, udp, service, activation = (d.plan[key] for key in ("hub", "udp", "service", "activation"))

        def functions(*texts):
            """Pieces of a program, with the words of this project."""
            return _code(fill(d.plan, "\n\n".join(texts)), "python")

        # -- every test first (no short circuit: the commands are the same on every pass) --
        # step 1: the programs are read; step 2: they are written on judge, and run there; step 3: the journal
        programs = netprog.programs_archive(self.test("dev", netprog.programs_cmd(), allow_error=True, timeout=20)[0])
        served = netprog.programs_archive(self.test("prod", netprog.programs_cmd(f"/opt/{service['name']}", 1),
                                                    allow_error=True, timeout=20)[0])
        units = self.test("prod", netprog.units_cmd(d.plan), allow_error=True)[0]
        document = ""
        if programs and served:                 # known from the second pass on: a command registered before would run
            self.test("judge", netprog.install_programs_cmd(programs), step=2, allow_error=True, timeout=20)
            self.test("judge", netprog.install_programs_cmd(served, "service"), step=2, allow_error=True, timeout=20)
            document = self.test("judge", netprog.JUDGE_CMD, step=2, allow_error=True, timeout=JUDGE_TIMEOUT)[0]
        journal = self.test("prod", netprog.journal_cmd(d.plan), step=3, allow_error=True)[0]
        report = netprog.Report(netprog.parse_judge(document), d.plan, units, journal)

        # -- the session -------------------------------------------------------------------------
        self.question_dummy(
            title=tr("Sockets: this session"),
            hash="8b2f5197175aee33",
            description=tr("""
**The machines** are on one network, `{network}`.

| machine | address | role |
|---|---|---|
| `dev` | {dev} | you write and try your programs here, in `{directory}` |
| `hub` | {hub} | given, no terminal: servers for your clients, and difficult clients for your servers |
| `prod` | {prod} | where a program becomes a service (part 6 and one bonus) |

**In `{directory}` on `dev`**:

| file | content |
|---|---|
| `fetch.py`, `calc.py`, `room.py`, `digest.py`, `ask.py`, `stock.py` | the programs to complete (parts 1 to 5) |
| `repair/` | three programs that somebody else wrote, with one fault each (part 7) |
| `loop.py`, `tls_server.py`, `tls_client.py`, `tls/` | for two of the bonuses |
| `samples/` | a text and a large file to send |
| `given/` | all these programs as they were at the start, in case you need one again |

Each program says at its top what it must do: **this text is the protocol**, and the other side follows it to the
letter. The body stops with `NotImplementedError` where your work begins. You may change everything in it, add
functions, use any module of Python; keep the name of the file and its arguments. `nano`, `vim`, `tmux` and `screen` are
installed.

**How to try a server.** Start it in a terminal of `dev`, on any free port, for example `./calc.py 9000`, and open a
second terminal. `nc localhost 9000` is a client by hand (Ctrl-C to leave). Then ask `hub` for its difficult clients:

```
try-server calc 9000
```

It tells what each client sends and receives, and **does not say whether it is right**: compare with the protocol. The
kinds are `calc`, `room`, `digest`, `stock`, `status`, `sensors`, `loop`, `tls`; on `prod`, `service` and `activation`.

**What the evaluation does.** It copies the `*.py` files of `{directory}` and of `repair/` to a machine that you do not
see, and runs each program there, against partners that cut their messages, stop reading or leave without a word. It
looks at what goes over the network, what the program prints and its exit status, never at how it is written. The
programs run under an account without rights, on other ports, with a time limit. It takes about ten seconds.

The parts are independent: do them in any order; a part done gives all its points.
""").format(network=d.network, directory=DIRECTORY, **{m: d.addresses[m] for m in VISIBLE})
            + instructor(tr("""
**For the instructor.** `final` applies every part and every bonus (117 + 16); `solve_part1` to `solve_part7` and the
three `solve_bonus_…` states apply one part each. Every question ends with its solution.

The programs run on the hidden machine `judge` ({judge}). `sre cat --tests` on an archive shows the JSON document of
facts that the tool printed there: what each program answered, printed and returned, and its last error messages. The
words of the protocols, the header, the limits, the delays, the ports, the names of the services and the three faults
are drawn for each project: a program of a neighbour does not answer in the right words.

The faults of part 7 here: `upload.py` *{upload}*, `status.py` *{status}*, `sensors.py` *{sensors}*.
""").format(judge=d.addresses["judge"], **d.plan["repair"])),
        )

        # -- part 1 ----------------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — A client of a text protocol"))
        self.question_dummy(
            section=self.section(0),
            title=tr("fetch.py: a document, whole or not at all"),
            hash="2ead0a939665e204",
            description=tr("""
Sections @@ref:client@@, @@ref:stream@@ and @@ref:errors@@. The document server of `hub` is on port **{port}**. Read the
top of `fetch.py`, then talk to the server by hand: `nc hub {port}`, and type

```
{list}
```

then, in another `nc`, `{get} tides.txt`. Look at the end: one of the two answers closes the connection, the other does
not.

1. Write the beginning of `main()`: a connected socket, with its time-out.
2. Write `document()`. The first line and the first bytes of the document may come together, or the line may come in two
   pieces.
3. Write `names()`.
4. A refusal, a server that is silent, an answer that stops too early: the program prints **nothing** on its standard
   output, one line on the standard error, and ends with the status asked for.

| command | what must happen |
|---|---|
| `./fetch.py hub {port}` | the list |
| `./fetch.py hub {port} tides.txt` | 288 lines, status 0, at once (`echo $?` shows the status) |
| `./fetch.py hub {port} photo.bin > /tmp/photo` | a file of 30000 bytes |
| `./fetch.py hub {port} broken.bin > /tmp/broken` | status 4 and an empty file: the server leaves in the middle |
| `./fetch.py hub {port} mute.txt` | status 4 after 2 seconds |
| `./fetch.py hub {port} nothing.txt` | the reason of the refusal, status 3 |
| `./fetch.py hub 1` | nobody listens there: status 4 |
""").format(port=hub["documents"], list=d.plan["fetch"]["list"], get=d.plan["fetch"]["get"])
            + hint(tr("""
**Hint 1.** Section @@ref:client@@ has a complete small client, section @@ref:stream@@ the loop that reads until a mark
and keeps the rest, section @@ref:errors@@ the exceptions of each failure.
"""))
            + hint(tr("""
**Hint 2.**

- Do not wait for the end of the connection when you read a document: the server keeps it open, and your program would
  end with a time-out after having received everything. Count the bytes.
- After the first line, `split(b"\\n", 1)` gives two pieces: the line, and the beginning of the document.
- `recv()` returned `b""` before the N bytes were there: the document is cut. Raise `EOFError`; `main()` already turns
  it into the status 4. For the list, the same `b""` is the normal end.
- `raise Refused(...)` from `document()` with the reason; `main()` does the rest.
- `sys.stdout.buffer.write()` writes bytes. `print()` would add a newline, and a photo is not a text.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `fetch.py`:
""") + functions(*FETCH), level=3)
            + instructor(tr("""
**Solution.** The functions of `fetch.py` (the rest is the file that was given):
""") + functions(*FETCH) + tr("""
The evaluation sends a document in seven pieces, the first one of three bytes, over more than two seconds: the time-out
counts the silence, not the whole transfer. Then it keeps the connection open.
""")),
        )
        self._elements(part1, report, (
            ("fetch_document", 4, tr("a document that comes in pieces is written whole, byte for byte, without "
                                     "waiting for the end of the connection")),
            ("fetch_list", 3, tr("the list is read until the server closes")),
            ("fetch_refused", 2, tr("a refusal: the reason on the standard error, nothing else, status 3")),
            ("fetch_cut", 3, tr("an answer that stops before its end, or a server that leaves without a word: status"
                                " 4")),
            ("fetch_silent", 2, tr("a silent server is given up after 2 seconds, an absent one at once: status 4")),
        ))

        # -- part 2 ----------------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — A server that stays up"))
        self.question_dummy(
            section=self.section(0),
            title=tr("calc.py: one client after the other"),
            hash="6736d12a0bd7424d",
            description=tr("""
Sections @@ref:server@@, @@ref:port@@ and @@ref:errors@@. `calc.py PORT` computes: to `{example}` it answers `{answer}`.
`compute()` is given: it takes a line without its newline and returns the answer without a newline.

1. Write `listen()`, then a `main()` that accepts one client. Try it with `nc localhost 9000`.
2. Write `serve()`: a client may send many lines on one connection. One `recv()` may hold half a line, or three lines.
3. After a client, the next one, for ever; also when the client did not say goodbye. `try-server calc 9000` sends you
   clients that leave in the middle of a line, or with a reset of the connection.
4. Stop your server with Ctrl-C **while a client is connected** (an `nc` that waits), and start it again at once on the
   same port: it must start.
5. Start a second one on the same port while the first one runs: one line on the standard error that names the port, no
   traceback, status 4.
""").format(example=words(d.plan)["example"], answer=words(d.plan)["example_answer"])
            + hint(tr("""
**Hint 1.** Section @@ref:server@@ has the loop of a server, section @@ref:port@@ explains the points 4 and 5, section
@@ref:errors@@ what a client that leaves badly does to your program.
"""))
            + hint(tr("""
**Hint 2.**

- `serve()` has two loops: the outer one receives, the inner one takes the whole lines out of what was received. What is
  left after the last newline waits for the next `recv()`.
- `Connection reset by peer` comes out of `recv()` or `sendall()`, thus out of `serve()`. The `try` goes inside the
  `while True` of `main()`, around the work for one client.
- Point 4: `Address already in use` though `ss -tlnp` shows nobody: `ss -tan` shows old connections in `TIME-WAIT`. The
  option goes before `bind()`, and the server you stop must have had it as well.
- Point 5: the exception comes from `listen()`. Return 4 from `main()`: the last line of the file gives it to
  `sys.exit()`.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `calc.py`:
""") + functions(*CALC), level=3)
            + instructor(tr("""
**Solution.** The functions of `calc.py`:
""") + functions(*CALC) + tr("""
`socket.create_server(("", port))` is as good as `listen()`: it sets `SO_REUSEADDR` by itself. A thread per client is
accepted too. The evaluation calls the server by an address other than 127.0.0.1.
""")),
        )
        self._elements(part2, report, (
            ("calc_remote", 4, tr("a client of another machine gets the right answers to several lines, however they"
                                  " are cut")),
            ("calc_next", 3, tr("the next clients are served after one that left in the middle of a line")),
            ("calc_reset", 3, tr("the server goes on after a client that resets the connection")),
            ("calc_restart", 3, tr("stopped and started again at once on the same port")),
            ("calc_busy", 3, tr("a port in use: one message that names it, no traceback, status 4")),
        ))

        # -- part 3 ----------------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Many clients at the same time"))
        self.question_dummy(
            section=self.section(0),
            title=tr("room.py: a chat room"),
            hash="2dd7e49212e0cd87",
            description=tr("""
Sections @@ref:threads@@ and @@ref:slow@@. `room.py PORT` is a room where people talk; the top of the file has the exact
form of the lines. One member writes, all the others read, and nobody waits for anybody.

1. Write `main()`: one thread per client.
2. Write `member()`: the name first, then the messages; at the end, whatever its cause, the member leaves `members`. A
   name that never comes must not stop the others: a client may connect and say nothing.
3. Write `tell()`. Try with three `nc localhost 9000`.
4. Now a member that is there but **no longer reads**: its computer sleeps. The messages for it pile up, then
   `sendall()` waits, and the whole room with it. Make sure that the others go on talking without a delay; the one that
   does not read may be put out.
5. `try-server room 9000` plays all this: forty members, one that leaves without a goodbye, one that stops reading.

A line has fewer than 1000 bytes.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:threads@@: one thread per client, the lock. Section @@ref:slow@@: why `sendall()` waits, and
three ways not to wait.
"""))
            + hint(tr("""
**Hint 2.**

- Nothing but `accept()` and the start of the thread in the main loop: a `recv()` of the name there would let one silent
  client close the door.
- `tell()` goes through `members` while other threads change it: take the lock there, and around each change. A
  `threading.Lock` cannot be taken twice by the same thread: call `tell()` *after* the block that holds it.
- A client that leaves may give `b""` or a `ConnectionResetError`: both lead to the same end of `member()`. A client
  that left before it gave its name was never there: say nothing.
- To see point 4 by hand: `nc localhost 9000`, a name, then Ctrl-Z. `ss -tn` shows its `Recv-Q` and your `Send-Q` grow.
- `client.send(data, socket.MSG_DONTWAIT)` raises `BlockingIOError` when nothing fits, and may take only a part of the
  line. In both cases this member is lost: `client.shutdown(socket.SHUT_RDWR)` makes the `recv()` of its own thread
  return, and this thread does the usual goodbye.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `room.py`:
""") + functions(*ROOM), level=3)
            + instructor(tr("""
**Solution.** The functions of `room.py`:
""") + functions(*ROOM) + tr("""
Other good ways: a queue and a second thread per member, `asyncio` (its writers keep what cannot be sent yet), or a
time-out for sending only (`SO_SNDTIMEO`), as long as the room is not stopped for more than a second. The member that
does not read gets some megabytes before `sendall()` waits: a test with a few lines shows nothing.
""")),
        )
        self._elements(part3, report, (
            ("room_relay", 5, tr("a message goes to all the others, in the right form, and not to its author")),
            ("room_silent", 4, tr("a client that says nothing, not even its name, stops nobody")),
            ("room_moves", 4, tr("arrivals and departures are told once, also after a reset, and the room goes on")),
            ("room_crowd", 3, tr("forty members: a message reaches all of them")),
            ("room_stuck", 4, tr("a member that no longer reads does not stop the messages of the others")),
        ))

        # -- part 4 ----------------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Binary messages"))
        self.question_dummy(
            section=self.section(0),
            title=tr("digest.py: a header, then a payload"),
            hash="23eba9d6b29dabc0",
            description=tr("""
Section @@ref:binary@@. A client of `digest.py PORT` sends messages; each one is answered by the {hash} digest of its
payload. The top of the file describes the header.

1. Write `receive(client, size)`: exactly `size` bytes, or `EOFError`. The rest of the program depends on it.
2. Write `serve()`: a header, its payload, an answer; then the next message on the same connection. A payload may be
   empty, and may hold any byte.
3. Write `main()`: a client that leaves in the middle of a message must not stop the server.
4. A size above {limit} bytes: the answer is a message of kind `ERROR` with an empty payload, then the server closes the
   connection **without reading the payload**.

`nc` is of no use here. `try-server digest 9000` sends messages whole, cut in the middle of the header, stuck together,
empty and large, and prints what comes back in hexadecimal. `printf 'abc' | {hash}sum` gives the digest to compare with.
""").format(hash=d.plan["digest"]["hash"], limit=d.plan["digest"]["limit"])
            + hint(tr("""
**Hint 1.** Section @@ref:binary@@: `struct`, the letters of each size, and the reason for the `!`. Section
@@ref:stream@@: read exactly a number of bytes.
"""))
            + hint(tr("""
**Hint 2.**

- `struct.Struct(...)` with one letter per field, in the order of the header, after a `!`. Its `.size` is what
  `receive()` must bring before `unpack()`.
- `recv(n)` returns *at most* n bytes: ask each time for what is still missing, `size - len(data)`. The header can be
  cut as well as the payload.
- Never read more than you need: with exact sizes, the beginning of the next message stays in the kernel until you ask
  for it.
- `receive(client, 0)` must return `b""` without calling `recv()`: with a loop `while len(data) < size` it does.
- The digest is `bytes`, of a fixed size for each algorithm: its length goes into the header of the answer.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `digest.py`:
""") + functions(*DIGEST), level=3)
            + instructor(tr("""
**Solution.** `HEADER` and the functions of `digest.py`:
""") + functions(*DIGEST)),
        )
        self._elements(part4, report, (
            ("digest_one", 3, tr("one message, one answer: right header, right digest")),
            ("digest_cut", 4, tr("messages cut anywhere, also in the middle of the header")),
            ("digest_together", 4, tr("several messages that arrive together all get their answer")),
            ("digest_sizes", 3, tr("an empty payload, every byte from 0 to 255, a large payload")),
            ("digest_left", 2, tr("the server goes on after a client that left in the middle of a message")),
            ("digest_limit", 2, tr("a size above the limit: an error message, the connection closed, the next client"
                                   " served")),
        ))

        # -- part 5 ----------------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — UDP: what is lost and what comes twice"))
        self.increment_section_counter(0)
        self.question_dummy(
            section=self.section(1),
            title=tr("ask.py: a client that asks again"),
            hash="0a85b22ea5325449",
            description=_by_language(tr("""
Section @@ref:udp@@. `ask.py HOST PORT ITEM` takes one item from a stock. `hub` has four UDP servers:

| port | behaviour |
|---|---|
| {stock} | answers at once |
| {deaf} | answers the {tries}th request only: the others were "lost" |
| {mixed} | sends first an answer to another request, then one that comes from another port, then the right one |
| {mute} | never answers |

1. Write `ask()` with one request and one answer. Try it: `./ask.py hub {stock} {item}`.
2. No answer after {delay} s: send **the same request** again, from the same socket; {tries} requests in all. After the
   last one, wait {delay} s again, then give up (`TimeoutError`; `main()` turns it into the status 4).
3. An answer that is not for this request, or that does not come from this server, is dropped. The program then waits
   for the rest of the delay, no more and no less.

`tcpdump -n -i any -A udp` in a second terminal shows the datagrams that leave and arrive.
"""), delay=_in_prose(udp["delay"]), tries=udp["tries"], item=next(iter(udp["stock"])),
            **{name: hub[name] for name in ("stock", "deaf", "mixed", "mute")})
            + hint(tr("""
**Hint 1.** Section @@ref:udp@@: what `connect()` does for a client, why a request has a number, and the time that is
left.
"""))
            + hint(_by_language(tr("""
**Hint 2.**

- Choose the number once, before the loop. A new number for each attempt makes a new request, and the server would take
  several items.
- `recv()` raises `TimeoutError` when the time-out of the socket is over. Two loops: the outer one counts the requests,
  the inner one receives until the delay is over.
- `time.monotonic() + DELAY`, computed when the request is sent, is the end of the wait. Before each `recv()`, the
  time-out is what is left until then. With a time-out of {delay} s after each wrong answer, somebody who sends you
  rubbish makes you wait for ever.
- With `connect()`, an address where nobody listens gives `ConnectionRefusedError`: it is an `OSError` too, `main()`
  treats it.
"""), delay=_in_prose(udp["delay"])), level=2)
            + hint(tr("""
**Hint 3.** The function `ask()`:
""") + functions(*ASK), level=3)
            + instructor(tr("""
**Solution.** The function `ask()`:
""") + functions(*ASK) + tr("""
Without `connect()`, `recvfrom()` gives the sender of each datagram, to compare with the address of the server (the IP
address, not the name).
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("stock.py: a server that takes once"),
            hash="aa23d411ff996f2e",
            description=tr("""
The other side: `stock.py PORT` keeps the stock. `take(item)` is given, and each call takes one item: the text it
returns is what follows the number in the answer.

1. Write the loop: receive, take, answer. A datagram that is not a request is ignored.
2. A request that comes a second time was already done; its answer was lost. Send the same answer again and take
   nothing. Two different clients may well choose the same number.

Try it with your own `ask.py`, with `nc -u localhost 9000`, and with `try-server stock 9000`.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:udp@@: the small server, and what a server must remember.
"""))
            + hint(tr("""
**Hint 2.**

- One socket and one loop are enough for all the clients: `recvfrom()` gives the address to which `sendto()` answers.
- A dictionary keeps what was answered. Its key must tell two clients apart: the address that `recvfrom()` gives (a
  pair: host and port), together with the number.
- `data.decode().split()` gives three words, or something else for a datagram that is not a request.
"""), level=2)
            + hint(tr("""
**Hint 3.** The function `main()`:
""") + functions(*STOCK), level=3)
            + instructor(tr("""
**Solution.** The function `main()`:
""") + functions(*STOCK) + tr("""
A real server would forget the old answers after some minutes; the memory of this one grows for ever.
""")),
        )
        self._elements(part5, report, (
            ("ask_answer", 2, tr("ask.py: one request, the answer printed")),
            ("ask_again", 4, tr("ask.py: the same request again after the delay, until the answer comes")),
            ("ask_foreign", 2, tr("ask.py: an answer to another request, or from somebody else, is dropped")),
            ("ask_gives_up", 2, tr("ask.py: the right number of requests, then status 4 and nothing printed")),
            ("stock_answers", 2, tr("stock.py: each request takes one item, an unknown item gets its answer")),
            ("stock_once", 4, tr("stock.py: a request that comes again gets the same answer and takes nothing")),
            ("stock_two", 2, tr("stock.py: the same number from two clients makes two requests")),
        ))

        # -- part 6 ----------------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — From a program to a service"))
        self.question_dummy(
            section=self.section(0),
            title=tr("{service}.py becomes a service").format(service=d.service),
            hash="42b516e5d259f2a9",
            description=_by_language(tr("""
Section @@ref:service@@. On `prod`, `/opt/{service}/{service}.py PORT` works: it sends a report of {lines} lines to each
client, one after the other, and a report takes {seconds:.1f} s. Try it in a terminal, with `nc localhost {port}` in
another one (type a name). It is not fit for service yet.

1. Create the system account `{account}`, then a unit `{service}.service` that runs the program on port **{port}** under
   this account. The service is active, and starts with the machine.
2. Whatever ends the program with an error, it comes back by itself.
3. The line `report sent to ...` must be in the journal **as soon as** the report is sent: `journalctl -u {service} -f`.
4. Change the program: on **SIGTERM** it finishes the report it is sending, if there is one, then ends with status 0.
   With nobody there, it ends at once. Try it with `systemctl restart {service}` during a report: the client gets its
   last line.

`try-server service {port}`, on `prod`, asks for a report from another machine. Leave the program at its place,
`/opt/{service}/{service}.py`, with the port as its argument: the evaluation runs a copy of it to send it signals. It
also asks your service for one report: one more line in your journal at each evaluation.
"""), service=d.service, account=service["account"], port=service["port"], lines=service["lines"],
            seconds=_in_prose(service["seconds"]))
            + hint(tr("""
**Hint 1.** Section @@ref:service@@ has a complete unit, the command that creates an account, the two ways to have the
lines at once, and what Python does when a signal comes.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl status {service}` and `journalctl -u {service}` say why a service does not start. After a change of the
  unit: `systemctl daemon-reload`, then `systemctl restart {service}`. After a change of the program: `restart` alone.
- `enabled` and `active` are two things: `enable --now` does both.
- `Restart=` has the values `on-failure` and `always`, among others.
- The signal can come at two moments. *During a report*: the function must return normally, so that the report goes on.
  *While `accept()` waits*: a function that only sets a variable changes nothing, `accept()` goes on waiting. If the
  function closes the listening socket, the client being served is not touched, and the next `accept()` raises
  `OSError`: this is the time to return 0.
- To try without systemd: `python3 {service}.py 9000`, and from another terminal `kill PID`; `echo $?` in the first one.
""").format(service=d.service), level=2)
            + hint(tr("""
**Hint 3.** The account:
""") + _code(account_cmd(d)) + tr("""
The unit `/etc/systemd/system/{service}.service`:
""").format(service=d.service) + _code(fill(d.plan, SERVICE_UNIT)) + tr("""
In the program, `flush=True` in the `print()` of `report()`, `import signal`, and this `main()`:
""") + functions(SERVICE_MAIN), level=3)
            + instructor(tr("""
**Solution.** On `prod`:
""") + _code(account_cmd(d)) + tr("""
`/etc/systemd/system/{service}.service`:
""").format(service=d.service) + _code(fill(d.plan, SERVICE_UNIT)) + tr("""
In `/opt/{service}/{service}.py`: `import signal`; `print("report sent to", address[0], address[1], flush=True)`; and
""").format(service=d.service) + functions(SERVICE_MAIN) + tr("""
Then:
""") + _code(f"systemctl daemon-reload\nsystemctl enable --now {d.service}") + tr("""
`Environment=PYTHONUNBUFFERED=1` in the unit is as good as `flush=True`. Another way to stop: the function sets a
variable, and the listening socket has a time-out of half a second (the sockets that `accept()` returns do not inherit
it).
""")),
        )
        self._elements(part6, report, (
            ("service_active", 4, tr("the service is active and enabled, and sends its report on the right port")),
            ("service_account", 3, tr("it runs under its own account")),
            ("service_stops_busy", 2, tr("SIGTERM during a report: the report is finished, then status 0")),
            ("service_stops_idle", 2, tr("SIGTERM while nobody is there: status 0, at once")),
            ("service_journal", 3, tr("the line of a report is in the journal as soon as it is sent")),
            ("service_crash", 2, tr("the unit starts the program again after a crash")),
        ))

        # -- part 7 ----------------------------------------------------------------------------
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — Three programs to repair"))
        self.increment_section_counter(0)
        says, look, cause = ticket(d, "upload")
        self.question_dummy(
            section=self.section(1),
            title=tr("Ticket 1: repair/upload.py"),
            hash="380fde944b4275e8",
            description=tr("""
Section @@ref:look@@. The three programs of `repair/` were written by somebody who has left. The protocol, at the top of
each file, is right; the code has **one fault**. Look at the program from outside first, then change as little as you
can.

`upload.py HOST PORT FILE` sends a file to a server, which says how many bytes it received. `hub` has such a server on
port **{port}**. The user writes:

""").format(port=hub["upload"]) + says + tr("""

Try it with `samples/numbers.txt` and `samples/photo.bin`: both must arrive whole, and the program must print the answer
of the server.
""")
            + hint(tr("""
**Hint 1.** Sections @@ref:client@@ and @@ref:stream@@; section @@ref:look@@ for the tools. `strace` shows what the
program asks the kernel to do, whatever its code says.
"""))
            + hint(tr("""
**Hint 2.** """) + look + no_tr("\n"), level=2)
            + hint(tr("""
**Hint 3.** """) + cause + no_tr("\n") + repair_lines(d, "upload"), level=3)
            + instructor(tr("""
**Solution.** """) + cause + no_tr("\n") + repair_lines(d, "upload")),
        )
        says, look, cause = ticket(d, "status")
        self.question_dummy(
            section=self.section(1),
            title=tr("Ticket 2: repair/status.py"),
            hash="ce133e75a509cf79",
            description=tr("""
`status.py PORT` runs on every machine and tells the monitoring how it is. The user writes:

""") + says + tr("""

Start it on `dev`, then `try-server status 9000` plays the monitoring from `hub`: it connects, sends nothing, and reads
until the end, twice.
""")
            + hint(tr("""
**Hint 1.** Sections @@ref:server@@ and @@ref:port@@. Compare what you see with `nc` from `dev`, with `try-server`, and
what the top of the file says of a client.
"""))
            + hint(tr("""
**Hint 2.** """) + look + no_tr("\n"), level=2)
            + hint(tr("""
**Hint 3.** """) + cause + no_tr("\n") + repair_lines(d, "status"), level=3)
            + instructor(tr("""
**Solution.** """) + cause + no_tr("\n") + repair_lines(d, "status")),
        )
        says, look, cause = ticket(d, "sensors")
        self.question_dummy(
            section=self.section(1),
            title=tr("Ticket 3: repair/sensors.py"),
            hash="7c14691a3ea4bb76",
            description=tr("""
`sensors.py PORT` receives the measures of sensors over UDP. The user writes:

""") + says + tr("""

Start it on `dev`; `try-server sensors 9000` plays two sensors from `hub`, `roof` and `cellar`. By hand:
`nc -u localhost 9000`, then `roof 12 15 11`.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:udp@@, the three remarks after the small server.
"""))
            + hint(tr("""
**Hint 2.** """) + look + no_tr("\n"), level=2)
            + hint(tr("""
**Hint 3.** """) + cause + no_tr("\n") + repair_lines(d, "sensors"), level=3)
            + instructor(tr("""
**Solution.** """) + cause + no_tr("\n") + repair_lines(d, "sensors")),
        )
        self._elements(part7, report, (
            ("upload", 5, tr("upload.py sends a small and a large file whole, and prints the answer of the server")),
            ("status", 5, tr("status.py gives its three lines to clients of another machine, then closes")),
            ("sensors", 5, tr("sensors.py answers every sensor, also for a long list of measures")),
        ))

        # -- bonus: tls ------------------------------------------------------------------------
        bonus_tls = self.add_grade_part(no_tr("bonus_tls"), tr("Bonus — The same over TLS"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: tls_server.py and tls_client.py"),
            hash="0ceb743a2a9fbcb9",
            description=tr("""
Section @@ref:tls@@. In `tls/`: `authority.pem`, the certificate of an authority; `dev.pem` and `dev.key`, a certificate
for the name `dev`, signed by this authority, and its private key.

1. `tls_server.py PORT CERTIFICATE KEY`: one line in, one line out, over TLS, for one client after the other. A client
   that speaks no TLS or refuses the certificate must not stop the server:
   `./tls_server.py 9000 tls/dev.pem tls/dev.key`, then `try-server tls 9000`.
2. `tls_client.py HOST PORT AUTHORITY TEXT`: sends a line, prints the answer. It must refuse a server that it cannot
   trust, and send it nothing.

| command | what must happen |
|---|---|
| `./tls_client.py hub {right} tls/authority.pem hello` | the answer |
| `./tls_client.py hub {name} tls/authority.pem hello` | the certificate is for another name: status 4 |
| `./tls_client.py hub {stranger} tls/authority.pem hello` | signed by an unknown authority: status 4 |
""").format(right=hub["tls"], name=hub["tls_name"], stranger=hub["tls_stranger"])
            + hint(tr("""
**Hint 1.** Section @@ref:tls@@ has both contexts, and says where the handshake happens on each side.
"""))
            + hint(tr("""
**Hint 2.**

- The client: `ssl.create_default_context(cafile=...)` checks everything, as long as you give `server_hostname`.
- The server: `wrap_socket()` belongs in the `try` that protects the loop, with `accept()` outside of it. `ssl.SSLError`
  is an `OSError`.
- `openssl s_client -connect localhost:9000 -CAfile tls/authority.pem` is a client by hand,
  `openssl x509 -in tls/dev.pem -noout -text` shows a certificate.
"""), level=2)
            + hint(tr("""
**Hint 3.** The function `main()` of the server:
""") + functions(*TLS_SERVER) + tr("""
The function `ask()` of the client:
""") + functions(*TLS_CLIENT), level=3)
            + instructor(tr("""
**Solution.** The function `main()` of the server:
""") + functions(*TLS_SERVER) + tr("""
The function `ask()` of the client:
""") + functions(*TLS_CLIENT) + tr("""
A client that connects and says nothing would still stop this server: a time-out on `client` before `wrap_socket()`, or
a thread per client, is the next step.
""")),
        )
        self._elements(bonus_tls, report, (
            ("tls_server", 2, tr("the server answers over TLS with its certificate")),
            ("tls_failed", 2, tr("the server goes on after sessions that fail")),
            ("tls_client", 2, tr("the client accepts the right server only, and sends nothing to the others")),
        ), bonus=True)

        # -- bonus: loop -----------------------------------------------------------------------
        bonus_loop = self.add_grade_part(no_tr("bonus_loop"), tr("Bonus — One thread for two hundred clients"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: loop.py: one loop"),
            hash="5bbd4c63757afbef",
            description=tr("""
Section @@ref:loop@@. `loop.py PORT` answers lines, for two hundred clients connected at the same time, **without a
thread or a process for each of them** (up to eight threads are accepted). `answer()` is given.

1. Use `selectors`, or `asyncio`.
2. A line may come in pieces, with other clients served in between.
3. A client may ask for an answer of several megabytes and read it much later. The others do not wait, and the answer is
   whole in the end.

`try-server loop 9000` plays these clients. `ps -o nlwp,rss -C python3` shows the number of threads of your program, and
its memory.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:loop@@ has the beginning of the loop with `selectors`, and a small server with `asyncio`.
"""))
            + hint(tr("""
**Hint 2.**

- With `asyncio`: `await reader.readline()` gives a line, or `b""` at the end; `await writer.drain()` after each
  `write()`. A client that leaves badly raises `ConnectionError`.
- With `selectors`: give each client a dictionary with two buffers as `data`. Received: the whole lines are taken out,
  the rest stays. To send: `send()` returns how much went; keep the rest, and ask for `EVENT_WRITE` only while there is
  some.
- `setblocking(False)` on each new socket. `BlockingIOError` means that you read or wrote without being told to.
"""), level=2)
            + hint(tr("""
**Hint 3.** With `import selectors` at the top of `loop.py`:
""") + functions(*LOOP), level=3)
            + instructor(tr("""
**Solution.** With `import selectors` at the top of `loop.py`:
""") + functions(*LOOP) + tr("""
`asyncio.start_server()` does the same in fifteen lines.
""")),
        )
        self._elements(bonus_loop, report, (
            ("loop_crowd", 3, tr("two hundred clients at the same time, with eight threads at most")),
            ("loop_cut", 1, tr("a line in two pieces, another client served in between")),
            ("loop_lazy", 2, tr("a very long answer read late: the others do not wait, the answer is whole")),
        ), bonus=True)

        # -- bonus: activation -------------------------------------------------------------------
        bonus_activation = self.add_grade_part(no_tr("bonus_activation"), tr("Bonus — A port held by systemd"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: {name}: started by its first client").format(name=d.activated),
            hash="b83f71972dbe6d05",
            description=tr("""
Section @@ref:activation@@. On `prod`, `/opt/{name}/{name}.py PORT` sends one line to each client. It is seldom used: it
must not run until somebody comes.

1. Write `{name}.socket` for the port **{port}**: active, and enabled for the next boot.
2. Write `{name}.service`, which the socket starts. It is not enabled itself.
3. Change the program: it takes the socket that systemd gives.

`systemctl list-sockets` shows who holds the port, `try-server activation {port}` on `prod` is the client that wakes the
program up. To see it again: `systemctl stop {name}.service`.
""").format(name=d.activated, port=activation["port"])
            + hint(tr("""
**Hint 1.** Section @@ref:activation@@ has the `.socket` unit, and the line of Python that takes the inherited socket.
Section @@ref:service@@ has the form of a `.service` unit.
"""))
            + hint(tr("""
**Hint 2.**

- Two files with the same name, `.socket` and `.service`: this is how systemd knows what to start. `daemon-reload`, then
  `systemctl enable --now {name}.socket`.
- `Address already in use` in `journalctl -u {name}`: the program still calls `create_server()`. The socket it gets is
  bound and listens already: `accept()` is the first call.
- When the service fails several times in a row, systemd gives up and closes the socket: after your correction,
  `systemctl reset-failed {name}.service`, then `systemctl restart {name}.socket`.
""").format(name=d.activated), level=2)
            + hint(tr("""
**Hint 3.** `/etc/systemd/system/{name}.socket`:
""").format(name=d.activated) + _code(fill(d.plan, SOCKET_UNIT)) + tr("""
`/etc/systemd/system/{name}.service`:
""").format(name=d.activated) + _code(fill(d.plan, ACTIVATED_UNIT)) + tr("""
`main()` of the program, with `import os` at the top:
""") + functions(ACTIVATED_MAIN), level=3)
            + instructor(tr("""
**Solution.** `/etc/systemd/system/{name}.socket`:
""").format(name=d.activated) + _code(fill(d.plan, SOCKET_UNIT)) + tr("""
`/etc/systemd/system/{name}.service`:
""").format(name=d.activated) + _code(fill(d.plan, ACTIVATED_UNIT)) + tr("""
`main()` of the program, with `import os` at the top:
""") + functions(ACTIVATED_MAIN) + tr("""
Then:
""") + _code(f"systemctl daemon-reload\nsystemctl enable --now {d.activated}.socket")),
        )
        self._elements(bonus_activation, report, (
            ("activation_socket", 2, tr("systemd holds the port, at the next boot too, and the program is not "
                                        "started by itself")),
            ("activation_reply", 2, tr("a client gets its line")),
        ), bonus=True)


_TRANSLATIONS = {'fr': {
    "Sockets: clients and servers in Python (TCP, UDP, threads, framing, service)": "Sockets : clients et serveurs en Python (TCP, UDP, threads, délimitation des messages, service)",
    "**Contents**\n": """**Sommaire**
""",
    "What a socket is": "Ce qu'est une socket",
    """
A **socket** is the end of a conversation inside a program. The kernel does the work of TCP, UDP and IP; the program
gets an object on which it writes and reads bytes, much like a file.

```
   program A                                       program B
   socket  <---- 192.0.2.1:40312  TCP  192.0.2.2:5000 ---->  socket
```

A socket is created with a family and a type:

| in Python | meaning |
|---|---|
| `socket.AF_INET`, `socket.AF_INET6` | IPv4, IPv6 |
| `socket.SOCK_STREAM` | TCP: a **stream** of bytes, in order, nothing lost |
| `socket.SOCK_DGRAM` | UDP: separate **datagrams**, each one may be lost, doubled or late |

An address is a pair `(host, port)`, for example `("192.0.2.2", 5000)`. The host may be a name; `""` means *every
address of this machine* and is used by servers. A TCP connection is known by four values: the address and the port of
each side. This is why a server can talk to a thousand clients on its single port.

Sockets carry **bytes**, never text. `"héllo".encode()` makes bytes from a text, `data.decode()` makes a text from
bytes (UTF-8 when nothing else is said).
""": """
Une **socket** est l'extrémité d'une conversation, dans un programme. Le noyau fait le travail de TCP, d'UDP et d'IP ;
le programme reçoit un objet sur lequel il écrit et lit des octets, un peu comme un fichier.

```
   programme A                                     programme B
   socket  <---- 192.0.2.1:40312  TCP  192.0.2.2:5000 ---->  socket
```

Une socket est créée avec une famille et un type :

| en Python | signification |
|---|---|
| `socket.AF_INET`, `socket.AF_INET6` | IPv4, IPv6 |
| `socket.SOCK_STREAM` | TCP : un **flux** d'octets, dans l'ordre, sans perte |
| `socket.SOCK_DGRAM` | UDP : des **datagrammes** séparés, chacun peut être perdu, doublé ou en retard |

Une adresse est un couple `(hôte, port)`, par exemple `("192.0.2.2", 5000)`. L'hôte peut être un nom ; `""` signifie
*toutes les adresses de cette machine* et sert aux serveurs. Une connexion TCP est identifiée par quatre valeurs :
l'adresse et le port de chaque côté. C'est pourquoi un serveur peut parler à mille clients sur son unique port.

Les sockets transportent des **octets**, jamais du texte. `"héllo".encode()` fait des octets à partir d'un texte,
`data.decode()` fait un texte à partir d'octets (en UTF-8 si rien d'autre n'est précisé).
""",
    "A TCP client": "Un client TCP",
    """
```python
import socket

with socket.create_connection(("192.0.2.2", 5000), timeout=5) as server:
    server.sendall(b"time?\\n")
    data = server.recv(4096)
print(data.decode())
```

- `create_connection()` finds the address of a name, creates the socket and connects it. Without it, the three steps are
  `socket.socket()`, `settimeout()` and `connect()`.
- `sendall(data)` returns when the kernel has taken all the bytes. `send(data)` may take **only a part** of them and
  returns how many: the rest is for you to send. With a time-out on the socket and a few megabytes to send, this
  happens.
- `recv(4096)` waits until something is there, then returns **at least one byte and at most 4096**.
- `with` closes the socket at the end of the block, also after an error.
- The time-out holds for each operation, not for the whole conversation: five seconds *without anything*.
""": """
```python
import socket

with socket.create_connection(("192.0.2.2", 5000), timeout=5) as server:
    server.sendall(b"time?\\n")
    data = server.recv(4096)
print(data.decode())
```

- `create_connection()` cherche l'adresse d'un nom, crée la socket et la connecte. Sans elle, les trois étapes sont
  `socket.socket()`, `settimeout()` et `connect()`.
- `sendall(data)` se termine quand le noyau a pris tous les octets. `send(data)` peut n'en prendre **qu'une partie** et
  renvoie leur nombre : c'est à vous d'envoyer le reste. Avec un délai d'attente sur la socket et quelques mégaoctets à
  envoyer, cela arrive.
- `recv(4096)` attend qu'il y ait quelque chose, puis renvoie **au moins un octet et au plus 4096**.
- `with` ferme la socket à la fin du bloc, même après une erreur.
- Le délai d'attente vaut pour chaque opération, pas pour toute la conversation : cinq secondes *sans rien*.
""",
    "TCP carries bytes, not messages": "TCP transporte des octets, pas des messages",
    """
This is the most common fault of network programs. TCP keeps the order of the bytes and forgets how they were sent:

```
  sender:    send("one\\n")   send("two\\n")   send("three\\n")
  receiver:  recv() -> "on"   recv() -> "e\\ntwo\\nth"   recv() -> "ree\\n"
```

On one machine, with short messages, a `recv()` often returns exactly what a `send()` sent. The program seems right, and
breaks on a real network, or with a longer message. So the two programs need a rule that says **where a message ends**:

| rule | how to read |
|---|---|
| a mark, often the end of the line | read until the mark is there; what comes after it belongs to the next message |
| a length, sent first | read exactly this number of bytes |
| the end of the connection | read until `recv()` returns `b""` |

`recv()` returns `b""` in one case only: the other side closed its half of the connection, and nothing will ever come
again. It is not an empty message. A loop that forgets this case turns for ever, at full speed.

The usual shape keeps what was received and not used yet:

```python
def first_word(sock):
    data = b""
    while b" " not in data:
        piece = sock.recv(4096)
        if not piece:
            raise EOFError("closed before the end of the word")
        data += piece
    word, rest = data.split(b" ", 1)
    return word, rest
```

`rest` must not be thrown away: it is the beginning of what follows.

**Closing one half.** A client that sends until the end, then waits for an answer, cannot close its socket: it would not
receive the answer. `sock.shutdown(socket.SHUT_WR)` says "I have sent everything" and leaves the other direction open.
""": """
C'est l'erreur la plus courante des programmes réseau. TCP conserve l'ordre des octets et oublie comment ils ont été
envoyés :

```
  émetteur :   send("one\\n")   send("two\\n")   send("three\\n")
  récepteur :  recv() -> "on"   recv() -> "e\\ntwo\\nth"   recv() -> "ree\\n"
```

Sur une seule machine, avec des messages courts, un `recv()` renvoie souvent exactement ce qu'un `send()` a envoyé. Le
programme semble juste, et casse sur un vrai réseau, ou avec un message plus long. Les deux programmes ont donc besoin
d'une règle qui dit **où finit un message** :

| règle | comment lire |
|---|---|
| une marque, souvent la fin de la ligne | lire jusqu'à la marque ; ce qui vient après appartient au message suivant |
| une longueur, envoyée d'abord | lire exactement ce nombre d'octets |
| la fin de la connexion | lire jusqu'à ce que `recv()` renvoie `b""` |

`recv()` renvoie `b""` dans un seul cas : l'autre côté a fermé sa moitié de la connexion, et plus rien ne viendra
jamais. Ce n'est pas un message vide. Une boucle qui oublie ce cas tourne sans fin, à pleine vitesse.

La forme habituelle garde ce qui a été reçu et pas encore utilisé :

```python
def first_word(sock):
    data = b""
    while b" " not in data:
        piece = sock.recv(4096)
        if not piece:
            raise EOFError("closed before the end of the word")
        data += piece
    word, rest = data.split(b" ", 1)
    return word, rest
```

Il ne faut pas jeter `rest` : c'est le début de ce qui suit.

**Fermer une moitié.** Un client qui envoie jusqu'à la fin, puis attend une réponse, ne peut pas fermer sa socket : il
ne recevrait pas la réponse. `sock.shutdown(socket.SHUT_WR)` dit « j'ai tout envoyé » et laisse l'autre sens ouvert.
""",
    "A TCP server": "Un serveur TCP",
    """
```python
import socket

server = socket.create_server(("", 5000))
while True:
    client, address = server.accept()
    with client:
        client.sendall(b"hello\\n")
```

There are two kinds of sockets here. `server` **listens**: no byte ever goes through it. Each `accept()` waits for a
client and returns a **new socket** connected to that one client, with its address. `create_server()` does in one call
what is written in full like this:

```python
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(("", 5000))
server.listen()
```

(and it sets one option more: section @@ref:port@@).

This server deals with **one client at a time**. The connections of the others are not refused: the kernel accepts them
and keeps them in a queue until the next `accept()`. They wait.

A server must live longer than its clients. An exception that comes from *one* client must be caught inside the loop,
and the next client is served. Caught outside, or not caught, it ends the server for everybody.
""": """
```python
import socket

server = socket.create_server(("", 5000))
while True:
    client, address = server.accept()
    with client:
        client.sendall(b"hello\\n")
```

Il y a ici deux sortes de sockets. `server` **écoute** : aucun octet n'y passe jamais. Chaque `accept()` attend un client
et renvoie une **nouvelle socket**, connectée à ce seul client, avec son adresse. `create_server()` fait en un appel ce
qui s'écrit en entier ainsi :

```python
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(("", 5000))
server.listen()
```

(et elle active une option de plus : section @@ref:port@@).

Ce serveur s'occupe d'**un client à la fois**. Les connexions des autres ne sont pas refusées : le noyau les accepte et
les garde dans une file d'attente jusqu'au prochain `accept()`. Ils attendent.

Un serveur doit vivre plus longtemps que ses clients. Une exception qui vient d'*un* client doit être attrapée à
l'intérieur de la boucle, et le client suivant est servi. Attrapée à l'extérieur, ou pas attrapée, elle arrête le serveur
pour tout le monde.
""",
    "The port of a server": "Le port d'un serveur",
    """
**The address.** `bind(("", 5000))` receives the clients that come by any address of the machine.
`bind(("127.0.0.1", 5000))` receives those of the same machine only; the others get *Connection refused*, and every test
made on the machine itself succeeds.

**A port in use.** Two programs cannot listen on the same port: the second `bind()` raises
`OSError: [Errno 98] Address already in use`. Ports below 1024 are for root.

**The minute after.** Stop a server that had clients, start it again: the same error may come, though no program listens
any more. The side that closes a connection first keeps it in the state `TIME-WAIT` for 60 seconds, in case a late
packet comes, and this old connection holds the port. `ss -tan` shows it. For a server it is of no use, and one option
set **before** `bind()` allows the port to be taken again:

```python
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
```

The old connection must have been made with the option too: after you add the line, the first restart may still fail.
The option never allows two programs to listen at the same time. `create_server()` sets it by itself.
""": """
**L'adresse.** `bind(("", 5000))` reçoit les clients qui arrivent par n'importe quelle adresse de la machine.
`bind(("127.0.0.1", 5000))` ne reçoit que ceux de la machine elle-même ; les autres obtiennent *Connection refused*, et
tous les essais faits sur la machine réussissent.

**Un port occupé.** Deux programmes ne peuvent pas écouter sur le même port : le second `bind()` lève
`OSError: [Errno 98] Address already in use`. Les ports inférieurs à 1024 sont réservés à root.

**La minute d'après.** Arrêtez un serveur qui avait des clients, relancez-le : la même erreur peut venir, alors
qu'aucun programme n'écoute plus. Le côté qui ferme une connexion le premier la garde dans l'état `TIME-WAIT` pendant 60
secondes, au cas où un paquet arriverait en retard, et cette ancienne connexion retient le port. `ss -tan` la montre.
Pour un serveur, elle ne sert à rien, et une option activée **avant** `bind()` permet de reprendre le port :

```python
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
```

L'ancienne connexion doit avoir été faite avec l'option elle aussi : après l'ajout de la ligne, le premier redémarrage
peut encore échouer. L'option ne permet jamais à deux programmes d'écouter en même temps. `create_server()` l'active
d'elle-même.
""",
    "When the other side misbehaves": "Quand l'autre côté se comporte mal",
    """
A program on a network talks to programs written by others, over cables that people unplug. What a TCP program sees:

| what happened | what your program gets |
|---|---|
| nobody listens on this port | `ConnectionRefusedError`, at once |
| the machine does not answer at all | `TimeoutError` after your time-out; without one, an error after 3 s to 2 min |
| the other side closed, or its program ended | `recv()` returns `b""` |
| the same, with bytes that it had not read | `ConnectionResetError` from `recv()` |
| you write to a connection that is gone | `BrokenPipeError` or `ConnectionResetError`, often at the second write only |
| the other side is there and says nothing | nothing: `recv()` waits, for ever without a time-out |

All these exceptions are kinds of `OSError`; `EOFError` is not, and `b""` is no exception at all: your code must look
for it.

**The exit status.** Other programs call yours. `sys.exit(0)` says that all went well, another number says what went
wrong; error messages go to the *standard error*, `print(..., file=sys.stderr)`, so that they never mix with the result.
An exception that nobody catches gives the status 1 and a *traceback*, which is for programmers.
""": """
Un programme réseau parle à des programmes écrits par d'autres, par des câbles que l'on débranche. Ce que voit un
programme TCP :

| ce qui s'est passé | ce que reçoit votre programme |
|---|---|
| personne n'écoute sur ce port | `ConnectionRefusedError`, tout de suite |
| la machine ne répond pas du tout | `TimeoutError` après votre délai d'attente ; sans délai, une erreur après 3 s à 2 min |
| l'autre côté a fermé, ou son programme s'est terminé | `recv()` renvoie `b""` |
| la même chose, avec des octets qu'il n'avait pas lus | `recv()` lève `ConnectionResetError` |
| vous écrivez dans une connexion disparue | `BrokenPipeError` ou `ConnectionResetError`, souvent à la seconde écriture seulement |
| l'autre côté est là et ne dit rien | rien : `recv()` attend, indéfiniment sans délai d'attente |

Toutes ces exceptions sont des sortes d'`OSError` ; `EOFError` n'en est pas une, et `b""` n'est pas une exception du
tout : c'est à votre code d'y penser.

**Le code de retour.** D'autres programmes appellent le vôtre. `sys.exit(0)` dit que tout s'est bien passé, un autre
nombre dit ce qui n'a pas marché ; les messages d'erreur vont sur la *sortie d'erreur*, `print(..., file=sys.stderr)`,
pour ne jamais se mêler au résultat. Une exception que personne n'attrape donne le code 1 et un *traceback*, qui
s'adresse aux programmeurs.
""",
    "Several clients at the same time": "Plusieurs clients en même temps",
    """
While `recv()` waits for one client, the program does nothing else. The simplest way out is one **thread** per client:
each one has its own conversation, and waits alone.

```python
import threading

def talk(client):
    with client:
        ...

while True:
    client, address = server.accept()
    threading.Thread(target=talk, args=(client,), daemon=True).start()
```

`accept()` must be alone in the main loop: whatever waits there makes everybody wait. `daemon=True` lets the program end
without waiting for its threads.

Threads share the variables of the program. When one adds to a dictionary while another goes through it, Python raises
`RuntimeError: dictionary changed size during iteration`. A **lock** is held by one thread at a time:

```python
lock = threading.Lock()

with lock:
    clients[client] = name
```

Hold it for a short time: all the other threads wait for it. Whatever happens, a client that is gone must leave the
shared dictionary; the end of its thread is the right place.
""": """
Pendant que `recv()` attend un client, le programme ne fait rien d'autre. La solution la plus simple est un **thread**
par client : chacun a sa propre conversation, et attend seul.

```python
import threading

def talk(client):
    with client:
        ...

while True:
    client, address = server.accept()
    threading.Thread(target=talk, args=(client,), daemon=True).start()
```

`accept()` doit être seul dans la boucle principale : tout ce qui attend à cet endroit fait attendre tout le monde.
`daemon=True` permet au programme de se terminer sans attendre ses threads.

Les threads partagent les variables du programme. Quand l'un ajoute un élément à un dictionnaire pendant qu'un autre le
parcourt, Python lève `RuntimeError: dictionary changed size during iteration`. Un **verrou** n'est tenu que par un
thread à la fois :

```python
lock = threading.Lock()

with lock:
    clients[client] = name
```

Gardez-le peu de temps : tous les autres threads l'attendent. Quoi qu'il arrive, un client parti doit quitter le
dictionnaire partagé ; la fin de son thread est le bon endroit.
""",
    "Somebody who does not read": "Quelqu'un qui ne lit pas",
    """
Bytes sent wait in two places: the send buffer of your kernel and the receive buffer of the other one. When a program
stops reading, both fill up, after some megabytes at most, and from then on `sendall()` **waits**. The thread that sends
is stuck, and everybody who waits for it too, in particular if it holds a lock.

What a server can do for a client that does not read:

- not wait: `client.send(data, socket.MSG_DONTWAIT)` returns at once. It takes what fits; it raises `BlockingIOError`
  when nothing fits;
- wait a little: `settimeout()` on the socket. It holds for `recv()` as well, which may not be what you want for a
  client that has nothing to say;
- give each client a queue (`queue.Queue`) and a second thread that empties it.

Then comes a choice: keep the client and lose messages, or put it out. A client that has fallen far behind is usually
put out. `client.shutdown(socket.SHUT_RDWR)` ends the conversation from any thread: the `recv()` that waits in another
thread returns `b""`. A `close()` does not wake it up.
""": """
Les octets envoyés attendent à deux endroits : le tampon d'émission de votre noyau et le tampon de réception de l'autre.
Quand un programme arrête de lire, les deux se remplissent, au bout de quelques mégaoctets au plus, et à partir de là
`sendall()` **attend**. Le thread qui envoie est bloqué, et tous ceux qui l'attendent aussi, en particulier s'il tient
un verrou.

Ce qu'un serveur peut faire pour un client qui ne lit pas :

- ne pas attendre : `client.send(data, socket.MSG_DONTWAIT)` se termine tout de suite. Il prend ce qui tient ; il lève
  `BlockingIOError` quand rien ne tient ;
- attendre un peu : `settimeout()` sur la socket. Il vaut aussi pour `recv()`, ce qui n'est peut-être pas ce que vous
  voulez pour un client qui n'a rien à dire ;
- donner à chaque client une file (`queue.Queue`) et un second thread qui la vide.

Vient alors un choix : garder le client et perdre des messages, ou l'exclure. Un client qui a pris beaucoup de retard est
en général exclu. `client.shutdown(socket.SHUT_RDWR)` met fin à la conversation depuis n'importe quel thread : le
`recv()` qui attend dans un autre thread renvoie `b""`. Un `close()` ne le réveille pas.
""",
    "Binary messages": "Messages binaires",
    """
Text protocols are easy to read, binary ones easy to cut: a **header** of a fixed size says what follows and how long it
is.

```
  +--------+--------+--------------------------+
  | type   | length |  payload, "length" bytes |
  +--------+--------+--------------------------+
```

The module `struct` turns numbers into bytes and back:

```python
import struct

header = struct.Struct("!HH")           # two numbers of 2 bytes
header.size                             # 4
header.pack(3, 700)                     # b'\\x00\\x03\\x02\\xbc'
header.unpack(b"\\x00\\x03\\x02\\xbc")      # (3, 700)
```

| letter | size | | letter | size |
|---|---|---|---|---|
| `B` | 1 byte | | `I` | 4 bytes |
| `H` | 2 bytes | | `Q` | 8 bytes |

The `!` is important. A number of several bytes can be written from either end; on a network the big end comes first
(*network byte order*). Without the `!`, Python uses the order of the processor, the other one on a PC, and it may add
empty bytes between the fields.

A payload may hold any byte, a newline or a zero, and may be empty: only its length says where it ends. A length sent by
somebody else is not to be trusted: a program that reserves memory for the size announced can be killed by one message
of a few bytes. A protocol sets a limit, and the server checks it **before** it reads the payload.
""": """
Les protocoles textuels sont faciles à lire, les protocoles binaires faciles à découper : un **en-tête** de taille fixe
dit ce qui suit et sur quelle longueur.

```
  +--------+----------+---------------------------------+
  | type   | longueur | charge utile, "longueur" octets |
  +--------+----------+---------------------------------+
```

Le module `struct` transforme des nombres en octets et inversement :

```python
import struct

header = struct.Struct("!HH")           # deux nombres de 2 octets
header.size                             # 4
header.pack(3, 700)                     # b'\\x00\\x03\\x02\\xbc'
header.unpack(b"\\x00\\x03\\x02\\xbc")      # (3, 700)
```

| lettre | taille | | lettre | taille |
|---|---|---|---|---|
| `B` | 1 octet | | `I` | 4 octets |
| `H` | 2 octets | | `Q` | 8 octets |

Le `!` est important. Un nombre de plusieurs octets peut s'écrire en commençant par un bout ou par l'autre ; sur un
réseau, l'octet de poids fort vient en premier (*network byte order*). Sans le `!`, Python prend l'ordre du processeur,
l'autre sur un PC, et peut ajouter des octets vides entre les champs.

La charge utile (*payload*) peut contenir n'importe quel octet, un saut de ligne ou un zéro, et peut être vide : seule sa
longueur dit où elle finit. Il ne faut pas faire confiance à une longueur envoyée par quelqu'un d'autre : un programme
qui réserve de la mémoire pour la taille annoncée peut être tué par un seul message de quelques octets. Un protocole fixe
une limite, et le serveur la vérifie **avant** de lire la charge utile.
""",
    "UDP: datagrams": "UDP : des datagrammes",
    """
No connection, no stream: each `sendto()` is one datagram, and each `recvfrom()` returns one, whole, with the address of
its sender.

```python
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
    server.bind(("", 5001))
    while True:
        data, address = server.recvfrom(2048)
        server.sendto(b"received: " + data, address)
```

- `recvfrom(10)` of a datagram of 100 bytes gives 10 bytes, and **the 90 others are lost**. Give the largest size of the
  protocol; about 1400 bytes go through any usual network in one packet.
- One socket serves all the clients: `address` says to whom the answer goes, port included.
- `connect(address)` sends nothing. It fixes the other side: `send()` and `recv()` can be used, and datagrams that come
  from **anybody else** are thrown away by the kernel. Good for a client, wrong for a server.

**A datagram can be lost**, the question or the answer, and nobody says so. The client sets a time-out and asks again.
Two problems follow:

- *the answer is late*, or comes from an earlier question. So each request carries a number, copied in the answer, and
  the client drops the answers with another number. Then it goes on waiting, for **the time that was left**;
- *the answer was lost, not the question*: the server receives the same request twice. For "what time is it?", no
  matter. For "take ten euros from my account", it must not be done twice: the server remembers which requests it has
  done, **by client and number**, and sends the same answer again.

The client must send the *same* number when it asks again: with a new one, the server sees a new request.
""": """
Pas de connexion, pas de flux : chaque `sendto()` est un datagramme, et chaque `recvfrom()` en renvoie un, entier, avec
l'adresse de son émetteur.

```python
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
    server.bind(("", 5001))
    while True:
        data, address = server.recvfrom(2048)
        server.sendto(b"received: " + data, address)
```

- `recvfrom(10)` sur un datagramme de 100 octets donne 10 octets, et **les 90 autres sont perdus**. Indiquez la plus
  grande taille du protocole ; environ 1400 octets passent sur tout réseau courant en un seul paquet.
- Une seule socket sert tous les clients : `address` dit à qui va la réponse, port compris.
- `connect(address)` n'envoie rien. Il fixe l'autre côté : `send()` et `recv()` deviennent utilisables, et les
  datagrammes qui viennent de **quelqu'un d'autre** sont jetés par le noyau. C'est bien pour un client, faux pour un
  serveur.

**Un datagramme peut se perdre**, la question ou la réponse, et personne ne le dit. Le client fixe un délai d'attente et
redemande. Deux problèmes en découlent :

- *la réponse est en retard*, ou répond à une question précédente. Chaque requête porte donc un numéro, recopié dans la
  réponse, et le client écarte les réponses qui ont un autre numéro. Puis il continue d'attendre, pendant **le temps qui
  restait** ;
- *c'est la réponse qui s'est perdue, pas la question* : le serveur reçoit deux fois la même requête. Pour « quelle heure
  est-il ? », peu importe. Pour « prenez dix euros sur mon compte », il ne faut pas le faire deux fois : le serveur
  retient les requêtes qu'il a exécutées, **par client et par numéro**, et renvoie la même réponse.

Le client doit envoyer le *même* numéro quand il redemande : avec un nouveau, le serveur voit une nouvelle requête.
""",
    "Looking at a program from outside": "Observer un programme de l'extérieur",
    """
A network program that "does not work" is doing something: look before you change it.

| command | what it shows |
|---|---|
| `ss -tlnp`, `ss -ulnp` | the ports that listen, TCP and UDP: on which address, which program |
| `ss -tnp` | the connections; `Recv-Q`: bytes the program has not read, `Send-Q`: bytes the other side has not taken |
| `nc HOST PORT` | a client by hand: what you type is sent line by line; `nc -u` for UDP, `nc -l PORT` for a server |
| `strace -f -e trace=network python3 PROGRAM ...` | every call to the kernel about sockets, its bytes and its result |
| `tcpdump -n -i any -A port 5000` | the packets: who sent what, and who ended the connection |

In the output of `strace`, a line without a result is where the program waits:

```
accept4(3, {sa_family=AF_INET, sin_port=htons(40312), sin_addr=inet_addr("192.0.2.1")}, [16], SOCK_CLOEXEC) = 4
recvfrom(4,
```

Then compare with what the program *should* do at this point: who must speak now? Who must close? The answer is in the
protocol, not in the code.
""": """
Un programme réseau qui « ne marche pas » fait pourtant quelque chose : regardez avant de le modifier.

| commande | ce qu'elle montre |
|---|---|
| `ss -tlnp`, `ss -ulnp` | les ports en écoute, TCP et UDP : sur quelle adresse, quel programme |
| `ss -tnp` | les connexions ; `Recv-Q` : octets que le programme n'a pas lus, `Send-Q` : octets que l'autre côté n'a pas pris |
| `nc HÔTE PORT` | un client à la main : ce que vous tapez est envoyé ligne par ligne ; `nc -u` pour UDP, `nc -l PORT` pour un serveur |
| `strace -f -e trace=network python3 PROGRAMME ...` | chaque appel au noyau qui concerne les sockets, ses octets et son résultat |
| `tcpdump -n -i any -A port 5000` | les paquets : qui a envoyé quoi, et qui a mis fin à la connexion |

Dans la sortie de `strace`, une ligne sans résultat est l'endroit où le programme attend :

```
accept4(3, {sa_family=AF_INET, sin_port=htons(40312), sin_addr=inet_addr("192.0.2.1")}, [16], SOCK_CLOEXEC) = 4
recvfrom(4,
```

Comparez ensuite avec ce que le programme *devrait* faire à ce moment : qui doit parler maintenant ? Qui doit fermer ? La
réponse est dans le protocole, pas dans le code.
""",
    "From a program to a service": "D'un programme à un service",
    """
A server started in a terminal dies with it. **systemd** starts it at boot, watches it and keeps what it prints. A unit,
`/etc/systemd/system/clock.service`:

```
[Unit]
Description=The time for everybody

[Service]
ExecStart=/usr/bin/python3 /opt/clock/clock.py 5002
User=clock

[Install]
WantedBy=multi-user.target
```

`systemctl daemon-reload` reads the units again after a change, `systemctl enable --now clock` starts the service now
and at each boot, `systemctl status clock` says how it is.

**An account of its own.** Without `User=`, the service runs as root, and a fault in it opens the whole machine. A
system account is enough: `useradd --system --no-create-home --shell /usr/sbin/nologin clock`.

**The journal.** What the program prints goes to the journal: `journalctl -u clock`, with `-f` to follow it. In a
terminal Python writes each line at once; into a pipe or the journal it keeps the text until there are some kilobytes.
The lines appear hours later, and those that were kept are lost when the program is killed. `print(..., flush=True)`
sends a line at once; so does the variable `PYTHONUNBUFFERED=1` for the whole program (`Environment=` in the unit).

**The end.** `systemctl stop` sends the signal **SIGTERM** and waits up to 90 seconds before it kills. By default
SIGTERM ends a program where it stands, in the middle of a sentence. A program can ask for a function of its own
instead:

```python
import signal

def stop(number, frame):
    ...

signal.signal(signal.SIGTERM, stop)
```

Python calls it in the main thread, between two instructions; a call that was waiting, such as `accept()`, `recv()` or
`sleep()`, is interrupted for that, **then goes on waiting** if the function returns normally. If the function raises an
exception, the exception comes out of the call. If it closes a listening socket, the `accept()` that would go on fails
with an `OSError`.

**A crash.** `Restart=on-failure` starts the program again when it ended with an error or was killed by another signal
than those of a normal stop.
""": """
Un serveur lancé dans un terminal meurt avec lui. **systemd** le lance au démarrage, le surveille et garde ce qu'il
affiche. Une unité, `/etc/systemd/system/clock.service` :

```
[Unit]
Description=The time for everybody

[Service]
ExecStart=/usr/bin/python3 /opt/clock/clock.py 5002
User=clock

[Install]
WantedBy=multi-user.target
```

`systemctl daemon-reload` relit les unités après une modification, `systemctl enable --now clock` lance le service
maintenant et à chaque démarrage, `systemctl status clock` dit comment il va.

**Un compte à lui.** Sans `User=`, le service tourne sous root, et une faille dans son code ouvre toute la machine. Un
compte système suffit : `useradd --system --no-create-home --shell /usr/sbin/nologin clock`.

**Le journal.** Ce que le programme affiche va dans le journal : `journalctl -u clock`, avec `-f` pour le suivre. Dans un
terminal, Python écrit chaque ligne tout de suite ; dans un tube ou dans le journal, il garde le texte jusqu'à en avoir
quelques kilooctets. Les lignes apparaissent des heures plus tard, et celles qui étaient retenues sont perdues quand le
programme est tué. `print(..., flush=True)` envoie une ligne tout de suite ; la variable `PYTHONUNBUFFERED=1` aussi, pour
tout le programme (`Environment=` dans l'unité).

**La fin.** `systemctl stop` envoie le signal **SIGTERM** et attend jusqu'à 90 secondes avant de tuer. Par défaut,
SIGTERM arrête un programme là où il en est, au milieu d'une phrase. Un programme peut demander à la place l'appel d'une
fonction à lui :

```python
import signal

def stop(number, frame):
    ...

signal.signal(signal.SIGTERM, stop)
```

Python l'appelle dans le thread principal, entre deux instructions ; un appel qui attendait, comme `accept()`, `recv()`
ou `sleep()`, est interrompu pour cela, **puis se remet à attendre** si la fonction se termine normalement. Si la
fonction lève une exception, l'exception sort de l'appel. Si elle ferme une socket en écoute, l'`accept()` qui allait se
remettre à attendre échoue avec une `OSError`.

**Un plantage.** `Restart=on-failure` relance le programme quand il s'est terminé avec une erreur ou a été tué par un
autre signal que ceux d'un arrêt normal.
""",
    "TLS": "TLS",
    """
TLS is a layer over a connected TCP socket. The settings are in a **context**, and the socket is wrapped:

```python
import ssl

context = ssl.create_default_context(cafile="authority.pem")
with socket.create_connection(("clock.example", 5003), timeout=5) as plain:
    with context.wrap_socket(plain, server_hostname="clock.example") as safe:
        safe.sendall(b"time?\\n")
```

`wrap_socket()` does the whole handshake. The client then knows two things, or gets an exception: the certificate is
signed by an authority it trusts (`cafile`), and it was made for the name it wanted (`server_hostname`). Both are
checked by `create_default_context()`. `ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)` checks them too, but trusts nobody
until authorities are loaded; `check_hostname = False` or `verify_mode = ssl.CERT_NONE`, seen in many examples, make the
encryption useless: one talks in secret with anybody.

A server shows a certificate and has its private key:

```python
context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
context.load_cert_chain("server.pem", "server.key")
safe = context.wrap_socket(client, server_side=True)
```

Here too the handshake happens in `wrap_socket()`, with a client that may speak no TLS, refuse the certificate or leave.
It then raises `ssl.SSLError`, or another error of the connection; `ssl.SSLError` is a kind of `OSError`. The bytes
inside TLS are a stream like any other.
""": """
TLS est une couche posée sur une socket TCP connectée. Les réglages sont dans un **contexte**, et la socket est
enveloppée :

```python
import ssl

context = ssl.create_default_context(cafile="authority.pem")
with socket.create_connection(("clock.example", 5003), timeout=5) as plain:
    with context.wrap_socket(plain, server_hostname="clock.example") as safe:
        safe.sendall(b"time?\\n")
```

`wrap_socket()` fait toute la poignée de main. Le client sait alors deux choses, ou reçoit une exception : le certificat
est signé par une autorité à laquelle il fait confiance (`cafile`), et il a été fait pour le nom voulu
(`server_hostname`). `create_default_context()` vérifie les deux. `ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)` les vérifie
aussi, mais ne fait confiance à personne tant que l'on n'a pas chargé d'autorités ; `check_hostname = False` ou
`verify_mode = ssl.CERT_NONE`, que l'on voit dans beaucoup d'exemples, rendent le chiffrement inutile : on parle en secret
avec n'importe qui.

Un serveur présente un certificat et détient sa clé privée :

```python
context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
context.load_cert_chain("server.pem", "server.key")
safe = context.wrap_socket(client, server_side=True)
```

Ici aussi, la poignée de main se fait dans `wrap_socket()`, avec un client qui peut ne pas parler TLS, refuser le
certificat ou partir. L'appel lève alors `ssl.SSLError`, ou une autre erreur de la connexion ; `ssl.SSLError` est une
sorte d'`OSError`. À l'intérieur de TLS, les octets sont un flux comme un autre.
""",
    "One loop for all the clients": "Une seule boucle pour tous les clients",
    """
Thousands of threads that wait cost memory. The kernel can wait for many sockets at once and say **which ones are
ready**. The module `selectors` asks it:

```python
import selectors

selector = selectors.DefaultSelector()
selector.register(server, selectors.EVENT_READ)
while True:
    for key, events in selector.select():
        ...                             # key.fileobj is a socket that is ready, key.data what you attached to it
```

A listening socket is ready to read when a client waits for `accept()`. The rule is that **nothing else may wait**: the
sockets are set to `setblocking(False)`, a `recv()` is done only when the selector says so, and each client has its own
buffer, since its line may come in three pieces while others are served.

Sending needs the same care: `send()` takes what fits. The rest stays in a second buffer of this client, and the
selector is asked for `EVENT_WRITE` on its socket, as long as there is something to send. A socket with free space is
always ready to write: asked for without need, the loop turns at full speed.

**asyncio** is this loop, written once for all, with functions that look like ordinary ones. `await` marks the places
where a function lets the others work:

```python
import asyncio

async def talk(reader, writer):
    writer.write(b"hello\\n")
    await writer.drain()                # waits, alone, until the client has read enough
    writer.close()

async def main():
    async with await asyncio.start_server(talk, "", 5004) as server:
        await server.serve_forever()

asyncio.run(main())
```

A long computation, or a `time.sleep()`, stops everybody: there is one thread.
""": """
Des milliers de threads qui attendent coûtent de la mémoire. Le noyau sait attendre beaucoup de sockets à la fois et dire
**lesquelles sont prêtes**. Le module `selectors` le lui demande :

```python
import selectors

selector = selectors.DefaultSelector()
selector.register(server, selectors.EVENT_READ)
while True:
    for key, events in selector.select():
        ...                             # key.fileobj est une socket prête, key.data ce que vous y avez attaché
```

Une socket en écoute est prête en lecture quand un client attend `accept()`. La règle est que **rien d'autre ne doit
attendre** : les sockets sont réglées avec `setblocking(False)`, on ne fait un `recv()` que lorsque le sélecteur le dit,
et chaque client a son propre tampon, puisque sa ligne peut arriver en trois morceaux pendant que d'autres sont servis.

L'envoi demande le même soin : `send()` prend ce qui tient. Le reste demeure dans un second tampon de ce client, et l'on
demande au sélecteur `EVENT_WRITE` sur sa socket, tant qu'il y a quelque chose à envoyer. Une socket qui a de la place est
toujours prête en écriture : demandé sans besoin, cet événement fait tourner la boucle à pleine vitesse.

**asyncio** est cette boucle, écrite une fois pour toutes, avec des fonctions qui ressemblent à des fonctions ordinaires.
`await` marque les endroits où une fonction laisse travailler les autres :

```python
import asyncio

async def talk(reader, writer):
    writer.write(b"hello\\n")
    await writer.drain()                # attend, seule, que le client ait assez lu
    writer.close()

async def main():
    async with await asyncio.start_server(talk, "", 5004) as server:
        await server.serve_forever()

asyncio.run(main())
```

Un long calcul, ou un `time.sleep()`, arrête tout le monde : il n'y a qu'un thread.
""",
    "A port held by systemd": "Un port tenu par systemd",
    """
systemd can listen in place of the program and start it when the first client comes: **socket activation**. The machine
starts faster, a program that is seldom used takes no memory, and a restart loses no client: they wait in the queue of a
socket that was never closed.

There are two units with the same name. `clock.socket` holds the port and is the one to enable:

```
[Socket]
ListenStream=5002

[Install]
WantedBy=sockets.target
```

`clock.service` is an ordinary service, without an `[Install]` section: the socket starts it. The program does not
create a socket: it inherits one that already listens, as the **file descriptor 3** (0, 1 and 2 are the standard input,
output and error). systemd sets `LISTEN_FDS` to the number of sockets it gives:

```python
server = socket.socket(fileno=3)
```

This socket is an IPv6 one that takes IPv4 clients as well. If the program still calls `bind()` on the same port, the
port is in use: by systemd.
""": """
systemd peut écouter à la place du programme et le lancer quand le premier client arrive : c'est l'**activation par
socket** (*socket activation*). La machine démarre plus vite, un programme rarement utilisé ne prend pas de mémoire, et
un redémarrage ne perd aucun client : ils attendent dans la file d'une socket qui n'a jamais été fermée.

Il y a deux unités du même nom. `clock.socket` tient le port, et c'est elle qu'il faut activer :

```
[Socket]
ListenStream=5002

[Install]
WantedBy=sockets.target
```

`clock.service` est un service ordinaire, sans section `[Install]` : c'est la socket qui le lance. Le programme ne crée
pas de socket : il hérite d'une socket qui écoute déjà, sous le **descripteur de fichier 3** (0, 1 et 2 sont l'entrée
standard, la sortie standard et la sortie d'erreur). systemd met dans `LISTEN_FDS` le nombre de sockets qu'il donne :

```python
server = socket.socket(fileno=3)
```

Cette socket est une socket IPv6 qui accepte aussi les clients IPv4. Si le programme appelle encore `bind()` sur le même
port, le port est occupé : par systemd.
""",
    "Part 1: solution (fetch.py)": "Partie 1 : solution (fetch.py)",
    "Part 2: solution (calc.py)": "Partie 2 : solution (calc.py)",
    "Part 3: solution (room.py)": "Partie 3 : solution (room.py)",
    "Part 4: solution (digest.py)": "Partie 4 : solution (digest.py)",
    "Part 5: solution (ask.py, stock.py)": "Partie 5 : solution (ask.py, stock.py)",
    "Part 6: solution (the service of prod)": "Partie 6 : solution (le service de prod)",
    "Part 7: solution (the three programs repaired)": "Partie 7 : solution (les trois programmes réparés)",
    "Bonus: solution (tls_server.py, tls_client.py)": "Bonus : solution (tls_server.py, tls_client.py)",
    "Bonus: solution (loop.py)": "Bonus : solution (loop.py)",
    "Bonus: solution (a port held by systemd)": "Bonus : solution (un port tenu par systemd)",
    "Every part and every bonus.": "Toutes les parties et tous les bonus.",
    "*\"Small files arrive. For the photo, the server says that it received much less than the file "
                   "holds, and the program is happy with it.\"*": "*« Les petits fichiers arrivent. Pour la photo, le serveur dit qu'il a reçu beaucoup moins que ce que contient le fichier, et le programme s'en satisfait. »*",
    "Compare the size of `samples/photo.bin` with the number that the server gives, then find in "
                   "`strace -f -e trace=network` how many bytes the program gave to the kernel, and how many calls "
                   "it made. Section @@ref:client@@ says what such a call returns.": "Comparez la taille de `samples/photo.bin` avec le nombre que donne le serveur, puis cherchez dans `strace -f -e trace=network` combien d'octets le programme a donnés au noyau, et combien d'appels il a faits. La section @@ref:client@@ dit ce que renvoie un tel appel.",
    "`send()` takes what fits and returns how many bytes that was; the program does not look at it. "
                   "`sendall()` goes on until the last byte.": "`send()` prend ce qui tient et renvoie le nombre d'octets pris ; le programme ne le regarde pas. `sendall()` continue jusqu'au dernier octet.",
    "*\"It never works. The program waits three seconds and stops with an error, whatever the file. "
                   "The people of the server say that they got everything and were waiting for the rest.\"*": "*« Ça ne marche jamais. Le programme attend trois secondes et s'arrête avec une erreur, quel que soit le fichier. Les gens du serveur disent qu'ils ont tout reçu et qu'ils attendaient la suite. »*",
    "With `strace -f -e trace=network`, look at the last call before the error: the program waits "
                   "for the answer. The server waits too: for what? The protocol is at the top of the file. Section"
                   " @@ref:stream@@ ends with this very case.": "Avec `strace -f -e trace=network`, regardez le dernier appel avant l'erreur : le programme attend la réponse. Le serveur attend aussi : quoi ? Le protocole est en haut du fichier. La section @@ref:stream@@ se termine sur ce cas précis.",
    "The server reads until the end of what the client sends, and the client never says that it has "
                   "finished. `shutdown(socket.SHUT_WR)` says so, and leaves the other direction open for the "
                   "answer.": "Le serveur lit jusqu'à la fin de ce qu'envoie le client, et le client ne dit jamais qu'il a fini. `shutdown(socket.SHUT_WR)` le dit, et laisse l'autre sens ouvert pour la réponse.",
    "*\"The list of numbers arrives, the photo does not: the program stops with an error before it "
                   "sends anything.\"*": "*« La liste de nombres arrive, la photo non : le programme s'arrête avec une erreur avant d'envoyer quoi que ce soit. »*",
    "Read the last line of the traceback, then the line of the program it names. Section "
                   "@@ref:socket@@: what is a photo, bytes or a text?": "Lisez la dernière ligne du traceback, puis la ligne du programme qu'il désigne. Section @@ref:socket@@ : une photo, ce sont des octets ou un texte ?",
    "The file is opened as a text: Python tries to read UTF-8 characters in a photo. `\"rb\"` reads "
                   "the bytes as they are, for every kind of file.": "Le fichier est ouvert comme un texte : Python essaie de lire des caractères UTF-8 dans une photo. `\"rb\"` lit les octets tels qu'ils sont, pour toute sorte de fichier.",
    "*\"On `dev` it answers. From the monitoring, on another machine: connection refused. And there "
                   "is no firewall.\"*": "*« Sur `dev`, il répond. Depuis la supervision, sur une autre machine : connexion refusée. Et il n'y a pas de pare-feu. »*",
    "`ss -tlnp` on `dev` shows the address on which each port listens. Compare with the other "
                   "servers of the machine, and with section @@ref:port@@.": "`ss -tlnp` sur `dev` montre l'adresse sur laquelle chaque port écoute. Comparez avec les autres serveurs de la machine, et avec la section @@ref:port@@.",
    "The program listens on 127.0.0.1, which only the machine itself can reach. `\"\"` is every "
                   "address.": "Le programme écoute sur 127.0.0.1, que seule la machine elle-même peut joindre. `\"\"` désigne toutes les adresses.",
    "*\"The three lines come, then the monitoring goes on waiting and never shows them.\"*": "*« Les trois lignes arrivent, puis la supervision continue d'attendre et ne les affiche jamais. »*",
    "`nc localhost PORT` shows the lines and does not end. `ss -tnp` shows the connection still open"
                   " after that. Who must close it? The top of the file says how a client knows that it has read "
                   "everything.": "`nc localhost PORT` affiche les lignes et ne se termine pas. `ss -tnp` montre que la connexion est encore ouverte ensuite. Qui doit la fermer ? Le haut du fichier dit comment un client sait qu'il a tout lu.",
    "The program never closes the connection, and the client reads until the end. `client.close()` "
                   "after the lines, or `with client:` around them.": "Le programme ne ferme jamais la connexion, et le client lit jusqu'à la fin. `client.close()` après les lignes, ou `with client:` autour d'elles.",
    "*\"The monitoring connects, and nothing comes. Yet when I try with `nc` and press Enter, the "
                   "lines are there.\"*": "*« La supervision se connecte, et rien ne vient. Pourtant, quand j'essaie avec `nc` et que j'appuie sur Entrée, les lignes sont là. »*",
    "Run the program with `strace -f -e trace=network` and connect without typing anything: the last"
                   " line has no result, the program waits there. What does the protocol say of what a client "
                   "sends?": "Lancez le programme avec `strace -f -e trace=network` et connectez-vous sans rien taper : la dernière ligne n'a pas de résultat, c'est là que le programme attend. Que dit le protocole de ce qu'envoie un client ?",
    "The program waits for a request before it answers, and a client of this protocol sends nothing."
                   " The `recv()` has no place here.": "Le programme attend une requête avant de répondre, et un client de ce protocole n'envoie rien. Le `recv()` n'a pas sa place ici.",
    "*\"`roof` is right. `cellar`, which sends a long list of measures, always gets a number of "
                   "measures that is too small, and a wrong sum.\"*": "*« `roof` est juste. `cellar`, qui envoie une longue liste de mesures, reçoit toujours un nombre de mesures trop petit, et une somme fausse. »*",
    "Send a long datagram and look at the `recvfrom` line of `strace -f -e trace=network`: compare "
                   "the number of bytes returned with what `tcpdump` says was sent. Section @@ref:udp@@ says what "
                   "becomes of the end.": "Envoyez un long datagramme et regardez la ligne `recvfrom` de `strace -f -e trace=network` : comparez le nombre d'octets renvoyés avec ce que `tcpdump` dit avoir vu partir. La section @@ref:udp@@ dit ce que devient la fin.",
    "`recvfrom()` is called with a size smaller than the largest datagram of the protocol: the rest "
                   "of the datagram is lost.": "`recvfrom()` est appelé avec une taille plus petite que le plus grand datagramme du protocole : le reste du datagramme est perdu.",
    "*\"The first sensor that speaks gets its answers. All the others are ignored until we restart "
                   "the program.\"*": "*« Le premier capteur qui parle reçoit ses réponses. Tous les autres sont ignorés jusqu'à ce que nous relancions le programme. »*",
    "`ss -unap` on `dev`, before and after the first datagram: the socket has got a *peer*. Section "
                   "@@ref:udp@@ says what this does to the datagrams of the others.": "`ss -unap` sur `dev`, avant et après le premier datagramme : la socket a maintenant un correspondant (*peer*). La section @@ref:udp@@ dit ce que cela fait aux datagrammes des autres.",
    "`connect()` ties the socket to one address: from then on the kernel throws away the datagrams "
                   "of everybody else. A server answers with `sendto()`, to the address that `recvfrom()` gave.": "`connect()` attache la socket à une seule adresse : à partir de là, le noyau jette les datagrammes de tous les autres. Un serveur répond avec `sendto()`, à l'adresse qu'a donnée `recvfrom()`.",
    "*\"No sensor ever gets an answer. The program seems to work: it receives the measures, and "
                   "`tcpdump` even shows answers going out.\"*": "*« Aucun capteur ne reçoit jamais de réponse. Le programme semble marcher : il reçoit les mesures, et `tcpdump` montre même des réponses qui partent. »*",
    "In `tcpdump -n -i any udp`, compare the port from which a sensor sends with the port to which "
                   "the answer goes. Section @@ref:udp@@ says where the right one is known.": "Dans `tcpdump -n -i any udp`, comparez le port depuis lequel un capteur envoie avec le port vers lequel part la réponse. La section @@ref:udp@@ dit où l'on trouve le bon.",
    "The answer goes to a fixed port of the sensor's machine. A client sends from any port: the "
                   "answer goes to the whole address that `recvfrom()` gave, port included.": "La réponse part vers un port fixe de la machine du capteur. Un client envoie depuis n'importe quel port : la réponse va à l'adresse complète qu'a donnée `recvfrom()`, port compris.",
    "\nThese lines of the program:\n": """
Ces lignes du programme :
""",
    "\nmust become:\n": """
doivent devenir :
""",
    "Sockets: this session": "Sockets : cette séance",
    """
**The machines** are on one network, `{network}`.

| machine | address | role |
|---|---|---|
| `dev` | {dev} | you write and try your programs here, in `{directory}` |
| `hub` | {hub} | given, no terminal: servers for your clients, and difficult clients for your servers |
| `prod` | {prod} | where a program becomes a service (part 6 and one bonus) |

**In `{directory}` on `dev`**:

| file | content |
|---|---|
| `fetch.py`, `calc.py`, `room.py`, `digest.py`, `ask.py`, `stock.py` | the programs to complete (parts 1 to 5) |
| `repair/` | three programs that somebody else wrote, with one fault each (part 7) |
| `loop.py`, `tls_server.py`, `tls_client.py`, `tls/` | for two of the bonuses |
| `samples/` | a text and a large file to send |
| `given/` | all these programs as they were at the start, in case you need one again |

Each program says at its top what it must do: **this text is the protocol**, and the other side follows it to the
letter. The body stops with `NotImplementedError` where your work begins. You may change everything in it, add
functions, use any module of Python; keep the name of the file and its arguments. `nano`, `vim`, `tmux` and `screen` are
installed.

**How to try a server.** Start it in a terminal of `dev`, on any free port, for example `./calc.py 9000`, and open a
second terminal. `nc localhost 9000` is a client by hand (Ctrl-C to leave). Then ask `hub` for its difficult clients:

```
try-server calc 9000
```

It tells what each client sends and receives, and **does not say whether it is right**: compare with the protocol. The
kinds are `calc`, `room`, `digest`, `stock`, `status`, `sensors`, `loop`, `tls`; on `prod`, `service` and `activation`.

**What the evaluation does.** It copies the `*.py` files of `{directory}` and of `repair/` to a machine that you do not
see, and runs each program there, against partners that cut their messages, stop reading or leave without a word. It
looks at what goes over the network, what the program prints and its exit status, never at how it is written. The
programs run under an account without rights, on other ports, with a time limit. It takes about ten seconds.

The parts are independent: do them in any order; a part done gives all its points.
""": """
**Les machines** sont sur un seul réseau, `{network}`.

| machine | adresse | rôle |
|---|---|---|
| `dev` | {dev} | vous écrivez et essayez vos programmes ici, dans `{directory}` |
| `hub` | {hub} | donnée, sans terminal : des serveurs pour vos clients, et des clients difficiles pour vos serveurs |
| `prod` | {prod} | là où un programme devient un service (partie 6 et un bonus) |

**Dans `{directory}` sur `dev`** :

| fichier | contenu |
|---|---|
| `fetch.py`, `calc.py`, `room.py`, `digest.py`, `ask.py`, `stock.py` | les programmes à compléter (parties 1 à 5) |
| `repair/` | trois programmes écrits par quelqu'un d'autre, avec un défaut chacun (partie 7) |
| `loop.py`, `tls_server.py`, `tls_client.py`, `tls/` | pour deux des bonus |
| `samples/` | un texte et un gros fichier à envoyer |
| `given/` | tous ces programmes tels qu'ils étaient au départ, si vous en avez de nouveau besoin |

Chaque programme dit en tête de fichier ce qu'il doit faire : **ce texte est le protocole**, et l'autre côté le suit à la
lettre. Le corps s'arrête sur `NotImplementedError` là où commence votre travail. Vous pouvez tout y changer, ajouter des
fonctions, utiliser n'importe quel module de Python ; gardez le nom du fichier et ses arguments. `nano`, `vim`, `tmux` et
`screen` sont installés.

**Comment essayer un serveur.** Lancez-le dans un terminal de `dev`, sur un port libre quelconque, par exemple
`./calc.py 9000`, et ouvrez un second terminal. `nc localhost 9000` est un client à la main (Ctrl-C pour le quitter).
Demandez ensuite à `hub` ses clients difficiles :

```
try-server calc 9000
```

La commande raconte ce que chaque client envoie et reçoit, et **ne dit pas si c'est juste** : comparez avec le protocole.
Les sortes sont `calc`, `room`, `digest`, `stock`, `status`, `sensors`, `loop`, `tls` ; sur `prod`, `service` et
`activation`.

**Ce que fait l'évaluation.** Elle copie les fichiers `*.py` de `{directory}` et de `repair/` sur une machine que vous ne
voyez pas, et y lance chaque programme, face à des partenaires qui coupent leurs messages, cessent de lire ou partent sans
un mot. Elle regarde ce qui passe sur le réseau, ce que le programme affiche et son code de retour, jamais la façon dont
il est écrit. Les programmes tournent sous un compte sans droits, sur d'autres ports, avec un temps limité. Elle dure
environ dix secondes.

Les parties sont indépendantes : faites-les dans l'ordre que vous voulez ; une partie terminée donne tous ses points.
""",
    """
**For the instructor.** `final` applies every part and every bonus (117 + 16); `solve_part1` to `solve_part7` and the
three `solve_bonus_…` states apply one part each. Every question ends with its solution.

The programs run on the hidden machine `judge` ({judge}). `sre cat --tests` on an archive shows the JSON document of
facts that the tool printed there: what each program answered, printed and returned, and its last error messages. The
words of the protocols, the header, the limits, the delays, the ports, the names of the services and the three faults
are drawn for each project: a program of a neighbour does not answer in the right words.

The faults of part 7 here: `upload.py` *{upload}*, `status.py` *{status}*, `sensors.py` *{sensors}*.
""": """
**Pour l'enseignant.** `final` applique toutes les parties et tous les bonus (117 + 16) ; `solve_part1` à `solve_part7`
et les trois états `solve_bonus_…` appliquent une seule partie chacun. Chaque question se termine par sa solution.

Les programmes tournent sur la machine cachée `judge` ({judge}). `sre cat --tests` sur une archive montre le document
JSON de faits que l'outil y a affiché : ce que chaque programme a répondu, affiché et renvoyé, et ses derniers messages
d'erreur. Les mots des protocoles, l'en-tête, les limites, les délais, les ports, les noms des services et les trois
défauts sont tirés au sort pour chaque projet : le programme d'un voisin ne répond pas avec les bons mots.

Les défauts de la partie 7, ici : `upload.py` *{upload}*, `status.py` *{status}*, `sensors.py` *{sensors}*.
""",
    "Part 1 — A client of a text protocol": "Partie 1 — Un client d'un protocole textuel",
    "fetch.py: a document, whole or not at all": "fetch.py : un document, entier ou rien",
    """
Sections @@ref:client@@, @@ref:stream@@ and @@ref:errors@@. The document server of `hub` is on port **{port}**. Read the
top of `fetch.py`, then talk to the server by hand: `nc hub {port}`, and type

```
{list}
```

then, in another `nc`, `{get} tides.txt`. Look at the end: one of the two answers closes the connection, the other does
not.

1. Write the beginning of `main()`: a connected socket, with its time-out.
2. Write `document()`. The first line and the first bytes of the document may come together, or the line may come in two
   pieces.
3. Write `names()`.
4. A refusal, a server that is silent, an answer that stops too early: the program prints **nothing** on its standard
   output, one line on the standard error, and ends with the status asked for.

| command | what must happen |
|---|---|
| `./fetch.py hub {port}` | the list |
| `./fetch.py hub {port} tides.txt` | 288 lines, status 0, at once (`echo $?` shows the status) |
| `./fetch.py hub {port} photo.bin > /tmp/photo` | a file of 30000 bytes |
| `./fetch.py hub {port} broken.bin > /tmp/broken` | status 4 and an empty file: the server leaves in the middle |
| `./fetch.py hub {port} mute.txt` | status 4 after 2 seconds |
| `./fetch.py hub {port} nothing.txt` | the reason of the refusal, status 3 |
| `./fetch.py hub 1` | nobody listens there: status 4 |
""": """
Sections @@ref:client@@, @@ref:stream@@ et @@ref:errors@@. Le serveur de documents de `hub` est sur le port **{port}**.
Lisez le haut de `fetch.py`, puis parlez au serveur à la main : `nc hub {port}`, et tapez

```
{list}
```

puis, dans un autre `nc`, `{get} tides.txt`. Regardez la fin : l'une des deux réponses ferme la connexion, l'autre non.

1. Écrivez le début de `main()` : une socket connectée, avec son délai d'attente.
2. Écrivez `document()`. La première ligne et les premiers octets du document peuvent arriver ensemble, ou la ligne peut
   arriver en deux morceaux.
3. Écrivez `names()`.
4. Un refus, un serveur muet, une réponse qui s'arrête trop tôt : le programme n'affiche **rien** sur sa sortie standard,
   une ligne sur la sortie d'erreur, et se termine avec le code de retour demandé.

| commande | ce qui doit se passer |
|---|---|
| `./fetch.py hub {port}` | la liste |
| `./fetch.py hub {port} tides.txt` | 288 lignes, code 0, tout de suite (`echo $?` affiche le code) |
| `./fetch.py hub {port} photo.bin > /tmp/photo` | un fichier de 30000 octets |
| `./fetch.py hub {port} broken.bin > /tmp/broken` | code 4 et un fichier vide : le serveur part au milieu |
| `./fetch.py hub {port} mute.txt` | code 4 après 2 secondes |
| `./fetch.py hub {port} nothing.txt` | la raison du refus, code 3 |
| `./fetch.py hub 1` | personne n'écoute là : code 4 |
""",
    """
**Hint 1.** Section @@ref:client@@ has a complete small client, section @@ref:stream@@ the loop that reads until a mark
and keeps the rest, section @@ref:errors@@ the exceptions of each failure.
""": """
**Indice 1.** La section @@ref:client@@ contient un petit client complet, la section @@ref:stream@@ la boucle qui lit
jusqu'à une marque et garde le reste, la section @@ref:errors@@ les exceptions de chaque panne.
""",
    """
**Hint 2.**

- Do not wait for the end of the connection when you read a document: the server keeps it open, and your program would
  end with a time-out after having received everything. Count the bytes.
- After the first line, `split(b"\\n", 1)` gives two pieces: the line, and the beginning of the document.
- `recv()` returned `b""` before the N bytes were there: the document is cut. Raise `EOFError`; `main()` already turns
  it into the status 4. For the list, the same `b""` is the normal end.
- `raise Refused(...)` from `document()` with the reason; `main()` does the rest.
- `sys.stdout.buffer.write()` writes bytes. `print()` would add a newline, and a photo is not a text.
""": """
**Indice 2.**

- N'attendez pas la fin de la connexion quand vous lisez un document : le serveur la garde ouverte, et votre programme se
  terminerait par un délai dépassé après avoir tout reçu. Comptez les octets.
- Après la première ligne, `split(b"\\n", 1)` donne deux morceaux : la ligne, et le début du document.
- `recv()` a renvoyé `b""` avant que les N octets soient là : le document est coupé. Levez `EOFError` ; `main()` en fait
  déjà le code 4. Pour la liste, le même `b""` est la fin normale.
- `raise Refused(...)` depuis `document()`, avec la raison ; `main()` fait le reste.
- `sys.stdout.buffer.write()` écrit des octets. `print()` ajouterait un saut de ligne, et une photo n'est pas un texte.
""",
    """
**Hint 3.** The functions of `fetch.py`:
""": """
**Indice 3.** Les fonctions de `fetch.py` :
""",
    """
**Solution.** The functions of `fetch.py` (the rest is the file that was given):
""": """
**Solution.** Les fonctions de `fetch.py` (le reste est le fichier donné) :
""",
    """
The evaluation sends a document in seven pieces, the first one of three bytes, over more than two seconds: the time-out
counts the silence, not the whole transfer. Then it keeps the connection open.
""": """
L'évaluation envoie un document en sept morceaux, le premier de trois octets, sur plus de deux secondes : le délai
d'attente compte le silence, pas tout le transfert. Ensuite, elle garde la connexion ouverte.
""",
    "a document that comes in pieces is written whole, byte for byte, without "
                                     "waiting for the end of the connection": "un document qui arrive en morceaux est écrit entier, octet pour octet, sans attendre la fin de la connexion",
    "the list is read until the server closes": "la liste est lue jusqu'à ce que le serveur ferme",
    "a refusal: the reason on the standard error, nothing else, status 3": "un refus : la raison sur la sortie d'erreur, rien d'autre, code 3",
    "an answer that stops before its end, or a server that leaves without a word: status"
                                " 4": "une réponse qui s'arrête avant sa fin, ou un serveur qui part sans un mot : code 4",
    "a silent server is given up after 2 seconds, an absent one at once: status 4": "un serveur muet est abandonné après 2 secondes, un serveur absent tout de suite : code 4",
    "Part 2 — A server that stays up": "Partie 2 — Un serveur qui ne tombe pas",
    "calc.py: one client after the other": "calc.py : un client après l'autre",
    """
Sections @@ref:server@@, @@ref:port@@ and @@ref:errors@@. `calc.py PORT` computes: to `{example}` it answers `{answer}`.
`compute()` is given: it takes a line without its newline and returns the answer without a newline.

1. Write `listen()`, then a `main()` that accepts one client. Try it with `nc localhost 9000`.
2. Write `serve()`: a client may send many lines on one connection. One `recv()` may hold half a line, or three lines.
3. After a client, the next one, for ever; also when the client did not say goodbye. `try-server calc 9000` sends you
   clients that leave in the middle of a line, or with a reset of the connection.
4. Stop your server with Ctrl-C **while a client is connected** (an `nc` that waits), and start it again at once on the
   same port: it must start.
5. Start a second one on the same port while the first one runs: one line on the standard error that names the port, no
   traceback, status 4.
""": """
Sections @@ref:server@@, @@ref:port@@ et @@ref:errors@@. `calc.py PORT` calcule : à `{example}` il répond `{answer}`.
`compute()` est donnée : elle prend une ligne sans son saut de ligne et renvoie la réponse sans saut de ligne.

1. Écrivez `listen()`, puis un `main()` qui accepte un client. Essayez-le avec `nc localhost 9000`.
2. Écrivez `serve()` : un client peut envoyer beaucoup de lignes sur une connexion. Un `recv()` peut contenir une
   demi-ligne, ou trois lignes.
3. Après un client, le suivant, sans fin ; même quand le client est parti sans prévenir. `try-server calc 9000` vous
   envoie des clients qui partent au milieu d'une ligne, ou en réinitialisant la connexion.
4. Arrêtez votre serveur avec Ctrl-C **pendant qu'un client est connecté** (un `nc` qui attend), et relancez-le tout de
   suite sur le même port : il doit démarrer.
5. Lancez-en un second sur le même port pendant que le premier tourne : une ligne sur la sortie d'erreur qui nomme le
   port, pas de traceback, code 4.
""",
    """
**Hint 1.** Section @@ref:server@@ has the loop of a server, section @@ref:port@@ explains the points 4 and 5, section
@@ref:errors@@ what a client that leaves badly does to your program.
""": """
**Indice 1.** La section @@ref:server@@ contient la boucle d'un serveur, la section @@ref:port@@ explique les points 4 et
5, la section @@ref:errors@@ ce que fait à votre programme un client qui part mal.
""",
    """
**Hint 2.**

- `serve()` has two loops: the outer one receives, the inner one takes the whole lines out of what was received. What is
  left after the last newline waits for the next `recv()`.
- `Connection reset by peer` comes out of `recv()` or `sendall()`, thus out of `serve()`. The `try` goes inside the
  `while True` of `main()`, around the work for one client.
- Point 4: `Address already in use` though `ss -tlnp` shows nobody: `ss -tan` shows old connections in `TIME-WAIT`. The
  option goes before `bind()`, and the server you stop must have had it as well.
- Point 5: the exception comes from `listen()`. Return 4 from `main()`: the last line of the file gives it to
  `sys.exit()`.
""": """
**Indice 2.**

- `serve()` a deux boucles : celle de l'extérieur reçoit, celle de l'intérieur sort les lignes entières de ce qui a été
  reçu. Ce qui reste après le dernier saut de ligne attend le `recv()` suivant.
- `Connection reset by peer` sort de `recv()` ou de `sendall()`, donc de `serve()`. Le `try` se place à l'intérieur du
  `while True` de `main()`, autour du travail pour un client.
- Point 4 : `Address already in use` alors que `ss -tlnp` ne montre personne : `ss -tan` montre d'anciennes connexions en
  `TIME-WAIT`. L'option se place avant `bind()`, et le serveur que vous arrêtez doit l'avoir eue aussi.
- Point 5 : l'exception vient de `listen()`. Renvoyez 4 depuis `main()` : la dernière ligne du fichier le donne à
  `sys.exit()`.
""",
    """
**Hint 3.** The functions of `calc.py`:
""": """
**Indice 3.** Les fonctions de `calc.py` :
""",
    """
**Solution.** The functions of `calc.py`:
""": """
**Solution.** Les fonctions de `calc.py` :
""",
    """
`socket.create_server(("", port))` is as good as `listen()`: it sets `SO_REUSEADDR` by itself. A thread per client is
accepted too. The evaluation calls the server by an address other than 127.0.0.1.
""": """
`socket.create_server(("", port))` convient aussi bien que `listen()` : elle active `SO_REUSEADDR` d'elle-même. Un thread
par client est accepté aussi. L'évaluation appelle le serveur par une adresse autre que 127.0.0.1.
""",
    "a client of another machine gets the right answers to several lines, however they"
                                  " are cut": "un client d'une autre machine reçoit les bonnes réponses à plusieurs lignes, quelle que soit leur découpe",
    "the next clients are served after one that left in the middle of a line": "les clients suivants sont servis après un client parti au milieu d'une ligne",
    "the server goes on after a client that resets the connection": "le serveur continue après un client qui réinitialise la connexion",
    "stopped and started again at once on the same port": "arrêté et relancé tout de suite sur le même port",
    "a port in use: one message that names it, no traceback, status 4": "un port occupé : un seul message qui le nomme, pas de traceback, code 4",
    "Part 3 — Many clients at the same time": "Partie 3 — Beaucoup de clients en même temps",
    "room.py: a chat room": "room.py : un salon de discussion",
    """
Sections @@ref:threads@@ and @@ref:slow@@. `room.py PORT` is a room where people talk; the top of the file has the exact
form of the lines. One member writes, all the others read, and nobody waits for anybody.

1. Write `main()`: one thread per client.
2. Write `member()`: the name first, then the messages; at the end, whatever its cause, the member leaves `members`. A
   name that never comes must not stop the others: a client may connect and say nothing.
3. Write `tell()`. Try with three `nc localhost 9000`.
4. Now a member that is there but **no longer reads**: its computer sleeps. The messages for it pile up, then
   `sendall()` waits, and the whole room with it. Make sure that the others go on talking without a delay; the one that
   does not read may be put out.
5. `try-server room 9000` plays all this: forty members, one that leaves without a goodbye, one that stops reading.

A line has fewer than 1000 bytes.
""": """
Sections @@ref:threads@@ et @@ref:slow@@. `room.py PORT` est un salon où des gens discutent ; le haut du fichier donne la
forme exacte des lignes. Un membre écrit, tous les autres lisent, et personne n'attend personne.

1. Écrivez `main()` : un thread par client.
2. Écrivez `member()` : le nom d'abord, puis les messages ; à la fin, quelle qu'en soit la cause, le membre quitte
   `members`. Un nom qui ne vient jamais ne doit pas arrêter les autres : un client peut se connecter et ne rien dire.
3. Écrivez `tell()`. Essayez avec trois `nc localhost 9000`.
4. Maintenant, un membre qui est là mais **ne lit plus** : son ordinateur est en veille. Les messages qui lui sont
   destinés s'accumulent, puis `sendall()` attend, et tout le salon avec lui. Faites en sorte que les autres continuent
   de discuter sans retard ; celui qui ne lit pas peut être exclu.
5. `try-server room 9000` joue tout cela : quarante membres, un qui part sans dire au revoir, un qui cesse de lire.

Une ligne fait moins de 1000 octets.
""",
    """
**Hint 1.** Section @@ref:threads@@: one thread per client, the lock. Section @@ref:slow@@: why `sendall()` waits, and
three ways not to wait.
""": """
**Indice 1.** Section @@ref:threads@@ : un thread par client, le verrou. Section @@ref:slow@@ : pourquoi `sendall()`
attend, et trois façons de ne pas attendre.
""",
    """
**Hint 2.**

- Nothing but `accept()` and the start of the thread in the main loop: a `recv()` of the name there would let one silent
  client close the door.
- `tell()` goes through `members` while other threads change it: take the lock there, and around each change. A
  `threading.Lock` cannot be taken twice by the same thread: call `tell()` *after* the block that holds it.
- A client that leaves may give `b""` or a `ConnectionResetError`: both lead to the same end of `member()`. A client
  that left before it gave its name was never there: say nothing.
- To see point 4 by hand: `nc localhost 9000`, a name, then Ctrl-Z. `ss -tn` shows its `Recv-Q` and your `Send-Q` grow.
- `client.send(data, socket.MSG_DONTWAIT)` raises `BlockingIOError` when nothing fits, and may take only a part of the
  line. In both cases this member is lost: `client.shutdown(socket.SHUT_RDWR)` makes the `recv()` of its own thread
  return, and this thread does the usual goodbye.
""": """
**Indice 2.**

- Rien d'autre que `accept()` et le lancement du thread dans la boucle principale : un `recv()` du nom à cet endroit
  laisserait un client muet fermer la porte.
- `tell()` parcourt `members` pendant que d'autres threads le modifient : prenez-y le verrou, et autour de chaque
  modification. Un `threading.Lock` ne peut pas être pris deux fois par le même thread : appelez `tell()` *après* le bloc
  qui le tient.
- Un client qui part peut donner `b""` ou une `ConnectionResetError` : les deux mènent à la même fin de `member()`. Un
  client parti avant d'avoir donné son nom n'a jamais été là : ne dites rien.
- Pour voir le point 4 à la main : `nc localhost 9000`, un nom, puis Ctrl-Z. `ss -tn` montre son `Recv-Q` et votre
  `Send-Q` qui grandissent.
- `client.send(data, socket.MSG_DONTWAIT)` lève `BlockingIOError` quand rien ne tient, et peut ne prendre qu'une partie
  de la ligne. Dans les deux cas, ce membre est perdu : `client.shutdown(socket.SHUT_RDWR)` fait revenir le `recv()` de
  son propre thread, et ce thread fait les adieux habituels.
""",
    """
**Hint 3.** The functions of `room.py`:
""": """
**Indice 3.** Les fonctions de `room.py` :
""",
    """
**Solution.** The functions of `room.py`:
""": """
**Solution.** Les fonctions de `room.py` :
""",
    """
Other good ways: a queue and a second thread per member, `asyncio` (its writers keep what cannot be sent yet), or a
time-out for sending only (`SO_SNDTIMEO`), as long as the room is not stopped for more than a second. The member that
does not read gets some megabytes before `sendall()` waits: a test with a few lines shows nothing.
""": """
D'autres bonnes façons : une file et un second thread par membre, `asyncio` (ses objets `writer` gardent ce qui ne peut
pas encore être envoyé), ou un délai d'attente pour l'envoi seulement (`SO_SNDTIMEO`), tant que le salon n'est pas bloqué
plus d'une seconde. Le membre qui ne lit pas reçoit quelques mégaoctets avant que `sendall()` attende : un essai avec
quelques lignes ne montre rien.
""",
    "a message goes to all the others, in the right form, and not to its author": "un message va à tous les autres, sous la bonne forme, et pas à son auteur",
    "a client that says nothing, not even its name, stops nobody": "un client qui ne dit rien, pas même son nom, n'arrête personne",
    "arrivals and departures are told once, also after a reset, and the room goes on": "les arrivées et les départs sont annoncés une fois, même après une réinitialisation, et le salon continue",
    "forty members: a message reaches all of them": "quarante membres : un message les atteint tous",
    "a member that no longer reads does not stop the messages of the others": "un membre qui ne lit plus n'arrête pas les messages des autres",
    "Part 4 — Binary messages": "Partie 4 — Messages binaires",
    "digest.py: a header, then a payload": "digest.py : un en-tête, puis une charge utile",
    """
Section @@ref:binary@@. A client of `digest.py PORT` sends messages; each one is answered by the {hash} digest of its
payload. The top of the file describes the header.

1. Write `receive(client, size)`: exactly `size` bytes, or `EOFError`. The rest of the program depends on it.
2. Write `serve()`: a header, its payload, an answer; then the next message on the same connection. A payload may be
   empty, and may hold any byte.
3. Write `main()`: a client that leaves in the middle of a message must not stop the server.
4. A size above {limit} bytes: the answer is a message of kind `ERROR` with an empty payload, then the server closes the
   connection **without reading the payload**.

`nc` is of no use here. `try-server digest 9000` sends messages whole, cut in the middle of the header, stuck together,
empty and large, and prints what comes back in hexadecimal. `printf 'abc' | {hash}sum` gives the digest to compare with.
""": """
Section @@ref:binary@@. Un client de `digest.py PORT` envoie des messages ; la réponse à chacun est l'empreinte {hash} de
sa charge utile. Le haut du fichier décrit l'en-tête.

1. Écrivez `receive(client, size)` : exactement `size` octets, ou `EOFError`. Le reste du programme en dépend.
2. Écrivez `serve()` : un en-tête, sa charge utile, une réponse ; puis le message suivant sur la même connexion. Une
   charge utile peut être vide, et peut contenir n'importe quel octet.
3. Écrivez `main()` : un client qui part au milieu d'un message ne doit pas arrêter le serveur.
4. Une taille supérieure à {limit} octets : la réponse est un message de type `ERROR` avec une charge utile vide, puis le
   serveur ferme la connexion **sans lire la charge utile**.

`nc` ne sert à rien ici. `try-server digest 9000` envoie des messages entiers, coupés au milieu de l'en-tête, collés les
uns aux autres, vides et gros, et affiche en hexadécimal ce qui revient. `printf 'abc' | {hash}sum` donne l'empreinte à
comparer.
""",
    """
**Hint 1.** Section @@ref:binary@@: `struct`, the letters of each size, and the reason for the `!`. Section
@@ref:stream@@: read exactly a number of bytes.
""": """
**Indice 1.** Section @@ref:binary@@ : `struct`, les lettres de chaque taille, et la raison du `!`. Section
@@ref:stream@@ : lire exactement un nombre d'octets.
""",
    """
**Hint 2.**

- `struct.Struct(...)` with one letter per field, in the order of the header, after a `!`. Its `.size` is what
  `receive()` must bring before `unpack()`.
- `recv(n)` returns *at most* n bytes: ask each time for what is still missing, `size - len(data)`. The header can be
  cut as well as the payload.
- Never read more than you need: with exact sizes, the beginning of the next message stays in the kernel until you ask
  for it.
- `receive(client, 0)` must return `b""` without calling `recv()`: with a loop `while len(data) < size` it does.
- The digest is `bytes`, of a fixed size for each algorithm: its length goes into the header of the answer.
""": """
**Indice 2.**

- `struct.Struct(...)` avec une lettre par champ, dans l'ordre de l'en-tête, après un `!`. Son `.size` est ce que
  `receive()` doit rapporter avant `unpack()`.
- `recv(n)` renvoie *au plus* n octets : demandez à chaque fois ce qui manque encore, `size - len(data)`. L'en-tête peut
  être coupé aussi bien que la charge utile.
- Ne lisez jamais plus que nécessaire : avec des tailles exactes, le début du message suivant reste dans le noyau jusqu'à
  ce que vous le demandiez.
- `receive(client, 0)` doit renvoyer `b""` sans appeler `recv()` : avec une boucle `while len(data) < size`, c'est le cas.
- L'empreinte est de type `bytes`, d'une taille fixe pour chaque algorithme : sa longueur va dans l'en-tête de la réponse.
""",
    """
**Hint 3.** The functions of `digest.py`:
""": """
**Indice 3.** Les fonctions de `digest.py` :
""",
    """
**Solution.** `HEADER` and the functions of `digest.py`:
""": """
**Solution.** `HEADER` et les fonctions de `digest.py` :
""",
    "one message, one answer: right header, right digest": "un message, une réponse : bon en-tête, bonne empreinte",
    "messages cut anywhere, also in the middle of the header": "des messages coupés n'importe où, même au milieu de l'en-tête",
    "several messages that arrive together all get their answer": "plusieurs messages qui arrivent ensemble reçoivent tous leur réponse",
    "an empty payload, every byte from 0 to 255, a large payload": "une charge utile vide, tous les octets de 0 à 255, une grosse charge utile",
    "the server goes on after a client that left in the middle of a message": "le serveur continue après un client parti au milieu d'un message",
    "a size above the limit: an error message, the connection closed, the next client"
                                   " served": "une taille au-dessus de la limite : un message d'erreur, la connexion fermée, le client suivant servi",
    "Part 5 — UDP: what is lost and what comes twice": "Partie 5 — UDP : ce qui se perd et ce qui arrive deux fois",
    "ask.py: a client that asks again": "ask.py : un client qui redemande",
    """
Section @@ref:udp@@. `ask.py HOST PORT ITEM` takes one item from a stock. `hub` has four UDP servers:

| port | behaviour |
|---|---|
| {stock} | answers at once |
| {deaf} | answers the {tries}th request only: the others were "lost" |
| {mixed} | sends first an answer to another request, then one that comes from another port, then the right one |
| {mute} | never answers |

1. Write `ask()` with one request and one answer. Try it: `./ask.py hub {stock} {item}`.
2. No answer after {delay} s: send **the same request** again, from the same socket; {tries} requests in all. After the
   last one, wait {delay} s again, then give up (`TimeoutError`; `main()` turns it into the status 4).
3. An answer that is not for this request, or that does not come from this server, is dropped. The program then waits
   for the rest of the delay, no more and no less.

`tcpdump -n -i any -A udp` in a second terminal shows the datagrams that leave and arrive.
""": """
Section @@ref:udp@@. `ask.py HOST PORT ITEM` prend un article dans un stock. `hub` a quatre serveurs UDP :

| port | comportement |
|---|---|
| {stock} | répond tout de suite |
| {deaf} | ne répond qu'à la {tries}e requête : les autres ont été « perdues » |
| {mixed} | envoie d'abord une réponse à une autre requête, puis une qui vient d'un autre port, puis la bonne |
| {mute} | ne répond jamais |

1. Écrivez `ask()` avec une requête et une réponse. Essayez-la : `./ask.py hub {stock} {item}`.
2. Pas de réponse après {delay} s : envoyez de nouveau **la même requête**, depuis la même socket ; {tries} requêtes en
   tout. Après la dernière, attendez encore {delay} s, puis abandonnez (`TimeoutError` ; `main()` en fait le code 4).
3. Une réponse qui n'est pas pour cette requête, ou qui ne vient pas de ce serveur, est écartée. Le programme attend
   alors pendant le reste du délai, ni plus ni moins.

`tcpdump -n -i any -A udp` dans un second terminal montre les datagrammes qui partent et qui arrivent.
""",
    """
**Hint 1.** Section @@ref:udp@@: what `connect()` does for a client, why a request has a number, and the time that is
left.
""": """
**Indice 1.** Section @@ref:udp@@ : ce que `connect()` fait pour un client, pourquoi une requête a un numéro, et le temps
qui reste.
""",
    """
**Hint 2.**

- Choose the number once, before the loop. A new number for each attempt makes a new request, and the server would take
  several items.
- `recv()` raises `TimeoutError` when the time-out of the socket is over. Two loops: the outer one counts the requests,
  the inner one receives until the delay is over.
- `time.monotonic() + DELAY`, computed when the request is sent, is the end of the wait. Before each `recv()`, the
  time-out is what is left until then. With a time-out of {delay} s after each wrong answer, somebody who sends you
  rubbish makes you wait for ever.
- With `connect()`, an address where nobody listens gives `ConnectionRefusedError`: it is an `OSError` too, `main()`
  treats it.
""": """
**Indice 2.**

- Choisissez le numéro une seule fois, avant la boucle. Un nouveau numéro à chaque essai fait une nouvelle requête, et le
  serveur prendrait plusieurs articles.
- `recv()` lève `TimeoutError` quand le délai d'attente de la socket est écoulé. Deux boucles : celle de l'extérieur
  compte les requêtes, celle de l'intérieur reçoit jusqu'à la fin du délai.
- `time.monotonic() + DELAY`, calculé au moment où la requête est envoyée, est la fin de l'attente. Avant chaque
  `recv()`, le délai d'attente est ce qui reste jusque-là. Avec un délai d'attente de {delay} s après chaque mauvaise
  réponse, quelqu'un qui vous envoie n'importe quoi vous fait attendre indéfiniment.
- Avec `connect()`, une adresse où personne n'écoute donne `ConnectionRefusedError` : c'est aussi une `OSError`, `main()`
  s'en occupe.
""",
    """
**Hint 3.** The function `ask()`:
""": """
**Indice 3.** La fonction `ask()` :
""",
    """
**Solution.** The function `ask()`:
""": """
**Solution.** La fonction `ask()` :
""",
    """
Without `connect()`, `recvfrom()` gives the sender of each datagram, to compare with the address of the server (the IP
address, not the name).
""": """
Sans `connect()`, `recvfrom()` donne l'émetteur de chaque datagramme, à comparer avec l'adresse du serveur (l'adresse IP,
pas le nom).
""",
    "stock.py: a server that takes once": "stock.py : un serveur qui ne prend qu'une fois",
    """
The other side: `stock.py PORT` keeps the stock. `take(item)` is given, and each call takes one item: the text it
returns is what follows the number in the answer.

1. Write the loop: receive, take, answer. A datagram that is not a request is ignored.
2. A request that comes a second time was already done; its answer was lost. Send the same answer again and take
   nothing. Two different clients may well choose the same number.

Try it with your own `ask.py`, with `nc -u localhost 9000`, and with `try-server stock 9000`.
""": """
L'autre côté : `stock.py PORT` tient le stock. `take(item)` est donnée, et chaque appel prend un article : le texte
qu'elle renvoie est ce qui suit le numéro dans la réponse.

1. Écrivez la boucle : recevoir, prendre, répondre. Un datagramme qui n'est pas une requête est ignoré.
2. Une requête qui arrive une seconde fois a déjà été exécutée ; c'est sa réponse qui s'est perdue. Renvoyez la même
   réponse et ne prenez rien. Deux clients différents peuvent très bien choisir le même numéro.

Essayez-le avec votre propre `ask.py`, avec `nc -u localhost 9000`, et avec `try-server stock 9000`.
""",
    """
**Hint 1.** Section @@ref:udp@@: the small server, and what a server must remember.
""": """
**Indice 1.** Section @@ref:udp@@ : le petit serveur, et ce qu'un serveur doit retenir.
""",
    """
**Hint 2.**

- One socket and one loop are enough for all the clients: `recvfrom()` gives the address to which `sendto()` answers.
- A dictionary keeps what was answered. Its key must tell two clients apart: the address that `recvfrom()` gives (a
  pair: host and port), together with the number.
- `data.decode().split()` gives three words, or something else for a datagram that is not a request.
""": """
**Indice 2.**

- Une socket et une boucle suffisent pour tous les clients : `recvfrom()` donne l'adresse à laquelle répond `sendto()`.
- Un dictionnaire garde ce qui a été répondu. Sa clé doit distinguer deux clients : l'adresse que donne `recvfrom()` (un
  couple : hôte et port), avec le numéro.
- `data.decode().split()` donne trois mots, ou autre chose pour un datagramme qui n'est pas une requête.
""",
    """
**Hint 3.** The function `main()`:
""": """
**Indice 3.** La fonction `main()` :
""",
    """
**Solution.** The function `main()`:
""": """
**Solution.** La fonction `main()` :
""",
    """
A real server would forget the old answers after some minutes; the memory of this one grows for ever.
""": """
Un vrai serveur oublierait les anciennes réponses après quelques minutes ; la mémoire de celui-ci grandit sans fin.
""",
    "ask.py: one request, the answer printed": "ask.py : une requête, la réponse affichée",
    "ask.py: the same request again after the delay, until the answer comes": "ask.py : la même requête de nouveau après le délai, jusqu'à ce que la réponse arrive",
    "ask.py: an answer to another request, or from somebody else, is dropped": "ask.py : une réponse à une autre requête, ou venue de quelqu'un d'autre, est écartée",
    "ask.py: the right number of requests, then status 4 and nothing printed": "ask.py : le bon nombre de requêtes, puis le code 4 et rien d'affiché",
    "stock.py: each request takes one item, an unknown item gets its answer": "stock.py : chaque requête prend un article, un article inconnu reçoit sa réponse",
    "stock.py: a request that comes again gets the same answer and takes nothing": "stock.py : une requête qui revient reçoit la même réponse et ne prend rien",
    "stock.py: the same number from two clients makes two requests": "stock.py : le même numéro venu de deux clients fait deux requêtes",
    "Part 6 — From a program to a service": "Partie 6 — D'un programme à un service",
    "{service}.py becomes a service": "{service}.py devient un service",
    """
Section @@ref:service@@. On `prod`, `/opt/{service}/{service}.py PORT` works: it sends a report of {lines} lines to each
client, one after the other, and a report takes {seconds:.1f} s. Try it in a terminal, with `nc localhost {port}` in
another one (type a name). It is not fit for service yet.

1. Create the system account `{account}`, then a unit `{service}.service` that runs the program on port **{port}** under
   this account. The service is active, and starts with the machine.
2. Whatever ends the program with an error, it comes back by itself.
3. The line `report sent to ...` must be in the journal **as soon as** the report is sent: `journalctl -u {service} -f`.
4. Change the program: on **SIGTERM** it finishes the report it is sending, if there is one, then ends with status 0.
   With nobody there, it ends at once. Try it with `systemctl restart {service}` during a report: the client gets its
   last line.

`try-server service {port}`, on `prod`, asks for a report from another machine. Leave the program at its place,
`/opt/{service}/{service}.py`, with the port as its argument: the evaluation runs a copy of it to send it signals. It
also asks your service for one report: one more line in your journal at each evaluation.
""": """
Section @@ref:service@@. Sur `prod`, `/opt/{service}/{service}.py PORT` fonctionne : il envoie un rapport de {lines}
lignes à chaque client, l'un après l'autre, et un rapport prend {seconds:.1f} s. Essayez-le dans un terminal, avec
`nc localhost {port}` dans un autre (tapez un nom). Il n'est pas encore prêt à devenir un service.

1. Créez le compte système `{account}`, puis une unité `{service}.service` qui lance le programme sur le port **{port}**
   sous ce compte. Le service est actif, et démarre avec la machine.
2. Quelle que soit l'erreur qui arrête le programme, il revient de lui-même.
3. La ligne `report sent to ...` doit être dans le journal **dès que** le rapport est envoyé :
   `journalctl -u {service} -f`.
4. Modifiez le programme : sur **SIGTERM**, il finit le rapport qu'il est en train d'envoyer, s'il y en a un, puis se
   termine avec le code 0. Sans personne, il se termine tout de suite. Essayez avec `systemctl restart {service}` pendant
   un rapport : le client reçoit sa dernière ligne.

`try-server service {port}`, sur `prod`, demande un rapport depuis une autre machine. Laissez le programme à sa place,
`/opt/{service}/{service}.py`, avec le port comme argument : l'évaluation en lance une copie pour lui envoyer des signaux.
Elle demande aussi un rapport à votre service : une ligne de plus dans votre journal à chaque évaluation.
""",
    """
**Hint 1.** Section @@ref:service@@ has a complete unit, the command that creates an account, the two ways to have the
lines at once, and what Python does when a signal comes.
""": """
**Indice 1.** La section @@ref:service@@ contient une unité complète, la commande qui crée un compte, les deux façons
d'avoir les lignes tout de suite, et ce que fait Python quand un signal arrive.
""",
    """
**Hint 2.**

- `systemctl status {service}` and `journalctl -u {service}` say why a service does not start. After a change of the
  unit: `systemctl daemon-reload`, then `systemctl restart {service}`. After a change of the program: `restart` alone.
- `enabled` and `active` are two things: `enable --now` does both.
- `Restart=` has the values `on-failure` and `always`, among others.
- The signal can come at two moments. *During a report*: the function must return normally, so that the report goes on.
  *While `accept()` waits*: a function that only sets a variable changes nothing, `accept()` goes on waiting. If the
  function closes the listening socket, the client being served is not touched, and the next `accept()` raises
  `OSError`: this is the time to return 0.
- To try without systemd: `python3 {service}.py 9000`, and from another terminal `kill PID`; `echo $?` in the first one.
""": """
**Indice 2.**

- `systemctl status {service}` et `journalctl -u {service}` disent pourquoi un service ne démarre pas. Après une
  modification de l'unité : `systemctl daemon-reload`, puis `systemctl restart {service}`. Après une modification du
  programme : `restart` seul.
- `enabled` et `active` sont deux choses : `enable --now` fait les deux.
- `Restart=` accepte les valeurs `on-failure` et `always`, entre autres.
- Le signal peut arriver à deux moments. *Pendant un rapport* : la fonction doit se terminer normalement, pour que le
  rapport continue. *Pendant que `accept()` attend* : une fonction qui ne fait que changer une variable ne change rien,
  `accept()` se remet à attendre. Si la fonction ferme la socket en écoute, le client en train d'être servi n'est pas
  touché, et l'`accept()` suivant lève `OSError` : c'est le moment de renvoyer 0.
- Pour essayer sans systemd : `python3 {service}.py 9000`, et depuis un autre terminal `kill PID` ; `echo $?` dans le
  premier.
""",
    """
**Hint 3.** The account:
""": """
**Indice 3.** Le compte :
""",
    """
The unit `/etc/systemd/system/{service}.service`:
""": """
L'unité `/etc/systemd/system/{service}.service` :
""",
    """
In the program, `flush=True` in the `print()` of `report()`, `import signal`, and this `main()`:
""": """
Dans le programme, `flush=True` dans le `print()` de `report()`, `import signal`, et ce `main()` :
""",
    """
**Solution.** On `prod`:
""": """
**Solution.** Sur `prod` :
""",
    """
`/etc/systemd/system/{service}.service`:
""": """
`/etc/systemd/system/{service}.service` :
""",
    """
In `/opt/{service}/{service}.py`: `import signal`; `print("report sent to", address[0], address[1], flush=True)`; and
""": """
Dans `/opt/{service}/{service}.py` : `import signal` ; `print("report sent to", address[0], address[1], flush=True)` ; et
""",
    """
Then:
""": """
Puis :
""",
    """
`Environment=PYTHONUNBUFFERED=1` in the unit is as good as `flush=True`. Another way to stop: the function sets a
variable, and the listening socket has a time-out of half a second (the sockets that `accept()` returns do not inherit
it).
""": """
`Environment=PYTHONUNBUFFERED=1` dans l'unité convient aussi bien que `flush=True`. Une autre façon de s'arrêter : la fonction change une
variable, et la socket en écoute a un délai d'attente d'une demi-seconde (les sockets que renvoie `accept()` n'en héritent
pas).
""",
    "the service is active and enabled, and sends its report on the right port": "le service est actif et activé au démarrage, et envoie son rapport sur le bon port",
    "it runs under its own account": "il tourne sous son propre compte",
    "SIGTERM during a report: the report is finished, then status 0": "SIGTERM pendant un rapport : le rapport est terminé, puis code 0",
    "SIGTERM while nobody is there: status 0, at once": "SIGTERM quand il n'y a personne : code 0, tout de suite",
    "the line of a report is in the journal as soon as it is sent": "la ligne d'un rapport est dans le journal dès qu'il est envoyé",
    "the unit starts the program again after a crash": "l'unité relance le programme après un plantage",
    "Part 7 — Three programs to repair": "Partie 7 — Trois programmes à réparer",
    "Ticket 1: repair/upload.py": "Ticket 1 : repair/upload.py",
    """
Section @@ref:look@@. The three programs of `repair/` were written by somebody who has left. The protocol, at the top of
each file, is right; the code has **one fault**. Look at the program from outside first, then change as little as you
can.

`upload.py HOST PORT FILE` sends a file to a server, which says how many bytes it received. `hub` has such a server on
port **{port}**. The user writes:

""": """
Section @@ref:look@@. Les trois programmes de `repair/` ont été écrits par quelqu'un qui est parti. Le protocole, en haut
de chaque fichier, est juste ; le code a **un seul défaut**. Observez d'abord le programme de l'extérieur, puis modifiez
le moins possible.

`upload.py HOST PORT FILE` envoie un fichier à un serveur, qui dit combien d'octets il a reçus. `hub` a un tel serveur sur
le port **{port}**. L'utilisateur écrit :

""",
    """

Try it with `samples/numbers.txt` and `samples/photo.bin`: both must arrive whole, and the program must print the answer
of the server.
""": """

Essayez-le avec `samples/numbers.txt` et `samples/photo.bin` : les deux doivent arriver entiers, et le programme doit
afficher la réponse du serveur.
""",
    """
**Hint 1.** Sections @@ref:client@@ and @@ref:stream@@; section @@ref:look@@ for the tools. `strace` shows what the
program asks the kernel to do, whatever its code says.
""": """
**Indice 1.** Sections @@ref:client@@ et @@ref:stream@@ ; section @@ref:look@@ pour les outils. `strace` montre ce que le
programme demande au noyau, quoi que dise son code.
""",
    """
**Hint 2.** """: """
**Indice 2.** """,
    """
**Hint 3.** """: """
**Indice 3.** """,
    """
**Solution.** """: """
**Solution.** """,
    "Ticket 2: repair/status.py": "Ticket 2 : repair/status.py",
    """
`status.py PORT` runs on every machine and tells the monitoring how it is. The user writes:

""": """
`status.py PORT` tourne sur toutes les machines et dit à la supervision comment elles vont. L'utilisateur écrit :

""",
    """

Start it on `dev`, then `try-server status 9000` plays the monitoring from `hub`: it connects, sends nothing, and reads
until the end, twice.
""": """

Lancez-le sur `dev`, puis `try-server status 9000` joue la supervision depuis `hub` : elle se connecte, n'envoie rien, et
lit jusqu'à la fin, deux fois.
""",
    """
**Hint 1.** Sections @@ref:server@@ and @@ref:port@@. Compare what you see with `nc` from `dev`, with `try-server`, and
what the top of the file says of a client.
""": """
**Indice 1.** Sections @@ref:server@@ et @@ref:port@@. Comparez ce que vous voyez avec `nc` depuis `dev`, avec
`try-server`, et ce que le haut du fichier dit d'un client.
""",
    "Ticket 3: repair/sensors.py": "Ticket 3 : repair/sensors.py",
    """
`sensors.py PORT` receives the measures of sensors over UDP. The user writes:

""": """
`sensors.py PORT` reçoit les mesures de capteurs en UDP. L'utilisateur écrit :

""",
    """

Start it on `dev`; `try-server sensors 9000` plays two sensors from `hub`, `roof` and `cellar`. By hand:
`nc -u localhost 9000`, then `roof 12 15 11`.
""": """

Lancez-le sur `dev` ; `try-server sensors 9000` joue deux capteurs depuis `hub`, `roof` et `cellar`. À la main :
`nc -u localhost 9000`, puis `roof 12 15 11`.
""",
    """
**Hint 1.** Section @@ref:udp@@, the three remarks after the small server.
""": """
**Indice 1.** Section @@ref:udp@@, les trois remarques après le petit serveur.
""",
    "upload.py sends a small and a large file whole, and prints the answer of the server": "upload.py envoie entiers un petit et un gros fichier, et affiche la réponse du serveur",
    "status.py gives its three lines to clients of another machine, then closes": "status.py donne ses trois lignes aux clients d'une autre machine, puis ferme",
    "sensors.py answers every sensor, also for a long list of measures": "sensors.py répond à tous les capteurs, même pour une longue liste de mesures",
    "Bonus — The same over TLS": "Bonus — La même chose avec TLS",
    "Bonus: tls_server.py and tls_client.py": "Bonus : tls_server.py et tls_client.py",
    """
Section @@ref:tls@@. In `tls/`: `authority.pem`, the certificate of an authority; `dev.pem` and `dev.key`, a certificate
for the name `dev`, signed by this authority, and its private key.

1. `tls_server.py PORT CERTIFICATE KEY`: one line in, one line out, over TLS, for one client after the other. A client
   that speaks no TLS or refuses the certificate must not stop the server:
   `./tls_server.py 9000 tls/dev.pem tls/dev.key`, then `try-server tls 9000`.
2. `tls_client.py HOST PORT AUTHORITY TEXT`: sends a line, prints the answer. It must refuse a server that it cannot
   trust, and send it nothing.

| command | what must happen |
|---|---|
| `./tls_client.py hub {right} tls/authority.pem hello` | the answer |
| `./tls_client.py hub {name} tls/authority.pem hello` | the certificate is for another name: status 4 |
| `./tls_client.py hub {stranger} tls/authority.pem hello` | signed by an unknown authority: status 4 |
""": """
Section @@ref:tls@@. Dans `tls/` : `authority.pem`, le certificat d'une autorité ; `dev.pem` et `dev.key`, un certificat
pour le nom `dev`, signé par cette autorité, et sa clé privée.

1. `tls_server.py PORT CERTIFICATE KEY` : une ligne reçue, une ligne envoyée, en TLS, pour un client après l'autre. Un
   client qui ne parle pas TLS ou qui refuse le certificat ne doit pas arrêter le serveur :
   `./tls_server.py 9000 tls/dev.pem tls/dev.key`, puis `try-server tls 9000`.
2. `tls_client.py HOST PORT AUTHORITY TEXT` : envoie une ligne, affiche la réponse. Il doit refuser un serveur auquel il
   ne peut pas faire confiance, et ne rien lui envoyer.

| commande | ce qui doit se passer |
|---|---|
| `./tls_client.py hub {right} tls/authority.pem hello` | la réponse |
| `./tls_client.py hub {name} tls/authority.pem hello` | le certificat est pour un autre nom : code 4 |
| `./tls_client.py hub {stranger} tls/authority.pem hello` | signé par une autorité inconnue : code 4 |
""",
    """
**Hint 1.** Section @@ref:tls@@ has both contexts, and says where the handshake happens on each side.
""": """
**Indice 1.** La section @@ref:tls@@ contient les deux contextes, et dit où se fait la poignée de main de chaque côté.
""",
    """
**Hint 2.**

- The client: `ssl.create_default_context(cafile=...)` checks everything, as long as you give `server_hostname`.
- The server: `wrap_socket()` belongs in the `try` that protects the loop, with `accept()` outside of it. `ssl.SSLError`
  is an `OSError`.
- `openssl s_client -connect localhost:9000 -CAfile tls/authority.pem` is a client by hand,
  `openssl x509 -in tls/dev.pem -noout -text` shows a certificate.
""": """
**Indice 2.**

- Le client : `ssl.create_default_context(cafile=...)` vérifie tout, pourvu que vous donniez `server_hostname`.
- Le serveur : `wrap_socket()` va dans le `try` qui protège la boucle, avec `accept()` à l'extérieur. `ssl.SSLError` est
  une `OSError`.
- `openssl s_client -connect localhost:9000 -CAfile tls/authority.pem` est un client à la main,
  `openssl x509 -in tls/dev.pem -noout -text` affiche un certificat.
""",
    """
**Hint 3.** The function `main()` of the server:
""": """
**Indice 3.** La fonction `main()` du serveur :
""",
    """
The function `ask()` of the client:
""": """
La fonction `ask()` du client :
""",
    """
**Solution.** The function `main()` of the server:
""": """
**Solution.** La fonction `main()` du serveur :
""",
    """
A client that connects and says nothing would still stop this server: a time-out on `client` before `wrap_socket()`, or
a thread per client, is the next step.
""": """
Un client qui se connecte et ne dit rien arrêterait encore ce serveur : un délai d'attente sur `client` avant
`wrap_socket()`, ou un thread par client, est l'étape suivante.
""",
    "the server answers over TLS with its certificate": "le serveur répond en TLS avec son certificat",
    "the server goes on after sessions that fail": "le serveur continue après des sessions qui échouent",
    "the client accepts the right server only, and sends nothing to the others": "le client n'accepte que le bon serveur, et n'envoie rien aux autres",
    "Bonus — One thread for two hundred clients": "Bonus — Un seul thread pour deux cents clients",
    "Bonus: loop.py: one loop": "Bonus : loop.py : une seule boucle",
    """
Section @@ref:loop@@. `loop.py PORT` answers lines, for two hundred clients connected at the same time, **without a
thread or a process for each of them** (up to eight threads are accepted). `answer()` is given.

1. Use `selectors`, or `asyncio`.
2. A line may come in pieces, with other clients served in between.
3. A client may ask for an answer of several megabytes and read it much later. The others do not wait, and the answer is
   whole in the end.

`try-server loop 9000` plays these clients. `ps -o nlwp,rss -C python3` shows the number of threads of your program, and
its memory.
""": """
Section @@ref:loop@@. `loop.py PORT` répond à des lignes, pour deux cents clients connectés en même temps, **sans un thread
ni un processus pour chacun** (jusqu'à huit threads sont acceptés). `answer()` est donnée.

1. Utilisez `selectors`, ou `asyncio`.
2. Une ligne peut arriver en morceaux, avec d'autres clients servis entre-temps.
3. Un client peut demander une réponse de plusieurs mégaoctets et la lire bien plus tard. Les autres n'attendent pas, et
   la réponse est entière à la fin.

`try-server loop 9000` joue ces clients. `ps -o nlwp,rss -C python3` montre le nombre de threads de votre programme, et sa
mémoire.
""",
    """
**Hint 1.** Section @@ref:loop@@ has the beginning of the loop with `selectors`, and a small server with `asyncio`.
""": """
**Indice 1.** La section @@ref:loop@@ contient le début de la boucle avec `selectors`, et un petit serveur avec `asyncio`.
""",
    """
**Hint 2.**

- With `asyncio`: `await reader.readline()` gives a line, or `b""` at the end; `await writer.drain()` after each
  `write()`. A client that leaves badly raises `ConnectionError`.
- With `selectors`: give each client a dictionary with two buffers as `data`. Received: the whole lines are taken out,
  the rest stays. To send: `send()` returns how much went; keep the rest, and ask for `EVENT_WRITE` only while there is
  some.
- `setblocking(False)` on each new socket. `BlockingIOError` means that you read or wrote without being told to.
""": """
**Indice 2.**

- Avec `asyncio` : `await reader.readline()` donne une ligne, ou `b""` à la fin ; `await writer.drain()` après chaque
  `write()`. Un client qui part mal provoque une `ConnectionError`.
- Avec `selectors` : donnez à chaque client, dans `data`, un dictionnaire avec deux tampons. Reçu : on en sort les lignes
  entières, le reste y demeure. À envoyer : `send()` renvoie ce qui est parti ; gardez le reste, et ne demandez
  `EVENT_WRITE` que tant qu'il y en a.
- `setblocking(False)` sur chaque nouvelle socket. `BlockingIOError` signifie que vous avez lu ou écrit sans y avoir été
  invité.
""",
    """
**Hint 3.** With `import selectors` at the top of `loop.py`:
""": """
**Indice 3.** Avec `import selectors` en haut de `loop.py` :
""",
    """
**Solution.** With `import selectors` at the top of `loop.py`:
""": """
**Solution.** Avec `import selectors` en haut de `loop.py` :
""",
    """
`asyncio.start_server()` does the same in fifteen lines.
""": """
`asyncio.start_server()` fait la même chose en quinze lignes.
""",
    "two hundred clients at the same time, with eight threads at most": "deux cents clients en même temps, avec huit threads au plus",
    "a line in two pieces, another client served in between": "une ligne en deux morceaux, un autre client servi entre-temps",
    "a very long answer read late: the others do not wait, the answer is whole": "une très longue réponse lue tard : les autres n'attendent pas, la réponse est entière",
    "Bonus — A port held by systemd": "Bonus — Un port tenu par systemd",
    "Bonus: {name}: started by its first client": "Bonus : {name} : lancé par son premier client",
    """
Section @@ref:activation@@. On `prod`, `/opt/{name}/{name}.py PORT` sends one line to each client. It is seldom used: it
must not run until somebody comes.

1. Write `{name}.socket` for the port **{port}**: active, and enabled for the next boot.
2. Write `{name}.service`, which the socket starts. It is not enabled itself.
3. Change the program: it takes the socket that systemd gives.

`systemctl list-sockets` shows who holds the port, `try-server activation {port}` on `prod` is the client that wakes the
program up. To see it again: `systemctl stop {name}.service`.
""": """
Section @@ref:activation@@. Sur `prod`, `/opt/{name}/{name}.py PORT` envoie une ligne à chaque client. Il sert rarement :
il ne doit pas tourner tant que personne ne vient.

1. Écrivez `{name}.socket` pour le port **{port}** : active, et activée pour le prochain démarrage.
2. Écrivez `{name}.service`, que la socket lance. Lui-même n'est pas activé au démarrage.
3. Modifiez le programme : il prend la socket que systemd lui donne.

`systemctl list-sockets` montre qui tient le port, `try-server activation {port}` sur `prod` est le client qui réveille le
programme. Pour le revoir : `systemctl stop {name}.service`.
""",
    """
**Hint 1.** Section @@ref:activation@@ has the `.socket` unit, and the line of Python that takes the inherited socket.
Section @@ref:service@@ has the form of a `.service` unit.
""": """
**Indice 1.** La section @@ref:activation@@ contient l'unité `.socket`, et la ligne de Python qui prend la socket héritée.
La section @@ref:service@@ donne la forme d'une unité `.service`.
""",
    """
**Hint 2.**

- Two files with the same name, `.socket` and `.service`: this is how systemd knows what to start. `daemon-reload`, then
  `systemctl enable --now {name}.socket`.
- `Address already in use` in `journalctl -u {name}`: the program still calls `create_server()`. The socket it gets is
  bound and listens already: `accept()` is the first call.
- When the service fails several times in a row, systemd gives up and closes the socket: after your correction,
  `systemctl reset-failed {name}.service`, then `systemctl restart {name}.socket`.
""": """
**Indice 2.**

- Deux fichiers du même nom, `.socket` et `.service` : c'est ainsi que systemd sait quoi lancer. `daemon-reload`, puis
  `systemctl enable --now {name}.socket`.
- `Address already in use` dans `journalctl -u {name}` : le programme appelle encore `create_server()`. La socket qu'il
  reçoit a déjà son port et écoute déjà : `accept()` est le premier appel.
- Quand le service échoue plusieurs fois de suite, systemd abandonne et ferme la socket : après votre correction,
  `systemctl reset-failed {name}.service`, puis `systemctl restart {name}.socket`.
""",
    """
**Hint 3.** `/etc/systemd/system/{name}.socket`:
""": """
**Indice 3.** `/etc/systemd/system/{name}.socket` :
""",
    """
`/etc/systemd/system/{name}.service`:
""": """
`/etc/systemd/system/{name}.service` :
""",
    """
`main()` of the program, with `import os` at the top:
""": """
Le `main()` du programme, avec `import os` en haut :
""",
    """
**Solution.** `/etc/systemd/system/{name}.socket`:
""": """
**Solution.** `/etc/systemd/system/{name}.socket` :
""",
    "systemd holds the port, at the next boot too, and the program is not "
                                        "started by itself": "systemd tient le port, au prochain démarrage aussi, et le programme n'est pas lancé de lui-même",
    "a client gets its line": "un client reçoit sa ligne",
}}
