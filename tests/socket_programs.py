"""Programs for the tests of the sockets lab (tests/test_netprog.py, tests/lab/test_sockets_lab.py).

``MISTAKES``: the classic mistakes, each one a change of a right program of the lab, with the grade elements it loses
(and no other).  ``OTHERS``: right programs written in another way, which lose nothing.  The words between ``QQ`` are
those of the project (``fill()`` of the lab).  The key ``service`` is the program of part 6.
"""
import sys
from pathlib import Path

ELEMENTS = {                                    # {program: the grade elements it decides}
    'fetch.py': ('fetch_document', 'fetch_list', 'fetch_refused', 'fetch_cut', 'fetch_silent'),
    'calc.py': ('calc_remote', 'calc_next', 'calc_reset', 'calc_restart', 'calc_busy'),
    'room.py': ('room_relay', 'room_silent', 'room_moves', 'room_crowd', 'room_stuck'),
    'digest.py': ('digest_one', 'digest_cut', 'digest_together', 'digest_sizes', 'digest_left', 'digest_limit'),
    'ask.py': ('ask_answer', 'ask_again', 'ask_foreign', 'ask_gives_up'),
    'stock.py': ('stock_answers', 'stock_once', 'stock_two'),
    'service': ('service_stops_busy', 'service_stops_idle'),
    'loop.py': ('loop_crowd', 'loop_cut', 'loop_lazy'),
    'tls_server.py': ('tls_server', 'tls_failed'),
    'tls_client.py': ('tls_client',),
}
REPAIRS = ('upload', 'status', 'sensors')       # the programs of part 7, one element each
CHECKS = {                                      # {program: the beginnings of its checks in the tool}, when not its name
    'service': ('service_',), 'tls_server.py': ('tls_basic', 'tls_failed'), 'tls_client.py': ('tls_client',),
}
# macOS ignores MSG_DONTWAIT when it sends, and has no second address of the machine itself: not measured there
NOT_ON_MACOS = {'room_stuck'} if sys.platform == 'darwin' else set()
NOT_ON_MACOS_LABELS = {'this machine only', 'local'} if sys.platform == 'darwin' else set()
# {(program, mistake): the elements it loses or keeps there, by the moment the program reads}.  On Linux a connection
# that nobody reads yet keeps 127 069 bytes, however late the reader is (measured, kernel 6.12, tcp_rmem as it comes):
# the large message of digest_sizes, 199 900 bytes at least, never comes in one recv().  macOS lets the buffer grow
# with what arrives: a server that reads 2 ms late finds that message whole, and a busy machine makes it late (the
# mistake kept the element 16 times of 25 beside 28 busy processes, never on an idle machine).
EITHER_WAY_ON_MACOS = {('digest.py', 'one recv'): {'digest_sizes'}} if sys.platform == 'darwin' else {}

# {program: {mistake: (the elements it loses, (right text, wrong text)...)}}
MISTAKES = {
    'fetch.py': {
        'one recv for the document': (
            {'fetch_cut', 'fetch_document'},
            ('while len(data) < int(rest):',
             'if len(data) < int(rest):'),
        ),
        'the document read until the close': (
            {'fetch_cut', 'fetch_document'},
            ('while len(data) < int(rest):\n'
             '        data += receive(server)',
             'while piece := server.recv(65536):\n'
             '        data += piece'),
        ),
        'the first line in one recv': (
            {'fetch_document'},
            ('while b"\\n" not in data:',
             'if True:'),
        ),
        'no time-out': (
            {'fetch_silent'},
            (', timeout=SILENCE',
             ''),
        ),
        'a document taken for text': (
            {'fetch_document'},
            ('sys.stdout.buffer.write(data)',
             'print(data.decode())'),
        ),
        'the end is not noticed': (
            {'fetch_cut'},
            ('    if not piece:\n'
             '        raise EOFError("the server closed the connection before the end")\n',
             ''),
        ),
        'the list in one recv': (
            {'fetch_list'},
            ('while piece := server.recv(65536):\n'
             '        data += piece',
             'data = server.recv(65536)'),
        ),
        'a refusal taken for a document': (
            {'fetch_refused'},
            ('if word != "QQokQQ":\n'
             '        raise Refused(rest)',
             'if word != "QQokQQ":\n'
             '        return line'),
        ),
        'only the refused connection is caught': (
            {'fetch_silent'},
            ('except (OSError, EOFError)',
             'except (ConnectionRefusedError, EOFError)'),
        ),
    },
    'calc.py': {
        'this machine only': (
            {'calc_remote'},
            ('server.bind(("", port))',
             'server.bind(("127.0.0.1", port))'),
        ),
        'one client and no more': (
            {'calc_next', 'calc_reset'},
            ('print(f"{address[0]}: {error}", file=sys.stderr)',
             'pass\n'
             '        return 0'),
        ),
        'one line per client': (
            {'calc_remote'},
            ('while piece := client.recv(4096):',
             'if piece := client.recv(4096):'),
        ),
        'a client that leaves badly': (
            {'calc_reset'},
            ('except OSError as error:                # this client',
             'except ZeroDivisionError as error:      # this client'),
        ),
        'the port is not free at once': (
            {'calc_restart'},
            ('    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n',
             ''),
        ),
        'a port in use': (
            {'calc_busy'},
            ('    try:\n'
             '        server = listen(int(port))\n'
             '    except OSError as error:\n'
             '        print(f"port {port}: {error}", file=sys.stderr)\n'
             '        return 4\n',
             '    server = listen(int(port))\n'),
        ),
    },
    'room.py': {
        'its author too': (
            {'room_relay'},
            ('if client is not author:',
             'if True:'),
        ),
        'the name read before the thread': (
            {'room_silent'},
            ('            client, _ = server.accept()\n',
             '            client, _ = server.accept()\n'
             '            client.recv(1, socket.MSG_PEEK)\n'),
        ),
        'sendall blocks': (
            {'room_stuck'},
            ('if client.send(data, socket.MSG_DONTWAIT) < len(data):\n'
             '                        raise BlockingIOError',
             'client.sendall(data)'),
        ),
        'a reset is not caught': (
            {'room_moves'},
            ('                yield line.decode(errors="replace")\n'
             '    except OSError:\n'
             '        pass',
             '                yield line.decode(errors="replace")\n'
             '    except ZeroDivisionError:\n'
             '        pass'),
        ),
        'no farewell': (
            {'room_moves'},
            ('            tell(f"QQleft_codeQQ")\n',
             ''),
        ),
        'a member that is gone stays in the list': (
            {'room_moves', 'room_stuck'},
            ('            with lock:\n'
             '                del members[client]\n',
             ''),
            ('except OSError:\n'
             '                    drop(client)',
             'except BlockingIOError:\n'
             '                    drop(client)'),
        ),
        'one after the other': (
            {'room_crowd', 'room_moves', 'room_relay', 'room_silent', 'room_stuck'},
            ('threading.Thread(target=member, args=(client,), daemon=True).start()',
             'member(client)'),
        ),
    },
    'digest.py': {
        'one recv': (
            {'digest_cut', 'digest_left', 'digest_sizes'},          # digest_sizes: see EITHER_WAY_ON_MACOS
            ('    while len(data) < size:\n'
             '        piece = client.recv(size - len(data))\n'
             '        if not piece:\n'
             '            raise EOFError("the client left")\n'
             '        data += piece\n',
             '    data = client.recv(size)\n'
             '    if not data and size:\n'
             '        raise EOFError\n'),
        ),
        'one message per connection': (
            {'digest_together'},
            ('    while True:\n'
             '        QQfieldsQQ',
             '    if True:\n'
             '        QQfieldsQQ'),
        ),
        'the end is not noticed': (
            {'digest_left', 'digest_sizes'},
            ('        if not piece:\n'
             '            raise EOFError("the client left")\n',
             ''),
        ),
        'no limit': (
            {'digest_limit'},
            ('if size > LIMIT:',
             'if False:'),
        ),
        'over the limit, not closed': (
            {'digest_limit'},
            ('client.sendall(HEADER.pack(QQpack_errorQQ))\n'
             '            return',
             'client.sendall(HEADER.pack(QQpack_errorQQ))\n'
             '            continue'),
        ),
        'the wrong byte order': (
            {'digest_cut', 'digest_left', 'digest_limit', 'digest_one', 'digest_sizes', 'digest_together'},
            ('struct.Struct("QQlayoutQQ")',
             'struct.Struct("QQlayoutQQ".replace("!", "<"))'),
        ),
    },
    'ask.py': {
        'one request': (
            {'ask_again', 'ask_gives_up'},
            ('for _ in range(TRIES):',
             'for _ in range(1):'),
        ),
        'another number each time': (
            {'ask_again'},
            ('            client.send(f"',
             '            number = str(random.randrange(1, 10 ** 9))\n'
             '            client.send(f"'),
        ),
        'any answer': (
            {'ask_foreign'},
            ('if head == number:',
             'if True:'),
        ),
        'from anybody': (
            {'ask_foreign'},
            ('client.connect((host, port)) ',
             'pass '),
            ('client.send(f"{number} QQverbQQ {item}".encode())',
             'client.sendto(f"{number} QQverbQQ {item}".encode(), (host, port))'),
        ),
        'for ever': (
            {'ask_gives_up'},
            ('for _ in range(TRIES):',
             'while True:'),
        ),
        'too fast': (
            {'ask_again'},
            ('time.monotonic() + DELAY',
             'time.monotonic() + DELAY / 4'),
        ),
    },
    'stock.py': {
        'nothing remembered': (
            {'stock_once'},
            ('if (address, number) not in answers:',
             'if True:'),
        ),
        'the number alone': (
            {'stock_two'},
            ('(address, number) not in',
             'number not in'),
            ('answers[address, number] =',
             'answers[number] ='),
            ('{answers[address, number]}',
             '{answers[number]}'),
        ),
    },
    'service': {
        'no signal handler': (
            {'service_stops_busy', 'service_stops_idle'},
            ('    signal.signal(signal.SIGTERM, lambda number, frame: server.close())\n',
             ''),
        ),
        'it ends in the middle': (
            {'service_stops_busy'},
            ('server.close())',
             'sys.exit(0))'),
        ),
        'it waits for one more client': (
            {'service_stops_idle'},
            ('lambda number, frame: server.close())',
             'lambda number, frame: over.append(1))\n'
             '    over = []'),
            ('            report(client, address)\n'
             '\n',
             '            report(client, address)\n'
             '        if over:\n'
             '            return 0\n'
             '\n'),
        ),
    },
    'loop.py': {
        'blocked by one client': (
            {'loop_lazy'},
            ('kept["out"] += f"{answer(line.decode(errors=\'replace\'))}\\n".encode()',
             'client.setblocking(True)\n'
             '                client.sendall(f"{answer(line.decode(errors=\'replace\'))}\\n".encode())\n'
             '                client.setblocking(False)'),
        ),
        'one recv, one line': (
            {'loop_cut'},
            ('*lines, kept["in"] = (kept["in"] + piece).split(b"\\n")',
             'lines = piece.splitlines()'),
        ),
    },
    'tls_server.py': {
        'a session that fails': (
            {'tls_failed'},
            ('except OSError as error:            # ssl',
             'except ZeroDivisionError as error:  # ssl'),
        ),
    },
    'tls_client.py': {
        'any name': (
            {'tls_client'},
            ('    with socket.create_connection',
             '    context.check_hostname = False\n'
             '    with socket.create_connection'),
        ),
        'any authority': (
            {'tls_client'},
            ('    with socket.create_connection',
             '    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE\n'
             '    with socket.create_connection'),
        ),
    },
}
_START = "#!/usr/bin/env python3\n"
_END = '\n\nif __name__ == "__main__":\n    sys.exit(main(*sys.argv[1:]))\n'
THREADS_LOOP = _START + '''import socket, sys, threading
def answer(line):
    number, _, word = line.partition(" ")
    return " ".join([word] * int(number)) if number.isdigit() else "?"
def serve(client):
    with client, client.makefile("rw", newline="\\n") as file:
        for line in file:
            file.write(answer(line.strip()) + "\\n"); file.flush()
def main(port):
    server = socket.create_server(("", int(port)), backlog=200)
    while True:
        threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()
''' + _END
OTHERS = {
    "fetch.py": {"a file made of the socket": _START + '''import socket, sys
def main(host, port, name=None):
    try:
        with socket.create_connection((host, int(port)), 2) as s, s.makefile("rwb") as f:
            f.write(f"QQgetQQ {name}\\n".encode() if name else b"QQlistQQ\\n"); f.flush()
            if not name:
                sys.stdout.buffer.write(f.read()); return 0
            word, _, rest = f.readline().decode().strip().partition(" ")
            if word == "QQnoQQ":
                print("refused:", rest, file=sys.stderr); return 3
            data = f.read(int(rest)) if word == "QQokQQ" else b""
            if word != "QQokQQ" or len(data) < int(rest):
                print("not whole", file=sys.stderr); return 4
            sys.stdout.buffer.write(data); return 0
    except OSError as e:
        print(e, file=sys.stderr); return 4
''' + _END},
    "calc.py": {"socketserver": _START + '''import socketserver, sys
OPERATIONS = QQoperationsQQ
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            word, a, b = line.decode().split()
            self.wfile.write(f"QQresultQQ {OPERATIONS[word](int(a), int(b))}\\n".encode())
class Server(socketserver.TCPServer):
    allow_reuse_address = True
def main(port):
    try:
        server = Server(("0.0.0.0", int(port)), Handler)
    except OSError as e:
        sys.stderr.write(f"cannot use port {port} ({e})\\n"); return 4
    server.serve_forever()
''' + _END, "a thread per client": _START + '''import socketserver, sys
OPERATIONS = QQoperationsQQ
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            word, a, b = line.decode().split()
            self.wfile.write(f"QQresultQQ {OPERATIONS[word](int(a), int(b))}\\n".encode())
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
def main(port):
    try:
        Server(("", int(port)), Handler).serve_forever()
    except OSError as e:
        print("port", port, "is taken", file=sys.stderr); return 4
''' + _END},
    "room.py": {"asyncio": _START + '''import asyncio, sys
writers = {}
def tell(text, author=None):
    for w in list(writers):
        if w is not author:
            w.write((text + "\\n").encode())
async def member(reader, writer):
    name = None
    try:
        while line := (await reader.readline()).decode().rstrip("\\n"):
            if name is None:
                name = line; writers[writer] = name; tell(f"QQcame_codeQQ", writer)
            else:
                tell(f"QQsays_codeQQ", writer)
    except ConnectionError:
        pass
    if writers.pop(writer, None):
        tell(f"QQleft_codeQQ")
    writer.close()
async def serve(port):
    async with await asyncio.start_server(member, "0.0.0.0", port) as server:
        await server.serve_forever()
def main(port):
    asyncio.run(serve(int(port)))
''' + _END, "a queue and a second thread per member": _START + '''import queue, socket, sys, threading
members = {}; lock = threading.Lock()
def tell(text, author=None):
    with lock:
        for client, q in members.items():
            if client is not author: q.put((text + "\\n").encode())
def writer(client, q):
    try:
        while data := q.get(): client.sendall(data)
    except OSError: pass
def member(client):
    f = client.makefile("r"); name = f.readline().strip(); q = queue.Queue()
    if not name: return client.close()
    threading.Thread(target=writer, args=(client, q), daemon=True).start()
    with lock: members[client] = q
    tell(f"QQcame_codeQQ", client)
    try:
        for line in f:
            line = line.rstrip("\\n"); tell(f"QQsays_codeQQ", client)
    except OSError: pass
    with lock: del members[client]
    q.put(None); tell(f"QQleft_codeQQ")
def main(port):
    s = socket.create_server(("", int(port)), backlog=50)
    while True: threading.Thread(target=member, args=(s.accept()[0],), daemon=True).start()
''' + _END},
    "digest.py": {"a buffer and a thread per client": _START + '''import hashlib, socket, struct, sys, threading
def serve(c):
    data = b""; H = struct.Struct("QQlayoutQQ")
    with c:
        try:
            while piece := c.recv(65536):
                data += piece
                while len(data) >= H.size:
                    QQfieldsQQ = H.unpack_from(data)
                    if size > QQlimitQQ:
                        ERROR = QQerrorQQ; c.sendall(H.pack(QQpack_errorQQ)); return
                    if len(data) < H.size + size: break
                    answer = hashlib.QQhashQQ(data[H.size:H.size + size]).digest(); data = data[H.size + size:]
                    ANSWER = QQanswerQQ; c.sendall(H.pack(QQpack_answerQQ)); c.sendall(answer)
        except OSError: pass
def main(port):
    s = socket.create_server(("", int(port)))
    while True: threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
''' + _END},
    "ask.py": {"recvfrom and a comparison": _START + '''import os, socket, sys, time
def main(host, port, item):
    s = socket.socket(type=socket.SOCK_DGRAM); server = (socket.gethostbyname(host), int(port)); me = str(os.getpid())
    for attempt in range(QQtriesQQ):
        s.sendto(f"{me} QQverbQQ {item}\\n".encode(), server); end = time.time() + QQdelayQQ
        while time.time() < end:
            s.settimeout(max(0.01, end - time.time()))
            try: data, address = s.recvfrom(1000)
            except TimeoutError: break
            words = data.decode().split()
            if address == server and words[0] == me: print(words[1]); return 0
    print("no answer", file=sys.stderr); return 4
''' + _END},
    "stock.py": {"socketserver": _START + '''import socketserver, sys
STOCK = QQstockQQ; done = {}
class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request; number, verb, item = data.decode().split(); key = self.client_address + (number,)
        if key not in done:
            if STOCK.get(item): STOCK[item] -= 1; done[key] = STOCK[item]
            else: done[key] = "none"
        sock.sendto(f"{number} {done[key]}".encode(), self.client_address)
def main(port):
    socketserver.UDPServer(("", int(port)), Handler).serve_forever()
''' + _END},
    "loop.py": {"asyncio": _START + '''import asyncio, sys
def answer(line):
    number, _, word = line.partition(" ")
    return " ".join([word] * int(number)) if number.isdigit() else "?"
async def serve(reader, writer):
    try:
        while line := await reader.readline():
            writer.write((answer(line.decode().strip()) + "\\n").encode()); await writer.drain()
    except ConnectionError: pass
    writer.close()
async def run(port):
    async with await asyncio.start_server(serve, "", port) as server: await server.serve_forever()
def main(port): asyncio.run(run(int(port)))
''' + _END},
    "tls_server.py": {"the listening socket wrapped": _START + '''import socket, ssl, sys
def main(port, certificate, key):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(certificate, key)
    s = c.wrap_socket(socket.create_server(("", int(port))), server_side=True)
    while True:
        try: client, _ = s.accept()
        except OSError: continue
        with client:
            line = client.recv(1000).decode().strip(); client.sendall(f"QQechoQQ {line[::-1]}\\n".encode())
''' + _END},
}


def _changed(text, *changes):
    for right, wrong in changes:
        assert text.count(right) == 1, (text.count(right), right)
        text = text.replace(right, wrong)
    return text


def _others(lab):
    """The right programs made from the solutions of the lab by a change."""
    room = _changed(
        lab.SOLUTIONS['room.py'],
        ('if client.send(data, socket.MSG_DONTWAIT) < len(data):\n                        raise BlockingIOError',
         'client.sendall(data)'),
        ('            client, _ = server.accept()\n',
         '            client, _ = server.accept()\n'
         "            client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack('ll', 1, 0))\n"),
        ('import socket\n', 'import socket\nimport struct\n'))
    accept = ('        try:\n            client, address = server.accept()\n'
              '        except OSError:                         # the socket was closed by the signal\n'
              '            return 0\n')
    handler = 'lambda number, frame: server.close())'
    flag = _changed(
        lab.SERVICE_SOLUTION,
        (handler, 'lambda number, frame: over.append(1))\n    over = []\n    server.settimeout(0.5)'),
        (accept, '        try:\n            client, address = server.accept()\n        except TimeoutError:\n'
                 '            if over:\n                return 0\n            continue\n'),
        ('        with client:\n            report(client, address)\n',
         '        client.settimeout(None)\n        with client:\n            report(client, address)\n'
         '        if over:\n            return 0\n'))
    raised = _changed(
        lab.SERVICE_SOLUTION,
        (handler, 'stop)'),
        ('def main(port):', 'waiting, over = False, False\n\n\ndef stop(number, frame):\n'
                           '    global over\n    over = True\n'
                           '    if waiting:\n        raise SystemExit(0)\n\n\ndef main(port):\n    global waiting'),
        (accept, '        if over:\n            return 0\n        waiting = True\n'
                 '        client, address = server.accept()\n        waiting = False\n'))
    return {'room.py': {'a time-out of one second to send': room},
            'service': {'a flag and a time-out': flag, 'an exception while it waits': raised}}


def right_program(lab, name):
    return lab.SERVICE_SOLUTION if name == 'service' else lab.SOLUTIONS[name]


def cases(lab):
    """``[(program, label, text, the elements lost)]``: every mistake, then every other way."""
    made = [(name, label, _changed(right_program(lab, name), *changes), lost)
            for name, found in MISTAKES.items() for label, (lost, *changes) in found.items()]
    made.append(('loop.py', 'a thread per client', THREADS_LOOP, {'loop_crowd'}))
    for some in (OTHERS, _others(lab)):
        made += [(name, label, text, set()) for name, found in some.items() for label, text in found.items()]
    for name in REPAIRS:
        made += [(name, fault, lab.broken(name, fault), {name}) for fault in lab.FAULTS[name]]
    return [case for case in made if case[1] not in NOT_ON_MACOS_LABELS]


def rounds(lab):
    """The cases put together, one per program in each round: a program decides its own elements alone, so that a round
    tells as much as an evaluation per case.  ``[{program: (label, text, lost)}]``."""
    queues = {}
    for name, label, text, lost in cases(lab):
        queues.setdefault(name, []).append((label, text, lost))
    return [{name: queue[k] for name, queue in queues.items() if k < len(queue)}
            for k in range(max(map(len, queues.values())))]


def checks_of(programs, known):
    """The checks of the tool that run these programs; *known*: the names of all of them."""
    starts = tuple(start for name in programs for start in CHECKS.get(name, (name.removesuffix('.py'),)))
    return {check for check in known if check.startswith(starts)}


def write_programs(lab, plan, directory, changed=None):
    """The right programs of the lab in *directory*, as the evaluation puts them there, but those of *changed*
    (``{program: text}``)."""
    changed, directory = changed or {}, Path(directory)
    for sub in ('repair', 'service'):
        (directory / sub).mkdir(parents=True, exist_ok=True)
    for name in lab.SOLUTIONS:
        (directory / name).write_text(lab.fill(plan, changed.get(name, lab.SOLUTIONS[name])))
    for name in REPAIRS:
        (directory / 'repair' / f'{name}.py').write_text(changed.get(name, lab.REPAIRED[name]))
    (directory / plan['service']['file']).write_text(lab.fill(plan, changed.get('service', lab.SERVICE_SOLUTION)))
