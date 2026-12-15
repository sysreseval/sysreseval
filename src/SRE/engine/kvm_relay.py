#!/usr/bin/env python3
"""The relays between a host and the virtual machine of the kathara-kvm engine.

The Docker daemon of that engine runs in a virtual machine; the host and the machine talk
through vsock, a socket family between a host and its guests that needs no network.  vsock has
no access control: on the host any user can connect to a port of the guest, and in the guest
any container can connect to a port of the host.  So every relayed connection starts with a
secret (``--token``: a file, one line) that the side receiving it checks before anything else.

A program of its own, standard library only: the host runs the file of the SRE tree, the
guest the copy its image holds.  Six roles, two per service::

    kvm_relay.py api-host  --listen systemd|unix:PATH --connect vsock:CID:PORT --token FILE
                           [--idle SECONDS] [--state FILE] [--observe unix:PATH]
        the Docker API of the guest as a unix socket of the host (what the engine talks to).
        With --idle, the relay ends (status 0) once no connection has been open for that long
        and the guest has no container: systemd then stops the virtual machine.  With --state
        (the file the units of the machine write), it ends as soon as the machine is gone.
        With --observe, the same API at a second place, for who watches the machine (the web
        agent measures its projects there): a connection made there is no use of the machine,
        so it never keeps it running, and that place only exists while the relay runs, so it
        never starts it either.
        A machine QEMU has paused because the disk of the host is full is seen too (through its
        control socket, beside the file of --state): who connects is told so at once, and the
        machine goes on once there is space again on the disk that holds --token, which is the
        one its own disk is on.
    kvm_relay.py api-guest --listen vsock:PORT --connect unix:/run/docker.sock --token FILE
        the other side, in the guest: only the host (CID 2) with the secret is served.

    kvm_relay.py display-guest --listen tcp:ADDRESS --ports 6000-6099 --connect vsock:2:PORT --token FILE
        in the guest: the X displays of the host as the machines of a lab name them (TCP ports
        of the address the labs call the host).  Each connection says which port it is for.
    kvm_relay.py display-host --listen vsock:PORT --ports 6000-6099 --token FILE [--peer-cid CID]
        on the host: such a connection is carried to the same port of the loopback, when the
        port is one of --ports, and nothing else of the host is reachable through it.

    kvm_relay.py ports-host --api vsock:CID:PORT --connect vsock:CID:PORT --token FILE --status FILE [--bind ADDRESS]
        on the host: the ports the machines of the labs publish in the guest, published on the
        host as well (TCP and UDP, every IPv4 address of the host).  It asks the daemon of the
        guest (--api) which ports its running machines publish, at each of their events, and
        carries each connection, or the datagrams of each client, to the guest relay of the ports
        (--connect).  What it serves, and why it does not serve a port, is written to --status
        (JSON), which the engine reads when it starts a project.
    kvm_relay.py ports-guest --listen vsock:PORT --token FILE [--target 127.0.0.1]
        in the guest: only the host (CID 2) with the secret is served; one line says the port
        (``tcp N``, ``udp N``), which is reached on the address where Docker publishes it.  The
        datagrams of UDP go on the stream with their length first (two bytes).

And one command that is no relay, for the unit that runs the machine on the host::

    kvm_relay.py power-down --connect unix:PATH
        asks QEMU, through its control socket (QMP), to power the guest down as the button
        of a computer does: the guest stops its services and its file systems cleanly.

An address is ``unix:PATH``, ``tcp:HOST:PORT``, ``vsock:CID:PORT`` (to connect) or
``vsock:PORT`` (to listen), ``systemd`` (the socket systemd hands over).  Each direction of a
connection is copied until its end and the end is passed on, so that a half-closed stream stays
half-closed and an HTTP upgrade (a terminal of docker exec) goes through untouched.
"""
import argparse
import asyncio
import contextlib
import hmac
import json
import os
import socket
import sys
import time
from urllib.parse import quote

HOST_CID = 2
CHUNK = 1 << 16
TOKEN_TIMEOUT = 5.0             # seconds a peer has to give the secret
MIN_TOKEN = 32
IDLE_POLL = 5.0                 # seconds between two looks at whether the relay is idle
BIND_RETRY = 2.0                # seconds before an address that is not there yet is tried again
SYSTEMD_FIRST_FD = 3
NO_CONTAINER = b'[]'
# The machines of the projects that are alive (Kathara's label): not a machine that has ended,
# nor a container the engine keeps for itself.  The states are named: with `limit` the daemon
# lists the containers of EVERY state (what `docker ps -n` does), so that without them a project
# whose machines had all ended (halted by the student, killed) kept the virtual machine running
# for ever.
CONTAINERS_FILTERS = {'label': ['app=kathara'], 'status': ['running', 'paused', 'restarting']}
CONTAINERS_REQUEST = (b'GET /containers/json?limit=1&filters='
                      + quote(json.dumps(CONTAINERS_FILTERS, separators=(',', ':'))).encode()
                      + b' HTTP/1.0\r\nHost: docker\r\n\r\n')
GONE_STATES = ('refused', 'failed', 'stopped')      # first word of the state file: no machine
# The published ports: what the running machines of the projects publish in the guest (every
# port, not one container), and the events of those machines, which say when to look again.  As
# HTTP/1.0 the daemon sends the events as they come and no chunked encoding.
PUBLISHED_REQUEST = (b'GET /containers/json?filters='
                     + quote(json.dumps(CONTAINERS_FILTERS, separators=(',', ':'))).encode()
                     + b' HTTP/1.0\r\nHost: docker\r\n\r\n')
EVENTS_FILTERS = {'type': ['container'], 'label': ['app=kathara']}
EVENTS_REQUEST = (b'GET /events?filters=' + quote(json.dumps(EVENTS_FILTERS, separators=(',', ':'))).encode()
                  + b' HTTP/1.0\r\nHost: docker\r\n\r\n')
PROTOCOLS = ('tcp', 'udp')
PROBE = 'probe'                 # what the host asks to learn whether the guest has the relay of the ports
PROBE_TRIES = 6                 # ... asked that many times,
PROBE_PAUSE = 0.5               # ... that many seconds apart (a guest that is starting its relays)
NO_GUEST_RELAY = ("the image of the virtual machine has no relay of the published ports: "
                  "build it again (make kvm-image)")
PORTS_RESYNC = 30.0             # seconds between two looks at the published ports without any event
EVENTS_RETRY = 2.0              # seconds before the events of a daemon that does not answer are asked again
EVENTS_SETTLE = 0.05            # seconds the events of one start are given to all come
FRAME_HEAD = 2                  # a datagram on a stream: its length on two bytes, then the datagram
UDP_IDLE = 60.0                 # seconds without a datagram either way that end the session of a client
UDP_QUEUE = 64                  # datagrams of a client kept while its session connects
UDP_BACKLOG = 1 << 20           # bytes a stream may have waiting before a datagram is dropped
QMP_TIMEOUT = 10.0              # seconds QEMU has to answer on its control socket
QMP_SOCKET = os.path.join('vm', 'qmp.sock')     # ... which is there, beside the state file (RUN of kvm-vm.sh)
NO_SPACE_STATUS = 'io-error'    # what QEMU says of a machine it paused at a write the full disk refused
NO_SPACE_CODE = 507             # the HTTP status of who asks meanwhile (no Docker daemon answers it)
NO_SPACE_TEXT = "the virtual machine of this host is stopped: no space left on the disk of the host"
RESUME_FREE = 1 << 30           # bytes free on that disk for the machine to go on
RESUME_LOOK = 0.5               # seconds after which a machine told to go on is looked at
FULL_PATIENCE = 60.0            # seconds the open connections wait for space before they are cut
LOOK_EVERY = 1.0                # seconds a look at the machine is good for
HEAD_TIMEOUT = 2.0              # seconds a refused client has to send the head of its request
HEAD_MAX = 1 << 16              # ... and the bytes of it read at most
DISCARD_TIMEOUT = 10.0          # seconds what it still sends is read, so that it gets the answer


def log(*words):
    print(*words, file=sys.stderr, flush=True)


def read_token(path: str) -> bytes:
    """The secret of *path* with its end of line: what is sent, and expected, first."""
    with open(path, 'rb') as f:
        token = f.read().strip()
    if len(token) < MIN_TOKEN or b'\n' in token:
        sys.exit(f"{path}: a secret of one line, at least {MIN_TOKEN} characters, is expected")
    return token + b'\n'


# ---- addresses ---------------------------------------------------------------------------

def parse_ports(text: str) -> range:
    first, _, last = text.partition('-')
    first, last = int(first), int(last or first)
    if not 0 < first <= last < 65536:
        raise ValueError(f"not a range of ports: {text}")
    return range(first, last + 1)


async def connect(address: str):
    """A connection to *address*: ``(reader, writer)``."""
    kind, _, rest = address.partition(':')
    if kind == 'unix':
        return await asyncio.open_unix_connection(rest)
    if kind == 'tcp':
        host, _, port = rest.rpartition(':')
        return await asyncio.open_connection(host, int(port))
    if kind == 'vsock':
        cid, _, port = rest.partition(':')
        sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        sock.setblocking(False)
        try:
            await asyncio.get_running_loop().sock_connect(sock, (int(cid), int(port)))
        except BaseException:
            sock.close()
            raise
        return await asyncio.open_connection(sock=sock)
    raise ValueError(f"not an address to connect to: {address}")


_SERVED = set()     # the tasks of the connections being served


def held(serve):
    """*serve*, its task held while it runs.  The event loop holds a connection only while it
    reads from it: once a peer has closed its side (the end of a request body, of the input of
    a terminal), the task that still carries the answer is reachable from nothing, and a
    garbage collection destroys it."""
    async def serve_held(reader, writer):
        task = asyncio.current_task()
        _SERVED.add(task)
        try:
            await serve(reader, writer)
        finally:
            _SERVED.discard(task)
    return serve_held


async def start_unix_server_of_systemd(serve, sock):
    """A server on the unix socket systemd handed over.  The socket is systemd's: its path must
    outlive this program (the next connection starts the relay again), where Python, from 3.13
    on, removes the path of a unix server it closes."""
    try:
        return await asyncio.start_unix_server(serve, sock=sock, cleanup_socket=False)
    except TypeError:       # a Python that never removes it
        return await asyncio.start_unix_server(serve, sock=sock)


async def listen(address: str, serve):
    """A server of *serve* on *address*."""
    serve = held(serve)
    kind, _, rest = address.partition(':')
    if kind == 'systemd':
        if os.environ.get('LISTEN_FDS') != '1':
            sys.exit("no socket handed over by systemd (LISTEN_FDS)")
        sock = socket.socket(fileno=SYSTEMD_FIRST_FD)
        if sock.family == socket.AF_UNIX:
            return await start_unix_server_of_systemd(serve, sock)
        return await asyncio.start_server(serve, sock=sock)
    if kind == 'unix':
        if os.path.lexists(rest):
            os.unlink(rest)
        return await asyncio.start_unix_server(serve, path=rest)
    if kind == 'tcp':
        host, _, port = rest.rpartition(':')
        return await asyncio.start_server(serve, host, int(port), reuse_address=True)
    if kind == 'vsock':
        sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        sock.bind((socket.VMADDR_CID_ANY, int(rest)))
        sock.listen(512)
        sock.setblocking(False)
        return await asyncio.start_server(serve, sock=sock)
    raise ValueError(f"not an address to listen on: {address}")


def peer_cid(writer) -> int | None:
    """The CID of the other end of a vsock connection, ``None`` for any other socket."""
    sock = writer.get_extra_info('socket')
    if sock is None or sock.family != getattr(socket, 'AF_VSOCK', object()):
        return None
    peer = writer.get_extra_info('peername')
    return peer[0] if peer else -1


# ---- copying -----------------------------------------------------------------------------

async def copy(reader, writer):
    try:
        while True:
            data = await reader.read(CHUNK)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    try:
        if writer.can_write_eof():
            writer.write_eof()
    except (OSError, RuntimeError):
        pass


async def join(a_reader, a_writer, b_reader, b_writer):
    try:
        await asyncio.gather(copy(a_reader, b_writer), copy(b_reader, a_writer))
    finally:
        for writer in (a_writer, b_writer):
            try:
                writer.close()
            except (OSError, RuntimeError):
                pass


async def given_token(reader, token: bytes) -> bool:
    """Whether the peer gives the secret, in time."""
    try:
        given = await asyncio.wait_for(reader.readexactly(len(token)), TOKEN_TIMEOUT)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError):
        return False
    return hmac.compare_digest(given, token)


def refuse(writer, why: str):
    log(f"refused: {why}")
    try:
        writer.close()
    except (OSError, RuntimeError):
        pass


def free_space(path: str | None) -> int:
    """The bytes free for this account on the file system of *path*; 0 when they are not known."""
    try:
        there = os.statvfs(path)
    except (OSError, TypeError):
        return 0
    return there.f_bavail * there.f_frsize


async def say_no_space(reader, writer):
    """Answer a client of the Docker API, whatever it asks, with an error in the form of that
    API: the machine waits for space on the disk of the host.  The head of its request is read
    first, and what it sends afterwards (an image being loaded) is read and dropped: it reads
    an answer only once it has sent everything, and a socket closed with unread data may lose it."""
    body = json.dumps({'message': NO_SPACE_TEXT}).encode() + b'\n'
    try:
        head = b''
        try:
            async with asyncio.timeout(HEAD_TIMEOUT):
                while b'\r\n\r\n' not in head and len(head) < HEAD_MAX and (data := await reader.read(CHUNK)):
                    head += data
        except asyncio.TimeoutError:
            pass
        writer.write(b'HTTP/1.1 %d Insufficient Storage\r\nContent-Type: application/json\r\n'
                     b'Content-Length: %d\r\nConnection: close\r\n\r\n' % (NO_SPACE_CODE, len(body)) + body)
        await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
        with contextlib.suppress(asyncio.TimeoutError):
            async with asyncio.timeout(DISCARD_TIMEOUT):
                while await reader.read(CHUNK):
                    pass
    except (ConnectionError, OSError, RuntimeError):
        pass
    finally:
        with contextlib.suppress(OSError, RuntimeError):
            writer.close()


# ---- the four roles ----------------------------------------------------------------------

class ApiHost:
    """The Docker API of the guest, for the clients of a unix socket of the host.

    `until_idle()` says when the relay has nothing left to do, which is what stops the virtual
    machine (its unit is only wanted by the unit of this relay):

    - the machine is gone (the state file its units write says refused, failed or stopped) and
      no connection is open: at once, so that the next connection starts both again;
    - with ``idle``: no connection has been open for that long and the daemon of the guest
      says it has no container; or the guest has not answered at all for that long more.

    **A full disk** (*qemu*: the control socket of QEMU; *disk*: a directory of the file system
    the disk of the machine is on).  QEMU pauses a machine whose write the full disk of the host
    refused, says so to nobody and never lets it go on by itself: the guest answers nothing, its
    projects are intact.  `look()` sees it.  Until there is space: who connects gets an HTTP
    error that says why, the connections that were open are cut after ``FULL_PATIENCE`` (a
    command then ends with an error instead of waiting for ever), and the relay does not end,
    since that would stop the machine and lose its projects.  Once there is space the machine
    goes on: QEMU makes the refused write again, and the guest saw nothing but the time.
    """

    def __init__(self, far: str, token: bytes, idle: float = 0.0, state: str | None = None, clock=time.monotonic,
                 qemu: str | None = None, disk: str | None = None):
        self.far, self.token, self.idle, self.state, self.clock = far, token, idle, state, clock
        self.qemu, self.disk = qemu, disk
        self.full_since = None              # when the machine was first seen paused by a full disk
        self.looked = None                  # when QEMU was last asked
        self.looking = asyncio.Lock()
        self.carried = set()                # the writers of the connections being carried
        self.open = 0
        self.last = clock()
        self.silent_since = None            # when the guest first failed to say what it runs
        self.wake = asyncio.Event()

    def gone(self) -> bool:
        """Whether the units of the machine say it does not run."""
        if not self.state:
            return False
        try:
            with open(self.state, encoding='utf-8', errors='replace') as f:
                words = f.readline().split()
        except OSError:
            return False
        return bool(words) and words[0] in GONE_STATES

    async def paused(self) -> bool | None:
        """Whether QEMU says it paused the machine at a write the full disk refused; None when it
        does not answer (it is not there yet, or no longer)."""
        answers = await qmp(self.qemu, 'query-status')
        if answers is None or not isinstance(answers[0], dict):
            return None
        return answers[0].get('status') == NO_SPACE_STATUS

    async def look(self):
        """Ask QEMU whether a full disk has paused the machine (``full_since``), and let it go on
        when there is space again.  One question at a time, good for ``LOOK_EVERY`` seconds:
        the connections refused together ask once."""
        if self.qemu is None:
            return
        async with self.looking:
            now = self.clock()
            if self.looked is not None and now - self.looked < LOOK_EVERY:
                return
            paused = await self.paused()
            if paused and self.full_since is None:
                self.full_since = now
                log(f"the machine is paused: no space left on the disk of the host ({self.disk})")
            if paused and free_space(self.disk) >= RESUME_FREE and await qmp(self.qemu, 'cont') is not None:
                await asyncio.sleep(RESUME_LOOK)
                paused = await self.paused()    # (a disk that still refuses the write pauses it again)
            if paused is False and self.full_since is not None:
                self.full_since = None
                self.last = self.clock()
                log("the machine goes on: there is space again on the disk of the host")
            self.looked = self.clock()

    def cut(self):
        """End the connections being carried: the guest they wait for answers nothing."""
        if self.carried:
            log(f"{len(self.carried) // 2} connection(s) cut: the machine waits for space on the disk of the host")
        for writer in list(self.carried):
            writer.transport.abort()

    async def carry(self, reader, writer) -> bool:
        """The connection carried to the daemon of the guest until one side ends; False when
        the guest was not reached."""
        if self.full_since is not None:
            await say_no_space(reader, writer)
            return False
        try:
            far_reader, far_writer = await connect(self.far)
        except OSError as e:
            await self.look()
            if self.full_since is not None:
                await say_no_space(reader, writer)
            else:
                refuse(writer, f"the guest is not reached ({e})")
            return False
        self.carried.update((writer, far_writer))
        try:
            far_writer.write(self.token)
            await join(reader, writer, far_reader, far_writer)
        finally:
            self.carried.difference_update((writer, far_writer))
        return True

    async def serve(self, reader, writer):
        self.open += 1
        try:
            if not await self.carry(reader, writer):
                self.wake.set()             # a machine that is gone: `until_idle` looks now
        finally:
            self.open -= 1
            self.last = self.clock()

    async def observe(self, reader, writer):
        """A connection of who watches the machine (the web agent measuring its projects):
        carried like the others, and no use of the machine.  It is not counted among the open
        connections and does not move the time of the last use: what measures the machine
        every few seconds must not keep it running, and a machine that ends cuts it."""
        await self.carry(reader, writer)

    async def has_containers(self) -> bool | None:
        """Whether the daemon of the guest runs a machine of a project; None when it does
        not say (a guest that is starting, or stuck: never taken for one without container)."""
        try:
            reader, writer = await asyncio.wait_for(connect(self.far), TOKEN_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            return None
        try:
            writer.write(self.token + CONTAINERS_REQUEST)
            answer = await asyncio.wait_for(reader.read(), 4 * TOKEN_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            return None
        finally:
            writer.close()
        head, _, body = answer.partition(b'\r\n\r\n')
        if b' 200 ' not in head.split(b'\r\n', 1)[0]:
            return None
        return body.strip() != NO_CONTAINER

    async def until_idle(self):
        while True:
            try:
                await asyncio.wait_for(self.wake.wait(), min(IDLE_POLL, self.idle) if self.idle else IDLE_POLL)
            except asyncio.TimeoutError:
                pass
            self.wake.clear()
            await self.look()
            if self.full_since is not None and self.clock() - self.full_since >= FULL_PATIENCE:
                self.cut()
            if self.open:
                continue
            if self.gone():
                return
            if self.full_since is not None:
                self.last, self.silent_since = self.clock(), None   # its projects wait with it: kept
                continue
            now = self.clock()
            if not self.idle or now - self.last < self.idle:
                continue
            containers = await self.has_containers()
            if containers is None:
                if self.silent_since is None:
                    self.silent_since = self.clock()
                elif self.clock() - self.silent_since >= self.idle and not self.open:
                    return
                continue
            self.silent_since = None
            if containers:
                self.last = self.clock()    # asked again after another idle period
            elif not self.open:
                return


async def api_guest(token: bytes, target: str, reader, writer):
    """In the guest: the host alone, with the secret, reaches the socket of the daemon."""
    cid = peer_cid(writer)
    if cid is not None and cid != HOST_CID:
        return refuse(writer, f"a peer that is not the host (CID {cid})")
    if not await given_token(reader, token):
        return refuse(writer, "no secret, or not the right one")
    try:
        far_reader, far_writer = await connect(target)
    except OSError as e:
        return refuse(writer, f"{target} is not reached ({e})")
    await join(reader, writer, far_reader, far_writer)


async def display_guest(token: bytes, far: str, port: int, reader, writer):
    """In the guest: a connection of a machine to the display *port* goes to the host."""
    try:
        far_reader, far_writer = await connect(far)
    except OSError as e:
        return refuse(writer, f"the host is not reached ({e})")
    far_writer.write(token + f"{port}\n".encode())
    await join(reader, writer, far_reader, far_writer)


async def display_host(token: bytes, ports: range, target: str, guest_cid: int | None, reader, writer):
    """On the host: the guest, with the secret, reaches one of the display ports of the
    loopback and nothing else."""
    cid = peer_cid(writer)
    if guest_cid is not None and cid is not None and cid != guest_cid:
        return refuse(writer, f"a peer that is not the guest (CID {cid})")
    if not await given_token(reader, token):
        return refuse(writer, "no secret, or not the right one")
    try:
        line = await asyncio.wait_for(reader.readline(), TOKEN_TIMEOUT)
        port = int(line.decode('ascii').strip())
    except (asyncio.TimeoutError, ValueError, UnicodeDecodeError, ConnectionError, OSError):
        return refuse(writer, "no port asked for")
    if port not in ports:
        return refuse(writer, f"the port {port} is not a display port")
    try:
        far_reader, far_writer = await connect(f"tcp:{target}:{port}")
    except OSError as e:
        return refuse(writer, f"no display on the port {port} ({e})")
    await join(reader, writer, far_reader, far_writer)


# ---- the published ports -----------------------------------------------------------------

def parse_request(line: bytes) -> tuple[str, int] | None:
    """What a connection of the host to the guest relay of the ports asks for: ``('tcp', N)``,
    ``('udp', N)``, ``(PROBE, 0)``; None for anything else."""
    try:
        words = line.decode('ascii').split()
    except UnicodeDecodeError:
        return None
    if words == [PROBE]:
        return PROBE, 0
    if len(words) != 2 or words[0] not in PROTOCOLS or not words[1].isdigit():
        return None
    port = int(words[1])
    return (words[0], port) if 0 < port < 65536 else None


def frame(datagram: bytes) -> bytes:
    """A datagram as it goes on a stream: its length on two bytes, then the datagram."""
    return len(datagram).to_bytes(FRAME_HEAD, 'big') + datagram


async def read_frame(reader) -> bytes | None:
    """The next datagram of a stream; None at its end."""
    try:
        head = await reader.readexactly(FRAME_HEAD)
        return await reader.readexactly(int.from_bytes(head, 'big'))
    except (asyncio.IncompleteReadError, ConnectionError, OSError):
        return None


def write_datagram(writer, datagram: bytes):
    """A datagram framed on *writer*, or dropped when the stream is already that far behind:
    what UDP does with a datagram it cannot carry."""
    try:
        if writer.transport.get_write_buffer_size() < UDP_BACKLOG:
            writer.write(frame(datagram))
    except (OSError, RuntimeError, AttributeError):
        pass


class Datagrams(asyncio.DatagramProtocol):
    """A UDP socket whose datagrams go to *received(data, address)*."""

    def __init__(self, received):
        self.received = received
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.received(data, addr)

    def error_received(self, exc):
        pass        # an ICMP error (nothing listens on that port, yet): what UDP gives the sender


async def udp_guest(target: str, port: int, reader, writer):
    """In the guest: the datagrams of one client of the host, to *port* of *target* and back."""
    loop = asyncio.get_running_loop()
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: Datagrams(lambda data, _address: write_datagram(writer, data)), remote_addr=(target, port))
    except OSError as e:
        return refuse(writer, f"udp {port} is not reached ({e})")
    try:
        while (datagram := await read_frame(reader)) is not None:
            transport.sendto(datagram)
    finally:
        transport.close()
        try:
            writer.close()
        except (OSError, RuntimeError):
            pass


async def ports_guest(token: bytes, target: str, reader, writer):
    """In the guest: the host alone, with the secret, reaches a port of *target*, where Docker
    publishes the ports of the machines of the labs; one line says which (``tcp N``, ``udp N``)."""
    cid = peer_cid(writer)
    if cid is not None and cid != HOST_CID:
        return refuse(writer, f"a peer that is not the host (CID {cid})")
    if not await given_token(reader, token):
        return refuse(writer, "no secret, or not the right one")
    try:
        line = await asyncio.wait_for(reader.readline(), TOKEN_TIMEOUT)
    except (asyncio.TimeoutError, ValueError, ConnectionError, OSError):
        return refuse(writer, "no port asked for")
    request = parse_request(line)
    if request is None:
        return refuse(writer, "not a port: " + line[:40].decode('ascii', 'replace').strip())
    protocol, port = request
    if protocol == PROBE:       # the host asks whether this relay is there: it is
        writer.close()
        return
    if protocol == 'udp':
        return await udp_guest(target, port, reader, writer)
    try:
        far_reader, far_writer = await connect(f"tcp:{target}:{port}")
    except OSError as e:
        return refuse(writer, f"tcp {port} is not reached ({e})")
    await join(reader, writer, far_reader, far_writer)


class UdpSession:
    """The datagrams of one client of a published UDP port: one stream to the guest, ended
    after ``UDP_IDLE`` seconds without a datagram either way."""

    def __init__(self, forward, address):
        self.forward, self.address = forward, address
        self.queue = asyncio.Queue(UDP_QUEUE)
        self.last = time.monotonic()
        self.task = asyncio.get_running_loop().create_task(self.run())

    def send(self, datagram: bytes):
        self.last = time.monotonic()
        try:
            self.queue.put_nowait(datagram)
        except asyncio.QueueFull:
            pass        # dropped, as a full buffer of UDP drops

    async def back(self, reader):
        while (datagram := await read_frame(reader)) is not None:
            self.last = time.monotonic()
            if self.forward.transport is not None:
                self.forward.transport.sendto(datagram, self.address)

    async def run(self):
        ports = self.forward.ports
        try:
            reader, writer = await connect(ports.far)
        except OSError as e:
            log(f"udp {self.forward.port}: the guest is not reached ({e})")
            self.forward.sessions.pop(self.address, None)
            return
        writer.write(ports.token + f"udp {self.forward.port}\n".encode())
        back = asyncio.ensure_future(self.back(reader))
        try:
            while not back.done():
                left = UDP_IDLE - (time.monotonic() - self.last)
                if left <= 0:
                    break
                try:
                    datagram = await asyncio.wait_for(self.queue.get(), min(left, UDP_IDLE))
                except asyncio.TimeoutError:
                    continue
                write_datagram(writer, datagram)
                await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            back.cancel()
            try:
                writer.close()
            except (OSError, RuntimeError):
                pass
            if self.forward.sessions.get(self.address) is self:
                del self.forward.sessions[self.address]


class UdpForward(asyncio.DatagramProtocol):
    """A published UDP port of the host: a session per client address."""

    def __init__(self, ports, port: int):
        self.ports, self.port = ports, port
        self.sessions = {}
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def error_received(self, exc):
        pass

    def datagram_received(self, data, address):
        session = self.sessions.get(address)
        if session is None:
            session = self.sessions[address] = UdpSession(self, address)
        session.send(data)

    def close(self):
        for session in list(self.sessions.values()):
            session.task.cancel()
        self.sessions.clear()
        if self.transport is not None:
            self.transport.close()


class PortsHost:
    """On the host: the ports the machines of the labs publish in the guest, published on the
    host too.  It asks the Docker daemon of the guest which ports its running machines publish
    (at each event of a machine, and every ``PORTS_RESYNC`` seconds), opens on the host the ones
    it does not serve yet and closes those no machine publishes any more.  A connection, or the
    datagrams of a client, go to the guest relay of the ports with the secret.

    What it serves is written to *status* after each change, for the engine that waits for the
    ports of a project it starts: ``{"ports": [{"protocol", "port", "lab_hash", "error"}]}``,
    ``error`` being None for a port it serves and why otherwise (a port of the host that is
    taken, a guest without the relay)."""

    def __init__(self, api: str, far: str, token: bytes, status: str, bind: str = '0.0.0.0'):
        self.api, self.far, self.token, self.status, self.bind = api, far, token, status, bind
        self.listeners = {}         # (protocol, port) -> a server (tcp) or a UdpForward (udp)
        self.entries = {}           # (protocol, port) -> {'lab_hash', 'error'}
        self.guest_relay = None     # whether the guest has the relay of the ports (None: not asked yet)
        self.changed = asyncio.Event()

    async def ask(self, request: bytes) -> bytes | None:
        """The body of the answer of the daemon of the guest to *request*; None without one."""
        try:
            reader, writer = await asyncio.wait_for(connect(self.api), TOKEN_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            return None
        try:
            writer.write(self.token + request)
            answer = await asyncio.wait_for(reader.read(), 4 * TOKEN_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            return None
        finally:
            writer.close()
        head, _, body = answer.partition(b'\r\n\r\n')
        return body if b' 200 ' in head.split(b'\r\n', 1)[0] else None

    async def published(self) -> dict | None:
        """``{(protocol, port): lab hash}`` of what the running machines publish; None when the
        daemon does not say."""
        body = await self.ask(PUBLISHED_REQUEST)
        try:
            containers = json.loads(body) if body is not None else None
        except ValueError:
            return None
        if not isinstance(containers, list):
            return None
        wanted = {}
        for container in containers:
            if not isinstance(container, dict):
                continue
            lab_hash = (container.get('Labels') or {}).get('lab_hash')
            for port in container.get('Ports') or ():
                if not isinstance(port, dict) or port.get('Type') not in PROTOCOLS or ':' in str(port.get('IP', '')):
                    continue
                if isinstance(port.get('PublicPort'), int):
                    wanted[(port['Type'], port['PublicPort'])] = lab_hash
        return wanted

    async def probe(self) -> bool:
        """Whether the guest has the relay of the ports (an image built before it has not)."""
        for attempt in range(PROBE_TRIES):
            if attempt:
                await asyncio.sleep(PROBE_PAUSE)
            try:
                reader, writer = await asyncio.wait_for(connect(self.far), TOKEN_TIMEOUT)
            except (OSError, asyncio.TimeoutError):
                continue
            writer.write(self.token + f"{PROBE}\n".encode())
            try:
                await asyncio.wait_for(reader.read(), TOKEN_TIMEOUT)
            except (OSError, asyncio.TimeoutError):
                pass
            writer.close()
            return True
        return False

    async def carry_tcp(self, port: int, reader, writer):
        try:
            far_reader, far_writer = await connect(self.far)
        except OSError as e:
            return refuse(writer, f"tcp {port}: the guest is not reached ({e})")
        far_writer.write(self.token + f"tcp {port}\n".encode())
        await join(reader, writer, far_reader, far_writer)

    async def open(self, protocol: str, port: int) -> str | None:
        """Publish *port* on the host; why not, or None."""
        try:
            if protocol == 'tcp':
                self.listeners[(protocol, port)] = await asyncio.start_server(
                    held(bound(self.carry_tcp, port)), self.bind, port, reuse_address=True)
            else:
                forward = UdpForward(self, port)
                await asyncio.get_running_loop().create_datagram_endpoint(lambda: forward, local_addr=(self.bind, port))
                self.listeners[(protocol, port)] = forward
        except OSError as e:
            return f"the port {port}/{protocol} of this host cannot be published: {e.strerror or e}"
        return None

    def close(self, key):
        listener = self.listeners.pop(key, None)
        if listener is None:
            return
        listener.close()
        close_clients = getattr(listener, 'close_clients', None)      # Python 3.13: its connections too
        if close_clients is not None:
            close_clients()

    async def reconcile(self) -> bool:
        """Serve what the machines publish now; False when the daemon did not say (what is
        served stays as it is)."""
        wanted = await self.published()
        if wanted is None:
            return False
        for key in list(self.listeners):
            if key not in wanted:
                self.close(key)
        missing = [key for key in wanted if key not in self.listeners]
        if missing and self.guest_relay is not True:
            self.guest_relay = await self.probe()
        entries = {}
        for key, lab_hash in sorted(wanted.items()):
            if key in self.listeners:
                error = None
            elif not self.guest_relay:
                error = NO_GUEST_RELAY
            else:
                error = await self.open(*key)
            entries[key] = {'lab_hash': lab_hash, 'error': error}
        if entries != self.entries:
            for key, entry in entries.items():
                if entry['error'] and self.entries.get(key) != entry:
                    log(f"{key[1]}/{key[0]}: {entry['error']}")
            self.entries = entries
            self.write_status()
        return True

    def write_status(self):
        ports = [{'protocol': protocol, 'port': port, **entry} for (protocol, port), entry in sorted(self.entries.items())]
        temporary = f"{self.status}.tmp"
        try:
            with open(temporary, 'w', encoding='utf-8') as f:
                json.dump({'ports': ports}, f)
            os.chmod(temporary, 0o644)
            os.replace(temporary, self.status)
        except OSError as e:
            log(f"the status of the ports is not written ({self.status}): {e}")

    async def watch(self):
        """Every event of a machine of a project wakes `keep_in_step`; so does each new
        connection to the daemon (a guest that has just started)."""
        while True:
            try:
                reader, writer = await asyncio.wait_for(connect(self.api), TOKEN_TIMEOUT)
            except (OSError, asyncio.TimeoutError):
                await asyncio.sleep(EVENTS_RETRY)
                continue
            try:
                writer.write(self.token + EVENTS_REQUEST)
                head = await reader.readuntil(b'\r\n\r\n')
                if b' 200 ' in head.split(b'\r\n', 1)[0]:
                    self.changed.set()
                    while await reader.read(CHUNK):
                        self.changed.set()
            except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                pass
            finally:
                writer.close()
            await asyncio.sleep(EVENTS_RETRY)

    async def keep_in_step(self):
        while True:
            try:
                await asyncio.wait_for(self.changed.wait(), PORTS_RESYNC)
                await asyncio.sleep(EVENTS_SETTLE)      # a start makes several events: one look for all
            except asyncio.TimeoutError:
                pass
            self.changed.clear()
            await self.reconcile()

    async def run(self):
        self.write_status()
        await asyncio.gather(self.watch(), self.keep_in_step())


async def listen_when_there(address: str, serve):
    """`listen`, tried again while the address is not one of this machine yet (the bridge of
    Docker appears once its daemon has started)."""
    while True:
        try:
            return await listen(address, serve)
        except OSError as e:
            if e.errno not in (99, 49):     # EADDRNOTAVAIL (Linux, BSD)
                raise
            await asyncio.sleep(BIND_RETRY)


async def qmp(address: str, *commands) -> list | None:
    """What the QEMU whose control socket is *address* answers to each of *commands*; None when
    it does not accept them all, or in time.  QMP: a greeting, then one JSON answer per command
    (events may come between).  The socket serves one client at a time, the next one waiting
    for its greeting: the connection is closed as soon as the answers are there."""
    async def answer(reader) -> dict:
        while True:
            line = await reader.readline()
            if not line:
                return {}
            message = json.loads(line)
            if 'event' not in message:
                return message

    async def ask() -> list | None:
        reader, writer = await connect(address)
        try:
            if 'QMP' not in await answer(reader):
                return None
            answers = []
            for command in ('qmp_capabilities',) + commands:
                writer.write(json.dumps({'execute': command}).encode() + b'\n')
                await writer.drain()
                said = await answer(reader)
                if 'return' not in said:
                    return None
                answers.append(said['return'])
            return answers[1:]
        finally:
            writer.close()
    try:
        return await asyncio.wait_for(ask(), QMP_TIMEOUT)
    except (OSError, ValueError, asyncio.TimeoutError):
        return None


async def power_down(address: str) -> bool:
    """Ask the QEMU whose control socket is *address* to power its guest down; whether it
    accepted."""
    return await qmp(address, 'system_powerdown') is not None


# ---- the program -------------------------------------------------------------------------

async def listen_if_possible(address: str, serve):
    """`listen()`, or None with a line of the log when *address* cannot be listened on: what is
    reached there is a convenience (the measures of the web agent), and its directory is made
    with the machine: a machine that could not be prepared has none, and the relay must still
    run to say so to who asks."""
    try:
        return await listen(address, serve)
    except OSError as e:
        log(f"not listening on {address}: {e}")
        return None


def bound(function, *first):
    async def serve(reader, writer):
        await function(*first, reader, writer)
    return serve


async def run(args) -> int:
    if args.role == 'power-down':
        return 0 if await power_down(args.connect) else 1
    token = read_token(args.token)
    if args.role == 'api-host':
        # the control socket of QEMU and the disk of the machine are where kvm-vm.sh has them:
        # beside the state file, and in the directory of the secret
        host = ApiHost(args.connect, token, args.idle, args.state,
                       qemu=f"unix:{os.path.join(os.path.dirname(args.state), QMP_SOCKET)}" if args.state else None,
                       disk=os.path.dirname(os.path.abspath(args.token)))
        server = await listen(args.listen, host.serve)
        observed = await listen_if_possible(args.observe, host.observe) if args.observe else None
        log(f"api-host: {args.listen} -> {args.connect}" + (f", ends after {args.idle:g} s without use" if args.idle else "")
            + (f", observed at {args.observe}" if observed is not None else ""))
        async with server:
            try:
                await host.until_idle()
            finally:
                if observed is not None:
                    observed.close()
        log("api-host: the machine is gone: ending" if host.gone() else "api-host: no connection and no container: ending")
        return 0
    if args.role == 'ports-host':
        ports = PortsHost(args.api, args.connect, token, args.status, args.bind)
        log(f"ports-host: the ports published in the guest ({args.api}) -> {args.bind}, carried to {args.connect}, "
            f"status in {args.status}")
        await ports.run()
        return 0
    if args.role == 'api-guest':
        servers = [await listen(args.listen, bound(api_guest, token, args.connect))]
        log(f"api-guest: {args.listen} -> {args.connect}")
    elif args.role == 'ports-guest':
        servers = [await listen(args.listen, bound(ports_guest, token, args.target))]
        log(f"ports-guest: {args.listen} -> the ports of {args.target}")
    elif args.role == 'display-guest':
        ports = parse_ports(args.ports)
        servers = [await listen_when_there(f"{args.listen}:{port}", bound(display_guest, token, args.connect, port))
                   for port in ports]
        log(f"display-guest: {args.listen}, ports {args.ports} -> {args.connect}")
    else:
        ports = parse_ports(args.ports)
        servers = [await listen(args.listen, bound(display_host, token, ports, args.target, args.peer_cid))]
        log(f"display-host: {args.listen} -> {args.target}, ports {args.ports}")
    await asyncio.gather(*(server.serve_forever() for server in servers))
    return 0


def arguments(argv=None):
    parser = argparse.ArgumentParser(description="A relay of the virtual machine of the kathara-kvm engine.")
    parser.add_argument('role', choices=['api-host', 'api-guest', 'display-guest', 'display-host',
                                         'ports-host', 'ports-guest', 'power-down'])
    parser.add_argument('--listen', help="where the relay is reached (not for ports-host)")
    parser.add_argument('--connect', help="where each connection is carried (not for display-host nor ports-guest)")
    parser.add_argument('--token', help="the file of the secret")
    parser.add_argument('--idle', type=float, default=0.0, help="api-host: seconds without use before it ends (0: never)")
    parser.add_argument('--state', help="api-host: the state file of the machine (it ends when the machine is gone)")
    parser.add_argument('--observe', help="api-host: a second place where the relay is reached, whose connections "
                                          "are not a use of the machine (they never keep it running)")
    parser.add_argument('--ports', help="display roles: the display ports, FIRST-LAST")
    parser.add_argument('--target', default='127.0.0.1',
                        help="display-host: the address the displays listen on; ports-guest: the address the ports are published on")
    parser.add_argument('--peer-cid', type=int, default=None, help="display-host: the CID of the guest")
    parser.add_argument('--api', help="ports-host: the Docker API of the guest (its vsock port)")
    parser.add_argument('--status', help="ports-host: the file where what it serves is written")
    parser.add_argument('--bind', default='0.0.0.0', help="ports-host: the address of the host the ports are published on")
    args = parser.parse_args(argv)
    if args.role not in ('display-host', 'ports-guest') and not args.connect:
        parser.error(f"{args.role} needs --connect")
    if args.role == 'ports-host':
        if not (args.api and args.status and args.token):
            parser.error("ports-host needs --api, --status and --token")
    elif args.role != 'power-down' and not (args.listen and args.token):
        parser.error(f"{args.role} needs --listen and --token")
    if args.role.startswith('display') and not args.ports:
        parser.error(f"{args.role} needs --ports")
    return args


if __name__ == '__main__':
    try:
        sys.exit(asyncio.run(run(arguments())))
    except KeyboardInterrupt:
        sys.exit(0)
