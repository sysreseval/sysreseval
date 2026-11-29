#!/usr/bin/env python3
"""The relays between a host and the virtual machine of the kathara-kvm engine.

The Docker daemon of that engine runs in a virtual machine; the host and the machine talk
through vsock, a socket family between a host and its guests that needs no network.  vsock has
no access control: on the host any user can connect to a port of the guest, and in the guest
any container can connect to a port of the host.  So every relayed connection starts with a
secret (``--token``: a file, one line) that the side receiving it checks before anything else.

A program of its own, standard library only: the host runs the file of the SRE tree, the
guest the copy its image holds.  Four roles, two per direction::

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
    kvm_relay.py api-guest --listen vsock:PORT --connect unix:/run/docker.sock --token FILE
        the other side, in the guest: only the host (CID 2) with the secret is served.

    kvm_relay.py display-guest --listen tcp:ADDRESS --ports 6000-6099 --connect vsock:2:PORT --token FILE
        in the guest: the X displays of the host as the machines of a lab name them (TCP ports
        of the address the labs call the host).  Each connection says which port it is for.
    kvm_relay.py display-host --listen vsock:PORT --ports 6000-6099 --token FILE [--peer-cid CID]
        on the host: such a connection is carried to the same port of the loopback, when the
        port is one of --ports, and nothing else of the host is reachable through it.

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
QMP_TIMEOUT = 10.0              # seconds QEMU has to answer on its control socket
QMP_POWER_DOWN = ('qmp_capabilities', 'system_powerdown')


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


# ---- the four roles ----------------------------------------------------------------------

class ApiHost:
    """The Docker API of the guest, for the clients of a unix socket of the host.

    `until_idle()` says when the relay has nothing left to do, which is what stops the virtual
    machine (its unit is only wanted by the unit of this relay):

    - the machine is gone (the state file its units write says refused, failed or stopped) and
      no connection is open: at once, so that the next connection starts both again;
    - with ``idle``: no connection has been open for that long and the daemon of the guest
      says it has no container; or the guest has not answered at all for that long more.
    """

    def __init__(self, far: str, token: bytes, idle: float = 0.0, state: str | None = None, clock=time.monotonic):
        self.far, self.token, self.idle, self.state, self.clock = far, token, idle, state, clock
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

    async def carry(self, reader, writer) -> bool:
        """The connection carried to the daemon of the guest until one side ends; False when
        the guest was not reached."""
        try:
            far_reader, far_writer = await connect(self.far)
        except OSError as e:
            refuse(writer, f"the guest is not reached ({e})")
            return False
        far_writer.write(self.token)
        await join(reader, writer, far_reader, far_writer)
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
            if self.open:
                continue
            if self.gone():
                return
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


async def power_down(address: str) -> bool:
    """Ask the QEMU whose control socket is *address* to power its guest down; whether it
    accepted.  QMP: a greeting, then one JSON answer per command (events may come between)."""
    async def answer(reader) -> dict:
        while True:
            line = await reader.readline()
            if not line:
                return {}
            message = json.loads(line)
            if 'event' not in message:
                return message

    async def ask() -> bool:
        reader, writer = await connect(address)
        try:
            if 'QMP' not in await answer(reader):
                return False
            for command in QMP_POWER_DOWN:
                writer.write(json.dumps({'execute': command}).encode() + b'\n')
                await writer.drain()
                if 'return' not in await answer(reader):
                    return False
            return True
        finally:
            writer.close()
    try:
        return await asyncio.wait_for(ask(), QMP_TIMEOUT)
    except (OSError, ValueError, asyncio.TimeoutError):
        return False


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
        host = ApiHost(args.connect, token, args.idle, args.state)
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
    if args.role == 'api-guest':
        servers = [await listen(args.listen, bound(api_guest, token, args.connect))]
        log(f"api-guest: {args.listen} -> {args.connect}")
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
    parser.add_argument('role', choices=['api-host', 'api-guest', 'display-guest', 'display-host', 'power-down'])
    parser.add_argument('--listen', help="where the relay is reached")
    parser.add_argument('--connect', help="where each connection is carried (not for display-host)")
    parser.add_argument('--token', help="the file of the secret")
    parser.add_argument('--idle', type=float, default=0.0, help="api-host: seconds without use before it ends (0: never)")
    parser.add_argument('--state', help="api-host: the state file of the machine (it ends when the machine is gone)")
    parser.add_argument('--observe', help="api-host: a second place where the relay is reached, whose connections "
                                          "are not a use of the machine (they never keep it running)")
    parser.add_argument('--ports', help="display roles: the display ports, FIRST-LAST")
    parser.add_argument('--target', default='127.0.0.1', help="display-host: the address the displays listen on")
    parser.add_argument('--peer-cid', type=int, default=None, help="display-host: the CID of the guest")
    args = parser.parse_args(argv)
    if args.role != 'display-host' and not args.connect:
        parser.error(f"{args.role} needs --connect")
    if args.role != 'power-down' and not (args.listen and args.token):
        parser.error(f"{args.role} needs --listen and --token")
    if args.role.startswith('display') and not args.ports:
        parser.error(f"{args.role} needs --ports")
    return args


if __name__ == '__main__':
    try:
        sys.exit(asyncio.run(run(arguments())))
    except KeyboardInterrupt:
        sys.exit(0)
