"""
`src/SRE/engine/kvm_relay.py`: the relays between a host and the virtual machine of the
kathara-kvm engine.  macOS has no vsock, and a test needs no virtual machine: every side is a
unix or a loopback socket here (the relay takes any address), which is also what shows that a
connection is checked whatever it came through.
"""
import asyncio
import gc
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import unquote

import pytest

from SRE.engine import kvm_relay

RELAY = Path(kvm_relay.__file__)
TOKEN = b'0123456789abcdef0123456789abcdef0123456789abcdef\n'
OTHER = b'ffffffffffffffffffffffffffffffffffffffffffffffff\n'


@pytest.fixture
def short_dir():
    """A directory with a short path: the path of a unix socket is limited to about 100 bytes."""
    path = tempfile.mkdtemp(prefix='srekr-', dir='/tmp')
    yield Path(path)
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    """The relay looks at whether it is idle often enough for a test."""
    monkeypatch.setattr(kvm_relay, 'IDLE_POLL', 0.05)


@pytest.fixture
def impatient(monkeypatch):
    """For a test that waits for a secret or a port that never comes: not the five seconds a
    real peer gets.  Not for the other tests: on a busy machine a secret that IS sent may take
    longer than this to be read, and the connection would be refused."""
    monkeypatch.setattr(kvm_relay, 'TOKEN_TIMEOUT', 0.3)


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 20))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Daemon:
    """What stands for the Docker daemon (or an X server): it keeps what each connection sent
    and answers with *reply* once the client has closed its side (``after_eof``) or at once."""

    def __init__(self, reply=b'', after_eof=True):
        self.reply, self.after_eof, self.received = reply, after_eof, []

    async def serve(self, reader, writer):
        data = await reader.read() if self.after_eof else await reader.read(65536)
        self.received.append(data)
        writer.write(self.reply or b'got %d bytes' % len(data))
        await writer.drain()
        writer.close()


async def exchange(address: str, sent: bytes) -> bytes:
    """What a client that sends *sent* and closes its side reads until the end: nothing when the
    relay drops the connection without an answer.  A relay that refuses before it has read what
    was sent closes a socket with unread data: the client of a unix socket then reads the end
    on macOS and gets a reset on Linux, which are one refusal."""
    reader, writer = await kvm_relay.connect(address)
    try:
        writer.write(sent)
        writer.write_eof()
        answer = await reader.read()
    except ConnectionError:
        answer = b''
    writer.close()
    return answer


async def api_chain(directory: Path, daemon: Daemon, host_token=TOKEN, guest_token=TOKEN, idle=0.0, state=None):
    """A daemon, the guest side of the relay in front of it and the host side in front of
    that: ``(the address a client of the host uses, the address of the guest side, the host
    side object, the three servers)``."""
    docker, between, front = (f"unix:{directory}/{name}" for name in ('docker', 'vsock', 'api'))
    host = kvm_relay.ApiHost(between, host_token, idle, state)
    servers = [await kvm_relay.listen(docker, daemon.serve),
               await kvm_relay.listen(between, kvm_relay.bound(kvm_relay.api_guest, guest_token, docker)),
               await kvm_relay.listen(front, host.serve)]
    return front, between, host, servers


def close(servers):
    for server in servers:
        server.close()


class TestTheDockerApi:
    def test_a_client_of_the_host_reaches_the_daemon_of_the_guest(self, short_dir):
        async def go():
            daemon = Daemon()
            front, _, host, servers = await api_chain(short_dir, daemon)
            assert await exchange(front, b'GET /version') == b'got 12 bytes'
            assert daemon.received == [b'GET /version'] and host.open == 0      # the secret is not passed on
            close(servers)
        run(go())

    def test_a_half_closed_stream_stays_half_closed(self, short_dir):
        """The daemon answers after the end of what the client sends (a body, the input of an
        exec): the end goes through, and the answer comes back afterwards."""
        async def go():
            daemon = Daemon()
            front, _, _, servers = await api_chain(short_dir, daemon)
            body = os.urandom(3 * kvm_relay.CHUNK + 17)
            assert await exchange(front, body) == b'got %d bytes' % len(body)
            assert daemon.received == [body]
            close(servers)
        run(go())

    def test_a_half_closed_connection_outlives_a_garbage_collection(self, short_dir):
        """Once a peer has closed its side asyncio reads the connection no more, and nothing of
        the event loop holds the task that carries it: only the relay does.  (Without that, a
        garbage collection at the wrong moment dropped the connection: an answer never came.)"""
        class Slow(Daemon):
            async def serve(self, reader, writer):
                data = await reader.read()
                for _ in range(5):
                    await asyncio.sleep(0.02)
                    gc.collect()
                self.received.append(data)
                writer.write(b'got %d bytes' % len(data))
                await writer.drain()
                writer.close()

        async def go():
            daemon = Slow()
            front, _, host, servers = await api_chain(short_dir, daemon)
            answers = await asyncio.gather(*(exchange(front, b'x' * n) for n in range(1, 9)))
            assert answers == [b'got %d bytes' % n for n in range(1, 9)]
            assert host.open == 0 and not kvm_relay._SERVED, "nothing is held once the connections are over"
            close(servers)
        run(go())

    def test_many_connections_at_once(self, short_dir):
        async def go():
            daemon = Daemon()
            front, _, _, servers = await api_chain(short_dir, daemon)
            answers = await asyncio.gather(*(exchange(front, b'x' * n) for n in range(1, 41)))
            assert answers == [b'got %d bytes' % n for n in range(1, 41)]
            close(servers)
        run(go())

    def test_the_wrong_secret_reaches_nothing(self, short_dir):
        async def go():
            daemon = Daemon()
            front, _, _, servers = await api_chain(short_dir, daemon, host_token=OTHER)
            assert await exchange(front, b'GET /version') == b''
            assert daemon.received == []
            close(servers)
        run(go())

    def test_a_user_of_the_host_who_skips_the_relay_reaches_nothing(self, short_dir, impatient):
        """vsock is open to everybody: the guest side is what keeps them out."""
        async def go():
            daemon = Daemon()
            _, between, _, servers = await api_chain(short_dir, daemon)
            assert await exchange(between, b'GET /containers/json HTTP/1.0\r\n\r\n') == b''
            assert await exchange(between, b'') == b''                  # nothing sent at all
            reader, writer = await kvm_relay.connect(between)           # silent: closed after the delay
            assert await reader.read() == b''
            writer.close()
            assert daemon.received == []
            assert await exchange(between, TOKEN + b'GET /version') == b'got 12 bytes'  # the secret is all it takes
            close(servers)
        run(go())

    def test_a_guest_that_is_not_there(self, short_dir):
        async def go():
            host = kvm_relay.ApiHost(f"unix:{short_dir}/nothing", TOKEN)
            server = await kvm_relay.listen(f"unix:{short_dir}/api", host.serve)
            assert await exchange(f"unix:{short_dir}/api", b'GET /version') == b''
            assert host.open == 0
            server.close()
        run(go())


class TestTheRelayEndsWhenNothingUsesIt:
    """`--idle`: the relay ends once no connection has been open for that long and the guest
    has no container; systemd then stops the virtual machine."""

    @staticmethod
    def answer(containers: bytes) -> Daemon:
        return Daemon(b'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n' + containers, after_eof=False)

    def test_no_connection_and_no_container(self, short_dir):
        async def go():
            daemon = self.answer(b'[]\n')
            _, _, host, servers = await api_chain(short_dir, daemon, idle=0.2)
            await asyncio.wait_for(host.until_idle(), 5)
            assert daemon.received == [kvm_relay.CONTAINERS_REQUEST]
            # the machines of the projects that are alive, and nothing else the daemon may hold.
            # Their states are named: the request has a `limit`, with which a Docker daemon lists
            # the containers of every state (seen on a real one: a project whose machines had all
            # been killed kept the virtual machine running for ever)
            assert json.loads(unquote(kvm_relay.CONTAINERS_REQUEST.split(b'filters=')[1].split(b' ')[0].decode())) \
                == {'label': ['app=kathara'], 'status': ['running', 'paused', 'restarting']}
            assert kvm_relay.CONTAINERS_REQUEST.startswith(b'GET /containers/json?limit=1&filters=%7B%22label%22')
            assert kvm_relay.CONTAINERS_REQUEST.endswith(b' HTTP/1.0\r\nHost: docker\r\n\r\n')
            assert b'all=' not in kvm_relay.CONTAINERS_REQUEST and b' ' not in kvm_relay.CONTAINERS_REQUEST[4:-27]
            close(servers)
        run(go())

    def test_a_container_keeps_it(self, short_dir):
        async def go():
            daemon = self.answer(b'[{"Id":"8dfafdbc3a40"}]\n')
            _, _, host, servers = await api_chain(short_dir, daemon, idle=0.1)
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(host.until_idle(), 0.8)
            assert len(daemon.received) >= 2                    # asked again, each idle period
            close(servers)
        run(go())

    def test_an_open_connection_keeps_it(self, short_dir):
        async def go():
            daemon = Daemon()               # it keeps a connection until the client closes its side
            front, _, host, servers = await api_chain(short_dir, daemon, idle=0.1)
            reader, writer = await kvm_relay.connect(front)
            writer.write(b'attached')
            await writer.drain()
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(host.until_idle(), 0.6)
            # the guest is not even asked for its containers: nothing but the open connection
            assert host.open == 1 and daemon.received == []
            writer.close()
            close(servers)
        run(go())

    def test_a_guest_that_does_not_answer_is_not_one_without_container(self, short_dir):
        """A machine that is starting, or whose relay is being restarted, may hold projects:
        the relay stays for one more idle period, and ends only if the guest stays silent."""
        async def go():
            host = kvm_relay.ApiHost(f"unix:{short_dir}/nothing", TOKEN, idle=0.4)
            assert await host.has_containers() is None
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(host.until_idle(), 0.6)      # idle, and still there
            await asyncio.wait_for(host.until_idle(), 5)            # silent for an idle period more
        run(go())

    def test_a_guest_that_answers_again_is_asked_again(self, short_dir):
        async def go():
            daemon = self.answer(b'[{"Id":"8dfafdbc3a40"}]\n')
            _, between, host, servers = await api_chain(short_dir, daemon, idle=0.2)
            host.silent_since = host.clock() - 60                   # it had been silent for long
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(host.until_idle(), 0.8)
            assert host.silent_since is None and daemon.received
            close(servers)
        run(go())

    def test_an_error_of_the_daemon_is_no_answer(self, short_dir):
        async def go():
            daemon = Daemon(b'HTTP/1.0 500 Internal Server Error\r\n\r\n{"message":"no"}', after_eof=False)
            _, _, host, servers = await api_chain(short_dir, daemon, idle=0.1)
            assert await host.has_containers() is None
            close(servers)
        run(go())

    @pytest.mark.parametrize('state', ['refused virtualbox a VirtualBox machine runs on this host\n',
                                       'failed qemu-system-x86_64: failed to initialize kvm\n', 'stopped\n'])
    def test_a_machine_that_is_gone_ends_it_at_once(self, short_dir, state):
        """With or without --idle: the next connection must start the machine again, which
        only a new relay does."""
        async def go():
            (short_dir / 'state').write_text(state)
            for idle in (0.0, 300.0):
                host = kvm_relay.ApiHost(f"unix:{short_dir}/nothing", TOKEN, idle, str(short_dir / 'state'))
                assert host.gone()
                server = await kvm_relay.listen(f"unix:{short_dir}/api{idle:g}", host.serve)
                waiting = asyncio.ensure_future(host.until_idle())
                assert await exchange(f"unix:{short_dir}/api{idle:g}", b'GET /version') == b''     # refused...
                await asyncio.wait_for(waiting, 2)                  # ...and that wakes it: no five seconds
                server.close()
        run(go())

    @pytest.mark.parametrize('state', ['starting\n', 'running\n', '', None])
    def test_a_machine_that_is_there_or_says_nothing(self, short_dir, state):
        async def go():
            if state is not None:
                (short_dir / 'state').write_text(state)
            host = kvm_relay.ApiHost(f"unix:{short_dir}/nothing", TOKEN, 0.0, str(short_dir / 'state'))
            assert not host.gone()
            server = await kvm_relay.listen(f"unix:{short_dir}/api", host.serve)
            waiting = asyncio.ensure_future(host.until_idle())
            assert await exchange(f"unix:{short_dir}/api", b'GET /version') == b''
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(waiting, 0.4)
            server.close()
        run(go())

    def test_a_machine_that_is_gone_while_a_connection_is_open(self, short_dir):
        async def go():
            (short_dir / 'state').write_text('running\n')
            daemon = Daemon()
            front, _, host, servers = await api_chain(short_dir, daemon, state=str(short_dir / 'state'))
            reader, writer = await kvm_relay.connect(front)
            writer.write(b'attached')
            await writer.drain()
            while not host.open:                # until the relay has taken the connection
                await asyncio.sleep(0.01)
            (short_dir / 'state').write_text('failed\n')
            host.wake.set()
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(host.until_idle(), 0.4)
            writer.close()
            await asyncio.wait_for(host.until_idle(), 5)
            close(servers)
        run(go())

    def test_never_without_the_option(self, short_dir):
        async def go():
            host = kvm_relay.ApiHost(f"unix:{short_dir}/nothing", TOKEN)
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(host.until_idle(), 0.3)
        run(go())


class TestWhoObservesTheMachine:
    """`--observe`: a second place where the relay is reached (the web agent measures the
    projects of the machine there every few seconds).  Its connections are carried like the
    others and are no use of the machine: they neither keep it running nor start it."""

    class Guest(Daemon):
        """A guest without container: it says so to the relay at once, and keeps any other
        connection until its client has closed its side."""

        async def serve(self, reader, writer):
            data = await reader.read(65536)
            self.received.append(data)
            if data != kvm_relay.CONTAINERS_REQUEST:
                data += await reader.read()
                self.received[-1] = data
            writer.write(b'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n[]\n')
            await writer.drain()
            writer.close()

    @staticmethod
    async def observed(directory: Path, host) -> tuple:
        address = f"unix:{directory}/observe"
        return address, await kvm_relay.listen(address, host.observe)

    def test_it_reaches_the_daemon_with_the_secret_of_the_relay(self, short_dir):
        async def go():
            daemon = Daemon(reply=b'the figures')
            _, _, host, servers = await api_chain(short_dir, daemon)
            beside, server = await self.observed(short_dir, host)
            assert await exchange(beside, b'GET /containers/json HTTP/1.1\r\n\r\n') == b'the figures'
            assert daemon.received == [b'GET /containers/json HTTP/1.1\r\n\r\n']
            close(servers + [server])
        run(go())

    def test_asking_again_and_again_does_not_keep_the_machine(self, short_dir):
        """A measure every few seconds, for ever: the relay still ends after its idle time (a
        client of the engine's own socket asking as often would keep it for ever)."""
        async def go():
            daemon = self.Guest()
            _, _, host, servers = await api_chain(short_dir, daemon, idle=0.3)
            beside, server = await self.observed(short_dir, host)

            async def measure():
                while True:
                    await exchange(beside, b'GET /stats HTTP/1.0\r\n\r\n')
                    await asyncio.sleep(0.02)
            measuring = asyncio.ensure_future(measure())
            try:
                await asyncio.wait_for(host.until_idle(), 5)
            finally:
                measuring.cancel()
            assert daemon.received.count(b'GET /stats HTTP/1.0\r\n\r\n') >= 3     # it was measured meanwhile
            assert kvm_relay.CONTAINERS_REQUEST in daemon.received
            close(servers + [server])
        run(go())

    def test_the_same_questions_on_the_socket_of_the_engine_do_keep_it(self, short_dir):
        async def go():
            daemon = self.Guest()
            front, _, host, servers = await api_chain(short_dir, daemon, idle=0.3)

            async def use():
                while True:
                    await exchange(front, b'GET /stats HTTP/1.0\r\n\r\n')
                    await asyncio.sleep(0.02)
            using = asyncio.ensure_future(use())
            try:
                with pytest.raises(asyncio.TimeoutError):
                    await asyncio.wait_for(host.until_idle(), 1.2)
            finally:
                using.cancel()
            close(servers)
        run(go())

    def test_an_open_connection_there_is_not_an_open_connection(self, short_dir):
        async def go():
            daemon = self.Guest()
            _, _, host, servers = await api_chain(short_dir, daemon, idle=0.2)
            beside, server = await self.observed(short_dir, host)
            reader, writer = await kvm_relay.connect(beside)
            writer.write(b'a long question')
            await writer.drain()
            await asyncio.wait_for(host.until_idle(), 5)
            assert host.open == 0
            writer.close()
            close(servers + [server])
        run(go())

    def test_a_guest_that_is_not_there_wakes_nothing(self, short_dir):
        """A refused connection of the engine's socket makes the relay look at once whether the
        machine is gone; one of an observer says nothing to it."""
        async def go():
            host = kvm_relay.ApiHost(f"unix:{short_dir}/nothing", TOKEN)
            beside, server = await self.observed(short_dir, host)
            assert await exchange(beside, b'GET / HTTP/1.0\r\n\r\n') == b''
            assert not host.wake.is_set() and host.open == 0
            server.close()
        run(go())

    def test_the_program(self, short_dir):
        (short_dir / 'token').write_bytes(TOKEN)
        completed = subprocess.run(
            [sys.executable, '-I', str(RELAY), 'api-host', '--listen', f"unix:{short_dir}/api",
             '--connect', f"unix:{short_dir}/nothing", '--token', str(short_dir / 'token'), '--idle', '0.3',
             '--observe', f"unix:{short_dir}/observe"],
            capture_output=True, text=True, timeout=60, cwd=short_dir)
        assert completed.returncode == 0, completed.stderr
        assert f"observed at unix:{short_dir}/observe" in completed.stderr
        assert 'no connection and no container: ending' in completed.stderr

    def test_a_place_that_cannot_be_listened_on_does_not_stop_the_relay(self, short_dir):
        """Its directory is made with the machine: a machine that could not be prepared has
        none, and the relay must still run, to say so to who asks."""
        (short_dir / 'token').write_bytes(TOKEN)
        completed = subprocess.run(
            [sys.executable, '-I', str(RELAY), 'api-host', '--listen', f"unix:{short_dir}/api",
             '--connect', f"unix:{short_dir}/nothing", '--token', str(short_dir / 'token'), '--idle', '0.3',
             '--observe', f"unix:{short_dir}/never-made/observe"],
            capture_output=True, text=True, timeout=60, cwd=short_dir)
        assert completed.returncode == 0, completed.stderr
        assert f"not listening on unix:{short_dir}/never-made/observe" in completed.stderr
        assert 'observed at' not in completed.stderr and 'ending' in completed.stderr


class TestTheDisplays:
    """The machines reach the X displays of the host, and nothing else of it."""

    def test_the_guest_side_says_which_display_it_is_for(self, short_dir):
        async def go():
            host_side = Daemon()
            port = free_port()
            servers = [await kvm_relay.listen(f"unix:{short_dir}/vsock", host_side.serve),
                       await kvm_relay.listen(f"tcp:127.0.0.1:{port}", kvm_relay.bound(
                           kvm_relay.display_guest, TOKEN, f"unix:{short_dir}/vsock", port))]
            await exchange(f"tcp:127.0.0.1:{port}", b'x11 hello')
            assert host_side.received == [TOKEN + f"{port}\n".encode() + b'x11 hello']
            close(servers)
        run(go())

    def test_the_host_side_carries_it_to_that_port_of_the_loopback(self, short_dir):
        async def go():
            display = Daemon()
            port = free_port()
            servers = [await kvm_relay.listen(f"tcp:127.0.0.1:{port}", display.serve),
                       await kvm_relay.listen(f"unix:{short_dir}/vsock", kvm_relay.bound(
                           kvm_relay.display_host, TOKEN, range(port, port + 1), '127.0.0.1', None))]
            sent = TOKEN + f"{port}\n".encode() + b'x11 hello'
            assert await exchange(f"unix:{short_dir}/vsock", sent) == b'got 9 bytes'
            assert display.received == [b'x11 hello']
            close(servers)
        run(go())

    @pytest.mark.parametrize('first', [
        b'',                                # no secret
        OTHER + b'%d\n',                    # another secret
        TOKEN + b'22\n',                    # a port that is no display: ssh
        TOKEN + b'six thousand\n',          # no number
        TOKEN,                              # no port at all
    ])
    def test_anything_else_is_refused(self, short_dir, first, impatient):
        async def go():
            display, other = Daemon(), Daemon()
            port = free_port()
            servers = [await kvm_relay.listen(f"tcp:127.0.0.1:{port}", display.serve),
                       await kvm_relay.listen(f"unix:{short_dir}/vsock", kvm_relay.bound(
                           kvm_relay.display_host, TOKEN, range(port, port + 1), '127.0.0.1', None))]
            sent = first % port if b'%d' in first else first
            assert await exchange(f"unix:{short_dir}/vsock", sent + b'x11 hello') == b''
            assert display.received == other.received == []
            close(servers)
        run(go())

    def test_a_display_that_is_not_running(self, short_dir):
        async def go():
            port = free_port()
            server = await kvm_relay.listen(f"unix:{short_dir}/vsock", kvm_relay.bound(
                kvm_relay.display_host, TOKEN, range(port, port + 1), '127.0.0.1', None))
            assert await exchange(f"unix:{short_dir}/vsock", TOKEN + f"{port}\n".encode()) == b''
            server.close()
        run(go())

    def test_an_address_that_is_not_there_yet_is_tried_again(self, monkeypatch):
        """The guest side listens on the bridge of Docker, which appears once its daemon runs."""
        async def go():
            tried = []

            async def listen(address, serve):
                tried.append(address)
                if len(tried) < 3:
                    raise OSError(99, 'Cannot assign requested address')
                return 'server'
            monkeypatch.setattr(kvm_relay, 'listen', listen)
            monkeypatch.setattr(kvm_relay, 'BIND_RETRY', 0.01)
            assert await kvm_relay.listen_when_there('tcp:172.17.0.1:6000', None) == 'server'
            assert tried == ['tcp:172.17.0.1:6000'] * 3

            async def refuses(address, serve):
                raise OSError(13, 'Permission denied')
            monkeypatch.setattr(kvm_relay, 'listen', refuses)
            with pytest.raises(OSError, match='Permission denied'):
                await kvm_relay.listen_when_there('tcp:172.17.0.1:6000', None)
        run(go())


class Qemu:
    """What stands for the control socket of QEMU: the greeting, then an answer per command
    (after an event, as QEMU sends them at any time), unless a command is one it refuses."""

    def __init__(self, greeting=b'{"QMP": {"version": {}, "capabilities": []}}\n', refused=()):
        self.greeting, self.refused, self.commands = greeting, refused, []

    async def serve(self, reader, writer):
        writer.write(self.greeting)
        while line := await reader.readline():
            command = json.loads(line)['execute']
            self.commands.append(command)
            writer.write(b'{"event": "RTC_CHANGE", "data": {}}\n')
            writer.write(b'{"error": {"class": "GenericError", "desc": "no"}}\n' if command in self.refused
                         else b'{"return": {}}\n')
            await writer.drain()
        writer.close()


class TestPowerDown:
    """What stops the machine: QEMU asked, through its control socket, to power the guest down."""

    def test_the_guest_is_asked_to_power_down(self, short_dir):
        async def go():
            qemu = Qemu()
            server = await kvm_relay.listen(f"unix:{short_dir}/qmp", qemu.serve)
            assert await kvm_relay.power_down(f"unix:{short_dir}/qmp") is True
            assert qemu.commands == ['qmp_capabilities', 'system_powerdown']
            server.close()
        run(go())

    @pytest.mark.parametrize('qemu', [Qemu(refused=('system_powerdown',)), Qemu(refused=('qmp_capabilities',)),
                                      Qemu(greeting=b'SSH-2.0-OpenSSH_10.0\n'), Qemu(greeting=b'{"hello": 1}\n')],
                             ids=['refused', 'no capabilities', 'not qemu', 'another greeting'])
    def test_a_refusal_or_something_that_is_not_qemu(self, short_dir, qemu):
        async def go():
            server = await kvm_relay.listen(f"unix:{short_dir}/qmp", qemu.serve)
            assert await kvm_relay.power_down(f"unix:{short_dir}/qmp") is False
            assert 'system_powerdown' not in qemu.commands or qemu.refused
            server.close()
        run(go())

    def test_no_machine(self, short_dir, monkeypatch):
        async def go():
            assert await kvm_relay.power_down(f"unix:{short_dir}/nothing") is False

            async def silent(reader, writer):
                await reader.read()
            monkeypatch.setattr(kvm_relay, 'QMP_TIMEOUT', 0.2)
            server = await kvm_relay.listen(f"unix:{short_dir}/qmp", silent)
            assert await kvm_relay.power_down(f"unix:{short_dir}/qmp") is False
            server.close()
        run(go())

    def test_the_command(self, short_dir):
        """As the unit runs it: no secret, no listening address; the status says whether QEMU accepted."""
        args = kvm_relay.arguments(['power-down', '--connect', f"unix:{short_dir}/nothing"])
        assert (args.role, args.token, args.listen) == ('power-down', None, None)
        assert asyncio.run(kvm_relay.run(args)) == 1


class TestTheProgram:
    def test_ports(self):
        assert kvm_relay.parse_ports('6000-6099') == range(6000, 6100) and kvm_relay.parse_ports('6000') == range(6000, 6001)
        for text in ('0-10', '7000-6000', '6000-70000', 'x'):
            with pytest.raises(ValueError):
                kvm_relay.parse_ports(text)

    def test_the_secret_of_a_file(self, tmp_path):
        (tmp_path / 'token').write_bytes(TOKEN)
        assert kvm_relay.read_token(str(tmp_path / 'token')) == TOKEN
        for content in (b'short\n', b'', b'a' * 40 + b'\n' + b'b' * 40 + b'\n'):
            (tmp_path / 'bad').write_bytes(content)
            with pytest.raises(SystemExit):
                kvm_relay.read_token(str(tmp_path / 'bad'))

    def test_arguments(self, capsys):
        args = kvm_relay.arguments(['api-host', '--listen', 'systemd', '--connect', 'vsock:42:2375', '--token', 't',
                                    '--idle', '300', '--state', '/run/sre-kvm/state'])
        assert (args.role, args.listen, args.connect, args.idle) == ('api-host', 'systemd', 'vsock:42:2375', 300.0)
        assert args.state == '/run/sre-kvm/state' and args.observe is None
        assert kvm_relay.arguments(['api-host', '--listen', 'systemd', '--connect', 'vsock:42:2375', '--token', 't',
                                    '--observe', 'unix:/run/sre-kvm/vm/observe.sock']).observe \
            == 'unix:/run/sre-kvm/vm/observe.sock'
        args = kvm_relay.arguments(['display-host', '--listen', 'vsock:6000', '--ports', '6000-6099', '--token', 't',
                                    '--peer-cid', '42'])
        assert (args.target, args.peer_cid, args.connect) == ('127.0.0.1', 42, None)
        for bad in (['api-guest', '--listen', 'vsock:2375', '--token', 't'],            # nowhere to carry
                    ['display-guest', '--listen', 'tcp:172.17.0.1', '--connect', 'vsock:2:6000', '--token', 't'],
                    ['api-host', '--connect', 'vsock:42:2375', '--token', 't'],         # nowhere to listen
                    ['api-host', '--listen', 'systemd', '--connect', 'vsock:42:2375'],  # no secret
                    ['power-down'],
                    ['console', '--listen', 'x', '--token', 't']):
            with pytest.raises(SystemExit):
                kvm_relay.arguments(bad)
        capsys.readouterr()

    def test_it_runs_alone_with_the_standard_library(self, short_dir):
        """As the guest runs it: the file by its path, nothing of SRE beside it.  The host side
        with nothing behind ends by itself (status 0) once idle."""
        copy = short_dir / 'relay.py'
        shutil.copy(RELAY, copy)
        (short_dir / 'token').write_bytes(TOKEN)
        completed = subprocess.run(
            [sys.executable, '-I', str(copy), 'api-host', '--listen', f"unix:{short_dir}/api",
             '--connect', f"unix:{short_dir}/nothing", '--token', str(short_dir / 'token'), '--idle', '0.3'],
            capture_output=True, text=True, timeout=60, cwd=short_dir)
        assert completed.returncode == 0, completed.stderr
        assert 'no connection and no container: ending' in completed.stderr

    def test_the_socket_of_systemd_outlives_the_relay(self, short_dir):
        """systemd hands its listening socket over as descriptor 3 and starts the relay again at
        the next connection: the path of that socket is never removed by the relay (a Python
        from 3.13 on removes the path of a unix server it closes)."""
        path = short_dir / 'docker.sock'
        (short_dir / 'token').write_bytes(TOKEN)
        code = (
            "import os, socket, sys\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "s.bind(sys.argv[1]); s.listen(8)\n"
            "os.dup2(s.fileno(), 3); os.set_inheritable(3, True)\n"
            "os.environ['LISTEN_FDS'] = '1'\n"
            "os.execv(sys.executable, [sys.executable, '-I', sys.argv[2], 'api-host', '--listen', 'systemd',\n"
            "                          '--connect', 'unix:' + sys.argv[1] + '.nothing', '--token', sys.argv[3],\n"
            "                          '--idle', '0.2'])\n")
        completed = subprocess.run([sys.executable, '-I', '-c', code, str(path), str(RELAY), str(short_dir / 'token')],
                                   capture_output=True, text=True, timeout=60, cwd=short_dir)
        assert completed.returncode == 0, completed.stderr
        assert 'ending' in completed.stderr and 'Unable to clean up' not in completed.stderr
        assert path.is_socket(), "the socket of systemd was removed by the relay"

    def test_an_address_it_does_not_know(self):
        async def go():
            with pytest.raises(ValueError):
                await kvm_relay.connect('udp:1.2.3.4:5')
            with pytest.raises(ValueError):
                await kvm_relay.listen('udp:5', None)
        run(go())
