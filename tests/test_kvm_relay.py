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


@pytest.fixture
def own_garbage():
    """For a test that collects the garbage: only what is made from here on is looked at.  In a
    whole run the process holds what thousands of tests left, and one collection of it all takes
    up to a second."""
    gc.freeze()
    yield
    gc.unfreeze()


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

    def test_a_half_closed_connection_outlives_a_garbage_collection(self, short_dir, own_garbage):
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


class TestAFullDisk:
    """QEMU pauses a machine whose write the full disk of the host refused, tells nobody and
    never lets it go on by itself.  The relay sees it, says it to who asks, keeps the machine and
    its projects, and lets it go on once there is space."""

    FULL = 'io-error'

    @pytest.fixture(autouse=True)
    def short_delays(self, monkeypatch):
        monkeypatch.setattr(kvm_relay, 'LOOK_EVERY', 0.0)
        monkeypatch.setattr(kvm_relay, 'RESUME_LOOK', 0.01)

    @pytest.fixture
    def disk(self, monkeypatch):
        """The free space of the host, in bytes: ``disk.free``."""
        class Disk:
            free, asked = 0, []
        Disk.asked = []
        monkeypatch.setattr(kvm_relay, 'free_space', lambda path: Disk.asked.append(path) or Disk.free)
        return Disk

    @staticmethod
    async def machine(directory, daemon, idle=0.0):
        """`api_chain()` with a QEMU beside it: ``(front, host, qemu, servers)``."""
        qemu = Qemu()
        front, _, host, servers = await api_chain(directory, daemon, idle=idle)
        host.qemu, host.disk = f"unix:{directory}/qmp", '/the/disk'
        return front, host, qemu, servers + [await kvm_relay.listen(host.qemu, qemu.serve)]

    @staticmethod
    def said(answer: bytes):
        """The status and the message of an HTTP answer."""
        head, _, body = answer.partition(b'\r\n\r\n')
        assert b'Content-Length: %d\r\n' % len(body) in head + b'\r\n' and b'Connection: close' in head
        return int(head.split()[1]), json.loads(body)['message']

    def test_who_asks_is_told_at_once(self, short_dir, disk):
        async def go():
            daemon = Daemon()
            front, host, qemu, servers = await self.machine(short_dir, daemon)
            qemu.status = self.FULL
            await host.look()
            answer = await asyncio.wait_for(exchange(front, b'GET /_ping HTTP/1.0\r\nHost: docker\r\n\r\n'), 1)
            assert self.said(answer) == (507, kvm_relay.NO_SPACE_TEXT)
            assert 'no space left on the disk of the host' in kvm_relay.NO_SPACE_TEXT
            assert daemon.received == [] and host.open == 0      # the guest, which would not answer, is not asked
            assert 'cont' not in qemu.commands and disk.asked == ['/the/disk']
            close(servers)
        run(go())

    def test_a_client_that_waits_before_it_closes_its_side(self, short_dir, disk):
        """A real HTTP client keeps its side open while it reads the answer."""
        async def go():
            front, host, qemu, servers = await self.machine(short_dir, Daemon())
            qemu.status = self.FULL
            await host.look()
            reader, writer = await kvm_relay.connect(front)
            writer.write(b'GET /images/x/json HTTP/1.1\r\nHost: docker\r\n\r\n')
            assert self.said(await asyncio.wait_for(reader.read(), 1))[0] == 507
            writer.close()
            close(servers)
        run(go())

    def test_an_image_being_sent_is_read_to_its_end(self, short_dir, disk):
        """A client that sends a large body reads the answer only once it has sent it all."""
        async def go():
            front, host, qemu, servers = await self.machine(short_dir, Daemon())
            qemu.status = self.FULL
            await host.look()
            reader, writer = await kvm_relay.connect(front)
            writer.write(b'POST /images/load HTTP/1.1\r\nHost: docker\r\n\r\n')
            for _ in range(64):
                writer.write(b'x' * kvm_relay.CHUNK)
                await writer.drain()
            writer.write_eof()
            assert self.said(await asyncio.wait_for(reader.read(), 5))[0] == 507
            writer.close()
            close(servers)
        run(go())

    def test_a_guest_that_is_not_reached_has_qemu_asked(self, short_dir, disk):
        """The first connection that fails learns why, before the next look of the relay."""
        async def go():
            qemu = Qemu()
            qemu.status = self.FULL
            host = kvm_relay.ApiHost(f"unix:{short_dir}/nothing", TOKEN, qemu=f"unix:{short_dir}/qmp", disk='/d')
            servers = [await kvm_relay.listen(f"unix:{short_dir}/qmp", qemu.serve),
                       await kvm_relay.listen(f"unix:{short_dir}/api", host.serve)]
            assert self.said(await exchange(f"unix:{short_dir}/api", b'GET /_ping HTTP/1.0\r\n\r\n'))[0] == 507
            qemu.status = 'running'         # one that starts: refused without a word, as ever
            await host.look()
            assert await exchange(f"unix:{short_dir}/api", b'GET /_ping HTTP/1.0\r\n\r\n') == b''
            close(servers)
        run(go())

    def test_it_goes_on_once_there_is_space(self, short_dir, disk, capsys):
        async def go():
            daemon = Daemon()
            front, host, qemu, servers = await self.machine(short_dir, daemon)
            qemu.status = self.FULL
            disk.free = kvm_relay.RESUME_FREE - 1
            for _ in range(3):
                await host.look()
            assert 'cont' not in qemu.commands and host.full_since is not None
            disk.free = kvm_relay.RESUME_FREE
            await host.look()
            assert qemu.commands.count('cont') == 1 and host.full_since is None
            assert await exchange(front, b'GET /version') == b'got 12 bytes'
            close(servers)
        run(go())
        said = capsys.readouterr().err
        assert said.count('no space left on the disk of the host (/the/disk)') == 1     # once, however long it lasts
        assert said.count('goes on') == 1

    def test_a_disk_that_still_refuses_the_write(self, short_dir, disk):
        """(Free blocks that cannot be used: seen with btrfs.)  The delay of the connections that
        are open runs from the first pause, not from the last try."""
        async def go():
            _, host, qemu, servers = await self.machine(short_dir, Daemon())
            qemu.status, qemu.stuck, disk.free = self.FULL, True, 1 << 40
            await host.look()
            since = host.full_since
            await host.look()
            assert since is not None and host.full_since == since and qemu.commands.count('cont') == 2
            close(servers)
        run(go())

    def test_the_connections_that_are_open_are_cut_after_a_while(self, short_dir, disk, monkeypatch):
        """A command caught in the middle (the download of an image) ends instead of waiting."""
        async def go():
            front, host, qemu, servers = await self.machine(short_dir, Daemon())
            waiting = asyncio.ensure_future(host.until_idle())
            reader, writer = await kvm_relay.connect(front)
            writer.write(b'attached')
            await writer.drain()
            while not host.carried:
                await asyncio.sleep(0.01)
            qemu.status = self.FULL
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(reader.read(), 0.5)      # it waits for space first...
            assert host.full_since is not None and host.open == 1
            monkeypatch.setattr(kvm_relay, 'FULL_PATIENCE', 0.1)
            try:
                assert await asyncio.wait_for(reader.read(), 2) == b''
            except ConnectionError:
                pass
            while host.open:
                await asyncio.sleep(0.01)
            assert not host.carried and not waiting.done()      # ...and the machine is still there
            waiting.cancel()
            writer.close()
            close(servers)
        run(go())

    def test_the_machine_is_kept_until_there_is_space(self, short_dir, disk):
        """Neither idle nor silent: its projects wait with it.  Then the usual rule again."""
        async def go():
            daemon = TestTheRelayEndsWhenNothingUsesIt.answer(b'[]\n')
            _, host, qemu, servers = await self.machine(short_dir, daemon, idle=0.1)
            qemu.status = self.FULL
            waiting = asyncio.ensure_future(host.until_idle())
            await asyncio.sleep(0.8)
            assert not waiting.done() and daemon.received == []
            disk.free = kvm_relay.RESUME_FREE
            await asyncio.wait_for(waiting, 5)
            assert daemon.received == [kvm_relay.CONTAINERS_REQUEST]
            close(servers)
        run(go())

    def test_a_machine_stopped_meanwhile_ends_it(self, short_dir, disk):
        async def go():
            _, host, qemu, servers = await self.machine(short_dir, Daemon())
            qemu.status, host.state = self.FULL, str(short_dir / 'state')
            (short_dir / 'state').write_text('running\n')
            waiting = asyncio.ensure_future(host.until_idle())
            await asyncio.sleep(0.3)
            assert host.full_since is not None and not waiting.done()
            (short_dir / 'state').write_text('stopped\n')
            await asyncio.wait_for(waiting, 2)
            close(servers)
        run(go())

    def test_a_qemu_that_does_not_answer_changes_nothing(self, short_dir, disk):
        async def go():
            _, host, qemu, servers = await self.machine(short_dir, Daemon())
            host.qemu = f"unix:{short_dir}/no-qemu"
            await host.look()
            assert host.full_since is None
            host.qemu, qemu.status = f"unix:{short_dir}/qmp", self.FULL
            await host.look()
            host.qemu = f"unix:{short_dir}/no-qemu"
            await host.look()
            assert host.full_since is not None
            close(servers)
        run(go())

    def test_connections_refused_together_ask_qemu_once(self, short_dir, disk, monkeypatch):
        monkeypatch.setattr(kvm_relay, 'LOOK_EVERY', 60.0)

        async def go():
            qemu = Qemu()
            host = kvm_relay.ApiHost(f"unix:{short_dir}/nothing", TOKEN, qemu=f"unix:{short_dir}/qmp", disk='/d')
            servers = [await kvm_relay.listen(f"unix:{short_dir}/qmp", qemu.serve),
                       await kvm_relay.listen(f"unix:{short_dir}/api", host.serve)]
            assert await asyncio.gather(*(exchange(f"unix:{short_dir}/api", b'x') for _ in range(20))) == [b''] * 20
            assert qemu.commands == ['qmp_capabilities', 'query-status']
            close(servers)
        run(go())

    def test_the_free_space_of_a_directory(self, short_dir):
        assert kvm_relay.free_space(str(short_dir)) > 0
        assert kvm_relay.free_space(f"{short_dir}/nothing") == 0 and kvm_relay.free_space(None) == 0

    def test_where_the_program_finds_qemu_and_the_disk(self, short_dir, monkeypatch):
        """Beside the state file and the secret, where `kvm-vm.sh` has them: the units of a host
        that is set up already say both, and need no other option."""
        made = []

        class Host:
            def __init__(self, *args, **options):
                made.append(options)
                raise KeyboardInterrupt
        monkeypatch.setattr(kvm_relay, 'ApiHost', Host)
        (short_dir / 'token').write_bytes(TOKEN)
        command = ['api-host', '--listen', 'systemd', '--connect', 'vsock:42:2375', '--token', str(short_dir / 'token')]
        for options in ([], ['--state', '/run/sre-kvm/state']):
            coro = kvm_relay.run(kvm_relay.arguments(command + options))
            with pytest.raises(KeyboardInterrupt):
                coro.send(None)
        assert made == [{'qemu': None, 'disk': str(short_dir)},
                        {'qemu': 'unix:/run/sre-kvm/vm/qmp.sock', 'disk': str(short_dir)}]
        script = (Path(__file__).resolve().parent.parent / 'scripts' / 'kvm-vm.sh').read_text()
        assert 'RUN="$(dirname "$KVM_STATE")/vm"' in script and '-qmp "unix:$RUN/qmp.sock,' in script
        assert 'file=$KVM_DIR/data.img' in script


class TestWhoObservesTheMachine:
    """`--observe`: a second place where the relay is reached (the web agent measures the
    projects of the machine there every few seconds).  Its connections are carried like the
    others and are no use of the machine: they neither keep it running nor start it."""

    class Guest(Daemon):
        """A guest without container: it says so to the relay at once, and keeps any other
        connection until its client has closed its side."""

        async def serve(self, reader, writer):
            data = await reader.read(65536)
            place = len(self.received)      # its own: another connection may come before its end
            self.received.append(data)
            if data != kvm_relay.CONTAINERS_REQUEST:
                data += await reader.read()
                self.received[place] = data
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
    (after an event, as QEMU sends them at any time), unless a command is one it refuses.
    ``status``: what it says of its machine, which ``cont`` makes run again unless the disk
    still refuses its write (``stuck``)."""

    def __init__(self, greeting=b'{"QMP": {"version": {}, "capabilities": []}}\n', refused=()):
        self.greeting, self.refused, self.commands = greeting, refused, []
        self.status, self.stuck = 'running', False

    async def serve(self, reader, writer):
        writer.write(self.greeting)
        while line := await reader.readline():
            command = json.loads(line)['execute']
            self.commands.append(command)
            writer.write(b'{"event": "RTC_CHANGE", "data": {}}\n')
            if command == 'cont' and not self.stuck:
                self.status = 'running'
            answer = {'status': self.status, 'running': self.status == 'running'} if command == 'query-status' else {}
            writer.write(b'{"error": {"class": "GenericError", "desc": "no"}}\n' if command in self.refused
                         else json.dumps({'return': answer}).encode() + b'\n')
            await writer.drain()
        writer.close()


def free_port_both() -> int:
    """A port free for TCP and UDP on 127.0.0.1 (the host side) and on ::1 (the guest side)."""
    for _ in range(50):
        port = free_port()
        try:
            for family, address in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
                for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    with socket.socket(family, kind) as s:
                        s.bind((address, port))
        except OSError:
            continue
        return port
    raise RuntimeError("no free port")


@pytest.fixture
def ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(('::1', 0))
    except OSError:
        pytest.skip("no IPv6 loopback here: the guest side of the published ports stands on ::1")


class Echo(asyncio.DatagramProtocol):
    """A UDP service of a machine (its port published in the guest): it answers each datagram."""

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(b'echo:' + data, addr)


class Collected(asyncio.DatagramProtocol):
    """A UDP client: what comes back is put in a queue."""

    def __init__(self):
        self.queue = asyncio.Queue()

    def datagram_received(self, data, addr):
        self.queue.put_nowait(data)


async def tcp_echo(reader, writer):
    """A TCP service of a machine: it answers what it got, once the client has closed its side."""
    data = await reader.read()
    writer.write(b'echo:' + data)
    await writer.drain()
    writer.close()


class FakeDaemon:
    """The Docker daemon of the guest, for the relay of the ports: the running machines and
    what they publish (``containers``), and the events, sent to who watches by `event()`."""

    HEAD = b'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n'

    def __init__(self):
        self.containers, self.watchers, self.asked = [], [], []

    async def serve(self, reader, writer):
        head = await reader.readuntil(b'\r\n\r\n')
        line = head.split(b'\r\n', 1)[0]
        self.asked.append(line)
        writer.write(self.HEAD)
        if line.startswith(b'GET /events?'):
            await writer.drain()
            self.watchers.append(writer)
            await reader.read()
            return
        writer.write(json.dumps(self.containers).encode())
        await writer.drain()
        writer.close()

    def event(self):
        for writer in self.watchers:
            writer.write(b'{"Type":"container","Action":"start"}\n')

    def publish(self, lab_hash, *ports):
        """One running machine of *lab_hash* publishing ``(protocol, port)`` *ports*, as Docker
        lists them: the IPv4 and the IPv6 binding of each, and a port that is not published."""
        listed = [{'PrivatePort': 22, 'Type': 'tcp'}]
        for protocol, port in ports:
            listed += [{'IP': '0.0.0.0', 'PrivatePort': 80, 'PublicPort': port, 'Type': protocol},
                       {'IP': '::', 'PrivatePort': 80, 'PublicPort': port, 'Type': protocol}]
        self.containers.append({'Id': lab_hash * 2, 'Labels': {'app': 'kathara', 'lab_hash': lab_hash}, 'Ports': listed})


async def until(predicate, timeout=8.0):
    """Wait for *predicate()* to be true."""
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("never came")
        await asyncio.sleep(0.02)


def status_of(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


async def tcp_exchange(port: int, sent: bytes) -> bytes:
    """What a client of the host that sends *sent* to *port* and closes its side reads back."""
    return await exchange(f"tcp:127.0.0.1:{port}", sent)


async def udp_exchange(port: int, *datagrams: bytes, timeout=5.0) -> list:
    loop = asyncio.get_running_loop()
    transport, client = await loop.create_datagram_endpoint(Collected, remote_addr=('127.0.0.1', port))
    try:
        for datagram in datagrams:
            transport.sendto(datagram)
        return [await asyncio.wait_for(client.queue.get(), timeout) for _ in datagrams]
    finally:
        transport.close()


async def ports_chain(directory: Path, daemon: FakeDaemon, guest_token=TOKEN, far=None):
    """The daemon of the guest behind its API relay, the guest relay of the ports in front of
    the services of the machines (on ::1), and the host side: ``(PortsHost, its task, status
    file, servers)``."""
    docker, api, ports = (f"unix:{directory}/{name}" for name in ('docker', 'api', 'ports'))
    status = directory / 'ports.json'
    servers = [await kvm_relay.listen(docker, daemon.serve),
               await kvm_relay.listen(api, kvm_relay.bound(kvm_relay.api_guest, TOKEN, docker)),
               await kvm_relay.listen(ports, kvm_relay.bound(kvm_relay.ports_guest, guest_token, '::1'))]
    host = kvm_relay.PortsHost(api, far or ports, TOKEN, str(status), bind='127.0.0.1')
    task = asyncio.ensure_future(host.run())
    await until(lambda: status_of(status) == {'ports': []})
    return host, task, status, servers


async def stop_chain(host, task, servers):
    task.cancel()
    for key in list(host.listeners):
        host.close(key)
    close(servers)
    await asyncio.sleep(0)


def served(status: Path) -> dict:
    return {(entry['protocol'], entry['port']): (entry['lab_hash'], entry['error'])
            for entry in (status_of(status) or {}).get('ports', [])}


class TestThePublishedPorts:
    """The ports the machines of the labs publish in the guest, published on the host: the host
    side learns them from the daemon of the guest and carries each connection, or the datagrams
    of each client, to the guest side, which reaches the port where Docker publishes it."""

    def test_what_the_guest_side_is_asked(self):
        assert kvm_relay.parse_request(b'tcp 8000\n') == ('tcp', 8000)
        assert kvm_relay.parse_request(b'udp 5300\n') == ('udp', 5300)
        assert kvm_relay.parse_request(b'probe\n') == ('probe', 0)
        for line in (b'tcp 0\n', b'tcp 65536\n', b'sctp 80\n', b'tcp -1\n', b'tcp 80 81\n', b'tcp\n', b'', b'\xff 80\n',
                     b'tcp 8O\n'):
            assert kvm_relay.parse_request(line) is None, line

    def test_the_requests_to_the_daemon(self):
        """What the running machines publish (every container, every state of a running one)
        and the events of the machines of the projects, both as HTTP/1.0."""
        def filters(request):
            return json.loads(unquote(request.split(b'filters=')[1].split(b' ')[0].decode()))
        assert kvm_relay.PUBLISHED_REQUEST.startswith(b'GET /containers/json?filters=') \
            and b'limit=' not in kvm_relay.PUBLISHED_REQUEST
        assert filters(kvm_relay.PUBLISHED_REQUEST) == {'label': ['app=kathara'], 'status': ['running', 'paused', 'restarting']}
        assert kvm_relay.EVENTS_REQUEST.startswith(b'GET /events?filters=')
        assert filters(kvm_relay.EVENTS_REQUEST) == {'type': ['container'], 'label': ['app=kathara']}
        for request in (kvm_relay.PUBLISHED_REQUEST, kvm_relay.EVENTS_REQUEST):
            assert request.endswith(b' HTTP/1.0\r\nHost: docker\r\n\r\n') and b' ' not in request[4:-27]

    def test_the_guest_side_carries_tcp_and_udp(self, short_dir, ipv6_loopback):
        async def go():
            port = free_port_both()
            loop = asyncio.get_running_loop()
            servers = [await asyncio.start_server(tcp_echo, '::1', port)]
            udp, _ = await loop.create_datagram_endpoint(Echo, local_addr=('::1', port))
            relay = f"unix:{short_dir}/ports"
            servers.append(await kvm_relay.listen(relay, kvm_relay.bound(kvm_relay.ports_guest, TOKEN, '::1')))
            body = os.urandom(2 * kvm_relay.CHUNK + 5)
            assert await exchange(relay, TOKEN + f"tcp {port}\n".encode() + body) == b'echo:' + body
            # UDP: datagrams framed on the stream, their answers framed back
            reader, writer = await kvm_relay.connect(relay)
            writer.write(TOKEN + f"udp {port}\n".encode() + kvm_relay.frame(b'one') + kvm_relay.frame(b'') + kvm_relay.frame(b'two'))
            answers = [await asyncio.wait_for(kvm_relay.read_frame(reader), 5) for _ in range(3)]
            assert sorted(answers) == [b'echo:', b'echo:one', b'echo:two']
            writer.close()
            # the host asks whether the relay is there: it closes without a word
            assert await exchange(relay, TOKEN + b'probe\n') == b''
            udp.close()
            close(servers)
        run(go())

    def test_the_guest_side_refuses(self, short_dir, ipv6_loopback, impatient):
        async def go():
            port = free_port_both()
            servers = [await asyncio.start_server(tcp_echo, '::1', port)]
            relay = f"unix:{short_dir}/ports"
            servers.append(await kvm_relay.listen(relay, kvm_relay.bound(kvm_relay.ports_guest, TOKEN, '::1')))
            for sent in (OTHER + f"tcp {port}\n".encode() + b'x',         # not the secret
                         f"tcp {port}\n".encode() + b'x',                 # no secret at all
                         TOKEN + b"sctp 80\nx", TOKEN + b"tcp 0\nx",      # not a port it carries
                         TOKEN):                                          # no port asked for
                assert await exchange(relay, sent) == b'', sent
            closed = free_port_both()                                     # nothing published there
            assert await exchange(relay, TOKEN + f"tcp {closed}\n".encode() + b'x') == b''
            assert await exchange(relay, TOKEN + f"tcp {port}\n".encode() + b'x') == b'echo:x'
            close(servers)
        run(go())

    def test_a_published_port_follows_the_machines(self, short_dir, ipv6_loopback):
        """A machine starts publishing a TCP and a UDP port: both are published on the host and
        reach the services of the machine; the machine goes: both are closed."""
        async def go():
            tcp, udp_port = free_port_both(), free_port_both()
            loop = asyncio.get_running_loop()
            services = [await asyncio.start_server(tcp_echo, '::1', tcp)]
            udp, _ = await loop.create_datagram_endpoint(Echo, local_addr=('::1', udp_port))
            daemon = FakeDaemon()
            host, task, status, servers = await ports_chain(short_dir, daemon)
            assert any(line.startswith(b'GET /events?') for line in daemon.asked)
            daemon.publish('h1', ('tcp', tcp), ('udp', udp_port))
            daemon.event()
            await until(lambda: served(status) == {('tcp', tcp): ('h1', None), ('udp', udp_port): ('h1', None)})
            assert oct(status.stat().st_mode & 0o777) == '0o644'
            assert await tcp_exchange(tcp, b'GET / HTTP/1.0\r\n\r\n') == b'echo:GET / HTTP/1.0\r\n\r\n'
            assert await udp_exchange(udp_port, b'query') == [b'echo:query']
            daemon.containers.clear()
            daemon.event()
            await until(lambda: served(status) == {})
            assert not host.listeners
            with pytest.raises(OSError):
                await kvm_relay.connect(f"tcp:127.0.0.1:{tcp}")
            await stop_chain(host, task, servers)
            udp.close()
            close(services)
        run(go())

    def test_without_an_event_it_looks_again_now_and_then(self, short_dir, ipv6_loopback, monkeypatch):
        monkeypatch.setattr(kvm_relay, 'PORTS_RESYNC', 0.2)

        async def go():
            tcp = free_port_both()
            services = [await asyncio.start_server(tcp_echo, '::1', tcp)]
            daemon = FakeDaemon()
            host, task, status, servers = await ports_chain(short_dir, daemon)
            daemon.publish('h2', ('tcp', tcp))                    # no event
            await until(lambda: served(status) == {('tcp', tcp): ('h2', None)})
            assert await tcp_exchange(tcp, b'x') == b'echo:x'
            await stop_chain(host, task, servers)
            close(services)
        run(go())

    def test_two_clients_of_a_udp_port_and_the_end_of_a_quiet_one(self, short_dir, ipv6_loopback, monkeypatch):
        monkeypatch.setattr(kvm_relay, 'UDP_IDLE', 0.4)

        async def go():
            port = free_port_both()
            udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(Echo, local_addr=('::1', port))
            daemon = FakeDaemon()
            host, task, status, servers = await ports_chain(short_dir, daemon)
            daemon.publish('h3', ('udp', port))
            daemon.event()
            await until(lambda: served(status) == {('udp', port): ('h3', None)})
            first, second = await asyncio.gather(udp_exchange(port, b'a1', b'a2'), udp_exchange(port, b'b1'))
            assert sorted(first) == [b'echo:a1', b'echo:a2'] and second == [b'echo:b1']
            forward = host.listeners[('udp', port)]
            assert len(forward.sessions) == 2
            await until(lambda: not forward.sessions, timeout=5)      # each ends once quiet
            assert await udp_exchange(port, b'c') == [b'echo:c']      # and a new one is made
            await stop_chain(host, task, servers)
            udp.close()
        run(go())

    def test_a_port_of_the_host_that_is_taken(self, short_dir, ipv6_loopback):
        """Something of the host listens on the port already: the status says why it is not
        served, and the port is taken once it is free."""
        async def go():
            port = free_port_both()
            services = [await asyncio.start_server(tcp_echo, '::1', port)]
            taken = socket.socket()
            taken.bind(('127.0.0.1', port))
            taken.listen(1)
            daemon = FakeDaemon()
            host, task, status, servers = await ports_chain(short_dir, daemon)
            daemon.publish('h4', ('tcp', port))
            daemon.event()
            await until(lambda: ('tcp', port) in served(status))
            lab_hash, error = served(status)[('tcp', port)]
            assert lab_hash == 'h4' and error.startswith(f"the port {port}/tcp of this host cannot be published: ")
            taken.close()
            daemon.event()
            await until(lambda: served(status) == {('tcp', port): ('h4', None)})
            assert await tcp_exchange(port, b'y') == b'echo:y'
            await stop_chain(host, task, servers)
            close(services)
        run(go())

    def test_a_guest_without_the_relay_of_the_ports(self, short_dir, monkeypatch):
        """An image built before the relay of the ports: the status says to build it again."""
        monkeypatch.setattr(kvm_relay, 'PROBE_TRIES', 2)
        monkeypatch.setattr(kvm_relay, 'PROBE_PAUSE', 0.05)

        async def go():
            daemon = FakeDaemon()
            host, task, status, servers = await ports_chain(short_dir, daemon, far=f"unix:{short_dir}/nothing")
            port = free_port_both()
            daemon.publish('h5', ('tcp', port))
            daemon.event()
            await until(lambda: served(status) == {('tcp', port): ('h5', kvm_relay.NO_GUEST_RELAY)})
            assert not host.listeners and 'make kvm-image' in kvm_relay.NO_GUEST_RELAY
            await stop_chain(host, task, servers)
        run(go())

    def test_a_daemon_that_does_not_answer_changes_nothing(self, short_dir):
        async def go():
            status = short_dir / 'ports.json'
            host = kvm_relay.PortsHost(f"unix:{short_dir}/nothing", f"unix:{short_dir}/nothing", TOKEN, str(status))
            host.entries = {('tcp', 8000): {'lab_hash': 'h', 'error': None}}
            assert await host.reconcile() is False and host.entries == {('tcp', 8000): {'lab_hash': 'h', 'error': None}}
            assert not status.exists()
        run(go())

    def test_the_program(self, short_dir):
        args = kvm_relay.arguments(['ports-host', '--api', 'vsock:42:2375', '--connect', 'vsock:42:2376', '--token', 't',
                                    '--status', '/run/sre-kvm-ports/ports.json'])
        assert (args.api, args.connect, args.status, args.bind) == ('vsock:42:2375', 'vsock:42:2376',
                                                                    '/run/sre-kvm-ports/ports.json', '0.0.0.0')
        args = kvm_relay.arguments(['ports-guest', '--listen', 'vsock:2376', '--token', 't'])
        assert (args.listen, args.target, args.connect) == ('vsock:2376', '127.0.0.1', None)

    def test_the_program_refuses(self, capsys):
        for bad in (['ports-host', '--connect', 'vsock:42:2376', '--token', 't', '--status', 's'],   # no daemon to ask
                    ['ports-host', '--api', 'vsock:42:2375', '--connect', 'vsock:42:2376', '--token', 't'],  # no status
                    ['ports-host', '--api', 'vsock:42:2375', '--token', 't', '--status', 's'],     # nowhere to carry
                    ['ports-guest', '--token', 't'],                                              # nowhere to listen
                    ['ports-guest', '--listen', 'vsock:2376']):                                   # no secret
            with pytest.raises(SystemExit):
                kvm_relay.arguments(bad)
        capsys.readouterr()

    def test_it_runs_alone_with_the_standard_library(self, short_dir):
        """The host side as its unit runs it: it writes its status at once, with nothing served."""
        copy = short_dir / 'relay.py'
        shutil.copy(RELAY, copy)
        (short_dir / 'token').write_bytes(TOKEN)
        status = short_dir / 'ports.json'
        process = subprocess.Popen(
            [sys.executable, '-I', str(copy), 'ports-host', '--api', f"unix:{short_dir}/nothing",
             '--connect', f"unix:{short_dir}/nothing", '--token', str(short_dir / 'token'), '--status', str(status)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=short_dir)
        try:
            for _ in range(200):
                if status_of(status) is not None:
                    break
                asyncio.run(asyncio.sleep(0.05))
            assert status_of(status) == {'ports': []}
        finally:
            process.terminate()
            _, stderr = process.communicate(timeout=30)
        assert 'ports-host: ' in stderr and 'Traceback' not in stderr, stderr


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
