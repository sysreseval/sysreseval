"""
`src/SRE/engine/docker_store.py`: the Docker store of the host read for a command that gave root
up.  On a host where root is given up before the code of a lab, nothing that runs as the sre
account reaches the Docker daemon (who asks it is root); a command that may copy images out of
its store starts, while it is root, a process that stays root and answers two questions about
images.  The tests run that process for real, with a stand-in for the `docker` program.
"""
import json
import os
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import engine as engines
from SRE import params
from SRE.engine import EngineError, docker_store

SRC = Path(__file__).parent.parent / 'src'

#: The stand-in of `docker`: its store is a directory beside it (one file per image), and it
#: notes what it is asked and the daemon it is told to ask.  The image `slow` is never done.
DOCKER = r'''#!/bin/sh
here="$(cd "$(dirname "$0")/.." && pwd)"
for image; do :; done
printf '%s|%s|%s\n' "$*" "$DOCKER_HOST" "$HOME" >> "$here/asked"
file="$here/store/$(printf '%s' "$image" | tr '/:' '__')"
case "$1" in
    image) [ -f "$file" ];;
    save)
        if [ "$image" = slow ]; then echo $$ > "$here/pid"; printf begin; exec sleep 60; fi
        if [ -f "$file" ]; then cat "$file"; else echo "Error response from daemon: reference does not exist" >&2; exit 1; fi;;
    *) exit 64;;
esac
'''


def wait_until(condition, seconds=10.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.05)
    return condition()


def gone(pid: int) -> bool:
    """Whether no process *pid* runs any more (one waited for by nobody yet still counts)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    try:
        with open(f'/proc/{pid}/stat') as status:
            return status.read().rsplit(')', 1)[1].split()[0] == 'Z'
    except OSError:
        return False


def ended(reader) -> bool:
    """Whether the process of *reader*, a child of the tests, has ended (it is then waited for)."""
    if reader._pid is None:
        return True
    if os.waitpid(reader._pid, os.WNOHANG)[0] == reader._pid:
        reader._pid = None
    return reader._pid is None


def end(reader):
    """The command ends: its reader is waited for."""
    reader._channel.close()
    if reader._pid is not None:
        os.waitpid(reader._pid, 0)
        reader._pid = None


@pytest.fixture
def host(tmp_path, monkeypatch):
    """A host with a Docker daemon (its socket, and the stand-in of the program), whose store
    holds the images given: ``host.store(name, content)``."""
    (tmp_path / 'bin').mkdir()
    (tmp_path / 'store').mkdir()
    program = tmp_path / 'bin' / 'docker'
    program.write_text(DOCKER)
    program.chmod(0o755)
    # (a directory with a short path: the path of a unix socket is limited to about 100 bytes)
    short_dir = tempfile.mkdtemp(prefix='sreds-', dir='/tmp')
    daemon = os.path.join(short_dir, 'd.sock')
    listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listening.bind(daemon)
    monkeypatch.setattr(params, 'docker_socket_path', daemon)
    monkeypatch.setattr(docker_store, 'PROGRAM_PATH', f"{tmp_path / 'bin'}:/usr/bin:/bin")

    def store(name, content=b'an image'):
        (tmp_path / 'store' / name.replace('/', '_').replace(':', '_')).write_bytes(content)

    def asked():
        try:
            return [line.split('|')[0] for line in (tmp_path / 'asked').read_text().splitlines()]
        except FileNotFoundError:
            return []
    yield SimpleNamespace(path=tmp_path, store=store, asked=asked, socket=daemon)
    listening.close()
    shutil.rmtree(short_dir, ignore_errors=True)


@pytest.fixture
def started(host, monkeypatch):
    """The reader of a command that is root (the process of the tests stands for it)."""
    monkeypatch.setattr(docker_store, '_reader', None)
    monkeypatch.setattr(docker_store.os, 'geteuid', lambda: 0)
    assert docker_store.start() is True
    reader = docker_store.reader()
    yield reader
    end(reader)


def concerned(monkeypatch, *engines_, only_at_entry=True, copies=True):
    monkeypatch.setattr(params, 'container_engine', engines_[0])
    monkeypatch.setattr(params, 'container_engines_allowed', engines_)
    monkeypatch.setattr(params, 'root_only_at_entry', only_at_entry)
    monkeypatch.setattr(params, 'images_from_other_stores', copies)


class TestWhenAReaderIsStarted:
    STARTS = ('start', 'restore', 'pre-start-exam', 'start-exam')

    @pytest.mark.parametrize('action', STARTS)
    def test_the_commands_that_make_the_machines_of_a_project(self, host, monkeypatch, action):
        concerned(monkeypatch, 'podman')
        assert docker_store.needed(action) is True
        concerned(monkeypatch, 'kathara-kvm', 'podman')
        assert docker_store.needed(action) is True

    @pytest.mark.parametrize('action', STARTS)
    def test_only_with_the_parameter_of_the_copies(self, host, monkeypatch, action):
        concerned(monkeypatch, 'podman', copies=False)
        assert docker_store.needed(action) is False
        concerned(monkeypatch, 'podman', copies='yes')      # (the parameter is True or it is off)
        assert docker_store.needed(action) is False

    def test_the_preload_when_it_is_asked_for_the_other_stores(self, host, monkeypatch):
        concerned(monkeypatch, 'podman', copies=False)      # the option, not the parameter of the starts
        assert docker_store.needed('preload-images', True) is True
        assert docker_store.needed('preload-images', False) is False
        assert docker_store.needed('preload-images') is False

    @pytest.mark.parametrize('action', ['stop', 'eval', 'state', 'save', 'saves', 'connect', 'exec', 'eval-all',
                                        'wipe', 'list', 'status', 'update', 'check'])
    def test_no_other_command(self, host, monkeypatch, action):
        concerned(monkeypatch, 'podman')
        assert docker_store.needed(action) is False and docker_store.needed(action, True) is False

    @pytest.mark.parametrize('engines_', [('kathara',), ('podman', 'kathara'), ('kathara', 'podman'),
                                          ('kathara-kvm', 'kathara')])
    def test_never_on_a_host_that_allows_the_kathara_engine(self, host, monkeypatch, engines_):
        """The account reaches the Docker daemon there, as it must: nothing changes."""
        concerned(monkeypatch, *engines_)
        assert docker_store.needed('start') is False and docker_store.needed('preload-images', True) is False

    def test_nor_where_root_is_kept_while_a_lab_runs(self, host, monkeypatch):
        concerned(monkeypatch, 'podman', only_at_entry=False)
        assert docker_store.needed('start') is False and docker_store.needed('preload-images', True) is False

    def test_nor_on_a_host_without_a_docker_daemon(self, host, monkeypatch, tmp_path):
        concerned(monkeypatch, 'podman')
        monkeypatch.setattr(params, 'docker_socket_path', str(tmp_path / 'absent.sock'))
        assert docker_store.needed('start') is False
        (tmp_path / 'file.sock').write_text('')             # not a socket
        monkeypatch.setattr(params, 'docker_socket_path', str(tmp_path / 'file.sock'))
        assert docker_store.needed('start') is False and docker_store.needed('preload-images', True) is False

    def test_nor_when_the_site_never_copies_from_the_docker_store(self, host, monkeypatch):
        concerned(monkeypatch, 'podman', 'kathara-kvm')
        for value, reader in (('kathara-kvm', True), (('kathara-kvm',), True), ('kathara', False),
                              (('kathara-kvm', 'kathara'), False), ('docker', False)):    # no engine: no copy is made
            monkeypatch.setattr(params, 'images_never_copied_from', value)
            assert docker_store.needed('start') is reader, value
            assert docker_store.needed('preload-images', True) is reader, value

    def test_a_process_that_is_not_root_starts_none(self, host, monkeypatch):
        monkeypatch.setattr(docker_store, '_reader', None)
        monkeypatch.setattr(docker_store.os, 'geteuid', lambda: 1100)
        assert docker_store.start() is False
        assert docker_store.reader() is None and docker_store.descriptors() == ()

    def test_one_reader_for_a_command(self, started):
        assert docker_store.start() is True and docker_store.reader() is started
        assert docker_store.descriptors() == (started.fileno(),)


class TestWhatTheReaderAnswers:
    def test_whether_the_store_has_an_image(self, host, started):
        host.store('orsayinfo/base13:1.38')
        assert started.has_image('orsayinfo/base13:1.38') is True
        assert started.has_image('orsayinfo/absent:1') is False
        assert started.store_is_up() is True
        assert host.asked() == ['image inspect --format {{.Id}} orsayinfo/base13:1.38',
                                'image inspect --format {{.Id}} orsayinfo/absent:1']

    def test_the_daemon_asked_is_the_one_params_names_whatever_the_environment_says(self, host, started, monkeypatch):
        """(The reader was started before: what the command has in its environment later, or
        had then, is not what its `docker` runs with.)"""
        host.store('debian:13')
        assert started.has_image('debian:13') is True
        asked, daemon, home = (host.path / 'asked').read_text().splitlines()[0].split('|')
        assert daemon == f"unix://{host.socket}" and home == '/'

    def test_an_image_written_out_of_the_store(self, host, started, tmp_path):
        content = os.urandom(3 * 1024 * 1024 + 17)
        host.store('orsayinfo/netdev13:1.38', content)
        with open(tmp_path / 'errors', 'w+b') as errors:
            saving = started.open_image_archive('orsayinfo/netdev13:1.38', errors)
            assert saving.stdout.read() == content
            saving.stdout.close()
            assert saving.wait() == 0 and saving.wait() == 0 and saving.returncode == 0
            errors.seek(0)
            assert errors.read() == b''
        assert host.asked() == ['save orsayinfo/netdev13:1.38']
        assert started.has_image('orsayinfo/netdev13:1.38') is True     # and the next question is answered

    def test_what_a_save_that_fails_said(self, host, started, tmp_path):
        with open(tmp_path / 'errors', 'w+b') as errors:
            saving = started.open_image_archive('orsayinfo/absent:1', errors)
            assert saving.stdout.read() == b''
            saving.stdout.close()
            assert saving.wait() == 1
            errors.seek(0)
            assert errors.read() == b'Error response from daemon: reference does not exist'

    def test_a_host_without_the_docker_program(self, host, monkeypatch, tmp_path):
        (host.path / 'nothing').mkdir()         # where this reader looks: the host of the tests may have a docker
        monkeypatch.setattr(docker_store, 'PROGRAM_PATH', str(host.path / 'nothing'))
        monkeypatch.setattr(docker_store, '_reader', None)
        monkeypatch.setattr(docker_store.os, 'geteuid', lambda: 0)
        assert docker_store.start() is True
        started = docker_store.reader()
        try:
            assert started.has_image('debian:13') is False
            with open(tmp_path / 'errors', 'w+b') as errors, pytest.raises(EngineError, match="docker"):
                started.open_image_archive('debian:13', errors)
            assert started.has_image('debian:13') is False              # the channel is free again
        finally:
            end(started)
        assert host.asked() == []

    def test_a_copy_reads_it_as_it_reads_an_engine(self, host, started):
        """`engine.copy_image()`: the archive goes from the reader to the command that loads it
        (here `cat`, which a load is for the pipe), nothing to the disk."""
        content = os.urandom(1024 * 1024)
        host.store('orsayinfo/base13:1.38', content)
        loaded = []

        class Target:
            def load_image_archive(self, stream):
                result = subprocess.run(['cat'], stdin=stream, stdout=subprocess.PIPE)
                loaded.append(result.stdout)
                return result.returncode == 0, 'Loaded image'
        assert engines.copy_image('orsayinfo/base13:1.38', started, Target()) == (True, 'Loaded image')
        assert loaded == [content]
        assert engines.copy_image('orsayinfo/absent:1', started, Target()) == (
            False, 'Error response from daemon: reference does not exist')

    def test_a_load_that_stops_early_ends_the_save(self, host, started):
        host.store('big', os.urandom(4 * 1024 * 1024))

        class Target:
            def load_image_archive(self, stream):
                stream.read(10)
                return False, 'not an image'
        assert engines.copy_image('big', started, Target()) == (False, 'not an image')
        assert started.has_image('big') is True


class TestWhatTheReaderRefuses:
    """What it reads is written by a process that runs the code of a lab."""

    def exchange(self, reader, line: bytes) -> dict:
        reader._channel.sendall(line + b'\n')
        answer, descriptors = reader._receive()
        assert descriptors == []
        return answer

    @pytest.mark.parametrize('image', ['--output=/etc/cron.d/x', '-o', '', ' debian', 'debian 13', 'a;b', 'a\nb',
                                       '$(id)', '../x', 'é', 'x' * 513, None, 7, ['debian'], {'a': 1}])
    @pytest.mark.parametrize('asked', ['has', 'save'])
    def test_what_is_not_the_name_of_an_image(self, host, started, asked, image):
        assert docker_store.image_name_accepted(image) is False
        answer = self.exchange(started, json.dumps({'ask': asked, 'image': image}).encode())
        assert list(answer) == ['error'] and host.asked() == []

    @pytest.mark.parametrize('image', ['debian', 'debian:13', 'orsayinfo/base13:1.38', 'localhost:5000/a/b:c',
                                       'a@sha256:0123456789abcdef', 'x' * 512])
    def test_the_names_images_have(self, image):
        assert docker_store.image_name_accepted(image) is True

    @pytest.mark.parametrize('line', [b'', b'has debian', b'[]', b'"has"', b'7', b'{}', b'{"ask": "has"}',
                                      b'{"ask": "load", "image": "debian"}', b'{"ask": "rm", "image": "debian"}',
                                      b'{"ask": ["has"], "image": "debian"}', b'{"image": "debian"}',
                                      b'[' * 3000, b'\xff\xfe'])
    def test_what_is_not_one_of_its_two_questions(self, host, started, line):
        assert list(self.exchange(started, line)) == ['error'] and host.asked() == []
        host.store('debian')
        assert started.has_image('debian') is True          # it goes on answering

    def test_a_line_too_long_ends_it(self, host, started):
        started._channel.sendall(b'{"ask": "has", "image": "' + b'a' * 3 * docker_store.MAX_REQUEST)
        assert wait_until(lambda: ended(started))
        with pytest.raises(EngineError, match="does not answer"):
            started.has_image('debian')
        assert host.asked() == []

    def test_a_descriptor_sent_to_it_is_not_received(self, host, started, tmp_path):
        """(Nothing of the command's files comes to hold in a process of root.)"""
        host.store('debian')
        read_end, write_end = os.pipe()
        socket.send_fds(started._channel, [b'{"ask": "has", "image": "debian"}\n'], [write_end])
        os.close(write_end)
        answer, _ = started._receive()
        assert answer == {'answer': True}
        ready, _, _ = select.select([read_end], [], [], 5)
        assert ready and os.read(read_end, 1) == b''        # nobody holds the other end
        os.close(read_end)


class TestTheProcess:
    def test_it_holds_nothing_of_the_command_but_its_channel(self, host, monkeypatch):
        """A program that reads the output of the command (the web agent, the graphical
        interface) does not wait for the reader, and no file of the command stays open in it."""
        read_end, write_end = os.pipe()
        os.set_inheritable(write_end, True)
        monkeypatch.setattr(docker_store, '_reader', None)
        monkeypatch.setattr(docker_store.os, 'geteuid', lambda: 0)
        docker_store.start()
        reader = docker_store.reader()
        try:
            os.close(write_end)
            ready, _, _ = select.select([read_end], [], [], 5)
            assert ready and os.read(read_end, 1) == b''
        finally:
            os.close(read_end)
            end(reader)

    def test_it_ends_when_the_command_closes_its_channel(self, host, monkeypatch):
        monkeypatch.setattr(docker_store, '_reader', None)
        monkeypatch.setattr(docker_store.os, 'geteuid', lambda: 0)
        docker_store.start()
        reader = docker_store.reader()
        assert not ended(reader)
        reader._channel.close()
        assert wait_until(lambda: ended(reader))

    #: What a command does once its reader is started.
    COPIES = ("import tempfile\nsaving = docker_store.reader().open_image_archive('slow', tempfile.TemporaryFile())\n"
              "assert saving.stdout.read(5) == b'begin'")
    #: A process of the command that keeps the other end of the channel, and outlives it.
    KEPT = ("import subprocess\nkeeper = subprocess.Popen(['sleep', '30'], pass_fds=docker_store.descriptors(), "
            "start_new_session=True)\nprint(keeper.pid, flush=True)")
    #: Root given up for good, as before the code of a lab: the command may not signal its reader.
    GIVES_ROOT_UP = "os.setgroups([])\nos.setresgid(65534, 65534, 65534)\nos.setresuid(65534, 65534, 65534)"

    def command(self, host, asks: str = '', kernel_tells: bool = True):
        """A command of its own process: it starts its reader, says its pid, and waits.
        Without *kernel_tells* the kernel is not asked to end the reader with the command."""
        script = host.path / 'command.py'
        script.write_text(
            "import os, sys, time\n"
            f"sys.path.insert(0, {str(SRC)!r})\n"
            "from SRE import params\n"
            "from SRE.engine import docker_store\n"
            f"params.docker_socket_path = {host.socket!r}\n"
            f"docker_store.PROGRAM_PATH = {str(host.path / 'bin') + ':/usr/bin:/bin'!r}\n"
            "docker_store.os.geteuid = lambda: 0\n"
            + ("" if kernel_tells else "docker_store._die_with_parent = lambda: False\n") +
            "docker_store.start()\n"
            f"{asks}\n"
            "print(docker_store.reader()._pid, flush=True)\n"
            "time.sleep(60)\n")
        process = subprocess.Popen([sys.executable, '-W', 'ignore', str(script)], stdout=subprocess.PIPE)
        return process, int(process.stdout.readline())

    @pytest.mark.parametrize('ending', [signal.SIGKILL, signal.SIGTERM])
    def test_it_ends_with_the_command_however_that_ends(self, host, ending):
        process, reader = self.command(host)
        try:
            assert not gone(reader)
            process.send_signal(ending)
            process.wait()
            assert wait_until(lambda: gone(reader))
        finally:
            process.kill()
            process.stdout.close()

    @pytest.mark.parametrize('kernel_tells', [True, False])
    def test_a_command_killed_during_a_copy_leaves_no_process(self, host, kernel_tells):
        """Its `docker save` is killed with it, by the reader itself where the kernel does not."""
        process, reader = self.command(host, self.COPIES, kernel_tells)
        try:
            saving = int((host.path / 'pid').read_text())
            assert not gone(reader) and not gone(saving)
            process.kill()
            process.wait()
            assert wait_until(lambda: gone(reader) and gone(saving))
        finally:
            process.kill()
            process.stdout.close()

    def test_it_ends_with_a_command_one_process_of_which_kept_the_channel(self, host):
        """(The end of the channel is not the end of the command: the reader looks at the command.)"""
        process, keeper = self.command(host, self.KEPT, kernel_tells=False)
        try:
            reader = int(process.stdout.readline())
            assert not gone(reader) and not gone(keeper)
            process.kill()
            process.wait()
            assert wait_until(lambda: gone(reader))
            assert not gone(keeper)
        finally:
            process.kill()
            process.stdout.close()
            os.kill(keeper, signal.SIGKILL)

    @pytest.mark.skipif(not sys.platform.startswith('linux') or os.geteuid() != 0,
                        reason="root on Linux: the command gives root up, its reader stays root")
    @pytest.mark.parametrize('asks', ['', COPIES], ids=['idle', 'copying'])
    def test_it_ends_with_a_command_that_gave_root_up(self, host, asks):
        """The kernel does not send the signal of a parent's end to a process the parent could
        not signal: the reader, which is root, of a command that is no longer."""
        process, reader = self.command(host, self.GIVES_ROOT_UP + "\n" + asks)
        try:
            with open(f'/proc/{reader}/status') as status:
                assert 'Uid:\t0\t0\t0\t0' in status.read()
            with open(f'/proc/{process.pid}/status') as status:
                assert 'Uid:\t65534\t65534\t65534\t65534' in status.read()
            saving = int((host.path / 'pid').read_text()) if asks else None
            process.kill()
            process.wait()
            assert wait_until(lambda: gone(reader) and (saving is None or gone(saving)))
        finally:
            process.kill()
            process.stdout.close()


class FakeEngine:
    """An engine as the copies ask it: a store, which loads what it is handed."""

    def __init__(self, *images):
        self.images = set(images)
        self.loaded = []

    def has_image(self, image):
        return image in self.images

    def store_is_up(self):
        return True

    def load_image_archive(self, stream):
        self.loaded.append(stream.read())
        return True, ''


class TestTheSourceOfACopy:
    """`engine.source_engine()`: the Docker store of the host is asked through the reader of
    the command when there is one, and as before in every other case."""

    @pytest.fixture
    def podman_host(self, monkeypatch):
        """A host of the Podman engine, whose engines are stand-ins: the Kathara engine cannot
        be asked there (the account does not reach the Docker daemon)."""
        concerned(monkeypatch, 'podman')
        target = FakeEngine()
        asked = []

        def get_engine(name=None):
            asked.append(name)
            if name in (None, 'podman'):
                return target
            raise EngineError(f"the engine {name} cannot be asked on this host")
        monkeypatch.setattr(engines, 'get_engine', get_engine)
        return SimpleNamespace(target=target, asked=asked)

    def test_without_a_reader_the_engine_itself(self, podman_host, monkeypatch):
        monkeypatch.setattr(docker_store, '_reader', None)
        assert engines.source_engine('podman') is podman_host.target
        with pytest.raises(EngineError):
            engines.source_engine('kathara')
        assert podman_host.asked == ['podman', 'kathara']
        unreachable = {}
        assert engines.image_sources('debian:13', 'podman', unreachable) == []
        assert set(unreachable) == {'kathara', 'kathara-kvm'}

    def test_with_one_the_reader_stands_for_the_docker_store_alone(self, host, started, podman_host):
        assert engines.source_engine('kathara') is started
        assert engines.source_engine('podman') is podman_host.target
        with pytest.raises(EngineError):
            engines.source_engine('kathara-kvm')

    def test_the_stores_that_have_an_image(self, host, started, podman_host):
        host.store('orsayinfo/base13:1.38')
        unreachable = {}
        assert engines.image_sources('orsayinfo/base13:1.38', 'podman', unreachable) == ['kathara']
        assert engines.image_sources('orsayinfo/absent:1', 'podman', unreachable, up_only=True) == []
        assert set(unreachable) == {'kathara-kvm'}

    def test_an_image_the_project_lacks_is_copied_from_it(self, host, started, podman_host):
        """`engine.take_from_other_stores()`, what a start and a restore call: the question to
        the store of the project's engine and the load are the command's own."""
        host.store('orsayinfo/base13:1.38', b'the layers of base13')
        podman_host.target.images.add('orsayinfo/init13:1.38')
        target = podman_host.target
        target.load_image_archive = lambda stream: (target.loaded.append(stream.read()),
                                                    target.images.add('orsayinfo/base13:1.38'), (True, ''))[2]
        told = []
        tried = engines.take_from_other_stores(
            ['orsayinfo/init13:1.38', 'orsayinfo/base13:1.38', 'orsayinfo/absent:1'], 'podman',
            before_first_copy=lambda: told.append('copying'))
        assert tried == [('orsayinfo/base13:1.38', 'kathara', '')]
        assert target.loaded == [b'the layers of base13'] and told == ['copying']
        assert host.asked() == ['image inspect --format {{.Id}} orsayinfo/base13:1.38', 'save orsayinfo/base13:1.38',
                                'image inspect --format {{.Id}} orsayinfo/absent:1']

    def test_a_reader_that_is_gone_is_a_store_that_does_not_answer(self, host, started, podman_host):
        os.kill(started._pid, signal.SIGKILL)
        assert wait_until(lambda: ended(started))
        unreachable = {}
        assert engines.image_sources('debian:13', 'podman', unreachable) == []
        assert 'kathara' in unreachable
        assert engines.take_from_other_stores(['debian:13'], 'podman') == []

    def test_the_socket_of_the_fixture_is_one(self, host):
        assert stat.S_ISSOCK(os.stat(host.socket).st_mode)
