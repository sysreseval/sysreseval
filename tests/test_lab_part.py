"""`utils_privileges.lab_part`: the part of a command that touches a lab (`sre save`, `sre
restore`), run in the process where root is kept while the code of a lab runs, and in a child
that has given root up for good on a host where it is not.

The child of these tests is a real one (``os.fork``); only the change of uid is replaced, by a
function that leaves a trace: nothing here needs root.
"""
import errno
import os
import signal
import subprocess
import sys
import textwrap
import time

import pytest

from SRE import utils_privileges
from SRE.engine import EngineError, EngineFull
from SRE.utils_privileges import CommandGaveUp, lab_part


@pytest.fixture
def apart(tmp_path, monkeypatch):
    """A host where the lab part runs in a child.  The file returned exists once that child
    has given root up (what stands for it here), with its pid in it."""
    dropped = tmp_path / 'dropped'

    def drop():
        dropped.write_text(str(os.getpid()))

    monkeypatch.setattr(utils_privileges, 'lab_part_is_apart', lambda: True)
    monkeypatch.setattr(utils_privileges, '_drop_permanently', drop)
    return dropped


@pytest.fixture(params=['in the process', 'in a child'])
def either(request, tmp_path, monkeypatch):
    """Both ways of running a lab part: what a command sees of it is the same."""
    if request.param == 'in a child':
        monkeypatch.setattr(utils_privileges, 'lab_part_is_apart', lambda: True)
        monkeypatch.setattr(utils_privileges, '_drop_permanently', lambda: None)
    else:
        monkeypatch.setattr(utils_privileges, 'lab_part_is_apart', lambda: False)
    return request.param


def a_save():
    """Steps shaped like those of a save: two requests, then what the lab says of itself."""
    opened = yield {'privileged': False, 'names': ['a', 'b']}
    more = yield {'second': opened}
    return {'opened': opened, 'more': more, 'ids': [[0, 100000, 65536]], 'key': None}


class TestTheSameEitherWay:
    def test_requests_are_answered_and_the_result_comes_back(self, either):
        requests = []

        def on_request(request):
            requests.append(request)
            return {'answer': len(requests), 'pair': (1, 2)}

        result = lab_part(a_save, on_request)
        assert requests == [{'privileged': False, 'names': ['a', 'b']},
                            {'second': {'answer': 1, 'pair': [1, 2]}}]
        # plain data, as another process would have read it: a tuple came back a list
        assert result == {'opened': {'answer': 1, 'pair': [1, 2]}, 'more': {'answer': 2, 'pair': [1, 2]},
                          'ids': [[0, 100000, 65536]], 'key': None}

    def test_steps_that_ask_nothing(self, either):
        def steps():
            return ['done', 1]
            yield   # (a generator function)

        assert lab_part(steps) == ['done', 1]

    def test_an_exit_of_the_lab_part_is_the_exit_of_the_command(self, either):
        def steps():
            yield {}
            sys.exit(3)

        with pytest.raises(SystemExit) as ended:
            lab_part(steps, lambda request: None)
        assert ended.value.code == 3

    def test_an_error_of_the_engine_is_raised_in_the_command(self, either):
        def steps():
            yield {}
            raise EngineError("the engine cannot")

        with pytest.raises(EngineError) as raised:
            lab_part(steps, lambda request: None)
        assert str(raised.value) == "the engine cannot" and not isinstance(raised.value, EngineFull)

    def test_a_host_that_is_full_too(self, either):
        def steps():
            raise EngineFull("no room for this project", "3 projects, 512 MiB left")
            yield

        with pytest.raises(EngineFull) as raised:
            lab_part(steps)
        assert str(raised.value) == "no room for this project"
        assert raised.value.detail == "3 projects, 512 MiB left"

    def test_a_request_the_command_fails_on_ends_the_lab_part_at_its_yield(self, either, tmp_path):
        """The lab part undoes what it made (its ``except`` / ``finally`` around the yield),
        then the failure of the command is the one told."""
        undone = tmp_path / 'undone'

        def steps():
            try:
                yield {'ask': 'for what the command refuses'}
            except BaseException:
                undone.write_text('undone')
                raise
            undone.write_text('went on')

        def on_request(request):
            raise PermissionError(errno.EACCES, "the command cannot")

        with pytest.raises(PermissionError):
            lab_part(steps, on_request)
        assert undone.read_text() == 'undone'


class TestInTheProcess:
    def test_the_steps_run_in_the_process_of_the_command(self, monkeypatch):
        monkeypatch.setattr(utils_privileges, 'lab_part_is_apart', lambda: False)
        monkeypatch.setattr(utils_privileges, '_drop_permanently', lambda: pytest.fail("no drop there"))

        def steps():
            return os.getpid()
            yield

        assert lab_part(steps) == os.getpid()

    def test_the_failure_of_the_command_is_what_the_steps_get(self, monkeypatch):
        monkeypatch.setattr(utils_privileges, 'lab_part_is_apart', lambda: False)
        caught = []

        def steps():
            try:
                yield {}
            except SystemExit as e:
                caught.append(e.code)
                raise

        def on_request(request):
            sys.exit(7)

        with pytest.raises(SystemExit) as ended:
            lab_part(steps, on_request)
        assert ended.value.code == 7 and caught == [7]

    def test_where_the_lab_part_is_apart(self, monkeypatch):
        """A process that still has root, on a host where root is given up before the code of
        a lab; nowhere else."""
        for uid, only_at_entry, expected in ((0, True, True), (0, False, False), (1100, True, False),
                                             (1100, False, False)):
            monkeypatch.setattr(os, 'getuid', lambda uid=uid: uid)
            monkeypatch.setattr(utils_privileges, 'root_only_at_entry', lambda value=only_at_entry: value)
            assert utils_privileges.lab_part_is_apart() is expected


class TestInAChild:
    def test_the_steps_run_in_another_process_that_gave_root_up_first(self, apart):
        def steps():
            return {'pid': os.getpid(), 'dropped by': apart.read_text() if apart.exists() else None}
            yield

        result = lab_part(steps)
        assert result['pid'] != os.getpid()
        assert result['dropped by'] == str(result['pid'])

    def test_requests_are_served_by_the_command_itself(self, apart):
        served_by = []

        def on_request(request):
            served_by.append(os.getpid())
            return None

        lab_part(a_save, on_request)
        assert served_by == [os.getpid()] * 2

    def test_the_child_has_no_descriptor_of_the_command(self, apart, tmp_path):
        """What the command has open (a save file of the store, the directory of another
        project, a socket) is not the lab's to use: only the three streams and what the command
        names."""
        closed = os.open(tmp_path, os.O_RDONLY)
        kept = os.open(tmp_path, os.O_RDONLY)

        def state(fd):
            try:
                os.fstat(fd)
            except OSError:
                return 'closed'
            return 'open'

        def steps():
            return {'closed': state(closed), 'kept': state(kept), 'streams': [state(fd) for fd in (0, 1, 2)]}
            yield

        try:
            assert lab_part(steps, keep_fds=(kept,)) == {'closed': 'closed', 'kept': 'open',
                                                         'streams': ['open'] * 3}
            assert state(closed) == 'open'      # still the command's
        finally:
            os.close(closed)
            os.close(kept)

    def test_a_message_of_exit_is_written_and_the_status_is_one(self, apart, capfd):
        def steps():
            sys.exit("sre: cannot save: this lab does not allow it")
            yield

        with pytest.raises(SystemExit) as ended:
            lab_part(steps)
        assert ended.value.code == 1
        assert "sre: cannot save: this lab does not allow it" in capfd.readouterr().err

    def test_an_exit_without_error_and_without_result_is_an_exit(self, apart):
        """The code of a lab that ends the process: what it would have done to the command."""
        def steps():
            sys.exit(0)
            yield

        with pytest.raises(SystemExit) as ended:
            lab_part(steps)
        assert ended.value.code == 0

    def test_a_failure_of_the_lab_part_is_told_there_and_ends_the_command(self, apart, capfd):
        def steps():
            raise RuntimeError("a bug in a lab")
            yield

        with pytest.raises(SystemExit) as ended:
            lab_part(steps)
        assert ended.value.code == 1
        assert "RuntimeError: a bug in a lab" in capfd.readouterr().err

    def test_a_child_that_is_killed(self, apart, capfd):
        def steps():
            os.kill(os.getpid(), signal.SIGKILL)
            yield

        with pytest.raises(SystemExit) as ended:
            lab_part(steps)
        assert ended.value.code == 1
        assert f"signal {int(signal.SIGKILL)}" in capfd.readouterr().err

    def test_the_child_is_gone_when_the_command_fails_on_a_request(self, apart, tmp_path):
        """The command waits for it: nothing of the lab runs once the command has failed."""
        trace = tmp_path / 'trace'

        def steps():
            try:
                yield {}
            except CommandGaveUp:
                time.sleep(0.2)
                trace.write_text(f"{os.getpid()} gave up")
                raise

        def on_request(request):
            raise ValueError("refused")

        with pytest.raises(ValueError):
            lab_part(steps, on_request)
        pid, _, words = trace.read_text().partition(' ')     # written before the command went on
        assert words == 'gave up'
        with pytest.raises(ProcessLookupError):
            os.kill(int(pid), 0)

    def test_the_code_of_a_lab_that_catches_exceptions_does_not_keep_the_lab_part_alive(self, apart):
        """`CommandGaveUp` is no ``Exception``."""
        def steps():
            try:
                yield {}
            except Exception:
                return 'kept going'
            return 'went on'

        def on_request(request):
            raise ValueError("refused")

        with pytest.raises(ValueError):
            lab_part(steps, on_request)

    def test_what_is_no_message_is_no_answer(self, apart):
        """A child that writes something else on the channel than what the steps say."""
        def steps():
            # (the channel is the only other descriptor the child has: found by elimination)
            for fd in range(3, 64):
                try:
                    os.write(fd, b'{"done": "forged"\n')
                except OSError:
                    continue
            os._exit(0)
            yield

        with pytest.raises(SystemExit):
            lab_part(steps)

    def test_no_child_is_left(self, apart):
        """The child of the lab part was waited for.  It is asked by its pid, and not "any child": a child
        that a test of another file left in this process is not what this test is about."""
        lab_part(a_save, lambda request: None)
        child = int(apart.read_text())
        assert child != os.getpid()
        with pytest.raises(ChildProcessError):      # no longer a child to wait for
            os.waitpid(child, os.WNOHANG)


COMMAND = textwrap.dedent("""
    import os, sys, time
    sys.path.insert(0, {src!r})
    from SRE import utils_privileges

    utils_privileges.lab_part_is_apart = lambda: True
    utils_privileges._drop_permanently = lambda: None

    def steps():
        with open({pid_file!r}, 'w') as f:
            f.write(str(os.getpid()))
        time.sleep(60)
        yield

    utils_privileges.lab_part(steps)
""")


@pytest.mark.skipif(not sys.platform.startswith('linux'), reason="the death of the parent is told on Linux")
def test_the_child_dies_with_the_command(tmp_path):
    """A command that is killed (no handler runs) leaves no process that runs a lab."""
    src = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'src')
    pid_file = tmp_path / 'pid'
    script = tmp_path / 'command.py'
    script.write_text(COMMAND.format(src=src, pid_file=str(pid_file)))
    command = subprocess.Popen([sys.executable, '-W', 'ignore', str(script)])
    try:
        deadline = time.monotonic() + 20
        while not (pid_file.exists() and pid_file.read_text()) and time.monotonic() < deadline:
            time.sleep(0.05)
        child = int(pid_file.read_text())
        assert child != command.pid
        command.kill()
        command.wait()
        deadline = time.monotonic() + 10
        gone = False
        while not gone and time.monotonic() < deadline:
            try:
                with open(f'/proc/{child}/stat') as f:
                    gone = f.read().rsplit(')', 1)[1].split()[0] == 'Z'     # ended, not yet reaped by init
            except OSError:
                gone = True
            time.sleep(0.05)
        assert gone, "the child of a killed command still runs"
    finally:
        if command.poll() is None:
            command.kill()
            command.wait()
