"""
``exam.json`` is replaced, never rewritten in place, and has one writer at a time
(``SRE/exam_file.py``).

The file is written by `sre set-exam`, by the three commands the GUI of a student runs through
sre-wrapper (`pre-start-exam`, `start-exam`, `end-exam`, which a student may also type) and by the
web agent.  Each used to rewrite it in place: a write cut short by a limit of the caller
(``ulimit -f 0`` before `sre-wrapper start-exam`) left it empty, the GUI then saw no exam any
more while the commands still refused the student everything else, and two writers that each
added a key lost one (finding C7 of the security review of 2026-12-24).

Here: the lock (a file students cannot open, never removed, never a link followed), the update
(the file of before whole until the new one is in its place, also under a real file size limit,
in a child process), several writers at once in threads and in processes, and the real commands.
"""
import json
import os
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import exam_file, params
from SRE.command import del_exam, end_exam, pre_start_exam, set_exam, start_exam

SRC = Path(__file__).resolve().parent.parent / 'src'
EXAM_LAB = 'sre/dhcp.py'
EXAM = {params.exam_labs: [[EXAM_LAB, None]], params.exam_duration: 60}


@pytest.fixture
def pub(tmp_pub_dir) -> Path:
    directory = Path(params.sre_pub_dir)
    directory.mkdir(parents=True, exist_ok=True)
    return directory


@pytest.fixture
def umask():
    """`umask(value)` for the rest of the test."""
    before = os.umask(0o022)

    def change(value: int):
        os.umask(value)
    yield change
    os.umask(before)


def exam_path(pub: Path) -> Path:
    return pub / params.exam_json_name


def lock_path(pub: Path) -> Path:
    return pub / params.exam_lock_name


def write(pub: Path, data=EXAM) -> bytes:
    exam_path(pub).write_text(json.dumps(data, indent=4))
    return exam_path(pub).read_bytes()


def stored(pub: Path) -> dict:
    return json.loads(exam_path(pub).read_text())


def names(pub: Path) -> list:
    return sorted(p.name for p in pub.iterdir() if p.is_file() or p.is_symlink())


def add(key, value=True):
    def change(data: dict) -> dict:
        data[key] = value
        return data
    return change


def child(tmp_path, body: str, *args, env=None) -> subprocess.CompletedProcess:
    """Run *body*, a script that finds the modules of the tree, in a process of its own."""
    script = tmp_path / 'child.py'
    script.write_text(f"import sys\nsys.path.insert(0, {str(SRC)!r})\n" + body)
    return subprocess.run([sys.executable, str(script), *map(str, args)], capture_output=True, text=True,
                          timeout=120, env=env)


class TestTheLock:
    def test_its_place(self, pub):
        assert exam_file.lock_path() == str(lock_path(pub)) and exam_file.exam_path() == str(exam_path(pub))
        assert exam_file.lock_path('/x') == f'/x/{params.exam_lock_name}'
        assert params.exam_lock_name != params.exam_json_name

    @pytest.mark.parametrize('mask', [0, 0o022, 0o077, 0o777])
    def test_a_file_nobody_else_opens(self, pub, umask, mask):
        """Whoever can open a file can lock it: the lock is closed to everybody but its owner,
        whatever the umask of who made it."""
        umask(mask)
        with exam_file.locked():
            assert stat.S_IMODE(lock_path(pub).stat().st_mode) == 0o600
            assert lock_path(pub).stat().st_size == 0 and stat.S_ISREG(lock_path(pub).lstat().st_mode)
        assert stat.S_IMODE(lock_path(pub).stat().st_mode) == 0o600

    def test_how_long_a_writer_waits(self, pub, monkeypatch):
        """Without a time of its own, the one of the module, read when the lock is asked."""
        assert 1 <= exam_file.LOCK_TIMEOUT <= 60
        monkeypatch.setattr(exam_file, 'LOCK_TIMEOUT', 0.2)
        with exam_file.locked():
            started = time.monotonic()
            with pytest.raises(exam_file.ExamFileBusy):
                exam_file.update(add('x'))
            with pytest.raises(exam_file.ExamFileBusy):
                exam_file.remove()
            assert 0.4 <= time.monotonic() - started < 5

    def test_one_holder_at_a_time(self, pub):
        with exam_file.locked():
            started = time.monotonic()
            with pytest.raises(exam_file.ExamFileBusy) as e:
                with exam_file.locked(timeout=0.3):
                    pytest.fail("two holders")
            assert 0.3 <= time.monotonic() - started < 5
            assert str(e.value) == f"{params.exam_json_name} is being written by another command"
            assert isinstance(e.value, exam_file.ExamFileError)
        with exam_file.locked(timeout=0):           # free again: no wait at all
            pass

    def test_a_writer_waits_for_its_turn(self, pub):
        order = []
        holding, release = threading.Event(), threading.Event()

        def holder():
            with exam_file.locked():
                holding.set()
                release.wait(10)
                order.append('first out')

        thread = threading.Thread(target=holder)
        thread.start()
        assert holding.wait(10)
        threading.Timer(0.2, release.set).start()
        with exam_file.locked(timeout=10):
            order.append('second in')
        thread.join(10)
        assert order == ['first out', 'second in']

    def test_the_lock_is_given_back_on_an_error(self, pub):
        with pytest.raises(ZeroDivisionError):
            with exam_file.locked():
                1 / 0
        with exam_file.locked(timeout=0):
            pass

    def test_the_file_is_never_removed_nor_made_again(self, pub):
        """A lock file that is unlinked while somebody holds it is two locks."""
        with exam_file.locked():
            inode = lock_path(pub).stat().st_ino
        write(pub)
        exam_file.update(add('a'))
        assert exam_file.remove() is True
        with exam_file.locked():
            pass
        assert lock_path(pub).stat().st_ino == inode and names(pub) == [params.exam_lock_name]

    def test_what_is_no_regular_file_is_no_lock(self, pub, tmp_path):
        """The directory belongs to the sre account and one of the writers is root: a link is
        not followed, a fifo is not waited for, nothing is made through a dangling link."""
        elsewhere = tmp_path / 'elsewhere'
        elsewhere.write_text('kept')
        missing = tmp_path / 'missing'
        for make in (lambda: lock_path(pub).symlink_to(elsewhere),
                     lambda: lock_path(pub).symlink_to(missing),
                     lambda: os.mkfifo(lock_path(pub)),
                     lambda: lock_path(pub).mkdir()):
            make()
            started = time.monotonic()
            with pytest.raises(exam_file.ExamFileError) as e:
                with exam_file.locked(timeout=0.2):
                    pytest.fail("locked")
            assert not isinstance(e.value, exam_file.ExamFileBusy)
            assert str(e.value).startswith(f"cannot open the lock of {params.exam_json_name}: ")
            assert time.monotonic() - started < 5
            if lock_path(pub).is_dir() and not lock_path(pub).is_symlink():
                lock_path(pub).rmdir()
            else:
                lock_path(pub).unlink()
        assert elsewhere.read_text() == 'kept' and stat.S_IMODE(elsewhere.stat().st_mode) != 0o600
        assert not missing.exists()

    def test_no_public_directory(self, tmp_path):
        with pytest.raises(exam_file.ExamFileError):
            with exam_file.locked(str(tmp_path / 'nowhere')):
                pytest.fail("locked")
        assert not (tmp_path / 'nowhere').exists()

    # -- whose file it is ------------------------------------------------------------------------

    @pytest.fixture
    def chowns(self, monkeypatch):
        """The owner changes asked of the lock file (none is made)."""
        asked = []
        monkeypatch.setattr(exam_file.os, 'fchown', lambda fd, uid, gid: asked.append((uid, gid)))
        return asked

    def test_a_lock_made_by_another_user_is_given_to_the_account(self, pub, chowns):
        """The web agent, root, makes the lock when it is the first to write: the commands, which
        run as the sre user, must open it."""
        assert os.geteuid() != params.sre_uid
        with exam_file.locked():
            pass
        assert chowns == [(params.sre_uid, -1)]

    def test_or_to_the_owner_the_caller_names(self, pub, chowns):
        with exam_file.locked(owner=(4321, 8765)):
            pass
        assert chowns == [(4321, 8765)]

    def test_not_when_the_account_made_it(self, pub, chowns):
        with exam_file.locked(owner=(os.geteuid(), 8765)):
            pass
        assert chowns == []

    def test_a_lock_that_is_there_is_taken_as_it_is(self, pub, chowns, monkeypatch):
        """Root never changes the owner nor the mode of a file it did not make in the directory
        of the account."""
        lock_path(pub).touch(mode=0o640)
        os.chmod(lock_path(pub), 0o640)
        chmods = []
        monkeypatch.setattr(exam_file.os, 'fchmod', lambda fd, mode: chmods.append(mode))
        with exam_file.locked(owner=(4321, 8765)):
            pass
        assert chowns == [] and chmods == [] and stat.S_IMODE(lock_path(pub).stat().st_mode) == 0o640

    def test_who_cannot_give_it_away_keeps_it(self, pub, monkeypatch):
        """A checkout, whose commands all run as its user: the lock is theirs."""
        def refuse(fd, uid, gid):
            raise PermissionError(1, 'Operation not permitted')
        monkeypatch.setattr(exam_file.os, 'fchown', refuse)
        with exam_file.locked():
            assert stat.S_IMODE(lock_path(pub).stat().st_mode) == 0o600

    def test_another_failure_is_told(self, pub, monkeypatch):
        closed = []
        real_close = os.close

        def failing(fd, uid, gid):
            raise OSError(5, 'Input/output error')

        def close(fd):
            closed.append(fd)
            real_close(fd)
        monkeypatch.setattr(exam_file.os, 'fchown', failing)
        monkeypatch.setattr(exam_file.os, 'close', close)
        with pytest.raises(exam_file.ExamFileError, match='Input/output error'):
            with exam_file.locked():
                pytest.fail("locked")
        assert len(closed) == 1                     # the descriptor is not left open

    @pytest.mark.skipif(os.geteuid() != 0, reason="needs root: the owner of a file is changed")
    def test_as_root(self, pub):
        with exam_file.locked(owner=(4321, 8765)):
            status = lock_path(pub).stat()
            assert (status.st_uid, status.st_gid, stat.S_IMODE(status.st_mode)) == (4321, 8765, 0o600)
        lock_path(pub).unlink()
        with exam_file.locked():
            assert lock_path(pub).stat().st_uid == params.sre_uid
        os.chown(lock_path(pub), 2222, 3333)
        os.chmod(lock_path(pub), 0o640)
        with exam_file.locked(owner=(4321, 8765)):
            status = lock_path(pub).stat()
            assert (status.st_uid, status.st_gid, stat.S_IMODE(status.st_mode)) == (2222, 3333, 0o640)


class TestTheFile:
    def test_an_update_replaces_the_file(self, pub, umask):
        """The file of before is whole for whoever holds it open, and the new one is whole from
        the moment it has the name."""
        before = write(pub)
        os.chmod(exam_path(pub), 0o600)
        umask(0o077)
        with open(exam_path(pub), 'rb') as reader:
            inode = os.fstat(reader.fileno()).st_ino
            result = exam_file.update(add(params.exam_started_at, '2026-03-10T14:00:00'))
            assert reader.read() == before and os.fstat(reader.fileno()).st_nlink == 0
        assert exam_path(pub).stat().st_ino != inode
        assert result == stored(pub) == {**EXAM, params.exam_started_at: '2026-03-10T14:00:00'}
        assert stat.S_IMODE(exam_path(pub).stat().st_mode) == 0o644       # the GUI of the student reads it
        assert names(pub) == [params.exam_json_name, params.exam_lock_name]  # no temporary file left

    def test_an_update_never_makes_the_file(self, pub):
        """A command of the GUI in flight when `sre del-exam` removes the exam does not bring it
        back."""
        called = []
        assert exam_file.update(lambda data: called.append(data) or data) is None
        assert called == [] and names(pub) == [params.exam_lock_name]

    def test_nothing_to_write(self, pub):
        before = write(pub)
        inode = exam_path(pub).stat().st_ino
        assert exam_file.update(lambda data: None) == EXAM
        assert exam_path(pub).read_bytes() == before and exam_path(pub).stat().st_ino == inode

    def test_the_change_is_made_under_the_lock(self, pub):
        write(pub)

        def change(data):
            with pytest.raises(exam_file.ExamFileBusy):
                with exam_file.locked(timeout=0):
                    pass
            return data
        exam_file.update(change)
        with exam_file.locked(timeout=0):
            pass

    @pytest.mark.parametrize('content', ['', '{"labs": [', '[]', '"started_at"', '3', 'null'])
    def test_a_file_that_holds_no_exam(self, pub, content):
        exam_path(pub).write_text(content)
        with pytest.raises(exam_file.ExamFileError, match=f'Failed to read {params.exam_json_name}'):
            exam_file.update(add('x'))
        with pytest.raises(exam_file.ExamFileError):
            exam_file.load()
        assert exam_path(pub).read_text() == content
        with exam_file.locked(timeout=0):           # the lock was given back
            pass

    def test_reading(self, pub):
        assert exam_file.load() is None
        write(pub)
        assert exam_file.load() == EXAM == exam_file.load(str(pub))

    def test_a_change_that_fails_leaves_the_file(self, pub):
        before = write(pub)

        def change(data):
            data['half'] = True
            raise KeyError('labs')
        with pytest.raises(KeyError):
            exam_file.update(change)
        assert exam_path(pub).read_bytes() == before and names(pub) == [params.exam_json_name, params.exam_lock_name]
        with exam_file.locked(timeout=0):
            pass

    def test_a_write_that_fails_leaves_the_file(self, pub, monkeypatch):
        before = write(pub)

        def full(fd):
            raise OSError(28, 'No space left on device')
        monkeypatch.setattr(os, 'fsync', full)
        with pytest.raises(exam_file.ExamFileError) as e:
            exam_file.update(add('x'))
        assert str(e.value) == f"Failed to write {params.exam_json_name}: [Errno 28] No space left on device"
        assert exam_path(pub).read_bytes() == before and names(pub) == [params.exam_json_name, params.exam_lock_name]

    def test_removing(self, pub):
        assert exam_file.remove() is False
        write(pub)
        assert exam_file.remove() is True and names(pub) == [params.exam_lock_name]
        assert exam_file.update(add('x')) is None and names(pub) == [params.exam_lock_name]

    def test_removing_waits_for_the_writer(self, pub):
        write(pub)
        with exam_file.locked():
            with pytest.raises(exam_file.ExamFileBusy):
                exam_file.remove(timeout=0.1)
            assert exam_path(pub).exists()


#: one writer: adds its keys one by one, each in an update of its own
WRITER = """
from SRE import exam_file
pub, name, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
for i in range(count):
    def change(data, key=f'{name}-{i}'):
        data[key] = True
        return data
    assert exam_file.update(change, pub) is not None
"""

#: a write under a file size limit of zero, as `ulimit -f 0` gives the command of a student:
#: the way of the module, or the in-place write of before
LIMITED = """
import json, resource
from pathlib import Path
from SRE import exam_file
pub, how = sys.argv[1], sys.argv[2]
path = Path(pub) / 'exam.json'
resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
try:
    if how == 'replaced':
        exam_file.update(lambda data: {**data, 'started_at': '2026-03-10T14:00:00'}, pub)
    else:
        data = json.loads(path.read_text())
        data['started_at'] = '2026-03-10T14:00:00'
        path.write_text(json.dumps(data, indent=4))
except (exam_file.ExamFileError, OSError) as e:
    print('failed:', e)
else:
    print('written')
"""

#: the real `sre start-exam` under that limit
LIMITED_COMMAND = """
import resource
from types import SimpleNamespace
from SRE import params
params.sre_pub_dir = sys.argv[1]
params.sre_projects_dir = sys.argv[1] + '/projects'
params.SRE.args = SimpleNamespace(user=False, debug=False)
from SRE.command import start_exam
resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
start_exam.action_start_exam()
"""


class TestWritersAtOnce:
    def test_threads_lose_nothing(self, pub):
        write(pub)
        errors = []

        def writer(name):
            try:
                for i in range(20):
                    assert exam_file.update(add(f'{name}-{i}')) is not None
            except BaseException as e:      # noqa: B036 (told to the test below)
                errors.append(e)

        threads = [threading.Thread(target=writer, args=(f't{n}',)) for n in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        assert errors == []
        assert stored(pub) == {**EXAM, **{f't{n}-{i}': True for n in range(8) for i in range(20)}}

    def test_processes_lose_nothing(self, pub, tmp_path):
        """The commands are processes: four of them, twenty-five keys each."""
        write(pub)
        script = tmp_path / 'writer.py'
        script.write_text(f"import sys\nsys.path.insert(0, {str(SRC)!r})\n" + WRITER)
        writers = [subprocess.Popen([sys.executable, str(script), str(pub), f'p{n}', '25'],
                                    stderr=subprocess.PIPE, text=True) for n in range(4)]
        for process in writers:
            _, err = process.communicate(timeout=120)
            assert process.returncode == 0, err
        assert stored(pub) == {**EXAM, **{f'p{n}-{i}': True for n in range(4) for i in range(25)}}
        assert names(pub) == [params.exam_json_name, params.exam_lock_name]


class TestALimitOfTheCaller:
    """sudo runs the command with the resource limits of the student."""

    def test_the_write_of_before_emptied_the_file(self, pub, tmp_path):
        """The control: with the in-place write the file is left empty."""
        write(pub)
        out = child(tmp_path, LIMITED, pub, 'in place')
        assert out.stdout.startswith('failed:'), out.stdout + out.stderr
        assert exam_path(pub).read_bytes() == b''

    def test_a_replaced_file_stays_whole(self, pub, tmp_path):
        before = write(pub)
        out = child(tmp_path, LIMITED, pub, 'replaced')
        assert out.stdout.startswith(f'failed: Failed to write {params.exam_json_name}'), out.stdout + out.stderr
        assert exam_path(pub).read_bytes() == before
        assert names(pub) == [params.exam_json_name, params.exam_lock_name]

    def test_the_real_command(self, pub, tmp_path):
        before = write(pub, {**EXAM, params.exam_pre_start_date: ['2026-03-10T13:59:00']})
        out = child(tmp_path, LIMITED_COMMAND, pub)
        assert out.returncode == 1 and f'sre: Failed to write {params.exam_json_name}' in out.stderr, out.stderr
        assert exam_path(pub).read_bytes() == before
        assert names(pub) == [params.exam_json_name, params.exam_lock_name]


# -- the commands ----------------------------------------------------------------------------------

@pytest.fixture
def host(pub, monkeypatch):
    """What the commands would stop, start and evaluate is recorded; nothing is deployed."""
    calls = SimpleNamespace(started=[], evaluated=[], wiped=[], during=None)
    Path(params.sre_projects_dir).mkdir(exist_ok=True)

    def start(lab_cli_arg, **kwargs):
        calls.started.append(lab_cli_arg)
        if calls.during:
            calls.during()
    monkeypatch.setattr(pre_start_exam, 'stop_running_lab', lambda *args, **kwargs: [])
    monkeypatch.setattr(pre_start_exam, 'do_action_start', start)
    for module in (end_exam,):
        monkeypatch.setattr(module, 'evaluations_without_root', lambda names: names)
        monkeypatch.setattr(module, 'evaluation_groups', lambda names: [names] if names else [])
        monkeypatch.setattr(module, 'do_eval', lambda name, display: calls.evaluated.append(name))
        monkeypatch.setattr(module, 'save_exam_records_for_project', lambda name, force: None)
    monkeypatch.setattr(del_exam, 'wipe', lambda: calls.wiped.append(True))
    return calls


def set_exam_args(mock_sre_args, **over):
    values = dict(labs=None, start_after=None, end_before=None, duration=None, eval_interval=None,
                  record_sessions=None, no_record_sessions=None)
    values.update(over)
    for name, value in values.items():
        setattr(mock_sre_args, name, value)


def refused(command, capsys) -> str:
    with pytest.raises(SystemExit) as e:
        command()
    assert e.value.code == 1
    return capsys.readouterr().err


class TestTheCommands:
    @pytest.mark.parametrize('command, key', [
        (pre_start_exam.action_pre_start_exam, params.exam_pre_start_date),
        (start_exam.action_start_exam, params.exam_started_at),
        (end_exam.action_end_exam, params.exam_ended_at),
    ])
    def test_a_command_of_the_gui_replaces_the_file(self, pub, host, command, key):
        before = write(pub, {**EXAM, 'web': {'id': '12'}})
        with open(exam_path(pub), 'rb') as reader:
            command()
            assert reader.read() == before              # never cut, never rewritten
            assert os.fstat(reader.fileno()).st_nlink == 0
        after = stored(pub)
        assert key in after and after['web'] == {'id': '12'} and after[params.exam_labs] == EXAM[params.exam_labs]
        assert stat.S_IMODE(exam_path(pub).stat().st_mode) == 0o644
        assert names(pub) == [params.exam_json_name, params.exam_lock_name]

    def test_set_exam_replaces_the_file(self, pub, host, mock_sre_args, monkeypatch):
        monkeypatch.setattr(set_exam, 'get_lab_list', lambda *args, **kwargs: [EXAM_LAB])
        before = write(pub, {**EXAM, params.exam_started_at: '2026-03-10T14:00:00'})
        set_exam_args(mock_sre_args, duration='75')
        with open(exam_path(pub), 'rb') as reader:
            set_exam.action_set_exam()
            assert reader.read() == before and os.fstat(reader.fileno()).st_nlink == 0
        after = stored(pub)
        assert after[params.exam_duration] == 75 and after[params.exam_started_at] == '2026-03-10T14:00:00'
        assert names(pub) == [params.exam_json_name, params.exam_lock_name]

    def test_set_exam_reads_and_writes_under_the_lock(self, pub, host, mock_sre_args, monkeypatch):
        """A time a command of the GUI records while `set-exam` works is not lost: it waits."""
        write(pub)
        set_exam_args(mock_sre_args, duration='75')
        seen = []
        real = set_exam._new_content

        def new_content(path):
            with pytest.raises(exam_file.ExamFileBusy):
                exam_file.update(add('x'), timeout=0)
            seen.append(True)
            return real(path)
        monkeypatch.setattr(set_exam, '_new_content', new_content)
        set_exam.action_set_exam()
        assert seen == [True] and stored(pub)[params.exam_duration] == 75

    @pytest.mark.parametrize('command', [pre_start_exam.action_pre_start_exam, start_exam.action_start_exam,
                                         end_exam.action_end_exam, set_exam.action_set_exam,
                                         del_exam.action_del_exam])
    def test_a_command_that_does_not_get_the_lock_says_so(self, pub, host, mock_sre_args, monkeypatch, capsys,
                                                         command):
        monkeypatch.setattr(exam_file, 'LOCK_TIMEOUT', 0.1)
        before = write(pub, {**EXAM, params.exam_pre_start_date: ['2026-03-10T13:59:00']})
        set_exam_args(mock_sre_args, duration='75')
        with exam_file.locked():
            assert refused(command, capsys) == f"sre: {params.exam_json_name} is being written by another command\n"
        assert exam_path(pub).read_bytes() == before and host.wiped == [] and host.evaluated == []

    def test_a_pre_start_in_flight_does_not_bring_a_removed_exam_back(self, pub, host):
        """`sre del-exam` while the labs of the exam are starting."""
        write(pub)
        host.during = del_exam.action_del_exam
        pre_start_exam.action_pre_start_exam()
        assert host.started == [EXAM_LAB] and host.wiped == [True]
        assert names(pub) == [params.exam_lock_name]

    def test_a_start_in_flight_neither(self, pub, host):
        write(pub)
        host.during = del_exam.action_del_exam
        start_exam.action_start_exam()                      # its own pre-start, then its stamp
        assert host.started == [EXAM_LAB] and names(pub) == [params.exam_lock_name]

    def test_an_end_that_finds_no_exam_evaluates_nothing(self, pub, host, monkeypatch, capsys):
        write(pub)
        Path(params.sre_projects_dir, '20260101000000@@@sre@dhcp.py@@@alice').mkdir()
        monkeypatch.setattr(end_exam, 'user_not_allowed_before_the_end', lambda exam: exam_file.remove())
        assert 'exam.json not found' in refused(end_exam.action_end_exam, capsys)
        assert host.evaluated == [] and names(pub) == [params.exam_lock_name]

    def test_the_first_start_is_the_one_that_counts(self, pub, host, monkeypatch):
        """Two `start-exam` at once (the GUI, and the student typing it): the second one, which
        read the file before the first one wrote, does not move the start."""
        write(pub, {**EXAM, params.exam_pre_start_date: ['2026-03-10T13:59:00']})

        def meanwhile(exam, pre_start):
            exam_file.update(add(params.exam_started_at, '2026-03-10T14:00:00'))
        monkeypatch.setattr(start_exam, 'user_not_allowed_before_the_exam', meanwhile)
        inode = None

        def note(exam, pre_start):
            nonlocal inode
            meanwhile(exam, pre_start)
            inode = exam_path(pub).stat().st_ino
        monkeypatch.setattr(start_exam, 'user_not_allowed_before_the_exam', note)
        start_exam.action_start_exam()
        assert stored(pub)[params.exam_started_at] == '2026-03-10T14:00:00'
        assert exam_path(pub).stat().st_ino == inode        # nothing written at all

    def test_the_dates_of_the_pre_starts_add_up(self, pub, host):
        write(pub, {**EXAM, params.exam_pre_start_date: 'once'})     # not a list: started again
        pre_start_exam.action_pre_start_exam()
        pre_start_exam.action_pre_start_exam()
        assert len(stored(pub)[params.exam_pre_start_date]) == 2

    def test_del_exam(self, pub, host):
        del_exam.action_del_exam()
        assert host.wiped == []                             # no exam: nothing to wipe
        write(pub)
        del_exam.action_del_exam()
        assert host.wiped == [True] and names(pub) == [params.exam_lock_name]

    def test_no_command_writes_the_file_in_place(self):
        """Nothing of the commands opens the file for writing by its name."""
        for module in (set_exam, pre_start_exam, start_exam, end_exam, del_exam):
            source = Path(module.__file__).read_text()
            assert 'write_text' not in source and "open(" not in source, module.__name__
            assert '.unlink(' not in source, module.__name__
