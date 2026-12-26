"""A lab that tells who runs its code, and what the lifecycle tests of the engines that need no
root do with it on real machines.

Wherever code of a lab runs in a `sre` command (when its file is imported, when the script it
names adjusts the parameters of a project that starts, in `Data.generate`, when its `NetScheme`
is built, in a state, in the `save` and `restore` hooks, in the grade), the lab of this module
appends a line to a trace file: the three uids and the three gids of the
process, its supplementary groups, whether it could take root back (`seteuid(0)`), and whether
the Docker daemon of the host answers it (who asks that daemon is root).

On a host whose engines need no root (`utils_privileges.root_only_at_entry()`), every line must
show the sre account alone with its own group, root out of reach and the Docker daemon too.  On
another host that asks no root for such a lab, the effective uid is the account's and root may
still be in reserve.  One scenario also has the lab try the other doors to that daemon: a
session with the group of the daemon (`sg`), a unit of the user manager of the account.

Not a test file: `tests/test_podman_lifecycle.py` and `tests/test_kvm_lifecycle.py` import it
once they know they run (as root, on a host of their engine), and give each scenario below what
is their own: how a project is stopped and what their engine still has (`Host`).
"""
import datetime
import json
import os
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from SRE import params
from SRE.utils_privileges import root_only_at_entry
from test_docker_lifecycle import (OUTSIDE_THE_LAB_DIRECTORY, SRE_PY, STUDENT, _lab_hash, _project_dirs, _sre,
                                   _sre_user, _user_public_dir, a_student_can_restore)

#: read when the tests are collected: the fixture of conftest.py gives every test the Kathara engine
ROOT_ONLY_AT_ENTRY = root_only_at_entry()
#: the group the commands work with on this host (the same way)
ACCOUNT_GID = params.host_account_gid()

# where the code of a lab runs, by command
OF_ANY_COMMAND = {'import', 'scheme'}       # of a project: `exec`, `connect`
# ... and the script the lab names (`adjust_parameters`): when a project starts or is restored,
# and in no other command (`_told()` checks both ways)
OF_ITS_SCRIPT = 'adjust'
OF_A_START = {'import', 'adjust', 'generate', 'scheme', 'initial'}
OF_A_STATE = {'import', 'scheme', 'broken'}
OF_AN_EVALUATION = {'import', 'scheme', 'grade'}
OF_A_HINT = {'import', 'scheme', 'grade'}   # `hint` runs grade() to know the questions of the lab
OF_A_SAVE = {'import', 'scheme', 'save'}
OF_A_RESTORE = {'import', 'adjust', 'scheme', 'restore'}

A_STUDENT = 54321       # a uid and a gid of the host that are neither root's, the account's nor a machine's
FAILURE = 'deliberate failure of the lab at '

LAB = '''
import json
import os
import socket
import subprocess
import time
from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state
from SRE.params import sre_docker_image

title = "lifecycle test (who runs the code of the lab)"
allow_save_restore = True
allow_user_states = True
shared_path = True
delay_between_self_grade = 2
adjust_parameters = @SCRIPT@
@ENGINES@
TRACE = @TRACE@
DOCKER, DOCKER_GROUP = @DOCKER@


def _docker_answers():
    """Whether this process can ask the Docker daemon of the host."""
    asked = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        asked.connect(DOCKER)
        return True
    except OSError:
        return False
    finally:
        asked.close()


def _other_ways():
    """Whether the account reaches that daemon by another door (None: the door is not there)."""
    ways = {}
    try:        # a session with the group of the daemon: for a member, without a password
        ways['sg'] = subprocess.run(['sg', DOCKER_GROUP, '-c', 'test -w ' + DOCKER], stdin=subprocess.DEVNULL,
                                    capture_output=True, start_new_session=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        ways['sg'] = None
    runtime = '/run/user/%d' % os.getuid()
    try:        # a unit of its user manager: with the groups that manager started with
        said = subprocess.run(['systemd-run', '--user', '--quiet', '--collect', '--wait', '--pipe', 'sh', '-c',
                               'test -w "$1"; echo "ran $?"', 'sh', DOCKER], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60,
                              env=dict(os.environ, XDG_RUNTIME_DIR=runtime,
                                       DBUS_SESSION_BUS_ADDRESS='unix:path=' + runtime + '/bus')).stdout.split()
        ways['unit'] = {'0': True, '1': False}.get(said[1]) if said[:1] == ['ran'] and len(said) == 2 else None
    except (OSError, subprocess.SubprocessError):
        ways['unit'] = None
    return ways


def _who(point):
    """A line of the trace: who the process is at *point*, whether it can take root back, and
    whether the Docker daemon of the host answers it."""
    uids, gids = os.getresuid(), os.getresgid()
    try:
        os.seteuid(0)
        root_again = True
        os.seteuid(uids[1])
    except OSError:
        root_again = False
    mask = os.umask(0)      # whoever writes first, the next one may be another
    try:
        fd = os.open(TRACE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o666)
    finally:
        os.umask(mask)
    with os.fdopen(fd, 'w') as f:
        line = {'point': point, 'pid': os.getpid(), 'parent': os.getppid(), 'uids': uids, 'gids': gids,
                'groups': sorted(os.getgroups()), 'root_again': root_again, 'docker': _docker_answers()}
        if os.path.exists(TRACE + '.other-ways'):       # a test wants the other doors tried
            line['ways'] = _other_ways()
        f.write(json.dumps(line) + '\\n')
    if os.path.exists(TRACE + '.wait-at-' + point):     # a test wants to find the process here
        time.sleep(120)
    if os.path.exists(TRACE + '.fail-at-' + point):
        raise RuntimeError('@FAILURE@' + point)


_who('import')


@dataclass(slots=True)
class Data(Data0):
    value: int = 0

    @classmethod
    def generate(cls):
        _who('generate')
        return cls(value=1)


class NetScheme(NetScheme0):
    _machine_specs = {
        'srv': @SRV@,
        'client': {},
    }
    _topology = {'lan': ['srv', 'client']}

    def __init__(self, *args, **kwargs):
        _who('scheme')
        super().__init__(*args, **kwargs)

    @sre_state()
    def initial(self):
        _who('initial')
        self.cmd('client', 'echo from-initial > /root/from_initial')

    @sre_state(user_allowed=True)
    def broken(self):
        _who('broken')
        self.cmd('client', 'echo broken > /root/state')

    @sre_state()
    def save(self):
        _who('save')
        self.cmd('client', 'echo saved > /root/save_hook')

    @sre_state()
    def restore(self):
        _who('restore')
        self.cmd('client', 'echo restored > /root/restore_hook')


class Grade(Grade0):
    def grade(self):
        _who('grade')
        super().grade()
        self.add_grade_element(title='not_root', grade=int(0 not in os.getresuid()), max_grade=1)
        self.add_grade_element(title='effective', grade=int(os.geteuid() != 0), max_grade=1)
'''
# the script the lab names: it tells who runs it, as the lab does, and sets one attribute (to
# the value the lab gives it), so that the project keeps a record of its answer
SCRIPT_NAME = 'who_adjusts.py'
ADJUSTED = {'delay_between_self_grade': 2}
SCRIPT = '''
def adjust_parameters(context):
    context.module._who('adjust')
    return @ADJUSTED@
'''
# a systemd machine (privileged) next to a plain one: what an engine that needs root keeps root for
SYSTEMD_MACHINE = '{"privileged": True, "entrypoint": "/sbin/init", "image": sre_docker_image("init13")}'
IMPORTED = "\n_who('import')\n"
assert all(LAB.count(mark) == 1 for mark in ('@TRACE@', '@DOCKER@', '@ENGINES@', '@SRV@', '@FAILURE@', '@SCRIPT@',
                                             IMPORTED))
assert LAB.count("_who('") == 8 and LAB.index('@SCRIPT@') < LAB.index(IMPORTED)


class Trace:
    """The lab and its trace file, in a directory the sre account writes in (the code of the
    lab runs as that account, with the group of the commands)."""

    def __init__(self, labs_dir: Path, engines: tuple = ()):
        self.directory = labs_dir / 'who-runs'
        self.directory.mkdir(exist_ok=True)
        self.directory.chmod(0o777)
        self.path = self.directory / 'trace'
        self.lab = labs_dir / 'who_runs_at_each_point.py'
        self.script = labs_dir / SCRIPT_NAME        # named by the lab, relative to its directory
        self.text = LAB.replace('@TRACE@', repr(str(self.path))).replace('@FAILURE@', FAILURE).replace(
            '@SCRIPT@', repr(SCRIPT_NAME)).replace(
            '@DOCKER@', repr((params.docker_socket_path, params.docker_group))).replace(
            '@ENGINES@', f'container_engines = {tuple(engines)!r}' if engines else '').replace(
            '@SRV@', SYSTEMD_MACHINE if params.allow_privileged_machines else '{}')
        self.reset()

    def reset(self):
        """The lab as it is written, nothing asked of it, an empty trace."""
        self.lab.write_text(self.text)
        self.lab.chmod(0o644)
        self.script.write_text(SCRIPT.replace('@ADJUSTED@', repr(ADJUSTED)))
        self.script.chmod(0o644)
        for mark in self.directory.glob('trace*'):
            mark.unlink()

    def lines(self) -> list:
        """What the lab wrote since the last call."""
        try:
            text = self.path.read_text()
        except FileNotFoundError:
            return []
        self.path.unlink()
        return [json.loads(line) for line in text.splitlines()]

    def wait_at(self, point: str):
        """From now on the code of the lab sleeps when it reaches *point*."""
        Path(f'{self.path}.wait-at-{point}').touch()

    def fail_at(self, point: str):
        """From now on the code of the lab raises when it reaches *point*."""
        Path(f'{self.path}.fail-at-{point}').touch()

    def try_the_other_ways(self):
        """From now on the code of the lab also tries the other doors to the Docker daemon."""
        Path(f'{self.path}.other-ways').touch()

    def nothing_asked(self):
        for mark in self.directory.glob('trace.*'):
            mark.unlink()

    def no_longer_loads(self):
        """The file of the lab raises when it is imported (after it said who imports it)."""
        self.lab.write_text(self.text.split(IMPORTED)[0] + IMPORTED + "raise RuntimeError('this lab no longer loads')\n")

    def reached(self, point: str, timeout: float) -> dict:
        """The line of the process that reached *point* (it sleeps there: `wait_at`)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                lines = [json.loads(line) for line in self.path.read_text().splitlines()]
            except (FileNotFoundError, ValueError):     # not there yet, or a line being written
                lines = []
            for line in lines:
                if line['point'] == point:
                    return line
            time.sleep(0.2)
        raise AssertionError(f"the code of the lab never reached {point!r}")


class Host:
    """What a lifecycle file gives the scenarios: the registry of the projects of its test
    (`projects` fixture), how it stops a project and checks nothing of it is left
    (``stop(running_lab_name, lab_hash)``), and what its engine has (``left()``, compared before
    and after a command that must leave nothing)."""

    def __init__(self, projects: list, stop, left, start_timeout: int = 600):
        self.projects, self.stop, self.left, self.start_timeout = projects, stop, left, start_timeout

    def _new_project(self, before: set) -> tuple:
        new = _project_dirs() - before
        assert len(new) == 1, f"expected exactly one new project, got {new}"
        running_lab_name = new.pop()
        self.projects.append((running_lab_name, _lab_hash(running_lab_name)))
        return self.projects[-1]

    def start(self, lab_path) -> tuple:
        before = _project_dirs()
        r = _sre('start', '-p', str(lab_path), timeout=self.start_timeout)
        assert r.returncode == 0, f"sre start failed:\n{r.stderr[-3000:]}"
        return self._new_project(before)

    def restore(self, save_file, student: bool = False) -> tuple:
        before = _project_dirs()
        if student:
            with open(save_file, 'rb') as f:
                r = _sre_user('restore', params.save_stdio_arg, stdin=f, timeout=self.start_timeout)
        else:
            r = _sre('restore', str(save_file), timeout=self.start_timeout)
        assert r.returncode == 0, f"sre restore failed:\n{r.stderr[-3000:]}"
        return self._new_project(before)

    def everything(self) -> tuple:
        """What a command that fails must leave as it found it."""
        return (self.left(), sorted(_project_dirs()), sorted(os.listdir(params.sre_user_public_dir)),
                sorted(os.listdir(params.save_tmp_dir)) if os.path.isdir(params.save_tmp_dir) else [])


def the_account() -> dict:
    """What every line says once root was given up for good: the account, its own group and no
    other, no way back to root, and a Docker daemon of the host that does not answer."""
    return {'uids': [params.sre_uid] * 3, 'gids': [ACCOUNT_GID] * 3, 'groups': [], 'root_again': False,
            'docker': False}


def assert_run_by_the_account(lines: list, points: set, command: str):
    """The code of the lab ran at *points* (at least), and nowhere as root.  Where root is given
    up before the code of a lab: nowhere in a process that is root in any way, has a group of
    root, or can take root back."""
    assert {line['point'] for line in lines} >= points, (command, sorted({line['point'] for line in lines}))
    for line in lines:
        if ROOT_ONLY_AT_ENTRY:
            assert {key: line[key] for key in the_account()} == the_account(), (command, line)
        else:
            assert line['uids'][1] == params.sre_uid, (command, line)


def gone(pid: int, timeout: float = 10) -> bool:
    """Whether the process *pid* ends within *timeout* seconds (a zombie has ended)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _state_of(pid) in (None, 'Z'):
            return True
        time.sleep(0.1)
    return False


def _state_of(pid) -> str | None:
    try:
        return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[0]
    except (OSError, IndexError):
        return None


def commands_left(timeout: float = 3) -> list:
    """The processes still running the `sre` of these tests once its commands have returned
    (one killed with its command is given *timeout* seconds to go)."""
    program = os.fsencode(str(SRE_PY))
    deadline = time.monotonic() + timeout
    while True:
        left = []
        for entry in Path('/proc').iterdir():
            if not entry.name.isdigit() or int(entry.name) == os.getpid():
                continue
            try:
                words = (entry / 'cmdline').read_bytes().split(b'\0')
            except OSError:
                continue
            if program in words and _state_of(entry.name) not in (None, 'Z'):
                left.append((int(entry.name), b' '.join(words).decode('utf-8', 'replace')[:160]))
        if not left or time.monotonic() >= deadline:
            return left
        time.sleep(0.2)


def _told(trace: Trace, points: set, command: str) -> list:
    """What the lab wrote during *command*: run by the account at *points*, and no process of
    the command left."""
    lines = trace.lines()
    assert_run_by_the_account(lines, points, command)
    # the script of the lab: when a project starts or is restored, and in no other command
    ran = sum(line['point'] == OF_ITS_SCRIPT for line in lines)
    assert ran == (OF_ITS_SCRIPT in points), (command, f"the script of the lab ran {ran} time(s)")
    assert commands_left() == [], command
    return lines


def _the_record_of(trace: Trace, running_lab_name: str):
    """What the project keeps of the answer of the script: a file of the account, closed to the
    others, with the attributes and the script that answered."""
    kept = Path(params.adjusted_parameters_filename(running_lab_name))
    status = kept.lstat()
    assert stat.S_ISREG(status.st_mode) and stat.S_IMODE(status.st_mode) == 0o600, oct(status.st_mode)
    assert status.st_uid == params.sre_uid, f"{kept} belongs to the uid {status.st_uid}"
    assert json.loads(kept.read_text()) == {params.adjusted_attributes_keyword: ADJUSTED,
                                            params.adjusted_script_keyword: os.path.realpath(trace.script)}


def _stopped(host: Host, trace: Trace, running_lab_name: str, lab_hash: str):
    """`sre stop`, which no longer runs any code of the lab where root is given up before it."""
    host.stop(running_lab_name, lab_hash)
    lines = trace.lines()
    if ROOT_ONLY_AT_ENTRY:
        assert lines == [], f"sre stop ran code of the lab: {lines}"


def _save_as_a_student(running_lab_name: str, save_file: Path):
    """The student path of a save: the file on the standard output."""
    env = dict(os.environ, LOGNAME='root', SUDO_USER=STUDENT, USER_USERNAME=STUDENT)
    env.pop('SUDO_COMMAND', None)
    with open(save_file, 'wb') as out:
        r = subprocess.run([sys.executable, '-W', 'ignore', str(SRE_PY), '--user', 'save', running_lab_name],
                           stdout=out, stderr=subprocess.PIPE, env=env, timeout=600)
    assert r.returncode == 0, r.stderr.decode()[-3000:]
    assert save_file.read_bytes().startswith(params.save_file_magic)


# ---------------------------------------------------------------------------
# The scenarios
# ---------------------------------------------------------------------------

def _the_recordings_saved(trace: Trace, running_lab_name: str):
    """The evaluations of an exam of the web site (`sre eval --save-records`, for the web agent
    alone): the file of the lab is read once more to save the recordings, by the account, also
    when the lab fails its evaluation."""
    records = Path(params.records_dir(running_lab_name))
    records.mkdir(mode=0o700)
    (records / 'client_20261217090000.cast').write_text('{"version": 2}\n')
    for path in (records, *records.iterdir()):
        os.chown(path, params.sre_uid, ACCOUNT_GID)
    web = {params.sre_origin_env_variable: params.origin_web}

    def saved() -> set:
        found = set()
        for entry in params.archive_dirs:
            where = params.split_archive_dir(entry)       # one level down per suffix (a day, the project)
            levels = '*/' * (where.by_day + where.by_project)
            found.update(Path(where.directory).glob(levels + f'*__{running_lab_name}__records.tar.gz'))
        return found

    try:
        r = _sre_user('eval', '--save-records', 'now', running_lab_name)
        assert r.returncode == 1 and 'not allowed in user mode' in r.stderr and not saved(), r.stderr[-3000:]
        assert trace.lines() == [], 'the refused evaluation ran code of the lab'
        r = _sre_user('eval', '--save-records', 'now', running_lab_name, extra_env=web)
        assert r.returncode == 0, r.stderr[-3000:]
        _told(trace, OF_AN_EVALUATION, 'eval --save-records')
        first = saved()
        assert first and {path.stat().st_uid for path in first} == {params.sre_uid}
        time.sleep(1.1)                                 # (the date in the names is in seconds)
        trace.fail_at('grade')
        r = _sre_user('eval', '--save-records', 'now', running_lab_name, extra_env=web)
        assert r.returncode != 0 and FAILURE in r.stderr, r.stderr[-3000:]
        _told(trace, OF_AN_EVALUATION, 'eval --save-records of a lab that fails')
        assert len(saved()) == len(first) and not saved() & first
    finally:
        trace.nothing_asked()
        for path in saved():
            path.unlink()


def the_commands_of_a_project(host: Host, trace: Trace, tmp_path: Path):
    """Every command that runs code of the lab on a project, as root and through the student
    path: the lab is run by the account at each of its points."""
    running_lab_name, lab_hash = host.start(trace.lab)
    _told(trace, OF_A_START, 'start')
    _the_record_of(trace, running_lab_name)
    for who, sre in (('root', _sre), ('a student', _sre_user)):
        r = sre('state', running_lab_name, 'broken')
        assert r.returncode == 0, r.stderr[-3000:]
        _told(trace, OF_A_STATE, f'state ({who})')
        # a hint: this lab has no question, the command says so once the code of the lab has
        # told it its questions
        r = sre('hint', running_lab_name, 'no-such-question', '1')
        assert r.returncode == 1 and "no question 'no-such-question' in this project" in r.stderr, r.stderr[-3000:]
        _told(trace, OF_A_HINT, f'hint ({who})')
    # the hints the student took in another project of the lab, given to this one (what the web
    # agent runs for the portal, as root): the code of the lab tells its questions, as for a hint
    r = _sre('transfer-hints', running_lab_name, input=json.dumps({'hints': []}))
    assert r.returncode == 0 and json.loads(r.stdout) == {'added': 0}, r.stderr[-3000:]
    _told(trace, OF_A_HINT, 'transfer-hints')

    r = _sre('eval', running_lab_name)
    assert r.returncode == 0, r.stderr[-3000:]
    assert {g['title']: g['grade'] for g in json.loads(r.stdout)['grades']} == {'not_root': 1, 'effective': 1}
    _told(trace, OF_AN_EVALUATION, 'eval (root)')
    # a self-evaluation.  Where root is given up before the lab is imported, with the cooldown
    # file of the project left by a time when root wrote it: the evaluation, which is the
    # account when it writes that file, needs it repaired first
    cooldown = Path(params.self_grade_timestamp_file(
        lab_name=params.get_lab_name_from_running_lab_name(running_lab_name),
        username=params.get_username_from_running_lab_name(running_lab_name)))
    cooldown.unlink(missing_ok=True)
    if ROOT_ONLY_AT_ENTRY:
        cooldown.parent.mkdir(parents=True, exist_ok=True)
        cooldown.write_text('')
        assert cooldown.stat().st_uid == 0
    r = _sre_user('eval', '--auto-eval', running_lab_name)
    assert r.returncode == 0 and json.loads(r.stdout)['grades'] is not None, (r.stdout[-1000:], r.stderr[-3000:])
    _told(trace, OF_AN_EVALUATION, 'eval (a student)')
    assert cooldown.stat().st_uid == params.sre_uid and cooldown.parent.stat().st_uid == params.sre_uid
    _the_recordings_saved(trace, running_lab_name)
    if _project_dirs() == {running_lab_name}:       # it evaluates every project of the host
        r = _sre('eval-all', '--no-display-grades')
        assert r.returncode == 0 and 'Traceback' not in r.stderr, r.stderr[-3000:]
        _told(trace, OF_AN_EVALUATION, 'eval-all')

    r = _sre('save', running_lab_name, '-o', str(tmp_path / 'root.sre'))
    assert r.returncode == 0, r.stderr[-3000:]
    _told(trace, OF_A_SAVE, 'save (root)')
    _save_as_a_student(running_lab_name, tmp_path / 'student.sre')
    _told(trace, OF_A_SAVE, 'save (a student)')

    for who, save_file in (('root', 'root.sre'), ('a student', 'student.sre')):
        if who != 'root' and not a_student_can_restore(running_lab_name):
            # the lab of the test is outside the lab directory (a read-only tree): a student
            # cannot restore it, and the refusal comes before any code of the lab
            before = host.everything()
            with open(tmp_path / save_file, 'rb') as f:
                r = _sre_user('restore', params.save_stdio_arg, stdin=f, timeout=host.start_timeout)
            assert r.returncode == 1 and OUTSIDE_THE_LAB_DIRECTORY in r.stderr, r.stderr[-3000:]
            assert host.everything() == before
            assert trace.lines() == [], 'the refused restore ran code of the lab'
            assert commands_left() == [], 'restore refused (a student)'
            continue
        restored, restored_hash = host.restore(tmp_path / save_file, student=who != 'root')
        _told(trace, OF_A_RESTORE, f'restore ({who})')
        _the_record_of(trace, restored)         # the script ran again: the new project has its own
        r = _sre('exec', restored, 'client', 'cat', '/root/save_hook', '/root/restore_hook')
        assert (r.returncode, r.stdout.split()) == (0, ['saved', 'restored']), r.stderr[-2000:]
        _told(trace, OF_ANY_COMMAND, f'exec in the project restored by {who}')
        _stopped(host, trace, restored, restored_hash)
    _stopped(host, trace, running_lab_name, lab_hash)


def no_other_way_to_the_docker_daemon(host: Host, trace: Trace, user_manager: bool):
    """Who asks the Docker daemon of the host is root there.  Where root is given up before the
    code of a lab, that code reaches the daemon by no door: not with the ids of its process
    (every scenario checks it), not through a session with the group of the daemon, not
    through a unit of the user manager of the account (*user_manager*: the engine has one, the
    door is there and must be shut).  The set-up of the engine is what shuts the last two: the
    account leaves the group, and its user manager is started again without it."""
    if not ROOT_ONLY_AT_ENTRY:
        pytest.skip("this host keeps root while the code of a lab runs: the account reaches the daemon by design")
    if not os.path.exists(params.docker_socket_path):
        pytest.skip(f"no Docker daemon on this host ({params.docker_socket_path})")
    trace.try_the_other_ways()
    running_lab_name, lab_hash = host.start(trace.lab)
    lines = _told(trace, OF_A_START, 'start')
    for who, sre in (('root', _sre), ('a student', _sre_user)):
        r = sre('state', running_lab_name, 'broken')
        assert r.returncode == 0, r.stderr[-3000:]
        lines += _told(trace, OF_A_STATE, f'state ({who})')
    r = _sre('eval', running_lab_name)
    assert r.returncode == 0, r.stderr[-3000:]
    lines += _told(trace, OF_AN_EVALUATION, 'eval')
    trace.nothing_asked()
    _stopped(host, trace, running_lab_name, lab_hash)
    assert len(lines) >= 10 and all('ways' in line for line in lines)
    for line in lines:
        assert line['ways']['sg'] is not True, f"sg {params.docker_group} opens the Docker daemon to the account: {line}"
        assert line['ways']['unit'] is not True, f"a unit of the user manager of the account reaches the Docker daemon: {line}"
        if user_manager:
            assert line['ways']['unit'] is False, f"no unit of the user manager could be run: {line}"


def the_commands_of_an_exam(host: Host, trace: Trace):
    """The exam commands that start and evaluate projects (`pre-start-exam`, `eval-exam`,
    `end-exam`): the lab is run by the account there as well."""
    if _project_dirs():
        pytest.skip("sre pre-start-exam would stop projects that are not the test's")
    exam = Path(params.sre_pub_dir) / params.exam_json_name
    now = datetime.datetime.now()
    r = _sre('set-exam', '--labs', str(trace.lab),
             '--start-after', (now - datetime.timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M'),
             '--end-before', (now + datetime.timedelta(hours=2)).strftime('%Y-%m-%dT%H:%M'))
    assert r.returncode == 0, r.stderr[-3000:]
    try:
        r = _sre('pre-start-exam', timeout=host.start_timeout)
        assert r.returncode == 0, r.stderr[-3000:]
        running_lab_name, lab_hash = host._new_project(set())
        _told(trace, OF_A_START, 'pre-start-exam')
        _the_record_of(trace, running_lab_name)
        for command in ('start-exam', 'eval-exam', 'end-exam'):
            r = _sre(command)
            assert r.returncode == 0 and 'Traceback' not in r.stderr, (command, r.stderr[-3000:])
            _told(trace, set() if command == 'start-exam' else OF_AN_EVALUATION, command)
    finally:
        exam.unlink(missing_ok=True)    # not `sre del-exam`: it wipes the host
    _stopped(host, trace, running_lab_name, lab_hash)


def a_project_whose_lab_no_longer_loads(host: Host, trace: Trace):
    """`sre stop` runs nothing of the lab where root is given up before its code: a project is
    stopped whatever became of its lab file."""
    if not ROOT_ONLY_AT_ENTRY:
        pytest.skip("sre stop imports the lab on this host (root is not given up before the code of a lab)")
    running_lab_name, lab_hash = host.start(trace.lab)
    trace.lines()
    trace.no_longer_loads()
    r = _sre('eval', running_lab_name)
    assert r.returncode != 0 and 'this lab no longer loads' in r.stderr, r.stderr[-3000:]
    assert_run_by_the_account(trace.lines(), {'import'}, 'eval of a lab that no longer loads')
    _stopped(host, trace, running_lab_name, lab_hash)


def what_a_student_left_in_shared(host: Host, trace: Trace, tmp_path: Path):
    """`sre stop` removes the public directory of a project with what a student left in its
    `shared/`: closed directories that are not empty, and links, which are removed and never
    followed."""
    running_lab_name, lab_hash = host.start(trace.lab)
    trace.lines()
    public = _user_public_dir(running_lab_name)
    shared = public / params.shared_dir_name
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'kept').write_text('not of the project\n')
    left = shared / 'of-a-student'
    (left / 'deep').mkdir(parents=True)
    (left / 'deep' / 'file').write_text('x\n')
    (left / 'to-a-directory').symlink_to(outside)
    (left / 'to-a-file').symlink_to(outside / 'kept')
    (shared / 'link').symlink_to(outside)
    for path in (left / 'deep' / 'file', left / 'to-a-directory', left / 'to-a-file', left / 'deep', left,
                 shared / 'link'):
        os.chown(path, A_STUDENT, A_STUDENT, follow_symlinks=False)
    (left / 'deep').chmod(0o700)
    left.chmod(0)
    _stopped(host, trace, running_lab_name, lab_hash)
    assert not public.exists(), "the public directory of the project was left"
    assert sorted(p.name for p in outside.iterdir()) == ['kept'] and outside.stat().st_uid == 0
    assert (outside / 'kept').read_text() == 'not of the project\n'


def a_restore_that_fails(host: Host, trace: Trace, tmp_path: Path, point: str):
    """The lab fails at *point* of a restore (`adjust`: its script, which runs again for the new
    project, before anything is made; `scheme`: the directories of the new project are made and
    the files copied; `restore`: its machines run): nothing of the new project is left, neither
    what the lab part made nor what the command made as root."""
    running_lab_name, lab_hash = host.start(trace.lab)
    r = _sre('save', running_lab_name, '-o', str(tmp_path / 'p.sre'))
    assert r.returncode == 0, r.stderr[-3000:]
    trace.lines()
    before = host.everything()
    trace.fail_at(point)
    try:
        r = _sre('restore', str(tmp_path / 'p.sre'), timeout=host.start_timeout)
    finally:
        trace.nothing_asked()
    assert r.returncode != 0 and FAILURE + point in r.stderr, r.stderr[-3000:]
    assert host.everything() == before
    _told(trace, {'import', 'adjust'} if point == OF_ITS_SCRIPT else {'import', 'adjust', 'scheme'},
          f'restore failing at {point}')
    r = _sre('exec', running_lab_name, 'client', 'cat', '/root/from_initial')
    assert (r.returncode, r.stdout.strip()) == (0, 'from-initial'), "the saved project goes on"
    _told(trace, OF_ANY_COMMAND, 'exec')
    _stopped(host, trace, running_lab_name, lab_hash)


def a_start_whose_script_fails(host: Host, trace: Trace):
    """The script of the lab raises when a project starts: no project starts with parameters
    nobody chose.  The start is refused with the script and its fault, nothing of a project is
    left, and the script, like the lab file before it, was run by the account."""
    before = host.everything()
    trace.fail_at(OF_ITS_SCRIPT)
    try:
        r = _sre('start', '-p', str(trace.lab), timeout=host.start_timeout)
    finally:
        trace.nothing_asked()
    assert r.returncode != 0 and FAILURE + OF_ITS_SCRIPT in r.stderr, r.stderr[-3000:]
    assert f'{params.adjust_parameters_attribute}: ' in r.stderr and SCRIPT_NAME in r.stderr, r.stderr[-3000:]
    assert 'Traceback' not in r.stderr, r.stderr[-3000:]
    assert host.everything() == before
    lines = _told(trace, {'import', OF_ITS_SCRIPT}, 'start refused by the script of the lab')
    assert {line['point'] for line in lines} == {'import', OF_ITS_SCRIPT}


def a_save_whose_command_is_killed(host: Host, trace: Trace, tmp_path: Path):
    """The command of a save is killed while the lab runs its `save` hook: where the lab runs in
    a process of its own, that process does not outlive its command.  The project goes on."""
    running_lab_name, lab_hash = host.start(trace.lab)
    trace.lines()
    trace.wait_at('save')
    temporary = Path(params.save_tmp_dir)
    there = set(temporary.iterdir()) if temporary.is_dir() else set()
    command = subprocess.Popen([sys.executable, '-W', 'ignore', str(SRE_PY), 'save', running_lab_name,
                                '-o', str(tmp_path / 'p.sre')], env=dict(os.environ, LOGNAME='root'),
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        line = trace.reached('save', 120)
        if ROOT_ONLY_AT_ENTRY:
            assert line['parent'] == command.pid and line['pid'] != command.pid, \
                f"the code of the lab does not run in a child of the command {command.pid}: {line}"
        command.kill()
        command.wait(timeout=30)
        assert gone(line['pid']), "the process that runs the code of the lab outlived its command"
    finally:
        trace.nothing_asked()
        if command.poll() is None:
            command.kill()
            command.wait(timeout=30)
        # a killed command removes nothing: its temporary directory, and nothing else, is left
        left = (set(temporary.iterdir()) if temporary.is_dir() else set()) - there
        for directory in left:
            shutil.rmtree(directory)
    assert [directory.name[:5] for directory in left] == ['save-'], left
    assert commands_left() == []
    assert_run_by_the_account(trace.lines(), OF_A_SAVE, 'save, killed')
    r = _sre('eval', running_lab_name)
    assert r.returncode == 0, r.stderr[-3000:]
    _told(trace, OF_AN_EVALUATION, 'eval after a killed save')
    _stopped(host, trace, running_lab_name, lab_hash)
