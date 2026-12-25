"""
`sre eval-exam` and `sre end-exam` of a student evaluate the projects of that student.

The GUI of each student runs `eval-exam` once per interval of the exam and `end-exam` at its end;
both commands evaluated every project of the host, whoever ran them, as often as they were
called: a student who typed `sre-wrapper eval-exam` in a loop had the projects of everybody
evaluated without end, each time an archive and the load of the tests in the machines of the
others (finding C5 of the security review of 2026-12-24).  In user mode both now act on the
projects the caller may use (their own, those of root and of the sre user), and `eval-exam` leaves
alone a project whose last evaluation of the exam began less than half the interval ago; a
privileged caller evaluates everything, whenever it asks.

The real commands, with the evaluation itself recorded; nothing is deployed.
"""
import errno
import fcntl
import json
import os
import stat
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from SRE import params
from SRE.command import end_exam, eval_exam

EXAM_LAB_NAME = 'sre@dhcp.py'
OTHER_LAB_NAME = 'sre@other.py'
DEFAULT_GAP = params.default_eval_interval_during_exams // 2


class Host:
    def __init__(self, pub: Path):
        self.pub = pub
        self.path = pub / params.exam_json_name
        self.projects = Path(params.sre_projects_dir)
        self.evaluated, self.records = [], []
        self._count = 0

    def exam(self, **keys):
        self.path.write_text(json.dumps({params.exam_labs: [['sre/dhcp.py', None]], **keys}))

    def project(self, owner, lab_name=EXAM_LAB_NAME) -> str:
        self._count += 1
        name = f'202601010000{self._count:02d}@@@{lab_name}@@@{owner}'
        directory = self.projects / name
        (directory / params.private_dir_name).mkdir(parents=True)
        (directory / params.info_json_name).write_text(json.dumps({'lab_name': lab_name, 'lab_hash': 'h'}))
        return name

    def stamp(self, name) -> Path:
        return Path(params.exam_eval_stamp_filename(name))

    def age(self, name, seconds: float):
        """The last evaluation of the exam on *name* began *seconds* ago."""
        then = time.time() - seconds
        os.utime(self.stamp(name), (then, then))


@pytest.fixture
def host(tmp_pub_dir, monkeypatch):
    h = Host(Path(params.sre_pub_dir))
    h.pub.mkdir(parents=True, exist_ok=True)
    h.projects.mkdir(parents=True, exist_ok=True)
    for module in (eval_exam, end_exam):
        monkeypatch.setattr(module, 'evaluations_without_root', lambda names: list(names))
        monkeypatch.setattr(module, 'evaluation_groups', lambda names: [list(names)] if names else [])
        monkeypatch.setattr(module, 'do_eval', lambda name, display: h.evaluated.append(name))
        monkeypatch.setattr(module, 'save_exam_records_for_project',
                            lambda name, force=False: h.records.append((name, force)))
    return h


@pytest.fixture
def student(mock_sre_args, monkeypatch):
    mock_sre_args.user = True
    monkeypatch.setattr(params.SRE, 'username', 'alice')


def over() -> dict:
    """The times of an exam that is over (`end-exam` is refused to a student before)."""
    return {params.exam_started_at: (datetime.now() - timedelta(minutes=61)).isoformat(),
            params.exam_duration: 60}


COMMANDS = [(eval_exam.action_eval_exam, False), (end_exam.action_end_exam, True)]


class TestWhoseProjects:
    @pytest.mark.parametrize('command, at_once', COMMANDS)
    def test_a_student_evaluates_what_they_may_use(self, host, student, command, at_once):
        host.exam(**over())
        mine = [host.project('alice'), host.project('alice', OTHER_LAB_NAME), host.project('root'),
                host.project(params.sre_user)]
        host.project('bob')
        host.project('alice2')
        host.project('carol', OTHER_LAB_NAME)
        command()
        assert sorted(host.evaluated) == sorted(mine)
        assert sorted(host.records) == sorted((project, at_once) for project in mine)

    @pytest.mark.parametrize('command, at_once', COMMANDS)
    def test_a_student_without_project_evaluates_nothing(self, host, student, command, at_once):
        host.exam(**over())
        host.project('bob')
        command()
        assert host.evaluated == [] and host.records == []

    @pytest.mark.parametrize('command, at_once', COMMANDS)
    def test_a_privileged_caller_evaluates_everything(self, host, command, at_once):
        host.exam()
        projects = [host.project('alice'), host.project('bob'), host.project('root')]
        command()
        assert sorted(host.evaluated) == sorted(projects)

    @pytest.mark.parametrize('command, at_once', COMMANDS)
    def test_a_host_that_does_not_tell_the_owners_apart(self, host, student, monkeypatch, command, at_once):
        monkeypatch.setattr(params, 'check_project_owner', False)
        host.exam(**over())
        projects = [host.project('alice'), host.project('bob')]
        command()
        assert sorted(host.evaluated) == sorted(projects)


class TestTheShortestGap:
    @pytest.mark.parametrize('interval, gap', [
        (60, 30), (120, 60), (10, 5), (3, 1), (2, 1), (1, 1), (61, 30),
        # no interval that can be read: the default one
        (0, DEFAULT_GAP), (-10, DEFAULT_GAP), ('60', DEFAULT_GAP), (None, DEFAULT_GAP), (True, DEFAULT_GAP),
        (2.5, DEFAULT_GAP), ([60], DEFAULT_GAP),
    ])
    def test_half_the_interval_of_the_exam(self, host, interval, gap):
        host.exam(**{params.exam_eval_interval: interval})
        assert eval_exam.shortest_gap(host.path) == gap

    @pytest.mark.parametrize('content', [None, '', '{"eval_interval": ', '[]', '"eval_interval"', '{}'])
    def test_a_file_that_gives_none(self, host, content):
        if content is not None:
            host.path.write_text(content)
        assert eval_exam.shortest_gap(host.path) == DEFAULT_GAP >= 1


class TestTheTurnOfAProject:
    def test_the_first_evaluation_then_not_before_the_gap(self, host):
        project = host.project('alice')
        now = time.time()
        assert eval_exam.takes_its_turn(project, 30, now) is True
        status = host.stamp(project).stat()
        assert stat.S_IMODE(status.st_mode) == 0o600 and status.st_size == 0 and status.st_mtime == pytest.approx(now)
        assert host.stamp(project).name == params.exam_eval_stamp_name
        assert eval_exam.takes_its_turn(project, 30, now) is False
        assert eval_exam.takes_its_turn(project, 30, now + 29.9) is False
        assert host.stamp(project).stat().st_mtime == pytest.approx(now)        # a refused call moves nothing
        assert eval_exam.takes_its_turn(project, 30, now + 30) is True
        assert host.stamp(project).stat().st_mtime == pytest.approx(now + 30)
        assert eval_exam.takes_its_turn(project, 30, now + 59.9) is False
        assert eval_exam.takes_its_turn(project, 30, now + 60) is True

    def test_the_clock_of_the_host_without_one(self, host):
        project = host.project('alice')
        assert eval_exam.takes_its_turn(project, 30) is True
        assert abs(host.stamp(project).stat().st_mtime - time.time()) < 5
        assert eval_exam.takes_its_turn(project, 30) is False
        host.age(project, 31)
        assert eval_exam.takes_its_turn(project, 30) is True
        assert abs(host.stamp(project).stat().st_mtime - time.time()) < 5

    def test_the_rhythm_of_the_gui_is_never_cut(self, host):
        """The GUI asks once per interval, each call a little late or early: none finds an
        evaluation less than half the interval behind it."""
        project = host.project('alice')
        now = time.time()
        for interval in (60, 10, 2):
            gap = max(1, interval // 2)
            for n in range(20):
                jitter = (0.4 if n % 2 else -0.4) if interval > 2 else 0
                assert eval_exam.takes_its_turn(project, gap, now + n * interval + jitter) is True
            now += 1000

    def test_a_stamp_of_the_future(self, host):
        """The clock of the host was set back: the stamp is no recent evaluation.  (Within the
        gap it is one: two calls of the same instant do not read the same clock.)"""
        project = host.project('alice')
        now = time.time()
        assert eval_exam.takes_its_turn(project, 30, now + 3600) is True
        assert eval_exam.takes_its_turn(project, 30, now) is True
        assert host.stamp(project).stat().st_mtime == pytest.approx(now)
        assert eval_exam.takes_its_turn(project, 30, now - 29) is False
        assert eval_exam.takes_its_turn(project, 30, now - 30) is True

    def test_each_project_has_its_turn(self, host):
        first, second = host.project('alice'), host.project('alice', OTHER_LAB_NAME)
        now = time.time()
        assert eval_exam.takes_its_turn(first, 30, now) is True
        assert eval_exam.takes_its_turn(second, 30, now + 1) is True
        assert eval_exam.takes_its_turn(first, 30, now + 2) is False

    @pytest.mark.parametrize('fresh', [True, False])
    def test_of_several_calls_at_once_one_evaluates(self, host, fresh):
        project = host.project('alice')
        if not fresh:
            assert eval_exam.takes_its_turn(project, 30) is True
            host.age(project, 100)
        barrier = threading.Barrier(16)
        answers = []

        def call():
            barrier.wait(10)
            answers.append(eval_exam.takes_its_turn(project, 30))

        threads = [threading.Thread(target=call) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        assert sorted(answers) == [False] * 15 + [True]

    def test_a_call_that_finds_another_one_at_the_stamp_leaves_it_the_turn(self, host):
        """Two calls of the same instant: the one that does not get the lock of the stamp
        evaluates nothing and moves nothing, also when the last evaluation is long past (the
        other call is what makes it recent)."""
        project = host.project('alice')
        assert eval_exam.takes_its_turn(project, 30) is True
        host.age(project, 100)
        then = host.stamp(project).stat().st_mtime
        other = os.open(host.stamp(project), os.O_RDWR)
        try:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            assert eval_exam.takes_its_turn(project, 30) is False
            assert host.stamp(project).stat().st_mtime == then
        finally:
            os.close(other)
        assert eval_exam.takes_its_turn(project, 30) is True

    def test_nor_a_stamp_that_cannot_be_locked_or_set(self, host, monkeypatch):
        """A file system without locks, a stamp whose time cannot be changed: the evaluation is
        run, each time."""
        project = host.project('alice')
        assert eval_exam.takes_its_turn(project, 30) is True
        host.age(project, 100)

        def refuse(*args, **kwargs):
            raise OSError(errno.ENOLCK, os.strerror(errno.ENOLCK))
        for module, name in ((eval_exam.fcntl, 'flock'), (eval_exam.os, 'utime')):
            with monkeypatch.context() as patch:
                patch.setattr(module, name, refuse)
                assert eval_exam.takes_its_turn(project, 30) is True, name
                assert eval_exam.takes_its_turn(project, 30) is True, name

    def test_a_stamp_that_cannot_be_used_never_prevents_an_evaluation(self, host, tmp_path):
        project = host.project('alice')
        stamp = host.stamp(project)
        # no private directory
        gone = host.project('alice', OTHER_LAB_NAME)
        host.stamp(gone).parent.rmdir()
        assert eval_exam.takes_its_turn(gone, 30) is True and eval_exam.takes_its_turn(gone, 30) is True
        # a link is not followed
        elsewhere = tmp_path / 'elsewhere'
        elsewhere.write_text('kept')
        then = time.time() - 5000
        os.utime(elsewhere, (then, then))
        stamp.symlink_to(elsewhere)
        assert eval_exam.takes_its_turn(project, 30) is True
        assert elsewhere.stat().st_mtime == pytest.approx(then) and elsewhere.read_text() == 'kept'
        stamp.unlink()
        # a directory, a fifo
        stamp.mkdir()
        assert eval_exam.takes_its_turn(project, 30) is True
        stamp.rmdir()
        os.mkfifo(stamp)
        started = time.monotonic()
        eval_exam.takes_its_turn(project, 30)           # whatever the answer: it does not wait
        assert time.monotonic() - started < 5


@pytest.mark.usefixtures('student')
class TestEvalExamOfAStudent:
    def test_a_loop_of_calls_is_one_evaluation(self, host, capsys):
        host.exam(**{params.exam_eval_interval: 60})
        mine = host.project('alice')
        for _ in range(25):
            eval_exam.action_eval_exam()            # quietly: no error, nothing said
        assert host.evaluated == [mine] and host.records == [(mine, False)]
        assert capsys.readouterr() == ('', '')

    def test_again_once_half_the_interval_has_passed(self, host):
        host.exam(**{params.exam_eval_interval: 60})
        mine = host.project('alice')
        eval_exam.action_eval_exam()
        host.age(mine, 29)
        eval_exam.action_eval_exam()
        assert host.evaluated == [mine]
        host.age(mine, 31)
        eval_exam.action_eval_exam()
        assert host.evaluated == [mine, mine]

    def test_the_interval_is_the_one_of_the_exam(self, host):
        host.exam(**{params.exam_eval_interval: 10})
        mine = host.project('alice')
        eval_exam.action_eval_exam()
        host.age(mine, 6)
        eval_exam.action_eval_exam()
        assert host.evaluated == [mine, mine]

    def test_an_exam_without_interval_has_the_default_one(self, host):
        host.exam()
        mine = host.project('alice')
        eval_exam.action_eval_exam()
        host.age(mine, DEFAULT_GAP - 2)
        eval_exam.action_eval_exam()
        assert host.evaluated == [mine]
        host.age(mine, DEFAULT_GAP + 1)
        eval_exam.action_eval_exam()
        assert host.evaluated == [mine, mine]

    def test_a_project_started_since_is_evaluated(self, host):
        host.exam()
        first = host.project('alice')
        eval_exam.action_eval_exam()
        second = host.project('alice', OTHER_LAB_NAME)
        eval_exam.action_eval_exam()
        assert host.evaluated == [first, second]

    def test_no_exam(self, host, capsys):
        host.project('alice')
        with pytest.raises(SystemExit) as e:
            eval_exam.action_eval_exam()
        assert e.value.code == 1 and 'exam.json not found' in capsys.readouterr().err
        assert host.evaluated == []

    def test_the_end_of_the_exam_is_evaluated_whatever_came_before(self, host):
        """`end-exam` is the final evaluation: the evaluation of a second ago does not replace it."""
        host.exam(**over())
        mine = host.project('alice')
        eval_exam.action_eval_exam()
        end_exam.action_end_exam()
        assert host.evaluated == [mine, mine] and host.records == [(mine, False), (mine, True)]


class TestEvalExamOfAPrivilegedCaller:
    def test_every_call_evaluates(self, host):
        """root's `sre eval-exam`, as before: no gap, and no stamp of its own."""
        host.exam()
        projects = [host.project('alice'), host.project('bob')]
        for _ in range(3):
            eval_exam.action_eval_exam()
        assert sorted(host.evaluated) == sorted(projects * 3)
        assert not any(host.stamp(project).exists() for project in projects)

    def test_it_does_not_take_the_turn_of_the_student(self, host, mock_sre_args, monkeypatch):
        host.exam()
        mine = host.project('alice')
        eval_exam.action_eval_exam()
        mock_sre_args.user = True
        monkeypatch.setattr(params.SRE, 'username', 'alice')
        eval_exam.action_eval_exam()
        assert host.evaluated == [mine, mine]
