"""
`sre end-exam` typed by a student before the end of the exam.

The command records the end of the exam (``ended_at`` in exam.json) and runs the final evaluation.
The Qt GUI runs it once, when the exam is over; the command itself never looked at the time: a
student who typed `sre-wrapper end-exam` during the exam recorded its end, and the web agent of a
machine then took the final evaluation of the exam as done (the rest of finding C2 of the security
review of 2026-12-24).  In user mode it now refuses whenever the GUI would not run it
(``utils.exam_end_refusal``: the "ended" phase of ``MainWindow._compute_exam_phase``); a privileged
caller, and so the web agent closing a machine, is never refused.

Here: the rule on a table with a clock given to it, the real command (the evaluations recorded,
nothing deployed), and the mock wrapper of the exam series (`make exam-tests`, `make
web-exam-tests`), which holds the same rule so that a series fails when the GUI runs an `end-exam`
the real `sre` would refuse.  ``tests/test_gui_exam_commands.py`` holds the rule against the real
main window.
"""
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import mock_sre_wrapper
from SRE import params, utils
from SRE.command import end_exam

EXAM_LAB = 'sre/dhcp.py'
OTHER_LAB_NAME = 'sre@other.py'
MOCK_WRAPPER = Path(__file__).parent / 'mock_sre_wrapper.py'

NOW = datetime(2026, 3, 10, 14, 0, 0)
DEFAULT = params.default_exam_duration

OVER = ''
RUNNING = utils.EXAM_NOT_OVER
UNREADABLE = utils.EXAM_TIME_UNREADABLE


def at(**delta) -> str:
    """A time of exam.json, as `sre set-exam` writes it: local, without an offset."""
    return (NOW + timedelta(**delta)).isoformat()


def aware(zone, **delta) -> str:
    """The same instant written with the offset of *zone*."""
    return (NOW + timedelta(**delta)).astimezone(zone).isoformat()


FAR = timezone(timedelta(hours=11, minutes=30))

# exam.json, what `end-exam` answers a student
RULE = [
    # an exam nothing gives an end to: no end time, and never started
    ({}, RUNNING),
    ({'labs': [[EXAM_LAB, None]], 'duration': 60}, RUNNING),
    ({'start_after': at(hours=-5)}, RUNNING),
    ({'start_after': at(hours=-5), 'duration': 1}, RUNNING),
    ({'start_after': at(hours=-5), 'pre_start_date': [at(hours=-5)], 'duration': 1}, RUNNING),
    # an exam that waits for its start is not over, whatever its other times say
    ({'start_after': at(hours=3)}, RUNNING),
    ({'start_after': at(microseconds=1)}, RUNNING),
    ({'start_after': at(hours=3), 'end_before': at(hours=-1)}, RUNNING),
    ({'start_after': at(microseconds=1), 'end_before': at()}, RUNNING),
    ({'start_after': at(), 'end_before': at()}, OVER),
    # ... unless it has started all the same (an instructor started it by hand)
    ({'start_after': at(hours=3), 'started_at': at(hours=-2), 'duration': 60}, OVER),
    ({'start_after': at(hours=3), 'started_at': at(minutes=-10), 'duration': 60}, RUNNING),
    ({'start_after': at(hours=3), 'started_at': 'soon', 'end_before': at(hours=-1)}, OVER),
    # the end time
    ({'end_before': at(hours=2)}, RUNNING),
    ({'end_before': at(microseconds=1)}, RUNNING),
    ({'end_before': at()}, OVER),
    ({'end_before': at(seconds=-1)}, OVER),
    ({'start_after': at(hours=-2), 'end_before': at(seconds=1)}, RUNNING),
    ({'start_after': at(hours=-2), 'end_before': at()}, OVER),
    ({'start_after': at(hours=-2), 'started_at': at(hours=-2), 'duration': 600, 'end_before': at()}, OVER),
    # the duration, from the start that was recorded
    ({'started_at': at(minutes=-60), 'duration': 60}, OVER),
    ({'started_at': at(minutes=-60, microseconds=1), 'duration': 60}, RUNNING),
    ({'started_at': at(minutes=-59), 'duration': 60}, RUNNING),
    ({'started_at': at(minutes=-61), 'duration': 60}, OVER),
    ({'started_at': at(minutes=-61), 'duration': 60, 'end_before': at(hours=5)}, OVER),
    ({'started_at': at(minutes=-30), 'duration': 60, 'end_before': at(hours=5)}, RUNNING),
    ({'started_at': at(minutes=-30), 'duration': '20'}, OVER),
    ({'started_at': at(minutes=-30), 'duration': 20.9}, OVER),
    ({'started_at': at(seconds=-1), 'duration': 0}, OVER),
    # no duration that can be read: the 90 minutes of the GUI
    ({'started_at': at(minutes=-DEFAULT)}, OVER),
    ({'started_at': at(minutes=-DEFAULT + 1)}, RUNNING),
    ({'started_at': at(minutes=-DEFAULT), 'duration': 'long'}, OVER),
    ({'started_at': at(minutes=-DEFAULT + 1), 'duration': 'long'}, RUNNING),
    ({'started_at': at(minutes=-DEFAULT), 'duration': None}, OVER),
    ({'started_at': at(minutes=-DEFAULT + 1), 'duration': [5]}, RUNNING),
    # a recorded end changes nothing: the times decide (minutes granted after the end)
    ({'started_at': at(minutes=-61), 'duration': 60, 'ended_at': at(minutes=-1)}, OVER),
    ({'started_at': at(minutes=-61), 'duration': 65, 'ended_at': at(minutes=-1)}, RUNNING),
    # a time that cannot be read decides nothing
    ({'end_before': 'soon'}, RUNNING),
    ({'end_before': None}, RUNNING),
    ({'end_before': 1773151200}, RUNNING),
    ({'end_before': 'soon', 'started_at': at(minutes=-61), 'duration': 60}, OVER),
    ({'started_at': 'soon', 'duration': 0}, RUNNING),
    ({'started_at': 'soon', 'end_before': at(seconds=-1)}, OVER),
    ({'start_after': 'soon', 'end_before': at(seconds=-1)}, OVER),
    ({'start_after': 'soon', 'end_before': at(seconds=1)}, RUNNING),
    # a time with an offset is that instant, whatever the zone it is written in
    ({'end_before': aware(timezone.utc, hours=2)}, RUNNING),
    ({'end_before': aware(FAR, microseconds=1)}, RUNNING),
    ({'end_before': aware(FAR)}, OVER),
    ({'end_before': aware(timezone.utc, seconds=-1)}, OVER),
    ({'started_at': aware(FAR, minutes=-60), 'duration': 60}, OVER),
    ({'started_at': aware(FAR, minutes=-59), 'duration': 60}, RUNNING),
    ({'start_after': aware(FAR, microseconds=1), 'end_before': at(hours=-1)}, RUNNING),
    # a time out of the calendar
    ({'started_at': at(minutes=-10), 'duration': 10 ** 12}, RUNNING),
    ({'started_at': at(minutes=-10), 'duration': float('inf')}, RUNNING),
    # a file that holds no exam
    (None, UNREADABLE),
    ([], UNREADABLE),
    (['end_before'], UNREADABLE),
    ('ended_at', UNREADABLE),
    (3, UNREADABLE),
]


class TestTheRule:
    @pytest.mark.parametrize('exam, answer', RULE)
    def test_what_a_student_is_answered(self, exam, answer):
        assert utils.exam_end_refusal(exam, now=NOW) == answer

    def test_the_answers_are_sentences_of_their_own(self):
        assert RUNNING and UNREADABLE and len({RUNNING, UNREADABLE, utils.EXAM_NOT_OPEN}) == 3

    def test_the_keys_are_those_of_params(self):
        """The table above writes the keys as exam.json holds them."""
        assert (params.exam_start_after, params.exam_started_at, params.exam_end_before, params.exam_duration) == \
            ('start_after', 'started_at', 'end_before', 'duration')

    def test_without_a_clock_the_one_of_the_host(self):
        ahead_ = (datetime.now() + timedelta(hours=3)).isoformat()
        behind = (datetime.now() - timedelta(seconds=2)).isoformat()
        assert utils.exam_end_refusal({'end_before': ahead_}) == RUNNING
        assert utils.exam_end_refusal({'end_before': behind}) == OVER

    def test_only_a_student_is_refused(self, mock_sre_args):
        exam = {'end_before': (datetime.now() + timedelta(hours=3)).isoformat()}
        utils.user_not_allowed_before_the_end(exam)
        mock_sre_args.user = True
        with pytest.raises(SystemExit) as e:
            utils.user_not_allowed_before_the_end(exam)
        assert e.value.code == 1
        utils.user_not_allowed_before_the_end({'end_before': (datetime.now() - timedelta(seconds=2)).isoformat()})


# -- the command -----------------------------------------------------------------------------------

def ahead(**delta) -> str:
    return (datetime.now() + timedelta(**delta)).isoformat(timespec='seconds')


def from_now(**fields) -> dict:
    """The fields of an exam, a `timedelta` standing for a time that far from now: for the cases
    of a parametrized test, which are made when the file is collected and used when the test
    runs, many minutes later in a whole run (`ahead()` there would give the time of the
    collection)."""
    return fields


def at_this_time(fields: dict) -> dict:
    """*fields* (:func:`from_now`) with their times, counted from now."""
    def told(value):
        if isinstance(value, timedelta):
            return (datetime.now() + value).isoformat(timespec='seconds')
        return [told(item) for item in value] if isinstance(value, list) else value
    return {key: told(value) for key, value in fields.items()}


class Host:
    """The public directory of a host with an exam: what the command evaluated."""

    def __init__(self, pub: Path):
        self.pub = pub
        self.path = pub / params.exam_json_name
        self.projects = Path(params.sre_projects_dir)
        self.evaluated, self.records = [], []

    def exam(self, **keys) -> bytes:
        """Write exam.json: the lab of the exam and *keys*; its bytes."""
        self.path.write_text(json.dumps({params.exam_labs: [[EXAM_LAB, None]], **keys}, indent=4))
        return self.path.read_bytes()

    def content(self) -> dict:
        return json.loads(self.path.read_text())

    def project(self, owner, lab_name=None, ts='20260101000000') -> str:
        if lab_name is None:
            lab_name = params.get_lab_name_from_cli_arg(EXAM_LAB, is_path=False)
        name = f'{ts}@@@{lab_name}@@@{owner}'
        directory = self.projects / name
        (directory / params.private_dir_name).mkdir(parents=True)
        (directory / params.info_json_name).write_text(json.dumps({'lab_name': lab_name, 'lab_hash': 'h-' + owner}))
        return name


@pytest.fixture
def host(tmp_pub_dir, monkeypatch):
    h = Host(Path(params.sre_pub_dir))
    h.pub.mkdir(parents=True, exist_ok=True)
    h.projects.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(end_exam, 'evaluations_without_root', lambda names: list(names))
    monkeypatch.setattr(end_exam, 'evaluation_groups', lambda names: [list(names)] if names else [])
    monkeypatch.setattr(end_exam, 'do_eval', lambda name, display: h.evaluated.append(name))
    monkeypatch.setattr(end_exam, 'save_exam_records_for_project',
                        lambda name, force=False: h.records.append((name, force)))
    return h


@pytest.fixture
def student(mock_sre_args, monkeypatch):
    mock_sre_args.user = True
    monkeypatch.setattr(params.SRE, 'username', 'alice')


def refused(command, capsys) -> str:
    """Run *command*, which must end with an error: what it said."""
    with pytest.raises(SystemExit) as e:
        command()
    assert e.value.code == 1
    return capsys.readouterr().err


@pytest.mark.usefixtures('student')
class TestAStudent:
    @pytest.mark.parametrize('times', [
        from_now(started_at=timedelta(minutes=-10), duration=60),                               # during the exam
        from_now(started_at=timedelta(minutes=-10), duration=60, end_before=timedelta(hours=2)),
        from_now(start_after=timedelta(minutes=-10), end_before=timedelta(minutes=10)),         # ten minutes early
        from_now(start_after=timedelta(minutes=-10), end_before=timedelta(seconds=3)),          # seconds early
        from_now(start_after=timedelta(hours=3), end_before=timedelta(hours=5)),                # hours before the exam
        from_now(start_after=timedelta(minutes=-10), pre_start_date=[timedelta(minutes=-11)]),  # never started
        from_now(duration=60),
    ])
    def test_the_exam_is_not_ended_before_its_end(self, host, capsys, times):
        """Nothing is written, so the web agent of a machine still knows the final evaluation
        is to be run, and nothing is evaluated."""
        before = host.exam(**at_this_time(times))
        host.project('alice')
        assert refused(end_exam.action_end_exam, capsys) == f'sre: {RUNNING}\n'
        assert host.path.read_bytes() == before and params.exam_ended_at not in host.content()
        assert host.evaluated == [] and host.records == []
        assert [p.name for p in host.pub.iterdir() if p.is_file()] == [params.exam_json_name]   # not even a lock

    @pytest.mark.parametrize('times', [
        from_now(started_at=timedelta(minutes=-61), duration=60),
        from_now(started_at=timedelta(minutes=-10), duration=60, end_before=timedelta(seconds=-1)),
        from_now(start_after=timedelta(hours=-2), end_before=timedelta(seconds=-1)),
        from_now(started_at=timedelta(minutes=-DEFAULT, seconds=-1)),
    ])
    def test_at_the_end_of_the_exam(self, host, times):
        host.exam(**at_this_time(times))
        mine = host.project('alice')
        host.project('bob', ts='20260101000001')
        end_exam.action_end_exam()
        assert params.exam_ended_at in host.content()
        assert host.evaluated == [mine] and host.records == [(mine, True)]

    def test_the_end_again_after_the_end(self, host):
        """The GUI started again after the end runs the command once more: one more final
        evaluation of the caller's projects, and the time of the last one."""
        host.exam(started_at=ahead(minutes=-61), duration=60)
        mine = host.project('alice')
        end_exam.action_end_exam()
        first = host.content()[params.exam_ended_at]
        end_exam.action_end_exam()
        assert host.evaluated == [mine, mine] and host.content()[params.exam_ended_at] >= first

    def test_minutes_granted_after_the_end(self, host, capsys):
        """The exam goes on: the end the GUI recorded is no reason to end it again."""
        before = host.exam(started_at=ahead(minutes=-61), duration=65, ended_at=ahead(minutes=-1))
        assert refused(end_exam.action_end_exam, capsys) == f'sre: {RUNNING}\n'
        assert host.path.read_bytes() == before

    @pytest.mark.parametrize('content', ['[]', '"ended_at"', '3', 'null'])
    def test_a_file_that_holds_no_exam(self, host, capsys, content):
        host.path.write_text(content)
        assert refused(end_exam.action_end_exam, capsys) == f'sre: {UNREADABLE}\n'
        assert host.path.read_text() == content and host.evaluated == []

    def test_a_file_that_is_no_json(self, host, capsys):
        host.path.write_text('{"labs": [')
        assert 'Failed to read exam.json' in refused(end_exam.action_end_exam, capsys)
        assert host.path.read_text() == '{"labs": [' and host.evaluated == []

    def test_no_exam(self, host, capsys):
        assert 'exam.json not found' in refused(end_exam.action_end_exam, capsys)
        assert not host.path.exists()


class TestAPrivilegedCaller:
    """root, and the web agent that closes the exam of a machine, end an exam when they want:
    every project of the host is evaluated."""

    def test_before_the_end(self, host):
        host.exam(started_at=ahead(minutes=-10), duration=60)
        projects = [host.project('alice'), host.project('bob', ts='20260101000001')]
        end_exam.action_end_exam()
        assert params.exam_ended_at in host.content()
        assert sorted(host.evaluated) == sorted(projects)
        assert sorted(host.records) == sorted((project, True) for project in projects)

    def test_a_file_that_holds_no_exam(self, host, capsys):
        """No traceback: one line (the file was read with `json.loads` alone before)."""
        host.path.write_text('{"labs": [')
        assert 'Failed to read exam.json' in refused(end_exam.action_end_exam, capsys)
        host.path.write_text('[]')
        assert 'Failed to read exam.json' in refused(end_exam.action_end_exam, capsys)
        assert host.evaluated == []


# -- the mock wrapper of the exam series -----------------------------------------------------------

@pytest.fixture
def run(tmp_path):
    """`run('end-exam', started_at=…)` → the exit status of the mock wrapper run on a public
    directory holding that exam; `run.pub` is the directory."""
    pub = tmp_path / 'pub'
    (pub / 'projects').mkdir(parents=True)

    def run(command, **keys) -> int:
        (pub / 'exam.json').write_text(json.dumps({'labs': [[EXAM_LAB, None]], **keys}))
        env = {**os.environ, 'SRE_PUB_DIR': str(pub), 'MOCK_USERNAME': 'alice', 'MOCK_LAB_LIST': EXAM_LAB}
        return subprocess.run([sys.executable, str(MOCK_WRAPPER), command], env=env, timeout=60,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode

    def project(owner, lab_name='sre@dhcp.py', ts='20260101000000') -> Path:
        directory = pub / 'projects' / f'{ts}@@@{lab_name}@@@{owner}'
        directory.mkdir()
        (directory / 'info.json').write_text(json.dumps({'lab_name': lab_name, 'lab_hash': 'mock'}))
        return directory

    run.pub, run.project = pub, project
    run.log = lambda: (pub / 'mock_wrapper.log').read_text()
    run.exam = lambda: json.loads((pub / 'exam.json').read_text())
    return run


class TestTheMockWrapperOfTheExamSeries:
    @pytest.mark.parametrize('exam, answer', RULE)
    def test_it_refuses_the_end_the_real_command_refuses(self, exam, answer):
        assert mock_sre_wrapper.end_refusal(exam, NOW) == answer

    def test_its_constants_are_those_of_the_real_command(self):
        assert mock_sre_wrapper.NOT_OVER == utils.EXAM_NOT_OVER
        assert mock_sre_wrapper.TIME_UNREADABLE == utils.EXAM_TIME_UNREADABLE
        assert mock_sre_wrapper.DEFAULT_DURATION == params.default_exam_duration
        assert set(mock_sre_wrapper.SHARED_OWNERS) == {'root', params.sre_user}

    def test_an_end_before_the_end(self, run):
        assert run('end-exam', started_at=ahead(minutes=-10), duration=60) == 1
        assert 'ended_at' not in run.exam()
        (line,) = mock_sre_wrapper.refused_calls(run.log())
        assert f'] {mock_sre_wrapper.REFUSED} end-exam: {RUNNING}' in line
        assert 'done: end-exam' not in run.log()

    def test_an_end_at_the_end(self, run):
        assert run('end-exam', started_at=ahead(minutes=-61), duration=60) == 0
        assert 'ended_at' in run.exam() and mock_sre_wrapper.refused_calls(run.log()) == []

    def test_the_projects_of_the_other_users_are_left(self, run):
        """As the real `pre-start-exam` of a student: what is stopped is the caller's, and the
        exam project of somebody else is not the caller's."""
        theirs = [run.project('bob'), run.project('carol', OTHER_LAB_NAME, ts='20260101000001')]
        mine = [run.project('alice', OTHER_LAB_NAME, ts='20260101000002'),
                run.project('root', OTHER_LAB_NAME, ts='20260101000003')]
        assert run('pre-start-exam') == 0
        assert all(directory.is_dir() for directory in theirs)
        assert not any(directory.exists() for directory in mine)
        started = [p.name for p in (run.pub / 'projects').iterdir() if p not in theirs]
        assert len(started) == 1 and started[0].endswith('@@@sre@dhcp.py@@@alice')

    def test_an_exam_project_of_the_caller_is_kept(self, run):
        mine = run.project('alice')
        assert run('pre-start-exam') == 0
        assert [p for p in (run.pub / 'projects').iterdir()] == [mine]
