"""
`sre pre-start-exam` and `sre start-exam` typed by a student before the time of the exam.

Both commands are run by the Qt GUI, which waits: the labs of the exam a minute before
``start_after``, the clock of the exam at ``start_after``.  The commands themselves never looked
at the time: with `sre-wrapper pre-start-exam` a student had the labs of the exam, and their
subject, as soon as ``exam.json`` was there; with `start-exam`, the clock started.  In user mode
both now refuse whenever the GUI would not run them (``utils.exam_start_refusal``); a privileged
caller is never refused.

Here: the rule on a table with a clock given to it, the two real commands (the stop and the start
of a project recorded, nothing deployed), and the mock wrapper of the exam series (`make
exam-tests`, `make web-exam-tests`), which holds the same rule so that a series fails when the GUI
runs a command the real `sre` would refuse.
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
from SRE.command import pre_start_exam, start_exam

EXAM_LAB = 'sre/dhcp.py'
OTHER_LAB_NAME = 'sre@other.py'
MOCK_WRAPPER = Path(__file__).parent / 'mock_sre_wrapper.py'

NOW = datetime(2026, 3, 10, 14, 0, 0)
WINDOW = params.max_duration_between_exam_pre_start_and_start

OPEN = ''
EARLY = utils.EXAM_NOT_OPEN
UNREADABLE = utils.EXAM_TIME_UNREADABLE


def at(**delta) -> str:
    """A time of exam.json, as `sre set-exam` writes it: local, without an offset."""
    return (NOW + timedelta(**delta)).isoformat()


def aware(zone, **delta) -> str:
    """The same instant written with the offset of *zone*."""
    return (NOW + timedelta(**delta)).astimezone(zone).isoformat()


FAR = timezone(timedelta(hours=11, minutes=30))

# exam.json, what `pre-start-exam` answers a student, what `start-exam` answers
RULE = [
    # an exam that opens at once (`sre set-exam` without --start-after)
    ({}, OPEN, OPEN),
    ({'labs': [[EXAM_LAB, None]], 'duration': 60}, OPEN, OPEN),
    # before the minute of the labs
    ({'start_after': at(hours=3)}, EARLY, EARLY),
    ({'start_after': at(days=2)}, EARLY, EARLY),
    ({'start_after': at(seconds=WINDOW + 1)}, EARLY, EARLY),
    ({'start_after': at(seconds=WINDOW, microseconds=1)}, EARLY, EARLY),
    # the minute of the labs: they start, the exam does not
    ({'start_after': at(seconds=WINDOW)}, OPEN, EARLY),
    ({'start_after': at(seconds=30)}, OPEN, EARLY),
    ({'start_after': at(microseconds=1)}, OPEN, EARLY),
    # the time has come
    ({'start_after': at()}, OPEN, OPEN),
    ({'start_after': at(seconds=-1)}, OPEN, OPEN),
    ({'start_after': at(hours=-5)}, OPEN, OPEN),
    # an exam that has started: the GUI starts the labs again when they change
    ({'start_after': at(hours=3), 'started_at': at(hours=-1)}, OPEN, OPEN),
    ({'start_after': at(hours=3), 'started_at': 'soon'}, OPEN, OPEN),
    ({'start_after': 'soon', 'started_at': at(hours=-1)}, OPEN, OPEN),
    # a pre-start has run for this start: the labs again, never the clock
    ({'start_after': at(hours=3), 'pre_start_date': [at(minutes=-2)]}, OPEN, EARLY),
    ({'start_after': at(seconds=30), 'pre_start_date': [at(seconds=-20)]}, OPEN, EARLY),
    ({'start_after': at(hours=3), 'pre_start_date': []}, EARLY, EARLY),
    ({'start_after': at(hours=3), 'pre_start_date': None}, EARLY, EARLY),
    ({'start_after': 'soon', 'pre_start_date': [at(minutes=-2)]}, OPEN, UNREADABLE),
    # a start that cannot be read
    ({'start_after': 'soon'}, UNREADABLE, UNREADABLE),
    ({'start_after': ''}, UNREADABLE, UNREADABLE),
    ({'start_after': None}, UNREADABLE, UNREADABLE),
    ({'start_after': 1773151200}, UNREADABLE, UNREADABLE),
    ({'start_after': [at(hours=-5)]}, UNREADABLE, UNREADABLE),
    # a time with an offset is that instant, whatever the zone it is written in
    ({'start_after': aware(timezone.utc, hours=3)}, EARLY, EARLY),
    ({'start_after': aware(FAR, hours=3)}, EARLY, EARLY),
    ({'start_after': aware(FAR, seconds=WINDOW)}, OPEN, EARLY),
    ({'start_after': aware(FAR, seconds=WINDOW, microseconds=1)}, EARLY, EARLY),
    ({'start_after': aware(timezone.utc)}, OPEN, OPEN),
    ({'start_after': aware(FAR, microseconds=1)}, OPEN, EARLY),
    ({'start_after': aware(FAR, hours=-5)}, OPEN, OPEN),
    # a file that holds no exam
    (None, UNREADABLE, UNREADABLE),
    ([], UNREADABLE, UNREADABLE),
    (['start_after'], UNREADABLE, UNREADABLE),
    ('started_at', UNREADABLE, UNREADABLE),
    (3, UNREADABLE, UNREADABLE),
]


class TestTheRule:
    @pytest.mark.parametrize('exam, pre_start, start', RULE)
    def test_what_a_student_is_answered(self, exam, pre_start, start):
        assert utils.exam_start_refusal(exam, pre_start=True, now=NOW) == pre_start
        assert utils.exam_start_refusal(exam, pre_start=False, now=NOW) == start

    def test_the_two_answers_are_sentences_of_their_own(self):
        assert EARLY and UNREADABLE and EARLY != UNREADABLE

    def test_the_keys_are_those_of_params(self):
        """The table above writes the keys as exam.json holds them."""
        assert (params.exam_start_after, params.exam_started_at, params.exam_pre_start_date) == \
            ('start_after', 'started_at', 'pre_start_date')

    def test_without_a_clock_the_one_of_the_host(self):
        ahead = (datetime.now() + timedelta(hours=3)).isoformat()
        behind = (datetime.now() - timedelta(seconds=2)).isoformat()
        assert utils.exam_start_refusal({'start_after': ahead}, pre_start=True) == EARLY
        assert utils.exam_start_refusal({'start_after': ahead}, pre_start=False) == EARLY
        assert utils.exam_start_refusal({'start_after': behind}, pre_start=False) == OPEN

    def test_only_a_student_is_refused(self, mock_sre_args):
        exam = {'start_after': (datetime.now() + timedelta(hours=3)).isoformat()}
        utils.user_not_allowed_before_the_exam(exam, pre_start=True)
        utils.user_not_allowed_before_the_exam(exam, pre_start=False)
        mock_sre_args.user = True
        for pre_start in (True, False):
            with pytest.raises(SystemExit) as e:
                utils.user_not_allowed_before_the_exam(exam, pre_start=pre_start)
            assert e.value.code == 1


# -- the two commands ----------------------------------------------------------------------------

def ahead(**delta) -> str:
    return (datetime.now() + timedelta(**delta)).isoformat(timespec='seconds')


class Host:
    """The public directory of a host with an exam: what the commands stopped and started."""

    def __init__(self, pub: Path):
        self.pub = pub
        self.path = pub / params.exam_json_name
        self.projects = Path(params.sre_projects_dir)
        self.stopped, self.started = [], []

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
        directory.mkdir(parents=True)
        (directory / params.info_json_name).write_text(json.dumps({'lab_name': lab_name, 'lab_hash': 'h-' + owner}))
        return name


@pytest.fixture
def host(tmp_pub_dir, monkeypatch):
    h = Host(Path(params.sre_pub_dir))

    def fake_stop(running_lab_name, lab_hash=None, multi_project=False):
        h.stopped.append(running_lab_name)
        return []

    monkeypatch.setattr(pre_start_exam, 'stop_running_lab', fake_stop)
    monkeypatch.setattr(pre_start_exam, 'do_action_start',
                        lambda lab_cli_arg, **kwargs: h.started.append(lab_cli_arg))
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
    def test_the_labs_are_not_started_hours_before(self, host, capsys):
        before = host.exam(start_after=ahead(hours=3), duration=60)
        assert refused(pre_start_exam.action_pre_start_exam, capsys) == f'sre: {EARLY}\n'
        assert host.started == [] and host.stopped == []
        assert host.path.read_bytes() == before
        assert not host.projects.exists()           # nothing was prepared either

    def test_no_project_is_stopped_by_a_call_that_comes_too_early(self, host, capsys):
        """`pre-start-exam` stops the caller's projects that are not of the exam."""
        host.exam(start_after=ahead(hours=3))
        host.project('bob')
        host.project('alice', OTHER_LAB_NAME, ts='20260101000001')
        refused(pre_start_exam.action_pre_start_exam, capsys)
        assert host.stopped == [] and host.started == []

    def test_the_clock_is_not_started_hours_before(self, host, capsys):
        before = host.exam(start_after=ahead(hours=3), duration=60)
        assert refused(start_exam.action_start_exam, capsys) == f'sre: {EARLY}\n'
        assert host.started == [] and host.path.read_bytes() == before
        assert not host.projects.exists()

    def test_the_labs_start_in_the_last_minute(self, host):
        host.exam(start_after=ahead(seconds=WINDOW - 20))
        pre_start_exam.action_pre_start_exam()
        assert host.started == [EXAM_LAB]
        assert len(host.content()[params.exam_pre_start_date]) == 1

    def test_the_clock_does_not_start_in_the_last_minute(self, host, capsys):
        before = host.exam(start_after=ahead(seconds=WINDOW - 20))
        assert refused(start_exam.action_start_exam, capsys) == f'sre: {EARLY}\n'
        assert host.started == [] and host.path.read_bytes() == before

    def test_the_clock_does_not_start_before_the_time_once_the_labs_run(self, host, capsys):
        before = host.exam(start_after=ahead(seconds=WINDOW - 20), pre_start_date=[ahead(seconds=-5)])
        assert refused(start_exam.action_start_exam, capsys) == f'sre: {EARLY}\n'
        assert host.path.read_bytes() == before

    def test_at_the_time_of_the_exam(self, host):
        host.exam(start_after=ahead(seconds=-1))
        pre_start_exam.action_pre_start_exam()
        assert host.started == [EXAM_LAB]
        start_exam.action_start_exam()
        exam = host.content()
        assert params.exam_started_at in exam and len(exam[params.exam_pre_start_date]) == 1

    def test_the_start_alone_at_the_time_of_the_exam_starts_the_labs(self, host):
        host.exam(start_after=ahead(seconds=-1))
        start_exam.action_start_exam()
        exam = host.content()
        assert host.started == [EXAM_LAB]
        assert params.exam_started_at in exam and len(exam[params.exam_pre_start_date]) == 1

    def test_the_labs_again_once_a_pre_start_has_run(self, host):
        """The GUI runs the command again when the labs of the exam change, also after the web
        site moved the start: the file then keeps what the first pre-start wrote."""
        host.exam(start_after=ahead(hours=3), pre_start_date=[ahead(minutes=-2)])
        pre_start_exam.action_pre_start_exam()
        assert host.started == [EXAM_LAB]
        assert len(host.content()[params.exam_pre_start_date]) == 2

    def test_an_exam_that_has_started(self, host):
        before = host.exam(start_after=ahead(hours=3), started_at=ahead(minutes=-10))
        start_exam.action_start_exam()                              # nothing to do, as before
        assert host.started == [] and host.path.read_bytes() == before
        pre_start_exam.action_pre_start_exam()
        assert host.started == [EXAM_LAB]

    def test_an_exam_without_a_start_opens_at_once(self, host):
        host.exam(duration=60)
        start_exam.action_start_exam()
        assert host.started == [EXAM_LAB] and params.exam_started_at in host.content()

    @pytest.mark.parametrize('command', [pre_start_exam.action_pre_start_exam, start_exam.action_start_exam])
    def test_a_start_that_cannot_be_read(self, host, capsys, command):
        before = host.exam(start_after='soon')
        assert refused(command, capsys) == f'sre: {UNREADABLE}\n'
        assert host.started == [] and host.path.read_bytes() == before

    @pytest.mark.parametrize('command', [pre_start_exam.action_pre_start_exam, start_exam.action_start_exam])
    @pytest.mark.parametrize('content', ['[]', '"started_at"', '3', 'null'])
    def test_a_file_that_holds_no_exam(self, host, capsys, command, content):
        host.path.write_text(content)
        assert refused(command, capsys) == f'sre: {UNREADABLE}\n'
        assert host.started == [] and host.path.read_text() == content

    @pytest.mark.parametrize('command', [pre_start_exam.action_pre_start_exam, start_exam.action_start_exam])
    def test_a_file_that_is_no_json(self, host, capsys, command):
        host.path.write_text('{"labs": [')
        assert 'Failed to read exam.json' in refused(command, capsys)
        assert host.started == [] and host.path.read_text() == '{"labs": ['


class TestAPrivilegedCaller:
    """root starts the labs of an exam, and its clock, when it wants."""

    def test_the_labs_hours_before(self, host):
        host.exam(start_after=ahead(hours=3))
        pre_start_exam.action_pre_start_exam()
        assert host.started == [EXAM_LAB] and len(host.content()[params.exam_pre_start_date]) == 1

    def test_the_clock_hours_before(self, host):
        host.exam(start_after=ahead(hours=3))
        start_exam.action_start_exam()
        assert host.started == [EXAM_LAB] and params.exam_started_at in host.content()

    def test_a_start_that_cannot_be_read(self, host):
        host.exam(start_after='soon')
        start_exam.action_start_exam()
        assert host.started == [EXAM_LAB] and params.exam_started_at in host.content()

    def test_a_file_that_is_no_json(self, host, capsys):
        host.path.write_text('{"labs": [')
        assert 'Failed to read exam.json' in refused(pre_start_exam.action_pre_start_exam, capsys)


# -- the mock wrapper of the exam series ---------------------------------------------------------

class TestTheMockWrapperOfTheExamSeries:
    @pytest.mark.parametrize('exam, pre_start, start', RULE)
    def test_it_refuses_what_the_real_command_refuses(self, exam, pre_start, start):
        assert mock_sre_wrapper.refusal(exam, True, NOW) == pre_start
        assert mock_sre_wrapper.refusal(exam, False, NOW) == start

    def test_its_constants_are_those_of_the_real_command(self):
        assert mock_sre_wrapper.PRE_START_WINDOW == params.max_duration_between_exam_pre_start_and_start
        assert mock_sre_wrapper.NOT_OPEN == utils.EXAM_NOT_OPEN
        assert mock_sre_wrapper.TIME_UNREADABLE == utils.EXAM_TIME_UNREADABLE
        # (the end rule of the mock wrapper: tests/test_exam_end_time.py)

    @pytest.fixture
    def run(self, tmp_path):
        """`run('pre-start-exam', start_after=…)` → the exit status of the mock wrapper run on a
        public directory holding that exam; `run.pub` is the directory."""
        pub = tmp_path / 'pub'
        (pub / 'projects').mkdir(parents=True)

        def run(command, **keys) -> int:
            (pub / 'exam.json').write_text(json.dumps({'labs': [[EXAM_LAB, None]], **keys}))
            env = {**os.environ, 'SRE_PUB_DIR': str(pub), 'MOCK_USERNAME': 'alice', 'MOCK_LAB_LIST': EXAM_LAB}
            return subprocess.run([sys.executable, str(MOCK_WRAPPER), command], env=env, timeout=60,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
        run.pub = pub
        return run

    @staticmethod
    def log(run) -> str:
        return (run.pub / 'mock_wrapper.log').read_text()

    @pytest.mark.parametrize('command', ['pre-start-exam', 'start-exam'])
    def test_a_command_before_its_time(self, run, command):
        assert run(command, start_after=ahead(hours=3)) == 1
        assert list((run.pub / 'projects').iterdir()) == []
        assert json.loads((run.pub / 'exam.json').read_text()).keys() == {'labs', 'start_after'}
        (line,) = mock_sre_wrapper.refused_calls(self.log(run))
        assert f'] {mock_sre_wrapper.REFUSED} {command}: {EARLY}' in line
        assert f'done: {command}' not in self.log(run)

    def test_the_commands_in_time(self, run):
        assert run('pre-start-exam', start_after=ahead(seconds=WINDOW - 20)) == 0
        assert len(list((run.pub / 'projects').iterdir())) == 1
        assert run('start-exam', start_after=ahead(seconds=-1)) == 0
        assert 'started_at' in json.loads((run.pub / 'exam.json').read_text())
        assert mock_sre_wrapper.refused_calls(self.log(run)) == []

    def test_a_series_fails_on_a_refused_command(self, run):
        """What the runner of a scenario asks after it (tests/test_exam_mode.py, and the web
        series through it): no refused call since the scenario began."""
        import test_exam_mode
        harness = test_exam_mode.ExamTestHarness.__new__(test_exam_mode.ExamTestHarness)
        harness.pub_dir = run.pub
        assert harness.wrapper_log_size() == 0 and harness.refused_calls() == []
        harness.no_refused_call()
        assert run('pre-start-exam', start_after=ahead(seconds=-1)) == 0
        harness.no_refused_call()
        mark = harness.wrapper_log_size()
        assert mark > 0
        assert run('start-exam', start_after=ahead(hours=3)) == 1
        with pytest.raises(AssertionError, match='start-exam'):
            harness.no_refused_call(mark)
        # the scenario after it starts from where the log ends then
        harness.no_refused_call(harness.wrapper_log_size())
        with pytest.raises(AssertionError):
            harness.no_refused_call()
