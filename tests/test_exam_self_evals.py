"""The limited number of self-evaluations a lab allows during an exam (`max_self_grades_in_exam`).

The counting is `SRE/exam_self_evals.py`, shared by `sre eval` (an exam of the host) and by the web
agent (tests/test_agent_exam.py).  Here, the real `sre --user eval --auto-eval` on a real project of
the test lab, with the stubbed engine and an `exam.json`."""
import json
import os
import stat
import threading
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from SRE import exam_self_evals, params
from SRE.command import eval as eval_cmd
from SRE.lib_sre import Grade0
from SRE.params import SRE
from SRE.utils import NOT_IN_EXAM_MODE, exam_is_running, max_self_grades_in_exam
from test_functional import _LAB_PATH, _fake_run_tests_on_machine, functional_env  # noqa: F401  (a fixture)
from test_project_engine import _start


def ago(**kwargs) -> str:
    return (datetime.now() - timedelta(**kwargs)).isoformat()


# -- the counting --------------------------------------------------------------------------------

class TestCounting:
    def test_since_the_start_of_the_exam(self):
        started = datetime(2026, 12, 17, 9, 0, 0)
        log = '2026-12-17T08:59:59.999999\n2026-12-17T09:00:00\n2026-12-17T09:30:00.5\n'
        assert exam_self_evals.used_since(log, started.timestamp()) == 2
        assert exam_self_evals.used_since('', started.timestamp()) == 0

    def test_a_line_that_cannot_be_read_counts(self):
        started = datetime(2026, 12, 17, 9).timestamp()
        assert exam_self_evals.used_since('2026-12-17T0\n\nnot a date\n2026-12-16T10:00:00\n', started) == 2

    def test_the_log_is_in_local_time_and_the_web_in_utc(self):
        """The web agent has the start of the exam in UTC, the log the local time of the host."""
        now = datetime.now().replace(microsecond=0)
        started = exam_self_evals.epoch_of(now.astimezone(timezone.utc).isoformat())
        assert started == exam_self_evals.epoch_of(now.isoformat())
        assert exam_self_evals.used_since(now.isoformat(), started) == 1
        assert exam_self_evals.used_since((now - timedelta(seconds=1)).isoformat(), started) == 0

    def test_what_is_told(self):
        assert exam_self_evals.count(3, 1) == {'max': 3, 'used': 1, 'left': 2}
        assert exam_self_evals.count(1, 2) == {'max': 1, 'used': 2, 'left': 0}     # the number was lowered

    @pytest.mark.parametrize('value, allowed', [(3, 3), (0, 0), (-1, 0), (True, 0), ('3', 0), (2.0, 0), (None, 0)])
    def test_the_attribute(self, value, allowed):
        assert max_self_grades_in_exam(SimpleNamespace(max_self_grades_in_exam=value)) == allowed
        assert max_self_grades_in_exam(SimpleNamespace()) == 0

    def test_the_public_file(self, tmp_path):
        path = str(tmp_path / 'exam_self_evals.json')
        assert exam_self_evals.read_used(path, 'T1') == 0
        exam_self_evals.write_used(path, 'T1', 2)
        assert exam_self_evals.read_used(path, 'T1') == 2
        assert exam_self_evals.read_used(path, 'T2') == 0        # the file of another exam
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o644 and os.listdir(tmp_path) == ['exam_self_evals.json']
        Path(path).write_text('[1')
        assert exam_self_evals.read_used(path, 'T1') == 0


class TestTheExamRuns:
    NOW = datetime(2026, 12, 17, 10, 0)

    @pytest.mark.parametrize('exam, running', [
        (None, False),
        ({}, False),
        ({'start_after': '2026-12-17T09:30:00', 'duration': 60}, False),                    # not started
        ({'started_at': '2026-12-17T09:30:00', 'duration': 60}, True),
        ({'started_at': '2026-12-17T09:30:00', 'duration': 30}, False),                     # its time is over
        ({'started_at': '2026-12-17T09:30:00', 'duration': 60, 'end_before': '2026-12-17T09:45:00'}, False),
        ({'started_at': '2026-12-17T09:30:00'}, True),                                      # 90 min, as the GUI
        ({'started_at': '2026-12-17T08:29:00'}, False),
        ({'started_at': '2026-12-17T10:00:01', 'duration': 60}, False),                     # the clock is behind
        ({'started_at': 'soon', 'duration': 60}, False),
    ])
    def test_the_times_decide(self, exam, running):
        assert exam_is_running(exam, self.NOW) is running


# -- sre --user eval --auto-eval -----------------------------------------------------------------

@pytest.fixture
def lab(functional_env, mock_sre_args, tmp_path, monkeypatch):     # noqa: F811
    """`lab(max_self_grades_in_exam=3)`: a running project of the test lab with these attributes."""
    mock_sre_args.debug_project = False
    directory = tmp_path / 'labs'
    directory.mkdir()
    monkeypatch.setattr(params, 'authorized_src_dir', [str(directory)])

    def start(**attributes) -> str:
        path = directory / 'exam_lab.py'
        path.write_text(_LAB_PATH.read_text() + '\n' + ''.join(f'{k} = {v!r}\n' for k, v in attributes.items()))
        return _start(lab=path)
    return start


def exam(**keys):
    """Write the exam.json of the host: an exam started ten minutes ago unless told otherwise."""
    data = {'labs': [], 'started_at': ago(minutes=10), 'duration': 60, **keys}
    Path(params.sre_pub_dir, params.exam_json_name).write_text(
        json.dumps({k: v for k, v in data.items() if v is not None}))


def evaluate(rln, auto_eval=True, user=True, run=_fake_run_tests_on_machine) -> dict | None:
    """What the command prints (None: nothing)."""
    SRE.args = SimpleNamespace(running_lab=rln, user=user, debug=False, auto_eval=auto_eval, save_records=None)
    out = StringIO()
    with patch.object(Grade0, 'run_tests_on_machine', side_effect=run), redirect_stdout(out):
        try:
            eval_cmd.action_eval()
        except SystemExit as e:
            if e.code:
                raise
    return json.loads(out.getvalue()) if out.getvalue() else None


def refused(rln, capsys, **kwargs):
    with pytest.raises(SystemExit) as e:
        evaluate(rln, **kwargs)
    assert e.value.code == 1 and NOT_IN_EXAM_MODE in capsys.readouterr().err


def archives(rln) -> int:
    directory = Path(params.archive_dirs[0])
    return len([p for p in directory.iterdir() if p.name.endswith(f'_{rln}.zst')]) if directory.is_dir() else 0


def log_of(rln) -> Path:
    return Path(params.auto_eval_log_filename(rln))


def shown(rln) -> int:
    """The number the GUI reads."""
    started_at = json.loads(Path(params.sre_pub_dir, params.exam_json_name).read_text())['started_at']
    return exam_self_evals.read_used(params.exam_self_evals_filename(rln), started_at)


def test_none_by_default(lab, capsys):
    rln = lab(allow_self_grade=True)        # what rules outside an exam changes nothing
    assert evaluate(rln)['grades']
    assert params.exam_self_evals_keyword not in evaluate(rln)
    exam()
    refused(rln, capsys)


def test_a_limited_number(lab):
    rln = lab(max_self_grades_in_exam=2, allow_self_grade=False)
    exam()
    for used in (1, 2):
        answer = evaluate(rln)
        assert answer['grades'] and answer['exam_self_evals'] == {'max': 2, 'used': used, 'left': 2 - used}
        assert shown(rln) == used
    before = archives(rln)
    for _ in range(2):
        assert evaluate(rln) == {'grades': None, 'delay_before_self_grade': 0,
                                 'exam_self_evals': {'max': 2, 'used': 2, 'left': 0}}
    assert len(log_of(rln).read_text().splitlines()) == 2 and shown(rln) == 2 and archives(rln) == before


def test_those_of_before_the_exam_do_not_count(lab):
    rln = lab(max_self_grades_in_exam=1)
    for _ in range(3):
        evaluate(rln)
    log_of(rln).write_text(''.join(f'{ago(minutes=m)}\n' for m in (30, 20, 11)))
    exam()
    assert evaluate(rln)['exam_self_evals'] == {'max': 1, 'used': 1, 'left': 0}
    assert evaluate(rln)['grades'] is None
    exam(started_at=ago(seconds=0))        # another exam (`sre set-exam --start-after` clears the start)
    assert shown(rln) == 0
    assert evaluate(rln)['exam_self_evals']['used'] == 1


def test_minutes_added_give_no_evaluation_back(lab):
    rln = lab(max_self_grades_in_exam=1)
    started_at = ago(minutes=59)
    exam(started_at=started_at)
    evaluate(rln)
    exam(started_at=started_at, duration=90)
    assert evaluate(rln)['grades'] is None


@pytest.mark.parametrize('keys', [
    {'started_at': None, 'start_after': ago(minutes=1)},        # pre-started, the clock has not started
    {'started_at': ago(minutes=61)},                            # the time is over
    {'end_before': ago(minutes=1)},
])
def test_only_while_the_exam_runs(lab, capsys, keys):
    rln = lab(max_self_grades_in_exam=3)
    exam(**keys)
    refused(rln, capsys)
    assert not log_of(rln).exists() and archives(rln) == 0


def test_an_exam_file_that_cannot_be_read(lab, capsys):
    rln = lab(max_self_grades_in_exam=3)
    Path(params.sre_pub_dir, params.exam_json_name).write_text('{"started_at"')
    refused(rln, capsys)


def test_every_other_evaluation_of_a_student_stays_refused(lab, capsys):
    rln = lab(max_self_grades_in_exam=3)
    exam()
    refused(rln, capsys, auto_eval=False)
    assert archives(rln) == 0


def test_the_periodic_and_the_privileged_evaluations_do_not_count(lab):
    rln = lab(max_self_grades_in_exam=1)
    exam()
    SRE.args = SimpleNamespace(user=True, debug=False)      # `sre --user eval-exam`
    with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
        eval_cmd.do_eval(running_lab_name=rln, multiples_evals=True)
    assert evaluate(rln, user=False, auto_eval=False)['grades']
    assert evaluate(rln)['exam_self_evals'] == {'max': 1, 'used': 1, 'left': 0}


def test_an_evaluation_that_fails_is_not_used(lab):
    rln = lab(max_self_grades_in_exam=1)
    exam()
    with patch.object(Grade0, 'run_tests', side_effect=RuntimeError('the engine does not answer')), \
            pytest.raises(RuntimeError):
        evaluate(rln)
    assert evaluate(rln)['exam_self_evals']['used'] == 1


def test_the_delay_of_the_lab_applies(lab):
    rln = lab(max_self_grades_in_exam=3, delay_between_self_grade=60)
    exam()
    assert evaluate(rln)['delay_before_self_grade'] == 60
    answer = evaluate(rln)
    assert answer['grades'] is None and 0 < answer['delay_before_self_grade'] <= 60
    assert answer['exam_self_evals'] == {'max': 3, 'used': 1, 'left': 2}        # the refusal used none


def test_no_wait_is_announced_when_none_is_left(lab):
    """The last one used: the answer is that none is left, and the cooldown is not started."""
    rln = lab(max_self_grades_in_exam=1, delay_between_self_grade=60)
    exam()
    evaluate(rln)
    cooldown = Path(params.self_grade_timestamp_file(lab_name=params.get_lab_name_from_running_lab_name(rln),
                                                     username=params.get_username_from_running_lab_name(rln)))
    before = cooldown.stat().st_mtime_ns
    assert evaluate(rln) == {'grades': None, 'delay_before_self_grade': 0,
                             'exam_self_evals': {'max': 1, 'used': 1, 'left': 0}}
    assert cooldown.stat().st_mtime_ns == before


def _while_one_runs(rln, meanwhile):
    """Run an evaluation, then a second one that waits for its lock, with *meanwhile* called
    before the first one ends.  What the second printed, and its exit code."""
    SRE.args = SimpleNamespace(running_lab=rln, user=True, debug=False, auto_eval=True, save_records=None)
    in_the_tests, waits, go_on = threading.Event(), threading.Event(), threading.Event()
    acquire, printed, codes = eval_cmd._acquire_eval_lock, [], []

    def slow(*args):
        in_the_tests.set()
        assert go_on.wait(20)
        return _fake_run_tests_on_machine(*args)

    def acquire_and_tell(path):
        if in_the_tests.is_set():
            waits.set()
        return acquire(path)

    def call():
        try:
            eval_cmd.do_eval(running_lab_name=rln, print_result=True)
            codes.append(0)
        except SystemExit as e:
            codes.append(e.code or 0)

    with patch.object(Grade0, 'run_tests_on_machine', side_effect=slow), \
            patch.object(eval_cmd, '_acquire_eval_lock', acquire_and_tell), \
            patch.object(eval_cmd, 'print', lambda text: printed.append(json.loads(text)), create=True):
        first = threading.Thread(target=call)
        first.start()
        assert in_the_tests.wait(20)
        second = threading.Thread(target=call)
        second.start()
        assert waits.wait(20)
        meanwhile()
        go_on.set()
        first.join(20)
        second.join(20)
    return printed, codes


def test_two_at_once_for_the_last_one(lab):
    """Both found one left; the second one, which waited for the lock, finds none."""
    rln = lab(max_self_grades_in_exam=1)
    exam()
    printed, codes = _while_one_runs(rln, lambda: None)
    assert codes == [0, 0]
    assert printed[0]['grades'] and printed[1]['grades'] is None
    assert [p['exam_self_evals']['used'] for p in printed] == [1, 1]
    assert len(log_of(rln).read_text().splitlines()) == 1


def test_the_time_runs_out_while_one_waits(lab, capsys):
    rln = lab(max_self_grades_in_exam=3)
    exam()
    printed, codes = _while_one_runs(rln, lambda: exam(started_at=ago(minutes=61)))
    assert codes == [0, 1] and len(printed) == 1
    assert NOT_IN_EXAM_MODE in capsys.readouterr().err


def test_info_json_tells_the_number(lab):
    info = json.loads(Path(params.info_filename(lab(max_self_grades_in_exam=3))).read_text())
    assert info['max_self_grades_in_exam'] == 3


def test_the_number_is_changed_during_the_exam(lab):
    """The lab file edited while the exam runs: `sre eval` reads it, and the next evaluation, a
    periodic one too, tells the GUI and the web agent (info.json)."""
    rln = lab(max_self_grades_in_exam=1)
    exam()
    assert evaluate(rln)['exam_self_evals']['left'] == 0
    path = Path(params.srelab_link_filename(rln)).resolve()
    path.write_text(path.read_text().replace('max_self_grades_in_exam = 1', 'max_self_grades_in_exam = 2'))
    later = os.stat(params.info_filename(rln)).st_mtime + 5
    os.utime(path, (later, later))
    SRE.args = SimpleNamespace(user=True, debug=False)
    with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
        eval_cmd.do_eval(running_lab_name=rln, multiples_evals=True)
    assert json.loads(Path(params.info_filename(rln)).read_text())['max_self_grades_in_exam'] == 2
    assert evaluate(rln)['exam_self_evals'] == {'max': 2, 'used': 2, 'left': 0}


def test_the_public_file_cannot_be_written(lab):
    """Only the number shown: the evaluation itself does not fail."""
    rln = lab(max_self_grades_in_exam=2)
    exam()
    with patch.object(exam_self_evals, 'write_used', side_effect=PermissionError):
        assert evaluate(rln)['exam_self_evals']['used'] == 1
