"""
The exam commands the GUI runs by itself are never refused by `sre`.

In user mode `sre pre-start-exam` and `sre start-exam` refuse a call that comes before the time
of the exam (``utils.exam_start_refusal``, ``test_exam_start_time.py``): a student who types them
gets nothing early.  The GUI runs the same two commands through `sre-wrapper`, without looking
at their result: a call of its own that `sre` refused would leave the exam on "The machines are
starting".  So the rule of the commands is the one of the GUI, and these tests hold the two
together: the real main window is given an ``exam.json`` and a clock, and each command it
launches is asked of the rule at that same clock.

The same for `sre end-exam`, refused to a student before the end of the exam
(``utils.exam_end_refusal``, ``test_exam_end_time.py``): the GUI runs it once, when its phase
becomes "ended", and a refused call would leave the exam without its final evaluation.

The main window loads libc.so.6 (the terminals view): Linux only.  Offscreen Qt.
"""
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

if sys.platform != 'linux':
    pytest.skip("the GUI loads libc.so.6: Linux only", allow_module_level=True)
pytest.importorskip('PySide6')
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtWidgets import QApplication  # noqa: E402

from SRE import params, utils  # noqa: E402

_app = QApplication.instance() or QApplication([])

NOW = datetime(2026, 3, 10, 14, 0, 0)
WINDOW = params.max_duration_between_exam_pre_start_and_start
LABS = [['sre/dhcp.py', None]]
MORE_LABS = [['sre/dhcp.py', None], ['sre/dns1.py', None]]
PRE_START, START, END = 'pre-start-exam', 'start-exam', 'end-exam'
DEFAULT = params.default_exam_duration


def at(**delta) -> str:
    return (NOW + timedelta(**delta)).isoformat()


class Gui:
    """The main window, the commands it launched, and its clock."""

    def __init__(self, window, clock, launched):
        self.window, self.clock, self.launched = window, clock, launched
        self.path = Path(params.sre_pub_dir) / params.exam_json_name

    def fresh(self):
        """As a GUI that has just started: no exam seen yet."""
        self.path.unlink(missing_ok=True)
        self.window._update_exam_state()
        assert self.window._exam_data is None
        self.launched.clear()

    def tick(self, exam: dict, *, ready: bool, now: datetime = NOW, commands=(PRE_START, START)) -> list:
        """One second of the window with *exam* in exam.json at *now*, the projects of the exam
        there (*ready*) or not: those of *commands* it launched."""
        self.path.write_text(json.dumps(exam))
        self.clock.at = now
        self.window._projects_ready = lambda exam_data: ready
        self.launched.clear()
        self.window._update_exam_state()
        return [command for command in self.launched if command in commands]


@pytest.fixture
def gui(tmp_pub_dir, monkeypatch):
    from sysreseval import main_window

    class Clock(datetime):
        at = NOW

        @classmethod
        def now(cls, tz=None):
            return cls.at

    launched = []

    def popen(cmd, **kwargs):
        assert cmd[0] == params.sre_wrapper
        launched.append(cmd[1])
        return SimpleNamespace(poll=lambda: 0)

    # the window launches its commands with Popen alone; anything else of the module would fail here
    monkeypatch.setattr(main_window, 'subprocess', SimpleNamespace(Popen=popen, DEVNULL=subprocess.DEVNULL))
    monkeypatch.setattr(main_window, 'datetime', Clock)
    monkeypatch.setattr(main_window.util, 'local_username', lambda: 'user')
    Path(params.sre_projects_dir).mkdir(parents=True, exist_ok=True)
    win = main_window.MainWindow()
    win._timer.stop()
    yield Gui(win, Clock, launched)
    win.close()
    win.deleteLater()
    _app.processEvents()


def refusal(exam, command, now=NOW) -> str:
    return utils.exam_start_refusal(exam, pre_start=(command == PRE_START), now=now)


STARTS = [None, 'soon', at(hours=3), at(seconds=WINDOW + 1), at(seconds=WINDOW), at(seconds=WINDOW - 1),
          at(seconds=1), at(), at(seconds=-1), at(hours=-2)]
OTHER_KEYS = [
    {},
    {'duration': 60},
    {'pre_start_date': [at(minutes=-3)]},
    {'started_at': at(minutes=-10), 'duration': 60},
    {'started_at': at(minutes=-10), 'pre_start_date': [at(minutes=-11)], 'duration': 60},
    {'started_at': at(hours=-3), 'duration': 60},                      # its time is over
    {'end_before': at(hours=-1)},                                      # ended
    {'end_before': at(hours=5), 'eval_interval': 60},
]


def exams():
    for start in STARTS:
        for keys in OTHER_KEYS:
            exam = {'labs': LABS, **keys}
            if start is not None:
                exam['start_after'] = start
            yield exam


class TestACommandOfTheGuiIsNeverRefused:
    def test_a_gui_that_meets_the_exam(self, gui):
        """Every exam file, the projects of the exam there or not: what the window launches in
        its first second with it is allowed at that second."""
        wrong, launches = [], 0
        for exam in exams():
            for ready in (False, True):
                gui.fresh()
                for command in gui.tick(exam, ready=ready):
                    launches += 1
                    if refusal(exam, command):
                        wrong.append((command, ready, exam, refusal(exam, command)))
        assert wrong == []
        assert launches > 40                    # the table does make the window launch commands

    def test_the_seconds_before_the_start(self, gui):
        """One GUI through the last two minutes, second by second, the labs starting when the
        command has run: the labs a minute before the start, the clock at the start, each
        allowed when launched, and refused to a student the second before."""
        exam = {'labs': LABS, 'start_after': at(seconds=120), 'duration': 60}
        gui.fresh()
        seen, ready = {}, False
        for second in range(0, 125):
            now = NOW + timedelta(seconds=second)
            for command in gui.tick(exam, ready=ready, now=now):
                assert command not in seen and refusal(exam, command, now) == ''
                assert refusal(exam, command, now - timedelta(seconds=1)) == utils.EXAM_NOT_OPEN
                seen[command] = second
                if command == PRE_START:        # what the command does: the labs, then its date
                    ready = True
                    exam = {**exam, 'pre_start_date': [now.isoformat()]}
                else:
                    exam = {**exam, 'started_at': now.isoformat()}
        assert seen == {PRE_START: 120 - WINDOW, START: 120}

    def test_the_labs_change_after_the_start_was_moved(self, gui):
        """The web site keeps what the commands wrote through an edit: a start moved three hours
        later after the labs were started, then one more lab.  The window starts the labs again
        at once; the first pre-start has run, so the command serves it."""
        exam = {'labs': LABS, 'start_after': at(seconds=30)}
        gui.fresh()
        assert gui.tick(exam, ready=False) == [PRE_START]
        exam = {**exam, 'pre_start_date': [at()]}
        assert gui.tick(exam, ready=True) == []
        moved = {**exam, 'start_after': at(hours=3), 'labs': MORE_LABS}
        assert gui.tick(moved, ready=False) == [PRE_START]
        assert refusal(moved, PRE_START) == ''
        assert refusal(moved, START) == utils.EXAM_NOT_OPEN          # and the window does not ask for it
        assert gui.tick(moved, ready=True) == []

    def test_the_labs_change_during_an_exam_whose_start_was_moved(self, gui):
        """The same edit once the exam runs: the file keeps `started_at`, the exam goes on."""
        exam = {'labs': LABS, 'start_after': at(hours=3), 'started_at': at(minutes=-10), 'duration': 60,
                'pre_start_date': [at(minutes=-11)]}
        gui.fresh()
        assert gui.tick(exam, ready=True) == []
        more = {**exam, 'labs': MORE_LABS}
        assert gui.tick(more, ready=False) == [PRE_START]
        assert refusal(more, PRE_START) == ''

    def test_the_labs_change_in_an_exam_started_before_its_time(self, gui):
        """An exam the instructor started by hand before its time (a file that says `started_at`
        and a start still ahead, nothing else): for the window the exam runs, and a lab added
        is started at once.  An exam that has started is open to the command."""
        exam = {'labs': LABS, 'start_after': at(hours=3), 'started_at': at(minutes=-10), 'duration': 60}
        gui.fresh()
        assert gui.tick(exam, ready=True) == []
        more = {**exam, 'labs': MORE_LABS}
        assert gui.tick(more, ready=False) == [PRE_START]
        assert refusal(more, PRE_START) == ''

    def test_a_gui_started_after_the_labs(self, gui):
        """The student logs in again in the last minute: the labs are there, the window asks for
        them once more (the command keeps them), and for the clock at the start only."""
        exam = {'labs': LABS, 'start_after': at(seconds=30), 'pre_start_date': [at(seconds=-20)]}
        gui.fresh()
        assert gui.tick(exam, ready=True) == [PRE_START]
        assert refusal(exam, PRE_START) == ''
        assert gui.tick(exam, ready=True, now=NOW + timedelta(seconds=29)) == []
        later = NOW + timedelta(seconds=30)
        assert gui.tick(exam, ready=True, now=later) == [START]
        assert refusal(exam, START, later) == ''


class TestTheCommandsOpenWhenTheGuiRunsThem:
    """For an exam nothing has been run for yet, the rule is no wider than the GUI: a command is
    allowed at the very second the window would launch it, not before."""

    @pytest.mark.parametrize('start', [s for s in STARTS if s not in (None, 'soon')])
    def test_the_labs_and_the_clock(self, gui, start):
        exam = {'labs': LABS, 'start_after': start, 'duration': 60}
        gui.fresh()
        launched = gui.tick(exam, ready=True)
        assert (PRE_START in launched) == (refusal(exam, PRE_START) == '')
        assert (START in launched) == (refusal(exam, START) == '')

    @pytest.mark.parametrize('hours', [5, -5])
    @pytest.mark.parametrize('seconds', [3 * 3600, WINDOW + 1, WINDOW, 30, 0, -1])
    def test_a_start_written_with_an_offset(self, gui, hours, seconds):
        """A start written in another time zone, with its offset: both sides obey the offset, so
        the same instant opens the command and makes the window launch it."""
        zone = timezone(NOW.astimezone().utcoffset() + timedelta(hours=hours))
        start = (NOW + timedelta(seconds=seconds)).astimezone(zone).isoformat()
        assert start[-6] in '+-'                    # written with its offset
        exam = {'labs': LABS, 'start_after': start, 'duration': 60}
        gui.fresh()
        launched = gui.tick(exam, ready=True)
        assert (PRE_START in launched) == (refusal(exam, PRE_START) == '') == (seconds <= WINDOW)
        assert (START in launched) == (refusal(exam, START) == '') == (seconds <= 0)

    def test_an_exam_without_a_start(self, gui):
        exam = {'labs': LABS, 'duration': 60}
        gui.fresh()
        assert gui.tick(exam, ready=True) == [PRE_START, START]
        assert refusal(exam, PRE_START) == '' and refusal(exam, START) == ''

    def test_a_start_that_cannot_be_read(self, gui):
        exam = {'labs': LABS, 'start_after': 'soon'}
        gui.fresh()
        assert gui.tick(exam, ready=True) == []
        assert refusal(exam, PRE_START) == utils.EXAM_TIME_UNREADABLE == refusal(exam, START)


# -- the end ---------------------------------------------------------------------------------------

def end_refusal(exam, now=NOW) -> str:
    return utils.exam_end_refusal(exam, now=now)


FAR = timezone(timedelta(hours=11, minutes=30))

# the keys that give an exam its end, or do not
END_KEYS = [
    {'started_at': at(minutes=-61), 'duration': 60},
    {'started_at': at(minutes=-60), 'duration': 60},
    {'started_at': at(minutes=-60, microseconds=1), 'duration': 60},
    {'started_at': at(minutes=-59), 'duration': 60},
    {'started_at': at(minutes=-DEFAULT)},                           # no duration: the default one
    {'started_at': at(minutes=-DEFAULT + 1)},
    {'started_at': at(minutes=-DEFAULT), 'duration': 'long'},
    {'started_at': at(minutes=-30), 'duration': '20'},
    {'started_at': at(minutes=-30), 'duration': None},
    {'started_at': 'soon', 'duration': 0},
    {'started_at': 'soon', 'end_before': at(seconds=-1)},
    {'end_before': at()},
    {'end_before': at(microseconds=1)},
    {'end_before': 'soon'},
    {'end_before': 'soon', 'started_at': at(minutes=-61), 'duration': 60},
    {'end_before': at(seconds=-1).replace('T', ' ')},
    {'end_before': (NOW + timedelta(seconds=-1)).astimezone(FAR).isoformat()},
    {'end_before': (NOW + timedelta(seconds=1)).astimezone(FAR).isoformat()},
    {'started_at': (NOW + timedelta(minutes=-61)).astimezone(FAR).isoformat(), 'duration': 60},
    {'started_at': at(minutes=-61), 'duration': 60, 'ended_at': at(minutes=-1)},
    {'started_at': at(minutes=-61), 'duration': 65, 'ended_at': at(minutes=-1)},
    {'started_at': at(minutes=-10), 'duration': 60, 'end_before': at(seconds=-1), 'eval_interval': 60},
]


def exams_with_an_end():
    yield from exams()
    for start in STARTS:
        for keys in END_KEYS:
            exam = {'labs': LABS, **keys}
            if start is not None:
                exam['start_after'] = start
            yield exam


class TestTheEndOfTheGuiIsNeverRefused:
    def test_a_gui_that_meets_the_exam(self, gui):
        """Every exam file, the projects of the exam there or not: the window launches
        `end-exam` in its first second with it exactly when the command is open to a student at
        that second.  The rule is no wider than the window, and never narrower."""
        launches = refusals = 0
        for exam in exams_with_an_end():
            for ready in (False, True):
                gui.fresh()
                launched = gui.tick(exam, ready=ready, commands=(END,))
                assert launched in ([], [END])
                assert (launched == [END]) == (end_refusal(exam) == ''), (ready, exam, end_refusal(exam))
                launches += len(launched)
                refusals += not launched
        assert launches > 100 and refusals > 100        # the table makes the window do both

    @pytest.mark.parametrize('times', [
        {'started_at': at(minutes=-59), 'duration': 60, 'pre_start_date': [at(minutes=-60)]},
        {'start_after': at(minutes=-59), 'started_at': at(minutes=-59), 'end_before': at(seconds=60)},
        {'started_at': at(minutes=-DEFAULT + 1)},
        {'start_after': at(minutes=-59), 'end_before': at(seconds=60)},     # never started
    ])
    def test_the_seconds_around_the_end(self, gui, times):
        """One GUI through the last minute of an exam and the minute after, second by second:
        `end-exam` once, at the second the command opens, and refused to a student the second
        before."""
        exam = {'labs': LABS, **times}
        gui.fresh()
        seen = []
        for second in range(0, 125):
            now = NOW + timedelta(seconds=second)
            for command in gui.tick(exam, ready=True, now=now, commands=(END,)):
                assert end_refusal(exam, now) == ''
                assert end_refusal(exam, now - timedelta(seconds=1)) == utils.EXAM_NOT_OVER
                seen.append(second)
                exam = {**exam, 'ended_at': now.isoformat()}        # what the command does
        assert seen == [60]

    def test_an_exam_that_waits_for_its_start_is_not_ended(self, gui):
        """Whatever its end says: the window waits, and the command is closed."""
        exam = {'labs': LABS, 'start_after': at(seconds=90), 'end_before': at(hours=-1)}
        gui.fresh()
        assert gui.tick(exam, ready=False, commands=(END,)) == []
        assert end_refusal(exam) == utils.EXAM_NOT_OVER

    def test_minutes_granted_after_the_end(self, gui):
        """The web site grants minutes once the exam is over: the file keeps `started_at`, has a
        longer duration and no recorded end.  The exam goes on, so the command is closed to a
        student again; the window, which ends an exam once, asks nothing more."""
        exam = {'labs': LABS, 'started_at': at(minutes=-61), 'duration': 60, 'pre_start_date': [at(minutes=-62)]}
        gui.fresh()
        assert gui.tick(exam, ready=True, commands=(END,)) == [END] and end_refusal(exam) == ''
        resumed = {**exam, 'duration': 65}
        assert gui.tick(resumed, ready=True, commands=(END,)) == []
        assert end_refusal(resumed) == utils.EXAM_NOT_OVER
        later = NOW + timedelta(minutes=5)
        assert gui.tick(resumed, ready=True, now=later, commands=(END,)) == []
        assert end_refusal(resumed, later) == ''

    def test_a_gui_started_after_the_end(self, gui):
        """The student logs in again once the exam is over: the window runs the command once
        more, which is open (one more final evaluation of their projects)."""
        exam = {'labs': LABS, 'started_at': at(minutes=-90), 'duration': 60, 'ended_at': at(minutes=-30),
                'pre_start_date': [at(minutes=-91)]}
        gui.fresh()
        assert gui.tick(exam, ready=True, commands=(END,)) == [END] and end_refusal(exam) == ''
        assert gui.tick(exam, ready=True, now=NOW + timedelta(seconds=1), commands=(END,)) == []

    def test_an_exam_set_again_after_its_end(self, gui):
        """`sre set-exam --start-after` for a new run of the same exam: the start recorded is
        gone, the window waits again, then ends that run too, each call allowed when made."""
        exam = {'labs': LABS, 'start_after': at(hours=-2), 'started_at': at(hours=-2), 'duration': 60}
        gui.fresh()
        assert gui.tick(exam, ready=True, commands=(END,)) == [END]
        again = {'labs': LABS, 'start_after': at(seconds=30), 'duration': 1}
        assert gui.tick(again, ready=True, commands=(END,)) == [] and end_refusal(again) == utils.EXAM_NOT_OVER
        start = NOW + timedelta(seconds=30)
        running = {**again, 'pre_start_date': [at()], 'started_at': start.isoformat()}
        assert gui.tick(running, ready=True, now=start, commands=(END,)) == []
        end = start + timedelta(minutes=1)
        assert end_refusal(running, end - timedelta(seconds=1)) == utils.EXAM_NOT_OVER
        assert gui.tick(running, ready=True, now=end, commands=(END,)) == [END] and end_refusal(running, end) == ''

