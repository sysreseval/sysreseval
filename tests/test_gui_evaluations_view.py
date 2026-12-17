"""Offscreen tests of the GUI Evaluations tab (src/sysreseval/view/evaluations_view.py):
bonus elements show "2 (Bonus)" in the Max column and their maximum is left out of the
part subtotals and of the total, in the student table and in the debug table.

And of its button (TestRunningEvaluation): hidden from the start of an evaluation until a new
one is allowed, with the start time and the seconds the evaluation has run for, then the
countdown, in its place, whatever tab is on screen; one evaluation at a time; the wrapper is a
shell script."""
import json
import os
import re
import time
from pathlib import Path

import pytest

pytest.importorskip('PySide6')
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QTranslator  # noqa: E402
from PySide6.QtWidgets import QApplication, QTabWidget, QWidget  # noqa: E402

from SRE import params  # noqa: E402
from sysreseval.view import evaluations_view  # noqa: E402
from sysreseval.view.evaluations_view import EvaluationView  # noqa: E402

_app = QApplication.instance() or QApplication([])

RUNNING = '20260101000000@@@test@@@user'
FR_QM = Path(__file__).parent.parent / 'translations' / 'sysreseval_fr.qm'

PARTS = [{'title': 'p1', 'description': 'Part one'}]
ELEMENTS = [
    {'title': 'plain', 'description': 'Plain element', 'grade': 3, 'max_grade': 4, 'grade_part': 'p1',
     'scope': params.BOTH_EVAL_SCOPE, 'bonus': False},
    {'title': 'extra', 'description': 'Extra element', 'grade': 2, 'max_grade': 2, 'grade_part': 'p1',
     'scope': params.BOTH_EVAL_SCOPE, 'bonus': True},
    {'title': 'legacy', 'description': 'Legacy element', 'grade': 1, 'max_grade': 1, 'grade_part': None,
     'scope': params.BOTH_EVAL_SCOPE},   # an element dict without the bonus key
]


def _rows(view) -> list[list[str]]:
    table = view._table
    return [[table.item(r, c).text() if table.item(r, c) else None for c in range(table.columnCount())]
            for r in range(table.rowCount())]


def _row(view, label):
    return next(r for r in _rows(view) if r[0] == label)


@pytest.fixture
def view():
    v = EvaluationView([], RUNNING, 'test')
    v._populate_table(ELEMENTS, grade_parts=PARTS, mark=20.0, maximum_mark=20)
    return v


@pytest.fixture
def debug_view():
    v = EvaluationView([], RUNNING, 'test', debug_project=True)
    v._populate_table(ELEMENTS, grade_parts=PARTS, mark=20.0, maximum_mark=20)
    return v


class TestStudentTable:
    def test_bonus_in_the_max_column(self, view):
        assert _row(view, 'Plain element') == ['Plain element', '3', '4']
        assert _row(view, 'Extra element') == ['Extra element', '2', '2 (Bonus)']
        assert _row(view, 'Legacy element') == ['Legacy element', '1', '1']

    def test_bonus_max_left_out_of_the_subtotal_and_the_total(self, view):
        assert _row(view, 'Total for Part one') == ['Total for Part one', '5', '4']
        assert _row(view, 'Total') == ['Total', '6', '5']
        assert _row(view, 'Mark') == ['Mark', '20.0 / 20', '']

    def test_letter_mode(self):
        v = EvaluationView([], RUNNING, 'test')
        letters = [dict(e, grade=None, max_grade=None, grade_letter='OK') for e in ELEMENTS]
        v._populate_table(letters, grade_parts=PARTS)
        assert _row(v, 'Extra element') == ['Extra element', 'OK', '(Bonus)']
        assert _row(v, 'Plain element') == ['Plain element', 'OK', '']

    def test_french(self):
        translator = QTranslator()
        assert translator.load(str(FR_QM))
        _app.installTranslator(translator)
        try:
            v = EvaluationView([], RUNNING, 'test')
            v._populate_table(ELEMENTS, grade_parts=PARTS)
            assert _row(v, 'Extra element') == ['Extra element', '2', '2 (Bonus)']
            assert _row(v, 'Total pour Part one') == ['Total pour Part one', '5', '4']
        finally:
            _app.removeTranslator(translator)


class TestDebugTable:
    def test_bonus_in_the_max_column(self, debug_view):
        assert _row(debug_view, 'Extra element') == ['Extra element', 'both', '2', '2', '2 (Bonus)']
        assert _row(debug_view, 'Plain element') == ['Plain element', 'both', '3', '3', '4']

    def test_bonus_max_left_out_of_the_totals(self, debug_view):
        assert _row(debug_view, 'Total for Part one') == ['Total for Part one', '', '5', '5', '4']
        assert _row(debug_view, 'Total (self)') == ['Total (self)', '', '6', '', '5']
        assert _row(debug_view, 'Total (exo)') == ['Total (exo)', '', '', '6', '5']

    def test_bonus_of_one_scope_only(self):
        v = EvaluationView([], RUNNING, 'test', debug_project=True)
        elements = [dict(ELEMENTS[0]), dict(ELEMENTS[1], scope=params.SELF_EVAL_SCOPE)]
        v._populate_table(elements, grade_parts=PARTS)
        assert _row(v, 'Extra element') == ['Extra element', 'self', '2', '', '2 (Bonus)']
        assert _row(v, 'Total (self)') == ['Total (self)', '', '5', '', '4']
        assert _row(v, 'Total (exo)') == ['Total (exo)', '', '', '3', '4']


# ---------------------------------------------------------------------------------------------
# The button and the evaluation it starts
# ---------------------------------------------------------------------------------------------

RESULT = {'grades': ELEMENTS, 'grade_parts': PARTS, 'mark': None, 'maximum_mark': None}
STARTED_AT = re.compile(r'^Evaluation started at (\d\d:\d\d:\d\d), running for (\d+) s$')


def _pump(predicate, timeout=5.0):
    """Process Qt events until *predicate* holds (or the timeout passes); return its last value."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _app.processEvents()
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


class _Wrapper:
    """A stand-in for sre-wrapper: each call appends its arguments to ``calls``; the default
    script then waits for ``release()`` and prints the answer given to ``answers()``."""

    def __init__(self, tmp_path, monkeypatch):
        self._dir = tmp_path
        self.calls = tmp_path / 'calls'
        self.pid = tmp_path / 'pid'
        self._release = tmp_path / 'release'
        self._answer = tmp_path / 'answer.json'
        self.script = tmp_path / 'sre-wrapper'
        monkeypatch.setattr(params, 'sre_wrapper', str(self.script))
        self.answers(dict(RESULT, delay_before_self_grade=0))

    def _write(self, body: str):
        self.script.write_text(f'#!/bin/sh\necho "$@" >> "{self.calls}"\necho $$ > "{self.pid}"\n{body}\n')
        self.script.chmod(0o755)

    def answers(self, answer: dict):
        self._answer.write_text(json.dumps(answer))
        self._write(f'while [ ! -e "{self._release}" ]; do sleep 0.05; done\ncat "{self._answer}"')

    def runs(self, body: str):
        self._write(body)

    def release(self):
        self._release.touch()

    def hold(self):
        """The next call waits again."""
        self._release.unlink(missing_ok=True)

    def call_lines(self) -> list[str]:
        return self.calls.read_text().splitlines() if self.calls.exists() else []


def _button_shown(view) -> bool:
    return not view.start_button.isHidden() and view._status_label.isHidden()


def _status(view) -> str | None:
    """The text standing in place of the button, None when the button is there."""
    if view.start_button.isHidden() and not view._status_label.isHidden():
        return view._status_label.text()
    return None


def _running(view) -> tuple[str, int]:
    """The start time and the count of seconds of the message standing in place of the button."""
    found = STARTED_AT.match(_status(view) or '')
    assert found, _status(view)
    return found.group(1), int(found.group(2))


def _wait_started(view, wrapper):
    assert _pump(lambda: len(wrapper.call_lines()) == 1)
    assert view._process is not None


def _wait_ended(view):
    assert _pump(lambda: view._process is None)


class TestRunningEvaluation:
    @pytest.fixture(autouse=True)
    def no_cooldown_left(self):
        evaluations_view._delay_registry.clear()
        yield
        evaluations_view._delay_registry.clear()

    @pytest.fixture
    def wrapper(self, tmp_path, monkeypatch):
        return _Wrapper(tmp_path, monkeypatch)

    def test_the_button_before_any_evaluation(self, wrapper):
        view = EvaluationView([], RUNNING, 'test')
        assert _button_shown(view) and view.start_button.isEnabled()

    def test_a_click_hides_the_button_and_tells_the_start_time(self, wrapper):
        view = EvaluationView([], RUNNING, 'test')
        view.start_button.click()
        _wait_started(view, wrapper)
        started, seconds = _running(view)
        assert seconds in (0, 1)        # just started (the wrapper may take a moment to run)
        assert started == view._started_at.strftime('%H:%M:%S')
        assert wrapper.call_lines() == [f'eval --auto-eval {RUNNING}']
        wrapper.release()
        _wait_ended(view)

    def test_the_seconds_the_evaluation_has_run_for(self, wrapper):
        """The count follows the clock, from the start of the evaluation and of each one."""
        view = EvaluationView([], RUNNING, 'test')
        view.start_button.click()
        _wait_started(view, wrapper)
        started, _ = _running(view)
        for ago, shown in ((0.0, 0), (0.4, 0), (0.6, 1), (41.0, 41), (41.96, 42), (119.2, 119)):
            view._started_clock = time.monotonic() - ago
            view._sync_display()
            assert _running(view) == (started, shown), ago
        view._started_clock = time.monotonic() + 5     # a clock that would give less than nothing
        view._sync_display()
        assert _running(view) == (started, 0)
        view._started_clock = time.monotonic() - 41
        wrapper.release()
        _wait_ended(view)
        assert _button_shown(view)

        wrapper.hold()
        view.start_button.click()           # the next one counts from its own start
        assert _pump(lambda: len(wrapper.call_lines()) == 2)
        assert view._process is not None and _running(view)[1] in (0, 1)
        wrapper.release()
        _wait_ended(view)

    def test_the_count_goes_up_by_itself(self, wrapper):
        """The timer of the view, started again with the evaluation: one tick per second of it,
        wherever the ticks of the view fell before (here half a second away)."""
        view = EvaluationView([], RUNNING, 'test')
        _pump(lambda: False, timeout=0.5)
        view.start_button.click()
        # started again by the click: a whole period to its next tick (half of one otherwise)
        assert view._poll_timer.remainingTime() > 750
        _wait_started(view, wrapper)
        started, _ = _running(view)
        seen = {}

        def counted(seconds):
            if _running(view)[1] >= seconds:
                seen.setdefault(seconds, time.monotonic() - view._started_clock)
            return seconds in seen

        assert _pump(lambda: counted(1), timeout=1.6) and _running(view) == (started, 1)
        assert _pump(lambda: counted(2), timeout=1.6) and _running(view) == (started, 2)
        # each tick on its second, as near as Qt puts it: a timer of the default type (coarse)
        # has each of its ticks moved by up to 5 % of the period towards a half second of the
        # clock, so the first one of this 1 s timer comes from 0.95 s on and the second one from
        # 1.90 s on (measured: 1.9000 s for three starts in ten; 1.9 as the bound failed one run)
        assert 0.9 < seen[1] < 1.4 and 1.85 < seen[2] < 2.4, seen
        wrapper.release()
        _wait_ended(view)

    def test_the_button_stays_hidden_while_another_tab_is_shown(self, wrapper):
        """The fault of before: the timer of the view gave the button back, enabled, within a
        second of the tab being left, and a second click then started a second evaluation."""
        tabs = QTabWidget()
        view = EvaluationView([], RUNNING, 'test')
        tabs.addTab(view, 'Evaluation')
        tabs.addTab(QWidget(), 'Other')
        tabs.show()
        view.start_button.click()
        _wait_started(view, wrapper)
        started, _ = _running(view)

        tabs.setCurrentIndex(1)
        _pump(lambda: False, timeout=1.3)       # more than one tick of the view's own timer
        at, seconds = _running(view)            # counted while the tab is not on screen
        assert at == started and seconds >= 1
        view._sync_display()
        at, seconds = _running(view)
        assert at == started and seconds in (1, 2)

        tabs.setCurrentIndex(0)
        _pump(lambda: False, timeout=0.1)
        assert not view.start_button.isVisible() and view._status_label.isVisible()
        assert _running(view)[0] == started

        view.start_button.click()               # whatever the button, one evaluation at a time
        view._start_eval()
        _pump(lambda: False, timeout=0.3)
        assert len(wrapper.call_lines()) == 1

        wrapper.release()
        _wait_ended(view)
        assert _button_shown(view)
        assert _row(view, 'Plain element') == ['Plain element', '3', '4']

    def test_the_countdown_then_the_button_after_a_result(self, wrapper):
        wrapper.answers(dict(RESULT, delay_before_self_grade=30))
        view = EvaluationView([], RUNNING, 'test')
        view.start_button.click()
        _wait_started(view, wrapper)
        wrapper.release()
        _wait_ended(view)
        assert _row(view, 'Plain element') == ['Plain element', '3', '4']
        assert _status(view) == 'Next evaluation allowed in 30 s'

        start, total = evaluations_view._delay_registry['test']
        evaluations_view._delay_registry['test'] = (start - 20, total)
        view._sync_display()
        assert _status(view) == 'Next evaluation allowed in 10 s'

        evaluations_view._delay_registry['test'] = (start - 31, total)
        view._sync_display()
        assert _button_shown(view) and view.start_button.isEnabled()
        assert 'test' not in evaluations_view._delay_registry

    def test_the_button_at_once_without_cooldown(self, wrapper):
        view = EvaluationView([], RUNNING, 'test')
        view.start_button.click()
        _wait_started(view, wrapper)
        wrapper.release()
        _wait_ended(view)
        assert _button_shown(view) and view.start_button.isEnabled()
        assert _row(view, 'Total') == ['Total', '6', '5']

    def test_a_second_evaluation_after_the_first(self, wrapper):
        view = EvaluationView([], RUNNING, 'test')
        wrapper.release()
        for count in (1, 2):
            view.start_button.click()
            assert _pump(lambda: len(wrapper.call_lines()) == count)
            _wait_ended(view)
            assert _button_shown(view)

    def test_the_cooldown_is_shared_by_the_projects_of_a_lab(self, wrapper):
        wrapper.answers(dict(RESULT, delay_before_self_grade=30))
        view = EvaluationView([], RUNNING, 'test')
        same_lab = EvaluationView([], '20260101000001@@@test@@@user', 'test')
        other_lab = EvaluationView([], '20260101000002@@@other@@@user', 'other')
        view.start_button.click()
        _wait_started(view, wrapper)
        assert _button_shown(same_lab)      # nothing tells it before the result
        wrapper.release()
        _wait_ended(view)
        same_lab._sync_display()
        other_lab._sync_display()
        assert _status(same_lab) == 'Next evaluation allowed in 30 s'
        assert _button_shown(other_lab)

    def test_the_number_an_exam_leaves(self, wrapper):
        """The button says how many are left, the answer of `sre eval` moves the number at once,
        and nothing can be started once none is left (the result stays on screen)."""
        view = EvaluationView([], RUNNING, 'test')
        assert view.start_button.text() == 'Start evaluation'
        view.set_exam_self_evals({'max': 2, 'used': 0, 'left': 2})
        assert view.start_button.text() == 'Start evaluation (2 of 2 left)' and _button_shown(view)
        for used, calls in ((1, 1), (2, 2)):
            wrapper.answers(dict(RESULT, delay_before_self_grade=30,
                                 exam_self_evals={'max': 2, 'used': used, 'left': 2 - used}))
            wrapper.release()
            view.start_button.click()
            assert _pump(lambda: len(wrapper.call_lines()) == calls)
            _wait_ended(view)
            if used == 1:       # the cooldown first, then the button
                assert _status(view) == 'Next evaluation allowed in 30 s'
                evaluations_view._delay_registry.clear()
                view._sync_display()
                assert view.start_button.text() == 'Start evaluation (1 of 2 left)' and _button_shown(view)
        assert _status(view) == 'No evaluation left in this exam'       # never a countdown to nothing
        assert _row(view, 'Plain element') == ['Plain element', '3', '4']
        view.set_exam_self_evals({'max': 3, 'used': 2, 'left': 1})       # the number raised during the exam
        evaluations_view._delay_registry.clear()
        view._sync_display()
        assert view.start_button.text() == 'Start evaluation (1 of 3 left)' and _button_shown(view)
        view.set_exam_self_evals(None)
        assert view.start_button.text() == 'Start evaluation'

    def test_a_refusal_because_none_is_left(self, wrapper):
        """Another window of the same student used the last one."""
        wrapper.runs('echo \'{"grades": null, "delay_before_self_grade": 0, '
                     '"exam_self_evals": {"max": 1, "used": 1, "left": 0}}\'')
        view = EvaluationView([], RUNNING, 'test')
        view._populate_table(ELEMENTS, grade_parts=PARTS)
        view.set_exam_self_evals({'max': 1, 'used': 0, 'left': 1})
        view.start_button.click()
        assert _pump(lambda: bool(wrapper.call_lines()))
        _wait_ended(view)
        assert _status(view) == 'No evaluation left in this exam'
        assert _row(view, 'Plain element') == ['Plain element', '3', '4']

    @pytest.mark.parametrize('qm, button, none_left', [
        ('sysreseval_fr.qm', "Lancer l'évaluation (reste 2 sur 3)",
         "Plus aucune évaluation disponible pour cet examen"),
        ('sysreseval_de.qm', 'Bewertung starten (noch 2 von 3)',
         'Keine Bewertung mehr in dieser Prüfung verfügbar'),
    ])
    def test_the_number_in_the_language_of_the_interface(self, qm, button, none_left):
        translator = QTranslator()
        assert translator.load(str(FR_QM.parent / qm))
        view = EvaluationView([], RUNNING, 'test')
        view.set_exam_self_evals({'max': 3, 'used': 1, 'left': 2})
        _app.installTranslator(translator)
        try:
            _app.sendEvent(view, QEvent(QEvent.Type.LanguageChange))
            assert view.start_button.text() == button
            view.set_exam_self_evals({'max': 3, 'used': 3, 'left': 0})
            assert _status(view) == none_left
        finally:
            _app.removeTranslator(translator)

    def test_an_error_brings_the_button_back(self, wrapper):
        wrapper.runs('echo "sre: no such project" >&2\nexit 1')
        view = EvaluationView([], RUNNING, 'test')
        view.start_button.click()
        assert _pump(lambda: bool(wrapper.call_lines()))
        _wait_ended(view)
        assert _rows(view)[0][0] == 'Error: exit 1: sre: no such project'
        assert _button_shown(view) and view.start_button.isEnabled()

    def test_an_answer_that_is_not_json(self, wrapper):
        wrapper.runs('echo "not json"')
        view = EvaluationView([], RUNNING, 'test')
        view.start_button.click()
        assert _pump(lambda: bool(wrapper.call_lines()))
        _wait_ended(view)
        assert _rows(view)[0][0].startswith('Error: ')
        assert _button_shown(view)

    def test_a_refused_evaluation_keeps_the_result_shown(self, wrapper):
        """The answer of `sre eval --auto-eval` during the cooldown: no grades, the delay left."""
        wrapper.runs('echo \'{"grades": null, "delay_before_self_grade": 12}\'')
        view = EvaluationView([], RUNNING, 'test')
        view._populate_table(ELEMENTS, grade_parts=PARTS)
        view.start_button.click()
        assert _pump(lambda: bool(wrapper.call_lines()))
        _wait_ended(view)
        assert _row(view, 'Plain element') == ['Plain element', '3', '4']
        assert _status(view) == 'Next evaluation allowed in 12 s'

    def test_an_evaluation_that_lasts_too_long_is_ended(self, wrapper, monkeypatch):
        monkeypatch.setattr(evaluations_view, 'EVAL_TIMEOUT_MS', 60_000)
        wrapper.runs('exec sleep 30')
        view = EvaluationView([], RUNNING, 'test')
        view.start_button.click()
        assert _pump(lambda: wrapper.pid.exists() and wrapper.pid.read_text().strip())
        pid = int(wrapper.pid.read_text())
        assert view._timeout_timer.isActive() and view._timeout_timer.interval() == 60_000
        view._timeout_timer.start(0)        # the time is up (a script run for the first time
        _wait_ended(view)                   # may need more than a short real timeout to start)
        assert _rows(view)[0][0] == 'Error: timed out after 60 seconds'
        assert _button_shown(view) and not view._timeout_timer.isActive()
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)

    def test_a_wrapper_that_cannot_be_started(self, wrapper, monkeypatch, tmp_path):
        monkeypatch.setattr(params, 'sre_wrapper', str(tmp_path / 'missing'))
        view = EvaluationView([], RUNNING, 'test')
        view.start_button.click()
        _wait_ended(view)
        assert _rows(view)[0][0].startswith('Error: ')
        assert _button_shown(view) and view.start_button.isEnabled()

    @pytest.mark.parametrize('qm, pattern', [
        ('sysreseval_fr.qm', r'^Évaluation lancée à \d\d:\d\d:\d\d, en cours depuis \d+ s$'),
        ('sysreseval_de.qm', r'^Bewertung gestartet um \d\d:\d\d:\d\d, läuft seit \d+ s$'),
    ])
    def test_the_start_time_in_the_language_of_the_interface(self, wrapper, qm, pattern):
        translator = QTranslator()
        assert translator.load(str(FR_QM.parent / qm))
        view = EvaluationView([], RUNNING, 'test')
        view.start_button.click()
        _wait_started(view, wrapper)
        assert STARTED_AT.match(_status(view))
        _app.installTranslator(translator)      # the language changed while it runs
        try:
            _pump(lambda: False, timeout=0.1)
            assert re.match(pattern, _status(view))
        finally:
            _app.removeTranslator(translator)
        wrapper.release()
        _wait_ended(view)

    def test_the_view_deleted_while_its_evaluation_runs(self, wrapper, capfd):
        """The GUI ended during an evaluation (the window destroys its views): the wrapper is
        ended with the view and nothing is called on what is being destroyed."""
        wrapper.runs('exec sleep 30')
        window = QWidget()
        view = EvaluationView([], RUNNING, 'test', parent=window)
        view.start_button.click()
        assert _pump(lambda: wrapper.pid.exists() and wrapper.pid.read_text().strip())
        pid = int(wrapper.pid.read_text())
        capfd.readouterr()
        window.deleteLater()                # as Qt does: the view goes with its parent
        # a deferred delete asked from here is never run by processEvents(): sent by name
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        with pytest.raises(RuntimeError):   # PySide's answer for a view that is gone
            view.isHidden()

        def gone():
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            return False

        assert _pump(gone)
        _pump(lambda: False, timeout=0.2)
        err = capfd.readouterr().err
        assert 'Traceback' not in err and 'Error' not in err
