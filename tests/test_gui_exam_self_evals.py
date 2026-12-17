"""The self-evaluations an exam leaves, in the Qt GUI (`ProjectWidget`): the Evaluation tab comes
with the start of the exam when the lab allows a number of them, and follows what `sre eval` left
in the project, after a restart of the GUI too.  Offscreen Qt; the siblings of the Evaluation view
are stubbed where they need Linux."""
import json
import os
import sys
import types

import pytest

pytest.importorskip('PySide6')
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import Signal  # noqa: E402
from PySide6.QtWidgets import QApplication, QWidget  # noqa: E402

from SRE import exam_self_evals, params  # noqa: E402

_app = QApplication.instance() or QApplication([])

RUNNING = '20260101000000@@@exam@@@user'
STARTED = '2026-12-17T09:00:00.123456'


class _Terminals(QWidget):
    """terminals_view loads libc.so.6: not on every system."""
    changed = Signal()

    def __init__(self, *args, **kwargs):
        super().__init__()

    def update_data(self, *args):
        pass


@pytest.fixture
def project_widget(monkeypatch):
    if sys.platform != 'linux':
        stub = types.ModuleType('sysreseval.view.terminals_view')
        stub.TerminalsView = _Terminals
        monkeypatch.setitem(sys.modules, 'sysreseval.view.terminals_view', stub)
        monkeypatch.delitem(sys.modules, 'sysreseval.project_widget', raising=False)
    from sysreseval import project_widget
    yield project_widget.ProjectWidget
    if sys.platform != 'linux':
        sys.modules.pop('sysreseval.project_widget', None)


@pytest.fixture
def project(tmp_pub_dir):
    from pathlib import Path
    directory = Path(params.sre_projects_dir) / RUNNING
    directory.mkdir(parents=True)

    def write(**keys):
        info = {'lab_name': 'exam', 'lab_hash': 'h', 'title': 'Exam', 'informations': '', 'machines': [],
                'questions': [], 'allow_self_grade': False, 'max_self_grades_in_exam': 2, **keys}
        (directory / params.info_json_name).write_text(json.dumps(info))
        return directory
    return write


def shown(widget) -> bool:
    return widget._tabs.isTabVisible(widget._tabs.indexOf(widget._eval_view))


def button(widget) -> str | None:
    """The text of the button, None when something stands in its place."""
    view = widget._eval_view
    return None if view.start_button.isHidden() else view.start_button.text()


def test_the_tab_comes_with_the_exam(project_widget, project):
    widget = project_widget(project())
    assert not shown(widget)                        # outside an exam: allow_self_grade = False
    widget.set_exam_mode(True)
    assert not shown(widget)                        # before the start
    widget.set_exam_mode(True, STARTED)
    assert shown(widget) and button(widget) == 'Start evaluation (2 of 2 left)'
    widget.set_exam_mode(False)
    assert not shown(widget) and button(widget) == 'Start evaluation'


@pytest.mark.parametrize('number', [0, None, 'two'])
def test_no_tab_without_a_number(project_widget, project, number):
    widget = project_widget(project(max_self_grades_in_exam=number, allow_self_grade=True))
    assert shown(widget)
    widget.set_exam_mode(True, STARTED)
    assert not shown(widget)


def test_the_number_used_is_read_in_the_project(project_widget, project):
    directory = project()
    used = str(directory / params.exam_self_evals_name)
    exam_self_evals.write_used(used, STARTED, 1)        # before this GUI was started
    widget = project_widget(directory)
    widget.set_exam_mode(True, STARTED)
    assert button(widget) == 'Start evaluation (1 of 2 left)'
    exam_self_evals.write_used(used, STARTED, 2)
    widget.set_exam_mode(True, STARTED)                 # the tick of the next second
    assert button(widget) is None
    assert widget._eval_view._status_label.text() == 'No evaluation left in this exam'
    widget.set_exam_mode(True, '2026-12-18T09:00:00')   # another exam
    assert button(widget) == 'Start evaluation (2 of 2 left)'


def test_the_number_is_raised_during_the_exam(project_widget, project):
    directory = project()
    exam_self_evals.write_used(str(directory / params.exam_self_evals_name), STARTED, 2)
    widget = project_widget(directory)
    widget.set_exam_mode(True, STARTED)
    assert button(widget) is None
    os.utime(directory / params.info_json_name, (1, 1))
    widget.refresh()
    project(max_self_grades_in_exam=4)
    assert widget.refresh() is True
    widget.set_exam_mode(True, STARTED)
    assert button(widget) == 'Start evaluation (2 of 4 left)'
