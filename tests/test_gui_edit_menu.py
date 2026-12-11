"""
The entries of the Edit menu of the GUI that do not apply everywhere, and their shortcuts.

Select All (Shift+Ctrl+A) and Cut (Shift+Ctrl+X) mean nothing in a terminal (the Terminals tab
with a terminal: xterm has neither), Find… searches two tabs only (``test_gui_find.py``).  The
menu shows such an entry grey **only while it is open**: a disabled action ignores its shortcut
too, and nothing tells the window that the tab shown has changed since the menu was opened.
Before, an entry greyed when the menu opened stayed disabled until it opened the next time:
after a look at the menu in the Terminals tab (where Copy and Paste are), Shift+Ctrl+A and
Shift+Ctrl+X were dead in an answer of the Questions tab.  Each action checks by itself what
the grey entry says.

The main window loads libc.so.6 (the terminals view): Linux only.  Offscreen Qt.
"""
import json
import os
import sys
from pathlib import Path

import pytest

if sys.platform != 'linux':
    pytest.skip("the GUI loads libc.so.6: Linux only", allow_module_level=True)
pytest.importorskip('PySide6')
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtTest import QTest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from SRE import params  # noqa: E402

_app = QApplication.instance() or QApplication([])

RUNNING = '20260101000000@@@test@@@user'
ANSWER = "abc def"
WITH_SHIFT = Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier


class _Terminal:
    """What ``MainWindow._active_terminal()`` gives in the Terminals tab, as far as the menu goes."""

    def __init__(self):
        self.calls = []

    def copy(self):
        self.calls.append('copy')

    def paste(self):
        self.calls.append('paste')


@pytest.fixture
def window(tmp_pub_dir, monkeypatch):
    from sysreseval import main_window
    project_dir = Path(params.sre_projects_dir) / RUNNING
    project_dir.mkdir(parents=True)
    (project_dir / params.info_json_name).write_text(json.dumps({
        "lab_name": "test", "machines": [], "informations": "A text.",
        "questions": [{"title": "Question", "description": "Why?", "question_hash": "h1", "order": 100,
                       "question_type": 1}]}))
    monkeypatch.setattr(main_window.util, 'local_username', lambda: 'user')
    win = main_window.MainWindow()
    win._timer.stop()
    win.show()
    _app.processEvents()
    yield win
    win.close()
    win.deleteLater()
    _app.processEvents()


@pytest.fixture
def answer(window):
    """The answer field of the question, with a text, holding the keyboard."""
    project = window.tabs.currentWidget()
    project._tabs.setCurrentWidget(project._questions_view)
    field = project._questions_view.answer_text
    field.setPlainText(ANSWER)
    window.activateWindow()
    field.setFocus()
    _app.processEvents()
    assert field.hasFocus() and not field.textCursor().hasSelection()
    return field


def _menu_looked_at_in_a_terminal(window, monkeypatch):
    """The Edit menu opened and closed while a terminal is the active one; then no terminal."""
    with monkeypatch.context() as during:
        during.setattr(window, '_active_terminal', _Terminal)
        window._edit_menu.aboutToShow.emit()
        assert not window._select_all_action.isEnabled() and not window._cut_action.isEnabled()
        window._edit_menu.aboutToHide.emit()


def _entries(window) -> dict:
    return {name: getattr(window, f'_{name}_action').isEnabled()
            for name in ('select_all', 'cut', 'copy', 'paste', 'find')}


class TestGreyOnlyWhileTheMenuIsOpen:
    def test_every_entry_enabled_before_the_menu_was_ever_opened(self, window):
        assert all(_entries(window).values())

    def test_in_a_terminal_select_all_and_cut_are_grey_in_the_menu(self, window, monkeypatch):
        project = window.tabs.currentWidget()
        project._tabs.setCurrentWidget(project._schema_view)    # any tab Find does not search
        monkeypatch.setattr(window, '_active_terminal', _Terminal)
        window._edit_menu.aboutToShow.emit()
        assert _entries(window) == {'select_all': False, 'cut': False, 'copy': True, 'paste': True,
                                    'find': False}

    def test_enabled_again_once_the_menu_is_closed(self, window, monkeypatch):
        _menu_looked_at_in_a_terminal(window, monkeypatch)
        assert all(_entries(window).values())

    def test_outside_a_terminal_nothing_is_grey_but_find_on_its_tabs(self, window):
        project = window.tabs.currentWidget()
        project._tabs.setCurrentWidget(project._schema_view)
        window._edit_menu.aboutToShow.emit()
        assert _entries(window) == {'select_all': True, 'cut': True, 'copy': True, 'paste': True, 'find': False}
        window._edit_menu.aboutToHide.emit()
        project._tabs.setCurrentWidget(project._questions_view)
        window._edit_menu.aboutToShow.emit()
        assert all(_entries(window).values())


class TestTheShortcutsAfterTheMenuWasOpenedInATerminal:
    """The defect: both shortcuts dead in a text field until the menu was opened again."""

    def test_select_all(self, window, answer, monkeypatch):
        _menu_looked_at_in_a_terminal(window, monkeypatch)
        QTest.keyClick(answer, Qt.Key.Key_A, WITH_SHIFT)
        _app.processEvents()
        assert answer.textCursor().selectedText() == ANSWER

    def test_cut(self, window, answer, monkeypatch):
        QApplication.clipboard().setText("of before")
        _menu_looked_at_in_a_terminal(window, monkeypatch)
        answer.selectAll()
        QTest.keyClick(answer, Qt.Key.Key_X, WITH_SHIFT)
        _app.processEvents()
        assert answer.toPlainText() == ""
        assert QApplication.clipboard().text() == ANSWER

    def test_the_same_without_the_menu(self, window, answer):
        QTest.keyClick(answer, Qt.Key.Key_A, WITH_SHIFT)
        QTest.keyClick(answer, Qt.Key.Key_X, WITH_SHIFT)
        _app.processEvents()
        assert answer.toPlainText() == ""


class TestInATerminal:
    """What the grey entries say holds for the actions themselves, whatever their state."""

    def test_select_all_and_cut_do_nothing(self, window, answer, monkeypatch):
        answer.selectAll()
        cursor = answer.textCursor()
        cursor.clearSelection()
        answer.setTextCursor(cursor)
        monkeypatch.setattr(window, '_active_terminal', _Terminal)
        assert window._select_all_action.isEnabled() and window._cut_action.isEnabled()
        window._select_all_action.trigger()
        assert not answer.textCursor().hasSelection()
        answer.selectAll()
        window._cut_action.trigger()
        assert answer.toPlainText() == ANSWER

    def test_copy_and_paste_go_to_the_terminal(self, window, answer, monkeypatch):
        terminal = _Terminal()
        monkeypatch.setattr(window, '_active_terminal', lambda: terminal)
        window._copy_action.trigger()
        window._paste_action.trigger()
        assert terminal.calls == ['copy', 'paste']
        assert answer.toPlainText() == ANSWER
