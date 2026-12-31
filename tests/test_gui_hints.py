"""The hints of a lab in the Qt GUI (offscreen): the Questions tab draws, in the text of a
question, the levels its student took (every level in the instructor view of an instructor's
project) and has above it the button that takes the next one: a `sre-wrapper hint` run as a
process of the view, after a question when the lab says what its hints cost.  The Evaluation tab
shows that text, or the number of hints taken.  The wrapper is a shell script.

TestTheCost: beside the button, what the next level costs and what the levels taken cost, for a lab
whose hints cost points (`hint_penalties`; `info.json` tells the costs of each question)."""
import json
import os
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip('PySide6')
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, Qt, QTimer, QTranslator  # noqa: E402
from PySide6.QtWidgets import QApplication, QMessageBox, QTabWidget, QWidget  # noqa: E402

from SRE import params, theme_colors  # noqa: E402
from SRE.form_spec import form_fields  # noqa: E402
from SRE.instructor_text import hint, instructor, keep_fragments, set_instructor_context  # noqa: E402
from sysreseval import settings, theme  # noqa: E402
from sysreseval.view import questions_view  # noqa: E402
from sysreseval.view.evaluations_view import EvaluationView  # noqa: E402
from sysreseval.view.questions_view import QuestionsView  # noqa: E402

_app = QApplication.instance() or QApplication([])

RLN = '20260101120000@@@sre@hints.py@@@alice'
TRANSLATIONS = Path(__file__).parent.parent / 'translations'
LINUX_ONLY = pytest.mark.skipif(sys.platform != 'linux',
                                reason="ProjectWidget's sibling views load libc.so.6: Linux only")

GATEWAY = ("Which gateway?" + hint("\n\nFIRST-HINT") + hint("\n\nSECOND-HINT", level=2)
           + hint("\n\nTHIRD-HINT", level=3))
FORM = "Prefix: @@{mask:[0-9]+}@@" + hint("\n\nFORM-HINT") + "\n\nNetwork: @@{network:.+}@@"
READING = "Read this." + hint("\n\nDUMMY-HINT")
COST = {'en': "Each hint costs **one point**.", 'fr': "Chaque indice coûte **un point**."}


def questions(gateway=0, form=0, reading=0, *, every_level=False) -> list:
    """The questions of info.json for a student who took that many levels of each (the text of a
    question holds those levels alone), or with *every_level* as an instructor's project has
    them."""
    def text(description, taken):
        return description if every_level else keep_fragments(description, instructor=False, hints=taken)
    return [
        {'question_hash': 'gateway', 'question_type': 1, 'title': 'Gateway', 'order': 1,
         'description': text(GATEWAY, gateway), 'hints': 3, 'hints_used': gateway},
        {'question_hash': 'mask', 'question_type': 2, 'title': 'Mask', 'order': 2, 'fields': form_fields(FORM),
         'description': text(FORM, form), 'hints': 1, 'hints_used': form},
        {'question_hash': 'remark', 'question_type': 1, 'title': 'Remark', 'order': 3, 'description': 'Anything?'},
        {'question_hash': 'reading', 'question_type': 0, 'title': 'Reading', 'order': 4,
         'description': text(READING, reading), 'hints': 1, 'hints_used': reading},
    ]


@pytest.fixture(autouse=True)
def project(tmp_pub_dir):
    """The directory the Questions view keeps its answers in."""
    d = tmp_pub_dir / 'projects' / RLN / params.answer_dir_name
    d.mkdir(parents=True)
    return d.parent


@pytest.fixture(autouse=True)
def english_first(monkeypatch):
    """The texts of a lab in English until a test asks for another language, whatever the
    locale the tests run in (a view takes the language of the session when it is made)."""
    monkeypatch.setattr(settings, 'get_language_priority', lambda: ['en'])


@pytest.fixture(autouse=True)
def no_window_left():
    """The windows a test made are deleted when it ends, also when it failed.  A failed test
    keeps its widgets (the frames of its traceback hold them) until the garbage collector frees
    them, at any later time: one freed while Qt delivered an event to it (the change of language
    of a later test) ended the whole run with a segmentation fault, once two tests of this file
    had failed."""
    before = set(QApplication.topLevelWidgets())
    yield
    for widget in set(QApplication.topLevelWidgets()) - before:
        widget.close()
        widget.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    _app.processEvents()


@pytest.fixture(autouse=True)
def no_question_left_open(monkeypatch):
    """A message box nobody answers would wait for ever, and the whole run with it: after
    three seconds it is closed as by its Cancel button, and the test fails."""
    unanswered = []
    wait = QMessageBox.exec

    def exec_(box):
        def give_up():
            unanswered.append(box.text())
            box.reject()
        QTimer.singleShot(3000, box, give_up)
        return wait(box)
    monkeypatch.setattr(QMessageBox, 'exec', exec_)
    yield
    assert unanswered == []


@pytest.fixture
def translated():
    """`translated('fr')`: the interface in that language until the end of the test."""
    installed = []

    def install(lang):
        translator = QTranslator()
        assert translator.load(str(TRANSLATIONS / f'sysreseval_{lang}.qm'))
        _app.installTranslator(translator)
        installed.append(translator)
    yield install
    for translator in installed:
        _app.removeTranslator(translator)


def pump(predicate, timeout=5.0):
    """Process Qt events until *predicate* holds (or the timeout passes); return its last value."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _app.processEvents()
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def ignored() -> list:
    """The questions of the info.json of an instructor's project of a lab that ignores its hints
    (`no_hints = True`): the texts are in the descriptions, and no question tells a count."""
    return [{key: value for key, value in q.items() if key not in ('hints', 'hints_used')}
            for q in questions(every_level=True)]


def title(text: str) -> str:
    """The title a message box keeps: macOS gives its message boxes none."""
    return '' if sys.platform == 'darwin' else text


def view_on(listed, row=0) -> QuestionsView:
    view = QuestionsView(listed, RLN)
    view.list_widget.setCurrentRow(row)
    _app.processEvents()
    return view


def drawn(view) -> str:
    """The text of the question displayed, as drawn."""
    if view._right_panel.currentIndex() == 1:
        return '\n'.join(browser.toPlainText() for browser in view._current_form_widget._browsers)
    return view.question_text.toPlainText()


def button(view) -> str | None:
    """The text of the hint button, None when the question displayed has none."""
    return None if view._hint_bar.isHidden() else view.hint_button.text()


def top_and_bottom(view, widget) -> tuple:
    """Where *widget* starts and ends, from the top of the view (the first row under it)."""
    top = widget.mapTo(view, QPoint(0, 0)).y()
    return top, top + widget.height()


def focus_chain(view) -> list:
    """The widgets of the view in the order the Tab key walks them."""
    chain, widget = [], view
    while widget not in chain and len(chain) < 1000:
        chain.append(widget)
        widget = widget.nextInFocusChain()
    return chain


# -- the text of a question ------------------------------------------------------------------------

class TestTheText:
    def test_the_levels_taken(self):
        assert 'HINT' not in drawn(view_on(questions()))
        view = view_on(questions(gateway=2))
        assert 'FIRST-HINT' in drawn(view) and 'SECOND-HINT' in drawn(view) and 'THIRD-HINT' not in drawn(view)
        html = view.question_text.toHtml()
        assert params.hint_text_color in html and params.hint_background_color in html

    def test_a_form_and_a_question_without_answer(self):
        view = view_on(questions(form=1, reading=1), row=1)
        assert 'FORM-HINT' in drawn(view) and 'Network:' in drawn(view)
        assert params.hint_text_color in view._current_form_widget._browsers[1].toHtml()
        view.list_widget.setCurrentRow(3)
        assert 'DUMMY-HINT' in drawn(view)

    def test_a_project_of_an_instructor(self):
        """info.json holds every level there: the page of the student shows those taken, the
        instructor view all of them."""
        view = view_on(questions(gateway=1, every_level=True))
        assert 'FIRST-HINT' in drawn(view) and 'SECOND-HINT' not in drawn(view)
        view.set_instructor_view(True)
        assert all(word in drawn(view) for word in ('FIRST-HINT', 'SECOND-HINT', 'THIRD-HINT'))
        view.list_widget.setCurrentRow(1)
        assert 'FORM-HINT' in drawn(view)
        view.set_instructor_view(False)
        assert 'FORM-HINT' not in drawn(view)
        view.list_widget.setCurrentRow(0)
        assert 'FIRST-HINT' in drawn(view) and 'SECOND-HINT' not in drawn(view)

    def test_beside_an_instructor_text(self):
        set_instructor_context(True)
        description = "Which?" + hint("\n\nA-HINT") + instructor("\n\nTHE-SOLUTION")
        view = view_on([{'question_hash': 'q', 'question_type': 1, 'title': 'Q', 'order': 1,
                         'description': description, 'hints': 1, 'hints_used': 0}])
        assert 'A-HINT' not in drawn(view) and 'THE-SOLUTION' not in drawn(view)
        view.set_instructor_view(True)
        assert 'A-HINT' in drawn(view) and 'THE-SOLUTION' in drawn(view)
        html = view.question_text.toHtml()
        assert params.hint_text_color in html and params.instructor_text_color in html

    def test_the_search_reads_what_is_drawn(self):
        view = view_on(questions(gateway=1, every_level=True))
        view.set_find('first-hint')
        assert view.find_status() == (1, 1)
        view.set_find('second-hint')
        assert view.find_status() == (0, 0)
        view.set_instructor_view(True)
        assert view.find_status() == (1, 1)
        view.set_find('form-hint')              # in a form that is not displayed
        assert view.find_status()[1] == 1

    def test_the_colours_of_the_dark_theme(self, monkeypatch):
        monkeypatch.setattr(theme, 'is_dark', lambda: True)
        html = theme.content_html(GATEWAY, hints=1)
        assert theme_colors.color(theme_colors.HINT_TEXT, True) in html
        assert theme_colors.color(theme_colors.HINT_BG, True) in html
        assert params.hint_text_color not in html and 'SECOND-HINT' not in html
        assert 'HINT' not in theme.content_html(GATEWAY) and 'THIRD-HINT' in theme.content_html(GATEWAY, hints=None)

    def test_a_question_drawn_again_with_the_theme(self):
        view = view_on(questions(gateway=1))
        view._on_theme_changed()
        assert 'FIRST-HINT' in drawn(view)


# -- the button ------------------------------------------------------------------------------------

class TestTheButton:
    def test_the_next_level(self):
        assert button(view_on(questions())) == 'Show hint 1 of 3'
        view = view_on(questions(gateway=2))
        assert button(view) == 'Show hint 3 of 3' and view.hint_button.isEnabled()

    def test_every_level_taken(self):
        view = view_on(questions(gateway=3))
        assert button(view) == 'All hints shown' and not view.hint_button.isEnabled()

    def test_the_question_displayed(self):
        view = view_on(questions(gateway=1))
        assert button(view) == 'Show hint 2 of 3'
        view.list_widget.setCurrentRow(1)
        assert button(view) == 'Show hint 1 of 1'
        view.list_widget.setCurrentRow(2)
        assert button(view) is None
        view.list_widget.setCurrentRow(3)
        assert button(view) == 'Show hint 1 of 1'

    def test_a_lab_without_hints(self):
        plain = [{'question_hash': 'a', 'question_type': 1, 'title': 'A', 'description': 'a', 'order': 1}]
        assert button(view_on(plain)) is None and button(QuestionsView([], RLN)) is None

    def test_above_the_question(self):
        """The button is at the top of the panel of the question, over its text (a text question
        and a form), where it is seen without looking for it; the Tab key meets it there too,
        before the answer."""
        view = view_on(questions())
        layout = view._hint_bar.parentWidget().layout()
        assert layout.indexOf(view._hint_bar) == 0 and layout.indexOf(view._right_panel) == 1
        view.resize(900, 600)
        view.show()
        _app.processEvents()
        for row, text in ((0, lambda: view.question_text), (1, lambda: view._current_form_widget)):
            view.list_widget.setCurrentRow(row)
            _app.processEvents()
            assert view.hint_button.isVisible() and text().isVisible(), row
            bar, shown = top_and_bottom(view, view._hint_bar), top_and_bottom(view, text())
            assert bar[0] < bar[1] <= shown[0] < shown[1], (row, bar, shown)
            # beside the list of the titles, over the whole width of the question
            assert view._hint_bar.geometry().left() == view._right_panel.geometry().left(), row
            assert view._hint_bar.geometry().right() == view._right_panel.geometry().right(), row
        view.list_widget.setCurrentRow(0)
        chain = focus_chain(view)
        places = [chain.index(widget) for widget in (view.list_widget, view.hint_button, view.question_text,
                                                     view.answer_text)]
        assert places == sorted(places), places

    def test_a_lab_that_ignores_its_hints(self):
        """Nothing to take on any question; the instructor view still draws the texts."""
        view = view_on(ignored())
        for row in range(4):
            view.list_widget.setCurrentRow(row)
            assert button(view) is None, row
            assert not any(word in drawn(view) for word in ('-HINT',)), row
        view.set_instructor_view(True)
        view.list_widget.setCurrentRow(0)
        assert all(word in drawn(view) for word in ('FIRST-HINT', 'SECOND-HINT', 'THIRD-HINT'))
        assert button(view) is None
        view.list_widget.setCurrentRow(1)
        assert 'FORM-HINT' in drawn(view) and button(view) is None
        view.list_widget.setCurrentRow(3)
        assert 'DUMMY-HINT' in drawn(view) and button(view) is None
        view.set_instructor_view(False)
        assert 'DUMMY-HINT' not in drawn(view) and button(view) is None

    def test_a_new_info_json(self):
        view = view_on(questions())
        view.update_data(questions(gateway=1))
        assert button(view) == 'Show hint 2 of 3' and 'FIRST-HINT' in drawn(view)
        view.update_data([])
        assert button(view) is None

    @pytest.mark.parametrize('levels, taken, shown', [
        (True, 0, None), ('3', 0, None), (-2, 0, None), (0, 0, None), (None, 1, None), (2.0, 0, None),
        (2, True, 'Show hint 1 of 2'), (2, 'x', 'Show hint 1 of 2'), (2, -1, 'Show hint 1 of 2'),
        (2, 7, 'All hints shown')])
    def test_numbers_that_are_none(self, levels, taken, shown):
        view = view_on([{'question_hash': 'q', 'question_type': 1, 'title': 'Q', 'description': 'q', 'order': 1,
                         'hints': levels, 'hints_used': taken}])
        assert button(view) == shown

    def test_in_french_and_in_german(self, translated):
        translated('fr')
        assert button(view_on(questions(gateway=1))) == "Afficher l'indice 2 sur 3"
        assert button(view_on(questions(gateway=3))) == "Tous les indices sont affichés"
        translated('de')
        assert button(view_on(questions(gateway=1))) == "Hinweis 2 von 3 anzeigen"
        assert button(view_on(questions(gateway=3))) == "Alle Hinweise angezeigt"


# -- taking a hint ---------------------------------------------------------------------------------

class Wrapper:
    """A stand-in for sre-wrapper: each call adds its arguments, one per line and then an empty
    line, to ``calls``, writes its pid, waits for ``release()`` and ends as ``ends()`` said."""

    def __init__(self, tmp_path, monkeypatch):
        self.calls = tmp_path / 'calls'
        self.pid = tmp_path / 'pid'
        self._release = tmp_path / 'release'
        self.script = tmp_path / 'sre-wrapper'
        monkeypatch.setattr(params, 'sre_wrapper', str(self.script))
        self.ends()

    def ends(self, status=0, stderr=''):
        self.script.write_text(
            '#!/bin/sh\n'
            f'for a in "$@"; do printf \'%s\\n\' "$a"; done >> "{self.calls}"\n'
            f'echo >> "{self.calls}"\n'
            f'echo $$ > "{self.pid}"\n'
            f'while [ ! -e "{self._release}" ]; do sleep 0.05; done\n'
            f'printf \'%s\' "{stderr}" >&2\n'
            f'exit {status}\n')
        self.script.chmod(0o755)

    def release(self):
        self._release.touch()

    def hold(self):
        self._release.unlink(missing_ok=True)

    def commands(self) -> list:
        if not self.calls.exists():
            return []
        return [call.split('\n') for call in self.calls.read_text().split('\n\n') if call]


@pytest.fixture
def wrapper(tmp_path, monkeypatch):
    return Wrapper(tmp_path, monkeypatch)


@pytest.fixture
def taken():
    """`taken(view)`: the list that gets one entry each time the view says a hint was taken; the
    view is then given the info.json `sre hint` wrote, as its project widget does."""
    def follow(view, then=None):
        seen = []

        def on_hint_taken():
            seen.append(True)
            if then is not None:
                view.update_data(then)
        view._test_slot = on_hint_taken          # kept with the view
        view.hint_taken.connect(on_hint_taken)
        return seen
    return follow


def started(view, wrapper, count=1):
    assert pump(lambda: len(wrapper.commands()) == count and wrapper.pid.exists())
    assert view._hint_process is not None


def ended(view):
    assert pump(lambda: view._hint_process is None)


class TestTakingAHint:
    def test_the_command(self, wrapper, taken):
        view = view_on(questions(gateway=1))
        seen = taken(view, then=questions(gateway=2))
        view.hint_button.click()
        started(view, wrapper)
        assert wrapper.commands() == [['hint', '--', RLN, 'gateway', '2']]
        assert not view.hint_button.isEnabled() and button(view) == 'Show hint 2 of 3' and seen == []
        wrapper.release()
        ended(view)
        assert seen == [True]
        assert button(view) == 'Show hint 3 of 3' and view.hint_button.isEnabled()
        assert 'SECOND-HINT' in drawn(view) and view.hint_error.isHidden()

    def test_one_at_a_time(self, wrapper, taken):
        view = view_on(questions())
        seen = taken(view)
        view.hint_button.click()
        started(view, wrapper)
        view.hint_button.click()                 # a disabled button
        view._take_hint()                        # and the slot itself
        view.list_widget.setCurrentRow(1)        # another question while the first is asked
        assert not view.hint_button.isEnabled()
        view._take_hint()
        pump(lambda: False, timeout=0.3)
        assert len(wrapper.commands()) == 1
        wrapper.release()
        ended(view)
        assert seen == [True] and view.hint_button.isEnabled()

    def test_no_question_without_a_text_of_the_lab(self, wrapper, monkeypatch):
        view = view_on(questions())
        monkeypatch.setattr(view, '_confirm_hint', lambda *a: pytest.fail('asked'))
        view.hint_button.click()
        started(view, wrapper)
        wrapper.release()
        ended(view)

    @pytest.mark.parametrize('answer, calls', [(False, 0), (True, 1)])
    def test_a_lab_that_says_what_a_hint_costs_asks_first(self, wrapper, monkeypatch, answer, calls):
        view = view_on(questions(gateway=1))
        view.set_hints_text(COST)
        asked = []
        monkeypatch.setattr(view, '_confirm_hint', lambda level, levels: asked.append((level, levels)) or answer)
        view.hint_button.click()
        wrapper.release()
        pump(lambda: len(wrapper.commands()) == calls and view._hint_process is None, timeout=2 if calls else 0.4)
        assert asked == [(2, 3)] and len(wrapper.commands()) == calls
        assert view.hint_button.isEnabled()

    def test_the_question_asked(self, translated):
        view = view_on(questions(gateway=1))
        view.set_hints_text(COST)
        box = view._hint_confirmation(2, 3)
        assert box.text() == 'Show hint 2 of 3?' and box.windowTitle() == title('Hint')
        assert 'Each hint costs <strong>one point</strong>.' in box.informativeText()
        roles = {b.text(): box.buttonRole(b) for b in box.buttons()}
        assert roles == {'Show the hint': QMessageBox.ButtonRole.AcceptRole, 'Cancel': QMessageBox.ButtonRole.RejectRole}
        assert box.defaultButton().text() == 'Cancel' and box.escapeButton().text() == 'Cancel'
        translated('fr')
        view.set_language_priority(['fr', 'en'])
        box = view._hint_confirmation(2, 3)
        assert box.text() == "Afficher l'indice 2 sur 3 ?" and box.windowTitle() == title('Indice')
        assert 'Chaque indice coûte <strong>un point</strong>.' in box.informativeText()
        assert sorted(b.text() for b in box.buttons()) == ["Afficher l'indice", 'Annuler']
        translated('de')
        box = view._hint_confirmation(2, 3)
        assert box.text() == "Hinweis 2 von 3 anzeigen?" and sorted(b.text() for b in box.buttons()) == [
            'Abbrechen', 'Hinweis anzeigen']

    @pytest.mark.parametrize('pressed, confirmed', [('Show the hint', True), ('Cancel', False)])
    def test_the_answer_of_the_student(self, pressed, confirmed):
        view = view_on(questions())
        view.set_hints_text("It costs a point.")

        def press():
            (box,) = view.findChildren(QMessageBox)
            next(b for b in box.buttons() if b.text() == pressed).click()
        QTimer.singleShot(0, press)
        assert view._confirm_hint(1, 3) is confirmed

    def test_a_hint_that_is_refused(self, wrapper, taken):
        view = view_on(questions())
        seen = taken(view)
        wrapper.ends(1, 'sre: take the level 1 of the hints of this question first')
        view.hint_button.click()
        started(view, wrapper)
        wrapper.release()
        ended(view)
        assert seen == [] and button(view) == 'Show hint 1 of 3' and view.hint_button.isEnabled()
        assert not view.hint_error.isHidden()
        assert view.hint_error.text() == ('The hint could not be shown: '
                                          'sre: take the level 1 of the hints of this question first')
        assert theme_colors.color(theme_colors.ERROR, False) in view.hint_error.styleSheet()
        # the next try forgets it
        wrapper.ends(0)
        view.hint_button.click()
        assert view.hint_error.isHidden() and view.hint_error.text() == ''
        ended(view)
        assert seen == [True]

    def test_the_error_is_the_one_of_its_question(self, wrapper):
        view = view_on(questions())
        wrapper.ends(3)
        wrapper.release()
        view.hint_button.click()
        ended(view)
        assert view.hint_error.text() == 'The hint could not be shown: exit 3'
        view.update_data(questions())            # info.json written again for another reason
        assert not view.hint_error.isHidden()
        view.list_widget.setCurrentRow(1)
        assert view.hint_error.isHidden() and button(view) == 'Show hint 1 of 1'
        view.list_widget.setCurrentRow(0)
        assert view.hint_error.isHidden()

    def test_an_error_in_french(self, wrapper, translated):
        translated('fr')
        view = view_on(questions())
        wrapper.ends(1, 'refused')
        wrapper.release()
        view.hint_button.click()
        ended(view)
        assert view.hint_error.text() == "L'indice n'a pas pu être affiché : refused"

    def test_a_wrapper_that_does_not_exist(self, tmp_path, monkeypatch, taken):
        monkeypatch.setattr(params, 'sre_wrapper', str(tmp_path / 'missing'))
        view = view_on(questions())
        seen = taken(view)
        view.hint_button.click()
        ended(view)
        assert seen == [] and view.hint_error.text().startswith('The hint could not be shown: ')
        assert view.hint_button.isEnabled()

    def test_a_command_that_never_ends(self, wrapper, taken):
        view = view_on(questions())
        seen = taken(view)
        view.hint_button.click()
        started(view, wrapper)
        pid = int(wrapper.pid.read_text())
        view._hint_timer.start(0)
        ended(view)
        assert view.hint_error.text() == (f'The hint could not be shown: timed out after '
                                          f'{questions_view.HINT_TIMEOUT_MS // 1000} seconds')
        assert seen == [] and view.hint_button.isEnabled()

        def gone():
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            return False
        assert pump(gone)

    def test_a_hash_that_looks_like_an_option(self, wrapper):
        listed = [{'question_hash': '--level', 'question_type': 0, 'title': 'Q', 'description': 'q', 'order': 1,
                   'hints': 2, 'hints_used': 1}]
        view = view_on(listed)
        wrapper.release()
        view.hint_button.click()
        ended(view)
        assert wrapper.commands() == [['hint', '--', RLN, '--level', '2']]

    def test_a_question_without_answer(self, wrapper):
        view = view_on(questions(), row=3)
        wrapper.release()
        view.hint_button.click()
        ended(view)
        assert wrapper.commands() == [['hint', '--', RLN, 'reading', '1']]

    def test_nothing_beyond_the_last_level(self, wrapper):
        """The greyed button is not what refuses: whatever calls the action, no command is run
        for a level the question does not have."""
        view = view_on(questions(gateway=3))
        assert not view.hint_button.isEnabled()
        view._take_hint()
        pump(lambda: False, timeout=0.3)
        assert view._hint_process is None and wrapper.commands() == []

    def test_a_question_without_hash_asks_nothing(self, wrapper):
        view = view_on([{'question_type': 1, 'title': 'Q', 'description': 'q', 'order': 1, 'hints': 1}])
        view.hint_button.click()
        pump(lambda: False, timeout=0.3)
        assert view._hint_process is None and wrapper.commands() == []

    def test_on_another_tab_meanwhile(self, wrapper, taken):
        tabs = QTabWidget()
        view = view_on(questions())
        tabs.addTab(view, 'Questions')
        tabs.addTab(QWidget(), 'Other')
        tabs.show()
        seen = taken(view, then=questions(gateway=1))
        view.hint_button.click()
        started(view, wrapper)
        tabs.setCurrentIndex(1)
        wrapper.release()
        ended(view)
        tabs.setCurrentIndex(0)
        _app.processEvents()
        assert seen == [True] and button(view) == 'Show hint 2 of 3' and view.hint_button.isVisible()
        tabs.close()

    def test_the_view_deleted_meanwhile(self, wrapper, capfd):
        parent = QWidget()
        view = QuestionsView(questions(), RLN, parent)
        view.hint_button.click()
        started(view, wrapper)
        pid = int(wrapper.pid.read_text())
        parent.deleteLater()
        del parent
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        with pytest.raises(RuntimeError):       # PySide's answer for a view that is gone
            view.isHidden()

        def gone():
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            return False
        assert pump(gone)
        pump(lambda: False, timeout=0.2)
        assert 'Traceback' not in capfd.readouterr().err


# -- what a hint costs ----------------------------------------------------------------------------

# the costs info.json tells of two questions of a lab whose hints cost points (hint_penalties):
# a percentage that differs with who evaluates, on three and four grade elements; one point
BY_SCOPE = {'self': [[['percent', 10, 3]], [['percent', 20, 3]], [['percent', 20, 3]]],
            'exo': [[['percent', 20, 4]], [['percent', 35, 4]], [['percent', 50, 4]]]}
ONE_POINT = {'self': [[['points', 1, 1]]], 'exo': [[['points', 1, 1]]]}


def costing(listed, gateway=BY_SCOPE, form=ONE_POINT) -> list:
    """The same questions, of a lab whose hints of the first two cost points."""
    listed[0]['hint_costs'], listed[1]['hint_costs'] = gateway, form
    return listed


def cost(view) -> str | None:
    """What the bar says a hint costs, None when it says nothing."""
    return None if view.hint_cost.isHidden() else view.hint_cost.text()


def percent(own, others) -> str:
    return (f"-{own}% of the points of this question in a self-evaluation, "
            f"-{others}% of the points of this question in an evaluation by the instructor")


class TestTheCost:
    def test_before_each_level(self):
        assert cost(view_on(costing(questions()))) == "Penalty with this hint: " + percent(10, 20)
        assert cost(view_on(costing(questions(gateway=1)))) == (
            f"Penalty with this hint: {percent(20, 35)} (now: {percent(10, 20)})")
        assert cost(view_on(costing(questions(gateway=2)))) == (
            f"Penalty with this hint: {percent(20, 50)} (now: {percent(20, 35)})")

    def test_once_every_level_is_taken(self):
        view = view_on(costing(questions(gateway=3)))
        assert cost(view) == "Penalty of the hints taken: " + percent(20, 50)
        assert button(view) == 'All hints shown'

    def test_the_same_for_both_evaluations(self):
        assert cost(view_on(costing(questions()), row=1)) == "Penalty with this hint: -1 on the grade of this question"
        assert cost(view_on(costing(questions(form=1)), row=1)) == (
            "Penalty of the hints taken: -1 on the grade of this question")

    def test_one_evaluation_alone(self):
        only = {'exo': [[['points', 0.5, 2]], [['points', 1, 2]], [['points', 1, 2]]]}
        assert cost(view_on(costing(questions(), gateway=only))) == (
            "Penalty with this hint: nothing in a self-evaluation, -0.5 on each of the 2 graded elements of this "
            "question in an evaluation by the instructor")

    def test_elements_that_do_not_lose_the_same(self):
        mixed = {'self': [[['percent', 10, 1], ['points', 1, 2]]] * 3, 'exo': [[['percent', 10, 1], ['points', 1, 2]]] * 3}
        assert cost(view_on(costing(questions(), gateway=mixed))) == (
            "Penalty with this hint: -10% (graded elements: 1), -1 (graded elements: 2)")

    def test_the_question_displayed(self):
        view = view_on(costing(questions(gateway=1)))
        assert 'now:' in cost(view)
        view.list_widget.setCurrentRow(1)
        assert cost(view) == "Penalty with this hint: -1 on the grade of this question"
        view.list_widget.setCurrentRow(2)                   # no hint
        assert cost(view) is None and button(view) is None
        view.list_widget.setCurrentRow(3)                   # hints that cost nothing
        assert cost(view) is None and button(view) == 'Show hint 1 of 1'
        view.list_widget.setCurrentRow(0)
        assert 'now:' in cost(view)

    def test_a_lab_whose_hints_are_free(self):
        view = view_on(questions(gateway=1))
        for row in range(4):
            view.list_widget.setCurrentRow(row)
            assert cost(view) is None, row

    def test_a_level_that_costs_nothing_more(self):
        """Nothing at the first level and something at the second: the first one is free."""
        later = {'self': [[], [['percent', 20, 1]], [['percent', 20, 1]]]}
        assert cost(view_on(costing(questions(), gateway=later))) is None
        assert cost(view_on(costing(questions(gateway=1), gateway=later))) == (
            "Penalty with this hint: -20% of the points of this question in a self-evaluation, nothing in an "
            "evaluation by the instructor")

    def test_a_new_info_json(self):
        view = view_on(costing(questions()))
        view.update_data(costing(questions(gateway=3)))
        assert cost(view) == "Penalty of the hints taken: " + percent(20, 50)
        view.update_data(questions())                       # the lab made its hints free
        assert cost(view) is None and button(view) == 'Show hint 1 of 3'
        view.update_data([])
        assert cost(view) is None

    @pytest.mark.parametrize('costs', [
        None, 'x', 3, [], {}, {'self': 'x'}, {'self': []}, {'self': [[['percent', 10, 1]]]},        # too few levels
        {'self': [[['other', 10, 1]]] * 3}, {'self': [[['percent', '10', 1]]] * 3},
        {'self': [[['percent', 10]]] * 3}, {'self': [[['percent', 10, 0]]] * 3}, {'self': [[['percent', -1, 1]]] * 3},
        {'self': [[['percent', 10, True]]] * 3}, {'self': [['percent', 10, 1]] * 3}, {'other': [[['percent', 10, 1]]] * 3}])
    def test_costs_that_cannot_be_read(self, costs):
        view = view_on(costing(questions(), gateway=costs))
        assert cost(view) is None and button(view) == 'Show hint 1 of 3'

    def test_between_the_button_and_the_error(self):
        view = view_on(costing(questions()))
        layout = view._hint_bar.layout()
        places = [layout.indexOf(widget) for widget in (view.hint_button, view.hint_cost, view.hint_error)]
        assert places == [0, 1, 2]
        assert view.hint_cost.textFormat() == Qt.TextFormat.PlainText and view.hint_cost.wordWrap()
        view.resize(900, 600)
        view.show()
        _app.processEvents()
        assert view.hint_cost.isVisible()
        assert view.hint_button.geometry().right() < view.hint_cost.geometry().left()

    def test_in_french_and_in_german(self, translated):
        translated('fr')
        assert cost(view_on(costing(questions(gateway=1)))) == (
            "Pénalité avec cet indice : -20\u00a0% des points de cette question en auto-évaluation, -35\u00a0% des "
            "points de cette question lors d'une évaluation par l'enseignant (actuellement : -10\u00a0% des points "
            "de cette question en auto-évaluation, -20\u00a0% des points de cette question lors d'une évaluation "
            "par l'enseignant)")
        assert cost(view_on(costing(questions(form=1)), row=1)) == (
            "Pénalité des indices pris : -1 sur la note de cette question")
        translated('de')
        assert cost(view_on(costing(questions()), row=1)) == "Abzug mit diesem Hinweis: -1 auf die Punkte dieser Frage"
        assert cost(view_on(costing(questions(gateway=3)))) == (
            "Abzug der genutzten Hinweise: -20\u00a0% der Punkte dieser Frage bei einer Selbstbewertung, "
            "-50\u00a0% der Punkte dieser Frage bei einer Bewertung durch die Lehrkraft")

    def test_the_language_changed_while_it_is_shown(self, translated):
        """The main window gives each view the new languages, which draws its questions again:
        the cost follows as the text of the button does."""
        view = view_on(costing(questions()), row=1)
        translated('fr')
        view.set_language_priority(['fr', 'en'])
        assert button(view) == "Afficher l'indice 1 sur 1"
        assert cost(view) == "Pénalité avec cet indice : -1 sur la note de cette question"

    def test_a_cost_alone_asks_no_question(self, wrapper, monkeypatch):
        """The cost is beside the button: the student is asked to confirm only by a lab that
        says something of its hints."""
        view = view_on(costing(questions()))
        monkeypatch.setattr(view, '_confirm_hint', lambda *a: pytest.fail('asked'))
        view.hint_button.click()
        started(view, wrapper)
        wrapper.release()
        ended(view)

    def test_the_question_of_a_lab_that_says_something_tells_the_cost_too(self, translated):
        view = view_on(costing(questions(gateway=1)))
        view.set_hints_text(COST)
        said = view._hint_confirmation(2, 3).informativeText()
        assert 'Each hint costs <strong>one point</strong>.' in said
        assert f"<p>Penalty with this hint: {percent(20, 35)} (now: {percent(10, 20)})</p>" in said
        assert said.index('Each hint costs') < said.index('Penalty with this hint')
        # the question of a lab whose hints cost nothing is the one of before
        free = view_on(questions(gateway=1))
        free.set_hints_text(COST)
        assert 'Penalty' not in free._hint_confirmation(2, 3).informativeText()
        translated('fr')
        view.set_language_priority(['fr', 'en'])
        said = view._hint_confirmation(2, 3).informativeText()
        assert 'Chaque indice coûte' in said and '<p>Pénalité avec cet indice : -20\u00a0% des points' in said

    def test_the_cost_follows_the_hint_taken(self, wrapper, taken):
        view = view_on(costing(questions()))
        seen = taken(view, then=costing(questions(gateway=1)))
        view.hint_button.click()
        started(view, wrapper)
        assert cost(view) == "Penalty with this hint: " + percent(10, 20)      # still the one asked for
        wrapper.release()
        ended(view)
        assert seen == [True]
        assert cost(view) == f"Penalty with this hint: {percent(20, 35)} (now: {percent(10, 20)})"


# -- the words a lab wrote for the cost of its hints -----------------------------------------------

SAME = {'self': [[['percent', 20, 1]], [['percent', 40, 1]], [['percent', 60, 1]]],
        'exo': [[['percent', 20, 1]], [['percent', 40, 1]], [['percent', 60, 1]]]}
FIRST_MESSAGE = {'en': "Using this hint costs {penalty} of the points of this question.",
                 'fr': "Cet indice coûte {penalty} des points de cette question."}
NEXT_MESSAGE = {'en': "This hint brings your penalty from {penalty_now} to {penalty} (hint {level} of {levels}).",
                'fr': "Cet indice porte votre pénalité de {penalty_now} à {penalty} (indice {level} sur {levels})."}
FORM_MESSAGE = {'en': "This question counts more: {penalty} point here ({cost})."}


def worded(listed, gateway=(FIRST_MESSAGE, NEXT_MESSAGE, NEXT_MESSAGE), form=(FORM_MESSAGE,), reading=None) -> list:
    """The same questions, of a lab that wrote the text shown beside the button of its hints."""
    for q, messages in zip((listed[0], listed[1], listed[3]), (gateway, form, reading)):
        if messages is not None:
            q['hint_messages'] = list(messages)
    return listed


def worded_view(row=0, **taken):
    return view_on(worded(costing(questions(**taken), gateway=SAME)), row=row)


class TestTheMessageOfTheLab:
    def test_before_each_level(self):
        assert cost(worded_view()) == "Using this hint costs 20% of the points of this question."
        assert cost(worded_view(gateway=1)) == "This hint brings your penalty from 20% to 40% (hint 2 of 3)."
        assert cost(worded_view(gateway=2)) == "This hint brings your penalty from 40% to 60% (hint 3 of 3)."

    def test_once_every_level_is_taken_the_sentence_of_before(self):
        view = worded_view(gateway=3)
        assert cost(view) == "Penalty of the hints taken: -60% of the points of this question"
        assert button(view) == 'All hints shown'

    def test_the_message_of_a_question(self):
        assert cost(worded_view(row=1)) == (
            "This question counts more: 1 point here (-1 on the grade of this question).")
        assert cost(worded_view(row=1, form=1)) == "Penalty of the hints taken: -1 on the grade of this question"

    def test_a_level_without_message_reads_the_sentence_of_before(self):
        listed = worded(costing(questions(), gateway=SAME), gateway=(None, NEXT_MESSAGE, None))
        assert cost(view_on(listed)) == "Penalty with this hint: -20% of the points of this question"
        listed = worded(costing(questions(gateway=1), gateway=SAME), gateway=(None, NEXT_MESSAGE, None))
        assert cost(view_on(listed)) == "This hint brings your penalty from 20% to 40% (hint 2 of 3)."

    def test_a_message_for_hints_that_are_free(self):
        view = view_on(worded(questions(), gateway=None, form=None, reading=({'en': "This hint is free."},)), row=3)
        assert cost(view) == "This hint is free." and button(view) == 'Show hint 1 of 1'
        view.list_widget.setCurrentRow(0)                   # free and no message: nothing, as before
        assert cost(view) is None

    def test_the_question_displayed(self):
        view = worded_view(gateway=1)
        assert cost(view).startswith("This hint brings your penalty")
        view.list_widget.setCurrentRow(1)
        assert cost(view).startswith("This question counts more")
        view.list_widget.setCurrentRow(2)                   # no hint
        assert cost(view) is None and button(view) is None
        view.list_widget.setCurrentRow(0)
        assert cost(view).startswith("This hint brings your penalty")

    def test_a_new_info_json(self):
        view = worded_view()
        view.update_data(worded(costing(questions(gateway=1), gateway=SAME)))
        assert cost(view) == "This hint brings your penalty from 20% to 40% (hint 2 of 3)."
        view.update_data(costing(questions(gateway=1), gateway=SAME))      # the lab removed its messages
        assert cost(view) == ("Penalty with this hint: -40% of the points of this question "
                              "(now: -20% of the points of this question)")

    @pytest.mark.parametrize('messages', ['x', 3, {}, [], [3], ['text'], [{'en': 3}], [{3: 'a'}], [{}],
                                          [{'en': 'x' * 401}]])
    def test_messages_that_cannot_be_read(self, messages):
        listed = costing(questions(), gateway=SAME)
        listed[0]['hint_messages'] = messages
        assert cost(view_on(listed)) == "Penalty with this hint: -20% of the points of this question"

    def test_it_is_plain_text(self):
        """A message is shown as it is written: no markup of the lab is drawn."""
        listed = worded(costing(questions(), gateway=SAME), gateway=({'en': "<b>{penalty}</b> & <a href='x'>more</a>"},))
        view = view_on(listed)
        assert cost(view) == "<b>20%</b> & <a href='x'>more</a>"
        assert view.hint_cost.textFormat() == Qt.TextFormat.PlainText
        view.set_hints_text(COST)
        assert "<p>&lt;b&gt;20%&lt;/b&gt; &amp; &lt;a href=&#x27;x&#x27;&gt;more&lt;/a&gt;</p>" in (
            view._hint_confirmation(1, 3).informativeText())

    def test_in_the_language_of_the_reader(self, translated):
        translated('fr')
        view = worded_view(gateway=1)
        view.set_language_priority(['fr', 'en'])
        assert cost(view) == "Cet indice porte votre pénalité de 20\u00a0% à 40\u00a0% (indice 2 sur 3)."
        # a message the lab wrote in English alone: its words, the amounts as the interface writes them
        view.list_widget.setCurrentRow(1)
        assert cost(view) == "This question counts more: 1 point here (-1 sur la note de cette question)."
        translated('de')
        view = worded_view()
        view.set_language_priority(['de', 'en'])
        assert cost(view) == "Using this hint costs 20\u00a0% of the points of this question."

    def test_the_language_changed_while_it_is_shown(self, translated):
        view = worded_view()
        assert cost(view) == "Using this hint costs 20% of the points of this question."
        translated('fr')
        view.set_language_priority(['fr', 'en'])
        assert cost(view) == "Cet indice coûte 20\u00a0% des points de cette question."

    def test_a_message_alone_asks_no_question(self, wrapper, monkeypatch):
        view = worded_view()
        monkeypatch.setattr(view, '_confirm_hint', lambda *a: pytest.fail('asked'))
        view.hint_button.click()
        started(view, wrapper)
        wrapper.release()
        ended(view)

    def test_the_question_of_a_lab_that_says_something_tells_the_message(self):
        view = worded_view(gateway=1)
        view.set_hints_text(COST)
        said = view._hint_confirmation(2, 3).informativeText()
        assert "<p>This hint brings your penalty from 20% to 40% (hint 2 of 3).</p>" in said
        assert said.index('Each hint costs') < said.index('This hint brings') and 'Penalty with' not in said

    def test_the_message_follows_the_hint_taken(self, wrapper, taken):
        view = worded_view()
        seen = taken(view, then=worded(costing(questions(gateway=1), gateway=SAME)))
        view.hint_button.click()
        started(view, wrapper)
        assert cost(view) == "Using this hint costs 20% of the points of this question."
        wrapper.release()
        ended(view)
        assert seen == [True]
        assert cost(view) == "This hint brings your penalty from 20% to 40% (hint 2 of 3)."

    def test_on_one_line_beside_the_button(self):
        view = worded_view(gateway=1)
        view.resize(900, 600)
        view.show()
        _app.processEvents()
        assert view.hint_cost.isVisible()
        assert view.hint_button.geometry().right() < view.hint_cost.geometry().left()
        assert view.hint_cost.height() <= 2 * view.hint_button.height()


# -- the Evaluation tab ----------------------------------------------------------------------------

def hints_of(view) -> str | None:
    """What the Evaluation tab says of the hints, None when it says nothing."""
    return None if view.hints_label.isHidden() else view.hints_label.text()


class TestEvaluationView:
    @pytest.fixture
    def view(self):
        return EvaluationView([], RLN, 'hints')

    def test_nothing_for_a_lab_without_hints(self, view):
        assert hints_of(view) is None
        view.set_hints([{'question_hash': 'a', 'title': 'A'}], None)
        assert hints_of(view) is None
        view.set_hints([{'question_hash': 'a', 'title': 'A'}], COST)     # a text without any hint
        assert hints_of(view) is None
        view.set_hints(None)
        assert hints_of(view) is None

    def test_nothing_for_a_lab_that_ignores_its_hints(self, view):
        view.set_hints(ignored(), None)
        assert hints_of(view) is None

    def test_the_number_taken(self, view):
        view.set_hints(questions(), None)
        assert hints_of(view) == 'Hints taken: 0 of 5'
        view.set_hints(questions(gateway=2, reading=1), None)
        assert hints_of(view) == 'Hints taken: 3 of 5'

    def test_the_text_of_the_lab(self, view):
        view.set_hints(questions(gateway=1), COST)
        assert 'Each hint costs <strong>one point</strong>.' in hints_of(view) and 'Hints taken' not in hints_of(view)
        view.set_language_priority(['fr', 'en'])
        assert 'Chaque indice coûte <strong>un point</strong>.' in hints_of(view)
        view.set_hints(questions(gateway=1), "A text in one language")
        assert 'A text in one language' in hints_of(view)
        view.set_hints(questions(gateway=1), None)
        assert hints_of(view) == 'Hints taken: 1 of 5'

    def test_a_text_is_never_markup_of_the_label(self, view):
        view.set_hints(questions(), "Costs <b>1</b> & more" + hint(" SECRET") + instructor(" SOLUTION"))
        assert '&lt;b&gt;' in hints_of(view) or '<b>1</b>' in hints_of(view)
        assert 'SECRET' not in hints_of(view) and 'SOLUTION' not in hints_of(view)

    def test_numbers_that_are_none(self, view):
        view.set_hints([{'hints': True, 'hints_used': 1}, {'hints': '2'}, 'junk', {'hints': 2, 'hints_used': 9},
                        {'hints': 1, 'hints_used': -4}])
        assert hints_of(view) == 'Hints taken: 2 of 3'

    def test_in_french_and_in_german(self, view, translated):
        translated('fr')
        view.set_hints(questions(gateway=2), None)
        assert hints_of(view) == 'Indices pris : 2 sur 5'
        translated('de')
        _app.processEvents()                      # the language change redraws it
        assert hints_of(view) == 'Genutzte Hinweise: 2 von 5'

    def test_the_levels_taken_in_another_project_of_the_lab(self, view, translated):
        """A project the student's other projects of the lab gave hints to (``sre transfer-hints``)
        says how many of its levels came that way, under the count or under the text of the lab."""
        def given(**transferred) -> list:
            taken = questions(gateway=3, form=1)
            for question in taken:
                if question['question_hash'] in transferred:
                    question[params.info_hints_transferred_keyword] = transferred[question['question_hash']]
            return taken
        view.set_hints(given(gateway=2, mask=1), None)
        assert hints_of(view) == 'Hints taken: 4 of 5<br>Taken in another project of this lab: 3'
        view.set_hints(given(gateway=2), COST)
        assert 'Each hint costs <strong>one point</strong>.' in hints_of(view)
        assert hints_of(view).endswith('<br>Taken in another project of this lab: 2')
        # none given: the label of before
        view.set_hints(questions(gateway=3, form=1), None)
        assert hints_of(view) == 'Hints taken: 4 of 5'
        # never more than the question has taken, and whole numbers only
        view.set_hints(given(gateway=9, mask=True, remark=4, reading=1), None)
        assert hints_of(view) == 'Hints taken: 4 of 5<br>Taken in another project of this lab: 3'
        for none in (0, -1, '2', 1.5, None, [1]):
            view.set_hints(given(gateway=none), None)
            assert hints_of(view) == 'Hints taken: 4 of 5', none
        view.set_hints(given(gateway=1), None)
        translated('fr')
        _app.processEvents()
        assert hints_of(view) == 'Indices pris : 4 sur 5<br>Pris dans un autre projet de ce lab : 1'
        translated('de')
        _app.processEvents()
        assert hints_of(view) == 'Genutzte Hinweise: 4 von 5<br>In einem anderen Projekt dieses Labors genutzt: 1'
        # a lab without hints says nothing, whatever a question tells
        view.set_hints([{'question_hash': 'a', 'title': 'A', params.info_hints_transferred_keyword: 2}], None)
        assert hints_of(view) is None

    def test_the_colours_of_the_theme(self, view, monkeypatch):
        view.set_hints(questions(), None)
        style = view.hints_label.styleSheet()
        assert params.hint_text_color in style and params.hint_background_color in style
        monkeypatch.setattr(theme, 'is_dark', lambda: True)
        view._on_theme_changed()
        style = view.hints_label.styleSheet()
        assert theme_colors.color(theme_colors.HINT_TEXT, True) in style
        assert theme_colors.color(theme_colors.HINT_BG, True) in style and params.hint_text_color not in style

    def test_above_the_table(self, view):
        layout = view.layout()
        assert layout.indexOf(view.start_button) < layout.indexOf(view.hints_label) < layout.indexOf(view._table)


# -- the project widget ----------------------------------------------------------------------------

def write_info(project_dir: Path, listed: list, hints_text=None, **more) -> None:
    info = {'lab_name': 'sre/hints.py', 'title': 'Hints', 'machines': [], 'informations': 'Course.',
            'questions': listed, 'allow_self_grade': True, **more}
    if hints_text is not None:
        info['hints_text'] = hints_text
    tmp = project_dir / 'info.json.tmp'
    tmp.write_text(json.dumps(info), encoding='utf-8')
    os.replace(tmp, project_dir / params.info_json_name)


@LINUX_ONLY
class TestProjectWidget:
    def test_a_hint_taken_is_drawn_at_once(self, project, wrapper):
        from sysreseval.project_widget import ProjectWidget
        write_info(project, questions(), COST)
        widget = ProjectWidget(project)
        view = widget._questions_view
        view.list_widget.setCurrentRow(0)
        assert button(view) == 'Show hint 1 of 3' and view._hints_text == COST
        assert 'Each hint costs' in hints_of(widget._eval_view)
        # what `sre hint` does before it ends: info.json with the level taken
        wrapper.script.write_text(wrapper.script.read_text().replace('exit 0', f'mv "{project}/next.json" '
                                                                              f'"{project}/info.json"\nexit 0'))
        (project / 'next.json').write_text(json.dumps(
            {'lab_name': 'sre/hints.py', 'title': 'Hints', 'machines': [], 'informations': 'Course.',
             'questions': questions(gateway=1), 'allow_self_grade': True,
             'hints_text': {'en': 'One hint taken.'}}))
        view._confirm_hint = lambda level, levels: True
        wrapper.release()
        view.hint_button.click()
        ended(view)
        # no tick of the main window ran: the signal of the view made the widget read the file
        assert button(view) == 'Show hint 2 of 3' and 'FIRST-HINT' in drawn(view)
        assert 'One hint taken.' in hints_of(widget._eval_view)
        assert view._hints_text == {'en': 'One hint taken.'}

    def test_a_lab_that_ignores_its_hints(self, project):
        """The project of an instructor: the button of the main window shows the texts, and
        nothing is offered."""
        from sysreseval.project_widget import ProjectWidget
        write_info(project, ignored(), instructor_mode=True)
        widget = ProjectWidget(project)
        view = widget._questions_view
        view.list_widget.setCurrentRow(0)
        assert button(view) is None and 'FIRST-HINT' not in drawn(view)
        assert hints_of(widget._eval_view) is None and view._hints_text is None
        widget.set_instructor_view(True)
        assert 'THIRD-HINT' in drawn(view) and button(view) is None and hints_of(widget._eval_view) is None

    def test_a_lab_without_hints(self, project):
        from sysreseval.project_widget import ProjectWidget
        write_info(project, [{'question_hash': 'a', 'question_type': 1, 'title': 'A', 'description': 'a', 'order': 1}])
        widget = ProjectWidget(project)
        assert button(widget._questions_view) is None and hints_of(widget._eval_view) is None
        assert widget._questions_view._hints_text is None
