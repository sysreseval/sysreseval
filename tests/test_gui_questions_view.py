"""
The Questions tab shares answers/answers.json with the web agent (the browser of the same
student, or of an instructor helping): every save reads the file first and merges only the
answers changed here, then replaces the file atomically; reload_if_changed() (every second from
ProjectWidget.refresh) shows what another writer changed; a failed save keeps the pending
answers for the next one and is reported once on stderr.  Before 2026-11-03 the GUI rewrote
its whole in-memory copy in place and dropped every error: once the agent had written the file
as sre, every answer typed in the GUI was lost.
Offscreen Qt.
"""
import json
import os
import stat
import threading
import time

import pytest

pytest.importorskip('PySide6')
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtWidgets import QApplication  # noqa: E402

from SRE import params  # noqa: E402
from SRE.answers import AnswersLock, load_answers  # noqa: E402
from SRE.form_spec import form_fields  # noqa: E402
from sysreseval.view.questions_view import QuestionsView  # noqa: E402

_app = QApplication.instance() or QApplication([])

RLN = '20260101120000@@@sre@dhcp.py@@@alice'
Q1 = 'a' * 64
Q2 = 'b' * 64
QF = 'c' * 64
FORM = "IP: @@{ip:[0-9.]+}@@ ok: @@{ok:?false}@@"
QUESTIONS = [
    {'question_hash': Q1, 'question_type': 1, 'title': 'Q1', 'description': 'first', 'order': 1},
    {'question_hash': Q2, 'question_type': 1, 'title': 'Q2', 'description': 'second', 'order': 2},
    {'question_hash': QF, 'question_type': 2, 'title': 'QF', 'description': FORM, 'fields': form_fields(FORM),
     'order': 3},
]


@pytest.fixture
def answers_dir(tmp_pub_dir):
    d = tmp_pub_dir / 'projects' / RLN / params.answer_dir_name
    d.mkdir(parents=True)
    return d


def read(answers_dir):
    return json.loads((answers_dir / params.answer_file_name).read_text(encoding='utf-8'))


def web_write(answers_dir, data):
    """What the web agent does: a new file replaces the old one."""
    tmp = answers_dir / '.answers.json.web'
    tmp.write_text(json.dumps(data), encoding='utf-8')
    os.replace(tmp, answers_dir / params.answer_file_name)


def view_on(row=0):
    view = QuestionsView(QUESTIONS, RLN)
    view.list_widget.setCurrentRow(row)
    _app.processEvents()
    return view


def type_text(view, text):
    view.answer_text.setPlainText(text)
    _app.processEvents()


class TestSharedAnswersFile:
    def test_atomic_write_readable_by_sre(self, answers_dir):
        view = view_on()
        type_text(view, 'one')
        data = read(answers_dir)
        assert data[Q1] == 'one' and data[params.login_keyword] and data[params.hostname_keyword]
        assert data[params.client_keyword] == params.client_local == 'local'
        assert stat.S_IMODE((answers_dir / params.answer_file_name).stat().st_mode) == 0o644
        assert [p.name for p in answers_dir.iterdir()] == [params.answer_file_name]   # no temporary file left
        assert view._pending == {}

    def test_answers_of_the_other_writer_are_kept(self, answers_dir):
        view = view_on()
        type_text(view, 'one')
        web_write(answers_dir, {**read(answers_dir), Q2: 'from the web'})
        type_text(view, 'one more')
        data = read(answers_dir)
        assert data[Q1] == 'one more' and data[Q2] == 'from the web'
        # known to the view too: the second question shows it
        view.list_widget.setCurrentRow(1)
        _app.processEvents()
        assert view.answer_text.toPlainText() == 'from the web'

    def test_reload_shows_the_change_of_the_other_writer(self, answers_dir):
        view = view_on()
        type_text(view, 'one')
        assert view.reload_if_changed() is False           # our own write
        web_write(answers_dir, {**read(answers_dir), Q1: 'edited on the web'})
        assert view.reload_if_changed() is True
        assert view.answer_text.toPlainText() == 'edited on the web' and view._answers[Q1] == 'edited on the web'
        assert view.reload_if_changed() is False
        web_write(answers_dir, {**read(answers_dir), Q2: 'two'})
        type_text(view, 'edited here')
        data = read(answers_dir)
        assert data[Q1] == 'edited here' and data[Q2] == 'two'

    def test_reload_of_a_form_question(self, answers_dir):
        view = view_on(row=2)
        web_write(answers_dir, {**read(answers_dir), QF: json.dumps({'ip': '10.0.0.1', 'ok': True})})
        assert view.reload_if_changed() is True
        assert view._current_form_widget.get_answers() == {'ip': '10.0.0.1', 'ok': True}

    def test_unreadable_file_is_not_reloaded(self, answers_dir):
        view = view_on()
        type_text(view, 'one')
        (answers_dir / params.answer_file_name).write_text('{"half', encoding='utf-8')
        assert view.reload_if_changed() is False
        assert view._answers[Q1] == 'one' and view.answer_text.toPlainText() == 'one'
        web_write(answers_dir, {Q1: 'back'})
        assert view.reload_if_changed() is True and view.answer_text.toPlainText() == 'back'

    def test_simultaneous_write_of_the_other_writer_is_kept(self, answers_dir):
        """The web agent reads the file and writes it a moment later (its read-merge-write
        under the lock on the directory): a keystroke here meanwhile waits for it instead of
        being undone by it."""
        view = view_on()
        type_text(view, 'one')
        path = answers_dir / params.answer_file_name
        holding = threading.Event()

        def agent():
            lock = AnswersLock(path)
            assert lock.acquire(2.0)
            holding.set()
            data = load_answers(path)
            time.sleep(0.3)
            web_write(answers_dir, {**data, Q2: 'from the web'})
            lock.release()
        t = threading.Thread(target=agent)
        t.start()
        assert holding.wait(2.0)
        t0 = time.monotonic()
        type_text(view, 'two')                   # waits for the agent's write
        assert time.monotonic() - t0 >= 0.2
        t.join()
        data = read(answers_dir)
        assert data[Q1] == 'two' and data[Q2] == 'from the web' and view._pending == {}

    def test_cheat_answers_are_saved_and_shown(self, answers_dir):
        view = view_on()
        view.apply_cheat({Q2: 'cheat2'})
        assert read(answers_dir)[Q2] == 'cheat2' and view.answer_text.toPlainText() == ''
        view.apply_cheat({Q1: 'cheat1'})
        assert view.answer_text.toPlainText() == 'cheat1' and read(answers_dir)[Q1] == 'cheat1'

    @pytest.mark.skipif(os.geteuid() == 0, reason="root writes anywhere")
    def test_failed_save_keeps_the_answer_and_is_reported_once(self, answers_dir, capsys):
        view = view_on()
        type_text(view, 'one')
        answers_dir.chmod(0o500)
        try:
            type_text(view, 'two')
            type_text(view, 'three')
            assert view._pending == {Q1: 'three'} and view._answers[Q1] == 'three'
            assert read(answers_dir)[Q1] == 'one'
            assert capsys.readouterr().err.count('cannot save the answers') == 1
        finally:
            answers_dir.chmod(0o755)
        type_text(view, 'four')
        assert read(answers_dir)[Q1] == 'four' and view._pending == {}
        assert capsys.readouterr().err == ''


class TestDropdownPlaceholder:
    """Every dropdown of a form question starts on a placeholder of value '', in the language
    the form text is shown in: a form saved after a change in another field never stores the
    first answer of a dropdown the student did not touch."""
    DESCRIPTION = {'fr': "Routeur : @@{router:>r1|r2}@@ N : @@{n:[0-9]+}@@",
                   'en': "Router: @@{router:>r1|r2}@@ N: @@{n:[0-9]+}@@"}

    def view(self, priority):
        questions = [{'question_hash': QF, 'question_type': 2, 'title': 'QF', 'description': self.DESCRIPTION,
                      'fields': form_fields(self.DESCRIPTION['fr']), 'order': 1}]
        view = QuestionsView(questions, RLN)
        view.set_language_priority(priority)
        _app.processEvents()
        return view

    def test_label_in_the_language_of_the_text(self, answers_dir):
        view = self.view(['fr', 'en'])
        assert view._current_form_widget._combo_fields['router'].itemText(0) == params.form_choice_placeholder['fr']
        # a German user reads the English text of this lab: the placeholder is English too
        view.set_language_priority(['de', 'en', 'fr'])
        _app.processEvents()
        assert view._current_form_widget._combo_fields['router'].itemText(0) == params.form_choice_placeholder['en']

    def test_an_untouched_dropdown_is_saved_empty(self, answers_dir):
        view = self.view(['fr', 'en'])
        view._current_form_widget._text_fields['n'].setText('4')
        _app.processEvents()
        view._save_answers()
        assert json.loads(read(answers_dir)[QF]) == {'router': '', 'n': '4'}
