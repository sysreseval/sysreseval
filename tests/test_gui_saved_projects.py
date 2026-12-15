"""
The saved projects of the web site in the Qt GUI: the dialog File → Save Project opens (the
saved projects of the user, or a file as before), the list File → Restore Project shows
(restore, delete, or a file as before), and the main window around them (a machine without
saved projects keeps the file dialogs; a lab that is only saved there has no file).

Offscreen Qt, a fake ``sre-wrapper`` that records its calls and answers from a state file.  The
two dialogs need nothing of the project views: they are tested on every platform; the main
window loads libc.so.6 and is tested on Linux.
"""
import json
import os
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip('PySide6')
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QTranslator  # noqa: E402
from PySide6.QtWidgets import QApplication, QDialog, QMessageBox  # noqa: E402

from SRE import params  # noqa: E402
from sreweb import savestore  # noqa: E402
from sysreseval import saved_projects_dialog as spd  # noqa: E402
from sysreseval import wrapper_progress_dialog as wpd  # noqa: E402

_app = QApplication.instance() or QApplication([])

TRANSLATIONS = Path(__file__).parent.parent / 'translations'
LINUX_ONLY = pytest.mark.skipif(sys.platform != 'linux', reason="the main window loads libc.so.6: Linux only")
ID_1, ID_2, ID_3 = '20261130130200-0a1b2c3d', '20261128094000-1a2b3c4d', '20261101080000-2a2b3c4d'

WRAPPER = r'''#!{python}
"""A fake sre-wrapper for the saved projects: every call is logged, the answers come from state.json."""
import json, pathlib, sys
here = pathlib.Path(__file__).parent
argv = sys.argv[1:]
with (here / 'calls.log').open('a') as f:
    f.write(json.dumps(argv) + '\n')
state = json.loads((here / 'state.json').read_text())
def fail(key):
    message = state.get(key)
    if message:
        print('sre: ' + message, file=sys.stderr)
        sys.exit(1)
if argv[:2] == ['saves', 'list']:
    if state.get('no_answer'):
        sys.exit(2)
    print(json.dumps(state['answer']))
elif argv[:2] == ['saves', 'delete']:
    fail('delete_error')
    answer = state['answer']
    answer['saves'] = [entry for entry in answer['saves'] if entry['id'] != argv[2]]
    answer['quota']['used'] = len(answer['saves'])
    (here / 'state.json').write_text(json.dumps(state))
elif argv[:2] == ['save', '--store']:
    fail('save_error')
    print(json.dumps({{'id': '20261201120000-9a9b9c9d', 'size': 4096}}))
elif argv[:2] == ['restore', '--store']:
    fail('restore_error')
elif argv[0] == 'save':
    sys.stdout.buffer.write(b'SRESAVE1\n{{}}\n')
elif argv[0] == 'restore':
    sys.stdin.buffer.read()
'''


def entry(save_id, lab='sre/dhcp.py', comment='', saved_at='2026-11-30T13:02:00+00:00', size=12 << 20,
          restorable=True, why_not='', title=None) -> dict:
    return {'id': save_id, 'owner': 'user', 'lab': lab, 'comment': comment, 'saved_at': saved_at, 'size': size,
            params.saves_restorable_keyword: restorable, params.saves_why_not_keyword: why_not,
            params.saves_lab_title_keyword: title}


def answer(saves=None, limit=5, available=True, configured=True, reason='') -> dict:
    saves = [entry(ID_1, comment='before exercise 3', title={'en': 'DHCP', 'fr': 'DHCP en français'}),
             entry(ID_2, lab='sre/nfs.py', size=900, saved_at='2026-11-28T08:40:00+00:00',
                   restorable=False, why_not='its lab is not one you can start here')] if saves is None else saves
    result = {params.saves_configured_keyword: configured, params.saves_available_keyword: available,
              params.saves_reason_keyword: reason, params.saves_list_keyword: saves if available else []}
    if available:
        result[params.saves_quota_keyword] = {params.saves_quota_max_keyword: limit,
                                              params.saves_quota_used_keyword: len(saves)}
    return result


class Wrapper:
    """The fake wrapper of a test: ``set(answer=..., delete_error=...)``, ``calls()``."""

    def __init__(self, directory: Path, monkeypatch):
        self.directory = directory
        directory.mkdir()
        script = directory / 'sre-wrapper'
        script.write_text(WRAPPER.format(python=sys.executable))
        script.chmod(0o755)
        self.set(answer=answer())
        monkeypatch.setattr(params, 'sre_wrapper', str(script))

    def set(self, **state):
        (self.directory / 'state.json').write_text(json.dumps(state))

    def calls(self) -> list:
        log = self.directory / 'calls.log'
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


@pytest.fixture(autouse=True)
def english_first(monkeypatch):
    """The titles of the labs in English, whatever the language of the machine of the tests."""
    monkeypatch.setattr(spd.settings, 'get_language_priority', lambda: ['en'])


@pytest.fixture
def wrapper(tmp_path, monkeypatch):
    return Wrapper(tmp_path / 'wrapper', monkeypatch)


def rows(dialog) -> list:
    return [[dialog.tree.topLevelItem(i).text(c) for c in range(4)] for i in range(dialog.tree.topLevelItemCount())]


def select(dialog, index: int):
    dialog.tree.setCurrentItem(dialog.tree.topLevelItem(index))
    _app.processEvents()


def pump(predicate, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _app.processEvents()
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


# ---------------------------------------------------------------------------------------------
# what sre answers
# ---------------------------------------------------------------------------------------------

class TestTheKeysOfASave:
    def test_they_are_those_of_the_store(self):
        assert (params.saves_id_keyword, params.saves_lab_keyword, params.saves_comment_keyword,
                params.saves_saved_at_keyword, params.saves_size_keyword) == (
            savestore.KEY_ID, savestore.KEY_LAB, savestore.KEY_COMMENT, savestore.KEY_SAVED_AT, savestore.KEY_SIZE)
        assert spd.MAX_COMMENT == savestore.MAX_COMMENT


class TestAskingSre:
    def test_the_answer(self, wrapper):
        assert spd.fetch_saved_projects() == answer()
        assert wrapper.calls() == [['saves', 'list', '--json']]

    def test_a_machine_without_saved_projects_answers_so(self, wrapper):
        wrapper.set(answer=answer(configured=False, available=False, reason='there are no saved projects on this host'))
        assert spd.fetch_saved_projects()[params.saves_configured_keyword] is False

    def test_no_answer(self, wrapper, monkeypatch, tmp_path):
        wrapper.set(no_answer=True)
        assert spd.fetch_saved_projects() is None                   # an sre that does not know the command
        wrapper.set(answer={'something': 'else'})
        assert spd.fetch_saved_projects() is None
        monkeypatch.setattr(params, 'sre_wrapper', str(tmp_path / 'no-such-wrapper'))
        assert spd.fetch_saved_projects() is None

    def test_a_deletion(self, wrapper):
        assert spd.delete_saved_project(ID_1) == ''
        assert wrapper.calls()[-1] == ['saves', 'delete', ID_1]
        wrapper.set(answer=answer(), delete_error='unknown saved project')
        assert spd.delete_saved_project(ID_2) == 'unknown saved project'

    def test_what_a_row_shows(self):
        assert spd.lab_label(entry(ID_1, title={'en': 'DHCP', 'fr': 'x'})) == 'DHCP'
        assert spd.lab_label(entry(ID_1, lab='sre/sub/nfs.py')) == 'nfs'
        assert spd.lab_label(entry(ID_1, lab='')) == '?'
        assert (spd.size_label(0), spd.size_label(900), spd.size_label(12 << 20), spd.size_label(None)) == (
            '0', '1 KB', '12.0 MB', '0')
        assert spd.saved_at_label(entry(ID_1, saved_at='not a date')) == 'not a date'
        assert len(spd.saved_at_label(entry(ID_1))) == len('2026-11-30 14:02')


# ---------------------------------------------------------------------------------------------
# the list of File → Restore Project
# ---------------------------------------------------------------------------------------------

class TestMySavedProjects:
    def test_the_rows_and_the_status(self, wrapper):
        dialog = spd.SavedProjectsDialog(answer())
        listed = rows(dialog)
        assert [row[0] for row in listed] == ['DHCP', 'nfs'] and listed[0][1] == 'before exercise 3'
        assert listed[0][3] == '12.0 MB' and listed[1][3] == '1 KB'
        assert dialog.status_label.text() == "2 saved project(s), of 5 at most."
        assert not dialog.restore_button.isEnabled() and not dialog.delete_button.isEnabled()   # nothing selected
        assert spd.SavedProjectsDialog(answer(limit=0)).status_label.text() == "2 saved project(s)."
        assert spd.SavedProjectsDialog(answer(saves=[])).status_label.text() == "You have no saved project."

    def test_restore_the_one_selected(self, wrapper):
        dialog = spd.SavedProjectsDialog(answer())
        select(dialog, 0)
        assert dialog.restore_button.isEnabled() and dialog.delete_button.isEnabled()
        dialog.restore_button.click()
        assert dialog.result() == QDialog.DialogCode.Accepted
        assert (dialog.selected_id, dialog.from_file) == (ID_1, False)

    def test_a_save_that_cannot_be_restored_here(self, wrapper):
        dialog = spd.SavedProjectsDialog(answer())
        select(dialog, 1)
        assert not dialog.restore_button.isEnabled() and dialog.delete_button.isEnabled()
        assert dialog.tree.topLevelItem(1).toolTip(0) == (
            "Cannot be restored on this workstation: its lab is not one you can start here")
        dialog._on_double_click(dialog.tree.topLevelItem(1), 0)
        assert dialog.selected_id is None and dialog.result() != QDialog.DialogCode.Accepted

    def test_from_a_file(self, wrapper):
        dialog = spd.SavedProjectsDialog(answer())
        dialog.file_button.click()
        assert dialog.result() == QDialog.DialogCode.Accepted and dialog.from_file and dialog.selected_id is None

    def test_delete_asks_then_reads_the_list_again(self, wrapper, monkeypatch):
        asked = []
        monkeypatch.setattr(spd.QMessageBox, 'question',
                            lambda parent, title, text: asked.append(text) or QMessageBox.StandardButton.No)
        dialog = spd.SavedProjectsDialog(answer())
        select(dialog, 0)
        dialog.delete_button.click()
        assert 'DHCP' in asked[0] and wrapper.calls() == [] and len(rows(dialog)) == 2      # No: nothing done
        monkeypatch.setattr(spd.QMessageBox, 'question', lambda parent, title, text: QMessageBox.StandardButton.Yes)
        dialog.delete_button.click()
        assert wrapper.calls() == [['saves', 'delete', ID_1], ['saves', 'list', '--json']]
        assert [row[0] for row in rows(dialog)] == ['nfs']
        assert dialog.status_label.text() == "1 saved project(s), of 5 at most."

    def test_a_deletion_that_fails_is_told(self, wrapper, monkeypatch):
        warned = []
        monkeypatch.setattr(spd.QMessageBox, 'question', lambda parent, title, text: QMessageBox.StandardButton.Yes)
        monkeypatch.setattr(spd.QMessageBox, 'warning', lambda parent, title, text: warned.append(text))
        wrapper.set(answer=answer(), delete_error='the saved projects do not answer')
        dialog = spd.SavedProjectsDialog(answer())
        select(dialog, 0)
        dialog.delete_button.click()
        assert warned == ["The saved project was not deleted: the saved projects do not answer"]
        assert len(rows(dialog)) == 2

    def test_saved_projects_that_do_not_answer_now(self, wrapper):
        dialog = spd.SavedProjectsDialog(answer(available=False, reason='the saved projects do not answer'))
        assert rows(dialog) == []
        assert dialog.status_label.text() == (
            "The saved projects are not available now: the saved projects do not answer")
        assert dialog.file_button.isVisibleTo(dialog)                # a file is still possible

    def test_the_list_to_make_room(self, wrapper):
        dialog = spd.SavedProjectsDialog(answer(), manage=True)
        assert not dialog.restore_button.isVisibleTo(dialog) and not dialog.file_button.isVisibleTo(dialog)
        assert dialog.close_button.text() == "Close"
        select(dialog, 0)
        dialog._on_double_click(dialog.tree.topLevelItem(0), 0)
        assert dialog.selected_id is None


# ---------------------------------------------------------------------------------------------
# the choice of File → Save Project
# ---------------------------------------------------------------------------------------------

class TestWhereToSave:
    def test_the_saved_projects_first(self, wrapper):
        dialog = spd.SaveDestinationDialog(answer())
        assert dialog.store_radio.text() == "In my saved projects (2 of 5)" and dialog.store_radio.isChecked()
        assert dialog.store_note.text() == "Kept for you on every workstation, and on the web site."
        assert dialog.file_radio.isEnabled() and dialog.comment_edit.isEnabled() and dialog.save_button.isEnabled()
        dialog.comment_edit.setText('  before exercise 3  ')
        dialog.save_button.click()
        assert dialog.result() == QDialog.DialogCode.Accepted
        assert (dialog.to_file, dialog.comment) == (False, 'before exercise 3')
        assert dialog.comment_edit.maxLength() == 100
        assert spd.SaveDestinationDialog(answer(limit=0)).store_radio.text() == "In my saved projects"

    def test_a_file_as_before(self, wrapper):
        dialog = spd.SaveDestinationDialog(answer())
        dialog.file_radio.setChecked(True)
        assert not dialog.comment_edit.isEnabled()
        dialog.save_button.click()
        assert dialog.to_file is True

    def test_at_the_limit(self, wrapper, monkeypatch):
        full = answer(limit=2)
        dialog = spd.SaveDestinationDialog(full)
        assert not dialog.store_radio.isEnabled() and dialog.file_radio.isChecked()
        assert dialog.store_note.text() == "You have reached the limit: delete a saved project to save another one."
        assert dialog.manage_button.isVisibleTo(dialog)
        # the list to make room, where one save is deleted: the saved projects are offered again

        def managed(self):
            self.answer = answer(saves=full[params.saves_list_keyword][:1], limit=2)
            return QDialog.DialogCode.Rejected
        monkeypatch.setattr(spd.SavedProjectsDialog, 'exec', managed)
        dialog.manage_button.click()
        assert dialog.store_radio.isEnabled() and dialog.store_radio.isChecked()
        assert dialog.store_radio.text() == "In my saved projects (1 of 2)"

    def test_a_lab_that_is_only_saved_in_the_saved_projects(self, wrapper):
        dialog = spd.SaveDestinationDialog(answer(), allow_local=False)
        assert dialog.store_radio.isChecked() and not dialog.file_radio.isEnabled()
        assert dialog.file_note.text() == "This project is only saved in the saved projects, not in a file."
        # ... and nothing can be saved while the user is at the limit
        dialog = spd.SaveDestinationDialog(answer(limit=2), allow_local=False)
        assert not dialog.store_radio.isChecked() and not dialog.file_radio.isChecked()
        assert not dialog.save_button.isEnabled()

    def test_saved_projects_that_do_not_answer_now(self, wrapper):
        dialog = spd.SaveDestinationDialog(answer(available=False, reason='the saved projects do not answer'))
        assert not dialog.store_radio.isEnabled() and dialog.file_radio.isChecked()
        assert dialog.store_note.text() == "Not available now: the saved projects do not answer"
        assert not dialog.manage_button.isVisibleTo(dialog)


# ---------------------------------------------------------------------------------------------
# the two commands
# ---------------------------------------------------------------------------------------------

class TestTheCommands:
    def test_a_project_sent_to_the_saved_projects(self, wrapper):
        dialog = wpd.SaveToStoreDialog('1@@@sre@dhcp.py@@@user', 'before exercise 3')
        assert pump(lambda: dialog.result() == QDialog.DialogCode.Accepted)
        assert wrapper.calls() == [['save', '--store', '--comment=before exercise 3', '--',
                                    '1@@@sre@dhcp.py@@@user']]
        assert json.loads(dialog.output)['id'] == '20261201120000-9a9b9c9d'
        dialog = wpd.SaveToStoreDialog('1@@@sre@dhcp.py@@@user')
        assert pump(lambda: dialog.result() == QDialog.DialogCode.Accepted)
        assert wrapper.calls()[-1] == ['save', '--store', '--', '1@@@sre@dhcp.py@@@user']

    def test_a_refusal_of_sre_is_shown(self, wrapper):
        wrapper.set(answer=answer(), save_error='the limit of saved projects is reached (5 of 5): delete one first')
        dialog = wpd.SaveToStoreDialog('1@@@sre@dhcp.py@@@user')
        assert pump(lambda: dialog._buttons.isVisibleTo(dialog))
        assert dialog._label.text() == ("Failed to save project (exit code 1): sre: the limit of saved projects is "
                                        "reached (5 of 5): delete one first.")
        dialog.reject()

    def test_a_saved_project_restored(self, wrapper):
        dialog = wpd.RestoreFromStoreDialog(ID_1)
        assert pump(lambda: dialog.result() == QDialog.DialogCode.Accepted)
        assert wrapper.calls() == [['restore', '--store', ID_1]]
        wrapper.set(answer=answer(), restore_error='the saved project is damaged')
        dialog = wpd.RestoreFromStoreDialog(ID_1)
        assert pump(lambda: dialog._buttons.isVisibleTo(dialog))
        assert dialog._label.text() == "Failed to restore project (exit code 1): sre: the saved project is damaged."
        dialog.reject()


    @pytest.mark.parametrize('language, text', [
        (None, "Looking for the images on this host…"), ('fr', "Recherche des images sur cette machine…"),
        ('de', "Die Images werden auf diesem Rechner gesucht…")])
    def test_the_search_of_the_images_is_shown(self, wrapper, language, text):
        """`sre start` asks the other stores of the host for an image before a byte is downloaded."""
        dialog = wpd.RestoreFromStoreDialog(ID_1)
        assert pump(lambda: dialog.result() == QDialog.DialogCode.Accepted)
        translator = QTranslator()
        if language:
            assert translator.load(str(TRANSLATIONS / f'sysreseval_{language}.qm'))
            _app.installTranslator(translator)
        try:
            dialog._bar.setRange(0, 100)
            dialog._handle_event({'phase': 'pull', 'status': 'search', 'image': 'x/y:1'})
            assert dialog._label.text() == text
            assert (dialog._bar.minimum(), dialog._bar.maximum()) == (0, 0)     # no percentage
        finally:
            _app.removeTranslator(translator)


# ---------------------------------------------------------------------------------------------
# French and German
# ---------------------------------------------------------------------------------------------

class TestTranslations:
    @pytest.mark.parametrize('language, title, store, restore', [
        ('fr', "Mes projets enregistrés", "Dans mes projets enregistrés (2 sur 5)", "Restaurer"),
        ('de', "Meine gesicherten Projekte", "In meinen gesicherten Projekten (2 von 5)", "Wiederherstellen"),
    ])
    def test_the_two_dialogs(self, wrapper, language, title, store, restore):
        translator = QTranslator()
        assert translator.load(str(TRANSLATIONS / f'sysreseval_{language}.qm'))
        _app.installTranslator(translator)
        try:
            dialog = spd.SavedProjectsDialog(answer())
            assert dialog.windowTitle() == title and dialog.restore_button.text() == restore
            assert spd.SaveDestinationDialog(answer()).store_radio.text() == store
        finally:
            _app.removeTranslator(translator)


# ---------------------------------------------------------------------------------------------
# the main window
# ---------------------------------------------------------------------------------------------

RLN = '20261201100000@@@sre@dhcp.py@@@user'


@pytest.fixture
def window(tmp_pub_dir, monkeypatch, wrapper):
    """A MainWindow on the fake wrapper; ``boxes``: its message boxes, ``files``: what its file
    dialogs were asked (they answer nothing: cancelled)."""
    from sysreseval import main_window
    Path(params.sre_projects_dir).mkdir()
    monkeypatch.setattr(main_window.util, 'local_username', lambda: 'user')
    boxes, files = [], []
    monkeypatch.setattr(main_window.QMessageBox, 'information',
                        lambda parent, title, text: boxes.append(text))
    monkeypatch.setattr(main_window.QFileDialog, 'getSaveFileName',
                        lambda parent, title, default, filter_: files.append(('save', default)) or ('', filter_))
    monkeypatch.setattr(main_window.QFileDialog, 'getOpenFileName',
                        lambda parent, title, default, filter_: files.append(('open', default)) or ('', filter_))
    win = main_window.MainWindow()
    yield win, boxes, files
    win._timer.stop()
    win.close()
    win.deleteLater()
    _app.processEvents()


def add_project(win, name=RLN, **fields):
    project_dir = Path(params.sre_projects_dir) / name
    project_dir.mkdir()
    (project_dir / params.info_json_name).write_text(json.dumps({
        "lab_name": "sre@dhcp.py", "machines": [], "informations": "Text.", "questions": [],
        "allow_save_restore": True, **fields}))
    win.add_project(project_dir)
    return win.tabs.currentWidget()


def choose(monkeypatch, dialog_class_name: str, **result):
    """The dialog *dialog_class_name* of the main window is accepted with *result* (its
    attributes), or rejected with ``accepted=False``; what it was built with is recorded."""
    from sysreseval import main_window
    built = []
    accepted = result.pop('accepted', True)

    class Chosen:
        def __init__(self, answer_, **kwargs):
            built.append((answer_, kwargs))
            for name, value in result.items():
                setattr(self, name, value)

        def exec(self):
            return QDialog.DialogCode.Accepted if accepted else QDialog.DialogCode.Rejected

    monkeypatch.setattr(main_window, dialog_class_name, Chosen)
    return built


@LINUX_ONLY
class TestTheMainWindow:
    def test_asked_once_when_a_project_that_can_be_saved_is_shown(self, window, wrapper):
        win, _, _ = window
        assert wrapper.calls() == [] and win._saved_projects_here is None
        add_project(win, allow_save_restore=False)
        _app.processEvents()
        assert wrapper.calls() == []                                 # nothing to save: nothing asked
        add_project(win, name=RLN.replace('1000', '1001'))
        assert pump(lambda: win._saved_projects_here is True)
        win._update_menu_state()
        assert wrapper.calls() == [['saves', 'list', '--json']]       # once
        assert win._save_action.isVisible()

    def test_a_machine_without_saved_projects_keeps_the_file_dialogs(self, window, wrapper, monkeypatch):
        win, boxes, files = window
        wrapper.set(answer=answer(configured=False, available=False, reason='none here'))
        add_project(win)
        assert pump(lambda: win._saved_projects_here is False)
        built = choose(monkeypatch, 'SaveDestinationDialog') + choose(monkeypatch, 'SavedProjectsDialog')
        win._save_project()
        win._restore_project()
        assert [kind for kind, _ in files] == ['save', 'open'] and built == []
        assert files[0][1].endswith('dhcp.sre')
        assert wrapper.calls() == [['saves', 'list', '--json']]       # remembered: not asked again

    def test_an_sre_that_gives_no_answer_keeps_them_too(self, window, wrapper):
        win, _, files = window
        wrapper.set(no_answer=True)
        add_project(win)
        win._save_project()
        assert [kind for kind, _ in files] == ['save'] and win._saved_projects_here is None

    def test_saved_in_the_saved_projects(self, window, wrapper, monkeypatch):
        win, boxes, files = window
        add_project(win)
        built = choose(monkeypatch, 'SaveDestinationDialog', to_file=False, comment='before exercise 3')
        win._save_project()
        assert built[0][0] == answer() and built[0][1]['allow_local'] is True
        assert wrapper.calls()[-1] == ['save', '--store', '--comment=before exercise 3', '--', RLN]
        assert boxes == ["Project saved in your saved projects: you will find it on every workstation, and on the web site."]
        assert files == []

    def test_saved_to_a_file_from_the_choice(self, window, wrapper, monkeypatch):
        win, boxes, files = window
        add_project(win)
        choose(monkeypatch, 'SaveDestinationDialog', to_file=True, comment='')
        win._save_project()
        assert [kind for kind, _ in files] == ['save'] and boxes == []
        choose(monkeypatch, 'SaveDestinationDialog', accepted=False)
        win._save_project()
        assert len(files) == 1 and not any(call[0] == 'save' for call in wrapper.calls())

    def test_restored_from_the_saved_projects(self, window, wrapper, monkeypatch):
        win, _, files = window
        add_project(win)
        added = []
        monkeypatch.setattr(win, '_add_new_projects', lambda: added.append(True))
        choose(monkeypatch, 'SavedProjectsDialog', from_file=False, selected_id=ID_1)
        win._restore_project()
        assert wrapper.calls()[-1] == ['restore', '--store', ID_1] and added == [True] and files == []
        choose(monkeypatch, 'SavedProjectsDialog', from_file=True, selected_id=None)
        win._restore_project()
        assert [kind for kind, _ in files] == ['open']

    def test_a_lab_that_is_only_saved_in_the_saved_projects(self, window, wrapper, monkeypatch):
        win, boxes, files = window
        add_project(win, allow_local_save_restore=False)
        assert pump(lambda: win._saved_projects_here is True)
        built = choose(monkeypatch, 'SaveDestinationDialog', accepted=False)
        win._save_project()
        assert built[0][1]['allow_local'] is False and files == []

    def test_such_a_lab_on_a_machine_without_saved_projects_has_no_save_entry(self, window, wrapper):
        win, boxes, files = window
        wrapper.set(answer=answer(configured=False, available=False, reason='none here'))
        add_project(win, allow_local_save_restore=False)
        assert pump(lambda: win._saved_projects_here is False)
        win._update_menu_state()
        assert not win._save_action.isVisible()
        win._save_project()                                          # were it reached all the same
        assert files == [] and boxes == [
            "This project is only saved in the saved projects, which this workstation does not have."]

    def test_exam_mode_asks_nothing_and_disables_both(self, window, wrapper):
        win, _, _ = window
        project_dir = Path(params.sre_projects_dir) / RLN
        project_dir.mkdir()
        (project_dir / params.info_json_name).write_text(json.dumps({
            "lab_name": "sre@dhcp.py", "machines": [], "informations": "", "questions": [],
            "allow_save_restore": True}))
        win._exam_data = {}
        win.add_project(project_dir)
        win._refresh_file_menu_actions(True)
        _app.processEvents()
        assert not win._save_action.isEnabled() and not win._restore_action.isEnabled()
        assert wrapper.calls() == []
