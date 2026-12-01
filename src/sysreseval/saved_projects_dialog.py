"""The saved projects of the web site in the Qt GUI: where File → Save Project puts a project
(the saved projects of the user, or a file as before), and the list File → Restore Project
shows (restore, delete, or a file as before).

Everything goes through ``sre-wrapper`` (``sre saves list --json``, ``sre saves delete``, and
the two dialogs of ``wrapper_progress_dialog`` for ``sre save --store`` / ``sre restore
--store``): the GUI runs as the student and never touches the directory of the saved projects.
A host that has none answers so, and the main window keeps to its file dialogs.
"""
import json
import subprocess
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QButtonGroup, QDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMessageBox, QPushButton, QRadioButton,
    QTreeWidget, QTreeWidgetItem, QVBoxLayout
)

from SRE import params
from SRE.common import TranslatedText
from sysreseval import settings, util

# seconds given to ``sre saves list`` / ``sre saves delete`` (a volume that hangs is cut by sre itself)
LIST_TIMEOUT = 45
MAX_COMMENT = 100
ROLE_ENTRY = Qt.ItemDataRole.UserRole
DIALOG_SIZE = (680, 380)


def fetch_saved_projects() -> dict | None:
    """What ``sre-wrapper saves list --json`` answers: whether this host has saved projects
    (``params.saves_configured_keyword``), whether they can be used now, those of the user and
    their limit.  ``None`` when the command gave no such answer (an older ``sre``, an exam)."""
    argv = [params.sre_wrapper, 'saves', 'list', '--json']
    util.log_wrapper_cmd(argv)
    try:
        done = subprocess.run(argv, capture_output=True, timeout=LIST_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    try:
        answer = json.loads(done.stdout.decode('utf-8', 'replace'))
    except ValueError:
        return None
    return answer if isinstance(answer, dict) and params.saves_configured_keyword in answer else None


def delete_saved_project(save_id: str) -> str:
    """Run ``sre-wrapper saves delete``; the reason it failed, ``''`` when it did not."""
    argv = [params.sre_wrapper, 'saves', 'delete', save_id]
    util.log_wrapper_cmd(argv)
    try:
        done = subprocess.run(argv, capture_output=True, timeout=LIST_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as e:
        return str(e)
    if done.returncode == 0:
        return ''
    lines = done.stderr.decode('utf-8', 'replace').strip().splitlines()
    return (lines[-1] if lines else '').removeprefix('sre: ') or f"exit code {done.returncode}"


def saves_of(answer: dict) -> list:
    saves = answer.get(params.saves_list_keyword)
    return [entry for entry in saves if isinstance(entry, dict)] if isinstance(saves, list) else []


def quota_of(answer: dict) -> tuple:
    """``(used, limit)`` of the user; a limit of 0 is no limit."""
    quota = answer.get(params.saves_quota_keyword)
    quota = quota if isinstance(quota, dict) else {}
    used, limit = quota.get(params.saves_quota_used_keyword), quota.get(params.saves_quota_max_keyword)
    return (used if isinstance(used, int) else len(saves_of(answer)), limit if isinstance(limit, int) else 0)


def at_the_limit(answer: dict) -> bool:
    used, limit = quota_of(answer)
    return bool(limit) and used >= limit


def lab_label(entry: dict) -> str:
    """The lab of a save as the Open dialog names it: its title in the languages of the user,
    else its file name."""
    title = entry.get(params.saves_lab_title_keyword)
    text = TranslatedText.from_value(title).resolve_priority(settings.get_language_priority()) if title else ''
    lab = str(entry.get(params.saves_lab_keyword) or '')
    return text or lab.rsplit('/', 1)[-1].removesuffix('.py') or '?'


def saved_at_label(entry: dict) -> str:
    """The date of a save (UTC in its record) in the time of this machine."""
    try:
        saved_at = datetime.fromisoformat(str(entry.get(params.saves_saved_at_keyword)))
        return saved_at.astimezone().strftime('%Y-%m-%d %H:%M')
    except ValueError:
        return str(entry.get(params.saves_saved_at_keyword) or '')


def size_label(size) -> str:
    size = size if isinstance(size, int) and size >= 0 else 0
    if size < 1 << 20:
        return f"{max(1, round(size / 1024))} KB" if size else "0"
    return f"{size / (1 << 20):.1f} MB"


class SavedProjectsDialog(QDialog):
    """The saved projects of the user: restore one, delete one, or go for a file.

    ``selected_id`` is the save to restore and ``from_file`` says the user asked for a file
    instead, once the dialog is accepted.  *manage*: the list is only there to make room (the
    limit was reached when saving): no restore, no file."""

    def __init__(self, answer: dict, manage: bool = False, parent=None):
        super().__init__(parent)
        self.setWindowTitle(self.tr("My saved projects"))
        self.resize(*DIALOG_SIZE)
        self.selected_id = None
        self.from_file = False
        self.answer = answer
        self._manage = manage

        layout = QVBoxLayout(self)
        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        self.tree = QTreeWidget()
        self.tree.setRootIsDecorated(False)
        self.tree.setHeaderLabels([self.tr("Project"), self.tr("Comment"), self.tr("Saved"), self.tr("Size")])
        header = self.tree.header()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.tree.itemSelectionChanged.connect(self._on_selection_changed)
        self.tree.itemDoubleClicked.connect(self._on_double_click)
        layout.addWidget(self.tree)

        self.note_label = QLabel(self.tr("The projects you saved here or on the web site. "
                                         "Sharing one with a group is done on the web site."))
        self.note_label.setWordWrap(True)
        layout.addWidget(self.note_label)

        buttons = QHBoxLayout()
        self.file_button = QPushButton(self.tr("From a file…"))
        self.file_button.setToolTip(self.tr("Restore a project from a save file of yours instead"))
        self.file_button.clicked.connect(self._on_file)
        self.file_button.setVisible(not manage)
        self.delete_button = QPushButton(self.tr("Delete"))
        self.delete_button.setEnabled(False)
        self.delete_button.clicked.connect(self._on_delete)
        self.restore_button = QPushButton(self.tr("Restore"))
        self.restore_button.setEnabled(False)
        self.restore_button.setDefault(not manage)
        self.restore_button.clicked.connect(self._on_restore)
        self.restore_button.setVisible(not manage)
        self.close_button = QPushButton(self.tr("Close") if manage else self.tr("Cancel"))
        self.close_button.clicked.connect(self.reject)
        buttons.addWidget(self.file_button)
        buttons.addStretch(1)
        buttons.addWidget(self.delete_button)
        buttons.addWidget(self.restore_button)
        buttons.addWidget(self.close_button)
        layout.addLayout(buttons)

        self._fill()

    # ------------------------------------------------------------------

    def _fill(self):
        self.tree.clear()
        for entry in saves_of(self.answer):
            item = QTreeWidgetItem([lab_label(entry), str(entry.get(params.saves_comment_keyword) or ''),
                                    saved_at_label(entry), size_label(entry.get(params.saves_size_keyword))])
            item.setData(0, ROLE_ENTRY, entry)
            item.setTextAlignment(3, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            why_not = str(entry.get(params.saves_why_not_keyword) or '')
            if not entry.get(params.saves_restorable_keyword, True):
                for column in range(4):
                    item.setForeground(column, self.palette().color(self.palette().ColorGroup.Disabled,
                                                                    self.palette().ColorRole.Text))
                    item.setToolTip(column, self.tr("Cannot be restored on this workstation: {reason}").format(
                        reason=why_not))
            self.tree.addTopLevelItem(item)
        self.status_label.setText(self._status_text())
        self._on_selection_changed()

    def _status_text(self) -> str:
        if not self.answer.get(params.saves_available_keyword, False):
            return self.tr("The saved projects are not available now: {reason}").format(
                reason=str(self.answer.get(params.saves_reason_keyword) or ''))
        used, limit = quota_of(self.answer)
        if not used:
            return self.tr("You have no saved project.")
        if limit:
            return self.tr("{used} saved project(s), of {limit} at most.").format(used=used, limit=limit)
        return self.tr("{used} saved project(s).").format(used=used)

    def _selected(self) -> dict | None:
        items = self.tree.selectedItems()
        return items[0].data(0, ROLE_ENTRY) if items else None

    def _on_selection_changed(self):
        entry = self._selected()
        self.delete_button.setEnabled(entry is not None)
        self.restore_button.setEnabled(entry is not None and bool(entry.get(params.saves_restorable_keyword, True)))

    def _on_double_click(self, _item, _column):
        if self.restore_button.isVisible() and self.restore_button.isEnabled():
            self._on_restore()

    def _on_restore(self):
        entry = self._selected()
        if entry is None or not entry.get(params.saves_restorable_keyword, True):
            return
        self.selected_id = str(entry.get(params.saves_id_keyword))
        self.accept()

    def _on_file(self):
        self.from_file = True
        self.accept()

    def _on_delete(self):
        entry = self._selected()
        if entry is None:
            return
        question = self.tr("Delete the saved project \"{name}\" of {date}? It cannot be undone.").format(
            name=lab_label(entry), date=saved_at_label(entry))
        if QMessageBox.question(self, self.tr("Delete a saved project"), question) != QMessageBox.StandardButton.Yes:
            return
        failure = delete_saved_project(str(entry.get(params.saves_id_keyword)))
        if failure:
            QMessageBox.warning(self, self.tr("Delete a saved project"),
                                self.tr("The saved project was not deleted: {reason}").format(reason=failure))
        answer = fetch_saved_projects()
        if answer is not None:
            self.answer = answer
        self._fill()


class SaveDestinationDialog(QDialog):
    """Where to save the current project: the saved projects of the user (with a comment), or a
    file as before.  ``to_file`` and ``comment`` once accepted.

    *allow_local*: the lab lets its projects be saved to a file (``allow_local_save_restore``)."""

    def __init__(self, answer: dict, allow_local: bool = True, parent=None):
        super().__init__(parent)
        self.setWindowTitle(self.tr("Save project"))
        self.setMinimumWidth(460)
        self.answer = answer
        self.to_file = False
        self.comment = ''

        layout = QVBoxLayout(self)
        self.store_radio = QRadioButton()
        self.store_note = QLabel()
        self.store_note.setWordWrap(True)
        self.store_note.setIndent(22)
        self.comment_edit = QLineEdit()
        self.comment_edit.setMaxLength(MAX_COMMENT)
        self.comment_edit.setPlaceholderText(self.tr("A comment to tell this save from the others (optional)"))
        comment_row = QHBoxLayout()
        comment_row.setContentsMargins(22, 0, 0, 0)
        comment_row.addWidget(self.comment_edit)
        self.manage_button = QPushButton(self.tr("My saved projects…"))
        self.manage_button.setToolTip(self.tr("See your saved projects and delete those you no longer need"))
        self.manage_button.clicked.connect(self._on_manage)
        comment_row.addWidget(self.manage_button)
        self.file_radio = QRadioButton(self.tr("In a file…"))
        self.file_note = QLabel()
        self.file_note.setWordWrap(True)
        self.file_note.setIndent(22)
        group = QButtonGroup(self)
        group.addButton(self.store_radio)
        group.addButton(self.file_radio)
        self.store_radio.toggled.connect(self._on_choice)

        layout.addWidget(self.store_radio)
        layout.addWidget(self.store_note)
        layout.addLayout(comment_row)
        layout.addSpacing(8)
        layout.addWidget(self.file_radio)
        layout.addWidget(self.file_note)

        buttons = QHBoxLayout()
        self.save_button = QPushButton(self.tr("Save"))
        self.save_button.setDefault(True)
        self.save_button.clicked.connect(self._on_save)
        cancel_button = QPushButton(self.tr("Cancel"))
        cancel_button.clicked.connect(self.reject)
        buttons.addStretch(1)
        buttons.addWidget(self.save_button)
        buttons.addWidget(cancel_button)
        layout.addLayout(buttons)

        self._allow_local = allow_local
        self._refresh()

    # ------------------------------------------------------------------

    def _store_usable(self) -> bool:
        return bool(self.answer.get(params.saves_available_keyword, False)) and not at_the_limit(self.answer)

    def _refresh(self):
        available = bool(self.answer.get(params.saves_available_keyword, False))
        used, limit = quota_of(self.answer)
        if limit and available:
            self.store_radio.setText(self.tr("In my saved projects ({used} of {limit})").format(used=used, limit=limit))
        else:
            self.store_radio.setText(self.tr("In my saved projects"))
        if not available:
            self.store_note.setText(self.tr("Not available now: {reason}").format(
                reason=str(self.answer.get(params.saves_reason_keyword) or '')))
        elif at_the_limit(self.answer):
            self.store_note.setText(self.tr("You have reached the limit: delete a saved project to save another one."))
        else:
            self.store_note.setText(self.tr("Kept for you on every workstation, and on the web site."))
        self.store_radio.setEnabled(self._store_usable())
        self.manage_button.setVisible(available)
        self.file_radio.setEnabled(self._allow_local)
        self.file_note.setText('' if self._allow_local else
                               self.tr("This project is only saved in the saved projects, not in a file."))
        self.file_note.setVisible(not self._allow_local)
        if self._store_usable():
            self.store_radio.setChecked(True)
        elif self._allow_local:
            self.file_radio.setChecked(True)
        else:
            # neither: nothing is checked, and nothing can be saved until room is made
            for radio in (self.store_radio, self.file_radio):
                radio.setAutoExclusive(False)
                radio.setChecked(False)
                radio.setAutoExclusive(True)
        self._on_choice()

    def _on_choice(self, *_):
        to_store = self.store_radio.isChecked() and self.store_radio.isEnabled()
        self.comment_edit.setEnabled(to_store)
        self.save_button.setEnabled(to_store or (self.file_radio.isChecked() and self.file_radio.isEnabled()))

    def _on_manage(self):
        dialog = SavedProjectsDialog(self.answer, manage=True, parent=self)
        dialog.exec()
        self.answer = dialog.answer
        self._refresh()

    def _on_save(self):
        self.to_file = self.file_radio.isChecked()
        self.comment = self.comment_edit.text().strip()
        self.accept()
