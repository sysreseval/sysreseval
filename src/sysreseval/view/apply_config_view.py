import subprocess

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QHeaderView, QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget
)

from SRE import params, theme_colors
from SRE.common import listed_states, state_rows
from sysreseval import settings, theme, util


class _StateWorker(QThread):
    finished = Signal()
    error = Signal(str)

    def __init__(self, running_lab_name: str, state: str):
        super().__init__()
        self._running_lab_name = running_lab_name
        self._state = state

    def run(self):
        try:
            cmd = [params.sre_wrapper, "state", self._running_lab_name, self._state]
            util.log_wrapper_cmd(cmd)
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if result.returncode != 0:
                self.error.emit(result.stderr.strip() or f"exit {result.returncode}")
            else:
                self.finished.emit()
        except Exception as e:
            self.error.emit(str(e))


class ApplyConfigView(QWidget):
    def __init__(self, user_allowed_states: dict, running_lab_name: str,
                 admin_only_states: list | None = None, show_admin_only: bool = True, parent=None):
        super().__init__(parent)
        self._running_lab_name = running_lab_name
        self._workers = []
        self._buttons: dict[str, QPushButton] = {}

        self._table = QTableWidget(0, 2)
        self._table.horizontalHeader().setVisible(False)
        self._table.verticalHeader().setVisible(False)
        header = self._table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)

        layout = QVBoxLayout(self)
        layout.addWidget(self._table)

        self._lang_priority = settings.get_language_priority()
        self._user_allowed_states = user_allowed_states
        self._admin_only_states = set(admin_only_states or [])
        # False for a project in instructor mode while the "Instructor mode" button is off:
        # only the states a student could apply are listed
        self._show_admin_only = show_admin_only
        self._populate()
        theme.notifier.changed.connect(self._on_theme_changed)

    def _on_theme_changed(self):
        for item in self._admin_only_items:
            item.setForeground(theme.color(theme_colors.ADMIN_ONLY))

    def _listed_states(self) -> dict:
        return listed_states(self._user_allowed_states, self._admin_only_states,
                             show_admin_only=self._show_admin_only)

    def has_states(self) -> bool:
        return bool(self._listed_states())

    def set_show_admin_only(self, show: bool):
        if show != self._show_admin_only:
            self._show_admin_only = show
            self._populate()

    def _populate(self):
        self._table.setRowCount(0)
        self._buttons.clear()
        self._admin_only_items = []     # the labels drawn in the colour of the states reserved to the instructor

        for state, label, admin_only in state_rows(self._user_allowed_states, self._admin_only_states,
                                                   show_admin_only=self._show_admin_only,
                                                   lang_priority=self._lang_priority):
            row = self._table.rowCount()
            self._table.insertRow(row)
            label_item = QTableWidgetItem(label)
            if admin_only:
                label_item.setForeground(theme.color(theme_colors.ADMIN_ONLY))
                self._admin_only_items.append(label_item)
            self._table.setItem(row, 0, label_item)
            btn = QPushButton(self.tr("Apply"))
            btn.clicked.connect(lambda checked=False, s=state: self._apply(s))
            self._table.setCellWidget(row, 1, btn)
            self._buttons[state] = btn

    def _apply(self, state: str):
        btn = self._buttons.get(state)
        if btn:
            btn.setEnabled(False)
            btn.setToolTip("")
        worker = _StateWorker(self._running_lab_name, state)
        worker.finished.connect(lambda s=state: self._on_done(s))
        worker.error.connect(lambda msg, s=state: self._on_error(s, msg))
        self._workers.append(worker)
        worker.start()

    def _on_done(self, state: str):
        btn = self._buttons.get(state)
        if btn:
            btn.setEnabled(True)

    def _on_error(self, state: str, msg: str):
        btn = self._buttons.get(state)
        if btn:
            btn.setEnabled(True)
            btn.setToolTip(msg)

    def set_language_priority(self, priority: list):
        self._lang_priority = priority
        self._populate()

    def update_data(self, user_allowed_states: dict, admin_only_states: list | None = None):
        self._user_allowed_states = user_allowed_states
        if admin_only_states is not None:
            self._admin_only_states = set(admin_only_states)
        self._populate()
