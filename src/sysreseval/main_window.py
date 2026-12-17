import base64
import json
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from graphviz import ExecutableNotFound
from PySide6.QtCore import QByteArray, QEvent, QProcess, QTimer, QRectF, Qt
from PySide6.QtGui import QAction, QIcon, QKeySequence, QFont, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QApplication, QDialog, QDialogButtonBox, QFileDialog, QListWidget, QListWidgetItem,
    QMainWindow, QTabWidget, QToolButton, QWidget, QMessageBox,
    QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QStackedWidget, QSizePolicy,
    QSpacerItem,
)

from sysreseval.open_project_dialog import OpenProjectDialog
from sysreseval.project_widget import ProjectWidget
from sysreseval.util import log_wrapper_cmd
from sysreseval.saved_projects_dialog import SaveDestinationDialog, SavedProjectsDialog, fetch_saved_projects
from sysreseval.wrapper_progress_dialog import (SaveProjectDialog, RestoreProjectDialog, SaveToStoreDialog,
                                                RestoreFromStoreDialog)
from sysreseval import util, settings, theme
from SRE import params, theme_colors
from SRE.common import info_languages, project_title


def _parse_dt(s: str) -> datetime:
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is not None:
        dt = dt.astimezone().replace(tzinfo=None)
    return dt


class _LogoWidget(QWidget):
    """An SVG drawing centred in its page.  With *follow_theme* (the logo of the application) it
    is drawn as ``theme_colors.dark_logo()`` gives it while the interface is dark."""

    def __init__(self, svg_path: str, parent=None, follow_theme: bool = False):
        super().__init__(parent)
        self._svg_path = svg_path
        self._renderer = QSvgRenderer(svg_path, self)
        if follow_theme:
            self._load()
            theme.notifier.changed.connect(self._load)

    def _load(self):
        if theme.is_dark():
            svg = theme_colors.dark_logo(Path(self._svg_path).read_text(encoding="utf-8"))
            self._renderer.load(QByteArray(svg.encode("utf-8")))
        else:
            self._renderer.load(self._svg_path)
        self.update()

    def paintEvent(self, event):
        size = self._renderer.defaultSize()
        if size.isEmpty():
            return
        r = self.rect()
        scale = min(r.width() / size.width(), r.height() / size.height())
        w = size.width() * scale
        h = size.height() * scale
        x = (r.width() - w) / 2
        y = (r.height() - h) / 2
        painter = QPainter(self)
        self._renderer.render(painter, QRectF(x, y, w, h))


_WRAP_ICON_SVG = b"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <line x1="3" y1="6" x2="21" y2="6" stroke="#555" stroke-width="2" stroke-linecap="round"/>
  <path d="M3 12 h12 a3 3 0 0 1 0 6 h-3" stroke="#555" stroke-width="2"
        fill="none" stroke-linecap="round" stroke-linejoin="round"/>
  <polyline points="9,15 6,18 9,21" stroke="#555" stroke-width="2"
            fill="none" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"""

_SETTINGS_ICON_SVG = b"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <circle cx="12" cy="12" r="3" stroke="#555" stroke-width="2" fill="none"/>
  <path d="M12 2 l-1.5 2.6 a7 7 0 0 0-2.6 1.1 L5 5 l-2 3.5 2 1.9
           a7 7 0 0 0 0 3.2 L3 15.5 5 19 l2.9-.7 a7 7 0 0 0 2.6 1.1
           L12 22 l1.5-2.6 a7 7 0 0 0 2.6-1.1 L19 19 l2-3.5-2-1.9
           a7 7 0 0 0 0-3.2 L21 8.5 19 5 l-2.9.7 a7 7 0 0 0-2.6-1.1 Z"
        stroke="#555" stroke-width="2" fill="none" stroke-linejoin="round"/>
</svg>"""

_LANGUAGE_ICON_SVG = b"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <circle cx="12" cy="12" r="9" stroke="#555" stroke-width="2" fill="none"/>
  <path d="M12 3 C9 7 9 17 12 21 M12 3 C15 7 15 17 12 21"
        stroke="#555" stroke-width="2" fill="none"/>
  <line x1="3.5" y1="9" x2="20.5" y2="9" stroke="#555" stroke-width="2"/>
  <line x1="3.5" y1="15" x2="20.5" y2="15" stroke="#555" stroke-width="2"/>
</svg>"""

_INSTRUCTOR_ICON_SVG = b"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <path d="M2 9 L12 4 L22 9 L12 14 Z" stroke="#555" stroke-width="2"
        fill="none" stroke-linejoin="round"/>
  <path d="M6 11.5 V16 c0 1.5 3 3 6 3 s6 -1.5 6 -3 V11.5" stroke="#555" stroke-width="2"
        fill="none" stroke-linecap="round" stroke-linejoin="round"/>
  <line x1="22" y1="9" x2="22" y2="15" stroke="#555" stroke-width="2" stroke-linecap="round"/>
</svg>"""


_ICON_STROKE = b"#555"      # the stroke of the icons above as written: the light theme's


def _make_icon(svg_bytes: bytes, size: int = 22) -> QIcon:
    """The icon of a corner button, its lines in the colour of the theme drawn now."""
    svg_bytes = svg_bytes.replace(_ICON_STROKE, theme.color_name(theme_colors.ICON_STROKE).encode())
    renderer = QSvgRenderer(QByteArray(svg_bytes))
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    renderer.render(painter)
    painter.end()
    return QIcon(pixmap)


class _LanguagePriorityDialog(QDialog):
    """Dialog to set the language priority order."""

    def __init__(self, current_priority: list, project_langs: set, parent=None):
        super().__init__(parent)
        self.setWindowTitle(self.tr("Language Priority"))
        self.resize(320, 320)

        # Build the ordered list: interface languages + project-only languages
        all_interface = list(params.available_language_in_interface)
        extra = sorted(l for l in project_langs if l not in all_interface)
        all_langs = all_interface + extra

        # Start from current priority; append anything not yet listed
        ordered = [l for l in current_priority if l in all_langs]
        for l in all_langs:
            if l not in ordered:
                ordered.append(l)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(self.tr("Drag or use the buttons to set the priority order.\n"
                                        "The first language is preferred.")))

        self._list = QListWidget()
        self._list.setDragDropMode(QListWidget.DragDropMode.InternalMove)
        for code in ordered:
            name = params.language_display_names.get(code, code)
            item = QListWidgetItem(f"{name}  [{code}]")
            item.setData(Qt.ItemDataRole.UserRole, code)
            self._list.addItem(item)
        layout.addWidget(self._list)

        btn_row = QHBoxLayout()
        up_btn = QPushButton(self.tr("▲ Up"))
        up_btn.clicked.connect(self._move_up)
        down_btn = QPushButton(self.tr("▼ Down"))
        down_btn.clicked.connect(self._move_down)
        btn_row.addWidget(up_btn)
        btn_row.addWidget(down_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok |
                                   QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _move_up(self):
        row = self._list.currentRow()
        if row > 0:
            item = self._list.takeItem(row)
            self._list.insertItem(row - 1, item)
            self._list.setCurrentRow(row - 1)

    def _move_down(self):
        row = self._list.currentRow()
        if 0 <= row < self._list.count() - 1:
            item = self._list.takeItem(row)
            self._list.insertItem(row + 1, item)
            self._list.setCurrentRow(row + 1)

    def priority(self) -> list:
        return [
            self._list.item(i).data(Qt.ItemDataRole.UserRole)
            for i in range(self._list.count())
        ]


class MainWindow(QMainWindow):
    def __init__(self, debug: bool = False):
        super().__init__()
        self.setWindowTitle("SysResEval")
        self.resize(1400, 900)

        self._debug = debug
        util._debug = debug
        # the projects listed are those this login may act on through sre-wrapper (util.visible_projects)
        self._username = util.local_username()
        self._app_start_time: datetime = datetime.now()
        self._exam_data: dict | None = None
        self._pre_start_called = False
        self._start_exam_called = False
        self._exam_fields_snapshot: tuple | None = None
        self._end_eval_called = False
        self._eval_exam_proc: subprocess.Popen | None = None
        # the saved projects of the web site on this machine: None = not known yet, False = it has none
        self._saved_projects_here: bool | None = None
        self._saved_projects_asked = False
        self._eval_exam_interval: int | None = None
        self._next_eval_exam: datetime | None = None
        self._last_known_labs: list | None = None

        # Debug tracking (only meaningful when self._debug is True)
        self._dbg_prev_phase: str | None = None
        self._dbg_prev_exam_data: dict | None = None
        self._dbg_prev_projects_ready: bool | None = None

        if self._debug:
            self._dbg("startup",
                      app_start_time=self._app_start_time.isoformat(timespec='seconds'),
                      exam_json=str(Path(params.sre_pub_dir) / params.exam_json_name))

        self._build_menu()
        self._build_central()

        # Permanent "+" tab kept at the end
        self._plus_widget = QWidget()
        self.tabs.addTab(self._plus_widget, "+")

        self._prev_index = -1
        self.tabs.currentChanged.connect(self._on_current_changed)
        self.tabs.tabBar().tabBarClicked.connect(self._on_tab_bar_clicked)

        self.load_existing_projects()
        self._update_exam_state()

        self._timer = QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._scan_projects)
        self._timer.start()

    # ------------------------------------------------------------------
    # Central widget construction
    # ------------------------------------------------------------------

    def _build_central(self):
        central = QWidget()
        vbox = QVBoxLayout(central)
        vbox.setContentsMargins(0, 0, 0, 0)
        vbox.setSpacing(0)

        # Exam bar (countdown strip shown during active phase)
        self._exam_bar = QWidget()
        self._exam_bar.setVisible(False)
        bar_layout = QHBoxLayout(self._exam_bar)
        bar_layout.setContentsMargins(8, 4, 8, 4)
        bar_layout.addItem(QSpacerItem(0, 0, QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum))
        self._countdown_label = QLabel()
        font = QFont()
        font.setPointSize(14)
        font.setBold(True)
        self._countdown_label.setFont(font)
        bar_layout.addWidget(self._countdown_label)
        bar_layout.addItem(QSpacerItem(0, 0, QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum))
        vbox.addWidget(self._exam_bar)

        # Stacked widget
        self._stacked = QStackedWidget()

        # Page 0: normal tabs
        self.tabs = QTabWidget()
        self.tabs.setMovable(False)
        self._word_wrap = True
        self._wrap_btn = QToolButton()
        self._wrap_btn.setCheckable(True)
        self._wrap_btn.setChecked(True)
        self._wrap_btn.setFixedSize(28, 28)
        self._wrap_btn.setToolTip(self.tr("Wrap"))
        self._wrap_btn.toggled.connect(self._on_wrap_toggled)

        # Shown only on a project in instructor mode or a debug project; the instructor() texts
        # (and, in instructor mode, the journal of the states) are displayed while it is on
        # (off at launch: nothing shows on a projector)
        self._instructor_view = False
        self._instructor_btn = QToolButton()
        self._instructor_btn.setCheckable(True)
        self._instructor_btn.setFixedSize(28, 28)
        self._instructor_btn.setToolTip(self.tr("Instructor mode"))
        self._instructor_btn.setVisible(False)
        self._instructor_btn.toggled.connect(self._on_instructor_toggled)

        self._settings_btn = QToolButton()
        self._settings_btn.setFixedSize(28, 28)
        self._settings_btn.setToolTip(self.tr("Settings"))
        self._settings_btn.clicked.connect(self._open_settings)

        self._language_btn = QToolButton()
        self._language_btn.setFixedSize(28, 28)
        self._language_btn.setToolTip(self.tr("Language"))
        self._language_btn.clicked.connect(self._open_language_dialog)
        self._set_corner_icons()
        theme.notifier.changed.connect(self._set_corner_icons)

        _corner = QWidget()
        _corner_layout = QHBoxLayout(_corner)
        _corner_layout.setContentsMargins(0, 0, 4, 0)
        _corner_layout.setSpacing(2)
        _corner_layout.addWidget(self._instructor_btn)
        _corner_layout.addWidget(self._wrap_btn)
        _corner_layout.addWidget(self._settings_btn)
        _corner_layout.addWidget(self._language_btn)
        self.tabs.setCornerWidget(_corner, Qt.Corner.TopRightCorner)
        self._stacked.addWidget(self.tabs)

        # Page 1: logo — shown when empty or exam waiting
        self._logo_widget = _LogoWidget(params.sysreseval_logo_svg, follow_theme=True)
        self._stacked.addWidget(self._logo_widget)

        # Page 2: shown when exam ended
        self._ended_widget = _LogoWidget(params.thats_all_folks_svg)
        self._stacked.addWidget(self._ended_widget)

        # Page 3: shown while eval_before_exit evals are running
        self._closing_widget = QWidget()
        closing_layout = QVBoxLayout(self._closing_widget)
        self._closing_label = QLabel(self.tr("closing in progress..."))
        closing_label = self._closing_label
        closing_font = QFont()
        closing_font.setPointSize(18)
        closing_label.setFont(closing_font)
        closing_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        closing_layout.addStretch()
        closing_layout.addWidget(closing_label)
        closing_layout.addStretch()
        self._stacked.addWidget(self._closing_widget)

        vbox.addWidget(self._stacked)
        self.setCentralWidget(central)

    # ------------------------------------------------------------------
    # Menu bar
    # ------------------------------------------------------------------

    def _build_menu(self):
        mb = self.menuBar()

        # File
        self._file_menu = mb.addMenu(self.tr("File"))
        file_menu = self._file_menu

        self._open_action = QAction(self.tr("Open Project"), self)
        self._open_action.setShortcut(QKeySequence.StandardKey.Open)
        self._open_action.triggered.connect(self._open_new_project)
        file_menu.addAction(self._open_action)

        self._restore_action = QAction(self.tr("Restore Project"), self)
        self._restore_action.triggered.connect(self._restore_project)
        file_menu.addAction(self._restore_action)

        self._save_action = QAction(self.tr("Save Project"), self)
        self._save_action.setVisible(False)
        self._save_action.triggered.connect(self._save_project)
        file_menu.addAction(self._save_action)

        self._close_action = QAction(self.tr("Close Project"), self)
        self._close_action.setShortcut(QKeySequence("Ctrl+W"))
        self._close_action.setEnabled(False)
        self._close_action.triggered.connect(self._close_current_project)
        file_menu.addAction(self._close_action)

        self._close_all_action = QAction(self.tr("Close All Projects"), self)
        self._close_all_action.setEnabled(False)
        self._close_all_action.triggered.connect(self._close_all_projects)
        file_menu.addAction(self._close_all_action)

        file_menu.addSeparator()

        self._export_action = QAction(self.tr("Export Kathara Project"), self)
        self._export_action.setEnabled(False)
        self._export_action.triggered.connect(self._export_project)
        file_menu.addAction(self._export_action)

        self._export_schema_pdf_action = QAction(self.tr("Export Schema to PDF"), self)
        self._export_schema_pdf_action.setEnabled(False)
        self._export_schema_pdf_action.triggered.connect(self._export_schema_pdf)
        file_menu.addAction(self._export_schema_pdf_action)

        file_menu.addSeparator()

        self._settings_action = QAction(self.tr("Settings"), self)
        self._settings_action.triggered.connect(self._open_settings)
        file_menu.addAction(self._settings_action)

        self._language_action = QAction(self.tr("Language"), self)
        self._language_action.triggered.connect(self._open_language_dialog)
        file_menu.addAction(self._language_action)

        file_menu.addSeparator()

        self._quit_action = QAction(self.tr("Quit"), self)
        self._quit_action.setShortcut(QKeySequence.StandardKey.Quit)
        self._quit_action.triggered.connect(self._quit)
        file_menu.addAction(self._quit_action)

        # Edit
        self._edit_menu = mb.addMenu(self.tr("Edit"))
        edit_menu = self._edit_menu
        edit_menu.aboutToShow.connect(self._update_edit_menu)
        edit_menu.aboutToHide.connect(self._edit_menu_hidden)

        self._select_all_action = QAction(self.tr("Select All"), self)
        self._select_all_action.setShortcut(QKeySequence("Shift+Ctrl+A"))
        self._select_all_action.triggered.connect(self._edit_select_all)
        edit_menu.addAction(self._select_all_action)

        edit_menu.addSeparator()

        self._cut_action = QAction(self.tr("Cut"), self)
        self._cut_action.setShortcut(QKeySequence("Shift+Ctrl+X"))
        self._cut_action.triggered.connect(self._edit_cut)
        edit_menu.addAction(self._cut_action)

        self._copy_action = QAction(self.tr("Copy"), self)
        self._copy_action.setShortcut(QKeySequence("Shift+Ctrl+C"))
        self._copy_action.triggered.connect(self._edit_copy)
        edit_menu.addAction(self._copy_action)

        self._paste_action = QAction(self.tr("Paste"), self)
        self._paste_action.setShortcut(QKeySequence("Shift+Ctrl+V"))
        self._paste_action.triggered.connect(self._edit_paste)
        edit_menu.addAction(self._paste_action)

        edit_menu.addSeparator()

        # searches the Informations or the Questions tab of the current project; with Shift like
        # the entries above (the plain shortcuts belong to the terminals)
        self._find_action = QAction(self.tr("Find…"), self)
        self._find_action.setShortcut(QKeySequence("Shift+Ctrl+F"))
        self._find_action.triggered.connect(self._edit_find)
        edit_menu.addAction(self._find_action)

    # ------------------------------------------------------------------
    # Project management
    # ------------------------------------------------------------------

    def load_existing_projects(self):
        for project_dir in util.visible_projects(self._username):
            self.add_project(project_dir)

    def add_project(self, project_dir: Path, switch_to: bool = True):
        plus_index = self.tabs.indexOf(self._plus_widget)
        widget = ProjectWidget(project_dir)
        title = self._tab_title_for(widget)
        self.tabs.insertTab(plus_index, widget, title)

        if self._exam_data is not None:
            widget.set_exam_mode(True, self._exam_data.get(params.exam_started_at))
        if self._word_wrap:
            widget.set_word_wrap(True)
        widget.set_instructor_view(self._instructor_view)

        if switch_to:
            self.tabs.setCurrentIndex(plus_index)
        self._refresh_tab_titles()
        self._update_menu_state()

    def _stop_project(self, widget: ProjectWidget):
        self._run_wrapper_in_background(["stop", widget.project_dir.name], self.tr("Close Project"))

    def _close_current_project(self):
        widget = self.tabs.currentWidget()
        if isinstance(widget, ProjectWidget):
            self._stop_project(widget)

    def _close_all_projects(self):
        """`sre stop-all`: every project this login may act on (`sre wipe` is privileged only)."""
        self._run_wrapper_in_background(["stop-all"], self.tr("Close All Projects"))

    def _run_wrapper_in_background(self, args: list[str], failure_title: str):
        """Run `sre-wrapper *args*` without blocking the GUI.  A non-zero exit shows its stderr
        (e.g. the `sre: cannot remove: ...` lines of stop/stop-all) in a message box titled
        *failure_title*; a success is silent (the project tab follows the directory)."""
        log_wrapper_cmd([params.sre_wrapper] + args)
        proc = QProcess(self)
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)

        def finished(exit_code, _exit_status):
            self._on_background_wrapper_finished(proc, args, exit_code, failure_title)

        def error_occurred(error):
            if error == QProcess.ProcessError.FailedToStart:
                self._on_background_wrapper_finished(proc, args, -1, failure_title, proc.errorString())

        proc.finished.connect(finished)
        proc.errorOccurred.connect(error_occurred)
        proc.start(params.sre_wrapper, args)

    def _on_background_wrapper_finished(self, proc: QProcess, args: list[str], exit_code: int,
                                        failure_title: str, detail: str | None = None):
        if detail is None:
            detail = proc.readAllStandardError().toStdString().strip()
        proc.deleteLater()
        if exit_code == 0:
            return
        cmd = " ".join(args)
        if self._debug:
            self._dbg("wrapper_failed", cmd=cmd, exit_code=exit_code)
        QMessageBox.critical(self, failure_title,
                             self.tr("'sre {cmd}' failed (exit code {code}):\n{detail}").format(
                                 cmd=cmd, code=exit_code, detail=detail or self.tr("(no output)")))

    def _export_project(self):
        widget = self.tabs.currentWidget()
        if not isinstance(widget, ProjectWidget):
            return

        running_lab_name = widget.project_dir.name
        lab_display = params.get_abbreviated_lab_name_from_running_lab_name(running_lab_name)
        zip_path = Path.home() / f"{lab_display}.zip"

        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            cmd = [params.sre_wrapper, "export", running_lab_name] + widget.schema_export_args()
            log_wrapper_cmd(cmd)
            result = subprocess.run(cmd, capture_output=True, text=True)
        finally:
            QApplication.restoreOverrideCursor()

        if result.returncode != 0:
            QMessageBox.critical(self, self.tr("Export Error"),
                                 self.tr("Export failed:\n") + result.stderr.strip())
            return

        try:
            zip_data = base64.b64decode(result.stdout.strip())
            zip_path.write_bytes(zip_data)
        except Exception as e:
            QMessageBox.critical(self, self.tr("Export Error"),
                                 self.tr("Failed to save file:\n") + str(e))
            return

        QMessageBox.information(self, self.tr("Export"),
                                self.tr("Project exported to ") + str(zip_path))

    def _export_schema_pdf(self):
        """File → Export Schema to PDF: the drawing of the Schema tab (its lines, spread, order
        and icons settings) without the hidden machines, rendered by graphviz in this process
        from info.json; no wrapper call."""
        widget = self.tabs.currentWidget()
        if not isinstance(widget, ProjectWidget):
            return

        lab_display = params.get_abbreviated_lab_name_from_running_lab_name(widget.project_dir.name)
        default = Path.home() / f"{lab_display}_{params.pdf_schema_file}"
        path, _ = QFileDialog.getSaveFileName(self, self.tr("Export Schema to PDF"), str(default),
                                              self.tr("PDF files (*.pdf)"))
        if not path:
            return
        if not path.lower().endswith(".pdf"):
            path += ".pdf"

        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            data, error = widget.render_schema_pdf(), None
        except (ExecutableNotFound, subprocess.CalledProcessError, OSError) as e:
            data, error = b"", str(e)      # graphviz's CalledProcessError carries neato's stderr
        finally:
            QApplication.restoreOverrideCursor()
        if error is not None:
            QMessageBox.critical(self, self.tr("Export Error"), self.tr("Export failed:\n") + error)
            return

        try:
            Path(path).write_bytes(data)
        except OSError as e:
            QMessageBox.critical(self, self.tr("Export Error"),
                                 self.tr("Failed to save file:\n") + str(e))
            return

        QMessageBox.information(self, self.tr("Export"), self.tr("Schema exported to ") + path)

    def _update_menu_state(self):
        self._refresh_file_menu_actions(self._exam_data is not None)

    def _refresh_file_menu_actions(self, in_exam: bool):
        """Enable/hide the File menu actions from the current tab and exam state."""
        has_projects = any(
            isinstance(self.tabs.widget(i), ProjectWidget)
            for i in range(self.tabs.count())
        )
        current_widget = self.tabs.currentWidget()
        current_is_project = isinstance(current_widget, ProjectWidget)
        self._open_action.setEnabled(not in_exam)
        self._restore_action.setEnabled(not in_exam)
        savable = current_is_project and bool(current_widget.info.get("allow_save_restore", False))
        if savable and not in_exam:
            self._ask_saved_projects_once()
        # a lab kept out of the files of the students (allow_local_save_restore = False) is only
        # saved where this machine has the saved projects of the web site
        can_save = savable and (self._saved_projects_here is not False
                                or self._allows_local_save(current_widget))
        self._save_action.setVisible(can_save)
        self._save_action.setEnabled(can_save and not in_exam)
        self._close_action.setEnabled(not in_exam and current_is_project)
        self._close_all_action.setEnabled(not in_exam and has_projects)
        can_export = (not in_exam and current_is_project and
                      current_widget.info.get("export_kathara_project", True))
        self._export_action.setEnabled(can_export)
        can_export_pdf = (not in_exam and current_is_project and
                          bool(current_widget.info.get("export_schema_pdf", True)))
        self._export_schema_pdf_action.setEnabled(can_export_pdf)
        self._instructor_btn.setVisible(current_is_project and current_widget.has_instructor_texts())

    def _tab_title_for(self, widget: ProjectWidget) -> str:
        return project_title(widget.info, settings.get_language_priority(), fallback=widget.project_dir.name)

    def _refresh_tab_titles(self):
        """Set each project tab's title to the project title, with a number suffix when
        the same title appears more than once (ordered by project_dir.name)."""
        entries = [
            (i, self.tabs.widget(i))
            for i in range(self.tabs.count())
            if isinstance(self.tabs.widget(i), ProjectWidget)
        ]

        groups: dict[str, list[tuple[str, int]]] = defaultdict(list)
        for i, widget in entries:
            display = self._tab_title_for(widget)
            groups[display].append((widget.project_dir.name, i))

        for i, widget in entries:
            display = self._tab_title_for(widget)
            group = sorted(groups[display])
            if len(group) == 1:
                title = display
            else:
                rank = next(n + 1 for n, (dn, _) in enumerate(group)
                            if dn == widget.project_dir.name)
                title = f"{display} ({rank})"
            self.tabs.setTabText(i, title)

    def _on_wrap_toggled(self, checked: bool):
        self._word_wrap = checked
        for pw in self._project_widgets():
            pw.set_word_wrap(checked)

    def _on_instructor_toggled(self, checked: bool):
        self._instructor_view = checked
        for pw in self._project_widgets():
            pw.set_instructor_view(checked)

    def changeEvent(self, event):
        if event.type() == QEvent.Type.LanguageChange:
            self._retranslate()
        elif event.type() in (QEvent.Type.ApplicationPaletteChange, QEvent.Type.PaletteChange):
            theme.palette_changed()     # the desktop may have changed its colour scheme
        super().changeEvent(event)

    def _set_corner_icons(self):
        self._wrap_btn.setIcon(_make_icon(_WRAP_ICON_SVG))
        self._instructor_btn.setIcon(_make_icon(_INSTRUCTOR_ICON_SVG))
        self._settings_btn.setIcon(_make_icon(_SETTINGS_ICON_SVG))
        self._language_btn.setIcon(_make_icon(_LANGUAGE_ICON_SVG))

    def _retranslate(self):
        self._file_menu.setTitle(self.tr("File"))
        self._open_action.setText(self.tr("Open Project"))
        self._restore_action.setText(self.tr("Restore Project"))
        self._save_action.setText(self.tr("Save Project"))
        self._close_action.setText(self.tr("Close Project"))
        self._close_all_action.setText(self.tr("Close All Projects"))
        self._export_action.setText(self.tr("Export Kathara Project"))
        self._export_schema_pdf_action.setText(self.tr("Export Schema to PDF"))
        self._settings_action.setText(self.tr("Settings"))
        self._language_action.setText(self.tr("Language"))
        self._quit_action.setText(self.tr("Quit"))
        self._edit_menu.setTitle(self.tr("Edit"))
        self._select_all_action.setText(self.tr("Select All"))
        self._cut_action.setText(self.tr("Cut"))
        self._copy_action.setText(self.tr("Copy"))
        self._paste_action.setText(self.tr("Paste"))
        self._find_action.setText(self.tr("Find…"))
        self._closing_label.setText(self.tr("closing in progress..."))
        self._wrap_btn.setToolTip(self.tr("Wrap"))
        self._instructor_btn.setToolTip(self.tr("Instructor mode"))
        self._settings_btn.setToolTip(self.tr("Settings"))
        self._language_btn.setToolTip(self.tr("Language"))
        self._refresh_tab_titles()

    def _apply_language_priority(self, priority: list):
        settings.set_language_priority(priority)
        for pw in self._project_widgets():
            pw.set_language_priority(priority)
        self._refresh_tab_titles()

    def _open_language_dialog(self):
        priority = settings.get_language_priority()
        project_langs = self._collect_project_languages()
        dlg = _LanguagePriorityDialog(priority, project_langs, self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self._apply_language_priority(dlg.priority())

    def _collect_project_languages(self) -> set:
        """Gather all language codes present in open projects."""
        langs = set()
        for pw in self._project_widgets():
            langs |= info_languages(pw.info)
        return langs

    def _update_stacked_page(self):
        if self._exam_data is not None:
            phase = self._compute_exam_phase(self._exam_data)
            if phase == "ended":
                self._stacked.setCurrentIndex(2)
                return
            if phase == "waiting":
                self._stacked.setCurrentIndex(1)
                return
            # active: show tabs only once all expected projects are running
            if not self._projects_ready(self._exam_data):
                self._stacked.setCurrentIndex(1)
                return
        self._stacked.setCurrentIndex(0 if self._project_widgets() else 1)

    def _scan_projects(self):
        self._update_exam_state()

        current_dirs = set(util.visible_projects(self._username))

        changed = False
        for i in range(self.tabs.count() - 1, -1, -1):
            widget = self.tabs.widget(i)
            if not isinstance(widget, ProjectWidget):
                continue
            if widget.project_dir not in current_dirs:
                self.tabs.removeTab(i)
                changed = True
            else:
                if widget.refresh():
                    changed = True

        tab_dirs = {self.tabs.widget(i).project_dir
                    for i in range(self.tabs.count())
                    if isinstance(self.tabs.widget(i), ProjectWidget)}
        for project_dir in sorted(current_dirs - tab_dirs):
            self.add_project(project_dir, switch_to=False)
            changed = True

        if self._exam_data is None:
            for pw in self._project_widgets():
                pw.tick_bg_eval()

        if changed:
            self._refresh_tab_titles()
            self._update_menu_state()
            self._update_stacked_page()
            project_widgets = self._project_widgets()
            if (len(project_widgets) == 1
                    and not isinstance(self.tabs.currentWidget(), ProjectWidget)):
                self.tabs.setCurrentWidget(project_widgets[0])

    # ------------------------------------------------------------------
    # Exam state management / debug logging
    # ------------------------------------------------------------------

    def _dbg(self, event: str, **fields):
        data = {"time": datetime.now().strftime("%H:%M:%S.%f")[:-3], "event": event}
        data.update(fields)
        print(json.dumps(data), file=sys.stderr, flush=True)

    def _dbg_exam_state(self, exam_data: dict | None, phase: str | None):
        """Emit debug lines every tick when exam mode is active, plus on every state change."""
        if not self._debug:
            return

        prev_data = self._dbg_prev_exam_data
        prev_phase = self._dbg_prev_phase
        now = datetime.now()

        # --- exam mode entered / exited (on change only) ---
        if prev_data is None and exam_data is not None:
            self._dbg("exam_entered", exam_data=exam_data)
        elif prev_data is not None and exam_data is None:
            self._dbg("exam_exited")

        # --- exam.json content changed (on change only) ---
        if prev_data is not None and exam_data is not None and exam_data != prev_data:
            added   = {k: exam_data[k] for k in exam_data if k not in prev_data}
            removed = {k: prev_data[k] for k in prev_data if k not in exam_data}
            changed = {k: [prev_data[k], exam_data[k]]
                       for k in exam_data
                       if k in prev_data and exam_data[k] != prev_data[k]}
            self._dbg("exam_modified", added=added, removed=removed, changed=changed)

        # --- phase change (on change only) ---
        if exam_data is not None and phase is not None and phase != prev_phase:
            self._dbg("phase_change",
                      prev=prev_phase,
                      new=phase,
                      now=now.isoformat(timespec='seconds'),
                      start_after=exam_data.get(params.exam_start_after),
                      started_at=exam_data.get(params.exam_started_at),
                      end_before=exam_data.get(params.exam_end_before),
                      duration=exam_data.get(params.exam_duration),
                      labs=exam_data.get(params.exam_labs, []),
                      app_start_time=self._app_start_time.isoformat(timespec='seconds'))

        # --- per-tick state line (every second when exam mode is on) ---
        if exam_data is not None:
            labs_internal = sorted(
                params.get_lab_name_from_cli_arg(lab, is_path=lab.startswith('/'))
                for lab, _ in (params.parse_lab_entry(e) for e in exam_data.get(params.exam_labs, []))
            )
            running = sorted(
                params.get_lab_name_from_running_lab_name(pw.project_dir.name)
                for pw in self._project_widgets()
            )
            projects_ready = (running == labs_internal) if labs_internal else True

            # Log projects-ready change separately for emphasis
            if phase == "active" and projects_ready != self._dbg_prev_projects_ready:
                self._dbg("projects_ready_change",
                          ready=projects_ready,
                          expected=labs_internal,
                          running=running)

            self._dbg("tick",
                      phase=phase,
                      now=now.isoformat(timespec='seconds'),
                      start_after=exam_data.get(params.exam_start_after),
                      started_at=exam_data.get(params.exam_started_at),
                      end_before=exam_data.get(params.exam_end_before),
                      duration=exam_data.get(params.exam_duration),
                      pre_start_called=self._pre_start_called,
                      start_exam_called=self._start_exam_called,
                      end_eval_called=self._end_eval_called,
                      expected_labs=labs_internal,
                      running_labs=running,
                      projects_ready=projects_ready)
            self._dbg_prev_projects_ready = projects_ready if phase == "active" else None
        else:
            self._dbg_prev_projects_ready = None

        self._dbg_prev_exam_data = dict(exam_data) if exam_data is not None else None
        self._dbg_prev_phase = phase

    def _read_exam_json(self) -> dict | None:
        path = Path(params.sre_pub_dir) / params.exam_json_name
        try:
            with open(path) as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            return None

    def _compute_exam_phase(self, exam_data: dict) -> str:
        now = datetime.now()

        # a. waiting phase
        start_after = None
        if params.exam_start_after in exam_data:
            try:
                start_after = _parse_dt(exam_data[params.exam_start_after])
            except (ValueError, TypeError):
                pass
        if (start_after is not None and now < start_after
                and params.exam_started_at not in exam_data):
            return "waiting"

        # b. compute real_starting_time
        started_at = None
        if params.exam_started_at in exam_data:
            try:
                started_at = _parse_dt(exam_data[params.exam_started_at])
            except (ValueError, TypeError):
                pass
        if started_at is not None:
            real_starting_time = started_at
        elif start_after is not None:
            real_starting_time = start_after
        else:
            real_starting_time = self._app_start_time

        # c. end_before check
        end_before = None
        if params.exam_end_before in exam_data:
            try:
                end_before = _parse_dt(exam_data[params.exam_end_before])
            except (ValueError, TypeError):
                pass
        if end_before is not None and now >= end_before:
            return "ended"

        # d. duration check — only when started_at is known.
        # Without it the exam was never formally started, so duration cannot have elapsed.
        if started_at is not None:
            try:
                duration = int(exam_data[params.exam_duration])
            except (KeyError, ValueError, TypeError):
                duration = params.default_exam_duration
            if now >= started_at + timedelta(minutes=duration):
                return "ended"

        # e. active
        return "active"

    def _projects_ready(self, exam_data: dict) -> bool:
        """True when there is exactly one running project per lab in exam_data['labs'], no others."""
        labs = sorted(
            params.get_lab_name_from_cli_arg(lab, is_path=lab.startswith('/'))
            for lab, _ in (params.parse_lab_entry(e) for e in exam_data.get(params.exam_labs, []))
        )
        if not labs:
            return True
        running = sorted(
            params.get_lab_name_from_running_lab_name(pw.project_dir.name)
            for pw in self._project_widgets()
        )
        return running == labs

    def _maybe_pre_start_for_labs_change(self, exam_data: dict):
        """If the labs list changed since the last pre-start, re-launch pre-start-exam
        so new labs get their projects created. Only fires once _last_known_labs is set
        (i.e. after a prior pre-start-exam) — the initial pre-start is handled by
        _maybe_pre_start.
        """
        if self._last_known_labs is None:
            return
        current_labs = list(exam_data.get(params.exam_labs, []))
        def _entry_key(e):
            lab, flavor = params.parse_lab_entry(e)
            return (lab, flavor or "")
        if sorted(current_labs, key=_entry_key) == sorted(self._last_known_labs, key=_entry_key):
            return
        cmd = [params.sre_wrapper, "pre-start-exam"]
        log_wrapper_cmd(cmd)
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._last_known_labs = current_labs

    def _update_exam_state(self):
        exam_data = self._read_exam_json()

        # Detect transition: exam → no-exam (exam.json disappeared, e.g. del-exam)
        if self._exam_data is not None and exam_data is None:
            self._kill_all_terminals()

        # Detect transition: no-exam → exam (reset flags)
        if self._exam_data is None and exam_data is not None:
            self._pre_start_called = False
            self._start_exam_called = False
            self._exam_fields_snapshot = None
            self._eval_exam_proc = None
            self._eval_exam_interval = None
            self._next_eval_exam = None
            self._end_eval_called = False
            self._last_known_labs = None

        # Detect exam reset: set-exam was called again and cleared execution-state fields.
        # Reset the corresponding GUI flags so pre-start-exam / start-exam fire again.
        if self._exam_data is not None and exam_data is not None:
            if (params.exam_pre_start_date in self._exam_data
                    and params.exam_pre_start_date not in exam_data):
                self._pre_start_called = False
            if (params.exam_started_at in self._exam_data
                    and params.exam_started_at not in exam_data):
                self._start_exam_called = False
                self._exam_fields_snapshot = None
                self._eval_exam_interval = None
                self._next_eval_exam = None
                self._end_eval_called = False
                self._last_known_labs = None

        self._exam_data = exam_data

        if exam_data is None:
            self._dbg_exam_state(None, None)
            self._set_exam_ui(False)
            self._exam_bar.setVisible(False)
            for pw in self._project_widgets():
                pw.set_exam_mode(False)
            self._update_stacked_page()
            return

        # In exam mode
        self._set_exam_ui(True)
        for pw in self._project_widgets():
            pw.set_exam_mode(True, exam_data.get(params.exam_started_at))

        phase = self._compute_exam_phase(exam_data)
        self._dbg_exam_state(exam_data, phase)

        if phase == "waiting":
            self._exam_bar.setVisible(True)
            self._update_waiting_countdown(exam_data)
            self._maybe_pre_start(exam_data)
            # If pre-start already ran and labs changed since then, re-fire pre-start-exam
            # so new labs get their projects created before the active phase begins.
            if self._pre_start_called:
                self._maybe_pre_start_for_labs_change(exam_data)

        elif phase == "active":
            # If pre_start_date is missing (set-exam without start-after went straight
            # to active), fire pre-start-exam now. _maybe_start_exam will defer until
            # pre_start_date appears in exam.json.
            self._maybe_pre_start(exam_data)
            self._maybe_start_exam()
            self._maybe_pre_start_for_labs_change(exam_data)
            projects_ready = self._projects_ready(exam_data)
            if projects_ready:
                current_snapshot = (
                    exam_data.get(params.exam_started_at),
                    exam_data.get(params.exam_start_after),
                    exam_data.get(params.exam_duration),
                    exam_data.get(params.exam_end_before),
                )
                if current_snapshot != self._exam_fields_snapshot:
                    for pw in self._project_widgets():
                        pw.save_answers()
                    self._exam_fields_snapshot = current_snapshot
            self._maybe_eval_exam(exam_data)
            self._exam_bar.setVisible(True)
            if not projects_ready:
                self._countdown_label.setText(self.tr("The machines are starting, exam will start shortly"))
            else:
                self._update_remaining_countdown(exam_data)

        elif phase == "ended":
            self._exam_bar.setVisible(False)
            self._maybe_end_eval()

        self._update_stacked_page()

    def _set_exam_ui(self, active: bool):
        self._refresh_file_menu_actions(active)
        self.tabs.setTabVisible(self.tabs.indexOf(self._plus_widget), not active)

    def _maybe_pre_start(self, exam_data: dict):
        if self._pre_start_called:
            return
        # Skip firing only if the exam is already established: started_at is set
        # AND all expected labs have running projects. Otherwise (fresh exam,
        # post-wipe, etc.) we need to fire pre-start-exam to (re)deploy.
        if (params.exam_started_at in exam_data
                and self._projects_ready(exam_data)):
            self._pre_start_called = True
            self._last_known_labs = list(exam_data.get(params.exam_labs, []))
            return
        if params.exam_start_after in exam_data:
            try:
                start_after = _parse_dt(exam_data[params.exam_start_after])
            except (ValueError, TypeError):
                return
            now = datetime.now()
            # In waiting phase, hold off until close to start_after. Once we're
            # within the pre-start window (or past start_after), fire.
            if now < start_after - timedelta(seconds=params.max_duration_between_exam_pre_start_and_start):
                return
        # pre-start-exam is idempotent (only starts labs not already running, only
        # stops projects not in the allowed list), so fire even if pre_start_date is
        # already in exam.json — the previous run's projects may have been wiped.
        cmd = [params.sre_wrapper, "pre-start-exam"]
        log_wrapper_cmd(cmd)
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._pre_start_called = True
        # Snapshot the labs we pre-started so that _maybe_pre_start_for_labs_change
        # can detect any change that happened between pre-start and going active.
        self._last_known_labs = list(exam_data.get(params.exam_labs, []))

    def _maybe_start_exam(self) -> bool:
        if self._start_exam_called:
            return False
        if self._exam_data is None:
            return False
        if params.exam_started_at in self._exam_data:
            return False
        # Wait for the labs to actually be running before marking the exam as
        # started. This naturally serialises pre-start-exam → start-exam without
        # racing on exam.json (pre-start-exam runs before projects come up).
        if not self._projects_ready(self._exam_data):
            return False
        if params.exam_start_after in self._exam_data:
            try:
                start_after = _parse_dt(self._exam_data[params.exam_start_after])
                if datetime.now() < start_after:
                    return False
            except Exception:
                return False
        cmd = [params.sre_wrapper, "start-exam"]
        log_wrapper_cmd(cmd)
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._start_exam_called = True
        return True

    def _quit(self):
        self._kill_all_terminals()
        if self._exam_data is None:
            procs = []
            for pw in self._project_widgets():
                if pw.info.get("eval_before_exit", False):
                    cmd = [params.sre_wrapper, "eval", pw.project_dir.name]
                    log_wrapper_cmd(cmd)
                    procs.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            if procs:
                self._stacked.setCurrentWidget(self._closing_widget)
                self._exam_bar.setVisible(False)
                QApplication.processEvents()
                for proc in procs:
                    proc.wait()
        QApplication.instance().quit()

    def closeEvent(self, event):
        self._kill_all_terminals()
        super().closeEvent(event)

    def _kill_all_terminals(self):
        for pw in self._project_widgets():
            pw.kill_terminals()

    def _maybe_end_eval(self):
        self._kill_all_terminals()
        if self._end_eval_called:
            return
        cmd = [params.sre_wrapper, "end-exam"]
        log_wrapper_cmd(cmd)
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._end_eval_called = True

    def _maybe_eval_exam(self, exam_data: dict):
        if params.exam_started_at not in exam_data:
            return
        try:
            interval = int(exam_data[params.exam_eval_interval])
        except (KeyError, ValueError, TypeError):
            return
        now = datetime.now()

        if self._next_eval_exam is None:
            # First call: schedule immediately
            self._next_eval_exam = now
            self._eval_exam_interval = interval
        elif interval != self._eval_exam_interval:
            # Interval changed: restart the period from now
            self._eval_exam_interval = interval
            self._next_eval_exam = now + timedelta(seconds=interval)

        if now < self._next_eval_exam:
            return

        # Due — but wait if the previous run is still in progress
        if self._eval_exam_proc is not None and self._eval_exam_proc.poll() is None:
            return

        cmd = [params.sre_wrapper, "eval-exam"]
        log_wrapper_cmd(cmd)
        self._eval_exam_proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._next_eval_exam = now + timedelta(seconds=interval)

    def _update_waiting_countdown(self, exam_data: dict):
        try:
            start_after = _parse_dt(exam_data[params.exam_start_after])
            delta = start_after - datetime.now()
            total_seconds = max(0, int(delta.total_seconds()))
            days = total_seconds // 86400
            remainder = total_seconds % 86400
            h = remainder // 3600
            m = (remainder % 3600) // 60
            s = remainder % 60
            if days > 0:
                text = self.tr("Exam starts in {days}d {time}").format(days=days, time=f"{h:02d}:{m:02d}:{s:02d}")
            else:
                text = self.tr("Exam starts in {time}").format(time=f"{h:02d}:{m:02d}:{s:02d}")
            self._countdown_label.setText(text)
        except Exception:
            self._countdown_label.setText(self.tr("Exam starts soon"))

    def _update_remaining_countdown(self, exam_data: dict):
        try:
            duration = int(exam_data[params.exam_duration])
        except (KeyError, ValueError, TypeError):
            duration = params.default_exam_duration
        try:
            ref_time = _parse_dt(exam_data[params.exam_started_at])
        except (KeyError, ValueError, TypeError):
            try:
                ref_time = _parse_dt(exam_data[params.exam_start_after])
            except (KeyError, ValueError, TypeError):
                ref_time = self._app_start_time
        end_time = ref_time + timedelta(minutes=duration)
        if params.exam_end_before in exam_data:
            try:
                end_before = _parse_dt(exam_data[params.exam_end_before])
                if end_before < end_time:
                    end_time = end_before
            except (ValueError, TypeError):
                pass
        delta = end_time - datetime.now()
        total_seconds = max(0, int(delta.total_seconds()))
        h = total_seconds // 3600
        m = (total_seconds % 3600) // 60
        s = total_seconds % 60
        self._countdown_label.setText(self.tr("Time remaining: {time}").format(time=f"{h:02d}:{m:02d}:{s:02d}"))

    def _project_widgets(self) -> list[ProjectWidget]:
        return [self.tabs.widget(i) for i in range(self.tabs.count())
                if isinstance(self.tabs.widget(i), ProjectWidget)]

    # ------------------------------------------------------------------
    # Tab bar events
    # ------------------------------------------------------------------

    def _on_current_changed(self, index):
        if self.tabs.widget(index) is self._plus_widget:
            if self._prev_index >= 0:
                self.tabs.setCurrentIndex(self._prev_index)
        else:
            self._prev_index = index
        self._update_menu_state()

    def _on_tab_bar_clicked(self, index):
        if self.tabs.widget(index) is self._plus_widget:
            self._open_new_project()

    # ------------------------------------------------------------------
    # File menu actions
    # ------------------------------------------------------------------

    def _open_new_project(self):
        dialog = OpenProjectDialog(self)
        if dialog.exec() != OpenProjectDialog.Accepted:
            return

        project = dialog.selected_project
        from sysreseval.start_progress_dialog import StartProgressDialog
        progress = StartProgressDialog(project, parent=self)
        if progress.exec() != StartProgressDialog.DialogCode.Accepted:
            return

        self._add_new_projects()

    def _add_new_projects(self):
        """Open a tab (and switch to it) for every running project that has no tab yet."""
        existing = {self.tabs.widget(i).project_dir
                    for i in range(self.tabs.count())
                    if isinstance(self.tabs.widget(i), ProjectWidget)}
        for project_dir in util.visible_projects(self._username):
            if project_dir not in existing:
                self.add_project(project_dir)

    def _save_file_filter(self) -> str:
        return self.tr("SRE save files (*{suffix})").format(suffix=params.save_file_suffix)

    # -- the saved projects of the web site (sre save --store / restore --store / saves) --------

    @staticmethod
    def _allows_local_save(widget: ProjectWidget) -> bool:
        """The lab of the project lets students save it to a file of theirs."""
        return bool(widget.info.get(params.allow_local_save_restore_attribute, True))

    def _ask_saved_projects_once(self):
        """Ask sre, once and without blocking, whether this machine has the saved projects of
        the web site: the Save entry of a lab that is only saved there depends on it.  Asked
        when a project that can be saved is first shown; no answer leaves it unknown (the
        entries then ask again when they are used)."""
        if self._saved_projects_asked:
            return
        self._saved_projects_asked = True
        args = ["saves", "list", "--json"]
        log_wrapper_cmd([params.sre_wrapper] + args)
        proc = QProcess(self)
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)

        def finished(exit_code, _exit_status):
            output = bytes(proc.readAllStandardOutput().data())
            proc.deleteLater()
            if exit_code != 0:
                return
            try:
                answer = json.loads(output.decode('utf-8', 'replace'))
            except ValueError:
                return
            if isinstance(answer, dict) and params.saves_configured_keyword in answer:
                self._saved_projects_here = bool(answer[params.saves_configured_keyword])
                self._update_menu_state()

        proc.finished.connect(finished)
        proc.errorOccurred.connect(lambda _error: None)     # a wrapper that cannot start: still unknown
        proc.start(params.sre_wrapper, args)

    def _saved_projects(self) -> dict | None:
        """What sre says of the saved projects of the user now; ``None`` on a machine that has
        none (remembered for the session) or whose sre gave no answer: the file dialogs, as
        before, are then all there is."""
        if self._saved_projects_here is False:
            return None
        answer = fetch_saved_projects()
        if answer is None:
            return None
        self._saved_projects_here = bool(answer.get(params.saves_configured_keyword))
        return answer if self._saved_projects_here else None

    def _save_project(self):
        widget = self.tabs.currentWidget()
        if not isinstance(widget, ProjectWidget):
            return
        running_lab_name = widget.project_dir.name
        allow_local = self._allows_local_save(widget)
        answer = self._saved_projects()
        if answer is None:
            if allow_local:
                self._save_project_to_file(running_lab_name)
            else:
                self._update_menu_state()
                QMessageBox.information(self, self.tr("Save Project"), self.tr(
                    "This project is only saved in the saved projects, which this workstation does not have."))
            return
        choice = SaveDestinationDialog(answer, allow_local=allow_local, parent=self)
        if choice.exec() != QDialog.DialogCode.Accepted:
            return
        if choice.to_file:
            self._save_project_to_file(running_lab_name)
            return
        dlg = SaveToStoreDialog(running_lab_name, choice.comment, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            QMessageBox.information(self, self.tr("Save Project"), self.tr(
                "Project saved in your saved projects: you will find it on every workstation, and on the web site."))

    def _save_project_to_file(self, running_lab_name: str):
        lab_display = params.get_abbreviated_lab_name_from_running_lab_name(running_lab_name)
        default = Path.home() / f"{lab_display}{params.save_file_suffix}"

        path, _ = QFileDialog.getSaveFileName(self, self.tr("Save Project"), str(default),
                                              self._save_file_filter())
        if not path:
            return
        if not path.endswith(params.save_file_suffix):
            path += params.save_file_suffix

        dlg = SaveProjectDialog(running_lab_name, path, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            QMessageBox.information(self, self.tr("Save Project"),
                                    self.tr("Project saved to ") + path)

    def _restore_project(self):
        answer = self._saved_projects()
        if answer is None:
            self._restore_project_from_file()
            return
        choice = SavedProjectsDialog(answer, parent=self)
        if choice.exec() != QDialog.DialogCode.Accepted:
            return
        if choice.from_file:
            self._restore_project_from_file()
            return
        dlg = RestoreFromStoreDialog(choice.selected_id, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self._add_new_projects()

    def _restore_project_from_file(self):
        path, _ = QFileDialog.getOpenFileName(self, self.tr("Restore Project"), str(Path.home()),
                                              self._save_file_filter())
        if not path:
            return

        dlg = RestoreProjectDialog(path, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self._add_new_projects()

    def _open_settings(self):
        from sysreseval.settings_dialog import SettingsDialog
        SettingsDialog(self).exec()

    # ------------------------------------------------------------------
    # Edit menu actions
    # ------------------------------------------------------------------

    def _active_terminal(self):
        project = self.tabs.currentWidget()
        if isinstance(project, ProjectWidget):
            return project.active_terminal()
        return None

    def _update_edit_menu(self):
        # what the menu shows grey while it is open (_edit_menu_hidden enables it all again)
        term = self._active_terminal()
        in_terminal = term is not None
        self._select_all_action.setEnabled(not in_terminal)
        self._cut_action.setEnabled(not in_terminal)
        self._copy_action.setEnabled(True)
        self._find_action.setEnabled(self._findable_project() is not None)

    def _findable_project(self):
        """The current project when its tab shown is one Edit → Find searches (Informations or
        Questions) and the projects are on screen (not the logo or the end page of an exam)."""
        project = self.tabs.currentWidget()
        if (isinstance(project, ProjectWidget) and self._stacked.currentWidget() is self.tabs
                and project.can_find()):
            return project
        return None

    def _edit_menu_hidden(self):
        # An entry is grey only while the menu shows it: a disabled action ignores its shortcut
        # too, and nothing tells this window that the tab shown has changed since the menu was
        # opened.  Ctrl+Shift+F stayed dead on Informations after the menu had been opened on
        # another tab, Ctrl+Shift+A and Ctrl+Shift+X in an answer after it had been opened in
        # the Terminals tab.  Each action checks by itself what its grey entry says.
        for action in (self._select_all_action, self._cut_action, self._find_action):
            action.setEnabled(True)

    def _edit_find(self):
        # the shortcut comes whatever the tab: the entry is grey only while the menu is open
        project = self._findable_project()
        if project is not None:
            project.open_find()

    def _edit_select_all(self):
        if self._active_terminal() is not None:
            return      # nothing of the kind in a terminal: the entry is grey there
        w = QApplication.focusWidget()
        if hasattr(w, "selectAll"):
            w.selectAll()

    def _edit_cut(self):
        if self._active_terminal() is not None:
            return      # as Select All
        w = QApplication.focusWidget()
        if hasattr(w, "cut"):
            w.cut()

    def _edit_copy(self):
        term = self._active_terminal()
        if term:
            term.copy()
            return
        w = QApplication.focusWidget()
        if hasattr(w, "copy"):
            w.copy()

    def _edit_paste(self):
        term = self._active_terminal()
        if term:
            term.paste()
            return
        w = QApplication.focusWidget()
        if hasattr(w, "paste"):
            w.paste()
