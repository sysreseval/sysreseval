import html
import json
import time
from datetime import datetime

from PySide6.QtCore import QEvent, QProcess, Qt, QTimer
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QAbstractItemView, QHeaderView, QLabel, QTableWidget, QTableWidgetItem,
    QPushButton, QVBoxLayout, QWidget
)

from SRE import hints as hints_log, params, theme_colors
from SRE.common import TranslatedText
from SRE.evaluation_table import (
    KIND_SEPARATOR, SEPARATOR_HEIGHT, build_evaluation_rows, header_labels, hint_columns,
)
from SRE.exam_self_evals import KEY_LEFT, KEY_MAX
from sysreseval import settings, theme, util


# Shared registry: canonical_lab_name -> (monotonic_start, total_seconds)
# Written by whichever view triggers an eval; read by all views with the same lab name.
_delay_registry: dict[str, tuple[float, int]] = {}

# How long an evaluation started here may run: its process is ended after that
EVAL_TIMEOUT_MS = 120_000

# Where an item of the table keeps the role of its cell (evaluation_table.Cell.role), from which
# its background is taken again when the theme changes
CELL_ROLE = Qt.ItemDataRole.UserRole


class EvaluationView(QWidget):
    """The Evaluation tab: the button that starts a self-evaluation, what stands in its place
    while one runs (its start time and the seconds it has run for) and during the cooldown of
    the lab (a countdown), and the table of the last result.  During an exam that allows a number
    of self-evaluations (``set_exam_self_evals()``), the button says how many are left.  For a
    lab that has hints (``set_hints()``), a text above the table says what the lab tells of them,
    or how many were taken.  When the hints of the lab cost points (an element of the result has
    a penalty rule, ``SRE.hint_penalties``), the table has two more columns, the penalty and the
    grade less the penalty (four in a debug project, for the two scopes): its columns are set
    at each result.

    The evaluation is a ``QProcess`` of this view (``sre-wrapper eval --auto-eval``), never a
    thread.  What is shown is decided from the state kept here (``_process``) and from the
    shared registry of the cooldowns, by ``_sync_display()`` alone."""

    def __init__(self, evaluations: list, running_lab_name: str,
                 canonical_lab_name: str, debug_project: bool = False, parent=None):
        super().__init__(parent)

        self._running_lab_name = running_lab_name
        self._canonical_lab_name = canonical_lab_name
        self._debug_project = debug_project
        self._process: QProcess | None = None       # the evaluation this view started, while it runs
        self._started_at: datetime | None = None    # when it was started
        self._started_clock = 0.0                   # the same on the monotonic clock: its count of seconds
        self._timed_out = False
        self._exam_self_evals: dict | None = None   # {max, used, left} during an exam
        self._lang_priority = settings.get_language_priority()
        self._last_elements: list = []
        self._last_grade_parts: list = []
        self._hint_columns = False  # the table shown has the hint columns
        self._hint_levels = 0       # the levels of hints of the questions of the lab, and those
        self._hints_taken = 0       # the student took
        self._hints_elsewhere = 0   # those of them taken in another project of the lab (given to this one)
        self._hints_text = None     # what the lab says of its hints (info.json), None: nothing

        layout = QVBoxLayout(self)

        self.start_button = QPushButton(self.tr("Start evaluation"))
        self.start_button.clicked.connect(self._start_eval)
        layout.addWidget(self.start_button)

        # In place of the button: the start time of the evaluation that runs with the seconds it
        # has run for, then the countdown
        self._status_label = QLabel()
        self._status_label.hide()
        layout.addWidget(self._status_label)

        self._timeout_timer = QTimer(self)
        self._timeout_timer.setSingleShot(True)
        self._timeout_timer.timeout.connect(self._on_timeout)

        # The hints of the lab, above the table: nothing for a lab without hints
        self.hints_label = QLabel()
        self.hints_label.setWordWrap(True)
        self.hints_label.setTextFormat(Qt.TextFormat.RichText)
        self.hints_label.hide()
        layout.addWidget(self.hints_label)

        self._table = QTableWidget(0, 0)
        self._table.verticalHeader().setVisible(False)
        self._table.verticalHeader().setMinimumSectionSize(1)
        self._set_columns(False)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self._table)

        # Always-running 1 s timer: syncs display with the shared registry.
        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(1000)
        self._poll_timer.timeout.connect(self._sync_display)
        self._poll_timer.start()

        self.update_data(evaluations)
        theme.notifier.changed.connect(self._on_theme_changed)

    # ------------------------------------------------------------------
    # Evaluation launch
    # ------------------------------------------------------------------

    def _start_eval(self):
        if self._process is not None:
            return      # one evaluation of this view at a time, whatever the button shows
        args = ["eval", "--auto-eval", self._running_lab_name]
        util.log_wrapper_cmd([params.sre_wrapper] + args)
        process = QProcess(self)
        process.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)
        process.setStandardInputFile(QProcess.nullDevice())
        # bound methods, never a lambda holding this view: kept by the connections of a child,
        # it would have the view destroyed from inside the destruction of that child
        process.finished.connect(self._on_process_finished)
        process.errorOccurred.connect(self._on_process_error)
        self._process = process
        self._started_at = datetime.now()
        self._started_clock = time.monotonic()
        self._timed_out = False
        self._timeout_timer.start(EVAL_TIMEOUT_MS)
        # the ticks of the display from now on: one per second of the evaluation, so that its
        # count goes up by one at each of them
        self._poll_timer.start()
        self._sync_display()
        # last: a program that cannot be started is told from inside start()
        process.start(params.sre_wrapper, args)

    def _end_process(self):
        """Forget the evaluation that ran: the button may come back."""
        process, self._process = self._process, None
        self._timeout_timer.stop()
        self._timed_out = False
        if process is not None:
            process.deleteLater()

    def _on_timeout(self):
        if self._process is not None:
            self._timed_out = True
            self._process.kill()    # finished() follows

    def _signalling_process(self) -> QProcess | None:
        """The evaluation that runs, when the signal being handled is its own (never the last
        signal of one that is over)."""
        if self._process is None or self.sender() is not self._process:
            return None
        return self._process

    def _on_process_error(self, error):
        process = self._signalling_process()
        if process is None or error != QProcess.ProcessError.FailedToStart:
            return      # every other error is followed by finished()
        detail = process.errorString()
        self._end_process()
        self._show_error(detail)

    def _on_process_finished(self, exit_code: int, exit_status):
        process = self._signalling_process()
        if process is None:
            return
        stdout = process.readAllStandardOutput().data().decode(errors="replace")
        stderr = process.readAllStandardError().data().decode(errors="replace").strip()
        timed_out = self._timed_out
        self._end_process()
        if timed_out:
            self._show_error(f"timed out after {EVAL_TIMEOUT_MS // 1000} seconds")
        elif exit_status != QProcess.ExitStatus.NormalExit or exit_code != 0 or not stdout.strip():
            self._show_error(f"exit {exit_code}: {stderr or '(no output)'}")
        else:
            try:
                data = json.loads(stdout)
            except ValueError as e:
                self._show_error(str(e))
            else:
                self._show_result(data)

    def _show_result(self, data):
        refused = False
        if isinstance(data, dict):
            # no grades at all: the answer of an evaluation refused during the cooldown
            refused = data.get("grades") is None
            grades = data.get("grades") or []
            grade_parts = data.get("grade_parts") or []
            delay = int(data.get("delay_before_self_grade", 0) or 0)
            mark = data.get("mark")
            maximum_mark = data.get("maximum_mark")
            # (at once; the project widget reads the same number in the project every second)
            self._exam_self_evals = data.get(params.exam_self_evals_keyword) or self._exam_self_evals
        else:
            grades = data or []
            grade_parts = []
            delay = 0
            mark = None
            maximum_mark = None

        if not refused:     # a refusal leaves the last result on screen
            self._populate_table(grades, grade_parts=grade_parts, mark=mark, maximum_mark=maximum_mark)

        if delay > 0:
            _delay_registry[self._canonical_lab_name] = (time.monotonic(), delay)
        else:
            _delay_registry.pop(self._canonical_lab_name, None)
        self._sync_display()

    def _show_error(self, msg: str):
        self._table.setRowCount(1)
        self._table.setItem(0, 0, QTableWidgetItem(self.tr("Error: {error}").format(error=msg)))
        self._table.setItem(0, 1, QTableWidgetItem(""))
        self._table.setItem(0, 2, QTableWidgetItem(""))
        self._sync_display()

    # ------------------------------------------------------------------
    # The button, or what stands in its place (called every second by _poll_timer too)
    # ------------------------------------------------------------------

    def set_exam_self_evals(self, count: dict | None):
        """The self-evaluations of the exam, ``{max, used, left}``; ``None`` outside an exam."""
        if count != self._exam_self_evals:
            self._exam_self_evals = count
            self._sync_display()

    def _sync_display(self):
        """Show the button, or in its place the start time of the evaluation that runs and the
        seconds it has run for, the end of those an exam allows, or the countdown of the cooldown.

        Decided from the state alone (this view's process, the shared registry), never from
        ``isVisible()``: that is false too whenever the tab is not on screen (another tab,
        another project, a minimised window), and this runs every second."""
        if self._process is not None:
            # rounded: a tick comes a little before or after its whole second
            seconds = max(0, round(time.monotonic() - self._started_clock))
            self._show_status(self.tr("Evaluation started at {time}, running for {n} s").format(
                time=self._started_at.strftime("%H:%M:%S"), n=seconds))
            return
        count = self._exam_self_evals
        if count is not None and count[KEY_LEFT] == 0:
            self._show_status(self.tr("No evaluation left in this exam"))
            return
        entry = _delay_registry.get(self._canonical_lab_name)
        if entry:
            start, total = entry
            remaining = total - int(time.monotonic() - start)
            if remaining > 0:
                self._show_status(self.tr("Next evaluation allowed in {n} s").format(n=remaining))
                return
            _delay_registry.pop(self._canonical_lab_name, None)
        self._status_label.hide()
        self.start_button.setText(self.tr("Start evaluation") if count is None else
                                  self.tr("Start evaluation ({left} of {max} left)").format(
                                      left=count[KEY_LEFT], max=count[KEY_MAX]))
        self.start_button.show()

    def _show_status(self, text: str):
        self.start_button.hide()
        self._status_label.setText(text)
        self._status_label.show()

    # ------------------------------------------------------------------
    # Table
    # ------------------------------------------------------------------

    def update_data(self, evaluations: list):
        self._populate_table(evaluations)
        self._sync_display()

    def set_language_priority(self, priority: list):
        self._lang_priority = priority
        self._populate_table(self._last_elements, grade_parts=self._last_grade_parts)
        self._show_hints()

    # ------------------------------------------------------------------
    # The hints of the lab
    # ------------------------------------------------------------------

    def set_hints(self, questions: list, hints_text=None):
        """The hints of the lab as info.json tells them: the *questions* (each with the number
        of levels it has and of those its student took) and *hints_text*, what the lab says of
        them (``None``: nothing).  The text is shown above the table, or without one the number
        of hints taken, and under either how many of them were taken in another project of the
        lab (``sre transfer-hints``), when some were; a lab without hints shows nothing."""
        questions = list(questions or [])
        self._hint_levels, self._hints_taken = hints_log.of_info({'questions': questions})
        self._hints_elsewhere = sum(hints_log.transferred_of(question) for question in questions)
        self._hints_text = hints_text or None
        self._show_hints()

    def _show_hints(self):
        if not self._hint_levels:
            self.hints_label.hide()
            return
        if self._hints_text:
            text = TranslatedText.from_value(self._hints_text).resolve_priority(self._lang_priority)
            shown = theme.content_html(text)
        else:
            shown = html.escape(self.tr("Hints taken: {taken} of {total}").format(
                taken=self._hints_taken, total=self._hint_levels))
        if self._hints_elsewhere:
            # levels the student took in another project of this lab, which this one was given
            shown += "<br>" + html.escape(self.tr("Taken in another project of this lab: {count}").format(
                count=self._hints_elsewhere))
        self.hints_label.setText(shown)
        self.hints_label.setStyleSheet(
            f"color: {theme.color_name(theme_colors.HINT_TEXT)};"
            f" background-color: {theme.color_name(theme_colors.HINT_BG)}; padding: 4px;")
        self.hints_label.show()

    def _translator(self):
        """A ``translate`` callable for ``SRE.evaluation_table``: the catalog of the GUI through
        literals kept here, which pyside6-lupdate reads with this view as their context."""
        texts = {
            "Element": self.tr("Element"),
            "Scope": self.tr("Scope"),
            "Grade": self.tr("Grade"),
            "self Grade": self.tr("self Grade"),
            "exo Grade": self.tr("exo Grade"),
            "Max grade": self.tr("Max grade"),
            "Hints": self.tr("Hints"),
            "Final grade": self.tr("Final grade"),
            "self Hints": self.tr("self Hints"),
            "self Final": self.tr("self Final"),
            "exo Hints": self.tr("exo Hints"),
            "exo Final": self.tr("exo Final"),
            "OK": self.tr("OK"),
            "MEH": self.tr("MEH"),
            "FAIL": self.tr("FAIL"),
            "Bonus": self.tr("Bonus"),
            "Total for {part}": self.tr("Total for {part}"),
            "Total": self.tr("Total"),
            "Total (self)": self.tr("Total (self)"),
            "Total (exo)": self.tr("Total (exo)"),
            "Mark": self.tr("Mark"),
        }
        return lambda text: texts.get(text, text)

    def _header_labels(self) -> list:
        return header_labels(debug=self._debug_project, translate=self._translator(),
                             hint_columns=self._hint_columns)

    def _set_columns(self, with_hints: bool):
        """The columns of the table: those of a result with the hint columns (*with_hints*) or
        without.  The first one takes the room left, the others have their width."""
        self._hint_columns = with_hints
        labels = self._header_labels()
        self._table.setColumnCount(len(labels))
        self._table.setHorizontalHeaderLabels(labels)
        hh = self._table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in range(1, len(labels)):
            hh.setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
        self._fit_columns()

    def _fit_columns(self):
        """The width of each column but the first: 80 pixels (60 for the scope of a debug
        project), and more for a header that needs more: the names of the columns of a debug
        project with hints are long in some languages."""
        hh = self._table.horizontalHeader()
        for col in range(1, self._table.columnCount()):
            least = 60 if self._debug_project and col == 1 else 80
            hh.resizeSection(col, max(least, hh.sectionSizeHint(col)))

    def changeEvent(self, event):
        if event.type() == QEvent.Type.LanguageChange:
            self._table.setHorizontalHeaderLabels(self._header_labels())
            self._fit_columns()
            self._populate_table(self._last_elements, grade_parts=self._last_grade_parts)
            self._sync_display()
            self._show_hints()
        super().changeEvent(event)

    def _on_theme_changed(self):
        self._show_hints()
        for row in range(self._table.rowCount()):
            for column in range(self._table.columnCount()):
                item = self._table.item(row, column)
                role = item.data(CELL_ROLE) if item is not None else None
                if role:
                    item.setBackground(theme.color(theme_colors.grade_role(role)))

    def _populate_table(self, elements: list, grade_parts: list = None, mark=None, maximum_mark=None):
        self._last_elements = elements
        self._last_grade_parts = grade_parts or []
        with_hints = hint_columns(elements, debug=self._debug_project)
        if with_hints != self._hint_columns:
            self._table.setRowCount(0)
            self._set_columns(with_hints)
        rows = build_evaluation_rows(elements, self._last_grade_parts, mark=mark,
                                     maximum_mark=maximum_mark, debug=self._debug_project,
                                     lang_priority=self._lang_priority,
                                     translate=self._translator())
        self._table.setRowCount(len(rows))
        self._table.clearSpans()
        col_count = self._table.columnCount()
        bold_font = QFont()
        bold_font.setBold(True)
        for row_idx, row in enumerate(rows):
            for col, cell in enumerate(row.cells):
                item = QTableWidgetItem(cell.text)
                if cell.role:           # the colour of the theme for what the cell says
                    item.setData(CELL_ROLE, cell.role)
                    item.setBackground(theme.color(theme_colors.grade_role(cell.role)))
                elif cell.color:
                    item.setBackground(QColor(cell.color))
                if row.bold:
                    item.setFont(bold_font)
                if cell.align == "center":
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if row.kind == KIND_SEPARATOR:
                    item.setFlags(Qt.ItemFlag.NoItemFlags)
                self._table.setItem(row_idx, col, item)
            if row.span:
                self._table.setSpan(row_idx, 0, 1, col_count)
            if row.kind == KIND_SEPARATOR:
                self._table.setRowHeight(row_idx, SEPARATOR_HEIGHT)
