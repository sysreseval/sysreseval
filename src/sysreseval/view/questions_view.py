import html
import json
import sys

from PySide6.QtCore import QEvent, QProcess, QTimer, Signal
from PySide6.QtGui import Qt, QFont
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QSplitter, QListWidget, QTextEdit,
    QTextBrowser, QStackedWidget, QHBoxLayout, QLabel, QMessageBox, QPushButton,
)

from SRE import hint_messages, hints as hints_log, params, theme_colors
from SRE.answers import (
    answers_lock, file_signature, load_answers, merge_cheat, read_exam_json, save_answers,
    session_identity, with_metadata,
)
from SRE.common import TranslatedText
from SRE.form_spec import placeholder_label
from SRE.instructor_text import strip_instructor, unwrap_instructor
from sysreseval import find, settings, theme, util
from sysreseval.view.form_question_widget import FormQuestionWidget, shown_texts

_FORM_TYPE = 2   # QuestionType.FORM.value
_DUMMY_TYPE = 0  # QuestionType.DUMMY.value

# the identity keys of the answers file (hostname, login, full name, email), those of the
# desktop session running the GUI: read once
_SESSION_IDENTITY = session_identity()

# the mode of the answers file written here: readable by the sre user, which evaluates
# (the temporary file of an atomic write is created 0600)
ANSWERS_FILE_MODE = 0o644

# How long the command that takes a hint (`sre hint`) may run: its process is ended after that
HINT_TIMEOUT_MS = 60_000

# Edit → Find: a match is (row of its question, segment, start, end); the segment 0 of a question
# is its title in the list, the next ones are the texts drawn for it (one for a text question,
# one per text browser of a form), where start and end are positions (find.find_spans)
_TITLE = 0


class QuestionsView(QWidget):
    find_changed = Signal()     # the matches of the search, or the current one, changed by themselves
    hint_taken = Signal()       # a hint was taken: info.json was written again with its text

    def __init__(self, questions: list, running_lab_name: str, parent=None):
        super().__init__(parent)

        self._running_lab_name = running_lab_name
        self._answers: dict[str, str] = {}
        self._pending: dict[str, str] = {}   # the answers changed here since the last successful write
        self._file_sig = None                # SRE.answers.file_signature of the file as last read or written
        self._save_error_reported = False
        self._current_hash: str | None = None
        self._loading = False  # guard: don't save while setting text programmatically
        self._font_size = settings.get_content_font_size()
        self._current_form_widget: FormQuestionWidget | None = None
        self._lang_priority = settings.get_language_priority()
        self._show_instructor = False  # instructor fragments drawn (instructor mode, button on)
        self._hints_text = None                      # what the lab says of its hints (info.json), None: nothing
        self._hint_process: QProcess | None = None   # the `sre hint` this view started, while it runs
        self._hint_timed_out = False
        self._hint_question = None                   # the hash of the question it is about
        self._hint_error_text = ""                   # what went wrong with the last hint asked,
        self._hint_error_question = None             # and the question that was about
        # Edit → Find: the text searched, the plain texts of every question as drawn (built at the
        # first search, dropped when the questions are listed again), the matches in the order
        # of the tab and the index of the current one, which is always in the question displayed
        self._find_needle = ""
        self._find_match_case = False
        self._find_texts: list | None = None
        self._find_matches: list = []
        self._find_current: int | None = None

        self._load_answers()
        self._save_answers()
        self._word_wrap = False

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        splitter = QSplitter(Qt.Horizontal)

        self.list_widget = QListWidget()

        # Right panel: stacked widget with two pages
        #   index 0 — text/dummy: question_text + answer_text splitter
        #   index 1 — form: FormQuestionWidget (swapped dynamically)
        self._right_panel = QStackedWidget()

        right_splitter = QSplitter(Qt.Vertical)
        self.question_text = QTextBrowser()
        self.question_text.setOpenExternalLinks(True)
        util.style_content_document(self.question_text)

        self.answer_text = QTextEdit()
        self.answer_text.setPlaceholderText(self.tr("Write your answer here..."))
        self.answer_text.textChanged.connect(self._on_answer_changed)

        right_splitter.addWidget(self.question_text)
        right_splitter.addWidget(self.answer_text)

        self._right_panel.addWidget(right_splitter)   # index 0

        # Above the question displayed, when it has hints: the button that shows the next level,
        # what that level costs when the hints of the lab cost points (and what went wrong with
        # the last one asked)
        self._hint_bar = QWidget()
        hint_layout = QHBoxLayout(self._hint_bar)
        hint_layout.setContentsMargins(4, 4, 4, 4)
        self.hint_button = QPushButton()
        self.hint_button.clicked.connect(self._take_hint)
        hint_layout.addWidget(self.hint_button)
        self.hint_cost = QLabel()
        self.hint_cost.setWordWrap(True)
        self.hint_cost.setTextFormat(Qt.TextFormat.PlainText)
        self.hint_cost.hide()
        hint_layout.addWidget(self.hint_cost, 100)
        self.hint_error = QLabel()
        self.hint_error.setWordWrap(True)
        self.hint_error.hide()
        hint_layout.addWidget(self.hint_error, 100)
        hint_layout.addStretch(1)       # a button alone stays on the left; a text takes the room
        self._hint_bar.hide()
        self._hint_timer = QTimer(self)
        self._hint_timer.setSingleShot(True)
        self._hint_timer.timeout.connect(self._on_hint_timeout)

        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)
        # the bar first: the keyboard meets its button before the answer, as the eye does (the
        # Tab key follows the order in which the widgets joined the window)
        right_layout.addWidget(self._hint_bar)
        right_layout.addWidget(self._right_panel, 1)

        splitter.addWidget(self.list_widget)
        splitter.addWidget(right)
        outer.addWidget(splitter)

        self.question_text.installEventFilter(self)
        self.answer_text.installEventFilter(self)
        self.list_widget.installEventFilter(self)
        self.setFocusProxy(self.list_widget)    # where the keyboard goes when the find bar closes

        self._questions = []
        self.list_widget.currentRowChanged.connect(self._display_current_question)

        self._apply_font_size()
        self.update_data(questions)

        settings.add_content_font_size_listener(self._on_font_size_changed)
        theme.notifier.changed.connect(self._on_theme_changed)

    def _on_theme_changed(self):
        # the text of a plain question (the texts of a form redraw themselves): the instructor
        # fragments take the colours of the theme
        row = self.list_widget.currentRow()
        if self._right_panel.currentIndex() != 1 and 0 <= row < len(self._questions):
            self.question_text.setHtml(self._description_html(self._questions[row]))
        self._draw_find()
        self._show_hint_error(self._hint_error_text)

    # ------------------------------------------------------------------
    # Hints
    # ------------------------------------------------------------------
    # For a question that has hints, info.json tells how many levels it has and how many its
    # student took; in the project of a student its text holds the levels taken and no other.
    # The next level is asked from `sre hint`, which writes info.json again: the new text comes
    # through update_data().  The command is a QProcess of this view, as the evaluation of the
    # Evaluation tab (signals to bound methods only).

    def set_hints_text(self, text):
        """What the lab says of its hints (``hints_text`` of info.json; ``None``: nothing): shown
        in the question asked before a hint is taken.  Without it a hint is shown at once."""
        self._hints_text = text or None

    @staticmethod
    def _hints_of(q: dict) -> tuple:
        """``(levels, taken)`` of the hints of the question *q*; ``(0, 0)`` without hints."""
        return hints_log.of_question(q)

    def _hints_shown(self, q: dict) -> int | None:
        """The level of the hints drawn in the text of *q*: those its student took; every one in
        the instructor view (the project of an instructor holds them all)."""
        return None if self._show_instructor else self._hints_of(q)[1]

    def _displayed_question(self) -> dict | None:
        row = self.list_widget.currentRow()
        return self._questions[row] if 0 <= row < len(self._questions) else None

    def _cost_translator(self):
        """A ``translate`` callable for the texts of ``SRE.hint_penalties`` (its ``TEXTS``): the
        catalog of the GUI through literals kept here, which pyside6-lupdate reads with this
        view as their context."""
        texts = {
            "Penalty with this hint: {cost}": self.tr("Penalty with this hint: {cost}"),
            "Penalty with this hint: {cost} (now: {now})": self.tr("Penalty with this hint: {cost} (now: {now})"),
            "Penalty of the hints taken: {now}": self.tr("Penalty of the hints taken: {now}"),
            "-{value}% of the points of this question": self.tr("-{value}% of the points of this question"),
            "-{value} on the grade of this question": self.tr("-{value} on the grade of this question"),
            "-{value} on each of the {count} graded elements of this question":
                self.tr("-{value} on each of the {count} graded elements of this question"),
            "-{value}% (graded elements: {count})": self.tr("-{value}% (graded elements: {count})"),
            "-{value} (graded elements: {count})": self.tr("-{value} (graded elements: {count})"),
            "nothing": self.tr("nothing"),
            "{self_cost} in a self-evaluation, {exo_cost} in an evaluation by the instructor":
                self.tr("{self_cost} in a self-evaluation, {exo_cost} in an evaluation by the instructor"),
            "{value}%": self.tr("{value}%"),
        }
        return lambda text: texts.get(text, text)

    def _hint_cost_text(self, q: dict | None) -> str:
        """What the next hint of the question *q* costs, and what those taken cost: the message
        the lab wrote for that level, in the language of the reader, else the sentence written
        from the costs (``info.json`` tells both for a question); empty when there is nothing to
        tell."""
        if q is None:
            return ""
        levels, taken = self._hints_of(q)
        return hint_messages.text(q, levels, taken, self._resolve, self._cost_translator())

    def _sync_hint_bar(self):
        """Show the button of the question displayed, hide it for a question without hints."""
        q = self._displayed_question()
        levels, taken = self._hints_of(q) if q is not None else (0, 0)
        if self._hint_error_text and q is not None and q.get("question_hash") != self._hint_error_question:
            # the error of another question (no question at all: the list is being drawn again)
            self._show_hint_error("")
        cost = self._hint_cost_text(q) if levels else ""
        self.hint_cost.setText(cost)
        self.hint_cost.setHidden(not cost)
        if not levels:
            self._hint_bar.hide()
            return
        if taken >= levels:
            self.hint_button.setText(self.tr("All hints shown"))
        else:
            self.hint_button.setText(self.tr("Show hint {level} of {total}").format(level=taken + 1, total=levels))
        self.hint_button.setEnabled(taken < levels and self._hint_process is None)
        self._hint_bar.show()

    def _show_hint_error(self, text: str):
        self._hint_error_text = text
        self.hint_error.setText(text)
        self.hint_error.setStyleSheet(f"color: {theme.color_name(theme_colors.ERROR)};")
        self.hint_error.setHidden(not text)

    def _hint_confirmation(self, level: int, levels: int) -> QMessageBox:
        """The question asked before a hint is taken, with what the lab says of its hints and,
        when the hints of the question cost points, that cost."""
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Question)
        box.setWindowTitle(self.tr("Hint"))
        box.setText(self.tr("Show hint {level} of {total}?").format(level=level, total=levels))
        informative = theme.content_html(self._resolve(self._hints_text))
        cost = self._hint_cost_text(self._displayed_question())
        if cost:
            informative += f"<p>{html.escape(cost)}</p>"
        box.setInformativeText(informative)
        box.addButton(self.tr("Show the hint"), QMessageBox.ButtonRole.AcceptRole)
        cancel = box.addButton(self.tr("Cancel"), QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(cancel)
        box.setEscapeButton(cancel)
        return box

    def _confirm_hint(self, level: int, levels: int) -> bool:
        box = self._hint_confirmation(level, levels)
        box.exec()
        confirmed = box.buttonRole(box.clickedButton()) == QMessageBox.ButtonRole.AcceptRole
        box.deleteLater()
        return confirmed

    def _take_hint(self):
        q = self._displayed_question()
        if q is None or self._hint_process is not None:
            return      # one hint at a time, whatever the button shows
        levels, taken = self._hints_of(q)
        q_hash = q.get("question_hash")
        if taken >= levels or not isinstance(q_hash, str) or not q_hash:
            return
        self._show_hint_error("")
        # a lab that says what its hints do to the grade: the student confirms each of them
        if self._hints_text and not self._confirm_hint(taken + 1, levels):
            return
        # "--": the hash of a question is any text its lab chose
        args = ["hint", "--", self._running_lab_name, q_hash, str(taken + 1)]
        util.log_wrapper_cmd([params.sre_wrapper] + args)
        process = QProcess(self)
        process.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)
        process.setStandardInputFile(QProcess.nullDevice())
        process.finished.connect(self._on_hint_finished)
        process.errorOccurred.connect(self._on_hint_error)
        self._hint_process = process
        self._hint_question = q_hash
        self._hint_timed_out = False
        self._hint_timer.start(HINT_TIMEOUT_MS)
        self._sync_hint_bar()
        # last: a program that cannot be started is told from inside start()
        process.start(params.sre_wrapper, args)

    def _end_hint_process(self):
        process, self._hint_process = self._hint_process, None
        self._hint_timer.stop()
        self._hint_timed_out = False
        if process is not None:
            process.deleteLater()

    def _on_hint_timeout(self):
        if self._hint_process is not None:
            self._hint_timed_out = True
            self._hint_process.kill()    # finished() follows

    def _signalling_hint_process(self) -> QProcess | None:
        """The command that runs, when the signal being handled is its own."""
        if self._hint_process is None or self.sender() is not self._hint_process:
            return None
        return self._hint_process

    def _on_hint_error(self, error):
        process = self._signalling_hint_process()
        if process is None or error != QProcess.ProcessError.FailedToStart:
            return      # every other error is followed by finished()
        detail = process.errorString()
        self._end_hint_process()
        self._hint_failed(detail)

    def _on_hint_finished(self, exit_code: int, exit_status):
        process = self._signalling_hint_process()
        if process is None:
            return
        stderr = process.readAllStandardError().data().decode(errors="replace").strip()
        timed_out = self._hint_timed_out
        self._end_hint_process()
        if timed_out:
            self._hint_failed(f"timed out after {HINT_TIMEOUT_MS // 1000} seconds")
        elif exit_status != QProcess.ExitStatus.NormalExit or exit_code != 0:
            self._hint_failed(stderr or f"exit {exit_code}")
        else:
            self._sync_hint_bar()
            self.hint_taken.emit()      # info.json is read again: update_data() draws the hint

    def _hint_failed(self, detail: str):
        self._hint_error_question = self._hint_question
        self._show_hint_error(self.tr("The hint could not be shown: {error}").format(error=detail))
        self._sync_hint_bar()

    # ------------------------------------------------------------------
    # Edit → Find (the interface ProjectWidget drives; the same in InformationsView)
    # ------------------------------------------------------------------
    # Every question is searched, in what the tab draws of it: its title in the list and its
    # text (the language and the instructor fragments shown), never the answers.  The current
    # match is always in the question displayed: Next / Previous display another question when
    # the match is there, and a question selected by hand takes its own first match, or none.

    def set_find(self, needle: str, match_case: bool = False):
        """Search *needle* in every question.  The current match is the one the search was on,
        or the first from the question displayed: that question is displayed.  ``''`` ends it."""
        start = self._find_place()
        self._find_needle, self._find_match_case = needle, match_case
        self._find_matches = self._find_all()
        self._find_current = None
        if self._find_matches:
            self._find_current = next((i for i, match in enumerate(self._find_matches) if match[:3] >= start), 0)
        self._show_current_match()

    def find_step(self, delta: int):
        """Make the next (*delta* 1) or the previous (-1) match the current one, around the ends."""
        matches = self._find_matches
        if not matches:
            return
        if self._find_current is not None:
            self._find_current = (self._find_current + delta) % len(matches)
        else:
            # the question displayed has no match: the nearest one after it, or before it
            row = self.list_widget.currentRow()
            if delta > 0:
                self._find_current = next((i for i, match in enumerate(matches) if match[0] > row), 0)
            else:
                self._find_current = next((i for i in reversed(range(len(matches))) if matches[i][0] < row),
                                          len(matches) - 1)
        self._show_current_match()

    def find_status(self) -> tuple:
        """``(current, total)``: the current match counted from 1 (0 without one), their number."""
        return (0 if self._find_current is None else self._find_current + 1), len(self._find_matches)

    def _find_place(self) -> tuple:
        """``(row, segment, start)`` where the search is: the current match, else the top of the
        question displayed."""
        if self._find_current is not None:
            return self._find_matches[self._find_current][:3]
        return max(self.list_widget.currentRow(), 0), _TITLE, 0

    def _drawn_html(self, q: dict) -> list:
        """The HTML of each text the tab draws for the question *q*, in order."""
        hints = self._hints_shown(q)
        if q.get("question_type") == _FORM_TYPE:
            texts = shown_texts(self._resolve(q.get("description", "")), self._show_instructor,
                                placeholder_label(q.get("description", ""), self._lang_priority), hints)
            return [theme.content_html(text, show_instructor=self._show_instructor, hints=hints) for text in texts]
        return [self._description_html(q)]

    def _find_all(self) -> list:
        if not self._find_needle:
            return []
        if self._find_texts is None:
            self._find_texts = [[self._title_text(q)] + [find.plain_text(html) for html in self._drawn_html(q)]
                                for q in self._questions]
        matches = []
        for row, texts in enumerate(self._find_texts):
            for segment, text in enumerate(texts):
                spans = find.find_spans(text, self._find_needle, self._find_match_case)
                if segment == _TITLE:
                    spans = spans[:1]       # a title is one place to go to, whatever it repeats
                matches.extend((row, segment, start, end) for start, end in spans)
        return matches

    def _show_current_match(self):
        """Display the question of the current match, and draw the matches."""
        if self._find_current is not None:
            row = self._find_matches[self._find_current][0]
            if row != self.list_widget.currentRow():
                self.list_widget.setCurrentRow(row)     # drawn by _display_current_question()
                return
        self._draw_find()

    def _find_question_drawn(self):
        """The question displayed was drawn (again): the matches are drawn in it.  When it is
        not the question of the current match (selected by hand), its first match becomes the
        current one, or none."""
        if not self._find_needle:
            return
        row = self.list_widget.currentRow()
        if self._find_current is None or self._find_matches[self._find_current][0] != row:
            self._find_current = next((i for i, match in enumerate(self._find_matches) if match[0] == row), None)
            self.find_changed.emit()
        self._draw_find()

    def _draw_find(self):
        """Colour the titles that match, and highlight the matches of the question displayed."""
        current = self._find_matches[self._find_current] if self._find_current is not None else None
        titles = {match[0] for match in self._find_matches if match[1] == _TITLE}
        for row in range(self.list_widget.count()):
            item = self.list_widget.item(row)
            if row in titles:
                item.setBackground(theme.color(theme_colors.FIND_MATCH_BG))
                item.setForeground(theme.color(theme_colors.TEXT))
            else:
                item.setData(Qt.ItemDataRole.BackgroundRole, None)
                item.setData(Qt.ItemDataRole.ForegroundRole, None)

        shown = self.list_widget.currentRow()
        per_segment: dict[int, list] = {}
        current_at = None       # (segment, index among the matches of that segment)
        for match in self._find_matches:
            row, segment, start, end = match
            if row != shown or segment == _TITLE:
                continue
            spans = per_segment.setdefault(segment, [])
            if match == current:
                current_at = (segment, len(spans))
            spans.append((start, end))
        if self._right_panel.currentIndex() == 1:
            find.highlight(self.question_text, [])      # those of the text question shown before
            if self._current_form_widget is not None:
                last = max(per_segment, default=0)
                self._current_form_widget.set_find(
                    [per_segment.get(segment, []) for segment in range(1, last + 1)],
                    (current_at[0] - 1, current_at[1]) if current_at else None)
            return
        spans = per_segment.get(1, [])
        find.highlight(self.question_text, spans, current_at[1] if current_at else None)
        if current_at:
            find.reveal(self.question_text, spans[current_at[1]])

    # ------------------------------------------------------------------
    # Font size
    # ------------------------------------------------------------------

    def set_instructor_view(self, show: bool):
        if show != self._show_instructor:
            self._show_instructor = show
            self.update_data(self._questions)

    def _description_html(self, q: dict) -> str:
        return theme.content_html(self._resolve(q.get("description", "")),
                                  show_instructor=self._show_instructor, hints=self._hints_shown(q))

    def _title_text(self, q: dict) -> str:
        """Title of the question list (plain text): instructor fragments kept or removed."""
        title = self._resolve(q.get("title", self.tr("Untitled")))
        return unwrap_instructor(title) if self._show_instructor else strip_instructor(title)

    def set_word_wrap(self, checked: bool):
        self._word_wrap = checked
        row = self.list_widget.currentRow()
        if row >= 0:
            if (self._right_panel.currentIndex() == 1
                    and self._current_form_widget is not None):
                self._current_form_widget.set_word_wrap(checked)
            else:
                self._display_current_question(row)

    def _on_font_size_changed(self, size: int):
        self._font_size = size
        self._apply_font_size()
        if self._right_panel.currentIndex() == 1 and self._current_form_widget is not None:
            self._current_form_widget.apply_font_size(size)
        else:
            row = self.list_widget.currentRow()
            if 0 <= row < len(self._questions):
                q = self._questions[row]
                self.question_text.setHtml(self._description_html(q))
        self._draw_find()

    def _apply_font_size(self):
        font = QFont(self.answer_text.font())
        font.setPointSize(self._font_size)
        self.answer_text.setFont(font)
        self.list_widget.setFont(font)
        font2 = self.question_text.document().defaultFont()
        font2.setPointSize(self._font_size)
        self.question_text.document().setDefaultFont(font2)

    def eventFilter(self, obj, event):
        if obj in (self.question_text, self.answer_text, self.list_widget):
            if event.type() == QEvent.Type.KeyPress:
                if event.modifiers() & Qt.ControlModifier:
                    key = event.key()
                    if key in (Qt.Key.Key_Plus, Qt.Key.Key_Equal):
                        settings.set_content_font_size(self._font_size + 1)
                        return True
                    if key in (Qt.Key.Key_Minus, Qt.Key.Key_Underscore):
                        settings.set_content_font_size(self._font_size - 1)
                        return True
            elif event.type() == QEvent.Type.Wheel:
                if event.modifiers() & Qt.ControlModifier:
                    delta = 1 if event.angleDelta().y() > 0 else -1
                    settings.set_content_font_size(self._font_size + delta)
                    return True
        return super().eventFilter(obj, event)

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    # The file is shared with the web agent, which writes on it the answers typed in a browser
    # (the student's own, or an instructor's helping).  Every save here reads the file first,
    # puts only the answers changed in this GUI (_pending) on top and replaces the file
    # atomically: a reader never sees a partial file, and the replacement needs the write
    # permission on the answers/ directory (0777) only, whatever the owner of the previous
    # file (the agent writes as root).  The read and the write are done under the advisory
    # lock on the answers/ directory both writers take (SRE.answers.AnswersLock), so that a
    # write of the agent at the same moment is not undone.  reload_if_changed() (every
    # second, from ProjectWidget.refresh) shows what the other writer changed; the file
    # written here is known by its signature.

    def _answers_path(self) -> str:
        return params.answers_filename(self._running_lab_name)

    def _load_answers(self):
        self._file_sig = file_signature(self._answers_path())
        self._answers = load_answers(self._answers_path())
        self._answers.update(_SESSION_IDENTITY)

    def save_answers(self):
        """Public entry point — force-write answers.json (e.g. on exam start)."""
        self._save_answers()

    def _save_answers(self):
        """Write the file: its current content, the answers changed here on top, the metadata
        of this session.  A failure keeps the pending answers for the next save and is reported
        on stderr, once per failure streak."""
        path = self._answers_path()
        try:
            with answers_lock(path):
                data = with_metadata(
                    {**load_answers(path), **self._pending},
                    hostname=_SESSION_IDENTITY[params.hostname_keyword],
                    login=_SESSION_IDENTITY[params.login_keyword],
                    fullname=_SESSION_IDENTITY[params.fullname_keyword],
                    email=_SESSION_IDENTITY.get(params.email_keyword),
                    language=self._lang_priority[0] if self._lang_priority else 'en',
                    exam_data=read_exam_json(params.sre_pub_dir),
                    client=params.client_local,
                )
                self._file_sig = save_answers(path, data, atomic=True, mode=ANSWERS_FILE_MODE)
        except Exception as e:
            if not self._save_error_reported:
                self._save_error_reported = True
                print(f"sysreseval: cannot save the answers to {path}: {e}", file=sys.stderr, flush=True)
            return
        self._save_error_reported = False
        self._pending = {}
        self._answers = data

    def _answer_changed(self, q_hash: str, value: str):
        self._answers[q_hash] = value
        self._pending[q_hash] = value
        self._save_answers()

    def _on_answer_changed(self):
        if self._loading or self._current_hash is None:
            return
        self._answer_changed(self._current_hash, self.answer_text.toPlainText())

    def _on_form_answer_changed(self, q_hash: str, json_str: str):
        self._answer_changed(q_hash, json_str)

    def reload_if_changed(self) -> bool:
        """Read the file again when another program changed it (the web agent, for the browser
        of the same student or of an instructor helping) and show the new value of the current
        question; the writes of this view are known by their signature.  Returns True when the
        answers were reloaded.  Called every second by ``ProjectWidget.refresh()``."""
        sig = file_signature(self._answers_path())
        if sig is None or sig == self._file_sig:
            return False
        data = load_answers(self._answers_path())
        if not data and sig[2] > 0:
            return False          # unreadable, or being replaced: again at the next tick
        self._file_sig = sig
        shown = self._answers.get(self._current_hash) if self._current_hash else None
        self._answers = {**data, **self._pending, **_SESSION_IDENTITY}
        if self._current_hash is not None and self._answers.get(self._current_hash) != shown:
            self._show_current_value()
        return True

    def _show_current_value(self):
        """Show the stored value of the current question in its widget (text or form)."""
        value = self._answers.get(self._current_hash, "")
        if self._right_panel.currentIndex() == 1:
            if self._current_form_widget is not None:
                try:
                    d = json.loads(value or "{}")
                except Exception:
                    d = {}
                self._current_form_widget.set_answers(d if isinstance(d, dict) else {})
            return
        if self.answer_text.toPlainText() != value:
            self._loading = True
            self.answer_text.setPlainText(value)
            self._loading = False

    # ------------------------------------------------------------------
    # Data
    # ------------------------------------------------------------------

    def _resolve(self, v) -> str:
        return TranslatedText.from_value(v).resolve_priority(self._lang_priority)

    def update_data(self, questions: list):
        current_hash = None
        row = self.list_widget.currentRow()
        if 0 <= row < len(self._questions):
            current_hash = self._questions[row].get("question_hash")
        # Edit → Find: where the search is in the question displayed; its matches are those of
        # the list of before, found again once the new one is drawn
        _, find_segment, find_start = self._find_place()
        self._find_texts = None
        self._find_matches = []
        self._find_current = None

        self._questions = questions
        self.list_widget.clear()
        for q in questions:
            self.list_widget.addItem(self._title_text(q))

        restored = False
        if current_hash:
            for i, q in enumerate(questions):
                if q.get("question_hash") == current_hash:
                    self.list_widget.setCurrentRow(i)
                    restored = True
                    break
        if not restored and questions:
            self.list_widget.setCurrentRow(0)

        if self._find_needle:
            # the same search in the new texts, without leaving the question displayed
            self._find_matches = self._find_all()
            row = self.list_widget.currentRow()
            here = [i for i, match in enumerate(self._find_matches) if match[0] == row]
            self._find_current = next((i for i in here if self._find_matches[i][1:3] >= (find_segment, find_start)),
                                      here[0] if here else None)
            self._draw_find()
            self.find_changed.emit()
        self._sync_hint_bar()

    def set_language_priority(self, priority: list):
        self._lang_priority = priority
        self._save_answers()
        self.update_data(self._questions)

    def apply_cheat(self, cheat: dict):
        """Populate answers from cheat dict (question_hash -> answer) and persist."""
        shown = self._answers.get(self._current_hash) if self._current_hash else None
        self._answers = merge_cheat(self._answers, cheat)
        self._pending.update(cheat)
        self._save_answers()
        if self._current_hash is not None and self._answers.get(self._current_hash) != shown:
            self._show_current_value()

    # ------------------------------------------------------------------
    # Display
    # ------------------------------------------------------------------

    def _switch_to_form(self, q: dict):
        # Remove previous form widget if any
        if self._current_form_widget is not None:
            self._right_panel.removeWidget(self._current_form_widget)
            self._current_form_widget.deleteLater()
            self._current_form_widget = None

        q_hash = q.get("question_hash")
        try:
            current = json.loads(self._answers.get(q_hash, "{}") or "{}")
        except Exception:
            current = {}

        fw = FormQuestionWidget(
            description=self._resolve(q.get("description", "")),
            fields=q.get("fields", []),
            current_answers=current,
            font_size=self._font_size,
            word_wrap=self._word_wrap,
            show_instructor=self._show_instructor,
            # an untouched dropdown is saved on this option of value '', not on its first answer
            placeholder=placeholder_label(q.get("description", ""), self._lang_priority),
            hints=self._hints_shown(q),
        )
        fw.answer_changed.connect(lambda s, h=q_hash: self._on_form_answer_changed(h, s))
        self._current_form_widget = fw
        self._right_panel.addWidget(fw)   # always becomes index 1
        self._right_panel.setCurrentIndex(1)
        self._current_hash = q_hash

    def _display_current_question(self, index):
        self._show_question(index)
        self._find_question_drawn()
        self._sync_hint_bar()

    def _show_question(self, index):
        if index < 0 or index >= len(self._questions):
            return
        q = self._questions[index]

        if q.get("question_type") == _FORM_TYPE:
            self._switch_to_form(q)
            return

        self._right_panel.setCurrentIndex(0)
        self.question_text.setHtml(self._description_html(q))

        is_dummy = q.get("question_type") == _DUMMY_TYPE
        self.question_text.setLineWrapMode(
            QTextEdit.LineWrapMode.WidgetWidth if self._word_wrap else QTextEdit.LineWrapMode.NoWrap
        )
        self.answer_text.setVisible(not is_dummy)

        self._loading = True
        self._current_hash = None if is_dummy else q.get("question_hash")
        self.answer_text.setPlainText(
            self._answers.get(self._current_hash, "") if self._current_hash else ""
        )
        self._loading = False
