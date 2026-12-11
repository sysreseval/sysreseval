from PySide6.QtCore import Signal
from PySide6.QtGui import Qt
from PySide6.QtWidgets import QTextBrowser, QTextEdit

from sysreseval import find, settings, theme, util


class InformationsView(QTextBrowser):
    find_changed = Signal()     # the text was drawn again while a search is on: its matches too

    def __init__(self, markdown_text: str, parent=None):
        super().__init__(parent)
        self.setOpenExternalLinks(True)
        self._markdown_text = markdown_text
        self._show_instructor = False  # instructor fragments drawn (instructor mode, button on)
        self._font_size = settings.get_content_font_size()
        # Edit → Find: the text searched, its matches in the document drawn (find.find_spans)
        # and the index of the current one
        self._find_needle = ""
        self._find_match_case = False
        self._find_spans: list = []
        self._find_current: int | None = None
        util.style_content_document(self)
        self._render()
        settings.add_content_font_size_listener(self._on_font_size_changed)
        theme.notifier.changed.connect(self._render)

    def _render(self):
        font = self.document().defaultFont()
        font.setPointSize(self._font_size)
        self.document().setDefaultFont(font)
        self.setHtml(theme.content_html(self._markdown_text, show_instructor=self._show_instructor))
        if self._find_needle:
            # the highlights went with the document of before: the same search in the new one,
            # at the match it was on (shown again: setHtml() went back to the top)
            self._search(self._find_spans[self._find_current][0] if self._find_current is not None else 0)
            self.find_changed.emit()

    # -- Edit → Find (the interface ProjectWidget drives; the same in QuestionsView) ----------------

    def set_find(self, needle: str, match_case: bool = False):
        """Search *needle* in the text as drawn (the language and the instructor fragments
        shown): every match highlighted, the current one being the match the search was on, or
        for a new search the first one from the top of what is on screen.  ``''`` ends it."""
        if self._find_current is not None:
            start = self._find_spans[self._find_current][0]
        else:
            start = find.first_visible_position(self)
        self._find_needle, self._find_match_case = needle, match_case
        self._search(start)

    def find_step(self, delta: int):
        """Make the next (*delta* 1) or the previous (-1) match the current one, around the ends."""
        if not self._find_spans:
            return
        current = -1 if self._find_current is None and delta > 0 else (self._find_current or 0)
        self._find_current = (current + delta) % len(self._find_spans)
        self._draw_find()

    def find_status(self) -> tuple:
        """``(current, total)``: the current match counted from 1 (0 without one), their number."""
        return (0 if self._find_current is None else self._find_current + 1), len(self._find_spans)

    def _search(self, start: int):
        """Find the matches again; the current one is the first at or after position *start*,
        else the first of the text."""
        self._find_spans = find.find_spans(self.toPlainText(), self._find_needle, self._find_match_case)
        self._find_current = None
        if self._find_spans:
            self._find_current = next((i for i, span in enumerate(self._find_spans) if span[0] >= start), 0)
        self._draw_find()

    def _draw_find(self):
        find.highlight(self, self._find_spans, self._find_current)
        if self._find_current is not None:
            find.reveal(self, self._find_spans[self._find_current])

    def _on_font_size_changed(self, size: int):
        self._font_size = size
        self._render()

    def _adjust(self, delta: int):
        settings.set_content_font_size(self._font_size + delta)

    def update_data(self, markdown_text: str):
        self._markdown_text = markdown_text
        self._render()

    def set_instructor_view(self, show: bool):
        if show != self._show_instructor:
            self._show_instructor = show
            self._render()

    def set_word_wrap(self, checked: bool):
        self.setLineWrapMode(
            QTextEdit.LineWrapMode.WidgetWidth if checked else QTextEdit.LineWrapMode.NoWrap
        )

    def set_language(self, lang: str):
        pass  # language resolution is done by the caller (project_widget)

    def keyPressEvent(self, event):
        if event.modifiers() & Qt.ControlModifier:
            key = event.key()
            if key in (Qt.Key.Key_Plus, Qt.Key.Key_Equal):
                self._adjust(1)
                return
            if key in (Qt.Key.Key_Minus, Qt.Key.Key_Underscore):
                self._adjust(-1)
                return
        super().keyPressEvent(event)

    def wheelEvent(self, event):
        if event.modifiers() & Qt.ControlModifier:
            self._adjust(1 if event.angleDelta().y() > 0 else -1)
            return
        super().wheelEvent(event)
