"""Edit → Find of the GUI: how the text typed is compared with the lab texts, and how the matches
are drawn in a text widget.  The bar itself is ``sysreseval.find_bar``; the views searched
(Informations, Questions) hold the state of their search.

The search is our own, on the plain text of the document as drawn (``toPlainText()`` is the
document position for position), not ``QTextDocument.find()``: case **and accents** are ignored
(``reseau`` finds ``Réseau``), a plain space finds a no-break space and ``'`` finds ``’``.  A
position is counted in UTF-16 units, as a ``QTextCursor`` counts: a character outside the Basic
Multilingual Plane (an emoji) is two of them.
"""
import unicodedata

from PySide6.QtCore import QPoint
from PySide6.QtGui import QTextCursor, QTextDocument
from PySide6.QtWidgets import QTextEdit

from SRE import params, theme_colors
from sysreseval import theme

# what is typed with the plain key of a character the lab texts write otherwise
_SAME = {
    ' ': ' ', ' ': ' ', ' ': ' ',            # no-break, narrow no-break and thin spaces
    '’': "'", '‘': "'", '“': '"', '”': '"',
    '‑': '-',                                          # non-breaking hyphen
}
_FIRST_ASTRAL = 0x10000


class _Fold(dict):
    """``str.translate`` table filled on demand: a character → the character it is compared as.
    Always one character for one, so a position in the folded text is a position in the text."""

    def __init__(self, match_case: bool):
        super().__init__()
        self._match_case = match_case

    def __missing__(self, code: int) -> str:
        char = _SAME.get(chr(code), chr(code))
        # é → e: a letter followed by its marks only (a Hangul syllable, which decomposes into
        # letters, stays whole)
        parts = unicodedata.normalize('NFD', char)
        if len(parts) > 1 and all(unicodedata.combining(mark) for mark in parts[1:]):
            char = parts[0]
        if not self._match_case:
            lower = char.lower()
            if len(lower) == 1:                             # İ gives two characters: kept as it is
                char = lower
        self[code] = char
        return char


_FOLDS = {False: _Fold(False), True: _Fold(True)}


def fold(text: str, match_case: bool = False) -> str:
    """*text* as it is compared: accents removed, the typographic spaces, quotes and hyphen as
    their plain key, lower case unless *match_case*.  Same length as *text*."""
    return text.translate(_FOLDS[bool(match_case)])


def _utf16_offsets(text: str):
    """The UTF-16 position of each character of *text* (and of its end), or ``None`` when every
    character is one unit: positions are then the indexes."""
    if not any(ord(char) >= _FIRST_ASTRAL for char in text):
        return None
    offsets, position = [], 0
    for char in text:
        offsets.append(position)
        position += 2 if ord(char) >= _FIRST_ASTRAL else 1
    offsets.append(position)
    return offsets


def find_spans(plain: str, needle: str, match_case: bool = False) -> list:
    """``[(start, end), ...]``: the matches of *needle* in *plain*, in order and without overlap,
    as positions of a ``QTextCursor`` in the document whose plain text is *plain*."""
    wanted = fold(needle, match_case)
    if not wanted:
        return []
    text = fold(plain, match_case)
    offsets = _utf16_offsets(plain)
    spans, start = [], text.find(wanted)
    while start >= 0:
        end = start + len(wanted)
        spans.append((start, end) if offsets is None else (offsets[start], offsets[end]))
        start = text.find(wanted, end)
    return spans


def plain_text(html: str) -> str:
    """The plain text of a lab text as a view draws it (``theme.content_html()`` in a browser
    styled by ``util.style_content_document()``), without a widget: the questions that are not
    displayed are searched in it."""
    document = QTextDocument()
    document.setDefaultStyleSheet(params.content_style_sheet)
    document.setHtml(html)
    return document.toPlainText()


def _cursor(edit, span) -> QTextCursor:
    cursor = QTextCursor(edit.document())
    last = max(edit.document().characterCount() - 1, 0)
    cursor.setPosition(min(span[0], last))
    cursor.setPosition(min(span[1], last), QTextCursor.MoveMode.KeepAnchor)
    return cursor


def highlight(edit, spans, current: int | None = None):
    """Draw the matches *spans* in the text widget *edit*, the one of index *current* in the
    stronger colour; an empty list removes them.  Done with extra selections: neither the
    document nor the selection of the user changes.  To call again after every ``setHtml()``."""
    text_color = theme.color(theme_colors.TEXT)
    selections = []
    for index, span in enumerate(spans):
        selection = QTextEdit.ExtraSelection()
        selection.cursor = _cursor(edit, span)
        selection.format.setBackground(theme.color(
            theme_colors.FIND_CURRENT_BG if index == current else theme_colors.FIND_MATCH_BG))
        selection.format.setForeground(text_color)
        selections.append(selection)
    # the current one last: drawn over a neighbour
    if current is not None and 0 <= current < len(selections):
        selections.append(selections.pop(current))
    edit.setExtraSelections(selections)


def match_rect(edit, span):
    """The rectangle of the match *span* in the viewport of *edit* (its first line)."""
    cursor = _cursor(edit, span)
    start, end = QTextCursor(cursor), QTextCursor(cursor)
    start.setPosition(cursor.selectionStart())
    end.setPosition(cursor.selectionEnd())
    first, last = edit.cursorRect(start), edit.cursorRect(end)
    if last.top() != first.top():                           # the match goes on the next line
        return first
    return first.united(last)


def scroll_into_view(rect, viewport, vertical_bar, horizontal_bar):
    """Move the two scroll bars so that *rect* (in the coordinates of the widget *viewport*)
    comes to the middle of it, unless it is already entirely shown."""
    shown = viewport.rect()
    if shown.contains(rect):
        return
    for bar, offset in ((vertical_bar, rect.center().y() - shown.center().y()),
                        (horizontal_bar, rect.center().x() - shown.center().x())):
        bar.setValue(bar.value() + offset)


def reveal(edit, span):
    """Scroll *edit* so that the match *span* is shown, in the middle of the view, unless it is
    already entirely on screen.  The text cursor of the widget is not moved."""
    scroll_into_view(match_rect(edit, span), edit.viewport(), edit.verticalScrollBar(),
                     edit.horizontalScrollBar())


def first_visible_position(edit) -> int:
    """The document position at the top of what *edit* shows: where a new search starts."""
    return edit.cursorForPosition(QPoint(0, 0)).position()
