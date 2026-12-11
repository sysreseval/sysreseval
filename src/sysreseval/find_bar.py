"""The find bar of a project (Edit → Find, Shift+Ctrl+F): a field, Previous / Next, *Match case*,
a counter and a close button, under the tabs of the project.  It only says what the user asks
(``query_changed``, ``step``, ``closed``); ``ProjectWidget`` passes it to the view searched and
gives the counter back (``set_status``).  The matching is in ``sysreseval.find``.
"""
from PySide6.QtCore import QEvent, Qt, Signal
from PySide6.QtWidgets import QCheckBox, QHBoxLayout, QLabel, QLineEdit, QToolButton, QWidget


class _FindField(QLineEdit):
    """Enter: the next match; Shift+Enter: the previous one; Esc: close the bar."""
    step = Signal(int)
    escaped = Signal()

    def keyPressEvent(self, event):
        key = event.key()
        if key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.step.emit(-1 if event.modifiers() & Qt.KeyboardModifier.ShiftModifier else 1)
            return
        if key == Qt.Key.Key_Escape:
            self.escaped.emit()
            return
        super().keyPressEvent(event)


class FindBar(QWidget):
    query_changed = Signal(str, bool)   # the text searched, whether the case counts
    step = Signal(int)                  # +1: the next match, -1: the previous one
    closed = Signal()                   # the user closed the bar (it does not hide itself)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._status = (0, 0)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(4, 2, 4, 2)
        layout.setSpacing(4)

        self.field = _FindField()
        self.field.setClearButtonEnabled(True)
        self.field.setMinimumWidth(240)
        self.field.textChanged.connect(self._on_query_changed)
        self.field.step.connect(self.step)
        self.field.escaped.connect(self.closed)
        layout.addWidget(self.field)

        self.previous_button = QToolButton()
        self.previous_button.setArrowType(Qt.ArrowType.UpArrow)
        self.previous_button.clicked.connect(self._on_previous)
        layout.addWidget(self.previous_button)

        self.next_button = QToolButton()
        self.next_button.setArrowType(Qt.ArrowType.DownArrow)
        self.next_button.clicked.connect(self._on_next)
        layout.addWidget(self.next_button)

        self.match_case = QCheckBox()
        self.match_case.toggled.connect(self._on_query_changed)
        layout.addWidget(self.match_case)

        self.status_label = QLabel()
        layout.addWidget(self.status_label)
        layout.addStretch(1)

        self.close_button = QToolButton()
        self.close_button.setText("✕")
        self.close_button.setAutoRaise(True)
        self.close_button.clicked.connect(self.closed)
        layout.addWidget(self.close_button)

        self._retranslate()
        self.hide()

    # -- what ProjectWidget calls ------------------------------------------------------------------

    def open(self):
        """Show the bar, the keyboard in its field with the text of the last search selected."""
        self.show()
        self.field.setFocus(Qt.FocusReason.ShortcutFocusReason)
        self.field.selectAll()

    def query(self) -> tuple:
        """``(text, match_case)`` as typed now."""
        return self.field.text(), self.match_case.isChecked()

    def set_status(self, current: int, total: int):
        """The counter: match *current* (from 1; 0 when none is the current one) of *total*."""
        self._status = (current, total)
        self._show_status()

    # ----------------------------------------------------------------------------------------------

    def _on_query_changed(self, *_):
        self.query_changed.emit(*self.query())

    def _on_previous(self):
        self.step.emit(-1)

    def _on_next(self):
        self.step.emit(1)

    def _show_status(self):
        current, total = self._status
        if not self.field.text():
            text = ""
        elif not total:
            text = self.tr("No result")
        elif current:
            text = self.tr("{current} of {total}").format(current=current, total=total)
        else:
            text = self.tr("Matches: {total}").format(total=total)
        self.status_label.setText(text)
        self.previous_button.setEnabled(bool(total))
        self.next_button.setEnabled(bool(total))

    def _retranslate(self):
        self.field.setPlaceholderText(self.tr("Find"))
        self.previous_button.setToolTip(self.tr("Previous"))
        self.next_button.setToolTip(self.tr("Next"))
        self.match_case.setText(self.tr("Match case"))
        self.close_button.setToolTip(self.tr("Close"))
        self._show_status()

    def changeEvent(self, event):
        if event.type() == QEvent.Type.LanguageChange:
            self._retranslate()
        super().changeEvent(event)
