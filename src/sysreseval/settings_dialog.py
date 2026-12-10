from PySide6.QtWidgets import (
    QDialog, QDialogButtonBox, QFormLayout, QSpinBox, QComboBox, QLabel, QSlider
)
from PySide6.QtCore import Qt

from SRE import theme_colors
from sysreseval import settings


class SettingsDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(self.tr("Settings"))
        self.setMinimumWidth(320)

        layout = QFormLayout(self)

        # --- Interface section ---
        interface_heading = self.tr("Interface")
        layout.addRow(QLabel(f"<b>{interface_heading}</b>"))

        self._system_font_size = QSpinBox()
        self._system_font_size.setRange(6, 48)
        self._system_font_size.setValue(settings.get_system_font_size())
        self._system_font_size.setSuffix(" pt")
        layout.addRow(self.tr("Font size:"), self._system_font_size)

        self._theme = QComboBox()
        self._theme.addItem(self.tr("Light"), theme_colors.THEME_LIGHT)
        self._theme.addItem(self.tr("Dark"), theme_colors.THEME_DARK)
        self._theme.addItem(self.tr("Same as the desktop"), theme_colors.THEME_SYSTEM)
        self._theme.setCurrentIndex(max(0, self._theme.findData(settings.get_theme())))
        layout.addRow(self.tr("Theme:"), self._theme)

        # --- Terminal section ---
        terminal_heading = self.tr("Terminal")
        layout.addRow(QLabel(f"<b>{terminal_heading}</b>"))

        self._font_size = QSpinBox()
        self._font_size.setRange(6, 48)
        self._font_size.setValue(settings.get_font_size())
        self._font_size.setSuffix(" pt")
        layout.addRow(self.tr("Font size:"), self._font_size)

        self._color_scheme = QComboBox()
        self._color_scheme.addItem(self.tr("Same as the interface"), theme_colors.TERMINAL_THEME)
        self._color_scheme.addItem(self.tr("White on Black"), theme_colors.TERMINAL_WHITE_ON_BLACK)
        self._color_scheme.addItem(self.tr("Black on White"), theme_colors.TERMINAL_BLACK_ON_WHITE)
        idx = self._color_scheme.findData(settings.get_terminal_colors())
        if idx >= 0:
            self._color_scheme.setCurrentIndex(idx)
        layout.addRow(self.tr("Color scheme:"), self._color_scheme)

        note = QLabel(self.tr("(Changes apply to terminals opened after this point.)"))
        note.setWordWrap(True)
        layout.addRow(note)

        # --- Schema section ---
        schema_heading = self.tr("Schema")
        layout.addRow(QLabel(f"<b>{schema_heading}</b>"))

        self._schema_lines = QComboBox()
        self._schema_lines.addItem(self.tr("Straight"), False)
        self._schema_lines.addItem(self.tr("Curved"), True)
        idx = self._schema_lines.findData(settings.get_schema_curved())
        self._schema_lines.setCurrentIndex(idx if idx >= 0 else 0)
        layout.addRow(self.tr("Lines:"), self._schema_lines)

        self._schema_sep = QSlider(Qt.Horizontal)
        self._schema_sep.setRange(0, 9)
        self._schema_sep.setValue(settings.get_schema_sep())
        self._schema_sep.setTickPosition(QSlider.TicksBelow)
        self._schema_sep.setTickInterval(1)
        layout.addRow(self.tr("Spacing:"), self._schema_sep)

        self._schema_nodes = QComboBox()
        self._schema_nodes.addItem(self.tr("Icons"), True)
        self._schema_nodes.addItem(self.tr("Shapes"), False)
        idx = self._schema_nodes.findData(settings.get_schema_use_icons())
        self._schema_nodes.setCurrentIndex(idx if idx >= 0 else 0)
        layout.addRow(self.tr("Nodes:"), self._schema_nodes)

        # --- Content section ---
        content_heading = self.tr("Content")
        layout.addRow(QLabel(f"<b>{content_heading}</b>"))

        self._content_font_size = QSpinBox()
        self._content_font_size.setRange(6, 48)
        self._content_font_size.setValue(settings.get_content_font_size())
        self._content_font_size.setSuffix(" pt")
        layout.addRow(self.tr("Font size:"), self._content_font_size)

        # --- Buttons ---
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        layout.addRow(buttons)

    def _save(self):
        settings.set_system_font_size(self._system_font_size.value())
        settings.set_theme(self._theme.currentData())
        settings.save(self._font_size.value(), self._color_scheme.currentData())
        settings.save_schema(
            self._schema_lines.currentData(),
            self._schema_sep.value(),
            self._schema_nodes.currentData(),
        )
        settings.set_content_font_size(self._content_font_size.value())
        self.accept()
