from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import QTableWidget, QTableWidgetItem, QPushButton, QHeaderView

from SRE import params, theme_colors
from sysreseval import theme, util


# the roles (SRE.theme_colors) of the colours of this view; drawn in the colours of the theme
CLOSED_COLOR = theme_colors.FAIL_BG         # type of a manageable switch whose console is closed to the students
CONNECT_COLOR = theme_colors.OK_BG          # Connect button
DEBUG_CONNECT_COLOR = theme_colors.DEBUG_BG  # Connect button a student would not have (debug project)
COLUMN_EXTRA_WIDTH = 30          # pixels of room added to each column beyond its content


class SwitchesView(QTableWidget):
    """The Networks tab: the networks of a project seen as switches (``switches`` of info.json):
    name, type (hub, switch, manageable switch, cable) and, for a manageable switch the students may
    use, a button opening its management console in a terminal.  The type of a manageable switch
    the lab closed to the students is on a red background; in a debug project such a switch gets
    a Connect button all the same (orange: `sre connect` lets a debug project in).  A cable-hub is
    a Cable in a student's info.json, a Cable-hub in a debug project's."""

    def __init__(self, project_name: str, switches: list, debug_project: bool = False, parent=None):
        super().__init__(parent)
        self._project_name = project_name
        self._debug_project = debug_project
        self._terminals = util.ExternalTerminals(project_name)
        self.setColumnCount(3)
        header = self.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)  # widths set by _fit_columns()
        bold = QFont()
        bold.setBold(True)
        header.setFont(bold)
        self.verticalHeader().setVisible(False)
        self._switches: list = []
        self._set_headers()
        self.update_data(switches)
        theme.notifier.changed.connect(self._on_theme_changed)

    def _on_theme_changed(self):
        self.update_data(self._switches)

    def _set_headers(self):
        self.setHorizontalHeaderLabels([
            self.tr("Name"),
            self.tr("Type"),
            self.tr("Connection"),
        ])

    def changeEvent(self, event):
        if event.type() == QEvent.Type.LanguageChange:
            self._set_headers()
            self.update_data(self._switches)
        super().changeEvent(event)

    def _mode_label(self, mode: str) -> str:
        if mode == params.network_mode_managed:
            return self.tr("Manageable switch")
        if mode == params.network_mode_switch:
            return self.tr("Switch")
        if mode == params.network_mode_cable:
            return self.tr("Cable")
        if mode == params.network_mode_cable_hub:
            # a debug project only: a student's info.json says cable
            return self.tr("Cable-hub")
        return self.tr("Hub")

    def update_data(self, switches: list):
        self._switches = switches
        self.setRowCount(len(switches))
        for row, switch in enumerate(switches):
            name = switch.get("name", "")
            mode = switch.get("mode", params.network_mode_hub)
            managed = mode == params.network_mode_managed
            allowed = bool(switch.get("allow_connection", False))

            self.setItem(row, 0, QTableWidgetItem(name))
            type_item = QTableWidgetItem(self._mode_label(mode))
            type_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if managed and not allowed:
                type_item.setBackground(theme.color(CLOSED_COLOR))
            self.setItem(row, 1, type_item)

            # a hub or a plain switch has no console; a manageable one may be closed to the
            # students, which a debug project ignores
            if managed and (allowed or self._debug_project):
                btn = QPushButton(self.tr("Connect"))
                btn.setStyleSheet(theme.background_style(CONNECT_COLOR if allowed else DEBUG_CONNECT_COLOR))
                btn.clicked.connect(
                    lambda _checked, n=name: self._launch_terminal(n)
                )
                self.setCellWidget(row, 2, btn)
            else:
                self.removeCellWidget(row, 2)
                self.setItem(row, 2, QTableWidgetItem(""))
        self._fit_columns()

    def _fit_columns(self):
        """Width of each column: its content (header, texts, buttons) plus some room."""
        self.resizeColumnsToContents()
        for column in range(self.columnCount()):
            self.setColumnWidth(column, self.columnWidth(column) + COLUMN_EXTRA_WIDTH)

    def _launch_terminal(self, switch_name: str):
        self._terminals.launch(switch_name)

    def kill_terminals(self):
        self._terminals.kill()
