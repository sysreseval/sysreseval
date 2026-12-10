from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import QTableWidget, QTableWidgetItem, QPushButton, QHeaderView

from SRE import theme_colors
from SRE.common import format_port, format_ports
from sysreseval import theme, util

_format_port = format_port    # kept for the callers of the old private names
_format_ports = format_ports


class MachinesView(QTableWidget):
    def __init__(self, project_name: str, machines: list, parent=None):
        super().__init__(parent)
        self._project_name = project_name
        self._terminals = util.ExternalTerminals(project_name)
        self.setColumnCount(5)
        header = self.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)  # Ports
        bold = QFont()
        bold.setBold(True)
        header.setFont(bold)
        self.verticalHeader().setVisible(False)
        self._machines: list = []
        self._set_headers()
        self.update_data(machines)
        theme.notifier.changed.connect(self._on_theme_changed)

    def _on_theme_changed(self):
        self.update_data(self._machines)

    def _set_headers(self):
        self.setHorizontalHeaderLabels([
            self.tr("Name"),
            self.tr("NAT network to host"),
            self.tr("X11 host"),
            self.tr("Connection"),
            self.tr("Ports"),
        ])

    def changeEvent(self, event):
        if event.type() == QEvent.Type.LanguageChange:
            self._set_headers()
            self.update_data(self._machines)
        super().changeEvent(event)

    def update_data(self, machines: list):
        self._machines = machines
        self.setRowCount(len(machines))
        green, red = theme.color(theme_colors.OK_BG), theme.color(theme_colors.FAIL_BG)
        for row, machine in enumerate(machines):
            name = machine.get("name", "")
            allow = machine.get("allow_connection", False)

            bridged = machine.get("bridged", False)
            x11_host = machine.get("x11_host", False)
            ports = machine.get("ports", []) or []

            self.setItem(row, 0, QTableWidgetItem(name))
            yes = QCoreApplication.translate("MachinesView", "Yes")
            no  = QCoreApplication.translate("MachinesView", "No")
            nat_item = QTableWidgetItem(yes if bridged else no)
            nat_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            nat_item.setBackground(green if bridged else red)
            self.setItem(row, 1, nat_item)
            x11_item = QTableWidgetItem(yes if x11_host else no)
            x11_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            x11_item.setBackground(green if x11_host else red)
            self.setItem(row, 2, x11_item)

            if allow:
                btn = QPushButton(self.tr("Connect"))
                btn.setStyleSheet(theme.background_style(theme_colors.OK_BG))
                btn.clicked.connect(
                    lambda _checked, n=name: self._launch_terminal(n)
                )
                self.setCellWidget(row, 3, btn)
            else:
                self.removeCellWidget(row, 3)
                item = QTableWidgetItem("")
                item.setBackground(red)
                self.setItem(row, 3, item)
            self.setItem(row, 4, QTableWidgetItem(_format_ports(ports)))

    def _launch_terminal(self, machine_name: str):
        self._terminals.launch(machine_name)

    def kill_terminals(self):
        self._terminals.kill()
