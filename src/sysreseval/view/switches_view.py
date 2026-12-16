import html

from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import QHeaderView, QLabel, QPushButton, QTableWidget, QTableWidgetItem

from SRE import link_states, params, theme_colors
from sysreseval import theme, util
from sysreseval.link_states_follower import LinkStatesFollower


# the roles (SRE.theme_colors) of the colours of this view; drawn in the colours of the theme
CLOSED_COLOR = theme_colors.FAIL_BG         # type of a manageable switch whose console is closed to the students
CONNECT_COLOR = theme_colors.OK_BG          # Connect button
DEBUG_CONNECT_COLOR = theme_colors.DEBUG_BG  # Connect button a student would not have (debug project)
LINK_COLORS = {params.link_up: theme_colors.OK_BG, params.link_no_carrier: theme_colors.GRADE_MEH,
               params.link_down: theme_colors.FAIL_BG, params.link_missing: theme_colors.FAIL_BG}
LINK_COLUMN = 3
COLUMN_EXTRA_WIDTH = 30          # pixels of room added to each column beyond its content


class SwitchesView(QTableWidget):
    """The Networks tab: the networks of a project seen as switches (``switches`` of info.json):
    name, type (hub, switch, manageable switch, cable) and, for a manageable switch the students may
    use, a button opening its management console in a terminal.  The type of a manageable switch
    the lab closed to the students is on a red background; in a debug project such a switch gets
    a Connect button all the same (orange: `sre connect` lets a debug project in).  A cable-hub is
    a Cable in a student's info.json, a Cable-hub in a debug project's.

    With *show_links* a fourth column has one line per machine of the network: its name, its
    interface and the state of its link, as the machine itself sees it, followed while the tab is
    on the screen.  The states come from ``sre links``, which gives a student none for a machine
    closed to them: its line has no state, as that of a machine that does not run."""

    def __init__(self, project_name: str, switches: list, debug_project: bool = False, parent=None,
                 machines: list | None = None, show_links: bool = False):
        super().__init__(parent)
        self._project_name = project_name
        self._debug_project = debug_project
        self._terminals = util.ExternalTerminals(project_name)
        self._machines: list = machines or []
        self._states: dict | None = None
        self._follower = None
        if show_links:
            self._follower = LinkStatesFollower(project_name, self)
            self._follower.changed.connect(self._on_link_states)
        self.setColumnCount(LINK_COLUMN + 1 if show_links else LINK_COLUMN)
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
            self.tr("Link state"),
        ][:self.columnCount()])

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

    def _link_label(self, state: str) -> str:
        if state == params.link_up:
            return self.tr("up")
        if state == params.link_no_carrier:
            return self.tr("no carrier")
        if state == params.link_down:
            return self.tr("down")
        if state == params.link_missing:
            return self.tr("missing")
        return ""

    def _link_lines(self, network: str) -> str:
        """The cell of *network* in the column of the links: a line per machine."""
        lines = []
        for machine, interface, state in link_states.link_rows(self._machines, network, self._states):
            background = f' bgcolor="{theme.color_name(LINK_COLORS[state])}"' if state in LINK_COLORS else ""
            lines.append(f"<tr><td>{html.escape(machine)}</td><td>{html.escape(interface)}</td>"
                         f"<td{background}>{html.escape(self._link_label(state))}</td></tr>")
        return f'<table cellspacing="0" cellpadding="3">{"".join(lines)}</table>' if lines else ""

    def _update_links(self):
        """Write the column of the links again: the rows keep their place, the column only grows."""
        if self._follower is None:
            return
        for row, switch in enumerate(self._switches):
            label = self.cellWidget(row, LINK_COLUMN)
            if label is None:
                label = QLabel()
                label.setTextFormat(Qt.TextFormat.RichText)
                self.setCellWidget(row, LINK_COLUMN, label)
            label.setText(self._link_lines(switch.get("name", "")))
            self.setRowHeight(row, max(self.verticalHeader().defaultSectionSize(), label.sizeHint().height()))
        self._widen_link_column()

    def _widen_link_column(self):
        width = max((self.cellWidget(row, LINK_COLUMN).sizeHint().width() for row in range(self.rowCount())),
                    default=0) + COLUMN_EXTRA_WIDTH
        if width > self.columnWidth(LINK_COLUMN):
            self.setColumnWidth(LINK_COLUMN, width)

    def _on_link_states(self, states: dict | None):
        self._states = states
        self._update_links()

    def showEvent(self, event):
        super().showEvent(event)
        if self._follower is not None:
            self._follower.start()

    def hideEvent(self, event):
        super().hideEvent(event)
        if self._follower is not None:
            self._follower.release()

    def update_data(self, switches: list, machines: list | None = None):
        self._switches = switches
        if machines is not None:
            self._machines = machines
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
        self._update_links()

    def _fit_columns(self):
        """Width of each column: its content (header, texts, buttons) plus some room."""
        self.resizeColumnsToContents()
        for column in range(self.columnCount()):
            self.setColumnWidth(column, self.columnWidth(column) + COLUMN_EXTRA_WIDTH)

    def _launch_terminal(self, switch_name: str):
        self._terminals.launch(switch_name)

    def kill_terminals(self):
        self._terminals.kill()

    def stop_links(self):
        """The project is closed: nothing follows its links any more."""
        if self._follower is not None:
            self._follower.stop()
