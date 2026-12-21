import subprocess
from datetime import datetime, timedelta
from pathlib import Path

from PySide6.QtCore import QEvent
from PySide6.QtWidgets import QTabWidget, QVBoxLayout, QWidget

from sysreseval.view.machines_view import MachinesView
from sysreseval.view.switches_view import SwitchesView

from sysreseval.view.information_view import InformationsView

from sysreseval.view.schema_view import SchemaView

from sysreseval.view.terminals_view import TerminalsView

from sysreseval.view.evaluations_view import EvaluationView

from sysreseval.view.questions_view import QuestionsView
from sysreseval.view.apply_config_view import ApplyConfigView
from sysreseval.view.log_view import LogView

from sysreseval.find_bar import FindBar
from sysreseval.util import load_info
from sysreseval import settings, util

from SRE import exam_self_evals, params
from SRE.common import (terminal_devices, visible_tabs, TAB_EVALUATION, TAB_APPLY_CONFIG,
                        TAB_LOG)
from SRE.answers import consume_cheat_file
from SRE.link_states import told_to_students
from SRE.common import TranslatedText


class ProjectWidget(QWidget):
    def __init__(self, project_dir: Path, parent=None):
        super().__init__(parent)

        self.project_dir = project_dir
        # read before the file: one written meanwhile is another file at the next refresh()
        self._info_signature = self._signature_of_info()
        self.info = load_info(project_dir)
        self._lang_priority = settings.get_language_priority()
        self._instructor_view = False  # state of the main window's "Instructor mode" button

        layout = QVBoxLayout(self)
        tabs = QTabWidget()
        self._tabs = tabs

        debug_project = bool(self.info.get("debug_project", False))
        machines = self.info.get("machines", [])

        self._schema_view = SchemaView(machines, **self._schema_kwargs())
        tabs.addTab(self._schema_view, self.tr("Schema"))

        # debug projects: the topology with the hidden machines too (info.json lists them there),
        # in red like their titles in the Terminals tab.  Built for debug projects only, not
        # hidden with setTabVisible like the Log tab: the marker never changes after the start,
        # and every SchemaView rendering runs graphviz (at each rewrite of info.json)
        self._full_schema_view: SchemaView | None = None
        if debug_project:
            self._full_schema_view = SchemaView(machines, include_hidden=True, **self._schema_kwargs())
            tabs.addTab(self._full_schema_view, self.tr("Full Schema"))

        self._info_view = InformationsView(self._resolve_tt(self.info.get("informations", "")))
        tabs.addTab(self._info_view, self.tr("Informations"))

        self._machines_view = MachinesView(project_dir.name, machines)
        tabs.addTab(self._machines_view, self.tr("Machines"))

        # Networks tab: every network with its type of switch (hubs included)
        self._switches_view = SwitchesView(project_dir.name, self.info.get("switches", []),
                                           debug_project=debug_project, machines=machines,
                                           show_links=(params.link_states_interval > 0
                                                       and told_to_students(self.info)))
        tabs.addTab(self._switches_view, self.tr("Networks"))

        self._questions_view = QuestionsView(self.info.get("questions", []), project_dir.name)
        self._questions_view.set_hints_text(self.info.get(params.info_hints_text_keyword))
        # a hint taken: info.json was written again, read now rather than at the next tick
        self._questions_view.hint_taken.connect(self.refresh)
        tabs.addTab(self._questions_view, self.tr("Questions"))
        tabs.setTabVisible(tabs.indexOf(self._questions_view),
                           bool(self.info.get("questions")))

        self._eval_view = EvaluationView(
            self.info.get("evaluation", []),
            running_lab_name=project_dir.name,
            canonical_lab_name=self.info.get("lab_name", project_dir.name),
            debug_project=debug_project,
        )
        self._eval_view.set_hints(self.info.get("questions", []), self.info.get(params.info_hints_text_keyword))
        tabs.addTab(self._eval_view, self.tr("Evaluation"))

        self._terminals_view = TerminalsView(project_dir.name, self._terminal_devices(),
                                             debug_project=debug_project)
        tabs.addTab(self._terminals_view, self.tr("Terminals"))

        self._apply_config_view = ApplyConfigView(
            self.info.get("user_allowed_states", {}), project_dir.name,
            admin_only_states=self.info.get("admin_only_states", []),
            show_admin_only=debug_project,
        )
        tabs.addTab(self._apply_config_view, self.tr("Apply Configuration"))

        # debug projects, and instructor-mode projects while the "Instructor mode" button is on:
        # tail of the operations log written by `sre state` / `sre eval`
        self._log_view = LogView(project_dir / params.operations_log_name)
        tabs.addTab(self._log_view, self.tr("Log"))

        layout.addWidget(tabs)

        # Edit → Find: the bar under the tabs, and the view it searches while it is open (the
        # Informations or the Questions view, the one whose tab is shown)
        self._find_bar = FindBar()
        layout.addWidget(self._find_bar)
        self._find_view = None
        self._find_bar.query_changed.connect(self._on_find_query)
        self._find_bar.step.connect(self._on_find_step)
        self._find_bar.closed.connect(self.close_find)
        self._info_view.find_changed.connect(self._show_find_status)
        self._questions_view.find_changed.connect(self._show_find_status)
        tabs.currentChanged.connect(self._on_tab_changed)

        self._exam_mode = False
        self._exam_started_at: str | None = None    # as exam.json says it; None until the exam starts
        self._update_eval_visibility()
        self._update_apply_config_visibility()
        self._update_log_visibility()

        self._bg_eval_interval: int = self.info.get("eval_interval_without_exam_mode", 0)
        self._bg_eval_next: datetime | None = None
        self._bg_eval_proc: subprocess.Popen | None = None

    def changeEvent(self, event):
        if event.type() == QEvent.Type.LanguageChange:
            self._tabs.setTabText(self._tabs.indexOf(self._schema_view), self.tr("Schema"))
            if self._full_schema_view is not None:
                self._tabs.setTabText(self._tabs.indexOf(self._full_schema_view), self.tr("Full Schema"))
            self._tabs.setTabText(self._tabs.indexOf(self._info_view), self.tr("Informations"))
            self._tabs.setTabText(self._tabs.indexOf(self._machines_view), self.tr("Machines"))
            self._tabs.setTabText(self._tabs.indexOf(self._switches_view), self.tr("Networks"))
            self._tabs.setTabText(self._tabs.indexOf(self._questions_view), self.tr("Questions"))
            self._tabs.setTabText(self._tabs.indexOf(self._eval_view), self.tr("Evaluation"))
            self._tabs.setTabText(self._tabs.indexOf(self._terminals_view), self.tr("Terminals"))
            self._tabs.setTabText(self._tabs.indexOf(self._apply_config_view), self.tr("Apply Configuration"))
            self._tabs.setTabText(self._tabs.indexOf(self._log_view), self.tr("Log"))
        super().changeEvent(event)

    def _resolve_tt(self, v) -> str:
        return TranslatedText.from_value(v).resolve_priority(self._lang_priority)

    # -- Edit → Find ---------------------------------------------------------------------------

    def _searchable_view(self):
        """The view of the tab shown when Edit → Find searches it, else ``None``."""
        view = self._tabs.currentWidget()
        return view if view is self._info_view or view is self._questions_view else None

    def can_find(self) -> bool:
        """True while the tab shown is one Edit → Find searches: Informations or Questions."""
        return self._searchable_view() is not None

    def open_find(self):
        """Edit → Find: open the find bar on the tab shown, the keyboard in its field; the text
        of the last search, if any, is searched at once.  Nothing on another tab."""
        view = self._searchable_view()
        if view is None:
            return
        self._search_in(view)
        self._find_bar.open()

    def close_find(self):
        """Close the find bar: the highlights go, the keyboard goes back to the tab."""
        was_open = not self._find_bar.isHidden()
        view = self._find_view
        self._search_in(None)
        self._find_bar.hide()
        if was_open and view is not None:
            view.setFocus()

    def _search_in(self, view):
        """Make *view* the one searched (``None``: no view), with the text of the bar."""
        if self._find_view is not None and self._find_view is not view:
            self._find_view.set_find("")
        self._find_view = view
        if view is not None:
            view.set_find(*self._find_bar.query())
            self._show_find_status()

    def _on_find_query(self, needle: str, match_case: bool):
        if self._find_view is not None:
            self._find_view.set_find(needle, match_case)
            self._show_find_status()

    def _on_find_step(self, delta: int):
        if self._find_view is not None:
            self._find_view.find_step(delta)
            self._show_find_status()

    def _show_find_status(self):
        if self._find_view is not None:
            self._find_bar.set_status(*self._find_view.find_status())

    def _on_tab_changed(self, _index: int):
        """The bar follows the user between the two tabs it searches, and closes on any other."""
        if self._find_bar.isHidden():
            return
        view = self._searchable_view()
        if view is None:
            self._search_in(None)
            self._find_bar.hide()
        else:
            self._search_in(view)

    def _schema_kwargs(self) -> dict:
        """Drawing parameters of the Schema views, from info.json."""
        return dict(network_colors=self.info.get("network_colors", {}),
                    network_shapes=self.info.get("network_shapes", {}),
                    show_nat_network=self.info.get("show_nat_network", False),
                    nat_network_name=self.info.get("nat_network_name", ''),
                    nat_network_color=self.info.get("nat_network_color", ''),
                    host_network_exploded=self.info.get("host_network_exploded", False),
                    host_network_edge_relative_length=float(self.info.get("host_network_edge_relative_length", 1.0)),
                    schema_splines=self.info.get("schema_splines", "curved"),
                    schema_overlap=self.info.get("schema_overlap", "prism"),
                    cable_networks=set(self.info.get(params.info_cable_networks_keyword, []) or []))

    def set_word_wrap(self, checked: bool):
        self._info_view.set_word_wrap(checked)
        self._questions_view.set_word_wrap(checked)

    def has_instructor_texts(self) -> bool:
        """True when info.json holds the instructor() texts of the lab: project in instructor
        mode, or debug project.  The main window then shows its "Instructor mode" button."""
        return bool(self.info.get("instructor_mode", False) or self.info.get("debug_project", False))

    def _instructor_shown(self) -> bool:
        """True when this project has instructor texts and the "Instructor mode" button is on."""
        return self._instructor_view and self.has_instructor_texts()

    def set_instructor_view(self, checked: bool):
        self._instructor_view = checked
        self._apply_instructor_view()

    def _apply_instructor_view(self):
        shown = self._instructor_shown()
        self._info_view.set_instructor_view(shown)
        self._questions_view.set_instructor_view(shown)
        # the states a student could not apply: always for a debug project (the button only
        # switches its instructor texts), with the button on for a project in instructor mode
        self._apply_config_view.set_show_admin_only(bool(self.info.get("debug_project", False)) or shown)
        self._update_apply_config_visibility()
        self._update_log_visibility()

    def set_language_priority(self, priority: list):
        self._lang_priority = priority
        self._info_view.update_data(self._resolve_tt(self.info.get("informations", "")))
        self._questions_view.set_language_priority(priority)
        self._apply_config_view.set_language_priority(priority)
        self._eval_view.set_language_priority(priority)

    def schema_export_args(self) -> list[str]:
        return self._schema_view.schema_export_args()

    def render_schema_pdf(self) -> bytes:
        """The PDF of the Schema tab (File → Export Schema to PDF): never the Full Schema of a
        debug project, the hidden machines are left out whatever the view."""
        return self._schema_view.render_pdf()

    def save_answers(self):
        """Force-write answers.json for this project (e.g. on exam start)."""
        self._questions_view.save_answers()

    def _terminal_devices(self) -> list:
        """Devices of the Terminals tab: the machines, then the manageable switches (their
        management console)."""
        return terminal_devices(self.info)

    def _visible_tabs(self) -> list:
        """The tabs shown for this project (``common.visible_tabs``, shared with the web
        front-end): no Evaluation tab before the exam starts, whatever the lab allows during it."""
        return visible_tabs(self.info, exam_mode=self._exam_mode, instructor_shown=self._instructor_shown(),
                            evaluation=False if self._exam_mode and not self._exam_started_at else None)

    def _update_eval_visibility(self):
        self._tabs.setTabVisible(self._tabs.indexOf(self._eval_view), TAB_EVALUATION in self._visible_tabs())

    def _update_apply_config_visibility(self):
        self._tabs.setTabVisible(self._tabs.indexOf(self._apply_config_view),
                                 TAB_APPLY_CONFIG in self._visible_tabs())

    def _update_log_visibility(self):
        self._tabs.setTabVisible(self._tabs.indexOf(self._log_view), TAB_LOG in self._visible_tabs())

    def _update_exam_self_evals(self):
        """Tell the Evaluation tab how many self-evaluations the exam leaves: the number the lab
        allows, and the one `sre eval` left in the project (there too after a restart of the GUI).
        Only what is shown: `sre eval` decides."""
        count = None
        if self._exam_mode and self._exam_started_at:
            maximum = exam_self_evals.allowed_number(self.info.get(params.max_self_grades_in_exam_attribute))
            used = exam_self_evals.read_used(str(self.project_dir / params.exam_self_evals_name),
                                             self._exam_started_at) if maximum else 0
            count = exam_self_evals.count(maximum, used)
        self._eval_view.set_exam_self_evals(count)

    def set_exam_mode(self, active: bool, started_at: str | None = None):
        """Called every second: *active* during an exam, *started_at* once it has started (the
        value of exam.json)."""
        self._exam_mode = active
        self._exam_started_at = started_at if active else None
        if active:
            self._bg_eval_next = None
            self._bg_eval_proc = None
        self._update_exam_self_evals()
        self._update_eval_visibility()
        self._update_apply_config_visibility()
        self._update_log_visibility()

    def tick_bg_eval(self):
        """Called every second when not in exam mode. Fires a background eval if due."""
        if self._exam_mode or self._bg_eval_interval <= 0:
            return
        now = datetime.now()
        if self._bg_eval_next is None:
            self._bg_eval_next = now + timedelta(seconds=self._bg_eval_interval)
            return
        if now < self._bg_eval_next:
            return
        if self._bg_eval_proc is not None and self._bg_eval_proc.poll() is None:
            return
        cmd = [params.sre_wrapper, "eval", self.project_dir.name]
        util.log_wrapper_cmd(cmd)
        self._bg_eval_proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._bg_eval_next = now + timedelta(seconds=self._bg_eval_interval)

    def kill_terminals(self):
        self._machines_view.kill_terminals()
        self._switches_view.kill_terminals()
        self._switches_view.stop_links()
        self._terminals_view.kill_terminals()

    def active_terminal(self):
        if self._tabs.currentWidget() is self._terminals_view:
            return self._terminals_view.active_terminal()
        return None

    def _signature_of_info(self) -> tuple | None:
        """What tells an info.json from the next one, None without the file.  Not the date alone: two
        files written within a tick of the clock (4 ms) have the same; `sre` writes a new file each time."""
        try:
            st = (self.project_dir / params.info_json_name).stat()
        except OSError:
            return None
        return st.st_ino, st.st_mtime_ns, st.st_size

    def refresh(self) -> bool:
        """Reload from info.json if it changed. Returns True if an update occurred."""
        # Consume cheat.json on every tick regardless of info.json state
        try:
            cheat = consume_cheat_file(params.cheat_filename(self.project_dir.name))
            if cheat is not None:
                self._questions_view.apply_cheat(cheat)
        except Exception:
            pass

        # The answers another program wrote (the web agent, for the browser of the same student
        # or of an instructor helping) are shown within a second
        try:
            self._questions_view.reload_if_changed()
        except Exception:
            pass

        # Tail the operations log of a debug or instructor-mode project on every tick (the file
        # grows while a state or an evaluation runs, independently of info.json)
        if self.info.get("debug_project", False) or self.info.get("instructor_mode", False):
            self._log_view.refresh()

        signature = self._signature_of_info()
        if signature == self._info_signature:
            return False
        self._info_signature = signature
        try:
            self.info = load_info(self.project_dir)
        except Exception:
            return False
        machines = self.info.get("machines", [])
        self._schema_view.update_data(machines, **self._schema_kwargs())
        if self._full_schema_view is not None:
            self._full_schema_view.update_data(machines, **self._schema_kwargs())
        self._info_view.update_data(self._resolve_tt(self.info.get("informations", "")))
        self._machines_view.update_data(machines)
        self._switches_view.update_data(self.info.get("switches", []), machines)
        questions = self.info.get("questions", [])
        hints_text = self.info.get(params.info_hints_text_keyword)
        self._questions_view.set_hints_text(hints_text)
        self._questions_view.update_data(questions)
        self._eval_view.set_hints(questions, hints_text)
        self._tabs.setTabVisible(self._tabs.indexOf(self._questions_view), bool(questions))
        self._terminals_view.update_data(self._terminal_devices())
        self._apply_config_view.update_data(self.info.get("user_allowed_states", {}),
                                            admin_only_states=self.info.get("admin_only_states", []))
        self._update_eval_visibility()
        self._apply_instructor_view()
        new_interval = self.info.get("eval_interval_without_exam_mode", 0)
        if new_interval != self._bg_eval_interval:
            self._bg_eval_interval = new_interval
            self._bg_eval_next = None
        return True
