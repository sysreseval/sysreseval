"""The running projects of the host, as the agent sees them.

Like the Qt GUI (``MainWindow._scan_projects``, ``ProjectWidget.refresh``), the agent polls the
projects directory every second: a new directory holding ``info.json`` is a project, a vanished
one is gone, a newer ``info.json`` is reloaded, ``answers/cheat.json`` is consumed and
``operations.log`` is tailed.  The subscribers of a project (the event WebSockets of the open
browser pages) are told through :meth:`Registry.broadcast`; the other per-tick jobs (the answers
store, the schedulers) register themselves as tick hooks.

Polling first: one ``scandir`` and three ``stat`` per project per second cost nothing, and the
one-second latency is the one the Qt GUI has today.  The mechanism is hidden behind this class so
that inotify can replace it later.

The projects directory belongs to the ``sre`` account and the agent is root: every file of a
project is reached through ``projectfiles.py`` (:attr:`Project.files`), never by its path.  The
state files of the agent itself are elsewhere, in a directory only root changes
(``SRE/agent_state.py``), and are read and written by their names.
"""
import asyncio
import codecs
import contextlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Awaitable, Callable

from SRE import exam_self_evals, params
from SRE.origin import engine_of_record, origin_of_record
from SRE.utils import canonical_lab_name

from .access import AccessError, device_shown, engine_of_info, told_of_evaluation
from .exam import load_exam, view as exam_view, is_over as exam_is_over, start_epoch
from .projectfiles import ProjectFiles, project_names, AUTO_EVAL_LOG_LIMIT, INFO_LIMIT, ORIGIN_LIMIT
from ..config import MAX_DISPLAY
from ..identity import Identity

log = logging.getLogger('sreweb.agent')

#: Events pushed to the subscribers of a project.
EVENT_INFO = 'info'
EVENT_ANSWERS = 'answers'
EVENT_LOG = 'log'
EVENT_REMOVED = 'removed'
EVENT_TERMINALS = 'terminals'
EVENT_EVALUATED = 'evaluated'   # a new archived evaluation (periodic, the student's, an instructor's)
EVENT_EXAM = 'exam'             # the exam of the project ended, was changed or removed (``exam.py``)
#: A self-evaluation one of the students of a shared project ran, pushed to the pages of the
#: others (the owner, the participants) with its table.
EVENT_SELF_EVALUATION = 'self_evaluation'
#: The evaluation started from a page (``POST eval``) that runs on the project, as the
#: subscriber is told (``Project.evaluation_for``): ``{'evaluation': {'elapsed': <seconds>,
#: 'by': {'login', 'fullname'}}}`` when it starts, ``{'evaluation': None}`` when it is over.
EVENT_EVALUATION_RUNNING = 'evaluation_running'

LOG_CHUNK = 1 << 18          # bytes of operations.log read per tick at most
STATE_WRITE_INTERVAL = 60.0  # seconds between two writes of the state file of a project
STATE_FILE_MODE = 0o600      # a state file holds the cookie of the display of its project
_HEX = re.compile(r'[0-9A-Fa-f]+')


@dataclass
class Subscriber:
    send: Callable[[dict], Awaitable[None]]
    identity: Identity


def interval_seconds(value) -> int:
    """An evaluation interval of ``info.json`` (``eval_interval_without_exam_mode``) or of an
    exam as whole seconds: 0 (no periodic evaluation) for ``nan``, ``±Infinity`` (a lab's
    ``= inf`` made ``int()`` raise ``OverflowError`` from the registry hooks and abort every
    tick), a negative value or anything that is not a number."""
    try:
        interval = float(value or 0)
    except (TypeError, ValueError):
        return 0
    if interval != interval or interval in (float('inf'), float('-inf')) or interval <= 0:
        return 0
    return int(interval)


@dataclass(frozen=True, eq=False)
class RunningEvaluation:
    """An evaluation started from a page (``POST eval``), while it runs: who started it,
    whether it is an instructor's evaluation of somebody else's project (*privileged*) and
    when, on the monotonic clock.  Compared by identity: the end of an evaluation clears its
    own record only."""
    by: Identity
    privileged: bool
    started: float = field(default_factory=time.monotonic)

    def to_json(self) -> dict:
        """What a page is told.  The seconds it has run for, not a date: the page counts from
        its own clock, which may differ from the clock of this host."""
        return {'elapsed': round(max(0.0, time.monotonic() - self.started), 3),
                'by': {'login': self.by.login, 'fullname': self.by.fullname}}


@dataclass
class Project:
    rln: str
    path: Path
    owner: str
    lab_name: str
    started: str
    info: dict
    info_mtime: float
    debug: bool = False
    instructor: bool = False
    #: The container engine that runs the project, as its origin file records it (``''``: a
    #: project older than the record).  The usage of the project is counted in the cost of its
    #: lab with that engine (``usage.py``), and the rows of ``GET /v1/projects?all=1`` carry it
    #: (instructors only: the Engine column of the Watch page); a student is never told.
    engine: str = ''
    #: Where the project was started from, as its origin file records it: ``params.origin_local``
    #: (the Qt GUI through ``sre-wrapper``, or ``sre`` run by root), ``params.origin_web`` (an
    #: agent), ``''`` without a file that says (a project older than the record).  Read by
    #: ``locallogout.py`` alone: ``managed`` is what the agent goes by everywhere else.
    origin: str = ''
    #: The lab file the project really runs, symlinks resolved, in the form of ``lab_name``
    #: (``SRE.utils.canonical_lab_name``): what the summaries of the Watch page group by, so
    #: that a lab and a course directory's link to it are one lab.
    canonical_lab: str = ''
    log_offset: int = 0
    log_decoder: codecs.IncrementalDecoder = field(default_factory=lambda: codecs.getincrementaldecoder('utf-8')('replace'))
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    answers_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    #: One ``sre hint`` at a time on the project (not :attr:`lock`: a hint is taken while an
    #: evaluation runs).
    hints_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    last_activity: float = field(default_factory=time.monotonic)
    #: The wall-clock time of the last action of the owner on the project (:meth:`acted`), kept
    #: in the state file; ``None``: none seen.  Not the idle clock above, which every open page
    #: resets, an instructor's and a spectator's included: the Last action column of the Watch page.
    last_action_at: float | None = None
    #: Whether the owner is an instructor, as the role of their identity said when the agent
    #: created the project or at their last request on it (kept in the state file); ``None``:
    #: not known (a project of an agent older than the key the owner has not opened since).
    #: ``sre-web-tool close-inactive-labs`` keeps the instructors' projects unless asked.
    owner_instructor: bool | None = None
    idle_timeout: float | None = None       # seconds, None: the default of the agent, 0: never
    next_eval_at: float | None = None
    #: The evaluation started from a page that runs (``Agent.eval_post``), ``None`` otherwise:
    #: in memory only.  The periodic evaluations and the one of a close are not there.
    evaluation: RunningEvaluation | None = None
    closing: bool = False
    #: Created by this agent (a state file exists): the schedulers act on managed projects only;
    #: a project started by the Qt GUI on the same host is listed to its owner, nothing more.
    managed: bool = False
    created_at: float = field(default_factory=time.time)
    subscribers: list = field(default_factory=list)
    #: The live terminal sessions (``terminals.TerminalSession``) by session id; a session is
    #: shared by every browser attached to it (the owner's, the instructors who joined).
    terminals: dict = field(default_factory=dict)
    _terminals_push_pending: bool = False
    #: The virtual X desktop of the project ({'number', 'cookie'}, kept in the state file: the
    #: containers were started with them), and the open display WebSockets (``display.py``).
    display: dict | None = None
    display_clients: list = field(default_factory=list)
    #: ``(inode, mtime, size)`` of ``answers/answers.json`` as the agent last wrote or saw it
    #: (``AnswersStore``): a change is the write of another program, the Qt GUI of the student.
    answers_sig: tuple | None = None
    #: The last warning about ``answers/cheat.json`` (``AnswersStore._warn_cheat``): logged once
    #: until it changes, since the tick hook runs every second; ``''`` once the file is consumed.
    cheat_warning: str = ''
    #: The exam of the project as the portal told it (``exam.py``; kept in the state file): the
    #: project then behaves like one of the Qt GUI in exam mode; ``exam_ending`` while the end
    #: runs, ``exam_retry_at`` (monotonic) when the final evaluation failed and waits.
    exam: dict | None = None
    exam_ending: bool = False
    exam_retry_at: float | None = None
    _state_written: float = 0.0
    #: ``(mtime_ns, size)`` of ``.private/auto_eval.log`` when it was last read, its text and the
    #: count of its lines (:meth:`self_eval_count`): the file is read again only when it changed.
    _self_eval_sig: tuple | None = None
    _self_eval_log: str = ''
    _self_eval_count: int = 0

    @property
    def holds_instructor_texts(self) -> bool:
        return self.debug or self.instructor

    @property
    def exam_over(self) -> bool:
        return exam_is_over(self.exam)

    @property
    def exam_running(self) -> bool:
        """An exam project whose exam has not ended (its clock started or not)."""
        return self.exam is not None and not self.exam_over

    # the files of the project, from its own path (not from params.sre_projects_dir: the agent may
    # watch another directory, as the tests do).  The paths below are for a message, and for the
    # `sre` commands the agent runs: the agent itself reads and writes through `files`.
    @property
    def files(self) -> ProjectFiles:
        """The files of the project as root reaches them: by descriptors, no link followed."""
        return ProjectFiles(str(self.path.parent), self.path.name)

    @property
    def private_dir(self) -> Path:
        return self.path / params.private_dir_name

    @property
    def answers_path(self) -> Path:
        return self.path / params.answer_dir_name / params.answer_file_name

    @property
    def cheat_path(self) -> Path:
        return self.path / params.answer_dir_name / params.cheat_file_name

    @property
    def log_path(self) -> Path:
        return self.path / params.operations_log_name

    @property
    def auto_eval_log_path(self) -> Path:
        return self.private_dir / params.auto_eval_log_name

    def self_eval_count(self) -> int:
        """The number of self-evaluations the student has run on the project: the lines of
        ``.private/auto_eval.log``, one per ``sre --user eval --auto-eval`` (the rule of
        ``SRE.command.eval._read_auto_eval_count``, not imported here: that module loads Kathara);
        the periodic and the instructors' evaluations add none.  Live, unlike the
        ``auto_eval_count`` of an archive, the count *before* that evaluation.  One ``stat`` per
        call, the lines counted again only when the file changed; 0 without the file (and for
        one that is not a regular file, or beyond ``AUTO_EVAL_LOG_LIMIT``)."""
        with contextlib.suppress(OSError):
            self._read_self_evals()
        return self._self_eval_count

    def _read_self_evals(self):
        """The log of the self-evaluations as it is now; ``OSError`` (``FileNotFoundError``:
        none was run) when it cannot be read, and nothing is counted then."""
        files, name = self.files, (params.private_dir_name, params.auto_eval_log_name)
        try:
            st = files.stat(*name)
            if (st.st_mtime_ns, st.st_size) != self._self_eval_sig:
                content, st = files.read(*name, limit=AUTO_EVAL_LOG_LIMIT)
                self._self_eval_count = len(content.splitlines())
                self._self_eval_log = content.decode('utf-8', 'replace')
                self._self_eval_sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            self._self_eval_sig = None
            self._self_eval_log = ''
            self._self_eval_count = 0
            raise

    def exam_self_evals(self) -> dict | None:
        """The self-evaluations of the owner of an exam project, ``{max, used, left}``: what the
        lab allows during an exam (``max_self_grades_in_exam``) and those run since the clock of
        the student started (the rule of ``sre eval`` for an exam of the host,
        ``SRE.exam_self_evals``).  ``None`` for a plain project and for a lab that allows none.
        None is left when the log is there and cannot be read."""
        maximum = exam_self_evals.allowed_number((self.info or {}).get(params.max_self_grades_in_exam_attribute))
        if self.exam is None or maximum == 0:
            return None
        started = start_epoch(self.exam)
        used = 0
        if started is not None:
            try:
                self._read_self_evals()
                used = exam_self_evals.used_since(self._self_eval_log, started)
            except FileNotFoundError:
                pass
            except OSError:
                used = maximum
        return exam_self_evals.count(maximum, used)

    def read_markers(self):
        files, private = self.files, params.private_dir_name
        self.debug = files.is_file(private, params.debug_project_marker_name)
        self.instructor = files.is_file(private, params.instructor_mode_marker_name)
        try:
            record, _ = files.read_json(private, params.origin_json_name, limit=ORIGIN_LIMIT)
        except (OSError, ValueError):
            record = None
        self.engine = engine_of_record(record) or ''
        self.origin = origin_of_record(record) or ''

    def terminal_count(self) -> int:
        """The live sessions (a browser joining a session opens no new one)."""
        return len(self.terminals)

    def active_terminal_count(self) -> int:
        """The sessions a browser is typing in: a lingering one (its last browser left, the agent
        keeps it for a while) does not keep the project from its idle close."""
        return sum(1 for t in self.terminals.values() if not getattr(t, 'lingering', False))

    def terminals_on(self, device: str) -> int:
        return sum(1 for t in self.terminals.values() if getattr(t, 'device', None) == device)

    def terminal_list(self, identity: Identity) -> list:
        """The live sessions as the browser of *identity* may list them: the private ones (an
        instructor's, hidden from the student) only to instructors, and to a student watching a
        presentation only those on a device they are shown (never a hidden machine of a debug
        project); oldest first."""
        sessions = [t for t in self.terminals.values() if not getattr(t, 'closing', False)
                    and (not getattr(t, 'private', False) or identity.is_instructor)]
        if identity.spectator:
            sessions = [t for t in sessions if device_shown(self.info or {}, getattr(t, 'device', None), identity)]
        return [t.to_dict() for t in sorted(sessions, key=lambda t: getattr(t, 'created_at', 0.0))]

    def evaluation_for(self, identity: Identity) -> dict | None:
        """The evaluation started from a page that runs, as *identity* is told
        (``RunningEvaluation.to_json``); ``None``: none runs, or one they are not told of
        (``access.told_of_evaluation``: an instructor's evaluation of a student's project)."""
        running = self.evaluation
        if running is None or not told_of_evaluation(identity, privileged=running.privileged):
            return None
        return running.to_json()

    def touch(self):
        self.last_activity = time.monotonic()

    def idle_seconds(self) -> float:
        return time.monotonic() - self.last_activity

    def acted(self, ago: float = 0.0):
        """The owner did something on the project *ago* seconds ago (typed in a terminal,
        answered a question, ran an evaluation or a state, or a key, a click or a scroll their
        page reports): the newest action is kept."""
        at = time.time() - max(0.0, ago)
        if self.last_action_at is None or at > self.last_action_at:
            self.last_action_at = at

    def last_action(self) -> dict | None:
        """The last action of the owner for the Watch page: its age in whole seconds, computed
        here like the age of the last evaluation (the clock of the browser is not trusted), and
        its time; ``None`` when none was seen (a project used from the Qt GUI only)."""
        if self.last_action_at is None:
            return None
        at = datetime.fromtimestamp(self.last_action_at, timezone.utc).astimezone()
        return {'age_s': max(0, int(time.time() - self.last_action_at)), 'at': at.isoformat(timespec='seconds')}

    def inactive_seconds(self) -> int:
        """Whole seconds since the last action of the owner (:meth:`acted`), or since the
        project was created when none was seen: what ``sre-web-tool close-inactive-labs``
        compares with its time.  Not the idle clock, which an open page resets."""
        since = self.last_action_at if self.last_action_at is not None else self.created_at
        return max(0, int(time.time() - since))

    def owner_is_instructor(self) -> bool | None:
        """:attr:`owner_instructor`, ``True`` for a debug or an instructor-mode project
        whatever it says (only an instructor starts one)."""
        return True if self.debug or self.instructor else self.owner_instructor

    def note_owner_role(self, identity) -> bool:
        """The role of *identity*, when it is the owner's own (neither a spectator, relayed
        under the presenter's identity, nor a participant), kept as :attr:`owner_instructor`;
        whether it changed."""
        if identity.login != self.owner or identity.spectator or identity.participant:
            return False
        role = bool(identity.is_instructor)
        if self.owner_instructor is role:
            return False
        self.owner_instructor = role
        return True

    def to_dict(self) -> dict:
        return {
            'running_lab_name': self.rln,
            'lab_name': self.lab_name,
            'canonical_lab': self.canonical_lab or self.lab_name,
            'owner': self.owner,
            'started_at': self.started,
            'title': self.info.get('title', ''),
            'debug_project': bool(self.info.get('debug_project', False)),
            'instructor_mode': bool(self.info.get('instructor_mode', False)),
            # what info.json says: the engine of a debug project, '' for every other project
            'container_engine': engine_of_info(self.info),
            'info_mtime': self.info_mtime,
            'terminals': self.terminal_count(),
            'managed': self.managed,
            'eval_interval': interval_seconds(self.info.get('eval_interval_without_exam_mode', 0)),
            'exam': exam_view(self.exam),
        }


TickHook = Callable[[Project], Awaitable[None]]


class Registry:
    def __init__(self, projects_dir: str, *, poll_interval: float = 1.0, state_dir: str = ''):
        self.projects_dir = Path(projects_dir)
        self.poll_interval = poll_interval
        self.state_dir = Path(state_dir) if state_dir else None
        self.projects: dict[str, Project] = {}
        self.tick_hooks: list[TickHook] = []
        self.on_added: list[Callable[[Project], None]] = []
        self.on_info_changed: list[Callable[[Project], None]] = []
        #: Called when a project created by this agent is adopted (:meth:`adopt`): the tick has
        #: usually found its directory before ``sre start`` ended, as a project of somebody else.
        self.on_managed: list[Callable[[Project], None]] = []
        #: Awaited for every project whose directory vanished, and for every project at stop().
        self.on_removed: list[Callable[[Project], Awaitable[None]]] = []
        #: Builds the ``info`` event of a subscriber (set by the app: the sanitised view).
        self.info_event: Callable[[Project, Identity], dict] | None = None
        #: Whether a subscriber may read the operations log of a project (set by the app: debug
        #: projects, and the instructor view of an instructor-mode project); everybody without it.
        self.log_allowed: Callable[[Project, Identity], bool] | None = None
        self._task: asyncio.Task | None = None
        #: what was last said of a scan that failed and of each directory that is no project
        #: (the scan runs every second: each is said once, until it changes)
        self._scan_problem = ''
        self._ignored: dict[str, str] = {}

    # -- lookup ---------------------------------------------------------------------------------

    def get(self, rln: str) -> Project | None:
        return self.projects.get(rln)

    def require(self, rln: str) -> Project:
        project = self.projects.get(rln)
        if project is None or project.closing:
            raise AccessError(404, "unknown project")
        return project

    def visible_to(self, identity: Identity, *, all_projects: bool = False) -> list:
        """The projects a user lists: their own; every one of the host with *all_projects* (the
        Watch page of the instructors: the caller checks the role)."""
        projects = [p for p in self.projects.values() if not p.closing]
        if all_projects:
            return projects
        return [p for p in projects if p.owner == identity.login]

    def count(self) -> int:
        return len(self.projects)

    # -- scanning -------------------------------------------------------------------------------

    def _load_state(self, project: Project):
        if self.state_dir is None:
            return
        try:
            with open(self.state_dir / f"{project.rln}.json", encoding='utf-8') as f:
                state = json.load(f)
        except (OSError, ValueError):
            return
        if isinstance(state, dict):
            project.managed = True
            idle = state.get('idle_timeout')
            project.idle_timeout = float(idle) if isinstance(idle, (int, float)) else None
            # the idle clock of the previous agent, kept across restarts
            last = state.get('last_activity_at')
            if isinstance(last, (int, float)):
                project.last_activity = time.monotonic() - max(0.0, time.time() - last)
            # the last action of the owner (a time of this host's clock, never in the future)
            acted = state.get('last_action_at')
            if isinstance(acted, (int, float)) and not isinstance(acted, bool) and 0 < acted <= time.time():
                project.last_action_at = float(acted)
            created = state.get('created_at')
            if isinstance(created, (int, float)):
                project.created_at = created
            role = state.get('owner_instructor')
            if isinstance(role, bool):
                project.owner_instructor = role
            display = state.get('display')
            if (isinstance(display, dict) and isinstance(display.get('number'), int)
                    and not isinstance(display.get('number'), bool) and 0 <= display['number'] <= MAX_DISPLAY
                    and isinstance(display.get('cookie'), str) and _HEX.fullmatch(display['cookie'])):
                project.display = {'number': display['number'], 'cookie': display['cookie']}
            if state.get('exam') is not None:
                project.exam = load_exam(state['exam'])
                if project.exam is None:
                    log.warning("the state file of %s holds an unusable exam, ignored", project.rln)

    def write_state(self, project: Project, force: bool = False):
        """The state file of a managed project (idle clock, last action of the owner, idle
        timeout, the exam), at most once a minute."""
        if self.state_dir is None or not project.managed:
            return
        now = time.monotonic()
        if not force and now - project._state_written < STATE_WRITE_INTERVAL:
            return
        project._state_written = now
        state = {'idle_timeout': project.idle_timeout, 'created_at': project.created_at,
                 'last_activity_at': time.time() - project.idle_seconds(), 'owner': project.owner}
        if project.last_action_at is not None:
            state['last_action_at'] = project.last_action_at
        if project.owner_instructor is not None:
            state['owner_instructor'] = project.owner_instructor
        if project.display:
            state['display'] = dict(project.display)
        if project.exam is not None:
            state['exam'] = dict(project.exam)
        try:
            self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            tmp = self.state_dir / f".{project.rln}.json.tmp"
            # (the agent's alone whatever the mode of the directory, which a site may have made)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, STATE_FILE_MODE)
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                os.fchmod(f.fileno(), STATE_FILE_MODE)
                f.write(json.dumps(state))
            os.replace(tmp, self.state_dir / f"{project.rln}.json")
        except OSError as e:
            log.warning("cannot write the state of %s: %s", project.rln, e)

    def _remove_state(self, rln: str):
        if self.state_dir is not None:
            with contextlib.suppress(OSError):
                os.unlink(self.state_dir / f"{rln}.json")

    def _new_project(self, rln: str) -> Project | None:
        """The project of the directory *rln*; ``None`` (said once) when it cannot be read as
        one, whatever is wrong with it: the other projects of the host are not its business."""
        path = self.projects_dir / rln
        try:
            info, st = ProjectFiles(str(self.projects_dir), rln).read_json(params.info_json_name, limit=INFO_LIMIT)
            if not isinstance(info, dict):
                raise ValueError(f"{params.info_json_name} is not an object")
            owner = params.get_username_from_running_lab_name(rln)
            started = rln.split('@@@', 1)[0]
            # lab_name: the lab as the student picked it (info.json, else the directory name, both
            # in the @ form); canonical_lab: the file it really is, symlinks resolved (the same
            # whatever the path leading to one lab)
            lab_name = info.get('lab_name')
            if not isinstance(lab_name, str) or not lab_name:
                lab_name = params.get_lab_name_from_running_lab_name(rln)
            project = Project(rln=rln, path=path, owner=owner, lab_name=lab_name,
                              canonical_lab=canonical_lab_name(lab_name), started=started, info=info,
                              info_mtime=st.st_mtime)
            project.read_markers()
        except Exception as e:      # the directory is the account's: nothing in it may stop the scan
            message = f"{type(e).__name__}: {e}"
            if self._ignored.get(rln) != message:
                self._ignored[rln] = message
                log.warning("ignoring %s: %s", path, message)
            return None
        self._ignored.pop(rln, None)
        self._load_state(project)
        return project

    def scan_once(self) -> tuple[list, list]:
        """Discover new project directories and forget the vanished ones: ``(added, removed)``.

        Only a projects directory that is not there means that there is no project.  One that
        could not be listed tells nothing: every project stays as it was (a project forgotten
        loses its state file, and with it its exam and its idle clock)."""
        try:
            names = project_names(str(self.projects_dir))
        except FileNotFoundError:
            names = []
        except OSError as e:
            message = f"{type(e).__name__}: {e}"
            if message != self._scan_problem:
                self._scan_problem = message
                log.warning("cannot list the projects of %s: %s", self.projects_dir, message)
            return [], []
        self._scan_problem = ''
        for rln in [rln for rln in self._ignored if rln not in names]:
            del self._ignored[rln]
        added, removed = [], []
        for rln in list(self.projects):
            if rln not in names:
                removed.append(self.projects.pop(rln))
        for rln in names:
            if rln not in self.projects:
                project = self._new_project(rln)
                if project is not None:
                    self.projects[rln] = project
                    added.append(project)
        return added, removed

    def refresh_info(self, project: Project) -> bool:
        """Reload ``info.json`` when its mtime changed (``sre eval`` rewrites it when the lab
        file is newer); a transient unreadable file is retried at the next tick."""
        files = project.files
        try:
            if files.stat(params.info_json_name).st_mtime == project.info_mtime:
                return False
            info, st = files.read_json(params.info_json_name, limit=INFO_LIMIT)
        except (OSError, ValueError):
            return False
        if not isinstance(info, dict):
            return False
        project.info = info
        project.info_mtime = st.st_mtime
        project.read_markers()
        return True

    async def reload_info(self, project: Project) -> bool:
        """:meth:`refresh_info`, and for an ``info.json`` that changed what follows from it: the
        ``on_info_changed`` hooks and the ``info`` event of the open pages.  At each tick, and
        right after a command of the agent that writes the file (a hint taken), so that the
        pages are told without waiting for the tick."""
        if not self.refresh_info(project):
            return False
        for cb in self.on_info_changed:
            cb(project)
        if self.info_event is not None:
            await self.broadcast(project, lambda identity, p=project: self.info_event(p, identity))
        return True

    def read_log(self, project: Project) -> tuple[str, bool]:
        """What ``operations.log`` gained since the last tick: ``(text, reset)``, *reset* when
        the file shrank (the tail starts again from the beginning).  Its text goes to browsers
        as it is: nothing of a file that has another name (``ProjectFiles.open``)."""
        reset, data = False, b''
        try:
            with project.files.open(params.operations_log_name, single_name=True) as (f, st):
                if st.st_size < project.log_offset:
                    project.log_offset = 0
                    project.log_decoder.reset()
                    reset = True
                if st.st_size > project.log_offset:
                    f.seek(project.log_offset)
                    data = f.read(LOG_CHUNK)
        except OSError:
            return '', reset
        if not data:
            return '', reset
        project.log_offset += len(data)
        return project.log_decoder.decode(data), reset

    # -- subscribers ----------------------------------------------------------------------------

    def subscribe(self, project: Project, send, identity: Identity) -> Subscriber:
        sub = Subscriber(send, identity)
        project.subscribers.append(sub)
        return sub

    def unsubscribe(self, project: Project, sub: Subscriber):
        with contextlib.suppress(ValueError):
            project.subscribers.remove(sub)

    async def broadcast(self, project: Project, event, *, only: Callable[[Identity], bool] | None = None):
        """Send an event to every subscriber (those *only* accepts, when given): a dict, or a
        callable of the subscriber's identity giving the dict (the ``info`` event differs by role)."""
        for sub in list(project.subscribers):
            if only is not None and not only(sub.identity):
                continue
            try:
                payload = event(sub.identity) if callable(event) else event
                await sub.send(payload)
            except Exception as e:   # a dead socket must not stop the others
                log.debug("subscriber of %s dropped: %s", project.rln, e)
                self.unsubscribe(project, sub)

    # -- the loop -------------------------------------------------------------------------------

    async def adopt(self, rln: str) -> Project | None:
        """Take a project just created by this agent (``sre start`` / ``sre restore``) into
        account at once, without waiting for the next tick: it becomes managed.  The tick has
        usually found its directory already (``info.json`` is written long before ``sre start``
        ends), as a project of somebody else: the ``on_managed`` hooks then plan what the
        ``on_added`` ones could not (the periodic evaluation)."""
        added, removed = self.scan_once()
        await self._apply_scan(added, removed)
        project = self.projects.get(rln)
        if project is not None:
            project.managed = True
            self.write_state(project, force=True)
            log.info("project adopted: %s", rln)
            for cb in self.on_managed:
                cb(project)
        return project

    async def _apply_scan(self, added, removed):
        for project in removed:
            log.info("project gone: %s", project.rln)
            self._remove_state(project.rln)
            await self._close_terminals(project)
            await self._run_removed_hooks(project)
            await self.broadcast(project, {'t': EVENT_REMOVED})
            project.subscribers.clear()
        for project in added:
            log.info("project found: %s%s", project.rln, "" if project.managed else " (not managed by this agent)")
            for cb in self.on_added:
                cb(project)

    async def tick(self):
        added, removed = self.scan_once()
        await self._apply_scan(added, removed)
        for project in list(self.projects.values()):
            await self.reload_info(project)
            if project.holds_instructor_texts and project.subscribers:
                allowed = (lambda identity: True) if self.log_allowed is None \
                    else (lambda identity, p=project: self.log_allowed(p, identity))
                if any(allowed(sub.identity) for sub in project.subscribers):
                    text, reset = self.read_log(project)
                    if text or reset:
                        await self.broadcast(project, {'t': EVENT_LOG, 'data': text, 'reset': reset}, only=allowed)
            for hook in self.tick_hooks:
                try:
                    await hook(project)
                except Exception:
                    log.exception("tick hook failed on %s", project.rln)
            self.write_state(project)

    async def run(self):
        while True:
            try:
                await self.tick()
            except Exception:
                log.exception("registry tick failed")
            await asyncio.sleep(self.poll_interval)

    def start(self):
        self._task = asyncio.ensure_future(self.run())

    async def stop(self):
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
        for project in list(self.projects.values()):
            await self._close_terminals(project)
            await self._run_removed_hooks(project)

    async def _run_removed_hooks(self, project: Project):
        for hook in self.on_removed:
            try:
                await hook(project)
            except Exception:
                log.exception("removal hook failed on %s", project.rln)

    @staticmethod
    async def _close_terminals(project: Project):
        sessions = list(project.terminals.values())
        project.terminals.clear()
        for session in sessions:
            with contextlib.suppress(Exception):
                await session.close()
