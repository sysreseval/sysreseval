"""The HTTP API of the agent (``/v1/...``), called by the portal only.

Every request carries the bearer token of the agent and the ``X-SRE-*`` identity headers of the
web user (``sreweb.identity``); the handlers check the access rules (``access.py``) and drive
``sre`` through the runner, the registry, the answers store and the schedulers.  Long
operations stream: ``start`` answers NDJSON (one JSON object per line, the events of
``SRE/progress.py`` then a final ``result`` line), the events and the terminals are WebSockets,
like the virtual X desktop of a project (``display.py``: raw RFB bytes for noVNC).  The schema
PDF is rendered here by graphviz (``schema.pdf``, no ``sre`` call).  Save, restore and the
Kathara export are not offered on the web.
"""
import asyncio
import contextlib
import hmac
import json
import logging
import os
import platform
import secrets
import shlex
import socket
import subprocess
import time
from datetime import datetime, timedelta

from aiohttp import web, WSMsgType, WSCloseCode

from SRE import params
from SRE import common
from SRE import hints as hints_log
from SRE import web_updates
from SRE.archive_summary import (error_entries, exo_grade_list, lab_elements, archive_record, archives_after,
                                 read_archive, scan_archive_dirs, lab_name_of_rln, archives_written_since)
from SRE.common import TranslatedText
from SRE.engine import missing_on_this_host
from SRE.evaluation_table import build_evaluation_rows, header_labels, hint_columns, rows_to_json
from SRE.form_spec import parse_form_description, chunks_to_json
from SRE.exam_self_evals import KEY_LEFT
from SRE.instructor_text import markdown_to_html
from SRE.utils import canonical_lab_name

from . import access, hinttransfer, hostexam, localgui, occupancy, reports
from .access import AccessError
from .answers import AnswersStore
from .display import DisplayManager, DisplayError, WS_DISPLAY_FAILED, WS_DISPLAY_GONE
from .exam import (parse_exam, check_flavor_preset, view as exam_view, end_epoch, is_over as exam_is_over,
                   is_recorded as exam_is_recorded, check_self_eval, KEY_ID as EXAM_KEY_ID, KEY_ENDED_AT,
                   KEY_FINAL_EVAL_AT, SKEW_WARNING)
from .links import LinkWatcher, links_frame
from .localdrain import LocalDrain
from .network import NetworkCheck
from .locallogout import LocalLogout, Presence
from .preload import Preloader, Pruner
from .projectfiles import EVAL_LOCK_LIMIT, LOG_ANSWER_LIMIT, DATA_LIMIT, parse_json
from .recorder import SessionRecorder
from .registry import (Registry, Project, RunningEvaluation, EVENT_INFO, EVENT_TERMINALS, EVENT_EVALUATED,
                       EVENT_EXAM, EVENT_SELF_EVALUATION, EVENT_EVALUATION_RUNNING)
from .results import ArchiveIndex
from .rfb_filter import RfbInputFilter, RfbProtocolError
from .saves import SaveStore, SaveRefused, sweep_tmp_dir
from .runner import (SreRunner, CommandError, CommandTimeout, FlavorFormNeeded, FlavorError, HostFull, build_argv,
                     sre_args, RESULT_CREATED, RESULT_FLAVOR_FORM, RESULT_FLAVOR_ERROR, RESULT_ERROR,
                     RESULT_FULL, FULL_RETRY_AFTER,
                     build_env, PHASE_NETWORK, PHASE_PROJECT, LAB_README_KEY,
                     EXAM_START_ENV_VARIABLE, EXAM_START)
from .schedulers import Schedulers
from .usage import UsageSampler, vm_used_mb, STATUS_CPUS, STATUS_MEM_TOTAL, STATUS_CPU_BUSY, STATUS_USAGE
from .terminals import (TerminalSession, MAX_CLIENTS_PER_SESSION, MAX_READONLY_CLIENTS_PER_SESSION,
                        PROBE_DELAY)  # noqa: F401  (PROBE_DELAY: the tests)
from .. import savestore
from ..config import AgentConfig
from ..identity import (Identity, IdentityError, IDENTITY_KEY, STATUS_PROJECT_NAMES, STATUS_ENGINES,
                        STATUS_DEFAULT_ENGINE, CONTAINER_ENGINES, START_ENGINE_KEY, STATUS_VM_MEM, STATUS_VM_USED,
                        STATUS_VM_CACHE, STATUS_DISPLAYS, STATUS_NETWORK, STATUS_HINTS_SERIAL, HINTS_SERIAL,
                        HINTS_PROJECTS, HINTS_RLN, HINTS_GIVEN, HINTS_ADDED, HINTS_SKIPPED)
from ..i18n import translator
from ..projectview import sanitise, schema_svg, schema_pdf, lang_priority

log = logging.getLogger('sreweb.agent')

API_PREFIX = '/v1'
AGENT_KEY = web.AppKey('agent', object)
TERMINAL_SUBPROTOCOL = 'sre-term.v1'
DISPLAY_SUBPROTOCOL = 'sre-display.v1'
DISPLAY_CHUNK = 1 << 16      # bytes read from the X server per WebSocket frame (the relay caps frames at 1 MiB)
NDJSON = 'application/x-ndjson'
#: Close codes of the terminal WebSocket.
WS_UNAUTHENTICATED = 4401
WS_FORBIDDEN = 4403
WS_NOT_FOUND = 4404
WS_LIMIT = 4409
MAX_TERMINAL_COLS, MAX_TERMINAL_ROWS = 500, 300
CLIENT_MAX_SIZE = 4 << 20        # the answers of a PUT (the portal caps them lower)
#: The flavor answers of a start travel as one argv element of ``sre start --flavor-json``, which
#: Linux caps at 128 KiB (E2BIG after the NDJSON stream began): refused above this with a 400.
MAX_FLAVOR_JSON = 64 << 10
#: The exam of the host (``hostexam.py``): how many of its projects a close stops at a time, and
#: how often the lock of an evaluation still running on one of them is looked at.
HOST_EXAM_STOPS = 2
EVAL_LOCK_POLL = 0.5
WS_HEARTBEAT = 30.0
#: ``GET /v1/archives``: archives read per call by default, and at most (``?limit=``).
ARCHIVES_PAGE = 50
ARCHIVES_PAGE_MAX = 200
#: The LOGNAME of the privileged ``sre transfer-hints``: no user is behind it (the portal gives
#: a project the hints of its student's other projects).
TRANSFER_USER = 'root'
#: The text frame of the events WebSocket by which the page of the owner reports a key, a click
#: or a scroll (``{"t": "activity", "ago": <seconds since it>}``, ``activity.js``): its size cap
#: (a longer frame is not parsed) and the oldest gesture it may report, in seconds (a frame kept
#: while the socket was down; an old gesture never replaces a newer action).
ACTIVITY_FRAME = 'activity'
ACTIVITY_FRAME_MAX = 256
ACTIVITY_MAX_AGO = 3600.0


def activity_ago(text: str) -> float | None:
    """The age in seconds, between 0 and ``ACTIVITY_MAX_AGO``, of the gesture an ``activity``
    frame of the events WebSocket reports; ``None`` for any other frame.  An age that is not a
    number counts as now: the frame itself says the user did something."""
    if len(text) > ACTIVITY_FRAME_MAX:
        return None
    try:
        obj = json.loads(text)
    except ValueError:
        return None
    if not isinstance(obj, dict) or obj.get('t') != ACTIVITY_FRAME:
        return None
    ago = obj.get('ago', 0)
    if isinstance(ago, bool) or not isinstance(ago, (int, float)) or ago != ago:
        return 0.0
    return min(max(float(ago), 0.0), ACTIVITY_MAX_AGO)


def json_error(status: int, message: str, **extra) -> web.Response:
    """*extra*: what a program reads next to the message (the ``code`` of a refusal about a
    saved project, the quota that was reached)."""
    return web.json_response({'error': message, 'status': status, **extra}, status=status)


OCCUPANCY_TTL = 5.0


def _uptime_seconds() -> int | None:
    try:
        with open('/proc/uptime') as f:
            return int(float(f.read().split()[0]))
    except (OSError, ValueError, IndexError):
        return None


def _system_stopping() -> bool:
    """Whether systemd is shutting the system down (``systemctl is-system-running`` says
    ``stopping``); false when systemd is not there."""
    try:
        result = subprocess.run(['systemctl', 'is-system-running'], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.stdout.strip() == 'stopping'


def unit_of_cgroup(text: str) -> str | None:
    """The systemd service a process belongs to, from its ``/proc/self/cgroup``
    (``0::/system.slice/sre-agent.service`` on cgroup v2, ``12:pids:/system.slice/...`` or
    ``1:name=systemd:/...`` on v1): the last ``.service`` component of a path; ``None`` for a
    process outside any service (a login session scope, a container, no systemd)."""
    for line in text.splitlines():
        if line.count(':') < 2:
            continue
        for component in reversed(line.split(':', 2)[2].split('/')):
            if component.endswith('.service'):
                return component
    return None


MEMINFO = '/proc/meminfo'


def _meminfo_mb(key: str, path: str = MEMINFO) -> int | None:
    """The line *key* of the meminfo file *path* in MiB; ``None`` when it cannot be read."""
    try:
        with open(path) as f:
            for line in f:
                if line.startswith(key + ':'):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def _mem_available_mb(path: str = MEMINFO) -> int | None:
    return _meminfo_mb('MemAvailable', path)


def _mem_total_mb(path: str = MEMINFO) -> int | None:
    return _meminfo_mb('MemTotal', path)


def _lab_directories() -> list:
    """The lab directories of the installation that exist: what a preload scans unless ``[preload]
    paths`` says otherwise (``sre preload-images`` refuses a path that does not exist, and does
    not follow the link from the site's labs to the shipped ones: both are given)."""
    return [d for d in dict.fromkeys((params.lab_dir, params.shipped_lab_dir)) if os.path.isdir(d)]


def render_readmes(labs: list) -> list:
    """The entries of ``sre list --with-titles --with-readmes`` as ``GET /v1/labs`` gives them:
    the ``readme`` of a directory entry (``{language: markdown}``, ``""`` for ``README.md``)
    replaced by ``LAB_README_KEY`` = ``{language: html}``, rendered like the Informations text
    of a project (the portal has neither the labs nor a markdown library, and the browser picks
    the language).  The entry of the top directory (no name) is dropped when it has no text
    left: it is no entry of the tree."""
    rendered = []
    for entry in labs:
        if isinstance(entry, dict):
            readme = entry.pop(params.lab_list_readme_key, None)
            texts = readme.items() if isinstance(readme, dict) else ()
            html = {lang: markdown_to_html(text) for lang, text in texts
                    if isinstance(lang, str) and isinstance(text, str) and text.strip()}
            if html:
                entry[LAB_README_KEY] = html
            elif not entry.get(params.lab_list_name_key):
                continue
        rendered.append(entry)
    return rendered


def host_engines() -> tuple:
    """The container engines this host allows, its default one first
    (`params.host_allowed_engines()`): what the status tells the portal, and what a start that
    names an engine is checked against.  `()` when the parameters of the host do not say so
    properly: `sre` itself says what is wrong with them."""
    try:
        return tuple(params.host_allowed_engines())
    except ValueError:
        return ()


def usage_sources(cfg, pub_dir, engines=None) -> dict:
    """Where the usage sampler finds the containers of the projects (its `docker_socket` and
    `podman_slices`): what `[usage]` names (one of them, or both); else, for the agent of the
    machine, where the container engines the host allows (*engines*, `host_engines()` without
    them) have them: the socket of Docker for Kathara, the slices of the projects for Podman,
    both on a host that allows both.  An agent given its own projects directory (the tests, the
    fake pool) is not the agent of the machine: it measures nothing of the workstation unless
    `[usage]` names something."""
    if _usage_is_configured(cfg, pub_dir):
        return {'docker_socket': cfg.docker_socket, 'podman_slices': cfg.podman_slices}
    if engines is None:
        engines = host_engines()
    if not engines:
        engines = (params.container_engine_kathara,)    # `sre` itself says what is wrong with the parameters
    sources = {'docker_socket': '', 'podman_slices': ''}
    if params.container_engine_kathara in engines:
        sources['docker_socket'] = params.docker_socket_path
    if params.container_engine_podman in engines:
        from SRE.engine.podman_engine import project_slices
        sources['podman_slices'] = project_slices(cfg.cgroup_root)
    return sources


def _usage_is_configured(cfg, pub_dir) -> bool:
    """Whether `[usage]` itself says where the projects are measured (it names a source, or the
    agent is not the one of the machine): the host is then asked nothing else."""
    return bool(cfg.podman_slices or cfg.docker_socket or cfg.kvm_socket) or pub_dir is not None


def vm_sources(cfg, pub_dir, engines=None) -> dict:
    """The virtual machine of the kathara-kvm engine on this host, for the usage sampler and
    the status: `kvm_socket` (where its Docker daemon is asked without that being a use of the
    machine: `params.kvm_observe_socket`), `kvm_cgroup` (the cgroup of the unit that runs it)
    `kvm_memory_mb` (the memory it may take at most) and `kvm_cache_mb` (the file cache its
    guest keeps before giving memory back to the host; 0: it keeps it all).  What `[usage]`
    names when it names a source or the agent is not the one of the machine (as
    `usage_sources()`), else those of the host when it allows the engine: the memory
    `params.kvm_memory_of_host()` (the parameter, else half of the memory of the host: the
    figure the set-up of the engine gave the machine), the cache always the one of
    `params.py` (what that set-up told the guest); `''` / 0: no such machine here."""
    if _usage_is_configured(cfg, pub_dir):
        return {'kvm_socket': cfg.kvm_socket, 'kvm_cgroup': cfg.kvm_cgroup, 'kvm_memory_mb': cfg.kvm_memory_mb,
                'kvm_cache_mb': cfg.kvm_cache_mb}
    if engines is None:
        engines = host_engines()
    if params.container_engine_kathara_kvm not in engines:
        return {'kvm_socket': '', 'kvm_cgroup': '', 'kvm_memory_mb': 0, 'kvm_cache_mb': 0}
    cache = params.kvm_cache_mb
    return {'kvm_socket': params.kvm_observe_socket,
            'kvm_cgroup': cfg.kvm_cgroup or os.path.join(cfg.cgroup_root, 'system.slice', params.kvm_unit),
            'kvm_memory_mb': cfg.kvm_memory_mb or params.kvm_memory_of_host(),
            'kvm_cache_mb': cache if isinstance(cache, int) and not isinstance(cache, bool) and cache > 0 else 0}


class Agent:
    def __init__(self, cfg: AgentConfig, *, pub_dir: str | None = None, projects_dir: str | None = None,
                 localedirs=None, hostname: str | None = None, extra_env: dict | None = None,
                 archive_dirs: list | None = None, engines=None):
        """*archive_dirs*: where the evaluation archives are (``params.archive_dirs`` by default):
        the last evaluation of each project shown to the instructors.  *engines*: the container
        engines the ``sre`` of this agent allows, the default one first (``host_engines()`` by
        default: those of the machine; the tests and the fake pool give those of their fake
        ``sre``)."""
        self.cfg = cfg
        self.engines = tuple(engines) if engines is not None else host_engines()
        self.pub_dir = pub_dir or params.sre_pub_dir
        self.projects_dir = projects_dir or params.sre_projects_dir
        self.localedirs = list(localedirs if localedirs is not None else params.locale_dirs)
        self.hostname = hostname or socket.gethostname()
        self.runner = SreRunner(cfg.sre_exe, timeouts=cfg.timeouts, max_concurrent_starts=cfg.max_concurrent_starts,
                                max_concurrent_evals=cfg.max_concurrent_evals, extra_env=extra_env)
        self.registry = Registry(self.projects_dir, poll_interval=cfg.poll_interval, state_dir=cfg.state_dir)
        self.registry.info_event = self._info_event
        # the operations log goes to the subscribers allowed to read it only
        self.registry.log_allowed = lambda project, identity: access.log_allowed(
            project.info, identity, debug=project.debug)
        self.links = LinkWatcher(self.registry, self.runner)
        self.results = ArchiveIndex(archive_dirs, since=self._archives_since, projects=self._archives_projects)
        # the re-evaluations `sre re-eval --update-web` queued on this host for the portal
        self.updates_dir = os.path.join(self.pub_dir, params.web_updates_dir_name)
        self.displays = DisplayManager(cfg.display, registry=self.registry)
        self._display_warning = ''      # the last reason no desktop could be reserved, logged once
        self.answers = AnswersStore(self.registry, hostname=self.hostname, pub_dir=self.pub_dir)
        self.schedulers = Schedulers(self.registry, self.runner, exam_mode=self.exam_mode,
                                     default_idle_timeout=cfg.max_idle, on_evaluated=self._evaluated,
                                     on_exam_ended=self._exam_ended)
        # the Docker images of the labs, pulled when the portal gives this host its turn
        # (an agent given its own directory, the tests and the fake pool, has a fake `sre`: the
        # engines of the machine are not those it would preload)
        self.preloader = Preloader(self.runner, cfg.preload, default_paths=_lab_directories(),
                                   missing=missing_on_this_host if pub_dir is None else None)
        # ... and the images no lab uses any more, removed when the portal asks
        self.pruner = Pruner(self.runner, self.preloader)
        # what the running projects use, measured for the portal
        # the virtual machine of the kathara-kvm engine, on a host that has one: its projects are
        # measured in it, and the status tells what it may take and what it holds of the host
        self.vm = vm_sources(cfg.usage, pub_dir, self.engines)
        sources = usage_sources(cfg.usage, pub_dir, self.engines)
        self.usage = UsageSampler(self.registry, cfg.usage, default_engine=self.engines[0] if self.engines else '',
                                  kvm_socket=self.vm['kvm_socket'], **sources)
        # what the cables of a lab need here (the network plugin of the Docker daemons of Kathara,
        # the cable program of Podman), asked on the sockets the usage is measured on; an agent
        # given its own directory is not the one of the machine: no program nor image of it
        self.network = NetworkCheck(
            self.engines, docker_socket=sources['docker_socket'], kvm_socket=self.vm['kvm_socket'],
            cable_program=params.cable_program if pub_dir is None else '',
            image_stamp=os.path.join(params.kvm_dir, 'image', 'stamp') if pub_dir is None else '',
            state_dir=cfg.state_dir)
        # the drain asked on the host itself (`sre set-drain`), told to the portal in the status
        self.local_drain = LocalDrain(self.pub_dir, cfg.allow_local_drain)
        #: Whether the agent is stopping (SIGTERM received): nothing new is started.
        self.stopping = False
        # the local projects of a user who logged out of the host, closed after a delay; without
        # the option there is no object, no hook of the registry and no question to the system
        self.local_logout = LocalLogout(
            self.registry, self.schedulers, delay=cfg.local_logout_delay, exam=self._host_has_an_exam,
            presence=self._local_presence, evaluation_over=self._evaluation_over,
            halting=lambda: self.stopping or self.restarting is not None,
        ) if cfg.close_local_projects_on_logout else None
        # the saved projects: a directory shared by the pool hosts ([saves] of agent.toml)
        self.save_tmp_dir = params.save_tmp_dir if pub_dir is None else os.path.join(self.pub_dir, 'tmp')
        # the directory it is reached from by the sweep: the one of the account, or the one given
        self.save_tmp_base = None if pub_dir is None else self.pub_dir
        self.saves = SaveStore(cfg.saves, hostname=self.hostname, tmp_dir=self.save_tmp_dir)
        self._save_tasks: set = set()
        self._labs_cache: tuple[float, list] | None = None
        self._labs_lock = asyncio.Lock()
        self._all_labs_cache: tuple[float, list] | None = None
        self._all_labs_lock = asyncio.Lock()
        self._refused_clients: set = set()
        self._occupancy: tuple[float, tuple] | None = None
        #: Where the Qt GUIs of the machine are looked for (``localgui.py``); ``None``: nowhere.
        #: An agent given its own projects directory (``--pub-dir``: the tests, the fake pool)
        #: is not the agent of the machine, whose GUIs show the real projects directory.
        self.proc_dir: str | None = '/proc' if pub_dir is None else None
        #: How long after the last action of its owner a web project still counts as showing its
        #: hints to the other projects of the lab (``hinttransfer.SHOWN_FOR``; a test sets it).
        self.hints_shown_for: float = hinttransfer.SHOWN_FOR
        self.user_of = localgui.Users()
        self._gui_users: tuple[float, list] | None = None
        self._started_at = time.monotonic()
        #: Whether the system is going down (SIGTERM at shutdown): injectable for the tests.
        self.system_stopping = _system_stopping
        self.run_command = subprocess.run
        #: The commands of the host (power off, restart) and the cgroup file naming the agent's
        #: own systemd unit: injectable for the tests.
        self.spawn = asyncio.create_subprocess_exec
        self.cgroup_file = '/proc/self/cgroup'
        #: When a restart was accepted (``POST /v1/restart``): no new project until it happens.
        self.restarting: float | None = None
        #: The exam of the host (``hostexam.py``): one write or removal of ``exam.json`` at a
        #: time; the owner of the file (the user the exam commands of the GUI run as: they
        #: rewrite it), and of the recordings of the terminals; what the status said last, repeated
        #: while a command rewrites the file.
        self._host_exam_lock = asyncio.Lock()
        #: The (owner, lab, exam id) of the exam projects being started here: a second start of
        #: one is refused (``_take_exam_start``).
        self._exam_starts: set = set()
        self.exam_file_owner: tuple | None = (params.sre_uid, params.host_account_gid())
        self._host_exam_view: dict | None = None
        self._event_sockets: set = set()

    # -- helpers --------------------------------------------------------------------------------

    def exam_mode(self) -> bool:
        return access.exam_mode_on(self.pub_dir)

    def _info_event(self, project: Project, identity: Identity) -> dict:
        return {'t': EVENT_INFO, 'project': self._view(project, identity)}

    def _archives_since(self) -> str | None:
        """The first day whose archives the index of the last evaluations is asked for (what it
        spares in an archive directory that is by day): the day before the oldest project of
        the host started.  An archive of a project is not older than the project; the spare day
        is for a project started under another time zone than its evaluations.  Today when the
        host has no project; ``None``, every day, when the name of a project does not tell
        when it started.  The same day for every caller: the Watch page and the Evaluation tab
        then share one scan."""
        oldest = None
        for rln in self.registry.projects:
            try:
                started = params.string_to_datetime(params.get_start_date_string_from_running_lab_name(rln))
            except ValueError:
                return None
            if oldest is None or started < oldest:
                oldest = started
        if oldest is None:
            return params.archive_day(datetime.now())
        return params.archive_day(oldest - timedelta(days=1))

    def _archives_projects(self) -> frozenset:
        """The projects whose archives the index of the last evaluations is asked for (what it
        spares in an archive directory that has one subdirectory per project): those of the
        host.  The same ones for every caller, like the day of ``_archives_since``."""
        return frozenset(self.registry.projects)

    async def _evaluated(self, project: Project):
        """After an evaluation the agent ran (periodic, the student's, an instructor's): the
        archive index is stale, and the open pages learn there is a new archived evaluation."""
        self.results.invalidate()
        await self.registry.broadcast(project, {'t': EVENT_EVALUATED})

    def _view(self, project: Project, identity: Identity) -> dict:
        """The sanitised view: the owner of an exam project (``exam.py``) gets the exam-mode
        tabs of the Qt GUI (no Apply Config, and no Evaluation unless the lab allows a number of
        self-evaluations during an exam), an instructor on it keeps them."""
        privileged = access.is_privileged_caller(project.rln, identity)
        return sanitise(project.info, identity,
                        exam_mode=self.exam_mode() or (project.exam is not None and not privileged),
                        display_enabled=self.displays.offered(project), privileged=privileged,
                        exam=exam_view(project.exam), exam_self_evals=self._exam_self_evals(project, identity),
                        can_save=self._can_save(project, privileged, access.is_participant(project.rln, identity)),
                        translate=translator(identity.language, self.localedirs))

    @staticmethod
    def _exam_self_evals(project: Project, identity: Identity) -> dict | None:
        """``Project.exam_self_evals()`` for the owner, whom it is about; ``None`` for anybody
        else (the evaluations of an instructor are not counted)."""
        return project.exam_self_evals() if identity.login == project.owner and not identity.spectator else None

    def _can_save(self, project: Project, privileged: bool, participant: bool = False) -> bool:
        """Whether the page of the project shows its Save button: what ``project_save`` checks
        that does not change from one minute to the next.  Never for a participant of a shared
        project: the save is the owner's."""
        return bool(not participant and self.saves.enabled and self.saves.available and project.managed
                    and project.info.get('allow_save_restore', False) and not self.exam_mode()
                    and (project.exam is None or privileged))

    def _project(self, request, *, touch: bool = True, participants: bool = False) -> Project:
        """The project of the request, checked (a known running lab name the caller may access);
        its idle clock is reset unless *touch* is false (an instructor reading the results of a
        student is not the student's activity), nor by the owner of an exam project once the
        exam ended (its idle timeout counts from the end).  With *participants*, a student the
        owner shares the project with is let in as well (the portal says who, the
        ``participant`` flag of the identity): the handlers of what a participant does pass it,
        the others — the close, the save, the log, the exam — stay the owner's and the
        instructors'."""
        rln = access.check_running_lab_name(request.match_info.get('rln', ''))
        project = self.registry.require(rln)
        identity = request[IDENTITY_KEY]
        access.check_owner(rln, identity, participants=participants)
        if access.is_participant(rln, identity):
            access.check_shareable(project.info, managed=project.managed, exam=project.exam is not None)
        if touch and not (project.exam_over and identity.login == project.owner):
            project.touch()
        # the role of the owner, learnt at their requests (a project of an older agent)
        if project.note_owner_role(identity):
            self.registry.write_state(project, force=True)
        return project

    @staticmethod
    def _acted(project: Project, identity: Identity, ago: float = 0.0):
        """An action of the owner on their project, *ago* seconds ago (the Last action column of
        the Watch page): typing in a terminal, answering, evaluating, applying a state, or a
        gesture their page reports.  Not the idle clock of ``_project``, which any open page
        resets; what an instructor does on a student's project is not the student's action.
        What a participant of a shared project does counts: the column is the activity of the
        students on the project."""
        if identity.login == project.owner or access.is_participant(project.rln, identity):
            project.acted(ago)

    async def _run_list(self, login: str, args: list, *, privileged: bool = False) -> list:
        result = await self.runner.run(login, args, privileged=privileged)
        try:
            labs = json.loads(result.stdout.decode('utf-8', 'replace'))
        except ValueError:
            raise CommandError(0, "sre list gave no JSON", result.stderr)
        if not isinstance(labs, list):
            raise CommandError(0, "sre list gave no list", result.stderr)
        return await asyncio.to_thread(render_readmes, labs)

    async def labs(self, login: str) -> list:
        """The labs a student may start (``sre --user list --with-titles --with-readmes``: the
        README of the directories with them, rendered by ``render_readmes``), cached for
        ``lab_list_cache_ttl``."""
        async with self._labs_lock:
            now = time.monotonic()
            if self._labs_cache is not None and now - self._labs_cache[0] < self.cfg.lab_list_cache_ttl:
                return self._labs_cache[1]
            labs = await self._run_list(login, sre_args('list', options=['--with-titles', '--with-readmes']))
            self._labs_cache = (now, labs)
            return labs

    async def all_labs(self, login: str) -> list:
        """Every lab, the exam-only ones included (a privileged ``sre list --with-titles
        --with-readmes --include-exam-only``): what an instructor chooses the labs of an exam
        from, and what an exam start is checked against; its own cache."""
        async with self._all_labs_lock:
            now = time.monotonic()
            if self._all_labs_cache is not None and now - self._all_labs_cache[0] < self.cfg.lab_list_cache_ttl:
                return self._all_labs_cache[1]
            labs = await self._run_list(login, sre_args('list', options=['--with-titles', '--with-readmes',
                                                                         '--include-exam-only']),
                                        privileged=True)
            self._all_labs_cache = (now, labs)
            return labs

    @staticmethod
    def _lab_names(labs: list) -> set:
        """The names a start is checked against: never the entry of the top directory (no name)."""
        names = {entry.get('name') if isinstance(entry, dict) else entry for entry in labs}
        names.discard('')
        return names

    def _log_skew(self, project: str, exam: dict, skew: float | None):
        if skew is not None and abs(skew) > SKEW_WARNING:
            log.warning("exam %s of %s: the portal's clock is %.1f s off this host", exam.get('id'), project, skew)

    # -- application ----------------------------------------------------------------------------

    def make_app(self) -> web.Application:
        app = web.Application(middlewares=[self.auth_middleware, self.error_middleware],
                              client_max_size=CLIENT_MAX_SIZE)
        app[AGENT_KEY] = self
        p = API_PREFIX
        app.router.add_get(f'{p}/status', self.status)
        app.router.add_post(f'{p}/power/off', self.power_off)
        app.router.add_post(f'{p}/restart', self.restart)
        app.router.add_post(f'{p}/preload/request', self.preload_request)
        app.router.add_post(f'{p}/preload/start', self.preload_start)
        app.router.add_post(f'{p}/preload/prune', self.preload_prune)
        app.router.add_post(f'{p}/local-drain/cancel', self.local_drain_cancel)
        app.router.add_post(f'{p}/local-drain/allow', self.local_drain_allow)
        app.router.add_post(f'{p}/local-drain/forbid', self.local_drain_forbid)
        app.router.add_put(f'{p}/exam', self.host_exam_put)
        app.router.add_delete(f'{p}/exam', self.host_exam_delete)
        app.router.add_get(f'{p}/labs', self.labs_handler)
        app.router.add_get(f'{p}/projects', self.projects_list)
        app.router.add_get(f'{p}/evaluations', self.evaluations_list)
        app.router.add_get(f'{p}/archives', self.archives_list)
        app.router.add_get(f'{p}/archives/updates', self.archive_updates_list)
        app.router.add_post(f'{p}/archives/updates', self.archive_updates_done)
        app.router.add_post(f'{p}/reports/{{kind}}', self.reports_post)
        app.router.add_post(f'{p}/projects', self.projects_create)
        app.router.add_get(f'{p}/projects/{{rln}}', self.project_get)
        app.router.add_delete(f'{p}/projects/{{rln}}', self.project_close)
        app.router.add_get(f'{p}/projects/{{rln}}/events', self.events_ws)
        app.router.add_get(f'{p}/projects/{{rln}}/schema.svg', self.schema)
        app.router.add_get(f'{p}/projects/{{rln}}/schema.pdf', self.schema_pdf)
        app.router.add_put(f'{p}/projects/{{rln}}/answers', self.answers_put)
        app.router.add_put(f'{p}/projects/{{rln}}/exam', self.exam_put)
        app.router.add_delete(f'{p}/projects/{{rln}}/exam', self.exam_delete)
        app.router.add_post(f'{p}/projects/{{rln}}/eval', self.eval_post)
        app.router.add_get(f'{p}/projects/{{rln}}/evaluation', self.evaluation_get)
        app.router.add_post(f'{p}/projects/{{rln}}/states/{{state}}', self.state_post)
        app.router.add_post(f'{p}/projects/{{rln}}/hints', self.hints_post)
        app.router.add_get(f'{p}/projects/{{rln}}/terminals/{{device}}', self.terminal_ws)
        app.router.add_get(f'{p}/projects/{{rln}}/display', self.display_get)
        app.router.add_post(f'{p}/projects/{{rln}}/display', self.display_post)
        app.router.add_get(f'{p}/projects/{{rln}}/display/ws', self.display_ws)
        app.router.add_get(f'{p}/projects/{{rln}}/log', self.log_get)
        app.router.add_get(f'{p}/projects/{{rln}}/data', self.data_get)
        app.router.add_post(f'{p}/projects/{{rln}}/touch', self.touch)
        app.router.add_post(f'{p}/projects/{{rln}}/save', self.project_save)
        app.router.add_get(f'{p}/saves', self.saves_list)
        app.router.add_post(f'{p}/saves/{{owner}}/{{id}}/restore', self.save_restore)
        app.router.add_put(f'{p}/saves/{{owner}}/{{id}}', self.save_update)
        app.router.add_delete(f'{p}/saves/{{owner}}/{{id}}', self.save_delete)
        app.router.add_get(f'{p}/hints', self.hints_report)
        app.router.add_post(f'{p}/hints', self.hints_given)
        app.on_startup.append(self._on_startup)
        app.on_shutdown.append(self._on_shutdown)
        return app

    async def _on_startup(self, app):
        self.displays.prepare()
        await self.registry.tick()
        self.registry.start()
        if self.local_logout is not None:
            self.local_logout.start()       # after the first scan: what it found is left alone
        self.usage.start()
        self.network.start()
        if self.saves.enabled:
            # what a save or a restore killed with the agent left where sre writes its archives
            sweep_tmp_dir(self.save_tmp_dir, older_than=2 * max(self.runner.timeouts.values()),
                          base=self.save_tmp_base)
            await self.saves.start()

    async def _on_shutdown(self, app):
        """SIGTERM (a stop or a restart of the unit; the listening socket is already closed):
        the sre commands in flight end first (their handlers finish normally), the managed
        projects are closed when ``close_projects_on_stop`` says so, the project pages are told
        to reconnect (close code 1001: aiohttp would otherwise wait its shutdown timeout for
        every events socket still open), then the terminals and the desktops are stopped.  A
        preload of the images is stopped first: waited for, it would take the whole
        ``shutdown_timeout`` and leave none to close the projects; so is a removal of the old
        images."""
        started = time.monotonic()
        self.stopping = True        # no close of a logged-out user's local project is started
        await self.usage.stop()
        await self.network.stop()
        await self.links.stop_all()
        await self.preloader.stop()
        await self.pruner.stop()
        # a save lasts minutes and its project stays as it is: stopped, not waited for
        for task in list(self._save_tasks):
            task.cancel()
        await asyncio.gather(*self._save_tasks, return_exceptions=True)
        await self.saves.stop()
        left = await self.runner.wait_idle(self.cfg.shutdown_timeout)
        if left:
            log.warning("stopping with %d sre command(s) still running", left)
        if self.local_logout is not None:
            # the command of a close in flight has ended above, and it starts no other one
            await self.local_logout.stop(max(1.0, self.cfg.shutdown_timeout - (time.monotonic() - started)))
        await self.close_managed_projects(timeout=max(1.0, self.cfg.shutdown_timeout - (time.monotonic() - started)))
        await asyncio.gather(*(ws.close(code=WSCloseCode.GOING_AWAY, message=b'agent stopping')
                               for ws in list(self._event_sockets)), return_exceptions=True)
        await self.registry.stop()
        await self.displays.stop_all()

    async def close_managed_projects(self, timeout: float | None = None):
        """On the stop of the agent: the projects it created are evaluated (when their lab asks)
        and stopped before the machine halts, so that the last evaluation is archived; only when
        the system is going down, unless ``close_projects_on_stop`` says always / never; within
        *timeout* seconds (``shutdown_timeout``)."""
        mode = self.cfg.close_projects_on_stop
        stopping = self.system_stopping()
        if mode == 'never' or (mode == 'shutdown' and not stopping):
            return
        # a restart of the agent (``always``) must not destroy the exams in progress: their
        # projects are kept, the state file resumes them; a halt of the machine closes them too
        projects = [p for p in self.registry.projects.values() if p.managed and not p.closing
                    and (stopping or not p.exam_running)]
        kept = sum(1 for p in self.registry.projects.values() if p.managed and not p.closing and p.exam_running
                   and not stopping)
        if kept:
            log.info("stopping: %d exam project(s) in progress kept", kept)
        if not projects:
            return
        timeout = self.cfg.shutdown_timeout if timeout is None else timeout
        log.info("stopping: closing %d managed project(s)", len(projects))
        try:
            async with asyncio.timeout(timeout):
                await asyncio.gather(*(self.schedulers.close_project(p) for p in projects), return_exceptions=True)
        except TimeoutError:
            log.error("stopping: %d project(s) not closed within %.0f s", sum(1 for p in projects if p.closing),
                      timeout)

    # -- the agent's own unit -------------------------------------------------------------------

    def systemd_unit(self) -> str | None:
        """The systemd service this agent runs in (``sre-agent.service``, ``sysreseval-agent.service``),
        from its cgroup; ``None`` outside systemd or when run by hand."""
        try:
            with open(self.cgroup_file, encoding='utf-8') as f:
                return unit_of_cgroup(f.read())
        except OSError:
            return None

    def restart_argvs(self) -> list:
        """The commands of a restart of the agent: ``restart_command`` when set, else
        ``systemctl reset-failed`` (the start limit of the unit counts the manual restarts too)
        and ``systemctl --no-block restart`` of its own unit; empty when neither applies."""
        if self.cfg.restart_command:
            return [shlex.split(self.cfg.restart_command)]
        unit = self.systemd_unit()
        if unit is None:
            return []
        return [['systemctl', 'reset-failed', unit], ['systemctl', '--no-block', 'restart', unit]]

    # -- occupancy ------------------------------------------------------------------------------

    def occupied(self) -> tuple:
        """``(occupied, reasons)``, computed at most every OCCUPANCY_TTL seconds."""
        now = time.monotonic()
        if self._occupancy is not None and now - self._occupancy[0] < OCCUPANCY_TTL:
            return self._occupancy[1]
        local = sum(1 for p in self.registry.projects.values() if not p.managed)
        result = occupancy.occupancy(self.cfg.occupied_check, local, self.run_command)
        self._occupancy = (now, result)
        return result

    async def gui_users(self) -> list:
        """The users with a running Qt GUI on the machine (``localgui.gui_users``: login, full
        name, start time), looked for in a thread at most every OCCUPANCY_TTL seconds; empty
        without a ``proc_dir``."""
        if self.proc_dir is None:
            return []
        if self._gui_users is not None and time.monotonic() - self._gui_users[0] < OCCUPANCY_TTL:
            return self._gui_users[1]
        users = await asyncio.to_thread(localgui.gui_users, self.proc_dir, user_of=self.user_of)
        self._gui_users = (time.monotonic(), users)
        return users

    # -- the local projects of a user who logged out (locallogout.py) --------------------------

    def _host_has_an_exam(self) -> bool:
        """Whether the host has an exam, for what must never act during one: the exam file is
        there (set by ``sre set-exam`` or by the web site; pre-started, started or ended alike;
        the strict test of ``access.exam_file_there``), or an exam project of the web site runs
        here."""
        return access.exam_file_there(self.pub_dir) or self._exam_projects() > 0

    async def _local_presence(self) -> Presence | None:
        """Who is at the machine: the users of the login sessions and of the running Qt GUIs,
        read in a thread; ``None`` when either cannot be told.  An agent without ``proc_dir``
        (one given its own projects directory) looks at the sessions alone."""
        sessions = await asyncio.to_thread(occupancy.session_users, self.run_command)
        if sessions is None:
            return None
        uids, names = sessions
        if self.proc_dir is not None:
            gui = await asyncio.to_thread(localgui.gui_uids, self.proc_dir)
            if gui is None:
                return None
            uids = uids | gui
        return Presence(frozenset(uids), frozenset(names))

    # -- middlewares ----------------------------------------------------------------------------

    @web.middleware
    async def auth_middleware(self, request, handler):
        if not access.client_allowed(request.remote, self.cfg.allowed_clients):
            if request.remote not in self._refused_clients:
                self._refused_clients.add(request.remote)
                log.warning("client %s refused: not in allowed_clients", request.remote)
            return json_error(403, "client address not allowed")
        auth = request.headers.get('Authorization', '')
        scheme, _, token = auth.partition(' ')
        # compared as bytes: compare_digest() on str raises on a non-ASCII character, and this
        # middleware is the outermost one (no error middleware around it to make that a 500)
        if scheme.lower() != 'bearer' or not hmac.compare_digest(token.strip().encode('utf-8', 'surrogateescape'),
                                                                 self.cfg.token.encode('utf-8', 'surrogateescape')):
            return json_error(401, "bad agent token")
        if request.path in (f'{API_PREFIX}/status', f'{API_PREFIX}/power/off', f'{API_PREFIX}/restart',
                            f'{API_PREFIX}/preload/request', f'{API_PREFIX}/preload/start',
                            f'{API_PREFIX}/preload/prune',
                            f'{API_PREFIX}/local-drain/cancel', f'{API_PREFIX}/local-drain/allow',
                            f'{API_PREFIX}/local-drain/forbid',
                            f'{API_PREFIX}/archives', f'{API_PREFIX}/archives/updates',
                            f'{API_PREFIX}/saves', f'{API_PREFIX}/hints'):
            request[IDENTITY_KEY] = None   # the portal itself, no user behind it
            return await handler(request)
        try:
            request[IDENTITY_KEY] = Identity.from_headers(request.headers)
        except IdentityError as e:
            return json_error(400, str(e))
        return await handler(request)

    @web.middleware
    async def error_middleware(self, request, handler):
        try:
            return await handler(request)
        except SaveRefused as e:
            return json_error(e.status, e.message, code=e.code, **e.extra)
        except AccessError as e:
            return json_error(e.status, e.message)
        except CommandTimeout as e:
            log.warning("%s %s: %s", request.method, request.path, e.message)
            return json_error(504, e.message)
        except CommandError as e:
            log.warning("%s %s: sre failed (%s): %s", request.method, request.path, e.rc,
                        e.message or e.stderr.strip()[-500:])
            return json_error(502, e.message or f"sre failed ({e.rc})")
        except FileNotFoundError as e:
            log.error("cannot run sre: %s", e)
            return json_error(500, "cannot run sre on this host")
        except web.HTTPException:
            raise
        except Exception:
            log.exception("unhandled error on %s %s", request.method, request.path)
            return json_error(500, "internal error")

    # -- host ------------------------------------------------------------------------------------

    def _vm_status(self) -> dict:
        """The keys of the status about the virtual machine of the kathara-kvm engine: the
        memory it may take at most, what it holds of the memory of the host now (``None``
        while it does not run), read with the free memory of the host, at the same instant, and
        the file cache its guest keeps before giving memory back (0: all of it): the portal
        counts from them what the machine may still take of its host.  Nothing on a host
        without it."""
        if not self.vm['kvm_memory_mb']:
            return {}
        used = vm_used_mb(self.vm['kvm_cgroup'])
        return {STATUS_VM_MEM: self.vm['kvm_memory_mb'], STATUS_VM_USED: round(used, 1) if used is not None else None,
                STATUS_VM_CACHE: self.vm['kvm_cache_mb']}

    async def status(self, request):
        try:
            load1 = os.getloadavg()[0]
        except OSError:
            load1 = None
        occupied, reasons = self.occupied()
        gui_users = await self.gui_users()
        managed = sum(1 for p in self.registry.projects.values() if p.managed)
        return web.json_response({
            'hostname': self.hostname, 'sre_version': params.sre_version,
            # the container engines a project may be started with here, the default one first
            STATUS_ENGINES: list(self.engines), STATUS_DEFAULT_ENGINE: self.engines[0] if self.engines else '',
            'projects': self.registry.count(), 'managed_projects': managed,
            'local_projects': self.registry.count() - managed,
            # the running lab names: how the portal learns that a project is gone (its shared
            # projects, ``portal/sharing.py``), and that this agent knows the participants
            STATUS_PROJECT_NAMES: sorted(self.registry.projects),
            # changes with the hints taken in the projects of the host: the portal then asks
            # for them (GET /v1/hints) and passes them on to the student's other projects
            STATUS_HINTS_SERIAL: hinttransfer.serial_of(self._hints_report()),
            'terminals': sum(p.terminal_count() for p in self.registry.projects.values()),
            STATUS_DISPLAYS: self.displays.running_count(),
            'exam_mode': self.exam_mode(),
            'exam': self.host_exam_view(),
            'exam_projects': self._exam_projects(),
            'load1': load1, 'mem_available_mb': _mem_available_mb(self.cfg.usage.meminfo),
            # the size of the host and what its projects use (usage.py): what the portal weighs
            # the load of the host with
            STATUS_CPUS: os.cpu_count(), STATUS_MEM_TOTAL: _mem_total_mb(self.cfg.usage.meminfo),
            STATUS_CPU_BUSY: round(self.usage.cpu_busy, 3) if self.usage.cpu_busy is not None else None,
            STATUS_USAGE: self.usage.rows(),
            **self._vm_status(),
            # what the cables of a lab need here, per engine: the plugin of Kathara, the cable program
            STATUS_NETWORK: self.network.status(),
            'occupied': occupied, 'occupied_by': reasons,
            # the users in the Qt GUI of the machine: the Clients view of the Watch page
            'gui_users': gui_users,
            'uptime': _uptime_seconds(), 'agent_uptime': round(time.monotonic() - self._started_at),
            'power_off_allowed': self.cfg.allow_power_off,
            # a drain powers this host off even while the portal has it disabled
            'power_off_when_disabled_allowed': self.cfg.allow_power_off_when_disabled,
            'restart_allowed': bool(self.restart_argvs()), 'restarting': self.restarting is not None,
            'preload': self.preloader.to_dict(),
            # the removal of the images no lab uses, asked by the portal
            'prune': self.pruner.to_dict(),
            # the drain asked on this host (`sre set-drain`) and whether the host may ask for one
            'local_drain': self.local_drain.view(),
            # whether the host saves and restores projects (what its last check of the shared
            # directory found: the directory is never asked here)
            **self.saves.status(),
            # whether the virtual X desktops run here and, when agent.toml asks for them and they
            # cannot, why (what the agent found at its start)
            **self.displays.host_status(),
        })

    def _exam_projects(self) -> int:
        """The projects of a running exam of the web site on this host."""
        return sum(1 for p in self.registry.projects.values() if p.managed and p.exam_running)

    def _commands_in_flight(self) -> int:
        """The sre commands a restart of the agent waits for: a preload of the images is not one
        of them (it is stopped), nor a removal of the old ones."""
        return max(0, self.runner.in_flight - (1 if self.preloader.running else 0) - (1 if self.pruner.running else 0))

    async def power_off(self, request):
        """The portal powers this idle host off: refused unless allowed, while a local session
        or any project exists; the command runs once the answer is sent."""
        if not self.cfg.allow_power_off:
            raise AccessError(403, "power off is not allowed on this host")
        occupied, reasons = self.occupied()
        if occupied:
            raise AccessError(409, f"the machine is occupied ({', '.join(reasons)})")
        if self.registry.count() > 0:
            raise AccessError(409, f"{self.registry.count()} project(s) running")
        log.warning("power off requested by %s: %s", request.remote, self.cfg.power_off_command)
        asyncio.get_running_loop().call_later(1.0, lambda: asyncio.ensure_future(self._run_power_off()))
        return web.json_response({'ok': True})

    async def _run_power_off(self):
        await self._run_command(shlex.split(self.cfg.power_off_command), "power off")

    async def _run_command(self, argv: list, what: str) -> bool:
        """Run a command of the host (a power off, a restart); false when it failed, logged."""
        try:
            proc = await self.spawn(*argv)
            await proc.wait()
        except OSError as e:
            log.error("%s command failed: %s", what, e)
            return False
        if proc.returncode != 0:
            log.error("%s command failed (%s)", what, proc.returncode)
            return False
        return True

    async def restart(self, request):
        """The portal restarts this agent (``sre-web-tool restart``: new code after an update):
        once the answer is sent and the sre commands in flight are over (no new project
        meanwhile), ``restart_command`` or ``systemctl restart`` of the unit the agent runs in.
        The projects stay (the registry adopts them again), the terminals and the desktops are
        lost.  409 when the agent is no systemd service and no command is configured; a second
        request while one is pending changes nothing."""
        argvs = self.restart_argvs()
        if not argvs:
            raise AccessError(409, "the agent is not a systemd service: set restart_command in agent.toml")
        if self.restarting is None:
            self.restarting = time.monotonic()
            log.warning("restart requested by %s: %s (%d sre command(s) running)", request.remote,
                        ' && '.join(shlex.join(argv) for argv in argvs), self._commands_in_flight())
            asyncio.get_running_loop().call_later(1.0, lambda: asyncio.ensure_future(self._run_restart(argvs)))
        return web.json_response({'ok': True, 'in_flight': self._commands_in_flight()})

    async def _run_restart(self, argvs: list):
        await self.preloader.stop()     # asked again by the agent started next (at_start), else by hand
        await self.pruner.stop()
        left = await self.runner.wait_idle(max(self.cfg.timeouts.values()))   # longer than any sre command
        if left:
            log.warning("restarting with %d sre command(s) still running", left)
        ok = True
        for argv in argvs:
            ok = await self._run_command(argv, "restart")
        if not ok:
            self.restarting = None

    # -- the drain asked on the host itself ---------------------------------------------------------

    def _local_drain_answer(self) -> web.Response:
        return web.json_response({'ok': True, 'local_drain': self.local_drain.view()})

    async def local_drain_cancel(self, request):
        """The portal cancels the drain this host asked for (``sre set-drain``; *Enable* on the
        Pool page): the request is removed.  Nothing changes when none was asked."""
        self.local_drain.cancel()
        return self._local_drain_answer()

    async def local_drain_allow(self, request):
        """The portal lets this host ask for its own drain, until the next boot (then
        ``allow_local_drain`` of agent.toml again)."""
        self.local_drain.set_allowed(True)
        return self._local_drain_answer()

    async def local_drain_forbid(self, request):
        """The portal forbids the drains asked on this host, until the next boot; a request
        waiting is dropped."""
        self.local_drain.set_allowed(False)
        return self._local_drain_answer()

    # -- the preload of the Docker images ---------------------------------------------------------

    async def preload_request(self, request):
        """A preload of the images is wanted on this host (``sre-web-tool preload``, the Pool
        page): it waits for its turn (``pending`` in the status), which the portal gives with
        ``POST /v1/preload/start``.  Nothing changes for a host already waiting or preloading."""
        self.preloader.request()
        return web.json_response({'ok': True, 'preload': self.preloader.to_dict()})

    async def preload_start(self, request):
        """The turn of this host (the portal lets a few hosts preload at a time): the preload
        that was asked starts, its progress shown in the status.  409 when none was asked (a
        preload is never started twice by a portal with a stale view), or while projects of an
        exam of the web site run here; 503 while the agent is restarting."""
        if self.restarting is not None:
            raise AccessError(503, "the agent is restarting")
        if not self.preloader.running:
            exams = self._exam_projects()
            if exams:
                raise AccessError(409, f"{exams} exam project(s) running")
            if self.pruner.running:     # the two would list and change the same stores
                raise AccessError(409, "the old images are being removed")
            if not self.preloader.start():
                raise AccessError(409, "no preload was asked on this host")
            log.info("preload of the images started by %s", request.remote)
        return web.json_response({'ok': True, 'preload': self.preloader.to_dict()})

    async def preload_prune(self, request):
        """Remove now, from the image stores the preloads fill, the images no lab of this host
        names and no container was made from: the old versions (``sre-web-tool prune-images``,
        the Pool page).  Nothing is downloaded, so no turn is waited for.  409 while a preload
        runs here (it ends with the same removal when ``[preload] prune`` says so) or projects
        of an exam of the web site do; 503 while the agent is restarting.  Nothing changes when
        the removal already runs."""
        if self.restarting is not None:
            raise AccessError(503, "the agent is restarting")
        if not self.pruner.running:
            exams = self._exam_projects()
            if exams:
                raise AccessError(409, f"{exams} exam project(s) running")
            if self.preloader.running:
                raise AccessError(409, "the images are being preloaded")
            self.pruner.start()
            log.info("removal of the old images started by %s", request.remote)
        return web.json_response({'ok': True, 'prune': self.pruner.to_dict()})

    async def labs_handler(self, request):
        """The labs a student may start; with ``?all=1`` (instructors only) every lab, the
        exam-only ones included (the labs an exam may test)."""
        identity = request[IDENTITY_KEY]
        everyone = request.query.get('all', '') in ('1', 'true')
        if everyone and not identity.is_instructor:
            raise AccessError(403, "instructors only")
        if self.exam_mode() and not everyone:
            # the list of a student is refused by sre in exam mode; an instructor's (the labs an
            # exam is made of) is a privileged call: answered, the host may be an exam machine
            return web.json_response([])
        return web.json_response(await (self.all_labs(identity.login) if everyone else self.labs(identity.login)))

    # -- projects --------------------------------------------------------------------------------

    async def projects_list(self, request):
        """The projects of the user; with ``?all=1`` (instructors only) every project of the host,
        with its owner's full name and student group (the answers metadata), the summary of its
        last archived evaluation, the number of self-evaluations the student has run (the
        lines of ``.private/auto_eval.log``, live) and the last action of its owner
        (``Project.last_action()``, null when none was seen) and ``engine``, the container engine
        that runs it (its origin file, ``''`` for a project older than the record), and ``hints``,
        the hints its student took of those the lab has (``{used, levels}`` from info.json, live;
        null for a lab without hints): the Watch
        page; ``inactive_s`` and ``owner_instructor`` (true, false or null when not known): what
        ``sre-web-tool close-inactive-labs`` selects on.  A student's own list never names the
        engine: only ``container_engine``, which info.json fills for a debug project alone."""
        identity = request[IDENTITY_KEY]
        everyone = request.query.get('all', '') in ('1', 'true')
        if everyone and not identity.is_instructor:
            raise AccessError(403, "instructors only")
        projects = self.registry.visible_to(identity, all_projects=everyone)
        if everyone:
            await self.results.refresh({p.rln for p in projects})
        rows = []
        for p in projects:
            row = dict(p.to_dict(), title=common.project_title(p.info, lang_priority(identity, p.info)))
            if everyone:
                summary = self.results.summary(p.rln)
                answers = self.answers.read(p)
                row['fullname'] = str(answers.get(params.fullname_keyword, '') or '')
                row['group'] = str(answers.get(params.group_keyword, '') or '')
                row['last_eval'] = summary.to_json() if summary is not None else None
                row[params.auto_eval_count_keyword] = p.self_eval_count()
                row['hints'] = self._hints_taken(p)
                row['last_action'] = p.last_action()
                row['engine'] = p.engine
                row['inactive_s'] = p.inactive_seconds()
                row['owner_instructor'] = p.owner_is_instructor()
            rows.append(row)
        return web.json_response(rows)

    @staticmethod
    def _hints_taken(project: Project) -> dict | None:
        """The hints of a project for the Watch page: how many levels its student took of those
        its lab has (info.json); ``None`` for a lab without hints."""
        levels, taken = hints_log.of_info(project.info)
        return {'used': taken, 'levels': levels} if levels else None

    @staticmethod
    def _hint_events(raw: dict, priority: list) -> list | None:
        """The hints an archive records, for a page: ``[{question, title, level, levels, at}]``
        in the order they were taken, the title of each question in the first language of
        *priority* it has (``''`` when the archive gives none); a hint the student took in
        another project of the lab, which this one was given, also names that project
        (``from``).  ``None`` for an archive without the key (a lab without hints, an older
        sre)."""
        entries = hints_log.of_archive(raw)
        if entries is None:
            return None
        return [{'question': e[hints_log.QUESTION], 'title': common.resolve_text(e.get(hints_log.TITLE, ''), priority),
                 'level': e[hints_log.LEVEL], 'levels': e.get(hints_log.LEVELS), 'at': e[hints_log.AT],
                 **({hints_log.FROM: e[hints_log.FROM]} if e.get(hints_log.FROM) else {})}
                for e in entries]

    async def _read_json(self, request) -> dict:
        try:
            body = await request.json()
        except ValueError:
            raise AccessError(400, "a JSON body is expected")
        if not isinstance(body, dict):
            raise AccessError(400, "a JSON object is expected")
        return body

    async def projects_create(self, request):
        identity = request[IDENTITY_KEY]
        if self.restarting is not None:
            raise AccessError(503, "the agent is restarting, please retry in a moment")
        body = await self._read_json(request)
        access.check_not_exam(self.pub_dir)
        lab = body.get('lab')
        if not isinstance(lab, str) or not lab:
            raise AccessError(400, "lab is required")
        # an exam project (``exam.py``): the portal says so; the lab may be an exam-only one,
        # the start is privileged with the student as owner (as ``sre pre-start-exam`` does:
        # a flavor preset, no flavor form)
        exam = skew = None
        if body.get('exam') is not None:
            exam, skew = parse_exam(body['exam'])
        # an instructor's own project in instructor mode (privileged start: the texts kept, every
        # state listed) or in debug mode (``sre start --debug-web-project``: the debug project of
        # ``--debug-project`` with the lab given by its name, chosen among every lab of the host,
        # the exam-only ones included); the project is theirs and follows the student path afterwards
        instructor_mode = bool(body.get('instructor_mode', False))
        debug_project = bool(body.get('debug_project', False))
        if (instructor_mode or debug_project) and not identity.is_instructor:
            raise AccessError(403, "instructors only")
        # the container engine an instructor chose for the project (the Open page): a privileged
        # start too, with the instructor as owner; without one `sre start` takes the first
        # engine of the host that the lab accepts, as it does for a student
        engine = body.get(START_ENGINE_KEY)
        if engine is not None:
            if not identity.is_instructor:
                raise AccessError(403, "instructors only")
            if engine not in CONTAINER_ENGINES:
                raise AccessError(400, "engine is not a container engine")
            if engine not in self.engines:
                raise AccessError(409, f"this host does not allow the engine {engine}")
        preset = body.get('flavor')
        flavor = body.get('flavor_json')
        if preset is not None:
            preset = check_flavor_preset(preset)
            if exam is None and not (instructor_mode or debug_project):
                raise AccessError(400, "a flavor preset needs an exam, the instructor mode or the debug mode")
            if flavor is not None:
                raise AccessError(400, "flavor and flavor_json are exclusive")
        # The flavor of an exam project is a preset the exam names, the one the directory of the
        # lab gives it, or the default of the lab: never values.  The start of an exam project
        # is privileged, and `sre start` lets the values of a privileged caller win over all of
        # those; the portal passes none (it drops what the browser of a student sends), so
        # values here are a student's that an older portal let through.
        if exam is not None and flavor is not None:
            raise AccessError(400, "an exam project takes no flavor answers")
        # one exam project of a lab for a student of an exam: the start is refused while one is
        # being started or runs here (nothing is awaited between this and the checks above)
        exam_start = self._take_exam_start(identity.login, lab, exam) if exam is not None else None
        try:
            labs = await (self.all_labs(identity.login) if exam is not None or debug_project
                          else self.labs(identity.login))
            if lab not in self._lab_names(labs):
                raise AccessError(404, f"unknown lab {lab}")
            options = (['--debug-web-project'] if debug_project else []) \
                + (['--instructor-mode'] if instructor_mode else [])
            if engine is not None:
                options += ['--engine', engine]
            if preset is not None:
                options += ['--set-flavor-name', preset]
            elif flavor is not None:
                if not isinstance(flavor, dict):
                    raise AccessError(400, "flavor_json must be an object")
                encoded = json.dumps(flavor)
                if len(encoded.encode('utf-8')) > MAX_FLAVOR_JSON:
                    raise AccessError(400, f"flavor_json is too big (at most {MAX_FLAVOR_JSON} bytes)")
                options += ['--flavor-json', encoded]
            args = sre_args('start', lab, options=options)
            if exam is not None:
                self._log_skew(lab, exam, skew)
            reservation = self._reserve_display()
            try:
                return await self._stream_creation(request, identity, args, body.get('idle_timeout'),
                                                   reservation=reservation,
                                                   privileged=(instructor_mode or debug_project or exam is not None
                                                               or engine is not None),
                                                   exam=exam)
            finally:
                if reservation is not None:
                    self.displays.release(reservation)
        finally:
            if exam_start is not None:
                self._exam_starts.discard(exam_start)

    def _take_exam_start(self, login: str, lab: str, exam: dict) -> tuple:
        """The key of the start of an exam project of *lab* for *login*, taken until the start
        has ended (the caller gives it back): 409 when one of the same exam is being started
        here, or runs here.  The portal refuses a second start of a lab while the first is
        being deployed; this is for a portal that was restarted meanwhile, or is older: the
        second start would wait behind the first (the start lock of the user) and make a
        second exam project, which no page of the student asked for.  Another exam, another
        lab, a plain project of the lab (started before the exam) do not count."""
        key = (login, lab, str(exam[EXAM_KEY_ID]))
        if key in self._exam_starts:
            raise AccessError(409, "an exam project of this lab is being started")
        name = lab.replace('/', '@')        # the form of a running lab name
        for project in self.registry.projects.values():
            if project.owner == login and not project.closing and project.exam is not None \
                    and str(project.exam.get(EXAM_KEY_ID)) == key[2] \
                    and params.get_lab_name_from_running_lab_name(project.rln) == name:
                raise AccessError(409, "an exam project of this lab is already running")
        self._exam_starts.add(key)
        return key

    def _reserve_display(self):
        """The virtual desktop of a project being created: its number and cookie go to sre start /
        restore (the containers keep them), kept when the lab turns out to have an x11_host
        machine; ``None`` without desktops, or when none can be reserved."""
        if not self.displays.ready:
            return None
        try:
            reservation = self.displays.reserve()
        except DisplayError as e:
            # a number is taken by a lock file in /tmp or a listener on 6000+N, which any local
            # user can leave: the project starts without a desktop rather than not at all
            self._warn_display(f"no virtual desktop for the new projects: {e}")
            return None
        self._display_warning = ''
        return reservation

    def _warn_display(self, message: str):
        """One warning per reason the desktops cannot be reserved (every start would repeat it);
        cleared by the next reservation that succeeds."""
        if message != self._display_warning:
            self._display_warning = message
            log.warning("%s", message)

    def _creation_env(self, reservation, exam: dict | None) -> dict | None:
        """The variables a ``sre start`` / ``sre restore`` gets beside those of every call: the
        virtual desktop of the project (*reservation*), and, for the project of an exam of the
        web site (*exam*), the word that tells ``sre start`` so: its call is privileged, and
        the script a lab names to adjust its parameters must not take it for an instructor's."""
        env = dict(self.displays.env_for(reservation)) if reservation else {}
        if exam is not None:
            env[EXAM_START_ENV_VARIABLE] = EXAM_START
        return env or None

    async def _stream_creation(self, request, identity: Identity, args: list, idle_timeout, *, reservation=None,
                               privileged: bool = False, exam: dict | None = None, source=None):
        """``sre start`` / ``sre restore`` as an NDJSON stream (privileged: ``--instructor-mode``,
        ``--debug-web-project``, or an exam project, whose deploy events lose the names of the
        machines a privileged start gives: the hidden ones among them; a debug project shows
        them to its instructor anyway).  *source* (a restore: ``saves.SaveReader``): what gives
        the save on the stdin of ``sre``, opened once the command has its turn; when it refused
        (a damaged save), its reason is the error told rather than the one of ``sre``, which
        only saw its input end early.

        A caller that leaves before the end (the browser closed while the project started, the
        portal restarted, the network cut) does not end the creation: ``sre`` goes on, so its
        events are read to the end without being written any more, and the project it made is
        adopted like any other.  Left to itself it would run as a project nobody manages (no
        periodic evaluation, no idle reaper, a host that looks used locally)."""
        try:
            idle = None if idle_timeout is None else max(0.0, float(idle_timeout))
        except (TypeError, ValueError):
            raise AccessError(400, "bad idle_timeout")
        resp = web.StreamResponse(status=200, headers={'Content-Type': NDJSON, 'Cache-Control': 'no-cache'})
        await resp.prepare(request)
        gone = False            # the caller no longer listens: nothing more is written to it

        async def line(obj):
            nonlocal gone
            if gone:
                return
            try:
                await resp.write(json.dumps(obj).encode('utf-8') + b'\n')
            except ConnectionError:     # aiohttp's ClientConnectionResetError is one
                gone = True
                log.warning("%s %s: the caller left before the end; sre goes on and its project is managed",
                            request.method, request.path)

        try:
            try:
                run = await self.runner.stream(identity.login, args, privileged=privileged, lang=identity.language,
                                               env=self._creation_env(reservation, exam),
                                               stdin=source.open if source is not None else None)
                async for event in run.events():
                    if event.get('phase') == PHASE_NETWORK:
                        # for who looks after the host: it names the container engine, which a
                        # student is not told about
                        log.warning("%s %s: the cables of the lab are hubs on this host (%s). %s", request.method,
                                    request.path, ', '.join(map(str, event.get('networks') or [])),
                                    event.get('reason') or '')
                        continue
                    if exam is not None and isinstance(event, dict) and event.get('phase') == 'deploy':
                        event.pop('machine', None)
                    await line(event)
            finally:
                refused = await source.close() if source is not None else ''
            if refused:
                await line({'phase': 'result', 'status': RESULT_ERROR, 'message': refused})
                return resp
            run.result()
        except FlavorFormNeeded as e:
            form = TranslatedText.from_value(e.form).resolve_priority([identity.language, 'en'])
            chunks = chunks_to_json(parse_form_description(form, allow_submit=True), show_instructor=False)
            await line({'phase': 'result', 'status': RESULT_FLAVOR_FORM, 'form': form, 'form_size': e.form_size,
                        'chunks': chunks})
            return resp
        except FlavorError as e:
            await line({'phase': 'result', 'status': RESULT_FLAVOR_ERROR, 'message': e.message})
            return resp
        except HostFull as e:
            # nothing was started and it may hold in a moment: the page shows the message and
            # tries again by itself after that long
            await line({'phase': 'result', 'status': RESULT_FULL, 'message': e.message,
                        'retry_after': FULL_RETRY_AFTER})
            return resp
        except CommandTimeout as e:
            await line({'phase': 'result', 'status': RESULT_ERROR, 'message': e.message})
            return resp
        except CommandError as e:
            await line({'phase': 'result', 'status': RESULT_ERROR, 'message': e.message or f"sre failed ({e.rc})"})
            return resp
        except FileNotFoundError:
            await line({'phase': 'result', 'status': RESULT_ERROR, 'message': "cannot run sre on this host"})
            return resp
        rln = run.created_running_lab_name()
        project = await self.registry.adopt(rln) if rln else None
        if project is None:
            await line({'phase': 'result', 'status': RESULT_ERROR, 'message': "the new project was not found"})
            return resp
        if idle is not None:
            project.idle_timeout = idle
        project.touch()
        project.note_owner_role(identity)       # written with the state below
        if reservation is not None and access.display_available(project.info, identity):
            self.displays.commit(project, reservation)
        if exam is not None:
            project.exam = exam
            self.schedulers.arm(project)
        self.registry.write_state(project, force=True)
        # the answers metadata (login, full name, group...) from the start: the Watch page names
        # the owner before the first answer; a failure must not cut the stream, the first PUT
        # writes the file anyway
        try:
            await self.answers.rewrite(project, identity)
        except OSError as e:
            log.warning("cannot write the answers metadata of %s: %s", project.rln, e)
        await line({'phase': 'result', 'status': RESULT_CREATED, 'running_lab_name': project.rln, 'host': self.hostname})
        return resp

    async def project_get(self, request):
        """The project page: the sanitised view, the answers, the owner's login and full name
        (``fullname``, the answers metadata, ``''`` when unknown: an instructor's page of a
        student's project names the student), the live terminals and the evaluation somebody
        started from a page that still runs (``evaluation``: a page opened, reloaded or
        connected again meanwhile shows it like the pages that got its event)."""
        project = self._project(request, participants=True)
        identity = request[IDENTITY_KEY]
        # the owner's page: the answers metadata (full name, group) written again when stale, so
        # that a project created by an older agent or by the Qt GUI is named on the Watch page;
        # a failure must not break the page
        if identity.login == project.owner:
            try:
                answers = await self.answers.refresh(project, identity)
            except OSError as e:
                log.warning("cannot write the answers metadata of %s: %s", project.rln, e)
                answers = self.answers.read(project)
        else:
            answers = self.answers.read(project)
        return web.json_response({
            'project': self._view(project, identity),
            'answers': AnswersStore.public(answers, project),
            'owner': project.owner,
            'fullname': str(answers.get(params.fullname_keyword, '') or ''),
            'terminals': project.terminal_list(identity),
            'evaluation': project.evaluation_for(identity),
            'running_lab_name': project.rln, 'host': self.hostname,
            # a student the owner shares the project with (the portal's word)
            'participant': access.is_participant(project.rln, identity),
        })

    async def project_close(self, request):
        project = self._project(request)
        access.check_exam_action(project.exam, privileged=access.is_privileged_caller(project.rln, request[IDENTITY_KEY]),
                                 during=True)
        await self.schedulers.close_project(project)
        with contextlib.suppress(Exception):
            await self.registry.tick()
        return web.json_response({'ok': True})

    async def touch(self, request):
        self._project(request, participants=True)
        return web.Response(status=204)

    # -- saved projects -------------------------------------------------------------------------

    async def _listed_labs(self, identity: Identity) -> set:
        """The names of the labs *identity* may start: every lab for an instructor, the exam-only
        ones included, as in ``projects_create``."""
        labs = await (self.all_labs(identity.login) if identity.is_instructor else self.labs(identity.login))
        return self._lab_names(labs)

    async def project_save(self, request):
        """Save the project into the shared directory, as a new saved project of the caller: its
        owner, or an instructor (a privileged ``sre save``: the save is then the instructor's).
        The portal gives the quota of the caller, counted here right before the save."""
        project = self._project(request)
        identity = request[IDENTITY_KEY]
        body = await self._read_json(request)
        self.saves.require()
        if identity.anonymous:
            raise AccessError(403, "an anonymous user cannot save a project")
        privileged = access.is_privileged_caller(project.rln, identity)
        if not project.managed:
            raise AccessError(403, "this project was not started from the web site")
        access.check_save(project.info)
        access.check_not_exam(self.pub_dir)
        # the owner of an exam project never saves it, during the exam or after
        access.check_exam_action(project.exam, privileged=privileged, during=True)
        # what restores is a lab of the list: a debug project started from a path would not
        if lab_name_of_rln(project.rln) not in await self._listed_labs(identity):
            raise AccessError(403, "this project cannot be saved")
        quota = body.get('quota', 0)
        if isinstance(quota, bool) or not isinstance(quota, int) or quota < 0:
            raise AccessError(400, "bad quota")
        self.saves.check_space()
        sidecar = {
            savestore.KEY_FULLNAME: identity.fullname, savestore.KEY_GROUP: identity.group,
            savestore.KEY_PROJECT: project.rln, savestore.KEY_PROJECT_OWNER: project.owner,
            savestore.KEY_COMMENT: body.get('comment') if isinstance(body.get('comment'), str) else '',
            savestore.KEY_EXAM: project.exam is not None, savestore.KEY_INSTRUCTOR_MODE: bool(project.instructor),
        }
        # the save goes on when the browser leaves: what it wrote would otherwise be thrown away
        task = asyncio.ensure_future(self._save_project(project, identity, privileged, sidecar, quota))
        self._save_tasks.add(task)
        task.add_done_callback(self._save_tasks.discard)
        entry = await asyncio.shield(task)
        return web.json_response({'ok': True, 'save': entry})

    async def _save_project(self, project: Project, identity: Identity, privileged: bool, sidecar: dict,
                            quota: int) -> dict:
        async with self.saves.slot():
            async with self.saves.owner_lock(identity.login):
                if quota:
                    count = await self.saves.count(identity.login)
                    if count >= quota:
                        raise SaveRefused(409, "the limit of saved projects is reached", savestore.CODE_QUOTA,
                                          quota=quota, count=count)
                if project.closing:
                    raise AccessError(404, "unknown project")
                if project.lock.locked():
                    raise AccessError(409, "the project is busy")
                async with project.lock:
                    entry = await self.saves.save(
                        self.runner, user=identity.login if privileged else project.owner, rln=project.rln,
                        privileged=privileged, owner=identity.login, sidecar=sidecar, lang=identity.language)
        project.touch()
        self._acted(project, identity)
        return entry

    async def saves_list(self, request):
        """Every saved project of the shared directory, and its free space: asked by the portal
        itself (no user behind the call), which decides who sees what."""
        return web.json_response(await self.saves.list())

    @staticmethod
    def _saved(request) -> tuple:
        owner, save_id = request.match_info['owner'], request.match_info['id']
        if not savestore.valid_owner(owner) or not savestore.valid_id(save_id):
            raise AccessError(404, "unknown saved project")
        return owner, save_id

    @staticmethod
    def _check_saved_owner(owner: str, identity: Identity):
        if owner != identity.login and not identity.is_instructor:
            raise AccessError(403, "not your saved project")

    async def save_update(self, request):
        """Who a saved project is shared with, and its comment: its owner or an instructor."""
        identity = request[IDENTITY_KEY]
        owner, save_id = self._saved(request)
        self._check_saved_owner(owner, identity)
        body = await self._read_json(request)
        changes = {}
        if savestore.KEY_SHARED_WITH in body:
            shared = body[savestore.KEY_SHARED_WITH]
            if not isinstance(shared, list) or not all(isinstance(key, str) for key in shared) \
                    or len(shared) > savestore.MAX_SHARED_WITH:
                raise AccessError(400, "shared_with must be a list of group keys")
            changes[savestore.KEY_SHARED_WITH] = shared
        if savestore.KEY_COMMENT in body:
            if not isinstance(body[savestore.KEY_COMMENT], str):
                raise AccessError(400, "comment must be a text")
            changes[savestore.KEY_COMMENT] = body[savestore.KEY_COMMENT]
        if not changes:
            raise AccessError(400, "nothing to change")
        entry = await self.saves.get(owner, save_id)
        if entry[savestore.KEY_EXAM] and changes.get(savestore.KEY_SHARED_WITH):
            raise AccessError(409, "the save of an exam project cannot be shared")
        return web.json_response({'ok': True, 'save': await self.saves.update(owner, save_id, changes)})

    async def save_delete(self, request):
        identity = request[IDENTITY_KEY]
        owner, save_id = self._saved(request)
        self._check_saved_owner(owner, identity)
        return web.json_response({'ok': True, 'save': await self.saves.delete(owner, save_id)})

    async def save_restore(self, request):
        """Restore a saved project as a new project of the caller (an NDJSON stream, like a
        start): its owner, an instructor, or a member of a group it is shared with — the portal
        knows the groups and names the one that lets the caller in (``via``), checked here
        against the save as it is now.  What ``sre restore`` does not check is checked first:
        the lab must be one the caller may start (it would bring an exam-only lab back to a
        student), and a privileged restore (``instructor_mode``) reads the header of the save,
        so the lab is never anything but a lab of the list."""
        identity = request[IDENTITY_KEY]
        owner, save_id = self._saved(request)
        if self.restarting is not None:
            raise AccessError(503, "the agent is restarting, please retry in a moment")
        body = await self._read_json(request)
        access.check_not_exam(self.pub_dir)
        if identity.anonymous:
            raise AccessError(403, "an anonymous user cannot restore a saved project")
        instructor_mode = bool(body.get('instructor_mode', False))
        if instructor_mode and not identity.is_instructor:
            raise AccessError(403, "instructors only")
        entry = await self.saves.get(owner, save_id)
        if owner != identity.login and not identity.is_instructor:
            via = body.get('via')
            if not isinstance(via, str) or via not in entry[savestore.KEY_SHARED_WITH]:
                raise AccessError(403, "this saved project is not shared with you")
        if entry[savestore.KEY_EXAM] and not identity.is_instructor:
            raise AccessError(403, "the save of an exam project is restored by instructors only")
        if entry[savestore.KEY_ARCH] and entry[savestore.KEY_ARCH] != platform.machine():
            raise AccessError(409, f"this project was saved on another kind of machine ({entry[savestore.KEY_ARCH]})")
        lab = entry[savestore.KEY_LAB]
        if not lab or lab not in await self._listed_labs(identity):
            raise AccessError(404, f"the lab of this saved project is not available any more: {lab or '?'}")
        args = sre_args('restore', params.save_stdio_arg, options=['--instructor-mode'] if instructor_mode else [])
        reservation = self._reserve_display()
        try:
            return await self._stream_creation(request, identity, args, body.get('idle_timeout'),
                                               reservation=reservation, privileged=instructor_mode,
                                               source=self.saves.reader(owner, save_id))
        finally:
            if reservation is not None:
                self.displays.release(reservation)

    async def schema(self, request):
        project = self._project(request, participants=True)
        try:
            svg = schema_svg(project.info, request[IDENTITY_KEY], request.query)
        except ValueError as e:
            raise AccessError(400, str(e))
        return web.Response(text=svg, content_type='image/svg+xml', headers={'Cache-Control': 'no-cache'})

    async def schema_pdf(self, request):
        """The Export Schema to PDF button: the drawing of the Schema tab rendered here by
        graphviz, like the GUI does in its own process (no ``sre`` call), as a download named
        ``<lab>_schema.pdf``; refused by the lab's ``export_schema_pdf`` flag."""
        project = self._project(request, participants=True)
        access.check_schema_pdf(project.info)
        try:
            pdf = await asyncio.to_thread(schema_pdf, project.info, request[IDENTITY_KEY], request.query)
        except ValueError as e:
            raise AccessError(400, str(e))
        name = params.get_abbreviated_lab_name_from_running_lab_name(project.rln)
        return web.Response(body=pdf, content_type='application/pdf',
                            headers={'Content-Disposition': f'attachment; filename="{name}_{params.pdf_schema_file}"',
                                     'Cache-Control': 'no-cache'})

    async def reports_post(self, request):
        """The downloads of the Archives page of the portal (instructors): the spreadsheet of
        ``sre sheet`` (``sheet``), the zip of the PDF reports and their summary of ``sre
        outline`` (``outline``) or that summary spreadsheet alone (``summary``, what ``sre
        outline -o`` gives), built by a privileged ``sre report`` from the JSON archive
        records of the body (``{"records": [...], "options": {...}}``: the records of
        ``SRE.archive_summary.archive_record`` the portal rebuilt from its database, the options
        turned into the flags of the command by ``reports.report_flags``), in the language of the
        instructor, answered as a download named by ``reports.report_filename``.  The body is
        read with its own cap (``reports.MAX_REPORT_BODY``, above the app's limit meant for the
        answers).  No project is touched."""
        identity = request[IDENTITY_KEY]
        if not identity.is_instructor:
            raise AccessError(403, "instructors only")
        kind = request.match_info['kind']
        if kind not in reports.KINDS:
            raise AccessError(404, "unknown report")
        if request.content_length is not None and request.content_length > reports.MAX_REPORT_BODY:
            raise AccessError(413, "the report request is too big")
        try:
            body = await request.clone(client_max_size=reports.MAX_REPORT_BODY).read()
        except web.HTTPRequestEntityTooLarge:
            raise AccessError(413, "the report request is too big")
        def parse():
            # in a thread: the body may hold every evaluation of hundreds of projects
            records, options = reports.parse_report_request(json.loads(body))
            return records, options, json.dumps({'records': records}, separators=(',', ':')).encode('utf-8')

        try:
            records, options, stdin = await asyncio.to_thread(parse)
        except ValueError as e:
            raise AccessError(400, f"bad report request: {e}")
        lang = identity.language or None
        flags = (['--lang', lang] if lang else []) + reports.report_flags(kind, options)
        result = await self.runner.run(identity.login, sre_args('report', kind, options=flags), privileged=True,
                                       stdin=stdin, lang=lang)
        if not result.stdout:
            raise CommandError(0, "sre report gave no file", result.stderr)
        name = reports.report_filename(kind, records)
        return web.Response(body=result.stdout, content_type=reports.KINDS[kind],
                            headers={'Content-Disposition': f'attachment; filename="{name}"',
                                     'Cache-Control': 'no-cache'})

    async def log_get(self, request):
        project = self._project(request)
        if not access.log_allowed(project.info, request[IDENTITY_KEY]):
            raise AccessError(403, "no log for this project")
        try:
            offset = max(0, int(request.query.get('offset', 0)))
        except ValueError:
            raise AccessError(400, "bad offset")
        # the log from *offset* to its end, its last LOG_ANSWER_LIMIT bytes when that is more
        # ('offset': where the text sent begins).  The text goes to the browser as it is: never
        # what a link names, nor a file that has another name (`ProjectFiles.open`)
        try:
            with project.files.open(params.operations_log_name, single_name=True) as (f, st):
                offset = max(offset, st.st_size - LOG_ANSWER_LIMIT)
                f.seek(offset)
                data = f.read(LOG_ANSWER_LIMIT)
            end = offset + len(data)
        except OSError:
            data, end = b'', 0
        return web.json_response({'data': data.decode('utf-8', 'replace'), 'offset': offset, 'end': end})

    async def data_get(self, request):
        """The Data of a debug project, for an instructor (the Data tab of its page): the fields
        of ``data.json``, as `sre cat --data` prints those of an archive, and the class they
        are of.  That file holds the secrets of the lab, so who is sent it is decided here,
        before it is opened, whatever the page that asks shows: ``access.data_allowed`` (the
        instructor role, neither a spectator nor a participant, a debug project for info.json
        and for the marker file, read now).  Never kept by a browser (``no-store``)."""
        project = self._project(request)
        private = params.private_dir_name
        debug = project.files.is_file(private, params.debug_project_marker_name)
        if not access.data_allowed(project.info, request[IDENTITY_KEY], debug=debug):
            raise AccessError(403, "no data for this project")
        # by descriptors, no link followed, a regular file that has one name, up to a bound; then
        # a JSON object or nothing: the content of no other file of the host is ever sent
        try:
            content, _ = project.files.read(private, params.data_json_name, limit=DATA_LIMIT, single_name=True)
            value = parse_json(content)
            if not isinstance(value, dict):
                raise ValueError("not an object")
            kind = value.get(params.data_json_type_key)
            body = json.dumps({'type': kind if isinstance(kind, str) else '',
                               'data': value.get(params.data_json_data_key, value)})
        except (OSError, ValueError, RecursionError):
            raise AccessError(404, "the data of this project cannot be read") from None
        return web.Response(text=body, content_type='application/json', headers={'Cache-Control': 'no-store'})

    # -- answers, evaluation, states --------------------------------------------------------------

    async def answers_put(self, request):
        """The answers of the page: the owner's, or those an instructor or a participant of the
        shared project types (the owner's file, the owner's metadata kept: a non-owner never
        writes their own name there)."""
        project = self._project(request, participants=True)
        access.check_exam_action(project.exam, privileged=access.is_privileged_caller(project.rln, request[IDENTITY_KEY]))
        body = await self._read_json(request)
        patch = body.get('answers', body)
        if not isinstance(patch, dict):
            raise AccessError(400, "answers must be an object")
        self._acted(project, request[IDENTITY_KEY])
        try:
            data = await self.answers.put(project, patch, request[IDENTITY_KEY])
        except OSError as e:
            # (the project has no `answers/` directory to write in: something else is at that name)
            log.warning("cannot write the answers of %s: %s", project.rln, e)
            raise AccessError(500, "the answers could not be written")
        return web.json_response({'answers': AnswersStore.public(data, project),
                                  'answers_updated_at': data.get(params.sysreseval_answers_updated_at, '')})

    async def eval_post(self, request):
        """The student's self-evaluation (``sre --user eval --auto-eval``, cooldown and counters
        of the lab), or, for an instructor on somebody else's project, a privileged ``sre eval``
        (exo-eval marks, no cooldown, nothing counted on the student's side).  A participant of a
        shared project runs the owner's self-evaluation — the owner's cooldown and counter —, so
        its result is pushed to the pages of the owner and of the other participants
        (``_self_evaluation_event``): everybody sees the grades and the wait that follows.

        The owner of an exam project runs those the lab allows during an exam
        (``max_self_grades_in_exam``, whatever ``allow_self_grade`` says) and no other: the
        count cannot change between the check and the evaluation, nothing is awaited before the
        lock is taken.  None left is an answer without grades, like a refusal of the cooldown.

        While it runs the open pages of the project are told (``_tell_evaluation``: who started
        it and since when; an instructor's evaluation to the instructors alone), and told its
        end last, after its result: a page never shows its button between the two."""
        project = self._project(request, participants=True)
        identity = request[IDENTITY_KEY]
        privileged = access.is_privileged_caller(project.rln, identity)
        of_exam = project.exam is not None and not privileged
        if not privileged and not of_exam:
            access.check_self_grade(project.info)
        access.check_not_exam(self.pub_dir)
        self_evals = project.exam_self_evals() if of_exam else None
        if of_exam:
            check_self_eval(project.exam, self_evals)
        self._acted(project, identity)
        if self_evals is not None and self_evals[KEY_LEFT] == 0:
            return web.json_response(self._evaluation_answer(project, {'grades': None}, identity, privileged=False))
        if project.lock.locked():
            raise AccessError(409, "the project is busy")
        running = None
        try:
            async with project.lock:
                running = project.evaluation = RunningEvaluation(by=identity, privileged=privileged)
                await self._tell_evaluation(project, running)
                if privileged:
                    result = await self.runner.run(identity.login, sre_args('eval', project.rln), privileged=True,
                                                   lang=identity.language)
                else:
                    result = await self.runner.run(project.owner,
                                                   sre_args('eval', project.rln, options=['--auto-eval']),
                                                   lang=identity.language)
            try:
                data = json.loads(result.stdout.decode('utf-8', 'replace'))
            except ValueError:
                raise CommandError(0, "sre eval gave no JSON", result.stderr)
            if data.get('grades') is not None:   # a self-evaluation refused by the cooldown wrote no archive
                await self._evaluated(project)
            if not privileged:
                await self.registry.broadcast(
                    project, lambda other, p=project, d=data, by=identity: self._self_evaluation_event(p, d, by, other),
                    only=lambda other, p=project, by=identity: self._student_of(p, other) and other.login != by.login)
        finally:
            if running is not None:
                # its own record only: the lock is free since the command ended, and another
                # evaluation may have started
                if project.evaluation is running:
                    project.evaluation = None
                await self._tell_evaluation(project, running)
        return web.json_response(self._evaluation_answer(project, data, identity, privileged=privileged))

    async def _tell_evaluation(self, project: Project, running: RunningEvaluation):
        """The ``evaluation_running`` event, at the start and at the end of *running*: the
        pages that are told of that evaluation learn what runs on the project now, each as it
        is told (``Project.evaluation_for``: the evaluation, or ``None`` once it is over), and the
        owner during an exam how many self-evaluations are left."""
        await self.registry.broadcast(
            project, lambda other, p=project: {'t': EVENT_EVALUATION_RUNNING, 'evaluation': p.evaluation_for(other),
                                               params.exam_self_evals_keyword: self._exam_self_evals(p, other)},
            only=lambda other, r=running: access.told_of_evaluation(other, privileged=r.privileged))

    def _evaluation_answer(self, project: Project, data: dict, identity: Identity, *, privileged: bool) -> dict:
        """What ``sre eval`` printed, with its table in the language of *identity*.  The
        penalties of the hints shown are those of the evaluation that ran: of a self-evaluation,
        or of the instructor's (*privileged*: the exo-eval grades)."""
        rows, header = [], []
        if data.get('grades') is not None:
            translate = translator(identity.language, self.localedirs)
            debug = bool(project.info.get('debug_project', False))
            scope = params.EXO_EVAL_SCOPE if privileged else params.SELF_EVAL_SCOPE
            grades = data.get('grades', [])
            rows = rows_to_json(build_evaluation_rows(
                grades, data.get('grade_parts', []) or [], mark=data.get('mark'),
                maximum_mark=data.get('maximum_mark'), debug=debug,
                lang_priority=lang_priority(identity, project.info), translate=translate, scope=scope))
            header = header_labels(debug=debug, translate=translate,
                                   hint_columns=hint_columns(grades, debug=debug, scope=scope))
        return {'result': data, 'rows': rows, 'header': header,
                params.exam_self_evals_keyword: self._exam_self_evals(project, identity),
                'delay_before_self_grade': 0 if privileged else data.get('delay_before_self_grade', 0)}

    @staticmethod
    def _student_of(project: Project, identity: Identity) -> bool:
        """The owner of the project or a participant of it: never an instructor helping."""
        return identity.login == project.owner or access.is_participant(project.rln, identity)

    def _self_evaluation_event(self, project: Project, data: dict, by: Identity, identity: Identity) -> dict:
        """The ``self_evaluation`` event: the self-evaluation *by* just ran, as the page of
        *identity* shows it (the answer of ``POST eval`` in their language, and who ran it)."""
        return {'t': EVENT_SELF_EVALUATION, 'by': {'login': by.login, 'fullname': by.fullname},
                **self._evaluation_answer(project, data, identity, privileged=False)}

    async def state_post(self, request):
        project = self._project(request, participants=True)
        identity = request[IDENTITY_KEY]
        state = request.match_info.get('state', '')
        access.check_state(project.info, state, identity)
        access.check_not_exam(self.pub_dir)
        privileged = access.is_privileged_caller(project.rln, identity)
        access.check_exam_action(project.exam, privileged=privileged, during=True)
        self._acted(project, identity)
        if project.lock.locked():
            raise AccessError(409, "the project is busy")
        async with project.lock:
            await self.runner.run(identity.login if privileged else project.owner, sre_args('state', project.rln, state),
                                  privileged=privileged, lang=identity.language)
        answers = await self.answers.consume_cheat(project)
        if answers is None:
            answers = self.answers.read(project)
        return web.json_response({'ok': True, 'answers': AnswersStore.public(answers, project)})

    async def hints_post(self, request):
        """A level of the hints of a question taken by the student of the project: its owner, or
        a participant of the shared project (``sre --user hint`` as the owner).  ``sre`` writes
        the level in the private log of the project and its text in info.json; until then no
        answer of the agent holds that text, since info.json does not.  Body ``{question: <hash>,
        level: <n>}``; the answer says whether the level was taken now (``revealed``; false for
        one taken before: a second click) and carries the view of the project with its text.

        Never for an instructor on somebody else's project (what a hint costs is the student's
        to decide, and it is written in their archives), nor for a student watching a
        presentation.  The levels of a question are taken in order: 409 for a level beyond the
        next one.  During an exam as outside one (the lab decides what a hint costs); not once
        the exam of the project is over.  One at a time per project, whatever evaluation runs."""
        project = self._project(request, participants=True)
        identity = request[IDENTITY_KEY]
        if identity.spectator or access.is_privileged_caller(project.rln, identity):
            raise AccessError(403, "the hints of a project are taken by its student")
        access.check_exam_action(project.exam, privileged=False)
        body = await self._read_json(request)
        question, level = access.check_hint(project.info, body.get('question'), body.get('level'))
        self._acted(project, identity)
        async with project.hints_lock:
            # what the project holds now (a level taken a moment ago, from another page or
            # from the local GUI)
            await self.registry.reload_info(project)
            question, level = access.check_hint(project.info, question, level)
            taken = next(hints_log.of_question(q)[1] for q in project.info.get('questions', [])
                         if isinstance(q, dict) and q.get('question_hash') == question)
            if level > taken + 1:
                raise AccessError(409, "the hints of a question are taken in order")
            result = await self.runner.run(project.owner, sre_args('hint', project.rln, question, level),
                                           lang=identity.language)
            await self.registry.reload_info(project)
        try:
            said = json.loads(result.stdout.decode('utf-8', 'replace'))
        except ValueError:
            said = None
        if not isinstance(said, dict):
            raise CommandError(0, "sre hint gave no JSON", result.stderr)
        return web.json_response({'ok': True, 'question': question, 'level': level,
                                  'levels': said.get('levels'), 'revealed': said.get('revealed') is True,
                                  'project': self._view(project, identity)})

    # -- the hints a student took in their other projects of a lab (the portal alone) ------------

    def _hints_report(self) -> list:
        """The levels of hints taken in each project of the host whose lab has hints, a project
        of the Qt GUI as well as one of the web site, and which of the latter nobody uses
        (``hinttransfer.report``)."""
        return hinttransfer.report(self.registry.projects.values(), shown_for=self.hints_shown_for)

    async def hints_report(self, request):
        """What the portal asks when the ``hints_serial`` of the status changed.  Hashes of
        questions and numbers of levels, never a text."""
        rows = self._hints_report()
        return web.json_response({HINTS_SERIAL: hinttransfer.serial_of(rows), HINTS_PROJECTS: rows})

    async def hints_given(self, request):
        """The portal gives a project the hints its student took in their other projects of the
        same lab: a privileged ``sre transfer-hints``, which writes in the log of the project
        the levels it lacks among those the period of its lab allows, and nothing twice.  The
        open pages follow (the ``info`` event, as after a hint).  Answers ``{added}``, or
        ``{skipped: why}`` for a project that is given nothing: one no longer here, one being
        closed, one whose exam is over (what its student did during the exam stays as it was).
        One at a time per project, with the hints its own student takes."""
        body = await self._read_json(request)
        rln = body.get(HINTS_RLN)
        if not isinstance(rln, str) or not rln:
            raise AccessError(400, "rln must be a running lab name")
        try:
            given = hinttransfer.given_of(body.get(HINTS_GIVEN))
        except ValueError as e:
            raise AccessError(400, str(e))
        project = self.registry.projects.get(rln)
        if project is None:
            return web.json_response({HINTS_SKIPPED: hinttransfer.SKIPPED_GONE})
        if project.closing:
            return web.json_response({HINTS_SKIPPED: hinttransfer.SKIPPED_CLOSING})
        if project.exam_over:
            return web.json_response({HINTS_SKIPPED: hinttransfer.SKIPPED_EXAM_OVER})
        if not given:
            return web.json_response({HINTS_ADDED: 0})
        async with project.hints_lock:
            try:
                result = await self.runner.run(
                    TRANSFER_USER, sre_args('transfer-hints', project.rln), privileged=True,
                    stdin=json.dumps({HINTS_GIVEN: given}).encode('utf-8'), timeout=self.cfg.timeouts['hint'])
            finally:
                # also after a failure: the levels written before it are in the log
                await self.registry.reload_info(project)
        try:
            said = json.loads(result.stdout.decode('utf-8', 'replace'))
        except ValueError:
            said = None
        added = said.get(HINTS_ADDED) if isinstance(said, dict) else None
        if isinstance(added, bool) or not isinstance(added, int) or added < 0:
            raise CommandError(0, "sre transfer-hints gave no JSON", result.stderr)
        return web.json_response({HINTS_ADDED: added})

    # -- the exam of a project -------------------------------------------------------------------

    async def _exam_changed(self, project: Project):
        """After a change of the exam of a project (set, moved, ended, removed): the periodic
        evaluation planned again, the state file and the answers metadata (the exam fields)
        written, the open pages told (the ``exam`` event, then ``info``: the tabs changed).  An
        exam project is never shared: the terminals of the participants are closed (the portal
        ends the sharing itself; this is the agent's own guard)."""
        self._sync_recorders(project)
        if project.exam is not None:
            await self._drop_participants(project)
        self.schedulers.arm(project)
        self.registry.write_state(project, force=True)
        try:
            await self.answers.rewrite_kept(project)
        except OSError as e:
            log.warning("cannot write the answers metadata of %s: %s", project.rln, e)
        await self.registry.broadcast(project, {'t': EVENT_EXAM, 'ended': project.exam_over,
                                                'exam': exam_view(project.exam)})
        await self.registry.broadcast(project, lambda identity, p=project: self._info_event(p, identity))

    def _sync_recorders(self, project: Project):
        """The live terminals of a project recorded while its exam asks for it and has not ended
        (``recorder.py``), whoever opened them, those opened before it was an exam project
        included; the recordings ended otherwise.  A recording that stopped on an error is begun
        again here, in a new file."""
        recorded = exam_is_recorded(project.exam)
        for session in list(project.terminals.values()):
            if not recorded:
                session.stop_recording()
            elif not session.recorded and session.alive:
                cols, rows = session.size
                try:
                    session.record(SessionRecorder(project.files, session.device, login=session.created_by,
                                                   project_owner=project.owner, cols=cols, rows=rows,
                                                   owner=self.exam_file_owner))
                except OSError as e:
                    log.warning("terminal %s/%s is not recorded: %s", project.rln, session.device, e)

    async def _drop_participants(self, project: Project):
        """The terminal clients of the participants of a shared project closed."""
        for session in list(project.terminals.values()):
            for client in list(session.clients.values()):
                if access.is_participant(project.rln, client.identity):
                    with contextlib.suppress(Exception):
                        await client.close(WS_FORBIDDEN, "an exam project is never shared")

    async def _exam_ended(self, project: Project):
        """The schedulers ended the exam of a project: the display clients are cut, the pages told."""
        await self.displays.disconnect(project, WS_DISPLAY_GONE, "the exam is over")
        await self._exam_changed(project)

    def _exam_project(self, request) -> Project:
        project = self._project(request, touch=False)
        if not request[IDENTITY_KEY].is_instructor:
            raise AccessError(403, "instructors only")
        return project

    async def exam_put(self, request):
        """The portal sets or moves the exam of a project (instructors; the project must be one
        this agent manages): the object replaces the previous one; a new end in the future on an
        ended exam resumes it (``ended_at`` dropped), else what the end recorded is kept."""
        project = self._exam_project(request)
        if not project.managed:
            raise AccessError(409, "this project is not managed by the agent")
        exam, skew = parse_exam(await self._read_json(request))
        self._log_skew(project.rln, exam, skew)
        previous = project.exam
        if exam_is_over(previous):
            end = end_epoch(exam)
            if end is None or end <= time.time():
                for key in (KEY_ENDED_AT, KEY_FINAL_EVAL_AT):
                    if key in previous:
                        exam[key] = previous[key]
            else:
                log.info("exam %s of %s resumed until %s", exam.get('id'), project.rln, exam.get('end_at'))
        project.exam = exam
        project.exam_retry_at = None
        await self._exam_changed(project)
        return web.json_response({'ok': True, 'exam': exam_view(project.exam)})

    async def exam_delete(self, request):
        """The exam of a project removed (instructors): a plain project again; nothing to do
        when it had none."""
        project = self._exam_project(request)
        if project.exam is not None:
            project.exam = None
            project.exam_retry_at = None
            await self._exam_changed(project)
        return web.json_response({'ok': True, 'exam': None})

    # -- the exam of the host ----------------------------------------------------------------------
    # ``exam.json`` written for an exam of the web site that lists this machine (``hostexam.py``):
    # what ``sre set-exam`` / ``sre del-exam`` do by hand.  The Qt GUI of the student logged in
    # does the rest (pre-start, start, evaluations, end), as with a file set by hand.

    def host_exam_view(self) -> dict | None:
        """The exam file of the host for the status (``null`` without one); what was read last
        while a command of the CLI is rewriting it."""
        state, data = hostexam.read(self.pub_dir)
        if state != hostexam.UNREADABLE:
            self._host_exam_view = hostexam.view(data)
        return self._host_exam_view

    @staticmethod
    def _host_exam_instructor(request) -> Identity:
        identity = request[IDENTITY_KEY]
        if not identity.is_instructor:
            raise AccessError(403, "instructors only")
        return identity

    async def host_exam_put(self, request):
        """The portal sets or updates the exam of this host (instructors): ``exam.json`` written
        for the definition sent, merged into the file there (the progress the GUI recorded is
        kept).  400 on a bad definition, 404 on a lab this host does not have, 409 when the
        file belongs to somebody else (set by hand, another exam, another portal) or when
        projects of an exam of the web site run here and the file is not this exam's yet, 503
        while the agent restarts or the file cannot be read; nothing is written for a
        definition already there (same ``rev``)."""
        identity = self._host_exam_instructor(request)
        if self.restarting is not None:
            raise AccessError(503, "the agent is restarting, please retry in a moment")
        spec, skew = hostexam.parse_host_exam(await self._read_json(request))
        labs = await self.all_labs(identity.login)
        known = {entry.get(params.lab_list_name_key) for entry in labs if isinstance(entry, dict)
                 and entry.get(params.lab_list_kind_key, params.lab_list_kind_lab) == params.lab_list_kind_lab}
        for lab, _ in spec[hostexam.KEY_LABS]:
            if lab not in known:
                raise AccessError(404, f"unknown lab {lab}")
        async with self._host_exam_lock:
            state, data = hostexam.read(self.pub_dir)
            hostexam.check_ours(state, data, spec[hostexam.KEY_ID], spec[hostexam.KEY_ORIGIN])
            if state == hostexam.ABSENT:
                exams = self._exam_projects()
                if exams:
                    raise AccessError(409, f"{exams} exam project(s) of the web site run on this host")
            marker = hostexam.marker_of(data) if data is not None else None
            if marker is None or marker.get(params.exam_web_rev) != spec[hostexam.KEY_REV]:
                if skew is not None and abs(skew) > SKEW_WARNING:
                    log.warning("exam %s of the host: the portal's clock is %.1f s off this host",
                                spec[hostexam.KEY_ID], skew)
                data = await asyncio.to_thread(hostexam.write, self.pub_dir, spec, owner=self.exam_file_owner)
                log.info("exam %s %r of the web site %s on this host by %s", spec[hostexam.KEY_ID],
                         spec[hostexam.KEY_TITLE], "set" if state == hostexam.ABSENT else "updated", identity.login)
            self._host_exam_view = hostexam.view(data)
        return web.json_response({'ok': True, 'exam': self._host_exam_view})

    async def host_exam_delete(self, request):
        """The exam ``?id=`` of the web site taken off this host (instructors): ``exam.json``
        removed, the projects left as plain ones; nothing to do without a file; 409 when the
        file belongs to somebody else, 503 when it cannot be read.  With ``close=1`` the exam is
        closed first (``_close_host_exam``) and the file removed last, when every project
        stopped: 502 otherwise, the file still there, so that the portal asks again."""
        identity = self._host_exam_instructor(request)
        exam_id = request.query.get('id', '')
        close = request.query.get('close', '') in ('1', 'true')
        async with self._host_exam_lock:
            state, data = hostexam.read(self.pub_dir)
            if state == hostexam.ABSENT:
                self._host_exam_view = None
                return web.json_response({'ok': True, 'exam': None, 'closed': 0, 'failed': 0})
            hostexam.check_ours(state, data, exam_id, request.query.get('origin') or None)
            closed = failed = 0
            if close:
                closed, failed = await self._close_host_exam(identity, data)
            if failed:
                raise AccessError(502, f"{failed} project(s) of the exam could not be stopped")
            await asyncio.to_thread(hostexam.remove, self.pub_dir, self.exam_file_owner)
            self._host_exam_view = None
            log.info("exam %s of the web site removed from this host by %s%s", exam_id, identity.login,
                     f" ({closed} project(s) closed)" if close else "")
        return web.json_response({'ok': True, 'exam': None, 'closed': closed, 'failed': failed})

    async def _close_host_exam(self, identity: Identity, data: dict) -> tuple:
        """The exam of the host closed, ``exam.json`` still there: the final evaluation when it
        is missing (a privileged ``sre end-exam``: the exam started and its end was not recorded
        since — a machine closed while it runs, or an exam resumed, which the GUI ends once
        only), then the projects of its labs this agent does not manage (those of the Qt GUI)
        stopped, ``HOST_EXAM_STOPS`` at a time, each once no evaluation runs on it any more (the
        ``end-exam`` the GUI launched at the end).  Never a wipe: the projects of the web users
        of this host are left alone.  ``(closed, failed)``."""
        if hostexam.needs_final_evaluation(data):
            try:
                await self.runner.run(identity.login, sre_args('end-exam'), privileged=True,
                                      timeout=self.cfg.timeouts['eval'])
                self.results.invalidate()
            except (CommandError, FileNotFoundError) as e:
                log.warning("the final evaluation of the exam of the host failed: %s", e)
        with contextlib.suppress(Exception):
            await self.registry.tick()
        labs = hostexam.lab_names(data)
        projects = [p for p in self.registry.projects.values() if not p.managed and not p.closing and p.lab_name in labs]
        stops = asyncio.Semaphore(HOST_EXAM_STOPS)

        async def stop(project: Project):
            async with stops:
                await self._evaluation_over(project)
                await self.schedulers.close_project(project, evaluate=False, privileged_as=identity.login)

        results = await asyncio.gather(*(stop(p) for p in projects), return_exceptions=True)
        failed = sum(1 for r in results if isinstance(r, BaseException))
        with contextlib.suppress(Exception):
            await self.registry.tick()
        return len(projects) - failed, failed

    async def _evaluation_over(self, project: Project):
        """Wait for the evaluation running on a project (the lock file of ``sre eval``, which
        names its process), at most the timeout of an evaluation: a stop under it leaves a
        bogus archive."""
        lock = (params.private_dir_name, params.eval_in_progress_name)
        deadline = time.monotonic() + self.cfg.timeouts['eval']
        while time.monotonic() < deadline:
            try:
                content, _ = project.files.read(*lock, limit=EVAL_LOCK_LIMIT)
                pid = int(content.decode('ascii', 'replace').strip() or 0)
                os.kill(pid, 0)
            except (OSError, ValueError):
                return          # no lock, or the lock of a process that is gone
            await asyncio.sleep(EVAL_LOCK_POLL)

    async def evaluation_get(self, request):
        """Instructors: the last archived evaluation of the project (exo-eval scope), as rows of
        the evaluation table, with the errors of the run and the hints the student had taken
        (``hints``, null for a lab without hints).  Open to every instructor, the owner
        included: the spectators of a presentation carry the presenter's identity, who may be an
        instructor presenting their own project.  The owner's page itself never asks for it: it
        keeps the table of its own self-evaluation (letters when the lab hides the marks, which
        no archive holds)."""
        project = self._project(request, touch=False)
        identity = request[IDENTITY_KEY]
        if not identity.is_instructor:
            raise AccessError(403, "instructors only")
        found = await self.results.archive(project.rln)
        if found is None:
            raise AccessError(404, "no archived evaluation")
        summary, raw = found
        debug = project.debug
        translate = translator(identity.language, self.localedirs)
        grades = exo_grade_list(raw, debug=debug)
        rows = rows_to_json(build_evaluation_rows(
            grades, raw.get('grade_parts') or [], mark=summary.mark,
            maximum_mark=summary.maximum_mark, debug=debug, lang_priority=lang_priority(identity, project.info),
            translate=translate, scope=params.EXO_EVAL_SCOPE))
        with_hints = hint_columns(grades, debug=debug, scope=params.EXO_EVAL_SCOPE)
        body = summary.to_json()
        body.update({'rows': rows, 'header': header_labels(debug=debug, translate=translate, hint_columns=with_hints),
                     'error_count': summary.errors, 'warning_count': summary.warnings,
                     'errors': error_entries(raw.get('errors')),
                     # the hints the student had taken at that evaluation (null: a lab without hints)
                     'hints': self._hint_events(raw, lang_priority(identity, project.info))})
        return web.json_response(body)

    async def evaluations_list(self, request):
        """Instructors: every running project of the lab ``?lab=`` on the host with the elements
        of its last archived evaluation (the lab summary of the Watch page: the browser matches
        the elements across the projects by their ``key``).  The lab is given by the
        ``canonical_lab`` of the Watch rows (the file really run: the projects started through
        a symbolic link to it belong to it) or by a plain lab name.  One row per project: ``owner``,
        ``fullname`` / ``group`` (the answers metadata), ``managed`` (the portal completes the
        name of an unmanaged project's owner from the directory, as on the Watch rows),
        ``last_eval`` (the summary, or null) and
        ``elements`` / ``parts`` of ``SRE.archive_summary.lab_elements`` (null without archive;
        the exo-eval scope for every project, a debug one included, so that the columns match).
        The idle clocks are left alone."""
        identity = request[IDENTITY_KEY]
        if not identity.is_instructor:
            raise AccessError(403, "instructors only")
        lab = request.query.get('lab', '')
        if not lab:
            raise AccessError(400, "a lab is expected")
        projects = [p for p in self.registry.visible_to(identity, all_projects=True) if lab in (p.lab_name, p.canonical_lab)]
        rows = []
        for p in sorted(projects, key=lambda p: (p.owner, p.started, p.rln)):
            answers = self.answers.read(p)
            row = {'running_lab_name': p.rln, 'owner': p.owner, 'started_at': p.started,
                   'fullname': str(answers.get(params.fullname_keyword, '') or ''),
                   'group': str(answers.get(params.group_keyword, '') or ''),
                   'managed': p.managed, 'last_eval': None, 'elements': None, 'parts': None}
            found = await self.results.archive(p.rln)
            if found is not None:
                summary, raw = found
                row['last_eval'] = summary.to_json()
                row['elements'], row['parts'] = lab_elements(raw, lang_priority=lang_priority(identity, p.info))
            rows.append(row)
        return web.json_response(rows)

    async def archives_list(self, request):
        """The collector of the portal (the token alone, no user behind it): the archives of
        the host (the directories of the archive index, ``params.archive_dirs``) whose file name
        is greater than ``?after=`` (``''``: every one), in the order of the names (their
        14-digit prefix: chronological), ``?limit=`` of them (``ARCHIVES_PAGE`` by default,
        ``ARCHIVES_PAGE_MAX`` at most) read in a thread and given as the records of
        ``SRE.archive_summary.archive_record`` plus ``managed`` (whether the project is one the
        agent manages, while it runs) and ``canonical_lab`` (the lab file really run, symlinks
        resolved through the lab tree: ``SRE.utils.canonical_lab_name``, in the form of
        ``lab``); ``more`` tells whether others follow, ``last`` is the
        greatest name listed (the next ``after``: an unreadable archive, logged and skipped, is
        not listed again); ``updates`` is how many re-evaluations wait for the portal on this
        host (``archive_updates_list``).  The idle clocks are left alone."""
        after = request.query.get('after', '')
        limit = self._archives_limit(request)
        records, more, last = await asyncio.to_thread(self._archive_records, after, limit)
        for record in records:
            project = self.registry.projects.get(record['running_lab_name'])
            record['managed'] = bool(project is not None and project.managed)
            # resolved through the lab tree rather than the project: a closed project resolves too
            lab = record.get('lab') or ''
            record['canonical_lab'] = canonical_lab_name(lab.replace('/', '@')).replace('@', '/') if lab else ''
        updates = await asyncio.to_thread(web_updates.pending_count, self.updates_dir)
        return web.json_response({'archives': records, 'more': more, 'last': last, 'updates': updates})

    @staticmethod
    def _archives_limit(request) -> int:
        try:
            limit = int(request.query.get('limit', ARCHIVES_PAGE))
        except ValueError:
            raise AccessError(400, "limit must be a number")
        return max(1, min(limit, ARCHIVES_PAGE_MAX))

    async def archive_updates_list(self, request):
        """The collector of the portal (the token alone): the re-evaluations ``sre re-eval
        --update-web`` queued on this host (``SRE.web_updates``: the spool
        ``params.web_updates_dir_name`` of the public directory) for the archives named after
        ``?after=``, in the order of the archive names, ``?limit=`` of them as
        ``archives_list``.  Each is ``{'token', 'record'}``: the record of ``archive_record``
        of the re-graded archive under the name of the original one — the portal replaces the
        evaluation it holds under that name, and keeps what it knows of where it ran — and the
        token to give back once it settled it (``archive_updates_done``).  ``more`` and ``last``
        as ``archives_list``.  What the spool refused or gave up is logged."""
        after = request.query.get('after', '')
        limit = self._archives_limit(request)
        entries, more, last, dropped = await asyncio.to_thread(web_updates.pending, self.updates_dir, after, limit)
        for name, reason in dropped:
            log.warning("re-evaluation %s dropped from %s: %s", name, self.updates_dir, reason)
        return web.json_response({'updates': entries, 'more': more, 'last': last})

    async def archive_updates_done(self, request):
        """The re-evaluations the portal settled (its row replaced, or the update refused for
        good): ``{'done': [{'archive', 'token'}]}``.  An entry of the spool goes when it still
        is the version of that token; one queued again meanwhile stays for the next round.
        ``{'removed': n}``."""
        body = await self._read_json(request)
        done = body.get('done')
        if not isinstance(done, list) or not all(isinstance(d, dict) and isinstance(d.get('archive'), str)
                                                 and isinstance(d.get('token'), str) for d in done):
            raise AccessError(400, "done: a list of {archive, token} is expected")
        removed = await asyncio.to_thread(web_updates.remove, self.updates_dir,
                                          [(d['archive'], d['token']) for d in done])
        return web.json_response({'removed': removed})

    def _archive_records(self, after: str, limit: int) -> tuple:
        """``(records, more, last name)`` of the archives after *after* (a thread).  In a
        directory with subdirectories (``params.archive_dir_suffixes``) the ones that hold
        nothing named after *after* are not listed: a day before the one of *after*, unless
        something was written under it since (the archives of a project may all go to the day
        it started), and a project nothing was written in since (``archives_written_since``).
        Every one for ``''`` and for a name that starts with no date."""
        since = params.archive_day_of_name(after)
        written = archives_written_since(after) if since is not None else None
        paths = scan_archive_dirs(self.results.directories(), since=since if written is not None else None,
                                  modified_since=written)
        paths, more = archives_after(paths, after, limit)
        records = []
        for path in paths:
            try:
                records.append(archive_record(read_archive(path), path))
            except Exception as e:
                log.warning("cannot read the archive %s: %s", path, e)
        last = os.path.basename(paths[-1]) if paths else ''
        return records, more, last

    # -- WebSockets -----------------------------------------------------------------------------

    async def events_ws(self, request):
        """The events of a project pushed to an open page.  The page sends two kinds of frames:
        ``{"t": "activity", "ago": <seconds>}`` when its user pressed a key, clicked or scrolled
        (``activity_ago``), which is an action of the owner when the page is the owner's, and
        ``{"t": "links", "on": true|false}`` when its Networks tab comes on the screen or leaves
        it (``links.py``)."""
        project = self._project(request, participants=True)
        identity = request[IDENTITY_KEY]
        ws = web.WebSocketResponse(heartbeat=WS_HEARTBEAT)
        await ws.prepare(request)
        self._event_sockets.add(ws)
        sub = self.registry.subscribe(project, ws.send_json, identity)
        try:
            await self.links.tell(project, sub)
            async for msg in ws:
                if msg.type in (WSMsgType.ERROR, WSMsgType.CLOSE):
                    break
                project.touch()
                if msg.type == WSMsgType.TEXT:
                    links_on = links_frame(msg.data)
                    if links_on is not None:
                        await self.links.set(project, sub, links_on)
                        continue
                    ago = activity_ago(msg.data)
                    if ago is not None:
                        self._acted(project, identity, ago)
        finally:
            self._event_sockets.discard(ws)
            self.registry.unsubscribe(project, sub)
            self.links.left(project, sub)
        return ws

    async def terminal_ws(self, request):
        """A terminal on a device: a new ``sre connect`` session, or (``?join=<id>``) one more
        browser on a live session of the project (``terminals.TerminalSession``: everybody types
        into the same pty and sees the same output).  A session of a non-owner instructor runs
        ``sre connect`` privileged (every listed device opens); ``?private=1`` (instructors) keeps
        it out of the student's list, and a session on a device the student may not open
        themself (``access.device_open_to_students()``: a closed machine or switch, a hidden
        machine) is private whatever the query asks, since a join skips the device check (the
        ``ready`` frame says ``private``).  ``?readonly=1`` with ``join`` attaches a read-only client
        (a spectator of a presentation): its frames are ignored, it is told the size of the pty
        (``cols`` / ``rows`` in ``ready``, then ``{"t": "size"}`` frames), it has its own cap.
        The text frame ``{"t": "close"}`` says the user closed the terminal: the session ends at
        once when nobody else types in it; a socket that just goes away (a page closed, reloaded
        or cut) leaves the session lingering for ``terminals_linger`` seconds, for a page to join
        it again.  At a cap, the lingering session that has waited longest gives way."""
        project = self._project(request, participants=True)
        identity = request[IDENTITY_KEY]
        device = request.match_info.get('device', '')
        q = request.query
        ws = web.WebSocketResponse(protocols=(TERMINAL_SUBPROTOCOL,), heartbeat=WS_HEARTBEAT, max_msg_size=1 << 20)
        session = None
        privileged = private = False
        readonly = q.get('readonly', '') in ('1', 'true')
        try:
            access.check_not_exam(self.pub_dir)
            access.check_exam_action(project.exam, privileged=access.is_privileged_caller(project.rln, identity))
            if project.closing:
                raise AccessError(404, "the project is closing")
            join = q.get('join', '')
            if readonly and not join:
                raise AccessError(403, "a read-only terminal must join a session")
            if join:
                session = project.terminals.get(join)
                if session is None or session.closing or session.device != device:
                    raise AccessError(404, "this terminal is gone")
                if identity.spectator and not access.device_shown(project.info, device, identity):
                    # a student watching a presentation: no terminal of a device they are not
                    # shown (a hidden machine of a debug project), answered like a session gone
                    raise AccessError(404, "this terminal is gone")
                if not session.visible_to(identity):
                    raise AccessError(403, "private terminal")
                if readonly:
                    if session.viewer_count() >= MAX_READONLY_CLIENTS_PER_SESSION:
                        raise AccessError(429, "too many viewers on this terminal")
                elif session.writer_count() >= MAX_CLIENTS_PER_SESSION:
                    raise AccessError(429, "too many viewers on this terminal")
            else:
                private = q.get('private', '') in ('1', 'true')
                if private and not identity.is_instructor:
                    raise AccessError(403, "private terminals are for instructors")
                privileged = access.is_privileged_caller(project.rln, identity)
                access.check_device(project.info, device, identity, connect_all=privileged)
                if privileged and not access.device_open_to_students(project.info, device):
                    private = True   # opened thanks to the privileged call only: never offered to the student
                if project.terminals_on(device) >= self.cfg.terminals_per_device:
                    self._evict_lingering(project, device)
                if project.terminal_count() >= self.cfg.terminals_per_project:
                    self._evict_lingering(project, None)
                if (project.terminal_count() >= self.cfg.terminals_per_project
                        or project.terminals_on(device) >= self.cfg.terminals_per_device):
                    raise AccessError(429, "too many terminals")
        except AccessError as e:
            await ws.prepare(request)
            await ws.send_json({'t': 'error', 'message': e.message})
            await ws.close(code={403: WS_FORBIDDEN, 404: WS_NOT_FOUND, 429: WS_LIMIT}.get(e.status, WS_FORBIDDEN),
                           message=e.message.encode())
            return ws
        await ws.prepare(request)
        cols, rows = self._size(q)
        if session is None:
            user = identity.login if privileged else project.owner
            env = build_env(user, privileged=privileged, term='xterm-256color', lang=identity.language)
            if project.exam_running:
                # the exam says whether its terminals are recorded, not the lab; the agent records them
                env[params.recorder_env_variable] = '1'
            env.update(self.runner.extra_env)
            session = TerminalSession(
                self._new_terminal_id(project), device,
                build_argv(self.cfg.sre_exe, sre_args('connect', project.rln, device), privileged=privileged), env,
                created_by=identity.login, private=private, cols=cols, rows=rows, linger=self.cfg.terminals_linger,
                on_change=lambda: self._terminals_changed(project),
                on_closed=lambda s: self._terminal_closed(project, s), on_activity=project.touch)
            project.terminals[session.id] = session
            try:
                await session.start()
            except OSError as e:
                project.terminals.pop(session.id, None)
                await ws.send_json({'t': 'error', 'message': f"cannot start the terminal: {e}"})
                await ws.close(code=WS_NOT_FOUND)
                return ws
            self._sync_recorders(project)
            log.info("terminal %s/%s opened for %s%s%s", project.rln, device, identity.login,
                     " (privileged)" if privileged else "", " (private)" if private else "")
            self._terminals_changed(project)
        else:
            log.info("terminal %s/%s joined by %s%s", project.rln, device, identity.login,
                     " (read-only)" if readonly else "")

        async def close_client(code: int, message: str):
            with contextlib.suppress(Exception):
                await ws.close(code=code, message=message.encode())

        client = session.attach(identity, send_bytes=ws.send_bytes, send_json=ws.send_json, close=close_client,
                                cols=cols, rows=rows, readonly=readonly)
        await ws.send_json({'t': 'ready', 'session': session.id, 'device': session.device,
                            'clients': session.writer_count(), 'viewers': session.viewer_count(),
                            'cols': session.size[0], 'rows': session.size[1], 'readonly': readonly,
                            'joined': bool(q.get('join', '')), 'private': session.private})
        pump = asyncio.ensure_future(session.pump(client))
        ended = False          # the user closed the terminal (its ×): no linger
        try:
            async for msg in ws:
                if msg.type in (WSMsgType.ERROR, WSMsgType.CLOSE):
                    break
                if readonly:
                    continue           # a viewer: nothing it sends reaches the pty
                if msg.type == WSMsgType.BINARY:
                    session.type_in(msg.data)
                    project.touch()
                    self._acted(project, identity)
                elif msg.type == WSMsgType.TEXT:
                    try:
                        obj = json.loads(msg.data)
                    except ValueError:
                        continue
                    if isinstance(obj, dict) and obj.get('t') == 'resize':
                        c, r = self._size({'cols': obj.get('cols'), 'rows': obj.get('rows')})
                        session.resize_client(client, c, r)
                    elif isinstance(obj, dict) and obj.get('t') == 'input' and isinstance(obj.get('data'), str):
                        session.type_in(obj['data'].encode('utf-8'))
                        project.touch()
                        self._acted(project, identity)
                    elif isinstance(obj, dict) and obj.get('t') == 'close':
                        # a participant of a shared project ends the terminals they opened; on
                        # somebody else's they only leave (the session lingers for its owner)
                        ended = session.created_by == identity.login or not access.is_participant(project.rln, identity)
                        break
        finally:
            pump.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await pump
            # the last writer leaving: the session lingers, or ends when the user closed it
            session.detach(client, end=ended)
            log.info("terminal %s/%s left by %s", project.rln, device, identity.login)
        return ws

    def _evict_lingering(self, project: Project, device: str | None):
        """At a cap: the lingering session (nobody typing in it) of *device* (or of the whole
        project) that has waited longest gives way to the new terminal; nothing when none lingers
        (the cap then holds).  The session leaves the count at once, its close goes on behind."""
        candidates = [s for s in project.terminals.values()
                      if getattr(s, 'lingering', False) and not s.closing and (device is None or s.device == device)]
        if not candidates:
            return
        session = min(candidates, key=lambda s: s.linger_until or 0.0)
        project.terminals.pop(session.id, None)       # _terminal_closed then finds nothing to pop
        log.info("terminal %s/%s of %s evicted: the cap is reached", project.rln, session.device, session.created_by)
        asyncio.ensure_future(session.close())
        self._terminals_changed(project)

    @staticmethod
    def _new_terminal_id(project: Project) -> str:
        while True:
            session_id = secrets.token_urlsafe(6)
            if session_id not in project.terminals:
                return session_id

    def _terminals_changed(self, project: Project):
        """Push the list of live sessions to the subscribers of the project, once per loop turn
        however many changes happen in it."""
        if project._terminals_push_pending:
            return
        project._terminals_push_pending = True
        asyncio.get_running_loop().call_soon(lambda: asyncio.ensure_future(self._push_terminals(project)))

    async def _push_terminals(self, project: Project):
        project._terminals_push_pending = False
        await self.registry.broadcast(project, lambda identity, p=project: {
            't': EVENT_TERMINALS, 'terminals': p.terminal_list(identity)})

    def _terminal_closed(self, project: Project, session):
        if project.terminals.pop(session.id, None) is not None:
            self._terminals_changed(project)

    # -- the virtual desktop ---------------------------------------------------------------------

    async def display_get(self, request):
        project = self._project(request, participants=True)
        return web.json_response(self.displays.status(project, access.display_available(project.info,
                                                                                         request[IDENTITY_KEY])))

    async def display_post(self, request):
        """The X server of the project, started (again) if needed."""
        project = self._project(request, participants=True)
        identity = request[IDENTITY_KEY]
        access.check_display(project.info, identity)
        access.check_not_exam(self.pub_dir)
        access.check_exam_action(project.exam, privileged=access.is_privileged_caller(project.rln, identity))
        if project.closing or project.display is None:
            raise AccessError(404, "no display for this project")
        try:
            await self.displays.ensure(project)
        except DisplayError as e:
            raise AccessError(503, str(e))
        return web.json_response(self.displays.status(project, True))

    async def display_ws(self, request):
        """The RFB stream of the X server of the project, for noVNC: binary frames only, raw bytes
        both ways; a failure is a close code (4403 / 4404 like the terminals, 4500 when the X
        server is not there), never a text frame.  ``?readonly=1`` (a spectator of a
        presentation): the client messages go through ``RfbInputFilter`` (the handshake and the
        update requests pass, the input and the desktop changes are dropped, anything else
        closes the socket with 4403)."""
        project = self._project(request, participants=True)
        identity = request[IDENTITY_KEY]
        readonly = request.query.get('readonly', '') in ('1', 'true')
        rfb_filter = RfbInputFilter() if readonly else None
        ws = web.WebSocketResponse(protocols=(DISPLAY_SUBPROTOCOL,), heartbeat=WS_HEARTBEAT, max_msg_size=1 << 20)
        try:
            access.check_display(project.info, identity)
            access.check_not_exam(self.pub_dir)
            access.check_exam_action(project.exam, privileged=access.is_privileged_caller(project.rln, identity))
            if project.closing or project.display is None:
                raise AccessError(404, "no display for this project")
            session = await self.displays.ensure(project)
            reader, writer = await asyncio.open_unix_connection(str(session.socket_path))
        except AccessError as e:
            await ws.prepare(request)
            await ws.close(code={404: WS_NOT_FOUND}.get(e.status, WS_FORBIDDEN), message=e.message.encode())
            return ws
        except (DisplayError, OSError) as e:
            await ws.prepare(request)
            await ws.close(code=WS_DISPLAY_FAILED, message=str(e).encode())
            return ws
        await ws.prepare(request)
        project.display_clients.append(ws)
        project.touch()
        log.info("display %s opened for %s%s", project.rln, identity.login, " (read-only)" if readonly else "")

        async def sender():
            try:
                while True:
                    data = await reader.read(DISPLAY_CHUNK)
                    if not data:
                        break
                    await ws.send_bytes(data)
            except (OSError, ConnectionError):
                pass
            with contextlib.suppress(Exception):
                await ws.close(code=WS_DISPLAY_FAILED, message=b"the X server closed the connection")

        sender_task = asyncio.ensure_future(sender())
        try:
            async for msg in ws:
                if msg.type == WSMsgType.BINARY:
                    data = msg.data
                    if rfb_filter is not None:
                        try:
                            data = rfb_filter.feed(data)
                        except RfbProtocolError as e:
                            log.info("display %s: read-only viewer sent %s", project.rln, e)
                            with contextlib.suppress(Exception):
                                await ws.close(code=WS_FORBIDDEN, message=b"unexpected RFB message")
                            break
                    if data:
                        writer.write(data)
                        await writer.drain()
                    if rfb_filter is None:
                        project.touch()
                elif msg.type in (WSMsgType.ERROR, WSMsgType.CLOSE):
                    break
        except (OSError, ConnectionError):
            pass
        finally:
            sender_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await sender_task
            with contextlib.suppress(ValueError):
                project.display_clients.remove(ws)
            writer.close()
            log.info("display %s closed", project.rln)
        return ws

    @staticmethod
    def _size(query) -> tuple[int, int]:
        def num(key, default, maximum):
            try:
                return max(2, min(maximum, int(query.get(key, default) or default)))
            except (TypeError, ValueError):
                return default
        return num('cols', 80, MAX_TERMINAL_COLS), num('rows', 24, MAX_TERMINAL_ROWS)
