"""The pool of hosts: the status of their agents, the state of each host, the placement of a
new project, the fan-out of the project lists, and what is changed by hand
(``sre-web-tool add / remove / enable / disable / drain / priority / usable-capacity``, the Pool page), kept
in a state file
merged with the ``[[hosts]]`` of the configuration so that a restart of the portal changes
nothing."""
import asyncio
import concurrent.futures
import contextlib
import datetime
import ipaddress
import json
import logging
import math
import os
import re
import socket
import time
import urllib.parse
from dataclasses import dataclass, field, replace

import aiohttp

from ..agent.occupancy import SESSION_PREFIX
from ..agent.runner import (PRELOAD_STATES, PRELOAD_PENDING, PRELOAD_RUNNING, PRELOAD_DONE, PRELOAD_FAILED,
                            PRUNE_STATES, PRUNE_RUNNING, PRUNE_DONE, PRUNE_FAILED, LAB_README_KEY)
from ..agent.usage import (STATUS_CPUS, STATUS_MEM_TOTAL, STATUS_CPU_BUSY, STATUS_USAGE, USAGE_NAME, USAGE_LAB,
                           USAGE_CONTAINERS, USAGE_MEM, USAGE_CPU, USAGE_SETTLED, USAGE_ENGINE,
                           VM_CONTAINER_OVERHEAD_MB)
from ..config import (HostConfig, Priority, host_config_from_dict, host_entry, check_priority,
                      check_usable_capacity, ConfigError, CAPACITY_PROJECTS, CAPACITY_RESOURCES,
                      DEFAULT_USABLE_CAPACITY, USABLE_CAPACITY_KEY, HOST_ANSWER_DEFAULT)
from ..identity import (Identity, is_valid_login, running_lab_name_owner, ROLE_INSTRUCTOR, STATUS_PROJECT_NAMES,
                        STATUS_HINTS_SERIAL,
                        STATUS_ENGINES, STATUS_DEFAULT_ENGINE, CONTAINER_ENGINES, LAB_ENGINES_KEY,
                        ENGINE_KATHARA_KVM, STATUS_VM_MEM, STATUS_VM_USED, STATUS_VM_CACHE, STATUS_DISPLAY,
                        STATUS_DISPLAY_CONFIGURED, STATUS_DISPLAY_ERROR, STATUS_DISPLAYS, STATUS_NETWORK,
                        NETWORK_VERDICT, NETWORK_VERSION, NETWORK_EXPECTED, NETWORK_MODES, NETWORK_REFERENCE,
                        NETWORK_ENABLED, NETWORK_ERROR, NETWORK_SEEN_AT, NETWORK_PATH, NETWORK_DOCKER,
                        NETWORK_VERDICTS)
from ..savestore import STATUS_SAVES, STATUS_SAVES_CONFIGURED, STATUS_SAVES_ERROR
from .costs import (Cost, CostBook, HostLoad, Usage, host_capacity, host_load, vm_hold, vm_free, lab_key, figure,
                    DEFAULT_MEMORY_MB, DEFAULT_CPU, MAX_NAME)
from .grouppriority import GroupPriorities, GroupPriority, MAX_GROUP_PRIORITIES
from .hostanswers import read_json, read_text, STATUS_ANSWER_LIMIT, HOST_ANSWER_SETTING

log = logging.getLogger('sreweb.portal')

STATUS_TIMEOUT = 5.0
#: The addresses of a pool host, for the portal, are those the host name of its ``url`` resolves
#: to (an address written there as it is): never what the host says of itself.  The names of the
#: hosts somebody needs the addresses of (``Pool.want_addresses``: the machines of the exams) are
#: asked of the resolver of the portal's machine in the background, then again every
#: ``ADDRESS_TTL`` seconds (``ADDRESS_RETRY`` after a failure, the last answer kept), by
#: ``ADDRESS_THREADS`` threads of their own: a resolver that does not answer holds nothing else.
ADDRESS_TTL = 300.0
ADDRESS_RETRY = 30.0
ADDRESS_THREADS = 2
#: The portal itself asking the hosts something no user is behind (the list of the saved
#: projects): every host may answer, the reserved ones included.
_PORTAL = Identity(login='portal', role=ROLE_INSTRUCTOR)


def url_host(url) -> str:
    """The host name, or the address, of the URL of an agent ('' when it has none)."""
    try:
        return urllib.parse.urlsplit(str(url or '')).hostname or ''
    except ValueError:
        return ''


def as_address(value):
    """*value* as an ``ipaddress`` object, ``None`` when it is no address: a zone id left out,
    an IPv4 address written in IPv6 (``::ffff:192.0.2.1``) taken as that IPv4 address."""
    try:
        address = ipaddress.ip_address(str(value or '').strip().split('%', 1)[0])
    except ValueError:
        return None
    return getattr(address, 'ipv4_mapped', None) or address


def system_addresses(hostname: str) -> list:
    """The addresses *hostname* resolves to on the portal's machine (a blocking call)."""
    return [info[4][0] for info in socket.getaddrinfo(hostname, None, 0, socket.SOCK_STREAM)]


#: Seconds a host is expected to restart within after ``POST /v1/restart`` (``restart_sent``).
RESTART_HOLD = 120.0
#: Seconds a host that answered a start with "no room" (the result `full` of its agent: the
#: virtual machine of its kathara-kvm engine holds no more) comes after every other host in
#: the automatic placements, for the projects of that engine: the next starts go elsewhere
#: without asking it first (`Pool.note_no_room`).
NO_ROOM_HOLD = 60.0
#: ... and the seconds, of those, during which it is not asked at all: its answer is fresh
#: enough to be the answer.  After them it is asked again when no other host took the project,
#: so a start is refused for want of room only on answers this recent, while each host is
#: asked in vain once per such time at most, however many students wait.  Shorter than the
#: time after which the page tries again (30 s), and than the time a virtual machine counts
#: a project being started for more than it holds yet (`kvm_room_hold_seconds`, 45).
NO_ROOM_FRESH = 15.0

#: The states of a host, as the portal sees it.
STATE_OFF = 'off'              # agent unreachable
STATE_WAKING = 'waking'        # a wake was sent, the agent not up yet
STATE_UP = 'up'                # agent up, free: new projects go there
STATE_OCCUPIED = 'occupied'    # agent up, the machine is used locally: no new project but its local users'
STATE_EXAM = 'exam'            # agent up, exam.json on the host
STATE_DRAINING = 'draining'    # agent up, a power off is wanted: no new project
STATE_DISABLED = 'disabled'    # taken out of the placement by hand
SOURCE_CONFIG = 'config'
SOURCE_ADDED = 'added'
#: The state file (``[admin] state_file``), version 2.  ``enabled`` / ``disabled``: the hosts
#: whose flag was set by hand and differs from their ``enabled`` of the configuration (of their
#: ``added`` entry for an added host); ``drain``: host -> when it was asked; ``priority``: host
#: -> the priority set by hand (``value``) and the one of the configuration it was set over
#: (``configured``), both as ``"group:order"``, for the hosts where they differ (a file of before
#: the groups has one integer there: that order in group 0); ``total_usable_capacity``: host ->
#: the share of the host set by hand and the one of the configuration, in the same form (two
#: percentages); ``clocks``: per
#: host, the wake in progress, the hold after failed wakes or a power off, the power off and
#: the restart sent.  Every time is a wall-clock one (the runtime keeps monotonic ones).  A
#: version 1 file had ``removed``, ``added`` and every disabled host in ``disabled``; a version
#: 2 file written before the priorities has no ``priority`` key, one written before the shares
#: no ``total_usable_capacity`` key; ``group_priority``: the associations of hosts with users and
#: user groups (``grouppriority.GroupPriorities.to_list``; no such key in a file of before them).
STATE_VERSION = 2
KEY_VERSION = 'version'
KEY_SAVED_AT = 'saved_at'
KEY_REMOVED = 'removed'
KEY_ADDED = 'added'
KEY_ENABLED = 'enabled'
KEY_DISABLED = 'disabled'
KEY_DRAIN = 'drain'
KEY_PRIORITY = 'priority'
PRIORITY_VALUE = 'value'
PRIORITY_CONFIGURED = 'configured'
KEY_USABLE_CAPACITY = USABLE_CAPACITY_KEY       # the entries of the priority: PRIORITY_VALUE, PRIORITY_CONFIGURED
KEY_GROUP_PRIORITY = 'group_priority'
KEY_CLOCKS = 'clocks'
CLOCK_WOKEN_AT = 'woken_at'
CLOCK_NEXT_WAKE_AT = 'next_wake_at'
CLOCK_WAKE_FAILURES = 'wake_failures'
CLOCK_POWER_OFF_SENT = 'power_off_sent'
CLOCK_RESTART_SENT = 'restart_sent'
#: A state file that could not be read is renamed with this suffix instead of being written over.
UNREADABLE_SUFFIX = '.unreadable'
#: The furthest ahead a wake hold read from the state file may lie (the longest backoff is
#: 30 min): a wall clock set back while the portal was stopped cannot hold a host for days.
MAX_HOLD = 3600.0
#: The most failed wakes read from the state file (the backoff doubles with each).
MAX_WAKE_FAILURES = 64
#: Seconds of margin when a drain read from the state file is compared with the boot of its host.
BOOT_MARGIN = 5.0
#: A time of the state file may lie that far ahead of the clock and still be taken (it was
#: rounded, the clock was stepped back a little); further ahead it means nothing.
CLOCK_SLACK = 5.0
#: Why a host was chosen (the ``placement`` field of the ``start`` line of the connection log).
PLACEMENT_LOAD = 'load'          # the least loaded host
PLACEMENT_SESSION = 'session'    # the host of a local login session of the user (follow_local_sessions)
PLACEMENT_NAMED = 'named'        # the host an instructor named
PLACEMENT_GROUP = 'group'        # a host associated with the user or one of their groups (group_priorities)
#: The entries of the lab list (``sre list --with-titles`` through the agent) as the Open page
#: reads them: ``kind`` dir / lab, ``sort`` the mode of the titles.json the entry is placed by.
LAB_KIND_DIR = 'dir'
LAB_KIND_LAB = 'lab'
LAB_KINDS = (LAB_KIND_DIR, LAB_KIND_LAB)
LAB_SORT_NAME = 'name'
LAB_SORT_MANUAL = 'manual'
LAB_SORT_MODES = (LAB_SORT_NAME, 'title', LAB_SORT_MANUAL)
#: The subtitle shown right before an entry placed by the ``manual`` mode: the entry is the first
#: one of a group of its ``titles.json`` (a text, or ``{language: text}`` like a title).
LAB_SUBTITLE_KEY = 'subtitle'
#: The weight of a ``lab`` entry of the list (``sre make-titles``), when its host tells one: the
#: first estimate of what a project of the lab costs (``costs.CostBook.declare``).
LAB_WEIGHT_KEY = 'weight'
#: The languages a ``lab`` entry of the list exists in (``sre make-titles``), when its host tells
#: them: language codes, the lab's own language first, shown beside the lab by the Details
#: button of the Open page.  What a code looks like here (``fr``, ``pt-BR``) and how many are kept.
LAB_LANGUAGES_KEY = 'languages'
LANGUAGE_CODE_RE = re.compile(r'[a-z]{2,3}(?:[-_][A-Za-z0-9]{2,8})?')
MAX_LAB_LANGUAGES = 32
#: ``true`` on a ``lab`` entry of the list whose projects may be saved and restored (the lab's
#: ``allow_save_restore``, told by ``sre make-titles``): the Details button of the Open page
#: marks such a lab, for the users the site lets save a project (``routes.api_labs``).
LAB_SAVE_RESTORE_KEY = 'save_restore'
#: The file of the costs of the labs is written at most this often (and when the portal stops).
COSTS_SAVE_INTERVAL = 60.0


def readme_of(entry: dict) -> dict:
    """The README of a directory entry of ``GET /v1/labs`` (``LAB_README_KEY``:
    ``{language: html}`` rendered by the agent, ``""`` being ``README.md``), its texts that are
    non-empty strings only; ``{}`` when the entry has none (an older agent, no README)."""
    readme = entry.get(LAB_README_KEY)
    if not isinstance(readme, dict):
        return {}
    return {lang: html for lang, html in readme.items() if isinstance(lang, str) and isinstance(html, str) and html}


def lab_title_of(entry: dict):
    """The title of an entry of ``GET /v1/labs``: a string, or the texts of a
    ``{language: text}`` table that are strings (``None`` when none is left); ``None`` for
    anything else, as for an entry without title."""
    title = entry.get('title')
    if isinstance(title, str):
        return title
    if isinstance(title, dict):
        return {lang: text for lang, text in title.items() if isinstance(lang, str) and isinstance(text, str)} or None
    return None


def subtitle_of(entry: dict):
    """The subtitle of an entry of ``GET /v1/labs`` (``LAB_SUBTITLE_KEY``): a string that is not
    blank, or the texts of a ``{language: text}`` table that are such strings; ``None`` when
    the entry has none (an older agent, no subtitle before it)."""
    subtitle = entry.get(LAB_SUBTITLE_KEY)
    if isinstance(subtitle, str):
        return subtitle if subtitle.strip() else None
    if isinstance(subtitle, dict):
        return {lang: text for lang, text in subtitle.items()
                if isinstance(lang, str) and isinstance(text, str) and text.strip()} or None
    return None


def language_codes(value) -> list | None:
    """The languages of a lab entry of ``GET /v1/labs`` (``LAB_LANGUAGES_KEY``) as the portal
    keeps them: the entries of the list that are language codes, each once, in their order (the
    lab's own language first), at most ``MAX_LAB_LANGUAGES``; ``None`` when the entry tells none
    (an older agent, a ``titles.json`` without them)."""
    if not isinstance(value, list):
        return None
    codes = list(dict.fromkeys(code for code in value if isinstance(code, str) and LANGUAGE_CODE_RE.fullmatch(code)))
    return codes[:MAX_LAB_LANGUAGES] or None


class PoolError(Exception):
    def __init__(self, status: int, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.retry_after = retry_after


@dataclass
class Reservation:
    released_at: float | None = None
    placement: str = PLACEMENT_LOAD
    cost: Cost | None = None        # what the project being started is counted for (its lab's cost)
    # the engine the project would run with on the host ('': not known): one that runs in the
    # virtual machine of the host is counted in that machine, not in the memory of the host
    engine: str = ''


#: Why a host takes no more project of some cost (``Pool._full``): its memory, its processors,
#: or the virtual machine the project would run in.
FULL_MEMORY, FULL_CPU, FULL_VM = 'memory', 'cpu', 'vm'


@dataclass
class HostStatus:
    """What the last status poll of the agent said."""
    reachable: bool = False
    projects: int = 0
    managed_projects: int = 0
    local_projects: int = 0
    terminals: int = 0
    load1: float | None = None
    # MemAvailable of the host in MiB (``None``: an agent older than the key, or unreachable): the
    # projects it still takes with ``[pool] project_memory_mb`` (``Pool.memory_room``)
    mem_available_mb: int | None = None
    # the size of the host and what its projects use (``agent/usage.py``; ``None`` / empty: an
    # agent older than these figures, or unreachable): its processors, its memory in MiB, the
    # cores it uses now, and one ``costs.Usage`` per project (``usage_fields``)
    cpus: int | None = None
    mem_total_mb: int | None = None
    cpu_busy: float | None = None
    usage: list = field(default_factory=list)
    # the virtual machine of the kathara-kvm engine of the host (``None``: the host has none, or
    # an agent older than the keys): the memory it may take at most, in MiB, what it holds of
    # the memory of the host now (``None``: it does not run), and the file cache its guest
    # keeps before giving memory back to the host (``None``: it keeps it all, and so ends up
    # holding all the machine may take)
    vm_mem_mb: int | None = None
    vm_used_mb: float | None = None
    vm_cache_mb: int | None = None
    exam_mode: bool = False
    occupied: bool = False
    occupied_by: list = field(default_factory=list)
    # the users with a running Qt GUI on the host (the ``gui_users`` of the status, coerced by
    # ``gui_user_fields``: ``{login, fullname, since}``): the Clients view of the Watch page;
    # empty for an agent older than the key
    gui_users: list = field(default_factory=list)
    uptime: int | None = None
    power_off_allowed: bool = False
    # ``allow_power_off_when_disabled`` of the agent: a drain powers the host off even while it
    # is disabled here (``manager.poweroff_plan``); an agent older than the key says nothing
    power_off_when_disabled_allowed: bool = False
    agent_uptime: int | None = None     # seconds since the agent started: a restart resets it
    restart_allowed: bool = False       # the agent can restart itself (its unit, or restart_command)
    restarting: bool = False            # a restart is pending on the agent (sre commands in flight)
    exam_projects: int = 0              # the running projects of an exam of the web site
    # the exam file of the host (``exam.json``; the ``exam`` object of the status, coerced by
    # ``host_exam_fields``): ``None`` without one; ``exam_known``: the agent tells it at all
    # (an older one does not: it cannot be given the exam of the web site either)
    exam: dict | None = None
    exam_known: bool = False
    # the preload of the Docker images on the host (the ``preload`` object of the status, flat):
    # its state (one of PRELOAD_STATES; '' = an agent that does not know the preload, or
    # unreachable), the seconds in that state, the image being pulled and its rank, the error
    preload: str = ''
    preload_since: int | None = None
    preload_current: int = 0
    preload_total: int = 0
    preload_image: str = ''
    preload_error: str = ''
    # the removal of the images no lab uses on the host (the ``prune`` object of the status,
    # flat): its state (one of PRUNE_STATES; '' = an agent that does not know it, or
    # unreachable), the image being removed and, of the run in progress or of the last one, the
    # images removed, those the engine kept, the MiB the stores gave back, the error
    prune: str = ''
    prune_image: str = ''
    prune_removed: int = 0
    prune_not_removed: int = 0
    prune_freed_mb: int = 0
    prune_error: str = ''
    # the drain asked on the host itself (`sre set-drain` there; the ``local_drain`` object of the
    # status, flat): whether one is asked and since when (epoch seconds), whether the host may ask
    # for one now and what its agent.toml says (``None``: an agent that does not know the local
    # drains, or unreachable)
    local_drain: bool = False
    local_drain_since: float | None = None
    local_drain_allowed: bool | None = None
    local_drain_default: bool | None = None
    # whether the host saves and restores projects (``savestore.STATUS_SAVES``: its directory of
    # the saved projects is configured and usable); false for an agent older than the key
    saves: bool = False
    # whether that directory is configured at all (``STATUS_SAVES_CONFIGURED``) and, when it is
    # not usable, what the agent found (``STATUS_SAVES_ERROR``): a host that is meant to save
    # and cannot is told on the Pool page (``savesUnusable()`` of pool.js) and by
    # `sre-web-tool list` (``poolctl.saves_unusable()``)
    saves_configured: bool = False
    saves_error: str = ''
    # the virtual X desktops of the host (the Display tab of a project whose lab has a graphical
    # machine; ``identity.STATUS_DISPLAY*``): whether they run there, whether its agent.toml asks
    # for them (``None``: an agent older than the key, nothing is told of it), what its agent
    # found at its start when they cannot run, and how many run now: the X11 column of the Pool
    # page (``x11Cell()`` of pool.js) and `sre-web-tool list` (``poolctl.x11_unusable()``)
    display: bool = False
    display_configured: bool | None = None
    display_error: str = ''
    displays: int = 0
    # what the cables of a lab need on the host, per engine it allows (``network_fields``): the
    # network plugin of Kathara of the daemons of kathara and kathara-kvm, the cable program of
    # Podman, each with the verdict of its agent; ``None``: an agent older than the key (nothing
    # is told of it).  The Network column of the Pool page, `sre-web-tool list`
    network: dict | None = None
    # the running lab names of the host (``project_name_fields``): what tells the shared projects
    # (``sharing.py``) that one is gone; ``None`` = an agent older than the key, which does not
    # know the participants of a shared project either: nothing of it is offered for sharing
    project_names: list | None = None
    # a word that changes with the hints taken in the projects of the host (``hints_serial_field``):
    # the portal then asks the agent for them and passes them on to the other projects of each
    # student (``hinttransfer.py``); ``None`` = an agent older than the key, never asked nor given
    hints_serial: str | None = None
    # the container engines the host may run a project with, the default one first, and that
    # default (``engine_fields``); empty for an agent older than the keys: its engines are not
    # known, and the host is never left out of a placement for them
    engines: list = field(default_factory=list)
    default_engine: str = ''
    hostname: str = ''
    sre_version: str = ''
    error: str = ''
    updated: float = field(default_factory=time.monotonic)
    polled_at: float = 0.0              # monotonic time the status was asked (``refresh_host``)


#: The longest text (hostname, sre_version, an occupied_by entry) and list kept from a status.
MAX_STATUS_TEXT = 200
MAX_OCCUPIED_BY = 100
MAX_GUI_USERS = 64
MAX_USAGE = 256             # the projects kept from the ``usage`` of a status
MAX_PROJECT_NAMES = 512     # the running lab names kept from a status
MAX_HINTS_SERIAL = 64       # the longest ``hints_serial`` of a status that is kept


def _number(value) -> float | None:
    """A finite number of the status JSON (a bool is not one), else ``None``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if value != value or value in (float('inf'), float('-inf')):
        return None
    return float(value)


def _count(value) -> int:
    number = _number(value)
    return max(0, int(number)) if number is not None else 0


def _load(value) -> float | None:
    """The load average of the status JSON: a load is never below zero, and the least loaded
    host is asked first, so a host that claims less than nothing is counted as idle, no more."""
    number = _number(value)
    return max(0.0, number) if number is not None else None


def _seconds(value) -> int | None:
    """A whole number of the status JSON, 0 or more (seconds, MiB), else ``None``."""
    number = _number(value)
    return max(0, int(number)) if number is not None else None


def _text(value) -> str:
    return value[:MAX_STATUS_TEXT] if isinstance(value, str) else ''


def vm_fields(data: dict, mem_total_mb: int | None) -> tuple:
    """``(vm_mem_mb, vm_used_mb, vm_cache_mb)`` of a status: the memory the virtual machine of
    the host may take at most (``None``: no such machine, a figure that is none, or 0), what it
    holds now (``None``: it does not run, or there is no machine) and the file cache its guest
    keeps before giving memory back to the host (``None``: it keeps it all — 0, a figure that
    is none, an agent older than the key).  None says more than the host has (*mem_total_mb*,
    when it tells it), nor the cache more than the machine: a broken or hostile agent cannot
    make a machine look larger than its host, nor promise it more than that."""
    ceiling = _seconds(data.get(STATUS_VM_MEM)) or None
    if ceiling is None:
        return None, None, None
    used = figure(data.get(STATUS_VM_USED))
    if mem_total_mb:
        ceiling = min(ceiling, mem_total_mb)
        used = min(used, float(mem_total_mb)) if used is not None else None
    cache = _seconds(data.get(STATUS_VM_CACHE)) or None
    return ceiling, used, min(cache, ceiling) if cache is not None else None


def gui_user_fields(value) -> list:
    """The ``gui_users`` of a status as the portal keeps them: ``{login, fullname, since}`` for
    every entry that is an object with a valid login, one per login, at most ``MAX_GUI_USERS``
    (*fullname* a capped text, *since* epoch seconds or ``None``); anything else is dropped."""
    if not isinstance(value, list):
        return []
    users = {}
    for entry in value:
        if not isinstance(entry, dict):
            continue
        login = entry.get('login')
        if not isinstance(login, str) or not is_valid_login(login) or login in users:
            continue
        users[login] = {'login': login, 'fullname': _text(entry.get('fullname')), 'since': _number(entry.get('since'))}
        if len(users) >= MAX_GUI_USERS:
            break
    return list(users.values())


def engine_names(value) -> list | None:
    """The container engines of a list a host sent (the engines it allows, those a lab accepts):
    the names that are engines, each once, in their order; ``None`` when there is no list or
    no engine in it (nothing is said)."""
    if not isinstance(value, list):
        return None
    names = list(dict.fromkeys(name for name in value if isinstance(name, str) and name in CONTAINER_ENGINES))
    return names or None


def engine_fields(data: dict) -> dict:
    """The ``engines`` and ``default_engine`` of a status as the portal keeps them: the engines
    the host allows, the default one first whatever the order sent (the default the agent
    names when it is one of them, else the first of the list); nothing for an agent that
    tells none (an older one)."""
    engines = engine_names(data.get(STATUS_ENGINES))
    if engines is None:
        return {'engines': [], 'default_engine': ''}
    default = data.get(STATUS_DEFAULT_ENGINE)
    default = default if isinstance(default, str) and default in engines else engines[0]
    return {'engines': [default] + [name for name in engines if name != default], 'default_engine': default}


#: What is kept of the modes a plugin declares.
MAX_NETWORK_MODES = 8
_NETWORK_MODE = re.compile(r'^[a-z][a-z0-9-]{0,31}$')
#: The highest version number of a plugin kept (the agent reads at most 9 digits).
MAX_NETWORK_VERSION = 999_999_999


def _network_version(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_NETWORK_VERSION \
        else None


def network_fields(value) -> dict | None:
    """The ``network`` of a status as the portal keeps it: one entry per container engine (of
    ``CONTAINER_ENGINES``) whose verdict is one of ``NETWORK_VERDICTS``, with its version and the
    expected one (whole numbers, else ``None``), its modes (short words, at most
    ``MAX_NETWORK_MODES``), its texts capped, whether the plugin is enabled, when the answer of a
    virtual machine was read; anything else is dropped.  ``None`` when the agent sends no object
    (an older one)."""
    if not isinstance(value, dict):
        return None
    entries = {}
    for engine in CONTAINER_ENGINES:
        entry = value.get(engine)
        if not isinstance(entry, dict) or entry.get(NETWORK_VERDICT) not in NETWORK_VERDICTS:
            continue
        kept = {NETWORK_VERDICT: entry[NETWORK_VERDICT]}
        for key in (NETWORK_VERSION, NETWORK_EXPECTED):
            if key in entry:
                kept[key] = _network_version(entry[key])
        modes = entry.get(NETWORK_MODES)
        if isinstance(modes, list):
            kept[NETWORK_MODES] = list(dict.fromkeys(
                mode for mode in modes if isinstance(mode, str) and _NETWORK_MODE.match(mode)))[:MAX_NETWORK_MODES]
        for key in (NETWORK_REFERENCE, NETWORK_ERROR, NETWORK_PATH, NETWORK_DOCKER):
            if isinstance(entry.get(key), str):
                kept[key] = _text(entry[key])
        if isinstance(entry.get(NETWORK_ENABLED), bool):
            kept[NETWORK_ENABLED] = entry[NETWORK_ENABLED]
        seen_at = _number(entry.get(NETWORK_SEEN_AT))
        if seen_at is not None:
            kept[NETWORK_SEEN_AT] = seen_at
        entries[engine] = kept
    return entries


def project_name_fields(value) -> list | None:
    """The ``project_names`` of a status as the portal keeps them: the entries that are running
    lab names, each once, at most ``MAX_PROJECT_NAMES``; ``None`` when the agent sends no list
    (an older one)."""
    if not isinstance(value, list):
        return None
    names = {}
    for entry in value:
        if isinstance(entry, str) and len(entry) <= MAX_NAME and running_lab_name_owner(entry) is not None:
            names[entry] = True
            if len(names) >= MAX_PROJECT_NAMES:
                break
    return list(names)


def hints_serial_field(value) -> str | None:
    """The ``hints_serial`` of a status as the portal keeps it: a short printable word, ``None``
    for anything else (an agent older than the key: the hints of its projects are not passed on)."""
    if not isinstance(value, str) or not 0 < len(value) <= MAX_HINTS_SERIAL or not value.isascii() \
            or not value.isalnum():
        return None
    return value


def usage_fields(value, cpus: int | None, mem_total_mb: int | None) -> list:
    """The ``usage`` of a status as the portal keeps it: one ``costs.Usage`` per entry that is
    an object naming a project and its lab (the lab in the form of the lab list), one per
    project, at most ``MAX_USAGE``, with the engine that runs it when the agent names one (``''``
    otherwise).  A figure that is no number is ``None``, and none says more
    than the host has (*cpus*, *mem_total_mb*, when it tells them): a broken or hostile agent
    cannot make a lab look larger than a whole machine in the costs the pool learns."""
    if not isinstance(value, list):
        return []
    rows = {}
    for entry in value:
        if not isinstance(entry, dict):
            continue
        name, lab = entry.get(USAGE_NAME), entry.get(USAGE_LAB)
        if not isinstance(name, str) or not isinstance(lab, str) or not name or not lab or name in rows \
                or len(name) > MAX_NAME or len(lab) > MAX_NAME:
            continue
        memory, processors = figure(entry.get(USAGE_MEM)), figure(entry.get(USAGE_CPU))
        if memory is not None and mem_total_mb:
            memory = min(memory, float(mem_total_mb))
        if processors is not None and cpus:
            processors = min(processors, float(cpus))
        containers = figure(entry.get(USAGE_CONTAINERS))
        engine = entry.get(USAGE_ENGINE)
        rows[name] = Usage(name=name, lab=lab_key(lab), containers=int(containers) if containers is not None else None,
                           mem_mb=memory, cpu=processors, settled=entry.get(USAGE_SETTLED) is True,
                           engine=engine if isinstance(engine, str) and engine in CONTAINER_ENGINES else '')
        if len(rows) >= MAX_USAGE:
            break
    return list(rows.values())


def _group_priority_text(entry: GroupPriority) -> str:
    """An association as the journal of the portal says it."""
    return "users %s, groups %s, hosts %s%s" % (', '.join(sorted(entry.logins)) or '-',
                                               ', '.join(sorted(entry.groups)) or '-',
                                               ', '.join(entry.hosts), ', reserved' if entry.restricted else '')


def _names(value) -> list:
    """The host names of a list of the state file (whatever else a hand edit left is ignored)."""
    return [x for x in value if isinstance(x, str)] if isinstance(value, list) else []


def preload_fields(value) -> dict:
    """The ``preload*`` fields of a ``HostStatus`` from the ``preload`` object of a status (or of
    the answer to a preload request), coerced like the rest; an agent older than the preload
    sends none: ``''``, a host the portal never gives a turn to."""
    data = value if isinstance(value, dict) else {}
    state = data.get('state')
    return {'preload': state if isinstance(state, str) and state in PRELOAD_STATES else '',
            'preload_since': _seconds(data.get('since')),
            'preload_current': _count(data.get('current')), 'preload_total': _count(data.get('total')),
            'preload_image': _text(data.get('image')), 'preload_error': _text(data.get('error'))}


def prune_fields(value) -> dict:
    """The ``prune*`` fields of a ``HostStatus`` from the ``prune`` object of a status (or of the
    answer to ``POST /v1/preload/prune``), coerced like the rest; an agent older than the
    removal of the old images sends none: ``''``, a host that is never asked."""
    data = value if isinstance(value, dict) else {}
    state = data.get('state')
    return {'prune': state if isinstance(state, str) and state in PRUNE_STATES else '',
            'prune_image': _text(data.get('image')), 'prune_removed': _count(data.get('removed')),
            'prune_not_removed': _count(data.get('not_removed')),
            'prune_freed_mb': _count(data.get('freed')) >> 20, 'prune_error': _text(data.get('error'))}


def local_drain_fields(value) -> dict:
    """The ``local_drain*`` fields of a ``HostStatus`` from the ``local_drain`` object of a status
    (or of the answer to a ``POST /v1/local-drain/...``), coerced like the rest; an agent older
    than the local drains sends none: no drain asked, ``None`` for what is allowed."""
    if not isinstance(value, dict):
        return {'local_drain': False, 'local_drain_since': None,
                'local_drain_allowed': None, 'local_drain_default': None}
    allowed, default = value.get('allowed') is True, value.get('default') is True
    asked = allowed and value.get('asked') is True      # never a drain where the agent forbids them
    return {'local_drain': asked, 'local_drain_since': _number(value.get('since')) if asked else None,
            'local_drain_allowed': allowed, 'local_drain_default': default}


def _instant(value) -> float | None:
    """The epoch of an ISO 8601 instant with an offset of the status JSON, else ``None``."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.timestamp() if parsed.tzinfo is not None else None


def host_exam_fields(value) -> dict | None:
    """The exam file of a host from the ``exam`` object of a status (or of the answer to a
    ``PUT`` / ``DELETE /v1/exam``), coerced like the rest: ``None`` without a file; ``id`` /
    ``rev`` / ``origin`` are ``None`` for a file set by hand (``sre set-exam``), the instants
    are epoch seconds."""
    if not isinstance(value, dict):
        return None

    def token(key):
        return _text(value.get(key)) or None

    duration = _number(value.get('duration'))
    return {'id': token('id'), 'title': _text(value.get('title')), 'rev': token('rev'), 'origin': token('origin'),
            'start_after': _instant(value.get('start_after')), 'end_before': _instant(value.get('end_before')),
            'duration': int(duration) if duration is not None else None,
            'pre_started': value.get('pre_started') is True,
            'started_at': _instant(value.get('started_at')), 'ended_at': _instant(value.get('ended_at'))}


def status_from_json(data, extra_projects: int = 0) -> HostStatus:
    """The ``HostStatus`` of the JSON of ``GET /v1/status``, every field coerced to its type: a
    broken or hostile agent cannot plant a string where ``pick()`` sorts by a number (every
    start of the pool failed on the ``TypeError``), nor stay reachable with a body that is not
    an object (an error, like a bad HTTP status).  *extra_projects*: the reservations counted
    on top of the projects."""
    if not isinstance(data, dict):
        return HostStatus(error="status: not a JSON object")
    occupied_by = data.get('occupied_by')
    cpus, mem_total_mb = _seconds(data.get(STATUS_CPUS)) or None, _seconds(data.get(STATUS_MEM_TOTAL)) or None
    cpu_busy = figure(data.get(STATUS_CPU_BUSY))
    vm_mem_mb, vm_used_mb, vm_cache_mb = vm_fields(data, mem_total_mb)
    return HostStatus(reachable=True,
                      cpus=cpus, mem_total_mb=mem_total_mb, vm_mem_mb=vm_mem_mb, vm_used_mb=vm_used_mb,
                      vm_cache_mb=vm_cache_mb,
                      cpu_busy=min(cpu_busy, float(cpus)) if cpu_busy is not None and cpus else cpu_busy,
                      usage=usage_fields(data.get(STATUS_USAGE), cpus, mem_total_mb),
                      projects=_count(data.get('projects')) + extra_projects,
                      managed_projects=_count(data.get('managed_projects')),
                      local_projects=_count(data.get('local_projects')),
                      terminals=_count(data.get('terminals')),
                      load1=_load(data.get('load1')),
                      mem_available_mb=_seconds(data.get('mem_available_mb')),
                      exam_mode=data.get('exam_mode') is True,
                      occupied=data.get('occupied') is True,
                      occupied_by=([_text(x) for x in occupied_by if isinstance(x, str)][:MAX_OCCUPIED_BY]
                                   if isinstance(occupied_by, list) else []),
                      gui_users=gui_user_fields(data.get('gui_users')),
                      uptime=_seconds(data.get('uptime')),
                      power_off_allowed=data.get('power_off_allowed') is True,
                      power_off_when_disabled_allowed=data.get('power_off_when_disabled_allowed') is True,
                      agent_uptime=_seconds(data.get('agent_uptime')),
                      restart_allowed=data.get('restart_allowed') is True,
                      restarting=data.get('restarting') is True,
                      exam_projects=_count(data.get('exam_projects')),
                      exam=host_exam_fields(data.get('exam')), exam_known='exam' in data,
                      hostname=_text(data.get('hostname')),
                      sre_version=_text(data.get('sre_version')),
                      saves=data.get(STATUS_SAVES) is True,
                      saves_configured=data.get(STATUS_SAVES_CONFIGURED) is True,
                      saves_error=_text(data.get(STATUS_SAVES_ERROR)),
                      display=data.get(STATUS_DISPLAY) is True,
                      display_configured=(data[STATUS_DISPLAY_CONFIGURED]
                                          if isinstance(data.get(STATUS_DISPLAY_CONFIGURED), bool) else None),
                      display_error=_text(data.get(STATUS_DISPLAY_ERROR)),
                      displays=_count(data.get(STATUS_DISPLAYS)),
                      network=network_fields(data.get(STATUS_NETWORK)),
                      project_names=project_name_fields(data.get(STATUS_PROJECT_NAMES)),
                      hints_serial=hints_serial_field(data.get(STATUS_HINTS_SERIAL)),
                      **engine_fields(data),
                      **preload_fields(data.get('preload')),
                      **prune_fields(data.get('prune')),
                      **local_drain_fields(data.get('local_drain')))


#: The keys of a row of ``GET /v1/projects`` and ``GET /v1/evaluations`` that the portal itself
#: reads (it sorts on them, compares them, uses them as keys of its tables), with the type each
#: has; ``project_row`` gives every one of them that type.  The other keys are read by the
#: pages alone and pass as the host sends them.
ROW_NAME = 'running_lab_name'
ROW_TEXTS = ('lab_name', 'canonical_lab', 'owner', 'started_at', 'container_engine', 'engine', 'fullname', 'group')
ROW_FLAGS = ('debug_project', 'instructor_mode', 'managed')
ROW_FLAGS_OR_NONE = ('owner_instructor',)
ROW_NUMBERS = ('info_mtime', 'terminals', 'eval_interval', 'auto_eval_count')
ROW_NUMBERS_OR_NONE = ('inactive_s',)
ROW_OBJECTS_OR_NONE = ('exam', 'last_eval', 'hints', 'last_action')
ROW_LISTS_OR_NONE = ('elements', 'parts')
ROW_TITLE = 'title'
#: What a row is refused for (``project_row``), beside the name of a key that had another type.
ROW_NOT_AN_OBJECT, ROW_WITHOUT_NAME = 'a row that is no object', 'a row without the name of its project'


def _row_title(value):
    """The title of a project row: a text, or the texts of a ``{language: text}`` table."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return {lang: text for lang, text in value.items() if isinstance(lang, str) and isinstance(text, str)}
    return ''


def project_row(raw, host: str, faults: set | None = None) -> dict | None:
    """A row of the project list of the agent of *host* as the portal keeps it: ``host`` set to
    the name of the host, and every key the portal reads given its type (``ROW_TEXTS``…), as
    ``status_from_json`` does for a status: a key that holds something else gets the empty
    value of its type (``''``, ``False``, ``0``, ``None``).  A broken or hostile agent cannot
    plant a list where the lists of every host are sorted by a text (the Projects and Watch
    pages failed for everybody on the ``TypeError``).  A key the row does not hold is not
    added (an older agent).  ``None`` for a row that is no object or does not name its
    project.  *faults*: a set that receives what was found wrong (the names of the keys)."""
    faults = faults if faults is not None else set()
    if not isinstance(raw, dict):
        faults.add(ROW_NOT_AN_OBJECT)
        return None
    name = raw.get(ROW_NAME)
    if not isinstance(name, str) or not name or len(name) > MAX_NAME:
        faults.add(ROW_WITHOUT_NAME)
        return None
    row = dict(raw)

    def typed(keys, right, empty):
        for key in keys:
            if key in row and not right(row[key]):
                faults.add(key)
                row[key] = empty

    typed(ROW_TEXTS, lambda v: isinstance(v, str), '')
    typed(ROW_FLAGS, lambda v: isinstance(v, bool), False)
    typed(ROW_FLAGS_OR_NONE, lambda v: v is None or isinstance(v, bool), None)
    typed(ROW_NUMBERS, lambda v: _number(v) is not None, 0)
    typed(ROW_NUMBERS_OR_NONE, lambda v: v is None or _number(v) is not None, None)
    typed(ROW_OBJECTS_OR_NONE, lambda v: v is None or isinstance(v, dict), None)
    typed(ROW_LISTS_OR_NONE, lambda v: v is None or isinstance(v, list), None)
    if ROW_TITLE in row:
        title = _row_title(row[ROW_TITLE])
        if title != row[ROW_TITLE]:
            faults.add(ROW_TITLE)
            row[ROW_TITLE] = title
    row['host'] = host
    return row


@dataclass
class HostRuntime:
    """What the portal remembers about a host between polls."""
    source: str = SOURCE_CONFIG
    enabled: bool = True
    priority: Priority = Priority()    # the one of the configuration until it is set by hand (``set_priority``)
    # percent of the host its projects may fill: the one of the configuration until it is set by hand
    # (``set_total_usable_capacity``)
    total_usable_capacity: int = DEFAULT_USABLE_CAPACITY
    woken_at: float | None = None      # monotonic time of the last wake, None when not waking
    wake_failures: int = 0
    next_wake_at: float = 0.0          # backoff after failed wakes
    idle_since: float | None = None    # monotonic time since the host has no project
    drain: bool = False                # power off wanted as soon as the host is empty
    drain_at: float = 0.0              # wall-clock time the drain was asked (0: unknown), for the state file
    power_off_sent: float | None = None   # monotonic time of the last accepted power off
    restart_sent: float | None = None     # monotonic time of the last accepted restart, until it is seen
    # the preload of the Docker images: monotonic time its turn was given to the host, until a
    # status asked after it tells (the host counts as preloading meanwhile, whatever an older
    # status says), and no new turn before next_preload_at after a refused one; neither is kept
    # in the state file: the agents say where they are
    preload_granted: float | None = None
    next_preload_at: float = 0.0
    # the removal of the old images as the agent answered a ``POST /v1/preload/prune`` of the
    # portal (``Pool.note_prune``: the ``prune*`` fields) and the monotonic time of that answer:
    # the rule of exam_told below, so that a status asked before the request never shows the
    # result of the run of before as the one of this run
    prune_told: float | None = None
    prune_view: dict | None = None
    last_wake_reason: str = ''
    # the exam file of the host as its agent answered a ``PUT`` / ``DELETE /v1/exam`` of the
    # portal (``Pool.note_exam``), and the monotonic time of that answer: it stands for the
    # ``exam`` of the status until a status asked after it tells (the rule of preload_granted)
    exam_told: float | None = None
    exam_view: dict | None = None
    # the local drain of the host as its agent answered a ``POST /v1/local-drain/...`` of the
    # portal (``Pool.note_local_drain``: the ``local_drain*`` fields) and the monotonic time of
    # that answer: the rule of exam_told, so that a status asked before a cancel never brings the
    # drain back (the policy would power the host off)
    local_drain_told: float | None = None
    local_drain_view: dict | None = None


class Pool:
    def __init__(self, hosts: list, session, *, poll_interval: float = 2.0, wake_timeout: float = 180.0,
                 state_file: str = '', follow_local_sessions: bool = True, labs_cache_ttl: float = 60.0,
                 labs_hosts=(), report_hosts=(), restart_hold: float = RESTART_HOLD, project_memory_mb: int = 0,
                 memory_reserve_mb: int = 1024, cpu_target: float = 0.7, weight_memory_mb: float = 5.0,
                 weight_cpu: float = 0.001, costs_file: str = '', capacity: str = CAPACITY_PROJECTS,
                 vm_memory_reserve_mb: int = 1024, host_answer_limit: int = HOST_ANSWER_DEFAULT, resolver=None):
        self.hosts: dict[str, HostConfig] = {}
        self.status: dict[str, HostStatus] = {}
        self.runtime: dict[str, HostRuntime] = {}
        self.session = session
        #: The addresses of the hosts (``addresses_of``).  *resolver*: an ``async`` function that
        #: gives the addresses of a host name, in place of the resolver of the machine (the tests).
        self.resolver = resolver
        self._addresses: dict[str, frozenset] = {}      # host -> the addresses its name resolved to last
        self._resolve_at: dict[str, float] = {}         # host -> the monotonic time its name is asked again at
        self._unresolved: set = set()                   # the hosts whose name gave nothing last (said once)
        self._resolving: asyncio.Task | None = None     # the round in flight
        self._resolve_threads = None                    # the threads of the resolver of the machine
        #: [limits] max_host_answer: the most that is read of one JSON answer of a host, the
        #: status and the answers to an order apart (``read_answer``); 0 = no limit.
        self.host_answer_limit = host_answer_limit
        self._row_faults: dict[tuple, tuple] = {}   # (host, path) -> what was last said wrong of its rows
        self.poll_interval = poll_interval
        self.wake_timeout = wake_timeout
        self.restart_hold = restart_hold
        self.state_file = state_file
        self.follow_local_sessions = follow_local_sessions
        self.labs_cache_ttl = labs_cache_ttl
        #: [pool] labs_hosts: the only hosts the lab list is taken from (``labs``); none named =
        #: any host of the pool.  What a host answers there is shown to every user of the site.
        self.labs_hosts = tuple(labs_hosts)
        self._labs_hosts_unknown: tuple = ()    # the names already said to be no host of the pool
        #: [archives] report_hosts: the only hosts that build the reports of the Archives page
        #: (``report_hosts``); none named = any host of the pool.  That host receives the results
        #: of the selected students, and writes the files the instructors download.
        self.report_hosts_named = tuple(report_hosts)
        self._report_hosts_unknown: tuple = ()
        self.project_memory_mb = project_memory_mb  # [pool] project_memory_mb: 0 = memory not checked
        #: [pool] capacity: what tells how much a host holds, its number of projects
        #: (``CAPACITY_PROJECTS``) or its load in memory and processors (``CAPACITY_RESOURCES``).
        self.capacity = capacity
        #: The load of a host in memory and processors (``load_of``): the memory kept free on
        #: every host, and the share of its processors its projects may use on average.
        self.memory_reserve_mb = memory_reserve_mb
        self.cpu_target = cpu_target
        #: The virtual machine of a host (the kathara-kvm engine): what its guest needs for
        #: itself, out of the memory the machine may take (``vm_free_of``).
        self.vm_memory_reserve_mb = vm_memory_reserve_mb
        #: What a project of each lab costs (``costs.py``): learned from the ``usage`` of the
        #: statuses, from the weights of the lab lists before that; kept in ``costs_file`` (a
        #: cache: '' = not kept) so that a restart of the portal does not forget it.
        self.costs = CostBook(default=Cost(float(project_memory_mb or DEFAULT_MEMORY_MB), DEFAULT_CPU),
                              unit=Cost(weight_memory_mb, weight_cpu),
                              # in a virtual machine a container costs more than it holds: counted
                              # for a lab until projects are measured there (the agent then adds it)
                              overhead={ENGINE_KATHARA_KVM: VM_CONTAINER_OVERHEAD_MB})
        self.costs_file = costs_file
        self.costs_error = ''           # why the costs could not be written ('' when they are saved)
        self._costs_saved_at = 0.0      # monotonic time of the last write
        self.load_costs()
        #: The lab list of the Open page per role (``labs``), kept labs_cache_ttl seconds, and the
        #: lock making the requests of a role wait for the one fetching it.
        self._labs_cache: dict[tuple, tuple[float, list]] = {}      # (instructor, all labs) -> (when, labs)
        # the engines of the labs that restrict them (``lab_key`` -> names), from every list
        # fetched: what the placement of a project looks at, whoever starts it
        self._lab_engines: dict[str, tuple] = {}
        self._labs_locks: dict[tuple, asyncio.Lock] = {}
        self._config_hosts = {h.name: h for h in hosts}
        self._removed: set = set()      # config hosts removed by hand (``enable`` brings them back)
        #: The projects being started on each host: a reservation counts as a project until the
        #: start is over (``release``) and a status polled after that has been received, so that
        #: a stale poll never frees the slot early.
        self._reservations: dict[str, list] = {}
        #: host -> {engine: the monotonic time at which that host said it had no room for a
        #: project of that engine} (`note_no_room`), kept `NO_ROOM_HOLD` seconds.  Not kept
        #: across a restart: it is about the last minute.
        self._no_room: dict[str, dict] = {}
        #: host -> the projects its agent told at the last status (the starts in flight not
        #: counted): one less means room again (`forget_no_room`)
        self._told_projects: dict[str, int] = {}
        self._reported: dict[str, bool] = {}
        self._task: asyncio.Task | None = None
        #: Why the state file could not be written ('' when it is saved): what is changed by
        #: hand would be lost at the next restart (``sre-web-tool status``, the Pool page).
        self.state_error = ''
        self._saved_key = None      # ``_state_key()`` at the last save: ``refresh`` saves what changed since
        #: ``exam_hold(name)``: whether an exam of the web site keeps the machine for itself (it
        #: lists it and is about to lock it, or is on it): no new web project goes there, the
        #: policy leaves it on.  Set by the portal (``examhosts.ExamHosts.held``); none = never.
        self.exam_hold = None
        #: The hosts associated with users and user groups (the *Group priority* button of the
        #: Pool page): their projects go there first, and a reserved host takes nobody else's
        #: (``pick``).  Kept in the state file until removed.
        self.group_priorities = GroupPriorities()
        for host in hosts:
            self._register(host, SOURCE_CONFIG)
        self.load_state()
        self._saved_key = self._state_key()

    # -- membership -----------------------------------------------------------------------------

    def _register(self, host: HostConfig, source: str):
        self.hosts[host.name] = host
        self.status[host.name] = HostStatus()
        self.runtime[host.name] = HostRuntime(source=source, enabled=host.enabled, priority=host.priority,
                                              total_usable_capacity=host.total_usable_capacity)
        self._reservations[host.name] = []
        self._reported.pop(host.name, None)
        self._forget_projects(host.name)
        # its addresses: the one written in its URL, else those its name gives once asked
        self._forget_addresses(host.name)
        literal = as_address(url_host(host.url))
        if literal is not None:
            self._addresses[host.name] = frozenset({literal})
            self._resolve_at[host.name] = math.inf

    def host(self, name: str) -> HostConfig:
        host = self.hosts.get(name)
        if host is None:
            raise PoolError(404, "unknown host")
        return host

    def add_host(self, host: HostConfig):
        """``sre-web-tool add``: a host added by hand (an added host of the same name is
        replaced; a config host of that name cannot be redefined)."""
        if host.name in self._config_hosts:
            raise PoolError(409, f"{host.name} is in the configuration file: edit it there"
                            + (", or enable it" if host.name in self._removed else ""))
        self._register(host, SOURCE_ADDED)
        self.save_state()
        log.info("host %s added to the pool (%s)", host.name, host.url)

    def remove_host(self, name: str, force: bool = False):
        """``sre-web-tool remove``: refused while the host has projects, unless forced (they
        stay on the host, out of the portal's reach: the agent's idle reaper closes them)."""
        self.host(name)
        projects = self.status[name].projects if self.status[name].reachable else 0
        if projects and not force:
            raise PoolError(409, f"{name} has {projects} project(s): drain it first, or --force")
        if self.runtime[name].source == SOURCE_CONFIG:
            self._removed.add(name)
        self._forget(name)
        self.save_state()
        log.info("host %s removed from the pool", name)

    def set_enabled(self, name: str, enabled: bool):
        """``enable`` / ``disable``: a disabled host stays polled and listed but gets no project;
        ``enable`` also cancels a drain, and brings back a config host removed by hand."""
        if name in self._removed and enabled:
            self._removed.discard(name)
            self._register(self._config_hosts[name], SOURCE_CONFIG)
            self.runtime[name].enabled = True     # whatever its ``enabled`` of the configuration
            self.save_state()
            log.info("host %s back in the pool from the configuration", name)
            return
        self.host(name)
        runtime = self.runtime[name]
        runtime.enabled = enabled
        if enabled:
            runtime.drain, runtime.drain_at = False, 0.0
        self.save_state()
        log.info("host %s %s", name, 'enabled' if enabled else 'disabled')

    def set_drain(self, name: str, drain: bool = True):
        """``drain``: no new project on the host, powered off once it is empty; cancelled by
        ``enable``, over when the host is gone or back (``refresh_host``).  This is the drain of
        the portal; a host may also ask for its own (``draining``)."""
        self.host(name)
        runtime = self.runtime[name]
        if runtime.drain != drain:
            runtime.drain = drain
            runtime.drain_at = round(time.time(), 3) if drain else 0.0
            self.save_state()

    def set_priority(self, name: str, priority: Priority):
        """``priority`` (group:order): a new project goes to the lowest group that has an
        available host and, in it, to the lowest order among the hosts without project; the
        lowest host is woken first, the highest powered off first when idle (``pick``,
        ``manager.wake_plan`` / ``poweroff_plan``)."""
        self.host(name)
        self.runtime[name].priority = priority
        self.save_state()
        log.info("host %s: priority %s", name, priority)

    def set_total_usable_capacity(self, name: str, percent: int):
        """``total_usable_capacity``: the share of the memory and of the processors of *name*
        its projects may fill, in percent (``load_of``: with ``capacity = "resources"`` the host
        counts as a machine that share of its size; nothing with ``"projects"``)."""
        self.host(name)
        self.runtime[name].total_usable_capacity = percent
        self.save_state()
        log.info("host %s: total usable capacity %d %%", name, percent)

    def reset_settings(self) -> list:
        """The priority and the ``total_usable_capacity`` of every host back to those of the
        configuration (its ``[[hosts]]`` entry; the entry it was added with for a host added
        by hand): what ``set_priority`` and ``set_total_usable_capacity`` changed is
        forgotten, the state file written once.  The names of the hosts that changed."""
        changed = []
        for name, runtime in self.runtime.items():
            host = self.hosts[name]
            if (runtime.priority, runtime.total_usable_capacity) != (host.priority, host.total_usable_capacity):
                runtime.priority, runtime.total_usable_capacity = host.priority, host.total_usable_capacity
                changed.append(name)
        if changed:
            self.save_state()
            log.info("pool: priority and total usable capacity of %d host(s) back to the configuration: %s",
                     len(changed), ', '.join(changed))
        return changed

    # -- the group priorities --------------------------------------------------------------------

    def add_group_priority(self, spec: dict, created_by: str = '') -> GroupPriority:
        """A new association of hosts with users and user groups (*spec*: what
        ``grouppriority.parse_group_priority`` gives), kept in the state file; 409 when the pool
        has as many as it keeps."""
        if len(self.group_priorities) >= MAX_GROUP_PRIORITIES:
            raise PoolError(409, f"at most {MAX_GROUP_PRIORITIES} group priorities")
        entry = self.group_priorities.add(**spec, created_by=created_by)
        self.save_state()
        log.info("pool: group priority %s added by %s: %s", entry.id, created_by or 'the administrator',
                 _group_priority_text(entry))
        return entry

    def update_group_priority(self, id_: str, spec: dict) -> GroupPriority:
        """The association *id_* with the users, the hosts and the reservation of *spec*; 404
        when there is none."""
        entry = self.group_priorities.update(id_, **spec)
        if entry is None:
            raise PoolError(404, "unknown group priority")
        self.save_state()
        log.info("pool: group priority %s changed: %s", entry.id, _group_priority_text(entry))
        return entry

    def remove_group_priorities(self, ids=None) -> list:
        """The associations of *ids* removed (all of them without *ids*; an unknown id is
        ignored): those that were there.  Their hosts are everybody's again at once."""
        removed = self.group_priorities.clear() if ids is None else self.group_priorities.remove(ids)
        if removed:
            self.save_state()
            log.info("pool: %d group priorit%s removed: %s", len(removed), 'y' if len(removed) == 1 else 'ies',
                     ', '.join(entry.id for entry in removed))
        return removed

    # -- the addresses of the hosts -------------------------------------------------------------

    def _forget_addresses(self, name: str):
        self._addresses.pop(name, None)
        self._resolve_at.pop(name, None)
        self._unresolved.discard(name)

    def addresses_of(self, name: str) -> frozenset:
        """The addresses of a host as the portal knows them (``ipaddress`` objects): the one
        written in its URL, or what the host name of that URL resolved to last; none while its
        name was not resolved (``want_addresses``).  Never what the host says."""
        return self._addresses.get(name, frozenset())

    def at_host(self, name: str, address) -> bool:
        """Whether *address* (of a browser: ``AccessLog.address``) is one of the host's."""
        parsed = as_address(address)
        return parsed is not None and parsed in self.addresses_of(name)

    def want_addresses(self, names, now: float | None = None):
        """The addresses of these hosts are needed: the names that are due (never asked, or too
        long ago) are resolved in the background, one round at a time.  Said again and again by
        who needs them (each pass of ``ExamHosts``): nothing is resolved for the other hosts."""
        if self._resolving is not None and not self._resolving.done():
            return
        at = time.monotonic() if now is None else now
        due = [name for name in names if name in self.hosts and self._resolve_at.get(name, -math.inf) <= at]
        if due:
            self._resolving = asyncio.ensure_future(self.resolve_addresses(due, now))

    async def _system_resolver(self, hostname: str) -> list:
        if self._resolve_threads is None:
            self._resolve_threads = concurrent.futures.ThreadPoolExecutor(max_workers=ADDRESS_THREADS,
                                                                          thread_name_prefix='sre-web-resolve')
        return await asyncio.get_running_loop().run_in_executor(self._resolve_threads, system_addresses, hostname)

    async def resolve_addresses(self, names, now: float | None = None):
        """One round: the names of these hosts asked of the resolver, ``ADDRESS_THREADS`` at a
        time.  A name that gives no address (or a resolver that fails) leaves what was known and
        is asked again ``ADDRESS_RETRY`` seconds later; the others ``ADDRESS_TTL`` later."""
        slots = asyncio.Semaphore(ADDRESS_THREADS)

        async def one(name: str):
            host = self.hosts.get(name)
            if host is None:
                return
            hostname, found, error = url_host(host.url), frozenset(), 'no address'
            async with slots:
                try:
                    answer = await (self.resolver or self._system_resolver)(hostname) if hostname else ()
                    found = frozenset(a for a in map(as_address, answer or ()) if a is not None)
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    error = str(e) or type(e).__name__
            if self.hosts.get(name) is not host:
                return                      # removed, or registered again, meanwhile
            at = time.monotonic() if now is None else now
            if found:
                if found != self._addresses.get(name):
                    log.info("host %s: %s is %s", name, hostname, ', '.join(sorted(str(a) for a in found)))
                self._addresses[name] = found
                self._resolve_at[name] = at + ADDRESS_TTL
                self._unresolved.discard(name)
                return
            self._resolve_at[name] = at + ADDRESS_RETRY
            if name not in self._unresolved:
                self._unresolved.add(name)
                log.warning("host %s: the name %r of its URL gives no address (%s)%s", name, hostname, error,
                            ": its addresses of before are kept" if name in self._addresses else "")
        await asyncio.gather(*(one(name) for name in dict.fromkeys(names)))

    # -- the state file -------------------------------------------------------------------------

    def _forget(self, name: str):
        for table in (self.hosts, self.status, self.runtime, self._reservations):
            table.pop(name, None)
        self._reported.pop(name, None)
        self._forget_projects(name)
        self._forget_addresses(name)

    def _settings(self) -> dict:
        """What was set by hand, as the state file keeps it: the membership, the ``enabled``
        flags, the priorities and the usable capacities differing from the configuration (each
        with the value of the configuration it was set over) and the drains."""
        return {
            KEY_REMOVED: sorted(self._removed),
            KEY_ADDED: [host_entry(self.hosts[n]) for n, r in self.runtime.items() if r.source == SOURCE_ADDED],
            KEY_ENABLED: sorted(n for n, r in self.runtime.items() if r.enabled and not self.hosts[n].enabled),
            KEY_DISABLED: sorted(n for n, r in self.runtime.items() if not r.enabled and self.hosts[n].enabled),
            KEY_DRAIN: {n: r.drain_at for n, r in sorted(self.runtime.items()) if r.drain},
            KEY_PRIORITY: {n: {PRIORITY_VALUE: str(r.priority), PRIORITY_CONFIGURED: str(self.hosts[n].priority)}
                           for n, r in sorted(self.runtime.items()) if r.priority != self.hosts[n].priority},
            KEY_USABLE_CAPACITY: {n: {PRIORITY_VALUE: r.total_usable_capacity,
                                      PRIORITY_CONFIGURED: self.hosts[n].total_usable_capacity}
                                  for n, r in sorted(self.runtime.items())
                                  if r.total_usable_capacity != self.hosts[n].total_usable_capacity},
            # the hosts associated with users and user groups; a host that left the pool stays
            # named (it is back in its associations when it comes back)
            KEY_GROUP_PRIORITY: self.group_priorities.to_list(),
        }

    def _clocks(self) -> dict:
        """The clocks worth keeping across a restart, as wall-clock times: a wake in progress,
        the hold after failed wakes or a power off, the power off and the restart sent.  Not
        the idle clock of ``idle_host_timeout``: a stale one would power a host off too early."""
        now = time.monotonic()
        offset = time.time() - now
        clocks = {}
        for name, rt in self.runtime.items():
            entry = {}
            if rt.woken_at is not None:
                entry[CLOCK_WOKEN_AT] = round(rt.woken_at + offset, 3)
            if rt.next_wake_at > now:
                entry[CLOCK_NEXT_WAKE_AT] = round(rt.next_wake_at + offset, 3)
                if rt.wake_failures:
                    entry[CLOCK_WAKE_FAILURES] = rt.wake_failures
            if rt.power_off_sent is not None:
                entry[CLOCK_POWER_OFF_SENT] = round(rt.power_off_sent + offset, 3)
            if rt.restart_sent is not None:
                entry[CLOCK_RESTART_SENT] = round(rt.restart_sent + offset, 3)
            if entry:
                clocks[name] = entry
        return clocks

    def _state_key(self) -> tuple:
        """What the state file depends on in the runtime of the hosts: ``refresh`` writes the
        file when it changed otherwise than by the calls saving it themselves (a drain over,
        a wake, a power off or a restart sent by the manager)."""
        return tuple((name, rt.enabled, rt.drain, rt.priority, rt.total_usable_capacity, rt.woken_at,
                      rt.next_wake_at, rt.wake_failures, rt.power_off_sent, rt.restart_sent)
                     for name, rt in self.runtime.items())

    def state_info(self) -> dict:
        return {'state_file': self.state_file, 'state_error': self.state_error}

    def _not_saved(self, reason: str):
        self.state_error = reason
        log.error("pool state NOT saved in %s (%s): what is changed by hand is lost at the next restart",
                  self.state_file, reason)

    def _check_writable(self):
        """At startup: a state file that cannot be written is said now, not at the first change."""
        directory = os.path.dirname(self.state_file) or '.'
        try:
            os.makedirs(directory, exist_ok=True)
        except OSError as e:
            self._not_saved(str(e))
            return
        if not os.access(directory, os.W_OK | os.X_OK):
            self._not_saved(f"{directory} is not writable")

    def _set_aside(self):
        """A state file that could not be read (edited by hand into something else, or as
        another user) is kept under another name: the next save would write over it."""
        kept = self.state_file + UNREADABLE_SUFFIX
        try:
            os.replace(self.state_file, kept)
        except OSError as e:
            log.error("%s could not be kept as %s: %s", self.state_file, kept, e)
        else:
            log.error("%s is kept as %s", self.state_file, kept)

    def load_state(self):
        """What was changed by hand (``state_file``), over the configuration.  A flag of the
        file holds while the ``enabled`` of the host in the configuration is the one it was set
        against: once the configuration says the same, or the host is gone, the entry is
        dropped (the file is written again at once), so that an edit of the configuration
        wins over an older change made by hand.  The same for a priority and for a usable
        capacity (``_load_overrides``)."""
        if not self.state_file:
            return
        try:
            with open(self.state_file, encoding='utf-8') as f:
                state = json.load(f)
        except FileNotFoundError:
            log.info("pool state: no file %s yet, the pool is the one of the configuration", self.state_file)
            self._check_writable()
            return
        except (OSError, ValueError) as e:
            log.error("cannot read %s: %s (the pool is the one of the configuration)", self.state_file, e)
            self._set_aside()
            self._check_writable()
            return
        if not isinstance(state, dict):
            log.error("%s is not a JSON object (the pool is the one of the configuration)", self.state_file)
            self._set_aside()
            self._check_writable()
            return
        current = state.get(KEY_VERSION) == STATE_VERSION    # a version 1 file listed every disabled host
        for name in _names(state.get(KEY_REMOVED)):
            if name in self.hosts and self.runtime[name].source == SOURCE_CONFIG:
                self._forget(name)
                self._removed.add(name)
        added = state.get(KEY_ADDED)
        for entry in added if isinstance(added, list) else []:
            try:
                host = host_config_from_dict(entry, f"{self.state_file}: added host")
            except ConfigError as e:
                log.error("%s", e)
                continue
            if host.name in self._config_hosts:
                log.info("pool state: %s, added by hand, is in the configuration now: its entry there is used",
                         host.name)
                continue
            self._register(host, SOURCE_ADDED)
        for key, enabled in ((KEY_ENABLED, True), (KEY_DISABLED, False)):     # disabled wins
            for name in _names(state.get(key)):
                runtime = self.runtime.get(name)
                if runtime is None:
                    if name not in self._removed:
                        log.info("pool state: %s (%s by hand) is not in the pool any more: forgotten", name, key)
                    continue
                if current and self.hosts[name].enabled == enabled:
                    log.info("pool state: %s was %s by hand and the configuration says so now: it follows "
                             "the configuration", name, key)
                runtime.enabled = enabled
        drains = state.get(KEY_DRAIN)
        if isinstance(drains, list):      # written by hand, without the times
            drains = {name: 0 for name in _names(drains)}
        for name, asked_at in (drains if isinstance(drains, dict) else {}).items():
            runtime = self.runtime.get(name)
            if runtime is not None:
                runtime.drain, runtime.drain_at = True, _number(asked_at) or 0.0
        self._load_overrides(state.get(KEY_PRIORITY), what='priority', attribute='priority', check=check_priority)
        self._load_overrides(state.get(KEY_USABLE_CAPACITY), what='usable capacity',
                             attribute='total_usable_capacity', check=check_usable_capacity)
        self.group_priorities.load(state.get(KEY_GROUP_PRIORITY), f"{self.state_file}: group priorities")
        self._load_clocks(state.get(KEY_CLOCKS))
        settings = self._settings()
        log.info("pool state read from %s: %d removed, %d added, %d enabled and %d disabled by hand, %d draining, "
                 "%d priorities set by hand, %d usable capacities set by hand, %d group priorities",
                 self.state_file, len(settings[KEY_REMOVED]), len(settings[KEY_ADDED]), len(settings[KEY_ENABLED]),
                 len(settings[KEY_DISABLED]), len(settings[KEY_DRAIN]), len(settings[KEY_PRIORITY]),
                 len(settings[KEY_USABLE_CAPACITY]), len(settings[KEY_GROUP_PRIORITY]))
        if not current or any(state.get(key) != value for key, value in settings.items()):
            self.save_state()
        else:
            self._check_writable()

    def _load_overrides(self, entries, *, what: str, attribute: str, check):
        """A setting of the hosts set by hand (*attribute* of their ``HostConfig`` and of their
        runtime: the priority, the usable capacity; *what* names it in the journal), over the
        one of the configuration.  An entry holds while the value of the host in the
        configuration is the one it was set over (``configured``): once the configuration gives
        another one, or the same as the entry, or the host is gone, the entry is dropped — an
        edit of the configuration wins.  A plain value (written by hand, without the configured
        one) holds.  Every value is one the configuration takes (*check*: ``check_priority``,
        ``"group:order"`` or the one integer of a file of before the groups;
        ``check_usable_capacity``, a percentage)."""
        for name, entry in (entries if isinstance(entries, dict) else {}).items():
            runtime = self.runtime.get(name)
            if runtime is None:
                if name not in self._removed:
                    log.info("pool state: %s (%s set by hand) is not in the pool any more: forgotten", name, what)
                continue
            value, configured = entry, None
            if isinstance(entry, dict):
                value, configured = entry.get(PRIORITY_VALUE), entry.get(PRIORITY_CONFIGURED)
            try:
                value = check(value, f"{self.state_file}: the {what} of {name}")
                if configured is not None:
                    configured = check(configured, f"{self.state_file}: the configured {what} of {name}")
            except ConfigError as e:
                log.error("%s", e)
                continue
            in_config = getattr(self.hosts[name], attribute)
            if configured is not None and configured != in_config:
                log.info("pool state: the %s of %s was set by hand to %s over %s and the configuration says "
                         "%s now: it follows the configuration", what, name, value, configured, in_config)
                continue
            setattr(runtime, attribute, value)

    def _load_clocks(self, clocks):
        """The clocks of the state file back as monotonic times, each one only while it still
        means something: a wake or a power off for ``wake_timeout``, a restart for
        ``restart_hold``, a hold until its time (the portal may have been stopped for long)."""
        if not isinstance(clocks, dict):
            return
        wall = time.time()
        offset = wall - time.monotonic()
        for name, entry in clocks.items():
            runtime = self.runtime.get(name)
            if runtime is None or not isinstance(entry, dict):
                continue
            woken_at = _number(entry.get(CLOCK_WOKEN_AT))
            if woken_at is not None and -CLOCK_SLACK <= wall - woken_at < self.wake_timeout:
                runtime.woken_at = woken_at - offset
            hold = _number(entry.get(CLOCK_NEXT_WAKE_AT))
            if hold is not None and hold > wall:
                runtime.next_wake_at = min(hold, wall + MAX_HOLD) - offset
                runtime.wake_failures = min(_count(entry.get(CLOCK_WAKE_FAILURES)), MAX_WAKE_FAILURES)
            sent = _number(entry.get(CLOCK_POWER_OFF_SENT))
            if sent is not None and -CLOCK_SLACK <= wall - sent < self.wake_timeout:
                runtime.power_off_sent = sent - offset
            sent = _number(entry.get(CLOCK_RESTART_SENT))
            if sent is not None and -CLOCK_SLACK <= wall - sent < self.restart_hold:
                runtime.restart_sent = sent - offset

    def save_state(self):
        """The state file written anew (a temporary file renamed over it): at every change made
        by hand, by ``refresh`` when the runtime it keeps changed, and when the portal stops."""
        self._saved_key = self._state_key()
        if not self.state_file:
            return
        state = {KEY_VERSION: STATE_VERSION, KEY_SAVED_AT: round(time.time(), 3), **self._settings(),
                 KEY_CLOCKS: self._clocks()}
        try:
            os.makedirs(os.path.dirname(self.state_file) or '.', exist_ok=True)
            tmp = self.state_file + '.tmp'
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(state, f, indent=2)
            os.replace(tmp, self.state_file)
        except OSError as e:
            self._not_saved(str(e))
            return
        if self.state_error:
            log.info("pool state saved again in %s", self.state_file)
            self.state_error = ''

    # -- status ---------------------------------------------------------------------------------

    @staticmethod
    def headers(host: HostConfig, identity: Identity | None = None) -> dict:
        headers = {'Authorization': f'Bearer {host.token}'}
        if identity is not None:
            headers.update(identity.headers())
        return headers

    def _consume(self, name: str, polled_at: float) -> int:
        """Forget the reservations released before the status request sent at *polled_at*;
        the number still counted."""
        self._reservations[name] = [r for r in self._reservations[name]
                                    if r.released_at is None or r.released_at > polled_at]
        return len(self._reservations[name])

    async def read_answer(self, resp):
        """The JSON document an agent answered in *resp*, read up to ``host_answer_limit``
        (``hostanswers.read_json``: ``AnswerError``, a ``ValueError``, for what is not taken)."""
        return await read_json(resp, self.host_answer_limit, setting=HOST_ANSWER_SETTING)

    async def _poll(self, host: HostConfig, polled_at: float) -> HostStatus:
        """``GET /v1/status`` of *host* as a ``HostStatus``.  Whatever the host answers, or does
        not, gives a status that is not reachable, with the reason (``error``), and never an
        exception: the poll of the other hosts and the start of the portal do not depend on
        what one host says."""
        try:
            async with self.session.get(f"{host.url}/v1/status", headers=self.headers(host),
                                        timeout=aiohttp.ClientTimeout(total=STATUS_TIMEOUT)) as resp:
                if resp.status != 200:
                    return HostStatus(error=f"status {resp.status}")
                data = await read_json(resp, STATUS_ANSWER_LIMIT)
            if host.name not in self._reservations:
                return status_from_json(data)       # removed meanwhile
            in_flight = self._consume(host.name, polled_at)
            status = status_from_json(data, in_flight)
            if status.reachable:
                self._note_projects(host.name, status.projects - in_flight)
            return status
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
            return HostStatus(error=str(e) or type(e).__name__)
        except Exception as e:
            log.exception("host %s: its status could not be read", host.name)
            return HostStatus(error=f"status: {type(e).__name__}")

    async def refresh_host(self, host: HostConfig) -> HostStatus:
        polled_at = time.monotonic()
        status = await self._poll(host, polled_at)
        if host.name not in self.status:
            return status   # removed meanwhile
        runtime = self.runtime[host.name]
        restarting = runtime.restart_sent is not None
        previous = self._reported.get(host.name)   # None at the first poll: always reported
        self._reported[host.name] = status.reachable
        if previous is None or previous != status.reachable:
            if status.reachable:
                log.info("host %s reachable: %s, sre %s, %d project(s)%s", host.name, status.hostname,
                         status.sre_version, status.projects, " (occupied)" if status.occupied else "")
            elif restarting:
                log.info("host %s restarting: not answering", host.name)
            else:
                log.warning("host %s unreachable at %s: %s", host.name, host.url, status.error)
        if previous is None and status.reachable and runtime.drain and self._booted_since(status, runtime.drain_at):
            # the first poll of a host whose drain comes from the state file: it went down and
            # came back while the portal was not running, and must not be powered off again
            log.info("host %s booted since its drain was asked: the drain is over", host.name)
            self._drain_over(runtime)
        if restarting:
            self._track_restart(host.name, status, runtime, polled_at)
        elif status.reachable and previous is False:
            # back after a shutdown: a drain, a power off and a backoff of the previous run are over
            self._drain_over(runtime)
            runtime.next_wake_at = 0.0
        elif not status.reachable and runtime.power_off_sent is not None:
            self._drain_over(runtime)       # gone after its power off: the drain is done
        if status.reachable and runtime.woken_at is not None:
            log.info("host %s is up %.0f s after its wake", host.name, time.monotonic() - runtime.woken_at)
            runtime.woken_at = None
            runtime.wake_failures = 0
            runtime.next_wake_at = 0.0
        if runtime.preload_granted is not None and polled_at > runtime.preload_granted:
            runtime.preload_granted = None      # this status was asked after the turn was given: it tells
        status.polled_at = polled_at
        if runtime.exam_told is not None:
            if polled_at > runtime.exam_told:
                runtime.exam_told, runtime.exam_view = None, None    # asked after the agent's answer: it tells
            elif status.reachable:
                # asked before the portal changed the exam file of the host: what the agent
                # answered then is newer than this status
                status.exam, status.exam_mode = runtime.exam_view, runtime.exam_view is not None
        if runtime.local_drain_told is not None:
            if polled_at > runtime.local_drain_told:
                runtime.local_drain_told, runtime.local_drain_view = None, None    # asked after the agent's answer: it tells
            elif status.reachable:
                # asked before the portal cancelled, allowed or forbade the local drain of the
                # host: what the agent answered then is newer than this status
                for key, value in runtime.local_drain_view.items():
                    setattr(status, key, value)
        if runtime.prune_told is not None:
            if polled_at > runtime.prune_told:
                runtime.prune_told, runtime.prune_view = None, None      # asked after the agent's answer: it tells
            elif status.reachable:
                # asked before the removal of the old images was: the answer of the agent is newer
                for key, value in runtime.prune_view.items():
                    setattr(status, key, value)
        self._report_preload(host.name, self.status[host.name], status)
        self._report_prune(host.name, self.status[host.name], status)
        self._report_local_drain(host.name, self.status[host.name], status)
        self.status[host.name] = status
        if status.usage:
            self.costs.observe(status.usage, time.time())
        return status

    def note_exam(self, name: str, view):
        """The agent of *name* answered a ``PUT`` / ``DELETE /v1/exam``: its exam file (``None``:
        removed) shown at once, and kept against a status asked before the answer."""
        if name not in self.status:
            return
        fields = host_exam_fields(view)
        runtime, status = self.runtime[name], self.status[name]
        runtime.exam_told, runtime.exam_view = time.monotonic(), fields
        status.exam, status.exam_mode, status.exam_known = fields, fields is not None, True

    def note_prune(self, name: str, view):
        """The agent of *name* answered a ``POST /v1/preload/prune``: its removal of the old
        images shown at once, and kept against a status asked before the answer."""
        if name not in self.status:
            return
        fields = prune_fields(view)
        if not fields['prune']:
            return
        runtime, status = self.runtime[name], self.status[name]
        runtime.prune_told, runtime.prune_view = time.monotonic(), fields
        for key, value in fields.items():
            setattr(status, key, value)

    def note_local_drain(self, name: str, view):
        """The agent of *name* answered a ``POST /v1/local-drain/...``: its local drain shown at
        once, and kept against a status asked before the answer."""
        if name not in self.status:
            return
        fields = local_drain_fields(view)
        runtime, status = self.runtime[name], self.status[name]
        runtime.local_drain_told, runtime.local_drain_view = time.monotonic(), fields
        before = replace(status)
        for key, value in fields.items():
            setattr(status, key, value)
        self._report_local_drain(name, before, status)

    def draining(self, name: str) -> bool:
        """Whether a drain is wanted for *name*: the one of the portal (``set_drain``), or the
        one asked on the host itself (``sre set-drain`` there, told by its agent's status)."""
        st = self.status[name]
        return self.runtime[name].drain or (st.reachable and st.local_drain)

    def held_for_exam(self, name: str) -> bool:
        return bool(self.exam_hold is not None and self.exam_hold(name))

    @staticmethod
    def _report_preload(name: str, before: HostStatus, status: HostStatus):
        """The end of a preload of the Docker images the portal saw waiting or running."""
        if status.preload == before.preload or before.preload not in (PRELOAD_PENDING, PRELOAD_RUNNING):
            return
        if status.preload == PRELOAD_DONE:
            log.info("host %s: %d image(s) preloaded", name, status.preload_total)
        elif status.preload == PRELOAD_FAILED:
            log.warning("host %s: preload of the images failed: %s", name, status.preload_error)

    @staticmethod
    def _report_prune(name: str, before: HostStatus, status: HostStatus):
        """The end of a removal of the old images the portal saw running."""
        if status.prune == before.prune or before.prune != PRUNE_RUNNING:
            return
        if status.prune == PRUNE_DONE:
            log.info("host %s: %d old image(s) removed, %d MiB freed%s", name, status.prune_removed,
                     status.prune_freed_mb,
                     f", {status.prune_not_removed} not removed" if status.prune_not_removed else '')
        elif status.prune == PRUNE_FAILED:
            log.warning("host %s: removal of the old images failed: %s", name, status.prune_error)

    @staticmethod
    def _report_local_drain(name: str, before: HostStatus, status: HostStatus):
        """A drain asked on the host itself, or no longer asked while the host is there (gone
        with its power off, it says nothing)."""
        if status.local_drain and not before.local_drain:
            log.info("host %s asked for its own drain: no new project, power off when empty", name)
        elif before.local_drain and not status.local_drain and status.reachable:
            log.info("host %s: its own drain is no longer asked", name)

    @staticmethod
    def _drain_over(runtime: HostRuntime):
        runtime.drain, runtime.drain_at = False, 0.0
        runtime.power_off_sent = None

    @staticmethod
    def _booted_since(status: HostStatus, asked_at: float) -> bool:
        """Whether the host booted after the wall-clock time *asked_at* (unknown, or no uptime
        in the status: no)."""
        return asked_at > 0 and status.uptime is not None and time.time() - status.uptime > asked_at + BOOT_MARGIN

    def _track_restart(self, name: str, status: HostStatus, runtime: HostRuntime, polled_at: float):
        """A restart was sent to the agent (``restart_sent``): over when its uptime is younger
        than the request (a fast restart may fall between two polls), given up with a warning
        after ``restart_hold`` seconds without it, unless the agent says the restart is still
        pending (a sre command in flight delays it).  Meanwhile the host takes no project, the
        policy leaves it alone and a drain survives the restart (``refresh_host`` skips its
        "back after a shutdown" reset)."""
        elapsed = polled_at - runtime.restart_sent
        # the agent rounds its uptime to the second: half a second of margin, so that an agent
        # younger than that at the request can never look restarted before it is
        if status.reachable and status.agent_uptime is not None and status.agent_uptime + 0.5 < elapsed:
            log.info("host %s back %.0f s after its restart (sre %s)", name, elapsed, status.sre_version)
            runtime.restart_sent = None
        elif elapsed > self.restart_hold and not (status.reachable and status.restarting):
            log.warning("host %s: no restart seen within %.0f s (%s)", name, self.restart_hold,
                        f"agent up for {status.agent_uptime} s" if status.reachable else "unreachable")
            runtime.restart_sent = None

    async def refresh(self):
        """Ask every host its status.  A host whose status could not even be noted (a fault of
        the portal's own code on what it answered) is logged and left as it was: the others
        are noted, and what follows is done."""
        hosts = list(self.hosts.values())
        outcomes = await asyncio.gather(*(self.refresh_host(h) for h in hosts), return_exceptions=True)
        for host, outcome in zip(hosts, outcomes):
            if isinstance(outcome, asyncio.CancelledError):
                raise outcome
            if isinstance(outcome, BaseException):
                log.error("host %s: its status could not be noted", host.name, exc_info=outcome)
        if self.state_file and self._state_key() != self._saved_key:
            self.save_state()       # a drain over, a wake, a power off or a restart sent since the last save
        self.save_costs()

    async def _loop(self):
        while True:
            try:
                await self.refresh()
            except Exception:
                log.exception("pool refresh failed")
            await asyncio.sleep(self.poll_interval)

    def start(self):
        self._task = asyncio.ensure_future(self._loop())

    async def stop(self):
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        if self._resolving is not None:
            self._resolving.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._resolving
        if self._resolve_threads is not None:
            self._resolve_threads.shutdown(wait=False, cancel_futures=True)
            self._resolve_threads = None

    # -- states -----------------------------------------------------------------------------------

    def state_of(self, name: str, now: float | None = None) -> str:
        if not self.runtime[name].enabled:
            return STATE_DISABLED
        return self.live_state(name, now)

    def live_state(self, name: str, now: float | None = None) -> str:
        """The state of *name* whatever its ``enabled``: the one a disabled host would have
        were it enabled (what a drain of a disabled host is judged on, ``manager.poweroff_plan``)."""
        st, rt = self.status[name], self.runtime[name]
        now = time.monotonic() if now is None else now
        if not st.reachable:
            return STATE_WAKING if rt.woken_at is not None and now - rt.woken_at < self.wake_timeout else STATE_OFF
        if st.exam_mode:
            return STATE_EXAM
        if st.occupied:
            return STATE_OCCUPIED
        if self.draining(name):
            return STATE_DRAINING
        return STATE_UP

    def summary(self, now: float | None = None) -> list:
        now = time.monotonic() if now is None else now
        reference = self.reference_cost() if self.capacity == CAPACITY_RESOURCES else None
        vm_reference = self.vm_reference_cost() if self.capacity == CAPACITY_RESOURCES else None
        associations, reserved = self.group_priorities.by_host(), self.group_priorities.restricted_hosts()
        rows = []
        for h in self.hosts.values():
            st, rt = self.status[h.name], self.runtime[h.name]
            vm_free_mb = self.vm_free_of(h.name)
            rows.append({
                'name': h.name, 'url': h.url, 'max_projects': h.max_projects, 'state': self.state_of(h.name, now),
                'source': rt.source, 'enabled': rt.enabled, 'can_wake': h.can_wake, 'power': h.power,
                'instructors_only': h.instructors_only,
                # "group:order" as it is written, and its two numbers (what the Pool page sorts on)
                'priority': str(rt.priority), 'group': rt.priority.group, 'order': rt.priority.order,
                # percent of the host its projects may fill (100: the whole host)
                USABLE_CAPACITY_KEY: rt.total_usable_capacity,
                # both as the configuration has them: what differs was set by hand (``reset_settings``)
                'priority_configured': str(h.priority),
                'total_usable_capacity_configured': h.total_usable_capacity,
                # a drain is wanted: the portal's, or the one asked on the host (``local_drain``, below)
                'drain': self.draining(h.name), 'power_off_sent': rt.power_off_sent is not None,
                'restart_sent': rt.restart_sent is not None,
                'waking_for': round(now - rt.woken_at) if rt.woken_at is not None else None,
                'wake_failures': rt.wake_failures,
                'idle_for': round(now - rt.idle_since) if rt.idle_since is not None else None,
                'exam_hold': self.held_for_exam(h.name),
                # the ids of the associations with users and user groups that list the host
                # (``group_priorities``), and whether one of them reserves it for its users
                'group_priority': associations.get(h.name, []), 'group_restricted': h.name in reserved,
                'memory_room': self.memory_room(h.name, reference),
                'cpu_room': self.cpu_room(h.name, reference),
                # the virtual machine of the host (the kathara-kvm engine; `vm_mem_mb` and
                # `vm_used_mb` come with the status below): the memory it has left for projects,
                # and how many more it holds (None: no such machine, or hosts judged by their count)
                'vm_free_mb': round(vm_free_mb) if vm_free_mb is not None else None,
                'vm_room': self.vm_room(h.name, vm_reference),
                **self._load_fields(h.name),
                # the users in the Qt GUI are for the Watch page (``gui_users()``), the usage of
                # each project for the costs of the labs (``costs_view()``), the names of the projects
                # for the shared ones (``sharing.py``), the word of the hints for their transfer
                # (``hinttransfer.py``): not for the pool
                **{k: v for k, v in vars(st).items()
                   if k not in ('updated', 'polled_at', 'gui_users', 'usage', 'project_names', 'hints_serial')},
            })
        return rows

    # -- the load of a host, the costs of the labs ------------------------------------------------

    def load_of(self, name: str) -> HostLoad | None:
        """The load of *name* in memory and processors (``costs.host_load``) from its last
        status: its projects counted for the cost of their lab with the engine that runs them, the
        starts in flight for theirs
        (a reservation counts until a status asked after the end of its start, as for the number
        of projects), the host counting as a machine ``total_usable_capacity`` percent of its
        size.  On a host with a virtual machine (the kathara-kvm engine) the memory that machine
        may still take is not free (``vm_hold_of``).  A project being started in it counts like
        any other when the guest gives memory back (the machine grows with it); when the guest
        keeps its cache the whole machine is held already, and that project takes processors of
        the host but no memory other than the machine's.  ``None`` for a host
        that is unreachable or whose agent does not tell its
        size (older than these figures): it is judged by its number of projects."""
        st = self.status[name]
        if not st.reachable:
            return None
        held_whole = bool(st.vm_mem_mb) and not st.vm_cache_mb
        in_flight = []
        for r in self._reservations[name]:
            cost = r.cost or self.costs.default
            in_flight.append(Cost(0.0, cost.cpu) if held_whole and r.engine == ENGINE_KATHARA_KVM else cost)
        return host_load(cpus=st.cpus, mem_total_mb=st.mem_total_mb, mem_available_mb=st.mem_available_mb,
                         cpu_busy=st.cpu_busy,
                         committed_cpu=sum(self.costs.cost(row.lab, row.engine).cpu for row in st.usage),
                         in_flight=in_flight, hold_mb=self.vm_hold_of(name),
                         reserve_mb=self.memory_reserve_mb, cpu_target=self.cpu_target,
                         share=self.runtime[name].total_usable_capacity / DEFAULT_USABLE_CAPACITY)

    # -- the virtual machine of a host (the kathara-kvm engine) -----------------------------------

    def _starting_in_the_vm(self, name: str) -> list:
        """The starts in flight on *name* of projects that would run in its virtual machine."""
        return [r for r in self._reservations[name] if r.engine == ENGINE_KATHARA_KVM]

    def _vm_projects(self, name: str) -> int:
        """The projects in the virtual machine of *name*, those being started there included."""
        return (sum(1 for row in self.status[name].usage if row.engine == ENGINE_KATHARA_KVM)
                + len(self._starting_in_the_vm(name)))

    def vm_held(self, name: str) -> bool:
        """Whether the memory of the virtual machine of *name* is already counted on its host:
        the machine runs, or a project is being started in it."""
        return self.status[name].vm_used_mb is not None or bool(self._starting_in_the_vm(name))

    def vm_hold_of(self, name: str) -> float:
        """The memory of *name* its virtual machine may still take without one more project
        (``costs.vm_hold``): 0 on a host without such a machine, or whose machine is down."""
        st = self.status[name]
        return vm_hold(st.vm_mem_mb, st.vm_used_mb, bool(self._starting_in_the_vm(name)),
                       cache_mb=st.vm_cache_mb, reserve_mb=self.vm_memory_reserve_mb)

    def vm_takes_of_the_host(self, name: str, mem_mb: float) -> float:
        """The memory of the host *name* one more project of *mem_mb* in its virtual machine
        needs, beyond what ``load_of`` counts already.  A guest that gives memory back: the
        project itself, and what the guest takes for itself with its cache when this project
        would start the machine (``vm_held`` false), the whole never above what the machine may
        take.  A guest that keeps its cache: nothing when the machine is held already, else all
        it may take."""
        st = self.status[name]
        ceiling = float(st.vm_mem_mb)
        if not st.vm_cache_mb:
            return 0.0 if self.vm_held(name) else ceiling
        system = 0.0 if self.vm_held(name) else self.vm_memory_reserve_mb + st.vm_cache_mb
        return min(ceiling, mem_mb + system)

    def vm_free_of(self, name: str) -> float | None:
        """The memory left in the virtual machine of *name* for one more project
        (``costs.vm_free``: the costs of the labs of its projects and of the starts in flight
        there, against its ceiling less ``vm_memory_reserve_mb``); ``None`` for a host that is
        unreachable or tells of no such machine."""
        st = self.status[name]
        if not st.reachable:
            return None
        committed = sum(self.costs.cost(row.lab, row.engine).mem_mb for row in st.usage
                        if row.engine == ENGINE_KATHARA_KVM)
        in_flight = sum((r.cost or self.costs.default).mem_mb for r in self._starting_in_the_vm(name))
        return vm_free(st.vm_mem_mb, self.vm_memory_reserve_mb, committed, in_flight)

    def vm_reference_cost(self) -> Cost:
        """The cost of the project the room of a virtual machine is counted in (``vm_room``):
        the mean of the costs of the labs of the projects running in the virtual machines of the
        pool, the default cost without any."""
        costs = [self.costs.cost(row.lab, row.engine) for h in self.hosts.values()
                 for row in (self.status[h.name].usage if self.status[h.name].reachable else ())
                 if row.engine == ENGINE_KATHARA_KVM]
        if not costs:
            return self.costs.default
        return Cost(sum(c.mem_mb for c in costs) / len(costs), sum(c.cpu for c in costs) / len(costs))

    def vm_room(self, name: str, reference: Cost | None = None) -> int | None:
        """The projects of the cost *reference* (``vm_reference_cost()`` without it) the virtual
        machine of *name* still holds, one at least for a machine without project (it always
        takes one); ``None`` for a host without such a machine, and when the hosts are judged by
        their number of projects."""
        if self.capacity != CAPACITY_RESOURCES:
            return None
        free = self.vm_free_of(name)
        if free is None:
            return None
        room = max(0, int(free // (reference or self.vm_reference_cost()).mem_mb))
        return max(1, room) if self._vm_projects(name) == 0 else room

    def _full(self, name: str, load: HostLoad, cost: Cost, engine: str | None) -> str:
        """Why the host *name*, whose load is *load*, takes no project of that *cost* run with
        *engine* (``FULL_MEMORY``, ``FULL_CPU``, ``FULL_VM``); ``''`` when it takes it.  A
        project of the kathara-kvm engine, on a host that tells of its virtual machine: it must
        hold in what the machine has left (a machine without project always takes one), and on
        the host it needs processors and what the machine would take of the memory of the host
        for it (``vm_takes_of_the_host``).  Any other project: memory and processors
        of the host, as ``HostLoad.fits``.  A host without project always takes one (a lab
        larger than every host still starts somewhere)."""
        st = self.status[name]
        if engine == ENGINE_KATHARA_KVM and st.vm_mem_mb:
            free = self.vm_free_of(name)
            if self._vm_projects(name) and free is not None and free < cost.mem_mb:
                return FULL_VM
            cost = Cost(self.vm_takes_of_the_host(name, cost.mem_mb), cost.cpu)
        if st.projects == 0:
            return ''
        if load.mem_free_mb < cost.mem_mb:
            return FULL_MEMORY
        if load.cpu_used + cost.cpu > load.cpu_capacity:
            return FULL_CPU
        return ''

    def capacity_of(self, name: str) -> Cost | None:
        """What the whole host *name* holds for projects (``costs.host_capacity``): its memory
        less the reserve and its processors by ``cpu_target``, whatever its
        ``total_usable_capacity``.  ``None`` for a host that is unreachable or whose agent does
        not tell its size."""
        st = self.status[name]
        if not st.reachable:
            return None
        return host_capacity(cpus=st.cpus, mem_total_mb=st.mem_total_mb, reserve_mb=self.memory_reserve_mb,
                             cpu_target=self.cpu_target)

    def _load_fields(self, name: str) -> dict:
        """The load of a host in a row of ``summary()``: the cores its projects are counted for
        and those they may use, how full it is (the larger of its memory and of its
        processors), and what the whole host holds (``capacity_of``: its memory in MiB, its
        cores); ``None`` each without the figures."""
        whole = self.capacity_of(name)
        fields = {'full_mem_capacity_mb': round(whole.mem_mb) if whole is not None else None,
                  'full_cpu_capacity': round(whole.cpu, 2) if whole is not None else None}
        load = self.load_of(name)
        if load is None:
            return {'cpu_used': None, 'cpu_capacity': None, 'fill': None, **fields}
        return {'cpu_used': round(load.cpu_used, 2), 'cpu_capacity': round(load.cpu_capacity, 2),
                'fill': round(load.fill, 3), **fields}

    def costs_view(self) -> dict:
        """What the pool knows of the cost of each lab (``GET /api/pool/costs``): the default
        and the unit of the configuration, the unit its measures give (``None`` without any), one
        row per lab (``CostBook.rows``), and the file they are kept in."""
        measured = self.costs.measured_unit()
        return {'default': {'mem_mb': self.costs.default.mem_mb, 'cpu': self.costs.default.cpu},
                'weight_unit': {'mem_mb': self.costs.unit.mem_mb, 'cpu': self.costs.unit.cpu},
                'measured_unit': ({'mem_mb': round(measured.mem_mb, 1), 'cpu': round(measured.cpu, 4)}
                                  if measured is not None else None),
                'memory_reserve_mb': self.memory_reserve_mb, 'cpu_target': self.cpu_target,
                'file': self.costs_file, 'error': self.costs_error,
                'labs': self.costs.rows(self.lab_titles())}

    def load_costs(self):
        """The costs of the labs as the last run left them (``costs_file``).  A cache: a file
        that cannot be read, or is something else, is said once and the book starts empty (the
        measures fill it again)."""
        if not self.costs_file:
            return
        try:
            with open(self.costs_file, encoding='utf-8') as f:
                data = json.load(f)
        except FileNotFoundError:
            return
        except (OSError, ValueError) as e:
            log.warning("costs of the labs not read from %s (%s): they are learned again", self.costs_file, e)
            return
        if not self.costs.load(data):
            log.warning("%s is no costs file: the costs of the labs are learned again", self.costs_file)

    def save_costs(self, force: bool = False):
        """Write the costs of the labs when they changed, at most every ``COSTS_SAVE_INTERVAL``
        seconds (*force*: now, when the portal stops).  A failure is said once, and kept in
        ``costs_error`` until a write passes."""
        if not self.costs_file or not self.costs.dirty:
            return
        now = time.monotonic()
        if not force and self._costs_saved_at and now - self._costs_saved_at < COSTS_SAVE_INTERVAL:
            return
        self._costs_saved_at = now
        try:
            os.makedirs(os.path.dirname(self.costs_file) or '.', exist_ok=True)
            tmp = self.costs_file + '.tmp'
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(self.costs.to_json(time.time()), f)
            os.replace(tmp, self.costs_file)
        except OSError as e:
            self.costs.dirty = True         # still to write
            if not self.costs_error:
                log.warning("costs of the labs NOT saved in %s (%s): a restart learns them again",
                            self.costs_file, e)
            self.costs_error = str(e)
            return
        if self.costs_error:
            log.info("costs of the labs saved again in %s", self.costs_file)
            self.costs_error = ''

    def gui_users(self) -> dict:
        """The users with a running Qt GUI on each reachable host, as its last status said:
        ``{host name: [{login, fullname, since}]}``, the hosts without one left out."""
        found = {}
        for h in self.hosts.values():
            st = self.status[h.name]
            if st.reachable and st.gui_users:
                found[h.name] = [dict(user) for user in st.gui_users]
        return found

    def exam_hosts(self) -> set:
        """The names of the reachable hosts in exam mode (an exam file, ``sre set-exam`` or an
        exam of the web site that lists the machine), as their last status said."""
        return {h.name for h in self.hosts.values()
                if self.status[h.name].reachable and (self.status[h.name].exam_mode or self.status[h.name].exam is not None)}

    def unreachable_hosts(self) -> list:
        """The names of the hosts of the pool whose last status did not answer: their projects
        are listed by nobody (a sleeping host has none)."""
        return [h.name for h in self.hosts.values() if not self.status[h.name].reachable]

    # -- placement ------------------------------------------------------------------------------

    def _resources(self, name: str) -> HostLoad | None:
        """The load of *name* when it is what tells how much the host holds: ``load_of`` with
        ``capacity = "resources"``, for a host whose agent tells its size; ``None`` otherwise
        (``capacity = "projects"``, an older agent, an unreachable host): the host is judged by
        its number of projects, as before."""
        return self.load_of(name) if self.capacity == CAPACITY_RESOURCES else None

    def reference_cost(self) -> Cost:
        """The cost of the project the room of a host is counted in (``memory_room``,
        ``cpu_room``, the spare capacity of the elastic pool): the mean of the costs of the labs
        of the projects running now on the hosts the students use, the default cost without
        any — "room for N more projects like those running"."""
        costs = [self.costs.cost(row.lab, row.engine) for h in self.hosts.values() if not h.instructors_only
                 for row in (self.status[h.name].usage if self.status[h.name].reachable else ())]
        if not costs:
            return self.costs.default
        return Cost(sum(c.mem_mb for c in costs) / len(costs), sum(c.cpu for c in costs) / len(costs))

    def _rooms(self, name: str, reference: Cost | None = None) -> tuple | None:
        """``(by its memory, by its processors)``: the projects of the reference cost *name*
        still holds (``HostLoad.rooms``), one at least for a host without project (it always
        takes one); ``None`` when the host is judged by its number of projects."""
        load = self._resources(name)
        if load is None:
            return None
        rooms = load.rooms(reference or self.reference_cost())
        return tuple(max(1, room) for room in rooms) if self.status[name].projects == 0 else rooms

    def memory_room(self, name: str, reference: Cost | None = None) -> int | None:
        """The new projects the memory of *name* still holds.  With ``project_memory_mb``: its
        available memory at the last poll divided by the memory of a project, less the starts in
        flight (a reservation counts until a status asked after the end of its start: the
        containers of a project starting may not show in the reading yet); ``None`` when the
        memory is not checked, or the agent does not tell it (unreachable, older than the key).
        With ``capacity = "resources"``, for a host that tells its size: its free memory in
        projects of the reference cost (``_rooms``; *reference*: that cost when the caller has
        it)."""
        rooms = self._rooms(name, reference)
        if rooms is not None:
            return rooms[0]
        st = self.status[name]
        if not self.project_memory_mb or not st.reachable or st.mem_available_mb is None:
            return None
        return max(0, st.mem_available_mb // self.project_memory_mb - len(self._reservations[name]))

    def cpu_room(self, name: str, reference: Cost | None = None) -> int | None:
        """The new projects of the reference cost the processors of *name* still hold
        (``capacity = "resources"``); ``None`` when the host is judged by its number of
        projects."""
        rooms = self._rooms(name, reference)
        return rooms[1] if rooms is not None else None

    def _fill(self, h: HostConfig) -> float:
        """How full a host is, what the placement ranks the hosts of a group by: its projects
        against its ``max_projects``; with ``capacity = "resources"``, for a host that tells its
        size, the larger of its memory in use and of its processors counted (``HostLoad.fill``),
        0 for a host without project (its memory in use is not its projects': the order of the
        priorities tells the empty hosts apart, as before)."""
        st = self.status[h.name]
        load = self._resources(h.name)
        if load is None:
            return st.projects / h.max_projects
        return load.fill if st.projects else 0.0

    def _has_room(self, h: HostConfig, cost: Cost | None = None, engine: str | None = None) -> bool:
        """Whether *h* takes one more project (of that *cost*, run with *engine*): below its
        ``max_projects`` and, with ``project_memory_mb``, memory for one more; with ``capacity =
        "resources"``, for a host that tells its size, memory and processors for that cost — a
        host without project always takes one (a lab larger than every host still starts
        somewhere) —, a project that runs in the virtual machine of the host being counted in
        that machine (``_full``)."""
        st = self.status[h.name]
        if st.projects >= h.max_projects:
            return False
        load = self._resources(h.name)
        if load is None:
            return self.memory_room(h.name) != 0
        return not self._full(h.name, load, cost or self.reference_cost(), engine)

    def lab_engines(self, lab: str | None) -> tuple | None:
        """The container engines the lab accepts, as the last list fetched said; ``None`` for a
        lab that accepts them all, or that no list told about (``sre start`` on the host then
        decides alone)."""
        return self._lab_engines.get(lab_key(lab)) if lab else None

    def _note_lab_engines(self, labs: list):
        """The engines of the lab entries of a list just fetched: a lab that names none accepts
        them all again."""
        for entry in labs:
            if entry.get('kind') == LAB_KIND_DIR or not entry.get('name'):
                continue
            engines = entry.get(LAB_ENGINES_KEY)
            if engines:
                self._lab_engines[lab_key(entry['name'])] = tuple(engines)
            else:
                self._lab_engines.pop(lab_key(entry['name']), None)

    def _engines_fit(self, name: str, accepted: tuple | None, engine: str | None) -> bool:
        """Whether the host *name* may run a project of a lab that accepts the engines
        *accepted* (``None``: all), with *engine* when one is asked for.  A host whose agent
        tells no engine (an older one) always may: ``sre start`` there decides."""
        allowed = self.status[name].engines
        if not allowed:
            return True
        if engine is not None:
            return engine in allowed
        return accepted is None or any(candidate in allowed for candidate in accepted)

    def _engine_on(self, name: str, accepted: tuple | None, engine: str | None) -> str | None:
        """The engine a project of a lab that accepts *accepted* (``None``: every engine) would
        run with on the host *name*: *engine* when one is asked for, else the first engine of
        the host that the lab accepts (the rule ``sre start`` applies there); ``None`` for a host
        whose agent tells no engine, or that has none for the lab."""
        if engine is not None:
            return engine
        return next((candidate for candidate in self.status[name].engines
                     if accepted is None or candidate in accepted), None)

    def note_no_room(self, name: str, engine: str | None = None):
        """The host *name* just refused a project that *engine* would have run there (its agent
        answered the start with the result `full`).  For the projects of that engine, and only
        those — a host whose virtual machine is full still takes what its other engine runs —,
        the automatic placements do not ask it for `NO_ROOM_FRESH` seconds, then, until
        `NO_ROOM_HOLD` seconds have passed, only after every other host (``pick``).  A host an
        instructor names is asked whatever is remembered.  Forgotten as soon as the host has
        one project less (`forget_no_room`): the page tells the student to close a project,
        and the start that follows must reach the host."""
        if name in self.hosts:
            self._no_room.setdefault(name, {})[engine or ''] = time.monotonic()

    def no_room_since(self, name: str, engine: str | None = None, now: float | None = None) -> float | None:
        """The seconds since *name* said it had no room for a project of *engine*; ``None``
        when it did not within `NO_ROOM_HOLD` seconds, or lost a project since."""
        held = self._no_room.get(name)
        said = held.get(engine or '') if held else None
        if said is None:
            return None
        age = (time.monotonic() if now is None else now) - said
        if age < NO_ROOM_HOLD:
            return max(0.0, age)
        del held[engine or '']
        if not held:
            del self._no_room[name]
        return None

    def had_no_room(self, name: str, engine: str | None = None, now: float | None = None) -> bool:
        """Whether *name* said less than `NO_ROOM_HOLD` seconds ago that it had no room for a
        project of *engine*, and lost no project since."""
        return self.no_room_since(name, engine, now) is not None

    def forget_no_room(self, name: str):
        """A project left the host *name* (closed through the portal, or one less in the
        status of its agent): it may have room again, whatever it said."""
        self._no_room.pop(name, None)

    def _note_projects(self, name: str, told: int):
        """The projects the agent of *name* tells now, the starts in flight not counted: one
        less than at its last status and what it refused is forgotten."""
        before = self._told_projects.get(name)
        self._told_projects[name] = told
        if before is not None and told < before:
            self.forget_no_room(name)

    def _forget_projects(self, name: str):
        self._no_room.pop(name, None)
        self._told_projects.pop(name, None)

    def pick(self, identity: Identity | None = None, host: str | None = None, *, lab: str | None = None,
             need_saves: bool = False, engine: str | None = None, but=(), groups=()) -> tuple:
        """The host of a new project and its reservation.  Without *host*: the host of a local
        login session of *identity* (``follow_local_sessions``: the workstation the user sits at,
        occupied by them, whatever its load), else, among the hosts up (enabled, reachable, not
        occupied, not in exam mode, not draining), those of the lowest group of the priorities
        (``set_priority``: a host of a higher group takes a project only when no host of the
        groups below can, so one host per group fills them one after the other and leaves the
        others empty, to be powered off), and in that group the least loaded (projects /
        max_projects, then load), the one with the lowest order among those without project (a
        start in flight counts as a project);
        always with room (below their maximum, and memory for one more project with
        ``project_memory_mb``: ``memory_room``; with ``capacity = "resources"``, how loaded a host
        is and whether it has room are told by its memory and its processors against the cost of
        the lab, ``_fill`` / ``_has_room``) and among the hosts *identity* may use: a host with
        ``instructors_only`` takes an instructor's project only, and the caller is a student
        without identity.  With *host* (an instructor naming one on the Open page): that host,
        when the identity may use it (403 otherwise), it is available to them (503) and has room
        (503).  The caller releases the reservation when the start is over.  *lab*: the lab of
        the project, whose cost (``costs.CostBook``) the reservation carries: the cost of the lab
        with the engine the project would run with on each host (``_engine_on``), so that two
        hosts of different engines are judged each by its own; the reservation carries that
        engine too, a project that would run in the virtual machine of a host (the kathara-kvm
        engine) being counted in that machine (``_full``, ``load_of``).  *need_saves*
        (the restore of a saved project): only a host whose agent has the saved projects.
        *engine* (an instructor naming one on the Open page): only a host that allows that
        container engine; in every case only a host that allows an engine the lab accepts
        (``lab_engines``).  The portal never chooses the engine itself: without *engine* the
        host starts the project with the first of its engines that the lab accepts.  *but*:
        the names of hosts the automatic choice leaves out (those that just refused this very
        project: a start that goes from host to host).  A host that said it had no room for
        a project of that engine (``note_no_room``) is left out too while that answer is
        fresh (`NO_ROOM_FRESH`), then, for the rest of the minute, comes after every other
        candidate whatever their groups and loads: it is asked again only when nothing else
        takes the project.  Neither applies to a host that is named.  *groups*: the canonical
        keys of the user groups of *identity* (``saves.keys_of``), for the hosts associated with
        users and user groups (``group_priorities``): among the hosts that can take the project,
        those associated with the user or one of their groups come first, whatever the groups of
        the priorities and the loads of the others, and are chosen among themselves as above
        (the placement is then ``PLACEMENT_GROUP``; the host of their own session still comes
        before them); a host reserved for others is no candidate, whoever asks, like a host
        reserved for instructors for a student.  A named host is not looked at this way: an
        instructor may put a project on a reserved host."""
        instructor = identity is not None and identity.is_instructor
        preferred, closed = self.group_priorities.preference(identity.login if identity is not None else '', groups)
        now = time.monotonic()
        accepted = self.lab_engines(lab)

        def on(name: str) -> tuple:
            """The engine the project would run with on that host, and its cost with it."""
            chosen_engine = self._engine_on(name, accepted, engine)
            return chosen_engine, self.costs.cost(lab, chosen_engine)

        if engine is not None and accepted is not None and engine not in accepted:
            raise PoolError(409, f"this lab does not accept the engine {engine}")
        if host is not None:
            chosen = self.host(host)
            if chosen.instructors_only and not instructor:
                raise PoolError(403, "instructors only")
            if not self._engines_fit(host, accepted, engine):
                if engine is not None:
                    raise PoolError(409, f"the host {host} does not allow the engine {engine}")
                raise PoolError(409, f"the host {host} allows no engine this lab accepts")
            if need_saves and not self.status[host].saves:
                raise PoolError(503, f"the host {host} has no access to the saved projects", retry_after=60)
            if not self._available_to(chosen, identity, self.state_of(host, now))[0]:
                raise PoolError(503, f"the host {host} is not available", retry_after=60)
            if self.status[host].projects >= chosen.max_projects:
                raise PoolError(503, f"the host {host} is full", retry_after=60)
            engine_there, cost = on(host)
            load = self._resources(host)
            if load is None:
                if self.memory_room(host) == 0:
                    raise PoolError(503, f"the host {host} has not enough free memory", retry_after=60)
            else:
                full = self._full(host, load, cost, engine_there)
                if full == FULL_VM:
                    # an instructor named the host: they may be told what runs their project
                    raise PoolError(503, f"the virtual machine of the host {host} is full", retry_after=60)
                if full == FULL_MEMORY:
                    raise PoolError(503, f"the host {host} has not enough free memory", retry_after=60)
                if full:
                    raise PoolError(503, f"the host {host} has not enough free processor time", retry_after=60)
            return self._reserve(chosen, PLACEMENT_NAMED, cost, engine_there)
        candidates = []
        waking = False
        unfit = False       # a host that would take the project, left out for its engines
        refused = False     # ... or because it said it had no room for such a project
        for h in self.hosts.values():
            if (h.instructors_only and not instructor) or h.name in closed:
                continue
            state = self.state_of(h.name, now)
            waking = waking or state == STATE_WAKING or self.runtime[h.name].restart_sent is not None
            if need_saves and not self.status[h.name].saves:
                continue
            available, placement = self._available_to(h, identity, state)
            engine_there, cost = on(h.name)
            if not available or not self._has_room(h, cost, engine_there):
                continue
            if not self._engines_fit(h.name, accepted, engine):
                unfit = True
                continue
            said = self.no_room_since(h.name, engine_there, now)
            if h.name in but or (said is not None and said < NO_ROOM_FRESH):
                refused = True
                continue
            st, priority = self.status[h.name], self.runtime[h.name].priority
            fill, load = self._fill(h), st.load1 if st.load1 is not None else 0.0
            # the group before anything else: the candidates are the hosts that can take the
            # project, so the first one is in the lowest group that has such a host.  In a group
            # the order only tells the hosts without project apart: the least loaded host is one
            # of them whenever there is one, and the loaded hosts are settled by their load.
            # Before the group: the hosts that said they had no room (the last resort, after all
            # the others), the host of the user's own session, the hosts associated with them
            if placement == PLACEMENT_LOAD and h.name in preferred:
                placement = PLACEMENT_GROUP
            candidates.append(((said is not None, placement != PLACEMENT_SESSION, h.name not in preferred,
                                priority.group, fill, priority.order if st.projects == 0 else 0, load, h.name),
                               (h, placement, cost, engine_there)))
        if not candidates:
            if waking:
                raise PoolError(503, "a host is starting, please retry in a moment", retry_after=30)
            if refused:
                # a host that can run the lab said it had no room: it is asked again within the minute
                raise PoolError(503, "no host available for a new project", retry_after=30)
            if unfit:
                # a student is not told about engines: the lab cannot be started now
                if engine is not None:
                    raise PoolError(503, f"no host available with the engine {engine}", retry_after=60)
                raise PoolError(503, "no host available with an engine this lab accepts" if instructor
                                else "no host available for this lab", retry_after=60)
            raise PoolError(503, "no host available for a new project", retry_after=60)
        return self._reserve(*min(candidates, key=lambda c: c[0])[1])

    def _available_to(self, h: HostConfig, identity: Identity | None, state: str) -> tuple:
        """Whether a new project of *identity* may go on *h*, in *state*, and what the placement
        would be: a host up (``PLACEMENT_LOAD``), or a host occupied by a local login session of
        the user (``PLACEMENT_SESSION``, with ``follow_local_sessions``; not when a power off is
        wanted: ``state_of`` hides the drain behind the occupation).  Never a host whose agent
        is about to restart (it refuses new projects meanwhile), nor a machine an exam keeps
        for itself (``exam_hold``: about to be locked by its ``exam.json``)."""
        if self.runtime[h.name].restart_sent is not None or self.held_for_exam(h.name):
            return False, ''
        if state == STATE_UP:
            return True, PLACEMENT_LOAD
        if (state == STATE_OCCUPIED and self.follow_local_sessions and identity is not None
                and not self.draining(h.name)
                and SESSION_PREFIX + identity.login in self.status[h.name].occupied_by):
            return True, PLACEMENT_SESSION
        return False, ''

    def _reserve(self, host: HostConfig, placement: str = PLACEMENT_LOAD, cost: Cost | None = None,
                 engine: str | None = None) -> tuple:
        self.status[host.name].projects += 1
        reservation = Reservation(placement=placement, cost=cost, engine=engine or '')
        self._reservations[host.name].append(reservation)
        return host, reservation

    @staticmethod
    def release(reservation):
        reservation.released_at = time.monotonic()

    # -- projects -------------------------------------------------------------------------------

    async def _gather(self, identity: Identity, path: str, params=None, *, hosts=None) -> list:
        """The rows of ``GET {host}/v1{path}`` on every reachable host (on those of *hosts*,
        names, when given), each as ``project_row`` gives it (``host`` set to the host's name,
        the keys the portal reads of their type); a host that fails, answers something else than
        a list, or whose answer is not taken (too long, nested too deep) contributes nothing
        (logged), and a row that is no object or names no project is left out (said once per
        host, ``_note_rows``): what one host answers never costs the rows of the others."""
        async def one(host: HostConfig):
            try:
                async with self.session.get(f"{host.url}/v1{path}", headers=self.headers(host, identity),
                                            params=params, timeout=aiohttp.ClientTimeout(total=STATUS_TIMEOUT)) as resp:
                    if resp.status != 200:
                        log.warning("host %s: GET /v1%s answered %s: %s", host.name, path, resp.status,
                                    await read_text(resp))
                        return []
                    rows = await self.read_answer(resp)
            except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
                log.warning("host %s: GET /v1%s failed: %s", host.name, path, e or type(e).__name__)
                return []
            if not isinstance(rows, list):
                return []
            faults: set = set()
            kept = [row for row in (project_row(raw, host.name, faults) for raw in rows) if row is not None]
            self._note_rows(host.name, path, faults)
            return kept
        asked = [h for h in list(self.hosts.values())
                 if self.status[h.name].reachable and (hosts is None or h.name in hosts)]
        results = await asyncio.gather(*(one(h) for h in asked), return_exceptions=True)
        rows = []
        for host, group in zip(asked, results):
            if isinstance(group, asyncio.CancelledError):
                raise group
            if isinstance(group, BaseException):
                log.error("host %s: GET /v1%s: its rows could not be read", host.name, path, exc_info=group)
            else:
                rows.extend(group)
        return rows

    def _note_rows(self, host: str, path: str, faults: set):
        """Say what was wrong in the rows of a list of *host* (``project_row``), once: again
        when it changes, nothing while the rows are right."""
        key, found = (host, path), tuple(sorted(faults))
        if self._row_faults.get(key, ()) == found:
            return
        if found:
            self._row_faults[key] = found
            log.warning("host %s: GET /v1%s: rows not as expected (%s): these rows or values are left out",
                        host, path, ', '.join(found))
        else:
            self._row_faults.pop(key, None)

    async def projects_of(self, identity: Identity, *, all_projects: bool = False) -> list:
        """The projects of a user on every reachable host: ``[{host, ...project}]``; with
        *all_projects* (an instructor's Watch page) every project of every host, with the owner's
        name and the last archived evaluation."""
        projects = await self._gather(identity, '/projects', {'all': '1'} if all_projects else None)
        projects.sort(key=lambda p: (p.get('started_at', ''), p.get('running_lab_name', '')))
        return projects

    def hosts_of_owner(self, login: str) -> list:
        """The names of the reachable hosts that may run a project of *login*, from their last
        status: those whose list of running lab names holds one that ends with the login, and
        those whose status cannot tell (an agent that sends no list, a list that was cut)."""
        names = []
        for h in self.hosts.values():
            st = self.status[h.name]
            if not st.reachable:
                continue
            listed = st.project_names
            if listed is None or len(listed) >= MAX_PROJECT_NAMES \
                    or any(running_lab_name_owner(rln) == login for rln in listed):
                names.append(h.name)
        return names

    async def projects_of_owner(self, identity: Identity, login: str) -> list:
        """The running projects of *login* for an instructor (the Users page): the rows of the
        Watch page whose owner is that login, asked of the hosts of ``hosts_of_owner`` alone (a
        project started since the last status of its host comes with the next one)."""
        hosts = self.hosts_of_owner(login)
        if not hosts:
            return []
        projects = [p for p in await self._gather(identity, '/projects', {'all': '1'}, hosts=set(hosts))
                    if p.get('owner') == login]
        projects.sort(key=lambda p: (p.get('started_at', ''), p.get('running_lab_name', '')))
        return projects

    async def evaluations_of(self, identity: Identity, lab: str) -> list:
        """The lab summary of the Watch page: every running project of *lab* on every reachable
        host with the elements of its last archived evaluation (``GET /v1/evaluations`` of the
        agents), by owner."""
        rows = await self._gather(identity, '/evaluations', {'lab': lab})
        rows.sort(key=lambda p: (p.get('owner', ''), p.get('started_at', ''), p.get('running_lab_name', '')))
        return rows

    def _labs_hosts(self, identity: Identity) -> list:
        """The hosts whose lab list may be served to *identity*, the most likely placement of a
        new project of theirs first: the enabled reachable hosts they may use (a reserved host
        for an instructor only), the hosts up before the others (occupied, draining, in exam
        mode: no project goes there, but they serve the same lab tree), the least loaded first."""
        now = time.monotonic()
        rows = []
        for h in self.hosts.values():
            if h.instructors_only and not identity.is_instructor:
                continue
            st, rt = self.status[h.name], self.runtime[h.name]
            if not rt.enabled or not st.reachable:
                continue
            rows.append((self.state_of(h.name, now) != STATE_UP, self._fill(h),
                         st.load1 if st.load1 is not None else 0.0, h.name, h))
        rows.sort(key=lambda r: r[:4])
        return [r[4] for r in rows]

    def save_hosts(self, identity: Identity | None = None) -> list:
        """The hosts that can answer about the saved projects (their list, a deletion, a share:
        any host mounting the shared directory serves them), the most available first, as
        ``_labs_hosts``; without *identity*, for the portal itself: every such host."""
        hosts = self._labs_hosts(identity if identity is not None else _PORTAL)
        return [h for h in hosts if self.status[h.name].saves]

    def report_hosts(self, identity: Identity) -> list:
        """The hosts asked to build a report of the Archives page for *identity* (one agent runs
        ``sre report`` on the records the portal gives), in the order they are tried: the most
        available first, as ``_labs_hosts``, and with ``[archives] report_hosts`` only the ones
        it names: the point of the setting is that the results of the students go to hosts the
        site chose, and that the files come from them, so no other host stands in.  A name that
        is no host of the pool is said once (again when the names that are none change)."""
        hosts = self._labs_hosts(identity)
        if not self.report_hosts_named:
            return hosts
        unknown = tuple(sorted(set(self.report_hosts_named) - set(self.hosts)))
        if unknown != self._report_hosts_unknown:
            self._report_hosts_unknown = unknown
            if unknown:
                log.warning("[archives] report_hosts names no host of the pool: %s", ', '.join(unknown))
        return [host for host in hosts if host.name in self.report_hosts_named]

    async def labs(self, identity: Identity, *, all_labs: bool = False) -> list:
        """The lab list of the pool for *identity*, ``[{name, title, kind, sort}]`` in the display
        order the host gives (``sre list --with-titles``: the tree flattened, a directory entry
        before its content, the ``title`` mode sorted by the browser): the one of the host a new
        project of theirs would most likely go to (every host of a pool serves the same lab
        tree), the next candidate when it fails, nothing when no host answers.  With
        ``[pool] labs_hosts`` the candidates are those hosts alone (``_labs_sources``).  Kept
        ``labs_cache_ttl`` seconds per role (the reserved hosts are the instructors' only), so
        that the Open page costs one ``sre list`` per minute whatever the size of the pool; the
        requests of one role wait for the one fetching.  *all_labs* (an instructor: the exam-only
        labs too, ``GET /v1/labs?all=1``) is a list of its own."""
        key = (identity.is_instructor, all_labs)
        lock = self._labs_locks.setdefault(key, asyncio.Lock())
        async with lock:
            cached = self._labs_cache.get(key)
            if cached is not None and time.monotonic() - cached[0] < self.labs_cache_ttl:
                return cached[1]
            for host in self._labs_sources(identity):
                labs = await self._labs_of(host, identity, {'all': '1'} if all_labs else None)
                if labs is not None:
                    self.costs.declare(labs, time.time())       # the weights the labs declare
                    self._note_lab_engines(labs)                # the engines they accept
                    if not identity.is_instructor:
                        # a student is not told which engine runs a project: the list of an
                        # instructor alone names the engines of a lab (the Open page)
                        labs = [{key: value for key, value in entry.items() if key != LAB_ENGINES_KEY}
                                for entry in labs]
                    self._labs_cache[key] = (time.monotonic(), labs)
                    return labs
            return []

    def _labs_sources(self, identity: Identity) -> list:
        """The hosts asked for the lab list of *identity*, in the order they are tried: those of
        ``_labs_hosts``, and with ``[pool] labs_hosts`` only the ones it names — no other host is
        asked when none of them answers, since the point of the setting is that the lab tree and
        its READMEs come from hosts the site chose.  A name that is no host of the pool is said
        once (again when the names that are none change: a host removed by hand)."""
        hosts = self._labs_hosts(identity)
        if not self.labs_hosts:
            return hosts
        unknown = tuple(sorted(set(self.labs_hosts) - set(self.hosts)))
        if unknown != self._labs_hosts_unknown:
            self._labs_hosts_unknown = unknown
            if unknown:
                log.warning("[pool] labs_hosts names no host of the pool: %s", ', '.join(unknown))
        return [host for host in hosts if host.name in self.labs_hosts]

    def lab_titles(self) -> dict:
        """The titles of the labs any cached list knows (``{name: title}``; the names of the
        exam-only labs come from the ``all_labs`` list of the instructors)."""
        titles = {}
        for _, labs in self._labs_cache.values():
            for entry in labs:
                if entry.get('kind') == LAB_KIND_LAB and entry.get('title') is not None:
                    titles.setdefault(entry['name'], entry['title'])
        return titles

    async def _labs_of(self, host: HostConfig, identity: Identity, params=None) -> list | None:
        """``GET /v1/labs`` of one host, normalised (``[{name, title, kind, sort}]``, a bare name
        accepted as a lab, an unknown kind or sort mode replaced by the default, duplicates
        dropped, the order kept); ``None`` when the host does not answer a list.  A lab entry
        keeps its ``weight`` when the host tells one that is a number (``LAB_WEIGHT_KEY``),
        the container engines it accepts when it restricts them (``LAB_ENGINES_KEY``), and the
        languages it exists in when the host tells them (``language_codes``:
        ``LAB_LANGUAGES_KEY``, for every user), and ``LAB_SAVE_RESTORE_KEY`` when the host says
        its projects may be saved and restored (``true``, nothing else).  A directory
        entry keeps its README (``readme_of``: ``LAB_README_KEY``, shown under the tree of the
        Open page when the directory is opened), and the entry without name, the top of the lab
        directory, is kept for its README only: it is no entry of the tree.  An entry of the
        ``manual`` mode keeps its subtitle (``subtitle_of``: ``LAB_SUBTITLE_KEY``, the text shown
        right before it)."""
        try:
            async with self.session.get(f"{host.url}/v1/labs", headers=self.headers(host, identity), params=params,
                                        timeout=aiohttp.ClientTimeout(total=30)) as resp:
                if resp.status != 200:
                    log.warning("host %s: GET /v1/labs answered %s: %s", host.name, resp.status,
                                await read_text(resp))
                    return None
                labs = await self.read_answer(resp)
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
            log.warning("host %s: GET /v1/labs failed: %s", host.name, e or type(e).__name__)
            return None
        if not isinstance(labs, list):
            log.warning("host %s: GET /v1/labs gave no list", host.name)
            return None
        seen: dict[str, dict] = {}
        for entry in labs:
            if isinstance(entry, str):
                entry = {'name': entry}
            if not isinstance(entry, dict) or not isinstance(entry.get('name'), str) or entry['name'] in seen:
                continue
            kind, mode = entry.get('kind'), entry.get('sort')
            readme = readme_of(entry) if kind == LAB_KIND_DIR else {}
            if not entry['name'] and not readme:
                continue
            seen[entry['name']] = {'name': entry['name'], 'title': lab_title_of(entry),
                                   'kind': kind if kind in LAB_KINDS else LAB_KIND_LAB,
                                   'sort': mode if mode in LAB_SORT_MODES else LAB_SORT_NAME}
            if readme:
                seen[entry['name']][LAB_README_KEY] = readme
            subtitle = subtitle_of(entry) if mode == LAB_SORT_MANUAL and entry['name'] else None
            if subtitle is not None:
                seen[entry['name']][LAB_SUBTITLE_KEY] = subtitle
            weight = figure(entry.get(LAB_WEIGHT_KEY)) if kind != LAB_KIND_DIR else None
            if weight is not None:
                seen[entry['name']][LAB_WEIGHT_KEY] = weight
            engines = engine_names(entry.get(LAB_ENGINES_KEY)) if kind != LAB_KIND_DIR else None
            if engines is not None:
                seen[entry['name']][LAB_ENGINES_KEY] = engines
            languages = language_codes(entry.get(LAB_LANGUAGES_KEY)) if kind != LAB_KIND_DIR else None
            if languages is not None:
                seen[entry['name']][LAB_LANGUAGES_KEY] = languages
            if kind != LAB_KIND_DIR and entry.get(LAB_SAVE_RESTORE_KEY) is True:
                seen[entry['name']][LAB_SAVE_RESTORE_KEY] = True
        return list(seen.values())
