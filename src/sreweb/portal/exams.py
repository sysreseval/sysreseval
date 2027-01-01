"""Exams of the web front-end: an instructor programs an exam, the students of its audience
see only its projects, with countdowns, until it is over.

The portal is the single source of truth: ``Exams`` holds every exam in memory (the database of
``examstore.py`` behind it, written through at every change and read at startup), computes the
phase of each student and tells the browsers (the presence sockets of ``presentation.Presence``
get ``{"t": "exam", "id", "phase"}`` at every change) and, through ``examprojects.py``, the
agents (the exam object of each exam project).  Pure like ``presentation.py``: no aiohttp, a
clock the tests move.

An ``Exam`` is a title, an audience (explicit logins and the keys of groups, as ``groups.py``
keys them), the labs to do (``ExamLab``: the lab in the ``/`` form of the lab list, with an
optional flavor preset), a duration and/or a window (``start_after``, ``end_before``), two
delays before the start (``lead``: the other projects hidden and the countdown shown;
``pre_start``: the exam projects started in the background), the networks the students'
browsers must come from (none = anywhere) and the period of the evaluations the agents run.
Every student has an individual clock (``Member.started_at``): it starts when their exam
projects are all created and the start has passed (``observe``), and their end is
``min(started + duration, end_before)`` plus the minutes an instructor adds to them, capped by
an *End now*.  The phases of a student, in order: ``scheduled`` (before the lead; the exam does
not bind them), ``waiting`` (the lead window: countdown to the start, the exam projects started
from ``prestart_at``), ``starting`` (the start passed, their projects not all created yet),
``active``, ``ended`` (the banner, until they dismiss it), ``done`` (dismissed: unbound again,
their exam projects hidden until closed) and ``past`` (never started, the exam over: unbound).

The **exam projects** of a student are the projects the portal started for the exam, which
``Member`` records: the starts it relayed and read the result of (``record_started``), and the
rows of their listings that carry the exam **on a host the portal sent that start to**
(``Member.asked``, written by ``note_asked`` before the start leaves; ``exam_rows``,
``observe``): a start whose result the portal never read, cut or made while it was restarted.
One per lab (``Member.projects``), and any other of that lab beside it (``Member.extras``: the
refusals of a second start leave few ways to get one, and each is then an exam project like the
first).  A project of a lab of the exam that is neither, e.g. one the student started before
the exam, is a plain project: hidden and refused during the exam like their projects of the
other labs.  So is a project that carries the exam on a host the portal asked nothing of: what
a host lists is its word, and the word of one host starts no clock and takes the place of no
project (``untaken`` tells the instructors).

An exam may also list **machines** of the pool (``Exam.hosts``, an ``ExamHost`` each), where it
is taken at the keyboard with the Qt GUI: ``examhosts.py`` has the agent of each machine write
``exam.json`` there from ``lock_at()`` (``host_lead`` before the start) and remove it at
``release_at()`` (``host_release`` after its end-before time: until then the students keep the
end screen of the GUI and extra minutes may still be granted); that file is what the GUI
computes its own phases with.  An exam is thus for the web site, for machines, or for both; a
student of the audience who is logged in at one of its machines takes it there
(``Member.local``, the phase ``local``): the web site starts them no exam project and keeps
their other projects hidden until the exam left that machine.  That a student is logged in at a
machine is what the machine says: it is believed for a student whose own request comes from
that machine (``ExamHosts.note_request``), and otherwise an instructor says where they take the
exam (at that machine: ``set_local(decided=True)``; on the web site: ``set_web()``,
``Member.web``).
"""
import asyncio
import contextlib
import logging
import math
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Awaitable, Callable, Iterable

from .accessdb import HistoryError
from .groups import department_member
from .presentation import Presence, parse_audience
from ..config import ExamsConfig, ConfigError, client_allowed, parse_networks
from ..identity import Identity, is_valid_login

log = logging.getLogger('sreweb.portal')

PHASE_SCHEDULED = 'scheduled'
PHASE_WAITING = 'waiting'
PHASE_STARTING = 'starting'
PHASE_ACTIVE = 'active'
PHASE_ENDED = 'ended'
PHASE_DONE = 'done'
PHASE_PAST = 'past'
#: The exam is taken at a machine of the pool (``Member.local``): the web site only binds.
PHASE_LOCAL = 'local'
#: Where an instructor says a student takes the exam (``POST /api/exams/{id}/place``).
PLACE_MACHINE = 'machine'
PLACE_WEB = 'web'
#: The phases in which an exam binds a student (only its projects, the countdowns, the banner).
BINDING_PHASES = frozenset({PHASE_WAITING, PHASE_STARTING, PHASE_ACTIVE, PHASE_ENDED, PHASE_LOCAL})
#: The phases in which a student may open their exam projects.
OPEN_PHASES = frozenset({PHASE_ACTIVE})
#: The phases in which a student may start (the browser starts) their exam projects.
START_PHASES = frozenset({PHASE_WAITING, PHASE_STARTING, PHASE_ACTIVE})
STATUS_SCHEDULED, STATUS_RUNNING, STATUS_PAST = 'scheduled', 'running', 'past'

TICK = 1.0                      # the phase loop
MEMBERSHIPS_REFRESH = 10.0      # the tick refreshes the group memberships at most this often
DIRTY_RETRY = 10.0              # a write the database refused is tried again this often
MAX_TITLE = 200
MAX_LABS = 20
MAX_NETWORKS = 50
MAX_HOSTS = 500
MAX_MINUTES = 7 * 24 * 60       # a duration, a delay, an extra time
MAX_EVAL_INTERVAL = 86400
FLAVOR_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
#: The keys of a definition (what ``parse_exam`` returns): the attributes of ``Exam`` of the same
#: names, but ``hosts``, the names of the machines.
EXAM_FIELDS = ('title', 'logins', 'groups', 'labs', 'duration', 'start_after', 'end_before', 'lead', 'pre_start',
               'networks', 'eval_interval', 'hosts', 'host_lead', 'host_release', 'record_sessions')

#: The reasons a project call of a student is refused (the 403 texts).
REASON_NOT_STARTED = "the exam has not started yet"
REASON_OVER = "the exam is over"
REASON_OTHER_LAB = "exam in progress: only the exam labs are available"
#: a project of a lab of the exam that is no exam project (the student started it before the exam)
REASON_OTHER_PROJECT = "exam in progress: only the exam projects are available"
REASON_ADDRESS = "exam: your address {address} is not allowed for this exam"
REASON_LOCAL = "you take this exam on the workstation {host}"

#: The phases of a machine of an exam (``Exam.host_phase``): before its lock, locked before the
#: start, the start passed (``starting`` until the GUI stamped ``started_at``, then ``active``),
#: its end passed (the end screen, until the release), the exam taken off it.
HOST_SCHEDULED = 'scheduled'
HOST_WAITING = 'waiting'
HOST_STARTING = 'starting'
HOST_ACTIVE = 'active'
HOST_ENDED = 'ended'
HOST_CLOSED = 'closed'


def normal_lab(name) -> str:
    """The ``/`` form of a lab name (the lab list, the exams) from the ``@`` form of ``info.json``
    and of the running lab names (``sre@dhcp.py`` -> ``sre/dhcp.py``)."""
    return str(name or '').replace('@', '/')


def lab_of_rln(rln) -> str | None:
    """The lab of a running lab name, in the ``/`` form; ``None`` when malformed."""
    parts = str(rln or '').split('@@@')
    return normal_lab(parts[1]) if len(parts) == 3 and parts[1] else None


def iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec='seconds')


def _minutes(seconds: float | None) -> float | None:
    return None if seconds is None else round(seconds / 60, 3)


# -- the model ---------------------------------------------------------------------------------

@dataclass(frozen=True)
class ExamLab:
    """A lab of an exam: its name in the ``/`` form and, optionally, the name of a preset of
    its ``Flavor`` class (``sre set-exam --labs lab:preset``)."""
    lab: str
    flavor: str | None = None

    def to_dict(self) -> dict:
        return {'lab': self.lab, 'flavor': self.flavor}

    @classmethod
    def parse(cls, value) -> 'ExamLab':
        if isinstance(value, str):
            value = {'lab': value}
        if not isinstance(value, dict):
            raise ValueError("a lab must be a name or an object {lab, flavor}")
        lab = value.get('lab')
        if not isinstance(lab, str) or not lab.strip():
            raise ValueError("a lab name is required")
        lab = lab.strip()
        if '@' in lab or lab.startswith('/') or any(part in ('', '.', '..') for part in lab.split('/')) \
                or not lab.isprintable() or len(lab) > MAX_TITLE:
            raise ValueError(f"invalid lab name {lab!r}")
        flavor = value.get('flavor')
        if flavor is not None:
            if not isinstance(flavor, str):
                raise ValueError(f"the flavor of {lab} must be a preset name")
            flavor = flavor.strip() or None
            if flavor is not None and not FLAVOR_RE.match(flavor):
                raise ValueError(f"invalid flavor preset {flavor!r} for {lab}")
        return cls(lab, flavor)


@dataclass
class Member:
    """A student of an exam as the portal knows them: created when they first bind to it, when
    their projects are first observed, or when an instructor adjusts them."""
    login: str
    first_seen: float | None = None
    started_at: float | None = None             # the individual clock
    ended_at: float | None = None               # "End now" for a selection of students
    extra_minutes: int = 0
    labs: list | None = None                    # [ExamLab] replacing the exam's for this student
    dismissed_at: float | None = None
    projects: dict = field(default_factory=dict)    # lab -> {'host', 'rln', 'synced': [started_at, end_at] | None}
    #: [{'host', 'rln', 'lab', 'synced'}]: the other exam projects of a lab that has one in
    #: ``projects`` (a second start that no refusal stopped, a project whose host did not answer
    #: when another one was started): exam projects like the first, with the same clock and end
    extras: list = field(default_factory=list)
    #: [{'host', 'rln'}]: exam projects of labs no longer theirs; ``'told': True`` once the agent
    #: dropped the exam object (kept: the lab put back takes its project again)
    orphans: list = field(default_factory=list)
    #: [{'lab', 'host'}]: the hosts the portal sent the start of an exam project of that lab to
    #: for the student; a project a host lists with the exam is theirs from one of these only
    asked: list = field(default_factory=list)
    address: str = ''                           # the last address seen (for the instructors)
    local: str = ''                             # the machine of the exam they take it at
    #: An instructor said that they take the exam on the web site: no machine that reports a
    #: session of theirs moves them (``Exams.set_web``); ended by ``set_local(decided=True)``
    web: bool = False

    def to_dict(self) -> dict:
        return {'login': self.login, 'first_seen': self.first_seen, 'started_at': self.started_at,
                'ended_at': self.ended_at, 'extra_minutes': self.extra_minutes,
                'labs': None if self.labs is None else [l.to_dict() for l in self.labs],
                'dismissed_at': self.dismissed_at, 'address': self.address, 'local': self.local, 'web': self.web,
                'projects': {lab: dict(p) for lab, p in self.projects.items()},
                'extras': [dict(p) for p in self.extras], 'orphans': [dict(o) for o in self.orphans],
                'asked': [dict(a) for a in self.asked]}

    # -- the exam projects recorded for the student ---------------------------------------------

    def recorded(self) -> list:
        """Every exam project recorded for the student: the one of each lab, then the extras
        (the entries themselves: ``synced`` is written in them)."""
        return list(self.projects.values()) + list(self.extras)

    def record_of(self, rln, host=None) -> dict | None:
        """The recorded entry of the project *rln* (on *host*, when given: two hosts may give
        two projects started in the same second the same name)."""
        for p in self.recorded():
            if p.get('rln') == rln and (host is None or p.get('host') == host):
                return p
        return None

    def lab_of(self, entry: dict) -> str | None:
        """The lab an entry of ``recorded()`` is the exam project of."""
        for lab, p in self.projects.items():
            if p is entry:
                return lab
        return entry.get('lab')

    def record(self, lab: str, host: str, rln: str) -> bool:
        """The project recorded as an exam project of *lab*: the one of the lab when it has
        none, an extra otherwise; ``False`` when it was recorded already.  A project recorded
        is no orphan any more (its agent would be told to drop its exam object)."""
        self.orphans = [o for o in self.orphans if (o.get('host'), o.get('rln')) != (host, rln)]
        if self.record_of(rln, host) is not None:
            return False
        if lab not in self.projects:
            self.projects[lab] = {'host': host, 'rln': rln, 'synced': None}
        else:
            self.extras.append({'host': host, 'rln': rln, 'lab': lab, 'synced': None})
        return True

    def forget(self, entry: dict) -> bool:
        """An entry of ``recorded()`` removed (its project was closed, or is gone); the oldest
        extra of its lab takes the place of the project of a lab."""
        for index, p in enumerate(self.extras):
            if p is entry:
                del self.extras[index]
                return True
        for lab, p in list(self.projects.items()):
            if p is entry:
                del self.projects[lab]
                others = sorted((e for e in self.extras if e.get('lab') == lab), key=lambda e: str(e.get('rln')))
                if others:      # the same object: who holds the entry (a close job) still finds it
                    self.extras = [e for e in self.extras if e is not others[0]]
                    self.projects[lab] = others[0]
                return True
        return False

    def was_recorded(self, rln, host) -> bool:
        """Whether the project is, or was before its lab left the exam, an exam project of
        the student (``orphans`` keeps the ones released)."""
        return self.record_of(rln, host) is not None \
            or any((o.get('host'), o.get('rln')) == (host, rln) for o in self.orphans)

    def was_asked(self, lab, host) -> bool:
        """Whether the portal sent *host* the start of an exam project of *lab* for the student."""
        return any((a.get('lab'), a.get('host')) == (lab, host) for a in self.asked)


def exam_id_of_row(row: dict) -> str:
    """The id of the exam a project row carries (what its agent tells: the exam object the
    project was started with, or was given since), ``''`` for a plain project."""
    marker = row.get('exam') if isinstance(row, dict) else None
    if not isinstance(marker, dict) or marker.get('id') in (None, ''):
        return ''
    return str(marker['id'])


@dataclass
class ExamHost:
    """A machine of the pool an exam is taken at with the Qt GUI: what the instructors adjusted
    for it.  Its clock (``started_at``) lives in its ``exam.json``: the status of its agent tells
    it, nothing is kept here."""
    name: str
    extra_minutes: int = 0
    ended_at: float | None = None               # "End now" for this machine
    closed_at: float | None = None              # the exam taken off the machine, its projects closed: for good
    close_pending: bool = False                 # ... which its agent has not done yet

    def to_dict(self) -> dict:
        return {'name': self.name, 'extra_minutes': self.extra_minutes, 'ended_at': self.ended_at,
                'closed_at': self.closed_at, 'close_pending': self.close_pending}

    @classmethod
    def from_dict(cls, value) -> 'ExamHost | None':
        """The record of a stored exam; ``None`` for anything unusable."""
        if not isinstance(value, dict) or not isinstance(value.get('name'), str) or not value['name']:
            return None

        def instant(key):
            v = value.get(key)
            return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None

        extra = value.get('extra_minutes')
        return cls(name=value['name'],
                   extra_minutes=int(extra) if isinstance(extra, (int, float)) and not isinstance(extra, bool) else 0,
                   ended_at=instant('ended_at'), closed_at=instant('closed_at'),
                   close_pending=value.get('close_pending') is True)


@dataclass(eq=False)
class Exam:
    id: int                                     # 0 until the store gave one
    title: str
    created_by: str
    created_at: float
    updated_at: float
    logins: set
    groups: set
    labs: list                                  # [ExamLab]
    duration: float | None                      # seconds
    start_after: float | None                   # epoch; None = from the creation
    end_before: float | None                    # epoch
    lead: float                                 # seconds before start_after
    pre_start: float                            # seconds before start_after
    networks: list                              # ipaddress networks; [] = anywhere
    eval_interval: float                        # seconds
    ended_at: float | None = None               # "End now" for everybody
    members: dict = field(default_factory=dict)     # login -> Member
    memberships: object = field(default=None, repr=False)
    hosts: dict = field(default_factory=dict)       # name -> ExamHost: the machines it is taken at
    host_lead: float = 0.0                      # seconds before start_after: exam.json written there
    host_release: float = 0.0                   # seconds after their end-before time: removed
    record_sessions: bool = True                # the terminals recorded, on the web and at the machines

    # -- the audience ---------------------------------------------------------------------------

    def includes(self, login: str, department: str = '') -> bool:
        """Whether *login* is in the audience: by login, or by one of the groups (the department
        by the group string of the identity, the others by the memberships the portal knows)."""
        if login in self.logins:
            return True
        if not self.groups:
            return False
        if self.memberships is not None:
            return self.memberships.is_member(login, self.groups, department=department)
        return department_member(department, self.groups)

    def member(self, login: str, *, create: bool = False) -> Member | None:
        m = self.members.get(login)
        if m is None and create:
            m = self.members[login] = Member(login)
        return m

    def labs_of(self, login: str | None) -> list:
        m = self.members.get(login) if login else None
        return m.labs if m is not None and m.labs is not None else self.labs

    def lab_names(self, login: str | None) -> set:
        return {l.lab for l in self.labs_of(login)}

    def flavor_of(self, login: str | None, lab: str) -> str | None:
        return next((l.flavor for l in self.labs_of(login) if l.lab == lab), None)

    # -- the clock ------------------------------------------------------------------------------

    def hide_at(self) -> float | None:
        """When the other projects of the students are hidden (the lead window opens)."""
        return None if self.start_after is None else self.start_after - self.lead

    def prestart_at(self) -> float | None:
        """When the exam projects may be started in the background."""
        return None if self.start_after is None else self.start_after - self.pre_start

    # -- the machines ---------------------------------------------------------------------------

    def lock_at(self) -> float | None:
        """When ``exam.json`` is written on the machines (``None``: from the creation)."""
        return None if self.start_after is None else self.start_after - self.host_lead

    def hold_at(self) -> float | None:
        """From when the machines take no new web project: their lock, or the pre-start of the
        web exam projects when it comes first (none of them may land on a machine about to be
        locked)."""
        return None if self.start_after is None else self.start_after - max(self.host_lead, self.pre_start)

    def host_end_before(self, host: ExamHost) -> float | None:
        """The end-before time of a machine's file: the exam's plus the extra minutes of the
        machine, capped by an *End now* (of everybody or of the machine)."""
        end = None if self.end_before is None else self.end_before + host.extra_minutes * 60
        for cap in (self.ended_at, host.ended_at):
            if cap is not None:
                end = cap if end is None else min(end, cap)
        return end

    def release_at(self, host: ExamHost) -> float | None:
        """When the exam leaves a machine by itself: ``host_release`` after its end-before time
        (the end screen stays meanwhile, and extra minutes move both)."""
        end = self.host_end_before(host)
        return None if end is None else end + self.host_release

    def host_wanted(self, host: ExamHost, now: float) -> bool:
        """Whether ``exam.json`` belongs on the machine now: locked, not released, not closed."""
        if host.closed_at is not None:
            return False
        lock, release = self.lock_at(), self.release_at(host)
        return (lock is None or now >= lock) and (release is None or now < release)

    def host_held(self, host: ExamHost, now: float) -> bool:
        """Whether the machine is kept for the exam (no new web project, no power off): from
        ``hold_at()`` until the exam left it."""
        if host.closed_at is not None:
            return False
        hold, release = self.hold_at(), self.release_at(host)
        return (hold is None or now >= hold) and (release is None or now < release)

    def host_phase(self, host: ExamHost, now: float, started_at: float | None = None) -> str:
        """The phase of a machine; *started_at*: the start its file records (the status of its
        agent), which tells ``starting`` from ``active`` and gives the end of its own clock."""
        if host.closed_at is not None:
            return HOST_CLOSED
        lock = self.lock_at()
        if lock is not None and now < lock:
            return HOST_SCHEDULED
        end = self.host_end_at(host, started_at)
        if end is not None and now >= end:
            return HOST_ENDED
        if started_at is not None:
            return HOST_ACTIVE
        return HOST_WAITING if self.start_after is not None and now < self.start_after else HOST_STARTING

    def host_end_at(self, host: ExamHost, started_at: float | None = None) -> float | None:
        """The end of the exam on a machine, as its GUI computes it: its end-before time, and
        *started_at* plus the duration (and the extra minutes) once it started."""
        end = self.host_end_before(host)
        if started_at is not None and self.duration is not None:
            own = started_at + max(60.0, self.duration + host.extra_minutes * 60)
            end = own if end is None else min(end, own)
        return end

    def local_host(self, member: Member | None) -> ExamHost | None:
        """The machine a student takes the exam at, while the exam is on it."""
        if member is None or not member.local:
            return None
        host = self.hosts.get(member.local)
        return host if host is not None and host.closed_at is None else None

    def end_at(self, member: Member | None) -> float | None:
        """The end of a student's exam: ``min(started + duration, end_before)`` plus their extra
        minutes (never before their start: minutes taken beyond the time left end the exam at
        once, and the agents refuse an end before the start), capped by an *End now* (of
        everybody or of them); ``None`` until their clock started."""
        if member is None or member.started_at is None:
            return None
        end = math.inf
        if self.duration is not None:
            end = member.started_at + self.duration
        if self.end_before is not None:
            end = min(end, self.end_before)
        if end == math.inf:
            return None
        end = max(end + member.extra_minutes * 60, member.started_at)
        for cap in (self.ended_at, member.ended_at):
            if cap is not None:
                end = min(end, cap)
        return end

    def allotted(self, member: Member | None) -> float | None:
        """The length of a student's exam as it stands, in seconds: from their start to their
        end (the duration and their extra minutes, cut by the end-before time or an *End now*);
        before their start, the duration of the exam plus their extra minutes (``None`` without
        a duration: it depends on when they start)."""
        if member is not None and member.started_at is not None:
            end = self.end_at(member)
            return None if end is None else max(0.0, end - member.started_at)
        if self.duration is None:
            return None
        extra = member.extra_minutes if member is not None else 0
        return max(0.0, self.duration + extra * 60)

    def elapsed(self, member: Member | None, now: float) -> float | None:
        """How long a student has been in the exam, in seconds: from their start to *now*, or to
        their end once it is over; ``None`` until their clock started."""
        if member is None or member.started_at is None:
            return None
        end = self.end_at(member)
        return max(0.0, (now if end is None else min(now, end)) - member.started_at)

    def phase(self, member: Member | None, now: float) -> str:
        if self.start_after is not None and now < self.start_after - self.lead:
            return PHASE_SCHEDULED
        if member is not None and member.local:
            # taken at a machine: the web site only keeps the other projects away, until the
            # exam left that machine (closed by an instructor, or released after its end)
            return PHASE_LOCAL if self.local_host(member) is not None else PHASE_PAST
        end = self.end_at(member)
        if end is not None and now >= end:
            if member.dismissed_at is not None and member.dismissed_at >= end:
                return PHASE_DONE
            return PHASE_ENDED
        if member is not None and member.started_at is not None:
            return PHASE_ACTIVE
        if self.ended_at is not None or (self.end_before is not None and now >= self.end_before):
            return PHASE_PAST          # never started, and over (an End now, the window closed)
        if self.start_after is not None and now < self.start_after:
            return PHASE_WAITING
        return PHASE_STARTING

    def may_start(self, member: Member | None, now: float) -> bool:
        """Whether a student's exam clock may start now: the start passed and their exam
        projects all created (``Member.projects``)."""
        if member is None or member.started_at is not None or member.local:
            return False
        if self.start_after is not None and now < self.start_after:
            return False
        labs = self.lab_names(member.login)
        return bool(labs) and labs <= set(member.projects)

    def status(self, now: float) -> str:
        """For the listing: ``scheduled`` before the start, ``past`` once ended for everybody
        (an *End now*, or the window closed and nobody still running), ``running`` otherwise."""
        if self.ended_at is not None:
            return STATUS_PAST
        if self.start_after is not None and now < self.start_after:
            return STATUS_SCHEDULED
        if self.end_before is not None and now >= self.end_before:
            if all((end := self.end_at(m)) is None or now >= end for m in self.members.values()) \
                    and all((end := self.host_end_before(h)) is None or now >= end
                            for h in self.hosts.values() if h.closed_at is None):
                return STATUS_PAST
        return STATUS_RUNNING

    def start_at(self) -> float:
        return self.start_after if self.start_after is not None else self.created_at

    def to_dict(self, now: float, members: int = 0) -> dict:
        """The summary of the instructors' listing (minutes in the API, epoch seconds for the
        instants)."""
        return {'id': self.id, 'title': self.title, 'created_by': self.created_by, 'created_at': self.created_at,
                'status': self.status(now),
                'audience': {'logins': sorted(self.logins), 'groups': sorted(self.groups)},
                'labs': [l.to_dict() for l in self.labs], 'duration': _minutes(self.duration),
                'start_after': self.start_after, 'end_before': self.end_before,
                'lead': _minutes(self.lead), 'pre_start': _minutes(self.pre_start),
                'networks': [str(n) for n in self.networks], 'eval_interval': self.eval_interval,
                'ended_at': self.ended_at, 'members': members, 'start_at': self.start_at(),
                'prestart_at': self.prestart_at(), 'hide_at': self.hide_at(),
                'hosts': sorted(self.hosts), 'host_lead': _minutes(self.host_lead),
                'host_release': _minutes(self.host_release), 'lock_at': self.lock_at(),
                'record_sessions': self.record_sessions}


class NotAMember(KeyError):
    """The exam has no record of this login: for them it is an exam that does not exist."""


class ExamRefused(Exception):
    """A project call refused by the exam rules (the routes answer 403 with the reason)."""


# -- the requests ------------------------------------------------------------------------------

def _parse_time(value, key: str) -> float | None:
    """An instant of a request: epoch seconds (a number), or an ISO 8601 string; ``None``
    for null / ''."""
    if value is None or value == '':
        return None
    if isinstance(value, bool):
        raise ValueError(f"{key} must be a time")
    if isinstance(value, (int, float)):
        if not math.isfinite(value) or value <= 0:
            raise ValueError(f"{key} must be a time")
        return float(value)
    if isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.strip())
        except ValueError:
            raise ValueError(f"{key} must be a time (ISO 8601 or epoch seconds)") from None
        return dt.timestamp()
    raise ValueError(f"{key} must be a time")


def _parse_minutes(value, key: str, *, nullable: bool = False, minimum: float = 0.0) -> float | None:
    """Minutes of a request as seconds."""
    if value is None or value == '':
        if nullable:
            return None
        raise ValueError(f"{key} is required")
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{key} must be a number of minutes")
    if value < minimum or value > MAX_MINUTES:
        raise ValueError(f"{key} must be between {minimum:g} and {MAX_MINUTES} minutes")
    return float(value) * 60


def parse_labs(value, known_labs: set | None = None) -> list:
    """The labs of an exam: a non-empty list of names or ``{lab, flavor}`` objects, distinct, each
    one of *known_labs* when given (the lab list of the pool)."""
    if not isinstance(value, list) or not value:
        raise ValueError("at least one lab is required")
    if len(value) > MAX_LABS:
        raise ValueError(f"at most {MAX_LABS} labs")
    labs = [ExamLab.parse(v) for v in value]
    names = [l.lab for l in labs]
    if len(set(names)) != len(names):
        raise ValueError("a lab is listed twice")
    if known_labs is not None:
        unknown = [n for n in names if n not in known_labs]
        if unknown:
            raise ValueError(f"unknown lab {unknown[0]!r}")
    return labs


def parse_hosts(value, known_hosts: set | None = None, kept: Iterable[str] = ()) -> list:
    """The machines of an exam: distinct host names of the pool (*known_hosts* when given; a
    name of *kept*, the machines the exam already lists, is accepted even when the pool no
    longer has it), in the order given."""
    if value is None:
        value = []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError("hosts must be a list of machine names")
    names = [v.strip() for v in value if v.strip()]
    if len(names) > MAX_HOSTS:
        raise ValueError(f"at most {MAX_HOSTS} machines")
    if len(set(names)) != len(names):
        raise ValueError("a machine is listed twice")
    kept = set(kept)
    for name in names:
        if len(name) > MAX_TITLE or not name.isprintable():
            raise ValueError(f"invalid machine name {name!r}")
        if known_hosts is not None and name not in known_hosts and name not in kept:
            raise ValueError(f"unknown machine {name!r}")
    return names


def host_conflict(spec: dict, exams: Iterable['Exam'], now: float, *, skip: 'Exam | None' = None) -> str | None:
    """The reason the machines of *spec* (a ``parse_exam`` result) cannot be taken: one of them
    is held by another exam (not *skip*, the exam being edited) while this one would hold it,
    from its lock to its release; ``None`` when they are free."""
    if not spec['hosts'] or spec['end_before'] is None:
        return None
    start = spec['start_after'] - spec['host_lead'] if spec['start_after'] is not None else now
    end = spec['end_before'] + spec['host_release']
    for other in exams:
        if other is skip:
            continue
        other_start = other.lock_at() if other.start_after is not None else other.created_at
        for name in spec['hosts']:
            host = other.hosts.get(name)
            if host is None or host.closed_at is not None:
                continue
            other_end = other.release_at(host)
            if other_end is not None and other_end <= now:
                continue        # being released
            if start < (other_end if other_end is not None else math.inf) and other_start < end:
                return f"the machine {name} is taken by the exam «{other.title}» at that time"
    return None


def parse_exam(body, *, cfg: ExamsConfig, now: float, known_labs: set | None = None,
               current: Exam | None = None, known_hosts: set | None = None) -> dict:
    """The definition of an exam from a request body: the fields of ``Exam`` in their internal
    units (seconds, epoch, ``ipaddress`` networks; ``hosts``: the names of its machines).  With
    *current* (an edit) the fields the body leaves out keep their value; without it the delays
    and the interval default to *cfg*.  ``ValueError`` names the first problem."""
    if not isinstance(body, dict):
        raise ValueError("a JSON object is expected")
    fields = {}
    given = body.__contains__
    if given('title') or current is None:
        title = body.get('title')
        if not isinstance(title, str) or not title.strip():
            raise ValueError("a title is required")
        title = ' '.join(title.split())
        if len(title) > MAX_TITLE:
            raise ValueError(f"the title is limited to {MAX_TITLE} characters")
        fields['title'] = title
    if given('audience') or current is None:
        audience = body.get('audience')
        fields['logins'], fields['groups'] = parse_audience({} if audience is None else audience, '')
    if given('hosts') or current is None:
        fields['hosts'] = parse_hosts(body.get('hosts'), known_hosts, current.hosts if current is not None else ())
    if given('labs') or current is None:
        fields['labs'] = parse_labs(body.get('labs'), known_labs)
    if given('duration') or current is None:
        fields['duration'] = _parse_minutes(body.get('duration'), 'duration', nullable=True, minimum=1)
    for key in ('start_after', 'end_before'):
        if given(key) or current is None:
            fields[key] = _parse_time(body.get(key), key)
    for key, default in (('lead', cfg.lead), ('pre_start', cfg.pre_start), ('host_lead', cfg.host_lead),
                         ('host_release', cfg.host_release)):
        if given(key):
            fields[key] = _parse_minutes(body.get(key), key, nullable=True)
            if fields[key] is None:
                fields[key] = default
        elif current is None:
            fields[key] = default
    if given('networks') or current is None:
        values = body.get('networks', [])
        if values is None:
            values = []
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError("networks must be a list of addresses or networks")
        values = [v.strip() for v in values if v.strip()]
        if len(values) > MAX_NETWORKS:
            raise ValueError(f"at most {MAX_NETWORKS} networks")
        try:
            fields['networks'] = parse_networks(values, 'networks')
        except ConfigError as e:
            raise ValueError(str(e)) from None
    if given('eval_interval'):
        value = body.get('eval_interval')
        if value is None or value == '':
            value = cfg.eval_interval
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= MAX_EVAL_INTERVAL:
            raise ValueError(f"eval_interval must be between 1 and {MAX_EVAL_INTERVAL} seconds")
        fields['eval_interval'] = float(value)
    elif current is None:
        fields['eval_interval'] = cfg.eval_interval
    if given('record_sessions') or current is None:
        value = body.get('record_sessions')
        if value is None:
            value = True
        if not isinstance(value, bool):
            raise ValueError("record_sessions must be true or false")
        fields['record_sessions'] = value
    merged = dict(fields)
    if current is not None:
        for key in EXAM_FIELDS:
            merged.setdefault(key, list(current.hosts) if key == 'hosts' else getattr(current, key))
    if not merged['logins'] and not merged['groups'] and not merged['hosts']:
        raise ValueError("the audience is empty: give logins and/or groups, or choose machines")
    if merged['duration'] is None and merged['end_before'] is None:
        raise ValueError("a duration or an end time is required")
    if merged['hosts'] and merged['end_before'] is None:
        # the machines are released a delay after it, and one that was off during the exam
        # must not be locked at its next boot
        raise ValueError("an end time is required when machines are chosen")
    if merged['end_before'] is not None and merged['end_before'] <= now and (current is None or given('end_before')):
        raise ValueError("the end time is in the past")
    if merged['start_after'] is not None and merged['end_before'] is not None \
            and merged['end_before'] <= merged['start_after']:
        raise ValueError("the end must come after the start")
    return merged


def parse_selection(body) -> tuple:
    """``(everybody, logins, groups, hosts)`` of an action on some students and machines of an
    exam: ``{"all": true}``, or ``{"logins": [...], "groups": [...], "hosts": [...]}``
    (``parse_audience``, ``parse_hosts``); ``ValueError`` when nothing is selected."""
    if not isinstance(body, dict):
        raise ValueError("a JSON object is expected")
    if body.get('all') is True:
        return True, set(), set(), set()
    logins, groups = parse_audience({'logins': body.get('logins', []), 'groups': body.get('groups', [])}, '')
    hosts = set(parse_hosts(body.get('hosts')))
    if not logins and not groups and not hosts:
        raise ValueError("select students (logins and/or groups), machines or all")
    return False, logins, groups, hosts


def parse_extra_minutes(value) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) \
            or value != int(value) or abs(value) > MAX_MINUTES or value == 0:
        raise ValueError(f"extra_minutes must be a whole number of minutes, at most {MAX_MINUTES}, not 0")
    return int(value)


# -- the registry ------------------------------------------------------------------------------

class Exams:
    """The exams, what the students' browsers were told (``shown``: login -> the ``_told``
    tuple, the exam id and the phase first) and the store behind (``examstore.ExamStore`` or ``None``: in memory only).  *clock*
    (``time.time``) is the time of every phase (the tests move it)."""

    def __init__(self, presence: Presence, store=None, *, memberships=None, clock=time.time,
                 cfg: ExamsConfig | None = None):
        self.presence = presence
        self.store = store
        self.memberships = memberships
        self.clock = clock
        self.cfg = cfg if cfg is not None else ExamsConfig()
        self._exams: dict[int, Exam] = {}
        self.shown: dict[str, tuple] = {}
        self.loaded = store is None
        self._dirty: set = set()            # (exam id, login or None): a write the database refused
        self._warned: set = set()
        self._untaken: set = set()          # (exam id, host, login): told once in the log
        self._next_id = 1                   # the ids without a store
        self._last_refresh = 0.0
        self._last_retry = 0.0
        self._last_purge = 0.0
        self.on_tick: list[Callable[[float], Awaitable[None]]] = []
        self._task: asyncio.Task | None = None

    def _at(self, now: float | None) -> float:
        """The time of an operation: *now*, or the clock's, truncated to the millisecond like
        the ``DATETIME(3)`` columns of the store (what is read back is what was kept)."""
        if now is None:
            now = self.clock()
        return math.floor(now * 1000) / 1000

    # -- queries --------------------------------------------------------------------------------

    def get(self, exam_id) -> Exam | None:
        try:
            return self._exams.get(int(exam_id))
        except (TypeError, ValueError):
            return None

    def _require(self, exam_id) -> Exam:
        exam = self.get(exam_id)
        if exam is None:
            raise KeyError(exam_id)
        return exam

    def listing(self) -> list:
        return sorted(self._exams.values(), key=lambda e: (e.start_at(), e.id))

    def exams_of(self, login: str, department: str = '') -> list:
        """Every exam whose audience includes *login*."""
        return [e for e in self.listing() if e.includes(login, department)]

    def for_login(self, login: str, department: str = '', now: float | None = None) -> tuple | None:
        """``(exam, member, phase)`` of the exam binding *login* now (the earliest started one
        when several do), ``None`` when none does.  *member* may be ``None`` (no record yet)."""
        now = self._at(now)
        best = None
        for exam in self.exams_of(login, department):
            member = exam.members.get(login)
            phase = exam.phase(member, now)
            if phase in BINDING_PHASES:
                key = (exam.start_at(), exam.id)
                if best is None or key < best[0]:
                    best = (key, exam, member, phase)
        return None if best is None else best[1:]

    def exam_project(self, login: str, rln: str) -> tuple | None:
        """``(exam, member)`` of the exam that recorded *rln* as an exam project of *login*
        (the one of its lab or an extra one)."""
        for exam in self._exams.values():
            m = exam.members.get(login)
            if m is not None and m.record_of(rln) is not None:
                return exam, m
        return None

    @staticmethod
    def is_exam_project(exam: Exam, member: Member | None, row: dict) -> bool:
        """Whether a project row of a student is an exam project of *exam*: one recorded for
        them (or released when its lab left the exam), or one that carries this exam on a host
        the portal sent the start of that lab to for them (the result of that start did not
        reach the portal).  A project of a lab of the exam that is neither is never taken as
        theirs: a plain project, e.g. one the student started before the exam, or one a host
        lists with the exam though the portal asked it nothing (``untaken``)."""
        if member is None:
            return False
        host = row.get('host')
        if member.was_recorded(row.get('running_lab_name'), host):
            return True
        return exam_id_of_row(row) == str(exam.id) and member.was_asked(normal_lab(row.get('lab_name')), host)

    @staticmethod
    def untaken(exam: Exam, member: Member | None, row: dict) -> bool:
        """Whether a project row of a student carries *exam* without being an exam project of
        theirs: the portal sent no such start to its host.  Nothing is done with it but telling
        the instructors."""
        return exam_id_of_row(row) == str(exam.id) and not Exams.is_exam_project(exam, member, row)

    def exam_rows(self, exam: Exam, login: str, rows: list) -> list:
        """Among the project rows of a student, their exam projects of *exam*: of a lab of
        theirs, their own, not on a machine of the exam (that one is the Qt GUI's)."""
        labs = exam.lab_names(login)
        member = exam.members.get(login)
        kept = []
        for row in rows:
            rln, host = row.get('running_lab_name'), row.get('host')
            if normal_lab(row.get('lab_name')) not in labs or not isinstance(rln, str) or not isinstance(host, str):
                continue
            if row.get('owner', login) != login or host in exam.hosts:
                continue
            if self.is_exam_project(exam, member, row):
                kept.append(row)
            elif self.untaken(exam, member, row) and (exam.id, host, login) not in self._untaken:
                # once per student and host: a host may give another name at each listing
                self._untaken.add((exam.id, host, login))
                log.warning("exam %d: the host %s lists %s as an exam project of %s; the portal sent no such start "
                            "there: not taken", exam.id, host, rln, login)
        return kept

    def project_access(self, login: str, department: str, rln: str, now: float | None = None) -> tuple:
        """``(allowed, reason)`` for a student's call on their project *rln*: during an exam only
        its exam projects, once it is active for them (another project of a lab of the exam,
        e.g. one started before it, is refused like the projects of the other labs); an exam
        project of an exam over for them stays refused until it is closed."""
        now = self._at(now)
        binding = self.for_login(login, department, now)
        if binding is not None:
            exam, member, phase = binding
            if phase == PHASE_LOCAL:
                return False, REASON_LOCAL.format(host=member.local)
            if lab_of_rln(rln) not in exam.lab_names(login):
                return False, REASON_OTHER_LAB
            if member is None or member.record_of(rln) is None:
                return False, REASON_OTHER_PROJECT
            if phase == PHASE_ENDED:
                return False, REASON_OVER
            if phase not in OPEN_PHASES:
                return False, REASON_NOT_STARTED
            return True, ''
        if self.exam_project(login, rln) is not None:
            return False, REASON_OVER
        return True, ''

    def request_access(self, login: str, department: str, address: str, rln: str, now: float | None = None) -> tuple:
        """``(allowed, reason)`` for a student's request about their project *rln* from the
        browser at *address*: the networks of the exam that binds them, then
        ``project_access()``.  It is the rule of a new request, and the one an open socket of
        theirs is held to for as long as it lasts (``examsockets.ExamSockets``)."""
        now = self._at(now)
        binding = self.for_login(login, department, now)
        if binding is not None and not self.address_allowed(binding[0], address):
            return False, REASON_ADDRESS.format(address=address)
        return self.project_access(login, department, rln, now)

    def start_access(self, login: str, department: str, lab: str, now: float | None = None) -> tuple:
        """``(allowed, reason)`` for a student starting a project of *lab*: during an exam only
        its labs, from ``prestart_at`` on."""
        now = self._at(now)
        binding = self.for_login(login, department, now)
        if binding is None:
            return True, ''
        exam, member, phase = binding
        if phase == PHASE_LOCAL:
            return False, REASON_LOCAL.format(host=member.local)
        if lab not in exam.lab_names(login):
            return False, REASON_OTHER_LAB
        if phase == PHASE_ENDED:
            return False, REASON_OVER
        if phase not in START_PHASES:
            return False, REASON_NOT_STARTED
        prestart = exam.prestart_at()
        if phase == PHASE_WAITING and prestart is not None and now < prestart:
            return False, f"the exam projects start at {iso_utc(prestart)}"
        return True, ''

    def visible_rows(self, login: str, department: str, rows: list, now: float | None = None) -> list:
        """The project rows a student sees: during an exam only its exam projects (each row
        marked ``exam``; never a project on a machine of the exam: that one belongs to the Qt
        GUI there; never another project of a lab of the exam, e.g. one started before it:
        hidden like the projects of the other labs), the exam projects of an exam over for
        them hidden otherwise."""
        now = self._at(now)
        binding = self.for_login(login, department, now)
        if binding is not None:
            exam, member, phase = binding
            if phase not in START_PHASES:
                return []
            return [dict(row, exam={'id': exam.id, 'title': exam.title}) for row in self.exam_rows(exam, login, rows)]
        hidden = {p.get('rln') for e in self._exams.values() for m in [e.members.get(login)] if m is not None
                  for p in m.recorded()}
        return [row for row in rows if row.get('running_lab_name') not in hidden]

    @staticmethod
    def address_allowed(exam: Exam, address: str) -> bool:
        return not exam.networks or client_allowed(address, exam.networks)

    def members_of(self, exam: Exam) -> set:
        """The logins of the audience the portal can name: the explicit ones, those of the
        groups (the memberships, the connected members of a department) and the records."""
        logins = set(exam.logins) | set(exam.members)
        if exam.groups:
            if self.memberships is not None:
                logins |= self.memberships.members_of(exam.groups)
            for login in self.presence.logins():
                identity = self.presence.identity_of(login)
                if identity is not None and exam.includes(login, identity.group):
                    logins.add(login)
        return {login for login in logins if is_valid_login(login)}

    def resolve(self, exam: Exam, logins: Iterable[str], groups: Iterable[str]) -> set:
        """The students an action on a selection applies to, now: the explicit logins (members
        of the audience, else ``ValueError``) and the members of the groups the portal can name."""
        members = self.members_of(exam)
        chosen = set(logins)
        unknown = sorted(chosen - members)
        if unknown:
            raise ValueError(f"{unknown[0]} is not in the audience of this exam")
        groups = set(groups)
        if groups:
            if self.memberships is not None:
                chosen |= self.memberships.members_of(groups) & members
            for login in members:
                identity = self.presence.identity_of(login)
                if identity is not None and department_member(identity.group, groups):
                    chosen.add(login)
        return chosen

    def student_view(self, exam: Exam, member: Member | None, phase: str, *, address: str, allowed: bool,
                     titles: dict | None = None, now: float | None = None) -> dict:
        """What a student's browser needs (``GET /api/exam``)."""
        now = self._at(now)
        titles = titles or {}
        labs = [{'lab': l.lab, 'lab_name': l.lab.replace('/', '@'), 'title': titles.get(l.lab), 'flavor': l.flavor}
                for l in exam.labs_of(member.login if member else None)]
        return {'id': exam.id, 'title': exam.title, 'phase': phase, 'start_at': exam.start_after,
                'prestart_at': exam.prestart_at(), 'hide_at': exam.hide_at(),
                'started_at': member.started_at if member else None, 'end_at': exam.end_at(member),
                'lead': exam.lead, 'labs': labs, 'address_allowed': allowed, 'address': address,
                'dismissable': phase == PHASE_ENDED, 'recorded': exam.record_sessions,
                'local_host': member.local if member is not None and phase == PHASE_LOCAL else None}

    # -- life cycle -----------------------------------------------------------------------------

    def _new_exam(self, creator: Identity, spec: dict, now: float) -> Exam:
        exam = Exam(id=0, title=spec['title'], created_by=creator.login, created_at=now, updated_at=now,
                    logins=set(spec['logins']), groups=set(spec['groups']), labs=list(spec['labs']),
                    duration=spec['duration'], start_after=spec['start_after'], end_before=spec['end_before'],
                    lead=spec['lead'], pre_start=spec['pre_start'], networks=list(spec['networks']),
                    eval_interval=spec['eval_interval'], memberships=self.memberships,
                    hosts={name: ExamHost(name) for name in spec['hosts']},
                    host_lead=spec['host_lead'], host_release=spec['host_release'],
                    record_sessions=spec['record_sessions'])
        return exam

    async def create(self, creator: Identity, spec: dict, now: float | None = None) -> Exam:
        """A new exam from a ``parse_exam`` result; ``HistoryError`` when the store refuses it
        (nothing kept then)."""
        now = self._at(now)
        exam = self._new_exam(creator, spec, now)
        if self.store is not None:
            exam.id = await asyncio.to_thread(self.store.save_exam, exam)
        else:
            exam.id, self._next_id = self._next_id, self._next_id + 1
        self._exams[exam.id] = exam
        log.info("exam %d %r created by %s: labs %s, start %s, end %s, duration %s, %d machine(s)", exam.id,
                 exam.title, creator.login, [l.lab for l in exam.labs],
                 iso_utc(exam.start_after) if exam.start_after else 'now',
                 iso_utc(exam.end_before) if exam.end_before else '-',
                 f"{exam.duration / 60:g} min" if exam.duration else '-', len(exam.hosts))
        await self.resync(self.members_of(exam) | self.presence.logins())
        return exam

    async def update(self, exam_id, spec: dict, *, resume: bool = False, now: float | None = None) -> Exam:
        """The definition edited (a ``parse_exam`` result with ``current=exam``): the members
        keep their clocks and adjustments; with *resume* (the end or the duration edited) an
        *End now* is lifted; the audience before and after is told."""
        now = self._at(now)
        exam = self._require(exam_id)
        before = self.members_of(exam)
        for key in EXAM_FIELDS:
            if key != 'hosts':
                setattr(exam, key, spec[key])
        # the machines: those still listed keep their record (minutes, End now, closed), the
        # new ones start afresh; a student seen at a machine no longer listed is back on the web
        exam.hosts = {name: exam.hosts.get(name) or ExamHost(name) for name in spec['hosts']}
        moved = [m for m in exam.members.values() if m.local and m.local not in exam.hosts]
        for m in moved:
            m.local = ''
        if resume:
            exam.ended_at = None
        exam.updated_at = now
        await self._persist_exam(exam)
        for m in moved:
            await self._persist_member(exam, m)
        log.info("exam %d %r edited", exam.id, exam.title)
        await self.resync(before | self.members_of(exam) | self.presence.logins())
        return exam

    async def delete(self, exam_id) -> Exam:
        exam = self._require(exam_id)
        affected = self.members_of(exam) | {login for login, shown in self.shown.items() if shown[0] == exam.id}
        del self._exams[exam.id]
        self._dirty = {d for d in self._dirty if d[0] != exam.id}
        self._untaken = {u for u in self._untaken if u[0] != exam.id}
        if self.store is not None:
            try:
                await asyncio.to_thread(self.store.delete_exam, exam.id)
            except HistoryError as e:
                self._warn(f"delete {exam.id}", f"exam {exam.id} could not be deleted from the database: {e}")
        log.info("exam %d %r deleted", exam.id, exam.title)
        await self.resync(affected)
        return exam

    @staticmethod
    def open_hosts(exam: Exam, names: Iterable[str]) -> list:
        """The records of the machines *names* of an exam an action applies to; ``ValueError``
        for a name that is not one of its machines, or for a closed one (the exam left it for
        good: unselect and reselect it to run the exam there again)."""
        hosts = []
        for name in sorted(names):
            host = exam.hosts.get(name)
            if host is None:
                raise ValueError(f"{name} is not a machine of this exam")
            if host.closed_at is not None:
                raise ValueError(f"the exam is closed on the machine {name}")
            hosts.append(host)
        return hosts

    @staticmethod
    def _at_hosts(exam: Exam, hosts: Iterable[ExamHost]) -> set:
        """The students taking the exam at one of the machines given."""
        names = {h.name for h in hosts}
        return {m.login for m in exam.members.values() if m.local in names}

    async def end_now(self, exam_id, logins: set | None, hosts: set | None = None,
                      now: float | None = None) -> Exam:
        """The exam over now, for everybody (*logins* and *hosts* ``None``) or for the students
        and the machines given."""
        now = self._at(now)
        exam = self._require(exam_id)
        everybody = logins is None and hosts is None
        if everybody:
            exam.ended_at = now
            exam.updated_at = now
            await self._persist_exam(exam)
            affected = self.members_of(exam)
        else:
            machines = self.open_hosts(exam, hosts or ())
            for login in logins or ():
                m = exam.member(login, create=True)
                m.ended_at = now
                await self._persist_member(exam, m)
            for host in machines:
                host.ended_at = now
            if machines:
                exam.updated_at = now
                await self._persist_exam(exam)
            affected = set(logins or ()) | self._at_hosts(exam, machines)
        log.info("exam %d ended now for %s", exam.id,
                 'everybody' if everybody else sorted(logins or ()) + [f"machine {n}" for n in sorted(hosts or ())])
        await self.resync(affected)
        return exam

    async def adjust(self, exam_id, logins: set | None, extra_minutes: int, hosts: set | None = None,
                     now: float | None = None) -> Exam:
        """*extra_minutes* (negative to reduce) for everybody (*logins* and *hosts* ``None``) —
        the duration and the end time shifted, an End now lifted — or for the students and the
        machines given — their extra minutes, an End now of theirs lifted.  The machines follow
        while the exam is on them: minutes granted before their release resume it there."""
        now = self._at(now)
        exam = self._require(exam_id)
        everybody = logins is None and hosts is None
        if everybody:
            if exam.duration is not None:
                exam.duration = max(60.0, exam.duration + extra_minutes * 60)
            if exam.end_before is not None:
                exam.end_before += extra_minutes * 60
            exam.ended_at = None
            exam.updated_at = now
            await self._persist_exam(exam)
            affected = self.members_of(exam)
        else:
            machines = self.open_hosts(exam, hosts or ())
            for login in logins or ():
                m = exam.member(login, create=True)
                m.extra_minutes += extra_minutes
                m.ended_at = None
                await self._persist_member(exam, m)
            for host in machines:
                host.extra_minutes += extra_minutes
                host.ended_at = None
            if machines:
                exam.updated_at = now
                await self._persist_exam(exam)
            affected = set(logins or ()) | self._at_hosts(exam, machines)
        log.info("exam %d: %+d min for %s", exam.id, extra_minutes,
                 'everybody' if everybody else sorted(logins or ()) + [f"machine {n}" for n in sorted(hosts or ())])
        await self.resync(affected)
        return exam

    async def close_hosts(self, exam_id, names: Iterable[str] | None = None, now: float | None = None) -> list:
        """The exam taken off its machines (*names* ``None``: every one it is still on), their
        exam projects to be closed: the records closed for good, ``close_pending`` until the
        agent of each machine did it (``examhosts.py``).  The names closed now."""
        now = self._at(now)
        exam = self._require(exam_id)
        if names is None:
            machines = [h for h in exam.hosts.values() if h.closed_at is None]
        else:
            machines = self.open_hosts(exam, names)
        for host in machines:
            host.closed_at = now
            host.close_pending = True
        if machines:
            exam.updated_at = now
            await self._persist_exam(exam)
            log.info("exam %d closed on the machine(s) %s", exam.id, sorted(h.name for h in machines))
            await self.resync(self._at_hosts(exam, machines))
        return [h.name for h in machines]

    async def host_closed(self, exam: Exam, name: str):
        """The agent of a machine closed the exam there (or had none): nothing left to ask."""
        host = exam.hosts.get(name)
        if host is not None and host.close_pending:
            host.close_pending = False
            await self._persist_exam(exam)

    async def set_local(self, exam: Exam, login: str, host: str, now: float | None = None, *,
                        decided: bool = False) -> Member | None:
        """A student of the audience is logged in at the machine *host* of the exam: they take
        it there (``Member.local``), unless their clock already runs on the web site or an
        instructor keeps them there (``Member.web``).  *decided*: an instructor says so,
        whatever their clock, and no longer keeps them on the web site.  The member when that
        changed (their pages are told), else ``None``."""
        now = self._at(now)
        record = exam.hosts.get(host)
        if record is None or record.closed_at is not None:
            return None
        m = exam.member(login, create=True)
        if m.local == host:
            return None
        if not decided and (m.web or m.started_at is not None):
            return None
        m.local, m.web = host, False
        if m.first_seen is None:
            m.first_seen = now
        log.info("exam %d: %s takes it on the machine %s%s", exam.id, login, host,
                 " (an instructor said so)" if decided else "")
        await self._persist_member(exam, m)
        await self.resync({login})
        return m

    async def set_web(self, exam: Exam, login: str) -> Member | None:
        """An instructor says that a student takes the exam on the web site: they leave the
        machine they were taken at, and no machine that reports a session of theirs moves them
        from now on (``Member.web``).  The member when that changed, else ``None``."""
        m = exam.member(login, create=True)
        if m.web and not m.local:
            return None
        m.local, m.web = '', True
        log.info("exam %d: %s takes it on the web site (an instructor said so)", exam.id, login)
        await self._persist_member(exam, m)
        await self.resync({login})
        return m

    async def set_labs(self, exam_id, logins: set | None, labs: list, now: float | None = None) -> Exam:
        """The labs of the exam (*logins* ``None``: every student's, the per-student lists
        dropped) or of the students given; the exam projects of labs no longer theirs become
        ``Member.orphans`` (``examprojects`` tells their agents)."""
        now = self._at(now)
        exam = self._require(exam_id)
        if logins is None:
            exam.labs = list(labs)
            exam.updated_at = now
            for m in exam.members.values():
                m.labs = None
                self._orphan(exam, m)
            await self._persist_exam(exam)
            for m in list(exam.members.values()):      # a copy: a student may get their record meanwhile
                await self._persist_member(exam, m)
            affected = self.members_of(exam)
        else:
            for login in logins:
                m = exam.member(login, create=True)
                m.labs = list(labs)
                self._orphan(exam, m)
                await self._persist_member(exam, m)
            affected = set(logins)
        log.info("exam %d: labs %s for %s", exam.id, [l.lab for l in labs],
                 'everybody' if logins is None else sorted(logins))
        await self.resync(affected)
        return exam

    @staticmethod
    def _orphan(exam: Exam, m: Member):
        """The exam projects of the labs that are no longer the student's: no longer recorded,
        their agents to be told (``orphans``; an entry that was told and is an orphan again is
        told again)."""
        labs = exam.lab_names(m.login)
        gone = [p for p in m.extras if p.get('lab') not in labs]
        m.extras = [p for p in m.extras if p.get('lab') in labs]
        gone += [m.projects.pop(lab) for lab in [lab for lab in m.projects if lab not in labs]]
        for p in gone:
            place = (p.get('host'), p.get('rln'))
            m.orphans = [o for o in m.orphans if (o.get('host'), o.get('rln')) != place]
            m.orphans.append({'host': p.get('host'), 'rln': p.get('rln')})

    async def dismiss(self, exam_id, login: str, now: float | None = None) -> str:
        """The student has seen the end banner: ``done`` (``ValueError`` unless their exam is
        ``ended``).  Somebody the exam has no record of has nothing to do with it:
        ``NotAMember``, a ``KeyError`` as for an exam that does not exist, and no record is made
        (a stranger was a member of the exam afterwards, listed with its students, and learnt
        which exams exist)."""
        now = self._at(now)
        exam = self._require(exam_id)
        m = exam.member(login)
        if m is None:
            raise NotAMember(exam_id)
        if exam.phase(m, now) != PHASE_ENDED:
            raise ValueError("nothing to dismiss")
        m.dismissed_at = now
        await self._persist_member(exam, m)
        await self.resync({login})
        return exam.phase(m, now)

    async def note_seen(self, exam: Exam, login: str, address: str, now: float | None = None) -> Member:
        """A request of a student bound by *exam*: their record (created), its first time and
        their address."""
        now = self._at(now)
        m = exam.member(login, create=True)
        changed = False
        if m.first_seen is None:
            m.first_seen = now
            changed = True
        if address and address != m.address:
            m.address = address
            changed = True
        if changed:
            await self._persist_member(exam, m)
        return m

    async def observe(self, exam: Exam, login: str, rows: list, now: float | None = None, address: str = '') -> bool:
        """The running projects of a student (the rows of ``GET /api/projects``, one listing of
        the pool) seen: their exam projects recorded (``exam_rows``: never a plain project of a
        lab of the exam), their clock started once every lab of theirs has one and the start
        passed.  ``True`` when something changed (the browsers are told).

        One exam project per lab is the rule (a second start is refused while the first is
        deployed, by the portal and by the agent).  When the listing shows several of one lab
        anyway, each is recorded and is an exam project like the first (``Member.extras``).
        The project of a lab that is not listed while another one is gives it its place and
        becomes an extra: its host may only be out of reach, and nothing recorded is forgotten
        here (a close, or an agent that no longer knows the project, does that)."""
        now = self._at(now)
        m = exam.member(login, create=True)
        changed = m.first_seen is None
        if m.first_seen is None:
            m.first_seen = now
        if address and address != m.address:
            m.address = address
            changed = True
        if self._record_listing(exam, m, rows):
            changed = True
        if self._start_clock(exam, m, now):
            changed = True
        if changed:
            await self._persist_member(exam, m)
            await self.resync({login})
        return changed

    def _record_listing(self, exam: Exam, m: Member, rows: list) -> bool:
        """The exam projects of a listing of the pool recorded for the student; whether the
        records changed."""
        listed: dict = {}
        for row in self.exam_rows(exam, m.login, rows):
            listed.setdefault(normal_lab(row.get('lab_name')), []).append((row['running_lab_name'], row['host']))
        changed = False
        for lab, found in listed.items():
            found.sort()            # the oldest first: a running lab name begins with its start time
            moved = False
            current = m.projects.get(lab)
            if current is not None and (current.get('rln'), current.get('host')) not in found:
                # the same object goes to the extras (who holds the entry still finds it);
                # asked again: an agent that no longer knows the project has it forgotten
                del m.projects[lab]
                current['lab'], current['synced'] = lab, None
                rln, host = found[0]
                taken = m.record_of(rln, host)
                if taken is not None:
                    m.extras = [p for p in m.extras if p is not taken]
                    m.projects[lab] = taken
                else:
                    m.record(lab, host, rln)
                m.extras.append(current)
                moved = True
            for rln, host in found:
                if m.record(lab, host, rln):
                    moved = True
            if moved and len(found) > 1:
                log.warning("exam %d: %s has %d projects of %s running (%s): each is an exam project", exam.id,
                            m.login, len(found), lab, ', '.join(f"{rln} on {host}" for rln, host in found))
            changed = changed or moved
        return changed

    @staticmethod
    def _start_clock(exam: Exam, m: Member, now: float) -> bool:
        if not exam.may_start(m, now):
            return False
        m.started_at = now
        log.info("exam %d: the clock of %s starts (ends %s)", exam.id, m.login,
                 iso_utc(exam.end_at(m)) if exam.end_at(m) else '-')
        return True

    async def note_asked(self, exam: Exam, login: str, lab: str, host: str) -> bool:
        """The portal is about to send *host* the start of the exam project of *lab* for
        *login*: noted in their record (at once: nothing is awaited before) and kept, so that
        a project this start makes is theirs even when its result never reaches the portal (a
        stream cut, the portal restarted meanwhile).  ``False`` when there is nothing to note
        (a lab that is no longer theirs, a machine of the exam, a host asked already)."""
        if lab not in exam.lab_names(login) or host in exam.hosts:
            return False
        m = exam.member(login, create=True)
        if m.was_asked(lab, host):
            return False
        m.asked.append({'lab': lab, 'host': host})
        await self._persist_member(exam, m)
        return True

    async def forget_asked(self, exam: Exam, login: str, lab: str, hosts: Iterable[str]) -> bool:
        """The *hosts* answered that start that they had no room: they started nothing, and
        nothing they list later is taken from that start."""
        m = exam.members.get(login)
        hosts = set(hosts)
        kept = [a for a in m.asked if not (a.get('lab') == lab and a.get('host') in hosts)] if m is not None else []
        if m is None or len(kept) == len(m.asked):
            return False
        m.asked = kept
        await self._persist_member(exam, m)
        return True

    def record_started(self, exam: Exam, login: str, lab: str, host: str, rln: str) -> bool:
        """A start of an exam project of *login* ended on *host*: the project recorded at once
        (no ``await``: the page is told of its project after this, and may ask for it right
        away); ``started()`` does the rest.  ``False`` when there is nothing to record (a lab
        that is no longer theirs, a machine of the exam, a project known already)."""
        if lab not in exam.lab_names(login) or host in exam.hosts:
            return False
        return exam.member(login, create=True).record(lab, host, rln)

    async def started(self, exam: Exam, login: str, now: float | None = None):
        """What follows ``record_started()``: the clock of the student started when every lab
        of theirs has its project and the start passed, the record kept, the browsers told."""
        now = self._at(now)
        m = exam.member(login, create=True)
        if m.first_seen is None:
            m.first_seen = now
        self._start_clock(exam, m, now)
        await self._persist_member(exam, m)
        await self.resync({login})

    # -- persistence ----------------------------------------------------------------------------

    def _warn(self, key: str, message: str):
        if key not in self._warned:
            self._warned.add(key)
            log.warning("exams database: %s", message)

    async def _persist_exam(self, exam: Exam):
        if self.store is None or exam.id <= 0:
            return
        try:
            await asyncio.to_thread(self.store.save_exam, exam)
            self._dirty.discard((exam.id, None))
            self._warned.clear()
        except HistoryError as e:
            self._dirty.add((exam.id, None))
            self._warn('write', f"a write failed (kept in memory, tried again every {DIRTY_RETRY:g} s): {e}")

    async def _persist_member(self, exam: Exam, m: Member):
        if self.store is None or exam.id <= 0:
            return
        try:
            await asyncio.to_thread(self.store.save_member, exam.id, m)
            self._dirty.discard((exam.id, m.login))
            self._warned.clear()
        except HistoryError as e:
            self._dirty.add((exam.id, m.login))
            self._warn('write', f"a write failed (kept in memory, tried again every {DIRTY_RETRY:g} s): {e}")

    async def _retry_dirty(self):
        for exam_id, login in sorted(self._dirty, key=lambda d: (d[0], d[1] or '')):
            exam = self._exams.get(exam_id)
            if exam is None:
                self._dirty.discard((exam_id, login))
                continue
            if login is None:
                await self._persist_exam(exam)
            elif login in exam.members:
                await self._persist_member(exam, exam.members[login])
            else:
                self._dirty.discard((exam_id, login))
            if (exam_id, login) in self._dirty:
                return          # still down: the others would fail too

    async def load(self) -> int:
        """The exams of the store (at startup; tried again by the tick while it fails): the
        ones not in memory yet.  The number read; ``-1`` when the store does not answer."""
        if self.store is None:
            self.loaded = True
            return 0
        try:
            exams = await asyncio.to_thread(self.store.load_all)
        except HistoryError as e:
            self._warn('load', f"the exams could not be read (tried again every {DIRTY_RETRY:g} s): {e}")
            return -1
        for exam in exams:
            exam.memberships = self.memberships
            self._exams.setdefault(exam.id, exam)
        self.loaded = True
        self._warned.discard('load')
        return len(exams)

    def describe(self) -> str:
        cfg = self.cfg
        where = self.store.describe() if self.store is not None else "no database (the exams cannot be stored)"
        return (f"{len(self._exams)} exam(s), {where}; lead {cfg.lead / 60:g} min, pre-start {cfg.pre_start / 60:g} min, "
                f"evaluation every {cfg.eval_interval:g} s, projects closed "
                f"{f'{cfg.close_after / 60:g} min after the end' if cfg.close_after else 'by the instructors'}")

    # -- the browsers ---------------------------------------------------------------------------

    @staticmethod
    def _told(exam: Exam, member: Member | None, phase: str) -> tuple:
        """What a student's pages know of their exam, compared by ``resync``: the phase, but
        also the start and the end of their clock, their labs, the title and whether their
        terminals are recorded, so that a time an instructor adds or takes, a lab added or the
        Start now of a scheduled exam reach the countdown and the automatic starts at once
        instead of at the next fallback poll."""
        login = None if member is None else member.login
        return (exam.id, phase, exam.start_after, exam.pre_start, exam.end_at(member),
                tuple(lab.lab for lab in exam.labs_of(login)), exam.title, exam.record_sessions,
                member.local if member is not None else '')

    async def resync(self, logins: Iterable[str], now: float | None = None):
        """For each login, the exam binding them now compared with what their pages were told
        (``shown``, what ``_told`` gives): one push of the difference, ``{"t": "exam", "id",
        "phase"}`` (``phase`` ``null`` when no exam binds them any more); the pages fetch the
        state again on every push."""
        now = self._at(now)
        for login in set(logins):
            identity = self.presence.identity_of(login)
            if identity is None:
                self.shown.pop(login, None)
                continue
            if identity.is_instructor:
                continue
            binding = self.for_login(login, identity.group, now)
            current = None if binding is None else self._told(*binding)
            shown = self.shown.get(login)
            if current == shown:
                continue
            if current is None:
                del self.shown[login]
                await self.presence.push(login, {'t': 'exam', 'id': shown[0], 'phase': None})
            else:
                self.shown[login] = current
                await self.presence.push(login, {'t': 'exam', 'id': current[0], 'phase': current[1]})

    async def tick(self, now: float | None = None):
        """Every second: the clocks of the students whose projects were ready before the start,
        the memberships refreshed, the writes the database refused tried again, the browsers
        told of the phase changes, then the hooks (``examprojects.ExamProjects.reconcile``)."""
        now = self._at(now)
        for exam in list(self._exams.values()):
            if exam.start_after is None or now < exam.start_after:
                continue
            for m in list(exam.members.values()):      # a copy: a student may get their record meanwhile
                if exam.may_start(m, now):
                    m.started_at = exam.start_after     # their projects were ready before the start
                    log.info("exam %d: the clock of %s starts (ends %s)", exam.id, m.login,
                             iso_utc(exam.end_at(m)) if exam.end_at(m) else '-')
                    await self._persist_member(exam, m)
        if self.memberships is not None and now - self._last_refresh >= MEMBERSHIPS_REFRESH:
            self._last_refresh = now
            await self.memberships.refresh()
        if now - self._last_retry >= DIRTY_RETRY:
            self._last_retry = now
            if not self.loaded:
                await self.load()
            if self._dirty:
                await self._retry_dirty()
            if self.store is not None and self.cfg.keep > 0 and now - self._last_purge >= 86400:
                self._last_purge = now
                with contextlib.suppress(HistoryError):
                    gone = await asyncio.to_thread(self.store.purge, now - self.cfg.keep * 86400)
                    if gone:
                        log.info("exams database: %d past exam(s) older than %d days deleted", gone, self.cfg.keep)
        await self.resync(self.presence.logins(), now)
        for hook in list(self.on_tick):
            try:
                await hook(now)
            except Exception:
                log.exception("exams: a tick hook failed")

    async def _loop(self):
        while True:
            await asyncio.sleep(TICK)
            try:
                await self.tick()
            except Exception:
                log.exception("exams: tick failed")

    def start_loop(self):
        self._task = asyncio.ensure_future(self._loop())

    async def stop_loop(self):
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
