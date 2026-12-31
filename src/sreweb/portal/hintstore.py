"""What the portal remembers of the hints the students took, and how it reads what the hosts
tell (``hinttransfer.py`` does the rounds).  Pure: the standard library and ``identity``, so
that ``sre-web-tool`` imports the names of the administration API from here.

``login → lab → question → level → project → [taken, seen]``: for each level of the hints of a
question of a lab file, the projects of the student it was seen taken in, with the time it was
first seen there (*taken*) and the time that project was last seen running with it while
somebody used it (*seen*: a project its host tells idle still runs, but nobody has its hints
before them), both in seconds since the epoch on the clock of the portal.  A lab is the lab
file a project really runs, links resolved, as the agent of its host names it
(``sre@dhcp.py``).  **A project is a host and a running lab name**: the name holds the second
the project started, so two projects of one student and lab started in the same second on two
hosts have one name.

Kept in one small JSON file per student in a directory beside the state file of the pool
(written through a temporary file, mode 0600; a file that cannot be read is set aside, never
written over), or in memory alone.

**What one host makes the portal keep is bounded.**  A pool host is a machine students work on,
and what its agent tells may be anything: a report is read within a budget of levels
(``report_rows``), and the levels a host told that are remembered are counted, per student and
in all (``HintStore.trim``): past a bound, what that host told and was last seen longest ago is
forgotten, never what a running project holds nor what another host told.  A file that could
not be read back is never written.
"""
from __future__ import annotations

import contextlib
import dataclasses
import json
import logging
import math
import os
from dataclasses import dataclass
from typing import NamedTuple

from ..identity import (HINTS_SERIAL, HINTS_PROJECTS, HINTS_RLN, HINTS_LAB, HINTS_LEVELS, HINTS_IDLE,
                        HINT_QUESTION, HINT_LEVEL,
                        HINT_TAKEN, HINT_SEEN, HINT_FROM, HINT_MAX_LEVEL, HINT_MAX_QUESTION, is_valid_login,
                        running_lab_name_owner)

log = logging.getLogger('sreweb.portal.hints')

#: The directory of the hints, beside the state file of the pool.
STATE_DIR_NAME = 'hints'
STATE_VERSION = 1
STATE_SUFFIX = '.json'
STATE_HOST = 'host'         # the host of a project, in a file (its name is the key ``from``, as a host is given it)
#: A file of the directory larger than this is not read (a student's file is some kilobytes).
STATE_FILE_LIMIT = 4 << 20
MAX_PROJECTS = 512          # the projects kept from a report
MAX_QUESTIONS = 256         # the questions with hints of a project, of a lab of a student
MAX_LABS = 256              # the labs remembered for a student
MAX_ORIGINS = 32            # the projects a level is remembered in
MAX_LAB = 512               # the longest name of a lab file
MAX_RLN = 512               # the longest running lab name
MAX_HOST = 255              # the longest name of a host
MAX_SERIAL = 64
#: The most hints given to a project in one call (the bound of the agent).
MAX_GIVEN = 4096
#: The levels of hints read of one report (a level of a question taken in a project is one).  The
#: labs have some tens of questions with a few levels each: every student of a host of 256
#: projects with every hint of the largest lab is under it.
MAX_REPORT_LEVELS = 32768
#: The levels one host tells of one student: in one report, and remembered.  It also keeps one
#: host from making the file of a student larger than ``STATE_FILE_LIMIT``, whatever the names
#: it gives its projects: with the longest names a report may hold (``_fits``), these levels
#: take a little more than half of it (a test writes that file).
MAX_STUDENT_LEVELS = 2048
#: What is remembered of one host, the defaults of ``[hints] max_levels_per_host`` and
#: ``max_students_per_host``: the levels it told, and the students it told some of.
MAX_HOST_LEVELS = 262144
MAX_HOST_STUDENTS = 8192
#: A host over one of those two is brought back one part in this many under it, so that a host
#: that stays at its bound is not looked through at each level more.
TRIM_SLACK = 16

#: The administration API (``sre-web-tool forget-hints``, and the line of its ``status``):
#: ``DELETE /api/pool/hints`` with ``{"all": true}`` or ``{"logins": [...], "labs": [...]}``
#: → ``{"forgotten": <levels>}``; the status is the key ``hints`` of ``GET /api/pool/status``.
HINTS_PATH = '/api/pool/hints'
KEY_ALL = 'all'
KEY_LOGINS = 'logins'
KEY_LABS = 'labs'
ANSWER_FORGOTTEN = 'forgotten'
STATUS_KEY = 'hints'
#: The keys of that status (``HintTransfer.status()``).
STATUS_TRANSFER = 'transfer'        # [hints] transfer
STATUS_STUDENTS = 'students'        # the students something is remembered of
STATUS_LEVELS = 'levels'            # the levels remembered
STATUS_GIVEN = 'given'              # the levels given to projects since the portal started
STATUS_DIRECTORY = 'directory'      # where it is kept ('' = in memory alone)
STATUS_KEEP = 'keep'                # [hints] keep, seconds (0 = for ever)
STATUS_ERROR = 'error'              # why the last write failed ('' = written)
STATUS_SILENT = 'silent'            # the hosts that answer and whose agent, an older one, tells no hint
STATUS_TRIMMED = 'trimmed'          # {host: the levels it told forgotten to keep it within its bounds, since the start}
STATUS_CUT = 'cut'                  # the hosts whose last report held more than is read of one
MAX_FORGET = 1000           # the logins, the labs of one request


def state_dir_beside(state_file: str) -> str:
    """The directory of the hints for a pool whose state file is *state_file*: beside it;
    ``''`` (nothing kept across a restart) without one."""
    return os.path.join(os.path.dirname(os.path.abspath(state_file)), STATE_DIR_NAME) if state_file else ''


def lab_key(lab: str) -> str:
    """A lab file as it is compared: the form of a project (``sre@dhcp.py``) and the one of the
    lab list (``sre/dhcp.py``) are one lab."""
    return lab.replace('@', '/')


def _a_name(value, limit: int) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit and value.isprintable()


def _fits(value, limit: int) -> bool:
    """A name a host tells: one of at most *limit* bytes **as a file holds it** (UTF-8, a quote
    or a backslash escaped).  The names of a report are counted so, not in characters: what a
    host may make of the file of a student is then known in bytes (``MAX_STUDENT_LEVELS``)."""
    return isinstance(value, str) and 0 < len(value) <= limit and value.isprintable() \
        and len(value.encode('utf-8')) + value.count('"') + value.count('\\') <= limit


def _a_level(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= HINT_MAX_LEVEL


def _a_time(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0


def owner_of(rln) -> str | None:
    """The owner of a running lab name a host tells, ``None`` for what is none or names no
    valid login."""
    if not _a_name(rln, MAX_RLN):
        return None
    login = running_lab_name_owner(rln)
    return login if login is not None and is_valid_login(login) else None


def reported_owner(rln) -> str | None:
    """The same for the name of a project in a report, which is counted in bytes."""
    return owner_of(rln) if _fits(rln, MAX_RLN) else None


@dataclass(frozen=True)
class ProjectHints:
    """One project of a report: its host, its running lab name, its owner, the lab file it runs
    and, for each of its questions that have hints, how many levels were taken; *idle*: its host
    says that nobody uses it (a project of the web site whose owner has done nothing for some
    minutes), so its hints are not seen again as long as it stays so."""
    host: str
    rln: str
    login: str
    lab: str
    levels: dict
    idle: bool = False

    @property
    def origin(self) -> tuple:
        """What names the project among all those of the pool."""
        return self.host, self.rln


def _row(host: str, entry) -> ProjectHints | None:
    if not isinstance(entry, dict):
        return None
    rln, lab, hints = entry.get(HINTS_RLN), entry.get(HINTS_LAB), entry.get(HINTS_LEVELS)
    login = reported_owner(rln)
    if login is None or not _fits(lab, MAX_LAB) or not isinstance(hints, dict):
        return None
    levels = {}
    for question, taken in hints.items():
        if not _fits(question, HINT_MAX_QUESTION) or isinstance(taken, bool) or not isinstance(taken, int) \
                or not 0 <= taken <= HINT_MAX_LEVEL:
            continue
        levels[question] = taken
        if len(levels) >= MAX_QUESTIONS:
            break
    return ProjectHints(host, rln, login, lab, levels, entry.get(HINTS_IDLE) is True) if levels else None


class Report(NamedTuple):
    """What a host answered to ``GET /v1/hints``, as the portal keeps it: its serial (``''``
    when it gives none that can be kept), its projects, and whether something of it was left
    out because it held more than the portal reads of one report."""
    serial: str
    rows: list
    cut: bool = False


def _fitted(row: ProjectHints, room: int) -> tuple:
    """``(row, levels, cut)``: *row* with at most *room* levels of hints, how many it has, and
    whether something was left out.  The questions are taken in order: the first whose levels
    do not fit is told with those that do (the first levels of a question are taken before the
    others: fewer is still true), the following ones that have levels are left out.  ``None``
    for a project nothing is left of."""
    levels, used, cut = {}, 0, False
    for question, taken in row.levels.items():
        if taken > room - used:
            cut = True
            taken = room - used
            if not taken:
                continue
        levels[question] = taken
        used += taken
    if not cut:
        return row, used, False
    return (dataclasses.replace(row, levels=levels) if levels else None), used, True


def report_rows(host: str, value) -> Report | None:
    """What the host *host* answered to ``GET /v1/hints`` (``Report``): its serial and its
    projects as the portal keeps them, each once; what is no project with hints is left out.
    ``None`` when the answer is no report at all.

    A report is read within bounds, whatever the host tells: at most ``MAX_PROJECTS`` projects,
    ``MAX_REPORT_LEVELS`` levels of hints in all and ``MAX_STUDENT_LEVELS`` for the projects of
    one student, in the order of the report; the reading stops at the first two.  ``cut`` tells
    that something was, or may have been, left out."""
    if not isinstance(value, dict) or not isinstance(value.get(HINTS_PROJECTS), list):
        return None
    entries = value[HINTS_PROJECTS]
    rows, told, room, cut = {}, {}, MAX_REPORT_LEVELS, False
    for index, entry in enumerate(entries):
        row = _row(host, entry)
        if row is None or row.rln in rows:
            continue
        row, used, less = _fitted(row, min(room, MAX_STUDENT_LEVELS - told.get(row.login, 0)))
        cut = cut or less
        if row is None:
            continue
        rows[row.rln] = row
        told[row.login] = told.get(row.login, 0) + used
        room -= used
        if len(rows) >= MAX_PROJECTS or room <= 0:
            cut = cut or index + 1 < len(entries)
            break
    serial = value.get(HINTS_SERIAL)
    return Report((serial if _a_name(serial, MAX_SERIAL) else ''), list(rows.values()), cut)


def _tells(row: ProjectHints | None, told: tuple) -> bool:
    """Whether the project *row* of a report tells the level *told* (``HintStore._told_by``):
    in its lab, a level of a question up to the number it tells."""
    return row is not None and row.lab == told[3] and told[1] <= row.levels.get(told[4], 0)


def needed(row: ProjectHints, given: list) -> bool:
    """Whether *given* holds a level the project does not have yet, for a question it has: a
    project that already has them all is asked nothing."""
    return any(hint[HINT_LEVEL] > row.levels.get(hint[HINT_QUESTION], HINT_MAX_LEVEL) for hint in given)


def parse_forget(body) -> tuple:
    """``(logins, labs)`` of the body of ``DELETE /api/pool/hints``: both empty for
    ``{"all": true}``, else the students and the lab files named (one of the two lists at
    least).  ``ValueError`` (the text of the 400) for anything else."""
    if not isinstance(body, dict):
        raise ValueError("a JSON object is expected")
    unknown = sorted(set(body) - {KEY_ALL, KEY_LOGINS, KEY_LABS})
    if unknown:
        raise ValueError(f"unknown key: {', '.join(map(str, unknown))}")
    everything = body.get(KEY_ALL, False)
    if not isinstance(everything, bool):
        raise ValueError(f"{KEY_ALL} must be true or false")
    logins, labs = body.get(KEY_LOGINS, []), body.get(KEY_LABS, [])
    if not isinstance(logins, list) or not all(isinstance(login, str) and is_valid_login(login) for login in logins):
        raise ValueError(f"{KEY_LOGINS} must be a list of logins")
    if not isinstance(labs, list) or not all(_a_name(lab, MAX_LAB) for lab in labs):
        raise ValueError(f"{KEY_LABS} must be a list of lab files")
    if len(logins) > MAX_FORGET or len(labs) > MAX_FORGET:
        raise ValueError(f"at most {MAX_FORGET} logins and {MAX_FORGET} labs")
    if everything == bool(logins or labs):
        raise ValueError(f"give either {KEY_ALL}, or {KEY_LOGINS} and / or {KEY_LABS}")
    return list(dict.fromkeys(logins)), list(dict.fromkeys(labs))


class HintStore:
    """What the portal remembers (the module docstring).  *directory*: where it is kept, one
    file per login (``''``: nowhere); *keep*: seconds after which what was last seen that long
    ago is forgotten (0: never); *max_levels*, *max_students*: the most that is remembered of
    what one host told, in levels and in students (``[hints] max_levels_per_host`` and
    ``max_students_per_host``; :meth:`trim`)."""

    def __init__(self, directory: str = '', *, keep: float = 0.0, max_levels: int = MAX_HOST_LEVELS,
                 max_students: int = MAX_HOST_STUDENTS):
        self.directory = directory
        self.keep = keep
        self.max_levels = max_levels
        self.max_students = max_students
        self._logins: dict = {}
        # (login, lab) -> a number that changes with what is remembered for them, never given
        # twice; there as long as something is remembered for them, no longer
        self._revisions: dict = {}
        self._revised = 0               # the last number given
        self._held: dict = {}           # host -> {login: the levels it told of that student that are remembered}
        self._totals: dict = {}         # host -> the levels it told that are remembered
        self._over: set = set()         # (host, login): too many of one student; (host, None): too many of the host
        self.dirty: set = set()         # the logins whose file lacks a level, or holds one too many
        self.touched: set = set()       # those whose file only holds older times
        self.unsaved: dict = {}         # login -> the size of their file, too large to be written
        self.state_error = ''
        self._write_error = ''          # why the last write of a file failed
        self.load()

    # -- what is remembered -----------------------------------------------------------------------

    def record(self, row: ProjectHints, now: float) -> int:
        """The levels of a running project, seen at *now*: those not remembered for it yet are
        taken then, the others are seen again, unless the project is idle (nobody has them
        before them: the time they were last seen stays; and an idle project takes the place
        of no other when a level is remembered in ``MAX_ORIGINS`` projects).  How many were
        new."""
        labs = self._logins.get(row.login, {})
        if row.lab not in labs and len(labs) >= MAX_LABS:
            return 0
        questions = labs.get(row.lab, {})
        added = 0
        for question, taken in row.levels.items():
            if taken < 1 or (question not in questions and len(questions) >= MAX_QUESTIONS):
                continue
            levels = questions.setdefault(question, {})
            for level in range(1, taken + 1):
                origins = levels.setdefault(level, {})
                sighting = origins.get(row.origin)
                if sighting is not None:
                    if not row.idle and now > sighting[1]:
                        sighting[1] = now
                        self.touched.add(row.login)
                    continue
                if len(origins) >= MAX_ORIGINS:
                    if row.idle:
                        # the project seen longest ago was this one: every project remembered
                        # was seen later, and it is not put back as one seen now
                        continue
                    oldest = min(origins, key=lambda origin: origins[origin][1])
                    del origins[oldest]
                    self._count(oldest[0], row.login, -1)
                origins[row.origin] = [now, now]
                self._count(row.host, row.login, 1)
                added += 1
        if questions:
            self._logins.setdefault(row.login, {})[row.lab] = questions
        if added:
            self._changed(row.login, row.lab)
        return added

    def _changed(self, login: str, lab: str):
        """What is remembered for this student and lab changed: their file is to be written,
        and their revision is another one, or none (0) once nothing is remembered for them (a
        host that names other students at each report leaves nothing behind it)."""
        self.dirty.add(login)
        self._revise(login, lab)

    def _revise(self, login: str, lab: str):
        if lab in self._logins.get(login, ()):
            self._revised += 1
            self._revisions[(login, lab)] = self._revised
        else:
            self._revisions.pop((login, lab), None)

    def _count(self, host: str, login: str, by: int):
        """A level *host* told of *login* is remembered (1) or no longer is (-1): what the host
        holds is counted, and a count that passes its bound is noted for :meth:`trim`."""
        students = self._held.setdefault(host, {})
        held, total = students.get(login, 0) + by, self._totals.get(host, 0) + by
        if held > 0:
            students[login] = held
        else:
            students.pop(login, None)
        if students:
            self._totals[host] = total
        else:
            del self._held[host]
            self._totals.pop(host, None)
        if by > 0:
            if held > MAX_STUDENT_LEVELS:
                self._over.add((host, login))
            if total > self.max_levels or len(students) > self.max_students:
                self._over.add((host, None))

    def held(self, host: str) -> tuple:
        """``(levels, students)`` remembered of what *host* told: a level of a question of a
        project of it is one, whatever the other projects it was seen in."""
        return self._totals.get(host, 0), len(self._held.get(host, ()))

    def renew(self, login: str, lab: str):
        """A project of this student and lab is used again after a time it was idle: its hints
        are seen again, and the other projects, which may have been refused them meanwhile (too
        old for the period of their lab), are to be given them once more.  The revision alone
        changes: nothing more is remembered.  (Nothing remembered for them: nothing to give.)"""
        self._revise(login, lab)

    def revision(self, login: str, lab: str) -> int:
        """A number that changes whenever what is remembered for this student and lab does (the
        times a project was last seen apart), and when a project of theirs is used again
        (:meth:`renew`): one that was never given before, for any student and lab; 0 while
        nothing is remembered for them."""
        return self._revisions.get((login, lab), 0)

    def given_to(self, row: ProjectHints) -> list:
        """What the other projects of the student and lab of *row* hold, as a host is given it:
        ``[{question, level, taken, seen, from}]`` (``from``: the running lab name of the
        project, which may be the name of *row* itself on another host) in the order of the
        questions, the levels and the projects; at most ``MAX_GIVEN``, those seen last."""
        found = []
        for question, levels in self._logins.get(row.login, {}).get(row.lab, {}).items():
            for level, origins in levels.items():
                for (host, rln), (taken, seen) in origins.items():
                    if (host, rln) != row.origin:
                        found.append((question, level, rln, host, taken, seen))
        if len(found) > MAX_GIVEN:
            found = sorted(found, key=lambda hint: hint[5])[-MAX_GIVEN:]
        return [{HINT_QUESTION: question, HINT_LEVEL: level, HINT_TAKEN: taken, HINT_SEEN: seen, HINT_FROM: rln}
                for question, level, rln, host, taken, seen in sorted(found)]

    def counts(self) -> tuple:
        """``(students, levels)`` remembered: a level of a question of a lab of a student once,
        in however many projects it was seen."""
        return len(self._logins), sum(len(levels) for labs in self._logins.values() for questions in labs.values()
                                      for levels in questions.values())

    def _drop(self, keep_sighting) -> int:
        """Forget every sighting ``keep_sighting(login, lab, origin, sighting)`` refuses; how many
        levels are no longer remembered at all."""
        forgotten = 0
        for login in list(self._logins):
            labs = self._logins[login]
            for lab in list(labs):
                questions, changed = labs[lab], False
                for question in list(questions):
                    levels = questions[question]
                    for level in list(levels):
                        origins = levels[level]
                        for origin in [o for o, sighting in origins.items()
                                       if not keep_sighting(login, lab, o, sighting)]:
                            del origins[origin]
                            self._count(origin[0], login, -1)
                            changed = True
                        if not origins:
                            del levels[level]
                            forgotten += 1
                    if not levels:
                        del questions[question]
                if not questions:
                    del labs[lab]
                if changed:
                    self._changed(login, lab)
            if not labs:
                del self._logins[login]
        return forgotten

    def forget(self, *, logins=(), labs=()) -> int:
        """Forget what is remembered for the students *logins* and for the lab files *labs*
        (both empty: everything; both given: those labs of those students); how many levels."""
        logins, labs = set(logins), {lab_key(lab) for lab in labs}
        return self._drop(lambda login, lab, origin, sighting: (bool(logins) and login not in logins)
                          or (bool(labs) and lab_key(lab) not in labs))

    def prune(self, now: float, running=()) -> int:
        """Forget what was last seen more than ``keep`` seconds before *now*, except in the
        projects *running* (their ``origin``): an idle project is not seen again, and what it
        holds would otherwise be forgotten, then learnt anew as taken at that moment."""
        if self.keep <= 0:
            return 0
        oldest, running = now - self.keep, set(running)
        return self._drop(lambda login, lab, origin, sighting: sighting[1] >= oldest or origin in running)

    # -- the bounds of a host -------------------------------------------------------------------------

    def _told_by(self, host: str, login: str) -> list:
        """What *host* told of *login* that is remembered: ``(seen, level, login, lab, question,
        origin)`` of each level of each of its projects.  Sorted, such a list has what was seen
        longest ago first and, of what was seen at the same time, the lower levels first."""
        return [(sighting[1], level, login, lab, question, origin)
                for lab, questions in self._logins.get(login, {}).items()
                for question, levels in questions.items()
                for level, origins in levels.items()
                for origin, sighting in origins.items() if origin[0] == host]

    def _forget_told(self, told: tuple):
        """One level of one project, as :meth:`_told_by` gives it, is no longer remembered."""
        _, level, login, lab, question, origin = told
        labs = self._logins[login]
        questions = labs[lab]
        levels = questions[question]
        del levels[level][origin]
        self._count(origin[0], login, -1)
        if not levels[level]:
            del levels[level]
            if not levels:
                del questions[question]
                if not questions:
                    del labs[lab]
                    if not labs:
                        del self._logins[login]

    def trim(self, running=(), hosts=None) -> dict:
        """Bring back within its bounds each host that passed one: ``{host: the levels it told
        that are forgotten}``.

        A host holds at most ``MAX_STUDENT_LEVELS`` levels of one student, ``max_students``
        students and ``max_levels`` levels in all.  Past a bound, what **that host** told and
        was last seen longest ago is forgotten first (of what was seen at the same time, the
        lower levels before the higher ones, which say them too; for the students, those whose
        projects of that host were all seen longest ago leave whole).  What another host told
        is never touched.

        Never what the projects *running* tell now (the ``ProjectHints`` of the last reports):
        a level a project still tells, forgotten, would be learnt anew as taken at that moment.
        What was told of a project and no longer is (another lab, other questions, more levels)
        is not held by it: a host shelters nothing under the names of its running projects.  A
        report being read under the same bounds, what the projects of a host tell cannot keep
        it over them.  *hosts*: those whose running projects are known (their report is at
        hand), the only ones looked at; the others wait (``None``: all).  The two bounds of a
        host are left with one part in ``TRIM_SLACK`` to spare.

        A host is looked through only when it passed a bound since the last time, and then
        once: what it costs is what is remembered of that host."""
        over = {entry for entry in self._over if hosts is None or entry[0] in hosts}
        if not over:
            return {}
        self._over -= over
        forgotten, changed, reports = {}, set(), {}
        for row in running:
            reports.setdefault(row.host, {})[row.rln] = row
        for host in sorted({host for host, _ in over}):
            whole, held = (host, None) in over, self._held.get(host, {})
            logins = sorted(held) if whole else sorted(login for name, login in over if name == host and login in held)
            busy = reports.get(host, {})
            leaving = []                # the levels to forget
            free, newest = [], {}       # what may leave: the levels, and the students with the time they were last seen
            for login in logins:
                told = self._told_by(host, login)
                idle = [entry for entry in told if not _tells(busy.get(entry[5][1]), entry)] if busy else told
                whole_student = len(idle) == len(told)
                excess = held[login] - MAX_STUDENT_LEVELS
                if excess > 0:
                    idle.sort()
                    leaving += idle[:excess]
                    del idle[:excess]
                if whole and idle:
                    free.append((login, idle))
                    if whole_student:
                        newest[login] = max(entry[0] for entry in idle)
            if whole:
                students = len(held) - self.max_students
                if students > 0:
                    gone = set(sorted(newest, key=lambda login: (newest[login], login))[
                        :students + self.max_students // TRIM_SLACK])
                    leaving += [entry for login, idle in free if login in gone for entry in idle]
                    free = [(login, idle) for login, idle in free if login not in gone]
                levels = self._totals.get(host, 0) - len(leaving) - self.max_levels
                if levels > 0:
                    leaving += sorted(entry for _, idle in free for entry in idle)[
                        :levels + self.max_levels // TRIM_SLACK]
            for entry in leaving:
                self._forget_told(entry)
                changed.add((entry[2], entry[3]))
            if leaving:
                forgotten[host] = len(leaving)
        for login, lab in sorted(changed):
            self._changed(login, lab)
        return forgotten

    # -- the files ----------------------------------------------------------------------------------

    def _file(self, login: str) -> str:
        return os.path.join(self.directory, login + STATE_SUFFIX)

    def _state(self, login: str) -> dict:
        return {'version': STATE_VERSION, 'login': login, 'labs': {
            lab: {question: {str(level): [{STATE_HOST: host, HINT_FROM: rln, HINT_TAKEN: taken, HINT_SEEN: seen}
                                          for (host, rln), (taken, seen) in sorted(origins.items())]
                             for level, origins in sorted(levels.items())}
                  for question, levels in sorted(questions.items())}
            for lab, questions in sorted(self._logins[login].items())}}

    def write(self, *, times: bool = False) -> bool:
        """Write the files of the students whose levels changed, and with *times* those of the
        students whose projects were only seen again; a student nothing is remembered of has no
        file.  False when a file could not be written (said once, ``state_error``): it is
        tried again at the next call.

        The three steps in a row: who writes without holding the event loop (the rounds of
        ``hinttransfer.py``) runs the second one in a thread."""
        states = self.pending(times=times)
        return self.written(states, self.write_files(states)) if states else True

    def pending(self, *, times: bool = False) -> dict:
        """What :meth:`write` would write now: ``{login: the content of their file}``, ``None``
        for a student nothing is remembered of; empty without a directory.  These students are
        no longer to be written: :meth:`written` puts back those whose file was not."""
        logins = self.dirty | (self.touched if times else set())
        if not self.directory:
            self.dirty.clear()
            self.touched.clear()
            return {}
        self.dirty -= logins
        self.touched -= logins
        return {login: self._state(login) if login in self._logins else None for login in sorted(logins)}

    def write_files(self, states: dict) -> tuple:
        """Write the files of *states* (what :meth:`pending` gave): ``(the logins done, {login:
        size} of the files too large, why it stopped)``.  It reads nothing of what is
        remembered and changes nothing of it: it may run in a thread while the store goes on.

        **A file that would not be read back is not written** (more than ``STATE_FILE_LIMIT``
        bytes): the next portal would set it aside and remember nothing of its student; the
        file of before stays."""
        done, large = set(), {}
        try:
            os.makedirs(self.directory, mode=0o700, exist_ok=True)
            for login, state in states.items():
                path = self._file(login)
                if state is None:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(path)
                else:
                    content = json.dumps(state, indent=1, ensure_ascii=False).encode('utf-8')
                    if len(content) > STATE_FILE_LIMIT:
                        large[login] = len(content)
                        continue
                    tmp = f"{path}.tmp"
                    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, 'wb') as f:
                        f.write(content)
                    os.replace(tmp, path)
                done.add(login)
        except OSError as e:
            return done, large, str(e)
        return done, large, ''

    def written(self, states: dict, result: tuple) -> bool:
        """What :meth:`write_files` answered for *states*: the students whose file was not
        written are to be written again, at once after a failure, and when what is remembered
        of them changes for a file that was too large.  False after a failure."""
        done, large, error = result
        self.dirty |= set(states) - done - set(large)
        for login in sorted(large):
            if login not in self.unsaved:
                log.error("the hints of %s are not saved: their file would take %d bytes, and one larger than %d "
                          "is not read back; the file of before is kept", login, large[login], STATE_FILE_LIMIT)
        for login in done:
            if self.unsaved.pop(login, None) is not None and states[login] is not None:
                log.info("the hints of %s are saved again", login)
        self.unsaved.update(large)
        if error and self._write_error != error:
            log.error("the hints of the students cannot be saved in %s: %s", self.directory, error)
        elif self._write_error and not error:
            log.info("the hints of the students are saved again in %s", self.directory)
        self._write_error = error
        self.state_error = error or (f"the hints of {len(self.unsaved)} student(s) are too large to be saved"
                                     if self.unsaved else '')
        return not error

    def load(self):
        """The files of the directory (at construction).  One that cannot be read is set aside,
        never written over; an entry that is not one is skipped."""
        if not self.directory or not os.path.isdir(self.directory):
            return
        try:
            names = sorted(name for name in os.listdir(self.directory) if name.endswith(STATE_SUFFIX))
        except OSError as e:
            log.error("the hints of the students cannot be read in %s: %s", self.directory, e)
            return
        for name in names:
            path, login = os.path.join(self.directory, name), name[:-len(STATE_SUFFIX)]
            try:
                labs = self._read(path, login)
            except (OSError, ValueError) as e:
                aside = f"{path}.unreadable"
                log.error("the hints file %s cannot be read (%s): kept as %s", path, e, aside)
                with contextlib.suppress(OSError):
                    os.replace(path, aside)
                continue
            if labs:
                self._logins[login] = labs
                for questions in labs.values():
                    for levels in questions.values():
                        for origins in levels.values():
                            for host, _ in origins:
                                self._count(host, login, 1)
        students, levels = self.counts()
        if levels:
            log.info("hints: %d level(s) taken by %d student(s) read from %s", levels, students, self.directory)

    @staticmethod
    def _read(path: str, login: str) -> dict:
        with open(path, 'rb') as f:
            content = f.read(STATE_FILE_LIMIT + 1)
        if len(content) > STATE_FILE_LIMIT:
            raise ValueError("too large")
        try:
            data = json.loads(content.decode('utf-8'))
        except RecursionError:
            raise ValueError("nested too deep") from None
        if not isinstance(data, dict) or data.get('version') != STATE_VERSION or data.get('login') != login \
                or not isinstance(data.get('labs'), dict):
            raise ValueError("not the hints of this student, in this version")
        # the name of a host or of a project is written with each of its levels: kept once, as when a
        # host tells it (read back, what a host told takes the memory it took, not twice as much)
        labs, names = {}, {}
        for lab, questions in data['labs'].items():
            if not _a_name(lab, MAX_LAB) or not isinstance(questions, dict) or len(labs) >= MAX_LABS:
                continue
            kept = {}
            for question, levels in questions.items():
                if not _a_name(question, HINT_MAX_QUESTION) or not isinstance(levels, dict) or len(kept) >= MAX_QUESTIONS:
                    continue
                found = {}
                for level, sightings in levels.items():
                    number = int(level) if isinstance(level, str) and level.isascii() and level.isdigit() else 0
                    if not _a_level(number) or not isinstance(sightings, list):
                        continue
                    origins = {}
                    for sighting in sightings[:MAX_ORIGINS]:
                        if not isinstance(sighting, dict):
                            continue
                        host, rln = sighting.get(STATE_HOST), sighting.get(HINT_FROM)
                        taken, seen = sighting.get(HINT_TAKEN), sighting.get(HINT_SEEN)
                        if _a_name(host, MAX_HOST) and owner_of(rln) == login and _a_time(taken) and _a_time(seen):
                            origins[(names.setdefault(host, host), names.setdefault(rln, rln))] = [
                                taken, max(taken, seen)]
                    if origins:
                        found[number] = origins
                if found:
                    kept[question] = found
            if kept:
                labs[lab] = kept
        return labs
