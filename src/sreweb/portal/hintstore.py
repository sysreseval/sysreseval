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
"""
from __future__ import annotations

import contextlib
import json
import logging
import math
import os
from dataclasses import dataclass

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
    login = owner_of(rln)
    if login is None or not _a_name(lab, MAX_LAB) or not isinstance(hints, dict):
        return None
    levels = {}
    for question, taken in hints.items():
        if not _a_name(question, HINT_MAX_QUESTION) or isinstance(taken, bool) or not isinstance(taken, int) \
                or not 0 <= taken <= HINT_MAX_LEVEL:
            continue
        levels[question] = taken
        if len(levels) >= MAX_QUESTIONS:
            break
    return ProjectHints(host, rln, login, lab, levels, entry.get(HINTS_IDLE) is True) if levels else None


def report_rows(host: str, value) -> tuple | None:
    """``(serial, rows)`` of what the host *host* answered to ``GET /v1/hints``: its serial
    (``''`` when it gives none that can be kept) and its projects as the portal keeps them,
    each once, at most ``MAX_PROJECTS``; what is no project with hints is left out.  ``None``
    when the answer is no report at all."""
    if not isinstance(value, dict) or not isinstance(value.get(HINTS_PROJECTS), list):
        return None
    rows = {}
    for entry in value[HINTS_PROJECTS]:
        row = _row(host, entry)
        if row is not None and row.rln not in rows:
            rows[row.rln] = row
            if len(rows) >= MAX_PROJECTS:
                break
    serial = value.get(HINTS_SERIAL)
    return (serial if _a_name(serial, MAX_SERIAL) else ''), list(rows.values())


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
    ago is forgotten (0: never)."""

    def __init__(self, directory: str = '', *, keep: float = 0.0):
        self.directory = directory
        self.keep = keep
        self._logins: dict = {}
        self._revisions: dict = {}      # (login, lab) -> a number that changes with what is remembered for them
        self.dirty: set = set()         # the logins whose file lacks a level, or holds one too many
        self.touched: set = set()       # those whose file only holds older times
        self.state_error = ''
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
                    del origins[min(origins, key=lambda origin: origins[origin][1])]
                origins[row.origin] = [now, now]
                added += 1
        if questions:
            self._logins.setdefault(row.login, {})[row.lab] = questions
        if added:
            self._changed(row.login, row.lab)
        return added

    def _changed(self, login: str, lab: str):
        self._revisions[(login, lab)] = self._revisions.get((login, lab), 0) + 1
        self.dirty.add(login)

    def renew(self, login: str, lab: str):
        """A project of this student and lab is used again after a time it was idle: its hints
        are seen again, and the other projects, which may have been refused them meanwhile (too
        old for the period of their lab), are to be given them once more.  The revision alone
        changes: nothing more is remembered."""
        self._revisions[(login, lab)] = self._revisions.get((login, lab), 0) + 1

    def revision(self, login: str, lab: str) -> int:
        """A number that changes whenever what is remembered for this student and lab does (the
        times a project was last seen apart), and when a project of theirs is used again
        (:meth:`renew`)."""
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
                            changed = True
                        if not origins:
                            del levels[level]
                            forgotten += 1
                    if not levels:
                        del questions[question]
                if changed:
                    self._changed(login, lab)
                if not questions:
                    del labs[lab]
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
        tried again at the next call."""
        logins = self.dirty | (self.touched if times else set())
        if not self.directory:
            self.dirty.clear()
            self.touched.clear()
            return True
        if not logins:
            return True
        try:
            os.makedirs(self.directory, mode=0o700, exist_ok=True)
            for login in sorted(logins):
                path = self._file(login)
                if login not in self._logins:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(path)
                else:
                    tmp = f"{path}.tmp"
                    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, 'w', encoding='utf-8') as f:
                        json.dump(self._state(login), f, indent=1, ensure_ascii=False)
                    os.replace(tmp, path)
                self.dirty.discard(login)
                self.touched.discard(login)
        except OSError as e:
            if self.state_error != str(e):
                log.error("the hints of the students cannot be saved in %s: %s", self.directory, e)
            self.state_error = str(e)
            return False
        if self.state_error:
            log.info("the hints of the students are saved again in %s", self.directory)
        self.state_error = ''
        return True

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
        labs = {}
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
                            origins[(host, rln)] = [taken, max(taken, seen)]
                    if origins:
                        found[number] = origins
                if found:
                    kept[question] = found
            if kept:
                labs[lab] = kept
        return labs
