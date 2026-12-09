"""The local projects of a user who logged out of the host.

A student who works in the Qt GUI and logs out of the workstation without closing their
projects leaves them running until the machine goes down: the GUI stops nothing when it quits
or is killed, and the schedulers of the agent only act on the projects it created.  With
``close_local_projects_on_logout`` (``agent.toml``, off by default) the agent closes them: a
last evaluation, then ``sre stop``, both as the owner, once the owner has been gone for
``local_logout_delay`` — the time to log in again after a logout made by mistake.

*Gone* is: no login session of the owner on the host (a desktop, a console, ssh; a session
logind says is ``closing`` is over) **and** no Qt GUI of theirs running.  Closing the GUI and
staying logged in keeps the projects.

**Never during an exam**, and never a project that an exam may have left.  This is kept by
layers that do not depend on each other:

- a sweep does nothing while the host has an exam (``exam()``: the exam file is there, whatever
  its phase, or an exam project of the web site runs here);
- a project seen while the host had an exam is *left alone* for as long as this agent lives,
  and so is every project that was already there when the agent started (what the agent knew
  of an exam does not outlive it, and an exam taken off a host leaves its projects running as
  plain ones);
- the exam is asked again before the evaluation and between the evaluation and the stop;
- ``sre`` itself refuses the evaluation and the stop of a user while the exam file exists, and
  this module never makes a privileged call.

A reading of the sessions that fails is *unknown*, never *nobody*: the countdowns are
forgotten and start again once the system answers.
"""
import asyncio
import contextlib
import logging
import pwd
import time
from dataclasses import dataclass
from typing import Awaitable, Callable, NamedTuple

from SRE import params

from .occupancy import SYSTEM_UID_MAX
from .projectfiles import project_names
from .registry import Project, Registry
from .schedulers import Schedulers

log = logging.getLogger('sreweb.agent')

#: Seconds between two readings of who is logged in.
SWEEP_INTERVAL = 10.0
#: The readings in a row that must miss the owner before their project is closed, whatever the
#: delay: one reading alone never closes a project.
ABSENT_READINGS = 3
#: A countdown holds while its readings follow each other: after a gap of more than this many
#: intervals (the sweep waited for a long evaluation, the machine slept) nobody looked whether
#: the owner came back meanwhile, and the countdown starts again.
MAX_GAP_INTERVALS = 3
#: The accounts whose projects are never closed here, whatever their uid: what root starts
#: (``sre start`` by hand, the exam commands) and the account of the engine.
NEVER_OWNERS = ('root', params.sre_user)


class Presence(NamedTuple):
    """Who is at the machine: the uids with a login session or a running Qt GUI, and the names
    of the users of the sessions."""
    uids: frozenset
    names: frozenset

    def has(self, login: str, uid: int) -> bool:
        return uid in self.uids or login in self.names


@dataclass
class Countdown:
    since: float        # monotonic: the first reading without the owner
    last: float         # monotonic: the last one
    readings: int = 1   # in a row


def account_uid(login: str) -> int | None:
    """The uid of *login* in the password database, ``None`` for an unknown account."""
    try:
        return pwd.getpwnam(login).pw_uid
    except KeyError:
        return None


class LocalLogout:
    """*delay*: seconds the owner must have been gone.  *exam()*: whether the host has an exam.
    *presence()* (awaited): a :class:`Presence`, or ``None`` when it cannot be told.
    *evaluation_over(project)* (awaited): returns once no evaluation runs on the project.
    *halting()*: the agent is stopping or restarting, nothing may be started.  *uid_of(login)*:
    the uid of an account or ``None`` (run in a thread: it may ask a directory)."""

    def __init__(self, registry: Registry, schedulers: Schedulers, *, delay: float,
                 exam: Callable[[], bool], presence: Callable[[], Awaitable[Presence | None]],
                 evaluation_over: Callable[[Project], Awaitable[None]], halting: Callable[[], bool],
                 uid_of: Callable[[str], int | None] = account_uid, interval: float = SWEEP_INTERVAL,
                 clock: Callable[[], float] = time.monotonic):
        self.registry = registry
        self.schedulers = schedulers
        self.delay = delay
        self.exam = exam
        self.presence = presence
        self.evaluation_over = evaluation_over
        self.halting = halting
        self.uid_of = uid_of
        self.interval = interval
        self.clock = clock
        self.countdowns: dict[str, Countdown] = {}
        #: The projects this agent never closes (names of project directories).  Never emptied:
        #: a name is not given twice, and a directory that came back under a name seen during
        #: an exam must stay what it was.
        self.left_alone: set[str] = set()
        #: Whether the directories there when the agent started were read (:meth:`_note_start`);
        #: until then every project is left alone.
        self._start_noted = False
        self._uids: dict[str, int] = {}
        self._presence_unknown = False
        #: Whether ``close_project`` runs: its commands are left to end when the agent stops.
        self._in_close = False
        self._stopped = False
        self._task: asyncio.Task | None = None
        registry.on_added.append(self._on_added)

    # -- what is never closed -------------------------------------------------------------------

    def _note_start(self):
        """Every directory of the projects directory when the agent starts is left alone, the
        ones the registry cannot read yet included (a project being started, an ``info.json``
        being rewritten: it would come later as a new project)."""
        if self._start_noted:
            return
        try:
            names = project_names(str(self.registry.projects_dir))
        except FileNotFoundError:
            names = []
        except OSError:
            return      # asked again at the next sweep; nothing is closed meanwhile
        self.left_alone.update(names)
        self.left_alone.update(self.registry.projects)
        self._start_noted = True

    def _on_added(self, project: Project):
        """A project the registry found: left alone when the agent has just started, or when
        the host has an exam (the sweep also marks the projects there, but an exam set and
        removed between two sweeps would be missed)."""
        if not self._start_noted or self.exam():
            self.left_alone.add(project.rln)

    def concerned(self, project: Project) -> bool:
        """Whether *project* is one this module may close: a project of the Qt GUI (not created
        by this agent, and its origin file says ``local``: one without a file that says is left
        as it is, as ``sre wipe-local`` does, and a web project being created says ``web``
        before the agent adopts it), neither a debug nor an instructor-mode project (an
        instructor's work), and not left alone."""
        return (not project.managed and project.origin == params.origin_local
                and not project.debug and not project.instructor and project.rln not in self.left_alone)

    @staticmethod
    def in_use(project: Project, *, locked: bool = True) -> bool:
        """Whether somebody works on the project through the web site: a project page, a
        terminal a browser types in, a display, or (*locked*) a command of the agent."""
        return bool(project.subscribers or project.active_terminal_count() or project.display_clients
                    or (locked and project.lock.locked()))

    async def _owner_uid(self, login: str) -> int | None:
        """The uid of the owner when it is a regular account; ``None`` otherwise (root, the
        account of the engine, a system account, an account the system does not know — asked
        again at the next sweep)."""
        if login in NEVER_OWNERS:
            return None
        uid = self._uids.get(login)
        if uid is None:
            uid = await asyncio.to_thread(self.uid_of, login)
            if uid is None:
                return None
            self._uids[login] = uid
        return uid if uid > SYSTEM_UID_MAX else None

    def _exam_now(self) -> bool:
        """Whether the host has an exam; every project there is then left alone for good."""
        if not self.exam():
            return False
        self.left_alone.update(self.registry.projects)
        if self.countdowns:
            log.info("local logout: the host has an exam, %d countdown(s) forgotten", len(self.countdowns))
            self.countdowns.clear()
        return True

    def _forget(self, rln: str, reason: str):
        if self.countdowns.pop(rln, None) is not None:
            log.info("local logout: %s kept: %s", rln, reason)

    # -- the sweep ------------------------------------------------------------------------------

    async def sweep(self):
        """One reading: the countdowns of the projects whose owner is gone go on, the others
        are forgotten, and the projects whose time has come are closed, one after the other."""
        if self._stopped or self.halting():
            return
        self._note_start()
        if self._exam_now() or not self._start_noted:
            return
        candidates = []
        for project in list(self.registry.projects.values()):
            if self.concerned(project) and not project.closing:
                uid = await self._owner_uid(project.owner)
                if uid is not None:
                    candidates.append((project, uid))
        names = {project.rln for project, _ in candidates}
        for rln in [rln for rln in self.countdowns if rln not in names]:
            del self.countdowns[rln]        # gone, adopted by the agent, being closed by somebody
        if not candidates:
            return      # nothing is asked of the system
        presence = await self.presence()
        if presence is None:
            if not self._presence_unknown:
                self._presence_unknown = True
                log.warning("local logout: cannot tell who is logged in on this host; no local project is "
                            "closed until it can be told")
            self.countdowns.clear()
            return
        if self._presence_unknown:
            self._presence_unknown = False
            log.info("local logout: who is logged in on this host is known again")
        now = self.clock()
        due = []
        for project, uid in candidates:
            if self.registry.projects.get(project.rln) is not project or not self.concerned(project) \
                    or project.closing:
                self.countdowns.pop(project.rln, None)      # gone or adopted while the system was asked
            elif presence.has(project.owner, uid):
                self._forget(project.rln, f"{project.owner} is logged in")
            elif self.in_use(project):
                self._forget(project.rln, "it is in use through the web site")
            else:
                countdown = self.countdowns.get(project.rln)
                if countdown is None or now - countdown.last > MAX_GAP_INTERVALS * self.interval:
                    self.countdowns[project.rln] = Countdown(since=now, last=now)
                    log.info("local logout: %s has neither a session nor the GUI on this host: %s is closed "
                             "in %.0f s unless they come back", project.owner, project.rln, self.delay)
                    continue
                countdown.last = now
                countdown.readings += 1
                if now - countdown.since >= self.delay and countdown.readings >= ABSENT_READINGS:
                    due.append(project)
        for project in due:
            await self._close(project)

    async def _kept(self, project: Project, *, locked: bool) -> str:
        """Why *project* must not be closed after all, ``''`` when nothing stands in the way.
        Everything is asked again, the sessions included: the evaluation of the GUI that was
        waited for, then the last one, may each have lasted minutes."""
        if self._stopped or self.halting():
            return "the agent is stopping"
        if self._exam_now():
            return "the host has an exam"
        if self.registry.projects.get(project.rln) is not project:
            return "it is gone"
        if not self.concerned(project):
            return "it is no longer a local project to close"
        if self.in_use(project, locked=locked):
            return "it is in use through the web site"
        uid = await self._owner_uid(project.owner)
        if uid is None:
            return f"the account {project.owner} is not known"
        presence = await self.presence()
        if presence is None:
            return "who is logged in cannot be told"
        if presence.has(project.owner, uid):
            return f"{project.owner} is logged in"
        # what was asked of the system took time: the two that matter most, once more
        if self._stopped or self.halting():
            return "the agent is stopping"
        if self._exam_now():
            return "the host has an exam"
        return ''

    async def _still_due(self, project: Project) -> bool:
        """Asked by ``close_project`` between the last evaluation and the stop (under the lock
        of the project, which is therefore not a sign of use)."""
        reason = await self._kept(project, locked=False)
        if reason:
            log.info("local logout: %s evaluated and kept: %s", project.rln, reason)
        return not reason

    async def _close(self, project: Project):
        """The last evaluation of *project*, whatever its lab says of ``eval_before_exit``, then
        its stop: both run by ``sre`` as the owner, as the GUI would.  An evaluation that fails
        is logged and the project is stopped all the same; a stop that fails leaves the project
        to a new countdown."""
        countdown = self.countdowns.get(project.rln)
        try:
            if self._stopped or self.halting():
                return
            # an evaluation the GUI started before the logout: a stop under it leaves a bogus archive
            await self.evaluation_over(project)
            reason = await self._kept(project, locked=True)
            if reason:
                log.info("local logout: %s kept: %s", project.rln, reason)
                return
            log.info("local logout: closing %s, %s has been gone for %.0f s", project.rln, project.owner,
                     self.clock() - countdown.since if countdown is not None else 0)
            self._in_close = True
            try:
                stopped = await self.schedulers.close_project(project, evaluate=True, before_stop=self._still_due)
            except Exception as e:      # a failed stop is logged there
                log.warning("local logout: %s not closed: %s", project.rln, getattr(e, 'message', None) or e)
                return
            finally:
                self._in_close = False
            if stopped:
                log.info("local logout: %s closed", project.rln)
        finally:
            self.countdowns.pop(project.rln, None)

    # -- the loop -------------------------------------------------------------------------------

    async def run(self):
        while not self._stopped:
            try:
                await self.sweep()
            except Exception:
                log.exception("local logout sweep failed")
            if self._stopped:
                break
            await asyncio.sleep(self.interval)

    def start(self):
        """Called once the registry made its first scan: the projects it found, and every
        directory there, are those of before this agent."""
        if self._task is None and not self._stopped:
            self._note_start()
            log.info("local logout: the local projects of a user who logged out are closed after %.0f s "
                     "(never during an exam; %d project(s) already running are left alone)",
                     self.delay, len(self.left_alone))
            self._task = asyncio.ensure_future(self.run())

    async def stop(self, timeout: float | None = None):
        """No close is started any more.  One in flight is left *timeout* seconds to end: the
        command it runs first (``sre stop`` cut short leaves half a project), and it starts no
        other one (:meth:`_kept`: stopped); past the time it is given up."""
        self._stopped = True
        task, self._task = self._task, None
        if task is None:
            return
        if self._in_close:
            await asyncio.wait({task}, timeout=timeout)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
