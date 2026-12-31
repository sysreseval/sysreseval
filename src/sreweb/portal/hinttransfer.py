"""The hints a student took, passed on to their other projects of the same lab.

The hints of a lab are taken per project.  A student who starts a lab twice could therefore
read every hint in one copy and answer in the other, which would hold no hint: nothing shown
in its evaluations, nothing removed from its grade.  The portal is the one place that knows
the projects of every host, so it carries the hints over:

- the agent of each host tells the levels of hints taken in each of its projects whose lab has
  hints (``GET /v1/hints``, asked again whenever the ``hints_serial`` of its status changes):
  the projects of the web site and those of the Qt GUI of the host alike;
- the portal remembers them per student and per lab file (``hintstore.HintStore``): for each
  level, in which project it was seen, when it was first seen there and when that project was
  last seen running with it **while somebody used it**.  A hint counts as long as the student
  has it before them: a project of the web site whose owner has done nothing in it for some
  minutes is told *idle* by its agent, and the time its hints were last seen stops there (a
  project left running overnight gives nothing to the one started the next morning).  When it
  is used again its hints are seen again, and the student's other projects of the lab are given
  them once more.  A project of the Qt GUI, and any project of an older agent, is never told
  idle: its hints are seen as long as it runs.  Two projects are copies of one lab when they
  run the same lab file, links resolved (what the agent tells), whatever the host.  A project
  is a host and a running lab name: two projects started in the same second on two hosts have
  one name;
- each project is then given what the other projects of its student and lab hold
  (``POST /v1/hints``), and the ``sre`` of its host writes in its log the levels it lacks among
  those its lab allows (``hint_transfer_period`` of the lab: the hints the student still had
  before them that long before the project started), and none at all in a project where no
  hint costs points (it starts like a new one: its answer is then ``added`` 0, and it is asked
  again when the list of its student changes).  The portal applies neither rule itself: a
  project where the hints are free still tells its own, which the projects where they cost
  take.

What is remembered outlives the projects (a copy started after the first one was closed is
given its hints): ``[hints] keep`` says for how long, ``sre-web-tool forget-hints`` forgets by
hand.

**What a host tells is bounded**, whatever it tells (``hintstore.py``): a report is read up to
a number of levels, and of what one host told the portal remembers so many levels and students
(``[hints] max_levels_per_host``, ``max_students_per_host``), the ones seen longest ago being
forgotten past them.  The status names a host whose report was cut or whose levels were
forgotten so.  The files are written in a thread, one write at a time.

The times are those of the portal: a level is taken when the portal first sees it (at once for
a hint taken on a page, which pokes this module; at the next status of its host for one taken in
the Qt GUI).  A level the portal learns anew (after a restart without state file, after a
``forget-hints`` while the project still runs) is taken then.

A report holds hashes of questions and numbers, never a text, and what a host is given names
nothing else.  A host is believed about its own projects: one that lied would give hints, and
what they cost, to the projects its students run on other hosts; it would learn nothing.
This module imports nothing of ``SRE``.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import time

import aiohttp

from . import hintstore as HS
from .hintstore import HintStore, ProjectHints, needed, report_rows
from .hostanswers import read_json, read_text, ACK_LIMIT
from ..identity import HINTS_RLN, HINTS_GIVEN, HINTS_ADDED, HINTS_SKIPPED

log = logging.getLogger('sreweb.portal.hints')

TICK = 2.0                  # seconds between two rounds (a poke starts one at once)
REPORT_TIMEOUT = 10.0       # ``GET /v1/hints`` of a host
GIVE_TIMEOUT = 90.0         # ``POST /v1/hints``: the agent runs sre, 60 s at most
GIVE_AT_ONCE = 8            # projects given hints at the same time
RETRY_AFTER = 30.0          # before a project whose host did not take its hints is tried again
#: The times a running project was last seen with its hints change at every round: they are
#: written at most this often (a new level is written at once).
SAVE_INTERVAL = 60.0


class HintTransfer:
    """The rounds: the reports of the hosts read, what they tell remembered, each project given
    what it lacks.  *pool*: the pool of hosts (their statuses, the session and the headers of a
    call to an agent); *store*: what is remembered; *enabled*: ``[hints] transfer`` (false:
    nothing is asked, remembered nor given); *clock* dates what is remembered (``time.time``),
    *monotonic* the retries and the writes."""

    def __init__(self, pool, store: HintStore | None = None, *, enabled: bool = True, clock=time.time,
                 monotonic=time.monotonic):
        self.pool = pool
        self.store = store if store is not None else HintStore()
        self.enabled = enabled
        self.clock = clock
        self.monotonic = monotonic
        self.given = 0                          # the levels the projects were given since the start
        self._reports: dict = {}                # host -> its last report (a list of ProjectHints)
        self._report_serial: dict = {}          # host -> the serial of that report
        self._asked_status: dict = {}           # host -> its status (the object) when that report was asked
        self._delivered: dict = {}              # (host, rln) -> the revision the project was last given
        self._retry_at: dict = {}               # (host, rln) -> not before (monotonic)
        self._in_flight: dict = {}              # (host, rln) -> the task that gives
        self._warned: dict = {}                 # a host, or (host, rln) -> the last warning about it
        self.trimmed: dict = {}                 # host -> the levels it told forgotten to keep it within its bounds
        self.cut: set = set()                   # the hosts whose last report held more than is read of one
        self._saving = asyncio.Lock()           # one write of the files at a time
        self._saves: set = set()                # the writes that are not over
        self._poked: set = set()
        self._wake = asyncio.Event()
        self._gate = asyncio.Semaphore(GIVE_AT_ONCE)
        self._saved_at = monotonic()
        self._task: asyncio.Task | None = None

    # -- from the routes ------------------------------------------------------------------------------

    def poke(self, host: str):
        """The hints of the projects of *host* have just changed, or it has a project more (a
        hint taken on a page, a project created): its report is read now, not at its next status."""
        self._poked.add(host)
        self._wake.set()

    async def forget(self, *, logins=(), labs=()) -> int:
        """``sre-web-tool forget-hints``: how many levels are forgotten, once they are out of
        the files.  What a project that still runs holds is learnt again at the next round, as
        taken then."""
        forgotten = self.store.forget(logins=logins, labs=labs)
        await self._save()
        self._wake.set()
        return forgotten

    def status(self) -> dict:
        """What ``sre-web-tool status`` tells of the hints (the key ``hints`` of the pool status)."""
        students, levels = self.store.counts()
        return {HS.STATUS_TRANSFER: self.enabled, HS.STATUS_STUDENTS: students, HS.STATUS_LEVELS: levels,
                HS.STATUS_GIVEN: self.given, HS.STATUS_DIRECTORY: self.store.directory, HS.STATUS_KEEP: self.store.keep,
                HS.STATUS_ERROR: self.store.state_error,
                HS.STATUS_SILENT: sorted(name for name, status in self.pool.status.items()
                                         if status.reachable and status.hints_serial is None),
                HS.STATUS_TRIMMED: dict(sorted(self.trimmed.items())), HS.STATUS_CUT: sorted(self.cut)}

    # -- the files --------------------------------------------------------------------------------------

    async def _save(self, *, times: bool = False) -> bool:
        """Write the files of the store without holding the loop (``HintStore.write``, its
        second step in a thread); false when a file could not be written.  One write at a time:
        a second one waits, then writes what changed meanwhile.  The write is a task of its
        own, which goes to its end when who waits for it is cancelled (a round, when the portal
        stops): no other write starts while its thread still runs, and what it could not write
        is always noted."""
        task = asyncio.ensure_future(self._write(times))
        self._saves.add(task)
        task.add_done_callback(self._saves.discard)
        return await asyncio.shield(task)

    async def _write(self, times: bool) -> bool:
        async with self._saving:
            states = self.store.pending(times=times)
            if not states:
                return True
            try:
                result = await asyncio.to_thread(self.store.write_files, states)
            except Exception as e:                      # (write_files tells an OSError itself)
                result = set(), {}, f"{type(e).__name__}: {e}"
            return self.store.written(states, result)

    # -- a round ----------------------------------------------------------------------------------------

    def _able(self, name: str) -> bool:
        """Whether the agent of *name* answers and knows the hints of its projects."""
        status = self.pool.status.get(name)
        return status is not None and status.reachable and status.hints_serial is not None

    def _to_ask(self, name: str) -> bool:
        """Poked, or a status polled since the last report tells another serial than that report.
        The status held when the report was asked is older than it and says nothing of it: it is
        known by the object (the pool puts a new one at each poll), not by its serial, which is
        told again once a project started since is closed."""
        status = self.pool.status[name]
        return name in self._poked or (status is not self._asked_status.get(name)
                                       and status.hints_serial != self._report_serial.get(name))

    async def tick(self):
        if not self.enabled:
            return
        for name in [name for name in self._reports if name not in self.pool.hosts]:
            self._forget_host(name)
        able = sorted(name for name in self.pool.hosts if self._able(name))
        asked = [name for name in able if self._to_ask(name)]
        self._poked.clear()
        if asked:
            await asyncio.gather(*(self._ask(name) for name in asked))
        now = self.clock()
        rows = [(name, row) for name in able for row in self._reports.get(name, ())]
        for _, row in rows:
            self.store.record(row, now)
        self.store.prune(now, running={row.origin for _, row in rows})
        for name, levels in self.store.trim([row for _, row in rows],
                                            hosts={name for name in able if name in self._reports}).items():
            if name not in self.trimmed:
                log.warning("hints: %s told more than is remembered of one host (%d levels, %d students, %d levels "
                            "of one student): of what it told, the levels seen longest ago are forgotten",
                            name, self.store.max_levels, self.store.max_students, HS.MAX_STUDENT_LEVELS)
            self.trimmed[name] = self.trimmed.get(name, 0) + levels
        running = {(name, row.rln) for name, report in self._reports.items() for row in report}
        for known in (self._delivered, self._retry_at, self._warned):
            for key in [key for key in known if isinstance(key, tuple) and key not in running]:
                del known[key]
        for name, row in rows:
            self._plan(name, row)
        times = self.monotonic() - self._saved_at >= SAVE_INTERVAL
        if await self._save(times=times) and times:
            self._saved_at = self.monotonic()

    def _forget_host(self, name: str):
        for known in (self._reports, self._report_serial, self._asked_status, self._warned, self.trimmed):
            known.pop(name, None)
        self.cut.discard(name)

    async def _ask(self, name: str):
        """Read the report of *name*; on any failure the one of before is kept, and the host is
        asked again at the next round."""
        host = self.pool.hosts.get(name)
        if host is None:
            return
        status = self.pool.status[name]
        try:
            async with self.pool.session.get(f"{host.url}/v1/hints", headers=self.pool.headers(host),
                                             timeout=aiohttp.ClientTimeout(total=REPORT_TIMEOUT)) as resp:
                if resp.status != 200:
                    return self._warn(name, f"GET /v1/hints answered {resp.status}")
                found = report_rows(name, await self.pool.read_answer(resp))
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError, RecursionError) as e:
            return self._warn(name, f"GET /v1/hints failed: {e or type(e).__name__}")
        if found is None:
            return self._warn(name, "GET /v1/hints: not a report")
        self._warned.pop(name, None)
        if found.cut and name not in self.cut:
            log.warning("hints: %s: its report holds more than is read of one (%d projects, %d levels of hints, %d "
                        "of one student): the rest is left out", name, HS.MAX_PROJECTS, HS.MAX_REPORT_LEVELS,
                        HS.MAX_STUDENT_LEVELS)
        (self.cut.add if found.cut else self.cut.discard)(name)
        idle = {row.rln for row in self._reports.get(name, ()) if row.idle}
        self._report_serial[name], self._reports[name] = found.serial, found.rows
        self._asked_status[name] = status
        for row in self._reports[name]:
            if row.rln in idle and not row.idle:
                # used again: its hints are seen again, and a project that was refused them
                # while it was idle (too old for the period of its lab) may take them now
                self.store.renew(row.login, row.lab)

    def _warn(self, key, message: str):
        """One warning per host or project and message."""
        if self._warned.get(key) != message:
            self._warned[key] = message
            log.warning("hints: %s: %s", key if isinstance(key, str) else f"{key[1]} ({key[0]})", message)

    def _plan(self, name: str, row: ProjectHints):
        """Give the project what the others hold, once per change of it: a project that lacks
        nothing is asked nothing, a call that failed is tried again later."""
        key = (name, row.rln)
        if key in self._in_flight:
            return
        revision = self.store.revision(row.login, row.lab)
        if self._delivered.get(key) == revision:
            return
        given = self.store.given_to(row)
        if not needed(row, given):
            self._delivered[key] = revision
            return
        if self._retry_at.get(key, -math.inf) > self.monotonic():
            return
        self._in_flight[key] = asyncio.ensure_future(self._give(name, row, given, revision))

    async def _give(self, name: str, row: ProjectHints, given: list, revision: int):
        key = (name, row.rln)
        try:
            async with self._gate:
                added = await self._post(name, row.rln, given)
        except Exception:
            log.exception("hints: giving %s (%s) its hints failed", row.rln, name)
            added = None
        finally:
            self._in_flight.pop(key, None)
        if added is None:
            self._retry_at[key] = self.monotonic() + RETRY_AFTER
            return
        self._warned.pop(key, None)
        self._retry_at.pop(key, None)
        self._delivered[key] = revision
        if added:
            self.given += added
            log.info("hints: %s (%s) was given %d level(s) its student took in another project of %s",
                     row.rln, name, added, row.lab)
            self.poke(name)         # its report changed: read now, so that the other projects are settled

    async def _post(self, name: str, rln: str, given: list) -> int | None:
        """Give the project its hints: how many levels its log gained (0 for a project its host
        gives nothing to), ``None`` when the host did not take them."""
        host = self.pool.hosts.get(name)
        if host is None:
            return None
        key = (name, rln)
        try:
            async with self.pool.session.post(f"{host.url}/v1/hints", headers=self.pool.headers(host),
                                              json={HINTS_RLN: rln, HINTS_GIVEN: given},
                                              timeout=aiohttp.ClientTimeout(total=GIVE_TIMEOUT)) as resp:
                if resp.status != 200:
                    return self._warn(key, f"POST /v1/hints answered {resp.status}: {await read_text(resp, 200)}")
                said = await read_json(resp, ACK_LIMIT)
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError, RecursionError) as e:
            return self._warn(key, f"POST /v1/hints failed: {e or type(e).__name__}")
        if isinstance(said, dict) and isinstance(said.get(HINTS_SKIPPED), str):
            return 0
        added = said.get(HINTS_ADDED) if isinstance(said, dict) else None
        if isinstance(added, bool) or not isinstance(added, int) or added < 0:
            return self._warn(key, "POST /v1/hints: not an answer")
        return added

    async def settled(self, timeout: float = 10.0):
        """Wait until no project is being given hints (the tests)."""
        async with asyncio.timeout(timeout):
            while self._in_flight:
                # (wait(), not gather(): it gives the loop its turn even when every call has ended)
                await asyncio.wait(list(self._in_flight.values()))

    # -- the loop ---------------------------------------------------------------------------------------

    async def _loop(self):
        while True:
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._wake.wait(), TICK)
            self._wake.clear()
            try:
                await self.tick()
            except Exception:
                log.exception("hints tick failed")

    def start_loop(self):
        if self.enabled and self._task is None:
            self._task = asyncio.ensure_future(self._loop())

    async def stop_loop(self):
        """The loop and the calls in flight are stopped (a project that was not given its hints
        is given them by the next portal), the times written: after a write that was going on,
        which is not stopped half way."""
        tasks = [task for task in (self._task, *self._in_flight.values()) if task is not None]
        self._task = None
        for task in tasks:
            task.cancel()
        for task in tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        self._in_flight.clear()
        if self.enabled:
            await self._save(times=True)
