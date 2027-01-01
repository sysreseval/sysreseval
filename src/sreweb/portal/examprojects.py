"""The agents' side of the exams: the exam object of every exam project kept in step with the
portal (``PUT /v1/projects/{rln}/exam`` when a student's clock starts or an instructor adjusts
them, ``DELETE …/exam`` when a project is no longer an exam one), the exam projects closed on
request, and their rows for the members table of the Exams page.  The calls to the agents
carry the identity of the instructor who created the exam (the agent wants an instructor).

No agent holds the portal: each call is a task with a time limit, a host takes a fixed number
of them at a time whatever the other hosts do, and neither the tick of the exams (the clocks
and the phases of every student) nor a request waits for an answer longer than ``SYNC_WAIT``."""
import asyncio
import contextlib
import functools
import logging
import time
import urllib.parse
from dataclasses import dataclass, field

from .exams import Exams, Exam, Member, exam_id_of_row, iso_utc, normal_lab
from .pool import Pool, PoolError
from .relay import Relay
from ..identity import Identity, ROLE_INSTRUCTOR, is_valid_login

log = logging.getLogger('sreweb.portal')

RECONCILE_INTERVAL = 5.0        # seconds between two passes over the exam projects
RETRY_DELAY = 15.0              # before an agent call that failed is tried again, counted from the failure
CALL_TIMEOUT = 20.0             # an exam object put or dropped (as ``examhosts.CALL_TIMEOUT``)
SYNC_WAIT = 3.0                 # how long a request waits for the agents it had told (as ``examhosts.KICK_WAIT``)
HOST_CONCURRENCY = 8            # exam objects told to one host at once
CLOSE_TIMEOUT = 900.0           # the stop of a project (the agent's own timeout is 300 s)
CLOSE_CONCURRENCY = 8           # stops in flight at once on one host (each agent evaluates first)
CLOSE_KEEP = 300.0              # seconds a finished close job stays readable on the exam's detail


class HostSlots:
    """At most *limit* calls in flight to one host, whatever the other hosts do: a host that
    does not answer holds its own slots and nobody else's."""

    def __init__(self, limit: int):
        self.limit = limit
        self._slots: dict[str, asyncio.Semaphore] = {}
        self._users: dict[str, int] = {}

    @contextlib.asynccontextmanager
    async def of(self, host: str):
        slots = self._slots.get(host)
        if slots is None:
            slots = self._slots[host] = asyncio.Semaphore(self.limit)
        self._users[host] = self._users.get(host, 0) + 1
        try:
            async with slots:
                yield
        finally:
            self._users[host] -= 1
            if not self._users[host]:       # nobody holds nor waits: forgotten until the next call
                del self._users[host]
                if self._slots.get(host) is slots:
                    del self._slots[host]


@dataclass
class CloseJob:
    """A close of exam projects running in the background (``ExamProjects.close()``): the
    request answers at once with it, the Exams page shows its progress on the detail it polls."""
    exam_id: int
    total: int
    started_at: float
    done: int = 0
    closed: int = 0
    failed: int = 0
    finished_at: float | None = None
    task: asyncio.Task | None = field(default=None, repr=False)

    @property
    def running(self) -> bool:
        return self.finished_at is None

    def to_dict(self) -> dict:
        return {'total': self.total, 'done': self.done, 'closed': self.closed, 'failed': self.failed,
                'running': self.running, 'started_at': iso_utc(self.started_at),
                'finished_at': iso_utc(self.finished_at) if self.finished_at is not None else None}


def exam_payload(exam: Exam, member: Member | None, now: float) -> dict:
    """The exam object of an exam project as the agent takes it: the times of the student's
    clock (``null`` until it started), the evaluation period, whether the terminals are
    recorded, the portal's time."""
    started = member.started_at if member is not None else None
    end = exam.end_at(member)
    return {'id': str(exam.id), 'title': exam.title,
            'started_at': iso_utc(started) if started is not None else None,
            'end_at': iso_utc(end) if end is not None else None,
            'eval_interval': int(round(exam.eval_interval)), 'record_sessions': exam.record_sessions,
            'now': iso_utc(now)}


def instructor_identity(exam: Exam) -> Identity:
    login = exam.created_by if is_valid_login(exam.created_by) else 'sre-web'
    return Identity(login=login, role=ROLE_INSTRUCTOR)


class ExamProjects:
    def __init__(self, exams: Exams, pool: Pool, relay: Relay, *, clock=time.time):
        self.exams = exams
        self.pool = pool
        self.relay = relay
        self.clock = clock
        self._last_pass = 0.0
        self._retry_at: dict[tuple, float] = {}      # (host, rln) -> not before: its agent answered an error
        self._silent: dict[str, float] = {}          # host -> not before: it did not answer
        self._syncing: dict[tuple, asyncio.Task] = {}    # (exam id, login) -> the task telling their projects
        self._tasks: set = set()                     # the releases in flight
        self._released: set = set()                  # the ids of the exams being deleted: nothing more told of them
        self._sync_slots = HostSlots(HOST_CONCURRENCY)
        self._close_slots = HostSlots(CLOSE_CONCURRENCY)
        self._warned: set = set()
        self._closing: dict[int, CloseJob] = {}      # exam id -> its close job (running, or kept CLOSE_KEEP)

    @staticmethod
    def _path(rln: str, suffix: str = '') -> str:
        return f"/projects/{urllib.parse.quote(rln, safe='')}{suffix}"

    def _warn_once(self, key, message, *args):
        if key in self._warned:
            return
        self._warned.add(key)
        log.warning(message, *args)

    async def _call(self, exam: Exam, host_name: str, rln: str, method: str, suffix: str = '', *, json=None,
                    timeout: float = CALL_TIMEOUT) -> int | None:
        """One call to the agent of *host_name* about *rln*; the status, ``None`` when the host
        is unknown or does not answer within *timeout* (logged once per project)."""
        try:
            host = self.pool.host(host_name)
        except PoolError:
            self._warn_once(('host', host_name), "exam %d: the host %s of %s is unknown", exam.id, host_name, rln)
            return None
        try:
            status, body = await self.relay.json(host, instructor_identity(exam), method, self._path(rln, suffix),
                                                 json=json, timeout=timeout)
        except PoolError as e:
            self._warn_once(('call', host_name, rln), "exam %d: %s %s on %s failed: %s", exam.id, method, suffix or rln,
                            host_name, e.message)
            return None
        self._warned.discard(('call', host_name, rln))
        if status >= 400 and status != 404:
            self._warn_once(('status', host_name, rln, status), "exam %d: %s %s of %s on %s answered %s: %s", exam.id,
                            method, suffix or '', rln, host_name, status,
                            body.get('error') if isinstance(body, dict) else body)
        return status

    # -- the exam objects of the projects -------------------------------------------------------

    @staticmethod
    def _wanted(exam: Exam, payload: dict) -> list:
        """What ``synced`` holds of an exam object once its agent took it."""
        return [payload['started_at'], payload['end_at'], payload['eval_interval'], exam.title,
                payload['record_sessions']]

    def _may_call(self, entry: dict, now: float) -> bool:
        """Whether the agent of a recorded project may be called now: not while its host is
        left alone (it did not answer), nor while the project is (its agent answered an error)."""
        host = entry.get('host')
        return self._silent.get(host, 0) <= now and self._retry_at.get((host, entry.get('rln')), 0) <= now

    def _current(self, exam: Exam) -> bool:
        """Whether the agents are still told of *exam*: it is neither deleted nor being deleted."""
        return exam.id not in self._released and self.exams.get(exam.id) is exam

    def _due(self, exam: Exam, m: Member, now: float) -> list:
        """The calls the projects of the student wait for: ``('PUT', entry)`` for a recorded
        project whose agent has not the exam object of now, ``('DELETE', orphan)`` for a
        project of a lab no longer theirs whose agent was not told yet."""
        wanted = self._wanted(exam, exam_payload(exam, m, now))
        due = [('PUT', p) for p in m.recorded() if p.get('synced') != wanted and self._may_call(p, now)]
        # an orphan told is kept: its lab put back in the exam takes this project again
        return due + [('DELETE', o) for o in m.orphans if not o.get('told') and self._may_call(o, now)]

    def _start(self, exam: Exam, m: Member, now: float | None = None) -> asyncio.Task | None:
        """The task that tells the agents of the student's projects what they wait for: the
        one running (it ends once they were told the last value), a new one, or ``None``
        when nothing is due.  Nobody has to wait for it."""
        key = (exam.id, m.login)
        task = self._syncing.get(key)
        if task is not None and not task.done():
            return task
        if not self._current(exam) or not self._due(exam, m, self.clock() if now is None else now):
            return None
        task = self._syncing[key] = asyncio.ensure_future(self._sync(exam, m))
        task.add_done_callback(functools.partial(self._synced, key))
        return task

    def _synced(self, key: tuple, task: asyncio.Task):
        if self._syncing.get(key) is task:
            del self._syncing[key]
        self._done(task)

    def _background(self, coro) -> asyncio.Task:
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        task.add_done_callback(self._done)
        return task

    def _done(self, task: asyncio.Task):
        self._tasks.discard(task)
        if not task.cancelled() and task.exception() is not None:
            log.error("exams: a call to the agents of the exam projects failed", exc_info=task.exception())

    @staticmethod
    async def _wait(tasks: list):
        """The tasks awaited ``SYNC_WAIT`` seconds at most: an agent slow to answer holds no
        request; the tasks go on."""
        tasks = [task for task in tasks if task is not None]
        if tasks:
            await asyncio.wait(tasks, timeout=SYNC_WAIT)

    async def _sync(self, exam: Exam, m: Member):
        """The agents of the student's projects told, each at the same time as the others,
        and the record written once they answered; then again, until nothing is due: what
        changed while an agent answered, or while the record was written, is told at once, so
        that an agent ends with the last value.  A call that failed is due again later
        (``_may_call``), by a task of a later pass."""
        while self._current(exam) and (due := self._due(exam, m, self.clock())):
            changed = await asyncio.gather(*(self._tell(exam, m, method, entry) for method, entry in due))
            if any(changed) and self.exams.get(exam.id) is exam:
                await self.exams._persist_member(exam, m)

    async def _tell(self, exam: Exam, m: Member, method: str, entry: dict) -> bool:
        """One call of ``_due()`` made once its host has a slot; whether the record changed.
        Whatever happens, the call is not due at once again (the loop of ``_sync`` ends)."""
        host, rln = entry.get('host', ''), entry.get('rln', '')
        try:
            async with self._sync_slots.of(host):
                if not self._current(exam) or not self._may_call(entry, self.clock()):
                    return False        # the host stopped answering while this call waited: not sent
                status, changed = await (self._put(exam, m, entry, host, rln) if method == 'PUT'
                                         else self._drop(exam, m, entry, host, rln))
        except Exception:
            log.exception("exam %d: telling the agent of %s about %s failed", exam.id, host, rln)
            status, changed = 500, False
        if status is None:              # no answer: the host left alone, with every call waiting for it
            self._silent[host] = self.clock() + RETRY_DELAY
        elif status >= 500:
            self._retry_at[(host, rln)] = self.clock() + RETRY_DELAY
        return changed

    async def _put(self, exam: Exam, m: Member, p: dict, host: str, rln: str) -> tuple:
        """The exam object of a recorded project put: every project recorded, the one of each
        lab and the extra ones alike (same clock, same end).  An extra project its agent no
        longer knows is forgotten (it was closed, or the project of its lab was started again
        after it).  ``(status, whether the record changed)``; the status 200 without a call for
        a project closed while the call waited."""
        if not any(p is q for q in m.recorded()):
            return 200, False
        payload = exam_payload(exam, m, self.clock())       # the time of the portal when the call leaves
        wanted = self._wanted(exam, payload)
        extra = any(p is e for e in m.extras)
        status = await self._call(exam, host, rln, 'PUT', '/exam', json=payload)
        if status is None or status >= 500:
            return status, False
        if status == 404 and extra:
            if not m.forget(p):
                return 500, False       # no longer an extra one: asked again later
            log.info("exam %d: the project %s of %s on %s is gone", exam.id, rln, m.login, host)
            return status, True
        if status == 404:
            self._warn_once(('404', host), "exam %d: the agent of %s knows no exam objects "
                            "(an older agent?): the project %s runs without one", exam.id, host, rln)
        p['synced'] = wanted            # an answer, whatever it is: not asked again until it changes
        return status, True

    async def _drop(self, exam: Exam, m: Member, orphan: dict, host: str, rln: str) -> tuple:
        """The agent of a project of a lab no longer the student's told to drop its exam
        object; ``(status, whether the record changed)``."""
        status = await self._call(exam, host, rln, 'DELETE', '/exam')
        if status is None or status >= 500:
            return status, False
        if any(o is orphan for o in m.orphans):     # not recorded again meanwhile
            orphan['told'] = True
        return status, True

    async def sync_member(self, exam: Exam, m: Member, now: float | None = None):
        """The agents of the student's exam projects told their exam object when it changed
        (``synced`` records what each one got), the orphans told to drop theirs: started here,
        and awaited ``SYNC_WAIT`` seconds at most."""
        await self._wait([self._start(exam, m, now)])

    async def sync_members(self, exam: Exam, members: list, now: float | None = None):
        """The same for several students of an exam, with one wait for all of them."""
        await self._wait([self._start(exam, m, now) for m in members])

    async def reconcile(self, now: float | None = None):
        """A tick hook of the registry: every ``RECONCILE_INTERVAL`` seconds, what the agents
        of every member of every exam wait for is started.  It waits for no agent: the tick
        is what starts the clocks and tells the phases of every student."""
        now = self.clock() if now is None else now
        if now - self._last_pass < RECONCILE_INTERVAL:
            return
        self._last_pass = now
        for exam in self.exams.listing():
            for m in list(exam.members.values()):
                self._start(exam, m, now)

    async def idle(self):
        """Every exam object in flight answered or given up (the portal never waits for this;
        the tests do)."""
        while True:
            tasks = [task for task in list(self._syncing.values()) + list(self._tasks) if not task.done()]
            if not tasks:
                return
            await asyncio.wait(tasks)

    async def release(self, exam: Exam):
        """An exam being deleted: its projects become normal projects (best effort, one try
        each, a host that did not answer not asked for the others).  From now on nothing is
        told of the exam any more, and the agents of a student are told to drop its object
        once what they were being told of it ended: no exam object reaches an agent after its
        removal.  Awaited ``SYNC_WAIT`` seconds at most."""
        self._released.add(exam.id)
        silent: set = set()             # the hosts that did not answer a removal
        tasks = []
        for m in list(exam.members.values()):
            calls = [(p.get('host', ''), p.get('rln', '')) for p in m.recorded()]
            calls += [(o.get('host', ''), o.get('rln', '')) for o in m.orphans if not o.get('told')]
            if calls:
                tasks.append(self._background(self._release(exam, calls, self._syncing.get((exam.id, m.login)),
                                                            silent)))
        await self._wait(tasks)

    async def _release(self, exam: Exam, calls: list, telling: asyncio.Task | None, silent: set):
        """The removals for one student, after the task that was telling their agents."""
        if telling is not None and not telling.done():
            await asyncio.wait([telling])

        async def one(host: str, rln: str):
            async with self._sync_slots.of(host):
                if host not in silent and await self._call(exam, host, rln, 'DELETE', '/exam') is None:
                    silent.add(host)

        await asyncio.gather(*(one(host, rln) for host, rln in calls))

    async def close(self, exam: Exam, logins: set) -> CloseJob:
        """The exam projects of the students given closed by a background job (the agents stop
        them, ``CLOSE_CONCURRENCY`` at a time on each host, each within ``CLOSE_TIMEOUT``; a
        project already gone counts as closed; once a host did not answer, the stops still
        waiting for it fail without being sent: their projects stay recorded for a later
        close): the job, running — a second close of the exam meanwhile gets the same one, the
        selection is not merged — or finished at once when there is nothing to close.
        ``closing_of()`` reads it afterwards.  A close ran sequentially inside the request
        before, which a reverse proxy cut long before the end of a class."""
        running = self._closing.get(exam.id)
        if running is not None and running.running:
            return running
        pending = [(login, m, p) for login in sorted(logins) if (m := exam.members.get(login)) is not None
                   for p in m.recorded()]      # every exam project: the one of each lab and the extra ones
        job = CloseJob(exam_id=exam.id, total=len(pending), started_at=self.clock())
        self._closing[exam.id] = job
        if not pending:
            job.finished_at = self.clock()
            return job
        job.task = asyncio.ensure_future(self._run_close(job, exam, pending))
        return job

    async def _run_close(self, job: CloseJob, exam: Exam, pending: list):
        touched: dict = {}
        silent: set = set()             # the hosts that did not answer a stop of this job
        try:
            await asyncio.gather(*(self._close_one(job, exam, login, m, p, touched, silent)
                                   for login, m, p in pending), return_exceptions=True)
            if self.exams.get(exam.id) is exam:     # not deleted meanwhile (DELETE /api/exams/{id}?close=1)
                for m in touched.values():
                    await self.exams._persist_member(exam, m)
        finally:
            job.finished_at = self.clock()

    async def _stop(self, exam: Exam, p: dict, silent: set | None = None) -> bool:
        """The agent of a recorded project told to stop it, once its host has a slot; whether
        the project is closed (or gone)."""
        host = p.get('host', '')
        async with self._close_slots.of(host):
            if silent is not None and host in silent:
                return False
            status = await self._call(exam, host, p.get('rln', ''), 'DELETE', timeout=CLOSE_TIMEOUT)
            if status is None and silent is not None:
                silent.add(host)        # before the slot goes to a stop that waited
        return status is not None and (status < 400 or status == 404)

    async def _close_one(self, job: CloseJob, exam: Exam, login: str, m: Member, p: dict, touched: dict,
                         silent: set):
        try:
            if await self._stop(exam, p, silent):
                job.closed += 1
                m.forget(p)
                touched[login] = m
            else:
                job.failed += 1
        finally:
            job.done += 1

    async def close_member(self, exam: Exam, m: Member):
        """The exam projects of one student closed, outside any close job: a student who sat
        down at a machine of the exam after their browser pre-started them (their clock never
        started, so no agent would reap them); a project that cannot be closed now stays
        recorded, for a later *Close projects*."""
        async def one(p: dict) -> bool:
            if not await self._stop(exam, p):
                return False
            m.forget(p)             # at once: the other stops of the student may take their time
            return True

        closed = await asyncio.gather(*(one(p) for p in m.recorded()), return_exceptions=True)
        if any(done is True for done in closed) and self.exams.get(exam.id) is exam:
            await self.exams._persist_member(exam, m)

    def closing_of(self, exam: Exam) -> CloseJob | None:
        """The close job of the exam: running, or finished less than ``CLOSE_KEEP`` seconds ago."""
        job = self._closing.get(exam.id)
        if job is None:
            return None
        if not job.running and self.clock() - job.finished_at > CLOSE_KEEP:
            del self._closing[exam.id]
            return None
        return job

    async def shutdown(self):
        """The portal stops: the running close jobs are cancelled (the stops already sent go on
        at the agents), and the exam objects in flight with them."""
        tasks = [task for task in list(self._syncing.values()) + list(self._tasks) if not task.done()]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._syncing.clear()
        self._tasks.clear()
        for job in list(self._closing.values()):
            if job.task is not None and not job.task.done():
                job.task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await job.task
            if job.finished_at is None:          # a task cancelled before its first step ran no finally
                job.finished_at = self.clock()
        self._closing.clear()

    # -- the members table ----------------------------------------------------------------------

    @staticmethod
    def is_exam_row(exam: Exam, row: dict) -> bool:
        """Whether a project row of the pool is an exam project of *exam* for its owner: of a
        lab of theirs, and recorded for them or started for this exam on a host the portal sent
        that start to (``Exams.is_exam_project``; a plain project of the lab, e.g. one started
        before the exam, is none, nor is one a host lists by itself).  On a machine
        of the exam it is the project of the Qt GUI there, which is never recorded: listed as
        before, unless it carries another exam."""
        owner = row.get('owner')
        if not isinstance(owner, str) or normal_lab(row.get('lab_name')) not in exam.lab_names(owner):
            return False
        if row.get('host') in exam.hosts:
            return exam_id_of_row(row) in ('', str(exam.id))
        return Exams.is_exam_project(exam, exam.members.get(owner), row)

    @staticmethod
    def is_untaken_row(exam: Exam, row: dict) -> bool:
        """Whether a project row of the pool that is no exam project of *exam* (``is_exam_row``)
        carries it all the same for its owner, with a lab of theirs: its host was not sent that
        start by the portal (``Exams.untaken``)."""
        owner = row.get('owner')
        if not isinstance(owner, str) or normal_lab(row.get('lab_name')) not in exam.lab_names(owner):
            return False
        return Exams.untaken(exam, exam.members.get(owner), row)

    async def rows_of(self, exam: Exam, instructor: Identity, rows: list | None = None) -> dict:
        """The running exam projects of the students, by login, from one listing of the pool
        (*rows*: that listing, when the caller already has it); and, with ``'taken': False``,
        the projects a host lists with the exam though the portal started none there: shown to
        the instructors, who close them on the Watch page, and nothing else."""
        if rows is None:
            rows = await self.pool.projects_of(instructor, all_projects=True)
        found: dict[str, list] = {}
        for row in rows:
            taken = self.is_exam_row(exam, row)
            if taken or self.is_untaken_row(exam, row):
                found.setdefault(row['owner'], []).append(
                    {'host': row.get('host'), 'rln': row.get('running_lab_name'), 'lab': normal_lab(row.get('lab_name')),
                     'started_at': row.get('started_at'), 'managed': row.get('managed'),
                     'exam': row.get('exam') if isinstance(row.get('exam'), dict) else None,
                     **({} if taken else {'taken': False})})
        return found
