"""The one place of the agent that spawns ``sre``.

A web user is served exactly like a student of the Qt GUI, whose ``sre-wrapper`` runs
``sudo sre --user ...``: the agent is root and runs ``<sre_exe> --user <cmd...>`` with the
environment sudo would have left (``LOGNAME=root``, ``SUDO_USER=<login>``,
``USER_USERNAME=<login>``) and **without** ``SUDO_COMMAND``, so that ``sre`` neither looks for
the wrapper among its ancestors nor trusts anything else (this is what the Docker lifecycle tests
do with ``_sre_user()``).  ``sre`` then applies the user-mode restrictions itself and takes the
owner of a new project from ``SUDO_USER``.  A privileged call (``privileged=True``: no ``--user``,
``LOGNAME=<login>``) is reserved to the instructor role.

The stderr of ``sre start`` / ``sre restore`` carries one JSON object per line
(``SRE/progress.py``: ``pull`` / ``deploy`` progress, ``flavor_form`` / ``flavor_error``, and the
final ``project created`` event with the running lab name) between plain error lines:
:meth:`SreRunner.stream` yields them as dicts, a plain line becoming
``{"phase": "message", "line": ...}``.
"""
import asyncio
import contextlib
import json
import os
import resource
import signal
import time
from dataclasses import dataclass, field
from typing import AsyncIterator, Awaitable, Callable

from .. import config as _config

#: Exit codes of ``sre start`` (params.exit_code_flavor_form_needed / _not_allowed).
EXIT_FLAVOR_FORM_NEEDED = 3
EXIT_FLAVOR_NOT_ALLOWED = 4
#: ... and of ``sre start`` / ``sre restore`` when the host has no room for the project
#: (params.exit_code_host_full): nothing was started, and the same start may succeed later.
EXIT_HOST_FULL = 5

#: How the agent names itself to ``sre`` (params.sre_origin_env_variable / params.origin_web;
#: copied because the portal imports this module and must not import ``SRE``; the test of
#: ``build_env`` compares them): the origin file of a project it starts says "web".
ORIGIN_ENV_VARIABLE = 'SRE_ORIGIN'
ORIGIN_WEB = 'web'
#: What tells ``sre start`` that it makes the project of an exam of the web site
#: (params.sre_exam_start_env_variable / params.sre_exam_start_env_value, copied for the same
#: reason): the start is a privileged call made for the student, and the script a lab names
#: to adjust its parameters is told of an exam and of a start that is no instructor's.
EXAM_START_ENV_VARIABLE = 'SRE_EXAM_START'
EXAM_START = '1'

PHASE_MESSAGE = 'message'       # a plain stderr line
PHASE_PROJECT = 'project'       # {"phase": "project", "status": "created", "running_lab_name": ...}
PHASE_NETWORK = 'network'       # {"phase": "network", "status": "cables_as_hubs", "networks": [...], "reason": ...}
PHASE_FLAVOR_FORM = 'flavor_form'
PHASE_FLAVOR_ERROR = 'flavor_error'
PHASE_PRELOAD = 'preload'       # ``sre preload-images --progress``: status start / pull / error

#: The ``state`` of the ``preload`` object of ``GET /v1/status`` (``agent/preload.py``), read by the
#: portal too: ``pending`` asks the portal for a turn, which it gives to a few hosts at a time.
PRELOAD_IDLE = 'idle'           # nothing asked
PRELOAD_PENDING = 'pending'     # asked (the start of the agent, sre-web-tool preload): waits for its turn
PRELOAD_RUNNING = 'running'     # `sre preload-images` is pulling
PRELOAD_DONE = 'done'
PRELOAD_FAILED = 'failed'       # an image could not be pulled, or the command failed
PRELOAD_STATES = (PRELOAD_IDLE, PRELOAD_PENDING, PRELOAD_RUNNING, PRELOAD_DONE, PRELOAD_FAILED)

#: The ``state`` of the ``prune`` object of ``GET /v1/status`` (``agent/preload.py``), read by the
#: portal too: the removal of the images no lab uses, asked by ``POST /v1/preload/prune``.
PRUNE_IDLE = 'idle'             # none asked since the agent started
PRUNE_RUNNING = 'running'       # `sre preload-images --prune-only` is removing
PRUNE_DONE = 'done'
PRUNE_FAILED = 'failed'         # a store could not be listed, a lab file could not be read, or the command failed
PRUNE_STATES = (PRUNE_IDLE, PRUNE_RUNNING, PRUNE_DONE, PRUNE_FAILED)

#: The key of the README of a directory entry of ``GET /v1/labs`` (and of the top directory, an
#: entry without name), read by the portal too: ``{language: html}``, ``""`` being the language of
#: ``README.md``, rendered by the agent from the markdown ``sre list --with-readmes`` gives.
LAB_README_KEY = 'readme_html'

#: The ``status`` of the final ``{"phase": "result"}`` line of the creation stream of the agent
#: (``POST /v1/projects``), read by the portal too: after a form or a refused flavor no project
#: exists, and the start slot of the user is given back.
RESULT_CREATED = 'created'
RESULT_FLAVOR_FORM = 'flavor_form'
RESULT_FLAVOR_ERROR = 'flavor_error'
RESULT_ERROR = 'error'
#: The host had no room for the project: no project exists, the start slot of the user is given
#: back, and the line carries ``retry_after``, the seconds after which the page tries again.
RESULT_FULL = 'full'
FULL_RETRY_AFTER = 30

#: Commands sharing the "start", the "eval" and the "report" concurrency limits.
START_LIKE = frozenset({'start', 'restore'})
EVAL_LIKE = frozenset({'eval', 'state'})
REPORT_LIKE = frozenset({'report'})

STREAM_LINE_LIMIT = 1 << 22     # a flavor form (JSON on one stderr line) can be long


class CommandError(Exception):
    """``sre`` exited with an error (or could not be run)."""

    def __init__(self, rc: int, message: str, stderr: str = ''):
        super().__init__(message or f"sre exited with status {rc}")
        self.rc = rc
        self.message = message
        self.stderr = stderr


class CommandTimeout(CommandError):
    def __init__(self, timeout: float):
        super().__init__(-1, f"sre did not finish within {timeout:g} s")
        self.timeout = timeout


class FlavorFormNeeded(Exception):
    """``sre start`` wants the Flavor form filled (exit 3): re-run with ``--flavor-json``."""

    def __init__(self, form, form_size=None):
        super().__init__("flavor form needed")
        self.form = form
        self.form_size = form_size


class HostFull(Exception):
    """``sre start`` / ``sre restore`` found no room for the project on this host (exit 5):
    the message of `sre`, which says nothing of what is full to a student."""

    def __init__(self, message):
        super().__init__(str(message))
        self.message = message


class FlavorError(Exception):
    """``sre start`` refused the flavor (exit 4): the message of ``Flavor.allowed_by_user()``."""

    def __init__(self, message):
        super().__init__(str(message))
        self.message = message


@dataclass
class RunResult:
    rc: int
    stdout: bytes
    stderr: str
    events: list = field(default_factory=list)   # the JSON lines of stderr

    @property
    def message(self) -> str:
        """The last plain (non-JSON) line of stderr: what ``sre`` said when it failed."""
        return last_message(self.stderr)


def build_env(user: str, *, privileged: bool = False, lang: str | None = None, term: str | None = None,
              path: str = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin') -> dict:
    """The environment of a ``sre`` process run for *user*: built from scratch, never from the
    agent's own environment (no ``SUDO_COMMAND``, no ``SUDO_UID``).  It names the agent as the
    caller (``ORIGIN_ENV_VARIABLE``): the project a ``start`` creates is a web one in its origin
    file, what ``sre status`` shows."""
    env = {'PATH': path, 'HOME': '/root', 'USER': 'root', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
           ORIGIN_ENV_VARIABLE: ORIGIN_WEB}
    if privileged:
        env['LOGNAME'] = user
    else:
        env.update(LOGNAME='root', SUDO_USER=user, USER_USERNAME=user)
    if lang:
        env['LANGUAGE'] = lang
    if term:
        env['TERM'] = term
    return env


def build_argv(sre_exe: str, args, *, privileged: bool = False) -> list:
    return [sre_exe] + ([] if privileged else ['--user']) + [str(a) for a in args]


def sre_args(command: str, *positionals, options=()) -> list:
    """The arguments of one ``sre`` command: the options, then ``--`` and the positional values
    (a lab, a running lab name, a device, a state), so that a value starting with a dash can
    never be read as an option; every value is validated upstream, this is belt and braces."""
    args = [command, *(str(o) for o in options)]
    if positionals:
        args.append('--')
        args.extend(str(p) for p in positionals)
    return args


def parse_stderr_line(line: str) -> dict:
    """A stderr line of ``sre``: the JSON event it holds, else a ``message`` event."""
    text = line.rstrip('\r\n')
    if text.startswith('{'):
        try:
            obj = json.loads(text)
        except ValueError:
            obj = None
        if isinstance(obj, dict) and 'phase' in obj:
            return obj
    return {'phase': PHASE_MESSAGE, 'line': text}


def last_message(stderr: str) -> str:
    """The last plain line of a stderr text (the JSON events skipped)."""
    message = ''
    for line in stderr.splitlines():
        event = parse_stderr_line(line)
        if event['phase'] == PHASE_MESSAGE and event['line'].strip():
            message = event['line'].strip()
    return message


class StreamingRun:
    """A running ``sre`` whose stderr events are consumed one by one (``start``, ``restore``).

    ``async for event in run.events(): ...`` ends when the process has exited; ``rc``,
    ``stdout`` and ``received`` (every event) are then set.  :meth:`result` turns the flavor exit codes into
    :class:`FlavorFormNeeded` / :class:`FlavorError` and any other failure into
    :class:`CommandError`."""

    def __init__(self, proc: asyncio.subprocess.Process, timeout: float | None, on_done: Callable):
        self._proc = proc
        self._timeout = timeout
        self._on_done = on_done
        self.rc: int | None = None
        self.stdout: bytes = b''
        self.received: list = []
        self._stderr_lines: list = []

    @property
    def pid(self) -> int:
        return self._proc.pid

    async def cancel(self, grace: float = 30.0):
        """Stop the command (:func:`cancel_process`): :meth:`events` then ends by itself at the
        end of stderr, with a negative ``rc``.  Cancelling the task that consumes the events
        would free the limits but leave the process running."""
        await cancel_process(self._proc, grace=grace)

    async def events(self) -> AsyncIterator[dict]:
        stdout_task = asyncio.ensure_future(self._proc.stdout.read())
        try:
            async with asyncio.timeout(self._timeout):
                while True:
                    line = await self._proc.stderr.readline()
                    if not line:
                        break
                    text = line.decode('utf-8', 'replace')
                    self._stderr_lines.append(text)
                    event = parse_stderr_line(text)
                    self.received.append(event)
                    yield event
                self.stdout = await stdout_task
                self.rc = await self._proc.wait()
        except TimeoutError:
            await cancel_process(self._proc)
            stdout_task.cancel()
            raise CommandTimeout(self._timeout or 0)
        finally:
            if not stdout_task.done():
                stdout_task.cancel()
            self._on_done()

    @property
    def stderr(self) -> str:
        return ''.join(self._stderr_lines)

    def result(self) -> RunResult:
        if self.rc is None:
            raise RuntimeError("the events have not been consumed")
        if self.rc == EXIT_FLAVOR_FORM_NEEDED:
            form_event = next((e for e in self.received if e.get('phase') == PHASE_FLAVOR_FORM), {})
            raise FlavorFormNeeded(form_event.get('form', ''), form_event.get('form_size'))
        if self.rc == EXIT_FLAVOR_NOT_ALLOWED:
            error_event = next((e for e in self.received if e.get('phase') == PHASE_FLAVOR_ERROR), {})
            raise FlavorError(error_event.get('message', last_message(self.stderr)))
        if self.rc == EXIT_HOST_FULL:
            raise HostFull(last_message(self.stderr) or "sre: this host has no room for this lab at the moment")
        if self.rc != 0:
            raise CommandError(self.rc, last_message(self.stderr), self.stderr)
        return RunResult(self.rc, self.stdout, self.stderr, self.received)

    def created_running_lab_name(self) -> str | None:
        for event in self.received:
            if event.get('phase') == PHASE_PROJECT and event.get('status') == 'created':
                return event.get('running_lab_name')
        return None


async def cancel_process(proc: asyncio.subprocess.Process, *, grace: float = 30.0):
    """Stop a ``sre`` process: SIGINT first (``sre start`` then rolls the project back), SIGTERM,
    and SIGKILL on the whole process group as a last resort."""
    for sig in (signal.SIGINT, signal.SIGTERM):
        if proc.returncode is not None:
            return
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            return
        try:
            await asyncio.wait_for(proc.wait(), grace)
            return
        except TimeoutError:
            pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    await proc.wait()


class SreRunner:
    def __init__(self, sre_exe: str, *, timeouts: dict | None = None, max_concurrent_starts: int = 2,
                 max_concurrent_evals: int = 2, max_concurrent_reports: int = 1, extra_env: dict | None = None):
        self.sre_exe = sre_exe
        #: Variables added to the environment of every sre process (tests point a fake sre at a
        #: temporary SRE_PUB_DIR this way); never used in production.
        self.extra_env = dict(extra_env or {})
        self.timeouts = dict(_config.DEFAULT_TIMEOUTS)
        self.timeouts.update(timeouts or {})
        self._start_sem = asyncio.Semaphore(max_concurrent_starts)
        self._eval_sem = asyncio.Semaphore(max_concurrent_evals)
        #: One report (the sheet / outline of the Archives page: minutes of PDF rendering) at a
        #: time on a host, which is a student's workstation.
        self._report_sem = asyncio.Semaphore(max_concurrent_reports)
        self._user_start_locks: dict[str, asyncio.Lock] = {}
        #: The sre commands running (counted from their limits acquired to their release): what
        #: a stop or a restart of the agent waits for (:meth:`wait_idle`).
        self.in_flight = 0

    # -- limits ---------------------------------------------------------------------------------

    def _timeout(self, args, timeout) -> float | None:
        if timeout is not None:
            return timeout or None
        return self.timeouts.get(str(args[0]) if args else '', None)

    async def _acquire(self, user: str, args) -> list:
        """The semaphores / locks a command holds; released in order by :meth:`_release`."""
        held = []
        command = str(args[0]) if args else ''
        if command in START_LIKE:
            lock = self._user_start_locks.setdefault(user, asyncio.Lock())
            await lock.acquire()
            held.append(lock)
            await self._start_sem.acquire()
            held.append(self._start_sem)
        elif command in EVAL_LIKE:
            await self._eval_sem.acquire()
            held.append(self._eval_sem)
        elif command in REPORT_LIKE:
            await self._report_sem.acquire()
            held.append(self._report_sem)
        self.in_flight += 1
        return held

    def _release(self, held: list):
        self.in_flight -= 1
        for item in reversed(held):
            item.release()

    async def wait_idle(self, timeout: float) -> int:
        """Wait until no sre command runs, at most *timeout* seconds; the number still running."""
        deadline = time.monotonic() + timeout
        while self.in_flight > 0:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            await asyncio.sleep(min(0.5, left))
        return self.in_flight

    # -- spawning -------------------------------------------------------------------------------

    async def _spawn(self, user: str, args, *, privileged: bool, stdin, lang=None, env=None,
                     stdout=asyncio.subprocess.PIPE):
        """*env*: variables added for this call (``start``: the X cookie and display number of
        the virtual desktop of the project); the agent's ``extra_env`` comes last.  *stdin* and
        *stdout* may be descriptors, handed to the process as they are (a pipe to another one)."""
        argv = build_argv(self.sre_exe, args, privileged=privileged)
        environment = build_env(user, privileged=privileged, lang=lang)
        environment.update(env or {})
        environment.update(self.extra_env)
        env = environment
        return await asyncio.create_subprocess_exec(
            *argv, env=env,
            stdin=stdin, stdout=stdout, stderr=asyncio.subprocess.PIPE,
            start_new_session=True, close_fds=True, limit=STREAM_LINE_LIMIT)

    async def start_follower(self, user: str, args) -> asyncio.subprocess.Process:
        """A privileged ``sre`` command that goes on until its standard input is closed
        (``sre links --follow``), its output read by the caller.  It changes nothing: it holds
        no limit, and is not among the commands a stop of the agent waits for (``in_flight``)."""
        return await asyncio.create_subprocess_exec(
            *build_argv(self.sre_exe, args, privileged=True),
            env={**build_env(user, privileged=True), **self.extra_env},
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True, close_fds=True, limit=STREAM_LINE_LIMIT)

    async def run(self, user: str, args, *, privileged: bool = False, stdin: bytes | None = None,
                  timeout: float | None = None, lang: str | None = None, env: dict | None = None) -> RunResult:
        """Run ``sre`` to completion: ``list``, ``eval``, ``state``, ``stop``.  Raises
        :class:`CommandError` on a non-zero exit, :class:`CommandTimeout` after *timeout*
        (default: the timeout of the command)."""
        held = await self._acquire(user, args)
        try:
            proc = await self._spawn(user, args, privileged=privileged,
                                     stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
                                     lang=lang, env=env)
            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(stdin), self._timeout(args, timeout))
            except TimeoutError:
                await cancel_process(proc)
                raise CommandTimeout(self._timeout(args, timeout) or 0)
        finally:
            self._release(held)
        text = stderr.decode('utf-8', 'replace')
        events = [parse_stderr_line(line) for line in text.splitlines()]
        if proc.returncode != 0:
            raise CommandError(proc.returncode, last_message(text), text)
        return RunResult(proc.returncode, stdout, text, events)

    async def stream(self, user: str, args, *, privileged: bool = False,
                     stdin: bytes | Callable[[], Awaitable[int]] | None = None,
                     timeout: float | None = None, lang: str | None = None, env: dict | None = None) -> StreamingRun:
        """Start ``sre`` and give its stderr events as they come (``start``, ``restore``: the
        progress of the pulls and deploys, the flavor form, the ``project created`` event).
        *stdin* (``restore -``): bytes, written then closed, or a coroutine function giving the
        descriptor the process reads (a pipe fed by another process), called once the limits of
        the command are held (a restore waiting for its turn holds nothing open) and closed here."""
        held = await self._acquire(user, args)
        try:
            if callable(stdin):
                source = await stdin()
                try:
                    proc = await self._spawn(user, args, privileged=privileged, stdin=source, lang=lang, env=env)
                finally:
                    os.close(source)
                stdin = None
            else:
                proc = await self._spawn(
                    user, args, privileged=privileged, lang=lang, env=env,
                    stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL)
        except BaseException:
            self._release(held)
            raise
        if stdin is not None:
            asyncio.ensure_future(_feed_stdin(proc, stdin))
        return StreamingRun(proc, self._timeout(args, timeout), lambda: self._release(held))

    async def pipe_stdout(self, user: str, args, stdout: int, *, privileged: bool = False,
                          timeout: float | None = None, lang: str | None = None,
                          file_size_limit: int | None = None) -> RunResult:
        """Run ``sre`` to completion with its stdout on the descriptor *stdout* (``save``: a pipe
        to the process that stores the save; the caller closes its own copy).  *file_size_limit*:
        the largest file the command may write, in bytes (the archive ``sre save`` builds before
        streaming it: a machine holding a huge file must not fill the disk of the host).  The
        command is stopped when the caller is cancelled."""
        held = await self._acquire(user, args)
        try:
            proc = await self._spawn(user, args, privileged=privileged, stdin=asyncio.subprocess.DEVNULL,
                                     stdout=stdout, lang=lang)
            if file_size_limit:
                limit_file_size(proc.pid, file_size_limit)
            try:
                _, stderr = await asyncio.wait_for(proc.communicate(), self._timeout(args, timeout))
            except TimeoutError:
                await cancel_process(proc)
                raise CommandTimeout(self._timeout(args, timeout) or 0)
            except BaseException:
                await asyncio.shield(cancel_process(proc, grace=5.0))
                raise
        finally:
            self._release(held)
        text = stderr.decode('utf-8', 'replace')
        if proc.returncode != 0:
            raise CommandError(proc.returncode, last_message(text), text)
        return RunResult(proc.returncode, b'', text, [parse_stderr_line(line) for line in text.splitlines()])

    async def stream_stdout(self, user: str, args, *, privileged: bool = False, timeout: float | None = None,
                            chunk_size: int = 1 << 16) -> AsyncIterator[bytes]:
        """The stdout of ``sre`` chunk by chunk (``export``); :class:`CommandError`
        at the end when it failed."""
        held = await self._acquire(user, args)
        try:
            proc = await self._spawn(user, args, privileged=privileged, stdin=asyncio.subprocess.DEVNULL)
            stderr_task = asyncio.ensure_future(proc.stderr.read())
            try:
                async with asyncio.timeout(self._timeout(args, timeout)):
                    while True:
                        chunk = await proc.stdout.read(chunk_size)
                        if not chunk:
                            break
                        yield chunk
                    rc = await proc.wait()
                    stderr = (await stderr_task).decode('utf-8', 'replace')
            except TimeoutError:
                await cancel_process(proc)
                stderr_task.cancel()
                raise CommandTimeout(self._timeout(args, timeout) or 0)
            if rc != 0:
                raise CommandError(rc, last_message(stderr), stderr)
        finally:
            self._release(held)


def limit_file_size(pid: int, limit: int):
    """Cap the size of the files the process *pid* writes (``RLIMIT_FSIZE``: a write beyond it
    fails, Python ignoring the signal).  Where the platform cannot (no ``prlimit``: not Linux),
    or the process is already gone, nothing is done."""
    prlimit = getattr(resource, 'prlimit', None)
    if prlimit is None:
        return
    with contextlib.suppress(OSError, ValueError):
        prlimit(pid, resource.RLIMIT_FSIZE, (limit, limit))


async def _feed_stdin(proc: asyncio.subprocess.Process, data: bytes):
    try:
        proc.stdin.write(data)
        await proc.stdin.drain()
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
