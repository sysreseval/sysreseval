"""What the cables of a lab need on this host, for the portal: the network plugin of Kathara of
the Docker daemons of the kathara and kathara-kvm engines (its version, its modes), the cable
program of Podman (``SRE/engine/network_plugin.py`` decides the verdict of each).  The Network
column of the Pool page and `sre-web-tool list`.

A task of its own asks every ``CHECK_INTERVAL`` seconds, in a thread: never from the handler of
``/v1/status``, which a slow daemon must not hold beyond the 5 s the portal waits.  The daemon of
the host is asked on its socket; the daemon of the virtual machine of kathara-kvm on the socket of
its relay for who observes (``params.kvm_observe_socket``), which exists only while the machine
runs and whose connections neither start it nor keep it running.  While it does not run, the
last answer read in it is told with the time it was read (``seen_at``), as long as the image of
the machine is the one it was read in (the first word of ``kvm_dir/image/stamp``: a new image is
another plugin); that answer is kept in the state directory of the agent, so that a restart of
the agent keeps it.  The file is not a ``.json`` one: the state files of the projects are
(``SRE/agent_state.py``), and this one is no project.
"""
import asyncio
import contextlib
import json
import logging
import os
import stat
import time

from SRE import params
from SRE.engine import network_plugin

log = logging.getLogger('sreweb.agent.network')

#: Seconds between two checks: a plugin changes when an administrator installs another one.
CHECK_INTERVAL = 60.0
#: The file of the last answer of the virtual machine, in the state directory of the agent.
VM_STATE_NAME = 'kvm-network-plugin.state'
#: The time of that answer is written again at most this often while the machine answers the same.
REMEMBER_EVERY = 3600.0
_STATE_LIMIT = 64 << 10
_STAMP_LIMIT = 4096
_KEY_STAMP, _KEY_ENTRY, _KEY_SEEN_AT = 'stamp', 'entry', 'seen_at'


def image_stamp(path: str) -> str:
    """The first word of the stamp of the image of the virtual machine (the hash of what built
    it), ``''`` when there is none."""
    if not path:
        return ''
    try:
        with open(path, 'rb') as f:
            words = f.read(_STAMP_LIMIT).split()
    except OSError:
        return ''
    return words[0].decode('ascii', errors='replace') if words else ''


class NetworkCheck:
    """*engines*: those the host allows; *docker_socket*: the daemon of the host (kathara: ''
    = not asked); *kvm_socket*: the socket the virtual machine is observed on (kathara-kvm);
    *cable_program*: the cable program of Podman ('' = not looked at); *image_stamp*: the stamp
    file of the image of the virtual machine; *state_dir*: where its last answer is kept (''
    = in memory only).  An engine without a source is not told."""

    def __init__(self, engines, *, docker_socket: str = '', kvm_socket: str = '', cable_program: str = '',
                 image_stamp: str = '', state_dir: str = '', interval: float = CHECK_INTERVAL, clock=time.time):
        self.engines = tuple(engines)
        self.docker_socket = docker_socket
        self.kvm_socket = kvm_socket
        self.cable_program = cable_program
        self.image_stamp = image_stamp
        self.state_dir = state_dir
        self.interval = interval
        self.clock = clock
        self._entries: dict = {}
        self._remembered = self._read_remembered()
        self._written_at = self._remembered[_KEY_SEEN_AT] if self._remembered else None
        self._warned: dict = {}
        self._task = None

    @property
    def enabled(self) -> bool:
        return any(self._source(engine) for engine in self.engines)

    def _source(self, engine: str) -> str:
        if engine == params.container_engine_kathara:
            return self.docker_socket
        if engine == params.container_engine_kathara_kvm:
            return self.kvm_socket
        if engine == params.container_engine_podman:
            return self.cable_program
        return ''

    # -- one round ------------------------------------------------------------------------------

    def check(self) -> dict:
        """Ask every source once (blocking: run in a thread) and keep the entries."""
        entries = {}
        for engine in self.engines:
            if not self._source(engine):
                continue
            if engine == params.container_engine_kathara:
                entry = network_plugin.docker_entry(self.docker_socket)
            elif engine == params.container_engine_kathara_kvm:
                entry = self._vm_entry()
            else:
                entry = network_plugin.cable_entry(self.cable_program)
            self._warn(engine, entry)
            entries[engine] = entry
        self._entries = entries
        return entries

    def _vm_entry(self) -> dict:
        stamp = image_stamp(self.image_stamp)
        error = ''
        if os.path.exists(self.kvm_socket):
            entry = network_plugin.docker_entry(self.kvm_socket)
            if entry[params.network_check_verdict_keyword] != params.network_check_error:
                self._remember(stamp, entry)
                return entry
            # a machine that is booting (its relay listens before its daemon answers) or stopping
            error = entry.get(params.network_check_error_keyword, '')
        remembered = self._remembered
        if remembered is not None and remembered[_KEY_STAMP] == stamp:
            return {**remembered[_KEY_ENTRY], params.network_check_seen_at_keyword: remembered[_KEY_SEEN_AT]}
        unknown = network_plugin.unknown_entry()
        return {**unknown, params.network_check_error_keyword: error} if error else unknown

    def _warn(self, engine: str, entry: dict):
        """One line in the log when a daemon is not read, and when it is again."""
        error = entry.get(params.network_check_error_keyword, '') \
            if entry.get(params.network_check_verdict_keyword) == params.network_check_error else ''
        if error and self._warned.get(engine) != error:
            log.warning("the network plugin of the %s engine could not be read: %s", engine, error)
        elif not error and self._warned.get(engine):
            log.info("the network plugin of the %s engine is read again", engine)
        self._warned[engine] = error

    # -- the last answer of the virtual machine -------------------------------------------------

    def _state_path(self) -> str:
        return os.path.join(self.state_dir, VM_STATE_NAME) if self.state_dir else ''

    def _read_remembered(self) -> dict | None:
        path = self._state_path()
        if not path:
            return None
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            content = os.read(fd, _STATE_LIMIT + 1)
        except OSError:
            return None
        finally:
            os.close(fd)
        try:
            state = json.loads(content.decode('utf-8')) if len(content) <= _STATE_LIMIT else None
        except (ValueError, RecursionError):
            return None
        if not isinstance(state, dict):
            return None
        stamp, entry, seen_at = state.get(_KEY_STAMP), state.get(_KEY_ENTRY), state.get(_KEY_SEEN_AT)
        if not isinstance(stamp, str) or not isinstance(entry, dict) \
                or entry.get(params.network_check_verdict_keyword) not in params.network_check_verdicts \
                or isinstance(seen_at, bool) or not isinstance(seen_at, (int, float)):
            return None
        return {_KEY_STAMP: stamp, _KEY_ENTRY: entry, _KEY_SEEN_AT: seen_at}

    def _remember(self, stamp: str, entry: dict):
        now = self.clock()
        changed = self._remembered is None or self._remembered[_KEY_STAMP] != stamp \
            or self._remembered[_KEY_ENTRY] != entry
        self._remembered = {_KEY_STAMP: stamp, _KEY_ENTRY: dict(entry), _KEY_SEEN_AT: now}
        if changed or self._written_at is None or now - self._written_at >= REMEMBER_EVERY:
            self._write_remembered()

    def _write_remembered(self):
        path = self._state_path()
        if not path:
            return
        temporary = os.path.join(self.state_dir, f".{VM_STATE_NAME}.tmp")
        try:
            os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temporary)
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(self._remembered, f)
            os.replace(temporary, path)
        except OSError as e:
            log.warning("the last answer of the virtual machine could not be kept in %s: %s", path, e)
            return
        self._written_at = self._remembered[_KEY_SEEN_AT]

    # -- what the status tells ------------------------------------------------------------------

    def status(self) -> dict:
        """``{engine: entry}`` of the last round, in the order of the engines of the host."""
        return {engine: dict(entry) for engine, entry in self._entries.items()}

    # -- the loop -------------------------------------------------------------------------------

    async def run(self):
        while True:
            try:
                await asyncio.to_thread(self.check)
            except Exception:
                log.exception("the check of the network plugins failed")
            await asyncio.sleep(self.interval)

    def start(self):
        if self.enabled and self._task is None:
            self._task = asyncio.ensure_future(self.run())

    async def stop(self):
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
