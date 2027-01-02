"""The kathara-kvm engine: the machines of a project are Docker containers deployed by Kathara,
the Docker daemon running in a KVM virtual machine of the host.

What a host without Docker allows beside Podman, for the labs Podman cannot run: a machine
that needs the kernel (a kernel NFS server, an eBPF program) has the kernel of the virtual
machine, and a privileged machine that escapes lands there, not on the host.  ``sre`` and the
web agent stay on the host.

**The daemon.**  The host reaches it through one unix socket, ``params.kvm_docker_socket``,
which belongs to systemd (the units are written by ``scripts/kvm-setup.sh``): the first
connection starts the virtual machine, and the machine is stopped once it runs no project and
nothing has used the socket for ``params.kvm_idle_seconds``.  So the engine asks the socket
until the daemon answers (``_wait_for_the_daemon()``), and when the units refused to start
the machine it says why (``params.kvm_state_file``): KVM cannot run while a VirtualBox machine
does.  A machine that QEMU paused because the disk of the host is full still runs for that file:
the relay behind the socket says so instead (``_NO_SPACE_CODE``), to every question.

**Kathara.**  This engine is the Kathara engine with another daemon: ``_kathara()`` gives a
manager of Kathara built against that socket instead of the one of the process, and every
method of :class:`KatharaEngine` works through it.  Three things Kathara decides from the
identity of the process are decided here instead, while a call of this engine runs
(``_install_scoped_answers()``):

* *is the caller root?* Kathara refuses a privileged machine, and the machines of other users,
  to anyone else, because the root of a machine of Docker is root on the host.  Here it is
  root in the virtual machine: the answer is yes, and ``needs_root`` is False (the code of a
  lab never runs as root for this engine, as with Podman);
* *who is the caller?* Kathara labels what it makes with the user and only sees that user's
  machines.  The projects of this engine all belong to ``params.sre_user`` in the virtual
  machine, whoever the command runs as when it deploys or stops them;
* *raise and drop privileges*: Kathara raises the effective uid of the process around each of
  its calls and lowers it to the real uid afterwards, which is root while a command keeps root
  in reserve.  Nothing here needs root: both are skipped.

The answers are those of the process while a call of this engine runs in any thread (Kathara
deploys in threads of its own): the commands never run this engine and the Kathara engine at
the same time (``eval.evaluation_groups``).

**Files.**  The virtual machine sees ``params.sre_user_public_dir`` and nothing else of the
host, through a file daemon that maps its users to the subordinate ids of ``params.kvm_user``:
what the root of a machine writes in the shared directory of its project belongs to the first
of those ids on the host, as with Podman (``machine_ids()``).  A volume outside that directory
is refused for now (``add_machine()``).

**Published ports.**  The Docker of the virtual machine publishes the ports of a machine with an
outside interface in the virtual machine; a relay of the host (``kvm_relay.py ports-host``, the
unit ``sre-kvm-ports.service``, as ``params.kvm_user``) follows the machines of that daemon and
publishes the same ports on the host, writing what it serves to ``params.kvm_ports_file``.  A
start waits until it serves those of the project (``deploy()``), and a port of the host that is
taken, or below the first port an account may listen on, stops it.

**What is in the virtual machine alone** (the management sockets of the switches, the files of
the machines seen as the machines see them) is reached through a container kept there
(``_helper()``).
"""
import contextlib
import inspect
import json
import os
import socket
import stat
import tempfile
import threading
import time
from pathlib import Path

import docker.errors

from .. import params
from . import save_format, vde_console
from .base import EngineError, EngineFull, LinkReader, MachineIds, StoredImage
from .kathara_engine import KatharaEngine, named

_PING = b"GET /_ping HTTP/1.0\r\nHost: docker\r\n\r\n"
_PING_TIMEOUT = 10.0            # seconds one question to the daemon may take
_STORE_PING_TIMEOUT = 3.0       # ... when only its images are wanted: another store, or the registry, has them
_NO_SPACE_CODE = b"507"         # the status of the relay's answer while a full disk stops the machine (kvm_relay.py)
_NO_SPACE = "the virtual machine of this host is stopped: no space left on the disk of the host"
_POLL = 0.5                     # seconds between two questions while the machine starts
# first word of the state file the units of the machine write (scripts/kvm-vm.sh)
_STATE_REFUSED, _STATE_FAILED, _STATE_STOPPED = 'refused', 'failed', 'stopped'
_STATE_RUNNING = 'running'
_REASON_VIRTUALBOX, _REASON_IMAGE = 'virtualbox', 'image'
_ID_COUNT = 65536               # the users of the virtual machine (scripts/kvm-setup.sh)
_SUBUID, _SUBGID = '/etc/subuid', '/etc/subgid'
_HELPER_NAME = 'sre-kvm-helper'
_HELPER_LABELS = {'app': 'sre-kvm-helper'}
_MANAGED = 'managed'            # the mode of a network whose switch has a console
_MANAGEMENT_SOCKET = 'mgmt'     # Kathara's MANAGEMENT_SOCKET_NAME
_KATHARA_CONTAINERS = 'kathara_'
# said of a project whose virtual machine is down (a student reads it: nothing of the engine)
_MACHINES_GONE = "the machines of this project no longer run: close it and start the lab again"
_CONSOLE_PROGRAM = Path(__file__).with_name('kvm_console.py')
_CONSOLE_UNREACHED = 3          # its status when the console is not reached
_ROOM_PROGRAM = Path(__file__).with_name('kvm_room.py')
# said when the virtual machine has no room for one more project (a student reads it: nothing
# of the engine nor of a virtual machine)
_NO_ROOM = "this host has no room for this lab at the moment: close a project, or try again later"
# the slice of the guest the helper container lives in: not the one of the machines of the labs
# (the `cgroup-parent` of its Docker daemon), whose memory is limited as a whole.  The helper
# must answer when they are at their limit: that is when the room is asked.
_HELPER_CGROUP_PARENT = 'system.slice'
# The published ports (the relay of the host writes params.kvm_ports_file)
_PORT_PROTOCOLS = ('tcp', 'udp')        # what the relay carries (Kathara also takes sctp)
_KATHARA_HOST_PORT = 3000               # the port of the host Kathara gives a port named without one
_UNPRIVILEGED_PORT_START = '/proc/sys/net/ipv4/ip_unprivileged_port_start'
_PRIVILEGED_PORTS = 1024                # ... when that file cannot be read
_PORTS_POLL = 0.1                       # seconds between two looks at what the relay serves
_PORTS_GONE_WAIT = 5.0                  # seconds the relay has to close the ports of a project removed
_PORTS_UNIT = 'sre-kvm-ports.service'

# ---- the three answers given while a call of this engine runs --------------------------------

_calls = 0                      # the calls of this engine in progress, in any thread
_calls_lock = threading.Lock()
_environment_lock = threading.Lock()


@contextlib.contextmanager
def _a_call():
    global _calls
    with _calls_lock:
        _calls += 1
    try:
        yield
    finally:
        with _calls_lock:
            _calls -= 1


def _install_scoped_answers():
    """Once per process: Kathara asks this module instead of the process while a call of this
    engine runs (see the module documentation), and the process as before otherwise."""
    import importlib

    from Kathara.auth.PrivilegeHandler import PrivilegeHandler

    utils = importlib.import_module('Kathara.utils')    # the module itself, whatever `Kathara` is in a test
    if getattr(utils.is_admin, '_sre_kvm', False):
        return
    is_admin, user_info = utils.is_admin, utils.get_current_user_info
    raise_privileges, drop_privileges = PrivilegeHandler.raise_privileges, PrivilegeHandler.drop_privileges

    def scoped_is_admin():
        return True if _calls else is_admin()

    def scoped_user_info():
        if not _calls:
            return user_info()
        import pwd
        return pwd.getpwnam(params.sre_user)

    def scoped_raise(handler):
        if not _calls:
            raise_privileges(handler)

    def scoped_drop(handler):
        if not _calls:
            drop_privileges(handler)

    scoped_is_admin._sre_kvm = True
    utils.is_admin, utils.get_current_user_info = scoped_is_admin, scoped_user_info
    PrivilegeHandler.raise_privileges, PrivilegeHandler.drop_privileges = scoped_raise, scoped_drop


def _each_step_a_call(generator):
    """*generator*, each of its steps run as a call of this engine (Kathara's generators do
    their work when they are read, after the method that made them has returned)."""
    while True:
        with _a_call():
            try:
                item = next(generator)
            except StopIteration:
                return
        yield item


class _InTheMachine:
    """Kathara's manager of the virtual machine: each of its methods runs as a call of this
    engine."""

    def __init__(self, manager):
        self._manager = manager

    def __getattr__(self, name):
        attribute = getattr(self._manager, name)
        if not callable(attribute):
            return attribute

        def call(*args, **kwargs):
            with _a_call():
                result = attribute(*args, **kwargs)
            return _each_step_a_call(result) if inspect.isgenerator(result) else result
        return call


@contextlib.contextmanager
def _docker_host(url: str):
    """Meanwhile ``DOCKER_HOST`` names *url*: Kathara's manager takes its daemon from the
    environment when it is built, and only then."""
    with _environment_lock:
        before = os.environ.get('DOCKER_HOST')
        os.environ['DOCKER_HOST'] = url
        try:
            yield
        finally:
            if before is None:
                os.environ.pop('DOCKER_HOST', None)
            else:
                os.environ['DOCKER_HOST'] = before


def _first_subordinate_id(path: str) -> int:
    """The first id of the range of ``params.kvm_user`` in *path* (/etc/subuid, /etc/subgid):
    the user 0 of the virtual machine on the host."""
    try:
        with open(path, encoding='utf-8') as f:
            for line in f:
                fields = line.strip().split(':')
                if len(fields) == 3 and fields[0] == params.kvm_user and int(fields[2]) >= _ID_COUNT:
                    return int(fields[1])
    except (OSError, ValueError):
        pass
    raise EngineError(f"the account {params.kvm_user} has no range of {_ID_COUNT} ids in {path}: "
                      f"{params.kvm_setup_hint}")


def _port_of(spec) -> tuple[str, int] | None:
    """``(protocol, port of the host)`` of a published port as a lab gives it, Kathara's
    ``[HOST:]GUEST[/PROTOCOL]``; None for what Kathara refuses itself."""
    ports, _, protocol = str(spec).partition('/')
    host = ports.split(':')[0] if ':' in ports else _KATHARA_HOST_PORT
    try:
        return (protocol or 'tcp').lower(), int(host)
    except ValueError:
        return None


def _first_unprivileged_port() -> int:
    """The first port of the host an account may listen on: the relay of the published ports
    is an account without capability, so a port below it cannot be published."""
    try:
        with open(_UNPRIVILEGED_PORT_START, encoding='ascii') as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return _PRIVILEGED_PORTS


def _port_is_free(protocol: str, number: int) -> bool:
    """Whether the relay can publish *number* (on every IPv4 address of the host): whether the
    port can be bound as the relay binds it.  For TCP that is with ``SO_REUSEADDR``: somebody
    listening on the port still refuses it, the connections of a listener that is gone do
    not.  A connection the relay closed first keeps its port for a minute (TIME-WAIT), and
    without the option a lab that asks the port of a project just stopped was refused during
    that minute (measured on a workstation, 2026-12-04: 59 s).  ``lib_sre`` chooses the port
    of an ``XX`` port without the option: it passes over such a port, which costs nothing."""
    kind = socket.SOCK_DGRAM if protocol == 'udp' else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as probe:
        if protocol != 'udp':
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(('', number))
        except OSError:
            return False
    return True


class _ImageArchive:
    """An image of the virtual machine being written out as a Docker archive: what
    ``open_image_archive()`` returns, with the two things its callers use of a command, the
    pipe ``stdout`` and ``wait()``."""

    def __init__(self, chunks, errors):
        read_end, write_end = os.pipe()
        self.stdout = os.fdopen(read_end, 'rb')
        self._status = 0
        self._thread = threading.Thread(target=self._write, args=(chunks, write_end, errors), daemon=True)
        self._thread.start()

    def _write(self, chunks, write_end, errors):
        try:
            with os.fdopen(write_end, 'wb') as pipe:
                for chunk in chunks:
                    pipe.write(chunk)
        except BrokenPipeError:     # the reader stopped early: its own failure, told by it
            self._status = 1
        except Exception as e:      # the image is not there, the daemon stopped answering
            self._status = 1
            try:
                errors.write(str(e).encode('utf-8', errors='replace'))
                errors.flush()
            except (OSError, ValueError):
                pass

    def wait(self):
        self._thread.join()
        return self._status


class _KvmLinkReader(LinkReader):
    """The machines are processes of the virtual machine: the command is run in each by an exec
    session, some 70 ms of a processor, so less often when there are more machines."""

    seconds_per_machine = 0.8

    def __init__(self, engine, machines):
        super().__init__(machines)
        self._engine = engine

    def read(self, names):
        if self._engine._down():    # not started to be asked about machines that are gone
            return {name: None for name in names}
        return super().read(names)


class KatharaKvmEngine(KatharaEngine):
    # the root of a machine is root in the virtual machine, never on the host
    needs_root = False

    def __init__(self):
        super().__init__()
        self._manager = None
        self._manager_lock = threading.Lock()
        self._gave_up = None            # the error of a wait for the daemon that took its whole delay
        self._helper_lock = threading.Lock()

    # ---- the daemon of the virtual machine ----------------------------------------------

    def _kathara(self):
        return _InTheMachine(self._the_manager())

    def _the_manager(self):
        """Kathara's manager of the daemon of the virtual machine, built at the first need:
        that starts the machine when it is down."""
        if self._manager is None:
            with self._manager_lock:
                if self._manager is None:
                    self._wait_for_the_daemon()
                    self._manager = self._new_manager()
        return self._manager

    def _new_manager(self):
        from Kathara.manager.docker.DockerManager import DockerManager

        _install_scoped_answers()
        with _a_call(), _docker_host(f"unix://{params.kvm_docker_socket}"):
            return DockerManager()

    def _client(self):
        """The Docker client of that manager."""
        return self._the_manager().client

    def _state(self) -> list:
        """The words of the state file of the virtual machine; none when it has no state."""
        try:
            with open(params.kvm_state_file, encoding='utf-8', errors='replace') as f:
                return f.readline().split()
        except OSError:
            return []

    def _down(self) -> bool:
        """Whether the virtual machine does not run, and so runs no machine of a project: the
        guest removes at its boot what a previous run had left."""
        state = self._state()
        return not state or state[0] in (_STATE_REFUSED, _STATE_FAILED, _STATE_STOPPED)

    def _daemon_answers(self, timeout: float = _PING_TIMEOUT) -> bool:
        """Whether the daemon answers one question, in *timeout* seconds.  An :class:`EngineError`
        when asking again is of no use: the caller may not use the socket, or the machine waits
        for space on the disk of the host."""
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(timeout)
                connection.connect(params.kvm_docker_socket)
                connection.sendall(_PING)
                answer = b""
                while len(answer) < 4096 and (chunk := connection.recv(4096)):
                    answer += chunk
        except PermissionError:
            # (the socket of a set-up of before is open to a group the commands no longer have)
            raise EngineError(f"the Docker daemon of the virtual machine cannot be asked "
                              f"({params.kvm_docker_socket}): permission denied. The set-up of the engine "
                              f"gives that socket to {params.sre_user}: {params.kvm_setup_hint}") from None
        except OSError:
            return False
        status = answer.split(b"\r\n", 1)[0].split(b" ")[1:2]
        if status == [_NO_SPACE_CODE]:
            raise EngineError(_NO_SPACE)
        return status == [b"200"]

    def _wait_for_the_daemon(self):
        """Ask the socket until the daemon of the virtual machine answers, for
        ``params.kvm_start_timeout`` seconds at most.  The first question starts the machine
        when it is down; a machine its units refuse to start is an :class:`EngineError` with
        their reason.

        Once the whole delay was waited for nothing, the next calls ask one time: a command
        that needs this daemon for each of its images waits once, not once per image."""
        try:
            is_socket = stat.S_ISSOCK(os.stat(params.kvm_docker_socket).st_mode)
        except OSError:
            is_socket = False
        if not is_socket:
            raise EngineError(f"the kathara-kvm engine is not set up on this host (no socket "
                              f"{params.kvm_docker_socket}): {params.kvm_setup_hint}")
        if self._gave_up is not None:
            if self._daemon_answers():
                self._gave_up = None
                return
            raise EngineError(str(self._gave_up))
        deadline = time.monotonic() + params.kvm_start_timeout
        gone = 0
        while True:
            if self._daemon_answers():
                return
            # the state is read after the pause: a question that was refused comes back before
            # the units have written why (and each question starts the machine again)
            time.sleep(_POLL)
            state = self._state()
            if state and state[0] in (_STATE_REFUSED, _STATE_FAILED):
                # the reason read after the first question may be the one of an earlier start,
                # which that question has just replaced: believed the second time
                gone += 1
                if gone > 1:
                    raise EngineError(self._why_not(state))
            else:
                gone = 0
            if time.monotonic() >= deadline:
                self._gave_up = EngineError(f"the virtual machine of this host could not be started: its Docker "
                                            f"daemon did not answer in {params.kvm_start_timeout:g} s")
                raise self._gave_up

    @staticmethod
    def _why_not(state: list) -> str:
        if state[0] == _STATE_REFUSED and state[1:2] == [_REASON_VIRTUALBOX]:
            return "this lab cannot be started while a VirtualBox machine runs on this host"
        if state[0] == _STATE_REFUSED:
            text = ' '.join(state[2:]) or 'refused'
            if state[1:2] == [_REASON_IMAGE]:
                text += f" ({params.kvm_setup_hint})"
        else:
            text = ' '.join(state[1:]) or 'no reason given'
        return f"the virtual machine of this host could not be started: {text}"

    # ---- description of a project -------------------------------------------------------

    def add_machine(self, lab, name, **options):
        for spec in options.get('ports') or ():
            port = _port_of(spec)
            if port is None:
                continue        # what Kathara refuses itself
            protocol, number = port
            if protocol not in _PORT_PROTOCOLS:
                raise EngineError(f"the port {number}/{protocol} cannot be published on this host: only tcp and udp ports can")
            first = _first_unprivileged_port()
            if number < first:
                raise EngineError(f"the port {number}/{protocol} is below {first}: it cannot be published on this host")
        shared = os.path.realpath(params.sre_user_public_dir) + os.sep
        for volume in options.get('volumes') or ():
            host = str(volume).split('|')[0]
            if not (os.path.realpath(host) + os.sep).startswith(shared):
                raise EngineError(f"the volume {host} is not available with the engine of this project: its "
                                  f"machines see the public directory of a project only (no private volume, "
                                  f"no other directory of the host)")
        super().add_machine(lab, name, **options)

    # ---- life of a project --------------------------------------------------------------

    def reserve_room(self, weight, machines):
        """The virtual machine has the memory it was given and no more, and a machine filled
        by its labs leaves them all nearly stopped: a project that does not fit is not
        started.  What it needs: its weight by `params.kvm_weight_mb`, and
        `params.kvm_container_overhead_mb` per machine (what Docker keeps for each outside
        it).  What the virtual machine has left is asked in it, in one step that also notes
        the project (`kvm_room.py`, run in the helper container): its available memory, less
        `params.kvm_spare_mb`, less `params.kvm_room_headroom` of what is in use (the projects
        that run take more when they are evaluated than when nobody works in them), less
        what the projects being started have not taken yet.

        Refused (`EngineFull`) when the answer is no, and when no answer comes within
        `params.kvm_room_timeout` seconds from a machine whose daemon answers (its guest is
        then too short of memory to run one small program).  Started when the room cannot
        be known for another reason (no image in the machine yet to make the helper from: it
        is empty; an answer that cannot be read): the check must never be what keeps every
        lab from starting."""
        if not params.kvm_room_check:
            return
        need = weight * params.kvm_weight_mb + machines * params.kvm_container_overhead_mb
        answer = self._room_for(need)
        if answer is None or answer.get('ok') is not False:
            return
        raise EngineFull(_NO_ROOM, f"the virtual machine has {answer.get('room')} MiB left for labs "
                                   f"({answer.get('available')} available, {params.kvm_spare_mb:g} kept for its "
                                   f"system, {answer.get('headroom')} for the projects that run, "
                                   f"{answer.get('pending')} for those being started); "
                                   f"this lab needs about {need:.0f} ({machines} machines, weight {weight:g})")

    def _room_for(self, need: float) -> dict | None:
        """What `kvm_room.py` answers for a project of *need* MiB; `None` when the room
        cannot be known.  `EngineFull` when the virtual machine does not answer in time."""
        try:
            helper = self._helper()
        except EngineError:
            return None         # no image to make the helper from: nothing runs there yet
        command = ['python3', '-I', '-c', _ROOM_PROGRAM.read_text(encoding='utf-8'), 'reserve',
                   f"{need:.1f}", f"{params.kvm_spare_mb:g}", f"{params.kvm_room_headroom:g}",
                   f"{params.kvm_room_hold_seconds:g}"]
        reply = []

        def ask():
            try:
                reply.append(helper.exec_run(command))
            except docker.errors.APIError:
                reply.append(None)
        # in a thread: the client of the daemon waits a minute for an answer, and a guest too
        # short of memory to start a process answers nothing for longer than that
        asking = threading.Thread(target=ask, daemon=True)
        asking.start()
        asking.join(params.kvm_room_timeout)
        if not reply:
            raise EngineFull(_NO_ROOM, f"the virtual machine did not say what room it has within "
                                       f"{params.kvm_room_timeout:g} s: it is too short of memory to answer")
        if reply[0] is None:
            return None
        status, output = reply[0]
        try:
            answer = json.loads((output or b'').decode('utf-8', errors='replace').strip().splitlines()[-1])
        except (ValueError, IndexError):
            return None
        return answer if status == 0 and isinstance(answer, dict) and isinstance(answer.get('ok'), bool) else None

    def _network_plugin(self):
        return self._the_manager().docker_link.docker_plugin

    def _network_plugin_hint(self):
        # the plugin is in the image of the virtual machine
        hint = params.kvm_setup_hint
        return f"{hint[:1].upper()}{hint[1:]}."

    def _docker_hint(self):
        # and so is Docker
        return self._network_plugin_hint()

    def deploy(self, lab):
        wanted = self._published(lab)
        self._require_free_ports(wanted)
        super().deploy(lab)
        self._serve_ports_or_undo(lab, wanted)

    def undeploy(self, lab_hash):
        if self._down():
            return      # no machine runs, and the next boot of the guest removes what is left
        super().undeploy(lab_hash)
        self._wait_for_ports_to_go(lab_hash)

    # ---- the published ports ------------------------------------------------------------
    # The ports the machines of a project publish are published in the virtual machine by its
    # Docker, then on the host by a relay of the host (kvm_relay.py ports-host), which follows
    # the machines of the daemon and writes what it serves to params.kvm_ports_file.  A project
    # that publishes ports is started once that relay serves them all, or not at all.

    @staticmethod
    def _published(lab) -> set:
        """``{(protocol, host port)}`` of the machines of *lab* that have an outside interface:
        Kathara publishes the ports of those alone (as the Podman engine).  Read in the meta of
        Kathara's machines: ``bridged``, and ``ports`` = ``{(host port, protocol): port}``."""
        wanted = set()
        for machine in lab.machines.values():
            meta = machine.meta
            if meta.get('bridged'):
                wanted.update((protocol, number) for number, protocol in meta.get('ports') or {})
        return wanted

    @staticmethod
    def _require_free_ports(wanted: set):
        """Before anything is made: a port of the host that is taken stops the start, as with
        the other engines (the relay could not publish it)."""
        for protocol, number in sorted(wanted):
            if not _port_is_free(protocol, number):
                raise EngineError(f"the port {number}/{protocol} of this host is taken: it cannot be published")

    @staticmethod
    def _ports_status() -> dict | None:
        """What the relay of the ports serves: ``{(protocol, port): (lab hash, error or None)}``;
        None when it says nothing (it does not run)."""
        try:
            with open(params.kvm_ports_file, encoding='utf-8') as f:
                status = json.load(f)
        except (OSError, ValueError):
            return None
        listed = status.get('ports') if isinstance(status, dict) else None
        entries = {}
        for entry in listed if isinstance(listed, list) else ():
            try:
                entries[(entry['protocol'], int(entry['port']))] = (entry.get('lab_hash'), entry.get('error'))
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
        return entries

    def _wait_for_ports(self, lab_hash: str, wanted: set):
        """Until the relay serves every port of *wanted* for the project *lab_hash*;
        ``EngineError`` with its reason when it cannot, or after ``params.kvm_ports_timeout``."""
        deadline = time.monotonic() + params.kvm_ports_timeout
        while True:
            entries = self._ports_status()
            if entries is not None:
                for key in sorted(wanted):
                    owner, error = entries.get(key, (None, None))
                    if owner == lab_hash and error:
                        raise EngineError(error)
                if all(entries.get(key) == (lab_hash, None) for key in wanted):
                    return
            if time.monotonic() >= deadline:
                missing = ', '.join(f"{number}/{protocol}" for protocol, number in sorted(wanted)
                                    if (entries or {}).get((protocol, number)) != (lab_hash, None))
                raise EngineError(f"the port {missing} of this project was not published on this host within "
                                  f"{params.kvm_ports_timeout:g} s: the relay of the published ports "
                                  f"{'does not run' if entries is None else 'did not publish it'} "
                                  f"(systemctl status {_PORTS_UNIT}; {params.kvm_setup_hint})")
            time.sleep(_PORTS_POLL)

    def _serve_ports_or_undo(self, lab, wanted: set):
        """The ports of a project just deployed, or its machines removed again: the commands
        undo a deployment only once it has returned."""
        if not wanted:
            return
        lab_hash = lab.hash
        try:
            self._wait_for_ports(lab_hash, wanted)
        except EngineError:
            with contextlib.suppress(Exception):
                self.undeploy(lab_hash)
            raise

    def _wait_for_ports_to_go(self, lab_hash: str):
        """Once the machines of a project are removed, until the relay no longer serves its
        ports (for a moment at most): a project started right after finds them free."""
        deadline = time.monotonic() + _PORTS_GONE_WAIT
        while time.monotonic() < deadline:
            entries = self._ports_status()
            if not entries or all(owner != lab_hash for owner, _ in entries.values()):
                return
            time.sleep(_PORTS_POLL)

    # ---- a project that exists ----------------------------------------------------------
    # A virtual machine that is down runs no machine of any project, and is not started to be
    # asked about one: the answer is known.  (Started for that, it would boot, find nothing,
    # and stay up for its idle time: at each evaluation the web agent runs of a project whose
    # machines are gone, and once more when that project is closed.)

    def _require_its_machines(self):
        if self._down():
            raise EngineError(_MACHINES_GONE)

    def get_lab(self, lab_hash):
        self._require_its_machines()
        return super().get_lab(lab_hash)

    def link_reader(self, lab_hash):
        return _KvmLinkReader(self, self.get_lab(lab_hash).machines)

    def machine_status(self, lab_hash, machine):
        if self._down():
            return None     # what a machine that is not there is: the callers say "not running"
        return super().machine_status(lab_hash, machine)

    def exec(self, lab_hash, machine, command):
        self._require_its_machines()
        return super().exec(lab_hash, machine, command)

    def connect_tty(self, lab_hash, machine, shell):
        self._require_its_machines()
        super().connect_tty(lab_hash, machine, shell)

    def save(self, archive_path, lab_hash, filesystem_diff, temp_dir):
        self._require_its_machines()
        super().save(archive_path, lab_hash, filesystem_diff, temp_dir)

    def remove_leftovers(self, lab_hash, errors):
        if self._down():
            return []
        return super().remove_leftovers(lab_hash, errors)

    def wipe_all(self):
        # a virtual machine that is down has nothing to wipe and is not started for it
        if self._down():
            return
        super().wipe_all()
        self._remove_helper()

    def force_wipe(self):
        if self._down():
            return
        client = self._client()
        for container in client.containers.list(all=True, filters={'name': _KATHARA_CONTAINERS}):
            try:
                container.remove(v=True, force=True)
            except docker.errors.APIError:
                pass
        self._remove_helper()
        try:
            client.networks.prune()
        except docker.errors.APIError:
            pass

    # ---- what is in the virtual machine alone -------------------------------------------

    def _helper_image(self, client):
        """An image of the store to make the helper from: every image there is the image of
        a lab, with a shell and Python; the default one when the store has it."""
        try:
            client.images.get(params.default_docker_image)
            return params.default_docker_image
        except docker.errors.APIError:
            pass
        for image in client.images.list():
            if image.tags:
                return image.tags[0]
        raise EngineError("the virtual machine holds no image yet")

    def _helper(self):
        """The container of the virtual machine through which the engine reaches what only
        the machine has: the directory of the network plugin (the management sockets of the
        switches), the shared tree as the machines of the labs see it, and the memory of the
        guest (`reserve_room`).  Made at the first need and kept; no network, no privilege,
        and outside the group of the machines of the labs, whose memory is limited."""
        client = self._client()
        with self._helper_lock:
            for _ in range(2):
                try:
                    helper = client.containers.get(_HELPER_NAME)
                    if helper.status != 'running':
                        helper.start()
                    return helper
                except docker.errors.NotFound:
                    pass
                store = self._the_manager().docker_link.docker_plugin.plugin_host_store_path()
                shared = params.sre_user_public_dir
                try:
                    return client.containers.run(
                        self._helper_image(client), entrypoint=['sleep', 'infinity'], name=_HELPER_NAME,
                        detach=True, network_mode='none', labels=dict(_HELPER_LABELS),
                        cgroup_parent=_HELPER_CGROUP_PARENT,
                        volumes={store: {'bind': store, 'mode': 'rw'}, shared: {'bind': shared, 'mode': 'rw'}})
                except docker.errors.APIError as e:
                    if getattr(e, 'status_code', None) != 409:      # another command made it meanwhile
                        raise EngineError(f"the helper container of the virtual machine cannot be made: "
                                          f"{e.explanation or e}") from None
            raise EngineError("the helper container of the virtual machine cannot be made")

    def _remove_helper(self):
        try:
            self._client().containers.get(_HELPER_NAME).remove(v=True, force=True)
        except docker.errors.APIError:
            pass

    def remove_files_of_machines(self, paths):
        """What a machine wrote belongs to a subordinate id of the account of the virtual
        machine: the root of the virtual machine removes it.  Only directories of the shared
        tree go there; the directory of a project (which the machine does not see: no machine
        wrote in it) is left to the caller."""
        shared = os.path.realpath(params.sre_user_public_dir) + os.sep
        projects = os.path.realpath(params.sre_projects_dir) + os.sep
        seen = []
        for path in paths:
            real = os.path.realpath(str(path))
            if real.startswith(shared):
                if os.path.lexists(real):
                    seen.append(real)
            elif not real.startswith(projects):
                raise EngineError(f"{path}: not a directory of a project")
        # a process that never reached the daemon started no machine: nothing of one to remove
        # (and a machine that could not be started is not asked again)
        if not seen or self._manager is None or self._down():
            return
        try:
            self._helper().exec_run(['rm', '-rf', '--'] + seen)
        except (EngineError, docker.errors.APIError):
            pass        # what is left is the caller's to remove, or to report

    def machine_ids(self, lab_hash):
        return MachineIds([(0, _first_subordinate_id(_SUBUID), _ID_COUNT)],
                          [(0, _first_subordinate_id(_SUBGID), _ID_COUNT)])

    def reserve_machine_ids(self):
        return self.machine_ids(None)   # the same for every project: nothing to reserve

    @staticmethod
    def _mount_points(lab, machine) -> list:
        """Where directories of the host are mounted in *machine*: the shared directory of the
        project and the volumes of the lab."""
        destinations = ["/shared"] if lab.shared_path else []
        for volume in (machine.meta.get('volumes') or {}).values():
            destinations.append(volume.get('guest_path'))
        return save_format.mount_points(destinations)

    def restore(self, archive_path, lab, temp_dir):
        """A project made again from a save: its published ports as at a start."""
        wanted = self._published(lab)
        self._require_free_ports(wanted)
        self._restore(archive_path, lab, temp_dir)
        self._serve_ports_or_undo(lab, wanted)

    def _restore(self, archive_path, lab, temp_dir):
        """Kathara gives the saved files of a machine to the daemon, which unpacks them as the
        root of the virtual machine.  A directory of the host mounted in the machine is not
        that root's to own (a save made with Docker holds the directory a volume is mounted
        on): what the save holds at the mount points is left out, SRE itself having restored
        those directories on the host."""
        mounts = {name: points for name, machine in lab.machines.items()
                  if (points := self._mount_points(lab, machine))}
        if not mounts:
            return super().restore(archive_path, lab, temp_dir)
        descriptor, without = tempfile.mkstemp(dir=temp_dir, prefix='restore-', suffix='.tar')
        os.close(descriptor)
        try:
            save_format.write_without_mounts(archive_path, without, mounts)
            return super().restore(without, lab, temp_dir)
        finally:
            os.unlink(without)

    # ---- managed switches ---------------------------------------------------------------

    def require_switch_console(self):
        pass

    def _management_socket(self, lab_hash, network) -> str:
        """The management socket of the managed switch *network*, a path of the virtual machine."""
        self._require_its_machines()
        link = self._kathara().get_link_api_object(network, lab_hash=lab_hash)
        docker_link = self._the_manager().docker_link
        mode = docker_link.get_link_mode(link)
        if getattr(mode, 'value', mode) != _MANAGED:
            raise EngineError(f"network '{network}' is not a managed switch of this project")
        return os.path.join(docker_link.docker_plugin.plugin_host_store_path(),
                            docker_link._get_bridge_name(link), _MANAGEMENT_SOCKET)

    def _console(self, path: str, commands: list) -> list:
        """The replies of the switch whose management socket is *path* to *commands*."""
        program = _CONSOLE_PROGRAM.read_text(encoding='utf-8')
        try:
            status, output = self._helper().exec_run(['python3', '-I', '-c', program, path] + commands)
        except docker.errors.APIError as e:
            raise EngineError(f"the console of the switch cannot be reached: {e.explanation or e}") from None
        text = (output or b'').decode('utf-8', errors='replace').strip()
        if status != 0:
            what = "cannot be reached" if status == _CONSOLE_UNREACHED else "could not be asked"
            raise EngineError(f"the console of the switch {what}: {text.splitlines()[-1] if text else status}")
        try:
            replies = json.loads(text.splitlines()[-1])
        except (ValueError, IndexError):
            replies = None
        if not isinstance(replies, list) or len(replies) != len(commands):
            raise EngineError("the console of the switch gave no answer that can be read")
        return replies

    def switch_exec(self, lab_hash, network, command):
        command = vde_console.checked(command)
        return vde_console.output_of(self._console(self._management_socket(lab_hash, network), [command])[0])

    def switch_ports(self, lab_hash, network):
        ports, vlans = self._console(self._management_socket(lab_hash, network), ["port/allprint", "vlan/allprint"])
        return vde_console.parse_ports(vde_console.output_of(ports), vde_console.output_of(vlans))

    # ---- images -------------------------------------------------------------------------
    # through the client of the daemon: a host of this engine has no `docker` command

    def pull_image(self, image):
        said = []
        try:
            for event in self._client().api.pull(image, stream=True, decode=True):
                if event.get('error'):
                    return False, '\n'.join(said + [str(event['error'])])
                if event.get('status') and not event.get('id'):     # not the lines of each layer
                    said.append(str(event['status']))
        except (EngineError, docker.errors.APIError, OSError) as e:
            return False, '\n'.join(said + [self._what_failed(e)])
        return True, '\n'.join(said)

    def _what_failed(self, error: Exception) -> str:
        """The text of *error*; why its connection was cut when it was because the machine
        waits for space on the disk of the host, which such an error does not say."""
        # (an error of the Docker API is an OSError too: the daemon, or the relay, answered)
        cut = isinstance(error, OSError) and not isinstance(error, docker.errors.APIError)
        if cut and not self._down():        # a question would start a machine that is down
            try:
                self._daemon_answers(_STORE_PING_TIMEOUT)
            except EngineError as e:
                return str(e)
        return str(getattr(error, 'explanation', None) or error)

    def has_image(self, image):
        try:
            self._client().images.get(image)
        except docker.errors.ImageNotFound:
            return False
        except (docker.errors.APIError, OSError) as e:
            raise EngineError(self._what_failed(e)) from None
        return True

    def store_is_up(self):
        # the state first: a question to the daemon starts a machine that is down.  Then one
        # question, briefly: the state says "running" from the moment QEMU runs, and goes on
        # saying it of a machine that no longer answers
        return self._state()[:1] == [_STATE_RUNNING] and self._daemon_answers(_STORE_PING_TIMEOUT)

    def store_directory(self):
        return params.kvm_dir       # where the disk of the machine grows as its store fills

    def open_image_archive(self, image, errors):
        return _ImageArchive(self._client().api.get_image(image), errors)

    def load_image_archive(self, stream):
        said = []
        try:
            # a generator, not the file: the length of a pipe is unknown and must not be asked
            chunks = iter(lambda: stream.read(1 << 20), b'')
            for event in self._client().api.load_image(chunks):
                if event.get('error'):
                    return False, '\n'.join(said + [str(event['error'])])
                if event.get('stream'):
                    said.append(str(event['stream']).strip())
        except (EngineError, docker.errors.APIError, OSError) as e:
            return False, '\n'.join(said + [self._what_failed(e)])
        return True, '\n'.join(line for line in said if line)

    def stored_images(self):
        try:
            api = self._client().api
            # the images before the containers, as with the command (KatharaEngine.stored_images)
            images = api.images()
            containers = api.containers(all=True)
        except (docker.errors.APIError, OSError) as e:
            raise EngineError(self._what_failed(e)) from None
        used = set()
        for container in containers:
            image_id = container.get('ImageID') if isinstance(container, dict) else None
            if not isinstance(image_id, str) or not image_id:
                raise EngineError("the daemon of the virtual machine does not say which image a container was made from")
            used.add(image_id)
        stored = []
        for image in images:
            image_id = image.get('Id') if isinstance(image, dict) else None
            if not isinstance(image_id, str) or not image_id:
                raise EngineError("the daemon of the virtual machine lists an image without an id")
            stored.append(StoredImage(image_id, named(image.get('RepoTags')), image_id in used,
                                      tuple(named(image.get('RepoDigests')))))
        return stored

    def remove_image(self, reference):
        try:
            # (never forced: the daemon keeps an image a container was made from)
            removed = self._client().api.remove_image(reference, force=False)
        except (EngineError, docker.errors.APIError, OSError) as e:
            return False, self._what_failed(e)
        said = [f"{key}: {value}" for step in (removed or ()) if isinstance(step, dict) for key, value in step.items()]
        return True, said[-1] if said else ''
