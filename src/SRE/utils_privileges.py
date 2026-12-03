import contextlib
import gc
import json
import os
import pwd
import signal
import socket
import sys
import traceback

from . import params
from . import lib_sre
from .engine import EngineError, EngineFull


def set_sudo_uid_for_username(username: str) -> None:
    """Ensure SUDO_UID matches the given username so Kathara labels/filters containers correctly.

    When running as real root (uid 0), Kathara reads SUDO_UID to determine which user owns
    containers. We set it explicitly so that the username used at deploy time and connect time
    are always consistent, regardless of how sre was invoked (via sre-wrapper, directly as root,
    or via pre-start-exam for a different user).
    """
    if os.getuid() != 0 or not username:
        return
    try:
        uid = pwd.getpwnam(username).pw_uid
        os.environ['SUDO_UID'] = str(uid)
    except KeyError:
        pass


def _drop_permanently():
    """Permanently drop root (real + effective + saved uid/gid, and the supplementary groups).
    Exits on failure."""
    # sre.py may have already lowered the effective uid; restore it briefly so
    # setgroups() and setgid() have CAP_SETGID, then drop everything permanently via setuid().
    os.seteuid(0)
    # The supplementary groups survive setgid() and setuid(): without this the process, and the
    # code of a lab it then runs, kept the groups of root (group 0 under sudo) and what they
    # may read or write.  None is kept: the account works with one group alone, as the
    # commands of the Podman engine and of the web agent do (extra_groups=[]).  Which one is
    # the host's (params.host_account_gid()): the group that opens the Docker daemon where an
    # engine needs it, the own group of the account where the code of a lab must not reach one.
    gid = params.host_account_gid()
    try:
        os.setgroups([])
    except OSError as e:
        sys.exit(f"sre: fatal: cannot drop the supplementary groups: {e}")
    try:
        os.setgid(gid)
    except OSError as e:
        sys.exit(f"sre: fatal: cannot drop gid to {gid}: {e}")
    try:
        os.setuid(params.sre_uid)
    except OSError as e:
        sys.exit(f"sre: fatal: cannot drop uid to {params.sre_uid}: {e}")


def root_only_at_entry() -> bool:
    """Whether this host is one where a command gives root up for good before the code of a lab
    runs: none of the engines it allows needs root, and ``params.root_only_at_entry`` is not
    turned off.  Decided from ``params.py`` alone."""
    return params.host_gives_root_up()


def before_lab_code():
    """Called before the file of a lab is imported, and before ``lib/`` can be: on a host
    where no engine needs root (:func:`root_only_at_entry`), a command that still has root gives
    it up for good here, real, effective and saved ids, and the groups.  The code of a lab then
    runs in a process that is not root and cannot become root again: afterwards every
    ``gain_privileges*()`` and ``drop_privileges*()`` of this module does nothing (they all look
    at the real uid).  Nothing on the other hosts, nor for a process that is not root."""
    if os.getuid() == 0 and root_only_at_entry():
        _drop_permanently()


def root_needed(net_scheme: lib_sre.NetScheme0) -> bool:
    """Whether the commands keep root for this project: its lab has privileged machines, and
    the engine of the project needs root for them (Kathara does; the Podman engine becomes its
    account by itself, so that with it every lab is handled like one without privileged machine
    and the code of a lab never runs with the rights of root)."""
    return net_scheme.has_privileged_machines() and net_scheme.engine.needs_root


def drop_privileges_permanently_if_not_needed(net_scheme: lib_sre.NetScheme0):
    if not root_needed(net_scheme) and os.getuid() == 0:
        _drop_permanently()


def drop_privileges_permanently():
    if os.getuid() == 0:
        _drop_permanently()


def gain_privileges_if_needed(net_scheme: lib_sre.NetScheme0):
    if root_needed(net_scheme) and os.getuid() == 0:
        os.seteuid(0)
        os.setegid(0)


def drop_privileges_temporarily():
    if os.getuid() == 0:
        os.setegid(params.host_account_gid())
        os.seteuid(params.sre_uid)


def gain_privileges():
    if os.getuid() == 0:
        os.seteuid(0)
        os.setegid(0)


def preexec_drop_to_sre():
    """preexec_fn for subprocess.run: drop to sre uid/gid in the child process.

    Called after fork() but before exec(), so it only affects the child.
    Guarantees host commands never run as root even in privileged projects, nor with a group
    of root: the supplementary groups are dropped as in `_drop_permanently()`.

    The parent may have lowered its effective uid (the evaluations of `sre eval-all` do): the
    child raises its own first, since the three calls below need the rights of root.  Without
    that, setgid() was refused there and the command was not run at all.
    """
    if os.getuid() == 0:
        os.seteuid(0)
        os.setgroups([])
        os.setgid(params.host_account_gid())
        os.setuid(params.sre_uid)


# -- the part of a command that touches the lab ---------------------------------------------------
#
# `sre save` and `sre restore` need root after the code of the lab has run: to read the files
# the machines and the student wrote, to give the restored ones to their owners.  On a host
# where root is given up before the code of a lab (root_only_at_entry), the two cannot be one
# process: the command keeps root and never imports the lab, and everything that touches the
# lab runs in a child that has given root up for good.

_ASK, _ANSWER, _DONE, _RAISE = 'ask', 'answer', 'done', 'raise'
_FULL, _MESSAGE, _DETAIL = 'full', 'message', 'detail'
_PR_SET_PDEATHSIG = 1


class CommandGaveUp(BaseException):
    """Raised in the lab part of a command, where it waited for an answer, when the command
    itself failed meanwhile (or ended): the lab part undoes what it made and ends.  Not an
    ``Exception``: the code of a lab that catches those does not keep it."""


def _plain(value):
    """*value* as the other side of a channel would read it (JSON): what a lab part and its
    command exchange is the same whether they are one process or two."""
    return json.loads(json.dumps(value))


def lab_part(steps, on_request=None, keep_fds=()):
    """Run the part of a command that touches a lab, and return what it returns.

    *steps*: a generator function without argument, holding everything of the command that
    imports the file of the lab or runs its code.  Each ``answer = yield request`` hands
    *request* to the command: ``on_request(request)`` is called in the command itself, which
    still has root in reserve, and what it returns is the value of the ``yield``.  Requests,
    answers and the returned value are plain data (what JSON carries); nothing else passes.

    - Where root is kept while the code of a lab runs (a host that allows an engine that needs
      root, ``params.root_only_at_entry`` turned off, a process that is not root): the steps run
      in this process, in the order they are written.  A request the command fails on is raised
      in the generator, at its ``yield``.
    - On a host where root is given up before the code of a lab (:func:`root_only_at_entry`):
      the steps run in a child process, which closes every descriptor but its three standard
      streams and *keep_fds*, gives root up for good, and is killed with this process.  The
      command must check what it receives: the child runs the code of a lab.  When the command
      fails on a request, the child gets ``CommandGaveUp`` at its ``yield`` and is waited for;
      when the child ends badly, the command ends with its status (its messages are already
      written); an ``EngineError`` of the child is raised here as it would have been."""
    if not lab_part_is_apart():
        return _in_this_process(steps, on_request)
    return _in_a_child(steps, on_request, keep_fds)


def lab_part_is_apart() -> bool:
    """Whether :func:`lab_part` runs its steps in a child without root: this process still has
    root, on a host where root is given up before the code of a lab.  What comes from the lab
    part is then to be checked like anything the account of the engine writes."""
    return os.getuid() == 0 and root_only_at_entry()


def _in_this_process(steps, on_request):
    generator = steps()
    try:
        request = next(generator)
        while True:
            try:
                answer = _plain(on_request(_plain(request)))
            except BaseException as failure:
                request = generator.throw(failure)      # its own cleanup, then the failure again
            else:
                request = generator.send(answer)
    except StopIteration as stop:
        return _plain(stop.value)


def _send(writer, message: dict):
    writer.write(json.dumps(message).encode('utf-8') + b'\n')
    writer.flush()


def _receive(reader) -> dict | None:
    """The next message of the channel; ``None`` when the other side closed it, or wrote what
    is no message."""
    try:
        line = reader.readline()
    except OSError:
        return None
    if not line.endswith(b'\n'):
        return None
    try:
        message = json.loads(line)
    except ValueError:
        return None
    return message if isinstance(message, dict) else None


def _in_a_child(steps, on_request, keep_fds):
    sys.stdout.flush()
    sys.stderr.flush()
    ours, theirs = socket.socketpair()
    this_process = os.getpid()
    pid = os.fork()
    if pid == 0:
        _lab_process(steps, theirs, ours, this_process, keep_fds)   # does not return
    theirs.close()
    reader, writer = ours.makefile('rb'), ours.makefile('wb')

    def hang_up():
        for stream in (writer, reader, ours):
            with contextlib.suppress(OSError):
                stream.close()

    result, raised = [], None
    try:
        while True:
            message = _receive(reader)
            if message is None:
                break
            if _ASK in message:
                answer = on_request(message[_ASK])
                try:
                    _send(writer, {_ANSWER: answer})
                except OSError:
                    break       # it ended meanwhile: its status says how
            elif _DONE in message:
                result.append(message[_DONE])
                break           # its last word: what else holds the channel open is not waited for
            elif _RAISE in message:
                raised = message[_RAISE] if isinstance(message[_RAISE], dict) else {}
                break
    except BaseException:
        # the command itself fails: the lab part finds the channel closed where it waits for
        # its answer, undoes what it made and ends; the failure is told once it has
        hang_up()
        _wait_for(pid)
        raise
    hang_up()
    status = _wait_for(pid)
    if raised is not None:
        if raised.get(_FULL):
            raise EngineFull(str(raised.get(_MESSAGE, '')), str(raised.get(_DETAIL, '')))
        raise EngineError(str(raised.get(_MESSAGE, '')))
    if status < 0:
        print(f"sre: the part of the command that runs the lab was killed (signal {-status})", file=sys.stderr)
        raise SystemExit(1)
    if status != 0 or not result:
        raise SystemExit(status)
    return result[0]


def _wait_for(pid: int) -> int:
    """The exit status of the child *pid*, negative when a signal ended it.  An interruption of
    the keyboard reaches the child as well, which is given the time to undo what it made."""
    while True:
        try:
            _, status = os.waitpid(pid, 0)
        except KeyboardInterrupt:
            continue
        except ChildProcessError:
            return 1
        return os.waitstatus_to_exitcode(status)


def _lab_process(steps, channel, other_end, parent: int, keep_fds):
    """The child of :func:`lab_part`: never returns."""
    status = 1
    try:
        other_end.close()
        _close_all_but({0, 1, 2, channel.fileno(), *keep_fds, *_descriptors_of(sys.stdout, sys.stderr)})
        gc.freeze()     # nothing of the command is finalized here: its objects name descriptors now closed
        _drop_permanently()
        _end_with(parent)
        status = _serve(steps, channel.makefile('rb'), channel.makefile('wb'))
    except SystemExit as e:
        status = _exit_status(e)
    except CommandGaveUp:
        status = 1
    except KeyboardInterrupt:
        status = 130
    except BaseException:
        traceback.print_exc()
        status = 1
    finally:
        for stream in (sys.stdout, sys.stderr):
            with contextlib.suppress(Exception):
                stream.flush()
        os._exit(status)


def _serve(steps, reader, writer) -> int:
    generator = steps()
    try:
        request = next(generator)
        while True:
            try:
                _send(writer, {_ASK: request})
                reply = _receive(reader)
            except OSError:
                reply = None
            if reply is None or _ANSWER not in reply:
                with contextlib.suppress(StopIteration):
                    generator.throw(CommandGaveUp())
                raise CommandGaveUp()
            request = generator.send(reply[_ANSWER])
    except StopIteration as stop:
        with contextlib.suppress(OSError):
            _send(writer, {_DONE: stop.value})
        return 0
    except EngineError as e:
        # told by the command, which ends as it does for one of its own
        with contextlib.suppress(OSError):
            _send(writer, {_RAISE: {_FULL: isinstance(e, EngineFull), _MESSAGE: str(e),
                                    _DETAIL: getattr(e, 'detail', '')}})
        return 1


def _exit_status(exit_: SystemExit) -> int:
    code = exit_.code
    if code is None:
        return 0
    if isinstance(code, int):
        return code & 0xff
    print(code, file=sys.stderr)
    return 1


def _descriptors_of(*streams) -> list:
    """The descriptors the *streams* write to (1 and 2 for the standard ones of a command; a
    program that captures them, a test, has others)."""
    descriptors = []
    for stream in streams:
        try:
            descriptors.append(stream.fileno())
        except (AttributeError, OSError, ValueError):
            pass
    return descriptors


def _close_all_but(keep: set):
    """Close every descriptor of this process but those of *keep*."""
    descriptors = None
    for listing in ('/proc/self/fd', '/dev/fd'):
        try:
            descriptors = [int(name) for name in os.listdir(listing) if name.isdigit()]
            break
        except OSError:
            continue
    if descriptors is None:
        descriptors = range(3, 4096)
    for fd in descriptors:
        if fd not in keep:
            with contextlib.suppress(OSError):
                os.close(fd)


def _end_with(parent: int):
    """This process is killed when *parent*, the one that made it, ends (Linux; asked after
    the change of uid, which forgets it).  Elsewhere it ends at its next request."""
    if not sys.platform.startswith('linux'):
        return
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(_PR_SET_PDEATHSIG, ctypes.c_ulong(signal.SIGKILL), ctypes.c_ulong(0), ctypes.c_ulong(0),
                      ctypes.c_ulong(0)) != 0:
            return
    except Exception:
        return
    if os.getppid() != parent:
        os._exit(1)     # it ended before the request was made
