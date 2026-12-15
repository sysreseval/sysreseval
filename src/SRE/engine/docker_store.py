"""The Docker store of the host, read for a command that gave root up.

Who asks a Docker daemon that runs as root is root.  On a host where a command gives root up
for good before the code of a lab runs (``params.host_gives_root_up()``), nothing that runs as
the account of the engine may therefore reach the daemon of the host: the commands work there
with a group that does not open its socket (``params.host_account_gid()``).

One thing on such a host still needs that daemon: an image the store of the project's engine
lacks, copied from the Docker store (``params.images_from_other_stores``, ``sre preload-images
--from-other-stores``).  The images of a project are only known once its lab is imported, when
root is gone.  So the command starts **a reader** at its entry, while it is root
(:func:`start`): a child process that stays root, never imports a lab, and answers two
questions about images, on a channel only this command holds:

- *has* an image: ``docker image inspect``;
- *save* an image: ``docker save``, whose output is a pipe handed over the channel.

Nothing else: the reader loads nothing, removes nothing, runs no container.  What it reads on
the channel is written by a process that runs the code of a lab: a request is one short JSON
line, and an image is a name of the form a save file's images are checked with (no word that
``docker`` could take for an option).  It ends with the command.

In the command, :func:`reader` gives the object that stands for the store of the Kathara engine
**as a source** (``engine.source_engine()``): the three methods of an engine a copy asks its
source.  The store of the project's engine, the lock, the load and what is told stay the
command's own, done as the account.
"""
import contextlib
import gc
import json
import os
import select
import signal
import socket
import stat
import subprocess
import sys
import threading

from .. import params
from .base import EngineError
from .save_format import IMAGE_NAME

#: The commands that start a reader: those that make the machines of a project with
#: ``params.images_from_other_stores``; ``preload-images`` when it is asked for the other stores.
STARTS_OF_PROJECTS = ('start', 'restore', 'pre-start-exam', 'start-exam')
PRELOAD = 'preload-images'

#: Where the reader finds the ``docker`` program: never the PATH of who ran the command.
PROGRAM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
MAX_REQUEST = 4096          # bytes of a request line
MAX_IMAGE_NAME = 512        # characters
MAX_SAID = 2000             # bytes kept of what a failed `docker save` said
WATCH = 0.2                 # seconds between two looks of the reader at its command

_ASK, _IMAGE, _HAS, _SAVE = 'ask', 'image', 'has', 'save'
_ANSWER, _SAVING, _STATUS, _SAID, _ERROR = 'answer', 'saving', 'status', 'said', 'error'
_PR_SET_PDEATHSIG = 1
NOT_ANSWERING = "the Docker store of this host does not answer"

_reader = None      # the reader of this command, once started


def needed(action: str, from_other_stores: bool = False) -> bool:
    """Whether the command *action* is to start a reader: it may copy images from the other
    stores of the host (*from_other_stores*: the option of ``preload-images``), on a host
    where root is given up before the code of a lab and that has a Docker daemon.  Not when
    the site never copies from that store (``params.images_never_copied_from``), nor when that
    parameter is wrong: nothing is copied then."""
    if action == PRELOAD:
        if not from_other_stores:
            return False
    elif action not in STARTS_OF_PROJECTS or params.images_from_other_stores is not True:
        return False
    if not params.host_gives_root_up():
        return False
    try:
        if params.container_engine_kathara in params.engines_never_copied_from():
            return False
    except ValueError:
        return False
    try:
        return stat.S_ISSOCK(os.stat(params.docker_socket_path).st_mode)
    except OSError:
        return False


def start() -> bool:
    """Start the reader of this command.  Called once, at the entry of a command that is root,
    before it lowers or gives up anything: the reader keeps what the command has then.  False,
    and no reader, for a process that is not root."""
    global _reader
    if _reader is not None:
        return True
    if os.geteuid() != 0:
        return False
    sys.stdout.flush()
    sys.stderr.flush()
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    command = os.getpid()
    pid = os.fork()
    if pid == 0:
        _reader_process(theirs, ours, command)      # does not return
    theirs.close()
    _reader = DockerStoreReader(ours, pid)
    return True


def reader():
    """The reader of this command (:class:`DockerStoreReader`), ``None`` when none was started."""
    return _reader


def descriptors() -> tuple:
    """The descriptors a child of the command must keep to ask the reader (``keep_fds`` of
    ``utils_privileges.lab_part``)."""
    return () if _reader is None else (_reader.fileno(),)


# -- in the command -------------------------------------------------------------------------------

class DockerStoreReader:
    """The Docker store of the host as a source of images, asked through the reader: what
    ``engine.image_sources()`` and ``engine.copy_image()`` ask the engine an image comes from."""

    def __init__(self, channel: socket.socket, pid: int = 0):
        self._channel = channel
        self._pid = pid
        self._buffer = b''
        self._lock = threading.Lock()   # one question at a time, a save from its start to its status

    def fileno(self) -> int:
        return self._channel.fileno()

    def _send(self, request: dict):
        self._channel.sendall(json.dumps(request).encode('utf-8') + b'\n')

    def _receive(self) -> tuple:
        """``(the next answer, the descriptors that came with it)``: an :class:`EngineError`
        when the reader is gone or says what is no answer."""
        descriptors_ = []
        try:
            while b'\n' not in self._buffer:
                data, received, _, _ = socket.recv_fds(self._channel, MAX_REQUEST, 4)
                descriptors_ += received
                if not data:
                    raise EngineError(NOT_ANSWERING)
                self._buffer += data
            line, _, self._buffer = self._buffer.partition(b'\n')
            answer = json.loads(line)
            if not isinstance(answer, dict):
                raise ValueError
        except (OSError, ValueError, EngineError):
            for fd in descriptors_:
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise EngineError(NOT_ANSWERING) from None
        return answer, descriptors_

    def has_image(self, image: str) -> bool:
        with self._lock:
            try:
                self._send({_ASK: _HAS, _IMAGE: image})
            except OSError:
                raise EngineError(NOT_ANSWERING) from None
            answer, descriptors_ = self._receive()
        for fd in descriptors_:
            os.close(fd)
        if _ERROR in answer:
            raise EngineError(str(answer[_ERROR]))
        return answer.get(_ANSWER) is True

    def store_is_up(self) -> bool:
        return True

    def open_image_archive(self, image: str, errors):
        """As ``Engine.open_image_archive``: what is returned has the ``stdout`` and the
        ``wait()`` of the running ``docker save``."""
        self._lock.acquire()
        try:
            try:
                self._send({_ASK: _SAVE, _IMAGE: image})
            except OSError:
                raise EngineError(NOT_ANSWERING) from None
            answer, descriptors_ = self._receive()
            if answer.get(_SAVING) is not True or len(descriptors_) != 1:
                for fd in descriptors_:
                    os.close(fd)
                raise EngineError(str(answer.get(_ERROR) or NOT_ANSWERING))
        except BaseException:
            self._lock.release()
            raise
        return _Saving(self, os.fdopen(descriptors_[0], 'rb', buffering=0), errors)


class _Saving:
    """A ``docker save`` the reader runs: its output, and its end."""

    def __init__(self, reader_: DockerStoreReader, stdout, errors):
        self._reader = reader_
        self.stdout = stdout
        self._errors = errors
        self.returncode = None

    def wait(self) -> int:
        if self.returncode is not None:
            return self.returncode
        try:
            answer, descriptors_ = self._reader._receive()
            for fd in descriptors_:
                os.close(fd)
            status, said = answer.get(_STATUS), str(answer.get(_SAID) or '')
            self.returncode = status if isinstance(status, int) and not isinstance(status, bool) else 1
        except EngineError as e:
            self.returncode, said = 1, str(e)
        finally:
            self._reader._lock.release()
        if said:
            with contextlib.suppress(OSError, ValueError):
                self._errors.write(said.encode('utf-8'))
                self._errors.flush()
        return self.returncode


# -- the reader: a process that stays root --------------------------------------------------------

def _reader_process(channel: socket.socket, other_end: socket.socket, command: int):
    """The child of :func:`start`: never returns."""
    try:
        other_end.close()
        _keep_only(channel.fileno())
        gc.freeze()     # nothing of the command is finalized here: its objects name descriptors now closed
        _end_with(command)
        _serve(channel, command)
    except BaseException:       # nothing to tell, nobody to tell it to
        pass
    finally:
        os._exit(0)


def _keep_only(channel_fd: int):
    """The reader holds nothing of the command but its channel: its three standard streams are
    the null device (a program that reads the output of the command does not wait for the
    reader), every other descriptor is closed."""
    null = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        if null != fd:
            os.dup2(null, fd)
    opened = None
    for listing in ('/proc/self/fd', '/dev/fd'):
        try:
            opened = [int(name) for name in os.listdir(listing) if name.isdigit()]
            break
        except OSError:
            continue
    for fd in (range(3, 4096) if opened is None else opened):
        if fd not in (0, 1, 2, channel_fd):
            with contextlib.suppress(OSError):
                os.close(fd)


def _die_with_parent():
    """This process is killed when the one that made it ends (Linux); True when that was asked."""
    if not sys.platform.startswith('linux'):
        return False
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.prctl(_PR_SET_PDEATHSIG, ctypes.c_ulong(signal.SIGKILL), ctypes.c_ulong(0),
                          ctypes.c_ulong(0), ctypes.c_ulong(0)) == 0
    except Exception:
        return False


def _end_with(command: int):
    """The reader ends with the command that started it: asked of the kernel here, and looked
    at by the reader itself wherever it waits (:func:`_readable`, :func:`_wait`).

    The kernel's signal alone is not enough.  It is sent in the name of the process that ends,
    with the check of a ``kill``: a command that has given root up may not signal the reader,
    which is root, and the reader of a command killed during a copy went on to the end of its
    ``docker save`` (measured, Linux 6.12).  The same holds for a process of the command that
    kept the other end of the channel, which the reader would wait for."""
    if _die_with_parent() and _command_ended(command):
        os._exit(0)     # it ended before the request was made


class _CommandEnded(Exception):
    """The command of this reader has ended: nothing left to do, nobody to answer."""


def _command_ended(command: int) -> bool:
    """Whether the process that started this reader has ended: the reader has another parent."""
    return os.getppid() != command


def _readable(what, command: int):
    """Wait until *what* (a descriptor, or what has one) can be read.  A
    :class:`_CommandEnded` when the command ends first."""
    while not select.select([what], [], [], WATCH)[0]:
        if _command_ended(command):
            raise _CommandEnded


def _wait(process: subprocess.Popen, command: int) -> int:
    """The exit status of *process*, a ``docker`` command of the reader.  When the command
    ends first: the process is killed, and a :class:`_CommandEnded`."""
    try:
        while True:
            try:
                return process.wait(timeout=WATCH)
            except subprocess.TimeoutExpired:
                if _command_ended(command):
                    raise _CommandEnded from None
    except BaseException:
        _kill(process)
        raise


def _kill(process: subprocess.Popen):
    with contextlib.suppress(OSError):
        process.kill()
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        process.wait(timeout=5)


def _environment() -> dict:
    """What a ``docker`` command of the reader runs with: nothing of who ran the command, and
    the daemon ``params.py`` names."""
    return {"PATH": PROGRAM_PATH, "LANG": "C.UTF-8", "HOME": "/",
            "DOCKER_HOST": f"unix://{params.docker_socket_path}"}


def _serve(channel: socket.socket, command: int):
    buffer = b''
    while True:
        while b'\n' not in buffer:
            if len(buffer) > MAX_REQUEST:
                return          # not a request: who writes this is not the command
            _readable(channel, command)
            # a descriptor sent with it is nothing the reader asked for: closed at once
            data, sent, _, _ = socket.recv_fds(channel, MAX_REQUEST, 16)
            for fd in sent:
                with contextlib.suppress(OSError):
                    os.close(fd)
            if not data:
                return          # the command ended
            buffer += data
        line, _, buffer = buffer.partition(b'\n')
        if len(line) > MAX_REQUEST:
            return
        _answer(channel, _request_of(line), command)


def _request_of(line: bytes) -> tuple:
    """``(what is asked, the image)`` of a request line; ``(None, None)`` for anything else."""
    try:
        request = json.loads(line)
    except (ValueError, RecursionError):
        return None, None
    if not isinstance(request, dict):
        return None, None
    asked, image = request.get(_ASK), request.get(_IMAGE)
    if asked not in (_HAS, _SAVE) or not image_name_accepted(image):
        return None, None
    return asked, image


def image_name_accepted(image) -> bool:
    """Whether the reader hands *image* to ``docker``: a name as an image has one (the check
    of the images a save file names), which is never an option of the command."""
    return isinstance(image, str) and len(image) <= MAX_IMAGE_NAME and IMAGE_NAME.match(image) is not None


def _reply(channel: socket.socket, answer: dict, descriptors_=()):
    data = json.dumps(answer).encode('utf-8') + b'\n'
    if descriptors_:
        socket.send_fds(channel, [data], list(descriptors_))
    else:
        channel.sendall(data)


def _answer(channel: socket.socket, request: tuple, command: int):
    asked, image = request
    if asked is None:
        _reply(channel, {_ERROR: "the Docker store of this host is asked what it does not answer"})
    elif asked == _HAS:
        _reply(channel, {_ANSWER: _has(image, command)})
    else:
        _save(channel, image, command)


def _has(image: str, command: int) -> bool:
    try:
        asking = subprocess.Popen(['docker', 'image', 'inspect', '--format', '{{.Id}}', image], env=_environment(),
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  preexec_fn=_die_with_parent)
    except (OSError, subprocess.SubprocessError):       # no docker command on this host
        return False
    return _wait(asking, command) == 0


def _save(channel: socket.socket, image: str, command: int):
    read_end, write_end = os.pipe()
    try:
        try:
            saving = subprocess.Popen(['docker', 'save', image], env=_environment(), stdin=subprocess.DEVNULL,
                                      stdout=write_end, stderr=subprocess.PIPE, preexec_fn=_die_with_parent)
        finally:
            os.close(write_end)
    except (OSError, subprocess.SubprocessError) as e:
        os.close(read_end)
        _reply(channel, {_ERROR: str(e)})
        return
    try:
        try:
            _reply(channel, {_SAVING: True}, [read_end])
        finally:
            os.close(read_end)
        said = b''
        while True:     # what it says, to its end: the command may end meanwhile
            _readable(saving.stderr, command)
            data = os.read(saving.stderr.fileno(), 65536)
            if not data:
                break
            said = (said + data)[-MAX_SAID:]
        status = _wait(saving, command)
    except BaseException:
        _kill(saving)   # who read its output is gone
        raise
    finally:
        saving.stderr.close()
    _reply(channel, {_STATUS: status, _SAID: said.decode('utf-8', errors='replace').strip()})
