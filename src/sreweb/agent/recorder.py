"""The recording of the terminals of an exam project: what ``sre connect`` does with asciinema
for an exam of the Qt GUI, done by the agent for the terminals of the web.

The agent already reads the output of every terminal (``terminals.TerminalSession``); it writes
it as it comes in a file ``asciinema play`` reads (asciicast v2: a header line, then one JSON
array per event), in ``.private/records/`` of the project, where ``sre connect`` puts its own.
``sre eval --save-records`` then saves that directory with the evaluations of the exam.  The
sessions are not run under asciinema: a pool host is shared by a class, where that would be
more processes per terminal, and files without any limit.

- The events: ``o`` the output, ``r`` a new size of the terminal, ``m`` a marker (somebody who
  can type came or left: an instructor may join the terminal of a student).  What is typed is
  recorded through its echo alone, so a password is not.
- A file grows by a bounded rate (:data:`BURST`, then :data:`RATE` per second): a terminal left
  on ``yes`` must not fill the disk of everybody's projects.  It is no limit on the total,
  which could be used up on purpose to work unrecorded afterwards: what comes too fast is
  left out and said to be (``[… N bytes not recorded]``), and the output that follows at the
  pace of somebody who works is recorded again within a second.
- Every event is written at once: the file is whole whenever it is saved.
- The directory belongs to the ``sre`` account and the agent is root: it is reached by
  descriptors without following a link, and the file is a new one (``projectfiles.py``).
- What goes wrong ends the recording with a warning, never the terminal.
"""
import codecs
import json
import logging
import os
import re
import time
from datetime import datetime

from SRE import params, project_files

from .projectfiles import ProjectFiles

log = logging.getLogger('sreweb.agent')

BURST = 4 << 20        # bytes a terminal may write in its file at once...
RATE = 8 << 10         # ... then per second
RESUME = 1 << 10       # once the burst is used up: nothing is written for less than that
MAX_NAMES = 100        # recordings of one device within one second
_UNSAFE = re.compile(r'[^A-Za-z0-9_.-]')
_NEW_FILE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_APPEND


def _safe(name: str) -> str:
    return _UNSAFE.sub('_', name)[:64]


def _open_records(files: ProjectFiles, owner) -> int:
    """A descriptor of the records directory of the project, made for the account when it is
    missing."""
    with files.directory(params.private_dir_name) as private:
        try:
            fd = project_files.make_directory(private, params.records_dir_name, 0o700)
        except FileExistsError:
            return project_files.open_subdirectory(private, params.records_dir_name)
        try:
            if owner is not None and os.geteuid() == 0:
                os.fchown(fd, *owner)
        except BaseException:
            os.close(fd)
            raise
        return fd


def _new_file(directory: int, stem: str) -> tuple[int, str]:
    for n in range(1, MAX_NAMES + 1):
        name = f"{stem}.cast" if n == 1 else f"{stem}_{n}.cast"
        try:
            return os.open(name, _NEW_FILE, 0o600, dir_fd=directory), name
        except FileExistsError:
            continue
    raise FileExistsError(f"{stem}: too many recordings")


class SessionRecorder:
    """The recording of one terminal, from its creation (``OSError`` when the file cannot be
    made) to :meth:`close`.

    *login*: who opened the terminal, in the name of the file when it is not *project_owner*.
    *owner*: the ``(uid, gid)`` the file is given to by an agent that is root."""

    def __init__(self, files: ProjectFiles, device: str, *, login: str, project_owner: str, cols: int, rows: int,
                 owner: tuple | None = None, clock=time.monotonic):
        now = datetime.now()
        stem = f"{_safe(device)}_{now:%Y%m%d%H%M%S}" + ('' if login == project_owner else f"_{_safe(login)}")
        directory = _open_records(files, owner)
        try:
            self._fd, self.name = _new_file(directory, stem)
        finally:
            os.close(directory)
        self.label = f"{os.path.basename(files.top)}/{self.name}"
        if owner is not None and os.geteuid() == 0:
            try:
                os.fchown(self._fd, *owner)
            except BaseException:
                os.close(self._fd)
                raise
        self._clock = clock
        self._start = self._refilled = clock()
        self._allowance = float(BURST)
        self._size = 0              # bytes of whole lines in the file
        self._skipped = 0           # bytes of output left out since the last one written
        self._new_size: tuple | None = None         # a size told while nothing could be written
        self._decoder = codecs.getincrementaldecoder('utf-8')('replace')
        self._write({'version': 2, 'width': cols, 'height': rows, 'timestamp': int(now.timestamp()),
                     'idle_time_limit': params.recorder_idle_time_limit, 'title': f"{device} ({login})",
                     'env': {'TERM': 'xterm-256color'}})

    @property
    def active(self) -> bool:
        """Still recording: neither closed nor given up after an error."""
        return self._fd is not None

    # -- what happens in the terminal -------------------------------------------------------------

    def output(self, data: bytes):
        if not self.active or not data:
            return
        room = self._room()
        if room < min(RESUME, len(data)):
            self._skip(len(data))
            return
        self._tell_held()
        # (a byte of output may take six in the file: the allowance may then go below zero, by
        # a few kB once the burst is used up)
        text = self._decoder.decode(data[:room])
        if text:
            self._event('o', text)
        if len(data) > room:
            self._skip(len(data) - room)

    def resize(self, cols: int, rows: int):
        self._new_size = (cols, rows)
        if self._room() > 0:
            self._tell_held()

    def marker(self, label: str):
        self._event('m', label)

    def close(self):
        """The end of the recording."""
        self._tell_held()
        if self.active:
            os.close(self._fd)
            self._fd = None

    # -- the file -----------------------------------------------------------------------------------

    def _room(self) -> int:
        """What may be written now, in bytes of the file."""
        now = self._clock()
        self._allowance = min(float(BURST), self._allowance + (now - self._refilled) * RATE)
        self._refilled = now
        return int(self._allowance)

    def _skip(self, count: int):
        self._skipped += count
        self._decoder.reset()       # what follows does not continue what was written

    def _tell_held(self):
        """What could not be written when it happened: the output left out, the last size."""
        if self._skipped:
            count, self._skipped = self._skipped, 0
            self._event('o', f"\r\n[… {count} bytes not recorded]\r\n")
        if self._new_size is not None:
            (cols, rows), self._new_size = self._new_size, None
            self._event('r', f"{cols}x{rows}")

    def _event(self, kind: str, text: str):
        self._write([round(self._clock() - self._start, 6), kind, text])

    def _write(self, value):
        if not self.active:
            return
        line = json.dumps(value, ensure_ascii=False).encode('utf-8') + b'\n'
        try:
            written = os.write(self._fd, line)
            if written != len(line):
                raise OSError("the file system is full")
        except OSError as e:
            self._fail(e)
            return
        self._size += written
        self._allowance -= written

    def _fail(self, error: OSError):
        """Give the recording up: the file keeps its whole lines."""
        log.warning("recording %s stopped: %s", self.label, error)
        fd, self._fd = self._fd, None
        try:
            os.ftruncate(fd, self._size)
        except OSError:
            pass
        finally:
            os.close(fd)
