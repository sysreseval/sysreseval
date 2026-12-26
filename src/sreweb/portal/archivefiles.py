"""The archive files of the evaluations on the portal host (``[archives] directory`` of
``web.toml``): the *Archive file* view of the Archives page, what ``sre cat`` shows of an archive
(the commands run and their outputs, the answers, the data of the lab, the saved files).

The archives table names an archive by its file name only, and the files may be moved inside the
directory at any time (a nightly rotation renames ``current/<machine>/`` to ``YYYY-MM-DD/``): a
file is **looked up by name, at any depth, at each request**, and no path is ever stored.

``ArchiveFiles`` is the lookup, synchronous and thread-safe.  It keeps one summary per directory
(not per file: a site writes 10 000 to 20 000 archives a day): the smallest and the greatest
archive name directly inside, and the sub-directories.  A name is probed (one ``lstat``) in the
directories whose range holds it and in the most recently modified ones, so a file written
seconds ago is found without reading any directory.  On a miss the tree is read again, each
known directory checked with one ``fstat`` and listed only when it changed, and the probe runs
again: that is what finds a renamed directory or a file moved alone.

A host may keep the archives of each project in a directory of its own, named as the project
(an ``archive_dirs`` entry of its ``params.py`` ending with ``@@@start``; several hundred new
ones a day on a site).  Such a directory is **neither kept nor read**: its name is in the name of
each of its archives (``project_of``), so the file is probed at ``<directory>/<project>/<name>``
in the known directories whose range of project names holds the project, and in the most
recently modified ones (a project started after their listing).  A directory named as a
project is therefore never looked into for anything else than the archives of that project.

The archives of a closed project may have been replaced by **one file, its pack**
(``pack_<project>.tzst``, in the directory they were in; ``sbin/sre-archives`` of SRE): a
directory keeps the range of the projects of its packs as it does for the directories of
projects, and an archive that is no file is looked for in the pack of its project, which is opened
to see whether it lists the name.  A file is tried before a pack in the places the listings give.

Nothing here comes from ``SRE`` (the portal installs alone): the reader, the reader of a pack and
the fields of ``sre cat`` are written again, ``tests/test_web_archive_files.py`` compares them
with the command's.  ``zstandard`` and ``msgpack`` are imported when first needed
(``import_codecs``)."""
import asyncio
import collections
import errno
import hashlib
import heapq
import json
import logging
import math
import os
import re
import stat
import tarfile
import threading
import time
import urllib.parse
from dataclasses import dataclass

from ..config import ConfigError

log = logging.getLogger('sreweb.portal')

# the name of an archive (``params.get_archive_name``: the 14 digits of the time, the running lab
# name): one path component, never ``..``.  The name comes from the archives table, filled with
# what the agents sent: checked before any system call
NAME_RE = re.compile(r'[0-9]{14}_[^/\x00-\x1f\x7f]+\.zst', re.ASCII)
MAX_NAME_BYTES = 255
ARCHIVE_PREFIX = 15             # the 14 digits and the ``_`` before the running lab name
ARCHIVE_SUFFIX = '.zst'
# the name of the directory of a project: a running lab name
# (params.archive_project_dir_match_pattern of SRE: a test keeps them equal)
PROJECT_DIR_RE = re.compile(r'[0-9]+@@@[^/\x00]+')
# the pack of a project, its archives in one file (params.archive_pack_* of SRE: a test keeps
# these names and bounds equal): a tar stream in one zstandard frame, a manifest first, then one
# member per archive, the bytes of the archive decompressed
PACK_RE = re.compile(r'pack_([0-9]+@@@[^/\x00]+)\.tzst', re.ASCII)
PACK_PREFIX = 'pack_'
PACK_SUFFIX = '.tzst'
PACK_MEMBER_SUFFIX = '.msgpack'
PACK_MANIFEST = 'MANIFEST.json'
PACK_FORMAT = 'sre-archives-pack'
PACK_VERSION = 1                # a pack of a later version is not read
PACK_FORMAT_KEY = 'format'
PACK_VERSION_KEY = 'version'
PACK_PROJECT_KEY = 'running_lab_name'
PACK_ARCHIVES_KEY = 'archives'
PACK_NAME_KEY = 'name'
PACK_SIZE_KEY = 'size'
PACK_SHA256_KEY = 'sha256'
PACK_MTIME_KEY = 'mtime'
PACK_MANIFEST_MAX = 16 << 20    # bytes of the manifest of a pack
MAX_PACK_SIZE = 256 << 20       # bytes of the archives of a pack, once decompressed
ARCHIVE_LEVEL = 6               # the zstandard level of an archive file: one taken out of a pack

MAX_DEPTH = 6                   # sub-directory levels read under the root
MAX_DIRS = 200_000              # directories kept (about 400 bytes each)
HOT_DIRS = 256                  # the most recently modified directories, probed for every name
MTIME_SETTLE = 3.0              # s a directory time must have been seen unchanged before a listing is trusted
OLD_MTIME = 3600.0              # ... or the time is this old on the wall clock when it is listed
REFRESH_COST_FACTOR = 5         # the next reading of the tree waits this many times the last one's duration
REFRESH_MAX_INTERVAL = 120.0    # ... at most
REFRESH_WAIT = 2.0              # s a lookup waits for the next reading to be allowed, rather than answer "later"
REFRESH_LOCK_WAIT = 15.0        # s a lookup waits for a reading of the tree in progress

MAX_FILE_SIZE = 64 << 20        # bytes of an archive file
MAX_ARCHIVE_SIZE = 64 << 20     # bytes once decompressed (params.archive_max_size of the agents)
ZSTD_WINDOW_MAX = 1 << 25
MAX_OUTPUT_CHARS = 256 << 10    # characters of one command output in the view
MAX_OUTPUTS_CHARS = 8 << 20     # ... and of all of them
MAX_SAVED_NAME = 255            # characters of the name of a saved file asked for

SLOTS = 2                       # archive files read at a time
SLOT_WAIT = 10.0                # s a request waits for a slot
TIMEOUT = 30.0                  # s a request waits for its file (an NFS mount that hangs)
RETRY_AFTER = 5

FOUND = 'found'
MISSING = 'missing'             # not in the directory, read since the lookup began
PENDING = 'pending'             # not found in what is known; the directory may not be read again yet
DENIED = 'denied'               # found, not readable by the portal
UNSURE = 'unsure'               # not found, but a part of the directory could not be read
UNAVAILABLE = 'unavailable'     # the directory itself cannot be read
BUSY = 'busy'                   # the directory is being read

_NOT_THERE = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

# the keys of an archive (params.*_keyword of SRE, which the portal does not import)
RUNNING_LAB_NAME = 'running_lab_name'
EVAL_DATE = 'eval_date'
CONTAINER_ENGINE = 'container_engine'      # the engine of the evaluated project; missing in an older archive
SRE_VERSION = 'sre_version'                # the version of sre that evaluated it; missing in an older archive
LOGIN = 'login'
HOSTNAME = 'hostname'
EXAM_JSON = 'exam_json'
HINTS = 'hints'                            # the hints the student had taken; missing for a lab without hints
# the total and the mark of each scope without any hint; missing unless the hints of the lab cost points there
TOTAL_WITHOUT_HINTS_SELF = 'total_grade_without_hints_self_eval'
MARK_WITHOUT_HINTS_SELF = 'mark_without_hints_self_eval'
TOTAL_WITHOUT_HINTS_EXO = 'total_grade_without_hints_exo_eval'
MARK_WITHOUT_HINTS_EXO = 'mark_without_hints_exo_eval'
# what the script of the lab adjusted when the evaluated project started; missing for a project without it
ADJUSTED_PARAMETERS = 'adjusted_parameters'


class ArchiveFileError(Exception):
    """What a request about an archive file answers when it cannot be served."""

    def __init__(self, status: int, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.retry_after = retry_after


class ArchiveTooBig(ValueError):
    pass


def import_codecs() -> tuple:
    """``(zstandard, msgpack)``, or ``ConfigError`` naming the packages (checked when a directory
    is configured, like the database driver)."""
    try:
        import msgpack
        import zstandard
    except ImportError:
        raise ConfigError("archives.directory: the zstandard and msgpack libraries are not installed "
                          "(python3-zstandard and python3-msgpack, or `pip install zstandard msgpack` "
                          "in the venv)") from None
    return zstandard, msgpack


def valid_name(name) -> bool:
    """Whether *name* is the file name of an archive: a single path component."""
    return (isinstance(name, str) and NAME_RE.fullmatch(name) is not None
            and len(name.encode('utf-8', 'surrogatepass')) <= MAX_NAME_BYTES)


def project_of(name: str) -> str:
    """The running lab name in the name of an archive (what the directory of its project is
    named), ``''`` when what follows the date is no running lab name."""
    project = name[ARCHIVE_PREFIX:-len(ARCHIVE_SUFFIX)]
    return project if PROJECT_DIR_RE.fullmatch(project) else ''


def _day_of(name: str) -> str:
    """The day the digits at the start of *name* tell, as the hosts name the directory of a day
    (params.archive_day_format of SRE: ``YYYY-MM-DD``)."""
    return f"{name[:4]}-{name[4:6]}-{name[6:8]}"


def _reason(error: OSError) -> str:
    return error.strerror or errno.errorcode.get(error.errno, str(error))


@dataclass(frozen=True, slots=True)
class DirInfo:
    """What is kept of one directory.  ``stamp`` is ``(st_dev, st_ino, st_mtime_ns)`` read on the
    descriptor before its listing: an entry added, removed or renamed changes the time."""
    path: str                   # relative to the root, '' = the root
    stamp: tuple
    lo: str = ''                # smallest / greatest archive name directly inside ('' = none)
    hi: str = ''
    files: int = 0              # archive names directly inside
    subdirs: tuple = ()         # the sub-directories read in their turn (not those of projects)
    plo: str = ''               # smallest / greatest name of a directory of project directly inside ('' = none)
    phi: str = ''
    projects: int = 0           # directories of projects directly inside: counted, never read
    seen: float = 0.0           # monotonic clock: this stamp first seen
    settled: bool = False       # the listing was taken while the stamp was known to be stable
    error: str = ''             # why it could not be opened or listed ('' = read)
    klo: str = ''               # smallest / greatest project among the packs directly inside ('' = none)
    khi: str = ''
    packs: int = 0              # packs directly inside: counted, opened only for an archive of their project


@dataclass(frozen=True, slots=True)
class Location:
    """The outcome of a lookup."""
    status: str
    name: str
    directory: str = ''         # FOUND / DENIED: relative to the root, '' = the root itself
    size: int = 0
    mtime: float = 0.0
    detail: str = ''            # what could not be read
    checked_age: float = 0.0    # MISSING / PENDING: seconds since the directory was last read
    retry_after: float = 0.0    # PENDING: seconds until it may be read again
    pack: str = ''              # FOUND: the name of the pack that holds the archive ('' = a file of its own);
    #                             size is then the one of the pack, mtime the time the file of the archive had


class ArchiveFiles:
    """The archive files under *root*, found by name.  Synchronous and thread-safe; the system
    calls may block (NFS): never called from the event loop."""

    def __init__(self, root: str, *, clock=time.monotonic, wall=time.time, max_depth: int = MAX_DEPTH,
                 max_dirs: int = MAX_DIRS, hot_dirs: int = HOT_DIRS, settle: float = MTIME_SETTLE,
                 lock_wait: float = REFRESH_LOCK_WAIT, refresh_wait: float = REFRESH_WAIT, sleep=None):
        self.root = root
        self.max_depth = max_depth
        self.max_dirs = max_dirs
        self.hot_dirs = hot_dirs
        self.settle = settle
        self.lock_wait = lock_wait
        self.refresh_wait = refresh_wait
        self._clock = clock
        self._wall = wall
        self._lock = threading.Lock()               # the fields below, replaced together by a reading
        self._refresh_lock = threading.Lock()       # one reading of the tree at a time
        self._cancel = threading.Event()
        self._sleep = sleep if sleep is not None else self._cancel.wait
        self._dirs: dict = {}                       # relative path → DirInfo
        self._root_error = ''
        self._unread: tuple = ()                    # ((path, reason), ...): directories not read
        self._capped = ''                           # why a part of the tree was left unread ('' = all read)
        # the readings are numbered as they start (a clock may give two of them the same time):
        # a lookup that noted `_seq` when it began was served by any reading of a higher number
        self._seq = 0                               # the number of the last reading started
        self._done = 0                              # the number of the last reading completed
        self._ended: float | None = None            # the last reading completed: its end, its duration
        self._duration = 0.0
        self.stats = collections.Counter()          # probes, checks, listings, refreshes (the tests)

    # -- reading the tree --------------------------------------------------------------------

    def cancel(self):
        """Stops a reading in progress (the portal stops)."""
        self._cancel.set()

    def refresh(self) -> dict:
        """Reads the tree now (the start of the portal, the tests); ``status()``."""
        with self._refresh_lock:
            self._refresh_locked()
        return self.status()

    def _refresh_for(self, seq: int) -> float | None:
        """Reads the tree again for a lookup that noted ``_seq`` = *seq* when it began, unless
        it was read since.  ``0``: what is known was read after the lookup began (a file not
        found then is not there); a number of seconds: the tree was read too recently for what
        a reading costs (files asked again and again after a purge must not hammer NFS) and may
        be read again after that long, a wait of at most ``refresh_wait`` being made here;
        ``None``: another thread has been reading the tree for more than ``lock_wait`` seconds."""
        if not self._refresh_lock.acquire(timeout=self.lock_wait):
            return None
        try:
            if self._done > seq:
                return 0.0          # read since this lookup began, by a lookup it waited for
            if self._ended is not None:
                allowed = self._ended + min(REFRESH_COST_FACTOR * self._duration, REFRESH_MAX_INTERVAL)
                left = allowed - self._clock()
                if left > self.refresh_wait:
                    return left
                if left > 0:
                    self._sleep(left)
            self._refresh_locked()
            return 0.0
        finally:
            self._refresh_lock.release()

    def _refresh_locked(self):
        self._seq += 1
        number = self._seq
        started = self._clock()
        old = self._dirs
        new: dict = {}
        unread: list = []
        capped = ['']
        root_error = ''
        try:
            fd = os.open(self.root, _DIR_FLAGS)         # the root may be a symbolic link, nothing under it
        except OSError as e:
            root_error = f"{self.root}: {_reason(e)}"
        else:
            try:
                self._scan(fd, '', 0, old, new, unread, capped)
            except OSError as e:
                root_error = f"{self.root}: {_reason(e)}"
            finally:
                os.close(fd)
        if self._cancel.is_set():
            return
        ended = self._clock()
        with self._lock:
            self._dirs = new
            self._root_error = root_error
            self._unread = tuple(unread)
            self._capped = capped[0]
            self._ended, self._duration = ended, ended - started
            self._done = number
        self.stats['refreshes'] += 1

    def _scan(self, fd: int, rel: str, depth: int, old: dict, new: dict, unread: list, capped: list):
        """Summarises the directory open on *fd* and those under it."""
        st = os.fstat(fd)
        self.stats['checks'] += 1
        stamp = (st.st_dev, st.st_ino, st.st_mtime_ns)
        prev = old.get(rel)
        same = prev is not None and prev.stamp == stamp and not prev.error
        if same and prev.settled:
            info = prev             # nothing was added, removed or renamed in it since its listing
        else:
            now = self._clock()
            seen = prev.seen if same else now
            # a listing taken in the second the directory changed may miss an entry added in
            # that same second with the same time (coarse times): trusted only when the time was
            # already old, on this clock or on the wall
            settled = now - seen >= self.settle or self._wall() - st.st_mtime >= OLD_MTIME
            try:
                lo, hi, files, subdirs, plo, phi, projects, klo, khi, packs = self._list(fd)
            except OSError as e:
                info = DirInfo(rel, stamp, seen=seen, error=_reason(e))
            else:
                info = DirInfo(rel, stamp, lo, hi, files, subdirs, plo, phi, projects, seen, settled,
                               klo=klo, khi=khi, packs=packs)
        new[rel] = info
        if info.error:
            unread.append((rel, info.error))
        if depth >= self.max_depth:
            if info.subdirs:
                capped[0] = f"the directories more than {self.max_depth} levels deep are not read"
            return
        for sub in info.subdirs:
            if self._cancel.is_set():
                return
            if len(new) >= self.max_dirs:
                capped[0] = f"more than {self.max_dirs} directories: not all were read"
                return
            child = f"{rel}/{sub}" if rel else sub
            try:
                child_fd = os.open(sub, _DIR_FLAGS | os.O_NOFOLLOW, dir_fd=fd)
            except OSError as e:
                if e.errno not in _NOT_THERE:           # else gone, or a symbolic link now
                    new[child] = DirInfo(child, (0, 0, 0), error=_reason(e))
                    unread.append((child, _reason(e)))
                continue
            try:
                self._scan(child_fd, child, depth + 1, old, new, unread, capped)
            except OSError as e:                        # its fstat (a stale NFS handle)
                new[child] = DirInfo(child, (0, 0, 0), error=_reason(e))
                unread.append((child, _reason(e)))
            finally:
                os.close(child_fd)

    def _list(self, fd: int) -> tuple:
        self.stats['listings'] += 1
        lo = hi = plo = phi = klo = khi = ''
        files = projects = packs = 0
        subdirs = []
        with os.scandir(fd) as entries:
            for entry in entries:
                name = entry.name
                if name.startswith('.'):
                    continue
                if NAME_RE.fullmatch(name):
                    files += 1
                    if not lo or name < lo:
                        lo = name
                    if name > hi:
                        hi = name
                elif (packed := PACK_RE.fullmatch(name)) is not None:
                    # the pack of a project: found by the name of the project, opened when asked
                    packs += 1
                    project = packed.group(1)
                    if not klo or project < klo:
                        klo = project
                    if project > khi:
                        khi = project
                elif name != 'lost+found' and entry.is_dir(follow_symlinks=False):
                    if PROJECT_DIR_RE.fullmatch(name):
                        # the directory of a project: found by its name, never read
                        projects += 1
                        if not plo or name < plo:
                            plo = name
                        if name > phi:
                            phi = name
                    else:
                        subdirs.append(name)
        return lo, hi, files, tuple(sorted(subdirs)), plo, phi, projects, klo, khi, packs

    # -- looking a name up -------------------------------------------------------------------

    def _candidates(self, dirs: dict, name: str) -> list:
        """Where *name* may be, as ``(directory relative to the root, file name)``: the file
        name is *name* itself, or the one of the pack of its project (``pack_name``), which
        must then be opened to know.  In this order:

        - the file in the directory of its project, in the directories whose range of projects
          holds it (first in the one named as the day of the archive, then in the one named as
          the day its project started: where the hosts write it; the others by their times,
          which may be equal and decide nothing), and in the directories whose range of archives
          holds the name;
        - the pack in the directories whose range of packs holds the project (same order), and
          in the directories of the project above (their content is never listed);
        - the file, then the pack, in the most recently modified directories (a file written
          after their listing is above their range), each with the directory of the project in
          it when it has such directories (a project started after its listing)."""
        infos = [d for d in dirs.values() if not d.error]
        project = project_of(name)
        day, started = _day_of(name), _day_of(project)
        pack = pack_name(project) if project else ''

        def by_day(d):
            named = os.path.basename(d.path)
            return 0 if named == day else 1 if named == started else 2, -d.stamp[2]

        of_project = sorted((d for d in infos if project and d.plo and d.plo <= project <= d.phi), key=by_day)
        in_range = sorted((d for d in infos if d.lo and d.lo <= name <= d.hi), key=lambda d: -d.stamp[2])
        of_pack = sorted((d for d in infos if project and d.klo and d.klo <= project <= d.khi), key=by_day)
        hot = heapq.nlargest(self.hot_dirs, infos, key=lambda d: d.stamp[2])
        inside = lambda d: f"{d.path}/{project}" if d.path else project     # noqa: E731
        places = [(inside(d), name) for d in of_project] + [(d.path, name) for d in in_range]
        places += [(d.path, pack) for d in of_pack] + [(inside(d), pack) for d in of_project]
        for d in hot:
            places.append((d.path, name))
            if project and d.projects:
                places.append((inside(d), name))
        for d in hot if project else ():
            places.append((d.path, pack))
            if d.projects:
                places.append((inside(d), pack))
        seen = set()
        return [place for place in places if not (place in seen or seen.add(place))]

    def _open_checked(self, rel: str, name: str) -> tuple:
        """``(fd, stat)`` of the regular file *name* of the directory *rel*, every component
        opened from the root without following a symbolic link: a directory replaced by a link
        after its listing leads nowhere."""
        fd = os.open(self.root, _DIR_FLAGS)
        try:
            for part in rel.split('/') if rel else ():
                child = os.open(part, _DIR_FLAGS | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            file_fd = os.open(name, _FILE_FLAGS, dir_fd=fd)
        finally:
            os.close(fd)
        try:
            st = os.fstat(file_fd)
            if not stat.S_ISREG(st.st_mode):
                raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), name)
        except BaseException:
            os.close(file_fd)
            raise
        return file_fd, st

    def _probe(self, name: str) -> tuple:
        """``(Location, fd or None)`` from what is known of the tree."""
        with self._lock:
            dirs, root_error, unread, capped, ended = \
                self._dirs, self._root_error, self._unread, self._capped, self._ended
        troubles = {}               # path → reason: where the name could not be looked for
        denied = None
        for place, file in self._candidates(dirs, name):
            path = os.path.join(self.root, place, file)
            self.stats['probes'] += 1
            try:
                found = os.lstat(path)
            except OSError as e:
                if e.errno not in _NOT_THERE:
                    troubles.setdefault(place, _reason(e))      # once: a place is tried for the file, then the pack
                continue
            if not stat.S_ISREG(found.st_mode):
                continue            # a symbolic link, a directory, a FIFO named like an archive
            try:
                fd, st = self._open_checked(place, file)
            except OSError as e:
                if e.errno in (errno.EACCES, errno.EPERM):
                    denied = denied or Location(DENIED, file, place, found.st_size, found.st_mtime,
                                                detail=_reason(e))
                elif e.errno not in _NOT_THERE:     # else moved meanwhile
                    troubles.setdefault(place, _reason(e))
                continue
            if file == name:
                return Location(FOUND, name, place, st.st_size, st.st_mtime), fd
            # the pack of the project: does it hold this archive?
            self.stats['packs'] += 1
            try:
                entry = pack_entry_fd(fd, name)
                os.lseek(fd, 0, os.SEEK_SET)
            except Exception as e:      # no pack, damaged, or a read error: it may be in it
                os.close(fd)
                troubles.setdefault(f"{place}/{file}" if place else file,
                                    _reason(e) if isinstance(e, OSError) else f"a pack that cannot be read ({e})")
                continue
            if entry is None:
                os.close(fd)            # the pack of another directory of this project holds it, or none
                continue
            return Location(FOUND, name, place, st.st_size, entry[2], pack=file), fd
        if denied is not None:
            return denied, None
        if root_error:
            return Location(UNAVAILABLE, name, detail=root_error), None
        if ended is None:
            return Location(UNAVAILABLE, name, detail=f"{self.root}: not read yet"), None
        troubles = list(troubles.items()) + list(unread)
        if troubles:
            path, reason = troubles[0]
            count = f"{len(troubles)} director{'y' if len(troubles) == 1 else 'ies'}"
            return Location(UNSURE, name, detail=f"{count} cannot be read (e.g. {path or '.'}: {reason})"), None
        if capped:
            return Location(UNSURE, name, detail=capped), None
        if not any(d.files or d.projects or d.packs for d in dirs.values()):
            return Location(UNAVAILABLE, name, detail=f"{self.root}: no archive file in it (not mounted?)"), None
        return Location(MISSING, name, checked_age=max(0.0, self._clock() - ended)), None

    def open(self, name: str) -> tuple:
        """``(Location, fd)``: the archive file *name* open for reading when its status is
        ``FOUND`` (the caller closes it), else ``None`` and why."""
        if not valid_name(name):
            return Location(MISSING, str(name)[:MAX_NAME_BYTES], detail="not the name of an archive"), None
        seq, done = self._seq, self._done
        location, fd = self._probe(name)
        if fd is not None:
            return location, fd
        left = self._refresh_for(seq)
        if left is None:
            return Location(BUSY, name), None
        if self._done != done:          # the tree was read meanwhile, here or by another lookup
            location, fd = self._probe(name)
        if fd is None and left > 0 and location.status == MISSING:
            # the file may have been moved since the last reading: never "not there" on old news
            location = Location(PENDING, name, checked_age=location.checked_age, retry_after=left)
        return location, fd

    def locate(self, name: str) -> Location:
        location, fd = self.open(name)
        if fd is not None:
            os.close(fd)
        return location

    def status(self) -> dict:
        with self._lock:
            dirs = self._dirs
            return {'root': self.root, 'directories': len(dirs), 'files': sum(d.files for d in dirs.values()),
                    'projects': sum(d.projects for d in dirs.values()),
                    'packs': sum(d.packs for d in dirs.values()),
                    'unread': len(self._unread), 'capped': bool(self._capped), 'error': self._root_error,
                    'read': self._ended is not None, 'duration': self._duration}


# -- reading an archive ------------------------------------------------------------------------

def read_bytes_fd(fd: int, max_size: int = MAX_FILE_SIZE) -> bytes:
    """The bytes of the file open on *fd*, ``ArchiveTooBig`` above *max_size*."""
    with os.fdopen(fd, 'rb', closefd=False) as f:
        data = f.read(max_size + 1)
    if len(data) > max_size:
        raise ArchiveTooBig(f"archive file bigger than {max_size} bytes")
    return data


def read_archive_fd(fd: int, max_size: int = MAX_ARCHIVE_SIZE) -> dict:
    """The dict of the archive open on *fd*, read as ``sre cat`` reads it (arrays as tuples: the
    keys of ``tests`` are ``(machine, step)`` and ``(command, timeout)``).  At most *max_size*
    decompressed bytes: a zstd bomb is an ``ArchiveTooBig``, never the portal's memory."""
    zstandard, _msgpack = import_codecs()
    with os.fdopen(fd, 'rb', closefd=False) as f:
        if os.fstat(fd).st_size > MAX_FILE_SIZE:
            raise ArchiveTooBig(f"archive file bigger than {MAX_FILE_SIZE} bytes")
        with zstandard.ZstdDecompressor(max_window_size=ZSTD_WINDOW_MAX).stream_reader(f) as reader:
            data = reader.read(max_size + 1)
    if len(data) > max_size:
        raise ArchiveTooBig(f"archive bigger than {max_size} bytes once decompressed")
    return decode_archive(data)


def decode_archive(data: bytes) -> dict:
    """The dict of an archive from its decompressed bytes."""
    _zstandard, msgpack = import_codecs()
    raw = msgpack.unpackb(data, raw=False, use_list=False, strict_map_key=False)
    if not isinstance(raw, dict):
        raise ValueError("not an archive")
    return raw


# -- reading a pack ----------------------------------------------------------------------------

def pack_name(project: str) -> str:
    """The name of the pack of *project* (a running lab name)."""
    return f"{PACK_PREFIX}{project}{PACK_SUFFIX}"


class _Bounded:
    """The decompressed stream of a pack, refusing more bytes than its manifest accounts for: a
    member the manifest does not list, however big, is never read through."""
    ROOM = 4096                 # bytes of tar headers and padding allowed per member

    def __init__(self, reader, allowed: int):
        self._reader = reader
        self._left = allowed

    def allow(self, allowed: int):
        """From now on, *allowed* bytes at most."""
        self._left = allowed

    def read(self, size=-1):
        data = self._reader.read(size if size is not None and size > 0 else 1 << 16)
        self._left -= len(data)
        if self._left < 0:
            raise ValueError("a pack that holds more than its manifest tells")
        return data


def _pack_manifest(text: bytes) -> dict:
    """``{archive name: (size, sha256, mtime)}`` of the text of the manifest of a pack."""
    doc = json.loads(text.decode('utf-8'))
    if not isinstance(doc, dict) or doc.get(PACK_FORMAT_KEY) != PACK_FORMAT:
        raise ValueError("not the manifest of a pack of archives")
    version = doc.get(PACK_VERSION_KEY)
    if not isinstance(version, int) or isinstance(version, bool) or not 1 <= version <= PACK_VERSION:
        raise ValueError(f"a pack of a format this portal does not read (version {version!r})")
    project, listed = doc.get(PACK_PROJECT_KEY), doc.get(PACK_ARCHIVES_KEY)
    if not isinstance(project, str) or not isinstance(listed, list):
        raise ValueError("a manifest without project or archives")
    entries = {}
    for item in listed:
        item = item if isinstance(item, dict) else {}
        name, size, digest, mtime = (item.get(key) for key in (PACK_NAME_KEY, PACK_SIZE_KEY, PACK_SHA256_KEY,
                                                               PACK_MTIME_KEY))
        if (not valid_name(name) or project_of(name) != project or name in entries
                or not isinstance(size, int) or isinstance(size, bool) or size < 0
                or not isinstance(digest, str)
                or not isinstance(mtime, (int, float)) or isinstance(mtime, bool) or not math.isfinite(mtime)):
            raise ValueError("a manifest that does not describe its archives")
        entries[name] = (size, digest, float(mtime))
    return entries


def _pack_members(fd: int):
    """A generator over the pack open on *fd* at its start: first its manifest (``_pack_manifest``),
    then ``(archive name, tar member, tar file)`` for each member the manifest lists, in the order
    of the stream.  Nothing is ever extracted to a file."""
    zstandard, _msgpack = import_codecs()
    if os.fstat(fd).st_size > 2 * MAX_PACK_SIZE + PACK_MANIFEST_MAX:
        raise ArchiveTooBig(f"a pack bigger than {MAX_PACK_SIZE} bytes")
    with os.fdopen(fd, 'rb', closefd=False) as f:
        reader = zstandard.ZstdDecompressor(max_window_size=ZSTD_WINDOW_MAX).stream_reader(f, closefd=False)
        bounded = _Bounded(reader, PACK_MANIFEST_MAX + (1 << 16))
        try:
            with tarfile.open(fileobj=bounded, mode='r|') as tar:
                first = tar.next()
                if first is None or first.name != PACK_MANIFEST or not first.isreg():
                    raise ValueError("a pack that does not begin with a manifest")
                if first.size > PACK_MANIFEST_MAX:
                    raise ArchiveTooBig("a pack whose manifest is too big")
                entries = _pack_manifest(tar.extractfile(first).read())
                total = sum(size for size, _digest, _mtime in entries.values())
                if total > MAX_PACK_SIZE:
                    raise ArchiveTooBig(f"a pack of more than {MAX_PACK_SIZE} bytes once decompressed")
                bounded.allow(total + _Bounded.ROOM * (len(entries) + 4) + (1 << 16))
                yield entries
                members = {name[:-len(ARCHIVE_SUFFIX)] + PACK_MEMBER_SUFFIX: name for name in entries}
                while True:
                    info = tar.next()
                    if info is None:
                        return
                    if info.isreg() and info.name in members:
                        yield members[info.name], info, tar
        except (tarfile.TarError, zstandard.ZstdError, EOFError) as e:
            raise ValueError(f"no pack of archives, or a damaged one ({e})") from None


def pack_entry_fd(fd: int, name: str) -> tuple | None:
    """``(size, sha256, mtime)`` of the archive *name* in the pack open on *fd* at its start, as
    its manifest tells (the beginning of the pack alone is read); ``None`` when the manifest does
    not list it.  ``ValueError`` for a file that is no pack."""
    members = _pack_members(fd)
    try:
        return next(members).get(name)
    finally:
        members.close()


def read_pack_member_fd(fd: int, name: str, max_size: int = MAX_ARCHIVE_SIZE) -> bytes:
    """The bytes of the archive *name*, decompressed, from the pack open on *fd* at its start,
    checked against the manifest (size, SHA-256).  ``ArchiveTooBig`` above *max_size*;
    ``ValueError`` for a pack that does not hold it as its manifest tells."""
    members = _pack_members(fd)
    try:
        entry = next(members).get(name)
        if entry is None:
            raise ValueError("a pack that does not list this archive")
        size, digest, _mtime = entry
        if size > max_size:
            raise ArchiveTooBig(f"archive bigger than {max_size} bytes once decompressed")
        for found, info, tar in members:
            if found != name:
                continue
            if info.size != size:       # before it is read: no more than max_size bytes in memory
                break
            data = tar.extractfile(info).read()
            if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
                break
            return data
        raise ValueError("a pack that does not hold this archive as its manifest tells (damaged)")
    finally:
        members.close()


def archive_file_bytes(data: bytes) -> bytes:
    """The bytes of an archive file holding *data* (an archive taken out of a pack), as an
    evaluation writes it: what ``sre cat`` and every other reader of archives take."""
    zstandard, _msgpack = import_codecs()
    return zstandard.ZstdCompressor(level=ARCHIVE_LEVEL).compress(data)


def _plain(value):
    """*value* as JSON can carry it (tuples as lists, bytes decoded, any key a string)."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {key if isinstance(key, str) else str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode('utf-8', errors='replace')
    return str(value)


def _pair(value, default) -> tuple:
    if isinstance(value, (tuple, list)) and len(value) >= 2:
        return value[0], value[1]
    return str(value), default


def _tests(tests, budget: list, max_output: int) -> list:
    """The ``tests`` of an archive (``{(machine, step): {(command, timeout): (output, code)}}``)
    as ``sre cat`` lists them: one entry per machine and step, in that order, the commands in
    the order they ran.  The outputs are cut at *max_output* characters, and at what is left of
    *budget* for the whole archive (``truncated`` + ``length``)."""
    if not isinstance(tests, dict):
        return []
    items = list(tests.items())
    try:
        items.sort(key=lambda item: (item[0][0], item[0][1]))
    except Exception:
        pass
    result = []
    for outer, commands in items:
        machine, step = _pair(outer, 0)
        entries = []
        for inner, value in (commands.items() if isinstance(commands, dict) else ()):
            command, timeout = _pair(inner, 0)
            output, code = _pair(value, 0)
            entry = {'command': _plain(command), 'timeout': _plain(timeout), 'code': _plain(code)}
            output = _plain(output)
            if isinstance(output, str):
                kept = max(0, min(max_output, budget[0]))
                if len(output) > kept:
                    entry['truncated'] = True
                    entry['length'] = len(output)
                    output = output[:kept]
                budget[0] -= len(output)
            entry['output'] = output
            entries.append(entry)
        result.append({'machine': _plain(machine), 'step': _plain(step), 'commands': entries})
    return result


def _errors(entries) -> list:
    result = []
    for entry in entries if isinstance(entries, (list, tuple)) else ():
        if isinstance(entry, (list, tuple)) and len(entry) >= 2:
            result.append({'category': str(entry[0]), 'text': _plain(entry[1])})
        else:
            result.append({'category': 'ERROR', 'text': _plain(entry)})
    return result


def _file_size(content) -> int:
    if isinstance(content, (bytes, bytearray)):
        return len(content)
    return len(str(content).encode('utf-8', errors='replace'))


def _without_hints(raw: dict, total_key: str, mark_key: str) -> dict:
    """The total and the mark of a scope without any hint, for an archive that has them; nothing
    for every other (as ``sre cat``)."""
    if total_key not in raw:
        return {}
    return {total_key: _plain(raw.get(total_key)), mark_key: _plain(raw.get(mark_key))}


def archive_view(raw: dict, *, max_output: int = MAX_OUTPUT_CHARS, max_outputs: int = MAX_OUTPUTS_CHARS) -> dict:
    """What ``sre cat --json`` prints of an archive (its ``data``, ``tests``, ``errors``,
    ``answers`` and ``grades`` sections, key for key, and ``hints`` for an archive that has the
    key), with ``files`` as ``[{name, size}]`` (the contents are downloaded one by one), the long
    outputs cut, and the text of an error that has translations left as its dict (the page
    resolves it in its language; ``sre cat`` prints the dict as a string)."""
    answers = raw.get('answers')
    answers = answers if isinstance(answers, dict) else {}
    try:
        data = json.loads(raw['data_json'])
        data = data.get('data', data)
    except Exception:
        data = str(raw.get('data_json', '(missing)'))
    files = raw.get('files')
    files = files if isinstance(files, dict) else {}
    total = raw.get('total_grade', 0)
    hints = {}
    if HINTS in raw:
        taken = raw[HINTS]
        hints = {'hints': _plain([dict(e) for e in taken if isinstance(e, dict)])
                 if isinstance(taken, (list, tuple)) else None}
    return {
        'data': _plain(data),
        'tests': _tests(raw.get('tests', {}), [max_outputs], max_output),
        'errors': _errors(raw.get('errors', ())),
        'answers': _plain(answers),
        'grades': {
            RUNNING_LAB_NAME: _plain(raw.get(RUNNING_LAB_NAME, '')),
            EVAL_DATE: _plain(raw.get(EVAL_DATE)),
            CONTAINER_ENGINE: _plain(raw.get(CONTAINER_ENGINE)),
            SRE_VERSION: _plain(raw.get(SRE_VERSION)),
            LOGIN: _plain(answers.get(LOGIN, '')),
            HOSTNAME: _plain(answers.get(HOSTNAME, '')),
            'grade_list': _plain([dict(e) for e in raw.get('grade_list', ()) if isinstance(e, dict)]),
            'grade_parts': _plain([dict(p) for p in raw.get('grade_parts', ()) if isinstance(p, dict)]),
            'total_grade_self_eval': _plain(raw.get('total_grade_self_eval', total)),
            'total_max_self_eval': _plain(raw.get('total_max_self_eval', raw.get('total_max', 0))),
            'mark_self_eval': _plain(raw.get('mark_self_eval', raw.get('mark'))),
            **_without_hints(raw, TOTAL_WITHOUT_HINTS_SELF, MARK_WITHOUT_HINTS_SELF),
            'total_grade_exo_eval': _plain(raw.get('total_grade_exo_eval', total)),
            'total_max_exo_eval': _plain(raw.get('total_max_exo_eval', raw.get('total_max', 0))),
            'mark_exo_eval': _plain(raw.get('mark_exo_eval', raw.get('mark'))),
            **_without_hints(raw, TOTAL_WITHOUT_HINTS_EXO, MARK_WITHOUT_HINTS_EXO),
            'maximum_mark': _plain(raw.get('maximum_mark')),
            EXAM_JSON: _plain(raw.get(EXAM_JSON)),
            **({ADJUSTED_PARAMETERS: _plain(raw.get(ADJUSTED_PARAMETERS))} if ADJUSTED_PARAMETERS in raw else {}),
        },
        **hints,
        'files': [{'name': str(name), 'size': _file_size(content)} for name, content in files.items()],
    }


def attachment(name: str) -> str:
    """The ``Content-Disposition`` of a download named *name* (an archive, a saved file): a
    plain ASCII name, and the real one in the RFC 5987 form."""
    plain = re.sub(r'[^A-Za-z0-9._@+-]', '_', name)[:MAX_NAME_BYTES] or 'file'
    return f"attachment; filename=\"{plain}\"; filename*=UTF-8''{urllib.parse.quote(name, safe='')}"


def saved_file(raw: dict, name: str) -> bytes | None:
    """The content of the file *name* saved in the archive (``files``), None when it has none."""
    files = raw.get('files')
    if not isinstance(files, dict) or name not in files:
        return None
    content = files[name]
    return bytes(content) if isinstance(content, (bytes, bytearray)) else str(content).encode('utf-8', errors='replace')


# -- the asyncio side --------------------------------------------------------------------------

class ArchiveFileStore:
    """The archive files for the routes.  Every lookup and read runs in a thread of its own,
    ``SLOTS`` at a time, and a slot is given back when its thread ends, not when the request
    gives up: a mount that hangs holds these slots and nothing else of the portal (neither the
    queries of the database nor the reports)."""

    def __init__(self, root: str, *, files: ArchiveFiles | None = None, slots: int = SLOTS,
                 wait: float = SLOT_WAIT, timeout: float = TIMEOUT):
        import_codecs()
        self.root = root
        self.files = files if files is not None else ArchiveFiles(root)
        self.wait = wait
        self.timeout = timeout
        self._slots = asyncio.Semaphore(slots)

    def describe(self) -> str:
        return f"{self.root} (looked up by name at any depth)"

    def start(self):
        """Reads the tree once in the background, so that the first request finds it read."""
        threading.Thread(target=self._first_reading, daemon=True, name='archive-files').start()

    def _first_reading(self):
        try:
            status = self.files.refresh()
        except Exception:
            log.exception("archive files: the reading of %s failed", self.root)
            return
        if status['error']:
            log.warning("archive files: %s (looked for again at each request)", status['error'])
        else:
            log.info("archive files: %d archive(s) in %d directories of %s%s%s, read in %.1f s%s",
                     status['files'], status['directories'], self.root,
                     f" and {status['projects']} directories of projects (not read: their archives are "
                     f"found by name)" if status['projects'] else '',
                     f", {status['packs']} pack(s) of closed projects" if status['packs'] else '',
                     status['duration'],
                     f"; {status['unread']} directories cannot be read" if status['unread'] else '')

    async def stop(self):
        self.files.cancel()

    async def _call(self, fn, *args):
        try:
            await asyncio.wait_for(self._slots.acquire(), self.wait)
        except asyncio.TimeoutError:
            raise ArchiveFileError(503, "other archive files are being read, try again in a moment",
                                   RETRY_AFTER) from None
        loop = asyncio.get_running_loop()
        future = loop.create_future()
        future.add_done_callback(lambda f: f.cancelled() or f.exception())     # an outcome nobody waits for

        def done(outcome, error):
            self._slots.release()
            if future.done():
                return
            if error is not None:
                future.set_exception(error)
            else:
                future.set_result(outcome)

        def run():
            try:
                outcome, error = fn(*args), None
            except Exception as e:
                outcome, error = None, e
            try:
                loop.call_soon_threadsafe(done, outcome, error)
            except RuntimeError:
                pass        # the loop is closed: the portal stopped

        threading.Thread(target=run, daemon=True, name='archive-file').start()
        try:
            return await asyncio.wait_for(asyncio.shield(future), self.timeout)
        except asyncio.TimeoutError:
            raise ArchiveFileError(503, "the archives directory does not answer", RETRY_AFTER) from None

    @staticmethod
    def _refusal(location: Location) -> ArchiveFileError:
        if location.status == MISSING:
            if location.detail:
                return ArchiveFileError(404, f"{location.name}: {location.detail}")
            return ArchiveFileError(404, "the archive file is not in the archives directory")
        if location.status == PENDING:
            wait = max(1, math.ceil(location.retry_after))
            return ArchiveFileError(503, f"the archive file was not found so far: the archives directory, read "
                                         f"{round(location.checked_age)} s ago, is read again in {wait} s", wait)
        if location.status == DENIED:
            where = f"{location.directory}/{location.name}" if location.directory else location.name
            return ArchiveFileError(409, f"the portal cannot read {where}: {location.detail} "
                                         f"(the archives are written for their owner only)")
        if location.status == UNSURE:
            return ArchiveFileError(409, f"the archive file was not found, and {location.detail}")
        if location.status == BUSY:
            return ArchiveFileError(503, "the archives directory is being read, try again in a moment", RETRY_AFTER)
        return ArchiveFileError(503, f"the archives directory cannot be read: {location.detail}", RETRY_AFTER)

    def _opened(self, name: str) -> tuple:
        location, fd = self.files.open(name)
        if fd is None:
            raise self._refusal(location)
        return location, fd

    @staticmethod
    def _where(location: Location) -> str:
        """Where the archive was found, relative to the root: its directory, with the name of
        the pack when it is in one."""
        if not location.pack:
            return location.directory
        return f"{location.directory}/{location.pack}" if location.directory else location.pack

    def _load(self, name: str) -> tuple:
        location, fd = self._opened(name)
        try:
            if location.pack:
                return location, decode_archive(read_pack_member_fd(fd, name))
            return location, read_archive_fd(fd)
        except ArchiveTooBig as e:
            raise ArchiveFileError(413, str(e)) from None
        except Exception as e:
            log.warning("archive files: %r of %s cannot be decoded: %s", name, self._where(location) or '.', e)
            raise ArchiveFileError(422, "the archive file cannot be decoded") from None
        finally:
            os.close(fd)

    def _view(self, name: str, rln: str) -> dict:
        location, raw = self._load(name)
        view = archive_view(raw)
        view.update(archive=name, directory=self._where(location), size=location.size, mtime=location.mtime,
                    mismatch=bool(rln) and raw.get(RUNNING_LAB_NAME) != rln)
        return view

    def _raw(self, name: str) -> bytes:
        location, fd = self._opened(name)
        try:
            if location.pack:
                # an archive file of its own, as the evaluation wrote it (the same content; the
                # compressed bytes are those of today's compressor)
                return archive_file_bytes(read_pack_member_fd(fd, name))
            return read_bytes_fd(fd)
        except ArchiveTooBig as e:
            raise ArchiveFileError(413, str(e)) from None
        except OSError as e:
            raise ArchiveFileError(503, f"the archive file cannot be read: {_reason(e)}", RETRY_AFTER) from None
        except Exception as e:
            log.warning("archive files: %r of %s cannot be read: %s", name, self._where(location) or '.', e)
            raise ArchiveFileError(422, "the archive file cannot be decoded") from None
        finally:
            os.close(fd)

    def _saved(self, name: str, file: str) -> bytes:
        _location, raw = self._load(name)
        content = saved_file(raw, file)
        if content is None:
            raise ArchiveFileError(404, "no such file in the archive")
        return content

    async def view(self, name: str, rln: str = '') -> dict:
        """The content of the archive file *name* (``archive_view``) with where it was found
        (``directory``, relative), its ``size`` and ``mtime``, and ``mismatch`` when its running
        lab name is not *rln* (a file of that name written by something else)."""
        return await self._call(self._view, name, rln)

    async def raw(self, name: str) -> bytes:
        """The archive file itself."""
        return await self._call(self._raw, name)

    async def saved(self, name: str, file: str) -> bytes:
        """One of the files saved in the archive."""
        return await self._call(self._saved, name, file)
