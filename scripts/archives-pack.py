#!/usr/bin/env python3
"""archives-pack: replace the evaluation archives of each closed project by one file, its pack.

An evaluation writes one archive, and a project is evaluated every minute or two: the archives of
one project are almost the same file a hundred times.  Once a project is closed, its archives

    <directory>/<date>_<project>.zst        (one per evaluation)

are replaced, in the directory they are in, by

    <directory>/pack_<project>.tzst         (a tar of them in one zstandard stream)

which is 20 to 50 times smaller and one file.  Every reader (the commands of ``sre``, the web
agent, the portal) goes on reading an archive under the path it had.  Meant for cron:

    /opt/sre/scripts/archives-pack.py [--older-than DAYS] [-r] [--keep-originals] [--level N]
                                      [--dry-run] [-v | -q] DIRECTORY...
    /opt/sre/scripts/archives-pack.py --unpack [-r] [--dry-run] [-v | -q] DIRECTORY_OR_PACK...
    /opt/sre/scripts/archives-pack.py --check [-r] [-v | -q] DIRECTORY_OR_PACK...

**Which directories.**  DIRECTORY (what ``archive_dirs`` of ``params.py`` names, without its
suffixes), its subdirectories named as a day, and the subdirectories named as a project of both:
the levels the readers of an archive directory read.  With ``-r``, every subdirectory at any
depth.  A link is never followed.  The archives of a project are packed directory by directory:
a project spread over two days gets a pack in each.

**Which projects.**  Those whose archives, in that directory, are all at least ``--older-than``
days old (7 by default), by the date in their name and by the time of their file.  ``0`` packs
every project.  A project that is still evaluated is therefore never touched.  A project that has
one archive there, and no pack yet, is left as it is: it is one file already.

**How, for one project** (nothing is removed before its copy was read back):

1. each archive is read whole and decoded; one that cannot be read stays a file of its own and is
   reported, the others are packed;
2. a pack that is already there is read whole and its archives are kept; an archive that is both a
   file and in the pack with another content: the project is left as it is and reported;
3. the pack is written to a temporary file of the directory and synchronised to the disk;
4. it is read back from the disk and each archive compared (name, size, SHA-256) with step 1;
5. it takes its name (a rename over the pack of before), the directory is synchronised;
6. each original is removed, only if it is still the file that was read in step 1;
7. the pack has the time of its newest archive; the directory of a project keeps its time.

A failure leaves the originals and removes the temporary file; a run that was killed is finished
by the next one.  A second run on a DIRECTORY another one is working on says so and leaves.  A
project whose archives are more than 256 MiB once decompressed stays as separate files.

``--keep-originals`` stops after step 5 (a file that is there is read before the pack; a later run
without the option removes the files that are in the pack).  ``--unpack`` gives the archives back
as files (written, read back and compared, then the pack is removed; never over a file with
another content).  ``--check`` reads every pack whole against its own list and changes nothing.

A pack is read without this program: ``tar --zstd -tvf pack_<project>.tzst`` lists it,
``tar --zstd -xf`` extracts the archives decompressed, and ``zstd -6 <member> -o <name>.zst``
makes one an archive file again.

Run it as root or as the owner of DIRECTORY; root takes the identity of that owner for the work,
so the packs belong to it (mode 0600).  A subdirectory of another account is reported and left
alone.  Update ``sre`` on the hosts and the portal **before** the first run: an older reader
ignores the packs.

Exit status: 0; 1 when something could not be done (the reason on stderr, the rest is still done)
or a pack is damaged; 2 on a usage error.  ``-q`` prints the errors only.
"""
import argparse
import contextlib
import errno
import fcntl
import os
import re
import secrets
import signal
import stat
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

try:
    import SRE                          # noqa: F401  installed: the Debian package
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))    # a checkout: ../src
try:
    import msgpack
    import zstandard as zstd
except ImportError:
    # a checkout keeps its libraries in its venv: run again with that Python, once
    _venv = Path(__file__).resolve().parent.parent / 'venv' / 'bin' / 'python3'
    if __name__ == '__main__' and _venv.is_file() and not os.environ.get('SRE_ARCHIVES_PACK_VENV'):
        os.environ['SRE_ARCHIVES_PACK_VENV'] = '1'
        os.execv(str(_venv), [str(_venv), str(Path(__file__).resolve()), *sys.argv[1:]])
    sys.exit("archives-pack: the Python libraries zstandard and msgpack are needed "
             "(python3-zstandard and python3-msgpack; in a checkout, run it with venv/bin/python3)")
from SRE import archive_pack, params    # noqa: E402

PROGRAM = 'archives-pack'
DEFAULT_DAYS = 7.0
TEMPORARY_PREFIX = '.archives-pack.'    # a name no reader takes for an archive, a pack or a directory
TEMPORARY_SUFFIX = '.tmp'
STALE_AFTER = 86400.0                   # s after which a temporary file is one a killed run left
MAX_DEPTH = 16                          # levels of subdirectories entered with -r
SKIPPED_NAMES = ('lost+found',)
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_NEW = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_GONE = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP)

BASE, DAY, PROJECT, OTHER = 'base', 'day', 'project', 'other'


def is_project(name: str) -> bool:
    """Whether *name* is the one of the directory of a project (a running lab name)."""
    return re.fullmatch(params.archive_project_dir_match_pattern, name, re.ASCII) is not None


def is_day(name: str) -> bool:
    """Whether *name* is the one of the directory of a day."""
    return re.fullmatch(params.archive_day_match_pattern, name, re.ASCII) is not None


def kind_of(name: str) -> str:
    return DAY if is_day(name) else PROJECT if is_project(name) else OTHER


def size_text(size: int) -> str:
    for unit, name in ((1 << 30, 'GiB'), (1 << 20, 'MiB'), (1 << 10, 'KiB')):
        if size >= unit:
            return f"{size / unit:.1f} {name}"
    return f"{size} B"


def reason(error: BaseException) -> str:
    if isinstance(error, OSError) and error.strerror:
        return error.strerror
    return str(error) or error.__class__.__name__


def identity(st: os.stat_result) -> tuple:
    """What tells that a file is still the one that was read."""
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns


def temporary_name() -> str:
    return f"{TEMPORARY_PREFIX}{os.getpid()}.{secrets.token_hex(4)}{TEMPORARY_SUFFIX}"


class Run:
    """The options of a run, what it tells and what it counts."""

    def __init__(self, *, older_than: float = DEFAULT_DAYS, keep_originals: bool = False, level: int | None = None,
                 dry_run: bool = False, verbose: bool = False, quiet: bool = False, now: datetime | None = None):
        self.older_than = older_than
        self.keep_originals = keep_originals
        self.level = level
        self.dry_run = dry_run
        self.verbose = verbose
        self.quiet = quiet
        now = now if now is not None else datetime.now()
        limit = now - timedelta(days=older_than)
        self.cutoff = limit.timestamp()                     # the time of a file must be this or earlier
        self.cutoff_name = limit.strftime('%Y%m%d%H%M%S')   # ... and the date in its name
        self.failures = 0

    def report(self, text: str):
        """Something that could not be done."""
        self.failures += 1
        print(f"{PROGRAM}: {text}", file=sys.stderr)

    def tell(self, text: str):
        if not self.quiet:
            print(text)

    def detail(self, text: str):
        if self.verbose:
            print(text)


@contextlib.contextmanager
def as_owner_of(directory: str):
    """Root works as the owner of *directory*: what is made belongs to that account, and a link
    it would have put there leads nowhere it could not go itself."""
    if os.geteuid() != 0:
        yield
        return
    st = os.stat(directory)
    uid, gid, groups = os.geteuid(), os.getegid(), os.getgroups()
    if st.st_uid == uid:
        yield
        return
    try:
        os.setgroups([])
        os.setegid(st.st_gid)
        os.seteuid(st.st_uid)
        yield
    finally:
        os.seteuid(uid)
        os.setegid(gid)
        os.setgroups(groups)


# -- the files of a directory, through its descriptor -----------------------------------------------

def read_archive(dfd: int, name: str) -> tuple:
    """``(bytes, stat)`` of the archive *name* of the directory open on *dfd*: its bytes once
    decompressed, checked to be an archive (they decode to a dict).  `ValueError` for a file that
    is none or that is bigger than a reader of archives takes (``params.archive_max_size``)."""
    limit = params.archive_max_size
    fd = os.open(name, _FILE, dir_fd=dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):       # before a file object is made of it: one of a directory is refused
            raise ValueError("not a regular file")
        f = os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise
    with f:
        try:
            with zstd.ZstdDecompressor().stream_reader(f) as reader:
                data = reader.read(limit + 1)
        except zstd.ZstdError as e:
            raise ValueError(f"not a zstandard file ({e})") from None
    if len(data) > limit:
        raise ValueError(f"bigger than {limit} bytes once decompressed")
    try:
        decoded = msgpack.unpackb(data, raw=False, use_list=False, strict_map_key=False)
    except Exception as e:      # msgpack has errors of its own
        raise ValueError(f"not an archive ({reason(e)})") from None
    if not isinstance(decoded, dict):
        raise ValueError("not an archive")
    return data, st


def open_pack(dfd: int, name: str):
    """``(binary file, stat)`` of the pack *name* of the directory open on *dfd*, or ``None`` when
    there is none.  `ValueError` for a name that is no regular file."""
    try:
        fd = os.open(name, _FILE, dir_fd=dfd)
    except OSError as e:
        if e.errno == errno.ENOENT:
            return None
        if e.errno in (errno.ELOOP, errno.EMLINK):
            raise ValueError("a link, not a pack") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file")
        return os.fdopen(fd, 'rb'), st
    except BaseException:
        os.close(fd)
        raise


def remove_quietly(dfd: int, name: str):
    with contextlib.suppress(OSError):
        os.unlink(name, dir_fd=dfd)


def from_the_disk(fd: int):
    """Ask that what is read next on *fd* comes from the disk, not from the memory of what was
    just written (where the system can do it)."""
    advise = getattr(os, 'posix_fadvise', None)
    if advise is not None:
        with contextlib.suppress(OSError):
            advise(fd, 0, 0, os.POSIX_FADV_DONTNEED)


def write_file(dfd: int, name: str, mtime: float, fill) -> os.stat_result:
    """Make the file *name* of the directory open on *dfd*: *fill(f)* writes it to a temporary
    file of the directory, which is synchronised to the disk, given the time *mtime* and mode
    0600, checked by *fill.check(f)* on what is read back, then renamed to *name*.  Any failure
    removes the temporary file and leaves *name* as it was.  The `os.stat` of the new file."""
    temporary = temporary_name()
    fd = os.open(temporary, _NEW, 0o600, dir_fd=dfd)
    try:
        with os.fdopen(fd, 'wb') as f:
            fill(f)
            f.flush()
            os.fsync(fd)
            os.utime(fd, (mtime, mtime))
            os.fsync(fd)
            written = os.fstat(fd)
        back = os.open(temporary, _FILE, dir_fd=dfd)
        with os.fdopen(back, 'rb') as f:
            if identity(os.fstat(back)) != identity(written):
                raise archive_pack.PackError("the temporary file is no longer the one that was written")
            from_the_disk(back)
            fill.check(f)
        os.rename(temporary, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    except BaseException:
        remove_quietly(dfd, temporary)
        raise
    os.fsync(dfd)
    return written


def remove_stale_temporaries(run: Run, dfd: int, where: str, names):
    """Remove the temporary files a killed run left in the directory (a day old at least)."""
    for name in names:
        if not (name.startswith(TEMPORARY_PREFIX) and name.endswith(TEMPORARY_SUFFIX)):
            continue
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if stat.S_ISREG(st.st_mode) and time.time() - st.st_mtime >= STALE_AFTER:
                os.unlink(name, dir_fd=dfd)
                run.detail(f"{os.path.join(where, name)}: a temporary file of an earlier run, removed")
        except OSError:
            continue


def listing(dfd: int) -> tuple:
    """``(files, subdirectories, names)`` of the directory open on *dfd*: the names of its
    regular files, of its real subdirectories, and every name."""
    files, subdirectories, names = [], [], set()
    with os.scandir(dfd) as entries:
        for entry in entries:
            names.add(entry.name)
            if entry.is_dir(follow_symlinks=False):
                subdirectories.append(entry.name)
            elif entry.is_file(follow_symlinks=False):
                files.append(entry.name)
    return sorted(files), sorted(subdirectories), names


class Kept:
    """The directory of a project keeps the time it had: an agent that looks for new archives
    decides by that time whether to list it.  The time is given back only when the directory
    holds nothing else than what this run left in it."""

    def __init__(self, dfd: int, names: set):
        self.dfd = dfd
        self.before = os.fstat(dfd)
        self.expected = set(names)

    def added(self, name: str):
        self.expected.add(name)

    def removed(self, name: str):
        """This run removed *name*: a file of that name found at the end was written meanwhile."""
        self.expected.discard(name)

    def restore(self):
        try:
            if set(os.listdir(self.dfd)) <= self.expected:
                os.utime(self.dfd, ns=(self.before.st_atime_ns, self.before.st_mtime_ns))
        except OSError:
            pass


# -- packing ------------------------------------------------------------------------------------------

class PackWriter:
    """What `write_file` writes and checks for the pack of *project*: *entries* in the order of
    their names, the bytes of each read again from its file (*loose*: name → identity of the
    file read first) or taken from the pack that is already there (*old*: its open file)."""

    def __init__(self, dfd: int, project: str, entries: list, loose: dict, old, level: int | None):
        self.dfd, self.project, self.entries, self.loose, self.old, self.level = dfd, project, entries, loose, old, level
        self._from_old = None

    def _data(self, entry) -> bytes:
        if entry.name in self.loose:
            data, st = read_archive(self.dfd, entry.name)
            if identity(st) != self.loose[entry.name]:
                raise archive_pack.PackError(f"{entry.name} changed while it was packed")
            return data
        if self._from_old is None:
            self.old.seek(0)
            self._from_old = archive_pack.iter_archives(self.old)
        for found, data in self._from_old:      # both are in the order of the names
            if found.name == entry.name:
                return data
        raise archive_pack.PackError(f"{entry.name} is not in the pack of before where its list tells")

    def __call__(self, f):
        archive_pack.write(f, self.project, self.entries, self._data, level=self.level)

    def check(self, f):
        archive_pack.verify(f, self.project, self.entries)


def old_enough(run: Run, dfd: int, names: list) -> bool:
    """Whether every archive of *names* is old enough to be packed: by its name, then by the time
    of its file."""
    if run.older_than <= 0:
        return True
    if max(name[:14] for name in names) > run.cutoff_name:
        return False
    for name in names:
        try:
            if os.stat(name, dir_fd=dfd, follow_symlinks=False).st_mtime > run.cutoff:
                return False
        except FileNotFoundError:
            continue
    return True


def pack_project(run: Run, dfd: int, where: str, project: str, names: list, kept: Kept) -> dict | None:
    """Pack the archives *names* of *project* found in the directory *where*, open on *dfd*.
    What was done (``archives`` packed, ``already`` in the pack, bytes ``before`` and ``after``),
    or ``None`` when the project is left as it is."""
    pack = archive_pack.pack_name(project)
    label = os.path.join(where, pack)
    # 1. each archive read whole and decoded
    loose, sizes = {}, {}       # name -> identity of its file / the bytes of its file
    read = {}                   # name -> its entry
    for name in sorted(names):
        try:
            data, st = read_archive(dfd, name)
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as e:
            run.report(f"{os.path.join(where, name)}: cannot be read ({reason(e)}): left as a file of its own")
            continue
        read[name] = archive_pack.entry_of(name, data, st.st_mtime)
        loose[name], sizes[name] = identity(st), st.st_size
        del data
    if not read:
        return None
    # 2. the pack that is already there
    try:
        opened = open_pack(dfd, pack)
    except (OSError, ValueError) as e:
        run.report(f"{label}: {reason(e)}: the archives of this project are left as they are")
        return None
    old, old_size, in_pack = None, 0, ()
    if opened is not None:
        old, st = opened
        old_size = st.st_size
    try:
        if old is not None:
            try:
                found, in_pack = archive_pack.check(old)
            except (OSError, archive_pack.PackError) as e:
                run.report(f"{label}: {reason(e)}: the archives of this project are left as they are")
                return None
            if found != project:
                run.report(f"{label}: the pack of another project ({found}): the archives are left as they are")
                return None
        listed = {entry.name: entry for entry in in_pack}
        differing = [name for name, entry in read.items()
                     if name in listed and (listed[name].size, listed[name].sha256) != (entry.size, entry.sha256)]
        if differing:
            run.report(f"{os.path.join(where, differing[0])}: a file and an archive of {pack} with another content"
                       + (f" ({len(differing)} such archives)" if len(differing) > 1 else '')
                       + ": the project is left as it is")
            return None
        new = sorted(name for name in read if name not in listed)
        entries = sorted([*in_pack, *(read[name] for name in new)], key=lambda entry: entry.name)
        total = sum(entry.size for entry in entries)
        after = old_size
        if new:
            if total > params.archive_pack_max_size:
                run.tell(f"{os.path.join(where, project)}: {size_text(total)} of archives once decompressed, more "
                         f"than a pack takes ({size_text(params.archive_pack_max_size)}): left as separate files")
                return None
            # 3. written and synchronised; 4. read back and compared; 5. renamed
            writer = PackWriter(dfd, project, entries, {name: loose[name] for name in new}, old, run.level)
            try:
                after = write_file(dfd, pack, max(entry.mtime for entry in entries), writer).st_size
            except (OSError, ValueError, UnicodeError) as e:
                run.report(f"{label}: cannot be made ({reason(e)}): the archives of this project are left as they are")
                return None
            kept.added(pack)
    finally:
        if old is not None:
            old.close()
    # 6. the originals, each only if it is still the file that was read
    removed = 0
    if not run.keep_originals:
        for name in sorted(read):
            try:
                if identity(os.stat(name, dir_fd=dfd, follow_symlinks=False)) != loose[name]:
                    run.report(f"{os.path.join(where, name)}: changed since it was read: left there")
                    continue
                os.unlink(name, dir_fd=dfd)
            except FileNotFoundError:
                pass
            except OSError as e:
                run.report(f"{os.path.join(where, name)}: cannot be removed ({reason(e)})")
                continue
            kept.removed(name)
            removed += name not in new
    # what the archives packed now took as files (with the pack of before), and what the pack takes
    done = {'archives': len(new), 'already': removed,
            'before': sum(sizes[name] for name in new) + old_size if new else 0, 'after': after if new else 0}
    if new:
        run.detail(f"{label}: {len(new)} archive(s) packed"
                   + (f" with the {len(in_pack)} it had" if in_pack else '')
                   + f", {size_text(done['before'])} -> {size_text(after)}")
    if removed:
        run.detail(f"{label}: {removed} file(s) that were already in it removed")
    return done


def pack_directory(run: Run, dfd: int, where: str, kind: str, owner: int, totals: dict):
    """Pack the projects of one directory, not of its subdirectories."""
    files, _subdirectories, names = listing(dfd)
    projects: dict = {}
    for name in files:
        project = archive_pack.project_of_archive(name)
        if project is not None:
            projects.setdefault(project, []).append(name)
    # one archive and no pack yet: one file already, nothing to gain
    todo = [project for project in sorted(projects)
            if (len(projects[project]) > 1 or archive_pack.pack_name(project) in names)
            and old_enough(run, dfd, projects[project])]
    if not todo:
        return
    if os.fstat(dfd).st_uid != owner:
        # what is made there would not belong to the account that writes there
        run.report(f"{where}: belongs to another account than the directory given; name it itself")
        return
    if run.dry_run:
        totals['archives'] += sum(len(projects[project]) for project in todo)
        totals['projects'] += len(todo)
        for project in todo:
            run.detail(f"{os.path.join(where, archive_pack.pack_name(project))}: {len(projects[project])} "
                       f"archive(s) to pack")
        return
    remove_stale_temporaries(run, dfd, where, names)
    kept = Kept(dfd, names)
    for project in todo:
        try:
            done = pack_project(run, dfd, where, project, projects[project], kept)
        except (OSError, ValueError) as e:
            run.report(f"{os.path.join(where, project)}: {reason(e)}")
            continue
        if done is None:
            continue
        for key, value in done.items():
            totals[key] += value
        totals['projects'] += bool(done['archives'])
    if kind == PROJECT:
        kept.restore()


# -- unpacking, checking ------------------------------------------------------------------------------

class ArchiveWriter:
    """What `write_file` writes and checks for one archive taken out of a pack."""

    def __init__(self, entry, data: bytes):
        self.entry, self.data = entry, data

    def __call__(self, f):
        f.write(archive_pack.compress_archive(self.data))

    def check(self, f):
        with zstd.ZstdDecompressor().stream_reader(f) as reader:
            data = reader.read(self.entry.size + 1)
        if len(data) != self.entry.size or archive_pack.sha256_of(data) != self.entry.sha256:
            raise archive_pack.PackError(f"{self.entry.name} is not read back as it was written")


def unpack_one(run: Run, dfd: int, where: str, pack: str, kept: Kept) -> int | None:
    """Give the archives of the pack *pack* of the directory open on *dfd* back as files, then
    remove the pack.  The number of archives, or ``None`` when the pack is left as it is."""
    label = os.path.join(where, pack)
    opened = open_pack(dfd, pack)
    if opened is None:
        return None
    f, st = opened
    with f:
        project, entries = archive_pack.check(f)       # read whole before anything is written
        if project != archive_pack.project_of_pack(pack):
            raise archive_pack.PackError(f"the pack of another project ({project})")
        missing = set()
        for entry in entries:
            try:
                data, _st = read_archive(dfd, entry.name)
            except FileNotFoundError:
                missing.add(entry.name)
                continue
            except (OSError, ValueError) as e:
                run.report(f"{os.path.join(where, entry.name)}: there, and cannot be read ({reason(e)}): "
                           f"{pack} is left as it is")
                return None
            if (len(data), archive_pack.sha256_of(data)) != (entry.size, entry.sha256):
                run.report(f"{os.path.join(where, entry.name)}: a file with another content than the archive of "
                           f"{pack}: the pack is left as it is")
                return None
        if run.dry_run:
            run.detail(f"{label}: {len(entries)} archive(s) to unpack")
            return len(entries)
        if missing:
            f.seek(0)
            for entry, data in archive_pack.iter_archives(f, wanted=missing):
                write_file(dfd, entry.name, entry.mtime, ArchiveWriter(entry, data))
                kept.added(entry.name)
                missing.discard(entry.name)
        if missing:
            raise archive_pack.PackError(f"{sorted(missing)[0]} is in its list and not in it")
    # every archive is a file again, read back: the pack goes, if it is still the one that was read
    for entry in entries:
        data, _st = read_archive(dfd, entry.name)
        if (len(data), archive_pack.sha256_of(data)) != (entry.size, entry.sha256):
            raise archive_pack.PackError(f"{entry.name} is not what the pack holds: the pack is kept")
    os.fsync(dfd)
    if identity(os.stat(pack, dir_fd=dfd, follow_symlinks=False)) != identity(st):
        raise archive_pack.PackError("changed while it was unpacked: kept")
    os.unlink(pack, dir_fd=dfd)
    kept.removed(pack)
    run.detail(f"{label}: {len(entries)} archive(s) unpacked")
    return len(entries)


def check_one(run: Run, dfd: int, where: str, pack: str) -> int | None:
    """Read the pack *pack* whole against its list; the number of its archives."""
    opened = open_pack(dfd, pack)
    if opened is None:
        return None
    f, _st = opened
    with f:
        project, entries = archive_pack.check(f)
    if project != archive_pack.project_of_pack(pack):
        raise archive_pack.PackError(f"the pack of another project ({project})")
    run.detail(f"{os.path.join(where, pack)}: {len(entries)} archive(s), "
               f"{size_text(sum(entry.size for entry in entries))} once decompressed")
    return len(entries)


def packs_of_directory(run: Run, dfd: int, where: str, kind: str, owner: int, totals: dict, *, unpack: bool,
                       only: str | None = None):
    """Unpack (or check) the packs of one directory, not of its subdirectories; *only*: that pack
    alone."""
    files, _subdirectories, names = listing(dfd)
    packs = [name for name in files if archive_pack.project_of_pack(name) is not None
             and (only is None or name == only)]
    if only is not None and not packs:
        run.report(f"{os.path.join(where, only)}: not a pack of archives")
        return
    if not packs:
        return
    if unpack and not run.dry_run and os.fstat(dfd).st_uid != owner:
        run.report(f"{where}: belongs to another account than the directory given; name it itself")
        return
    if unpack and not run.dry_run:
        remove_stale_temporaries(run, dfd, where, names)
    kept = Kept(dfd, names)
    for pack in packs:
        try:
            count = unpack_one(run, dfd, where, pack, kept) if unpack else check_one(run, dfd, where, pack)
        except (OSError, ValueError) as e:
            run.report(f"{os.path.join(where, pack)}: {reason(e)}")
            continue
        if count is not None:
            totals['archives'] += count
            totals['projects'] += 1
    if unpack and not run.dry_run and kind == PROJECT:
        kept.restore()


# -- the directories ----------------------------------------------------------------------------------

def walk(run: Run, dfd: int, where: str, kind: str, visit, *, recursive: bool, depth: int = 0):
    """Call *visit(dfd, where, kind)* for the directory open on *dfd* and for those under it that
    are looked at: the days of the directory given and the projects of both, or, with *recursive*,
    every subdirectory.  A link is never followed."""
    try:
        visit(dfd, where, kind)
        _files, subdirectories, _names = listing(dfd)
    except OSError as e:
        run.report(f"{where}: {reason(e)}")
        return
    for name in subdirectories:
        below = kind_of(name)
        if recursive:
            wanted = depth < MAX_DEPTH and not name.startswith('.') and name not in SKIPPED_NAMES
        else:
            wanted = (kind == BASE and below == DAY) or (kind in (BASE, DAY) and below == PROJECT)
        if not wanted:
            continue
        path = os.path.join(where, name)
        try:
            child = os.open(name, _DIR | os.O_NOFOLLOW, dir_fd=dfd)
        except OSError as e:
            if e.errno not in _GONE:        # else gone meanwhile, or a link now
                run.report(f"{path}: {reason(e)}")
            continue
        try:
            walk(run, child, path, below, visit, recursive=recursive, depth=depth + 1)
        finally:
            os.close(child)


def locked(run: Run, dfd: int, directory: str) -> bool:
    """Take the lock of a run on *directory* (kept until its descriptor is closed); False when
    another run holds it.  A file system that has no such lock is worked on without one: two runs
    at once make the same packs."""
    try:
        fcntl.flock(dfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        run.report(f"{directory}: another {PROGRAM} is at work on it; nothing done there")
        return False
    except OSError:
        pass
    return True


def pack(run: Run, directory: str, *, recursive: bool = False) -> bool:
    """Pack the closed projects of *directory*; whether everything could be done."""
    failures = run.failures
    totals = dict.fromkeys(('archives', 'projects', 'already', 'before', 'after'), 0)
    try:
        with as_owner_of(directory):
            dfd = os.open(directory, _DIR)
            try:
                if run.dry_run or locked(run, dfd, directory):
                    owner = os.fstat(dfd).st_uid
                    kind = kind_of(os.path.basename(os.path.realpath(directory)))
                    walk(run, dfd, directory, BASE if kind == OTHER else kind,
                         lambda fd, where, kind: pack_directory(run, fd, where, kind, owner, totals),
                         recursive=recursive)
            finally:
                os.close(dfd)
    except OSError as e:
        run.report(f"{directory}: {reason(e)}")
    if run.dry_run:
        run.tell(f"{directory}: {totals['archives']} archive(s) of {totals['projects']} project(s) to pack")
    elif totals['archives'] or totals['already']:
        text = f"{directory}: {totals['archives']} archive(s) of {totals['projects']} project(s) packed"
        if totals['archives']:
            text += f", {size_text(totals['before'])} -> {size_text(totals['after'])}"
        if run.keep_originals:
            text += " (the originals are kept)"
        elif totals['already']:
            text += f", {totals['already']} file(s) that were already in a pack removed"
        run.tell(text)
    else:
        run.tell(f"{directory}: nothing to pack")
    return run.failures == failures


def unpack_or_check(run: Run, target: str, *, unpack: bool, recursive: bool = False) -> bool:
    """Unpack (or check) the pack *target*, or the packs of the directory *target*; whether
    everything could be done and every pack is whole."""
    failures = run.failures
    totals = dict.fromkeys(('archives', 'projects'), 0)
    only = None if os.path.isdir(target) else os.path.basename(target)
    directory = target if only is None else (os.path.dirname(target) or '.')
    changes = unpack and not run.dry_run
    try:
        with as_owner_of(directory):
            dfd = os.open(directory, _DIR)
            try:
                if not changes or locked(run, dfd, directory):
                    owner = os.fstat(dfd).st_uid
                    kind = kind_of(os.path.basename(os.path.realpath(directory)))
                    kind = BASE if kind == OTHER else kind

                    def visit(fd, where, kind):
                        packs_of_directory(run, fd, where, kind, owner, totals, unpack=unpack, only=only)

                    if only is None:
                        walk(run, dfd, directory, kind, visit, recursive=recursive)
                    else:
                        visit(dfd, directory, kind)
            finally:
                os.close(dfd)
    except OSError as e:
        run.report(f"{directory}: {reason(e)}")
    if unpack:
        run.tell(f"{target}: {totals['archives']} archive(s) of {totals['projects']} pack(s) "
                 f"{'to unpack' if run.dry_run else 'unpacked'}")
    else:
        run.tell(f"{target}: {totals['projects']} pack(s) checked, {totals['archives']} archive(s)")
    return run.failures == failures


# -- the command ----------------------------------------------------------------------------------------

def days(text: str) -> float:
    value = float(text)
    if not value >= 0 or value == float('inf'):
        raise argparse.ArgumentTypeError("a number of days, 0 or more")
    return value


def level(text: str) -> int:
    value = int(text)
    if not 1 <= value <= 22:
        raise argparse.ArgumentTypeError("a zstandard level, 1 to 22")
    return value


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog=PROGRAM,
        description="Replace the evaluation archives of each closed project by one file, its pack "
                    "(pack_<project>.tzst, in the directory they are in), which every reader of archives opens.")
    parser.add_argument('targets', nargs='+', metavar='DIRECTORY',
                        help="an archive directory, without suffix (with --unpack and --check: or a pack)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--unpack', action='store_true',
                      help="give the archives of the packs back as files, then remove the packs")
    mode.add_argument('--check', action='store_true', help="read every pack whole against its list; change nothing")
    parser.add_argument('--older-than', type=days, default=None, metavar='DAYS',
                        help=f"pack the projects whose archives are all at least this old (default: "
                             f"{DEFAULT_DAYS:g}; 0: every project)")
    parser.add_argument('-r', '--recursive', action='store_true',
                        help="every subdirectory at any depth (default: the days of DIRECTORY and the projects of both)")
    parser.add_argument('--keep-originals', action='store_true',
                        help="leave the archives that were packed where they are")
    parser.add_argument('--level', type=level, default=None, metavar='N',
                        help=f"zstandard level of a pack (default: {params.archive_pack_level})")
    parser.add_argument('-n', '--dry-run', action='store_true', help="tell what would be done, change nothing")
    told = parser.add_mutually_exclusive_group()
    told.add_argument('-v', '--verbose', action='store_true', help="one line per pack")
    told.add_argument('-q', '--quiet', action='store_true', help="print the errors only")
    args = parser.parse_args(argv)
    if args.unpack or args.check:
        for option, given in (('--older-than', args.older_than is not None), ('--keep-originals', args.keep_originals),
                              ('--level', args.level is not None)):
            if given:
                parser.error(f"{option}: not with {'--unpack' if args.unpack else '--check'}")
        if args.check and args.dry_run:
            parser.error("--dry-run: not with --check, which changes nothing")
    changes = not (args.check or args.dry_run)
    for target in args.targets:
        directory = target
        if args.unpack or args.check:
            if not os.path.isdir(target):
                if not archive_pack.is_pack(target) or not os.path.isfile(target) or os.path.islink(target):
                    parser.error(f"{target}: neither a directory nor a pack of archives")
                directory = os.path.dirname(target) or '.'
        elif not os.path.isdir(target):
            parser.error(f"{target}: not a directory")
        if changes and os.geteuid() not in (0, os.stat(directory).st_uid):
            parser.error(f"{directory}: run this as root or as the owner of the directory")
    run = Run(older_than=DEFAULT_DAYS if args.older_than is None else args.older_than,
              keep_originals=args.keep_originals, level=args.level, dry_run=args.dry_run, verbose=args.verbose,
              quiet=args.quiet)
    # every target is done, whatever happened to the one before
    if args.unpack or args.check:
        results = [unpack_or_check(run, target, unpack=args.unpack, recursive=args.recursive) for target in args.targets]
    else:
        results = [pack(run, target, recursive=args.recursive) for target in args.targets]
    return 0 if all(results) else 1


def _terminated(signum, _frame):
    raise SystemExit(128 + signum)      # the temporary file of the moment is removed on the way out


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, _terminated)
    sys.exit(main())
