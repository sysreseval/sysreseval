"""The pack of a project: its evaluation archives in one file, and the one reader of archives.

An evaluation writes one archive, ``<date>_<running lab name>.zst`` (zstandard + msgpack,
``Grade0.save_tests_on_file()``), and never touches it again.  The archives of one project are
almost identical; once the project is closed, ``sbin/sre-archives`` replaces them, in the
directory they were in, by one file::

    pack_<running lab name>.tzst
    └─ one zstandard frame (level 19, a 32 MiB window, content checksum)
       └─ tar
          ├─ MANIFEST.json                        always first
          ├─ <date 1>_<running lab name>.msgpack  one per archive, in the order of the names
          └─ ...

A member is the bytes of its archive **decompressed**, whole: no difference is computed here,
the compressor still has the earlier archives in its window when it reaches the next one.  The
manifest names the archives (``params.archive_pack_*_key``: the file name each had, the size and
the SHA-256 of its decompressed bytes, the time of its file); it is first, so a pack is listed by
decompressing its first kilobytes.  A pack is never changed in place, and is read without this
module by ``tar --zstd -xf`` then ``zstd -6 <member> -o <name>.zst``.

**A packed archive keeps its path.**  ``<directory>/<date>_<project>.zst`` is no longer a file,
and :func:`load` given that path finds the member in ``<directory>/pack_<project>.tzst``.  A file
that is there always wins over the member of the same name.

**The directory of a project.**  Where each project has a directory of its own
(``<base>/<project>/``), the manifest of its pack says so
(``params.archive_pack_project_directory_key``), and the tool may then put the pack in the
directory above and remove that directory.  The archives of such a pack are listed where the
pack is (``<base>/<date>_<project>.zst``), and the path they had is still read: an archive asked
for in a directory named as its project, when no pack beside it holds it, is looked for in the
pack of that project in the directory above (:func:`pack_paths_of`).

The readers may be root in a directory another account writes (the web agent): a pack is opened
without following a link, the manifest and the bytes read are bounded, only regular members are
read, by exact name, and nothing is ever extracted to a file by ``tarfile``.
"""
import errno
import hashlib
import io
import json
import math
import os
import re
import stat
import tarfile
import threading
from collections import OrderedDict
from typing import NamedTuple

import msgpack
import zstandard as zstd

from SRE import params

ARCHIVE_NAME_RE = re.compile(params.archive_name_match_pattern, re.ASCII)
PACK_NAME_RE = re.compile(params.archive_pack_name_match_pattern, re.ASCII)
PROJECT_RE = re.compile(params.archive_project_dir_match_pattern, re.ASCII)
SHA256_RE = re.compile(r'[0-9a-f]{64}', re.ASCII)

ARCHIVE_LEVEL = 6               # the level of Grade0.save_tests_on_file(): an archive taken out of a pack
MANIFESTS_KEPT = 1024           # manifests kept in memory, by the stamp of their pack
# bytes of archives kept in memory, the packs read last: by a command of sre (which also keeps one
# pack bigger than that, alone), and by a reader with a limit (the web agent, a daemon)
CACHE_MAX_BYTES = 64 << 20
LIMITED_CACHE_MAX_BYTES = 16 << 20
_MEMBER_ROOM = 4096             # bytes of tar headers and padding allowed per member
_SLACK = 1 << 16                # ... and for the end of the tar stream
_FRAME_CHUNK = 2048             # bytes of a pack given at a time to the decoder that looks for the end of its frame
_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, 'O_NONBLOCK', 0)


class PackError(ValueError):
    """A pack that cannot be read: no pack, damaged, or not what its manifest tells."""


class Entry(NamedTuple):
    """An archive of a pack, as its manifest names it."""
    name: str           # the file name the archive had
    size: int           # bytes once decompressed
    sha256: str         # of those bytes
    mtime: float        # the time of its file


# -- names ---------------------------------------------------------------------------------------

def project_of_archive(name) -> str | None:
    """The running lab name in the file name of an archive; None for another name."""
    m = ARCHIVE_NAME_RE.fullmatch(str(name))
    return m.group(2) if m and PROJECT_RE.fullmatch(m.group(2)) else None


def project_of_pack(name) -> str | None:
    """The running lab name in the file name of a pack; None for another name."""
    m = PACK_NAME_RE.fullmatch(str(name))
    return m.group(1) if m else None


def is_pack(path) -> bool:
    """Whether *path* is named as a pack."""
    return project_of_pack(os.path.basename(os.fspath(path))) is not None


def pack_name(running_lab_name) -> str:
    return params.archive_pack_name(running_lab_name)


def pack_path_of(archive_path) -> str | None:
    """Where the pack that may hold the archive *archive_path* is: beside it, named after its
    project.  None when the name is not the one of an archive."""
    directory, name = os.path.split(os.fspath(archive_path))
    project = project_of_archive(name)
    return None if project is None else os.path.join(directory, pack_name(project))


def pack_paths_of(archive_path) -> list:
    """Where the pack that may hold the archive *archive_path* is looked for, in this order: beside
    it (:func:`pack_path_of`); then, when the directory of the archive is named as its project,
    in the directory above, where the tool puts the pack of a project whose directory it removes.
    Empty when the name is not the one of an archive."""
    directory, name = os.path.split(os.fspath(archive_path))
    project = project_of_archive(name)
    if project is None:
        return []
    places = [os.path.join(directory, pack_name(project))]
    above, named = os.path.split(directory)
    if named == project:
        places.append(os.path.join(above, pack_name(project)))
    return places


def member_name(archive_name: str) -> str:
    """The name of the member of a pack that holds the archive *archive_name*."""
    return archive_name[:-len(params.archive_suffix)] + params.archive_pack_member_suffix


# -- the format ----------------------------------------------------------------------------------

def sha256_of(data) -> str:
    return hashlib.sha256(data).hexdigest()


def entry_of(name: str, data, mtime: float) -> Entry:
    """The entry of the archive *name* whose decompressed bytes are *data*."""
    return Entry(name, len(data), sha256_of(data), float(mtime))


def manifest_bytes(project: str, entries, project_directory: bool = False) -> bytes:
    """The manifest of a pack of *project* holding *entries*; with *project_directory*, of a pack
    made in a directory named as its project (the key is written only then: a reader that does
    not know it ignores it)."""
    doc = {
        params.archive_pack_format_key: params.archive_pack_format,
        params.archive_pack_version_key: params.archive_pack_version,
        params.archive_pack_project_key: project,
    }
    if project_directory:
        doc[params.archive_pack_project_directory_key] = True
    doc[params.archive_pack_archives_key] = [{
        params.archive_pack_name_key: e.name,
        params.archive_pack_size_key: e.size,
        params.archive_pack_sha256_key: e.sha256,
        params.archive_pack_mtime_key: e.mtime,
    } for e in entries]
    return json.dumps(doc, ensure_ascii=False, indent=1).encode('utf-8')


def _parse_manifest(text: bytes) -> tuple:
    """``(project, entries, project directory)`` of the text of a manifest (the last one: whether
    it says the pack was made in a directory named as its project); `PackError` for anything
    else."""
    try:
        doc = json.loads(text.decode('utf-8'))
    except (ValueError, RecursionError) as e:
        raise PackError(f"its manifest cannot be read ({e.__class__.__name__})") from None
    if not isinstance(doc, dict) or doc.get(params.archive_pack_format_key) != params.archive_pack_format:
        raise PackError("its manifest is not the one of a pack of archives")
    version = doc.get(params.archive_pack_version_key)
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise PackError("its manifest has no format version")
    if version > params.archive_pack_version:
        raise PackError(f"a pack of a later format (version {version}): this sre reads up to "
                        f"version {params.archive_pack_version}")
    project = doc.get(params.archive_pack_project_key)
    listed = doc.get(params.archive_pack_archives_key)
    if not isinstance(project, str) or not PROJECT_RE.fullmatch(project) or not isinstance(listed, list):
        raise PackError("its manifest names no project or no archives")
    entries, names = [], set()
    for item in listed:
        if not isinstance(item, dict):
            raise PackError("its manifest lists something that is no archive")
        name = item.get(params.archive_pack_name_key)
        size = item.get(params.archive_pack_size_key)
        digest = item.get(params.archive_pack_sha256_key)
        mtime = item.get(params.archive_pack_mtime_key)
        if not isinstance(name, str) or project_of_archive(name) != project or name in names:
            raise PackError(f"its manifest lists {name!r}, which is no archive of {project} or is there twice")
        if (not isinstance(size, int) or isinstance(size, bool) or size < 0
                or not isinstance(digest, str) or not SHA256_RE.fullmatch(digest)
                or not isinstance(mtime, (int, float)) or isinstance(mtime, bool) or not math.isfinite(mtime)):
            raise PackError(f"its manifest does not describe {name}")
        names.add(name)
        entries.append(Entry(name, size, digest, float(mtime)))
    return project, tuple(entries), doc.get(params.archive_pack_project_directory_key) is True


def compression_params(level: int | None = None):
    """How a pack is compressed: the level (``params.archive_pack_level``), the window every
    reader accepts (an archive is found again as long as the one before it is that near), and a
    checksum of the content.  Long-distance matching was measured and left out: in that window
    it gains nothing (135 real archives: 20 904 bytes with it, 20 924 without)."""
    return zstd.ZstdCompressionParameters.from_level(
        params.archive_pack_level if level is None else level,
        window_log=params.archive_pack_window_log, write_checksum=True)


def _decompressor():
    return zstd.ZstdDecompressor(max_window_size=1 << params.archive_pack_window_log)


class _Limited:
    """The decompressed stream of a pack, refusing more bytes than its manifest accounts for
    (a member the manifest does not list, however big, is never read through)."""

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
            raise PackError("it holds more than its manifest tells")
        return data


def _room(entries) -> int:
    """The bytes of the tar stream that the archives of *entries* may take."""
    return sum(e.size for e in entries) + _MEMBER_ROOM * (len(entries) + 4) + _SLACK


def _add(tar, name: str, data: bytes, mtime: float):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mtime = int(mtime)
    info.mode = 0o600
    tar.addfile(info, io.BytesIO(data))


def write(f, project: str, entries, data_of, *, level: int | None = None, project_directory: bool = False):
    """Write to the binary file *f* the pack of *project* holding *entries* (in that order: the
    order of their names); *data_of(entry)* gives the decompressed bytes of each, which must be
    what the entry tells (`PackError` otherwise: nothing valid is then in *f*).  With
    *project_directory* its manifest says it was made in a directory named as its project.  *f*
    is left open, its end flushed to it."""
    entries = list(entries)
    names = [e.name for e in entries]
    if names != sorted(set(names)) or any(project_of_archive(n) != project for n in names):
        raise PackError(f"not the archives of {project}, each once, in the order of their names")
    cctx = zstd.ZstdCompressor(compression_params=compression_params(level))
    with cctx.stream_writer(f, closefd=False) as writer:
        with tarfile.open(fileobj=writer, mode='w|', format=tarfile.PAX_FORMAT) as tar:
            newest = max((e.mtime for e in entries), default=0.0)
            _add(tar, params.archive_pack_manifest_name, manifest_bytes(project, entries, project_directory), newest)
            for entry in entries:
                data = data_of(entry)
                if len(data) != entry.size or sha256_of(data) != entry.sha256:
                    raise PackError(f"{entry.name} is no longer what was read first")
                _add(tar, member_name(entry.name), data, entry.mtime)


def _whole_frame(f):
    """`PackError` unless the seekable file *f* is one whole zstandard frame and nothing else.
    The reader of a stream is not told that its frame was cut after its last block (in its
    checksum): the bytes it gave are all there, and ``zstd -t`` refuses the file."""
    f.seek(0)
    decoder = _decompressor().decompressobj()
    while not decoder.eof:
        # little at a time: what one call gives back is bounded by what it is given only
        chunk = f.read(_FRAME_CHUNK)
        if not chunk:
            raise PackError("its zstandard frame has no end (truncated)")
        decoder.decompress(chunk)
    if decoder.unused_data or f.read(1):
        raise PackError("data after the end of its zstandard frame")


def _members(f, *, wanted=None, strict: bool = False):
    """A generator over the pack open on the binary file *f*: first what its manifest tells,
    ``(project, entries, project directory)``, then ``(entry, data)`` for each archive, in the
    order of the stream, the bytes checked against the manifest (size, SHA-256).  With *wanted*
    (names), the other archives are passed without being read into memory.  With *strict* (*f*
    seekable), the file must be one whole zstandard frame holding exactly the archives of the
    manifest, each once, in its order, and nothing else.  `PackError` for a pack that is none or
    is damaged."""
    try:
        reader = _decompressor().stream_reader(f, closefd=False)
        limited = _Limited(reader, params.archive_pack_manifest_max_size + _MEMBER_ROOM + _SLACK)
        with tarfile.open(fileobj=limited, mode='r|') as tar:
            first = tar.next()
            if first is None or first.name != params.archive_pack_manifest_name or not first.isreg():
                raise PackError("it does not begin with a manifest")
            if first.size > params.archive_pack_manifest_max_size:
                raise PackError("its manifest is too big")
            project, entries, project_directory = _parse_manifest(tar.extractfile(first).read())
            limited.allow(_room(entries))
            yield project, entries, project_directory
            by_member = {member_name(e.name): e for e in entries}
            order = iter(entries)
            seen = set()
            while True:
                # next(), never the iterator of the tar file: before Python 3.13 it gives again
                # the members already read (the manifest)
                info = tar.next()
                if info is None:
                    break
                entry = by_member.get(info.name) if info.isreg() else None
                if entry is None or entry.name in seen:
                    if strict:
                        raise PackError(f"it holds {info.name!r}, which its manifest does not list (or twice)")
                    continue
                if strict and next(order, None) is not entry:
                    raise PackError(f"{entry.name} is not where its manifest lists it")
                if info.size != entry.size:
                    raise PackError(f"{entry.name} has not the size its manifest tells")
                seen.add(entry.name)
                if wanted is not None and entry.name not in wanted:
                    continue
                data = tar.extractfile(info).read()
                if len(data) != entry.size or sha256_of(data) != entry.sha256:
                    raise PackError(f"{entry.name} is not what its manifest tells (damaged)")
                yield entry, data
            if strict:
                if len(seen) != len(entries):
                    missing = next(e.name for e in entries if e.name not in seen)
                    raise PackError(f"{missing} is in its manifest and not in it (truncated or damaged)")
                # to the end of the frame: nothing but the padding of the tar stream may follow
                while True:
                    rest = limited.read(1 << 16)
                    if not rest:
                        break
                    if rest.strip(b'\0'):
                        raise PackError("data after the end of its tar stream")
        if strict:
            _whole_frame(f)
    except PackError:
        raise
    except (tarfile.TarError, zstd.ZstdError, EOFError) as e:
        raise PackError(f"no pack, or damaged ({e})") from None


def read_manifest(f) -> tuple:
    """``(project, entries)`` of the pack open on the binary file *f*: only its beginning is
    read."""
    stream = _members(f)
    try:
        return next(stream)[:2]
    finally:
        stream.close()


def in_project_directory(f) -> bool:
    """Whether the manifest of the pack open on the binary file *f* says it was made in a
    directory named as its project (only its beginning is read)."""
    stream = _members(f)
    try:
        return next(stream)[2]
    finally:
        stream.close()


def iter_archives(f, *, wanted=None):
    """``(entry, data)`` for each archive of the pack open on *f* (those named in *wanted* when
    given), in the order of the stream."""
    stream = _members(f, wanted=wanted)
    next(stream)
    return stream


def verify(f, project: str, entries, project_directory: bool = False):
    """Read the whole pack open on the seekable file *f* and check it is the pack of *project*
    holding exactly *entries*, in that order, every byte as the entries tell, in one whole
    zstandard frame (whose checksum is then checked) with nothing after it, its manifest saying
    what *project_directory* tells.  `PackError` when it is not."""
    stream = _members(f, strict=True)
    found_project, found, found_directory = next(stream)
    if found_project != project or list(found) != list(entries) or found_directory != project_directory:
        raise PackError("its manifest is not what was written")
    for _ in stream:
        pass


def check(f) -> tuple:
    """Read the whole pack open on *f* against its own manifest (as :func:`verify`);
    ``(project, entries)``.  `PackError` when it is damaged."""
    stream = _members(f, strict=True)
    described = next(stream)
    for _ in stream:
        pass
    return described[:2]


def compress_archive(data: bytes) -> bytes:
    """The bytes of an archive file holding *data*, as an evaluation writes it: what gives a
    member of a pack back as a regular archive."""
    return zstd.ZstdCompressor(level=ARCHIVE_LEVEL).compress(data)


# -- packs by their path -------------------------------------------------------------------------

_lock = threading.Lock()
_manifests: OrderedDict = OrderedDict()     # stamp of a pack -> its entries
_kept: OrderedDict = OrderedDict()          # stamp of a pack -> ({archive name: bytes}, bytes in all), the last read last


def _stamp_of(path: str, st) -> tuple:
    return path, st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size


def _open(path: str):
    """``(binary file, stat)`` of the pack *path*: a regular file, no link followed."""
    fd = os.open(path, _OPEN_FLAGS)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PackError(f"{path}: not a regular file")
        return os.fdopen(fd, 'rb'), st
    except BaseException:
        os.close(fd)
        raise


def _described(path: str, error: PackError) -> PackError:
    return PackError(f"{path}: {error}")


def manifest(path) -> tuple:
    """The entries of the pack *path* (kept in memory while its file does not change).
    `OSError` when it cannot be opened, `PackError` when it is no pack."""
    path = os.fspath(path)
    entries = _known(_stamp_of(path, os.lstat(path)))
    if entries is not None:
        return entries
    f, st = _open(path)
    with f:
        return _entries(f, path, _stamp_of(path, st))


def _known(key: tuple) -> tuple | None:
    with _lock:
        entries = _manifests.get(key)
        if entries is not None:
            _manifests.move_to_end(key)
        return entries


def _entries(f, path: str, key: tuple) -> tuple:
    """The entries of the pack *path* open on *f* at its start (left there), whose stamp is
    *key*."""
    entries = _known(key)
    if entries is None:
        try:
            entries = read_manifest(f)[1]
        except PackError as e:
            raise _described(path, e) from None
        f.seek(0)
        with _lock:
            _manifests[key] = entries
            while len(_manifests) > MANIFESTS_KEPT:
                _manifests.popitem(last=False)
    return entries


def forget():
    """Drop what is kept in memory of the packs read."""
    with _lock:
        _manifests.clear()
        _kept.clear()


def _keep(key: tuple, archives: dict, total: int, budget: int):
    """Keep the archives of the pack whose stamp is *key*, and of the packs read before it only
    those that fit with it in *budget* bytes."""
    with _lock:
        for other in [k for k in _kept if k[0] == key[0]]:      # the same path: the file of before
            del _kept[other]
        _kept[key] = (archives, total)
        held = sum(size for _archives, size in _kept.values())
        while held > budget and len(_kept) > 1:
            held -= _kept.popitem(last=False)[1][1]


def archive_paths(path) -> list:
    """The paths the archives of the pack *path* had: its directory and the name of each, in the
    order of its manifest."""
    path = os.fspath(path)
    directory = os.path.dirname(path)
    return [os.path.join(directory, e.name) for e in manifest(path)]


def member(path, name: str, max_size: int | None = None) -> bytes:
    """The decompressed bytes of the archive *name* of the pack *path*.  `KeyError` when the pack
    does not list it; with *max_size* (a reader that must not be exhausted: the web agent),
    `ValueError` for an archive bigger than that, and for a pack bigger than the tool makes them
    (``params.archive_pack_max_size`` bytes of archives in all).

    A pack is one stream: an archive is reached by decompressing what precedes it.  So a pack
    is read whole and its archives are kept in memory, with those of the packs read before it
    while they fit in ``CACHE_MAX_BYTES`` together (the archives of a directory are read in the
    order of their names, those of several projects mixed): going through a directory
    decompresses each of its packs once.  With *max_size* the bound is
    ``LIMITED_CACHE_MAX_BYTES``, and a pack bigger than that is not kept: the one archive is read
    from it."""
    path = os.fspath(path)
    f, st = _open(path)
    with f:
        key = _stamp_of(path, st)
        entries = _entries(f, path, key)
        entry = next((e for e in entries if e.name == name), None)
        if entry is None:
            raise KeyError(name)
        total = sum(e.size for e in entries)
        if max_size is not None:
            if entry.size > max_size:
                raise ValueError(f"{os.path.join(os.path.dirname(path), name)}: archive bigger than {max_size} "
                                 f"bytes once decompressed")
            if total > params.archive_pack_max_size or st.st_size > _max_file_size():
                raise ValueError(f"{path}: a pack of more than {params.archive_pack_max_size} bytes")
        with _lock:
            kept = _kept.get(key)
            if kept is not None:
                _kept.move_to_end(key)
        if kept is not None:
            return kept[0][name]
        budget = CACHE_MAX_BYTES if max_size is None else LIMITED_CACHE_MAX_BYTES
        whole = max_size is None or total <= budget
        found = {}
        try:
            for e, data in iter_archives(f, wanted=None if whole else {name}):
                found[e.name] = data
                if not whole:
                    break
        except PackError as e:
            if name not in found:
                raise _described(path, e) from None
            whole = False           # damaged further on: what precedes is given, nothing is kept
    if name not in found:
        raise PackError(f"{path}: {name} is in its manifest and not in it (truncated or damaged)")
    if whole and len(found) == len(entries):
        _keep(key, found, total, budget)
    return found[name]


def _max_file_size() -> int:
    """Bytes of the file of a pack a reader with a limit takes at most (a pack does not grow
    when compressed, but for its manifest and the headers of its members)."""
    return 2 * params.archive_pack_max_size + params.archive_pack_manifest_max_size


# -- archives by their path, packed or not -------------------------------------------------------

def _packed_entry(path: str) -> tuple | None:
    """``(pack path, entry)`` when the archive *path* is in a pack of its project: the one beside
    it, else, for a path in a directory named as the project, the one of the directory above
    (:func:`pack_paths_of`)."""
    name = os.path.basename(path)
    for pack in pack_paths_of(path):
        try:
            entry = next((e for e in manifest(pack) if e.name == name), None)
        except FileNotFoundError:
            continue
        except OSError as e:
            if e.errno in (errno.ELOOP, errno.EMLINK):      # a link named as a pack is none
                continue
            raise
        if entry is not None:
            return pack, entry
    return None


def packed(path) -> bool:
    """Whether the archive *path* is no file and is in a pack of its project (:func:`pack_paths_of`)."""
    path = os.fspath(path)
    return not os.path.lexists(path) and _packed_entry(path) is not None


def exists(path) -> bool:
    """Whether the archive *path* can be read: its file, or the pack of its project."""
    path = os.fspath(path)
    return os.path.isfile(path) or packed(path)


def read_bytes(path, max_size: int | None = None) -> bytes:
    """The decompressed bytes of the archive *path*: its file when there is one, else the member
    of the pack of its project (beside it, or above the directory of the project:
    :func:`pack_paths_of`), else the `FileNotFoundError` of the file.  With *max_size*,
    `ValueError` for more bytes than that (a zstandard bomb is never read whole)."""
    path = os.fspath(path)
    if is_pack(path):
        manifest(path)          # the error of a pack that is not there or cannot be read, first
        raise PackError(f"{path}: a pack of archives; name one of the archives it holds")
    try:
        f = open(path, 'rb')
    except FileNotFoundError:
        found = _packed_entry(path)
        if found is None:
            raise
        return member(found[0], found[1].name, max_size)
    with f:
        with zstd.ZstdDecompressor().stream_reader(f) as reader:
            if max_size is None:
                return reader.read()
            data = reader.read(max_size + 1)
    if len(data) > max_size:
        raise ValueError(f"{path}: archive bigger than {max_size} bytes once decompressed")
    return data


def load(path, max_size: int | None = None) -> dict:
    """The dict of the archive *path*, packed or not (:func:`read_bytes`): strings decoded,
    arrays as tuples (the keys of ``tests`` are ``(machine, step)`` and ``(command, timeout)``
    tuples, written as msgpack arrays, and a list is no dict key)."""
    return msgpack.unpackb(read_bytes(path, max_size), raw=False, use_list=False, strict_map_key=False)


def stat_of(path) -> os.stat_result:
    """The `os.stat` of the file of the archive *path*, or of the pack that holds it."""
    path = os.fspath(path)
    try:
        return os.stat(path)
    except FileNotFoundError:
        found = _packed_entry(path)
        if found is None:
            raise
        return os.stat(found[0])


def stamp(path) -> tuple:
    """``(mtime_ns, size)`` of the file of the archive *path*, or of the pack that holds it: what
    changes when the archive may have."""
    st = stat_of(path)
    return st.st_mtime_ns, st.st_size


def getmtime(path) -> float:
    """The time of the file of the archive *path*; for a packed one, the time its file had."""
    path = os.fspath(path)
    try:
        return os.path.getmtime(path)
    except FileNotFoundError:
        found = _packed_entry(path)
        if found is None:
            raise
        return found[1].mtime


def expand(path) -> list | None:
    """The paths of the archives of *path* when it is a pack that is there (:func:`archive_paths`),
    None for anything else."""
    path = os.fspath(path)
    if is_pack(path) and os.path.isfile(path) and not os.path.islink(path):
        return archive_paths(path)
    return None
