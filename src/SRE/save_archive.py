"""Save-file format shared by ``sre save`` and ``sre restore``.

Pure file helpers (no Kathara import) so that they can be unit-tested without Docker.

Layout of a save file (stream-friendly: ``sre restore -`` reads it from stdin)::

    SRESAVE1\\n                  magic                       (params.save_file_magic)
    {"format_version": 1, …}\\n   one-line cleartext JSON header (SaveMeta, keys = params.save_meta_*)
    <payload>                    tar stream containing data.json, kathara.tar, answers/, files/,
                                 user_public/ and mnt/ — encrypted when the lab defines ``save_key``

In ``user_public/`` and ``mnt/`` a file or a directory that a machine of the project owns carries
two extended header records, ``params.save_machine_uid_record`` and ``save_machine_gid_record``:
its owner as the machines see it.  A restore gives it to the same user of the new machines where
the engine has ids of its own for them; the other members go back to the student.

Encryption: the payload tar stream is cut into chunks of ``params.save_cipher_chunk_size``
bytes, each one sealed with AES-256-GCM (key derived from ``save_key`` with PBKDF2-HMAC-SHA256
and the salt stored in the header).  Frame: ``[4-byte length][1-byte last flag][12-byte nonce]
[ciphertext + tag]``; the associated data binds every chunk to the header, its index and the
last flag, so reordering, truncation or header tampering are detected.
"""
import dataclasses
import errno
import grp
import hashlib
import json
import os
import pwd
import secrets
import stat
import struct
import tarfile
import typing

from . import params, project_files
from .utils import error_quit, log_error

_FRAME_LEN = struct.Struct('>I')
_CHUNK_INDEX = struct.Struct('>Q')
_NONCE_SIZE = 12


@dataclasses.dataclass
class SaveMeta:
    """Cleartext header of a save file."""
    lab_name: str                   # `lab@path` form (params.get_lab_name_from_running_lab_name)
    running_lab_name: str           # instance the file was saved from
    srelab_file: str
    username: str                   # owner of the saved instance
    saved_at: str                   # ISO 8601
    debug_project: bool = False
    full_images: bool = False
    shared_path: bool = False
    encrypted: bool = False
    kdf_salt: str = ''              # hex, empty when not encrypted
    kdf_iterations: int = params.save_kdf_iterations
    format_version: int = params.save_format_version
    sre_version: str = params.sre_version

    _keys = {
        'format_version': params.save_meta_format_version,
        'sre_version': params.save_meta_sre_version,
        'running_lab_name': params.save_meta_running_lab_name,
        'lab_name': params.save_meta_lab_name,
        'srelab_file': params.save_meta_srelab_file,
        'username': params.save_meta_username,
        'saved_at': params.save_meta_saved_at,
        'debug_project': params.save_meta_debug_project,
        'full_images': params.save_meta_full_images,
        'shared_path': params.save_meta_shared_path,
        'encrypted': params.save_meta_encrypted,
        'kdf_salt': params.save_meta_kdf_salt,
        'kdf_iterations': params.save_meta_kdf_iterations,
    }

    def to_json(self) -> str:
        d = {self._keys[f.name]: getattr(self, f.name) for f in dataclasses.fields(self)}
        return json.dumps(d, ensure_ascii=False)

    @classmethod
    def from_json(cls, s: str) -> "SaveMeta":
        try:
            d = json.loads(s)
        except ValueError as e:
            error_quit(f"invalid save file header: {e}")
        if not isinstance(d, dict):
            error_quit("invalid save file header")
        kwargs = {}
        for f in dataclasses.fields(cls):
            key = cls._keys[f.name]
            if key in d:
                kwargs[f.name] = d[key]
            elif f.default is dataclasses.MISSING:
                error_quit(f"invalid save file header: missing '{key}'")
        return cls(**kwargs)


# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------

def write_header(fileobj, meta: SaveMeta) -> str:
    """Write the magic and the header line; return the header JSON (used as cipher AAD)."""
    header_json = meta.to_json()
    fileobj.write(params.save_file_magic)
    fileobj.write(header_json.encode('utf-8') + b"\n")
    return header_json


def read_header(fileobj) -> tuple[SaveMeta, str]:
    """Read the magic and the header line from a binary stream; return ``(meta, header_json)``."""
    magic = _read_exact(fileobj, len(params.save_file_magic))
    if magic != params.save_file_magic:
        error_quit("not an SRE save file")
    line = fileobj.readline()
    if not line.endswith(b"\n"):
        error_quit("truncated save file header")
    header_json = line[:-1].decode('utf-8', errors='replace')
    meta = SaveMeta.from_json(header_json)
    if not isinstance(meta.format_version, int) or meta.format_version > params.save_format_version:
        error_quit(f"unsupported save file format version {meta.format_version!r} "
                   f"(this version of sre supports up to {params.save_format_version})")
    return meta, header_json


def _read_exact(fileobj, n: int) -> bytes:
    data = b''
    while len(data) < n:
        chunk = fileobj.read(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


# ---------------------------------------------------------------------------
# Payload (tar stream)
# ---------------------------------------------------------------------------

_PAYLOAD_TOP_LEVEL = frozenset({
    params.data_json_name, params.save_kathara_name, params.answer_dir_name,
    params.files_dir_name, params.save_user_public_member, params.private_mount_dir_name,
    params.hints_log_name,
})


# The members whose owner and mode a restore puts back: what the machines and the student wrote
_OWNED_TOP_LEVEL = frozenset({params.save_user_public_member, params.private_mount_dir_name})
_MAX_ID = 2 ** 32 - 1


class SavedEntry(typing.NamedTuple):
    """What a save file says of a file or a directory of ``user_public/`` or ``mnt/``."""
    mode: int                               # its permission bits (0o777 at most)
    machine_ids: tuple[int, int] | None     # its owner in the machines; None: not a machine's


def _member_filter(tarinfo: tarfile.TarInfo):
    """Skip device nodes and fifos when saving."""
    if tarinfo.ischr() or tarinfo.isblk() or tarinfo.isfifo():
        return None
    return tarinfo


def _described(tar: tarfile.TarFile, arcname: str, st: os.stat_result, linkname: str = '') -> tarfile.TarInfo:
    """The member of a directory or of a symbolic link whose status is *st*, as ``TarFile.gettarinfo``
    describes one (which reads the status by path: not usable on a tree somebody else may change)."""
    info = tar.tarinfo(arcname)
    info.type = tarfile.DIRTYPE if stat.S_ISDIR(st.st_mode) else tarfile.SYMTYPE
    info.mode, info.uid, info.gid, info.size, info.mtime = st.st_mode, st.st_uid, st.st_gid, 0, st.st_mtime
    info.linkname = linkname
    try:
        info.uname = pwd.getpwuid(st.st_uid)[0]
    except KeyError:
        pass
    try:
        info.gname = grp.getgrgid(st.st_gid)[0]
    except KeyError:
        pass
    return info


def _add_tree(tar: tarfile.TarFile, top_fd: int, member: str, machine_owner=None, shown: str | None = None,
              links_protected: bool | None = None):
    """Add the directory *top_fd* (a descriptor of it) as *member*; *shown*: its name in the
    messages.

    The tree may belong to the student and be changed while it is read, by a process that is
    root: it is walked by directory descriptors (``project_files.walk``: a directory is opened
    without following a link, and never on another filesystem) and every file is opened
    without following a link, relative to the directory it was listed in.  An entry replaced
    by a link meanwhile is stored as that link, never followed: nothing outside the tree is
    read.  Symbolic links are stored as links; devices, fifos and sockets are left out; an
    unreadable file is skipped with a warning instead of aborting the whole save.  A file that
    has several names is read only where the system keeps a user from making a name for a file
    of somebody else (*links_protected*, ``project_files.hard_links_protected()`` when
    ``None``): elsewhere one of its names may be outside the tree, a file of the host.

    *machine_owner*: ``(uid, gid) -> (uid, gid) in the machines``, or ``None`` for a file that
    is not a machine's; the answer is recorded with the member."""
    shown = member if shown is None else shown
    if links_protected is None:
        links_protected = project_files.hard_links_protected()

    def record_owner(info: tarfile.TarInfo):
        ids = machine_owner(info.uid, info.gid) if machine_owner is not None else None
        if ids is not None:
            info.pax_headers = {params.save_machine_uid_record: str(ids[0]),
                                params.save_machine_gid_record: str(ids[1])}
        return info

    def skipping(path: str, error: OSError):
        log_error(f"save: skipping '{os.path.join(shown, path)}': {error.strerror or error}")

    for relative, directories, others, dir_fd in project_files.walk(
            top_fd, on_error=lambda error: skipping(error.filename or '', error)):
        base = os.path.join(member, relative) if relative else member
        if not relative:
            tar.addfile(_described(tar, member, os.fstat(dir_fd)))
        for name, st in directories + others:
            arcname = os.path.join(base, name)
            try:
                if stat.S_ISDIR(st.st_mode):
                    tar.addfile(record_owner(_described(tar, arcname, st)))
                elif stat.S_ISLNK(st.st_mode):
                    tar.addfile(record_owner(_described(tar, arcname, st, os.readlink(name, dir_fd=dir_fd))))
                elif stat.S_ISREG(st.st_mode):
                    try:
                        fd = project_files.open_file(name, dir_fd)
                    except OSError as e:
                        if e.errno == errno.EINVAL:
                            continue        # it was replaced by something else meanwhile
                        raise
                    with os.fdopen(fd, 'rb') as f:
                        info = tar.gettarinfo(arcname=arcname, fileobj=f)   # the status of the open file
                        if info is None or not (info.isreg() or info.islnk()):
                            continue
                        if os.fstat(f.fileno()).st_nlink > 1 and not links_protected:
                            raise OSError(errno.EMLINK, "a file with other names is not read "
                                                        "(hard links are not protected on this system)")
                        record_owner(info)
                        if info.isreg():
                            tar.addfile(info, f)
                        else:
                            tar.addfile(info)       # another name of a file already stored
            except OSError as e:
                skipping(os.path.join(relative, name), e)


def _add_file(tar: tarfile.TarFile, source, arcname: str):
    """Add the file *source* as *arcname*: a path, or a binary file object already open (the
    file a command opened with the rights, and the care, its place asks for)."""
    if isinstance(source, (str, os.PathLike)):
        tar.add(source, arcname=arcname, filter=_member_filter)
        return
    info = tar.gettarinfo(arcname=arcname, fileobj=source)
    if info is None or not info.isreg():
        error_quit(f"cannot save: '{arcname}' is not a regular file")
    tar.addfile(info, source)


def write_payload(fileobj, data_json_path, kathara_tar_path,
                  answers_dir, files_dir, user_public_dir, mnt_dir, machine_owner=None,
                  links_protected: bool | None = None, hints_log=None):
    """Write the payload tar stream to *fileobj* (a plain stream or an :class:`EncryptingWriter`).
    The two files are paths or binary file objects already open (:func:`_add_file`); each of
    the four directories is a path, a descriptor of the directory (what a command that reads a
    project as root gives: ``project_files``), or ``None``.
    *machine_owner*, *links_protected*: see :func:`_add_tree`; the first is asked for the
    members of ``user_public/`` and ``mnt/``.
    *hints_log*: the log of the hints the student took (``SRE/hints.py``), a path or a binary
    file object already open; ``None`` for a project without one."""
    with tarfile.open(fileobj=fileobj, mode='w|', format=tarfile.PAX_FORMAT) as tar:
        _add_file(tar, data_json_path, params.data_json_name)
        _add_file(tar, kathara_tar_path, params.save_kathara_name)
        if hints_log is not None:
            _add_file(tar, hints_log, params.hints_log_name)
        for src, member in ((answers_dir, params.answer_dir_name),
                            (files_dir, params.files_dir_name),
                            (user_public_dir, params.save_user_public_member),
                            (mnt_dir, params.private_mount_dir_name)):
            owner = machine_owner if member in _OWNED_TOP_LEVEL else None
            if isinstance(src, int) and not isinstance(src, bool):
                _add_tree(tar, src, member, owner, links_protected=links_protected)
            elif src and os.path.isdir(src):
                try:
                    fd = os.open(src, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                except OSError as e:
                    log_error(f"save: skipping '{src}': {e.strerror or e}")
                    continue
                try:
                    _add_tree(tar, fd, member, owner, shown=str(src), links_protected=links_protected)
                finally:
                    os.close(fd)


# The members whose content SRE itself made, never a student nor a machine: no link belongs there
_NO_LINK_TOP_LEVEL = frozenset({params.answer_dir_name, params.files_dir_name})


def _restore_filter(member: tarfile.TarInfo, dest_path: str):
    parts = os.path.normpath(member.name).split('/')
    top = parts[0]
    if top not in _PAYLOAD_TOP_LEVEL:
        log_error(f"restore: skipping unexpected member '{member.name}'")
        return None
    # A save file is the student's to write.  What SRE works in afterwards with more rights than
    # the student must be what SRE would have made:
    # - the first level of user_public/ and mnt/ holds shared/ and the directories of the
    #   volumes, which the start of the project opens to its machines and mounts in them, and
    #   what the lab itself put there: a link there would be followed, to a directory the
    #   student chose (deeper, the links are the machines' own business);
    # - answers/ and .private/files hold files only: a link there would be read or written
    #   through by the commands of the lab that run on the host.
    if top in _OWNED_TOP_LEVEL and len(parts) == 2 and (member.issym() or member.islnk()):
        log_error(f"restore: skipping '{member.name}': no link at the first level of {top}/")
        return None
    if top in _NO_LINK_TOP_LEVEL and (member.issym() or member.islnk()):
        log_error(f"restore: skipping '{member.name}': no link in {top}/")
        return None
    # - the log of the hints is one regular file (its entries are read again one by one by the
    #   restore, which writes the log of the new project itself).
    if top == params.hints_log_name and (len(parts) != 1 or not member.isreg()):
        log_error(f"restore: skipping '{member.name}': {top} is one regular file")
        return None
    try:
        return tarfile.data_filter(member, dest_path)
    except tarfile.FilterError as e:
        log_error(f"restore: skipping '{member.name}': {e}")
        return None


def _recorded_machine_ids(member: tarfile.TarInfo) -> tuple[int, int] | None:
    """The owner in the machines a save recorded for *member*; ``None`` without both records,
    or when one is not an id (the file is a student's: it is theirs to write)."""
    ids = []
    for key in (params.save_machine_uid_record, params.save_machine_gid_record):
        value = (member.pax_headers or {}).get(key)
        if not isinstance(value, str) or not value.isascii() or not value.isdigit() or int(value) > _MAX_ID:
            return None
        ids.append(int(value))
    return ids[0], ids[1]


def extract_payload(fileobj, dest_dir: str) -> dict[str, SavedEntry]:
    """Extract the payload tar stream into *dest_dir* (safe extraction: ``tarfile.data_filter``,
    top-level whitelist); ``data.json`` and ``kathara.tar`` must be present.

    That filter drops the owners and part of the modes.  What the save file says of the files and
    directories of ``user_public/`` and ``mnt/`` is returned, by member name: the caller, who
    knows where the files go and for whom, puts back what it sees fit."""
    saved = {}

    def extraction_filter(member: tarfile.TarInfo, dest_path: str):
        filtered = _restore_filter(member, dest_path)
        if (filtered is not None and member.name.split('/', 1)[0] in _OWNED_TOP_LEVEL
                and (member.isreg() or member.isdir() or member.islnk()) and isinstance(member.mode, int)):
            saved[os.path.normpath(member.name)] = SavedEntry(member.mode & 0o777, _recorded_machine_ids(member))
        return filtered

    try:
        with tarfile.open(fileobj=fileobj, mode='r|') as tar:
            tar.extractall(dest_dir, filter=extraction_filter)
    except tarfile.TarError as e:
        error_quit(f"invalid or truncated save file: {e}")
    for required in (params.data_json_name, params.save_kathara_name):
        if not os.path.isfile(os.path.join(dest_dir, required)):
            error_quit(f"invalid save file: '{required}' is missing")
    return saved


# ---------------------------------------------------------------------------
# Encryption (lab-level `save_key`)
# ---------------------------------------------------------------------------

def derive_key(save_key: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac('sha256', save_key.encode('utf-8'), salt, iterations, dklen=32)


def header_aad(header_json: str) -> bytes:
    """Associated data binding the encrypted payload to its cleartext header."""
    return hashlib.sha256(header_json.encode('utf-8')).digest()


def _aesgcm(key: bytes):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        error_quit("the python 'cryptography' package is required for encrypted save files "
                   "(pip install cryptography)")
    return AESGCM(key)


def _chunk_aad(aad: bytes, index: int, last: bool) -> bytes:
    return aad + _CHUNK_INDEX.pack(index) + (b"\x01" if last else b"\x00")


class EncryptingWriter:
    """Binary file-like object that encrypts what is written to it, chunk by chunk.
    ``close()`` seals the last chunk and appends the end-of-stream marker."""

    def __init__(self, fileobj, key: bytes, aad: bytes):
        self._f = fileobj
        self._aead = _aesgcm(key)
        self._aad = aad
        self._buf = bytearray()
        self._index = 0
        self._closed = False

    def write(self, data) -> int:
        self._buf += data
        size = params.save_cipher_chunk_size
        while len(self._buf) >= size:
            self._emit(bytes(self._buf[:size]), last=False)
            del self._buf[:size]
        return len(data)

    def _emit(self, plaintext: bytes, last: bool):
        nonce = secrets.token_bytes(_NONCE_SIZE)
        ciphertext = self._aead.encrypt(nonce, plaintext, _chunk_aad(self._aad, self._index, last))
        self._f.write(_FRAME_LEN.pack(len(ciphertext)) + (b"\x01" if last else b"\x00") + nonce + ciphertext)
        self._index += 1

    def flush(self):
        self._f.flush()

    def close(self):
        if self._closed:
            return
        if self._buf:
            self._emit(bytes(self._buf), last=False)
            self._buf.clear()
        self._emit(b"", last=True)
        self._closed = True
        self._f.flush()


class DecryptingReader:
    """Binary file-like object that decrypts a stream produced by :class:`EncryptingWriter`.
    Only sequential ``read(n)`` is supported (enough for ``tarfile`` in ``r|`` mode)."""

    def __init__(self, fileobj, key: bytes, aad: bytes):
        self._f = fileobj
        self._aead = _aesgcm(key)
        self._aad = aad
        self._plain = b""
        self._index = 0
        self._eof = False

    def _next_chunk(self) -> bytes:
        frame = _read_exact(self._f, _FRAME_LEN.size + 1 + _NONCE_SIZE)
        if len(frame) < _FRAME_LEN.size + 1 + _NONCE_SIZE:
            error_quit("truncated encrypted save file")
        (length,) = _FRAME_LEN.unpack(frame[:_FRAME_LEN.size])
        last = frame[_FRAME_LEN.size] == 1
        nonce = frame[_FRAME_LEN.size + 1:]
        ciphertext = _read_exact(self._f, length)
        if len(ciphertext) < length:
            error_quit("truncated encrypted save file")
        try:
            from cryptography.exceptions import InvalidTag
            plaintext = self._aead.decrypt(nonce, ciphertext, _chunk_aad(self._aad, self._index, last))
        except InvalidTag:
            error_quit("cannot decrypt the save file: wrong save_key or corrupted file")
        self._index += 1
        if last:
            self._eof = True
        return plaintext

    def read(self, n: int = -1) -> bytes:
        out = bytearray()
        while n < 0 or len(out) < n:
            if not self._plain:
                if self._eof:
                    break
                self._plain = self._next_chunk()
                continue
            take = len(self._plain) if n < 0 else min(n - len(out), len(self._plain))
            out += self._plain[:take]
            self._plain = self._plain[take:]
        return bytes(out)

    def finish(self):
        """Consume the stream up to the end-of-stream marker (detects a truncated file
        whose tar part happened to end cleanly)."""
        while not self._eof:
            self._next_chunk()


# ---------------------------------------------------------------------------
# Misc
# ---------------------------------------------------------------------------

def lab_cli_arg_from_lab_name(lab_name: str) -> tuple[str, bool]:
    """Invert ``params.get_lab_name_from_cli_arg``: ``'s4@tp_ssh'`` → ``('s4/tp_ssh', False)``,
    ``'@opt@x@lab.py'`` → ``('/opt/x/lab.py', True)`` (absolute-path lab, ``sre start -p``).

    An absolute path *inside* ``params.lab_dir`` (a lab of the lab directory started with
    ``-p``) is turned back into its lab name, so that such a save file is restored like any
    other lab, including in user mode: ``'@opt@sre@lab@s4@tp_ssh'`` → ``('s4/tp_ssh', False)``."""
    path = lab_name.replace('@', '/')
    if not path.startswith('/'):
        return path, False
    # the path as given first (a lab reached through a symbolic link of the lab directory keeps
    # its name), then with its links resolved; the lab directory itself may be a link
    rel = '..'
    for candidate in (os.path.normpath(path), os.path.realpath(path)):
        for lab_dir in (os.path.abspath(params.lab_dir), os.path.realpath(params.lab_dir)):
            try:
                rel = os.path.relpath(candidate, lab_dir)
            except ValueError:      # different drives (Windows only)
                rel = '..'
            if not (rel == '..' or rel.startswith('../') or rel == '.'):
                break
        else:
            continue
        break
    if rel == '..' or rel.startswith('../') or rel == '.':
        return path, True
    if os.path.basename(rel) == params.srelab_py_name:
        rel = os.path.dirname(rel)          # directory lab given as .../srelab.py
    return rel, False
