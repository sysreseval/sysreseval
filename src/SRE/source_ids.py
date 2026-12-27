"""The sources of a lab: its file and the files of ``lib/`` it uses, each named by its content.

An archive tells which code graded it (``params.archive_sources_keyword``), a project which
code started it (``params.sources_json_name``).  The name of a file's content is **the id git
gives it** (the SHA-1 of ``blob <size>\\0`` followed by the content), computed here with
``hashlib``: no git and no ``.git`` are needed where a lab runs, and in a checkout that has
the content, ``git cat-file -p <id>`` gives the file back and ``git log --find-object=<id>``
names the commit that brought it.  A file that was never committed is still told apart from
any other.

The block of a lab (:func:`sources_of`)::

    {"lab": {"file": "sre/dhcp.py", "id": "<40 hex>", "version": "3"},
     "lib": {"dhcp.py": "<40 hex>", "dhcp_probe.py": "<40 hex>"},
     "attributes": {"no_hints": true},
     "digest": "<12 hex>"}

``version`` is there for a lab that sets ``params.lab_version_attribute``, ``attributes`` when
the ``titles.json`` of the directory of the lab overwrites some of its attributes (as that file
gives them).  ``digest`` (:func:`digest_of`) is one short value for a table: two blocks with
the same digest name the same lab content, the same library contents and the same overwritten
attributes.  The name of the lab file and its version, a label written by hand, are not part
of it.

**The files of lib/ a lab uses** (:func:`names_in`) are found in the text of the files, from
the lab file on: a file ``<name>.py`` of the library directory is used by a file that imports
``<name>`` or that names ``<name>.py`` anywhere in its text (how a program copied into a
machine is read: it is never imported), and by the files those use in turn.  The rule reads
texts and never a table of loaded modules: its answer depends on the contents alone, so any
command gives the same one, whatever else its process imported.  It takes too much rather
than too little (a file name in a comment counts): the ids are per file, so what changed is
told.

Of SRE this module imports ``params`` alone, for the names of the keys.
"""
import errno
import hashlib
import json
import os
import re
import stat

from . import params


SUFFIX = '.py'
ID_LENGTH = 40      # hexadecimal digits of an id

# The texts are read as bytes and searched for two words first (`import`, `.py`): a lab file is
# mostly course text, and patterns tried at every place of it cost fifteen times the hashing.
_IMPORT_WORD = b'import'
_NAMED_SUFFIX = SUFFIX.encode('ascii')
_NAME = rb'[A-Za-z_][A-Za-z_0-9]*'
_NAME_BYTES = frozenset(b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_')
# `from a import x`, `from a.b import x` (a relative import names no file of the library
# directory by itself: the library is a flat directory on the path)
_FROM = re.compile(rb'[ \t]*from[ \t]+(' + _NAME + rb')')
# `import a`, `import a.b as c, d`: what follows up to the end of the statement
_IMPORT = re.compile(rb'[ \t]*import[ \t]+([^#]+)')
_FIRST_NAME = re.compile(rb'[ \t(]*(' + _NAME + rb')')
# importlib.import_module('a'), __import__('a')
_BY_CALL = re.compile(rb'(?:import_module|__import__)[ \t]*\([ \t]*[\'"](' + _NAME + rb')')
# the name that ends where a `.py` begins
_NAME_AT_THE_END = re.compile(_NAME + rb'\Z')
_LONGEST_NAME = 128     # bytes looked at before a `.py`: no file of the library has a longer name

_HEX = frozenset('0123456789abcdef')


def blob_id(data: bytes) -> str:
    """The id git gives a file whose content is *data* (``git hash-object``)."""
    digest = hashlib.sha1(b'blob %d\0' % len(data), usedforsecurity=False)
    digest.update(data)
    return digest.hexdigest()


def names_in(source) -> set:
    """The module names the Python source *source* (bytes, or a text) may take a file of the
    library directory under: those it imports (anywhere, by a statement or by a call that
    names the module) and those of the ``<name>.py`` files it names (not the middle of a
    longer name: ``x.pyc``, ``-x.py`` gives ``x``)."""
    if isinstance(source, str):
        source = source.encode('utf-8', 'replace')
    names = set()
    # the lines that hold the word `import`, statement by statement
    place = source.find(_IMPORT_WORD)
    while place != -1:
        start = source.rfind(b'\n', 0, place) + 1
        end = source.find(b'\n', place)
        if end == -1:
            end = len(source)
        line = source[start:end]
        for statement in line.split(b';'):
            match = _FROM.match(statement)
            if match is not None:
                names.add(match.group(1))
                continue
            match = _IMPORT.match(statement)
            if match is not None:
                for one in match.group(1).split(b','):
                    first = _FIRST_NAME.match(one)
                    if first is not None:
                        names.add(first.group(1))
        names.update(_BY_CALL.findall(line))
        place = source.find(_IMPORT_WORD, end)
    # the files named: what stands right before each `.py` that ends a name
    place = source.find(_NAMED_SUFFIX)
    while place != -1:
        after = place + len(_NAMED_SUFFIX)
        if after >= len(source) or source[after] not in _NAME_BYTES:
            match = _NAME_AT_THE_END.search(source, max(0, place - _LONGEST_NAME), place)
            if match is not None:
                names.add(match.group(0))
        place = source.find(_NAMED_SUFFIX, after)
    return {name.decode('ascii') for name in names}


def _content(path) -> bytes:
    """The content of the regular file *path*, opened as an import opens it (a link is
    followed) and without waiting: a fifo under that name is an error, never a wait."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, 'O_NOCTTY', 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                return b''.join(chunks)
            chunks.append(chunk)
    finally:
        os.close(fd)


def file_ids(lab_file, lib_dir) -> tuple:
    """``(id of the lab file, {name of a file of lib_dir: its id})``: the lab file *lab_file*
    and the files of the library directory *lib_dir* it uses (the rule of this module).  An
    ``OSError`` when the lab file, the directory or one of the files used cannot be read."""
    data = _content(lab_file)
    lab_id = blob_id(data)
    there = set(os.listdir(lib_dir))
    ids = {}
    to_read = [data]
    while to_read:
        for name in sorted(names_in(to_read.pop())):
            file_name = name + SUFFIX
            if file_name in ids or file_name not in there:
                continue
            path = os.path.join(lib_dir, file_name)
            if not os.path.isfile(path):
                # a directory under that name, or a link to nothing: no file to use
                there.discard(file_name)
                continue
            data = _content(path)
            ids[file_name] = blob_id(data)
            to_read.append(data)
    return lab_id, ids


def _canonical(attributes) -> str:
    """One text per value of the overwritten attributes, whatever the order of the keys (and
    whether a list is one of JSON or the tuple an archive gives back)."""
    return json.dumps(attributes, sort_keys=True, ensure_ascii=False, separators=(',', ':'), default=list)


def digest_of(block: dict) -> str:
    """The short name of what *block* tells: its lab id, its library ids and its overwritten
    attributes (``params.sources_digest_length`` hexadecimal digits)."""
    lines = [f"lab {block[params.sources_lab_keyword][params.sources_id_keyword]}"]
    lines += [f"lib {name} {file_id}" for name, file_id in sorted(block[params.sources_lib_keyword].items())]
    attributes = block.get(params.sources_attributes_keyword)
    if attributes:
        lines.append(f"attributes {_canonical(attributes)}")
    text = ''.join(line + '\n' for line in lines)
    return hashlib.sha1(text.encode('utf-8'), usedforsecurity=False).hexdigest()[:params.sources_digest_length]


def _lab_file_name(lab_file, lab_dir) -> str:
    """How the block names the lab file: below *lab_dir*, its path from there (the same on
    every host, wherever the labs are installed); anywhere else, its base name.  The file
    that was read is named, not a link to it: a project is started with the name of its lab
    and evaluated with the file that name led to, and both tell the same."""
    path = os.path.realpath(lab_file)
    if lab_dir:
        top = os.path.realpath(lab_dir)
        if path.startswith(top + os.sep):
            return os.path.relpath(path, top).replace(os.sep, '/')
    return os.path.basename(path)


def block_of(lab_id: str, lib_ids: dict, *, file: str | None = None, version: str | None = None,
             attributes: dict | None = None) -> dict:
    """The block of a lab from its ids (:func:`file_ids`), with its digest."""
    lab = {}
    if file:
        lab[params.sources_file_keyword] = file
    lab[params.sources_id_keyword] = lab_id
    if version:
        lab[params.sources_version_keyword] = version
    block = {params.sources_lab_keyword: lab,
             params.sources_lib_keyword: dict(sorted(lib_ids.items()))}
    if attributes:
        block[params.sources_attributes_keyword] = attributes
    block[params.sources_digest_keyword] = digest_of(block)
    return block


def sources_of(lab_file, lib_dir, *, lab_dir=None, version: str | None = None,
               attributes: dict | None = None) -> dict:
    """The block of the lab file *lab_file* with the library directory *lib_dir*.  *lab_dir*:
    where the labs are, for the name of the file; *version*: what the lab says its version
    is; *attributes*: what the ``titles.json`` of its directory overwrites, as that file gives
    them.  An ``OSError`` when a file cannot be read."""
    lab_id, lib_ids = file_ids(lab_file, lib_dir)
    return block_of(lab_id, lib_ids, file=_lab_file_name(lab_file, lab_dir), version=version,
                    attributes=attributes)


def _is_id(value, length: int = ID_LENGTH) -> bool:
    return isinstance(value, str) and len(value) == length and set(value) <= _HEX


def is_digest(value) -> bool:
    """Whether *value* is the digest of a block."""
    return _is_id(value, params.sources_digest_length)


def _plain(value):
    """*value* as JSON holds it: an archive gives a list back as a tuple."""
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def clean(raw) -> dict | None:
    """The block that *raw* (the key of an archive, the content of the file of a project)
    holds, with the keys of this module alone; ``None`` when it is not one."""
    if not isinstance(raw, dict):
        return None
    lab = raw.get(params.sources_lab_keyword)
    lib = raw.get(params.sources_lib_keyword)
    digest = raw.get(params.sources_digest_keyword)
    if not isinstance(lab, dict) or not isinstance(lib, dict) or not is_digest(digest):
        return None
    if not _is_id(lab.get(params.sources_id_keyword)):
        return None
    if not all(isinstance(name, str) and _is_id(file_id) for name, file_id in lib.items()):
        return None
    kept_lab = {}
    file = lab.get(params.sources_file_keyword)
    if isinstance(file, str) and file:
        kept_lab[params.sources_file_keyword] = file
    kept_lab[params.sources_id_keyword] = lab[params.sources_id_keyword]
    version = lab.get(params.sources_version_keyword)
    if isinstance(version, str) and version:
        kept_lab[params.sources_version_keyword] = version
    block = {params.sources_lab_keyword: kept_lab,
             params.sources_lib_keyword: dict(sorted(lib.items()))}
    attributes = raw.get(params.sources_attributes_keyword)
    if isinstance(attributes, dict) and attributes:
        block[params.sources_attributes_keyword] = _plain(attributes)
    block[params.sources_digest_keyword] = digest
    return block


def clean_list(raw) -> list:
    """The blocks of the successive re-evaluations of an archive
    (``params.archive_re_eval_sources_keyword``), oldest first; the entries that are no block
    are left out."""
    if not isinstance(raw, (list, tuple)):
        return []
    return [block for block in map(clean, raw) if block is not None]


def graded_with(archive: dict) -> dict | None:
    """The sources that gave the grade the archive (its dict) stores: those of its last
    re-evaluation, else those of its evaluation; ``None`` for an archive that records none."""
    again = clean_list(archive.get(params.archive_re_eval_sources_keyword))
    if again:
        return again[-1]
    return clean(archive.get(params.archive_sources_keyword))


def version_of(block: dict | None) -> str | None:
    """The version the lab of *block* says it has, ``None`` when it says none."""
    if not block:
        return None
    return block[params.sources_lab_keyword].get(params.sources_version_keyword)


def as_text(block: dict | None) -> str:
    """*block* in one cell of a table: its digest, after the version of the lab when the lab
    says one (``3 (1a2b3c4d5e6f)``); ``''`` without a block."""
    if not block:
        return ''
    digest = block[params.sources_digest_keyword]
    version = version_of(block)
    return f"{version} ({digest})" if version else digest


#: what `changes` calls the lab file and the overwritten attributes
LAB_FILE = "lab file"
TITLES_ATTRIBUTES = f"{params.titles_file_name} attributes"


def changes(then: dict, now: dict) -> list:
    """What differs between two blocks, as names for a person: ``lab file``,
    ``lib/dhcp.py``, ``lib/pxe.py (not used then)``, ``lib/tc.py (no longer used)``,
    the attributes a ``titles.json`` overwrites, and the version the lab says when that
    changed too.  ``[]`` for two blocks that tell the same."""
    found = []
    lab_then, lab_now = then[params.sources_lab_keyword], now[params.sources_lab_keyword]
    if lab_then[params.sources_id_keyword] != lab_now[params.sources_id_keyword]:
        found.append(LAB_FILE)
    lib_then, lib_now = then[params.sources_lib_keyword], now[params.sources_lib_keyword]
    for name in sorted(set(lib_then) | set(lib_now)):
        if name not in lib_then:
            found.append(f"{params.sources_lib_keyword}/{name} (not used then)")
        elif name not in lib_now:
            found.append(f"{params.sources_lib_keyword}/{name} (no longer used)")
        elif lib_then[name] != lib_now[name]:
            found.append(f"{params.sources_lib_keyword}/{name}")
    if _canonical(then.get(params.sources_attributes_keyword) or {}) \
            != _canonical(now.get(params.sources_attributes_keyword) or {}):
        found.append(TITLES_ATTRIBUTES)
    if version_of(then) != version_of(now):
        found.append(f"{params.lab_version_attribute} {version_of(then) or 'none'} → {version_of(now) or 'none'}")
    return found


#
# The file of a project
#

def write(path, block: dict) -> None:
    """Create the file *path* of a new project (mode 0600) with *block*; it must not exist."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(block, f, ensure_ascii=False, sort_keys=True)
        f.write('\n')


def read(path) -> dict | None:
    """The block of the file *path* of a project; ``None`` for a project without one (started
    before the file existed) and for a file that cannot be used: an evaluation goes on
    without it.  The file is opened without following a link and without waiting, and no more
    than ``params.sources_max_size`` bytes of it are read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_NOCTTY', 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        raw = b''
        while len(raw) <= params.sources_max_size:
            chunk = os.read(fd, params.sources_max_size + 1 - len(raw))
            if not chunk:
                break
            raw += chunk
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(raw) > params.sources_max_size:
        return None
    try:
        return clean(json.loads(raw.decode('utf-8')))
    except ValueError:
        return None
