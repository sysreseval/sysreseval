"""The files of the projects, as the agent (root) reads them.

The projects directory and everything in it belong to the ``sre`` account, whose rights the
code of a lab has: no name there is a thing root can rely on.  It may be a link, a fifo, a file
without end, or become one between two calls.  So the agent reaches every file of a project as
the ``sre`` commands do (``SRE/project_files.py``): from the directory that holds the projects
directory, whose own name is root's, one component at a time by descriptors, following no link;
a file is read only when it is a regular file, never waited for, and up to a bound.  A descriptor
is opened for one call and closed: none is held (what a long-held directory descriptor lists is
not what the directory holds, ``project_files.names_in``).

What cannot be read that way is an ``OSError`` or a ``ValueError``; the callers treat it as a
file that is not there, as they did a missing one.
"""
import contextlib
import errno
import json
import os
import stat

from SRE import params, project_files

#: The most the agent reads of each file (bytes).  ``info.json`` holds the texts of the lab.
INFO_LIMIT = 16 << 20
ANSWERS_LIMIT = 8 << 20
ORIGIN_LIMIT = 4096
EVAL_LOCK_LIMIT = 64            # the pid of `sre eval`
AUTO_EVAL_LOG_LIMIT = 1 << 20   # one short line per self-evaluation
LOG_ANSWER_LIMIT = 8 << 20      # operations.log sent to a page that opens its Log tab: its end
DATA_LIMIT = 8 << 20            # data.json sent to the Data tab of a debug project (an instructor's)
EXAM_FILE_LIMIT = 1 << 20       # exam.json of the host


def parse_json(content: bytes):
    """The JSON value of *content*; ``ValueError`` for anything else, a nesting too deep for
    the parser included (a ``RecursionError`` otherwise, which no reader of a file expects)."""
    try:
        return json.loads(content.decode('utf-8'))
    except RecursionError:
        raise ValueError("nested too deep") from None


def _base_of(directory: str) -> str:
    """The directory above *directory*: where the walk without links starts (above the
    projects directory it is the directory of the account, whose own name is root's)."""
    return os.path.dirname(os.path.normpath(directory)) or '/'


def project_names(projects_dir: str) -> list:
    """The names of the projects of *projects_dir*, sorted: the real directories (never a link)
    named like a running lab that hold a regular ``info.json``.  ``FileNotFoundError`` when
    there is no projects directory; any other ``OSError`` says the directory could not be
    listed, which is not the same as empty."""
    found = []
    with project_files.directory(projects_dir, _base_of(projects_dir)) as fd:
        for name in sorted(project_files.names_in(fd)):
            if '@@@' not in name:
                continue
            try:
                below = project_files.open_subdirectory(fd, name)
            except OSError:
                continue
            try:
                if stat.S_ISREG(os.stat(params.info_json_name, dir_fd=below, follow_symlinks=False).st_mode):
                    found.append(name)
            except OSError:
                pass
            finally:
                os.close(below)
    return found


def open_host_file(path: str):
    """The regular file *path* of the directory of the account, open for reading (binary): its
    last component reached without following a link nor waiting.  ``OSError`` otherwise."""
    path = os.path.normpath(path)
    with project_files.directory(os.path.dirname(path), _base_of(path)) as parent:
        return os.fdopen(project_files.open_file(os.path.basename(path), parent), 'rb')


def read_host_file(path: str, limit: int) -> bytes:
    """The content of the regular file *path* of the directory of the account (``exam.json``),
    its last component reached without following a link nor waiting; ``OSError`` otherwise
    and beyond *limit* bytes."""
    return project_files.read_file(path, limit, _base_of(path))


def read_host_exam(pub_dir: str | None = None) -> dict | None:
    """The object of ``exam.json`` in *pub_dir*, ``None`` when it is missing, cannot be read or
    is no JSON object (``SRE.answers.read_exam_json``, for a reader that is root)."""
    path = os.path.join(pub_dir or params.sre_pub_dir, params.exam_json_name)
    try:
        data = parse_json(read_host_file(path, EXAM_FILE_LIMIT))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


class ProjectFiles:
    """The files of the project *rln* of the directory *projects_dir*."""

    def __init__(self, projects_dir: str, rln: str):
        self.top = os.path.join(os.path.normpath(projects_dir), rln)
        self.base = _base_of(projects_dir)

    def open_directory(self, *parts: str) -> int:
        """A descriptor of that directory of the project (the project directory itself without
        *parts*), no link followed; the caller closes it."""
        return project_files.open_directory(os.path.join(self.top, *parts), self.base)

    @contextlib.contextmanager
    def directory(self, *parts: str):
        """``with files.directory('answers') as fd``: :meth:`open_directory`, closed at the end."""
        fd = self.open_directory(*parts)
        try:
            yield fd
        finally:
            os.close(fd)

    def stat(self, *parts: str) -> os.stat_result:
        """The entry itself (a link is not followed); ``OSError`` when it is not there."""
        *above, name = parts
        with self.directory(*above) as fd:
            return os.stat(name, dir_fd=fd, follow_symlinks=False)

    def is_file(self, *parts: str) -> bool:
        """Whether a regular file is there (a marker)."""
        try:
            return stat.S_ISREG(self.stat(*parts).st_mode)
        except OSError:
            return False

    @contextlib.contextmanager
    def open(self, *parts: str, single_name: bool = False):
        """``with files.open('operations.log') as (f, st)``: a regular file of the project open
        for reading (binary), and its status, asked of that very descriptor.  ``OSError`` for
        anything else at that name, and with *single_name* for a file that has another name:
        where the system lets a user make a hard link to a file that is not theirs, such a
        file may be any file of the host (asked for what is sent to a browser as it is)."""
        *above, name = parts
        with self.directory(*above) as fd:
            f = os.fdopen(project_files.open_file(name, fd), 'rb')
        with f:
            st = os.fstat(f.fileno())
            if single_name and st.st_nlink != 1:
                raise OSError(errno.EMLINK, "a file with another name", name)
            yield f, st

    def read(self, *parts: str, limit: int, single_name: bool = False) -> tuple:
        """``(content, status)`` of a regular file of the project; ``OSError`` when it is not
        one, and when it is larger than *limit* bytes."""
        with self.open(*parts, single_name=single_name) as (f, st):
            content = f.read(limit + 1)
        if len(content) > limit:
            raise OSError(errno.EFBIG, "file too large", parts[-1])
        return content, st

    def read_json(self, *parts: str, limit: int) -> tuple:
        """``(value, status)`` of a JSON file of the project; ``OSError`` / ``ValueError``."""
        content, st = self.read(*parts, limit=limit)
        return parse_json(content), st
