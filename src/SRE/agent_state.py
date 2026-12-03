"""Where the web agent of the host keeps its state files, and what a command reads of them.

The agent (root) writes one file per project it manages, ``<running lab name>.json``: the idle
clock, the display, the exam of the project (``sreweb/agent/registry.py``).  ``sre save`` reads
them at its entry, while it is root, to know the projects of an exam.

Until 2026-12 the directory was ``<sre_pub_dir>/web-agent``, inside the directory of the ``sre``
account, whose rights the code of a lab has: a name there is whatever the account made of it,
and root wrote and read by that name.  It is now ``params.agent_state_dir``, beside the
directory of the account and not in it.  This module holds what both programs share:

- which directory is used (:func:`directory`): the one the configuration of the agent names
  when it is in a place only root changes (:func:`only_root_changes`), else the default one,
  with the reason;
- the files of the former directory taken over once, by the agent at its start
  (:func:`take_over`), and read by the commands until the agent of the host has restarted
  (:func:`projects_with`).  That directory is believed on one condition, asked of a descriptor
  of it opened without following a link: it is root's and closed to everybody else, so that
  nobody else can have put anything in it, whatever happened to its name since.

Nothing here needs root: the owner expected is ``OWNER`` and the check of a place stops at
``TOP``, which the tests set to their own.
"""
import contextlib
import errno
import json
import os
import stat

from . import params

#: who a place of the state directory must belong to, and where the check of a place stops
OWNER, TOP = 0, '/'
#: a state file of the agent is a few hundred bytes
STATE_FILE_LIMIT = 1 << 20
_SUFFIX = '.json'
_NO_TTY = getattr(os, 'O_NOCTTY', 0)
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | _NO_TTY
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _NO_TTY
_OTHERS_WRITE = stat.S_IWGRP | stat.S_IWOTH
_OTHERS = stat.S_IRWXG | stat.S_IRWXO


def former_directory(pub_dir: str | None = None) -> str:
    """The state directory of the agents of before, in the directory of the account."""
    return os.path.join(pub_dir or params.sre_pub_dir, params.agent_former_state_dir_name)


def _whose(uid: int) -> str:
    return "root's" if uid == 0 else f"of uid {uid}"


def only_root_changes(path: str) -> str | None:
    """Why the directory *path* is not in a place only root changes, ``None`` when it is: it
    (when it is there) and every directory above it, as the path is written and as it resolves,
    belong to root and are closed to the writes of everybody else.  The rule of
    ``only_root_changes`` of the set-up scripts."""
    for way in dict.fromkeys((os.path.abspath(path), os.path.realpath(path))):
        current, last = way, True
        while True:
            try:
                st = os.stat(current)
            except FileNotFoundError:
                if not last:
                    return f"{current} is not there"
                st = None           # the directory itself is made later: the ones above decide
            except OSError as e:
                return f"{current}: {e.strerror or type(e).__name__}"
            if st is not None:
                if not stat.S_ISDIR(st.st_mode):
                    return f"{current} is not a directory"
                if st.st_uid != OWNER:
                    return f"{current} is not {_whose(OWNER)}"
                if st.st_mode & _OTHERS_WRITE:
                    return f"{current} can be written by others"
            parent = os.path.dirname(current)
            if current == TOP or parent == current:
                break
            current, last = parent, False
    return None


def directory(configured: str = '', check: bool | None = None) -> tuple:
    """``(directory, problem)``: the state directory of the agent of this host and, when it is
    not the one its configuration names (*configured*, ``state_dir`` of agent.toml), why.

    A directory that is not in a place only root changes is never used (*check*: asked of a
    process that is root, ``OWNER``; an agent a developer runs as themself works where it is):
    the default one replaces a configured one, and ``''`` (no state kept) a default one that
    fails too."""
    default = params.agent_state_dir
    check = os.geteuid() == OWNER if check is None else check
    if configured and os.path.normpath(configured) != os.path.normpath(default):
        problem = only_root_changes(configured) if check else None
        if problem is None:
            return configured, None
        problem = f"state_dir {configured} is not used ({problem}): {default} is"
    else:
        problem = None
    refused = only_root_changes(default) if check else None
    if refused is not None:
        return '', f"no state is kept: {refused}"
    return default, problem


def open_closed_directory(path: str) -> int:
    """A descriptor of the directory *path*, whose own name is not to be relied on: opened
    without following a link, and accepted only when it belongs to ``OWNER`` (root) and is
    closed to everybody else.  What is in it was then put there by root alone.  ``OSError``
    otherwise (``FileNotFoundError`` when it is not there)."""
    parent = os.open(os.path.dirname(os.path.normpath(path)) or '/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        fd = os.open(os.path.basename(os.path.normpath(path)), _DIRECTORY, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        st = os.fstat(fd)
        if st.st_uid != OWNER:
            raise OSError(errno.EPERM, f"not {_whose(OWNER)}", path)
        if st.st_mode & _OTHERS:
            raise OSError(errno.EPERM, "open to others", path)
    except BaseException:
        os.close(fd)
        raise
    return fd


def is_state_name(name: str) -> bool:
    return name.endswith(_SUFFIX) and not name.startswith('.') and len(name) > len(_SUFFIX)


def _read(dir_fd: int, name: str) -> dict:
    """The object of the state file *name* of the directory *dir_fd*: a regular file, never a
    link nor a fifo, read up to a bound.  ``OSError`` / ``ValueError`` otherwise."""
    fd = os.open(name, _FILE, dir_fd=dir_fd)
    try:
        # (asked of the descriptor itself: `os.fdopen` leaves open the one of a directory it refuses)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", name)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, 'rb') as f:
        content = f.read(STATE_FILE_LIMIT + 1)
    if len(content) > STATE_FILE_LIMIT:
        raise OSError(errno.EFBIG, "file too large", name)
    try:
        state = json.loads(content.decode('utf-8'))
    except RecursionError:
        raise ValueError("nested too deep") from None
    if not isinstance(state, dict):
        raise ValueError("not an object")
    return state


def _states(dir_fd: int):
    """``(running lab name, state)`` of every state file of the directory *dir_fd* that reads."""
    try:
        names = os.listdir(dir_fd)
    except OSError:
        return
    for name in names:
        if not is_state_name(name):
            continue
        try:
            yield name[:-len(_SUFFIX)], _read(dir_fd, name)
        except (OSError, ValueError):
            continue


def _open(path: str, closed: bool) -> int | None:
    try:
        return open_closed_directory(path) if closed else os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return None


def projects_with(key: str, state_dir: str, former: str | None = None) -> frozenset:
    """The running lab names whose state file has something under *key* (``exam``: the projects
    of an exam of the web site), in *state_dir* and in the *former* directory when it is to be
    believed: an agent started before the directory changed still writes there."""
    found = set()
    for path, closed in ((state_dir, False), (former, True)):
        fd = _open(path, closed) if path else None
        if fd is None:
            continue
        try:
            found.update(rln for rln, state in _states(fd) if state.get(key) is not None)
        finally:
            os.close(fd)
    return frozenset(found)


def take_over(former: str, new: str) -> tuple:
    """Move the state files of the *former* directory into *new*: ``(taken, problem)``, how
    many came and, when the former directory is there and not to be believed, why (nothing is
    taken then).  A file *new* already has stays as it is; either way the former one is removed,
    and so is the former directory once empty.  Called once, by the agent at its start."""
    former, new = os.path.normpath(former), os.path.normpath(new)
    if former == new:
        return 0, None
    try:
        fd = open_closed_directory(former)
    except FileNotFoundError:
        return 0, None
    except OSError as e:
        return 0, e.strerror or type(e).__name__
    taken = 0
    try:
        for rln, state in list(_states(fd)):
            name = rln + _SUFFIX
            target = os.path.join(new, name)
            if not os.path.lexists(target):
                os.makedirs(new, mode=0o700, exist_ok=True)
                temporary = os.path.join(new, f'.{name}.tmp')
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(temporary)
                with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600),
                               'w', encoding='utf-8') as f:
                    json.dump(state, f)
                os.replace(temporary, target)
                taken += 1
            os.unlink(name, dir_fd=fd)
    except OSError as e:
        return taken, f"{e.strerror or type(e).__name__} ({e.filename or former})"
    finally:
        os.close(fd)
    with contextlib.suppress(OSError):
        parent = os.open(os.path.dirname(former) or '/', os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.rmdir(os.path.basename(former), dir_fd=parent)   # when nothing is left in it
        finally:
            os.close(parent)
    return taken, None
