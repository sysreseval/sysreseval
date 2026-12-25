"""``exam.json``, a file several programs write: one lock, and a file that is replaced.

The exam of a host is the file ``params.exam_json_name`` of ``params.sre_pub_dir``.  ``sre
set-exam`` makes it; ``pre-start-exam``, ``start-exam`` and ``end-exam`` each record a time in it
(the GUI of the student runs them through sre-wrapper, and a student may type them); the web
agent writes it for an exam of the web site (``sreweb/agent/hostexam.py``); the GUI reads it every
second.  Two rules for whoever writes it:

* the file is **replaced, never rewritten in place**: a temporary file beside it, flushed to
  disk, then ``os.replace``.  A write that fails (a full disk, a limit of the caller) leaves the
  file of before whole, and a reader never sees half a file;
* **one writer at a time**: an exclusive ``flock`` on ``params.exam_lock_name``, beside the file,
  held from the read to the replace, so that two writers that each add a key lose neither.  The
  lock file has mode 0600 and belongs to the sre user: who writes the exam can open it (the
  commands run with that user's effective uid, the web agent is root), a student cannot, and so
  cannot hold it.  It is never removed: a lock that is unlinked while it is held is two locks.

An update never makes the file: one that finds it gone (``sre del-exam``, the web agent taking
its exam off the host) writes nothing.  Reading needs no lock.
"""
import contextlib
import fcntl
import json
import os
import stat
import time

from . import params
from .answers import save_answers

#: how long a writer waits for the lock, and the pause between two tries (seconds)
LOCK_TIMEOUT = 10.0
LOCK_POLL = 0.02
#: the file is read by the GUI, as the student
FILE_MODE = 0o644
LOCK_MODE = 0o600


class ExamFileError(Exception):
    """The file of the exam could not be locked, read or written: the message tells which."""


class ExamFileBusy(ExamFileError):
    """The lock was held for longer than a writer waits."""


def exam_path(pub_dir=None) -> str:
    return os.path.join(pub_dir or params.sre_pub_dir, params.exam_json_name)


def lock_path(pub_dir=None) -> str:
    return os.path.join(pub_dir or params.sre_pub_dir, params.exam_lock_name)


def _open_lock(path: str, owner) -> int:
    """A descriptor of the lock file, made when it is not there.  Its last component is never a
    link followed nor a fifo waited for (the directory belongs to the sre account, and one of
    the callers is root).  Only a file this call made is given its mode and its owner: an
    existing one is taken as it is, and must be a regular file."""
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, LOCK_MODE)
    except FileExistsError:
        fd = os.open(path, flags | os.O_NONBLOCK)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise OSError(f"{path} is not a regular file")
        return fd
    try:
        os.fchmod(fd, LOCK_MODE)        # whatever the umask
        uid, gid = owner if owner is not None else (params.sre_uid, -1)
        if os.fstat(fd).st_uid != uid:
            # made by root (the web agent, a command run without the sre user): the commands,
            # which run as the sre user, open it too
            try:
                os.fchown(fd, uid, gid)
            except PermissionError:
                pass    # not root: a checkout whose commands all run as the user it belongs to
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextlib.contextmanager
def locked(pub_dir=None, *, timeout: float | None = None, owner=None):
    """The lock of the writers of ``exam.json``, held for the block.  ``ExamFileBusy`` when it
    is not free within *timeout* seconds (``LOCK_TIMEOUT`` without one), ``ExamFileError`` when
    the lock file cannot be opened.
    *owner*: ``(uid, gid)`` of a lock file root makes (the sre user without it).  Never to be
    taken twice by one caller: the second waits for the first."""
    path = lock_path(pub_dir)
    try:
        fd = _open_lock(path, owner)
    except OSError as e:
        raise ExamFileError(f"cannot open the lock of {params.exam_json_name}: {e}") from None
    try:
        deadline = time.monotonic() + (LOCK_TIMEOUT if timeout is None else timeout)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ExamFileBusy(f"{params.exam_json_name} is being written by another command") from None
                time.sleep(LOCK_POLL)
        yield
    finally:
        os.close(fd)


def replace(data: dict, pub_dir=None, *, owner=None):
    """``exam.json`` replaced by the object *data*, for a caller that holds the lock
    (:func:`locked`): written beside the file, flushed, then put in its place.
    ``ExamFileError`` when that fails, the file of before left whole."""
    try:
        save_answers(exam_path(pub_dir), data, atomic=True, mode=FILE_MODE, owner=owner)
    except OSError as e:
        raise ExamFileError(f"Failed to write {params.exam_json_name}: {e}") from None


def load(pub_dir=None) -> dict | None:
    """The object ``exam.json`` holds, ``None`` when the file is not there.  ``ExamFileError``
    when it cannot be read or holds no JSON object."""
    try:
        with open(exam_path(pub_dir), encoding='utf-8') as f:
            data = json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        raise ExamFileError(f"Failed to read {params.exam_json_name}: {e}") from None
    if not isinstance(data, dict):
        raise ExamFileError(f"Failed to read {params.exam_json_name}: not a JSON object")
    return data


def update(change, pub_dir=None, *, timeout: float | None = None, owner=None) -> dict | None:
    """Under the lock: the object of ``exam.json`` read and given to *change*, and the object
    *change* returns written in its place (``None``: nothing is written).  Returns what the file
    holds afterwards; ``None`` when the file is not there, in which case *change* is not called
    and **nothing is made**.  ``ExamFileError`` as :func:`locked`, :func:`load`, :func:`replace`."""
    with locked(pub_dir, timeout=timeout, owner=owner):
        data = load(pub_dir)
        if data is None:
            return None
        new = change(data)
        if new is None:
            return data
        replace(new, pub_dir, owner=owner)
        return new


def remove(pub_dir=None, *, timeout: float | None = None, owner=None) -> bool:
    """``exam.json`` removed, under the lock (no update in flight writes it back); false when it
    was not there."""
    with locked(pub_dir, timeout=timeout, owner=owner):
        try:
            os.unlink(exam_path(pub_dir))
        except FileNotFoundError:
            return False
    return True
