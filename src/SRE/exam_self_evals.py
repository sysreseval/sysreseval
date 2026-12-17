"""The self-evaluations a student may run during an exam: how many the lab allows, how many were
used, how many are left.

Two places ask: ``sre eval`` for an exam of the host (``exam.json``) and the web agent for an exam
of the web site.  Both count the same way, in the private log of the self-evaluations of the
project (``params.auto_eval_log_name``: one line each, its time, the local one), from the start of
the exam: what the student evaluated before it does not count, and a student whose exam goes on
(minutes added) does not get a new set.

The Qt GUI cannot read that log: ``sre eval`` leaves the number used in a public file of the
project (``params.exam_self_evals_name``), which is **for display only**."""
import contextlib
import json
import os
import tempfile
from datetime import datetime

from . import params

KEY_MAX = 'max'
KEY_USED = 'used'
KEY_LEFT = 'left'


def allowed_number(value) -> int:
    """The number of self-evaluations *value* allows (the lab attribute, or the key of
    ``info.json``): 0 for anything that is not a positive integer."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def epoch_of(text) -> float | None:
    """The epoch seconds of an ISO time, the local one when it names no timezone."""
    try:
        return datetime.fromisoformat(text).timestamp()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def used_since(log: str, started: float) -> int:
    """How many lines of *log* are self-evaluations run since *started* (epoch seconds).  A line
    whose time cannot be read counts: a student never gains by a damaged log."""
    used = 0
    for line in log.splitlines():
        if line.strip():
            at = epoch_of(line.strip())
            used += at is None or at >= started
    return used


def count(maximum: int, used: int) -> dict:
    """What is told about them everywhere: ``{max, used, left}``."""
    return {KEY_MAX: maximum, KEY_USED: used, KEY_LEFT: max(0, maximum - used)}


def write_used(filename: str, started_at: str, used: int):
    """Leave in the public file *filename* the number *used* since *started_at* (the one of
    ``exam.json``, as it is written there).  Replaced at once: the GUI reads it every second."""
    fd, temporary = tempfile.mkstemp(dir=os.path.dirname(filename), prefix='.' + os.path.basename(filename))
    try:
        with open(fd, 'w', encoding='utf-8') as f:
            json.dump({params.exam_started_at: started_at, KEY_USED: used}, f)
            os.fchmod(f.fileno(), 0o644)
        os.replace(temporary, filename)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def read_used(filename: str, started_at) -> int:
    """The number :func:`write_used` left there for the exam started at *started_at*: 0 without
    the file, or when it is of another exam."""
    try:
        with open(filename, encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return 0
    if not isinstance(data, dict) or data.get(params.exam_started_at) != started_at:
        return 0
    return allowed_number(data.get(KEY_USED))
