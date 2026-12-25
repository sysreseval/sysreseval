import fcntl
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .. import params
from ..utils import error_quit, in_user_mode
from .pre_start_exam import projects_of_the_caller
from .eval import do_eval, evaluation_groups, evaluations_without_root
from .save_records import save_exam_records_for_project


def shortest_gap(exam_path) -> int:
    """The seconds a student's `sre eval-exam` leaves between two evaluations of one project:
    half the interval of the exam (``eval_interval`` of exam.json, the default one when the file
    has none that can be read), at least one.  The GUI asks once per interval: a call of its
    own always finds the gap behind it."""
    interval = params.default_eval_interval_during_exams
    try:
        value = json.loads(Path(exam_path).read_text()).get(params.exam_eval_interval)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            interval = value
    except (OSError, ValueError, AttributeError):
        pass
    return max(1, interval // 2)


def takes_its_turn(running_lab_name: str, gap: float, now: float | None = None) -> bool:
    """Whether a student's `sre eval-exam` evaluates *running_lab_name* now: false when an
    evaluation of the exam began on it less than *gap* seconds ago, else that moment becomes now.

    The moment is the time of a file of the private directory of the project
    (``params.exam_eval_stamp_name``), read and set under a lock nobody waits for, so that of
    several calls at once one alone evaluates.  A stamp that cannot be made, locked or read
    never prevents an evaluation, and a stamp more than *gap* in the future (the clock was set
    back) is no recent one."""
    path = params.exam_eval_stamp_filename(running_lab_name)
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        try:
            fd = os.open(path, flags | os.O_NONBLOCK)
        except OSError:
            return True
        made = False
    except OSError:
        return True
    else:
        made = True         # the first evaluation of the exam on this project
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return made     # another call is taking its turn at this very moment
        if now is None:
            now = time.time()       # read under the lock: not before the stamp of who held it
        if not made and abs(now - os.fstat(fd).st_mtime) < gap:
            return False
        os.utime(fd, (now, now))
        return True
    except OSError:
        return True
    finally:
        os.close(fd)


def action_eval_exam():
    exam_path = Path(params.sre_pub_dir) / params.exam_json_name
    if not exam_path.exists():
        error_quit("exam.json not found; run 'sre set-exam' first")

    # (in user mode: the projects of the caller, each at most once in half the interval of the
    # exam; a privileged caller evaluates every project, whenever it asks)
    running_lab_names = projects_of_the_caller()
    if in_user_mode():
        gap = shortest_gap(exam_path)
        running_lab_names = [name for name in running_lab_names if takes_its_turn(name, gap)]

    # (on a host whose engines need no root: root is given up here, in the main thread)
    running_lab_names = evaluations_without_root(running_lab_names)
    for group in evaluation_groups(running_lab_names):
        with ThreadPoolExecutor() as executor:
            futures = {
                executor.submit(do_eval, running_lab_name, False): running_lab_name
                for running_lab_name in group
            }
            for future in as_completed(futures):
                future.result()
                save_exam_records_for_project(futures[future], force=False)
