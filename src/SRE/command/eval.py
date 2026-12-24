import contextlib
import datetime
import fcntl
import json
import math
import os
import shlex
import sys
import time
from dataclasses import asdict

from pathlib import Path

from ..utils import error_quit, set_all_variables_for_action, user_not_allowed_in_exam_mode, exam_mode_is_on, \
    resolve_running_lab_name, dedup_preserve_order, log_error, project_of_an_engine_given_up, \
    PROJECT_OF_ANOTHER_TIME, called_by_web_agent, exam_is_running, max_self_grades_in_exam, \
    NOT_IN_EXAM_MODE, set_hint_settings, lab_settings_mtime
from ..utils_privileges import before_lab_code, drop_privileges_permanently_if_not_needed, \
    drop_privileges_permanently, drop_privileges_temporarily, gain_privileges_if_needed, gain_privileges, root_needed, \
    root_only_at_entry, set_sudo_uid_for_username
from ..files_transfert import copy_state_files
from ..answers import read_exam_json
from .. import exam_self_evals, params, project_files
from ..engine import EngineError, engine_of_project
from ..params import SRE
from .save_records import save_exam_records_for_project


def _acquire_eval_lock(lock_path: Path) -> int:
    """Acquire an exclusive lock on lock_path, blocking until available.

    Returns the open file descriptor, for _release_eval_lock().  Uses fcntl.flock so the kernel
    guarantees mutual exclusion with no TOCTOU window.  The file is removed at the end of each
    evaluation: who waited for a file that is not there any more starts again with the new one,
    else it would run beside who made that one.
    """
    while True:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with contextlib.suppress(FileNotFoundError):
                if os.path.samestat(os.fstat(fd), os.lstat(lock_path)):
                    os.ftruncate(fd, 0)
                    os.write(fd, str(os.getpid()).encode())
                    return fd
        except BaseException:
            os.close(fd)
            raise
        os.close(fd)


def _release_eval_lock(fd: int, lock_path: Path) -> None:
    """Remove the file, then release the lock: in this order, else the next one to get the lock
    would hold that of a file about to be removed."""
    lock_path.unlink(missing_ok=True)
    os.close(fd)


def _read_auto_eval_count(log_path: Path) -> int:
    """Return the number of previously-logged auto-evaluations.

    Counts lines in log_path; returns 0 when the file is missing.
    """
    try:
        with open(log_path) as f:
            return sum(1 for _ in f)
    except FileNotFoundError:
        return 0


def _append_auto_eval_timestamp(log_path: Path) -> None:
    """Append a new ISO timestamp line to log_path."""
    with open(log_path, 'a') as f:
        f.write(datetime.datetime.now().isoformat() + '\n')


def _read_log(log_path: Path) -> str:
    """The log of the self-evaluations; empty when there was none yet."""
    try:
        return log_path.read_text()
    except FileNotFoundError:
        return ''


def _refuse_in_exam_mode():
    """Every evaluation a student asks for in exam mode, but a self-evaluation while the exam
    runs: the lab, which is not loaded yet, says whether it allows some (`_self_evals_in_exam`)."""
    if not (SRE.args.user and getattr(SRE.args, 'auto_eval', False)
            and exam_is_running(read_exam_json(params.sre_pub_dir))):
        user_not_allowed_in_exam_mode()


def _self_evals_in_exam(module_rvlab, running_lab_name: str) -> tuple[str, dict] | None:
    """The self-evaluations of the student in the exam of this host, before one more: when it
    started (as ``exam.json`` says it) and ``{max, used, left}``; ``None`` without an exam.
    Ends the command when one more is not allowed: the lab allows none, the exam does not run
    (any more), or none is left, which is an answer, like a refusal of the cooldown.  Asked before
    anything is done, and again under the evaluation lock, where the number cannot change any
    more: of two calls for the last one, one is refused."""
    if not exam_mode_is_on():
        return None
    exam_data = read_exam_json(params.sre_pub_dir)
    maximum = max_self_grades_in_exam(module_rvlab)
    if maximum == 0 or not exam_is_running(exam_data):
        error_quit(NOT_IN_EXAM_MODE)
    started_at = exam_data[params.exam_started_at]
    used = exam_self_evals.used_since(_read_log(Path(params.auto_eval_log_filename(running_lab_name))),
                                      exam_self_evals.epoch_of(started_at))
    count = exam_self_evals.count(maximum, used)
    if count[exam_self_evals.KEY_LEFT] == 0:
        _publish_used(running_lab_name, started_at, used)
        print(json.dumps({'grades': None, 'delay_before_self_grade': 0,
                          params.exam_self_evals_keyword: count}, indent=2))
        sys.exit(0)
    return started_at, count


def _publish_used(running_lab_name: str, started_at: str, used: int):
    """Leave the number the GUI shows; an evaluation does not fail for it."""
    with contextlib.suppress(OSError):
        exam_self_evals.write_used(params.exam_self_evals_filename(running_lab_name), started_at, used)


def action_eval():
    _refuse_in_exam_mode()
    save_records = getattr(SRE.args, 'save_records', None)
    if save_records is not None and SRE.args.user and not called_by_web_agent():
        error_quit("--save-records is not allowed in user mode")
    running_lab_name = resolve_running_lab_name(SRE.args.running_lab)
    try:
        do_eval(running_lab_name=running_lab_name, print_result=True)
    finally:
        # even after a failed evaluation: at the end of an exam nothing else saves them
        if save_records is not None:
            drop_privileges_temporarily()
            save_exam_records_for_project(running_lab_name, force=save_records == params.save_records_now)


def repair_cooldown_files(running_lab_name: str):
    """Give back to the sre account the directory of the cooldown files of the self-evaluations
    and remove the file of *running_lab_name* when it is not the account's: leftovers of a time
    when they were written as root, which the evaluation, running as the account, can neither
    write in nor touch.  As root, by descriptors (the directory is under one of the account,
    `project_files`); nothing when there is nothing to repair, nor for a process without root."""
    if os.getuid() != 0:
        return
    name = os.path.basename(params.self_grade_timestamp_file(
        lab_name=params.get_lab_name_from_running_lab_name(running_lab_name),
        username=params.get_username_from_running_lab_name(running_lab_name)))
    gain_privileges()
    try:
        with project_files.directory(params.self_grade_timestamp_dir) as fd:
            st = os.fstat(fd)
            if st.st_uid != params.sre_uid:
                os.fchown(fd, params.sre_uid, params.host_account_gid())
            try:
                if os.stat(name, dir_fd=fd, follow_symlinks=False).st_uid != params.sre_uid:
                    os.unlink(name, dir_fd=fd)
            except FileNotFoundError:
                pass
    except OSError:
        pass    # no such directory yet: the evaluation makes it, as the account
    finally:
        drop_privileges_temporarily()


def evaluations_without_root(running_lab_names) -> list[str]:
    """Before a command evaluates *running_lab_names* in threads, on a host where root is given
    up before the code of a lab: what the evaluations would have asked root for is done here
    (the cooldown files), root is given up in this, the main, thread, and the projects left by
    an engine that needs root are left out, each with a line.  The names to evaluate; all of
    them, and nothing done, on the other hosts."""
    if not root_only_at_entry():
        return list(running_lab_names)
    kept = []
    for running_lab_name in running_lab_names:
        if project_of_an_engine_given_up(running_lab_name):
            log_error(f"{running_lab_name}: {PROJECT_OF_ANOTHER_TIME}")
            continue
        repair_cooldown_files(running_lab_name)
        kept.append(running_lab_name)
    before_lab_code()
    return kept


def evaluation_groups(running_lab_names) -> list[list[str]]:
    """The projects a command evaluates in threads, in the groups to run one after the other:
    first those of an engine that needs root, then the others (a host with one engine has one
    group).  The uids are those of the whole process: evaluated together, the code of a lab
    whose engine needs no root would run while a thread of the first group holds root."""
    with_root, without = [], []
    for running_lab_name in running_lab_names:
        try:
            needs_root = engine_of_project(running_lab_name).needs_root
        except EngineError:     # its own evaluation will say so
            needs_root = True
        (with_root if needs_root else without).append(running_lab_name)
    return [group for group in (with_root, without) if group]


def do_eval(running_lab_name, multiples_evals=False, print_result=False):
    if root_only_at_entry():
        # root is given up when the lab is imported, below: what the evaluation asked it for
        # afterwards (a cooldown file left by root) is done first
        repair_cooldown_files(running_lab_name)
    module_rvlab, net_scheme = set_all_variables_for_action(running_lab_name=running_lab_name)
    # A lab with privileged machines on an engine that needs no root: root stays in reserve (the
    # effective uid is the sre user's) for the bookkeeping below only (a cooldown file left by
    # root when the host ran another engine), and is dropped for good before the grade of the lab
    # is built and its tests run.
    drop_before_the_grade = not multiples_evals and net_scheme.has_privileged_machines() and not root_needed(net_scheme)
    if not multiples_evals and not drop_before_the_grade:
        drop_privileges_permanently_if_not_needed(net_scheme)
    else:
        drop_privileges_temporarily()
    # Align Kathara's user filter with the project's actual owner (the trailing
    # @@@ segment of running_lab_name). Without this, a privileged lab started
    # by root (`sre start -p ...`, a project open to every user) cannot be found
    # by an eval launched as another user (e.g. the GUI's `sudo sre --user eval`),
    # and run_tests() leaves every test at its empty default_value.
    set_sudo_uid_for_username(params.get_username_from_running_lab_name(running_lab_name))

    srelab_file = params.get_current_srelab_file_from_running_lab_name(running_lab_name)
    info_file = params.info_filename(running_lab_name)
    srelab_real = os.path.realpath(srelab_file)
    # info.json is written again when the lab file changed since, or the titles.json of the
    # directory of the lab, which may overwrite attributes of that file (an evaluation interval,
    # the hints, ...); the file then written is newer than both, so once per change
    if (os.path.exists(srelab_real) and os.path.exists(info_file)
            and max(os.path.getmtime(srelab_real), lab_settings_mtime(net_scheme.lab_name))
            > os.path.getmtime(info_file)):
        grade = module_rvlab.Grade(net_scheme=net_scheme)
        grade.save_lab_info()

    debug_project = os.path.exists(params.debug_project_marker_filename(running_lab_name))

    if hasattr(module_rvlab, 'delay_between_self_grade'):
        delay_between_self_grade = module_rvlab.delay_between_self_grade
    else:
        delay_between_self_grade = 0
    if debug_project:
        delay_between_self_grade = 0

    auto_eval = getattr(SRE.args, 'auto_eval', False)
    in_exam = _self_evals_in_exam(module_rvlab, running_lab_name) if SRE.args.user and auto_eval else None
    if SRE.args.user and auto_eval and delay_between_self_grade > 0:
        ts_file = params.self_grade_timestamp_file(
            lab_name=net_scheme.lab_name,
            username=params.get_username_from_running_lab_name(running_lab_name))
        if os.path.exists(ts_file):
            diff = time.time() - os.stat(ts_file).st_mtime
            if diff < delay_between_self_grade:
                delay_before_self_grade = math.ceil(delay_between_self_grade - diff)
                result = {
                    'grades': None,
                    'delay_before_self_grade': delay_before_self_grade
                }
                if in_exam is not None:
                    result[params.exam_self_evals_keyword] = in_exam[1]
                print(json.dumps(result, indent=2))
                sys.exit(0)
        else:
            if not Path(params.self_grade_timestamp_dir).is_dir():
                Path(params.self_grade_timestamp_dir).mkdir(parents=True, exist_ok=True)
        try:
            Path(ts_file).touch()
        except PermissionError:
            # Stale file/dir owned by root (e.g. leftover from an earlier
            # privileged-lab run where the touch happened with euid=0). For
            # privileged labs saved-uid is still 0 here, so we can briefly
            # raise euid to repair ownership of both the dir and the file.
            repair_cooldown_files(running_lab_name)
            Path(ts_file).touch()
    delay_before_self_grade = delay_between_self_grade

    lock_path = Path(params.private_lab_dir(net_scheme.running_lab_name)) / params.eval_in_progress_name
    lock_fd = _acquire_eval_lock(lock_path)
    try:
        log_path = Path(params.auto_eval_log_filename(net_scheme.running_lab_name))
        auto_eval_count = _read_auto_eval_count(log_path)
        if in_exam is not None:
            # again: another call may have used one, or the time of the exam run out, while this
            # one was waiting for the lock
            in_exam = _self_evals_in_exam(module_rvlab, running_lab_name)

        if drop_before_the_grade:
            drop_privileges_permanently_if_not_needed(net_scheme)
        grade = module_rvlab.Grade(net_scheme=net_scheme)
        grade._default_language = getattr(module_rvlab, 'default_language', 'en')
        set_hint_settings(grade, module_rvlab)
        grade.archive_dirs = dedup_preserve_order(
            list(params.archive_dirs) + list(getattr(module_rvlab, 'archive_dirs', [])))
        grade.files_to_save_in_archives = getattr(module_rvlab, 'files_to_save_in_archives', [])
        grade._use_numerical_marks = getattr(module_rvlab, 'use_numerical_marks', params.use_numerical_marks_by_default)
        grade._display_marks_in_auto_evaluations = getattr(module_rvlab, 'display_marks_in_auto_evaluations', params.display_marks_in_auto_evaluations_by_default)
        grade._maximum_mark = getattr(module_rvlab, 'maximum_mark', params.default_maximum_mark)
        grade.auto_eval_count = auto_eval_count
        gain_privileges_if_needed(net_scheme=net_scheme)
        grade.run_tests()
        if not multiples_evals:
            drop_privileges_permanently_if_not_needed(net_scheme)
        # Always lower effective uid to sre before writing archives so
        # files are owned by sre even when the lab has privileged machines
        # (gain_privileges_if_needed raised euid to 0 for run_tests, and
        # drop_privileges_permanently_if_not_needed is a NOP for privileged labs).
        drop_privileges_temporarily()
        if SRE.args.user and auto_eval:
            _append_auto_eval_timestamp(log_path)
            if in_exam is not None:
                started_at, count = in_exam
                count = exam_self_evals.count(count[exam_self_evals.KEY_MAX], count[exam_self_evals.KEY_USED] + 1)
                _publish_used(running_lab_name, started_at, count[exam_self_evals.KEY_USED])
                in_exam = started_at, count
        grade._answers[params.auto_eval_count_keyword] = grade.auto_eval_count
        grade.save_tests()
        try:
            no_grade = SRE.args.user and module_rvlab.no_mark_on_self_grade
        except AttributeError:
            no_grade = False

        hide_potential_penalties = SRE.args.user and getattr(module_rvlab, 'hide_potential_penalty_grades_in_self_grade', False)

        if debug_project:
            no_grade = False
            hide_potential_penalties = False

        scope_bit = params.SELF_EVAL_SCOPE if auto_eval else params.EXO_EVAL_SCOPE
        response_mark = grade._mark_self_eval if auto_eval else grade._mark_exo_eval

        if debug_project:
            grade_list = list(grade.get_grade_list())
        else:
            grade_list = [e for e in grade.get_grade_list() if e.scope & scope_bit]
        if hide_potential_penalties:
            grade_list = [e for e in grade_list if not (e.grade == 0 and e.max_grade == 0)]

        if no_grade:
            grades = [e.to_grade_letter().to_dict() for e in grade_list]
        else:
            grades = [e.to_dict() for e in grade_list]

        answers = grade.get_answers()

        show_mark = debug_project or not SRE.args.user or grade._display_marks_in_auto_evaluations
        result = {
            params.running_lab_name_keyword: running_lab_name,
            params.eval_date_keyword: datetime.datetime.now().isoformat(),
            params.login_keyword: answers.get(params.login_keyword, ""),
            params.hostname_keyword: answers.get(params.hostname_keyword, ""),
            'grades': grades,
            'grade_parts': [asdict(p) for p in grade.get_grade_parts()],
            'mark': (None if no_grade else response_mark) if show_mark else None,
            'maximum_mark': grade._maximum_mark if show_mark else None,
            'delay_before_self_grade': delay_before_self_grade
        }
        if in_exam is not None:
            result[params.exam_self_evals_keyword] = in_exam[1]
        if print_result and (not SRE.args.user or auto_eval):
            print(json.dumps(result, indent=2))
    finally:
        _release_eval_lock(lock_fd, lock_path)
