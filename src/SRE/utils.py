import contextlib
import importlib
import inspect
import json
import math
import os
import socket
import sys
import re
import logging
import threading
import weakref
from datetime import datetime, timedelta
from pathlib import Path

from .params import SRE
from . import access, adjust_parameters, archive_pack, hint_messages, hint_penalties, params, periods, source_ids, \
    titles_settings
from .origin import project_origin, started_for_an_exam
from .instructor_text import set_instructor_context
from .common import TranslatedText, project_accessible
from .exam_self_evals import allowed_number, epoch_of


def error_quit(error):
    print(f"sre: {error}", file=sys.stderr)
    sys.exit(1)


def log_error(error):
    if not SRE.args.user:
        print(f"{error}", file=sys.stderr)


def log_to_host(message: str):
    """*message* in the system log of the host, as an error (``journalctl -t sre``): what an
    administrator must learn from a command whose caller is told nothing (:func:`log_error`
    prints nothing in user mode, where the caller is a student).  Never fails."""
    try:
        import syslog
        syslog.openlog('sre', syslog.LOG_PID, syslog.LOG_DAEMON)
        syslog.syslog(syslog.LOG_ERR, str(message))
    except Exception:
        pass


#    logger = logging.getLogger(__name__)
#    logger.error(error)

def log_debug(message):
    if not SRE.args.user:
        print(f"{message}", file=sys.stderr)


def cannot_remove_message(errors: list[str]) -> str:
    return "cannot remove:\n  " + "\n  ".join(errors)


def dedup_preserve_order(items):
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def user_not_allowed():
    if in_user_mode():
        error_quit("you're not allowed to run this command")

def in_user_mode():
    return hasattr(SRE.args, "user") and SRE.args.user

def called_by_web_agent() -> bool:
    """This command was run by the web agent of the host for a browser user (``origin.py``:
    never true on the student path, where sudo built the environment).  What the agent saves
    goes to the saved projects of the web site and what it restores comes from them, never a
    file of the user."""
    by_sudo = access.launched_by_sudo(os.environ, params.sre_exe)
    return project_origin(os.environ, by_sudo=by_sudo) == params.origin_web


def local_save_restore_allowed(module_rvlab) -> bool:
    """The lab lets a student save it to a file of theirs and restore it from one
    (``allow_local_save_restore``, true unless the lab says otherwise)."""
    return bool(getattr(module_rvlab, params.allow_local_save_restore_attribute, True))


#: what a student at the host is told for a lab that sets disable_local_run = True
NO_LOCAL_RUN = "this lab can only be started from the web site"


def local_run_disabled(module_rvlab) -> bool:
    """The lab is one students start from the web site only (``disable_local_run``, false
    unless the lab says otherwise): never at the host itself, see `student_at_the_host`."""
    return bool(getattr(module_rvlab, params.disable_local_run_attribute, False))


def cables_required(module_rvlab) -> bool:
    """The lab is not started on a host that would make its 'cable' networks hubs
    (``cables_required``, false unless the lab says otherwise)."""
    return bool(getattr(module_rvlab, params.cables_required_attribute, False))


def link_states_shown(module_rvlab) -> bool:
    """The Networks tab tells the students the state of the links (``show_link_states``, true
    unless the lab says otherwise)."""
    return bool(getattr(module_rvlab, params.show_link_states_attribute, True))


def hints_ignored(module_rvlab) -> bool:
    """The lab ignores its hints (``no_hints``, false unless the lab says otherwise): its
    ``hint()`` texts are offered to no student and count for nothing in the grading."""
    return bool(getattr(module_rvlab, params.no_hints_attribute, False))


def lab_hint_penalties(module_rvlab):
    """What the hints of the lab cost on its grade elements (``hint_penalties``), as
    ``hint_penalties.parse()`` gives it, and what is wrong with the attribute: ``(penalties,
    fault)``.  No penalties (``None``) for a lab that sets none, that ignores its hints, or whose
    attribute cannot be read (*fault* then says why: ``sre check`` fails on it, and a command
    that grades tells it and counts the hints as free)."""
    value = getattr(module_rvlab, params.hint_penalties_attribute, None)
    if value is None:
        return None, None
    try:
        penalties = hint_penalties.parse(value)
    except hint_penalties.PenaltyError as e:
        return None, f"{params.hint_penalties_attribute} of the lab: {e}"
    if hints_ignored(module_rvlab) or hint_penalties.is_free(penalties):
        return None, None
    return penalties, None


def lab_hint_messages(module_rvlab):
    """The messages the lab wrote for the text shown beside the button of its hints
    (``hint_messages``), as ``hint_messages.parse()`` gives them, and what is wrong with the
    attribute: ``(messages, fault)``.  No messages (``None``) for a lab that sets none, that
    ignores its hints, whose messages are all empty, or whose attribute cannot be read (*fault*
    then says why: ``sre check`` fails on it, and a command that grades tells it; the sentences
    of ``sre`` are shown)."""
    value = getattr(module_rvlab, params.hint_messages_attribute, None)
    if value is None:
        return None, None
    try:
        messages = hint_messages.parse(value, getattr(module_rvlab, 'default_language', 'en'))
    except hint_messages.MessageError as e:
        return None, f"{params.hint_messages_attribute} of the lab: {e}"
    if hints_ignored(module_rvlab) or hint_messages.is_empty(messages):
        return None, None
    return messages, None


def lab_max_hint_level(module_rvlab):
    """The highest level of the hints of a question that the lab offers and counts
    (``max_hint_level``): ``(level, fault)``, the level being ``None`` for a lab that sets no
    cap.  A value that is no whole number, 0 or more, is no cap and *fault* says why
    (``sre check`` fails on it, and a command that grades tells it)."""
    value = getattr(module_rvlab, params.max_hint_level_attribute, None)
    if value is None:
        return None, None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None, (f"{params.max_hint_level_attribute} = {value!r} of the lab: a whole number, 0 or more, "
                      f"is expected")
    return value, None


def lab_hint_transfer_period(module_rvlab):
    """How far back a project of the lab takes the hints its student took in another project of
    the same lab, counted from its own start: ``(seconds, fault)``.  The attribute
    ``hint_transfer_period`` of the lab, else ``params.default_hint_transfer_period``;
    ``math.inf`` = whenever they were taken, 0 = none.  A value that cannot be read: the one of
    the site and *fault* says why (``sre check`` fails on it); when the one of the site cannot
    be read either, 0."""
    def of_the_site():
        try:
            return periods.parse_period(params.default_hint_transfer_period), None
        except ValueError:
            return 0.0, (f"default_hint_transfer_period = {params.default_hint_transfer_period!r} of the "
                         f"parameters: {periods.EXPECTED} is expected")
    value = getattr(module_rvlab, params.hint_transfer_period_attribute, None)
    if value is None:
        return of_the_site()
    try:
        return periods.parse_period(value), None
    except ValueError:
        return of_the_site()[0], (f"{params.hint_transfer_period_attribute} = {value!r} of the lab: "
                                  f"{periods.EXPECTED} is expected")


def set_hint_settings(grade, module_rvlab) -> None:
    """Give the grading object *grade* what the lab says of its hints, before its ``grade()``
    runs: whether it ignores them (``no_hints``), what they cost (``hint_penalties``) and whether
    a grade element takes the questions registered just before it
    (``hint_penalties_by_order``), the highest level it offers (``max_hint_level``), and the
    messages it wrote for the text beside their button (``hint_messages``).  Every command that
    grades calls it."""
    grade._no_hints = hints_ignored(module_rvlab)
    grade._max_hint_level, fault = lab_max_hint_level(module_rvlab)
    if fault is not None:
        log_error(f"{fault}; every level of the hints is offered")
    grade._hint_penalties, fault = lab_hint_penalties(module_rvlab)
    if fault is not None:
        log_error(f"{fault}; the hints are counted as free")
    grade._hint_penalties_by_order = bool(getattr(module_rvlab, params.hint_penalties_by_order_attribute, False))
    grade._hint_messages, fault = lab_hint_messages(module_rvlab)
    if fault is not None:
        log_error(f"{fault}; the usual text is shown beside the button of the hints")


def max_self_grades_in_exam(module_rvlab) -> int:
    """How many self-evaluations a student may run during an exam (``max_self_grades_in_exam``,
    0 unless the lab says otherwise, and 0 for a value that is no number of evaluations)."""
    return allowed_number(getattr(module_rvlab, params.max_self_grades_in_exam_attribute, 0))


def student_at_the_host() -> bool:
    """This command runs for a student at the host itself (the Qt GUI through ``sre-wrapper``):
    in user mode, not for the web agent (a browser user: `called_by_web_agent`), and not for one
    of the instructors of the host (``params.admin_uids`` / ``params.admin_gids``; a login the
    host does not know is no instructor).  The callers a lab that sets ``disable_local_run``
    is not started for; a privileged caller and the web agent's privileged calls are in neither
    case.  To be asked before the code of a lab runs."""
    if not in_user_mode() or called_by_web_agent():
        return False
    from .save_store import is_instructor   # (that module imports save_archive, which imports this one)
    username = SRE.username
    return not (isinstance(username, str) and username != '' and is_instructor(username))


def exam_mode_is_on():
    exam_path = Path(params.sre_pub_dir) / params.exam_json_name
    return exam_path.exists()


def exam_remaining_seconds(exam_data: dict, now: datetime | None = None) -> int | None:
    """Return remaining exam seconds from an exam.json-shaped dict, or None
    if inputs are missing or invalid. Reference time is `started_at` if
    present, else `start_after`. Result is clamped by `end_before` if set."""
    if not isinstance(exam_data, dict):
        return None
    try:
        duration = int(exam_data[params.exam_duration])
    except (KeyError, ValueError, TypeError):
        return None
    ref_str = exam_data.get(params.exam_started_at) or exam_data.get(params.exam_start_after)
    if ref_str is None:
        return None
    try:
        ref_time = datetime.fromisoformat(ref_str)
        if ref_time.tzinfo is not None:
            ref_time = ref_time.astimezone().replace(tzinfo=None)
    except (ValueError, TypeError):
        return None
    end_time = ref_time + timedelta(minutes=duration)
    if params.exam_end_before in exam_data:
        try:
            end_before = datetime.fromisoformat(exam_data[params.exam_end_before])
            if end_before.tzinfo is not None:
                end_before = end_before.astimezone().replace(tzinfo=None)
            if end_before < end_time:
                end_time = end_before
        except (ValueError, TypeError):
            pass
    if now is None:
        now = datetime.now()
    return max(0, int((end_time - now).total_seconds()))


def exam_is_running(exam_data: dict | None, now: datetime | None = None) -> bool:
    """Whether the exam of *exam_data* (the content of exam.json) has started and its time is not
    over: the times decide, as in the Qt GUI (``MainWindow._compute_exam_phase``, with its
    duration when the file has none)."""
    if not isinstance(exam_data, dict):
        return False
    now = now or datetime.now()
    started = epoch_of(exam_data.get(params.exam_started_at))
    if started is None or started > now.timestamp():
        return False
    remaining = exam_remaining_seconds({params.exam_duration: params.default_exam_duration, **exam_data}, now)
    return remaining is not None and remaining > 0


#: what `sre pre-start-exam` and `sre start-exam` answer a student before the time of the exam
EXAM_NOT_OPEN = "you're not allowed to run this command before the time of the exam"
#: and when the file of the exam does not tell that time
EXAM_TIME_UNREADABLE = "the time of the exam cannot be read"


def exam_start_refusal(exam_data, *, pre_start: bool, now: datetime | None = None) -> str:
    """Why a student may not run ``sre pre-start-exam`` (*pre_start*) or ``sre start-exam`` now
    for the exam of *exam_data* (the content of exam.json); ``''`` when they may.

    The rule is the one of the Qt GUI, which runs both commands by itself (``MainWindow``:
    ``_maybe_pre_start``, ``_maybe_start_exam``, ``_maybe_pre_start_for_labs_change``): a command
    the GUI launches is never refused, and a student who types it gets nothing the GUI would not
    give at that moment.  The labs of the exam start a minute before ``start_after``
    (``params.max_duration_between_exam_pre_start_and_start``), the exam starts at ``start_after``.

    * an exam that has started (``started_at``), or that names no ``start_after`` (it opens at
      once): nothing is refused;
    * ``pre-start-exam`` once a pre-start has run for this start (``pre_start_date``, removed by
      ``sre set-exam --start-after``): allowed, the GUI runs it again when the labs change, also
      after the web site moved the start; the projects of the exam are there already;
    * a ``start_after`` that cannot be read, a content that is no object: refused.

    The times are read as the GUI reads them: local without an offset, an offset obeyed."""
    if not isinstance(exam_data, dict):
        return EXAM_TIME_UNREADABLE
    if params.exam_started_at in exam_data or params.exam_start_after not in exam_data:
        return ''
    if pre_start and exam_data.get(params.exam_pre_start_date):
        return ''
    try:
        opens_at = datetime.fromisoformat(exam_data[params.exam_start_after])
        if opens_at.tzinfo is not None:
            opens_at = opens_at.astimezone().replace(tzinfo=None)
    except (ValueError, TypeError):
        return EXAM_TIME_UNREADABLE
    if pre_start:
        opens_at -= timedelta(seconds=params.max_duration_between_exam_pre_start_and_start)
    return EXAM_NOT_OPEN if (now or datetime.now()) < opens_at else ''


def user_not_allowed_before_the_exam(exam_data, *, pre_start: bool):
    """Ends the command of a student for which :func:`exam_start_refusal` has a reason.  A
    privileged caller is never refused: root starts the labs of an exam when it wants."""
    if in_user_mode():
        refusal = exam_start_refusal(exam_data, pre_start=pre_start)
        if refusal:
            error_quit(refusal)


#: what `sre end-exam` answers a student while the exam is not over
EXAM_NOT_OVER = "you're not allowed to run this command before the end of the exam"


def _exam_time(exam_data: dict, key: str) -> datetime | None:
    """The time *key* of exam.json as the Qt GUI reads it (``_parse_dt``: local without an
    offset, an offset obeyed); ``None`` when it is missing or cannot be read."""
    try:
        value = datetime.fromisoformat(exam_data[key])
        return value.astimezone().replace(tzinfo=None) if value.tzinfo is not None else value
    except (KeyError, ValueError, TypeError, OverflowError, OSError):
        return None


def exam_end_refusal(exam_data, now: datetime | None = None) -> str:
    """Why a student may not run ``sre end-exam`` now for the exam of *exam_data* (the content
    of exam.json); ``''`` when they may.

    The command records the end of the exam (``ended_at``) and runs the final evaluation.  The
    rule is the "ended" phase of the Qt GUI (``MainWindow._compute_exam_phase``), which runs the
    command by itself and never reads its result: a call of the GUI is never refused, and a
    student who types the command ends nothing the GUI would not end at that moment.

    * an exam that waits for its start (``start_after`` in the future, no ``started_at``): not
      over, whatever its other times say;
    * over once ``end_before`` has come, or the duration since ``started_at`` (the
      ``params.default_exam_duration`` minutes of the GUI when the file has none);
    * a time that cannot be read decides nothing; a content that is no object is refused."""
    if not isinstance(exam_data, dict):
        return EXAM_TIME_UNREADABLE
    now = now or datetime.now()
    start_after = _exam_time(exam_data, params.exam_start_after)
    if start_after is not None and now < start_after and params.exam_started_at not in exam_data:
        return EXAM_NOT_OVER
    end_before = _exam_time(exam_data, params.exam_end_before)
    if end_before is not None and now >= end_before:
        return ''
    started_at = _exam_time(exam_data, params.exam_started_at)
    if started_at is not None:
        try:
            duration = int(exam_data[params.exam_duration])
        except (KeyError, ValueError, TypeError, OverflowError):
            duration = params.default_exam_duration
        try:
            if now >= started_at + timedelta(minutes=duration):
                return ''
        except OverflowError:
            pass
    return EXAM_NOT_OVER


def user_not_allowed_before_the_end(exam_data):
    """Ends the ``sre end-exam`` of a student for which :func:`exam_end_refusal` has a reason.
    A privileged caller is never refused: root, and the web agent closing the exam of a machine,
    end an exam when they want."""
    if in_user_mode():
        refusal = exam_end_refusal(exam_data)
        if refusal:
            error_quit(refusal)


def should_record_sessions(module_rvlab):
    """Return whether sessions should be recorded.
    In exam mode, uses exam.json's record_sessions field exclusively.
    Outside exam mode, falls back to the srelab module attribute."""
    exam_path = Path(params.sre_pub_dir) / params.exam_json_name
    if exam_path.exists():
        try:
            import json
            data = json.loads(exam_path.read_text())
            return bool(data.get(params.exam_record_sessions, False))
        except Exception:
            return False
    return getattr(module_rvlab, 'record_sessions', False)


NOT_IN_EXAM_MODE = "you're not allowed to run this command in exam mode"


def user_not_allowed_in_exam_mode():
    if hasattr(SRE.args, "user") and SRE.args.user:
        if exam_mode_is_on():
            error_quit(NOT_IN_EXAM_MODE)


#: what the commands answer for a project of an engine the host gave up (nothing names the engine)
PROJECT_OF_ANOTHER_TIME = "this project was started before this host changed the way it runs the labs: " \
                          "it can only be closed"


def project_of_an_engine_given_up(running_lab_name: str) -> bool:
    """On a host that gives root up before the code of a lab (its engines need none): whether
    *running_lab_name* is a project left by an engine that needs root, from before the host
    changed its engines.  Such a project is only stopped (`sre stop`, `stop-all`, `wipe`, which
    import no lab): its machines are root's, and every other command would need root while the
    code of its lab runs.  What the project records is only read to refuse: the account that
    writes that record gains nothing by changing it."""
    from .engine import ENGINES_THAT_NEED_ROOT, EngineError, engine_name_of_project
    from .utils_privileges import root_only_at_entry

    if not root_only_at_entry():
        return False
    try:
        return engine_name_of_project(running_lab_name) in ENGINES_THAT_NEED_ROOT
    except EngineError:
        return False


def refuse_project_of_an_engine_given_up(running_lab_name: str):
    if project_of_an_engine_given_up(running_lab_name):
        error_quit(PROJECT_OF_ANOTHER_TIME)


#
# The module of the lab a thread works on
#
# Every lab is imported under one name (``srelab``), so ``sys.modules`` has one entry for the
# whole process, while the commands that evaluate several projects (``eval-all``, ``eval-exam``,
# ``end-exam``) import one module per project, each in a thread of its own: the entry is the
# module of whichever thread imported last, which may be the lab of another project, or the
# same lab with the parameters of another project.  The module a thread imported is kept for it.
_lab_of_thread = threading.local()
_imported_by: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()   # {lab module: the thread that imported it}


def _lab_module_imported(module):
    """*module* is the lab this thread just imported (`set_lab_dir_and_import_module`)."""
    _lab_of_thread.module = module
    try:
        _imported_by[module] = threading.current_thread()
    except TypeError:       # (what cannot be referenced weakly is no module)
        pass


def lab_module():
    """The module of the lab this thread works on, ``None`` when no lab is loaded: the entry
    ``srelab`` of ``sys.modules``, but, in a thread that is not the main one, the lab this
    thread imported when the entry is a lab **another thread** imported since.  The main
    thread, and an entry anything else put there (`lab_module_as_srelab`, a test), read the
    entry as they always did."""
    entry = sys.modules.get(params.srelab_py_name.removesuffix(".py"))
    if entry is None or threading.current_thread() is threading.main_thread():
        return entry
    mine = getattr(_lab_of_thread, 'module', None)
    if mine is None or entry is mine:
        return entry
    try:
        importer = _imported_by.get(entry)
    except TypeError:
        importer = None
    if importer is not None and importer is not threading.current_thread():
        return mine
    return entry


#
# return module, lab_name, running_lab_name, current_srelab_file
#
def set_lab_dir_and_import_module(start_projet=False, lab_cli_arg=None, path=None, running_lab_name=None,
                                  lab_settings=True, for_a_student_at_the_host=False):
    """*for_a_student_at_the_host* (a new project named by *lab_cli_arg*): the project is asked
    by a student at the host itself (`student_at_the_host`), who starts the labs of their list
    alone (``sre list``): a hidden lab (a component of its name holding one of
    ``params.exam_only_affix``) is for them a lab that does not exist, told by the same line,
    so that a name cannot be tested.  Everybody else names any lab of the lab directory."""
    if start_projet:
        if (lab_cli_arg is None and path is None) or (lab_cli_arg is not None and path is not None) or (
                running_lab_name is not None):
            error_quit("Inernal error: either lab or path should be specified, running_lab_name should not")
        if path is not None:
            if os.path.isdir(path):
                current_srelab_file = f"{os.path.abspath(path)}/{params.srelab_py_name}"
            else:
                current_srelab_file = os.path.abspath(path)
                if not current_srelab_file.endswith('.py'):
                    error_quit(f"'{current_srelab_file}' don't end with .py")
            lab_name = params.get_lab_name_from_cli_arg(path, is_path=True)
            if not os.path.isfile(current_srelab_file):
                error_quit(f"the file '{current_srelab_file}' does not exist")
        else:
            # we use lab_name: a lab of the list of the caller, the hidden labs being in the
            # list of everybody but a student at the host
            lab_list = get_lab_list(include_exam_only_labs=not for_a_student_at_the_host)
            if lab_cli_arg not in lab_list:
                error_quit(f"lab '{lab_cli_arg}' does not exist")
            lab_name = params.get_lab_name_from_cli_arg(lab_cli_arg, is_path=False)
            if os.path.isdir(f'{params.lab_dir}/{lab_cli_arg}'):
                current_srelab_file = f'{params.lab_dir}/{lab_cli_arg}/{params.srelab_py_name}'
            else:
                current_srelab_file = f'{params.lab_dir}/{lab_cli_arg}'
    else:
        if lab_cli_arg is not None or path is not None:
            error_quit("Internal error: lab_name or path should not be specified")
        if running_lab_name is None:
            if not hasattr(SRE.args, 'running_lab'):
                error_quit(f"running_lab parameter missing")
            running_lab_name = SRE.args.running_lab
        lab_name = params.get_lab_name_from_running_lab_name(running_lab_name)
        current_srelab_file = Path(params.srelab_link_filename(running_lab_name)).resolve()
        refuse_project_of_an_engine_given_up(running_lab_name)

    if not os.path.isfile(current_srelab_file):
        error_quit(f"The project does not exist")
    if not any(Path(d) in Path(current_srelab_file).parents for d in params.authorized_src_dir):
        error_quit(f"'{current_srelab_file}' not allowed")

    # On a host whose engines need no root, root is given up for good here: before the file of
    # the lab is imported, and before lib/, which that file imports from, is on the path.
    from .utils_privileges import before_lab_code    # (that module imports lib_sre, which imports this one)
    before_lab_code()

    module = None
    try:
        lib_path = Path(params.lib_dir).resolve()
        sys.path.insert(0, str(lib_path))
        importlib.invalidate_caches()

        spec = importlib.util.spec_from_file_location(params.srelab_py_name.removesuffix(".py"), current_srelab_file)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        _lab_module_imported(module)
        # the mode of the project is only known once its NetScheme exists: instructor() texts
        # built while the lab module is imported are always dropped
        set_instructor_context(False)
        spec.loader.exec_module(module)
    except ImportError as e:
        missing = getattr(e, "name", None)
        lib_listing = sorted(os.listdir(params.lib_dir))[:20] if os.path.isdir(params.lib_dir) else None
        target_in_lib = None
        if missing:
            cand = os.path.join(params.lib_dir, f"{missing}.py")
            if os.path.exists(cand):
                target_in_lib = (
                    f"{cand} exists "
                    f"(readable: {os.access(cand, os.R_OK)}, "
                    f"size: {os.path.getsize(cand)})"
                )
        error_quit(
            f"failed to import '{current_srelab_file}': {e}\n"
            f"       missing module = {missing!r}\n"
            f"       params.lib_dir = {params.lib_dir!r} (exists: {os.path.isdir(params.lib_dir)})\n"
            f"       lib listing    = {lib_listing}\n"
            f"       {missing}.py in lib = {target_in_lib}\n"
            f"       process uid/gid = {os.getuid()}/{os.getgid()} (effective {os.geteuid()}/{os.getegid()})\n"
            f"       sys.path       = {sys.path}"
        )
    # what the titles.json of the directory of the lab overwrites in its file, before anything
    # reads the module (not for `sre stop`, which reads none of these attributes: a faulty
    # entry of that file must not keep a project from being closed)
    if lab_settings:
        apply_lab_attributes(module, lab_name)
        # and, over them, what the script of the lab adjusted when this project started
        if running_lab_name is not None:
            apply_project_adjustments(module, running_lab_name)
    return module, lab_name, running_lab_name, current_srelab_file


def generate_default_data(module, flavor=None):
    """The ``Data`` of the lab *module* as ``sre start`` generates it without a flavor: the
    class prepared (``compute_pre_generate(None)``), an instance generated, and the default
    ``Flavor()`` of the lab given to it when it has a ``Flavor`` and ``generate()`` set none.

    With *flavor* (the one the ``titles.json`` of its directory gives the lab: `lab_flavor`),
    the ``Data`` of a start with that flavor: given to ``compute_pre_generate()`` and to a
    ``generate()`` that takes one, and to the instance when ``generate()`` set none."""
    takes_flavor = flavor is not None and 'flavor' in inspect.signature(module.Data.generate).parameters
    module.Data.compute_pre_generate(flavor if takes_flavor else None)
    data = module.Data.generate(flavor=flavor) if takes_flavor else module.Data.generate()
    data.compute_post_generate()
    if data.flavor is None:
        flavor_cls = getattr(module, 'Flavor', None)
        if flavor is not None:
            object.__setattr__(data, 'flavor', flavor)
        elif flavor_cls is not None:
            object.__setattr__(data, 'flavor', flavor_cls())
    return data


def offline_net_scheme(module, data, lab_name: str):
    """The ``NetScheme`` of the lab *module* for *data*, built without Docker under the name of
    a project that does not exist (what ``sre check`` and ``sre make-titles`` look at)."""
    running_lab_name = params.get_running_lab_name(lab_name=lab_name, instance_start_date=datetime(2000, 1, 1),
                                                   username="check")
    return module.NetScheme(data=data, running_lab_name=running_lab_name)


@contextlib.contextmanager
def lab_module_as_srelab(module):
    """*module* registered under the name of a lab module (``srelab``) for the time of the block,
    whatever name it was imported under: the core library reads the options of the lab being
    built there (``default_image``, ``ipv6``).  The entry that was there comes back at the end."""
    name = params.srelab_py_name.removesuffix(".py")
    absent = object()
    previous = sys.modules.get(name, absent)
    sys.modules[name] = module
    try:
        yield module
    finally:
        if previous is absent:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous


def normalized_weight(value):
    """*value* as a weight (of a machine, of a lab): a finite number, 0 or more, that is not a
    bool — an int when it is whole, else rounded to ``params.lab_weight_decimals`` — or ``None``
    for anything else."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    rounded = round(float(value), params.lab_weight_decimals)
    return int(rounded) if rounded == int(rounded) else rounded


def declared_lab_weight(module):
    """The weight the lab *module* sets itself (its attribute ``params.lab_weight_attribute``),
    normalised; ``None`` when it sets none.  ``ValueError`` when the value is not a weight."""
    if not hasattr(module, params.lab_weight_attribute):
        return None
    value = getattr(module, params.lab_weight_attribute)
    weight = normalized_weight(value)
    if weight is None:
        raise ValueError(f"{params.lab_weight_attribute} = {value!r}: a number, 0 or more, is expected")
    return weight


_language_code_re = re.compile(params.language_code_pattern)


def is_language_code(value) -> bool:
    """*value* is a language code as a ``titles.json`` stores them (``params.language_code_pattern``)."""
    return isinstance(value, str) and _language_code_re.fullmatch(value) is not None


def lab_languages(module, informations=None) -> list:
    """The languages the lab *module* exists in, as codes: its own language first (its
    ``default_language``, ``'en'`` when it sets none), then, by code, every other language it
    has a text in: the languages of its ``_TRANSLATIONS`` that hold a translation (``None``
    marks a string not translated yet), those of its ``title`` (translations given inline to
    ``tr()``) and those of *informations*, the text of its ``NetScheme`` when the caller could
    build it.  What the Language menu of a running project of the lab offers
    (``common.info_languages``), read from the lab itself.  A language whose name is no code is
    left out."""
    default_language = getattr(module, 'default_language', 'en')
    found = set()
    translations = getattr(module, '_TRANSLATIONS', None)
    if isinstance(translations, dict):
        for language, strings in translations.items():
            if isinstance(strings, dict) and any(isinstance(text, str) and text for text in strings.values()):
                found.add(language)
    for text in (getattr(module, 'title', None), informations):
        if isinstance(text, (str, dict)) and text:
            found.update(language for language, value in TranslatedText.from_value(text, default_language).items()
                         if value)
    others = sorted(language for language in found if language != default_language and is_language_code(language))
    return ([default_language] if is_language_code(default_language) else []) + others


def _is_exam_only(name):
    return any(affix in name for affix in params.exam_only_affix)


# The most directories one walk of a lab tree enters, its symbolic links followed.  A directory
# is walked under each name that leads to it, so directories that link to each other multiply
# the names: eight of them, each holding a link to the seven others, are 109 600 paths.  A tree
# of courses has a few hundred directories: beyond this count the walk ends with a message
# instead of running for minutes.
MAX_LAB_DIRECTORIES = 100_000


def _walk_lab_dirs(lab_dir_abs, *, include_exam_only_labs):
    """Yield ``(dirpath, subdirs, labs)`` for every directory under *lab_dir_abs* that is not a
    lab itself, top-down: *subdirs* the names of the sub-directories walked next (the exam-only
    ones left out unless *include_exam_only_labs*), *labs* the local names of its labs,
    ``"<name>.py"`` for a file lab, ``"<dirname>"`` for a directory holding ``srelab.py`` (not
    walked). The order of the names is the one of the file system: the callers sort.

    Symbolic links to directories are followed (the Debian package links the labs it ships into
    the lab directory, a course links the directories it uses), and a directory is walked under
    **each name that leads to it**: a hidden directory with a link that is not hidden beside it
    is under both names in the full list and under the link's in the list of a student, whatever
    the order of the file system.  The one link not followed leads back to the directory it is
    in or to one above it on the path being walked: a loop.  More than ``MAX_LAB_DIRECTORIES``
    directories walked end the command."""
    # the real paths of the directories from the top down to each directory still to walk
    above_of = {lab_dir_abs: (os.path.realpath(lab_dir_abs),)}
    # the real path of each sub-directory met, by its place under the real path of its parent:
    # a directory walked under many names is resolved once, not once per name
    real_of = {}
    walked = 0
    for dirpath, dirnames, filenames in os.walk(lab_dir_abs, followlinks=True):
        walked += 1
        if walked > MAX_LAB_DIRECTORIES:
            error_quit(f"'{lab_dir_abs}' has more than {MAX_LAB_DIRECTORIES} directories once its symbolic "
                       f"links are followed: look for directories that link to each other")
        above = above_of.pop(dirpath)
        if not include_exam_only_labs:
            dirnames[:] = [d for d in dirnames if not _is_exam_only(d)]
        kept, labs = [], []
        for d in dirnames:
            place = os.path.join(above[-1], d)
            real = real_of.get(place)
            if real is None:
                real = real_of[place] = os.path.realpath(place)
            if real in above:
                continue                # a link back to this directory or to one above it
            if os.path.isfile(os.path.join(dirpath, d, params.srelab_py_name)):
                labs.append(d)          # a directory lab: itself an entry, nothing below it
            else:
                kept.append(d)
                above_of[os.path.join(dirpath, d)] = above + (real,)
        dirnames[:] = kept
        for fname in filenames:
            if fname.endswith('.py') and fname != params.srelab_py_name:
                if include_exam_only_labs or not _is_exam_only(fname):
                    labs.append(fname)
        yield dirpath, list(kept), labs


def _lab_tree(lab_dir_abs, *, include_exam_only_labs):
    """The directories of the lab tree under *lab_dir_abs*: ``{dirpath: (subdirs, labs)}`` for
    those of ``_walk_lab_dirs`` a lab lies below (*lab_dir_abs* itself when it has one), *subdirs*
    the names of the sub-directories among them, *labs* the local names of the labs.  They are
    the directories ``sre list --with-titles`` lists and ``sre make-titles --directories`` names
    in the ``titles.json`` of their parent; a directory without any lab below is in neither."""
    walked = {dirpath: (subdirs, labs) for dirpath, subdirs, labs in
              _walk_lab_dirs(lab_dir_abs, include_exam_only_labs=include_exam_only_labs)}
    tree = {}

    def keep(dirpath):
        subdirs, labs = walked.get(dirpath, ([], []))
        kept = [d for d in subdirs if keep(os.path.join(dirpath, d))]
        if not kept and not labs:
            return False
        tree[dirpath] = (kept, labs)
        return True

    keep(lab_dir_abs)
    return tree


def _iter_labs(lab_dir, *, include_exam_only_labs, recursive=True):
    """Yield ``(parent_dir_abs, lab_local_name)`` pairs for every lab under *lab_dir*.

    ``lab_local_name`` is the basename used as the key in that directory's
    ``titles.json``: ``"<name>.py"`` for a file lab, ``"<dirname>"`` for a
    directory lab containing ``srelab.py``. When *recursive* is False, only
    the immediate contents of *lab_dir* are scanned.
    """
    lab_dir_abs = os.path.abspath(lab_dir)

    if recursive:
        for dirpath, _subdirs, labs in _walk_lab_dirs(lab_dir_abs,
                                                      include_exam_only_labs=include_exam_only_labs):
            for name in labs:
                yield dirpath, name
        return

    try:
        entries = sorted(os.listdir(lab_dir_abs))
    except OSError:
        return
    for name in entries:
        if not include_exam_only_labs and _is_exam_only(name):
            continue
        full_path = os.path.join(lab_dir_abs, name)
        if os.path.isdir(full_path):
            if os.path.isfile(os.path.join(full_path, params.srelab_py_name)):
                yield lab_dir_abs, name
        elif name.endswith('.py') and name != params.srelab_py_name:
            yield lab_dir_abs, name


def get_lab_list(include_exam_only_labs=False):
    lab_dir_abs = os.path.abspath(params.lab_dir)
    result = []
    for parent_dir_abs, lab_local_name in _iter_labs(
        params.lab_dir, include_exam_only_labs=include_exam_only_labs
    ):
        full_path = os.path.join(parent_dir_abs, lab_local_name)
        result.append(os.path.relpath(full_path, lab_dir_abs))
    return sorted(result)


def canonical_lab_name(lab_name: str) -> str:
    """The lab a lab name really designates, in the same ``@`` form (``sre@dns1.py``): the path
    of *lab_name* (relative to ``params.lab_dir`` unless absolute, a ``-p`` project) with its
    symbolic links resolved, given back relative to the lab directory, a lab of the shipped
    tree as ``sre@...`` whatever the layout (``params.shipped_lab_link_name``: the fhs layout
    links ``lab/sre`` to ``shipped_lab_dir``), or absolute when it lies elsewhere.  Two names
    leading to one file (a course directory linking the shipped labs, a lab moved and linked
    from its old place) give one canonical name, which the web front-end groups the evaluations
    of a lab by.  A name whose path does not exist, or names no lab (empty, the lab directory
    itself), comes back unchanged."""
    if not lab_name:
        return lab_name
    path = lab_name.replace('@', '/')
    if not os.path.isabs(path):
        path = os.path.join(params.lab_dir, path)
    try:
        real = os.path.realpath(path)
        if not os.path.exists(real):
            return lab_name
        labs_dir = os.path.realpath(params.lab_dir)
        shipped_dir = os.path.realpath(params.shipped_lab_dir)
    except (OSError, ValueError):
        return lab_name
    real_path = Path(real)
    if shipped_dir != labs_dir and real_path.is_relative_to(shipped_dir):
        relative = f"{params.shipped_lab_link_name}/{real_path.relative_to(shipped_dir)}"
    elif real_path.is_relative_to(labs_dir):
        relative = str(real_path.relative_to(labs_dir))
    else:
        relative = real
    if relative in ('', '.'):
        return lab_name
    return relative.replace('/', '@')


_titles_cache: dict = {}


def load_titles(parent_dir_abs: str) -> dict:
    """Read ``parent_dir_abs/titles.json``. Returns ``{}`` on any error.

    Cached for as long as the file is the one that was read (its inode, time and size): every
    command that imports a lab reads it (`lab_attributes`), a listing afterwards in the same
    process too, and a file written meanwhile is read again."""
    path = os.path.join(parent_dir_abs, params.titles_file_name)
    try:
        status = os.stat(path)
        signature = (status.st_ino, status.st_mtime_ns, status.st_size)
    except OSError:
        signature = None
    cached = _titles_cache.get(parent_dir_abs)
    if cached is not None and cached[0] == signature:
        return cached[1]
    data = {}
    if signature is not None:
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if not isinstance(data, dict):
                data = {}
        except (OSError, json.JSONDecodeError):
            data = {}
    _titles_cache[parent_dir_abs] = (signature, data)
    return data


#: what a student is told of a lab whose entries in the titles.json of its directory are faulty
BAD_LAB_SETTINGS = "this lab cannot be used: the settings its directory gives it are not valid"


def _quit_on_lab_settings(directory: str, error):
    """End the command on a faulty entry of the ``titles.json`` of *directory*: a privileged
    caller reads which file and what is wrong in it, a student that the lab cannot be used."""
    if in_user_mode():
        error_quit(BAD_LAB_SETTINGS)
    error_quit(f"{os.path.join(directory, params.titles_file_name)}: {error}")


def lab_entry(lab_name: str) -> tuple:
    """``(titles, local name, directory)`` of the lab *lab_name* (the lab of a running lab
    name: ``sre@dhcp.py``, or an absolute path with ``@``): the ``titles.json`` of the
    directory it is named in (`load_titles`: ``{}`` without a readable one), and its name
    there (``titles_settings.entry_of``)."""
    directory, local_name = titles_settings.entry_of(lab_name, params.lab_dir)
    return load_titles(directory), local_name, directory


def lab_attributes(lab_name: str) -> dict:
    """The attributes the ``titles.json`` of its directory overwrites for the lab *lab_name*
    (its ``params.titles_attributes_key`` option: ``"*"`` then the lab's own table), ``{}``
    when it sets none.  A faulty entry ends the command (`_quit_on_lab_settings`)."""
    titles, local_name, directory = lab_entry(lab_name)
    try:
        # (a script named there is relative to that directory)
        return adjust_parameters.anchored(titles_settings.attributes_of(titles, local_name), directory)
    except titles_settings.SettingsError as e:
        _quit_on_lab_settings(directory, e)


#: {lab module: what the titles.json of its directory overwrites in it, as that file gives it}
_overwritten_by_titles: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()


def apply_lab_attributes(module, lab_name: str) -> dict:
    """Set on the lab *module*, just imported, the attributes the ``titles.json`` of the
    directory of *lab_name* overwrites (`lab_attributes`): every command that imports a lab
    does, so the lab behaves as if its file said so.  ``{attribute: (value of before, value)}``.

    What the file gives is remembered for the module (`overwritten_by_titles`): the sources of
    the lab tell it."""
    changes = titles_settings.apply(module, lab_attributes(lab_name))
    try:
        # as the file gives them: the script it names is not made absolute here, so that the
        # same file tells the same wherever the labs are installed
        titles, local_name, _ = lab_entry(lab_name)
        remember_overwritten_by_titles(module, titles_settings.attributes_of(titles, local_name))
    except (titles_settings.SettingsError, AttributeError, TypeError):
        # a file written between the two readings; a name that is no text, given by a caller
        # that only wants the attributes set
        pass
    return changes


def remember_overwritten_by_titles(module, attributes: dict) -> None:
    """Remember for the lab *module* what the ``titles.json`` of its directory overwrites in it,
    *attributes* as that file gives them (``titles_settings.attributes_of``): for whoever
    applies them to a module itself (``sre check``)."""
    try:
        _overwritten_by_titles[module] = dict(attributes)
    except TypeError:
        pass    # an object that is no module (it cannot be a key of the table)


def overwritten_by_titles(module) -> dict:
    """What the ``titles.json`` of its directory overwrites in the lab *module*, as that file
    gives it (`apply_lab_attributes`); ``{}`` when it overwrites nothing, and for a module no
    command applied a ``titles.json`` to."""
    try:
        return dict(_overwritten_by_titles.get(module) or {})
    except TypeError:
        return {}


def lab_version(module_rvlab):
    """The version the author of the lab gives it (``lab_version``): ``(text, fault)``, the
    text being ``None`` for a lab that says none.  A whole number is told as its digits.  A
    value that is neither a whole number nor a short text on one line is no version and
    *fault* says why (``sre check`` fails on it)."""
    value = getattr(module_rvlab, params.lab_version_attribute, None)
    if value is None:
        return None, None
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value), None
    if isinstance(value, str) and value and value == value.strip() and value.isprintable() \
            and len(value) <= params.lab_version_max_length:
        return value, None
    return None, (f"{params.lab_version_attribute} = {value!r} of the lab: a whole number, or a text of one "
                  f"line and {params.lab_version_max_length} characters at most, is expected")


def sources_of_lab(module) -> dict | None:
    """The sources of the lab *module* (``source_ids.sources_of``): the file it was imported
    from and the files of the library directory that file uses, each named by the id git gives
    its content, with the version the lab says and what the ``titles.json`` of its directory
    overwrites.  ``None`` when they cannot be told (no module, a file that cannot be read):
    no command stops for it.

    To be called with the rights the lab was imported with: the files it reads are those an
    import of the lab reads."""
    lab_file = getattr(module, '__file__', None)
    if not isinstance(lab_file, (str, os.PathLike)):
        return None
    try:
        return source_ids.sources_of(lab_file, params.lib_dir, lab_dir=params.lab_dir,
                                     version=lab_version(module)[0],
                                     attributes=overwritten_by_titles(module))
    except (OSError, ValueError, TypeError):
        return None


def lab_flavor(module, lab_name: str):
    """``(flavor, preset name)`` the ``titles.json`` of its directory gives the lab *module*
    named *lab_name* (its ``params.titles_flavors_key`` option), the name being ``None`` for a
    table of field values; ``None`` when the file names no flavor for it.  A faulty entry, or
    one the ``Flavor`` of the lab does not take, ends the command (`_quit_on_lab_settings`)."""
    titles, local_name, directory = lab_entry(lab_name)
    try:
        value = titles_settings.flavor_of(titles, local_name)
    except titles_settings.SettingsError as e:
        _quit_on_lab_settings(directory, e)
    if value is None:
        return None
    try:
        return titles_settings.build_flavor(getattr(module, 'Flavor', None), value)
    except titles_settings.SettingsError as e:
        _quit_on_lab_settings(directory, f'"{params.titles_flavors_key}", {local_name}: {e}')


#
# The parameters the script of a lab adjusts when a project starts (adjust_parameters.py)
#

#: what a student is told of a lab whose script cannot be used, or whose answer cannot
BAD_ADJUSTMENT = "this lab cannot be used: the script that adjusts its parameters failed"
#: ... and of a project whose kept parameters cannot be read
BAD_PROJECT_ADJUSTMENT = "this project cannot be used: the parameters adjusted at its start are not valid"


def _quit_on_adjustment(error, to_a_student: str = BAD_ADJUSTMENT):
    """End the command on a fault of the script of a lab: a privileged caller reads which
    script and what is wrong, a student that the lab cannot be used."""
    if in_user_mode():
        error_quit(to_a_student)
    error_quit(f"{params.adjust_parameters_attribute}: {error}")


class Adjustment:
    """What the script of a lab answered for a project that starts: the *attributes* it sets,
    the flavor it gives as the script wrote it (*flavor_value*) and built for the lab
    (*flavor*: ``(flavor, preset name)``), ``None`` and ``None`` for none, and the *script*."""

    def __init__(self, attributes: dict, flavor_value, flavor, script: str):
        self.attributes = attributes
        self.flavor_value = flavor_value
        self.flavor = flavor
        self.script = script

    def record(self, with_flavor: bool = True) -> dict | None:
        """What the project keeps (``adjust_parameters.record``): its attributes, and the
        flavor when the project started with it (*with_flavor*); ``None`` for nothing."""
        return adjust_parameters.record(self.attributes, self.flavor_value if with_flavor else None, self.script)


def adjustment_context(module, lab_name: str, current_srelab_file, *, user: str | None = None,
                       privileged: bool | None = None, debug_project: bool = False,
                       instructor_mode: bool = False, restore: bool = False) -> adjust_parameters.Context:
    """What the script of the lab *module* is told of a project that starts now: who it is for
    (*user*: the caller by default), where and how, and the parameters as the lab file and the
    ``titles.json`` of its directory leave them."""
    titles, local_name, directory = lab_entry(lab_name)
    try:
        flavor = titles_settings.flavor_of(titles, local_name)
    except titles_settings.SettingsError as e:
        _quit_on_lab_settings(directory, e)
    by_sudo = access.launched_by_sudo(os.environ, params.sre_exe)
    # The project of an exam of the web site is started by a privileged call the agent makes
    # for the student: the script is told what it is told of an exam of the host, where the
    # student's own command starts the project.
    for_an_exam = started_for_an_exam(os.environ, by_sudo=by_sudo)
    return adjust_parameters.Context(
        user=(SRE.username or '') if user is None else user,
        lab=lab_name.replace('@', '/'),
        lab_file=os.path.realpath(current_srelab_file),
        origin=project_origin(os.environ, by_sudo=by_sudo),
        hostname=socket.gethostname(),
        privileged=(not in_user_mode() and not for_an_exam) if privileged is None else privileged,
        debug_project=debug_project,
        instructor_mode=instructor_mode,
        exam=exam_mode_is_on() or for_an_exam,
        restore=restore,
        now=datetime.now(),
        attributes=adjust_parameters.current_attributes(module),
        flavor=flavor,
        module=module)


def lab_script(module, current_srelab_file) -> tuple | None:
    """``(script, function)`` of the lab *module*: the script it names, links resolved, and the
    function of it, loaded (the file is executed: to be called where the code of a lab may
    run); ``None`` for a lab that names no script.  An ``adjust_parameters.AdjustError`` for a
    script that cannot be used."""
    script = adjust_parameters.script_of(module, current_srelab_file)
    if script is None:
        return None
    return script, adjust_parameters.load(script)


def ask_lab_script(loaded: tuple, module, lab_name: str, current_srelab_file, **told) -> Adjustment:
    """What the script *loaded* (`lab_script`) answers for a project of the lab *module* that
    starts (*told*: the keywords of `adjustment_context`), checked.  Nothing is set on the
    module.  An ``adjust_parameters.AdjustError`` for any fault."""
    script, function = loaded
    context = adjustment_context(module, lab_name, current_srelab_file, **told)
    answer = adjust_parameters.ask(function, context, script)
    attributes, flavor_value, flavor = adjust_parameters.checked(answer, getattr(module, 'Flavor', None), script)
    return Adjustment(attributes, flavor_value, flavor, script)


def lab_adjustment(module, lab_name: str, current_srelab_file, **told) -> Adjustment | None:
    """What the script of the lab *module* answers for a project that starts (*told*: the
    keywords of `adjustment_context`), checked; ``None`` for a lab that names no script.  Nothing
    is set on the module.  An ``adjust_parameters.AdjustError`` for any fault."""
    loaded = lab_script(module, current_srelab_file)
    if loaded is None:
        return None
    return ask_lab_script(loaded, module, lab_name, current_srelab_file, **told)


def adjust_new_project(module, lab_name: str, current_srelab_file, **told) -> Adjustment | None:
    """Run the script of the lab *module*, just imported for a project that starts, and set on
    the module the attributes it answers, over what the lab file and the ``titles.json`` of its
    directory say: to be called before anything reads the module.  The answer (`Adjustment`),
    whose record the caller writes in the new project and whose flavor it may start with;
    ``None`` for a lab without script.  Any fault ends the command (`_quit_on_adjustment`):
    no project starts with parameters nobody chose."""
    try:
        adjustment = lab_adjustment(module, lab_name, current_srelab_file, **told)
    except adjust_parameters.AdjustError as e:
        _quit_on_adjustment(e)
    if adjustment is not None:
        titles_settings.apply(module, adjustment.attributes)
    return adjustment


def apply_project_adjustments(module, running_lab_name: str) -> dict:
    """Set on the lab *module*, just imported for a command of the running project
    *running_lab_name*, the attributes the script of the lab adjusted when that project started
    (its ``params.adjusted_parameters_name`` file), over what the lab file and the
    ``titles.json`` say now.  ``{attribute: (value of before, value)}``, ``{}`` for a project
    without the file.  A file that cannot be used ends the command."""
    path = params.adjusted_parameters_filename(running_lab_name)
    try:
        kept = adjust_parameters.read(path)
    except adjust_parameters.AdjustError as e:
        _quit_on_adjustment(e, BAD_PROJECT_ADJUSTMENT)
    return adjust_parameters.apply(module, kept)


def lab_settings_mtime(lab_name: str) -> float:
    """When what the directory of the lab *lab_name* gives it last changed: the time of its
    ``titles.json``, or of the directory itself when it has none (a file that was removed took
    its settings with it); 0 when neither can be asked.  For who wonders whether the
    ``info.json`` of a running project is older than the settings of its lab."""
    directory, _ = titles_settings.entry_of(lab_name, params.lab_dir)
    for path in (os.path.join(directory, params.titles_file_name), directory):
        try:
            return os.path.getmtime(path)
        except OSError:
            continue
    return 0.0


def _title_of(titles: dict, local_name: str):
    """The title an entry of a ``titles.json`` dict gives to *local_name*: a dict or a string,
    else ``None``."""
    title = titles.get(local_name)
    return title if isinstance(title, (dict, str)) else None


def _sort_mode(titles: dict, inherited: str) -> str:
    """The sort mode a ``titles.json`` dict sets (``params.titles_sort_key``), else *inherited*
    (the nearest ancestor's, ``params.titles_sort_name`` at the root); an unknown value is
    ignored (``sre make-titles`` warns about it)."""
    mode = titles.get(params.titles_sort_key)
    return mode if isinstance(mode, str) and mode in params.titles_sort_modes else inherited


def is_subtitle_key(key) -> bool:
    """*key* of a ``titles.json`` is a subtitle of the manual order
    (``params.titles_subtitle_prefix``: ``"@subtitle"``, ``"@subtitle routing"``…)."""
    return isinstance(key, str) and key.startswith(params.titles_subtitle_prefix)


def subtitle_of(key, value):
    """The text of the subtitle the entry *key*: *value* of a ``titles.json`` sets: a string, or
    a ``{lang: text}`` dict like a title (its texts only: what is no text is left out); ``None``
    when *key* is no subtitle key, or when its value holds no text (such a key is ignored: it
    starts no group)."""
    if not is_subtitle_key(key):
        return None
    if isinstance(value, str):
        return value if value.strip() else None
    if isinstance(value, dict):
        texts = {lang: text for lang, text in value.items()
                 if isinstance(lang, str) and isinstance(text, str) and text.strip()}
        return texts or None
    return None


def _ordered_groups(subdirs: list, labs: list, mode: str, titles: dict) -> list:
    """The sub-directories and the labs of one directory in the order of *mode*, group by
    group: ``[(subtitle, subdirs, labs), ...]``, *subtitle* being the text heading the group
    (``subtitle_of``) or ``None``.

    ``name`` and ``title`` = one group without subtitle, by name (the consumers of ``title``
    sort by label themselves, in the user's language).  ``manual`` = the entries of
    ``titles.json`` in their order, cut into groups at each of its subtitle keys (the entries
    written before the first one form a group without subtitle); in each group the
    sub-directories then the labs, those of the directory only; the names the file does not
    list come last, by name, in the last group.  A file without subtitle gives one group: the
    listed sub-directories then the others by name, and the labs the same way."""
    if mode != params.titles_sort_manual:
        return [(None, sorted(subdirs), sorted(labs))]
    groups = [(None, [])]
    for key, value in titles.items():
        subtitle = subtitle_of(key, value)
        if subtitle is not None:
            groups.append((subtitle, []))
        elif not key.startswith(params.titles_reserved_prefix):
            groups[-1][1].append(key)
    subdir_names, lab_names = set(subdirs), set(labs)
    result = [(subtitle, [key for key in keys if key in subdir_names], [key for key in keys if key in lab_names])
              for subtitle, keys in groups]
    listed = {key for _, keys in groups for key in keys}
    result[-1][1].extend(sorted(subdir_names.difference(listed)))
    result[-1][2].extend(sorted(lab_names.difference(listed)))
    return result


def _weight_of(titles: dict, local_name: str):
    """The weight a ``titles.json`` dict gives to the lab *local_name* (its
    ``params.titles_weights_key`` option, written by ``sre make-titles``), normalised; ``None``
    without one, or when the file holds something else than a weight there."""
    weights = titles.get(params.titles_weights_key)
    return normalized_weight(weights.get(local_name)) if isinstance(weights, dict) else None


def _engines_of(titles: dict, local_name: str):
    """The container engines a ``titles.json`` dict says the lab *local_name* accepts (its
    ``params.titles_engines_key`` option, written by ``sre make-titles`` for the labs that
    restrict them), as a list; ``None`` without any (every engine), or when the file holds
    something else than a list of engines there.  For those who place a project (the web
    portal): ``sre start`` reads the lab itself."""
    engines = titles.get(params.titles_engines_key)
    value = engines.get(local_name) if isinstance(engines, dict) else None
    if not isinstance(value, list) or not value or any(engine not in params.container_engines for engine in value):
        return None
    return list(dict.fromkeys(value))


def _languages_of(titles: dict, local_name: str):
    """The languages a ``titles.json`` dict says the lab *local_name* exists in (its
    ``params.titles_languages_key`` option, written by ``sre make-titles``), as a list of
    codes, the lab's own language first; ``None`` when the file tells none for it, or holds
    something else than a list of language codes there.  For the lab pickers, which show them
    beside the lab."""
    languages = titles.get(params.titles_languages_key)
    value = languages.get(local_name) if isinstance(languages, dict) else None
    if not isinstance(value, list) or not value or not all(is_language_code(code) for code in value):
        return None
    return list(dict.fromkeys(value))


def _save_restore_of(titles: dict, local_name: str):
    """``True`` when a ``titles.json`` dict says the projects of the lab *local_name* may be
    saved and restored (its ``params.titles_save_restore_key`` option, written by
    ``sre make-titles`` for the labs that set ``allow_save_restore``); ``None`` when the file
    does not say so, or holds something else than ``true`` there.  For the lab pickers, which
    mark such a lab: ``sre save`` and ``sre restore`` read the lab itself."""
    marks = titles.get(params.titles_save_restore_key)
    return True if isinstance(marks, dict) and marks.get(local_name) is True else None


def _disable_local_run_of(titles: dict, local_name: str):
    """``True`` when a ``titles.json`` dict says the lab *local_name* is one students start from
    the web site only (its ``params.titles_disable_local_run_key`` option, written by
    ``sre make-titles`` for the labs that set ``disable_local_run``); ``None`` when the file
    does not say so, or holds something else than ``true`` there.  For the lab picker of the
    host, which greys such a lab: ``sre start`` and ``sre restore`` read the lab itself."""
    marks = titles.get(params.titles_disable_local_run_key)
    return True if isinstance(marks, dict) and marks.get(local_name) is True else None


def _lab_list_entry(name: str, title, kind: str, mode: str, weight=None, engines=None, languages=None,
                    save_restore=None, disable_local_run=None) -> dict:
    entry = {params.lab_list_name_key: name, params.lab_list_title_key: title,
             params.lab_list_kind_key: kind, params.lab_list_sort_key: mode}
    if weight is not None:
        entry[params.lab_list_weight_key] = weight
    if engines is not None:
        entry[params.lab_list_engines_key] = engines
    if languages is not None:
        entry[params.lab_list_languages_key] = languages
    if save_restore is True:
        entry[params.lab_list_save_restore_key] = True
    if disable_local_run is True:
        entry[params.lab_list_disable_local_run_key] = True
    return entry


_readme_re = re.compile(params.lab_readme_pattern)


def _read_readme(path: str):
    """The text of one README file, or ``None``: not a regular file, unreadable, empty, or
    bigger than ``params.lab_readme_max_size`` (such a file is not shown at all rather than cut
    in the middle of its markdown)."""
    try:
        if not os.path.isfile(path):
            return None
        with open(path, 'rb') as f:
            raw = f.read(params.lab_readme_max_size + 1)
    except OSError:
        return None
    if len(raw) > params.lab_readme_max_size:
        return None
    text = raw.decode('utf-8', 'replace')
    return text if text.strip() else None


def load_readmes(dirpath: str) -> dict:
    """The README texts of one directory of the lab tree, raw markdown by language:
    ``{"": <README.md>, "fr": <README.fr.md>, ...}`` (``params.lab_readme_default_key`` for the
    file without language), ``{}`` when the directory has none.  The names are matched exactly
    (``params.lab_readme_pattern``); a file that cannot be shown is left out (``_read_readme``)."""
    try:
        names = sorted(os.listdir(dirpath))
    except OSError:
        return {}
    readmes = {}
    for name in names:
        match = _readme_re.fullmatch(name)
        if match is None:
            continue
        text = _read_readme(os.path.join(dirpath, name))
        if text is not None:
            readmes[match.group(1) or params.lab_readme_default_key] = text
    return readmes


def get_lab_list_with_titles(include_exam_only_labs=False, with_readmes=False, for_a_student_at_the_host=False):
    """Walk the lab directory and return its tree flattened in display order: one
    ``{"name": rel_path, "title": dict|str|None, "kind": "dir"|"lab", "sort": mode}`` per entry,
    a ``lab`` entry also having ``"weight": number`` when the ``titles.json`` of its directory
    stores one (``params.titles_weights_key``, computed by ``sre make-titles``), and
    ``"languages": [code, ...]``, the languages the lab exists in, its own first, when the file
    tells them (``params.titles_languages_key``, computed the same way), and
    ``"save_restore": true`` when the file says its projects may be saved and restored
    (``params.titles_save_restore_key``, computed the same way; never ``false``: the key is
    absent for the other labs).

    With *for_a_student_at_the_host* (the list of a caller `student_at_the_host` is true for), a
    ``lab`` entry also has ``"disable_local_run": true`` when the file says the lab is started
    from the web site only (``params.titles_disable_local_run_key``, computed the same way): a
    lab this caller cannot start here.  Every other caller may start it, and gets the list
    without that key.

    A directory (``kind`` ``dir``, listed only when a lab lies below) comes right before its
    content; the sub-directories of a directory come before its labs (a directory lab is a
    ``lab``); each group is in the order of the effective ``@sort`` of the directory: its own
    ``titles.json``, else the nearest ancestor's, else by name (``_ordered_groups``), and
    ``sort`` is that mode, the one the entry is placed among its siblings by (the consumers
    sort the ``title`` mode themselves). The titles come from the ``titles.json`` of the parent
    directory; the file system is the source of truth, so its entries that match nothing on
    disk are silently ignored.

    In the ``manual`` mode the subtitle keys of the ``titles.json`` (``subtitle_of``) cut the
    entries of the directory into groups, shown one after the other, each with its
    sub-directories then its labs: the ``dir`` and ``lab`` entries of one directory may then
    alternate.  The first entry shown of a group has ``"subtitle": str|dict``
    (``params.lab_list_subtitle_key``), the text to show right before it; a group with nothing
    to show gives none.

    With *with_readmes* (``sre list --with-titles --with-readmes``; the output is the one above
    without it), a ``dir`` entry whose directory holds a README also has
    ``"readme": {"": <README.md>, "fr": <README.fr.md>, ...}`` (``load_readmes``: raw markdown),
    and when the lab directory itself holds one the list starts with an entry for it, which is
    no node of the tree: ``{"name": "", "title": None, "kind": "dir", "sort": "name",
    "readme": {...}}``.  Only the directories listed have their README read: never an exam-only
    directory for a student, a directory without any lab below, nor the inside of a directory
    lab.
    """
    lab_dir_abs = os.path.abspath(params.lab_dir)
    tree = _lab_tree(lab_dir_abs, include_exam_only_labs=include_exam_only_labs)

    def dir_entry(dirpath, name, title, mode):
        entry = _lab_list_entry(name, title, params.lab_list_kind_dir, mode)
        readmes = load_readmes(dirpath) if with_readmes else {}
        if readmes:
            entry[params.lab_list_readme_key] = readmes
        return entry

    def entries_of(dirpath, rel, inherited):
        subdirs, labs = tree.get(dirpath, ([], []))
        titles = load_titles(dirpath)
        mode = _sort_mode(titles, inherited)
        result = []
        for subtitle, group_subdirs, group_labs in _ordered_groups(subdirs, labs, mode, titles):
            first = len(result)
            for d in group_subdirs:
                result.append(dir_entry(os.path.join(dirpath, d), os.path.join(rel, d), _title_of(titles, d), mode))
                result.extend(entries_of(os.path.join(dirpath, d), os.path.join(rel, d), mode))
            for name in group_labs:
                result.append(_lab_list_entry(os.path.join(rel, name), _title_of(titles, name),
                                              params.lab_list_kind_lab, mode, weight=_weight_of(titles, name),
                                              engines=_engines_of(titles, name),
                                              languages=_languages_of(titles, name),
                                              save_restore=_save_restore_of(titles, name),
                                              disable_local_run=(_disable_local_run_of(titles, name)
                                                                 if for_a_student_at_the_host else None)))
            if subtitle is not None and len(result) > first:
                result[first][params.lab_list_subtitle_key] = subtitle
        return result

    entries = entries_of(lab_dir_abs, '', params.titles_sort_name)
    if with_readmes and lab_dir_abs in tree:
        top = dir_entry(lab_dir_abs, '', None, params.titles_sort_name)
        if params.lab_list_readme_key in top:
            entries.insert(0, top)
    return entries


def resolve_running_lab_name(partial: str) -> str:
    """Resolve a partial running-lab-name to a full one.

    If `partial` exactly matches a running lab, return it as-is.
    Otherwise return the unique running lab whose name contains `partial`.
    Prints the list of candidates and exits if zero or more than one match.

    In user mode the candidates are the projects the caller may access
    (`common.project_accessible`: their own and those of root / the sre user, every project
    when `params.check_project_owner` is off): another user's project is refused by its exact
    name, and never listed nor matched by a substring.
    """
    try:
        entries = os.listdir(params.sre_projects_dir)
    except OSError:
        entries = []

    running_labs = sorted(
        e for e in entries if re.match(params.running_lab_name_match_pattern, e)
    )
    accessible = ([lab for lab in running_labs if project_accessible(lab, SRE.username)]
                  if in_user_mode() else running_labs)

    if partial in running_labs:
        if partial not in accessible:
            error_quit(f"you're not allowed to access project '{partial}'")
        return partial

    matches = [lab for lab in accessible if partial in lab]

    if len(matches) == 1:
        return matches[0]

    if not matches:
        error_quit(f"no running lab matches '{partial}'")

    # Multiple matches — list them and exit
    print(f"Ambiguous name '{partial}', matching running labs:", file=sys.stderr)
    for m in matches:
        print(f"  {m}", file=sys.stderr)
    sys.exit(1)


def set_all_variables_for_action(running_lab_name, lab_settings=True):
    module_rvlab, lab_name, running_lab_name, current_srelab_file = set_lab_dir_and_import_module(
        running_lab_name=running_lab_name, lab_settings=lab_settings)
    data = module_rvlab.Data.load_from_json_file(params.data_filename(running_lab_name))
    net_scheme = module_rvlab.NetScheme(data=data, running_lab_name=running_lab_name)
    return module_rvlab, net_scheme


#
# Time arguments shared by `watch -S` and the -S/--start, -F/--finish options
# of `outline` and `sheet`
#
TIME_OR_DATETIME_FORMATS = ("%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M",
                            "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d")
TIME_ONLY_FORMATS = ("%H:%M", "%H:%M:%S")


def parse_time_or_datetime(text: str, now: datetime | None = None) -> datetime | None:
    """Parse a user-supplied time; '' means "no bound" (None).

    Accepts a date-time ('2026-09-10 15:01', '2026-09-10T15:01', optional
    ':SS'), a date alone (midnight) or a time alone ('15:01', '15:01:30'),
    which means today at that time — even when that is later than *now*.
    Raises ValueError otherwise.  Mirrors set_exam._parse_date."""
    text = (text or '').strip()
    if not text:
        return None
    for fmt in TIME_OR_DATETIME_FORMATS:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            pass
    today = (now or datetime.now()).date()
    for fmt in TIME_ONLY_FORMATS:
        try:
            return datetime.combine(today, datetime.strptime(text, fmt).time())
        except ValueError:
            pass
    raise ValueError(f"expected a time like 15:01 or a date-time like "
                     f"2026-09-10 15:01, got {text!r}")


def in_time_interval(dt: datetime, start: datetime | None, finish: datetime | None) -> bool:
    """True when *dt* lies in [start, finish]; a None bound is open."""
    return (start is None or dt >= start) and (finish is None or dt <= finish)


def format_instance_start(instance_start: str) -> str:
    """'YYYY-MM-DD HH:MM:SS' for the 14-digit start timestamp of a running
    project (see params.get_start_date_string_from_running_lab_name); '' when
    empty, the raw string when it is not a date."""
    if not instance_start:
        return ''
    try:
        return params.string_to_datetime(instance_start).strftime('%Y-%m-%d %H:%M:%S')
    except ValueError:
        return instance_start


def archive_creation_time(path) -> datetime:
    """When an archive was created: the eval date encoded in its filename
    (see params.get_archive_name), else the file's mtime (for an archive that
    was packed, the time its file had: archive_pack.getmtime)."""
    path = Path(path)
    return (params.get_date_from_archive_name(path.name)
            or datetime.fromtimestamp(archive_pack.getmtime(path)))


def archives_of_directory(directory, recursive: bool = False) -> list[Path]:
    """The archives of *directory*, sorted: its '*.zst' entries, and the
    archives of its packs (archive_pack: the archives of a closed project in
    one file) under the paths they had, each path once.  With *recursive*,
    those of its subdirectories too.  A pack that cannot be read is given as
    it is, so that the reader reports it."""
    directory = Path(directory)
    glob_fn = directory.rglob if recursive else directory.glob
    found = set(glob_fn('*' + params.archive_suffix))
    for pack in glob_fn(params.archive_pack_prefix + '*' + params.archive_pack_suffix):
        try:
            packed = archive_pack.expand(pack)
        except (OSError, ValueError):
            packed = None
        if packed is None:
            if archive_pack.is_pack(pack):
                found.add(pack)
            continue
        found.update(Path(p) for p in packed)
    return sorted(found)


def archives_named(path) -> list[Path]:
    """What an argument of a command that is no directory names: the archive
    *path* itself, or, when it is a pack (archive_pack), the archives it holds
    under the paths they had.  A pack that cannot be read is given as it is, so
    that the reader reports it."""
    path = Path(path)
    try:
        packed = archive_pack.expand(path)
    except (OSError, ValueError):
        packed = None
    return [path] if packed is None else [Path(p) for p in packed]


def collect_archive_paths(files, recursive: bool,
                          start: datetime | None = None,
                          finish: datetime | None = None) -> list[Path]:
    """Archive paths named by *files*: a directory contributes its sorted
    '*.zst' entries and the archives of its packs (archives_of_directory;
    recursively with *recursive*), a pack contributes the archives it holds,
    under the paths they had, anything else is taken as an archive file.
    With a bound, only archives whose creation time (see
    archive_creation_time) lies in [start, finish] are kept; a file that
    cannot be stat'ed is kept so that the reader reports it."""
    paths: list[Path] = []
    for arg in files:
        p = Path(arg)
        if p.is_dir():
            paths.extend(archives_of_directory(p, recursive))
        else:
            paths.extend(archives_named(p))
    if start is None and finish is None:
        return paths
    kept = []
    for p in paths:
        try:
            if not in_time_interval(archive_creation_time(p), start, finish):
                continue
        except OSError:
            pass
        kept.append(p)
    return kept


def parse_time_interval_args(start_text, finish_text) -> tuple[datetime | None, datetime | None]:
    """Parse the --start / --finish command-line values (None or '' = no
    bound); exits with a message on an invalid value or when start is after
    finish."""
    bounds = []
    for option, text in (('--start', start_text), ('--finish', finish_text)):
        try:
            bounds.append(parse_time_or_datetime(text or ''))
        except ValueError as exc:
            error_quit(f"invalid {option} value {text!r}: {exc}")
    start, finish = bounds
    if start is not None and finish is not None and start > finish:
        error_quit(f"--start {start:%Y-%m-%d %H:%M:%S} is after --finish {finish:%Y-%m-%d %H:%M:%S}")
    return start, finish
