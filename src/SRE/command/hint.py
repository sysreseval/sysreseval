"""``sre hint <running_lab> <question> <level>``: take one more level of the hints of a question.

A lab gives hints in the descriptions of its questions (``hint()``).  ``info.json``, which the
student reads, holds the levels taken and no other: this command, which the student's interface
runs (the Qt GUI through ``sre-wrapper``, the web agent), adds the level to the private log of
the project (``.private/hints.log``, ``SRE/hints.py``) and writes ``info.json`` again.

The levels of a question are taken in order.  *level* is the one asked for: the next one is
taken; one already taken is a success that changes nothing (the same request sent twice takes
one level); a later one is refused.  The command prints one JSON object::

    {"question": "<hash>", "level": <levels taken now>, "levels": <levels of the question>,
     "revealed": <true when this call took a level>}

Allowed in user mode, on a project of the caller, and during an exam: whether a lab used in an
exam offers hints is the choice of its file.  A lab that says ``no_hints = True`` offers none:
every question is then one without hint.
"""
import json

from .. import hints as hints_log
from .. import params
from ..params import SRE
from ..utils import error_quit, hints_ignored, resolve_running_lab_name, set_all_variables_for_action
from ..utils_privileges import drop_privileges_permanently_if_not_needed, set_sudo_uid_for_username

RESULT_QUESTION = params.hint_question_keyword
RESULT_LEVEL = params.hint_level_keyword
RESULT_LEVELS = params.hint_levels_keyword
RESULT_REVEALED = "revealed"


class HintError(Exception):
    """The hint asked for cannot be taken; the message is for the caller."""


def take_hint(grade, running_lab_name: str, question_hash: str, level: int) -> dict:
    """Take the level *level* of the hints of the question *question_hash* of the project, whose
    questions *grade* has registered: one line more in the log when it is the next level.  The
    result the command prints; :class:`HintError` when there is no such hint or when an earlier
    level is still to take."""
    question = grade._questions.get(question_hash)
    if question is None:
        raise HintError(f"no question '{question_hash}' in this project")
    levels = grade._hint_levels_of(question)     # none in a lab that ignores its hints (no_hints)
    if levels == 0:
        raise HintError("this question has no hint")
    if isinstance(level, bool) or not isinstance(level, int) or level < 1:
        raise HintError("the level of a hint is 1 or more")
    if level > levels:
        raise HintError(f"this question has {levels} level(s) of hints")
    with hints_log.locked(params.hints_lock_filename(running_lab_name)):
        log = params.hints_log_filename(running_lab_name)
        taken = min(hints_log.used(hints_log.read_log(log), question.question_hash), levels)
        if level > taken + 1:
            raise HintError(f"take the level {taken + 1} of the hints of this question first")
        revealed = level == taken + 1
        if revealed:
            try:
                hints_log.append(log, question.question_hash, level)
            except OSError as e:
                raise HintError(f"the hint cannot be recorded ({e.strerror or e})") from e
            taken = level
    return {RESULT_QUESTION: question.question_hash, RESULT_LEVEL: taken, RESULT_LEVELS: levels,
            RESULT_REVEALED: revealed}


def action_hint():
    running_lab_name = resolve_running_lab_name(SRE.args.running_lab)
    module_rvlab, net_scheme = set_all_variables_for_action(running_lab_name=running_lab_name)
    drop_privileges_permanently_if_not_needed(net_scheme)
    # same Kathara user filter as `sre eval` (machine stats of a privileged lab)
    set_sudo_uid_for_username(params.get_username_from_running_lab_name(running_lab_name))

    grade = module_rvlab.Grade(net_scheme=net_scheme)
    # the language of the question hashes: those of info.json
    grade._default_language = getattr(module_rvlab, 'default_language', 'en')
    grade._no_hints = hints_ignored(module_rvlab)
    grade.reset_before_grade()
    grade.load_hints()
    grade.grade()
    try:
        result = take_hint(grade, running_lab_name, SRE.args.question, SRE.args.level)
    except HintError as e:
        error_quit(str(e))
    # info.json with the level just taken: save_lab_info() registers the questions itself
    grade.reset_before_grade()
    grade.save_lab_info()
    print(json.dumps(result))
