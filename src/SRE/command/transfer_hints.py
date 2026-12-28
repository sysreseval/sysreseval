"""``sre transfer-hints <running_lab>``: give a running project the hints its student took in
another project of the same lab (privileged only).

A student who runs the same lab twice could take every hint in one project and answer in the
other.  The web portal knows the projects of every host: the web agent of a host runs this
command for it, with what the student took in their other projects of the lab on the standard
input, one JSON object::

    {"hints": [{"question": "<hash>", "level": 2, "taken": 1798121000.0, "seen": 1798124600.0,
                "from": "<running lab name>"}]}

``taken`` is the time the hint was taken and ``seen`` (optional) the last time its student had
it before them in the project it comes from, both in seconds since the epoch.  The project
takes those its lab allows (``hint_transfer_period``, ``params.default_hint_transfer_period``
when the lab says nothing): the hints its student still had before them that long before the
start of the project (``seen``, else ``taken``: a hint stays on the screen of its project, and
the portal tells until when its student was there: the last action of the student in a project
of the web site, the close of a project of the Qt GUI), whenever with ``"infinity"``, none
with 0.  A question the
project does not have, or one without hints (every
question of a lab that says ``no_hints = True``), is left out, a level is never above the
levels of its question, and the levels below a level taken come with it.

**Only where a hint costs points.**  The hints follow the student so that nobody reads them in
one project and answers in another to escape what they cost.  A project in which no hint costs
anything (no ``hint_penalties`` that a grade element takes, in a self-evaluation or in the other
evaluations, and a lab that does not count the hints itself with ``hints_used()``:
``Grade0._hints_have_a_cost()``) therefore takes none, whatever the period: it starts like a
new project, each hint waiting for its button.  As soon as one hint costs points in the
project, it takes every hint given, those of its free questions too.  The hints taken in a
project where they are free are still given to the projects where they cost.

Each one is a line more of the private log of the project (``.private/hints.log``,
``SRE/hints.py``) with the time it was taken and the project it comes from (``"from"``): from
then on it is a hint of this project like the others, shown in ``info.json``, counted by the
grading and written in the archives.  Giving the same hints again changes nothing.  The command
prints one JSON object, ``{"added": <the lines the log gained>}``.
"""
import datetime
import json
import sys

from .. import hints as hints_log
from .. import params
from ..params import SRE
from ..utils import error_quit, lab_hint_transfer_period, log_error, resolve_running_lab_name, \
    set_all_variables_for_action, set_hint_settings, user_not_allowed
from ..utils_privileges import drop_privileges_permanently_if_not_needed, set_sudo_uid_for_username


class TransferError(Exception):
    """The hints cannot be given; the message is for the caller.  ``added``: the lines the log
    gained before the failure."""

    def __init__(self, message: str, added: int = 0):
        super().__init__(message)
        self.added = added


def read_given(stream) -> list:
    """The hints of the JSON object read on *stream* (binary; at most
    ``params.transfer_hints_max_size`` bytes), cleaned (``hints.clean_given``);
    :class:`TransferError` for an input that is not that object."""
    content = stream.read(params.transfer_hints_max_size + 1)
    if len(content) > params.transfer_hints_max_size:
        raise TransferError(f"more than {params.transfer_hints_max_size} bytes of hints")
    try:
        said = json.loads(content.decode('utf-8'))
    except (ValueError, RecursionError):
        raise TransferError("a JSON object is expected on the standard input") from None
    if not isinstance(said, dict) or not isinstance(said.get(params.transfer_hints_keyword), list):
        raise TransferError(f'{{"{params.transfer_hints_keyword}": [...]}} is expected on the standard input')
    return hints_log.clean_given(said[params.transfer_hints_keyword])


def started_at(running_lab_name: str) -> float:
    """When the project started, in seconds since the epoch (the local time its name holds);
    :class:`TransferError` for a name that holds none."""
    digits = params.get_start_date_string_from_running_lab_name(running_lab_name)
    try:
        return params.string_to_datetime(digits).timestamp()
    except (ValueError, OverflowError, OSError):
        raise TransferError(f"'{running_lab_name}' does not tell when the project started") from None


def time_text(taken: float) -> str:
    """The time *taken* (seconds since the epoch) as the log writes a time: local, to the
    second; ``''`` for one that is no time here."""
    try:
        return datetime.datetime.fromtimestamp(taken).isoformat(timespec='seconds')
    except (ValueError, OverflowError, OSError):
        return ''


def transfer(grade, running_lab_name: str, given: list, period: float) -> int:
    """Add to the log of the project the lines it lacks for the hints *given*
    (``hints.clean_given``), its questions being those *grade* has registered and *period* (in
    seconds; ``math.inf``, 0) what its lab allows; how many lines were added.  None in a
    project where no hint costs anything (``grade._hints_have_a_cost()``).
    :class:`TransferError` when the log cannot be written."""
    if not period > 0 or not grade._hints_have_a_cost():
        return 0
    since = started_at(running_lab_name) - period       # whenever (-inf) for a period without end

    def levels_of(question_hash: str) -> int:
        question = grade._questions.get(question_hash)
        return 0 if question is None else grade._hint_levels_of(question)   # none in a lab that ignores its hints

    with hints_log.locked(params.hints_lock_filename(running_lab_name)):
        log = params.hints_log_filename(running_lab_name)
        lines = hints_log.to_transfer(hints_log.read_log(log), given, levels_of, since=since)
        added = 0
        try:
            for question, level, taken, origin in lines:
                hints_log.append(log, question, level, at=time_text(taken), origin=origin)
                added += 1
        except OSError as e:
            raise TransferError(f"the hints cannot be recorded ({e.strerror or e})", added) from e
    return added


def action_transfer_hints():
    user_not_allowed()
    try:
        given = read_given(sys.stdin.buffer)    # before the lab is loaded: a wrong input ends here
    except TransferError as e:
        error_quit(str(e))
    running_lab_name = resolve_running_lab_name(SRE.args.running_lab)
    module_rvlab, net_scheme = set_all_variables_for_action(running_lab_name=running_lab_name)
    drop_privileges_permanently_if_not_needed(net_scheme)
    # same Kathara user filter as `sre eval` (machine stats of a privileged lab)
    set_sudo_uid_for_username(params.get_username_from_running_lab_name(running_lab_name))

    grade = module_rvlab.Grade(net_scheme=net_scheme)
    # the language of the question hashes: those of info.json
    grade._default_language = getattr(module_rvlab, 'default_language', 'en')
    set_hint_settings(grade, module_rvlab)
    period, fault = lab_hint_transfer_period(module_rvlab)
    if fault is not None:
        log_error(fault)
    grade.reset_before_grade()
    grade.grade()                               # its questions; the log is read below, under its lock
    failure = None
    try:
        added = transfer(grade, running_lab_name, given, period)
    except TransferError as e:
        added, failure = e.added, str(e)
    if added:
        # info.json with the levels just given (those written before a failure too: they are
        # in the log); save_lab_info() registers the questions itself
        grade.reset_before_grade()
        grade.save_lab_info()
    if failure is not None:
        error_quit(failure)
    print(json.dumps({params.transfer_hints_added_keyword: added}))
