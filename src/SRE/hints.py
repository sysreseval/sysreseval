"""The hints a student took in a running project.

A lab gives hints in the descriptions of its questions (``hint()``, ``instructor_text.py``):
texts with a level, shown one level at a time when the student asks.  What was taken is the log
``<project>/.private/hints.log``, one JSON line per level::

    {"question": "<question hash>", "level": 2, "at": "2026-12-20T14:03:11"}

The log is in the private directory of the project, which a student can neither read nor write:
only ``sre hint`` adds a line.  ``Grade0.save_lab_info()`` writes into ``info.json`` (which
students read) the text of the levels listed there and of no other, and the grading reads the log
through ``Grade0.hints_used()``.  An evaluation copies the entries into its archive (the list
``hints``, with the title of each question), from which ``sre re-eval`` and ``sre check-eval``
take them back.

The log is read, and grows, under a lock (:func:`locked`) that ``save_lab_info()`` holds until
``info.json`` is written, so that the file never tells an older state than a line already written.

**The hints of another project.**  A student who runs the same lab twice took in the other
project hints that count in this one too: ``sre transfer-hints`` (run by the web agent of the
host, for the portal that knows the projects of every host) adds them to the log, each line with
one more key, ``"from"``: the running lab name of the project the hint was taken in.  Such a line
is a hint taken like any other (shown, counted, archived); the key only tells where it comes
from.  :func:`to_transfer` says which lines a log lacks.  The command adds none to the log of a
project in which no hint costs anything (``Grade0._hints_have_a_cost()``): there is nothing to
escape there, and such a project starts like a new one.

This module imports nothing from SRE but ``params`` (the web agent reads the same entries).
"""
import contextlib
import datetime
import fcntl
import json
import math
import os
import stat

from . import params

QUESTION = params.hint_question_keyword
LEVEL = params.hint_level_keyword
AT = params.hint_at_keyword
TITLE = params.hint_title_keyword
LEVELS = params.hint_levels_keyword
FROM = params.hint_from_keyword
TAKEN = params.hint_taken_keyword
SEEN = params.hint_seen_keyword

#: The longest name of a project kept in a line (a running lab name is far shorter).
MAX_FROM = 512


def entry(question: str, level: int, at: str | None = None, origin: str | None = None) -> dict:
    """One hint taken: level *level* of the question of hash *question*, at *at* (now by default;
    local time, to the second).  *origin*: the project it was taken in, for a hint that comes
    from another project of the lab."""
    made = {QUESTION: question, LEVEL: level,
            AT: at if at is not None else datetime.datetime.now().isoformat(timespec='seconds')}
    if origin:
        made[FROM] = origin
    return made


def _origin_of(value) -> str | None:
    """The project a hint was taken in, as an entry tells it: a short non-empty string on one
    line, else ``None``."""
    origin = value.get(FROM)
    if not isinstance(origin, str) or not origin or len(origin) > MAX_FROM or not origin.isprintable():
        return None
    return origin


def clean_entry(value) -> dict | None:
    """*value* as an entry, ``None`` when it is not one: a dict with the hash of a question (a
    non-empty string) and a level (an integer from 1).  The time is kept when it is a string,
    as are the project the hint comes from (``"from"``), the title (a string or a dict of
    strings) and the number of levels an archive adds."""
    if not isinstance(value, dict):
        return None
    question, level = value.get(QUESTION), value.get(LEVEL)
    if not isinstance(question, str) or not question:
        return None
    if isinstance(level, bool) or not isinstance(level, int) or level < 1:
        return None
    at = value.get(AT)
    result = {QUESTION: question, LEVEL: level, AT: at if isinstance(at, str) else ''}
    origin = _origin_of(value)
    if origin is not None:
        result[FROM] = origin
    title = value.get(TITLE)
    if isinstance(title, str):
        result[TITLE] = title
    elif isinstance(title, dict):
        result[TITLE] = {str(lang): str(text) for lang, text in title.items()}
    levels = value.get(LEVELS)
    if isinstance(levels, int) and not isinstance(levels, bool) and levels >= 0:
        result[LEVELS] = levels
    return result


def of_question(question) -> tuple:
    """``(levels, taken)`` of a question of ``info.json``: the number of levels of hints it has
    and of those its student took (never more than it has); ``(0, 0)`` for a question without
    hints, and for anything that does not say so with whole numbers."""
    def number(value) -> int:
        return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0
    if not isinstance(question, dict):
        return 0, 0
    levels = number(question.get(params.info_hints_keyword))
    return levels, min(number(question.get(params.info_hints_used_keyword)), levels)


def transferred_of(question) -> int:
    """How many of the levels taken of a question of ``info.json`` were taken in another project
    of the lab of the student (``sre transfer-hints``): never more than were taken, 0 for
    anything that does not say so with a whole number."""
    taken = of_question(question)[1]
    if not taken:
        return 0
    value = question.get(params.info_hints_transferred_keyword)
    return min(value, taken) if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def of_info(info) -> tuple:
    """``(levels, taken)`` over the questions of an ``info.json``; ``(0, 0)`` for a lab without
    hints."""
    questions = info.get('questions') if isinstance(info, dict) else None
    counts = [of_question(q) for q in questions] if isinstance(questions, list) else []
    return sum(levels for levels, _ in counts), sum(taken for _, taken in counts)


def clean_entries(value) -> list:
    """The entries of *value* (the ``hints`` list of an archive: a list or a tuple), those that
    are not entries left out; ``[]`` for anything else."""
    if not isinstance(value, (list, tuple)):
        return []
    return [e for e in (clean_entry(item) for item in value) if e is not None]


def of_archive(archive: dict) -> list | None:
    """The hints of an archive dict (its ``hints`` list, each entry cleaned); ``None`` for an
    archive without the key: the evaluation of a lab that had no hints."""
    if params.archive_hints_keyword not in archive:
        return None
    return clean_entries(archive[params.archive_hints_keyword])


def parse_log(content: str) -> list:
    """The entries of the text of a log, in its order; a line that is not an entry is ignored."""
    entries = []
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except ValueError:
            continue
        found = clean_entry(value)
        if found is not None:
            entries.append(found)
    return entries


def read_log(path) -> list:
    """The entries of the log *path*; ``[]`` without the file, and for one that cannot be read.
    The file is opened without following a link and without waiting, must be a regular file,
    and no more than ``params.hints_log_max_size`` bytes of it are read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return []
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return []
        with os.fdopen(os.dup(fd), 'rb') as f:
            content = f.read(params.hints_log_max_size)
    except OSError:
        return []
    finally:
        os.close(fd)
    return parse_log(content.decode('utf-8', 'replace'))


def append(path, question: str, level: int, at: str | None = None, origin: str | None = None) -> dict:
    """Add one entry to the log *path* (created 0600; given to the account when root writes it)
    and return it.  ``OSError`` when the log cannot be written: nothing was taken then."""
    added = entry(question, level, at, origin)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{path}: not a regular file")
        _give_to_the_account(fd)
        os.write(fd, (json.dumps(added, ensure_ascii=False) + '\n').encode('utf-8'))
        os.fsync(fd)
    finally:
        os.close(fd)
    return added


def write_log(path, entries) -> None:
    """Create the log *path* (0600; it must not exist) with *entries*: the hash of the question,
    the level and the time of each, and the project it comes from when it tells one; nothing
    else of them."""
    lines = ''.join(json.dumps(entry(e[QUESTION], e[LEVEL], e.get(AT, ''), _origin_of(e)), ensure_ascii=False)
                    + '\n' for e in entries)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        _give_to_the_account(fd)
        os.write(fd, lines.encode('utf-8'))
    finally:
        os.close(fd)


def _give_to_the_account(fd: int) -> None:
    # root is only dropped temporarily for a lab with privileged machines: the file stays sre's
    if os.geteuid() == 0:
        with contextlib.suppress(OSError):
            os.fchown(fd, params.sre_uid, -1)


@contextlib.contextmanager
def locked(path):
    """Hold the lock file *path* (``params.hints_lock_filename()``) for the block: an exclusive
    ``flock``, waited for.  Without the directory of the file (a project being made, a test) or
    when the file cannot be opened, the block runs without a lock."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError:
        yield
        return
    try:
        _give_to_the_account(fd)
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def used_levels(entries) -> dict:
    """``{question hash: the highest level taken}`` of *entries*."""
    used = {}
    for e in entries:
        used[e[QUESTION]] = max(used.get(e[QUESTION], 0), e[LEVEL])
    return used


def used(entries, question: str) -> int:
    """The highest level taken of the question of hash *question*; 0 when none was."""
    return used_levels(entries).get(question, 0)


#
# The hints taken in another project of the same lab
#

def transferred_levels(entries) -> dict:
    """``{question hash: how many of its levels come from another project}`` of *entries* (the
    lines with ``"from"``, each level once); the questions without such a level are left out."""
    levels = {}
    for e in entries:
        if e.get(FROM):
            levels.setdefault(e[QUESTION], set()).add(e[LEVEL])
    return {question: len(found) for question, found in levels.items()}


def _a_time(value) -> bool:
    """Whether *value* is a time in seconds since the epoch: a finite number from 0."""
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value) and value >= 0


def clean_given(value) -> list:
    """The hints given to a project (``sre transfer-hints``), those that are none left out:
    ``[{question, level, taken, from}]`` with the hash of a question, a level from 1, the time
    the hint was taken (seconds since the epoch, a finite number from 0) and the running lab
    name of the project it was taken in; and ``seen`` when the hint says so with such a time
    that is later than ``taken``: the last time its student had the hint before them in that
    project (a hint stays on the screen of its project; who gives the hints says until when:
    the portal of the web site counts a project of the site until the last action of its
    student in it, one of the Qt GUI until it is closed).  ``[]`` for anything that is no
    list."""
    if not isinstance(value, (list, tuple)):
        return []
    given = []
    for item in value:
        found = clean_entry(item)
        if found is None or FROM not in found:
            continue
        taken = item.get(TAKEN)
        if not _a_time(taken):
            continue
        hint = {QUESTION: found[QUESTION], LEVEL: found[LEVEL], TAKEN: taken, FROM: found[FROM]}
        seen = item.get(SEEN)
        if _a_time(seen) and seen > taken:
            hint[SEEN] = seen
        given.append(hint)
    return given


def to_transfer(entries, given, levels_of, *, since: float) -> list:
    """The lines the log of a project lacks for the hints *given* to it (:func:`clean_given`),
    as ``[(question, level, taken, from)]``: *entries* is what the log holds, ``levels_of(hash)``
    the number of levels of hints the question of that hash has in this project (0 for a
    question it does not have, or one without hints), *since* the time (seconds since the
    epoch; ``-math.inf``: whenever) before which a hint is not taken into account.

    Who gives the hints (the portal of the web site) leaves out those of the project itself.
    The name of the project a hint comes from is not compared with the name of this one: two
    projects of one student and lab started in the same second on two hosts have one name, and
    each takes the hints of the other.

    A hint is taken into account by the last time it was seen in the project it comes from
    (``seen``: that project went on showing it to its student after it was taken), by the
    time it was taken when nothing says more.  A level is never above the levels of its question.  The levels
    below a level given are taken with it (a level shows the ones before it): one that is not
    given itself, or does not count, gets the time and the project of the nearest level above
    it that counts.  The time of a line is the time the hint was taken, the earliest among
    those that count.  The questions in the order they are given, the levels of each in order."""
    counted = {}                    # question -> {level: (taken, from)}, the earliest of each
    for hint in given:
        if hint.get(SEEN, hint[TAKEN]) < since:
            continue
        levels = levels_of(hint[QUESTION])
        if levels < 1:
            continue
        level = min(hint[LEVEL], levels)
        found = counted.setdefault(hint[QUESTION], {})
        if level not in found or hint[TAKEN] < found[level][0]:
            found[level] = (hint[TAKEN], hint[FROM])
    taken_here = used_levels(entries)
    lines = []
    for question, found in counted.items():
        source = None
        added = []
        for level in range(max(found), taken_here.get(question, 0), -1):
            source = found.get(level, source)
            added.append((question, level, *source))
        lines.extend(reversed(added))
    return lines
