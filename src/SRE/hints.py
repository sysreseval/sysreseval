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

This module imports nothing from SRE but ``params`` (the web agent reads the same entries).
"""
import contextlib
import datetime
import fcntl
import json
import os
import stat

from . import params

QUESTION = params.hint_question_keyword
LEVEL = params.hint_level_keyword
AT = params.hint_at_keyword
TITLE = params.hint_title_keyword
LEVELS = params.hint_levels_keyword


def entry(question: str, level: int, at: str | None = None) -> dict:
    """One hint taken: level *level* of the question of hash *question*, at *at* (now by default;
    local time, to the second)."""
    return {QUESTION: question, LEVEL: level,
            AT: at if at is not None else datetime.datetime.now().isoformat(timespec='seconds')}


def clean_entry(value) -> dict | None:
    """*value* as an entry, ``None`` when it is not one: a dict with the hash of a question (a
    non-empty string) and a level (an integer from 1).  The time is kept when it is a string,
    as are the title (a string or a dict of strings) and the number of levels an archive adds."""
    if not isinstance(value, dict):
        return None
    question, level = value.get(QUESTION), value.get(LEVEL)
    if not isinstance(question, str) or not question:
        return None
    if isinstance(level, bool) or not isinstance(level, int) or level < 1:
        return None
    at = value.get(AT)
    result = {QUESTION: question, LEVEL: level, AT: at if isinstance(at, str) else ''}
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


def append(path, question: str, level: int, at: str | None = None) -> dict:
    """Add one entry to the log *path* (created 0600; given to the account when root writes it)
    and return it.  ``OSError`` when the log cannot be written: nothing was taken then."""
    added = entry(question, level, at)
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
    the level and the time of each, nothing else of them."""
    lines = ''.join(json.dumps({QUESTION: e[QUESTION], LEVEL: e[LEVEL], AT: e.get(AT, '')}, ensure_ascii=False)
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
