"""Hint messages: the words a lab writes for the text shown beside the button of the hints.

Where the hints of a question cost points (``hint_penalties.py``), the student reads beside the
button what the next level costs.  ``sre`` writes that sentence itself from the costs
(``hint_penalties.cost_text()``), unless the lab wrote its own, with the attribute
``hint_messages`` for all its questions and with ``question_text(..., hint_messages=)`` (and
``question_form()``, ``question_dummy()``) for one of them::

    hint_messages = tr("Using this hint will cost you {penalty} of the points of this question.")
    hint_messages = [tr("A first hint: {penalty}."), tr("From {penalty_now} to {penalty}.")]

A value is one text for every level, or a list with one text per level, the message read
**before** that level is taken; a level beyond the list takes its last text, and an empty text
is no message (the sentence of ``sre`` at that level).  A text is a string or a ``tr()`` text
(in a ``titles.json``: a string or a table ``{language: string}``).  It is plain text on one
line: its white space is folded, and an ``instructor()`` or ``hint()`` fragment is taken out.

The placeholders are filled when the message is shown, for the level the button would take:

==================  =========================================================================
``{penalty}``       the penalty once that level is taken, as its amount alone: ``40%``, ``0.5``
``{penalty_now}``   the same for the levels already taken: ``20%``, ``0%`` for none
``{cost}``          the penalty once that level is taken, as the words ``sre`` writes
                    (``-40% of the points of this question``)
``{now}``           the same for the levels already taken; ``nothing`` for none
``{level}``         the level the button takes
``{levels}``        how many levels the question has
==================  =========================================================================

An amount that one number does not tell (``hint_penalties.amount_text()``) is written as the
words of ``{cost}``.  Any other ``{name}`` stays as it is written.

Which sentence is read before level N of a question (:func:`of_question`, :func:`text`):

1. the message of the question for N, whatever its hints cost;
2. else the message of the lab for N, when level N costs something on that question (a lab
   whose hints are free in one directory and cost points in another, through a ``titles.json``,
   shows nothing where they are free);
3. else the sentence of ``sre``: nothing for a level that costs nothing.

Once every level is taken the sentence is the one of ``sre`` (what the hints taken cost).

``info.json`` holds, per question that has one, the messages of its levels
(``params.info_hint_messages_keyword``): the choice between the three is made when the file is
written, and who shows the question fills the placeholders (:func:`text`).

Of SRE this module imports ``params``, ``hint_penalties`` and ``instructor_text``, which
import ``params`` alone (``titles_settings`` checks the attribute with it, the web agent
writes the text with it).
"""
import re

from . import hint_penalties, params
from .instructor_text import has_instructor, strip_instructor

MAX_LEVELS = hint_penalties.MAX_LEVELS
MAX_LENGTH = params.hint_message_max_length

#: the placeholders of a message
PLACEHOLDERS = ('penalty', 'penalty_now', 'cost', 'now', 'level', 'levels')
#: those of them that are the amount of a penalty alone, and how many levels are taken then,
#: counted from the levels already taken
AMOUNTS = {'penalty': 1, 'penalty_now': 0}

#: What is expected of the attribute, for the messages about a value that is not that.
EXPECTED = ('a text, or a list of texts (one per level of hints), is expected, a text being a string or a '
            'table {language: string}')

_PLACEHOLDER = re.compile(r'\{([A-Za-z_][A-Za-z0-9_]*)\}')
_SPACES = re.compile(r'\s+')
_LANGUAGE = re.compile(r'[A-Za-z]{2,3}(?:[-_][A-Za-z0-9]{2,8})*\Z')
_SCOPES = (hint_penalties.SELF, hint_penalties.EXO)


class MessageError(ValueError):
    """A value that is no message of hints; the text says what is wrong with it."""


#
# The grammar
#

def _one_line(text: str) -> str:
    """*text* as it is shown: without its fragments, its white space folded."""
    return _SPACES.sub(' ', strip_instructor(text)).strip()


def _message(value, default_language: str) -> dict | None:
    """One message as ``{language: text}``; ``None`` for an empty one."""
    if isinstance(value, str):
        table = {default_language: value}
    elif isinstance(value, dict):
        table = value
    else:
        raise MessageError(f"{value!r}: {EXPECTED}")
    result = {}
    for language, text in table.items():
        if language in _SCOPES:
            raise MessageError(f'{language!r}: a message is written once for every evaluation (the scopes '
                               f'"{_SCOPES[0]}" and "{_SCOPES[1]}" are those of the penalties)')
        if not isinstance(language, str) or _LANGUAGE.match(language) is None:
            raise MessageError(f"{language!r}: the key of a text is its language (\"en\", \"fr\")")
        if not isinstance(text, str):
            raise MessageError(f"{text!r}: the text of a message is a string")
        text = _one_line(text)
        if any(ord(character) < 32 or ord(character) == 127 for character in text):
            raise MessageError(f"{text!r}: a control character in a message")
        if len(text) > MAX_LENGTH:
            raise MessageError(f"a message of {len(text)} characters ({text[:40]!r}...): {MAX_LENGTH} at most")
        if text:
            result[language] = text
    return result or None


def parse(value, default_language: str = 'en') -> tuple:
    """The messages *value* (what a lab writes: a text, or a list of texts) as one entry per
    level, ``{language: text}`` or ``None`` (no message at that level); a text alone is a list
    of one.  *default_language*: the language of a text given as a string.
    :class:`MessageError` for anything else."""
    if isinstance(value, (str, dict)):
        return (_message(value, default_language),)
    if not isinstance(value, (list, tuple)):
        raise MessageError(f"{value!r}: {EXPECTED}")
    if len(value) > MAX_LEVELS:
        raise MessageError(f"a list of {len(value)} messages: a question has at most {MAX_LEVELS} levels of hints")
    return tuple(_message(item, default_language) for item in value)


def fault(value) -> str | None:
    """What is wrong with the messages *value*; ``None`` when they can be read."""
    try:
        parse(value)
    except MessageError as e:
        return str(e)
    return None


def is_empty(messages) -> bool:
    """The parsed messages *messages* say nothing at any level (``None``: no messages)."""
    return not messages or all(entry is None for entry in messages)


def has_fragment(value) -> bool:
    """A text of *value* (what a lab writes) holds an ``instructor()`` or a ``hint()``
    fragment, which no message keeps."""
    if isinstance(value, (list, tuple)):
        return any(has_fragment(item) for item in value)
    return has_instructor(value)


def at_level(messages, level: int) -> dict | None:
    """The message read before *level* is taken, a level beyond the list taking its last
    entry; ``None`` without one."""
    if not messages or level <= 0:
        return None
    return messages[min(level, len(messages)) - 1]


#
# The messages of a question
#

def of_question(own, lab, costs, levels: int) -> list | None:
    """The messages of a question for ``info.json``: one entry per level of its hints, the
    message read before that level is taken (``{language: text}``) or ``None`` (the sentence
    of ``sre``).  *own*: the parsed messages of the question (``None``: it has none of its
    own, an empty list: it wants none); *lab*: those of the lab; *costs*: the ``hint_costs`` of
    the question; *levels*: how many levels it has.  The messages of the question hold whatever
    its hints cost, those of the lab at the levels that cost something.  ``None`` when no level
    has a message."""
    if own is not None:
        result = [at_level(own, level) for level in range(1, levels + 1)]
    elif is_empty(lab):
        return None
    else:
        costly = hint_penalties.costly_levels(costs, levels)
        result = [at_level(lab, level) if costly[level - 1] else None for level in range(1, levels + 1)]
    result = [dict(entry) if entry is not None else None for entry in result]
    return result if any(entry is not None for entry in result) else None


def _is_entry(entry) -> bool:
    return (isinstance(entry, dict) and bool(entry)
            and all(isinstance(language, str) and isinstance(text, str) and len(text) <= MAX_LENGTH
                    for language, text in entry.items()))


def _read_entry(entry) -> dict | None:
    """One message as a reader takes it from ``info.json``: ``None`` for what is not an entry
    :func:`of_question` writes.  The file of a project holds no fragment (the grading object
    takes them out); a reader does not rely on it, since the resolver of a front-end shows an
    instructor the fragments of a text: they are taken out here, before any resolver."""
    if not _is_entry(entry):
        return None
    found = {language: _one_line(text) for language, text in entry.items()}
    return {language: text for language, text in found.items() if text} or None


def clean(value, levels: int) -> list:
    """The messages of a question as read in ``info.json``: one entry per level, ``None`` at a
    level without a message and for an entry that is not what :func:`of_question` writes."""
    found = value if isinstance(value, list) else []
    return [_read_entry(found[level]) if level < len(found) else None for level in range(max(levels, 0))]


def stored(value) -> list | None:
    """The messages of a question read back from ``info.json`` as they are kept with it;
    ``None`` when the file gives none."""
    entries = [_read_entry(entry) for entry in value] if isinstance(value, list) else []
    return entries if any(entries) else None


#
# The placeholders
#

def placeholders(text) -> list:
    """The names between braces of *text* (a string, or a table of strings: those of any
    language), each once, in the order they come."""
    texts = text.values() if isinstance(text, dict) else (text,)
    return list(dict.fromkeys(name for value in texts if isinstance(value, str)
                              for name in _PLACEHOLDER.findall(value)))


def unknown_placeholders(text) -> list:
    """The names between braces of *text* that are no placeholder: they are shown as written."""
    return [name for name in placeholders(text) if name not in PLACEHOLDERS]


def _value(name: str, costs, levels: int, taken: int, translate) -> str | None:
    """What fills the placeholder *name* in the message read once *taken* levels are taken;
    ``None`` for a name that is no placeholder."""
    if name in AMOUNTS:
        return hint_penalties.amount_text(costs, levels, taken + AMOUNTS[name], translate)
    if name == 'cost':
        return hint_penalties.level_text(costs, levels, taken + 1, translate) or translate("nothing")
    if name == 'now':
        return hint_penalties.level_text(costs, levels, taken, translate) or translate("nothing")
    if name == 'level':
        return str(taken + 1)
    if name == 'levels':
        return str(levels)
    return None


def fill(text: str, costs, levels: int, taken: int, translate) -> str:
    """The message *text* with its placeholders filled for the level after the *taken* ones of
    a question of *levels* levels whose ``hint_costs`` are *costs*; *translate*: the fixed
    texts (``hint_penalties.TEXTS``)."""
    def found(match) -> str:
        value = _value(match.group(1), costs, levels, taken, translate)
        return match.group(0) if value is None else value
    return _PLACEHOLDER.sub(found, text)


def text(question, levels: int, taken: int, resolve, translate) -> str:
    """The text shown beside the button of the hints of the question *question* (its entry in
    ``info.json``), which has *levels* levels of which *taken* were taken: the message the lab
    wrote for the next level, its placeholders filled, else the sentence of ``sre``
    (``hint_penalties.cost_text()``: also once every level is taken).  Empty when there is
    nothing to tell.

    *resolve*: a text of ``info.json`` in the language of the reader; *translate*: the fixed
    texts (``hint_penalties.TEXTS``)."""
    if not isinstance(question, dict):
        return ''
    costs = question.get(params.info_hint_costs_keyword)
    taken = max(taken, 0)
    if taken < levels:
        message = clean(question.get(params.info_hint_messages_keyword), levels)[taken]
        written = resolve(message) if message is not None else ''
        written = _one_line(written) if isinstance(written, str) else ''
        if written:
            return fill(written, costs, levels, taken, translate)
    return hint_penalties.cost_text(costs, levels, taken, translate)
