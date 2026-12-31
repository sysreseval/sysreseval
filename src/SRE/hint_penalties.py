"""Hint penalties: what the hints a student took cost on the grade elements.

A lab gives hints in the descriptions of its questions (``hint()``).  They are free unless the lab
declares penalties, with the attribute ``hint_penalties`` for all its grade elements and with
``add_grade_element(..., hint_penalties=)`` for one of them::

    hint_penalties = ["20%", "35%", "50%"]      # level 1, level 2, level 3
    hint_penalties = [0.5, 1]                    # points
    hint_penalties = {"self": ["10%"], "exo": ["20%", "35%", "50%"]}

A list has one value per level of hints: the **whole** penalty once that level is taken (levels 1
and 2 taken with the first list above: 35 %), a level beyond the list taking its last value.  A
value is a percentage of the grade obtained (``"20%"``) or a number of points; a list holds one
kind and never decreases.  A table gives one list per scope (``"self"``: the self-evaluations,
``"exo"``: the others), a scope it leaves out being free; a list alone holds for both.  An empty
list is free.

A penalty applies to a grade element for the hints of the questions that element names
(``add_grade_element(..., hints=)``; with the lab attribute ``hint_penalties_by_order`` an
element that names none takes the questions registered just before it).  Several questions add
up.  A penalty never takes more than the grade obtained, and takes nothing from a grade of 0 or
below; an element whose maximum is 0 (one that only takes points off) has no penalty at all.

What an evaluation computes is stored with the element, under ``params.hint_penalty_keyword``,
only for an element a rule applies to::

    {"self": {"kind": "percent", "value": 35, "points": 1.05},
     "exo":  {"kind": "points",  "value": 1,  "points": 1}}

``value`` is what the levels taken give (35 %, 1 point), ``points`` what is removed from the
grade of the element, which stays the grade obtained: the grade that counts in a scope is
``grade - points`` (:func:`final`).  A scope is there when the element is graded in it and has a
list for it, also while no hint is taken (``value`` and ``points`` 0).

``info.json`` tells, per question whose hints have a cost, what each level costs
(``params.info_hint_costs_keyword``, :func:`costs`), from which the student's interface writes
the text shown beside the button of the hints (:func:`cost_text`), unless the lab wrote that
text itself (``hint_messages.py``, which fills the placeholders of such a message with
:func:`level_text` and :func:`amount_text`).

This module imports nothing from SRE but ``params`` (``titles_settings`` checks the attribute
with it, the web agent writes the text with it).
"""
import math
import re

from . import params

SELF = params.hint_penalty_self_keyword
EXO = params.hint_penalty_exo_keyword
#: the scopes, each with its bit in the scope of a grade element
SCOPES = ((SELF, params.SELF_EVAL_SCOPE), (EXO, params.EXO_EVAL_SCOPE))
KIND = params.hint_penalty_kind_keyword
VALUE = params.hint_penalty_value_keyword
POINTS = params.hint_penalty_points_keyword
PERCENT = params.hint_penalty_percent
IN_POINTS = params.hint_penalty_points
KINDS = (PERCENT, IN_POINTS)
MAX_LEVELS = 99         # the highest level of a hint (instructor_text.MAX_HINT_LEVEL)

#: What is expected of the attribute, for the messages about a value that is not that.
EXPECTED = ('a list of penalties is expected, one per level of hints ("20%" or a number of points), '
            'or a table {"self": list, "exo": list}')

# The English texts given to the translate callable of cost_text(), of level_text() and of
# amount_text() (the keys of the catalogs).  The last one is the amount of a penalty alone
# ("20%"), in a message a lab wrote (hint_messages.py).
TEXTS = ("Penalty with this hint: {cost}",
         "Penalty with this hint: {cost} (now: {now})",
         "Penalty of the hints taken: {now}",
         "-{value}% of the points of this question",
         "-{value} on the grade of this question",
         "-{value} on each of the {count} graded elements of this question",
         "-{value}% (graded elements: {count})",
         "-{value} (graded elements: {count})",
         "nothing",
         "{self_cost} in a self-evaluation, {exo_cost} in an evaluation by the instructor",
         "{value}%")

_PERCENTAGE = re.compile(r'\s*(\d+(?:\.\d+)?)\s*%\s*\Z')


class PenaltyError(ValueError):
    """A value that is no penalty of hints; the message says what is wrong with it."""


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _is_amount(value) -> bool:
    """A grade: a number, or a boolean a lab gave as one (1 or 0)."""
    return isinstance(value, (int, float)) and math.isfinite(value)


def _number(value):
    """*value* to the hundredth, a whole number as an ``int`` (20 rather than 20.0)."""
    value = round(value, 2)
    return int(value) if value == int(value) else value


def fmt(value) -> str:
    """A number as text: no decimal point for a whole number."""
    return str(int(value)) if value == int(value) else str(value)


#
# The grammar
#

def _scale(value):
    """The list *value* as a scale: ``(kind, (value of level 1, value of level 2, ...))``;
    ``None`` for an empty list (free)."""
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise PenaltyError(f"{value!r}: {EXPECTED}")
    if len(value) > MAX_LEVELS:
        raise PenaltyError(f"a list of {len(value)} penalties: a question has at most {MAX_LEVELS} levels of hints")
    kinds, numbers = [], []
    for item in value:
        if isinstance(item, str):
            found = _PERCENTAGE.match(item)
            if found is None:
                raise PenaltyError(f'{item!r}: a percentage is written "20%", points as a number')
            number = float(found.group(1))
            if number > 100:
                raise PenaltyError(f"{item!r}: a percentage is 100 at most")
            kinds.append(PERCENT)
        elif _is_number(item) and item >= 0:
            number = item
            kinds.append(IN_POINTS)
        else:
            raise PenaltyError(f'{item!r}: a penalty is a percentage ("20%") or a number of points, 0 or more')
        numbers.append(_number(number))
    if len(set(kinds)) > 1:
        raise PenaltyError(f"{list(value)!r}: percentages and points in one list (a list holds one kind)")
    if any(later < earlier for earlier, later in zip(numbers, numbers[1:])):
        raise PenaltyError(f"{list(value)!r}: the penalty of a level is the whole penalty once that level is taken; "
                           f"it never decreases")
    if not numbers:
        return None
    return kinds[0], tuple(numbers)


def parse(value) -> dict:
    """The penalties *value* (what a lab writes: a list, or a table of lists per scope) as
    ``{"self": scale, "exo": scale}``, a scale being ``(kind, values)`` or ``None`` (free).
    :class:`PenaltyError` for anything else."""
    if isinstance(value, dict):
        for name in value:
            if name not in (SELF, EXO):
                raise PenaltyError(f'{name!r}: the scopes of a table of penalties are "{SELF}" and "{EXO}"')
        return {name: _scale(value[name]) if name in value else None for name, _ in SCOPES}
    scale = _scale(value)
    return {name: scale for name, _ in SCOPES}


def fault(value) -> str | None:
    """What is wrong with the penalties *value*; ``None`` when they can be read."""
    try:
        parse(value)
    except PenaltyError as e:
        return str(e)
    return None


def is_free(scales) -> bool:
    """No scope of the parsed penalties *scales* has a list (``None``: no penalties at all)."""
    return not scales or all(scales.get(name) is None for name, _ in SCOPES)


#
# The computation
#

def gives_points(max_grade) -> bool:
    """A grade element with this maximum can give points, which a hint can cost: not the
    elements of maximum 0 (those that only take points off)."""
    return _is_amount(max_grade) and max_grade > 0


def at_level(scale, level: int):
    """What the scale gives once *level* levels are taken: 0 for none, the last value beyond
    the list."""
    values = scale[1]
    if level <= 0:
        return 0
    return values[min(level, len(values)) - 1]


def entry(scale, levels, grade) -> dict:
    """The penalty of one grade element in one scope: *scale* its list there, *levels* the
    levels taken of each question it names, *grade* the grade obtained."""
    kind = scale[0]
    value = sum(at_level(scale, level) for level in levels)
    earned = grade if _is_amount(grade) and grade > 0 else 0
    if kind == PERCENT:
        value = min(value, 100)
        removed = earned * value / 100
    else:
        removed = min(value, earned)
    return {KIND: kind, VALUE: _number(value), POINTS: _number(removed)}


#
# Reading what an evaluation stored
#

def entry_of(penalty, scope: int) -> dict | None:
    """The entry of the scope *scope* (``params.SELF_EVAL_SCOPE`` or ``EXO_EVAL_SCOPE``) of the
    penalty of a grade element; ``None`` without one, and for anything that is not one."""
    if not isinstance(penalty, dict):
        return None
    found = penalty.get(SELF if scope == params.SELF_EVAL_SCOPE else EXO)
    if not isinstance(found, dict) or found.get(KIND) not in KINDS:
        return None
    if not _is_number(found.get(VALUE)) or not _is_number(found.get(POINTS)):
        return None
    if found[VALUE] < 0 or found[POINTS] < 0:
        return None
    return found


def clean(penalty) -> dict | None:
    """The penalty of a grade element as read in an archive or in a record of one: its entries
    that are well formed, with their three keys; ``None`` when it has none."""
    result = {}
    for name, bit in SCOPES:
        found = entry_of(penalty, bit)
        if found is not None:
            result[name] = {KIND: found[KIND], VALUE: found[VALUE], POINTS: found[POINTS]}
    return result or None


def with_penalty(target: dict, element) -> dict:
    """*target* (the copy of a grade element that a report or the web site keeps) with the
    penalty of *element* under the same key, when it has one: nothing is added for an element
    without a rule, whose copy is the one of before."""
    penalty = clean(element.get(params.hint_penalty_keyword)) if isinstance(element, dict) else None
    if penalty is not None:
        target[params.hint_penalty_keyword] = penalty
    return target


def of_element(element, scope: int) -> dict | None:
    """The entry of the scope *scope* of the grade element *element* (a dict, as an evaluation
    prints it and an archive stores it); ``None`` when no rule applies to it there."""
    if not isinstance(element, dict):
        return None
    return entry_of(element.get(params.hint_penalty_keyword), scope)


def removed(penalty, scope: int):
    """The points the penalty of a grade element removes in the scope *scope*; 0 without one."""
    found = entry_of(penalty, scope)
    return found[POINTS] if found is not None else 0


def points(element, scope: int):
    """The points removed from the grade of the element *element* in the scope *scope*."""
    found = of_element(element, scope)
    return found[POINTS] if found is not None else 0


def after(grade, taken_off):
    """*grade* once *taken_off* points are removed: the grade itself when nothing is."""
    if grade is None or not taken_off:
        return grade
    return round(grade - taken_off, 6)


def final(element, scope: int):
    """The grade of the element that counts in the scope *scope*: the grade obtained less the
    penalty of the hints; ``None`` for an element without a numeric grade."""
    grade = element.get('grade') if isinstance(element, dict) else None
    if not _is_amount(grade):
        return None
    return after(grade, points(element, scope))


def has_rule(elements, scope: int) -> bool:
    """A grade element of *elements* has a penalty rule in the scope *scope*."""
    return any(of_element(element, scope) is not None for element in elements or ())


def removed_in(elements, scope: int):
    """The points the hints removed from the grades of an evaluation, in the scope *scope*
    (*elements*: its grade elements, as dicts); ``None`` when none of them has a penalty rule
    there: not the 0 of a student who took no hint."""
    if not has_rule(elements, scope):
        return None
    return _number(sum(points(element, scope) for element in elements
                       if isinstance(element, dict) and _is_amount(element.get('grade'))))


def cell_text(found) -> str:
    """The penalty of an entry as the cell of a table: ``-20%`` or ``-0.5``; empty without an
    entry and while no hint is taken."""
    if found is None or not found[VALUE]:
        return ''
    return f"-{fmt(found[VALUE])}%" if found[KIND] == PERCENT else f"-{fmt(found[VALUE])}"


def log_note(penalty) -> str | None:
    """The penalty of a grade element for the line of that element in the operations log:
    ``hints: self -10% = -0.3, exo -35% = -1.05``; ``None`` while no hint is taken."""
    parts = []
    for name, bit in SCOPES:
        found = entry_of(penalty, bit)
        if found is not None and found[VALUE]:
            parts.append(f"{name} {cell_text(found)} = -{fmt(found[POINTS])}")
    return f"hints: {', '.join(parts)}" if parts else None


def removed_text(taken_off) -> str:
    """Points removed as the cell of a total: ``-1.6``; empty for none."""
    if not taken_off:
        return ''
    return f"-{fmt(_number(taken_off))}"


#
# What the hints of a question cost
#

def costs(rules, levels: int) -> dict | None:
    """What each level of the hints of a question costs, for ``info.json``.  *rules*: one
    ``(scope of the element, its parsed penalties)`` per grade element that names the question;
    *levels*: how many levels the question has.  Per scope that has a cost, one list per level:
    the groups ``[kind, value, number of grade elements]`` of the elements that lose the same.
    ``None`` when the hints of the question cost nothing."""
    result = {}
    for name, bit in SCOPES:
        scales = [scales[name] for scope, scales in rules if scope & bit and scales.get(name) is not None]
        per_level = []
        for level in range(1, levels + 1):
            counts = {}
            for scale in scales:
                value = at_level(scale, level)
                if value:
                    counts[(scale[0], value)] = counts.get((scale[0], value), 0) + 1
            per_level.append([[kind, value, count] for (kind, value), count in sorted(counts.items())])
        if any(per_level):
            result[name] = per_level
    return result or None


def _clean_costs(value, levels: int) -> dict:
    """The costs of a question as read in ``info.json``, a scope that is not what :func:`costs`
    writes left out."""
    if not isinstance(value, dict):
        return {}
    result = {}
    for name, _ in SCOPES:
        per_level = value.get(name)
        if not isinstance(per_level, list) or len(per_level) < levels:
            continue
        if all(isinstance(groups, list) and all(_is_group(group) for group in groups) for groups in per_level):
            result[name] = per_level
    return result


def _is_group(group) -> bool:
    return (isinstance(group, (list, tuple)) and len(group) == 3 and group[0] in KINDS
            and _is_number(group[1]) and group[1] > 0
            and isinstance(group[2], int) and not isinstance(group[2], bool) and group[2] >= 1)


def _groups_text(groups, translate) -> str:
    """The penalty of one level in one scope as words; empty when it is nothing."""
    if not groups:
        return ''
    if len(groups) == 1:
        kind, value, count = groups[0]
        if kind == PERCENT:
            return translate("-{value}% of the points of this question").format(value=fmt(value))
        if count == 1:
            return translate("-{value} on the grade of this question").format(value=fmt(value))
        return translate("-{value} on each of the {count} graded elements of this question").format(
            value=fmt(value), count=count)
    return ", ".join(
        (translate("-{value}% (graded elements: {count})") if kind == PERCENT
         else translate("-{value} (graded elements: {count})")).format(value=fmt(value), count=count)
        for kind, value, count in groups)


def _level_words(scopes: dict, level: int, translate) -> str:
    """The penalty once *level* levels are taken, as words, *scopes* being the costs of a
    question as :func:`_clean_costs` gives them; empty when it is nothing."""
    if level <= 0:
        return ''
    texts = {name: _groups_text(scopes[name][level - 1], translate) if name in scopes else ''
             for name, _ in SCOPES}
    if texts[SELF] == texts[EXO]:
        return texts[SELF]
    nothing = translate("nothing")
    return translate("{self_cost} in a self-evaluation, {exo_cost} in an evaluation by the instructor").format(
        self_cost=texts[SELF] or nothing, exo_cost=texts[EXO] or nothing)


def cost_text(costs_of_question, levels: int, taken: int, translate) -> str:
    """The text shown beside the button of the hints of a question: what the next level costs
    and what the levels taken already cost; once every level is taken, what they cost.  Empty
    when the hints of the question cost nothing.

    *costs_of_question*: the ``hint_costs`` of the question in ``info.json``; *levels* and
    *taken*: how many levels it has and how many were taken; *translate*: the fixed texts
    (:data:`TEXTS`)."""
    scopes = _clean_costs(costs_of_question, levels)
    if not scopes or levels <= 0:
        return ''
    taken = max(0, min(taken, levels))
    now = _level_words(scopes, taken, translate)
    if taken >= levels:
        return translate("Penalty of the hints taken: {now}").format(now=now) if now else ''
    cost = _level_words(scopes, taken + 1, translate)
    if not cost:
        return ''
    if now:
        return translate("Penalty with this hint: {cost} (now: {now})").format(cost=cost, now=now)
    return translate("Penalty with this hint: {cost}").format(cost=cost)


#
# The cost of one level, for a message a lab wrote (hint_messages.py)
#

def costly_levels(costs_of_question, levels: int) -> list:
    """Per level of the hints of a question, whether the penalty once that level is taken is
    something, in a self-evaluation or in the other evaluations (*costs_of_question*: its
    ``hint_costs``, ``None`` for a question whose hints are free)."""
    scopes = _clean_costs(costs_of_question, levels)
    return [any(scopes[name][level] for name in scopes) for level in range(max(levels, 0))]


def level_text(costs_of_question, levels: int, level: int, translate) -> str:
    """The penalty of the hints of a question once *level* of its *levels* levels are taken, as
    the words of :func:`cost_text` (``-40% of the points of this question``); empty when it is
    nothing."""
    scopes = _clean_costs(costs_of_question, levels)
    if not scopes or levels <= 0:
        return ''
    return _level_words(scopes, min(level, levels), translate)


def _amount(scopes: dict, level: int):
    """``(kind, value)`` of the penalty once *level* levels are taken when it is one number,
    the same in a self-evaluation and in the others: a percentage (of however many grade
    elements, which need not be as many in a self-evaluation as in the others: an element may
    be graded in one of them only), or points taken from one grade element; ``(kind, 0)`` for
    no penalty where every level that costs is of that one kind.  ``None`` when one number
    does not tell it."""
    kinds = {group[0] for per_level in scopes.values() for groups in per_level for group in groups}
    if len(kinds) != 1:
        return None
    kind = next(iter(kinds))
    if level <= 0:
        return kind, 0
    values = []
    for name, _ in SCOPES:
        groups = scopes[name][level - 1] if name in scopes else []
        if len(groups) > 1:
            return None
        if groups and kind == IN_POINTS and groups[0][2] != 1:
            return None
        values.append(groups[0][1] if groups else 0)
    if values[0] != values[1]:
        return None
    return kind, values[0]


def is_one_amount(costs_of_question, levels: int, level: int) -> bool:
    """One number tells the penalty of the hints of a question once *level* levels are taken
    (what :func:`amount_text` writes; else it writes the words of :func:`level_text`)."""
    scopes = _clean_costs(costs_of_question, levels)
    return bool(scopes) and levels > 0 and _amount(scopes, min(level, levels)) is not None


def amount_text(costs_of_question, levels: int, level: int, translate) -> str:
    """The penalty of the hints of a question once *level* of its *levels* levels are taken, as
    its amount alone: ``40%`` or ``0.5``, ``0%`` or ``0`` for none.  When one number does not
    tell it (another penalty in a self-evaluation than in the other evaluations, grade elements
    that lose differently, points taken from several of them, a question whose hints are free):
    the words of :func:`level_text`, ``nothing`` for none."""
    scopes = _clean_costs(costs_of_question, levels)
    level = min(level, levels)
    amount = _amount(scopes, level) if scopes and levels > 0 else None
    if amount is None:
        return (_level_words(scopes, level, translate) if scopes and levels > 0 else '') or translate("nothing")
    kind, value = amount
    return translate("{value}%").format(value=fmt(value)) if kind == PERCENT else fmt(value)
