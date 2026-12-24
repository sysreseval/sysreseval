"""The evaluation table of a project, free of any Qt: the rows of the Evaluations tab of the
GUI and of the web front-end, computed from the JSON printed by ``sre eval`` (its ``grades``,
``grade_parts``, ``mark`` and ``maximum_mark`` keys).

The elements are grouped by grade part, in the registration order of the parts: a header row
spanning the table, the element rows, a "Total for <part>" subtotal row (only when the part holds
a numeric grade), then a 2 px black separator before the next non-empty group.  The elements of
no part, or of an unknown one, come last without subtotal.  A grand "Total" row follows (empty
when any element is letter-graded), then the "Mark" row when a mark is given.  The maximum of a
bonus element is shown with the word "Bonus" (:func:`SRE.common.bonus_texts`) and left out of
every subtotal and total; its grade counts.

The debug variant (``debug=True``, the debug projects) has five columns, Element / Scope /
self Grade / exo Grade / Max grade: a grade is shown in the columns of its scope only, the
subtotals and the two "Total (self)" / "Total (exo)" rows are computed per scope, and the
maximum of a subtotal reads ``a / b`` when the two scopes differ.

**The hint columns.**  When a grade element shown has a penalty rule for its hints
(``SRE.hint_penalties``; :func:`hint_columns`), two columns follow each grade column: what the
hints taken cost (``-20%`` or ``-0.5``, empty while none is taken) and the final grade, the
grade less that penalty.  Element / Grade / Hints / Final grade / Max grade for a student, whose
table reads the penalties of one scope (*scope*: the self-evaluations by default, the other
evaluations for the tables made from an archive); Element / Scope / self Grade / self Hints /
self Final / exo Grade / exo Hints / exo Final / Max grade in a debug project.  The subtotals
and totals then show the sum of the grades, the points removed and the sum of the final grades;
the mark, computed from the final grades, is written in the column of the final grade.  Without
such an element the table is the one described above, cell for cell.

Every cell carries its effective background colour (``None`` for the default one): the colour
of a grade (:func:`grade_color`), the zebra shade of every other element row of a group, the
shade of the header / total rows, black for a separator.  That colour is the one of the light
theme; the cell also names what it says (``role``: ``ok``, ``meh``, ``fail``, ``total``,
``zebra``, ``separator``), from which a front-end takes the colour of its own theme
(``SRE.theme_colors`` for the GUI, the style sheets for the web).  The fixed texts ("Total", "Mark", the
column labels...) go through the *translate* callable of the caller with the English text as
key (:data:`TEXTS`): ``QObject.tr`` of the Qt view through its own literals, gettext or the
identity elsewhere.
"""
from dataclasses import asdict, dataclass, field

from SRE import hint_penalties, params
from SRE.common import TranslatedText, bonus_texts

GRADE_OK_COLOR = "#a8f0a8"      # OK, full grade, penalty not triggered (0 of 0)
GRADE_MEH_COLOR = "#f0e8a8"     # MEH, partial grade
GRADE_FAIL_COLOR = "#f0a8a8"    # FAIL, no grade
TOTAL_COLOR = "#dde8f5"         # part headers, subtotals, totals, mark
ZEBRA_COLOR = "#f0f0f0"         # every other element row of a group
SEPARATOR_COLOR = "#000000"
SEPARATOR_HEIGHT = 2            # pixels

# What the background of a cell says (``Cell.role``): a front-end that has themes draws the
# colour its theme gives the role, ``Cell.color`` being the one of the light theme.
ROLE_OK = "ok"
ROLE_MEH = "meh"
ROLE_FAIL = "fail"
ROLE_TOTAL = "total"
ROLE_ZEBRA = "zebra"
ROLE_SEPARATOR = "separator"
ROLE_OF_COLOR = {GRADE_OK_COLOR: ROLE_OK, GRADE_MEH_COLOR: ROLE_MEH, GRADE_FAIL_COLOR: ROLE_FAIL,
                 TOTAL_COLOR: ROLE_TOTAL, ZEBRA_COLOR: ROLE_ZEBRA, SEPARATOR_COLOR: ROLE_SEPARATOR}

# Row kinds
KIND_PART_HEADER = "part_header"
KIND_ELEMENT = "element"
KIND_PART_TOTAL = "part_total"
KIND_SEPARATOR = "separator"
KIND_TOTAL = "total"
KIND_TOTAL_SELF = "total_self"
KIND_TOTAL_EXO = "total_exo"
KIND_MARK = "mark"
ROW_KINDS = (KIND_PART_HEADER, KIND_ELEMENT, KIND_PART_TOTAL, KIND_SEPARATOR, KIND_TOTAL,
             KIND_TOTAL_SELF, KIND_TOTAL_EXO, KIND_MARK)

# The English texts given to the translate callable (the keys of the catalog of the Qt view).
TEXTS = ("Element", "Scope", "Grade", "self Grade", "exo Grade", "Max grade",
         "OK", "MEH", "FAIL", "Bonus", "Total for {part}", "Total", "Total (self)", "Total (exo)",
         "Mark",
         "Hints", "Final grade", "self Hints", "self Final", "exo Hints", "exo Final")

SCOPE_LABELS = {
    params.SELF_EVAL_SCOPE: "self",
    params.EXO_EVAL_SCOPE: "exo",
    params.BOTH_EVAL_SCOPE: "both",
}


@dataclass
class Cell:
    text: str
    color: str | None = None    # background, ``#rrggbb``: the colour of the light theme
    align: str = "left"         # ``left`` | ``center`` | ``right``
    role: str | None = None     # what the background says (``ROLE_*``), from the colour

    def __post_init__(self):
        if self.role is None and self.color is not None:
            self.role = ROLE_OF_COLOR.get(self.color)


@dataclass
class Row:
    kind: str                   # one of ROW_KINDS
    cells: list[Cell] = field(default_factory=list)
    bold: bool = False
    span: bool = False          # a single cell spanning every column


def fmt_num(v) -> str:
    """A grade as text: no decimal point for a whole number (``3`` rather than ``3.0``)."""
    return str(int(v)) if v == int(v) else str(v)


def grade_color(grade_letter, grade, max_grade) -> str | None:
    """The background colour of a grade: green for OK / the full grade / a penalty not
    triggered (0 of 0), yellow for MEH / a partial grade, red otherwise; ``None`` for an
    unknown letter or a missing value."""
    if grade_letter is not None:
        return {"OK": GRADE_OK_COLOR, "MEH": GRADE_MEH_COLOR,
                "FAIL": GRADE_FAIL_COLOR}.get(grade_letter)
    if grade is None or max_grade is None:
        return None
    if grade == 0 and max_grade == 0:
        return GRADE_OK_COLOR
    if grade >= max_grade:
        return GRADE_OK_COLOR
    if grade > 0:
        return GRADE_MEH_COLOR
    return GRADE_FAIL_COLOR


def hint_columns(grades: list[dict], *, debug: bool = False, scope: int = params.SELF_EVAL_SCOPE) -> bool:
    """The table of these grade elements has the hint columns: one of them has a penalty rule
    for its hints, in the scope *scope* of a student's table, in either scope of the debug one."""
    if debug:
        return (hint_penalties.has_rule(grades, params.SELF_EVAL_SCOPE)
                or hint_penalties.has_rule(grades, params.EXO_EVAL_SCOPE))
    return hint_penalties.has_rule(grades, scope)


def header_labels(*, debug: bool, translate, hint_columns: bool = False) -> list[str]:
    """The column labels, translated; *hint_columns*: of a table that has the hint columns
    (:func:`hint_columns` of its elements)."""
    if debug and hint_columns:
        return [translate("Element"), translate("Scope"),
                translate("self Grade"), translate("self Hints"), translate("self Final"),
                translate("exo Grade"), translate("exo Hints"), translate("exo Final"),
                translate("Max grade")]
    if debug:
        return [translate("Element"), translate("Scope"), translate("self Grade"),
                translate("exo Grade"), translate("Max grade")]
    if hint_columns:
        return [translate("Element"), translate("Grade"), translate("Hints"), translate("Final grade"),
                translate("Max grade")]
    return [translate("Element"), translate("Grade"), translate("Max grade")]


def group_by_part(grades: list[dict], grade_parts: list[dict]) -> list[tuple[dict | None, list[dict]]]:
    """``[(part, elements), ..., (None, ungrouped)]`` in the registration order of the parts;
    the elements naming no part, or an unknown one, form the last group.  A second part with
    the title of an earlier one gets no element."""
    groups: dict[str, tuple[dict, list[dict]]] = {}
    for part in grade_parts:
        groups.setdefault(part.get("title", ""), (part, []))
    ungrouped: list[dict] = []
    for element in grades:
        part_title = element.get("grade_part")
        if part_title is not None and part_title in groups:
            groups[part_title][1].append(element)
        else:
            ungrouped.append(element)
    return [*groups.values(), (None, ungrouped)]


def _element_scope(element: dict) -> int:
    return int(element.get("scope", params.BOTH_EVAL_SCOPE) or params.BOTH_EVAL_SCOPE)


class _Totals:
    """Grade and maximum accumulated over elements (a part, or the whole table)."""

    def __init__(self):
        self.grade = 0.0
        self.max = 0.0
        self.removed = 0.0          # the points the hints removed
        self.has_numeric = False    # at least one numeric grade seen

    def add(self, grade, max_grade, bonus: bool, removed=0):
        if grade is not None:
            self.grade += grade
            self.removed += removed
            self.has_numeric = True
        if max_grade is not None and not bonus:
            self.max += max_grade   # the maximum of a bonus element is shown, not counted

    @property
    def final(self):
        """The sum of the final grades: the grades less what the hints removed."""
        return hint_penalties.after(self.grade, self.removed)

    def hint_cells(self) -> list[str]:
        """The texts of the two hint columns of a total row: the points removed, the sum of
        the final grades."""
        return [hint_penalties.removed_text(self.removed), fmt_num(self.final)]


def build_evaluation_rows(grades: list[dict], grade_parts: list[dict], *, mark=None,
                          maximum_mark=None, debug: bool = False, lang_priority: list[str],
                          translate, scope: int = params.SELF_EVAL_SCOPE) -> list[Row]:
    """The rows of the table (see the module docstring) for the ``grades`` / ``grade_parts``
    lists of dicts of ``sre eval``; *lang_priority* resolves the translated titles and
    descriptions, *translate* the fixed texts (:data:`TEXTS`).  *scope*: the evaluations a
    student's table is about (``params.SELF_EVAL_SCOPE`` or ``EXO_EVAL_SCOPE``), whose hint
    penalties it shows; the debug table shows both."""
    grade_parts = grade_parts or []
    with_hints = hint_columns(grades, debug=debug, scope=scope)

    def hint_cells(element: dict, of_scope: int, shown: bool, zebra) -> list[Cell]:
        """The two hint cells of an element in one scope: the penalty, the final grade."""
        if not shown or element.get("grade") is None:
            return [Cell("", zebra), Cell("", zebra)]
        final = hint_penalties.final(element, of_scope)
        return [Cell(hint_penalties.cell_text(hint_penalties.of_element(element, of_scope)), zebra),
                Cell("" if final is None else fmt_num(final),
                     grade_color(None, final, element.get("max_grade")) or zebra)]

    def text(value) -> str:
        return TranslatedText.from_value(value).resolve_priority(lang_priority)

    def label(d: dict) -> str:
        return text(d.get("description", "")) or text(d.get("title", ""))

    def total_row(kind: str, texts: list[str]) -> Row:
        return Row(kind, [Cell(t, TOTAL_COLOR) for t in texts], bold=True)

    def part_total_label(part: dict) -> str:
        return translate("Total for {part}").format(part=label(part))

    def hints_of_total(totals: _Totals) -> list[str]:
        return totals.hint_cells() if totals.has_numeric else ["", ""]

    bonus_word = translate("Bonus")
    groups = group_by_part(grades, grade_parts)
    last_group = max((i for i, (_, items) in enumerate(groups) if items), default=-1)
    rows: list[Row] = []
    total = _Totals()                       # student table
    total_self, total_exo = _Totals(), _Totals()   # debug table
    for idx, (part, items) in enumerate(groups):
        if not items:
            continue
        if part is not None:
            rows.append(Row(KIND_PART_HEADER, [Cell(label(part), TOTAL_COLOR, "center")],
                            bold=True, span=True))
        part_total, part_self, part_exo = _Totals(), _Totals(), _Totals()
        for alt, element in enumerate(items):
            zebra = ZEBRA_COLOR if alt % 2 else None
            grade_letter = element.get("grade_letter")
            grade = element.get("grade")
            max_grade = element.get("max_grade")
            bonus = bool(element.get("bonus"))
            max_text = "" if max_grade is None else fmt_num(max_grade)
            if debug:
                element_scope = _element_scope(element)
                in_self = bool(element_scope & params.SELF_EVAL_SCOPE)
                in_exo = bool(element_scope & params.EXO_EVAL_SCOPE)
                if in_self:
                    removed = hint_penalties.points(element, params.SELF_EVAL_SCOPE)
                    part_self.add(grade, max_grade, bonus, removed)
                    total_self.add(grade, max_grade, bonus, removed)
                if in_exo:
                    removed = hint_penalties.points(element, params.EXO_EVAL_SCOPE)
                    part_exo.add(grade, max_grade, bonus, removed)
                    total_exo.add(grade, max_grade, bonus, removed)
                element_label, max_text = bonus_texts(label(element), max_text, bonus, word=bonus_word)
                grade_text = "" if grade is None else fmt_num(grade)
                color = grade_color(None, grade, max_grade)
                self_cell = Cell(grade_text if in_self else "", (color or zebra) if in_self else zebra)
                exo_cell = Cell(grade_text if in_exo else "", (color or zebra) if in_exo else zebra)
                cells = [Cell(element_label, zebra), Cell(SCOPE_LABELS.get(element_scope, str(element_scope)), zebra)]
                if with_hints:
                    cells += [self_cell, *hint_cells(element, params.SELF_EVAL_SCOPE, in_self, zebra),
                              exo_cell, *hint_cells(element, params.EXO_EVAL_SCOPE, in_exo, zebra)]
                else:
                    cells += [self_cell, exo_cell]
                cells.append(Cell(max_text, zebra))
            else:
                if grade_letter is not None:
                    grade_text = (translate(grade_letter) if grade_letter in ("OK", "MEH", "FAIL")
                                  else grade_letter)
                    max_text = ""
                else:
                    grade_text = "" if grade is None else fmt_num(grade)
                    removed = hint_penalties.points(element, scope)
                    part_total.add(grade, max_grade, bonus, removed)
                    total.add(grade, max_grade, bonus, removed)
                element_label, max_text = bonus_texts(label(element), max_text, bonus, word=bonus_word)
                cells = [Cell(element_label, zebra),
                         Cell(grade_text, grade_color(grade_letter, grade, max_grade) or zebra)]
                if with_hints:
                    cells += hint_cells(element, scope, grade_letter is None, zebra)
                cells.append(Cell(max_text, zebra))
            rows.append(Row(KIND_ELEMENT, cells))

        if part is not None:
            if debug and (part_self.has_numeric or part_exo.has_numeric):
                if part_self.has_numeric and part_exo.has_numeric:
                    max_text = (fmt_num(part_self.max) if part_self.max == part_exo.max
                                else f"{fmt_num(part_self.max)} / {fmt_num(part_exo.max)}")
                else:
                    max_text = fmt_num(part_self.max if part_self.has_numeric else part_exo.max)
                rows.append(total_row(KIND_PART_TOTAL, [
                    part_total_label(part), "",
                    fmt_num(part_self.grade) if part_self.has_numeric else "",
                    *(hints_of_total(part_self) if with_hints else []),
                    fmt_num(part_exo.grade) if part_exo.has_numeric else "",
                    *(hints_of_total(part_exo) if with_hints else []),
                    max_text]))
            elif not debug and part_total.has_numeric:
                rows.append(total_row(KIND_PART_TOTAL, [
                    part_total_label(part), fmt_num(part_total.grade),
                    *(hints_of_total(part_total) if with_hints else []),
                    fmt_num(part_total.max)]))
        if idx != last_group:
            rows.append(Row(KIND_SEPARATOR, [Cell("", SEPARATOR_COLOR)], span=True))

    mark_text = None
    if mark is not None:
        mark_text = str(mark) if maximum_mark is None else f"{mark} / {maximum_mark}"
    if debug and with_hints:
        rows.append(total_row(KIND_TOTAL_SELF, [translate("Total (self)"), "", fmt_num(total_self.grade),
                                                *total_self.hint_cells(), "", "", "",
                                                fmt_num(total_self.max)]))
        rows.append(total_row(KIND_TOTAL_EXO, [translate("Total (exo)"), "", "", "", "",
                                               fmt_num(total_exo.grade), *total_exo.hint_cells(),
                                               fmt_num(total_exo.max)]))
        if mark_text is not None:
            # the mark counts the final grades: it is written in that column
            rows.append(total_row(KIND_MARK, [translate("Mark"), "", "", "", mark_text, "", "", "", ""]))
    elif debug:
        rows.append(total_row(KIND_TOTAL_SELF, [translate("Total (self)"), "",
                                                fmt_num(total_self.grade), "", fmt_num(total_self.max)]))
        rows.append(total_row(KIND_TOTAL_EXO, [translate("Total (exo)"), "", "",
                                               fmt_num(total_exo.grade), fmt_num(total_exo.max)]))
        if mark_text is not None:
            rows.append(total_row(KIND_MARK, [translate("Mark"), "", mark_text, "", ""]))
    else:
        has_letter = any(e.get("grade_letter") is not None for e in grades)
        blank = ["", ""] if with_hints else []
        if grades and not has_letter:
            rows.append(total_row(KIND_TOTAL, [translate("Total"), fmt_num(total.grade),
                                               *(total.hint_cells() if with_hints else []),
                                               fmt_num(total.max)]))
        else:
            rows.append(total_row(KIND_TOTAL, [translate("Total"), "", *blank, ""]))
        if mark_text is not None:
            if with_hints:
                rows.append(total_row(KIND_MARK, [translate("Mark"), "", "", mark_text, ""]))
            else:
                rows.append(total_row(KIND_MARK, [translate("Mark"), mark_text, ""]))
    return rows


def rows_to_json(rows: list[Row]) -> list[dict]:
    """The rows as plain dicts (``json.dumps`` ready): ``{"kind", "bold", "span", "cells":
    [{"text", "color", "align", "role"}, ...]}``."""
    return [asdict(row) for row in rows]
