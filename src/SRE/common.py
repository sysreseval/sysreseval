import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, asdict, field
from typing import List

import msgpack
from enum import Enum

from . import access, hint_messages, params
from .exam_self_evals import allowed_number
from .instructor_text import strip_instructor, unwrap_instructor

# graphviz node sizes (inches) of the icons of the schema (GUI and export PDF)
SWITCH_ICON_SIZE = ("0.5", "0.5")
NETWORK_ICON_SIZE = ("1.0", "0.6")      # a network drawn as an icon of params.network_shape_icons (a cloud)


def icon_node_attrs(image: str, color: str | None, width: str, height: str) -> dict:
    """Graphviz attributes of a network drawn as an icon with its label below: a box filled with
    its colour behind the image when it has one, nothing otherwise."""
    attrs = {"image": image, "labelloc": "b", "width": width, "height": height,
             "fixedsize": "true", "imagescale": "true", "fontsize": "16"}
    if color:
        attrs.update(shape="box", style="filled", fillcolor=color)
    else:
        attrs["shape"] = "none"
    return attrs


class TranslatedText(dict):
    """A dict subclass holding translations keyed by language code (e.g. 'en', 'fr').

    Use ``resolve(lang)`` to get the text for a specific language, falling back to the
    first available translation.  ``from_value`` ensures backward-compat with plain strings.
    """

    def resolve(self, lang: str, fallback: str = '') -> str:
        return self.get(lang) or next(iter(self.values()), fallback)

    def resolve_priority(self, langs: list, fallback: str = '') -> str:
        """Return the first translation found in the priority list, or first available."""
        for lang in langs:
            if self.get(lang):
                return self[lang]
        return next(iter(self.values()), fallback)

    def __add__(self, other) -> 'TranslatedText':
        if isinstance(other, str):
            return TranslatedText({lang: self[lang] + other for lang in self})
        if not isinstance(other, TranslatedText):
            return NotImplemented
        if not self:
            return TranslatedText(other)
        if not other:
            return TranslatedText(self)
        # Merge mismatched language sets gracefully (partial translations): take
        # the union of languages, falling back to each side's default-language
        # (first-key) value for a language that side lacks.
        self_default = next(iter(self.values()))
        other_default = next(iter(other.values()))
        langs = list(dict.fromkeys((*self, *other)))
        return TranslatedText({
            lang: self.get(lang, self_default) + other.get(lang, other_default)
            for lang in langs
        })

    def __radd__(self, other) -> 'TranslatedText':
        if isinstance(other, str):
            return TranslatedText({lang: other + self[lang] for lang in self})
        return NotImplemented

    def format(self, **kwargs) -> 'TranslatedText':
        """Apply str.format(**kwargs) to every language value."""
        return TranslatedText({lang: text.format(**kwargs) for lang, text in self.items()})

    @classmethod
    def from_value(cls, v, default_lang: str = 'en') -> 'TranslatedText':
        if isinstance(v, cls):
            return v
        if isinstance(v, dict):
            return cls(v)
        return cls({default_lang: str(v)}) if v else cls()


def _tt_hash_str(v) -> str:
    """Stable string representation of a TranslatedText (or plain str) for hashing.  The
    instructor fragments are left out: a hash is the same in and out of the instructor mode."""
    return json.dumps(dict(sorted(strip_instructor(TranslatedText.from_value(v)).items())), ensure_ascii=False)


def _question_hash_str(v, default_language: str | None = None) -> str:
    """What a text of a question (``TranslatedText`` or plain str) gives to the hash of the
    question: its text in one language only, so that adding or changing a translation never
    changes the hash.  The language is *default_language* (the ``default_language`` of the lab)
    when the text has a non-empty entry for it, else the first language of the text (the source
    language of ``tr()``): the rule of ``TranslatedText.resolve()``.  The instructor fragments
    are left out, as in :func:`_tt_hash_str`, whose string this one equals for a text in a
    single language."""
    text = strip_instructor(TranslatedText.from_value(v))
    if not text:
        return json.dumps({})
    lang = default_language if text.get(default_language) else next(iter(text))
    return json.dumps({lang: text[lang]}, ensure_ascii=False)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode('UTF-8')).hexdigest()


def _count(value) -> int:
    """*value* as a count: a non-negative integer, 0 for anything else."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


QUESTION_HASH_SEPARATOR = '--'      # between the texts of a question in the input of its hash


class QuestionType(Enum):
    DUMMY = 0
    TEXT = 1
    FORM = 2


class Question:
    """Abstract base for all question types (TEXT, FORM, DUMMY)."""

    def __init__(self, title, description, question_hash, order, question_type):
        self.title = title
        self.description = description
        self.question_hash = question_hash
        self.legacy_hash = None
        self.order = order
        self.question_type = question_type
        # the hints of the question: how many levels its description has, how many the student
        # took.  Like legacy_hash they are no fields; InfoLab writes them into info.json for a
        # question that has hints, and for no other
        self.hints = 0
        self.hints_used = 0
        # how many of the levels taken were taken in another project of the lab of the student
        # (`sre transfer-hints`): in info.json only when there is one
        self.hints_transferred = 0
        # what each level of its hints costs on the grade elements (hint_penalties.costs());
        # None: they are free.  No field either: in info.json only for a question whose hints cost
        self.hint_costs = None
        # the messages the lab wrote for the text beside the button of its hints, one entry per
        # level (hint_messages.of_question()); None: the sentences of sre.  No field either: in
        # info.json only for a question that has one
        self.hint_messages = None

    def _set_hints(self, values: dict):
        """Take the hint counts of a question read back from ``info.json`` (*values*: what its
        constructor was given beyond its fields), the costs of its hints and the messages of
        the lab about them."""
        self.hints = _count(values.get(params.info_hints_keyword))
        self.hints_used = _count(values.get(params.info_hints_used_keyword))
        self.hints_transferred = min(_count(values.get(params.info_hints_transferred_keyword)), self.hints_used)
        costs = values.get(params.info_hint_costs_keyword)
        self.hint_costs = costs if isinstance(costs, dict) and costs else None
        self.hint_messages = hint_messages.stored(values.get(params.info_hint_messages_keyword))

    def _set_hashes(self, parts, question_hash, default_language):
        """Set ``question_hash`` and ``legacy_hash`` of a question identified by the texts
        *parts* (its title, or its title and its description).

        ``question_hash`` is *question_hash* when given (``hash=`` of the lab, or the hash of a
        stored question), else the SHA-256 of the texts in the default language
        (:func:`_question_hash_str`).  ``legacy_hash`` is the hash the question had when every
        language counted (:func:`_tt_hash_str`), under which the answers files and the archives
        written at that time store its answer; ``None`` when it is the same hash or when the
        hash was given.  It is not a field: it is neither serialized nor written to
        ``info.json``."""
        self.legacy_hash = None
        if question_hash is not None:
            self.question_hash = question_hash
            return
        self.question_hash = _sha256(QUESTION_HASH_SEPARATOR.join(
            _question_hash_str(part, default_language) for part in parts))
        legacy_hash = _sha256(QUESTION_HASH_SEPARATOR.join(_tt_hash_str(part) for part in parts))
        if legacy_hash != self.question_hash:
            self.legacy_hash = legacy_hash



@dataclass
class QuestionText(Question):
    """A free-text answer question.  Hash is derived from *title* (its text in
    *default_language*, see :func:`_question_hash_str`) if not provided."""

    title: TranslatedText | str
    description: TranslatedText | str
    question_hash: str
    order: int
    question_type: int = QuestionType.TEXT.value

    def __init__(self, title, description='', question_hash=None, order=None, default_language=None,
                 **kwargs):
        super().__init__(title, description, question_hash, order, question_type=QuestionType.TEXT)
        self._set_hashes((title,), question_hash, default_language)
        self._set_hints(kwargs)
        self.question_type = QuestionType.TEXT.value

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, json_data: str) -> "QuestionText":
        d = json.loads(json_data)
        if isinstance(d.get('title'), dict):
            d['title'] = TranslatedText(d['title'])
        if isinstance(d.get('description'), dict):
            d['description'] = TranslatedText(d['description'])
        return cls(**d)


@dataclass
class QuestionDummy(Question):
    """A display-only block (no answer input).  Hash derived from title + description (their
    texts in *default_language*, see :func:`_question_hash_str`)."""

    title: TranslatedText | str
    description: TranslatedText | str
    question_hash: str
    order: int
    question_type: int = QuestionType.DUMMY.value

    def __init__(self, title, description, question_hash=None, order=None, default_language=None,
                 **kwargs):
        super().__init__(title, description, question_hash, order, question_type=QuestionType.DUMMY)
        self._set_hashes((title, description), question_hash, default_language)
        self._set_hints(kwargs)
        self.question_type = QuestionType.DUMMY.value

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, json_data: str) -> "QuestionDummy":
        d = json.loads(json_data)
        if isinstance(d.get('title'), dict):
            d['title'] = TranslatedText(d['title'])
        if isinstance(d.get('description'), dict):
            d['description'] = TranslatedText(d['description'])
        return cls(**d)


@dataclass
class QuestionForm(Question):
    """A structured-form question with ``@@{field:spec}@@`` inline markers.

    ``fields`` is a list of dicts, one per marker: ``{"name": str, "regex": str}`` for a
    single-line text input, ``{"name": str, "lines": int}`` for a multi-line text input
    (spec ``+`` or ``+N``, see ``form_field_lines()``), ``{"name": str, "choices": [...]}`` for
    a dropdown and ``{"name": str, "checkbox": bool}`` for a checkbox (its default state).
    """

    title: TranslatedText | str
    description: TranslatedText | str
    question_hash: str
    order: int
    fields: list  # [{"name": str, "regex": str}, ...]
    question_type: int = QuestionType.FORM.value

    def __init__(self, title, description, question_hash=None, order=None, fields=None,
                 default_language=None, **kwargs):
        super().__init__(title, description, question_hash, order, question_type=QuestionType.FORM)
        self._set_hashes((title, description), question_hash, default_language)
        self._set_hints(kwargs)
        self.fields = fields or []
        self.question_type = QuestionType.FORM.value

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, json_data: str) -> "QuestionForm":
        d = json.loads(json_data)
        if isinstance(d.get('title'), dict):
            d['title'] = TranslatedText(d['title'])
        if isinstance(d.get('description'), dict):
            d['description'] = TranslatedText(d['description'])
        return cls(**d)


FORM_MULTILINE_PREFIX = '+'


def form_field_lines(spec: str) -> int | None:
    """Visible lines of a multi-line form field spec (``+`` or ``+N``), None for any other spec.

    ``+`` and ``+0`` give ``params.default_form_field_lines``; what follows the digits is ignored.
    The one definition of the grammar, shared by ``Grade0.question_form()`` and the GUI forms.
    """
    if not spec.startswith(FORM_MULTILINE_PREFIX):
        return None
    m = re.match(r'\s*(\d*)', spec[len(FORM_MULTILINE_PREFIX):])
    return int(m.group(1) or 0) or params.default_form_field_lines


@dataclass
class GradeElement:
    """One entry in a grade rubric.

    Either numeric (``grade`` / ``max_grade``) or letter-graded (``grade_letter`` ∈ OK/MEH/FAIL).
    Call ``to_grade_letter()`` to convert a numeric element to its letter equivalent.

    ``scope`` is a bitmask: bit 0 (SELF_EVAL_SCOPE=1) makes the element visible in
    user-triggered self-eval (``sre eval --auto-eval``); bit 1 (EXO_EVAL_SCOPE=2)
    makes it visible in non-user-triggered eval, ``sre outline`` and ``sre sheet``.
    Default 3 (BOTH_EVAL_SCOPE) means visible in both.
    """

    title: str
    max_grade: float | None = None
    grade: float | None = None
    grade_letter: str | None = None
    description: TranslatedText | str = ""
    scope: int = 3
    grade_part: str | None = None
    bonus: bool = False  # the grade counts in the totals, the max_grade does not
    # what the hints taken cost on this element, per scope (SRE/hint_penalties.py): the points
    # they remove from `grade`, which stays the grade obtained.  None: no rule applies to it
    hint_penalty: dict | None = None

    def to_dict(self) -> dict:
        """The element as it is printed and stored; the penalty of the hints only when a rule
        applies (the element of a lab without penalties is the one of before)."""
        d = asdict(self)
        if d[params.hint_penalty_keyword] is None:
            del d[params.hint_penalty_keyword]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "GradeElement":
        d = dict(d)
        if isinstance(d.get('description'), dict):
            d['description'] = TranslatedText(d['description'])
        return cls(**d)

    def pack(self) -> bytes:
        return msgpack.packb(self.to_dict(), use_bin_type=True)

    @classmethod
    def unpack(cls, data: bytes) -> "GradeElement":
        return cls.from_dict(msgpack.unpackb(data, raw=False))

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_json(cls, s: str) -> "GradeElement":
        d = json.loads(s)
        if isinstance(d.get('description'), dict):
            d['description'] = TranslatedText(d['description'])
        return cls(**d)

    def to_grade_letter(self) -> "GradeElement":
        """The element as a letter: OK for the full grade, MEH for a part of it, FAIL for none.
        The letter is the one of the grade obtained: the penalty of the hints is not carried."""
        if self.grade == self.max_grade:
            letter = "OK"
        elif self.grade is not None and self.grade != 0:
            letter = "MEH"
        else:
            letter = "FAIL"
        return GradeElement(title=self.title, max_grade=None, grade=None, grade_letter=letter,
                            description=self.description, scope=self.scope,
                            grade_part=self.grade_part, bonus=self.bonus)


def bonus_texts(label: str, max_text: str, bonus: bool, in_prefix: bool = False,
                word: str = "Bonus") -> tuple[str, str]:
    """The ``(label, max)`` texts of the row of a grade element in a report.

    Unchanged unless *bonus*: then the maximum reads ``"2 (Bonus)"`` (``"(Bonus)"`` when
    *max_text* is empty, e.g. in letter mode), or, with *in_prefix*, the label reads
    ``"Bonus: label"`` and the maximum is left untouched (``--bonus-in-prefix`` of
    ``sre outline`` / ``sre sheet`` / ``sre watch``).  *word* is the already translated
    "Bonus" of the caller (gettext, ``QObject.tr``).
    """
    if not bonus:
        return label, max_text
    if in_prefix:
        return f"{word}: {label}", max_text
    return label, f"{max_text} ({word})".strip()


@dataclass
class GradePart:
    """A named group of GradeElements with a shared title and description.

    Lab code registers parts via ``Grade.add_grade_part()`` and associates
    each :class:`GradeElement` with one via the ``grade_part=`` kwarg on
    ``add_grade_element``.  The element stores the part's *title* (not the
    object) so it serializes cleanly to JSON / msgpack.
    """

    title: str
    description: TranslatedText | str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "GradePart":
        d = dict(d)
        if isinstance(d.get('description'), dict):
            d['description'] = TranslatedText(d['description'])
        return cls(**d)

    def pack(self) -> bytes:
        return msgpack.packb(self.to_dict(), use_bin_type=True)

    @classmethod
    def unpack(cls, data: bytes) -> "GradePart":
        return cls.from_dict(msgpack.unpackb(data, raw=False))

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, s: str) -> "GradePart":
        d = json.loads(s)
        if isinstance(d.get('description'), dict):
            d['description'] = TranslatedText(d['description'])
        return cls(**d)


@dataclass
class InfoInterface:
    """Network interface descriptor stored inside ``InfoMachine``."""

    network: str
    interface_name: str

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, json_data: str) -> "InfoInterface":
        return cls(**json.loads(json_data))


@dataclass
class InfoMachine:
    """Runtime snapshot of a single container, written to ``info.json`` by the CLI and read by the GUI."""

    name: str
    status: str
    allow_connection: bool
    hidden: bool
    interfaces: List[InfoInterface]
    ports: List[str]
    bridged: bool
    x11_host: bool = False
    color: str = ""
    shape: str = ""

    def to_json(self):
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, json_data: str) -> "InfoMachine":
        return cls(**json.loads(json_data))


@dataclass
class InfoSwitch:
    """One network of the lab seen as the switch its machines are plugged into (``switches`` of
    ``info.json``).  ``mode`` is one of ``params.network_modes``; ``allow_connection`` tells
    whether students may open the console of a managed switch.  A cable or a cable-hub is listed
    with the mode ``cable`` for the students (``Network.shown_mode()``: never told a hub), with its
    real mode in a debug project."""

    name: str
    mode: str
    allow_connection: bool = True


@dataclass
class InfoLab:
    """Full lab metadata written to ``info.json`` at ``sre start`` and polled by the GUI every second.

    ``informations`` (not ``description``) holds the Markdown lab description.
    ``questions`` is a list of ``QuestionText | QuestionDummy | QuestionForm`` instances.
    """

    lab_name: str
    lab_hash: str
    title: TranslatedText
    informations: TranslatedText
    export_kathara_project: bool
    allow_self_grade: bool
    machines: List[InfoMachine]
    questions: List[Question]
    delay_between_self_grade: int
    eval_interval_without_exam_mode: int
    eval_before_exit: bool
    user_allowed_states: dict
    debug_project: bool = False
    instructor_mode: bool = False
    container_engine: str = ''          # the container engine of a debug project; empty for every other project
    allow_save_restore: bool = False
    # with allow_save_restore: to a file of the student too (False: the saved projects of the web site only)
    allow_local_save_restore: bool = True
    export_schema_pdf: bool = True
    admin_only_states: list = field(default_factory=list)
    default_language: str = ''
    network_colors: dict = field(default_factory=dict)
    network_shapes: dict = field(default_factory=dict)
    show_nat_network: bool = False
    nat_network_name: str = ''
    nat_network_color: str = ''
    host_network_exploded: bool = False
    host_network_edge_relative_length: float = 1.0
    schema_splines: str = 'curved'
    schema_overlap: str = 'prism'
    switches: List[InfoSwitch] = field(default_factory=list)
    # the names of the cables and cable-hubs of the machines listed (params.info_cable_networks_keyword):
    # the schema draws each as a line between its two visible machines.  They are in `switches`
    # too, with the mode `cable` but in a debug project.
    cable_networks: List[str] = field(default_factory=list)
    # the Networks tab tells the students the state of the link of each machine (link_states.py)
    show_link_states: bool = True
    # how many self-evaluations the student may run during an exam (exam_self_evals.py)
    max_self_grades_in_exam: int = 0
    # what the lab says of its hints and of their effect on the grading (Grade0.set_hints_text()),
    # shown with the evaluations and before a hint is taken; None: the lab says nothing
    hints_text: TranslatedText | str | None = None

    def to_dict(self) -> dict:
        """The content of ``info.json``.  The keys about the hints are there only for a lab that
        has hints: per question that has some, how many levels it has and how many were taken
        (``params.info_hints_keyword`` / ``info_hints_used_keyword``), how many of those were
        taken in another project of the lab (``params.info_hints_transferred_keyword``, when
        there is one), when its hints have a cost, what each level costs
        (``params.info_hint_costs_keyword``) and, when the lab wrote the text shown beside the
        button itself, its messages (``params.info_hint_messages_keyword``); and the text of the
        lab (``params.info_hints_text_keyword``) when it gives one."""
        d = asdict(self)
        if d[params.info_hints_text_keyword] is None:
            del d[params.info_hints_text_keyword]
        for question, item in zip(self.questions, d['questions']):
            if getattr(question, 'hints', 0):
                item[params.info_hints_keyword] = question.hints
                item[params.info_hints_used_keyword] = getattr(question, 'hints_used', 0)
                if getattr(question, 'hints_transferred', 0):
                    item[params.info_hints_transferred_keyword] = question.hints_transferred
                if getattr(question, 'hint_costs', None):
                    item[params.info_hint_costs_keyword] = question.hint_costs
                if getattr(question, 'hint_messages', None):
                    item[params.info_hint_messages_keyword] = question.hint_messages
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=4)

    @classmethod
    def from_json(cls, s: str) -> "InfoLab":
        d = json.loads(s)

        def _wrap_q(item: dict) -> dict:
            item = dict(item)
            item['title'] = TranslatedText.from_value(item.get('title', ''))
            item['description'] = TranslatedText.from_value(item.get('description', ''))
            return item

        return cls(
            lab_name=d["lab_name"],
            lab_hash=d["lab_hash"],
            title=TranslatedText.from_value(d["title"]),
            informations=TranslatedText.from_value(d.get("informations", "")),
            export_kathara_project=d.get("export_kathara_project", True),
            allow_self_grade=d.get("allow_self_grade", False),
            debug_project=d.get("debug_project", False),
            instructor_mode=d.get("instructor_mode", False),
            allow_save_restore=d.get("allow_save_restore", False),
            allow_local_save_restore=d.get(params.allow_local_save_restore_attribute, True),
            export_schema_pdf=d.get("export_schema_pdf", True),
            delay_between_self_grade=d.get("delay_between_self_grade", 0),
            eval_interval_without_exam_mode=d.get("eval_interval_without_exam_mode", 0),
            eval_before_exit=d.get("eval_before_exit", False),
            user_allowed_states=d.get("user_allowed_states", {}),
            admin_only_states=list(d.get("admin_only_states", []) or []),
            default_language=d.get("default_language", ''),
            network_colors=d.get("network_colors", {}),
            network_shapes=d.get("network_shapes", {}),
            show_nat_network=d.get("show_nat_network", False),
            nat_network_name=d.get("nat_network_name", ''),
            nat_network_color=d.get("nat_network_color", ''),
            host_network_exploded=d.get("host_network_exploded", False),
            host_network_edge_relative_length=float(d.get("host_network_edge_relative_length", 1.0)),
            schema_splines=d.get("schema_splines", "curved"),
            schema_overlap=d.get("schema_overlap", "prism"),
            machines=[InfoMachine(**item) for item in d["machines"]],
            switches=[InfoSwitch(**item) for item in d.get("switches", []) or []],
            cable_networks=list(d.get(params.info_cable_networks_keyword, []) or []),
            show_link_states=d.get(params.show_link_states_attribute, True),
            max_self_grades_in_exam=d.get(params.max_self_grades_in_exam_attribute, 0),
            hints_text=(TranslatedText.from_value(d[params.info_hints_text_keyword])
                        if d.get(params.info_hints_text_keyword) is not None else None),
            questions=[
                QuestionDummy(**_wrap_q(item)) if item.get("question_type") == QuestionType.DUMMY.value
                else QuestionForm(**_wrap_q(item)) if item.get("question_type") == QuestionType.FORM.value
                else QuestionText(**_wrap_q(item))
                for item in d["questions"]
            ],
        )


# ---------------------------------------------------------------------------------------------
# Display helpers shared by the Qt GUI (sysreseval) and the web front-end (sreweb): pure
# functions of the info.json dict, so that both show a project the same way.
# ---------------------------------------------------------------------------------------------

#: Identifiers of the tabs of a project, in display order.
TAB_SCHEMA = "schema"
TAB_FULL_SCHEMA = "full_schema"
TAB_INFORMATIONS = "informations"
TAB_MACHINES = "machines"
TAB_NETWORKS = "networks"
TAB_QUESTIONS = "questions"
TAB_EVALUATION = "evaluation"
TAB_TERMINALS = "terminals"
TAB_DISPLAY = "display"          # the web only: the virtual X desktop of the project
TAB_APPLY_CONFIG = "apply_config"
TAB_LOG = "log"
TAB_DATA = "data"                # the web only: the Data of a debug project, for an instructor
TAB_ORDER = (TAB_SCHEMA, TAB_FULL_SCHEMA, TAB_INFORMATIONS, TAB_MACHINES, TAB_NETWORKS, TAB_QUESTIONS,
             TAB_EVALUATION, TAB_TERMINALS, TAB_DISPLAY, TAB_APPLY_CONFIG, TAB_LOG, TAB_DATA)


def resolve_text(value, lang_priority: list, *, show_instructor: bool = False) -> str:
    """A text of info.json (a string or a ``{lang: text}`` dict) in the first language of
    *lang_priority* it has, as plain text: the instructor fragments are removed, or kept without
    their marks with *show_instructor*."""
    text = TranslatedText.from_value(value).resolve_priority(lang_priority)
    return unwrap_instructor(text) if show_instructor else strip_instructor(text)


def format_port(entry: str) -> str:
    """Format ``host:machine/proto`` of ``InfoMachine.ports`` as ``host -> machine (proto)``."""
    proto = "tcp"
    if "/" in entry:
        entry, proto = entry.rsplit("/", 1)
    host_port, _, machine_port = entry.partition(":")
    return f"{host_port} -> {machine_port} ({proto})"


def format_ports(ports: list) -> str:
    return "  -  ".join(format_port(p) for p in ports or [])


def terminal_devices(info: dict) -> list:
    """The devices of the Terminals tab: the machines of info.json, then the manageable switches
    (their management console) as ``{name, allow_connection}`` dicts."""
    switches = [{"name": s.get("name", ""), "allow_connection": s.get("allow_connection", False)}
                for s in info.get("switches", []) or []
                if s.get("mode") == params.network_mode_managed]
    return list(info.get("machines", []) or []) + switches


def info_languages(info: dict) -> set:
    """The language codes of the translated texts of a project (title, informations, questions)."""
    langs = set()
    for key in ('title', 'informations'):
        v = info.get(key)
        if isinstance(v, dict):
            langs.update(v.keys())
    for q in info.get('questions', []) or []:
        for field_name in ('title', 'description'):
            v = q.get(field_name)
            if isinstance(v, dict):
                langs.update(v.keys())
    return langs


def project_title(info: dict, lang_priority: list, fallback: str = '') -> str:
    """The title of a project tab: ``title`` of info.json in the user's language, else the lab
    name without ``.py``, else *fallback* (the running lab name)."""
    raw = info.get("title", info.get("lab_name", fallback).removesuffix('.py'))
    return TranslatedText.from_value(raw).resolve_priority(lang_priority) or str(raw)


def title_sort_key(text: str) -> tuple:
    """The key of the alphabetical order of the labels of the lab tree (``"@sort": "title"`` in
    a ``titles.json``): accents and case ignored, the runs of digits compared as numbers ("TP 2"
    before "TP 10"). The even positions of the tuple hold text, the odd ones integers, so two
    keys always compare."""
    decomposed = unicodedata.normalize('NFKD', text or '')
    plain = ''.join(c for c in decomposed if not unicodedata.combining(c)).casefold().strip()
    return tuple(int(part) if i % 2 else part for i, part in enumerate(re.split(r'(\d+)', plain)))


def order_tree_entries(children: list, mode: str) -> list:
    """The children of one directory of the lab tree in display order: the sub-directories first,
    then the labs; within each group, by label in the ``title`` mode (``title_sort_key``, then
    ``name``), else in arrival order (``index``: ``sre list --with-titles`` already gives the
    ``name`` and ``manual`` orders, which the consumers must not sort again). Each child is a
    dict with ``kind`` (``params.lab_list_kind_dir`` / ``_lab``), ``name``, ``label`` and
    ``index``; the dicts come back as they are."""
    def key(child):
        group = 0 if child.get('kind') == params.lab_list_kind_dir else 1
        if mode == params.titles_sort_title:
            return (group, title_sort_key(child.get('label') or ''), child.get('name') or '')
        return (group, child.get('index', 0))
    return sorted(children, key=key)


def resolve_readme(readme, lang_priority: list) -> str:
    """The README of a directory of the lab tree a user reads: *readme* is the ``readme`` dict
    of a ``dir`` entry of ``sre list --with-titles --with-readmes`` (``{"": <README.md>,
    "fr": <README.fr.md>, ...}``), the result one of its texts, ``''`` when it has none.

    The variant of the user's first language, else ``README.md``, else the variants of their
    other languages in order, else any variant.  Not ``TranslatedText.resolve_priority``:
    ``README.md`` is the text of everybody without a variant of their own, so with a French
    ``README.md`` next to ``README.en.md`` a user whose languages are ``fr, en`` reads the
    French one."""
    if not isinstance(readme, dict):
        return ''
    texts = {key: text for key, text in readme.items() if isinstance(key, str) and isinstance(text, str) and text}
    languages = [lang for lang in lang_priority or [] if lang]
    for key in languages[:1] + [params.lab_readme_default_key] + languages[1:] + sorted(texts):
        if key in texts:
            return texts[key]
    return ''


def listed_states(user_allowed_states: dict, admin_only_states, *, show_admin_only: bool) -> dict:
    """The states of the Apply Configuration tab: every state of ``user_allowed_states``, or only
    those a student could apply when *show_admin_only* is false (project in instructor mode while
    the "Instructor mode" button is off)."""
    if show_admin_only:
        return dict(user_allowed_states or {})
    admin_only = set(admin_only_states or [])
    return {state: description for state, description in (user_allowed_states or {}).items()
            if state not in admin_only}


def state_rows(user_allowed_states: dict, admin_only_states, *, show_admin_only: bool,
               lang_priority: list) -> list:
    """The rows of the Apply Configuration tab: ``(state, label, admin_only)`` tuples, the label
    being the description of the state in the user's language, else the state name."""
    admin_only = set(admin_only_states or [])
    rows = []
    for state, description in listed_states(user_allowed_states, admin_only_states,
                                            show_admin_only=show_admin_only).items():
        resolved = (TranslatedText.from_value(description).resolve_priority(lang_priority)
                    if description else '')
        rows.append((state, resolved if resolved else state, state in admin_only))
    return rows


def visible_tabs(info: dict, *, exam_mode: bool, instructor_shown: bool, display: bool = False,
                 evaluation: bool | None = None, data: bool = False) -> list:
    """The tabs shown for a project, in display order (the ``TAB_*`` identifiers).

    *instructor_shown*: the project has instructor texts (instructor mode or debug project) and
    the "Instructor mode" button is on.  A debug project always gets the Full Schema, every state
    and the Log; the Evaluation tab is hidden when the lab does not allow self-evaluation, in exam
    mode when it allows no number of them during an exam (``max_self_grades_in_exam``, which
    decides alone then); *evaluation* forces it on or off whatever the lab says, and never on in
    exam mode: the web shows an instructor the last archived evaluation of any project; the Apply
    Configuration tab needs listed states (and not an exam, unless the instructor view is on).
    *display*: the web only, the Display tab of the virtual X desktop (after the Terminals); the
    Qt GUI never asks for it.
    *data*: the web only, the Data tab of a debug project (the last one): asked for by who decided
    that the user may read the Data of the lab, and never given for another project."""
    debug = bool(info.get("debug_project", False))
    if evaluation is None and exam_mode:
        evaluation = allowed_number(info.get(params.max_self_grades_in_exam_attribute)) > 0
    elif evaluation is None:
        evaluation = bool(info.get("allow_self_grade", True))
    elif exam_mode:
        evaluation = False
    tabs = [TAB_SCHEMA]
    if debug:
        tabs.append(TAB_FULL_SCHEMA)
    tabs += [TAB_INFORMATIONS, TAB_MACHINES, TAB_NETWORKS]
    if info.get("questions"):
        tabs.append(TAB_QUESTIONS)
    if evaluation:
        tabs.append(TAB_EVALUATION)
    tabs.append(TAB_TERMINALS)
    if display:
        tabs.append(TAB_DISPLAY)
    states = listed_states(info.get("user_allowed_states", {}), info.get("admin_only_states", []),
                           show_admin_only=debug or instructor_shown)
    if debug or ((instructor_shown or not exam_mode) and bool(states)):
        tabs.append(TAB_APPLY_CONFIG)
    if debug or instructor_shown:
        tabs.append(TAB_LOG)
    if data and debug:
        tabs.append(TAB_DATA)
    return tabs


# ---------------------------------------------------------------------------
# Project ownership (the user mode of the CLI, the project list of the GUI)
# ---------------------------------------------------------------------------

def project_accessible(running_lab_name: str, username: str | None) -> bool:
    """Whether *username*, in user mode, may see and act on the project *running_lab_name*
    (:func:`SRE.access.may_access_project` with ``params.check_project_owner``: their own
    projects and those of root or the sre user, every project when the check is off).
    Privileged callers are never asked: the CLI calls this in user mode only, the GUI always
    (it goes through sre-wrapper)."""
    return access.may_access_project(params.get_username_from_running_lab_name(running_lab_name),
                                     username or '', check_owner=params.check_project_owner,
                                     shared_owners=('root', params.sre_user))
