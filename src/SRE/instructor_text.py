"""Instructor-only fragments of lab texts (instructor mode).

A lab wraps the notes meant for the instructor in :func:`instructor`, usually around a ``tr()``
string of ``self.informations`` or of a question::

    self.informations = instructor(tr("Solution: ...")) + tr("Public text")

Outside the instructor mode (``sre start --instructor-mode``, ``sre set-instructor-mode``) and the
debug projects (``sre start --debug-project``) the function returns an empty text, so nothing of
it reaches ``info.json``, which students can read.  In those two kinds of projects the text is
kept between private-use marks::

    <begin><color>;<background><args end><content><end>      (``params.instructor_*_mark``)

The marks live inside the string values because the ``TranslatedText`` operators and the JSON
serialisation only keep plain strings.  The GUI then either removes the fragments (button off:
the student's view) or draws them in colour (:func:`markdown_to_html`).

The mode of the project being handled is a thread-local flag (``sre eval-all`` evaluates several
projects in one process, one thread each), set by ``NetScheme0.__init__`` and ``Grade0``.

**Hints** (:func:`hint`) are fragments of the same kind with a third argument, their level::

    <begin><color>;<background>;<level><args end><content><end>

They are kept in every project, whatever its mode: what decides whether a student reads one is
how many levels of the question they have taken (``Grade0.save_lab_info()`` writes into
``info.json`` the levels taken and no other, :func:`keep_fragments`).  Everything that removes
the instructor fragments (:func:`strip_instructor`: the hashes of the questions, the PDFs)
removes the hints too.

This module imports nothing from SRE but ``params``: ``common``, ``utils``, ``lib_sre``, ``pdf``
and the GUI views all use it.
"""
import re
import textwrap
import threading

from . import params

_BEGIN = params.instructor_begin_mark
_ARGS_END = params.instructor_args_end_mark
_END = params.instructor_end_mark
_MARKS = _BEGIN + _ARGS_END + _END

# the opening mark of a fragment (group 1: "<color>;<background>", with ";<level>" for a hint) or
# its closing mark
_MARK_RE = re.compile(f"{_BEGIN}([^{_MARKS}\n]*){_ARGS_END}|{_END}")
# a whole fragment (group 1: its arguments); an unclosed one runs to the end of the text
_FRAGMENT_RE = re.compile(f"{_BEGIN}([^{_MARKS}\n]*){_ARGS_END}.*?(?:{_END}|\\Z)", re.DOTALL)
_EMPTY_FRAGMENT_RE = re.compile(f"{_BEGIN}[^{_MARKS}\n]*{_ARGS_END}(\\s*){_END}")
_STRAY_MARK_RE = re.compile(f"[{_MARKS}]")
_COLOR_RE = re.compile(r"#[0-9a-fA-F]{3,8}|[a-zA-Z]+")
MAX_HINT_LEVEL = 99
_LEVEL_RE = re.compile(r"[1-9][0-9]?")          # the level of a hint in its opening mark: 1 to MAX_HINT_LEVEL

# the class of the <span> of a fragment drawn in the default colours (not one whose instructor()
# call names a colour): the hook of the style sheets of the web front-end
INSTRUCTOR_CLASS = "instructor"
# the same for a hint() fragment
HINT_CLASS = "lab-hint"

_MARKDOWN_EXTENSIONS = ["fenced_code", "tables"]
# what the marks become while markdown runs: plain words it leaves alone
_TOKEN_RE = re.compile(r"SREINSTRUCTOR(B|E)(\d+)X")
_HTML_TAG_RE = re.compile(r"(<[^>]+>)")
_EMPTY_PARAGRAPH_RE = re.compile(r"<p>\s*</p>\n?")

_context = threading.local()


def set_instructor_context(active: bool) -> None:
    """Tell :func:`instructor` whether the project handled by this thread keeps the instructor
    texts (project in instructor mode, or debug project)."""
    _context.active = bool(active)


def instructor_context() -> bool:
    return getattr(_context, 'active', False)


def _check_color(value, name: str, function: str = 'instructor') -> str:
    if value is None:
        return ''
    if not isinstance(value, str) or not _COLOR_RE.fullmatch(value):
        raise ValueError(f"{function}(): invalid {name} {value!r} (expected '#rrggbb' or a colour name)")
    return value


def instructor(text, color: str | None = None, background: str | None = None):
    """Mark *text* (a ``str`` or a ``tr()`` text) as visible in instructor mode only.

    Outside the instructor mode the result is an empty text of the same kind, so the argument is
    ignored.  In instructor mode, and in a debug project, the GUI shows the text in
    ``params.instructor_text_color`` on ``params.instructor_background_color`` while its
    *Instructor mode* button is on; *color* and *background* (``'#rrggbb'`` or a colour name)
    override them for this text.

    Call it from ``NetScheme.__init__`` (after ``super().__init__()``) or from ``Grade.grade()``:
    the mode is not known when the lab module is imported.  It is meant for ``self.informations``
    and the titles and descriptions of the questions; a fragment holds inline text or whole
    markdown blocks, and no ``@@{...}@@`` form field.
    """
    args = f"{_check_color(color, 'color')};{_check_color(background, 'background')}"
    if isinstance(text, dict):
        return type(text)({lang: _wrap(value, args) for lang, value in text.items()})
    return _wrap(text, args)


def _wrap(text, args: str) -> str:
    if not instructor_context():
        return ''
    text = unwrap_instructor(str(text))  # a nested call gives one fragment
    if not text:
        return ''
    return f"{_BEGIN}{args}{_ARGS_END}{text}{_END}"


def hint(text, level: int = 1, color: str | None = None, background: str | None = None):
    """Mark *text* (a ``str`` or a ``tr()`` text) as a hint of the question whose description it
    is part of: the student reads it only once they have asked for the hints of that question up
    to *level* (1 for the first one they get, 2 for the next...; several texts may have the same
    level, and the levels of a question are 1, 2, ... without a gap).

    A taken hint is drawn in ``params.hint_text_color`` on ``params.hint_background_color``;
    *color* and *background* (``'#rrggbb'`` or a colour name) override them for this text.

    Unlike :func:`instructor`, the text is kept in every project: call it from
    ``Grade.grade()``, in the description of a question (``question_text``, ``question_form``,
    ``question_dummy``).  Anywhere else (a title, ``self.informations``) nobody is ever shown
    it.  ``Grade0.hints_used()`` tells the grading how many levels were taken.  A fragment holds
    inline text or whole markdown blocks, and no ``@@{...}@@`` form field.

    The two kinds do not nest: an ``instructor()`` text inside *text* is left out of the hint
    (in every mode, so that a student is shown the same hint as the instructor), and a hint
    given to ``instructor()`` becomes instructor text.
    """
    if isinstance(level, bool) or not isinstance(level, int) or not 1 <= level <= MAX_HINT_LEVEL:
        raise ValueError(f"hint(): invalid level {level!r} (expected 1, 2, 3... up to {MAX_HINT_LEVEL})")
    args = f"{_check_color(color, 'color', 'hint')};{_check_color(background, 'background', 'hint')};{level}"
    if isinstance(text, dict):
        return type(text)({lang: _wrap_hint(value, args) for lang, value in text.items()})
    return _wrap_hint(text, args)


def _wrap_hint(text, args: str) -> str:
    # no instructor text in a hint, and a nested hint gives one fragment
    text = unwrap_instructor(keep_fragments(str(text), instructor=False, hints=None))
    if not text:
        return ''
    return f"{_BEGIN}{args}{_ARGS_END}{text}{_END}"


def _hint_level(args: str) -> int:
    """The level of the hint whose opening mark holds *args*; 0 for an instructor fragment, and
    for arguments that are not those of a hint (``<color>;<background>;<level>``, the level a
    number from 1 as :func:`hint` writes it): what cannot be read is never shown to a student."""
    fields = args.split(';')
    if len(fields) == 3 and _LEVEL_RE.fullmatch(fields[2]):
        return int(fields[2])
    return 0


def hint_levels(text) -> list:
    """The levels of the hints of *text* (``str`` or dict of strings: those of any language),
    sorted, each one once."""
    if isinstance(text, dict):
        return sorted({level for value in text.values() for level in hint_levels(value)})
    if not isinstance(text, str):
        return []
    levels = {_hint_level(fragment.group(1)) for fragment in _FRAGMENT_RE.finditer(text)}
    return sorted(levels - {0})


def keep_fragments(text, *, instructor: bool, hints: int | None):
    """*text* (``str`` or dict of strings) with the fragments a reader is shown, their marks
    kept, and without the others: the instructor fragments when *instructor*, the hints of a
    level up to *hints* (``None``: every hint, 0: none).  A mark that belongs to no fragment is
    removed.  ``keep_fragments(text, instructor=False, hints=0)`` is :func:`strip_instructor`."""
    if isinstance(text, dict):
        return type(text)({lang: keep_fragments(value, instructor=instructor, hints=hints)
                           for lang, value in text.items()})
    if not isinstance(text, str) or _STRAY_MARK_RE.search(text) is None:
        return text
    result = []
    position = 0
    for fragment in _FRAGMENT_RE.finditer(text):
        result.append(_STRAY_MARK_RE.sub('', text[position:fragment.start()]))
        level = _hint_level(fragment.group(1))
        if (instructor if level == 0 else hints is None or level <= hints):
            result.append(fragment.group())
        position = fragment.end()
    result.append(_STRAY_MARK_RE.sub('', text[position:]))
    return ''.join(result)


def fragment_spans(text: str) -> list:
    """``(start, end)`` of every instructor fragment of *text*, marks included, in text order."""
    return [match.span() for match in _FRAGMENT_RE.finditer(text)]


def has_instructor(text) -> bool:
    """True when *text* (``str`` or dict of strings) holds the mark of a fragment: an
    ``instructor()`` text or a ``hint()``, which are written with the same marks."""
    if isinstance(text, dict):
        return any(has_instructor(value) for value in text.values())
    return isinstance(text, str) and _STRAY_MARK_RE.search(text) is not None


def _map(text, convert):
    if isinstance(text, dict):
        return type(text)({lang: _map(value, convert) for lang, value in text.items()})
    if isinstance(text, str) and _STRAY_MARK_RE.search(text) is not None:
        return _STRAY_MARK_RE.sub('', convert(text))
    return text


def strip_instructor(text):
    """*text* (``str`` or dict of strings) without its instructor fragments nor its hints: what
    a student who took no hint sees."""
    return _map(text, lambda value: _FRAGMENT_RE.sub('', value))


def unwrap_instructor(text):
    """*text* (``str`` or dict of strings) without the marks, the content of the fragments
    (instructor texts and hints) kept."""
    return _map(text, lambda value: _MARK_RE.sub('', value))


def rebalance_fragments(chunks) -> list:
    """Make every chunk of a split text self-contained: a fragment still open at the end of a
    chunk is closed there and reopened, with the same colours, at the start of the next one."""
    result = []
    opened = None  # opening mark of the fragment left open by the previous chunk
    for chunk in chunks:
        if opened is not None:
            chunk = opened + chunk
        opened = None
        for mark in _MARK_RE.finditer(chunk):
            opened = None if mark.group() == _END else mark.group()
        if opened is not None:
            chunk += _END
        result.append(_EMPTY_FRAGMENT_RE.sub(r"\1", chunk))
    return result


def markdown_to_html(text: str, show_instructor: bool = False,
                     color: str | None = None, background: str | None = None, *,
                     hints: int | None = 0,
                     hint_color: str | None = None, hint_background: str | None = None) -> str:
    """Convert lab markdown to HTML (the one conversion of the GUI views and of the PDFs).

    The instructor fragments are removed unless *show_instructor*; they are then drawn in
    *color* on *background* (``params.instructor_*_color`` by default, or the colours given to
    :func:`instructor`): every run of text of a fragment in a ``<span>`` with the two colours as
    its inline style, and the class ``INSTRUCTOR_CLASS`` unless the fragment names a colour of
    its own.

    The hints of a level up to *hints* are kept (0, the default: none; ``None``: all of them)
    and drawn the same way in *hint_color* on *hint_background* (``params.hint_*_color`` by
    default), with the class ``HINT_CLASS``."""
    import markdown

    if not has_instructor(text):
        return markdown.markdown(textwrap.dedent(text).strip(), extensions=_MARKDOWN_EXTENSIONS)
    text = keep_fragments(text, instructor=show_instructor, hints=hints)
    if not has_instructor(text):
        return markdown.markdown(textwrap.dedent(text).strip(), extensions=_MARKDOWN_EXTENSIONS)

    styles = []  # the arguments of each fragment, in text order

    def token(mark):
        if mark.group() == _END:
            return "SREINSTRUCTORE0X"
        styles.append(mark.group(1))
        return f"SREINSTRUCTORB{len(styles) - 1}X"

    source = _MARK_RE.sub(token, '\n'.join(_hoist_marks(_dedent(text))))
    html = markdown.markdown(_STRAY_MARK_RE.sub('', source).strip(), extensions=_MARKDOWN_EXTENSIONS)
    return _style_fragments(html, styles,
                            _valid_color(color, params.instructor_text_color),
                            _valid_color(background, params.instructor_background_color),
                            _valid_color(hint_color, params.hint_text_color),
                            _valid_color(hint_background, params.hint_background_color))


def _valid_color(value, default: str) -> str:
    return value if isinstance(value, str) and _COLOR_RE.fullmatch(value) else default


def _common_margin(indentations: list) -> str:
    margin = indentations[0]
    for indentation in indentations[1:]:
        length = 0
        while length < min(len(margin), len(indentation)) and margin[length] == indentation[length]:
            length += 1
        margin = margin[:length]
    return margin


def _dedent(text: str) -> list:
    """Lines of *text* dedented for markdown.  The public text and every fragment are dedented on
    their own, each one the way ``textwrap.dedent()`` would dedent it alone: the public text is
    laid out as in the student's view, and a fragment written as an indented triple-quoted block
    does not depend on the indentation of the text around it (it would otherwise become a code
    block, or turn the public text into one).  A mark never counts as indentation, and the
    whitespace standing before a mark that opens a line is the end of the previous region: it is
    dropped.  The first visible line loses all its indentation, as ``strip()`` does."""
    parsed = []  # per line: (marks opening it, region of its first visible character, indentation, rest)
    region = None  # None: public text, n: the n-th fragment
    fragments = 0
    for line in text.split('\n'):
        position = 0
        indentation_start = 0
        leading = []
        while True:
            while position < len(line) and line[position] in ' \t':
                position += 1
            mark = _MARK_RE.match(line, position)
            if mark is None:
                break
            leading.append(mark.group())
            position = indentation_start = mark.end()
            if mark.group() == _END:
                region = None
            else:
                fragments += 1
                region = fragments
        parsed.append((leading, region, line[indentation_start:position], line[position:]))
        for mark in _MARK_RE.finditer(line, position):
            if mark.group() == _END:
                region = None
            else:
                fragments += 1
                region = fragments

    indentations = {}
    for _, line_region, indentation, rest in parsed:
        if rest:
            indentations.setdefault(line_region, []).append(indentation)
    margins = {line_region: _common_margin(values) for line_region, values in indentations.items()}

    result = []
    first = True
    for leading, line_region, indentation, rest in parsed:
        if not rest:
            result.append(''.join(leading))
        elif first:
            result.append(''.join(leading) + rest)
            first = False
        else:
            result.append(''.join(leading) + indentation[len(margins[line_region]):] + rest)
    return result


def _split_edge_marks(line: str):
    """``(leading marks, core, trailing marks)`` of a line with visible text: the marks standing
    before its first and after its last visible character are taken out of it."""
    spans = [mark.span() for mark in _MARK_RE.finditer(line)]
    leading = []
    position = 0
    first = 0
    while True:
        while position < len(line) and line[position] in ' \t':
            position += 1
        if first < len(spans) and spans[first][0] == position:
            leading.append(line[spans[first][0]:spans[first][1]])
            position = spans[first][1]
            first += 1
        else:
            break
    start = position
    trailing = []
    end = len(line)
    last = len(spans) - 1
    while True:
        stop = end
        while stop > start and line[stop - 1] in ' \t':
            stop -= 1
        if last >= first and spans[last][1] == stop:
            trailing.insert(0, line[spans[last][0]:spans[last][1]])
            end = spans[last][0]
            last -= 1
        else:
            break
    core = line[start:end]
    return leading, core.rstrip(' \t') if trailing else core, trailing


def _indentation(line: str) -> str:
    return line[:len(line) - len(line.lstrip(' \t'))]


def _hoist_marks(lines: list) -> list:
    """Move the marks standing at the edges of a line, or alone on a line, to lines of their own
    so that the markdown block of that line (header, list item, code fence, table row...) is
    still recognised.  A mark next to a blank line becomes a paragraph of its own, which
    :func:`_style_fragments` removes; a mark inside a line stays where it is."""
    visible = [_MARK_RE.sub('', line) for line in lines]
    blank = [not line.strip() for line in visible]
    filled = [i for i in range(len(lines)) if not blank[i]]
    result = []
    for i, line in enumerate(lines):
        if blank[i]:
            marks = [mark.group() for mark in _MARK_RE.finditer(line)]
            result.append('')
            if marks:
                # indentation of the block it sits next to (the following one when there is one)
                neighbour = next((j for j in filled if j > i), filled[-1] if filled else None)
                indent = _indentation(visible[neighbour]) if neighbour is not None else ''
                for mark in marks:
                    result += [indent + mark, '']
            continue
        indent = _indentation(visible[i])
        leading, core, trailing = _split_edge_marks(line)
        for mark in leading:
            result.append(indent + mark)
            if i == 0 or blank[i - 1]:
                result.append('')
        result.append(indent + core)
        for mark in trailing:
            if i == len(lines) - 1 or blank[i + 1]:
                result.append('')
            result.append(indent + mark)
    return result


def _style_fragments(html: str, styles: list, color: str, background: str,
                     hint_color: str, hint_background: str) -> str:
    """Replace the tokens left in *html* by the styling of the text between them: every run of
    text of a fragment gets its own ``<span>``, so a fragment may cover several blocks.  An
    instructor fragment is drawn in *color* on *background*, a hint in *hint_color* on
    *hint_background*."""
    result = []
    style = None  # attributes of the <span> of the fragment being walked through

    def consume(piece: str, is_text: bool):
        nonlocal style
        position = 0
        for token in _TOKEN_RE.finditer(piece):
            emit(piece[position:token.start()], is_text)
            if token.group(1) == 'B':
                number = int(token.group(2))
                args = styles[number] if number < len(styles) else ''
                fragment_color, fragment_background = (args.split(';') + [''])[:2]
                own = _COLOR_RE.fullmatch(fragment_color) or _COLOR_RE.fullmatch(fragment_background)
                is_hint = _hint_level(args) > 0
                # a fragment that names no colour of its own says so: a style sheet may then
                # give it the colours of its theme (the dark pages of the web front-end)
                style = ('' if own else f'class="{HINT_CLASS if is_hint else INSTRUCTOR_CLASS}" ') + (
                    f'style="color:{_valid_color(fragment_color, hint_color if is_hint else color)};'
                    f'background-color:'
                    f'{_valid_color(fragment_background, hint_background if is_hint else background)}"')
            else:
                style = None
            position = token.end()
        emit(piece[position:], is_text)

    def emit(segment: str, is_text: bool):
        text = segment.strip()
        if is_text and style is not None and text:
            start = segment.index(text)  # the whitespace around the text stays out of the span
            result.append(f'{segment[:start]}<span {style}>{text}</span>{segment[start + len(text):]}')
        else:
            result.append(segment)

    for index, piece in enumerate(_HTML_TAG_RE.split(html)):
        consume(piece, is_text=index % 2 == 0)
    return _EMPTY_PARAGRAPH_RE.sub('', ''.join(result)).rstrip('\n')
