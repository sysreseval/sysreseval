#!/usr/bin/env python3
"""de_tool — the German (or another language) of an sre lab file, written as plain text by people or agents.

The translators never write Python: they write the target text of each entry in plain-text chunk files, and
this tool builds `_TRANSLATIONS['<lang>']` with the **exact source segment of every key** (keys are never
retyped), checks the markup of every entry, and adds the inline `<lang>=` of the `tr()` calls evaluated at
import time.

Run from the root of the repository with its venv (`venv/bin/python`):

    de_tool.py extract <lab.py> <work_dir> [--lang de]   write <work_dir>/<stem>.src.txt: every entry, numbered,
                                                         its source text then every existing translation
    de_tool.py check   <lab.py> <work_dir> [--lang de]   what is missing / extra / broken in the chunk files
                                                         (warnings: French left in German; English left in
                                                         French and no space before : ; ? ! in French)
    de_tool.py merge   <lab.py> <work_dir> [--lang de] [--skip-grade-titles]
                                                         write _TRANSLATIONS['<lang>'] into the lab (replaced
                                                         when present); --skip-grade-titles leaves out the
                                                         entries titling a grade element / part (archive keys)
    de_tool.py inline  <lab.py> [--lang de] [--dry-run]  add <lang>= (equal to the dict entry) to every tr()
                                                         evaluated at import time; list the computed ones
    de_tool.py titles  <lab.py> [--lang de] [--dry-run]  add the <lang> title and the <lang> code of "@languages"
                                                         to the titles.json of the lab's directory
    de_tool.py hints   <lab.py> [--lang de]              the lines of code that build per-language values

Chunk files: <work_dir>/<stem>.<lang>.01.txt, .02.txt, ... Each entry is a header line `⟦i⟧` alone on its
line, then the text, verbatim (no escaping). Leading / trailing blank lines do not matter (the whitespace of the
source text is restored); everything inside does.
"""
import argparse
import ast
import json
import re
import sys
from collections import Counter
from pathlib import Path

REPO = Path.cwd()
if not (REPO / 'src' / 'SRE').is_dir():
    sys.exit("ERROR: run this from the root of the sre repository (src/SRE not found here)")
sys.path[:0] = [str(REPO / 'src'), str(REPO / 'lib')]

HEADER_RE = re.compile(r'^⟦(\d+)⟧[ \t]*$', re.M)
MAX_LINE = 120
TITLES_LANGUAGES_KEY = '@languages'          # params.titles_languages_key

# the markup the core and the GUI read in a text (same rules as tests/lab/test_draft_misc_translations.py)
_PLACEHOLDER_RE = re.compile(
    r'(?<!\{)\{([A-Za-z_][A-Za-z_0-9]*)(?:\.[A-Za-z_0-9]+|\[[^\]]*\])*(?:[!:][^{}]*)?\}(?!\})')
_MARKER_RE = re.compile(r'@@(sec|tag|toc|ref)(?::([^@\s]*))?@@')
_ANCHOR_RE = re.compile(r'<a id="[^"]*"></a>')
_LOOKS = {
    'fr': re.compile(r"[éèêàùçôîâûœÉÈÀÇ]|\b(?:les|des|une|est|pour|avec|dans|sont|cette|vous|leur|sans)\b"),
    'en': re.compile(r"\b(?:the|and|with|which|this|that|are|is|of|to|for|when|from)\b"),
    'de': re.compile(r"[äöüßÄÖÜ]|\b(?:der|die|das|und|nicht|ist|mit|eine|einen|Sie|wird|auf)\b"),
}
_MIN_HITS = {'fr': 1, 'en': 2, 'de': 2}
_LANGUAGE_NAMES = {'fr': 'French', 'en': 'English', 'de': 'German'}
# French typography: a space before : ; ? ! (the labs write a plain space). A mark glued to the word before it and
# followed by a space or the end of the line; a URL (http://), a time (10:30), `::` and a Markdown table
# (|:---|) are not followed by a space
_TIGHT_PUNCT_RE = re.compile(r'(?<=[^\s:;?!(\[«/|])([:;?!])(?=[ \t]|$)', re.M)
# what is not prose in a text: fences, then code spans (one may run over a line break, never over a blank line),
# form markers and course markers
_FENCE_RE = re.compile(r'```.*?```', re.S)
_NOT_PROSE_RE = re.compile(r'`(?:[^`\n]|\n(?!\n))*`|@@\{.*?\}@@|@@[a-z]+(?::[^@\s]*)?@@', re.S)


def masked(text, mark=''):
    """*text* with its fences replaced by a line break and its code spans and markers by *mark*."""
    return _NOT_PROSE_RE.sub(mark, _FENCE_RE.sub('\n', text))


def language_name(lang):
    return _LANGUAGE_NAMES.get(lang, lang)


def french_typography_problems(text):
    """The marks of *text* written without the space French puts before them (code spans, fences and form markers
    replaced by a letter, so that `m1`: is seen as glued too)."""
    marked = masked(text, 'C')
    return [marked[max(0, m.start() - 25):m.end()].replace('\n', ' ') for m in _TIGHT_PUNCT_RE.finditer(marked)]


def die(message):
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def looks_like(lang, text):
    """True when *text* reads like *lang* (a few common words / letters; None for an unknown language)."""
    pattern = _LOOKS.get(lang)
    return bool(pattern) and len(pattern.findall(text)) >= _MIN_HITS[lang] and len(text.split()) >= 3


def _fields(text):
    """The form markers of *text* (name, kind, regex, dropdown values, lines, default, inline, width)."""
    from SRE import form_spec
    if '@@{{' in text:
        text = text.replace('{{', '{').replace('}}', '}')
    out = []
    for m in form_spec.FIELD_RE.finditer(text):
        c = form_spec.parse_field_spec(m.group(1), m.group(2), allow_submit=True)
        out.append((c.name, c.kind, c.regex, [v for _, v in c.options] if c.kind == 'select' else None,
                    c.lines, c.default, c.inline, c.width))
    return out


def _markers(text):
    counted, refs = Counter(), set()
    for kind, arg in _MARKER_RE.findall(text):
        if kind == 'ref':
            refs.add(arg)
        else:
            counted[(kind, arg)] += 1
    return counted, refs


def markup_problems(src, text):
    """What the translation *text* of the source *src* lost or changed of the markup."""
    problems = []
    if set(_PLACEHOLDER_RE.findall(src)) != set(_PLACEHOLDER_RE.findall(text)):
        problems.append('placeholders')
    if (src.count('{{'), src.count('}}')) != (text.count('{{'), text.count('}}')):
        problems.append('doubled braces')
    if _markers(src) != _markers(text):
        problems.append('course markers')
    if Counter(_ANCHOR_RE.findall(src)) != Counter(_ANCHOR_RE.findall(text)):
        problems.append('anchors')
    if src.count('```') != text.count('```'):
        problems.append('fences')
    try:
        if _fields(src) != _fields(text):
            problems.append('form fields')
    except Exception as e:      # noqa: BLE001  a form marker the parser refuses
        problems.append(f'form fields unreadable ({e})')
    return problems


# ---------------------------------------------------------------------------
# the lab file
# ---------------------------------------------------------------------------


def _call_name(node):
    func = node.func
    return func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None


class _Calls(ast.NodeVisitor):
    """Every tr() call, with whether it runs at import time (outside any function body)."""

    def __init__(self):
        self.in_function = False
        self.calls = []

    def visit_FunctionDef(self, node):
        for decorator in node.decorator_list:
            self.visit(decorator)
        self.visit(node.args)
        saved, self.in_function = self.in_function, True
        for statement in node.body:
            self.visit(statement)
        self.in_function = saved

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        self.visit(node.args)
        saved, self.in_function = self.in_function, True
        self.visit(node.body)
        self.in_function = saved

    def visit_Call(self, node):
        if _call_name(node) == 'tr':
            self.calls.append((node, not self.in_function))
        self.generic_visit(node)


class Lab:
    """The source of a lab file, its _TRANSLATIONS and its tr() calls."""

    def __init__(self, path):
        self.path = path
        self.text = path.read_text()
        self.data = self.text.encode()
        self.tree = ast.parse(self.text)
        starts, pos = [0], 0
        for line in self.data.split(b'\n'):
            pos += len(line) + 1
            starts.append(pos)
        self.line_starts = starts
        self.default_language = 'en'
        assigns = []
        for node in self.tree.body:
            if not isinstance(node, ast.Assign):
                continue
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if 'default_language' in names and isinstance(node.value, ast.Constant):
                self.default_language = node.value.value
            if '_TRANSLATIONS' in names:
                assigns.append(node)
        if len(assigns) != 1 or not isinstance(assigns[0].value, ast.Dict):
            die(f"{path}: no single literal module-level _TRANSLATIONS dict. A lab written with inline "
                f"translations only (tr('x', en='y')) is migrated first: sbin/prepare-sre-translations "
                f"--move-tr-strings --translations-at-the-end {path}")
        self.outer = assigns[0].value
        self.languages = {}       # lang -> (key node, dict node)
        for k, v in zip(self.outer.keys, self.outer.values):
            if not (isinstance(k, ast.Constant) and isinstance(k.value, str) and isinstance(v, ast.Dict)):
                die(f"{path}: line {getattr(k, 'lineno', '?')}: _TRANSLATIONS is not a dict of dicts")
            for kk, vv in zip(v.keys, v.values):
                if not (isinstance(kk, ast.Constant) and isinstance(kk.value, str)
                        and isinstance(vv, ast.Constant) and (vv.value is None or isinstance(vv.value, str))):
                    die(f"{path}: line {kk.lineno}: an entry of _TRANSLATIONS['{k.value}'] is not a pair of "
                        f"string literals")
            self.languages[k.value] = (k, v)
        walker = _Calls()
        walker.visit(self.tree)
        self.calls = walker.calls

    # -- positions ---------------------------------------------------------------------

    def offset(self, lineno, col):
        return self.line_starts[lineno - 1] + col

    def start(self, node):
        return self.offset(node.lineno, node.col_offset)

    def end(self, node):
        return self.offset(node.end_lineno, node.end_col_offset)

    def segment(self, node):
        return self.data[self.start(node):self.end(node)].decode()

    def line_of(self, pos):
        """(start, end) byte offsets of the line holding *pos*."""
        s = self.data.rfind(b'\n', 0, pos) + 1
        e = self.data.find(b'\n', pos)
        return s, (len(self.data) if e < 0 else e)

    # -- the entries ---------------------------------------------------------------------

    def tr_literals(self):
        """{source text: first literal node} of the tr() calls with a literal text, in source order."""
        found = {}
        for node, _import_time in sorted(self.calls, key=lambda c: (c[0].lineno, c[0].col_offset)):
            first = node.args[0] if node.args else None
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                found.setdefault(first.value, first)
        return found

    def entries(self, target):
        """[(key source segment, source text, {lang: (text, value segment)})] of every tr() literal: the order of
        the first existing translation dict, then the rest in source order."""
        literals = self.tr_literals()
        refs = {lang: {k.value: (v.value, self.segment(v), self.segment(k)) for k, v in zip(d.keys, d.values)}
                for lang, (_k, d) in self.languages.items()}
        order = []
        for lang, (_k, d) in self.languages.items():
            if lang != target:
                order = [k.value for k in d.keys if k.value in literals]
                break
        order += [s for s in literals if s not in order]
        out = []
        for text in order:
            key_segment = next((refs[lang][text][2] for lang in refs if text in refs[lang]), None)
            key_segment = key_segment or self.segment(literals[text])
            translations = {lang: (refs[lang][text][0], refs[lang][text][1]) for lang in refs
                            if text in refs[lang] and refs[lang][text][0]}
            out.append((key_segment, text, translations))
        return out

    def grade_title_keys(self):
        """{source text: line} of the tr() literals used in the title of a grade element or part
        (`add_grade_element(title=tr(...))`, `add_grade_part(tr(...), ...)`): the archive key of such an element
        (`_tt_hash_str` of its title) covers every language, so a new language changes it."""
        found = {}
        for node in ast.walk(self.tree):
            if not (isinstance(node, ast.Call) and _call_name(node) in ('add_grade_element', 'add_grade_part')):
                continue
            title = next((k.value for k in node.keywords if k.arg == 'title'), node.args[0] if node.args else None)
            if title is None:
                continue
            for sub_node in ast.walk(title):
                if isinstance(sub_node, ast.Call) and _call_name(sub_node) == 'tr' and sub_node.args \
                        and isinstance(sub_node.args[0], ast.Constant) and isinstance(sub_node.args[0].value, str):
                    found.setdefault(sub_node.args[0].value, sub_node.lineno)
        return found

    def leftovers(self):
        literals = self.tr_literals()
        return {lang: [k.value for k in d.keys if k.value not in literals] for lang, (_k, d) in self.languages.items()}


def lab_path(name):
    path = Path(name)
    if not path.is_file():
        die(f"no lab file {path}")
    return path.resolve()


def stem(path):
    return path.parent.name if path.name == 'srelab.py' else path.stem


# ---------------------------------------------------------------------------
# extract / check / merge
# ---------------------------------------------------------------------------


def extract(path, work, target):
    lab = Lab(path)
    work.mkdir(parents=True, exist_ok=True)
    entries = lab.entries(target)
    blocks = []
    for i, (_seg, src, translations) in enumerate(entries):
        block = [f"⟦{i} {lab.default_language}⟧", src.strip('\n')]
        for lang, (text, _vseg) in translations.items():
            block += [f"⟦{i} {lang}⟧", text.strip('\n')]
        blocks.append("\n".join(block) + "\n")
    out = work / f"{stem(path)}.src.txt"
    out.write_text("\n".join(blocks))
    refs = sorted({lang for _s, _t, tr_ in entries for lang in tr_})
    print(f"{out}: {len(entries)} entries, {out.stat().st_size} bytes; source language {lab.default_language}, "
          f"existing translations {refs or 'none'}")
    for lang, left in lab.leftovers().items():
        if left:
            print(f"warning: {len(left)} entr{'y' if len(left) == 1 else 'ies'} of _TRANSLATIONS['{lang}'] no tr() "
                  f"uses (left over, not extracted): {[s.strip()[:50] for s in left[:5]]}")
    hints(path, quiet_header=True, target=target)


def read_chunks(path, work, target, count):
    files = sorted(work.glob(f"{stem(path)}.{target}*.txt"))
    if not files:
        die(f"no {stem(path)}.{target}*.txt in {work}")
    found, errors = {}, []
    for f in files:
        parts = HEADER_RE.split(f.read_text())
        if parts[0].strip():
            errors.append(f"{f.name}: text before the first ⟦i⟧ header: {parts[0].strip()[:60]!r}")
        for index, body in zip(parts[1::2], parts[2::2]):
            i = int(index)
            if i in found:
                errors.append(f"{f.name}: ⟦{i}⟧ given twice")
            elif i >= count:
                errors.append(f"{f.name}: ⟦{i}⟧ does not exist (the lab has {count} entries)")
            else:
                found[i] = body
    return found, errors


def rebuilt(src, body):
    """The translated *body* with the leading and trailing whitespace of the source text."""
    core = body.strip()
    lead = src[:len(src) - len(src.lstrip())]
    trail = src[len(src.rstrip()):]
    return lead + core + trail if core else ''


def literal(value, style_segment):
    """A Python literal of *value*, triple-quoted when the style segment is (or the value has a line break)."""
    triple = style_segment.lstrip('rRbBuUfF').startswith(('"""', "'''")) or '\n' in value
    if triple:
        body = value.replace('\\', '\\\\').replace('"""', '""\\"')
        if body.endswith('"'):
            body = body[:-1] + '\\"'
        return '"""' + body + '"""'
    return json.dumps(value, ensure_ascii=False)


def check(path, work, target):
    lab = Lab(path)
    entries = lab.entries(target)
    found, errors = read_chunks(path, work, target, len(entries))
    missing = [i for i in range(len(entries)) if i not in found]
    if missing:
        errors.append(f"missing ⟦i⟧: {missing[:60]}{' …' if len(missing) > 60 else ''} "
                      f"({len(missing)} of {len(entries)})")
    warnings = []
    source = lab.default_language
    for i, (_seg, src, translations) in enumerate(entries):
        if i not in found:
            continue
        text = rebuilt(src, found[i])
        if not text:
            errors.append(f"⟦{i}⟧ empty")
            continue
        problems = markup_problems(src, text)
        if text.strip() == src.strip() and looks_like(source, src):
            problems.append(f'not translated (equal to the {source} source)')
        for lang, (ref, _vseg) in translations.items():
            if lang != target and text.strip() == ref.strip() != src.strip() and looks_like(lang, ref):
                problems.append(f'copied from the {lang}')
        if problems:
            errors.append(f"⟦{i}⟧ {', '.join(problems)}: {src.strip()[:70]!r}")
        prose = re.sub(r'```.*?```|`[^`\n]*`|@@\{.*?\}@@', '', text, flags=re.S)
        if target == 'de' and _LOOKS['fr'].search(prose) and re.search(r"[éèêàùçôîâûœ]", prose):
            warnings.append(f"⟦{i}⟧ French accent outside code (fine for French machine data kept on purpose): "
                            f"{text.strip()[:70]!r}")
        if target == 'fr':
            english = _LOOKS['en'].findall(masked(text))
            if len(english) >= 3:
                warnings.append(f"⟦{i}⟧ English words outside code ({', '.join(sorted(set(english)))}; fine for "
                                f"English machine data kept on purpose): {text.strip()[:70]!r}")
            tight = french_typography_problems(text)
            if tight:
                warnings.append(f"⟦{i}⟧ no space before : ; ? ! ({len(tight)}): "
                                + " | ".join(repr(t) for t in tight[:3]))
    for w in warnings:
        print(f"warning: {w}")
    for e in errors:
        print(f"ERROR: {e}")
    print(f"{path.name}: {len(found)} of {len(entries)} entries written, {len(errors)} error(s), "
          f"{len(warnings)} warning(s)")
    sys.exit(1 if errors else 0)


def merge(path, work, target, skip_grade_titles=False):
    lab = Lab(path)
    entries = lab.entries(target)
    skipped = set(lab.grade_title_keys()) if skip_grade_titles else set()
    found, errors = read_chunks(path, work, target, len(entries))
    missing = [i for i in range(len(entries)) if i not in found]
    if missing:
        errors.append(f"missing ⟦i⟧: {missing[:40]}{' …' if len(missing) > 40 else ''} ({len(missing)})")
    values = {}
    for i, (_seg, src, _tr) in enumerate(entries):
        if i in found:
            values[i] = rebuilt(src, found[i])
            if not values[i]:
                errors.append(f"⟦{i}⟧ is empty")
    if errors:
        die("\n".join(errors) + "\nnothing written (run `check` for the details)")
    # the layout of the file: the indentation of the entries and of the closing brace of an existing language
    # dict, the separator between the outer brace and the first language key
    others = [(k, d) for lang, (k, d) in lab.languages.items() if lang != target]
    model = others[0][1] if others else None
    entry_indent, close_indent = 4, ''
    if model is not None and model.keys:
        first_key = model.keys[0]
        entry_indent = len(lab.data[lab.line_of(lab.start(first_key))[0]:lab.start(first_key)].decode())
    if model is not None:
        close_start = lab.end(model) - 1
        before_close = lab.data[lab.line_of(close_start)[0]:close_start].decode()
        close_indent = before_close if not before_close.strip() else ''
    lines = []
    for i, (key_segment, src, translations) in enumerate(entries):
        if src in skipped:
            continue
        style = next((vseg for lang, (_t, vseg) in translations.items() if lang != target), key_segment)
        lines.append(f"{' ' * entry_indent}{key_segment}: {literal(values[i], style)},")
    dict_text = "{\n" + "\n".join(lines) + "\n" + close_indent + "}"
    quote = next((lab.segment(k)[0] for k, _d in lab.languages.values()), "'")
    if target in lab.languages:              # replace the dict of the language, nothing else
        old = lab.languages[target][1]
        start, end, insertion = lab.start(old), lab.end(old), dict_text
    elif others:                             # a new entry after the last language dict, in the same layout
        first_key_start = lab.start(lab.outer.keys[0])
        sep = lab.data[lab.start(lab.outer) + 1:first_key_start].decode()
        start = end = lab.end(lab.outer.values[-1])
        insertion = "," + (sep if '\n' in sep else " ") + f"{quote}{target}{quote}: " + dict_text
    else:                                    # _TRANSLATIONS = {}
        start, end = lab.start(lab.outer), lab.end(lab.outer)
        insertion = "{" + f"{quote}{target}{quote}: " + dict_text + "}"
    new = (lab.data[:start] + insertion.encode() + lab.data[end:]).decode()
    start = lab.start(lab.outer)
    # the result must give exactly the intended dict, the other languages and the text before unchanged
    tree = ast.parse(new)
    node = next(n for n in tree.body if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == '_TRANSLATIONS' for t in n.targets))
    result = ast.literal_eval(node.value)
    before = ast.literal_eval(lab.outer)
    expected = {src: values[i] for i, (_s, src, _t) in enumerate(entries) if src not in skipped}
    if result.get(target) != expected or {k: v for k, v in result.items() if k != target} != \
            {k: v for k, v in before.items() if k != target}:
        die("the rebuilt _TRANSLATIONS differs from the intended one: file not written")
    if new.encode()[:start] != lab.data[:start]:
        die("the text before _TRANSLATIONS changed: file not written")
    path.write_text(new)
    print(f"{path.name}: _TRANSLATIONS['{target}'] written, {len(expected)} entries"
          + (f" ({len(values) - len(expected)} grade title(s) left out: their archive key is kept)" if skipped else ""))


# ---------------------------------------------------------------------------
# inline <lang>= of the import-time tr() calls
# ---------------------------------------------------------------------------


def inline(path, target, dry_run):
    lab = Lab(path)
    if target not in lab.languages:
        die(f"no _TRANSLATIONS['{target}'] yet: merge first")
    table = {k.value: v.value for k, v in zip(lab.languages[target][1].keys, lab.languages[target][1].values)}
    edits, manual, mismatched = [], [], []
    for node, import_time in lab.calls:
        first = node.args[0] if node.args else None
        has = next((k for k in node.keywords if k.arg == target), None)
        if not isinstance(first, ast.Constant):
            if has is None:
                where = 'import time' if import_time else 'run time'
                manual.append(f"line {node.lineno}: tr() of a computed text ({where}) without {target}=: "
                              f"{lab.segment(node)[:90]!r}")
            continue
        if not import_time or node.lineno > lab.outer.end_lineno:
            continue        # run time, or after _TRANSLATIONS: the call finds the dict itself
        value = table.get(first.value)
        if not value:
            manual.append(f"line {node.lineno}: no _TRANSLATIONS['{target}'] entry for {first.value[:60]!r}")
            continue
        if has is not None:
            if not (isinstance(has.value, ast.Constant) and has.value.value == value):
                mismatched.append(f"line {node.lineno}: {target}= differs from _TRANSLATIONS['{target}']")
            continue
        anchor = node.keywords[-1] if node.keywords else first
        anchor_end = lab.end(anchor.value if isinstance(anchor, ast.keyword) else anchor)
        line_start, line_end = lab.line_of(anchor_end)
        first_start = lab.start(first)          # a continuation line is aligned under the first argument
        indent = len(lab.data[lab.line_of(first_start)[0]:first_start].decode())
        text_literal = literal(value, '')
        same_line = f", {target}={text_literal}"
        tail = lab.data[anchor_end:line_end].decode()
        head = lab.data[line_start:anchor_end].decode()
        if node.lineno == node.end_lineno and len(head) + len(same_line) + len(tail) <= MAX_LINE:
            insertion = same_line
        else:
            insertion = f",\n{' ' * indent}{target}={text_literal}"
        edits.append((anchor_end, insertion, node.lineno))
    for line in manual:
        print(f"to do by hand: {line}")
    for line in mismatched:
        print(f"ERROR: {line}")
    if not edits:
        print(f"{path.name}: no {target}= to add")
        sys.exit(1 if mismatched else 0)
    data = lab.data
    for pos, insertion, _lineno in sorted(edits, reverse=True):
        data = data[:pos] + insertion.encode() + data[pos:]
    new = data.decode()
    ast.parse(new)
    for _pos, insertion, lineno in sorted(edits, key=lambda e: e[2]):
        print(f"line {lineno}: +{insertion.strip(', ').strip()[:100]}")
    if dry_run:
        print(f"(dry run: {len(edits)} edit(s), nothing written)")
        return
    path.write_text(new)
    check_lab = Lab(path)
    table = {k.value: v.value for k, v in zip(check_lab.languages[target][1].keys,
                                               check_lab.languages[target][1].values)}
    for node, import_time in check_lab.calls:
        first = node.args[0] if node.args else None
        if import_time and isinstance(first, ast.Constant) and node.lineno < check_lab.outer.lineno:
            has = next((k for k in node.keywords if k.arg == target), None)
            if has is None or getattr(has.value, 'value', None) != table.get(first.value):
                die(f"line {node.lineno}: {target}= missing or different after the edit")
    print(f"{path.name}: {len(edits)} {target}= added")
    sys.exit(1 if mismatched else 0)


# ---------------------------------------------------------------------------
# titles.json
# ---------------------------------------------------------------------------


def _source_title(lab):
    """The source text of the module title (its tr() literal), or None."""
    for node in lab.tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'title' for t in node.targets):
            call = node.value
            if isinstance(call, ast.Call) and _call_name(call) == 'tr' and call.args \
                    and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
                return call.args[0].value
    return None


def _module_title(lab, target):
    """(the target text of the module title or None, reason)."""
    for node in lab.tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'title' for t in node.targets):
            call = node.value
            if not (isinstance(call, ast.Call) and _call_name(call) == 'tr' and call.args
                    and isinstance(call.args[0], ast.Constant)):
                return None, "the module title is not tr('...')"
            inline_value = next((k.value.value for k in call.keywords
                                 if k.arg == target and isinstance(k.value, ast.Constant)), None)
            if inline_value:
                return inline_value, ''
            d = lab.languages.get(target, (None, None))[1]
            if d is not None:
                for k, v in zip(d.keys, d.values):
                    if k.value == call.args[0].value and v.value:
                        return v.value, ''
            return None, f"the module title has no {target} text"
    return None, "the module has no title"


def titles(path, target, dry_run):
    lab = Lab(path)
    name, directory = (path.parent.name, path.parent.parent) if path.name == 'srelab.py' else (path.name, path.parent)
    tpath = directory / 'titles.json'
    if not tpath.is_file():
        print(f"no {tpath}: nothing to do (that directory has no titles.json)")
        return
    text = tpath.read_text()
    data = json.loads(text)
    if json.dumps(data, indent=2, ensure_ascii=False) + "\n" != text:
        die(f"{tpath} does not round-trip through json.dumps(indent=2): edit it by hand")
    changes = []
    title_text, reason = _module_title(lab, target)
    entry = data.get(name)
    if title_text is None:
        print(f"warning: title not changed: {reason}")
    elif isinstance(entry, dict):
        if entry.get(target) != title_text:
            data[name] = dict(sorted({**entry, target: title_text}.items()))
            changes.append(f'"{name}" {target}: {title_text}')
    elif isinstance(entry, str) and entry == _source_title(lab):
        # a title in one language is a plain string (sre make-titles writes it so): it becomes a dict
        data[name] = dict(sorted({lab.default_language: entry, target: title_text}.items()))
        changes.append(f'"{name}" {target}: {title_text} (the plain {lab.default_language} title made a dict)')
    else:
        print(f"warning: the entry of {name} in titles.json is {type(entry).__name__}, not a {{lang: text}} dict "
              f"nor the module title: add the {target} title by hand if wanted")
    languages = data.get(TITLES_LANGUAGES_KEY)
    if isinstance(languages, dict):
        current = languages.get(name)
        if current:
            others = set(current) - {lab.default_language}
        else:
            others = {lang for lang, (_k, d) in lab.languages.items()
                      if any(isinstance(v, ast.Constant) and v.value for v in d.values)}
        wanted = [lab.default_language] + sorted((others | {target}) - {lab.default_language})
        if current != wanted:
            languages[name] = wanted
            changes.append(f'"{TITLES_LANGUAGES_KEY}" "{name}": {current} -> {wanted}')
    else:
        print(f"note: {tpath.name} has no {TITLES_LANGUAGES_KEY} option (sre make-titles writes it)")
    for c in changes:
        print(c)
    if not changes:
        print(f"{tpath}: nothing to change")
        return
    if dry_run:
        print("(dry run: nothing written)")
        return
    tpath.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    print(f"{tpath}: {len(changes)} change(s) written")


# ---------------------------------------------------------------------------
# hints: the code that builds per-language values
# ---------------------------------------------------------------------------

_HINT_RE = re.compile(r"""['"](?:en|fr|de)['"]|\blang(?:uage)?\s*(?:==|!=|in)\b|for\s+lang\b|_en\b|_fr\b|"""
                      r"""TranslatedText\(|_by_language\(|\.resolve\(""")


def hints(path, quiet_header=False, target='de'):
    lab = Lab(path)
    inside = range(lab.outer.lineno, lab.outer.end_lineno + 1)
    found = []
    for n, line in enumerate(lab.text.splitlines(), 1):
        stripped = line.strip()
        if n in inside:
            continue
        if stripped.startswith('#') or not _HINT_RE.search(line):
            continue
        if re.match(r"^(default_language|tr)\s*=", stripped):
            continue
        found.append(f"  {n}: {stripped[:150]}")
    import_time = [node for node, it in lab.calls if it]
    computed = [node for node, _it in lab.calls if not (node.args and isinstance(node.args[0], ast.Constant))]
    if not quiet_header or found or computed or lab.grade_title_keys():
        print(f"{path.name}: {len(import_time)} tr() at import time (`inline` adds their {target}=), "
              f"{len(computed)} tr() of a computed text ({target}= by hand)")
    if found:
        print(f"lines that build per-language values (each language dict / branch needs its "
              f"{language_name(target)}):")
        print("\n".join(found))
    titles = lab.grade_title_keys()
    if titles:
        print(f"grade element / part titles built with tr() ({len(titles)}): a new language changes their archive "
              f"key; decide with the user, `merge --skip-grade-titles` leaves them out:")
        for text, line in sorted(titles.items(), key=lambda kv: kv[1]):
            print(f"  {line}: {text[:100]!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('action', choices=('extract', 'check', 'merge', 'inline', 'titles', 'hints'))
    parser.add_argument('lab')
    parser.add_argument('work', nargs='?')
    parser.add_argument('--lang', default='de')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--skip-grade-titles', action='store_true',
                        help='merge: leave out the entries used as grade element / part titles (archive keys kept)')
    args = parser.parse_args()
    path = lab_path(args.lab)
    if args.action in ('extract', 'check', 'merge'):
        if not args.work:
            die(f"{args.action} needs a work directory")
        if args.action == 'merge':
            merge(path, Path(args.work), args.lang, args.skip_grade_titles)
        else:
            {'extract': extract, 'check': check}[args.action](path, Path(args.work), args.lang)
    elif args.action == 'inline':
        inline(path, args.lang, args.dry_run)
    elif args.action == 'titles':
        titles(path, args.lang, args.dry_run)
    else:
        hints(path, target=args.lang)


main()
