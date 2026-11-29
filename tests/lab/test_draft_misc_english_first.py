"""The labs of lab/sre/_DRAFT_misc written in English first (`tr = make_tr('en')`, their French to come).

The other labs of the directory are written in French and checked by test_draft_misc_translations.py,
which leaves these out.  For each English-first lab:

- its `_TRANSLATIONS` holds French at most, with no entry left over, every French entry keeps the
  markup of its English text (placeholders, doubled braces, course markers, anchors, fences, form
  fields with their regexes and dropdown values), and an import-time `tr()` with a French entry
  carries it inline (`fr=`, equal to the entry);
- built without Docker as `sre check` does (default data, `initial`, one `grade()` pass in instructor
  mode), its texts render: no placeholder left, references resolved, fences rendered, every grade
  element and every state described (but the lifecycle states `initial`, `save`,
  `restore`);
- once it has its French (a `'fr'` dict): every `tr()` literal has a French entry, and built the same way
  it reads in French: the course declares the same sections in both languages, no question, grade
  element, part or state description is left in English, every French text renders and keeps the form
  fields of its English text.
"""
import ast
import contextlib
import importlib.util
import io
import re
import sys
from collections import Counter
from pathlib import Path

import pytest

from SRE import form_spec, params
from SRE.common import TranslatedText
from SRE.informations import resolve_informations, resolve_text
from SRE.instructor_text import markdown_to_html
from SRE.utils import generate_default_data, lab_module_as_srelab, offline_net_scheme

_REPO = Path(__file__).resolve().parents[2]          # tests/lab/<this file>
sys.path.insert(0, str(_REPO / 'lib'))
sys.path.insert(0, str(_REPO / 'src' / 'tools'))

import check_sre_translations as cst  # noqa: E402

_DIR = _REPO / 'lab' / 'sre' / '_DRAFT_misc'


def _source_language(path):
    """The language of the `tr()` texts of a lab file: its module-level `default_language`."""
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'default_language'
                                                for t in node.targets) and isinstance(node.value, ast.Constant):
            return node.value.value
    return None


LABS = sorted(p.name for p in _DIR.glob('*.py') if _source_language(p) == 'en')

_PLACEHOLDER_RE = re.compile(
    r'(?<!\{)\{([A-Za-z_][A-Za-z_0-9]*)(?:\.[A-Za-z_0-9]+|\[[^\]]*\])*(?:[!:][^{}]*)?\}(?!\})')
_MARKER_RE = re.compile(r'@@(sec|tag|toc|ref)(?::([^@\s]*))?@@')
_ANCHOR_RE = re.compile(r'<a id="[^"]*"></a>')


def _tree(name):
    return ast.parse((_DIR / name).read_text())


def _fields(text):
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


def markup_problems(source, translation):
    """What *translation* lost or changed of the markup of *source*."""
    problems = []
    if set(_PLACEHOLDER_RE.findall(source)) != set(_PLACEHOLDER_RE.findall(translation)):
        problems.append('placeholders')
    if (source.count('{{'), source.count('}}')) != (translation.count('{{'), translation.count('}}')):
        problems.append('doubled braces')
    if _markers(source) != _markers(translation):
        problems.append('course markers')
    if Counter(_ANCHOR_RE.findall(source)) != Counter(_ANCHOR_RE.findall(translation)):
        problems.append('anchors')
    if source.count('```') != translation.count('```'):
        problems.append('fences')
    if _fields(source) != _fields(translation):
        problems.append('form fields')
    return problems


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
        func = node.func
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
        if name == 'tr':
            self.calls.append((node, not self.in_function))
        self.generic_visit(node)


def _resolve(text, lang):
    return text.resolve(lang) if isinstance(text, TranslatedText) else str(text or '')


def _placeholders(text):
    """The {names} left in a text outside the fences and the form markers."""
    text = re.sub(r'```.*?```', '', re.sub(r'@@\{.*?\}@@', '', text), flags=re.S)
    return set(_PLACEHOLDER_RE.findall(text))


def _built(name):
    """(module, net_scheme, grade) of the lab *name*: default data, `initial`, one grade() pass in
    instructor mode."""
    spec = importlib.util.spec_from_file_location(f"draft_misc_{re.sub(r'\W', '_', name[:-3])}", _DIR / name)
    module = importlib.util.module_from_spec(spec)
    with contextlib.redirect_stdout(io.StringIO()), lab_module_as_srelab(module):
        spec.loader.exec_module(module)
        data = generate_default_data(module)
        ns = offline_net_scheme(module, data, name[:-3])
        marker = Path(params.instructor_mode_marker_filename(ns.running_lab_name))
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
        ns = offline_net_scheme(module, data, name[:-3])
        initial = getattr(ns, params.initial_state_name, None)
        if callable(initial):
            ns._ops, ns._host_ops = {}, {}
            initial()
        grade = module.Grade(net_scheme=ns)
        grade._default_language = module.default_language
        grade.grade()
    return module, ns, grade


def test_the_english_first_labs_are_found():
    assert 'web-hosting.py' in LABS


@pytest.mark.parametrize('name', LABS)
def test_french_entries(name):
    tree = _tree(name)
    translations = cst.get_translations(tree)
    assert translations is not None, 'no literal _TRANSLATIONS dict'
    assert set(translations) <= {'fr'}
    french = translations.get('fr', {})
    strings = cst.get_tr_strings(tree)
    assert sorted(s.strip()[:60] for s in set(french) - strings) == [], 'left over'
    assert {en.strip()[:60]: p for en, fr in french.items() if fr and (p := markup_problems(en, fr))} == {}
    walker = _Calls()
    walker.visit(tree)
    missing = []
    for node, import_time in walker.calls:
        first = node.args[0] if node.args else None
        inline = next((k.value for k in node.keywords if k.arg == 'fr'), None)
        if import_time and isinstance(first, ast.Constant) and first.value in french:
            if not isinstance(inline, ast.Constant) or inline.value != french[first.value]:
                missing.append(node.lineno)
    assert missing == []


@pytest.mark.parametrize('name', LABS)
def test_texts_render(name, tmp_pub_dir):
    module, ns, grade = _built(name)
    assert module.default_language == 'en'
    resolved, numbering = resolve_informations(ns.informations)
    course = _resolve(resolved, 'en')
    assert numbering.sections('en') and '@@sec' not in course and '@@ref' not in course
    assert '```' not in markdown_to_html(course)
    bad = []
    for q in grade.get_questions_ordered():
        title = _resolve(q.title, 'en')
        text = _resolve(q.description, 'en')
        if "{'" in text or _placeholders(text):
            bad.append((title, 'unformatted text'))
        shown = _resolve(resolve_text(TranslatedText.from_value(q.description, 'en'), numbering), 'en')
        if '@@ref' in shown:
            bad.append((title, 'unresolved reference'))
        if '```' in markdown_to_html(shown, show_instructor=True):
            bad.append((title, 'fence not rendered'))
    for element in grade.get_grade_list():
        text = _resolve(element.description, 'en')
        if not text.strip() or "{'" in text or _placeholders(text):
            bad.append((str(element.title), 'grade element'))
    for attribute in dir(module.NetScheme):
        state = getattr(module.NetScheme, attribute)
        if getattr(state, '_is_sre_state', False) and attribute not in params.lifecycle_state_names:
            if not _resolve(getattr(state, '_sre_state_description', None), 'en').strip():
                bad.append((attribute, 'state without a description'))
    assert bad == []


# the English-first labs that have their French
FRENCH_LABS = [name for name in LABS if 'fr' in (cst.get_translations(_tree(name)) or {})]
# two of the commonest English words: a French text equal to such an English one was not translated
_ENGLISH_RE = re.compile(r"\b(?:the|and|with|which|this|that|are|is|of|to|for|when|from)\b")


def _looks_english(text):
    return len(_ENGLISH_RE.findall(text)) >= 1 and len(text.split()) >= 3


def test_a_lab_with_its_french_is_found():
    assert 'web-hosting.py' in FRENCH_LABS


@pytest.mark.parametrize('name', FRENCH_LABS)
def test_french_is_complete(name):
    tree = _tree(name)
    french = cst.get_translations(tree)['fr']
    missing = [s.strip()[:60] for s in cst.get_tr_strings(tree) if not (french.get(s) or '').strip()]
    assert missing == []
    # an entry copied from its English (a name alone, `nginx`, `HTTP/2`, may stay as it is)
    copied = [en.strip()[:60] for en, fr in french.items() if fr == en and len(re.findall(r'[A-Za-z]{2,}', en)) >= 2]
    assert copied == []


@pytest.mark.parametrize('name', FRENCH_LABS)
def test_texts_read_in_french(name, tmp_pub_dir):
    module, ns, grade = _built(name)
    assert _resolve(module.title, 'fr') != _resolve(module.title, 'en')
    resolved, numbering = resolve_informations(ns.informations)
    sections = {lang: [(s.number, s.tag) for s in numbering.sections(lang)] for lang in ('en', 'fr')}
    assert sections['en'] == sections['fr']
    course = _resolve(resolved, 'fr')
    assert course != _resolve(resolved, 'en') and '@@sec' not in course and '@@ref' not in course
    assert '```' not in markdown_to_html(course)

    def untranslated(text):
        english, french = _resolve(text, 'en'), _resolve(text, 'fr')
        return _looks_english(english) and english == french

    bad = []
    for q in grade.get_questions_ordered():
        title = _resolve(q.title, 'en')
        if untranslated(q.title) or untranslated(q.description):
            bad.append((title, 'untranslated'))
        english, french = _resolve(q.description, 'en'), _resolve(q.description, 'fr')
        if "{'" in french or _placeholders(french) - _placeholders(english):
            bad.append((title, 'unformatted text'))
        if form_spec.form_fields(english) != form_spec.form_fields(french):
            bad.append((title, 'form fields'))
        shown = _resolve(resolve_text(TranslatedText.from_value(q.description, 'en'), numbering), 'fr')
        if '@@ref' in shown:
            bad.append((title, 'unresolved reference'))
        if '```' in markdown_to_html(shown, show_instructor=True):
            bad.append((title, 'fence not rendered'))
    for element in grade.get_grade_list():
        french = _resolve(element.description, 'fr')
        if untranslated(element.description) or not french.strip() or "{'" in french or _placeholders(french):
            bad.append((str(element.title), 'grade element'))
    for part in grade.get_grade_parts():
        if untranslated(part.description):
            bad.append((str(part.title), 'part'))
    for attribute in dir(module.NetScheme):
        state = getattr(module.NetScheme, attribute)
        if getattr(state, '_is_sre_state', False) and untranslated(getattr(state, '_sre_state_description', None)):
            bad.append((attribute, 'state'))
    assert bad == []
