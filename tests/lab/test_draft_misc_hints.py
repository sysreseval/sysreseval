"""The hints of the labs of lab/sre/_DRAFT_misc, and of those that left it for lab/sre with their hints
(`PUBLISHED_LABS`) (`hint()`, rule 18 of the lab skills): every question after the session question has three free
levels in every language of the lab.

For every lab but those of WITHOUT_HINTS, built without Docker as `sre check` does (default data, `initial`, one `grade()` pass):

- the session question (the first one) has no hint; every other question has the levels 1, 2, 3, each text with the
  label of its level (**Indice N.** / **Hint N.** / **Hinweis N.**), the same texts in every language;
- a student is shown the levels taken only, and never an instructor text;
- a hint holds no form field, its references to the course resolve and it renders as HTML;
- no hint gives a value a form asks for (the `final` cheat answers), unless a question shows it without its hints;
- the hints are free: the grade is the same with every level taken, and the lab gives no text on their cost.
"""
import contextlib
import importlib.util
import io
import json
import random
import re
import sys
from functools import lru_cache
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from SRE import params
from SRE.common import TranslatedText
from SRE.form_spec import form_fields
from SRE.hints import entry
from SRE.informations import resolve_informations, resolve_text
from SRE.instructor_text import HINT_CLASS, hint_levels, keep_fragments, markdown_to_html, strip_instructor
from SRE.utils import generate_default_data, lab_languages, lab_module_as_srelab, offline_net_scheme

_REPO = Path(__file__).resolve().parents[2]          # tests/lab/<this file>
sys.path.insert(0, str(_REPO / 'lib'))

_DIR = _REPO / 'lab' / 'sre' / '_DRAFT_misc'
WITHOUT_HINTS = ()                                   # every lab of the directory now has hints; a hint-less lab goes here
# the labs moved to lab/sre with their hints (vlan.py 2026-12-27), still held to the same rules
_PUBLISHED_DIR = _REPO / 'lab' / 'sre'
PUBLISHED_LABS = ('vlan.py',)
LABS = sorted([p.name for p in _DIR.glob('*.py') if p.name not in WITHOUT_HINTS] + list(PUBLISHED_LABS))
LABELS = {'fr': 'Indice', 'en': 'Hint', 'de': 'Hinweis'}
LEVELS = (1, 2, 3)


def _module(name):
    path = (_PUBLISHED_DIR if name in PUBLISHED_LABS else _DIR) / name
    spec = importlib.util.spec_from_file_location(f"hints_{re.sub(r'[^a-z0-9]', '_', name[:-3])}", path)
    module = importlib.util.module_from_spec(spec)
    with contextlib.redirect_stdout(io.StringIO()), lab_module_as_srelab(module):
        spec.loader.exec_module(module)
    return module


@lru_cache(maxsize=None)
def _data(name):
    """(module, data) of the lab: the data is drawn once per process (certificates take time)."""
    module = _module(name)
    state = random.getstate()
    random.seed(20261222)
    try:
        with lab_module_as_srelab(module):
            return module, generate_default_data(module)
    finally:
        random.setstate(state)


def _graded(name, taken=()):
    """(module, net scheme, grade) of one grade() pass, every test unanswered, with the hints *taken*."""
    module, data = _data(name)
    with lab_module_as_srelab(module), contextlib.redirect_stdout(io.StringIO()):
        ns = offline_net_scheme(module, data, name[:-3])
        initial = getattr(ns, params.initial_state_name, None)
        if callable(initial):
            initial()                     # it may complete the data
        ns = offline_net_scheme(module, data, name[:-3])
        grade = module.Grade(net_scheme=ns)
        grade._default_language = module.default_language
        grade._hints = [dict(h) for h in taken]
        grade.reset_before_grade()
        grade.grade()
    return module, ns, grade


@pytest.fixture(params=LABS)
def built(request, tmp_pub_dir):
    params.SRE.args = MagicMock(user=False, debug=False, instructor_mode=False)
    module, ns, grade = _graded(request.param)
    return request.param, module, ns, grade, grade.get_questions_ordered()


def _text(value, lang):
    return TranslatedText.from_value(value).resolve(lang)


def _labels(text, lang, level):
    return text.count(f"**{LABELS[lang]} {level}.**")


def _cheat_values(grade, question):
    """The values of the `final` cheat answers of a question, one character long ones left out."""
    given = (grade.get_cheat_answers('final') or {}).get(question.question_hash)
    if isinstance(given, str) and given.startswith('{'):
        given = json.loads(given)
    values = given.values() if isinstance(given, dict) else [given] if given else []
    return {str(v) for v in values if len(str(v)) > 1}


def _occurs(value, text):
    return re.search(rf'(?<![\w.:-]){re.escape(value)}(?![\w:-])', text, re.I) is not None


def test_every_question_of_a_part_has_free_hints(built):
    name, module, ns, grade, questions = built
    languages = lab_languages(module)
    _, numbering = resolve_informations(ns.informations)
    bad = []
    assert not any(hint_levels(_text(questions[0].description, lang)) for lang in languages), 'the session question'
    student = {lang: "\n".join(strip_instructor(_text(q.description, lang)) for q in questions) for lang in languages}
    for number, q in enumerate(questions[1:], 2):
        resolved = resolve_text(TranslatedText.from_value(q.description), numbering)     # an unknown tag raises
        for lang in languages:
            where = (number, lang)
            text = _text(q.description, lang)
            if hint_levels(text) != list(LEVELS):
                bad.append((where, f'levels {hint_levels(text)}'))
                continue
            if any(not _labels(text, lang, n) or _labels(text, lang, n) != _labels(
                    _text(q.description, module.default_language), module.default_language, n) for n in LEVELS):
                bad.append((where, 'the labels'))
            for taken in (0, *LEVELS):
                shown = keep_fragments(text, instructor=False, hints=taken)
                if [bool(_labels(shown, lang, n)) for n in LEVELS] != [n <= taken for n in LEVELS]:
                    bad.append((where, f'what a student who took {taken} levels is shown'))
                if keep_fragments(shown, instructor=False, hints=None) != shown:
                    bad.append((where, 'an instructor text shown to a student'))
            bare, hinted = strip_instructor(text), keep_fragments(text, instructor=False, hints=None)
            if form_fields(hinted) != form_fields(bare):
                bad.append((where, 'a form field in a hint'))
            html = markdown_to_html(_text(resolved, lang), hints=None)
            if '```' in html or '@@ref' in html or "{'" in hinted or HINT_CLASS not in html:
                bad.append((where, 'the rendered text'))
            if HINT_CLASS in markdown_to_html(_text(resolved, lang)):
                bad.append((where, 'a hint drawn although none was taken'))
            for value in _cheat_values(grade, q):
                if _occurs(value, hinted) and not _occurs(value, student[lang]):
                    bad.append((where, f'a hint gives the value {value!r} of a form'))
    assert bad == []


def test_the_hints_cost_nothing(built):
    name, module, ns, grade, questions = built
    taken = [entry(q.question_hash, n) for q in questions[1:] for n in LEVELS]
    _, _, with_hints = _graded(name, taken)
    assert ([(str(e.title), e.grade, e.max_grade) for e in with_hints.get_grade_list()]
            == [(str(e.title), e.grade, e.max_grade) for e in grade.get_grade_list()])
    assert getattr(with_hints, '_hints_text', None) is None


@pytest.mark.parametrize('name', WITHOUT_HINTS)
def test_a_lab_without_hints_has_none_at_all(name, tmp_pub_dir):
    params.SRE.args = MagicMock(user=False, debug=False, instructor_mode=False)
    module, _, grade = _graded(name)
    assert not any(hint_levels(_text(q.description, lang)) for q in grade.get_questions_ordered()
                   for lang in lab_languages(module)), f'{name} has hints now: take it out of WITHOUT_HINTS'
