#!/usr/bin/env python3
"""audit — the offline checks of an existing sre lab, before and after a review (no Docker, no root):

    venv/bin/python <skill>/scripts/audit.py <lab.py> [--json out.json] [--seed N] [--html DIR] [--exam]

Run from the root of the repository. The lab is built as `sre check` does (default data drawn with a fixed
seed, `secrets` drawn from it too), then checked:

- build: the Data round trip, the operations of every state;
- grade(): the multi-pass loop of run_tests() with every output ('', 1) then ('', 0): no exception, the tests
  registered on every pass, the elements that score although every test fails and no answer is given;
- questions: forms without their `final` cheat answers, questions without hash= and duplicate hashes, questions
  without an instructor() solution (or without it in a language of the lab);
- forms: a dropdown option of value '' (the core reserves it for the placeholder it puts first in every dropdown
  of a question form), and a form saved untouched (dropdowns on that placeholder, empty fields) that scores more
  than no answer, or makes grade() raise;
- grade elements, parts and states without a description, grade / part titles in tr();
- hints (rule 18 of sre-standard-lab-fr/reference/rules.md: three free levels on every question of a part): a gap
  in the levels, a form field in a hint, a hint shown to nobody (title, course, state, grade element or part),
  languages with other levels, a hint that gives a value of the final cheat answers which no question shows, a
  question after the session question without hint (not for an exam), and the cost: grade() run with every
  level taken against none;
- a second instance (another seed): the course must be the same, the hash of a question without hash= too;
- every text of every language of the lab through markdown_to_html, with and without the instructor texts (the
  hints drawn with them, every level, as the instructor view shows them);
- lab_version (rule 19): there, "<major>.<minor>", and raised when the file differs from its last commit;
- the source (AST): and / or / a conditional expression around a test in the Grade class, .format() with a tr()
  argument, instructor() at module level, tr() run at import time or on an f-string without its inline
  translations;
- the structure (parts, states, solve_* states), the deliverables (lab test, mock data, titles.json),
  identifiers that look French, src/tools/check_sre_translations.py.

--exam (an exam): its Informations tab is the session sheet
of the instance, not a course, and an exam has no lab test, mock data or titles.json line (it must stay out of
the repository), so those checks are left out; instead: the path holds an affix of params.exam_only_affix (else
sre list shows it), the file is ignored by git, export_kathara_project is False, no state a student may apply,
no save / restore, and the machines students can open are listed (each one to check for a leak).

Levels: error = a defect to fix, warn = a gap against the current rules (fixing it may cost: see
reference/change-costs.md), look = a place to read by eye (often fine). Exit status 1 when there is an error.
"""
import argparse
import ast
import atexit
import contextlib
import dataclasses
import importlib.util
import io
import json
import random
import re
import shutil
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path
from unittest.mock import MagicMock

sys.dont_write_bytecode = True      # no __pycache__ beside the lab or in the skill

REPO = Path.cwd()
if not (REPO / 'src' / 'SRE').is_dir():
    sys.exit("ERROR: run this from the root of the sre repository")
sys.path[:0] = [str(REPO / 'src'), str(REPO / 'lib')]

from SRE import params  # noqa: E402
from SRE.common import TranslatedText  # noqa: E402
from SRE.form_spec import (  # noqa: E402
    PLACEHOLDER_VALUE, coerce_answers, field_chunks, form_fields, parse_form_description, placeholder_label,
)
from SRE import hint_penalties  # noqa: E402
from SRE.hints import entry as hint_entry  # noqa: E402
from SRE.informations import has_markers, resolve_informations, resolve_text  # noqa: E402
from SRE.instructor_text import (  # noqa: E402
    has_instructor, hint_levels, keep_fragments, markdown_to_html, strip_instructor,
)
from SRE.utils import (  # noqa: E402
    generate_default_data, hints_ignored, lab_hint_penalties, lab_languages, lab_module_as_srelab,
    lab_version, offline_net_scheme, set_hint_settings,
)

LIFECYCLE_STATES = set(params.lifecycle_state_names)
QUESTION_METHODS = {'question_text', 'question_form', 'question_dummy'}
FRENCH_WORDS = {'serveur', 'routeur', 'sonde', 'reseau', 'réseau', 'passerelle', 'poste', 'parefeu', 'fichier',
                'utilisateur', 'motdepasse', 'cle', 'clef', 'adresse', 'partie', 'sortie', 'entree', 'interne',
                'externe', 'commutateur', 'pont', 'nom', 'mdp', 'eleve', 'etudiant', 'attaquant', 'victime',
                'serveurs', 'routeurs', 'reponse', 'regle', 'regles', 'chaine', 'journal', 'sauvegarde'}
MAX_PASSES = 20


class Audit:
    def __init__(self):
        self.findings = []
        self.summary = {}

    def add(self, level, area, message, line=None):
        self.findings.append({'level': level, 'area': area, 'message': message, 'line': line})


# ---------------------------------------------------------------- building

def isolate():
    """The process-wide state a build needs, in a fresh temporary pub directory (removed at exit)."""
    args = MagicMock()
    args.user = args.debug = args.instructor_mode = args.debug_web_project = args.update_web = False
    args.engine = None
    params.SRE.args = args
    top = tempfile.mkdtemp(prefix='sre-audit-')
    atexit.register(shutil.rmtree, top, True)
    pub = Path(top) / 'pub'
    pub.mkdir()
    params.sre_pub_dir = str(pub)
    params.sre_projects_dir = str(pub / 'projects')
    params.self_grade_timestamp_dir = str(pub / 'last_self_grades')
    params.save_tmp_dir = str(pub / 'tmp')
    params.web_updates_dir = str(pub / params.web_updates_dir_name)


def deterministic_secrets():
    """The functions of `secrets` drawn from the seeded `random` (labs draw tokens and passwords with them)."""
    import secrets
    secrets.token_bytes = lambda n=32: random.getrandbits(8 * n).to_bytes(n, 'big')
    secrets.token_hex = lambda n=32: secrets.token_bytes(n).hex()
    secrets.token_urlsafe = lambda n=32: __import__('base64').urlsafe_b64encode(
        secrets.token_bytes(n)).rstrip(b'=').decode()
    secrets.choice = random.choice
    secrets.randbelow = random.randrange
    secrets.randbits = random.getrandbits


def lab_name_of(path):
    return path.parent.name if path.name == 'srelab.py' else path.stem


def import_lab(path):
    safe = re.sub(r'\W', '_', lab_name_of(path))
    spec = importlib.util.spec_from_file_location(f"audit_{safe}", path)
    module = importlib.util.module_from_spec(spec)
    with contextlib.redirect_stdout(io.StringIO()), lab_module_as_srelab(module):
        spec.loader.exec_module(module)
    return module


def net_scheme(module, data, name, instructor):
    """The NetScheme of *data*, in instructor mode or not (the marker of the offline project name)."""
    with lab_module_as_srelab(module):
        ns = offline_net_scheme(module, data, name)
        marker = Path(params.instructor_mode_marker_filename(ns.running_lab_name))
        if instructor:
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.touch()
        elif marker.exists():
            marker.unlink()
        return offline_net_scheme(module, data, name)


def started(module, data, name, instructor):
    """The NetScheme of a project as `sre start` leaves it: `initial` run, which may complete the data
    (data.json is saved after it), then built again for the evaluation."""
    ns = net_scheme(module, data, name, instructor)
    initial = getattr(ns, params.initial_state_name, None)
    if callable(initial):
        ns._ops, ns._host_ops = {}, {}
        with lab_module_as_srelab(module), contextlib.redirect_stdout(io.StringIO()):
            initial()
    return net_scheme(module, data, name, instructor)


def draw(module, seed):
    random.seed(seed)
    with lab_module_as_srelab(module):
        return generate_default_data(module)


def simulate(module, ns, outputs, answers=None, hints=None):
    """grade() as run_tests() calls it: once per step plus once more, the tests of the steps done filled with
    outputs(machine, command, step) -> (stdout, code); *hints*: the hints taken (entries of SRE.hints), as
    load_hints() reads them from the log of the project. Returns (grade, [set of test keys per pass])."""
    grade = module.Grade(net_scheme=ns)
    grade._default_language = getattr(module, 'default_language', 'en')
    with contextlib.redirect_stderr(io.StringIO()):     # (penalties that cannot be read: told by hint_checks)
        set_hint_settings(grade, module)         # set by every command that grades, as _default_language
    grade._hints = [dict(e) for e in hints or ()]
    passes, step = [], 1
    with lab_module_as_srelab(module), contextlib.redirect_stdout(io.StringIO()):
        while True:
            grade.reset_before_grade()
            grade.grade()
            keys = {(m, s, c) for (m, s), cmds in grade.get_tests().items() for (c, _t) in cmds}
            keys |= {('<host>', s, c) for s, cmds in grade._host_tests.items() for (c, _t) in cmds}
            passes.append(keys)
            if len(passes) == 1:
                if isinstance(answers, dict):      # {question hash: stored answer}, as answers.json holds them
                    grade._answers = dict(answers)
                else:
                    grade._answers = dict(grade.get_cheat_answers(answers) or {}) if answers else {}
            if step > grade.max_step or len(passes) >= MAX_PASSES:
                break
            for (m, s), cmds in grade.get_tests().items():
                if s <= step:
                    for key in list(cmds):
                        cmds[key] = outputs(m, key[0], s)
            for s, cmds in grade._host_tests.items():
                if s <= step:
                    for key in list(cmds):
                        cmds[key] = outputs('<host>', key[0], s)
            step += 1
    return grade, passes


def state_ops(ns, name):
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    with contextlib.redirect_stdout(io.StringIO()):
        getattr(ns, name)()
    count = sum(len(ops) for step in ns._ops.values() for ops in step.values())
    return count + sum(len(v) for v in (ns._host_ops or {}).values() if isinstance(v, list))


def states_of(module):
    out = {}
    for attr in dir(module.NetScheme):
        fn = getattr(module.NetScheme, attr, None)
        if callable(fn) and getattr(fn, '_is_sre_state', False):
            out[attr] = fn
    return out


def form_checks(audit, module, ns, grade, questions, forms, languages, default):
    """Area `forms` (pitfalls.md, *Dropdowns start on a placeholder*): the core puts a placeholder of value ''
    first in every dropdown of a question form, and a form saves all its fields once one changes, so (1) no
    dropdown of the lab may have an option of value '' of its own, and (2) a form saved untouched (every
    dropdown on its placeholder, every field empty, every checkbox as drawn) must score exactly what no answer
    scores. `grade` is the run with every test ('', 1) and no answer."""
    untouched, dropdowns = {}, 0
    for q in forms:
        label = f"question {questions.index(q) + 1} ({str(text_in(q.title, default) or '')[:50]!r})"
        for lang in languages:
            text = text_in(q.description, lang)
            if text is None:
                continue
            for chunk in field_chunks(parse_form_description(text)):
                if chunk.kind != 'select':
                    continue
                dropdowns += lang == languages[0]
                if PLACEHOLDER_VALUE in chunk.values:
                    audit.add('error', 'forms', f"{label}: the dropdown {chunk.name} ({lang}) has an option of "
                              f"value '' ({chunk.labels[chunk.values.index(PLACEHOLDER_VALUE)]!r}): the core "
                              "reserves that value for the placeholder it puts first; give it a value of its own "
                              "or remove it (pitfalls: dropdowns)")
        description = TranslatedText.from_value(q.description).resolve(default)
        chunks = parse_form_description(description, placeholder=placeholder_label(q.description, [default]))
        untouched[q.question_hash] = json.dumps(coerce_answers(chunks, {}), ensure_ascii=False)
    audit.summary['dropdowns'] = dropdowns
    if not untouched:
        return
    try:
        failing, _ = simulate(module, ns, lambda m, c, s: ('', 1), answers=untouched)
        passing, _ = simulate(module, ns, lambda m, c, s: ('', 0), answers=untouched)
    except BaseException:  # noqa: BLE001
        audit.add('error', 'forms', "grade() raises when every form is saved untouched (dropdowns on their "
                  "placeholder '', empty fields), what a student's first change in another field saves:\n"
                  + traceback.format_exc(limit=6))
        return
    before = [(str(e.title), e.grade) for e in grade.get_grade_list()]
    after = [(str(e.title), e.grade, e.max_grade) for e in failing.get_grade_list()]
    other = [(str(e.title), e.grade) for e in passing.get_grade_list()]
    if not ([t for t, _ in before] == [t for t, _, _ in after] == [t for t, _ in other]):
        audit.add('look', 'forms', "the grade elements differ when every form is saved untouched: compare by hand")
        return
    gained = [f"{t} {g:g}/{m:g}" for (_, g0), (t, g, m) in zip(before, after) if g > g0]
    if gained:
        audit.add('error', 'forms', "a form saved untouched (every dropdown on its placeholder '', every field "
                  f"empty) scores more than no answer: {', '.join(gained)}. Grade a dropdown by equality with the "
                  "right value, never by ruling wrong ones out (`!=`, `not in`), and give nothing to an empty field "
                  "(pitfalls: dropdowns)")
    # scoring with blank forms whatever the tests answer: an answer graded by ruling a wrong one out scores for no
    # answer too (so it gains nothing above), or an expected value that an empty output makes empty
    steady = [f"{t} {g:g}/{m:g}" for (_, g0), (t, g, m), (_, g2) in zip(before, after, other)
              if g > 0 and g2 > 0 and not g > g0]
    if steady:
        audit.add('warn', 'forms', "these elements score with every form saved blank, whether every test fails "
                  f"or passes: {', '.join(steady)}. Read their grading: an answer compared with `!=` / `not in` "
                  "(any answer but the wrong one scores, a blank one included), or an expected value an empty "
                  "output makes empty; a constant element is fine (pitfalls: dropdowns)")


def has_solution(text):
    """True when *text* (str or dict of strings) holds an instructor() fragment. has_instructor() alone is true
    for a hint() too: both are written with the same marks."""
    return has_instructor(keep_fragments(text, instructor=True, hints=0))


# a value of an answer found as a whole in a text: not inside a longer word, number or address
def occurs(value, text):
    return re.search(rf"(?<![\w:])(?<!\w\.){re.escape(value)}(?![\w:])(?!\.\w)", text or '') is not None


def hint_checks(audit, path, module, ns, grade, questions, final, states, languages, default, exam):
    """Area `hints` (rule 18 of sre-standard-lab-fr/reference/rules.md). *grade* and *questions*: the run with
    every test failing and no answer (its descriptions hold the hint() texts, which are kept in every project);
    *final*: the final cheat answers {hash: answer}."""
    ignored = hints_ignored(module)
    levels = {id(q): hint_levels(q.description) for q in questions}
    with_hints = [q for q in questions if levels[id(q)]]
    total = sum(levels[id(q)][-1] for q in with_hints)
    hints_text = getattr(grade, '_hints_text', None)
    # the grading reads the hints taken (a cost may hide offline: an element read on the machines scores 0 here)
    calls = sum(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'hints_used'
                for n in ast.walk(ast.parse(path.read_text())))
    declared, fault = lab_hint_penalties(module)
    summary = {'questions': len(with_hints), 'levels': total, 'ignored': ignored, 'cost': None,
               'hints_used_calls': calls, 'declared': False}
    audit.summary['hints'] = summary

    def label(q):
        return f"question {questions.index(q) + 1} ({str(text_in(strip_instructor(q.title), default) or '')[:50]!r})"

    # shown to nobody: a hint outside the description of a question (what sre check notes for titles and the course)
    nowhere = [label(q) + ' title' for q in questions if hint_levels(q.title)]
    nowhere += ['the course'] if hint_levels(ns.informations) else []
    nowhere += [f"grade element {e.title}" for e in grade.get_grade_list() if hint_levels(e.description)]
    nowhere += [f"grade part {p.title}" for p in grade.get_grade_parts() if hint_levels(p.description)]
    nowhere += [f"state {s}" for s, fn in states.items() if hint_levels(getattr(fn, '_sre_state_description', None))]
    if nowhere:
        audit.add('warn', 'hints', f"hint() outside the description of a question, shown to nobody: "
                  f"{', '.join(nowhere)} (rule 18)")
    if ignored:
        audit.add('look', 'hints', f"no_hints = True: the {len(with_hints)} questions with hints ({total} levels) "
                  "offer none to the students and none counts in the grading; an instructor still reads them")
    if exam:
        if with_hints and not ignored:
            audit.add('look', 'hints', f"an exam with hints ({len(with_hints)} questions, {total} levels): the "
                      "students can take them during the exam (no_hints = True turns them off); the user's choice?")
    elif not ignored:
        # every question after the session question (rule 5) has hints
        missing = [q for q in questions[1:] if not levels[id(q)]]
        if missing and not with_hints:
            audit.add('warn', 'hints', f"no hint in the lab: rule 18 wants three free levels on each of its "
                      f"{len(questions) - 1} questions after the session question; adding them detaches no answer "
                      "(change-costs: hints)")
        elif missing:
            audit.add('warn', 'hints', f"{len(missing)} questions after the session question have no hint (rule 18): "
                      + ', '.join(label(q) for q in missing[:8]) + ('…' if len(missing) > 8 else ''))
    if hints_text is not None and not with_hints:
        audit.add('look', 'hints', "set_hints_text() in a lab without hint(): the text is shown nowhere")
    if not with_hints:
        return

    short = []
    for q in with_hints:
        found = levels[id(q)]
        gap = [n for n in range(1, found[-1] + 1) if n not in found]
        if gap:
            audit.add('look' if ignored else 'error', 'hints', f"{label(q)}: hints of the levels {found}, no level "
                      f"{', '.join(map(str, gap))}: nobody can take the levels after a gap; sre check fails "
                      "(pitfalls: hint())")
        elif found[-1] < 3:
            short.append(f"{label(q)}: {found[-1]}")
        if isinstance(q.description, dict) and len(q.description) > 1:
            per_language = {lang: hint_levels(t) for lang, t in q.description.items()}
            if len({tuple(v) for v in per_language.values()}) > 1:
                # a hint() without its translation falls back to the source text (same levels): that one is a
                # MISSING of check_sre_translations; here a description written apart per language
                audit.add('warn', 'hints', f"{label(q)}: the hints do not have the same levels in every language "
                          f"({per_language}): a description written per language with other hints?")
        for lang in languages:
            t = text_in(q.description, lang)
            if t and form_fields(keep_fragments(t, instructor=False, hints=None)) != form_fields(strip_instructor(t)):
                audit.add('error', 'hints', f"{label(q)} ({lang}): a form field @@{{…}}@@ inside a hint() (rule 18)")
                break
    if short:
        audit.add('look', 'hints', "questions with fewer than the three levels of rule 18: " + ', '.join(short[:8])
                  + ('…' if len(short) > 8 else ''))

    # a hint that gives a value the forms ask for, which no question shows without its hints
    shown = ' '.join(str(v) for q in questions for x in (q.title, q.description)
                     for v in (strip_instructor(x).values() if isinstance(x, dict) else [strip_instructor(x)]))
    shown += ' ' + ' '.join(ns.informations.values() if isinstance(ns.informations, dict)
                            else [str(ns.informations or '')])
    given = set()
    for q in questions:
        answer = final.get(q.question_hash)
        if answer is None:
            continue
        values = {}
        if getattr(q, 'fields', None):
            try:
                values = json.loads(answer) if isinstance(answer, str) else dict(answer)
            except (ValueError, TypeError):
                values = {}
            kinds = {c.name: c.kind for c in field_chunks(parse_form_description(
                TranslatedText.from_value(strip_instructor(q.description)).resolve(default)))}
            values = {k: v for k, v in values.items() if kinds.get(k) in ('line', 'multiline')}
        else:
            values = {'answer': answer}
        for name, value in values.items():
            value = str(value).strip()
            if not (len(value) >= 5 or (len(value) >= 3 and any(c.isdigit() for c in value))) or occurs(value, shown):
                continue
            for h in with_hints:
                for lang in languages:
                    t = text_in(h.description, lang)
                    if t and occurs(value, keep_fragments(t, instructor=False, hints=None)):
                        whose = 'its field' if h is q else f"the field of {label(q)}"
                        given.add(f"{label(h)}: a hint gives the value of {whose} {name} ({value!r})")
    for g in sorted(given)[:8]:
        audit.add('warn', 'hints', f"{g}, which no question shows without its hints: a hint says where to read a "
                  "value, never the value (rule 18)")

    # the cost: every level of every question taken, against none
    if ignored:
        return
    taken = [hint_entry(q.question_hash, n, at='2026-01-01T00:00:00')
             for q in with_hints for n in range(1, levels[id(q)][-1] + 1)]
    if fault is not None:
        audit.add('error', 'hints', f"{fault}: the hints are counted as free (sre check fails on it)")
    lost, by_hand, penalties = {}, set(), {}
    try:
        for outputs, answers in ((lambda m, c, s: ('', 0), 'final'), (lambda m, c, s: ('', 1), None)):
            none, _ = simulate(module, ns, outputs, answers=answers)
            every, _ = simulate(module, ns, outputs, answers=answers, hints=taken)
            every.compute_total()       # the declared penalties (hint_penalties) are computed with the totals
            for a, b in zip(none.get_grade_list(), every.get_grade_list()):
                if str(a.title) != str(b.title):
                    continue
                if b.grade < a.grade:       # the lab lowers the grade itself (hints_used())
                    lost[str(a.title)] = f"{a.grade:g} → {b.grade:g}"
                    by_hand.add(str(a.title))
                element = b.to_dict()
                found = [(name, hint_penalties.of_element(element, scope)) for name, scope in hint_penalties.SCOPES]
                found = [(name, entry) for name, entry in found if entry is not None]
                if found:                   # a rule applies: what every level costs, also on a grade of 0 here
                    penalties[str(a.title)] = ' / '.join(f"{name} {hint_penalties.cell_text(entry) or 'free'}"
                                                        for name, entry in found)
    except BaseException:  # noqa: BLE001
        audit.add('error', 'hints', "grade() raises with every level of the hints taken:\n"
                  + traceback.format_exc(limit=6))
        return
    summary['cost'] = lost or None
    summary['declared'] = bool(penalties)
    if penalties:
        summary['cost'] = {**penalties, **{t: f"{penalties[t]}; and {v}" if t in penalties else v
                                           for t, v in lost.items()}}
        text = '; '.join(f"{t}: {v}" for t, v in list(penalties.items())[:8])
        audit.add('look', 'hints', f"the hints cost points, declared (hint_penalties; every level taken: {text}); "
                  "free is the default of rule 18: was the cost the user's choice?")
        twice = sorted(by_hand & set(penalties))
        if twice:
            audit.add('warn', 'hints', "a hint costs twice: a declared penalty and a grade the lab lowers itself "
                      f"(hints_used()) on {', '.join(twice[:8])}")
        elif by_hand or calls:
            audit.add('look', 'hints', "the lab declares penalties and also reads the hints taken (hints_used()): "
                      "read the grading, a hint must not cost twice")
    elif not hint_penalties.is_free(declared):
        audit.add('warn', 'hints', "hint_penalties is set and no grade element takes the hints of a question "
                  "(add_grade_element(..., hints=), or hint_penalties_by_order = True): every hint is free")
    elif lost:
        text = ', '.join(f"{t} {v}" for t, v in list(lost.items())[:8])
        audit.add('look', 'hints', f"the hints cost points (every level taken: {text}); free is the default of "
                  "rule 18: was the cost the user's choice?")
        audit.add('warn', 'hints', "the cost is computed by hand (hints_used()): the student is not shown it beside "
                  "the button and no report shows it; declare it (hint_penalties and add_grade_element(..., "
                  "hints=), rule 18)")
        if hints_text is None:
            audit.add('warn', 'hints', "the hints cost points and the lab does not say so: set_hints_text(tr(…)) "
                      "tells the student before each hint (rule 18)")
    elif calls:
        audit.add('look', 'hints', f"grade() calls hints_used() ({calls} calls) but no element lost points offline "
                  "with every level taken: the elements it lowers may score 0 here (read on the machines). Read the "
                  "grading: free is the default of rule 18" + ("" if hints_text is not None else
                                                                 ", and a cost needs set_hints_text()"))
    elif hints_text is not None:
        audit.add('look', 'hints', "free hints with set_hints_text(): the student confirms each hint; does the "
                  "text say they are free? (rule 18: no text for free hints)")
    if getattr(module, 'allow_save_restore', False):
        audit.add('look', 'hints', "hints with allow_save_restore = True: a project restored from an earlier save "
                  "has only the hints taken before that save")


def text_in(value, lang):
    """The text of *value* in *lang*: None when a TranslatedText lacks the language."""
    if isinstance(value, dict):
        return value.get(lang)
    return None if value is None else str(value)


def words(value):
    if isinstance(value, dict):
        value = next(iter(value.values()), '') or ''
    return len(str(value or '').split())


# ---------------------------------------------------------------- the source

def is_test_call(node):
    """A call that registers a test or a question: self.test*/eval_*/question_* or a helper given self."""
    if not isinstance(node, ast.Call):
        return False
    f = node.func
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == 'self':
        if f.attr.startswith(('test', 'eval_', 'question_')):
            return True
    return any(isinstance(a, ast.Name) and a.id == 'self' for a in node.args)


def contains_test_call(node):
    return any(is_test_call(n) for n in ast.walk(node))


def source_checks(audit, path, module):
    text = path.read_text()
    tree = ast.parse(text)
    default = getattr(module, 'default_language', 'en')
    translations = getattr(module, '_TRANSLATIONS', {}) or {}
    inline_needed = sorted(lang for lang, table in translations.items()
                           if lang != default and isinstance(table, dict) and any(table.values()))

    parents = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent

    def in_function_body(node):
        """True when *node* runs at call time (inside a def body), not at import time (module, class body,
        decorator, default value)."""
        child, parent = node, parents.get(node)
        while parent is not None:
            if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                if isinstance(parent, ast.Lambda) or child in parent.body:
                    return True
            child, parent = parent, parents.get(parent)
        return False

    # questions and their hashes
    hashes, questions, without = {}, 0, []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in QUESTION_METHODS:
            questions += 1
            kw = {k.arg: k.value for k in node.keywords}
            if 'hash' not in kw:
                without.append(node.lineno)
            elif isinstance(kw['hash'], ast.Constant):
                hashes.setdefault(kw['hash'].value, []).append(node.lineno)
    audit.summary['question_calls'] = questions
    audit.summary['question_calls_without_hash'] = len(without)
    if without:
        audit.add('warn', 'hashes', f"{len(without)} of {questions} question calls have no hash=: changing their "
                  f"default-language text detaches their answers; adding hash= needs the user's OK (lines "
                  f"{', '.join(map(str, without[:12]))}{'…' if len(without) > 12 else ''})")
    for value, lines in hashes.items():
        if len(lines) > 1:
            audit.add('error', 'hashes', f"hash={value!r} written on {len(lines)} questions (lines {lines})")

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        # .format() with a tr() argument
        if isinstance(f, ast.Attribute) and f.attr == 'format':
            for arg in list(node.args) + [k.value for k in node.keywords]:
                if any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == 'tr'
                       for n in ast.walk(arg)):
                    audit.add('error', 'texts', ".format() given a tr() argument: the text shows the dict "
                              "{'fr': …} (pitfalls: TranslatedText.format)", node.lineno)
                    break
        if isinstance(f, ast.Name) and f.id == 'instructor' and not in_function_body(node):
            audit.add('error', 'instructor', "instructor() at import time: always empty (rule 8)", node.lineno)
        if isinstance(f, ast.Name) and f.id == 'tr' and inline_needed:
            inline = {k.arg for k in node.keywords}
            missing = [lang for lang in inline_needed if lang not in inline]
            if not missing:
                continue
            if node.args and isinstance(node.args[0], ast.JoinedStr):
                audit.add('warn', 'translations', f"tr(f\"…\") without inline {', '.join(missing)}=: a computed "
                          f"text is never found in _TRANSLATIONS", node.lineno)
            elif not in_function_body(node):
                audit.add('warn', 'translations', f"tr() run at import time without inline {', '.join(missing)}=: "
                          f"_TRANSLATIONS is not defined yet", node.lineno)

    # short-circuits around tests in the Grade class
    for cls in (n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Grade'):
        for node in ast.walk(cls):
            if isinstance(node, ast.BoolOp) and any(contains_test_call(v) for v in node.values[1:]):
                audit.add('warn', 'grade', f"{type(node.op).__name__.lower()} around a test: on the first pass the "
                          "later operand may never be called, its test never registered (pitfalls: short-circuit)",
                          node.lineno)
            elif isinstance(node, ast.IfExp) and (contains_test_call(node.body) or contains_test_call(node.orelse)):
                audit.add('warn', 'grade', "conditional expression around a test (pitfalls: short-circuit)",
                          node.lineno)
    return text


# ---------------------------------------------------------------- the checks

def exam_checks(audit, path, rel, module, ns, states):
    """--exam: the checks of an exam, in place of a lab's deliverables."""
    if not any(affix in part for part in Path(rel).parts for affix in params.exam_only_affix):
        audit.add('error', 'exam', f"no directory or file name of {rel} holds one of "
                  f"{', '.join(params.exam_only_affix)}: sre list and both lab pickers would show the exam to the "
                  "students")
    try:
        p = subprocess.run(['git', 'check-ignore', '-q', str(path.resolve())], cwd=REPO, capture_output=True,
                           timeout=30)
        if p.returncode == 1:       # 0 = ignored; 128 = outside the repository or no git
            audit.add('warn', 'exam', "the file is not ignored by git (or is tracked): a commit would publish the "
                      "exam; keep it in a directory that git ignores")
    except (OSError, subprocess.SubprocessError):
        pass
    if getattr(module, 'export_kathara_project', True):
        audit.add('warn', 'exam', "export_kathara_project is not False: the export replays initial and hands over "
                  "the configuration of the closed servers, the probes and the keys")
    if getattr(module, 'allow_user_states', False):
        audit.add('warn', 'exam', "allow_user_states = True: no state is for the students in an exam")
    user = sorted(s for s, fn in states.items() if getattr(fn, '_sre_state_user_allowed', False))
    if user:
        audit.add('warn', 'exam', f"states a student may apply: {', '.join(user)}")
    if getattr(module, 'allow_save_restore', False):
        audit.add('warn', 'exam', "allow_save_restore = True: a save file holds data.json in clear, that is the "
                  "answers")
    audit.summary['allow_self_grade'] = bool(getattr(module, 'allow_self_grade', False))
    reachable = list(ns.get_accessible_machine_names())
    audit.summary['machines_students_open'] = reachable
    if reachable:
        audit.add('look', 'exam', f"machines students can open ({len(reachable)}): {', '.join(reachable)}: none "
                  "may hold the answer of a question; check each one live after final")


def committed_version(path):
    """The lab_version of the last commit of the file when that commit differs from the file as it is, as
    (True, its value or None); (False, None) when they are the same or no commit has the file. Asked from the
    directory of the lab: some lab directories are repositories of their own."""
    real = path.resolve()
    try:
        p = subprocess.run(['git', 'show', f'HEAD:./{real.name}'], cwd=real.parent, capture_output=True, timeout=30)
        if p.returncode or p.stdout == real.read_bytes():
            return False, None
        for node in ast.parse(p.stdout).body:
            if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == params.lab_version_attribute
                                                    for t in node.targets):
                return True, str(ast.literal_eval(node.value))
    except (OSError, subprocess.SubprocessError, SyntaxError, ValueError):
        return False, None
    return True, None


def version_checks(audit, path, module):
    """lab_version: rule 19 of sre-standard-lab-fr/reference/rules.md."""
    version, fault = lab_version(module)
    audit.summary['lab_version'] = version
    if fault:
        audit.add('error', 'version', f"{fault} (rule 19: a text, \"1.0\" for a new lab)")
        return
    if version is None:
        audit.add('warn', 'version', "no lab_version: write lab_version = \"1.0\" after the title (rule 19)")
        return
    if not re.fullmatch(r'\d+\.\d+', version):
        audit.add('look', 'version', f"lab_version {version!r} is not \"<major>.<minor>\" (rule 19)")
    changed, before = committed_version(path)
    if changed and before == version:
        audit.add('warn', 'version', f"the file differs from its last commit and lab_version is still {version!r}: "
                  "raise the minor number, or the major one when the archives of before cannot be re-evaluated with "
                  "the new file (rule 19; the list is in reference/change-costs.md)")


def run(path, seed, html_dir=None, exam=False):
    audit = Audit()
    isolate()
    deterministic_secrets()
    name = lab_name_of(path)
    rel = path.resolve().relative_to(REPO) if path.resolve().is_relative_to(REPO) else path
    audit.summary['lab'] = str(rel)
    audit.summary['exam'] = exam
    audit.summary['published'] = 'lab/sre/' in str(rel) and '_DRAFT_' not in str(rel) and '_EXAM_' not in str(rel)

    try:
        module = import_lab(path)
    except BaseException:  # noqa: BLE001
        audit.add('error', 'build', 'import failed:\n' + traceback.format_exc(limit=6))
        return audit
    default = getattr(module, 'default_language', 'en')
    audit.summary['default_language'] = default
    version_checks(audit, path, module)

    # build
    try:
        data = draw(module, seed)
        if module.Data.from_json(data.to_json()).to_json() != data.to_json():
            audit.add('error', 'build', 'the Data instance does not survive the data.json round trip')
        ns = started(module, data, name, instructor=False)
    except BaseException:  # noqa: BLE001
        audit.add('error', 'build', 'Data / NetScheme failed:\n' + traceback.format_exc(limit=6))
        return audit
    languages = lab_languages(module, ns.informations)
    audit.summary['languages'] = languages

    # states
    states = states_of(module)
    try:
        states_ns = net_scheme(module, draw(module, seed), name, instructor=False)
    except BaseException:  # noqa: BLE001
        audit.add('error', 'build', 'a second build of the same instance fails:\n' + traceback.format_exc(limit=4))
        return audit
    audit.summary['states'] = {}
    for state, fn in sorted(states.items()):
        try:
            count = state_ops(states_ns, state)
        except BaseException:  # noqa: BLE001
            audit.add('error', 'states', f"state {state} raises:\n" + traceback.format_exc(limit=4))
            continue
        allowed = getattr(fn, '_sre_state_user_allowed', False)
        description = getattr(fn, '_sre_state_description', None)
        audit.summary['states'][state] = {'operations': count, 'user_allowed': allowed}
        if state not in LIFECYCLE_STATES and not description:
            # shown in the States menu (to the students for a user_allowed state); the shared tests only check
            # that an existing description is translated
            audit.add('warn' if allowed else 'look', 'states', f"state {state} has no description=tr(…) (rule 7)")
        if count == 0 and state not in LIFECYCLE_STATES:
            audit.add('look', 'states', f"state {state} registers no operation offline")
    solve = [s for s in states if s.startswith('solve')]
    if 'final' not in states:
        audit.add('warn', 'states', "no final state (rule 7)")

    # grade() with nothing working, then everything answering 0
    try:
        grade, passes = simulate(module, ns, lambda m, c, s: ('', 1))
    except BaseException:  # noqa: BLE001
        audit.add('error', 'grade', "grade() raises when every test fails:\n" + traceback.format_exc(limit=6))
        return audit
    try:
        simulate(module, ns, lambda m, c, s: ('', 0))
    except BaseException:  # noqa: BLE001
        audit.add('error', 'grade', "grade() raises when every test answers ('', 0):\n"
                  + traceback.format_exc(limit=6))
    first, last = passes[0], passes[-1]
    if first != last:
        gone, new = sorted(first - last)[:5], sorted(last - first)[:5]
        audit.add('look', 'grade', f"the tests registered change between passes (every test failing): "
                  f"gone {gone}, new {new}: a test registered only on some results (fine for a later step "
                  "that needs an earlier result; a short-circuit otherwise)")
    elements = grade.get_grade_list()
    parts = grade.get_grade_parts()
    regular = sum(e.max_grade for e in elements if not e.bonus)
    bonus = sum(e.max_grade for e in elements if e.bonus)
    audit.summary['maximum'] = [regular, bonus]
    audit.summary['tests_registered'] = len(last)
    scoring = [f"{e.title} {e.grade:g}/{e.max_grade:g}" for e in elements if e.grade]
    if scoring:
        audit.add('look', 'grade', "these elements score although every test fails ('', 1) and no answer is "
                  f"given: {', '.join(scoring)}. A 'must be blocked' element may; anything else scores on an "
                  "untouched project. The proof is the live untouched run (0 points)")

    part_rows = {}
    for e in elements:
        key = getattr(e, 'grade_part', None) or '(no part)'
        row = part_rows.setdefault(str(key), [0, 0, 0])
        row[2 if e.bonus else 0] += e.max_grade
        row[1] += 1
    audit.summary['parts'] = {k: {'max': v[0], 'elements': v[1], 'bonus': v[2]} for k, v in part_rows.items()}
    if parts and not solve:
        audit.add('warn', 'states', f"{len(parts)} grade parts and no solve_* state: one solve state per part "
                  "proves each part alone (rules 6–7)")
    elif solve and len(solve) < len([p for p in part_rows if p != '(no part)']):
        audit.add('look', 'states', f"{len(solve)} solve_* states for {len(part_rows)} parts: is every part "
                  "covered by its own state?")
    if not parts:
        audit.add('look', 'grade', 'no grade part: the elements are not grouped (add_grade_part)')

    for e in elements:
        if isinstance(e.title, dict) and len(e.title) > 1:
            audit.add('warn', 'grade', f"grade element title in tr(): {dict(e.title)}: an archive key that a new "
                      "language changes; moving it to no_tr() changes the key too (ask)")
        if not e.description or not str(text_in(e.description, default) or '').strip():
            audit.add('warn', 'grade', f"grade element {e.title} has no description: the Evaluations tab and the "
                      "reports show its key instead (rule 9)")
    for p in parts:
        if isinstance(p.title, dict) and len(p.title) > 1:
            audit.add('warn', 'grade', f"grade part title in tr(): {dict(p.title)} (rule 9)")

    # questions: forms, cheat answers, hashes
    questions = grade.get_questions_ordered()
    final = grade.get_cheat_answers('final') or {}
    solved = set()
    for s in solve:
        solved |= set(grade.get_cheat_answers(s) or {})
    forms = [q for q in questions if getattr(q, 'fields', None)]
    audit.summary['questions'] = len(questions)
    audit.summary['forms'] = len(forms)
    for i, q in enumerate(questions):
        label = f"question {i + 1} ({str(text_in(q.title, default) or '')[:50]!r})"
        if q in forms and q.question_hash not in final:
            audit.add('error', 'questions', f"{label}: a form without final cheat answers: final cannot reach "
                      "the maximum (rule 7)")
        if q in forms and solve and q.question_hash not in solved:
            audit.add('look', 'questions', f"{label}: no solve_* state answers this form")
    form_checks(audit, module, ns, grade, questions, forms, languages, default)

    # instructor solutions
    grade_i, ns_i = None, None
    try:
        ns_i = started(module, draw(module, seed), name, instructor=True)
        grade_i, _ = simulate(module, ns_i, lambda m, c, s: ('', 1), answers='final')
    except BaseException as e:  # noqa: BLE001
        # cheat answers computed from live outputs (a capture made by initial) are placeholders offline
        audit.add('look', 'grade', f"grade() raises with the final cheat answers offline ({type(e).__name__}: "
                  f"{e}): answers computed from live outputs are placeholders here; otherwise a parsing of "
                  "an answer that a wrong answer would crash too")
        try:
            grade_i, _ = simulate(module, ns_i, lambda m, c, s: ('', 1))
        except BaseException:  # noqa: BLE001
            audit.add('error', 'instructor', "the build in instructor mode fails:\n"
                      + traceback.format_exc(limit=4))
            grade_i, ns_i = None, None
    if grade_i is not None:
        for i, q in enumerate(grade_i.get_questions_ordered()):
            label = f"question {i + 1} ({str(text_in(q.title, default) or '')[:50]!r})"
            if not (has_solution(q.title) or has_solution(q.description)):
                audit.add('warn', 'instructor', f"{label}: no instructor() solution (rule 8)")
                continue
            for lang in languages:
                parts_text = [text_in(q.title, lang), text_in(q.description, lang)]
                if not any(t and has_solution(t) for t in parts_text):
                    audit.add('warn', 'instructor', f"{label}: no solution in {lang}")

    # a second instance
    try:
        data2 = draw(module, seed + 1)        # same project name and directory: only the draws differ
        ns2 = started(module, data2, name, instructor=False)
        grade2, _ = simulate(module, ns2, lambda m, c, s: ('', 1))
        # an exam's Informations tab is the session sheet: it holds the values of the instance on purpose
        for lang in ([] if exam else languages):
            a, b = text_in(ns.informations, lang), text_in(ns2.informations, lang)
            if a != b and a is not None and b is not None:
                diff = [(x, y) for x, y in zip(a.splitlines(), b.splitlines()) if x != y][:2]
                audit.add('error', 'course', f"the course ({lang}) differs between two instances: it holds values "
                          f"of the instance (rule 4). First lines: {diff}")
        h1 = [q.question_hash for q in questions]
        h2 = [q.question_hash for q in grade2.get_questions_ordered()]
        moved = [i + 1 for i, (x, y) in enumerate(zip(h1, h2)) if x != y]
        if len(h1) != len(h2):
            audit.add('look', 'questions', f"{len(h1)} questions in one instance, {len(h2)} in another")
        if moved:
            audit.add('warn', 'hashes', f"questions {moved}: the hash differs between two instances (the text holds "
                      "drawn values and has no hash=): its answers never carry over; never pin such a text by its "
                      "current hash (rule 10, ask)")
    except BaseException:  # noqa: BLE001
        audit.add('error', 'build', "a second instance fails:\n" + traceback.format_exc(limit=4))

    # rendering, every language, both modes
    missing, render, pages = {}, {}, {}
    for instructor, (n, g) in ((False, (ns, grade)), (True, (ns_i, grade_i))):
        if n is None:
            continue
        try:
            course, numbering = resolve_informations(n.informations)
        except BaseException as e:  # noqa: BLE001
            audit.add('error', 'course', f"the numbering of the course fails: {e}")
            continue
        texts = [('course', course)]
        for i, q in enumerate(g.get_questions_ordered()):
            texts.append((f'question {i + 1} title', resolve_text(q.title, numbering)))
            texts.append((f'question {i + 1} description', resolve_text(q.description, numbering)))
        texts += [(f'element {e.title}', e.description) for e in g.get_grade_list()]
        texts += [(f'part {p.title}', p.description) for p in g.get_grade_parts()]
        texts += [(f'state {s}', getattr(fn, '_sre_state_description', None)) for s, fn in states.items()]
        for lang in languages:
            for where, value in texts:
                if value is None or value == '':
                    continue
                t = text_in(value, lang)
                if t is None:
                    if isinstance(value, dict) and words(value) >= 3 and not instructor:
                        missing.setdefault(lang, []).append(where)
                    continue
                # the fields of a form (@@{name:spec}@@) are drawn by the GUI, not by markdown; the instructor view
                # draws every level of the hints, a student's first view none
                html = markdown_to_html(re.sub(r'@@\{.*?\}@@', 'FIELD', t), show_instructor=instructor,
                                        hints=None if instructor else 0)
                mode = 'instructor' if instructor else 'student'
                if html_dir and (where == 'course' or where.startswith('question ')):
                    pages.setdefault((lang, mode), []).append(f"<h2>{where}</h2>\n{html}")
                for needle, why in (('```', 'a fence not rendered (pitfalls: markdown)'),
                                    ("{'", "a dict repr: .format() given a tr()?"),
                                    ('SREINSTRUCTOR', 'an instructor mark left')):
                    if needle in html:
                        render.setdefault(('error', where, why), []).append(f"{lang}/{mode}")
                for m in re.finditer(r'(?<![$%#\w{])\{[a-z_][a-z0-9_]*\}', html):
                    render.setdefault(('look', where, f"{m.group(0)} left unfilled?"), []).append(f"{lang}/{mode}")
                    break
                if has_markers(t):     # @@sec / @@ref / @@toc / @@tag left after the resolution
                    render.setdefault(('error', where, 'a @@ marker left (outside the course?)'), []).append(
                        f"{lang}/{mode}")
                if not instructor and has_solution(t):     # a hint() is kept in every project: not a leak
                    render.setdefault(('error', where, 'instructor text outside instructor mode'), []).append(lang)
    if html_dir:
        out = Path(html_dir)
        out.mkdir(parents=True, exist_ok=True)
        for (lang, mode), chunks in pages.items():
            (out / f"{name}.{lang}.{mode}.html").write_text(
                f"<!DOCTYPE html><meta charset='utf-8'><title>{name} {lang} {mode}</title>\n" + '\n'.join(chunks))
        audit.summary['html'] = sorted(str(p) for p in out.glob(f"{name}.*.html"))
    for (level, where, why), seen in render.items():
        audit.add(level, 'render', f"{where} [{', '.join(seen)}]: {why}")
    for lang, places in missing.items():
        audit.add('warn', 'translations', f"{len(places)} texts without {lang} (a language of the lab): "
                  f"{', '.join(places[:6])}{'…' if len(places) > 6 else ''}")

    hint_checks(audit, path, module, ns, grade, questions, final, states, languages, default, exam)
    source_checks(audit, path, module)

    # identifiers that look French
    names = [('machine', m.name) for m in ns.get_machines()] + [('network', n.name) for n in ns.get_networks()]
    names += [('state', s) for s in states]
    if dataclasses.is_dataclass(module.Data):
        names += [('Data field', f.name) for f in dataclasses.fields(module.Data)]
    names += [('grade element', str(e.title)) for e in elements if not isinstance(e.title, dict)]
    names += [('grade part', str(p.title)) for p in parts if not isinstance(p.title, dict)]
    french = sorted({f"{kind} {n}" for kind, n in names
                     if set(re.split(r'[^a-zàâçéèêëîïôûùüÿ]+', str(n).lower())) & FRENCH_WORDS})
    if french:
        audit.add('look', 'identifiers', f"names that look French (rule 3; renaming may cost, see change-costs): "
                  f"{', '.join(french[:15])}{'…' if len(french) > 15 else ''}")

    if exam:
        exam_checks(audit, path, rel, module, ns, states)
    else:
        deliverables(audit, path, name)

    # translations tool
    tool = REPO / 'src' / 'tools' / 'check_sre_translations.py'
    if tool.exists() and len(languages) > 1:
        translations_tool(audit, path, default, elements, parts, tool)
    return audit


def deliverables(audit, path, name):
    """A lab's lab test, mock data and titles.json line (not for an exam: see exam_checks)."""
    stem = name.replace('-', '_')
    tests = [p for p in (REPO / 'tests' / 'lab' / f'test_{stem}_lab.py', REPO / 'tests' / f'test_{stem}_lab.py')
             if p.exists()]
    audit.summary['lab_test'] = [str(p.relative_to(REPO)) for p in tests]
    if not tests:
        audit.add('warn', 'deliverables', f"no lab test (tests/lab/test_{stem}_lab.py): the review's changes are "
                  "unprotected (deliverables.md)")
    mocks = sorted({p for p in (REPO / 'tests' / 'mock_data' / name, REPO / 'tests' / 'mock_data' / stem)
                    if p.is_dir()})
    files = sorted(f.name for p in mocks for f in p.iterdir())
    audit.summary['mock_data'] = {'dirs': [str(p.relative_to(REPO)) for p in mocks], 'files': len(files)}
    if not (any('untouched' in f for f in files) and any('final' in f for f in files)):
        audit.add('warn', 'deliverables', "no live capture of an untouched and a final project in tests/mock_data/"
                  "<lab>/: the 0 at start / maximum after final are not replayed by the tests (record them with "
                  "live_review.py)")
    titles = path.parent / 'titles.json'
    if titles.exists():
        t = json.loads(titles.read_text())
        key = path.name if path.name != 'srelab.py' else path.parent.name
        for what, present in (('title line', key in t), ('@weights', key in t.get('@weights', {})),
                              ('@languages', key in t.get('@languages', {}))):
            if not present:
                audit.add('warn', 'deliverables', f"{titles.relative_to(REPO)}: no {what} for {key}")


def translations_tool(audit, path, default, elements, parts, tool):
    """src/tools/check_sre_translations.py, on a lab of several languages."""
    p = subprocess.run([sys.executable, '-B', str(tool), str(path)], capture_output=True, text=True,
                       cwd=REPO, timeout=300)
    out = (p.stdout + p.stderr).strip()
    audit.summary['check_sre_translations'] = out.splitlines()[-1] if out else ''
    if p.returncode or 'ok' not in out.lower().split():
        # MISSING / VANISHED: a text without its translation in a lab of several languages. The grade
        # titles written with tr() may be left out of a translation on purpose (sre-translate-german
        # --skip-grade-titles: their archive key stays): reported apart.
        titles = {str(text_in(t, default)) for t in [e.title for e in elements] + [p.title for p in parts]
                  if isinstance(t, dict)}
        lines, skipped = [], []
        for line in out.splitlines():
            m = re.search(r"\b(?:MISSING|VANISHED)\s+\[(\w+)\]\s+(.*)$", line)
            try:
                key = ast.literal_eval(m.group(2)) if m else None
            except (ValueError, SyntaxError):
                key = None
            # a computed title (tr(f"x_{m}")) is a template: its {…} parts match anything
            pattern = re.escape(key).replace(r'\{', '{').replace(r'\}', '}') if isinstance(key, str) else None
            pattern = pattern and re.sub(r'\{[^{}]*\}', '.+', pattern)
            if key in titles or (pattern and any(re.fullmatch(pattern, t) for t in titles)):
                skipped.append(f"{key} [{m.group(1)}]")
                continue
            line = line.replace(str(path), '<lab>')
            lines.append(line if len(line) <= 160 else line[:157] + '…')
        if skipped:
            audit.add('look', 'translations', f"{len(skipped)} grade titles written with tr() have no "
                      f"translation in some language ({', '.join(skipped[:4])}…): left out on purpose? "
                      "(sre-translate-german --skip-grade-titles keeps their archive key)")
        lines = [line for line in lines if re.search(r'\b(MISSING|VANISHED|EXTRA|ERROR|error)\b', line)] or \
            ([] if skipped else lines)
        if lines:
            audit.add('error', 'translations', "check_sre_translations:\n    " + '\n    '.join(lines[:12])
                      + (f"\n    … {len(lines) - 12} more lines" if len(lines) > 12 else ''))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('lab')
    parser.add_argument('--json')
    parser.add_argument('--seed', type=int, default=1234)
    parser.add_argument('--html', metavar='DIR',
                        help='write the course and the questions rendered as the GUI shows them, one page per '
                             'language and mode: <DIR>/<lab>.<lang>.<student|instructor>.html (to read them)')
    parser.add_argument('--exam', action='store_true',
                        help='the file is an exam: its '
                             'Informations tab is the session sheet, not a course, and it has no lab test, mock '
                             'data or titles.json line; checks the hidden path, git, export, user states and '
                             'save / restore instead, and lists the machines students can open')
    args = parser.parse_args()
    path = Path(args.lab)
    if not path.is_file():
        sys.exit(f"ERROR: {path}: no such lab file")
    audit = run(path, args.seed, args.html, exam=args.exam)
    s = audit.summary
    kind = 'exam' if s.get('exam') else 'published' if s.get('published') else 'draft'
    print(f"== {s.get('lab')}  ({kind}, version {s.get('lab_version')}, default {s.get('default_language')}, "
          f"languages {s.get('languages')})")
    if 'maximum' in s:
        print(f"   maximum {s['maximum'][0]:g} + bonus {s['maximum'][1]:g}; {s.get('questions')} questions "
              f"({s.get('forms')} forms); {s.get('tests_registered')} tests registered; "
              f"{s.get('question_calls_without_hash', '?')} question calls without hash=")
        for part, row in s.get('parts', {}).items():
            extra = f" + bonus {row['bonus']:g}" if row['bonus'] else ''
            print(f"   part {part}: {row['max']:g}{extra} ({row['elements']} elements)")
        print("   states: " + ', '.join(f"{k}{'' if not v['user_allowed'] else ' (user)'}"
                                         for k, v in s.get('states', {}).items()))
        h = s.get('hints')
        if h:
            how = ('ignored (no_hints = True)' if h['ignored'] else 'none' if not h['questions']
                   else (f"cost{' (declared: hint_penalties)' if h.get('declared') else ''}: "
                         f"{', '.join(f'{t} {v}' for t, v in h['cost'].items())}") if h['cost']
                   else 'free offline, but grade() calls hints_used()' if h['hints_used_calls'] else 'free')
            print(f"   hints: {h['questions']} questions, {h['levels']} levels; {how}")
        if s.get('exam'):
            print(f"   allow_self_grade {s.get('allow_self_grade')}; machines students can open: "
                  f"{', '.join(s.get('machines_students_open') or []) or 'none'}")
        else:
            mock = s.get('mock_data') or {}
            mock_text = f"{', '.join(mock['dirs'])} ({mock['files']} files)" if mock.get('dirs') else 'none'
            print(f"   lab test: {', '.join(s.get('lab_test') or []) or 'none'}; mock data: {mock_text}")
        if s.get('html'):
            print(f"   rendered: {len(s['html'])} pages in {Path(s['html'][0]).parent}")
    order = {'error': 0, 'warn': 1, 'look': 2}
    for f in sorted(audit.findings, key=lambda f: (order[f['level']], f['area'], f['line'] or 0)):
        where = f" (line {f['line']})" if f['line'] else ''
        print(f"[{f['level']}] {f['area']}: {f['message']}{where}")
    counts = {lvl: sum(f['level'] == lvl for f in audit.findings) for lvl in order}
    print(f"-- {counts['error']} error, {counts['warn']} warn, {counts['look']} look")
    if args.json:
        Path(args.json).write_text(json.dumps({'summary': s, 'findings': audit.findings}, ensure_ascii=False,
                                              indent=1, default=str))
    return 1 if counts['error'] else 0


if __name__ == '__main__':
    sys.exit(main())
