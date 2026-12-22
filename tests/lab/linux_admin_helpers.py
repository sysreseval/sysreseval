"""Shared helpers of the offline tests of the Linux administration labs (lab/sre/_DRAFT_misc/linux-*.py):
loading a lab, the multi-pass grading of run_tests(), the replay of the real archives recorded on s12
(tests/mock_data/<lab>/lab/<tag>.zst), the state operations, the texts and the hashes of the questions.
Not a test module: imported by the test_linux_*_lab.py files of this directory."""
import ast
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

from SRE import params
from SRE.archive_summary import read_archive
from SRE.common import TranslatedText
from SRE.informations import resolve_informations, resolve_text
from SRE.instructor_text import markdown_to_html
from hint_helpers import has_solution

REPO = Path(__file__).resolve().parents[2]          # tests/lab/<this file>
sys.path.insert(0, str(REPO / 'lib'))
sys.path.insert(0, str(REPO / 'src' / 'tools'))
LAB_DIR = REPO / 'lab' / 'sre' / '_DRAFT_misc'
MOCK_DIR = REPO / 'tests' / 'mock_data'
HASH_CALL_RE = re.compile(r'\.question_(?:text|form|dummy)\(')


def load_lab(file_name: str):
    path = LAB_DIR / file_name
    spec = importlib.util.spec_from_file_location(re.sub(r'\W', '_', file_name[:-3]) + '_under_test', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def running_name(file_name: str) -> str:
    return params.get_running_lab_name(lab_name=file_name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


def set_marker(file_name: str, instructor_mode: bool) -> None:
    marker = Path(params.instructor_mode_marker_filename(running_name(file_name)))
    if instructor_mode:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    elif marker.exists():
        marker.unlink()


def net_scheme(lab, file_name: str, data, instructor_mode: bool = False):
    set_marker(file_name, instructor_mode)
    return lab.NetScheme(data=data, running_lab_name=running_name(file_name))


def run(lab, file_name: str, data, answers, respond, instructor_mode: bool = False):
    """Multi-pass grade() like run_tests(): answers loaded before the first pass, every command of a
    step answered by respond(machine, command) (None: left at its placeholder), the registered tests
    never changing from one pass to the next."""
    ns = net_scheme(lab, file_name, data, instructor_mode)
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    grade._answers = dict(answers)
    previous, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        assert previous is None or current == previous, "the registered tests changed between two passes"
        previous = current
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s != step:
                continue
            for key in list(cmds):
                result = respond(m, key[0])
                if result is not None:
                    cmds[key] = tuple(result)
        step += 1
    grade.compute_total()
    return grade


def archive(lab_name: str, tag: str) -> dict:
    return read_archive(str(MOCK_DIR / lab_name / 'lab' / f'{tag}.zst'))


def archive_data(lab, raw):
    stored = json.loads(raw['data_json'])
    stored['__type__'] = f"{lab.__name__}.Data"
    return lab.Data.from_json(json.dumps(stored))


def replay(lab, file_name: str, tag: str, answers: bool = True, mutate=None):
    """The evaluation recorded in tests/mock_data/<lab>/lab/<tag>.zst graded again by the current lab
    file; *mutate(machine, command, (out, code))* may change an output."""
    raw = archive(file_name[:-3], tag)
    data = archive_data(lab, raw)
    recorded = {}
    for (m, _s), cmds in raw['tests'].items():
        for (cmd, _timeout), result in cmds.items():
            recorded[(m, cmd)] = tuple(result)

    def respond(machine, command):
        result = recorded.get((machine, command))
        assert result is not None, f"not in the archive {tag!r}: {machine}: {command[:140]}"
        return mutate(machine, command, result) if mutate else result

    return run(lab, file_name, data, (raw.get('answers') or {}) if answers else {}, respond), data


def capture(file_name: str, kind: str) -> dict:
    """A live capture of live_review.py --mock-dir (tests/mock_data/<lab>/<kind>.json): {"data": the
    project's data_json, "outputs": {"<machine> <step>": {"<command>": [stdout, exit code]}}, "answers":
    {question hash: answer}, "total": [grade, bonus]}."""
    return json.loads((MOCK_DIR / file_name[:-3] / f'{kind}.json').read_text())


def replay_capture(lab, file_name: str, kind: str, answers: bool = True, mutate=None):
    """The evaluation of a live capture graded again by the current lab file (as replay() does for the
    archives of tests/mock_data/<lab>/lab/); returns (grade, data, the capture)."""
    captured = capture(file_name, kind)
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.__name__}.Data"
    data = lab.Data.from_json(json.dumps(stored))
    recorded = {}
    for key, cmds in captured['outputs'].items():
        machine = key.rsplit(' ', 1)[0]
        for cmd, result in cmds.items():
            recorded[(machine, cmd)] = tuple(result)

    def respond(machine, command):
        result = recorded.get((machine, command))
        assert result is not None, f"not in the capture {kind!r}: {machine}: {command[:140]}"
        return mutate(machine, command, result) if mutate else result

    grade = run(lab, file_name, data, (captured.get('answers') or {}) if answers else {}, respond)
    return grade, data, captured


def totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.max_grade for e in elements if not e.bonus),
            sum(e.grade for e in elements if e.bonus))


def by_part(grade):
    out = {}
    for e in grade.get_grade_list():
        out[str(e.grade_part)] = out.get(str(e.grade_part), 0) + e.grade
    return out


def max_by_part(grade):
    out = {}
    for e in grade.get_grade_list():
        out[str(e.grade_part)] = out.get(str(e.grade_part), 0) + e.max_grade
    return out


def missing(grade):
    return sorted(str(e.title) for e in grade.get_grade_list() if e.grade != e.max_grade)


def on(machine, needle):
    """A predicate for mutate(): the commands of *machine* containing *needle*."""
    return lambda m, c: m == machine and needle in c


def mutate_when(predicate, change):
    def mutate(machine, command, result):
        return change(result) if predicate(machine, command) else result
    return mutate


def state_ops(ns, name):
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault((step, machine), []).extend(op_list)
    return ops


def commands(ops, step=None, machine=None):
    return [str(op) for (s, m), op_list in ops.items() for op in op_list if isinstance(op, str)
            and (step is None or s == step) and (machine is None or m == machine)]


def files(ops, step=None, machine=None):
    out = {}
    for (s, m), op_list in ops.items():
        if (step is not None and s != step) or (machine is not None and m != machine):
            continue
        for op in op_list:
            if type(op).__name__ == '_FileOp':
                out[op.filename] = op.content.decode() if isinstance(op.content, bytes) else op.content
    return out


def states(lab):
    return sorted(a for a in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, a), '_is_sre_state', False)
                  and a not in params.lifecycle_state_names)


def text(value, lang='en'):
    return value.resolve(lang) if isinstance(value, TranslatedText) else str(value or '')


def text_problems(grade, ns, lang='en'):
    """What is wrong in the course and the questions as a student or an instructor reads them: a
    fence not rendered, an unresolved reference, a placeholder left unformatted."""
    problems = []
    resolved, numbering = resolve_informations(ns.informations)
    course = text(resolved, lang)
    for show in (False, True):
        if '```' in markdown_to_html(course, show_instructor=show):
            problems.append('course: fence')
    if '@@sec' in course or '@@ref' in course:
        problems.append('course: marker left')
    for q in grade.get_questions_ordered():
        for which in ('title', 'description'):
            shown = text(resolve_text(TranslatedText.from_value(getattr(q, which), lang), numbering), lang)
            outside = re.sub(r'```.*?```', '', re.sub(r'@@\{.*?\}@@', '', shown), flags=re.S)
            if "{'" in shown or re.search(r'(?<!\{)\{[a-z_]+\}(?!\})', outside):
                problems.append(f'{text(q.title)}: unformatted {which}')
            if '@@ref' in shown:
                problems.append(f'{text(q.title)}: unresolved reference')
            for show in (False, True):
                if '```' in markdown_to_html(shown, show_instructor=show):
                    problems.append(f'{text(q.title)}: fence ({which}, instructor={show})')
    for e in grade.get_grade_list():
        desc = text(e.description, lang)
        if not desc or "{'" in desc or re.search(r'\{[a-z_]+\}', desc):
            problems.append(f'{e.title}: description')
    return problems


def questions_without_solution(grade):
    return [text(q.title) for q in grade.get_questions_ordered() if not has_solution(text(q.description))]


def pinned_hashes(file_name: str):
    """The hash= of every question call of the lab file (None for a call without one)."""
    tree = ast.parse((LAB_DIR / file_name).read_text())
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ('question_text', 'question_form', 'question_dummy'):
            value = next((k.value.value for k in node.keywords if k.arg == 'hash'
                          and isinstance(k.value, ast.Constant)), None)
            out.append(value)
    return out


def tr_free_strings(file_name: str):
    """The string constants of the lab file outside tr() / no_tr() calls (their `fr=` included), the
    `_TRANSLATIONS` dict and docstrings: what must be English identifiers, paths and commands (no
    accented letter)."""
    tree = ast.parse((LAB_DIR / file_name).read_text())
    inside = set()
    for node in ast.walk(tree):
        translations = isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == '_TRANSLATIONS'
                                                            for t in node.targets)
        if translations or isinstance(node, ast.Call) and getattr(node.func, 'id', None) in ('tr', 'no_tr'):
            for sub in ast.walk(node):
                inside.add(id(sub))
    return [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
            and id(n) not in inside]
