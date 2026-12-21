"""live_review — the live checks of a reviewed lab on a test host, from a stage built by
sre-translate-german/scripts/stage.py --script <this file> (run as root there):

    <stage>/venv/bin/python <stage>/live_review.py [--runs untouched,final] [--solve-states]
        [--mock-dir DIR] [--retries 3] [--wait 30] <lab path under lab/>...      e.g. sre/latency.py

Each run is a fresh project: `sre start -p`, then (except `untouched`) `sre state <run>`, the cheat answers of
that state merged into the answers file (what the GUI and the web agent do; without it the forms get no point),
`sre eval` (again, up to --retries times, --wait s apart, while `final` or a solve state is below what it should
reach: routing converges after the state), `sre stop`. --solve-states adds a run for every solve_* state the lab
declares (read from the staged lab file: the info.json of a plain project lists only the states a student may
apply, never `final` nor a solve state).

Expected: `untouched` gives 0 points and 0 bonus; `final` gives the maximum, bonus
included; a solve state gives the points of its own part and nothing elsewhere. One JSON line per run on stdout
with the verdict, the totals per part and the elements below their maximum (or scoring when they should not);
progress on stderr. --mock-dir writes the archive of each run as <DIR>/<lab stem>/<run>.json in the format the lab
tests replay (tests/mock_data/mariadb/*.json): {"data", "outputs": {"<machine> <step>": {command: [stdout, code]}},
"answers" (question hashes only, no login / name / host), "total": [points, bonus]}.

The solutions run (sre-review-lab/reference/live-run.md step 3b): the instructor() solutions applied as written,
by hand, on a fresh project, must give the maximum too. Two calls around the hand work:

    live_review.py --solutions-start --out DIR [--lang fr] <lab>
        `sre start -p --instructor-mode` (no state, hence no cheat answers), then, from the project's info.json
        (which holds the solutions computed for this instance), into DIR (files of mode 600):
        solutions-<stem>.md (the course's instructor notes, then each question: number, type, hash, fields,
        public text, solution), solutions-<stem>.sh (a skeleton: the x helper running `sre exec`, one comment per
        question) and solutions-<stem>-answers.json (a skeleton: {hash: {field: ""}} per form, {hash: ""} per text
        question). One JSON line names the project; the project is left running.
    live_review.py --solutions-eval PROJECT --answers FILE [--retries 3] [--wait 30] [--keep] <lab>
        refused when the project holds a cheat file (the answers must come from the solution texts); the answers
        of FILE merged (a form's fields JSON-encoded as question_form() encodes cheat answers, empty values
        dropped), `sre eval` up to --retries times with the verdict of `final` (maximum + bonus maximum), one JSON
        line (run "solutions"), `sre stop` unless --keep. Never a capture: --mock-dir is refused.

The .md lists the hint() texts of each question by level, apart from its solution: they are read, not applied, in
the solutions run. The hints run (live-run.md step 3c) is the same two calls with --hints: the files are named
hints-<stem>.*, the .md says which level of each question to apply (the last one) and gives the solution of a
question only to fill its form fields (a hint never gives them), or to apply when the question has no hint; the
evaluation line is the run "hints", expected at the maximum too.
"""
import argparse
import ast
import glob
import json
import os
import pwd
import re
import shlex
import subprocess
import sys
import textwrap
import time
from pathlib import Path

STAGE = Path(__file__).resolve().parent
sys.path.insert(0, str(STAGE / 'src'))

from SRE import params  # noqa: E402
from SRE.answers import consume_cheat_file, load_answers, merge_cheat, save_answers  # noqa: E402
from SRE.archive_summary import read_archive  # noqa: E402
from SRE.instructor_text import fragment_spans, hint_levels, strip_instructor, unwrap_instructor  # noqa: E402

SRE_CMD = [str(STAGE / 'sbin' / 'sre')]
# question hashes: 16 hex (hash= of a new lab) or 64 (computed, or pinned current / former); the other keys of the
# answers are metadata (login, name, host, language…), never kept in a capture
HASH = re.compile(r'^(?:[0-9a-f]{16}|[0-9a-f]{64})$')


def log(*args):
    print(time.strftime('%H:%M:%S'), *args, file=sys.stderr, flush=True)


def sre_env():
    """The environment of the sre commands. sre takes the user from LOGNAME, which a unit of the host leaves out
    (systemd-run: every start fails with "sre: invalid username: ''"); LOGNAME, USER and HOME default to the
    account running this script."""
    env = dict(os.environ)
    account = pwd.getpwuid(os.getuid())
    for name, value in (('LOGNAME', account.pw_name), ('USER', account.pw_name), ('HOME', account.pw_dir)):
        if not env.get(name):
            env[name] = value
    return env


def run(*args, timeout=900):
    p = subprocess.run(SRE_CMD + list(args), capture_output=True, text=True, timeout=timeout, env=sre_env())
    return p.returncode, p.stdout, p.stderr


def start(lab, *extra):
    code, _out, err = run('start', '-p', *extra, str(STAGE / 'lab' / lab))
    for line in err.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get('phase') == 'project' and event.get('status') == 'created':
            return event['running_lab_name']
    raise RuntimeError(f"start {lab} failed ({code}): {err[-1500:]}")


def merge_cheat_answers(rln):
    cheat = consume_cheat_file(params.cheat_filename(rln))
    if not cheat:
        return 0
    path = params.answers_filename(rln)
    answers = load_answers(path) if os.path.exists(path) else {}
    save_answers(path, merge_cheat(answers, cheat), atomic=True, mode=0o644)
    return len(cheat)


def last_archive(rln):
    files = sorted(f for d in params.archive_dirs for f in glob.glob(os.path.join(d, f"*_{rln}.zst")))
    return read_archive(files[-1]) if files else None


def num(value):
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def totals(archive):
    """(points, max, bonus, bonus max), {part: [points, max, bonus, bonus max]}, the elements of the archive."""
    elements = archive['grade_list']
    parts = {}
    overall = [0.0, 0.0, 0.0, 0.0]
    for e in elements:
        row = parts.setdefault(e.get('grade_part') or '(no part)', [0.0, 0.0, 0.0, 0.0])
        k = 2 if e.get('bonus') else 0
        for target in (row, overall):
            target[k] += num(e.get('grade'))
            target[k + 1] += num(e.get('max_grade'))
    return overall, parts, elements


def own_parts(state, parts):
    """The parts a solve state should fill: those whose title is the state name without its solve_ prefix
    (solve_part2 → part2, solve_bonus → bonus), or holds it."""
    key = state.removeprefix('solve_').removeprefix('solve')
    exact = [p for p in parts if p == key]
    return exact or [p for p in parts if key and key in p]


def verdict(name, overall, parts, elements):
    points, maximum, bonus, bonus_max = overall
    if name == 'untouched':
        scoring = [f"{e['title']} {num(e['grade']):g}/{num(e['max_grade']):g}" for e in elements if num(e['grade'])]
        return (points == 0 and bonus == 0), f"untouched {points:g} + bonus {bonus:g} (expected 0 + 0)", scoring
    below = [f"{e['title']} {num(e['grade']):g}/{num(e['max_grade']):g}" for e in elements
             if num(e['grade']) < num(e['max_grade'])]
    if name in ('final', 'solutions', 'hints'):
        ok = points == maximum and bonus == bonus_max
        return ok, f"{name} {points:g}/{maximum:g} + bonus {bonus:g}/{bonus_max:g} (expected the maximum)", below
    mine = own_parts(name, parts)
    if not mine:
        return None, f"{name}: no part named after the state; per part: {parts}", below
    full = all(parts[p][0] == parts[p][1] and parts[p][2] == parts[p][3] for p in mine)
    elsewhere = {p: v for p, v in parts.items() if p not in mine and (v[0] or v[2])}
    mine_below = [b for b in below if any(e['title'] == b.rsplit(' ', 1)[0] and (e.get('grade_part') in mine)
                                          for e in elements)]
    text = (f"{name}: own part(s) {mine} {'full' if full else 'NOT full'}; other parts scoring: "
            f"{ {p: v[0] + v[2] for p, v in elsewhere.items()} or 'none'}")
    return full and not elsewhere, text, mine_below


def mock_data(archive):
    outputs = {}
    for (machine, step), commands in (archive.get('tests') or {}).items():
        outputs[f"{machine} {step}"] = {command: [out, code] for (command, _timeout), (out, code) in commands.items()}
    answers = {k: v for k, v in (archive.get('answers') or {}).items() if HASH.match(str(k)) or k == 'auto_eval_count'}
    overall, _parts, _ = totals(archive)
    return {'data': archive.get('data_json'), 'outputs': outputs, 'answers': answers,
            'total': [overall[0], overall[2]]}


def lab_states(lab):
    """The @sre_state methods of the NetScheme class of the staged lab file, in source order."""
    tree = ast.parse((STAGE / 'lab' / lab).read_text())
    out = []
    for cls in (n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'NetScheme'):
        for fn in cls.body:
            if isinstance(fn, ast.FunctionDef):
                for d in fn.decorator_list:
                    target = d.func if isinstance(d, ast.Call) else d
                    if isinstance(target, ast.Name) and target.id == 'sre_state':
                        out.append(fn.name)
    return out


def evaluate(lab, rln, name, args, result):
    """`sre eval` (again, up to --retries times, --wait s apart, while the verdict is not reached: routing
    converges after the state); the verdict and the totals of the last archive go into *result*, which is
    returned with that archive (None when no evaluation wrote one)."""
    archive = None
    attempts = 1 if name == 'untouched' else max(1, args.retries)
    for attempt in range(1, attempts + 1):
        if attempt > 1:
            time.sleep(args.wait)
        _code, _out, err = run('eval', rln)
        archive = last_archive(rln)
        if archive is None:
            result['eval_error'] = err[-800:]
            break
        overall, parts, elements = totals(archive)
        ok, text, details = verdict(name, overall, parts, elements)
        result.update(evaluations=attempt, ok=ok, verdict=text, details=details[:40],
                      total=overall, parts=parts)
        log(lab, name, f"eval {attempt}:", text)
        if ok is not False:
            break
    return archive


def one_run(lab, name, args):
    result = {'lab': lab, 'run': name}
    t0 = time.time()
    rln = start(lab)
    log(lab, name, 'started', rln)
    try:
        if name != 'untouched':
            code, _out, err = run('state', rln, name)
            if code:
                result['state_error'] = err[-800:]
                result['ok'] = False
                return result
            result['cheat_answers'] = merge_cheat_answers(rln)
        archive = evaluate(lab, rln, name, args, result)
        if args.mock_dir and archive is not None:
            out = Path(args.mock_dir) / Path(lab).stem / f"{name}.json"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(mock_data(archive), ensure_ascii=False, indent=1, sort_keys=True))
            result['mock_data'] = str(out)
        return result
    finally:
        code, _out, err = run('stop', rln)
        if code:
            result['stop_error'] = err[-400:]
        result['seconds'] = round(time.time() - t0)
        log(lab, name, 'stopped')


QUESTION_TYPES = {0: 'dummy', 1: 'text', 2: 'form'}


def text_in(value, lang):
    """The text of *value* (a str, or a translated text of info.json: {language: text}) in *lang*, else in the
    first language it has."""
    if isinstance(value, dict):
        return value.get(lang) or next(iter(value.values()), '')
    return value or ''


def solution_of(text):
    """The instructor fragments of *text*, marks removed, each dedented, one after the other; not its hint()
    texts, which have the same marks."""
    return '\n\n'.join(textwrap.dedent(unwrap_instructor(text[start:end])).strip()
                       for start, end in fragment_spans(text) if not hint_levels(text[start:end]))


def hints_of(text):
    """{level: [text, …]} of the hint() texts of *text*, marks removed, each dedented, in the order of the text."""
    out = {}
    for start, end in fragment_spans(text):
        found = hint_levels(text[start:end])
        if found:
            out.setdefault(found[0], []).append(textwrap.dedent(unwrap_instructor(text[start:end])).strip())
    return dict(sorted(out.items()))


def field_text(field):
    if 'choices' in field:
        return f"one of {field['choices']}"
    if 'checkbox' in field:
        return f"checkbox (checked at first: {field['checkbox']})"
    if 'lines' in field:
        return f"text of {field['lines']} lines"
    if 'submit' in field:
        return f"submit button {field['submit']!r} (true: pressed)"
    return f"one line, regex `{field.get('regex', '')}`"


def skeleton_value(field):
    """The value a field has in the answers skeleton: a checkbox its default, a submit button pressed, every
    other field empty (an empty value is not given to the project)."""
    if 'checkbox' in field:
        return bool(field['checkbox'])
    if 'submit' in field:
        return True
    return ''


def write_private(path, text):
    """*text* into *path*, mode 600 whatever the umask: the files of the solutions run hold the answers."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(text)
    os.chmod(path, 0o600)


def solution_files(lab, rln, info, lang, hints_run=False):
    """(the .md, the .sh skeleton, the answers skeleton, the numbers of the questions without a solution, or
    without hints for the hints run) of the solutions run (the hints run with *hints_run*) of project *rln* from
    its *info* (info.json in instructor mode, which holds every level of the hints too)."""
    if hints_run:
        md = [f"# Hints run of {lab} (project {rln}, language {lang})", "",
              "Do the work of each question from the LAST level of its hints, exactly as written, and nothing else;",
              "fill the form fields from the solution (a hint never gives them); a question without hints: apply",
              "its solution. sre-review-lab/reference/live-run.md step 3c.", ""]
    else:
        md = [f"# Solutions of {lab} (project {rln}, language {lang})", "",
              "Apply each solution as written: sre-review-lab/reference/live-run.md step 3b. The hints are listed",
              "to be read (their facts), never applied in this run.", ""]
    course = solution_of(text_in(info.get('informations'), lang))
    if course:
        md += ["## Instructor notes of the course", "", course, ""]
    run_name = 'hints' if hints_run else 'solutions'
    step = '3c' if hints_run else '3b'
    sh = ["#!/bin/sh",
          f"# The {run_name} of {lab} applied as written (live-run.md step {step}), on the project given as $1.",
          "# x <machine> <command…> per step of the text, in its order; a pipe, a redirection or a heredoc goes",
          "# inside  sh -c '…'.  A step given in prose or done interactively in the text: a comment above its line.",
          "# No set -e: a failing step is a finding, the next ones still run.",
          f"SRE={shlex.quote(str(STAGE / 'sbin' / 'sre'))}",
          'P=${1:?usage: sh $0 <project>}',
          # as sre_env() for the other runs: a long script goes into a systemd unit, which has no LOGNAME
          "# sre takes the user from LOGNAME, which a systemd unit leaves out (\"sre: invalid username: ''\")",
          'export LOGNAME="${LOGNAME:-$(id -un)}" USER="${USER:-$(id -un)}"',
          'export HOME="${HOME:-$(getent passwd "$(id -un)" | cut -d: -f6)}"',
          "x() {",
          "    m=$1; shift",
          "    printf '\\n== %s: %s\\n' \"$m\" \"$*\"",
          "    \"$SRE\" exec \"$P\" \"$m\" \"$@\"",
          "    printf '== status %s\\n' \"$?\"",
          "}"]
    answers = {}
    without = []
    questions = sorted(enumerate(info.get('questions') or []),
                       key=lambda iq: (iq[1].get('order') is None, iq[1].get('order') or 0, iq[0]))
    for number, (_index, q) in enumerate(questions, 1):
        kind = QUESTION_TYPES.get(q.get('question_type'), str(q.get('question_type')))
        title = ' '.join(strip_instructor(text_in(q.get('title'), lang)).split())
        description = text_in(q.get('description'), lang)
        solution = solution_of(description)
        qhash = q.get('question_hash')
        fields = [f for f in q.get('fields') or [] if f.get('name')]
        hints = hints_of(description)
        md += [f"## Q{number}. {title}", "", f"- type: {kind}, hash: `{qhash}`"]
        md += [f"- field `{f['name']}`: {field_text(f)}" for f in fields]
        md += ["", "### Question", "", textwrap.dedent(strip_instructor(description)).strip() or "(no text)", ""]
        if hints:
            md += ["### Hints", ""]
            for level, texts in hints.items():
                apply = " (apply this level)" if hints_run and level == max(hints) else ""
                md += [f"#### Level {level}{apply}", ""] + [t + "\n" for t in texts]
        if not hints_run:
            md += ["### Solution", "", solution or "(no solution)", ""]
            if not solution and kind != 'dummy':
                without.append(number)
        elif not hints and number == 1 and kind == 'dummy':
            md += ["(the session question: nothing to apply)", ""]
        elif not hints:
            md += ["### Solution (no hint: apply it)", "", solution or "(no solution)", ""]
            without.append(number)
        elif fields or kind == 'text':
            md += ["### Solution (only for the answers; the work comes from the hints)", "",
                   solution or "(no solution)", ""]
        sh += ["", f"# Q{number}. {title} ({qhash}, {kind})"
               + (f": from the hints, level {max(hints)}" if hints_run and hints else "")]
        if kind == 'form':
            answers[qhash] = {f['name']: skeleton_value(f) for f in fields}
        elif kind == 'text':
            answers[qhash] = ''
    return ('\n'.join(md) + '\n', '\n'.join(sh) + '\n',
            json.dumps(answers, ensure_ascii=False, indent=1) + '\n', without)


def solutions_start(lab, args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    run_name = 'hints' if args.hints else 'solutions'
    rln = start(lab, '--instructor-mode')
    log(lab, run_name, 'started', rln)
    try:
        info = json.loads(Path(params.info_filename(rln)).read_text())
        lang = args.lang or info.get('default_language') or 'fr'
        md, sh, answers, without = solution_files(lab, rln, info, lang, hints_run=args.hints)
        stem = Path(lab).stem
        files = []
        for suffix, text in (('.md', md), ('.sh', sh), ('-answers.json', answers)):
            path = out / f"{run_name}-{stem}{suffix}"
            write_private(path, text)
            files.append(str(path))
    except BaseException:
        run('stop', rln)
        log(lab, run_name, 'stopped after a failure')
        raise
    return {'lab': lab, 'run': run_name, 'project': rln, 'language': lang, 'files': files,
            'questions': len(info.get('questions') or []),
            ('questions_without_hints' if args.hints else 'questions_without_solution'): without}


def solutions_eval(lab, rln, args):
    result = {'lab': lab, 'run': 'hints' if args.hints else 'solutions', 'project': rln}
    t0 = time.time()
    try:
        cheat = params.cheat_filename(rln)
        if os.path.lexists(cheat):
            result.update(ok=False, error=f"{cheat} exists: a state wrote cheat answers into this project, so its "
                                          "answers would not come from the solution texts")
            return result
        given = json.loads(Path(args.answers).read_text()) if args.answers else {}
        entries = {}
        for qhash, value in given.items():
            if isinstance(value, dict):
                fields = {name: v for name, v in value.items() if v != '' and v is not None}
                if fields:
                    entries[qhash] = json.dumps(fields, ensure_ascii=False)
            elif value not in ('', None):
                entries[qhash] = str(value)
        if entries:
            path = params.answers_filename(rln)
            current = load_answers(path) if os.path.exists(path) else {}
            save_answers(path, merge_cheat(current, entries), atomic=True, mode=0o644)
        result['answers'] = len(entries)
        evaluate(lab, rln, result['run'], args, result)
        return result
    finally:
        if not args.keep:
            code, _out, err = run('stop', rln)
            if code:
                result['stop_error'] = err[-400:]
            log(lab, result['run'], 'stopped')
        result['seconds'] = round(time.time() - t0)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--runs', default='untouched,final')
    parser.add_argument('--solve-states', action='store_true')
    parser.add_argument('--mock-dir')
    parser.add_argument('--retries', type=int, default=3)
    parser.add_argument('--wait', type=int, default=30)
    parser.add_argument('--solutions-start', action='store_true',
                        help='start a fresh instructor-mode project and write its solutions into --out')
    parser.add_argument('--solutions-eval', metavar='PROJECT',
                        help='merge --answers into PROJECT, evaluate it against the maximum, stop it')
    parser.add_argument('--answers', metavar='FILE', help='the answers taken from the solution texts')
    parser.add_argument('--out', metavar='DIR', help='where --solutions-start writes its three files')
    parser.add_argument('--lang', help='the language of the solutions (default: the default language of the lab)')
    parser.add_argument('--keep', action='store_true', help='--solutions-eval leaves the project running')
    parser.add_argument('--hints', action='store_true',
                        help='with --solutions-start / --solutions-eval: the hints run (live-run.md step 3c): the '
                             'files hints-<stem>.* give the hints of each question by level, the last one to apply, '
                             'and the solution only for the answers; the run is named hints')
    parser.add_argument('labs', nargs='+')
    args = parser.parse_args()
    if args.hints and not (args.solutions_start or args.solutions_eval):
        parser.error('--hints goes with --solutions-start or --solutions-eval')
    if args.solutions_start or args.solutions_eval:
        if args.solutions_start and args.solutions_eval:
            parser.error('--solutions-start and --solutions-eval are two calls')
        if len(args.labs) != 1:
            parser.error('the solutions run takes one lab')
        if args.mock_dir:
            parser.error('--mock-dir: the captures come from the states, never from the solutions run')
        if args.solutions_start and not args.out:
            parser.error('--solutions-start needs --out (the run directory: the files hold the answers)')
        lab = args.labs[0]
        try:
            result = (solutions_start(lab, args) if args.solutions_start
                      else solutions_eval(lab, args.solutions_eval, args))
        except Exception as e:      # noqa: BLE001  reported as a JSON line like the other runs
            result = {'lab': lab, 'run': 'hints' if args.hints else 'solutions', 'exception': repr(e)[:1500]}
        print(json.dumps(result, ensure_ascii=False), flush=True)
        return
    for lab in args.labs:
        runs = [r for r in args.runs.split(',') if r]
        if args.solve_states:
            runs += [s for s in lab_states(lab) if s.startswith('solve') and s not in runs]
        log(lab, 'runs:', ', '.join(runs))
        for name in runs:
            try:
                result = one_run(lab, name, args)
            except Exception as e:      # noqa: BLE001  one run's failure does not stop the others
                result = {'lab': lab, 'run': name, 'exception': repr(e)[:1500]}
            print(json.dumps(result, ensure_ascii=False), flush=True)


if __name__ == '__main__':
    main()
