"""live_de — the live check of translated labs on a test host, from a stage built by stage.py (run as root there):

    <stage>/venv/bin/python <stage>/live_de.py [--lang de] <lab path under lab/>...    e.g. sre/rip.py

For each lab: `sre start -p`, state `final`, the cheat answers merged into the answers file (what a GUI or the web
agent does: without it the form answers get no point), `sre eval` (again, up to 3 times, 30 s apart, while an
element is below its maximum: routing converges after `final`), the <lang> of info.json checked (title, course,
every question), `sre stop`. One JSON line per lab on stdout, progress on stderr.
"""
import argparse
import glob
import json
import os
import pwd
import subprocess
import sys
import time
from pathlib import Path

STAGE = Path(__file__).resolve().parent
sys.path.insert(0, str(STAGE / 'src'))

from SRE import params  # noqa: E402
from SRE.answers import consume_cheat_file, load_answers, merge_cheat, save_answers  # noqa: E402
from SRE.archive_summary import read_archive  # noqa: E402

SRE_CMD = [str(STAGE / 'sbin' / 'sre')]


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


def start(lab):
    code, _out, err = run('start', '-p', str(STAGE / 'lab' / lab))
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


def grades(archive):
    elements = archive['grade_list']
    regular = [e for e in elements if not e.get('bonus')]
    bonus = [e for e in elements if e.get('bonus')]
    below = [f"{e['title']} {e['grade']}/{e['max_grade']}" for e in elements
             if float(e['grade'] or 0) < float(e['max_grade'] or 0)]
    total = (sum(float(e['grade'] or 0) for e in regular), sum(float(e['max_grade'] or 0) for e in regular),
             sum(float(e['grade'] or 0) for e in bonus), sum(float(e['max_grade'] or 0) for e in bonus))
    return total, below


def language_of_info(rln, lang):
    info = json.loads(Path(params.sre_projects_dir, rln, 'info.json').read_text())
    problems = []

    def text_of(value, what):
        if not isinstance(value, dict) or not value.get(lang):
            problems.append(f"{what}: no {lang}")
            return ''
        for other, v in value.items():
            if other != lang and v == value[lang] and len(str(v).split()) >= 3:
                problems.append(f"{what}: {lang} equals {other}")
        return value[lang]

    title = text_of(info.get('title'), 'title')
    course = text_of(info.get('informations'), 'informations')
    questions = info.get('questions') or []
    for i, q in enumerate(questions):
        q = json.loads(q) if isinstance(q, str) else q
        text_of(q.get('title'), f"question {i} title")
        if q.get('description'):
            text_of(q.get('description'), f"question {i} description")
    return {'title': title, 'course_chars': len(course), 'questions': len(questions), 'problems': problems}


def check(lab, lang):
    result = {'lab': lab}
    t0 = time.time()
    rln = start(lab)
    log(lab, 'started', rln)
    try:
        code, _out, err = run('state', rln, 'final')
        if code:
            result['final_error'] = err[-800:]
        result['cheat_answers'] = merge_cheat_answers(rln)
        for attempt in range(1, 4):
            if attempt > 1:
                time.sleep(30)
            code, _out, err = run('eval', rln)
            archive = last_archive(rln)
            if archive is None:
                result['eval_error'] = err[-800:]
                break
            total, below = grades(archive)
            result.update(evaluations=attempt, total=total, below=below)
            log(lab, f"eval {attempt}: {total[0]:g}/{total[1]:g} + {total[2]:g}/{total[3]:g}", below[:6])
            if not below:
                break
        result['language'] = language_of_info(rln, lang)
    finally:
        code, _out, err = run('stop', rln)
        if code:
            result['stop_error'] = err[-400:]
        log(lab, 'stopped')
    result['seconds'] = round(time.time() - t0)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--lang', default='de')
    parser.add_argument('labs', nargs='+')
    args = parser.parse_args()
    for lab in args.labs:
        try:
            result = check(lab, args.lang)
        except Exception as e:      # noqa: BLE001  one lab's failure does not stop the others
            result = {'lab': lab, 'exception': repr(e)[:1500]}
        print(json.dumps(result, ensure_ascii=False), flush=True)


main()
