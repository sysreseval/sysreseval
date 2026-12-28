"""What the tests of the three sed labs (lab/sre/_DRAFT_misc/sed1.py, sed2.py, sed3.py) share: the cases of a
machine, the output of a check as a machine prints it, and the runs with the real GNU sed (the check command
of the evaluation, the scripts on the samples, sed-check on a machine laid out in a temporary directory)."""
import locale
import os
import re
import shutil
import stat
import subprocess

import pytest

import program_check as pc

MARK = '===SRE-CMD'


def _gnu_sed():
    for name in ('gsed', 'sed'):
        path = shutil.which(name)
        if not path:
            continue
        try:
            out = subprocess.run([path, '--version'], capture_output=True, text=True, timeout=10).stdout
        except OSError:
            continue
        if 'GNU sed' in out:
            return path
    return None


GNU_SED = _gnu_sed()
SKIP_REASON = 'GNU sed is not installed (the sed of macOS is another sed)'


def machine_cases(lab, d, machine):
    """The hidden files of a machine and every case of its check (sed3 adds a case of its own: lab.machine_cases)."""
    if hasattr(lab, 'machine_cases'):
        files, _, every = lab.machine_cases(d, machine)
        return files, every
    files = lab.hidden_files(d, machine)
    return files, [c for p in lab.PROGRAMS if p.machine == machine for c in lab.program_cases(d, files, p)]


def program_of(key):
    """The script of a case key ('first-error.2' -> 'first-error'; 'render.name' -> 'render')."""
    return key.rsplit('.', 1)[0]


def check_files_in_french(lab, d):
    """The files of a lab and the outputs expected of the scripts are the same when the dates of the process
    are French (the Qt GUI sets its locale from the environment): %b would write `juil.` for `Jul`."""
    def files():
        return lab.samples(d), [machine_cases(lab, d, m) for m in lab.MACHINES]
    previous = locale.setlocale(locale.LC_TIME)
    try:
        locale.setlocale(locale.LC_TIME, 'C')
        expected = files()
        try:
            locale.setlocale(locale.LC_TIME, 'fr_FR.UTF-8')
        except locale.Error:
            pytest.skip('fr_FR.UTF-8 locale not installed')
        assert files() == expected
    finally:
        locale.setlocale(locale.LC_TIME, previous)


def fake_output(cases, answer):
    """The output of check_cmd as the machine prints it (every case of the sed labs is exact: its output is
    followed by the end mark); answer(case) -> (stdout, status)."""
    parts = []
    for c in cases:
        out, status = answer(c)
        if c.exact:
            body = f"{out}{pc.EXACT_END}\n"
        else:
            body = out if not out or out.endswith('\n') else out + '\n'
        parts.append(f"{MARK} {c.key}\n{body}{MARK}-RC {c.key} {status}\n{MARK} {c.key}.err\n{MARK}-RC {c.key}.err 0\n")
    return ''.join(parts)


def responder(lab, d, answer):
    def respond(machine, command):
        files, cases = machine_cases(lab, d, machine)
        assert command == pc.check_cmd(files, cases)
        return fake_output(cases, answer), 0
    return respond


def right_when(predicate):
    return lambda c: (c.expected, 0) if predicate(c) else ('', 1)


def gnu_env(tmp_path):
    """An environment whose sed is GNU sed (a link first on PATH), in the locale of the machines."""
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir(exist_ok=True)
    link = bin_dir / 'sed'
    if not link.exists():
        link.symlink_to(GNU_SED)
    return dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}", LC_ALL='C.UTF-8')


_ABSOLUTE = re.compile(r"(?<![\w.])/(?=(?:home|root|srv|etc|var|usr/local)/)")


def rooted(text, root):
    """*text* with the absolute paths of the lab's machines moved under *root*."""
    return _ABSOLUTE.sub(str(root) + '/', text)


def write_scripts(lab, root, scripts, executable=True):
    """The scripts {name: text} where the lab expects them, under *root* (an executable one made so, unless
    not *executable*)."""
    for name, text in scripts.items():
        path = root / lab.PROGRAM[name].path.lstrip('/')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        if executable and getattr(lab.PROGRAM[name], 'executable', False):
            path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def failing_cases(lab, d, machine, scripts, tmp_path, env, executable=True):
    """The keys of the cases of *machine* that fail when its scripts are *scripts* ({name: text}), run with the
    real check command of the evaluation (the paths under tmp_path)."""
    root = tmp_path / 'root'
    if root.exists():
        shutil.rmtree(root)
    write_scripts(lab, root, scripts, executable)
    files, cases = machine_cases(lab, d, machine)
    cases = [pc.ProgramCase(c.key, rooted(c.command, root), c.expected, c.ordered, c.status, c.stdin, c.exact)
             for c in cases]
    env = dict(env, PATH=f"{root}/usr/local/bin{os.pathsep}{env['PATH']}")
    out = subprocess.run(['sh', '-c', pc.check_cmd(files, cases)], capture_output=True, text=True, timeout=180,
                         env=env).stdout
    runs = pc.parse_runs(out)
    return {c.key for c in cases if not pc.case_ok(runs, c)}


def run_sed_check(lab, d, machine, tmp_path, env, scripts):
    """sed-check of *machine*, laid out under tmp_path (samples, expected outputs, the scripts given):
    (stdout, exit status)."""
    root = tmp_path / 'machine'
    if root.exists():
        shutil.rmtree(root)
    samples = lab.samples(d)
    for path, text in samples.items():
        if lab.machine_of(path) == machine:
            target = root / path.lstrip('/')
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
    for p in lab.PROGRAMS:
        if p.machine == machine:
            target = root / f"{lab.EXPECTED_DIR}/{p.name}.out".lstrip('/')
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(lab.sample_expected(p, samples, d))
    write_scripts(lab, root, scripts)
    entries = [pc.CheckEntry(e.name, rooted(e.program, root), rooted(e.command, root), rooted(e.expected, root),
                             e.ordered, e.status, e.exact) for e in lab.check_entries(machine)]
    script = tmp_path / 'sed-check'
    script.write_text(pc.check_script(entries, command_name='sed-check', expected_dir=f'{root}{lab.EXPECTED_DIR}'))
    script.chmod(0o755)
    env = dict(env, PATH=f"{root}/usr/local/bin{os.pathsep}{env['PATH']}")
    r = subprocess.run([str(script)], capture_output=True, text=True, timeout=180, env=env)
    return r.stdout, r.returncode
