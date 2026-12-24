"""What the tests of the shell scripting labs (lab/sre/_DRAFT_misc/linux-scripting*.py) share: the output of a
check as a machine prints it, and the runs with a real bash (the check command of the evaluation with the
scripts first on the PATH, bash-check on a machine laid out in a temporary directory)."""
import dataclasses
import os
import re
import shutil
import subprocess

import program_check as pc

MARK = '===SRE-CMD'
BASH = '/bin/bash'      # the scripts name it in their first line


def _real_bash():
    """True when the scripts of the labs can run here as they do in a machine: bash 5 at /bin/bash (the bash of
    macOS is 3.2: no `${v,,}`, no associative array), `timeout` and GNU `base64` of coreutils, and the `script`
    of util-linux for the runs on a terminal."""
    if not all(shutil.which(tool) for tool in ('timeout', 'script', 'base64', 'mkfifo')):
        return False
    try:
        major = subprocess.run([BASH, '-c', 'echo "${BASH_VERSINFO[0]}"'], capture_output=True, text=True,
                               timeout=10).stdout.strip()
        script = subprocess.run(['script', '--version'], capture_output=True, text=True, timeout=10).stdout
    except OSError:
        return False
    return major.isdigit() and int(major) >= 5 and 'util-linux' in script


REAL_BASH = _real_bash()
SKIP_REASON = 'bash 5 at /bin/bash, timeout and the script of util-linux are needed (the bash of macOS is 3.2)'


def script_of(key):
    """The script of a case key ('run-quiet.2' -> 'run-quiet')."""
    return key.rsplit('.', 1)[0]


def series_of(key):
    """The series of a case key ('run-quiet.2' -> '2')."""
    return key.rsplit('.', 1)[1]


VERDICT_RE = re.compile(r'(?P<name>[A-Za-z0-9_.-]+): (?P<verdict>OK|DIFFERENT \(- expected, \+ yours\)'
                        r'|exit status \d+ \(expected \d+\)|missing \(write .+\)|no such program here \(.+\))')


def verdicts(out, names):
    """What the self-check command says of each of *names*: {name: verdict}.  A script may write lines that start
    with its own name (its messages are shown under a difference): only the lines of the command itself count."""
    found = {}
    for line in out.splitlines():
        m = VERDICT_RE.fullmatch(line)
        if m and m['name'] in names:
            assert m['name'] not in found, out
            found[m['name']] = m['verdict']
    return found


def fake_output(cases, answer):
    """The output of check_cmd as the machine prints it; answer(case) -> (stdout, status)."""
    parts = []
    for c in cases:
        out, status = answer(c)
        body = out if not out or out.endswith('\n') else out + '\n'
        parts.append(f"{MARK} {c.key}\n{body}{MARK}-RC {c.key} {status}\n{MARK} {c.key}.err\n{MARK}-RC {c.key}.err 0\n")
    return ''.join(parts)


def responder(lab, d, answer):
    """A machine that answers the one test of each machine: the command must be the one the lab builds."""
    def respond(machine, command):
        assert command == lab.machine_check(d, machine)
        return fake_output(lab.machine_cases(d, machine)[4], answer), 0
    return respond


def right_when(predicate):
    return lambda c: (c.expected, 0) if predicate(c) else ('', 1)


def bash_env(tmp_path):
    """The environment of a machine: its locale, and the scripts of the student first on the PATH."""
    return dict(os.environ, PATH=f"{tmp_path}/machine/usr/local/bin{os.pathsep}{os.environ['PATH']}",
                LC_ALL='C.UTF-8')


def write_scripts(lab, tmp_path, scripts, mode=0o755):
    """The scripts {name: text} in the /usr/local/bin of the machine laid out under *tmp_path*, alone there."""
    directory = tmp_path / 'machine' / 'usr' / 'local' / 'bin'
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir(parents=True)
    for name, text in scripts.items():
        path = directory / name
        path.write_text(text)
        path.chmod(mode)


def _replaced(text, replace):
    for old, new in (replace or {}).items():
        text = text.replace(old, new)
    return text


def machine_runs(lab, d, machine, scripts, tmp_path, mode=0o755, only=None, replace=None):
    """(runs, cases) of *machine* when its scripts are *scripts* ({name: text}): the check command of the
    evaluation, run by sh (*only*: the cases of that script alone, in the same directories).  *replace*: texts
    changed in the commands and in what they must print (a file the runs name by its path on a machine, moved
    under tmp_path); without it the command is the very one of the evaluation."""
    write_scripts(lab, tmp_path, scripts, mode)
    files, odd_files, setup, by_script, cases = lab.machine_cases(d, machine)
    command = lab.machine_check(d, machine)
    if only or replace:
        cases = [dataclasses.replace(c, command=_replaced(c.command, replace), expected=_replaced(c.expected, replace))
                 for c in (by_script[only] if only else cases)]
        command = pc.check_cmd(files, cases, timeout=lab.CASE_TIMEOUT, odd_files=odd_files, setup=setup)
    out = subprocess.run(['sh', '-c', command], capture_output=True, text=True, timeout=600,
                         env=bash_env(tmp_path), stdin=subprocess.DEVNULL).stdout
    return pc.parse_runs(out), cases


def failing_cases(lab, d, machine, scripts, tmp_path, mode=0o755, only=None, replace=None):
    """The keys of the cases of *machine* that fail when its scripts are *scripts* (see :func:`machine_runs`)."""
    runs, cases = machine_runs(lab, d, machine, scripts, tmp_path, mode, only, replace)
    return {c.key for c in cases if not pc.case_ok(runs, c)}


def run_bash_check(lab, d, machine, tmp_path, scripts, names=(), mode=0o755, replace=None):
    """bash-check of *machine*, laid out under tmp_path (the expected outputs, the scripts given):
    (stdout, exit status).  *replace*: as in :func:`machine_runs`."""
    write_scripts(lab, tmp_path, scripts, mode)
    root = tmp_path / 'machine'
    for path, text in lab.expected_files(d, machine).items():
        target = root / path.lstrip('/')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(_replaced(text, replace))
    entries = [pc.CheckEntry(e.name, f'{root}{e.program}', _replaced(e.command, replace), f'{root}{e.expected}',
                             e.ordered, e.status, e.exact, e.terminal) for e in lab.check_entries(d, machine)]
    script = tmp_path / 'bash-check'
    script.write_text(pc.check_script(entries, command_name='bash-check', expected_dir=f'{root}{lab.EXPECTED_DIR}'))
    script.chmod(0o755)
    r = subprocess.run([str(script), *names], capture_output=True, text=True, timeout=600, env=bash_env(tmp_path),
                       stdin=subprocess.DEVNULL)
    return r.stdout, r.returncode
