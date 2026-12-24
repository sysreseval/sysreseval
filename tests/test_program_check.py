"""lib/program_check.py: a student's program run on inputs the grader writes, its output compared with a
reference, and the self-check command of the students.  The generated shell is run for real with ``sh`` in a
temporary directory, with small stand-in programs (``cat``, ``sort``, ``sh -c``); ``timeout`` is a stand-in
that runs its command when the host has none (the test of a real timeout is then skipped), and ``script`` one that
gives a pseudo-terminal when the host's is not the one of util-linux (macOS)."""
import os
import shlex
import shutil
import stat
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import program_check as pc  # noqa: E402

REAL_TIMEOUT = shutil.which('timeout') is not None
REAL_SCRIPT = shutil.which('script') is not None and b'util-linux' in subprocess.run(
    ['script', '--version'], capture_output=True, stdin=subprocess.DEVNULL).stdout
SCRIPT_STAND_IN = f'''#!{sys.executable}
# script -qec COMMAND /dev/null: COMMAND on a pseudo-terminal, what it prints, its exit status
import os
import pty
import sys
assert sys.argv[1] == '-qec' and sys.argv[3:] == ['/dev/null']
pid, fd = pty.fork()
if pid == 0:
    os.execl(os.environ['SHELL'], 'sh', '-c', sys.argv[2])
while True:
    try:
        data = os.read(fd, 4096)
    except OSError:  # Linux: the other end is closed
        break
    if not data:
        break
    os.write(1, data)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
'''
# a report whose last line does not wait for the sort it started: the order of its lines depends on where it prints,
# as for an awk program without close() (line by line on a terminal, at its end into a file)
UNORDERED = '''import subprocess
import sys
sort = subprocess.Popen(['sort'], stdin=subprocess.PIPE, text=True)
sort.stdin.write('b\\na\\n')
print('last')
if sys.stdout.isatty():
    sys.stdout.flush()
sort.communicate()
sys.stderr.write('boom\\n')
sys.exit(4)
'''


@pytest.fixture
def env(tmp_path):
    """The environment of the generated commands: a stand-in ``timeout`` first on PATH when the host has
    none; the work directories go to /tmp as on the machines."""
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    if not REAL_TIMEOUT:
        stand_in = bin_dir / 'timeout'
        stand_in.write_text('#!/bin/sh\nshift\nexec "$@"\n')
        stand_in.chmod(0o755)
    if not REAL_SCRIPT:
        stand_in = bin_dir / 'script'
        stand_in.write_text(SCRIPT_STAND_IN)
        stand_in.chmod(0o755)
    return dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}", LC_ALL='C')


def run_sh(command, env, cwd=None):
    proc = subprocess.run(['sh', '-c', command], capture_output=True, text=True, env=env, cwd=cwd, timeout=60)
    return proc.stdout, proc.returncode


def leftover_work_dirs(name):
    """The work directories left that hold the file *name* (another run of the tests may have its own at this moment)."""
    return list(Path('/tmp').glob(f'sre-check.*/{name}'))


class TestWriteFile:
    def test_round_trip(self, tmp_path, env):
        text = "a line with 'quotes' and \"doubles\" $HOME `x` @@@ \\ \t tab\nlast line without newline é"
        command = pc.write_file_cmd('in.1', text)
        assert '\n' not in command and '@@@' not in command
        run_sh(command, env, cwd=tmp_path)
        assert (tmp_path / 'in.1').read_text() == text

    def test_in_a_directory(self, tmp_path, env):
        run_sh(pc.write_file_cmd('df/web1.txt', 'a\n') + ' && ' + pc.write_file_cmd('df/db.txt', 'b\n'), env,
               cwd=tmp_path)
        assert (tmp_path / 'df' / 'web1.txt').read_text() == 'a\n' and (tmp_path / 'df' / 'db.txt').read_text() == 'b\n'

    @pytest.mark.parametrize('name', ['../x', 'a b', '', '/etc/passwd', 'x;rm', 'df/../x', 'df/.hidden', 'df/', 'a//b'])
    def test_bad_names(self, name):
        with pytest.raises(ValueError):
            pc.write_file_cmd(name, 'x')


class TestCheckCmd:
    FILES = {'in.1': 'b\na\nc\n', 'in.2': 'z\ny\n'}

    def cases(self):
        return [
            pc.ProgramCase('cat1', 'cat in.1', 'b\na\nc\n'),
            pc.ProgramCase('sorted', 'sort in.1', 'c\nb\na\n', ordered=False),
            pc.ProgramCase('wrong', 'cat in.2', 'y\nz\n'),
            pc.ProgramCase('status', "sh -c 'echo out; echo err >&2; exit 3'", 'out\n', status=3),
            pc.ProgramCase('stdin', 'cat', 'z\ny\n', stdin='in.2'),
            pc.ProgramCase('nonl', "printf 'no newline'", 'no newline\n'),
            pc.ProgramCase('missing', 'cat /nonexistent/program', 'x\n'),
        ]

    def test_runs(self, env):
        mine = f'mine.{uuid.uuid4().hex}'
        command = pc.check_cmd({**self.FILES, mine: 'x\n'}, [
            *self.cases(), pc.ProgramCase('mine', f"sh -c 'ls /tmp/sre-check.*/{mine} | wc -l | tr -d \" \"'", '1\n')])
        assert '\n' not in command and '@@@' not in command
        out, code = run_sh(command, env)
        assert code == 0
        runs = pc.parse_runs(out)
        assert runs.pop('mine').out.strip() == '1'  # the inputs were there during the runs
        assert set(runs) == {c.key for c in self.cases()}
        assert runs['status'].status == 3 and runs['status'].out == 'out' and runs['status'].err == 'err'
        assert runs['missing'].status != 0 and 'nonexistent' in runs['missing'].err
        assert runs['nonl'].out == 'no newline' and runs['nonl'].status == 0
        verdicts = {c.key: pc.case_ok(runs, c) for c in self.cases()}
        assert verdicts == {'cat1': True, 'sorted': True, 'wrong': False, 'status': True, 'stdin': True,
                            'nonl': True, 'missing': False}
        assert pc.cases_passed(runs, self.cases()) == 5
        assert leftover_work_dirs(mine) == []  # and never stay

    def test_deterministic(self):
        assert pc.check_cmd(self.FILES, self.cases()) == pc.check_cmd(dict(self.FILES), list(self.cases()))

    def test_output_limit(self, env):
        case = pc.ProgramCase('big', "sh -c 'yes | head -n 100000'", 'y\n')
        runs = pc.parse_runs(run_sh(pc.check_cmd({}, [case], output_limit=50), env)[0])
        assert runs['big'].out.count('y') == 25 and runs['big'].status == 0

    @pytest.mark.skipif(not REAL_TIMEOUT, reason='no timeout command on this host')
    def test_timeout(self, env):
        case = pc.ProgramCase('slow', 'sleep 10', 'x\n')
        runs = pc.parse_runs(run_sh(pc.check_cmd({}, [case], timeout=1), env)[0])
        assert runs['slow'].status == 124 and not pc.case_ok(runs, case)

    @pytest.mark.parametrize('cases', [
        [pc.ProgramCase('a b', 'true', 'x')],
        [pc.ProgramCase('a.err', 'true', 'x')],
        [pc.ProgramCase('a', 'true', 'x'), pc.ProgramCase('a', 'true', 'y')],
        [pc.ProgramCase('a', 'true', 'x', stdin='../etc/passwd')],
    ])
    def test_bad_cases(self, cases):
        with pytest.raises(ValueError):
            pc.check_cmd({}, cases)

    def test_exact_cases(self, env):
        """An exact case keeps its empty lines (a trailing one too) and its blanks; a missing newline at the very
        end is tolerated; the default comparison of the same output ignores them."""
        files = {'in.1': 'a\n\n\nb  \n\n'}
        cases = [
            pc.ProgramCase('same', 'cat in.1', 'a\n\n\nb  \n\n', exact=True),
            pc.ProgramCase('squeezed', "sed '/^$/d' in.1", 'a\n\n\nb  \n\n', exact=True),
            pc.ProgramCase('no_trailing', "sed '$d' in.1", 'a\n\n\nb  \n\n', exact=True),
            pc.ProgramCase('blanks', "sed 's/ *$//' in.1", 'a\n\n\nb  \n\n', exact=True),
            pc.ProgramCase('nonl', "printf 'a\\nb'", 'a\nb\n', exact=True),
            pc.ProgramCase('empty', 'true', '', exact=True),
            pc.ProgramCase('one_empty_line', 'echo', '\n', exact=True),
            pc.ProgramCase('lenient', "sed '/^$/d' in.1", 'a\n\n\nb  \n\n'),
        ]
        command = pc.check_cmd(files, cases)
        assert '\n' not in command and '@@@' not in command
        runs = pc.parse_runs(run_sh(command, env)[0])
        assert pc.exact_text(runs['same'].out) == 'a\n\n\nb  \n\n'
        assert pc.exact_text(runs['nonl'].out) == 'a\nb'
        assert pc.exact_text(runs['empty'].out) == '' and pc.exact_text(runs['one_empty_line'].out) == '\n'
        verdicts = {c.key: pc.case_ok(runs, c) for c in cases}
        assert verdicts == {'same': True, 'squeezed': False, 'no_trailing': False, 'blanks': False, 'nonl': True,
                            'empty': True, 'one_empty_line': True, 'lenient': True}
        assert not pc.case_ok({'same': pc.Run(out='a', err='', status=0)}, cases[0])  # the end mark is missing

    def test_terminal_cases(self, env, tmp_path):
        """A terminal case shows the lines in the order of a terminal, its error output apart, its status and its
        standard input kept; the same program into a file prints another order."""
        program = tmp_path / 'unordered.py'
        program.write_text(UNORDERED)
        command = f'{sys.executable} {program}'
        cases = [
            pc.ProgramCase('file', command, 'a\nb\nlast\n', status=4),
            pc.ProgramCase('terminal', command, 'a\nb\nlast\n', status=4, terminal=True),
            pc.ProgramCase('seen', command, 'last\na\nb\n', status=4, terminal=True),
            pc.ProgramCase('is_a_terminal', "sh -c 'test -t 1 && echo yes'", 'yes\n', terminal=True),
            pc.ProgramCase('stdin', 'cat', 'z\ny\n', stdin='in.2', terminal=True),
            pc.ProgramCase('no_stdin', 'cat', '', terminal=True),
            pc.ProgramCase('exact', 'cat in.1', 'a\n\nb  \n', exact=True, terminal=True),
            pc.ProgramCase('missing', '/nonexistent/program', 'x\n', terminal=True),
        ]
        text = pc.check_cmd({'in.1': 'a\n\nb  \n', 'in.2': 'z\ny\n'}, cases)
        assert '\n' not in text and '@@@' not in text
        runs = pc.parse_runs(run_sh(text, env)[0])
        assert {c.key: pc.case_ok(runs, c) for c in cases} == {
            'file': True, 'terminal': False, 'seen': True, 'is_a_terminal': True, 'stdin': True, 'no_stdin': True,
            'exact': True, 'missing': False}
        assert runs['seen'].status == 4 and runs['seen'].err == 'boom' and 'boom' not in runs['seen'].out
        assert runs['missing'].status == 127 and 'nonexistent' in runs['missing'].err

    def test_only_a_terminal_case_asks_for_one(self):
        assert 'script' not in pc.check_cmd(self.FILES, self.cases())
        assert pc.run_cmd(pc.ProgramCase('a', 'prog in.1', 'x')).startswith(
            f'ulimit -f {pc.FILE_SIZE_LIMIT}; timeout 5 prog in.1 < /dev/null > .a.out 2> .a.err; ')
        assert pc.run_cmd(pc.ProgramCase('a', 'prog in.1', 'x', terminal=True)).startswith(
            f"ulimit -f {pc.FILE_SIZE_LIMIT}; timeout 5 env SHELL=/bin/sh script -qec 'stty -opost; prog in.1 < /dev/null "
            f"2>> .a.err' /dev/null < /dev/null > .a.out 2> .a.err; ")

    @pytest.mark.skipif(not (REAL_TIMEOUT and REAL_SCRIPT), reason='no timeout command or no script of util-linux here')
    def test_timeout_on_a_terminal(self, env):
        case = pc.ProgramCase('slow', 'sleep 10', 'x\n', terminal=True)
        runs = pc.parse_runs(run_sh(pc.check_cmd({}, [case], timeout=1), env)[0])
        assert runs['slow'].status == 124 and not pc.case_ok(runs, case)

    def test_case_not_run(self):
        case = pc.ProgramCase('a', 'true', 'x\n')
        assert not pc.case_ok({}, case)
        assert not pc.case_ok({'a': pc.Run(out='x', err='', status=None)}, case)
        assert pc.case_ok({'a': pc.Run(out='x', err='', status=0)}, case)
        assert pc.case_ok({'a': pc.Run(out='x', err='', status=7)}, pc.ProgramCase('a', 'true', 'x', status=None))


class TestOddFilesAndSetup:
    NAMES = ['two words.log', ' leading blank', 'new\nline.txt', '-n', '*', "it's", 'a"b', '$HOME', 'dir with space/é.txt',
             'back\\slash', 'x;rm -rf y', 'tab\there', '.hidden']

    def test_round_trip(self, tmp_path, env):
        for i, name in enumerate(self.NAMES):
            command = pc.write_odd_file_cmd(name, f'text {i}\n')
            assert '\n' not in command and '@@@' not in command
            assert run_sh(command, env, cwd=tmp_path)[1] == 0
        found = {str(f.relative_to(tmp_path)): f.read_text() for f in tmp_path.rglob('*') if f.is_file()}
        found.pop('bin/timeout', None), found.pop('bin/script', None)
        assert found == {name: f'text {i}\n' for i, name in enumerate(self.NAMES)}

    @pytest.mark.parametrize('name', ['', '/etc/passwd', '../x', 'a/../b', 'a//b', 'a/', './a', 'a\n', 'a\n/b', 'a\0b'])
    def test_bad_names(self, name):
        with pytest.raises(ValueError):
            pc.write_odd_file_cmd(name, 'x')

    def test_in_a_check(self, env):
        """The odd files are there for the cases, after the plain ones, and the setup commands ran after both."""
        cases = [
            pc.ProgramCase('count', "sh -c 'set -- in/*; echo $#'", '3\n'),   # ls | wc -l would say 4
            pc.ProgramCase('odd', "sh -c 'cat \"in/two words\"'", 'odd\n'),
            pc.ProgramCase('stub', "sh -c 'PATH=\"$PWD/bin:$PATH\" probe a \"b c\"'", '[a]\n[b c]\n'),
            pc.ProgramCase('link', 'cat link', 'plain\n'),
        ]
        command = pc.check_cmd(
            {'in/plain': 'plain\n', 'bin/probe': '#!/bin/sh\nfor a in "$@"; do echo "[$a]"; done\n'}, cases,
            odd_files={'in/two words': 'odd\n', 'in/new\nline': 'x\n'},
            setup=['chmod +x bin/probe', 'ln -s in/plain link'])
        assert '\n' not in command and '@@@' not in command
        out, code = run_sh(command, env)
        runs = pc.parse_runs(out)
        assert code == 0 and pc.cases_passed(runs, cases) == len(cases), runs

    def test_a_setup_command_that_fails_runs_no_case(self, env):
        case = pc.ProgramCase('a', 'true', '')
        out, _ = run_sh(pc.check_cmd({}, [case], setup=['false']), env)
        assert pc.parse_runs(out) == {} and not pc.case_ok(pc.parse_runs(out), case)

    @pytest.mark.parametrize('command', ['', '  ', 'a\nb', 'echo @@@'])
    def test_bad_setup(self, command):
        with pytest.raises(ValueError):
            pc.check_cmd({}, [pc.ProgramCase('a', 'true', '')], setup=[command])

    def test_the_command_of_before_is_unchanged(self):
        """A check without odd files nor setup is the command the awk and sed labs have in their archives."""
        files, cases = {'in.1': 'a\n'}, [pc.ProgramCase('k', 'cat in.1', 'a\n')]
        expected = ('d=$(mktemp -d /tmp/sre-check.XXXXXX) && cd "$d" && printf %s YQo= | base64 -d > in.1 && { '
                    "echo '===SRE-CMD k'; ( ulimit -f 4096; timeout 5 cat in.1 < /dev/null > .k.out 2> .k.err; s=$?; "
                    'head -c 20000 .k.out; exit $s ) 2>&1; echo "===SRE-CMD-RC k $?"; '
                    "echo '===SRE-CMD k.err'; ( head -c 600 .k.err ) 2>&1; echo \"===SRE-CMD-RC k.err $?\"; }; "
                    'cd / && rm -rf "$d"')
        assert pc.check_cmd(files, cases) == expected
        assert pc.check_cmd(files, cases, odd_files={}, setup=()) == expected
        assert pc.check_cmd(files, cases, odd_files=None, setup=[]) == expected


class TestSteps:
    STEPS = [
        pc.Step('plain', 'echo one; echo two'),
        pc.Step('status 3', "sh -c 'echo out; echo diagnostics >&2; exit 3'"),
        pc.Step('usage', "sh -c 'echo usage: x FILE >&2; exit 2'", stderr=True),
        pc.Step('both', "sh -c 'echo to out; echo to err >&2'", stderr=True),
        pc.Step('no newline', "printf 'a\\nb'"),
        pc.Step("it's \"quoted\" $HOME", "echo 'single' \"double\""),
        pc.Step('nothing', 'true'),
        pc.Step('missing', '/nonexistent/program'),
    ]
    RESULTS = [
        pc.StepResult('one\ntwo\n'), pc.StepResult('out\n', 3), pc.StepResult('', 2, 'usage: x FILE\n'),
        pc.StepResult('to out\n', 0, 'to err'), pc.StepResult('a\nb'), pc.StepResult('single double\n'),
        pc.StepResult(), pc.StepResult('', 127),
    ]

    def expected(self):
        return pc.steps_expected(list(zip(self.STEPS, self.RESULTS)))

    def test_expected_text(self):
        assert self.expected().splitlines()[:9] == [
            '== plain', 'one', 'two', 'exit status 0', '== status 3', 'out', 'exit status 3', '== usage',
            'stderr: usage: x FILE']
        assert self.expected().endswith('== nothing\nexit status 0\n== missing\nexit status 127\n')

    def test_runs(self, env):
        command = pc.steps_cmd(self.STEPS)
        assert '\n' not in command and '@@@' not in command
        proc = subprocess.run(['sh', '-c', command], capture_output=True, text=True, env=env, timeout=60)
        assert proc.returncode == 0 and proc.stdout == self.expected()
        # what is not compared goes to the error output of the whole command
        assert 'diagnostics' in proc.stderr and 'nonexistent' in proc.stderr and 'usage' not in proc.stderr

    def test_as_a_case(self, env):
        """The steps as one case of a check, exact or not, and as the command of a self-check entry."""
        cases = [pc.ProgramCase('steps', pc.steps_cmd(self.STEPS), self.expected()),
                 pc.ProgramCase('exact', pc.steps_cmd(self.STEPS), self.expected(), exact=True),
                 pc.ProgramCase('other', pc.steps_cmd(self.STEPS), self.expected().replace('status 3', 'status 4'))]
        command = pc.check_cmd({}, cases)
        assert '\n' not in command and '@@@' not in command
        runs = pc.parse_runs(run_sh(command, env)[0])
        assert [pc.case_ok(runs, c) for c in cases] == [True, True, False]
        assert 'diagnostics' in runs['steps'].err

    def test_no_temporary_file_left(self, env, tmp_path):
        tmp = tmp_path / 'tmp'
        tmp.mkdir()
        subprocess.run(['sh', '-c', pc.steps_cmd(self.STEPS)], capture_output=True, env=dict(env, TMPDIR=str(tmp)),
                       timeout=60)
        assert list(tmp.iterdir()) == []

    @pytest.mark.parametrize('steps', [
        [], [pc.Step('a', 'true'), pc.Step('a', 'false')], [pc.Step('a\nb', 'true')], [pc.Step('a', 'true\nfalse')],
        [pc.Step(' ', 'true')]])
    def test_bad_steps(self, steps):
        with pytest.raises(ValueError):
            pc.steps_cmd(steps)

    def test_in_a_check_script(self, tmp_path, env):
        root = tmp_path / 'm'
        (root / 'expected').mkdir(parents=True)
        program = root / 'tool'
        program.write_text('#!/bin/sh\n[ $# -eq 1 ] || { echo "usage: tool NAME" >&2; exit 2; }\necho "hello $1"\n')
        program.chmod(0o755)
        steps = [pc.Step('tool world', f'{program} world'), pc.Step('tool', f'{program}', stderr=True)]
        (root / 'expected' / 'tool.out').write_text(pc.steps_expected([
            (steps[0], pc.StepResult('hello world\n')), (steps[1], pc.StepResult('', 2, 'usage: tool NAME\n'))]))
        script = root / 'check'
        script.write_text(pc.check_script([pc.CheckEntry('tool', str(program), pc.steps_cmd(steps),
                                                         f'{root}/expected/tool.out')], command_name='check'))
        script.chmod(0o755)
        proc = subprocess.run([str(script)], capture_output=True, text=True, env=env, timeout=60)
        assert (proc.stdout, proc.returncode) == ('tool: OK\n', 0)
        program.write_text('#!/bin/sh\necho "hello $1"\n')
        proc = subprocess.run([str(script)], capture_output=True, text=True, env=env, timeout=60)
        assert proc.returncode == 1 and '-stderr: usage: tool NAME' in proc.stdout and '-exit status 2' in proc.stdout


class TestSameOutput:
    def test_blanks_and_empty_lines(self):
        assert pc.same_output('a  \n\nb\t\n\n\n', 'a\nb\n')
        assert not pc.same_output(' a\nb', 'a\nb')  # leading blanks count (alignment)
        assert not pc.same_output('a b', 'a  b')

    def test_order(self):
        assert not pc.same_output('b\na', 'a\nb')
        assert pc.same_output('b\na', 'a\nb', ordered=False)
        assert not pc.same_output('a\na', 'a', ordered=False)  # a line twice is not the same output

    def test_empty(self):
        assert pc.same_output('', '\n') and pc.same_output(None, '')
        assert not pc.same_output(None, 'x')

    def test_exact(self):
        assert pc.same_output('a\n\nb \n', 'a\n\nb \n', exact=True)
        assert pc.same_output('a\n\nb ', 'a\n\nb \n', exact=True)  # no newline at the very end
        assert not pc.same_output('a\nb \n', 'a\n\nb \n', exact=True)
        assert not pc.same_output('a\n\nb\n', 'a\n\nb \n', exact=True)
        assert not pc.same_output('a\n\nb \n\n', 'a\n\nb \n', exact=True)  # one empty line more
        assert not pc.same_output('a\n', 'a\n\n', exact=True)  # one less: not a missing final newline
        assert not pc.same_output(None, '', exact=True) and pc.same_output('', '', exact=True)


class TestCheckScript:
    @pytest.fixture
    def machine(self, tmp_path):
        """A machine in a directory: data, expected outputs and three 'programs' (shell scripts run as
        sh PROGRAM FILE)."""
        root = tmp_path / 'm'
        (root / 'expected').mkdir(parents=True)
        (root / 'data.txt').write_text('b\na\n')
        (root / 'expected' / 'first.out').write_text('b\n')
        (root / 'expected' / 'sorted.out').write_text('a\nb\n')
        (root / 'expected' / 'failing.out').write_text('x\n')
        (root / 'first.sh').write_text('head -n 1 "$1"\n')
        (root / 'sorted.sh').write_text('cat "$1"   \n')
        (root / 'failing.sh').write_text('echo x; echo boom >&2; exit 4\n')
        entries = [
            pc.CheckEntry('first', f'{root}/first.sh', f'sh {root}/first.sh {root}/data.txt',
                          f'{root}/expected/first.out'),
            pc.CheckEntry('sorted', f'{root}/sorted.sh', f'sh {root}/sorted.sh {root}/data.txt',
                          f'{root}/expected/sorted.out', ordered=False),
            pc.CheckEntry('failing', f'{root}/failing.sh', f'sh {root}/failing.sh {root}/data.txt',
                          f'{root}/expected/failing.out'),
            pc.CheckEntry('absent', f'{root}/absent.sh', f'sh {root}/absent.sh {root}/data.txt',
                          f'{root}/expected/first.out'),
        ]
        script = root / 'check'
        script.write_text(pc.check_script(entries, command_name='check', expected_dir=f'{root}/expected'))
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        return root, script

    def run(self, script, *names, env):
        proc = subprocess.run([str(script), *names], capture_output=True, text=True, env=env, timeout=60)
        return proc.stdout, proc.returncode

    def test_every_program(self, machine, env):
        root, script = machine
        out, code = self.run(script, env=env)
        assert code == 1
        lines = out.splitlines()
        assert 'first: OK' in lines and 'sorted: OK' in lines
        assert 'failing: exit status 4 (expected 0)' in lines and 'boom' in lines
        assert f'absent: missing (write {root}/absent.sh)' in lines

    def test_some_programs(self, machine, env):
        root, script = machine
        assert self.run(script, 'first', 'sorted', env=env) == ('first: OK\nsorted: OK\n', 0)

    def test_different(self, machine, env):
        root, script = machine
        (root / 'first.sh').write_text('tail -n 1 "$1"\n')
        out, code = self.run(script, 'first', env=env)
        assert code == 1
        assert out.splitlines() == ['first: DIFFERENT (- expected, + yours)', '@@ -1 +1 @@', '-b', '+a']

    def test_unknown_name(self, machine, env):
        root, script = machine
        out, code = self.run(script, 'nothing', env=env)
        assert code == 1 and 'nothing: no such program here (programs: first sorted failing absent)' in out

    def test_exact_entries(self, tmp_path, env):
        root = tmp_path / 'm'
        (root / 'expected').mkdir(parents=True)
        (root / 'data.txt').write_text('a\n\n\nb\n')
        (root / 'expected' / 'squeeze.out').write_text('a\n\nb\n')
        (root / 'squeeze.sh').write_text("cat -s \"$1\"\n")
        entries = [pc.CheckEntry('squeeze', f'{root}/squeeze.sh', f'sh {root}/squeeze.sh {root}/data.txt',
                                 f'{root}/expected/squeeze.out', exact=True)]
        text = pc.check_script(entries, command_name='sed-check', expected_dir=f'{root}/expected')
        assert 'compared as they are' in text and 'are ignored' not in text
        script = root / 'check'
        script.write_text(text)
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        assert self.run(script, env=env) == ('squeeze: OK\n', 0)
        (root / 'squeeze.sh').write_text("grep . \"$1\"\n")  # the empty line lost: different
        out, code = self.run(script, env=env)
        assert code == 1 and out.splitlines()[:4] == ['squeeze: DIFFERENT (- expected, + yours)',
                                                      '@@ -1,3 +1,2 @@', ' a', '-']
        mixed = pc.check_script(entries + [pc.CheckEntry('other', '/x', 'true', '/e')])
        assert 'are ignored' in mixed and 'Compared as they are (empty lines and blanks count): squeeze.' in mixed

    def test_terminal_entries(self, tmp_path, env):
        root = tmp_path / 'm'
        (root / 'expected').mkdir(parents=True)
        (root / 'expected' / 'report.out').write_text('a\nb\nlast\n')
        (root / 'report.py').write_text(UNORDERED)
        def entry(**options):
            return pc.CheckEntry('report', f'{root}/report.py', f'{sys.executable} {root}/report.py',
                                 f'{root}/expected/report.out', status=4, **options)
        script = root / 'check'
        script.write_text(pc.check_script([entry()], command_name='check'))
        script.chmod(0o755)
        assert 'script -qec' not in script.read_text() and self.run(script, env=env) == ('report: OK\n', 0)
        script.write_text(pc.check_script([entry(terminal=True)], command_name='check'))
        out, code = self.run(script, env=env)
        assert code == 1 and out.splitlines()[0] == 'report: DIFFERENT (- expected, + yours)'
        assert {'+last', '-last', 'boom'} <= set(out.splitlines())
        (root / 'report.py').write_text(UNORDERED.replace("print('last')\n", '').replace(
            'sort.communicate()\n', "sort.communicate()\nprint('last')\n"))      # what close() does
        assert self.run(script, env=env) == ('report: OK\n', 0)

    def test_a_terminal_entry_of_several_runs(self, tmp_path, env):
        """A command with quoted words is given whole to the shell of the terminal: several runs on one terminal,
        the error output apart, the status of the last one."""
        root = tmp_path / 'm'
        (root / 'expected').mkdir(parents=True)
        (root / 'expected' / 'runs.out').write_text('yes $HOME "a b"\nyes it\'s\n')
        (root / 'runs.sh').write_text('test -t 1 && printf \'yes %s\\n\' "$1"; echo "to stderr" >&2\n')
        command = f"sh -c 'sh {root}/runs.sh \\$HOME\\ \\\"a\\ b\\\"; sh {root}/runs.sh \"it'\\''s\"; exit 3'"
        entry = pc.CheckEntry('runs', f'{root}/runs.sh', command, f'{root}/expected/runs.out', status=3, terminal=True)
        text = pc.check_script([entry], command_name='check')
        assert f'on_terminal {shlex.quote(command)}\n' in text
        script = root / 'check'
        script.write_text(text)
        script.chmod(0o755)
        assert self.run(script, env=env) == ('runs: OK\n', 0)
        (root / 'expected' / 'runs.out').write_text('yes\n')
        out, code = self.run(script, env=env)
        assert code == 1 and out.splitlines()[0] == 'runs: DIFFERENT (- expected, + yours)'
        assert out.splitlines().count('to stderr') == 2 and '+yes it\'s' in out.splitlines()

    def test_the_command_of_a_terminal_entry(self):
        plain = pc.check_script([pc.CheckEntry('a', '/x', 'prog /etc/passwd', '/e', terminal=True)])
        assert '/e no 0 on_terminal prog /etc/passwd\n' in plain                 # plain words: written as they are
        for bad in ('', '  ', "sh -c 'a\nb'"):
            with pytest.raises(ValueError):
                pc.check_script([pc.CheckEntry('a', '/x', bad, '/e', terminal=True)])

    def test_bad_names(self):
        with pytest.raises(ValueError):
            pc.check_script([pc.CheckEntry('a b', '/x', 'true', '/e')])
        with pytest.raises(ValueError):
            pc.check_script([pc.CheckEntry('a', '/x', 'true', '/e'), pc.CheckEntry('a', '/y', 'true', '/e')])
