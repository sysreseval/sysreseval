"""lib/program_check.py: a student's program run on inputs the grader writes, its output compared with a
reference, and the self-check command of the students.  The generated shell is run for real with ``sh`` in a
temporary directory, with small stand-in programs (``cat``, ``sort``, ``sh -c``); ``timeout`` is a stand-in
that runs its command when the host has none (the test of a real timeout is then skipped), and ``script`` one that
gives a pseudo-terminal when the host's is not the one of util-linux (macOS)."""
import os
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
        assert 'script' not in script.read_text() and self.run(script, env=env) == ('report: OK\n', 0)
        script.write_text(pc.check_script([entry(terminal=True)], command_name='check'))
        out, code = self.run(script, env=env)
        assert code == 1 and out.splitlines()[0] == 'report: DIFFERENT (- expected, + yours)'
        assert {'+last', '-last', 'boom'} <= set(out.splitlines())
        (root / 'report.py').write_text(UNORDERED.replace("print('last')\n", '').replace(
            'sort.communicate()\n', "sort.communicate()\nprint('last')\n"))      # what close() does
        assert self.run(script, env=env) == ('report: OK\n', 0)
        with pytest.raises(ValueError):
            pc.check_script([pc.CheckEntry('a', '/x', "sh -c 'x'", '/e', terminal=True)])

    def test_bad_names(self):
        with pytest.raises(ValueError):
            pc.check_script([pc.CheckEntry('a b', '/x', 'true', '/e')])
        with pytest.raises(ValueError):
            pc.check_script([pc.CheckEntry('a', '/x', 'true', '/e'), pc.CheckEntry('a', '/y', 'true', '/e')])
