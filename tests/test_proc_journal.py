"""lib/proc_journal.py: the journal program (its tty names, its records on a fake /proc tree), the command log
(the hook and the session prelude run by a real interactive bash in a pseudo-terminal), the parsers of the two
files, the timeline and the families of commands the processes and terminals lab recognises."""
import json
import os
import pty
import select
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import proc_journal as pj  # noqa: E402

BASH = shutil.which('bash')


@pytest.fixture(scope='module')
def program():
    """The journal program as a module (its source compiled, its functions callable)."""
    namespace = {'__name__': 'sre_proc_journal'}
    exec(compile(pj.JOURNAL_SCRIPT, 'sre-proc-journal', 'exec'), namespace)
    return namespace


# ---------------------------------------------------------------------------
# the journal program
# ---------------------------------------------------------------------------


class TestTtyName:
    @pytest.mark.parametrize('nr, name', [
        (0, None),
        ((136 << 8) | 0, 'pts/0'),
        ((136 << 8) | 5, 'pts/5'),
        ((137 << 8) | 3, 'pts/259'),
        ((136 << 8) | (300 & 0xff) | ((300 & ~0xff) << 12), 'pts/300'),
        ((4 << 8) | 1, 'tty1'),
        ((4 << 8) | 64, 'ttyS0'),
        ((5 << 8) | 1, '5:1'),
    ])
    def test_names(self, program, nr, name):
        assert program['tty_name'](nr) == name


def _stat_line(pid, comm, state, ppid, pgid, sid, tty_nr, tpgid, start_ticks):
    """A /proc/PID/stat line: fields 1-8, then up to field 22 (starttime) and a few more."""
    middle = ['0'] * 13              # fields 9-21
    return (f"{pid} ({comm}) {state} {ppid} {pgid} {sid} {tty_nr} {tpgid} " + ' '.join(middle)
            + f" {start_ticks} 0 0 0\n")


class FakeProc:
    """A /proc tree of a few processes owned by the user of the tests."""

    def __init__(self, root: Path):
        self.root = root
        root.mkdir()
        (root / 'stat').write_text('cpu 1 2 3\nbtime 1700000000\nprocesses 9\n')

    def add(self, pid, comm, argv, state='S', ppid=1, pgid=None, sid=1, tty_nr=0, tpgid=-1, start_ticks=1000):
        d = self.root / str(pid)
        d.mkdir(exist_ok=True)
        (d / 'stat').write_text(_stat_line(pid, comm, state, ppid, pgid or pid, sid, tty_nr, tpgid, start_ticks))
        (d / 'cmdline').write_bytes(b''.join(a.encode() + b'\0' for a in argv))

    def remove(self, pid):
        shutil.rmtree(self.root / str(pid))


def _events(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


class TestRecord:
    PTS1 = (136 << 8) | 1

    def test_a_process_is_written_once_seen_twice_then_its_changes_and_its_end(self, program, tmp_path):
        proc = FakeProc(tmp_path / 'proc')
        proc.add(200, 'bash', ['-bash'], ppid=100, pgid=200, sid=200, tty_nr=self.PTS1, tpgid=200, start_ticks=500)
        proc.add(300, 'xclock', ['xclock'], ppid=200, pgid=300, sid=200, tty_nr=self.PTS1, tpgid=200,
                 start_ticks=900)
        out = tmp_path / 'journal.jsonl'
        steps = iter([
            lambda: proc.add(301, 'sleep', ['sleep', '0.1'], ppid=200),       # seen once: never written
            lambda: (proc.remove(301), proc.add(300, 'xclock', ['xclock'], state='T', ppid=200, pgid=300,
                                                sid=200, tty_nr=self.PTS1, tpgid=200, start_ticks=900)),
            lambda: proc.add(300, 'xclock', ['xclock'], ppid=1, pgid=300, sid=200, tty_nr=0, tpgid=-1,
                             start_ticks=900),
            lambda: proc.remove(300),
            lambda: None,
        ])
        clock = iter(range(1000, 2000))
        program['record'](str(os.getuid()), str(out), 0.2, proc=str(proc.root), scans=6,
                          clock=lambda: next(clock), sleep=lambda s: next(steps)())
        events = _events(out)
        assert events[0]['ev'] == 'start'
        kinds = [(e['ev'], e.get('pid')) for e in events[1:]]
        assert kinds == [('new', 200), ('new', 300), ('chg', 300), ('chg', 300), ('end', 300)]
        bash, xclock = events[1], events[2]
        tck = os.sysconf('SC_CLK_TCK')
        assert bash['start'] == round(1700000000 + 500 / tck, 2)
        assert (bash['tty'], bash['fg'], bash['argv']) == ('pts/1', True, ['-bash'])
        assert (xclock['ppid'], xclock['pgid'], xclock['fg'], xclock['stopped']) == (200, 300, False, False)
        assert events[3]['stopped'] is True and 'ppid' not in events[3]
        assert (events[4]['ppid'], events[4]['tty'], events[4]['stopped']) == (1, None, False)
        assert all(e['pid'] != 301 for e in events[1:])

    def test_a_zombie_counts_as_gone(self, program, tmp_path):
        proc = FakeProc(tmp_path / 'proc')
        proc.add(400, 'xcalc', ['xcalc'])
        out = tmp_path / 'journal.jsonl'
        steps = iter([lambda: None, lambda: proc.add(400, 'xcalc', [], state='Z'), lambda: None])
        program['record'](str(os.getuid()), str(out), 0.2, proc=str(proc.root), scans=4,
                          clock=time.time, sleep=lambda s: next(steps)())
        assert [e['ev'] for e in _events(out)] == ['start', 'new', 'end']

    def test_one_journal_per_file(self, program, tmp_path):
        import fcntl
        proc = FakeProc(tmp_path / 'proc')
        out = tmp_path / 'journal.jsonl'
        with open(str(out) + '.lock', 'w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            assert program['record'](str(os.getuid()), str(out), 0.2, proc=str(proc.root), scans=1) == 0
        assert not out.exists()

    def test_the_main_of_the_program(self, program, capsys):
        assert program['main'](['what']) == 2
        assert 'record USER FILE' in capsys.readouterr().err


# ---------------------------------------------------------------------------
# the command log, run by bash
# ---------------------------------------------------------------------------


def _interactive_bash(rcfile, lines, env, timeout=20):
    """Run an interactive bash on *rcfile* in a pseudo-terminal, type *lines*, return its output."""
    try:
        master, slave = pty.openpty()
    except OSError as e:    # a sandbox without pseudo-terminals
        pytest.skip(f'no pseudo-terminal: {e}')
    child = subprocess.Popen([BASH, '--rcfile', str(rcfile), '-i'], stdin=slave, stdout=slave, stderr=slave,
                             env=env, start_new_session=True, close_fds=True)
    os.close(slave)
    output, end = b'', time.time() + timeout
    os.write(master, ''.join(line + '\n' for line in lines).encode())
    while time.time() < end:
        ready, _, _ = select.select([master], [], [], 0.2)
        if ready:
            try:
                data = os.read(master, 4096)
            except OSError:
                break
            if not data:
                break
            output += data
        elif child.poll() is not None:
            break
    child.kill() if child.poll() is None else None
    child.wait()
    os.close(master)
    return output.decode(errors='replace')


def _bash_env(home):
    return {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(home), 'TERM': 'dumb', 'PS1': '$ '}


@pytest.mark.skipif(BASH is None, reason='no bash')
class TestShellHook:
    def test_each_command_typed_is_logged_with_its_shell_terminal_and_status(self, tmp_path):
        log = tmp_path / 'commands.log'
        log.touch()
        rc = tmp_path / 'rc'
        rc.write_text(pj.shell_hook(str(log), min_uid=0))
        _interactive_bash(rc, ['true', 'false', ' echo spaced', 'true', '', 'exit'], _bash_env(tmp_path))
        commands = pj.parse_commands(log.read_text())
        assert [(c.text, c.status) for c in commands] == [
            ('true', 0), ('false', 1), (' echo spaced', 0), ('true', 0)]
        assert len({c.shell for c in commands}) == 1 and commands[0].shell > 1
        assert commands[0].tty and commands[0].tty.startswith(('pts/', 'ttys'))
        epoch = subprocess.run([BASH, '-c', 'echo ${EPOCHREALTIME:-none}'], capture_output=True, text=True).stdout
        if epoch.strip() != 'none':          # bash 5: the time of each prompt
            assert all(abs(c.t - time.time()) < 60 for c in commands)

    def test_not_installed_for_a_uid_below_the_minimum_nor_without_the_right_to_write(self, tmp_path):
        log = tmp_path / 'commands.log'
        log.touch()
        rc = tmp_path / 'rc'
        rc.write_text(pj.shell_hook(str(log), min_uid=os.getuid() + 1))
        _interactive_bash(rc, ['true', 'exit'], _bash_env(tmp_path))
        missing = tmp_path / 'missing.log'
        rc.write_text(pj.shell_hook(str(missing), min_uid=0))
        _interactive_bash(rc, ['true', 'exit'], _bash_env(tmp_path))
        assert log.read_text() == '' and not missing.exists()

    def test_a_scripted_session_types_its_commands_through_the_hook(self, tmp_path):
        log = tmp_path / 'commands.log'
        log.touch()
        hook = tmp_path / 'hook.bash'
        hook.write_text(pj.shell_hook(str(log), min_uid=0))
        (tmp_path / '.bashrc').write_text(f'. {hook}\n')
        session = tmp_path / 'session'
        session.mkdir()
        script = """
__sre_type 'echo one'
__sre_type 'false'
__sre_type $'echo a\tb'
__sre_wait 5 '[ -e "$__sre_dir/go" ]' || __sre_mark late
__sre_mark go
__sre_await go 5 && __sre_mark seen
__sre_wait 1 false || __sre_mark timeout
__sre_mark done
"""
        rc = tmp_path / 'init.rc'
        rc.write_text(pj.SESSION_PRELUDE.format(dir=str(session)) + script)
        _interactive_bash(rc, ['true', 'exit'], _bash_env(tmp_path))
        assert [(c.text, c.status) for c in pj.parse_commands(log.read_text())] == [
            ('echo one', 0), ('false', 1), ('echo a b', 0), ('true', 0)]
        assert sorted(p.name for p in session.iterdir()) == ['done', 'go', 'late', 'seen', 'timeout']

    def test_the_session_scripts_are_valid_bash(self, tmp_path):
        rc = tmp_path / 'init.rc'
        rc.write_text(pj.SESSION_PRELUDE.format(dir='/x') + pj.shell_hook())
        assert subprocess.run([BASH, '-n', str(rc)], capture_output=True).returncode == 0


# ---------------------------------------------------------------------------
# what install and the sessions register
# ---------------------------------------------------------------------------


class Recorder:
    def __init__(self):
        self.files, self.cmds = [], []

    def file(self, machine, filename, content, permissions=0o644, owner='root:root', mtime=None, step=1):
        self.files.append((step, machine, filename, permissions))

    def cmd(self, machine, command, step=1, **kwargs):
        self.cmds.append((step, machine, command))


class TestInstallAndSessions:
    def test_install(self):
        ns = Recorder()
        pj.install(ns, 'pc', 'etudiant')
        assert ns.files == [(1, 'pc', pj.JOURNAL_PROGRAM, 0o755), (1, 'pc', pj.HOOK_FILE, 0o644)]
        (s1, _, prepare), (s2, _, start) = ns.cmds
        assert (s1, s2) == (1, 2)
        assert 'chown etudiant: /var/lib/sre-proc/commands.log' in prepare and '/etc/bash.bashrc' in prepare
        assert start.startswith('setsid -f python3 /usr/local/sbin/sre-proc-journal record etudiant ')
        assert start.endswith('</dev/null >/dev/null 2>&1')

    def test_session_files_and_commands(self):
        files = pj.session_files('final', {'init': 'echo init\n', 'A': 'echo A\n'})
        assert sorted(files) == [f'{pj.SOLVE_DIR}/final/A.rc', f'{pj.SOLVE_DIR}/final/init.rc']
        init = files[f'{pj.SOLVE_DIR}/final/init.rc']
        assert init.startswith(pj.SESSION_PRELUDE.format(dir=f'{pj.SOLVE_DIR}/final')) and init.endswith('echo init\n')
        assert pj.session_prepare_cmd('final', 'etudiant') == (f'rm -rf {pj.SOLVE_DIR}/final && install -d -m 755 '
                                                               f'-o etudiant {pj.SOLVE_DIR}/final')
        cmd = pj.session_cmd('final', 'etudiant', timeout=10)
        assert f'session {pj.SOLVE_DIR}/final/init.rc {pj.SOLVE_DIR}/final.log etudiant' in cmd
        assert '$i -lt 20' in cmd and cmd.endswith('exit $ok')
        with pytest.raises(ValueError):
            pj.session_dir('../x')

    def test_the_wait_of_a_session_command(self, tmp_path, monkeypatch):
        """The waiting part of session_cmd run by sh: status 0 with done alone, 1 with failed or nothing."""
        monkeypatch.setattr(pj, 'SOLVE_DIR', str(tmp_path))
        for markers, expected in (({'done'}, 0), ({'done', 'failed'}, 1), (set(), 1)):
            d = tmp_path / 's'
            shutil.rmtree(d, ignore_errors=True)
            d.mkdir()
            for m in markers:
                (d / m).touch()
            (d / 'x.rc').touch()
            wait = pj.session_cmd('s', 'etudiant', timeout=1).split('; i=0;', 1)[1]
            assert subprocess.run(['sh', '-c', 'i=0;' + wait]).returncode == expected
            assert not (d / 'x.rc').exists()


# ---------------------------------------------------------------------------
# parsers
# ---------------------------------------------------------------------------


def _new(pid, start, ppid, tty, argv, fg=False, t=None, **extra):
    return json.dumps(dict({'ev': 'new', 't': t if t is not None else start + 0.4, 'pid': pid, 'start': start,
                            'ppid': ppid, 'pgid': pid, 'sid': 1, 'tty': tty, 'fg': fg, 'stopped': False,
                            'comm': argv[0].lstrip('-')[:15], 'argv': argv}, **extra))


class TestParsers:
    def test_parse_journal(self):
        text = '\n'.join([
            '{"ev":"start","t":1,"pid":9,"uid":1000}',
            _new(10, 100.0, 1, 'pts/1', ['-bash'], fg=True),
            _new(11, 101.0, 10, 'pts/1', ['xclock']),
            'not json',
            '{"ev":"chg","t":105,"pid":11,"start":101.0,"ppid":1,"tty":null,"fg":false}',
            '{"ev":"chg","t":106,"pid":99,"start":1.0,"ppid":1}',
            '{"ev":"end","t":110,"pid":11,"start":101.0}',
        ])
        bash, xclock = pj.parse_journal(text)
        assert (bash.program, bash.fg, bash.end) == ('bash', True, None)
        assert (xclock.program, xclock.seen, xclock.end) == ('xclock', 101.4, 110.0)
        assert xclock.ppid_at(104) == 10 and xclock.ppid_at(105) == 1
        assert xclock.tty_at(104) == 'pts/1' and xclock.tty_at(106) is None
        assert xclock.alive_at(109) and not xclock.alive_at(110) and not xclock.alive_at(100)

    def test_parse_commands(self):
        text = ('1700000000.5\t10\t9\t/dev/pts/1\t0\tps | wc -l\n'
                '1700000001,25\t10\t9\tnot a tty\t130\tsleep 9\n'
                'short\tline\n'
                '1700000002.0\tx\t9\tpts/1\t0\tbad pid\n'
                '1700000003.0\t11\t10\tpts/2\t0\techo a\tb\n')
        cmds = pj.parse_commands(text)
        assert [(c.t, c.shell, c.tty, c.status, c.text) for c in cmds] == [
            (1700000000.5, 10, 'pts/1', 0, 'ps | wc -l'), (1700000001.25, 10, None, 130, 'sleep 9'),
            (1700000003.0, 11, 'pts/2', 0, 'echo a\tb')]

    def test_option(self):
        p = pj.parse_journal(_new(5, 1.0, 1, None, ['xterm', '-name', 'A', '-e', 'bash', '-name', 'Z']))[0]
        assert p.option('-name') == 'A' and p.option('-T') is None


class TestTimeline:
    """A starting terminal pts/1, an xterm A whose shell holds pts/2, then an xterm B whose shell takes pts/2
    once A is gone."""

    @pytest.fixture()
    def tl(self):
        journal = '\n'.join([
            _new(10, 100.0, 1, 'pts/1', ['-bash'], fg=True),
            _new(20, 110.0, 10, 'pts/1', ['xterm', '-name', 'A']),
            _new(21, 110.2, 20, 'pts/2', ['bash'], fg=True),
            _new(22, 120.0, 21, 'pts/2', ['xclock']),
            '{"ev":"end","t":130.1,"pid":21,"start":110.2}',
            '{"ev":"end","t":130.1,"pid":20,"start":110.0}',
            '{"ev":"chg","t":130.1,"pid":22,"start":120.0,"ppid":1,"tty":null,"fg":false}',
            _new(30, 140.0, 10, 'pts/1', ['xterm', '-T', 'B']),
            _new(31, 140.2, 30, 'pts/2', ['bash'], fg=True),
        ])
        commands = ('125.0\t21\t20\t/dev/pts/2\t0\tps\n'
                    '130.0\t10\t1\t/dev/pts/1\t0\tkill -9 21\n'
                    '145.0\t31\t30\t/dev/pts/2\t0\tjobs\n')
        # what journal_cmd() prints (sysadmin.marked_cmd: a marker line before each output, its status after)
        text = (f"===SRE-CMD journal\n{journal}\n===SRE-CMD-RC journal 0\n"
                f"===SRE-CMD commands\n{commands}===SRE-CMD-RC commands 0\n")
        return pj.Timeline.from_output(text)

    def test_terminals(self, tl):
        a, = tl.xterms('A')
        b, = tl.xterms('B')
        assert [x.pid for x in tl.xterms()] == [20, 30]
        assert tl.owner_of_tty('pts/2', 125) is a and tl.owner_of_tty('pts/2', 145) is b
        assert tl.terminal_at('pts/1', 125) == pj.STARTING and tl.terminal_at(None, 125) is None
        assert tl.terminal_of(a) == pj.STARTING
        xclock, = tl.named('xclock')
        assert tl.terminal_of(xclock) is a and tl.started_by_shell_of(xclock, a)
        assert not tl.started_by_shell_of(xclock, b)
        assert [c.text for c in tl.commands_in([a])] == ['ps']
        assert [c.text for c in tl.commands_in([b])] == ['jobs']
        assert [c.text for c in tl.commands_in([pj.STARTING])] == ['kill -9 21']
        assert pj.same_terminal(a, a) and not pj.same_terminal(a, b) and pj.same_terminal(pj.STARTING, 'starting')

    def test_deaths_and_parents(self, tl):
        shell_a, = tl.shells_of(tl.xterms('A')[0])
        xclock, = tl.named('xclock')
        kill = tl.commands_in([pj.STARTING])[0]
        assert tl.died_near(shell_a, kill.t) and not tl.died_near(shell_a, kill.t + 10)
        assert tl.parent(xclock) is shell_a and xclock.ppid_at(131) == 1 and xclock.tty_at(131) is None
        assert tl.proc_at(21, 125) is shell_a and tl.proc_at(21, 135) is None

    def test_a_terminal_taken_again_at_once_belongs_to_the_new_shell(self):
        """test's shell gives pts/2 back and A's shell takes it 0.3 s later, its end seen one scan late (measured
        on s01, the scripted final session): the processes and commands of A are A's, not test's."""
        journal = '\n'.join([
            _new(10, 100.0, 1, 'pts/1', ['-bash'], fg=True),
            _new(20, 101.0, 10, 'pts/1', ['xterm', '-name', 'test']),
            _new(21, 101.2, 20, 'pts/2', ['bash'], fg=True),
            '{"ev":"end","t":104.9,"pid":21,"start":101.2}',
            '{"ev":"end","t":104.9,"pid":20,"start":101.0}',
            _new(30, 104.7, 10, 'pts/1', ['xterm', '-name', 'A']),
            _new(31, 104.8, 30, 'pts/2', ['bash'], fg=True),
            _new(32, 104.8, 31, 'pts/2', ['xclock']),
        ])
        tl = pj.Timeline(pj.parse_journal(journal), pj.parse_commands('104.85\t31\t30\tpts/2\t0\txclock &\n'))
        a, = tl.xterms('A')
        xclock, = tl.named('xclock')
        assert tl.terminal_of(xclock) is a and tl.started_by_shell_of(xclock, a)
        assert tl.command_terminal(tl.commands[0]) is a
        assert tl.owner_of_tty('pts/2', 103.0) is tl.xterms('test')[0]

    def test_an_empty_output(self):
        tl = pj.Timeline.from_output('')
        assert (tl.procs, tl.commands) == ([], [])


class TestCommandFamilies:
    @pytest.mark.parametrize('text, expected', [
        ('pstree -p $$', True), ('pstree', True), ('ps fx', True), ('ps -ejH', True), ('ps -ef --forest', True),
        ('ps axjf', True), ('ps -ef', False), ('ps -f', False), ('echo pstree', False),
    ])
    def test_is_tree(self, text, expected):
        assert pj.is_tree(text) is expected

    @pytest.mark.parametrize('text, expected', [
        ('kill 12', True), ('kill -9 $(pgrep xclock)', True), ('pkill -f "xterm -name test"', True),
        ('killall xterm xclock xcalc', True), ('xkill', True), ('/bin/kill -TERM 3', True),
        ('echo kill', False), ('pgrep kill', False),
    ])
    def test_is_kill(self, text, expected):
        assert pj.is_kill(text) is expected

    @pytest.mark.parametrize('text, name, expected', [
        ('pgrep xclock', 'xclock', True), ("pgrep -l 'xclock|xcalc'", 'xcalc', True), ('pgrep -u etudiant xc', 'xcalc', True),
        ('pgrep -u xclock bash', 'xclock', False), ('pidof xcalc', 'xcalc', True), ('ps -C xclock,xcalc', 'xcalc', True),
        ('ps -Cxclock', 'xclock', True), ('ps -C xclock', 'xcalc', False), ('ps aux | grep xclock', 'xclock', True),
        ('ps -ef', 'xcalc', True), ('ps -u etudiant', 'xcalc', True), ('ps', 'xcalc', False),
        ('grep xclock notes', 'xclock', False),
    ])
    def test_finds(self, text, name, expected):
        assert pj.finds(text, name) is expected

    @pytest.mark.parametrize('text, expected', [
        ('ps -o pid,tty,cmd -C xclock,xcalc', True), ('ps -o pid,cmd -C xclock,xcalc', False),
        ('ps -C xclock', False), ('ps -p 12,13', True), ('ps -ef', True), ('ps -o tty= -p 1234', True),
        ('ps axo pid,tt,comm', True), ('ps', False), ('ps -o pid= -e', False),
    ])
    def test_shows_tty(self, text, expected):
        assert pj.shows_tty(text, 'xclock', 'xcalc') is expected

    @pytest.mark.parametrize('text, expected', [
        ('ps -u etudiant | wc -l', True), ('ps -U etudiant --no-headers | wc -l', True), ('pgrep -cu etudiant', True),
        ('pgrep -c -u etudiant', True), ('pgrep -u etudiant | wc -l', True), ('ps ux | wc -l', True),
        ('ps aux | grep etudiant | wc -l', True), ('ps -ef | grep -c $USER', True), ('ps aux | wc -l', False),
        ('ps -u etudiant', False), ('ps -e | wc -l', False), ('wc -l /etc/passwd', False),
    ])
    def test_counts_own(self, text, expected):
        assert pj.counts_own(text, 'etudiant') is expected

    def test_exactly_and_runs(self):
        assert pj.is_exactly('ps|wc -l', 'ps', '|', 'wc', '-l') and pj.is_exactly(' ps ', 'ps')
        assert not pj.is_exactly('ps -f', 'ps')
        assert pj.runs('sleep 1; jobs', 'jobs') and not pj.runs('echo jobs', 'jobs')
        assert pj.command_words('A=1 kill -9 3 && ps 2>/dev/null') == ['kill', 'ps']
        assert pj.tokens('echo "a b') == ['echo', '"a', 'b']

    def test_written_to(self):
        assert pj.written_to('echo "coucou c\'est moi" > /dev/pts/3') == {'pts/3'}
        assert pj.written_to('echo x >>/dev/pts/12') == {'pts/12'}
        assert pj.written_to('echo x | tee -a /dev/pts/4') == {'pts/4'}
        assert pj.written_to('echo x | write etudiant pts/5') == {'pts/5'}
        assert pj.written_to('cat /dev/pts/3') == set()
        assert pj.normalize_text('echo "Coucou   c’est moi"') == 'echo coucou cest moi'
