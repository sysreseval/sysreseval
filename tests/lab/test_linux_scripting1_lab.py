"""Offline tests of the first shell scripting lab (lab/sre/_DRAFT_misc/linux-scripting1.py): the data and the
hidden series of runs drawn from them (every case a question announces is really there, no series is passed by
a script that prints nothing), the samples of bash-check, the states, the grading contract (each part alone,
half points), the texts, and, where a real bash 5 is installed, the reference scripts, bash-check and the
classic mistakes run for real.
"""
import json
import random
import re
import shlex
from collections import Counter

import pytest

import linux_admin_helpers as h
import program_check as pc
from scripting_helpers import (REAL_BASH, SKIP_REASON, failing_cases, responder, right_when, run_bash_check,
                               script_of, series_of, verdicts)
from SRE.instructor_text import strip_instructor

FILE = 'linux-scripting1.py'
PARTS = {'part1': 12, 'part2': 14, 'part3': 14, 'part4': 14, 'bonus': 4}
MACHINE_OF_PART = {'part1': 'tools', 'part2': 'monitor', 'part3': 'files', 'part4': 'build', 'bonus': 'monitor'}
TOTAL, BONUS = 54, 4
SEEDS = range(150)
ENDINGS = ('.tar.gz', '.tgz', '.zip', '.jpg', '.jpeg', '.png', '.conf', '.ini', '.yml')


@pytest.fixture(scope='module')
def lab():
    return h.load_lab(FILE)


@pytest.fixture(scope='module')
def data(lab):
    random.seed(20261224)
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def draw(lab, seed):
    random.seed(seed)
    return lab.Data.generate()


def series(lab, d, name, i):
    """The hidden series *i* of a script."""
    return lab.hidden_scenario(d, lab.SCRIPT[name], i)


def both(lab, d, name):
    return series(lab, d, name, 1), series(lab, d, name, 2)


def lines(scenario):
    return [line for line, _, _ in scenario.steps]


def outs(scenario):
    return [result.out for _, result, _ in scenario.steps]


def statuses(scenario):
    return [result.status for _, result, _ in scenario.steps]


def args_of(line):
    """The arguments of a run written as one plain command line."""
    return shlex.split(line)[1:]


def fill(text, d):
    """The values of the instance in the text of a script (as lab.solution() does for the reference scripts)."""
    return (text.replace('@USAGE@', str(d.usage_status)).replace('@WARN@', str(d.warn))
            .replace('@CRIT@', str(d.crit)).replace('@EXT@', d.ext).replace('@HOST@', d.app_host)
            .replace('@PORT@', str(d.app_port)))


class TestData:
    def test_many_draws(self, lab):
        for seed in range(200):
            d = draw(lab, seed)
            assert d.usage_status in lab.USAGE_STATUSES and d.warn in lab.WARN_LEVELS and d.crit in lab.CRIT_LEVELS
            assert d.ext in lab.EXTENSIONS and d.app_host in lab.APP_HOSTS and d.app_port in lab.APP_PORTS
            assert len({d.ips.tools, d.ips.monitor, d.ips.files, d.ips.build}) == 4

    def test_the_draws_leave_room_for_the_cases(self, lab):
        # a usage status the shell never gives by itself, limits of two digits with a value between them
        assert not {0, 1, 126, 127} & set(lab.USAGE_STATUSES)
        assert max(lab.WARN_LEVELS) < min(lab.CRIT_LEVELS) - 1 and min(lab.WARN_LEVELS) > 10
        assert max(lab.CRIT_LEVELS) < 100
        assert not any(' ' in w or not w.islower() for w in lab.WORDS + lab.SERVICES)

    def test_two_instances_differ(self, lab):
        a, b = draw(lab, 1), draw(lab, 2)
        assert a.seed != b.seed
        assert lab.machine_check(a, 'tools') != lab.machine_check(b, 'tools')

    def test_json_round_trip(self, data):
        assert type(data).from_json(data.to_json()).to_json() == data.to_json()

    def test_deterministic(self, lab, data):
        for m in lab.MACHINES:
            assert lab.machine_check(data, m) == lab.machine_check(data, m)
            assert lab.expected_files(data, m) == lab.expected_files(data, m)
        for s in lab.SCRIPTS:
            assert lab.sample_setup_cmd(data, s) == lab.sample_setup_cmd(data, s)


class TestScripts:
    def test_table(self, lab):
        names = [s.name for s in lab.SCRIPTS]
        assert len(set(names)) == len(names) == 19 and set(lab.SOLUTIONS) == set(names)
        points = Counter()
        for s in lab.SCRIPTS:
            assert s.points % 2 == 0  # half points for one series of two
            assert s.machine == MACHINE_OF_PART[s.part] and s.path == f'/usr/local/bin/{s.name}'
            assert s.key == s.name.replace('-', '_')
            points[s.part] += s.points
        assert dict(points) == PARTS and tuple(PARTS) == lab.PARTS
        assert lab.SCRIPT[lab.TERMINAL].part == 'bonus'

    def test_solutions_of_the_instance(self, lab, data):
        for s in lab.SCRIPTS:
            text = lab.solution(s.name, data)
            assert not re.search(r'@[A-Z]+@', text) and text.endswith('\n')
            assert text.startswith(f'#!/bin/bash\n# {s.name}') and text == fill(lab.SOLUTIONS[s.name], data)
        assert lab.solution('label', data).count(f'exit {data.usage_status}\n') == 1
        assert f'warn={data.warn}\ncrit={data.crit}\n' in lab.solution('check-level', data)
        assert f'for f in "$dir"/*{data.ext}; do' in lab.solution('count-lines', data)
        assert f'${{APP_HOST:-{data.app_host}}}' in lab.solution('settings', data)
        assert f'${{APP_PORT:-{data.app_port}}}' in lab.solution('settings', data)

    def test_cases(self, lab, data):
        for m in lab.MACHINES:
            files, odd_files, setup, cases, every = lab.machine_cases(data, m)
            names = [s.name for s in lab.SCRIPTS if s.machine == m]
            assert list(cases) == names
            assert [c.key for c in every] == [f'{n}.{i}' for n in names for i in (1, 2)]
            assert all(not c.exact and c.ordered and c.status == 0 and c.stdin is None for c in every)
            assert [c.key for c in every if c.terminal] == (['status-line.2'] if m == 'monitor' else [])
            for c in every:
                if not c.terminal:
                    assert c.command.startswith("sh -c 't=$(mktemp) || exit 2; printf ")
                    assert c.command.count(f'timeout {lab.STEP_TIMEOUT} bash -c ') == c.expected.count('\n== ') + 1
                    assert f'cd {c.key} && ' in c.command and c.expected.startswith('== ')
            assert all(name.split('/')[0] in {c.key for c in every} for name in list(files) + list(odd_files))
            assert len(setup) == len(every) - (m == 'monitor')
            assert all(command.startswith('mkdir -p ') for command in setup)

    def test_one_run_of_a_series(self, lab, data):
        sc = series(lab, data, 'retry', 2)
        steps = lab.scenario_steps('retry.2', sc)
        assert steps[0][0].label == 'retry 3 true'
        assert steps[0][0].command == 'cd retry.2 && PATH="$PWD/bin:$PATH" timeout 5 bash -c \'retry 3 true\''
        assert pc.steps_expected(steps[:2]) == ('== retry 3 true\nattempt 1 of 3\nexit status 0\n'
                                                '== retry 1 false\nattempt 1 of 1\ngiving up after attempt 1\n'
                                                'exit status 1\n')
        plain = lab.scenario_steps('slug.1', series(lab, data, 'slug', 1))[0][0]
        assert plain.command.startswith('cd slug.1 && timeout 5 bash -c ') and not plain.stderr
        assert all(step.stderr for step, _ in lab.scenario_steps('label.1', series(lab, data, 'label', 1)))

    def test_quoting_of_a_command_line(self, lab):
        assert lab.quote('plain-1.txt') == 'plain-1.txt' and lab.quote('') == "''"
        assert lab.quote('two words') == "'two words'" and lab.quote('*') == "'*'"
        assert lab.quote("it's") == '"it\'s"' and lab.quote('a\nb') == "$'a\\nb'"
        assert lab.quote('a\\b') == "'a\\b'"
        assert lab.call('settings', APP_NAME='my shop', APP_HOST='') == "APP_NAME='my shop' APP_HOST='' settings"
        for word in ('', 'a b', '*', "it's", 'a\\n', "a'$b", '-n', 'a  b', 'x;y', 'a"b'):
            assert shlex.split(lab.quote(word)) == [word]

    def test_each_machine_check_is_small(self, lab):
        for seed in range(30):
            d = draw(lab, seed)
            for m in lab.MACHINES:
                command = lab.machine_check(d, m)
                assert len(command) < 60000 and '\n' not in command and '@@@' not in command

    def test_hanging_scripts_end_before_the_timeout_of_the_test(self, lab, data):
        # each run under `timeout 5`, each series under the timeout of a case: a machine whose every script
        # hangs is done long before the test itself is given up
        assert lab.CASE_TIMEOUT >= 8 * lab.STEP_TIMEOUT
        for m in lab.MACHINES:
            worst = 0
            for s in (s for s in lab.SCRIPTS if s.machine == m):
                for i in (1, 2):
                    steps = len(series(lab, data, s.name, i).steps)
                    assert steps * lab.STEP_TIMEOUT <= lab.CASE_TIMEOUT, (s.name, i)
                    worst += lab.CASE_TIMEOUT if (s.name, i) == (lab.TERMINAL, 2) else steps * lab.STEP_TIMEOUT
            assert worst * 2 < lab.CHECK_TIMEOUT, (m, worst)


class TestHiddenSeries:
    """Every case a question announces is in the series of the evaluation, for many instances."""

    def test_a_script_that_prints_nothing_passes_no_series(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for s in lab.SCRIPTS:
                for i in (1, 2):
                    sc = series(lab, d, s.name, i)
                    assert any(s.name in line and result.out.strip() for line, result, _ in sc.steps), (seed, s.name, i)
                    assert len(set(lines(sc))) == len(sc.steps)
            assert lab.terminal_case(d).expected.strip()

    def test_show_args(self, lab):
        for seed in SEEDS:
            one, two = both(lab, draw(lab, seed), 'show-args')
            given = [args_of(line) for line in lines(one)]
            assert [] in given and any('' in g for g in given) and any('*' in g for g in given)
            assert any(' ' in a for g in given for a in g)
            assert len(one.files) == 2  # what a star left without quotes becomes
            given = [args_of(line) for line in lines(two)]
            assert any(g[0] == '-n' for g in given) and any('  ' in a for g in given for a in g)
            assert any('\\' in a for g in given for a in g) and any("'" in a for g in given for a in g)

    def test_mkname(self, lab):
        for seed in SEEDS:
            one, two = both(lab, draw(lab, seed), 'mkname')
            runs = [args_of(line) for line in lines(one)]
            assert any(' ' in base for base, _ in runs) and runs[1][1] == '9' and outs(one)[1].endswith('_10.log\n')
            runs = [args_of(line) for line in lines(two)]
            assert runs[0][1] == '0' and '-' in runs[0][0] and '_' in runs[1][0] and len(runs[1][1]) == 2

    def test_label(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            one, two = both(lab, d, 'label')
            for sc in (one, two):
                assert statuses(sc) == [0, d.usage_status] and all(stderr for _, _, stderr in sc.steps)
                assert sc.steps[1][1].err == lab.LABEL_USAGE + '\n' and sc.steps[1][1].out == ''
            assert any(' ' in name for name in one.odd_files) and lines(one)[1] == 'label'
            first, second = args_of(lines(two)[0]), args_of(lines(two)[1])
            assert ' ' in first[0] and '(0 lines)' in outs(two)[0] and len(second) == 1
            assert re.search(r'\(1\d lines\)', outs(one)[0])

    def test_run_quiet(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            one, two = both(lab, d, 'run-quiet')
            assert one.stand_ins and two.stand_ins and 'bin/probe' in one.files and 'bin/probe' in two.files
            assert all(stderr == ('run-quiet' in line) for line, _, stderr in one.steps + two.steps)
            assert all(result.err == '' for line, result, _ in one.steps + two.steps if 'probe' in line)
            first, log, failed, usage = one.steps
            assert first[1].out == 'ok: probe\n' and first[1].status == 0
            assert log[0] == 'cat probe.log' and log[1].out.splitlines()[1:] == ['[]', '[*]']
            assert ' ' in log[1].out.splitlines()[0]
            assert failed[1].status not in (0, 1, d.usage_status, 126, 127)
            assert failed[1].out == f'failed ({failed[1].status}): probe\n'
            assert usage[0] == 'run-quiet' and (usage[1].status, usage[1].err) == (d.usage_status,
                                                                                   lab.RUN_QUIET_USAGE + '\n')
            assert statuses(two)[:3] == [0, 1, 127] and outs(two)[2] == 'failed (127): no-such-command\n'
            assert statuses(two)[3] not in (0, 1, d.usage_status) and outs(two)[4].startswith('[-n]\n[')
            assert '  ' in outs(two)[4]

    def test_filetype(self, lab):
        for seed in SEEDS:
            one, two = both(lab, draw(lab, seed), 'filetype')
            first, links, missing = (out.splitlines() for out in outs(one))
            assert [line.rsplit(': ', 1)[1] for line in first] == ['file', 'directory', 'empty file']
            assert ' ' in first[1].rsplit(': ', 1)[0]
            assert [line.rsplit(': ', 1)[1] for line in links] == ['link'] * 3
            assert [c.split()[0:2] for c in one.setup] == [['ln', '-s']] * 3 + [['mkfifo', one.setup[3].split()[1]]]
            assert one.setup[1].startswith('ln -s nothing-')      # a link to nothing
            assert one.setup[2].startswith("ln -s '")              # a link to the directory
            assert [line.rsplit(': ', 1)[1] for line in missing] == ['missing', 'file'] and statuses(one) == [0, 0, 1]
            pipe, middle = (out.splitlines() for out in outs(two))
            assert pipe[0].endswith('.fifo: other')
            assert [line.rsplit(': ', 1)[1] for line in middle] == ['file', 'missing', 'directory']
            assert statuses(two) == [0, 1] and len(two.setup) == 4

    def test_check_level(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            one, two = both(lab, d, 'check-level')
            given = [args_of(line) for line in lines(one)]
            assert given[:4] == [[str(d.warn - 1)], [str(d.warn)], [str(d.crit)], ['9']] and given[4][0].isalpha()
            assert statuses(one) == [0, 1, 2, 0, 3]
            assert outs(one)[:4] == [f'OK - {d.warn - 1}%\n', f'WARNING - {d.warn}% (limit {d.warn}%)\n',
                                     f'CRITICAL - {d.crit}% (limit {d.crit}%)\n', 'OK - 9%\n']
            given = [args_of(line) for line in lines(two)]
            assert given[:6] == [['0'], [str(d.crit - 1)], ['100'], [], [str(d.warn), str(d.crit)], ['-5']]
            assert re.fullmatch(r'\d\dx', given[6][0]) and given[7] == ['']
            assert statuses(two) == [0, 1, 2, 3, 3, 3, 3, 3]
            assert outs(two)[3:] == [lab.LEVEL_USAGE + '\n'] * 5

    def test_check_pid(self, lab):
        for seed in SEEDS:
            one, two = both(lab, draw(lab, seed), 'check-pid')
            assert list(zip(outs(one), statuses(one))) == [('running\n', 0), ('stopped\n', 1)]
            assert list(zip(outs(two), statuses(two))) == [('stale pid file\n', 2)] * 2
            assert lines(one)[0].startswith('sleep 30 & echo $! > ') and 'kill $!' in lines(one)[0]
            assert lines(two)[0].startswith('sleep 0 & wait; echo $! > ') and lines(two)[1].startswith(': > ')

    def test_kind(self, lab):
        for seed in SEEDS:
            one, two = both(lab, draw(lab, seed), 'kind')
            text = ''.join(outs(one))
            assert all(f': {k}\n' in text for k in ('archive', 'image', 'config', 'other', 'hidden'))
            assert any(' ' in a for line in lines(one) for a in args_of(line))
            shown = outs(two)[0].splitlines()
            assert shown[0].endswith('.tar.gz.sig: other') and shown[1] == 'png: other'
            assert shown[2].startswith('.') and shown[2].endswith('.conf: hidden')
            assert shown[3].endswith('.conf.png: image')
            given = [a for sc in (one, two) for line in lines(sc) for a in args_of(line)]
            assert all(any(a.endswith(e) for a in given) for e in ENDINGS)

    def test_count_lines(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            one, two = both(lab, d, 'count-lines')
            first = outs(one)[0].splitlines()
            names = [line.split(' ', 1)[1] for line in first[:-1]]
            assert len(names) == 2 and names == sorted(names) and ' ' in names[1]
            assert all(n.endswith(d.ext) for n in names) and any(f.endswith('.bak') for f in one.files)
            counts = [int(line.split(' ', 1)[0]) for line in first[:-1]]
            assert first[-1] == f'total: {sum(counts)}' and counts[0] < 10 <= counts[1]
            assert outs(one)[1] == 'total: 0\n' and one.setup == ('mkdir -p empty',)
            directory = args_of(lines(two)[0])[0]
            assert ' ' in directory
            second = outs(two)[0].splitlines()
            assert len(second) == 5 and second[-1].startswith('total: ')        # a name on two lines
            assert not second[1].split(' ', 1)[0].isdigit() and second[1].endswith(d.ext)
            assert second[2].startswith('0 ') and ' ' in second[3].split(' ', 1)[1]
            assert any('\n' in name for name in two.odd_files)
            assert any(f'{d.ext}/inside{d.ext}' in name for name in two.odd_files)
            assert 'inside' not in outs(two)[0]

    def test_inventory(self, lab):
        for seed in SEEDS:
            one, two = both(lab, draw(lab, seed), 'inventory')
            first, second = one.files['hosts.txt'], two.files['site.txt']
            rows = first.split('\n')
            assert first.endswith('\n') and '' in rows[:-1] and any(r.startswith('# ') for r in rows)
            assert any(r.count(':') == 4 and '\\' not in r for r in rows)
            assert any(r.count('\\') == 2 for r in rows)
            rows = second.split('\n')
            assert not second.endswith('\n') and rows[0] == '# name:address:role:note'
            assert any(re.match(r'#[a-z]+\d:', r) for r in rows[1:]) and '' not in rows
            assert any(r.count(':') == 4 for r in rows if not r.startswith('#'))
            for text, sc in ((first, one), (second, two)):
                hosts = [r for r in text.split('\n') if r and not r.startswith('#')]
                shown = outs(sc)[0].splitlines()
                assert shown[-1] == f'{len(hosts)} hosts' and len(shown) == len(hosts) + 1
                assert [s.split(' at ')[0] for s in shown[:-1]] == [r.split(':')[0] for r in hosts]
            assert any('\\' in s for s in outs(one)[0].splitlines())
            assert re.search(r' - port \d+:tcp, ', outs(one)[0]) and re.search(r' - since \d+:\d\d\n', outs(two)[0])

    def test_retry(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            one, two = both(lab, d, 'retry')
            assert one.stand_ins and 'bin/flaky' in one.files and 'bin/flaky' in two.files
            third, never = outs(one)
            assert [x for x in third.splitlines() if x.startswith('attempt ')] == [f'attempt {n} of 5' for n in (1, 2, 3)]
            assert third.count(' fails: [') == 2 and third.count(' succeeds: [') == 1 and 'giving up' not in third
            assert re.search(r'succeeds: \[[a-z]+ [a-z]+\] \[[a-z]+\]\n', third)
            assert never.endswith('attempt 2 of 2\nflaky: run 2 fails:\ngiving up after attempt 2\n')
            assert statuses(one)[0] == 0 and statuses(one)[1] not in (0, 1, d.usage_status, 126, 127)
            assert outs(two)[0] == 'attempt 1 of 3\n' and outs(two)[1] == 'attempt 1 of 1\ngiving up after attempt 1\n'
            assert 'attempt 4 of 4\nflaky: run 4 succeeds: [' in outs(two)[2] and 'giving up' not in outs(two)[2]
            assert statuses(two) == [0, 1, 0]

    def test_each_host(self, lab):
        for seed in SEEDS:
            one, two = both(lab, draw(lab, seed), 'each-host')
            assert 'cat > /dev/null' in one.files['bin/remote'] and one.stand_ins and two.stand_ins
            rows = one.files['hosts.list'].split('\n')
            assert rows[0].startswith('# ') and rows[0].count(' ') == 2 and '' in rows[:-1]
            shown = outs(one)[0].splitlines()
            assert len(shown) == 4 and all(re.fullmatch(r'remote: \[uptime\] \[[a-z]+\d\]', s) for s in shown)
            rows = two.files['site.list'].split('\n')
            assert any(re.fullmatch(r'#[a-z]+\d', r) for r in rows) and '' in rows[:-1]
            with_blank, plain = (out.splitlines() for out in outs(two))
            assert len(with_blank) == 4 and all(re.fullmatch(r'remote: \[df\] \[-h\] \[/srv/[a-z]+ [a-z]+\] \[[a-z]+\d\]', s)
                                                for s in with_blank)
            assert len(plain) == 4 and all(re.fullmatch(r'[a-z]+ [a-z]+\d', s) for s in plain)

    def test_parts(self, lab):
        for seed in SEEDS:
            one, two = both(lab, draw(lab, seed), 'parts')
            a = outs(one)[0].splitlines()
            assert re.fullmatch(r'dir=/var/log/[a-z]+ base=([a-z]+)\.log stem=\1 ext=log', a[0])
            assert re.fullmatch(r'dir=\. base=([a-z]+)\.tar\.gz stem=\1\.tar ext=gz', a[1])
            assert re.fullmatch(r'dir=\. base=([A-Z]+) stem=\1 ext=', a[2])
            b = outs(two)[0].splitlines()
            assert re.fullmatch(r'dir=[a-z]+ docs base=([a-z]+ v2)\.txt stem=\1 ext=txt', b[0])
            assert re.fullmatch(r'dir=[a-z]+\.d base=([a-z]+) stem=\1 ext=', b[1])
            assert re.fullmatch(r'dir=src/[a-z]+ base=([a-z]+)\.c stem=\1 ext=c', b[2])

    def test_settings(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            one, two = both(lab, d, 'settings')
            defaults, every, none = outs(one)
            assert defaults.splitlines()[1:] == [f'host={d.app_host}', f'port={d.app_port}', 'debug=no']
            assert re.fullmatch(r'name=[a-z]+ shop\nhost=[a-z]+\.example\.net\nport=\d{5}\ndebug=yes\n', every)
            assert (none, statuses(one)[2], lines(one)[2]) == ('', 1, 'settings')
            assert lines(two)[0].endswith(" APP_HOST='' settings") and f'host={d.app_host}\n' in outs(two)[0]
            assert (outs(two)[1], statuses(two)[1], lines(two)[1]) == ('', 1, "APP_NAME='' settings")
            assert 'port=0\n' in outs(two)[2] and statuses(two) == [0, 1, 0]

    def test_slug(self, lab):
        for seed in SEEDS:
            one, two = both(lab, draw(lab, seed), 'slug')
            shown = outs(one) + outs(two)
            assert all(s == s.lower() and ' ' not in s for s in shown)
            assert shown[1].count('-') == 2 and re.fullmatch(r'v1\.\d_[a-z]+-rc\n', shown[2]) and '--' in shown[3]
            assert all(any(c.isupper() for c in line) for line in lines(one) + lines(two))

    def test_pack(self, lab):
        for seed in SEEDS:
            one, two = both(lab, draw(lab, seed), 'pack')
            assert one.stand_ins and 'bin/tar' in one.files and any(' ' in name for name in one.odd_files)
            gz, plain = (out.splitlines() for out in outs(one))
            assert gz[:3] == ['tar', '[-c]', '[-f]'] and gz[3].endswith(' backup.tar.gz]') and gz[4] == '[-z]'
            assert len(gz) == 7 and gz[6].endswith(' notes.txt]') and '.gone' in lines(one)[0]
            assert len(plain) == 5 and plain[3].endswith('.tar]') and statuses(one) == [0, 0]
            tgz, xz, nothing = outs(two)
            assert tgz.splitlines()[3].endswith(' 2.tgz]') and tgz.splitlines()[4] == '[-z]'
            assert xz.splitlines()[4] == '[-J]' and xz.splitlines()[5].endswith(' notes.txt]')
            assert (nothing, statuses(two)) == ('', [0, 0, 1])

    def test_tally(self, lab):
        for seed in SEEDS:
            one, two = both(lab, draw(lab, seed), 'tally')
            rows = [line.rsplit(' ', 1) for line in outs(one)[0].splitlines()]
            words = [w for w, _ in rows]
            assert len(words) == 5 and words == sorted(words, reverse=True)
            assert [n for _, n in rows] == ['3', '2', '1', '1', '1']
            rows = [line.rsplit(' ', 1) for line in outs(two)[0].splitlines()]
            words = [w for w, _ in rows]
            assert len(words) == 5 and ' ' in words[0] and words == sorted(words, reverse=True)
            assert [n for _, n in rows] == ['2', '3', '1', '1', '1']
            assert outs(two)[1] == f'{words[4]} 1\n'

    def test_status_line(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            one = series(lab, d, 'status-line', 1)
            states = [out.split(']')[0] for out in outs(one)]
            assert states[:2] == ['[ok', '[fail'] and states[2][1:] in lab.STATES and lab.ESC not in ''.join(outs(one))
            case = lab.terminal_case(d)
            assert case.terminal and case.key == 'status-line.2' and case.command.startswith("bash -c 'status-line ok ")
            assert [line.split('m')[0] for line in case.expected.splitlines()] == [f'[{lab.ESC}[32', f'[{lab.ESC}[31',
                                                                                   f'[{lab.ESC}[33']
            assert case.expected.count(f'{lab.ESC}[0m] ') == 3
            assert case.expected != ''.join(outs(one))

    def test_table(self, lab):
        header = 'SERVICE' + ' ' * 6 + 'STATE' + ' ' * 4 + 'RESTARTS'
        for seed in SEEDS:
            one, two = both(lab, draw(lab, seed), 'table')
            rows = [line.split() for line in one.files['services.txt'].splitlines()]
            assert len(rows) == 4 and max(len(r[0]) for r in rows) > 12 and {len(r[2]) for r in rows} == {1, 2, 3}
            shown = outs(one)[0].splitlines()
            assert shown[0] == header and len(shown) == 5 and any(len(s) > len(header) for s in shown)
            assert all(s.endswith(r[2]) and s.startswith(r[0]) for s, r in zip(shown[1:], rows))
            rows = [line.split() for line in two.files['units.txt'].splitlines()]
            assert sorted(len(r[0]) for r in rows)[-1] == 12 and 'reloading' in [r[1] for r in rows]
            shown = outs(two)[0].splitlines()
            assert shown[0] == header and any(' reloading ' in s and len(s) == len(header) + 1 for s in shown)


class TestReferences:
    """What the lab expects of each script, on inputs written here."""

    def test_part1(self, lab, data):
        assert lab.ref_show_args(['a b', '', '*']).out == '3\n1: [a b]\n2: []\n3: [*]\n'
        assert lab.ref_show_args([]).out == '0\n'
        assert lab.ref_mkname('web 1', 9).out == 'web 1_9.log\nweb 1_10.log\n'
        files = {'a.txt': 'x\ny\n', 'b c': ''}
        assert lab.ref_label(data, files, ['L 1', 'a.txt', 'b c']).out == 'L 1: a.txt (2 lines)\nL 1: b c (0 lines)\n'
        usage = lab.ref_label(data, files, ['L'])
        assert (usage.out, usage.status, usage.err) == ('', data.usage_status, 'usage: label LABEL FILE...\n')
        assert lab.ref_run_quiet(data, ['probe', 'x']) == pc.StepResult('ok: probe\n', 0)
        assert lab.ref_run_quiet(data, ['probe'], 7) == pc.StepResult('failed (7): probe\n', 7)
        assert lab.ref_run_quiet(data, []) == pc.StepResult('', data.usage_status, 'usage: run-quiet COMMAND [ARG...]\n')

    def test_part2(self, lab, data):
        kinds = {'f': 'file', 'd': 'directory'}
        assert lab.ref_filetype(kinds, ['f', 'x', 'd']) == pc.StepResult('f: file\nx: missing\nd: directory\n', 1)
        assert lab.ref_filetype(kinds, ['d']).status == 0
        w, c = data.warn, data.crit
        assert lab.ref_check_level(data, [str(w - 1)]) == pc.StepResult(f'OK - {w - 1}%\n', 0)
        assert lab.ref_check_level(data, [str(w)]) == pc.StepResult(f'WARNING - {w}% (limit {w}%)\n', 1)
        assert lab.ref_check_level(data, ['100']) == pc.StepResult(f'CRITICAL - 100% (limit {c}%)\n', 2)
        for bad in ([], ['1', '2'], ['-5'], ['12x'], [''], ['ten'], ['1.5']):
            assert lab.ref_check_level(data, bad) == pc.StepResult('UNKNOWN - usage: check-level PERCENT\n', 3)
        names = ['a.tar.gz', 'b.tgz', 'c.zip', 'd.jpg', 'e.jpeg', 'f.png', 'g.conf', 'h.ini', 'i.yml', '.x.png',
                 'j.txt', 'png', 'k.tar.gz.old']
        assert [lab.kind_of(n) for n in names] == ['archive'] * 3 + ['image'] * 3 + ['config'] * 3 + ['hidden'] + [
            'other'] * 3

    def test_part3(self, lab, data):
        e = data.ext
        files = {f'd/b{e}': '1\n2\n', f'd/a x{e}': '1\n', 'd/c.bak': '1\n', f'd/sub{e}/in{e}': '1\n', f'o/z{e}': ''}
        assert lab.ref_count_lines(data, files, 'd').out == f'1 a x{e}\n2 b{e}\ntotal: 3\n'
        assert lab.ref_count_lines(data, files, 'o').out == f'0 z{e}\ntotal: 0\n'
        text = '# c\nweb1:192.0.2.1:frontend:a b\n\n#db1:192.0.2.2:database:x\nq2:192.0.2.3:mail:at 10:30, C:\\t'
        assert lab.ref_inventory(text).out == ('web1 at 192.0.2.1: frontend - a b\n'
                                               'q2 at 192.0.2.3: mail - at 10:30, C:\\t\n2 hosts\n')
        assert lab.ref_retry(3, 'true') == pc.StepResult('attempt 1 of 3\n', 0)
        assert lab.ref_retry(2, 'false') == pc.StepResult('attempt 1 of 2\nattempt 2 of 2\ngiving up after attempt 2\n', 1)
        assert lab.ref_retry(3, 'flaky', ['a b'], 1, 9) == pc.StepResult(
            'attempt 1 of 3\nflaky: run 1 fails: [a b]\nattempt 2 of 3\nflaky: run 2 succeeds: [a b]\n', 0)
        assert lab.ref_retry(1, 'flaky', (), 1, 9).status == 9
        hosts = '# site\nweb1\n\n#db1\nmail2\n'
        assert lab.ref_each_host(hosts, 'remote', ['df', '/a b']).out == ('remote: [df] [/a b] [web1]\n'
                                                                           'remote: [df] [/a b] [mail2]\n')
        assert lab.ref_each_host(hosts, 'echo', ['up']).out == 'up web1\nup mail2\n'

    def test_part4(self, lab, data):
        assert lab.ref_parts(['/a/b.c/d.tar.gz', 'README', 'x.d/y', 'a b/c d.txt']).out == (
            'dir=/a/b.c base=d.tar.gz stem=d.tar ext=gz\ndir=. base=README stem=README ext=\n'
            'dir=x.d base=y stem=y ext=\ndir=a b base=c d.txt stem=c d ext=txt\n')
        assert lab.ref_settings(data, {'APP_NAME': 'shop', 'APP_HOST': '', 'APP_PORT': '0'}).out == (
            f'name=shop\nhost={data.app_host}\nport=0\ndebug=no\n')
        assert lab.ref_settings(data, {'APP_NAME': ''}) == pc.StepResult('', 1) == lab.ref_settings(data, {})
        assert lab.ref_slug(['My  Notes', 'V2.1_RC']).out == 'my--notes-v2.1_rc\n'
        existing = ('a.html', 'b c.txt')
        assert lab.ref_pack(existing, 'x y.tar.gz', ['a.html', 'gone', 'b c.txt']).out == (
            'tar\n[-c]\n[-f]\n[x y.tar.gz]\n[-z]\n[a.html]\n[b c.txt]\n')
        assert lab.ref_pack(existing, 'x.tar', ['a.html']).out == 'tar\n[-c]\n[-f]\n[x.tar]\n[a.html]\n'
        assert lab.ref_pack(existing, 'x.tgz', ['a.html']).out.splitlines()[4] == '[-z]'
        assert lab.ref_pack(existing, 'x.tar.xz', ['a.html']).out.splitlines()[4] == '[-J]'
        assert lab.ref_pack(existing, 'x.tar', ['gone']) == pc.StepResult('', 1)
        assert lab.ref_tally(['b', 'a c', 'b', 'a', 'b']).out == 'b 3\na c 1\na 1\n'

    def test_bonus(self, lab):
        assert lab.status_line('ok', ['all', 'fine'], False) == '[ok] all fine\n'
        assert lab.status_line('ok', ['all', 'fine'], True) == '[\x1b[32mok\x1b[0m] all fine\n'
        assert lab.status_line('fail', ['x'], True) == '[\x1b[31mfail\x1b[0m] x\n'
        assert lab.status_line('paused', ['x'], True) == '[\x1b[33mpaused\x1b[0m] x\n'
        assert lab.ref_table('nginx active 0\nlong-service-name failed 12\ncron reloading 345\n').out == (
            'SERVICE      STATE    RESTARTS\n'
            'nginx        active          0\n'
            'long-service-name failed         12\n'
            'cron         reloading      345\n')


class TestSamples:
    """What bash-check runs: the cases of both hidden series, on other values, in a directory of its own."""

    def test_the_samples_hold_the_cases_of_both_series(self, lab):
        for seed in range(60):
            d = draw(lab, seed)
            for s in lab.SCRIPTS:
                sample = lab.sample_scenario(d, s)
                assert len(set(lines(sample))) == len(sample.steps)
                if s.name == lab.TERMINAL:
                    continue
                hidden = both(lab, d, s.name)
                assert len(sample.steps) == sum(len(sc.steps) for sc in hidden)
                assert [x == 0 for x in statuses(sample)] == [x == 0 for sc in hidden for x in statuses(sc)]
                assert len(sample.setup) == len(hidden[0].setup) and sample.stand_ins == hidden[0].stand_ins

    def test_the_samples_are_not_the_hidden_series(self, lab):
        fixed = ('check-level', 'check-pid')       # their runs are the limits of the instance, or pid files
        for seed in range(60):
            d = draw(lab, seed)
            for s in lab.SCRIPTS:
                if s.name in fixed:
                    continue
                hidden = ''.join(out for i in (1, 2) for out in outs(series(lab, d, s.name, i)))
                assert ''.join(outs(lab.sample_scenario(d, s))) != hidden, (seed, s.name)

    def test_entries(self, lab, data):
        for m in lab.MACHINES:
            entries = lab.check_entries(data, m)
            names = [s.name for s in lab.SCRIPTS if s.machine == m]
            wanted = names[:-1] + [lab.TERMINAL_CHECK, names[-1]] if m == 'monitor' else names
            assert [e.name for e in entries] == wanted
            expected = lab.expected_files(data, m)
            assert sorted(expected) == sorted(e.expected for e in entries)
            for e in entries:
                assert e.program == f'/usr/local/bin/{e.name.replace("-terminal", "")}' and not e.exact and e.status == 0
                assert e.expected == f'/home/admin/expected/{e.name}.out' and expected[e.expected].strip()
                if e.terminal:
                    # the three colours on one terminal, as the second hidden series
                    assert e.name == lab.TERMINAL_CHECK and re.fullmatch(
                        r"bash -c 'status-line ok( [a-z]+){2,4}; status-line fail( [a-z]+){2,4}; "
                        r"status-line (?!ok |fail )[a-z]+( [a-z]+){2,4}'", e.command)
                    lines = expected[e.expected].splitlines()
                    assert [x.split('m', 1)[0] for x in lines] == [f'[{lab.ESC}[{c}' for c in (32, 31, 33)]
                else:
                    assert e.command.startswith("sh -c 'd=$(mktemp -d) && cd \"$d\" && ")
                    assert e.command.endswith('; s=$?; cd / && rm -rf "$d"; exit $s\'')
                    assert '\n' not in e.command and '/home/admin/samples' not in e.command
                    assert expected[e.expected] == lab.sample_expected(data, lab.SCRIPT[e.name])

    def test_sample_directories(self, lab, data):
        command = lab.sample_setup_cmd(data, lab.SCRIPT['retry'])
        start = 'rm -rf /home/admin/samples/retry && mkdir -p /home/admin/samples/retry && cd /home/admin/samples/retry && '
        assert command.startswith(start + 'mkdir -p bin && printf %s ') and command.endswith(' && chmod +x bin/*')
        command = lab.sample_setup_cmd(data, lab.SCRIPT['filetype'])
        assert command.count(' && ln -s ') == 3 and ' && mkfifo ' in command
        for s in lab.SCRIPTS:
            command = lab.sample_setup_cmd(data, s)
            assert '\n' not in command and '@@@' not in command and len(command) < 8000

    def test_the_check_script(self, lab, data):
        for m in lab.MACHINES:
            text = pc.check_script(lab.check_entries(data, m), command_name='bash-check', expected_dir=lab.EXPECTED_DIR)
            assert text.startswith('#!/bin/sh\n# bash-check [NAME...]: ') and '/home/admin/expected' in text
            for s in (s for s in lab.SCRIPTS if s.machine == m):
                assert text.count(f'\ncheck {s.name} /usr/local/bin/{s.name} ') == 1
            assert ("on_terminal 'bash -c '" in text) == (m == 'monitor') == ('script -qec' in text)


class TestStates:
    def test_states(self, lab):
        assert h.states(lab) == ['final', 'solve_bonus', 'solve_part1', 'solve_part2', 'solve_part3', 'solve_part4']

    @pytest.mark.parametrize('state', ['initial', 'final', 'solve_part1', 'solve_part2', 'solve_part3', 'solve_part4',
                                       'solve_bonus'])
    def test_one_line_commands(self, lab, data, state, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), state)
        assert ops and all('\n' not in c and '@@@' not in c for c in h.commands(ops))

    def test_initial(self, lab, data, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), 'initial')
        for m in lab.MACHINES:
            files = h.files(ops, None, m)
            assert files[lab.CHECK] == pc.check_script(lab.check_entries(data, m), command_name='bash-check',
                                                       expected_dir=lab.EXPECTED_DIR)
            for path, text in lab.expected_files(data, m).items():
                assert files[path] == text
            assert files['/etc/hosts'].splitlines()[1:] == [f'{getattr(data.ips, x).ip}\t{x}' for x in lab.MACHINES]
            commands = h.commands(ops, None, m)
            for s in (s for s in lab.SCRIPTS if s.machine == m):
                assert commands.count(lab.sample_setup_cmd(data, s)) == 1
            assert not any(path.startswith('/usr/local/bin/') and path != lab.CHECK for path in files)
        modes = {op.filename: op.permissions for op_list in ops.values() for op in op_list
                 if type(op).__name__ == '_FileOp'}
        assert modes[lab.CHECK] == 0o755

    def test_solve_states(self, lab, data, tmp_pub_dir):
        ns = h.net_scheme(lab, FILE, data)
        union = {}
        for part in PARTS:
            ops = h.state_ops(ns, f'solve_{part}')
            assert h.commands(ops) == []
            files = {(m, path): text for (s, m) in ops for path, text in h.files(ops, s, m).items()}
            assert files == {(s.machine, s.path): lab.solution(s.name, data) for s in lab.SCRIPTS if s.part == part}
            assert {m for m, _ in files} == {MACHINE_OF_PART[part]}
            union.update(files)
            assert {op.permissions for op_list in ops.values() for op in op_list} == {0o755}
        final = h.state_ops(ns, 'final')
        assert {(m, path): text for (s, m) in final for path, text in h.files(final, s, m).items()} == union
        assert len(union) == 19


def as_missing(case):
    """What a case prints when its script does not exist: nothing and the status 127 at each run."""
    if case.terminal:
        return '', 127
    return ''.join(f'{line}\nexit status 127\n' for line in case.expected.splitlines() if line.startswith('== ')), 0


class TestGrading:
    def test_untouched(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        assert h.totals(grade) == (0, TOTAL, 0) and h.max_by_part(grade) == PARTS
        assert [str(e.title) for e in grade.get_grade_list()] == [s.key for s in lab.SCRIPTS]
        assert len(grade.get_tests()) == 4

    def test_one_test_per_machine(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        tests = {m: list(cmds) for (m, step), cmds in grade.get_tests().items()}
        assert {m: len(cmds) for m, cmds in tests.items()} == {m: 1 for m in lab.MACHINES}
        for m in lab.MACHINES:
            command, timeout = tests[m][0]
            assert command == lab.machine_check(data, m) and timeout == lab.CHECK_TIMEOUT
            assert f'timeout {lab.CASE_TIMEOUT} sh -c ' in command and command.startswith('d=$(mktemp -d /tmp/sre-check.')

    def test_missing_scripts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, responder(lab, data, as_missing))
        assert h.totals(grade) == (0, TOTAL, 0)
        grade = h.run(lab, FILE, data, {}, responder(lab, data, right_when(lambda c: False)))
        assert h.totals(grade) == (0, TOTAL, 0)

    def test_everything(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, responder(lab, data, right_when(lambda c: True)))
        assert h.missing(grade) == [] and h.totals(grade) == (TOTAL, TOTAL, BONUS)

    @pytest.mark.parametrize('part', list(PARTS))
    def test_each_part_alone(self, lab, data, part, tmp_pub_dir):
        alone = right_when(lambda c: lab.SCRIPT[script_of(c.key)].part == part)
        grade = h.run(lab, FILE, data, {}, responder(lab, data, alone))
        assert h.by_part(grade) == {p: (PARTS[p] if p == part else 0) for p in PARTS}
        others = right_when(lambda c: lab.SCRIPT[script_of(c.key)].part != part)
        grade = h.run(lab, FILE, data, {}, responder(lab, data, others))
        assert h.by_part(grade) == {p: (0 if p == part else PARTS[p]) for p in PARTS}

    def test_each_element_alone(self, lab, data, tmp_pub_dir):
        for script in lab.SCRIPTS:
            grade = h.run(lab, FILE, data, {}, responder(lab, data, right_when(lambda c: script_of(c.key) == script.name)))
            assert {str(e.title): e.grade for e in grade.get_grade_list() if e.grade} == {script.key: script.points}

    @pytest.mark.parametrize('one', ['1', '2'])
    def test_half_points(self, lab, data, one, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, responder(lab, data, right_when(lambda c: series_of(c.key) == one)))
        assert h.totals(grade) == (TOTAL // 2, TOTAL, BONUS // 2)
        assert all(e.grade * 2 == e.max_grade for e in grade.get_grade_list())

    def test_the_status_of_a_case_counts(self, lab, data, tmp_pub_dir):
        # 124: the series was stopped by its timeout
        grade = h.run(lab, FILE, data, {}, responder(lab, data, lambda c: (c.expected, 124)))
        assert h.totals(grade) == (0, TOTAL, 0)

    def test_blanks_and_empty_lines_do_not_count(self, lab, data, tmp_pub_dir):
        spaced = lambda c: (c.expected.replace('\n', '  \n\n'), 0)  # noqa: E731
        grade = h.run(lab, FILE, data, {}, responder(lab, data, spaced))
        assert h.totals(grade) == (TOTAL, TOTAL, BONUS)

    def test_one_exit_status(self, lab, data, tmp_pub_dir):
        # the right lines with one wrong exit status in the second series of check-level: half of its points
        def answer(c):
            if c.key != 'check-level.2':
                return c.expected, 0
            assert c.expected.count('exit status 3\n') == 5
            return c.expected.replace('exit status 3\n', 'exit status 1\n', 1), 0
        grade = h.run(lab, FILE, data, {}, responder(lab, data, answer))
        assert h.missing(grade) == ['check_level'] and h.totals(grade) == (TOTAL - 2, TOTAL, BONUS)

    def test_the_error_output_counts_where_it_is_compared(self, lab, data, tmp_pub_dir):
        def answer(c):
            if script_of(c.key) not in ('label', 'run-quiet'):
                return c.expected, 0
            assert 'stderr: usage: ' in c.expected or c.key == 'run-quiet.2'
            return c.expected.replace('stderr: usage: ', 'usage: '), 0     # the usage message on the standard output
        grade = h.run(lab, FILE, data, {}, responder(lab, data, answer))
        assert {str(e.title): e.grade for e in grade.get_grade_list() if e.grade != e.max_grade} == {'label': 0,
                                                                                                     'run_quiet': 2}

    def test_colours_in_a_file(self, lab, data, tmp_pub_dir):
        # a status-line that always writes its colours: right on the terminal, wrong in the file
        coloured = lab.terminal_case(data).expected
        answer = lambda c: (coloured if script_of(c.key) == 'status-line' else c.expected, 0)  # noqa: E731
        grade = h.run(lab, FILE, data, {}, responder(lab, data, answer))
        assert {str(e.title): e.grade for e in grade.get_grade_list() if e.grade != e.max_grade} == {'status_line': 1}

    def test_a_check_cut_short(self, lab, data, tmp_pub_dir):
        # the output of a machine stops in the middle of its second case: the first case alone counts
        def respond(machine, command):
            out, code = responder(lab, data, right_when(lambda c: True))(machine, command)
            second = lab.machine_cases(data, machine)[4][1].key
            return out[:out.index(f'===SRE-CMD {second}\n') + 60], code
        grade = h.run(lab, FILE, data, {}, respond)
        first = {m: next(s for s in lab.SCRIPTS if s.machine == m) for m in lab.MACHINES}
        assert {str(e.title): e.grade for e in grade.get_grade_list() if e.grade} == {
            s.key: s.points // 2 for s in first.values()}


class TestTexts:
    def test_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        ns = h.net_scheme(lab, FILE, data, instructor_mode=True)
        assert h.text_problems(grade, ns) == []
        assert h.questions_without_solution(grade) == []
        sections = [s.tag for s in h.resolve_informations(ns.informations)[1].sections('en')]
        assert sections == ['run', 'variables', 'arguments', 'status', 'tests', 'case', 'loops', 'read', 'expansion',
                            'arrays', 'output', 'method', 'reference']

    def test_one_question_per_script(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        titles = [h.text(q.title) for q in grade.get_questions_ordered()]
        assert len(titles) == 25 and titles[0] == 'Organisation of the lab'
        for s in lab.SCRIPTS:
            assert sum(f' {s.name}: ' in f' {t}' for t in titles) == 1, titles
        descriptions = [h.text(e.description) for e in grade.get_grade_list()]
        assert [d.split(':')[0] for d in descriptions] == [s.name for s in lab.SCRIPTS]

    def test_solutions_shown_to_the_instructor_only(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=False)
        shown = ''.join(h.text(q.description) for q in grade.get_questions_ordered())
        assert 'Solution' not in shown and 'For the instructor' not in shown
        without_hints = strip_instructor(shown)  # the last hint of a question holds its script
        assert '#!/bin/bash\n#' not in without_hints and 'kill -0 "$pid"' not in without_hints
        for s in lab.SCRIPTS:
            assert shown.count(lab.solution(s.name, data)) == 1      # in its third hint
            assert lab.solution(s.name, data) not in without_hints
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        shown = ''.join(h.text(q.description) for q in grade.get_questions_ordered())
        assert all(shown.count(lab.solution(s.name, data)) == 2 for s in lab.SCRIPTS)

    def test_session_values(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        first = h.text(grade.get_questions_ordered()[0].description)
        for value in (f'exit status **{data.usage_status}**', f'warns from **{data.warn}** %',
                      f'critical from **{data.crit}** %', f'ends with `{data.ext}`', f'the host `{data.app_host}`',
                      f'the port `{data.app_port}`', *(f'| `{m}` | {getattr(data.ips, m).ip} |' for m in lab.MACHINES)):
            assert value in first, value

    def test_course_is_the_same_for_every_instance(self, lab, tmp_pub_dir):
        courses = set()
        for seed in (1, 2):
            d = draw(lab, seed)
            d.compute_post_generate()
            ns = h.net_scheme(lab, FILE, d)
            courses.add(h.text(h.resolve_informations(ns.informations)[0]))
        assert len(courses) == 1
        course = courses.pop()
        assert not any(host in course for host in lab.APP_HOSTS)
        assert not any(re.search(rf'(?<!\d){port}(?!\d)', course) for port in lab.APP_PORTS)
        assert not any(f'*{ext}' in course for ext in lab.EXTENSIONS)
        assert not any(usage in course for usage in (lab.LABEL_USAGE, lab.RUN_QUIET_USAGE, lab.LEVEL_USAGE))

    def test_hashes(self):
        hashes = h.pinned_hashes(FILE)
        assert len(hashes) == 25 and len(set(hashes)) == 25
        assert all(isinstance(x, str) and len(x) == 16 and int(x, 16) >= 0 for x in hashes)

    def test_identifiers_without_accents(self):
        assert [s for s in h.tr_free_strings(FILE) if any(ord(c) > 127 and c.isalpha() for c in s)] == []

    def test_french(self, lab, data, tmp_pub_dir):
        assert set(lab._TRANSLATIONS) == {'fr'}
        assert h.text(lab.title, 'fr') == 'Scripts shell 1 : arguments, tests, boucles et développements'
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        assert h.text_problems(grade, h.net_scheme(lab, FILE, data, instructor_mode=True), 'fr') == []
        questions = grade.get_questions_ordered()
        assert h.text(questions[0].title, 'fr') == 'Organisation du TP'
        first = ' '.join(h.text(questions[0].description, 'fr').split())
        for value in (f'code de retour **{data.usage_status}**', f'avertit à partir de **{data.warn}** %',
                      f'critique à partir de **{data.crit}** %', f'se termine par `{data.ext}`',
                      f"l'hôte `{data.app_host}`", f'le port `{data.app_port}`',
                      *(f'| `{m}` | {getattr(data.ips, m).ip} |' for m in lab.MACHINES)):
            assert value in first, value
        for q in questions[1:]:
            french = h.text(q.description, 'fr')
            assert [french.count(f'**Indice {n}.**') for n in (1, 2, 3)] == [1, 1, 1], h.text(q.title)
            assert '**Hint' not in french and 'For the instructor' not in french
        # the scripts are what the machines hold: the same text in both languages
        shown = ''.join(h.text(q.description, 'fr') for q in questions)
        assert all(shown.count(lab.solution(s.name, data)) == 2 for s in lab.SCRIPTS)
        # and so is what a script must print, which the evaluation compares
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        asked = strip_instructor(''.join(h.text(q.description, 'fr') for q in grade.get_questions_ordered()))
        for line in (lab.LABEL_USAGE, lab.RUN_QUIET_USAGE, lab.LEVEL_USAGE, 'stale pid file'):
            assert line in asked, line

    def test_strip_instructor(self, lab, data, tmp_pub_dir, tmp_path):
        from strip_instructor import strip_source
        result = strip_source((h.LAB_DIR / FILE).read_bytes())
        assert b'instructor(' not in result.data and result.calls == 25
        assert result.translations == result.calls  # the French of each solution goes with it
        assert all('_solve_scripts' in w for w in result.warnings), result.warnings
        stripped = tmp_path / 'linux_scripting1_stripped.py'
        stripped.write_bytes(result.data)
        spec = h.importlib.util.spec_from_file_location('linux_scripting1_stripped', stripped)
        module = h.importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        grade = h.run(module, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        assert h.totals(grade) == (0, TOTAL, 0)


def between(text, start, end):
    """*text* without what goes from *start* up to *end* (left in place)."""
    return text[:text.index(start)] + text[text.index(end):]


COUNT_IN_A_PIPE = r"""#!/bin/bash
dir=$1
total=0
find "$dir" -maxdepth 1 -type f -name "*@EXT@" | sort | while read -r f; do
    n=$(wc -l < "$f")
    echo "$n ${f##*/}"
    total=$((total + n))
done
echo "total: $total"
"""
INVENTORY_WITH_CUT = r"""#!/bin/bash
count=0
while read -r line || [ -n "$line" ]; do
    case $line in
        '' | '#'*) continue ;;
    esac
    name=$(echo "$line" | cut -d: -f1)
    address=$(echo "$line" | cut -d: -f2)
    role=$(echo "$line" | cut -d: -f3)
    note=$(echo "$line" | cut -d: -f4)
    echo "$name at $address: $role - $note"
    count=$((count + 1))
done < "$1"
echo "$count hosts"
"""
LIMITS_AS_TEXTS = ('[ "$1" -ge "$crit" ]', '[[ "$1" > "$crit" || "$1" == "$crit" ]]',
                   '[ "$1" -ge "$warn" ]', '[[ "$1" > "$warn" || "$1" == "$warn" ]]')
LOWEST_LIMIT_FIRST = ('"$1" -ge "$crit" ]; then\n    echo "CRITICAL - $1% (limit $crit%)"\n    exit 2\nelif [ "$1" -ge '
                      '"$warn" ]; then\n    echo "WARNING - $1% (limit $warn%)"\n    exit 1\n',
                      '"$1" -ge "$warn" ]; then\n    echo "WARNING - $1% (limit $warn%)"\n    exit 1\nelif [ "$1" -ge '
                      '"$crit" ]; then\n    echo "CRITICAL - $1% (limit $crit%)"\n    exit 2\n')

# the classic mistakes: (script, a wrong version of its reference script) -> the series it fails
MISTAKES = [
    ('show-args', lambda s: s.replace('for a in "$@"', 'for a in $@'), {'1', '2'}),
    ('show-args', lambda s: s.replace('for a in "$@"', 'for a in "$*"'), {'1', '2'}),
    ('show-args', lambda s: s.replace('echo "$i: [$a]"', 'echo $i: [$a]'), {'2'}),      # two blanks in a row
    ('mkname', lambda s: s.replace('"${base}_$n.log"', '"$base_$n.log"'), {'1', '2'}),
    ('mkname', lambda s: s.replace('$((n + 1))', '$n+1'), {'1', '2'}),
    ('label', lambda s: between(s, 'if [ "$#" -lt 2 ]', 'label=$1'), {'1', '2'}),
    ('label', lambda s: s.replace(' >&2', ''), {'1', '2'}),
    ('label', lambda s: s.replace('exit @USAGE@', 'exit 1'), {'1', '2'}),
    ('label', lambda s: s.replace('-lt 2', '-lt 1'), {'2'}),                             # the label alone
    ('label', lambda s: s.replace('wc -l < "$f"', 'wc -l "$f"'), {'1', '2'}),
    ('label', lambda s: s.replace('for f in "$@"', 'for f in $@'), {'1'}),               # a blank in a file name
    ('run-quiet', lambda s: s.replace(' > /dev/null 2>&1', ' > /dev/null'), {'1', '2'}),
    ('run-quiet', lambda s: s.replace('"$@" > /dev/null', '$@ > /dev/null'), {'1', '2'}),
    ('run-quiet', lambda s: s.replace('exit "$status"\n', ''), {'1', '2'}),
    ('run-quiet', lambda s: between(s, 'if [ "$#" -eq 0 ]', '"$@" > /dev/null'), {'1'}),
    ('filetype', lambda s: s.replace('if [ -L "$p" ]; then\n        kind="link"\n    elif [ -d "$p" ]; then\n'
                                     '        kind="directory"', 'if [ -d "$p" ]; then\n        kind="directory"\n'
                                     '    elif [ -L "$p" ]; then\n        kind="link"'), {'1'}),
    ('filetype', lambda s: s.replace('if [ -L "$p" ]; then\n        kind="link"\n    elif', 'if'), {'1'}),
    ('filetype', lambda s: s.replace('    echo "$p: $kind"\ndone\nexit "$status"',
                                     '    echo "$p: $kind"\n    [ "$kind" != missing ]\ndone'), {'1', '2'}),
    ('filetype', lambda s: s.replace('elif [ -f "$p" ] && [ -s "$p" ]; then', 'elif [ -f "$p" ]; then'), {'1'}),
    ('filetype', lambda s: s.replace('    elif [ -e "$p" ]; then\n        kind="other"\n', ''), {'2'}),
    ('filetype', lambda s: s.replace('"$p" ]', '$p ]'), {'1', '2'}),
    ('check-level', lambda s: s.replace('-ge', '-gt'), {'1'}),                           # the limits themselves
    ('check-level', lambda s: s.replace(*LIMITS_AS_TEXTS[:2]).replace(*LIMITS_AS_TEXTS[2:]), {'1', '2'}),
    ('check-level', lambda s: s.replace(*LOWEST_LIMIT_FIRST), {'1', '2'}),
    ('check-level', lambda s: between(s, 'case $1 in', 'if [ "$1" -ge "$crit" ]'), {'1', '2'}),
    ('check-level', lambda s: s.replace("'' | *[!0-9]*)", '*[!0-9]*)'), {'2'}),          # an empty argument
    ('check-level', lambda s: s.replace('[ "$#" -eq 1 ] || usage\n', ''), {'2'}),        # two arguments
    ('check-level', lambda s: s.replace('PERCENT"\n', 'PERCENT" >&2\n'), {'1', '2'}),
    ('check-pid', lambda s: between(s, 'if [ ! -f "$file" ]', 'pid=$(cat "$file")'), {'1'}),
    ('check-pid', lambda s: s.replace('[ -n "$pid" ] && kill -0 "$pid" 2> /dev/null', '[ -d "/proc/$pid" ]'), {'2'}),
    ('check-pid', lambda s: s.replace('[ -n "$pid" ] && kill -0 "$pid" 2> /dev/null', '[ -f "$file" ]'), {'2'}),
    ('check-pid', lambda s: s.replace('echo "stale pid file"\nexit 2', 'echo "stopped"\nexit 1'), {'2'}),
    ('kind', lambda s: s.replace('        .*) kind="hidden" ;;\n', '').replace(
        '        *) kind="other" ;;', '        .*) kind="hidden" ;;\n        *) kind="other" ;;'), {'2'}),
    ('kind', lambda s: s.replace('*.tar.gz |', '*.tar.gz* |'), {'2'}),
    ('kind', lambda s: s.replace('*.jpg | *.jpeg | *.png', '*jpg | *jpeg | *png'), {'2'}),
    ('kind', lambda s: s.replace(' | *.tgz', ''), {'1'}),
    ('kind', lambda s: s.replace('for name in "$@"', 'for name in $@'), {'1'}),
    ('count-lines', lambda s: s.replace('for f in "$dir"/*@EXT@; do', 'for f in $(ls "$dir"/*@EXT@); do'), {'1', '2'}),
    ('count-lines', lambda s: s.replace('    [ -f "$f" ] || continue\n', ''), {'1', '2'}),
    ('count-lines', lambda s: s.replace('[ -f "$f" ] || continue', '[ -e "$f" ] || continue'), {'2'}),
    ('count-lines', lambda s: s.replace('for f in "$dir"/*@EXT@', 'for f in $dir/*@EXT@'), {'2'}),
    ('count-lines', lambda s: s.replace('echo "$n ${f##*/}"', 'echo "$n $f"'), {'1', '2'}),
    ('count-lines', lambda s: COUNT_IN_A_PIPE, {'1', '2'}),
    ('inventory', lambda s: s.replace('read -r name', 'read name'), {'1'}),             # the backslashes
    ('inventory', lambda s: s.replace(' || [ -n "$name" ]', ''), {'2'}),                 # no newline at the end
    ('inventory', lambda s: s.replace("'' | '#'*) continue", "'#'*) continue"), {'1'}),  # the empty line
    ('inventory', lambda s: s.replace("'' | '#'*) continue", "'') continue"), {'1', '2'}),
    ('inventory', lambda s: s.replace('while IFS=: read', 'cat "$1" | while IFS=: read').replace('done < "$1"', 'done'),
     {'1', '2'}),
    ('inventory', lambda s: INVENTORY_WITH_CUT, {'1', '2'}),
    ('retry', lambda s: s.replace('    "$@"\n', '    $@\n'), {'1'}),
    ('retry', lambda s: s.replace('-ge "$max"', '-gt "$max"'), {'1', '2'}),
    ('retry', lambda s: s.replace('exit "$status"', 'exit 1'), {'1'}),                   # the status of the command
    ('retry', lambda s: s.replace('        echo "giving up after attempt $attempt"\n', ''), {'1', '2'}),
    ('each-host', lambda s: s.replace(' < /dev/null', ''), {'1', '2'}),
    ('each-host', lambda s: s.replace('while read -r host; do', 'for host in $(cat "$file"); do').replace(
        'done < "$file"', 'done'), {'1'}),                                               # a comment of several words
    ('each-host', lambda s: s.replace("'' | '#'*) continue", "'') continue"), {'1', '2'}),
    ('each-host', lambda s: s.replace('"$@" "$host"', '$@ $host'), {'2'}),
    ('parts', lambda s: s.replace('    case $p in\n        */*) dir=${p%/*} ;;\n        *) dir=. ;;\n    esac\n',
                                  '    dir=${p%/*}\n'), {'1'}),
    ('parts', lambda s: s.replace('    case $base in\n        *.*) stem=${base%.*} ext=${base##*.} ;;\n'
                                  '        *) stem=$base ext= ;;\n    esac\n',
                                  '    stem=${base%.*} ext=${base##*.}\n'), {'1', '2'}),
    ('parts', lambda s: s.replace('stem=${base%.*}', 'stem=${base%%.*}'), {'1'}),        # two extensions
    ('parts', lambda s: s.replace('case $base in', 'case $p in').replace('ext=${base##*.}', 'ext=${p##*.}'), {'2'}),
    ('parts', lambda s: s.replace('for p in "$@"', 'for p in $@'), {'2'}),
    ('settings', lambda s: s.replace(':-', '-'), {'2'}),                                 # a variable set to nothing
    ('settings', lambda s: s.replace(': "${APP_NAME:?APP_NAME is not set}"\n', ''), {'1', '2'}),
    ('settings', lambda s: s.replace('${APP_NAME:?', '${APP_NAME?'), {'2'}),
    ('slug', lambda s: s.replace('${s// /-}', '${s/ /-}'), {'1', '2'}),
    ('slug', lambda s: s.replace('s=${s,,}\n', ''), {'1', '2'}),
    ('slug', lambda s: s.replace('echo "${s// /-}"', "echo \"$s\" | tr -s ' ' '-'"), {'2'}),
    ('slug', lambda s: s.replace('s="$*"', 's=$1'), {'1', '2'}),
    ('pack', lambda s: s.replace('tar "${options[@]}" "${files[@]}"', 'tar ${options[@]} ${files[@]}'), {'1', '2'}),
    ('pack', lambda s: s.replace('if [ -e "$f" ]; then', 'if true; then'), {'1', '2'}),
    ('pack', lambda s: s.replace('if [ -e "$f" ]; then', 'if [ -e $f ]; then'), {'1', '2'}),
    ('pack', lambda s: s.replace('*.gz | *.tgz)', '*.gz)'), {'2'}),
    ('pack', lambda s: s.replace('    *.xz) options+=(-J) ;;\n', ''), {'2'}),
    ('pack', lambda s: between(s, 'if [ "${#files[@]}" -eq 0 ]', 'tar "${options[@]}"'), {'2'}),
    ('tally', lambda s: s[:s.rindex('done\n')] + 'done | sort\n', {'1', '2'}),
    ('tally', lambda s: s.replace('for w in "$@"', 'for w in $@'), {'2'}),
    ('tally', lambda s: "#!/bin/bash\nprintf '%s\\n' \"$@\" | sort | uniq -c | awk '{print $2, $1}'\n", {'1', '2'}),
    ('status-line', lambda s: s.replace('if [ -t 1 ]; then', 'if true; then'), {'1'}),
    ('status-line', lambda s: s.replace('if [ -t 1 ]; then', 'if false; then'), {'2'}),
    ('status-line', lambda s: s.replace('[ -t 1 ]', '[ -t 0 ]'), {'2'}),
    ('status-line', lambda s: s.replace('        *) colour=33 ;;\n', ''), {'2'}),
    ('status-line', lambda s: s.replace('"$*"', '"$1"'), {'1', '2'}),
    ('table', lambda s: s.replace('%8s', '%-8s'), {'1', '2'}),
    ('table', lambda s: s.replace('%-12s', '%-12.12s'), {'1'}),                          # a long name cut
    ('table', lambda s: s.replace('%-8s', '%-8.8s'), {'2'}),
    ('table', lambda s: s.replace('%-12s %-8s %8s', '%s\\t%s\\t%s'), {'1', '2'}),
    ('table', lambda s: s.replace("printf '%-12s %-8s %8s\\n' SERVICE STATE RESTARTS\n", ''), {'1', '2'}),
]


def test_each_mistake_changes_its_script(lab):
    for name, change, failing in MISTAKES:
        wrong = change(lab.SOLUTIONS[name])
        assert wrong != lab.SOLUTIONS[name] and wrong.startswith('#!/bin/bash\n'), name
        assert failing and failing <= {'1', '2'}
    assert {name for name, _, _ in MISTAKES} == set(lab.SOLUTIONS)
    assert len({change(lab.SOLUTIONS[name]) for name, change, _ in MISTAKES}) == len(MISTAKES)


@pytest.mark.skipif(not REAL_BASH, reason=SKIP_REASON)
class TestWithBash:
    """The reference scripts run by bash print what the Python references compute, in the hidden series (through
    the very check command of the evaluation, the run on a terminal included) and on the samples (through
    bash-check); the classic mistakes fail the series that were built to catch them."""

    def test_references(self, lab, tmp_path):
        for seed in range(8):
            d = draw(lab, seed)
            for m in lab.MACHINES:
                scripts = {s.name: lab.solution(s.name, d) for s in lab.SCRIPTS if s.machine == m}
                assert failing_cases(lab, d, m, scripts, tmp_path) == set(), (seed, m)

    def test_no_script(self, lab, data, tmp_path):
        for m in lab.MACHINES:
            assert failing_cases(lab, data, m, {}, tmp_path) == {c.key for c in lab.machine_cases(data, m)[4]}

    def test_bash_check(self, lab, tmp_path):
        for seed in range(3):
            d = draw(lab, seed)
            for m in lab.MACHINES:
                names = [e.name for e in lab.check_entries(d, m)]
                scripts = {s.name: lab.solution(s.name, d) for s in lab.SCRIPTS if s.machine == m}
                out, code = run_bash_check(lab, d, m, tmp_path, scripts)
                assert (out, code) == (''.join(f'{n}: OK\n' for n in names), 0), (seed, m, out)
                out, code = run_bash_check(lab, d, m, tmp_path, {})
                assert code == 1 and out.splitlines() == [
                    f'{e.name}: missing (write {tmp_path}/machine{e.program})' for e in lab.check_entries(d, m)]

    def test_bash_check_of_one_script(self, lab, data, tmp_path):
        scripts = {s.name: lab.solution(s.name, data) for s in lab.SCRIPTS if s.machine == 'files'}
        assert run_bash_check(lab, data, 'files', tmp_path, scripts, names=['retry']) == ('retry: OK\n', 0)
        out, code = run_bash_check(lab, data, 'files', tmp_path, scripts, names=['retry', 'label'])
        assert code == 1 and out.splitlines()[0] == 'retry: OK' and out.splitlines()[1].startswith('label: no such program')

    def test_a_script_that_is_not_executable(self, lab, data, tmp_path):
        scripts = {s.name: lab.solution(s.name, data) for s in lab.SCRIPTS if s.machine == 'build'}
        every = {c.key for c in lab.machine_cases(data, 'build')[4]}
        assert failing_cases(lab, data, 'build', scripts, tmp_path, mode=0o644) == every
        out, code = run_bash_check(lab, data, 'build', tmp_path, scripts, names=['slug'], mode=0o644)
        assert code == 1 and out.startswith('slug: DIFFERENT') and 'Permission denied' in out
        assert '+exit status 126' in out

    def test_a_script_that_never_ends(self, lab, data, tmp_path):
        # each run is stopped after 5 seconds (two runs here), and the check goes on
        endless = {'table': '#!/bin/bash\nsleep 60\n'}
        assert failing_cases(lab, data, 'monitor', endless, tmp_path, only='table') == {'table.1', 'table.2'}

    def test_what_a_student_changes_in_the_samples_does_not_change_the_check(self, lab, data, tmp_path):
        # bash-check works in a directory of its own, made from the script itself
        scripts = {s.name: lab.solution(s.name, data) for s in lab.SCRIPTS if s.machine == 'files'}
        out, code = run_bash_check(lab, data, 'files', tmp_path, scripts)
        assert code == 0 and '/home/admin/samples' not in ''.join(e.command for e in lab.check_entries(data, 'files'))

    @pytest.mark.parametrize('name, change, failing', MISTAKES)
    def test_mistakes(self, lab, tmp_path, name, change, failing):
        script = lab.SCRIPT[name]
        for seed in range(3):
            d = draw(lab, seed)
            failed = failing_cases(lab, d, script.machine, {name: fill(change(lab.SOLUTIONS[name]), d)}, tmp_path,
                                   only=name)
            assert {series_of(k) for k in failed} == failing, (seed, name)

    @pytest.mark.parametrize('name, change, failing', MISTAKES)
    def test_bash_check_shows_the_mistakes(self, lab, tmp_path, name, change, failing):
        # the samples hold the cases of both hidden series: bash-check is not OK for a classic mistake, also
        # for one that fails a single hidden series
        script = lab.SCRIPT[name]
        d = draw(lab, 5)
        names = [name, lab.TERMINAL_CHECK] if name == lab.TERMINAL else [name]
        out, code = run_bash_check(lab, d, script.machine, tmp_path, {name: fill(change(lab.SOLUTIONS[name]), d)},
                                   names=names)
        heads = verdicts(out, names)
        assert code == 1 and sorted(heads) == sorted(names), out
        assert any(v.startswith(('DIFFERENT', 'exit status')) for v in heads.values()), out


class TestReplay:
    """Live captures of live_review.py (2026-12-24, sysreseval/base13:1.38 under the Podman engine; the same runs
    gave the same verdicts with Kathara on Docker): tests/mock_data/linux-scripting1/<kind>.json. variants.json: a
    project whose scripts were written another way (a while loop with shift, printf, the command as the condition
    of an if, [[ ]] tests and patterns, cd and nullglob, a counted for loop, dirname and basename, tr, exec, echo
    -e, awk for the table) and five classic mistakes: label with $@ without its quotes (half: one series has a
    file name with a blank), check-level with -gt (half: one series holds each limit), check-pid testing
    /proc/PID without looking at the pid (half: one series has an empty pid file), each-host whose command reads
    the list (0), tally printing the keys of its associative array in bash's own order (0)."""

    def test_untouched(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'untouched')
        assert h.totals(grade) == (0, TOTAL, 0) and tuple(captured['total']) == (0, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'final')
        assert h.missing(grade) == [] and h.totals(grade) == (TOTAL, TOTAL, BONUS)
        assert tuple(captured['total']) == (TOTAL, BONUS)

    @pytest.mark.parametrize('part', list(PARTS))
    def test_each_solve_state(self, lab, part, tmp_pub_dir):
        grade, _, _ = h.replay_capture(lab, FILE, f'solve_{part}')
        assert h.by_part(grade) == {p: (PARTS[p] if p == part else 0) for p in PARTS}

    def test_variants(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'variants')
        assert {str(e.title): e.grade for e in grade.get_grade_list() if e.grade != e.max_grade} == {
            'label': 2, 'check_level': 2, 'check_pid': 2, 'each_host': 0, 'tally': 0}
        assert h.totals(grade) == (44, TOTAL, BONUS) and tuple(captured['total']) == (44, BONUS)

    def test_the_captures_are_of_several_instances(self, lab):
        kinds = ['untouched', 'final', 'variants'] + [f'solve_{p}' for p in PARTS]
        drawn = [json.loads(h.capture(FILE, k)['data'])['data'] for k in kinds]
        assert len({d['seed'] for d in drawn}) == len(kinds)
        for field, values in (('usage_status', lab.USAGE_STATUSES), ('warn', lab.WARN_LEVELS), ('ext', lab.EXTENSIONS)):
            assert len({d[field] for d in drawn}) > 1 and {d[field] for d in drawn} <= set(values)

    def test_one_script_broken(self, lab, tmp_pub_dir):
        # the second series of slug prints one more line: that element alone loses half of its points
        def mutate(machine, command, result):
            if machine != 'build':
                return result
            assert result[0].count('===SRE-CMD slug.2\n') == 1
            return result[0].replace('===SRE-CMD slug.2\n', '===SRE-CMD slug.2\none more line\n'), result[1]
        grade, _, _ = h.replay_capture(lab, FILE, 'final', mutate=mutate)
        assert h.missing(grade) == ['slug'] and h.totals(grade) == (TOTAL - 1, TOTAL, BONUS)

    def test_a_series_on_a_terminal_in_the_captures(self, lab, tmp_pub_dir):
        # the colours of status-line as the real terminal of the machine gave them
        captured = h.capture(FILE, 'final')
        (out, code), = [v for k, v in captured['outputs']['monitor 1'].items()]
        runs = pc.parse_runs(out)
        assert code == 0 and runs['status-line.2'].out.count(f'{lab.ESC}[0m] ') == 3
        assert lab.ESC not in runs['status-line.1'].out
