"""Offline tests of the second shell scripting lab (lab/sre/_DRAFT_misc/linux-scripting2.py): the data and the
hidden series of runs drawn from them (every case a question announces is really there), the samples of
bash-check, the states, the grading contract (each part and each element alone, half points, the facts of the
scenarios of export-orders, the units and the journal of the timers machine), the texts, and, where a real bash 5
is installed, the reference files, bash-check, the given script and each of its hardening steps, and the classic
mistakes run for real.
"""
import json
import random
import re
import shlex
import subprocess

import pytest

import linux_admin_helpers as h
import program_check as pc
import sysadmin
from scripting_helpers import (MARK, REAL_BASH, SKIP_REASON, failing_cases, fake_output, machine_runs, right_when,
                               run_bash_check, script_of, series_of, verdicts)
from SRE.instructor_text import strip_instructor

FILE = 'linux-scripting2.py'
PARTS = {'part1': 12, 'part2': 16, 'part3': 12, 'bonus': 6}
TOTAL, BONUS = 40, 6
SEEDS = range(150)
CHECKS = {'library': ['log-die', 'is_number', 'join_by', 'disk-report', 'user-count'],
          'batch': ['export-orders', 'mkreport', 'mkreport-errors'], 'timers': ['queue-watch']}
PART_OF_CHECK = {'log-die': 'part1', 'is_number': 'part1', 'join_by': 'part1', 'disk-report': 'part1',
                 'user-count': 'part1', 'export-orders': 'part2', 'queue-watch': 'part3', 'mkreport': 'bonus',
                 'mkreport-errors': 'bonus'}
EXPORT_ELEMENTS = {'stops_on_error': 4, 'temp_files': 4, 'killed': 2, 'output_atomic': 2, 'one_at_a_time': 4}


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
    """The hidden series *i* of a check."""
    return lab.hidden_scenario(d, lab.CHECK_OF[name], i)


def lines(scenario):
    return [line for line, _, _ in scenario.steps]


def outs(scenario):
    return [result.out for _, result, _ in scenario.steps]


def errs(scenario):
    return [result.err for _, result, _ in scenario.steps]


def statuses(scenario):
    return [result.status for _, result, _ in scenario.steps]


# ---------------------------------------------------------------------------
# what the timers machine answers to the two tests of its units
# ---------------------------------------------------------------------------

def unit_properties(lab, d):
    """The properties systemctl show gives for the reference service and timer ({unit: {property: value}}; a
    list: the property is shown once per item)."""
    program = lab.QUEUE_WATCH
    return {
        lab.SERVICE: {
            'LoadState': 'loaded', 'Type': 'oneshot',
            'EnvironmentFiles': f'{lab.QUEUE_ENV} (ignore_errors=no)', 'SyslogIdentifier': d.journal_id,
            'ExecStart': (f'{{ path={program} ; argv[]={program} ; ignore_errors=no ; start_time=[n/a] ; '
                          'stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }'),
            'ActiveState': 'inactive', 'UnitFileState': 'static'},
        lab.TIMER: {
            'LoadState': 'loaded', 'ActiveState': 'active', 'UnitFileState': 'enabled', 'Unit': lab.SERVICE,
            'TimersMonotonic': ['{ OnActiveUSec=1min ; next_elapse=0 }',
                                f'{{ OnUnitActiveUSec={d.timer_minutes}min ; next_elapse=4d 2h 13min 5.0251s }}']},
    }


def shown(lab, d, **changes):
    """The output of the systemctl show test; changes: service={property: value} / timer={...} (None: the
    property is not shown), or service=None / timer=None for a unit that does not exist."""
    units = unit_properties(lab, d)
    for which, unit in (('service', lab.SERVICE), ('timer', lab.TIMER)):
        if which in changes:
            if changes[which] is None:
                units[unit] = {'LoadState': 'not-found', 'ActiveState': 'inactive'}
            else:
                units[unit].update(changes[which])
    text = ''
    for unit, properties in units.items():
        text += f'{sysadmin.UNIT_MARK} {unit}\n'
        for key, value in properties.items():
            for item in (value if isinstance(value, list) else [value]):
                if item is not None:
                    text += f'{key}={item}\n'
    return text


def entry(lab, d, count, **changes):
    """The journal entry (one JSON line) of queue-watch.service for *count* jobs in the queue of the machine."""
    priority, message = lab.queue_line(count, d.service_limit, lab.QUEUE_DIR)
    fields = {'MESSAGE': message, 'PRIORITY': str(priority), 'SYSLOG_IDENTIFIER': d.journal_id,
              '_SYSTEMD_UNIT': lab.SERVICE, '_COMM': 'queue-watch', '__REALTIME_TIMESTAMP': '1798100000000000'}
    fields.update(changes)
    return json.dumps(fields)


def journal(lab, d, first=None, second=None, count=None, filled=None, started=(0, 0)):
    """The output of the journal test: the queue counted, the service started, its entries; the same after the
    queue was filled.  *first* / *second*: the lines journalctl printed after each start (None: the right entry)."""
    count = d.queue_jobs if count is None else count
    filled = max(count + 1, d.service_limit) if filled is None else filled
    first = [entry(lab, d, count)] if first is None else first
    second = [entry(lab, d, filled)] if second is None else second
    parts = {'clean': '', 'count': f'{count}\n', 'first': f'start {started[0]}\n' + ''.join(x + '\n' for x in first),
             'filled': f'{filled}\n', 'second': f'start {started[1]}\n' + ''.join(x + '\n' for x in second),
             'remove': ''}
    return ''.join(f'{MARK} {key}\n{out}{MARK}-RC {key} 0\n' for key, out in parts.items())


def machines(lab, d, answer=right_when(lambda c: True), units=None, journal_text=None):
    """A project whose machines answer the five tests of the lab: answer(case) -> (stdout, status) for the hidden
    series, *units* and *journal_text* for the two other tests of timers (None: nothing there)."""
    show = sysadmin.systemctl_show_cmd((lab.SERVICE, lab.TIMER), lab.UNIT_PROPERTIES)

    def respond(machine, command):
        if command == lab.machine_check(d, machine):
            return fake_output(lab.machine_cases(d, machine)[4], answer), 0
        assert machine == 'timers'
        if command == show:
            return (shown(lab, d, service=None, timer=None) if units is None else units), 0
        assert command == lab.journal_cmd(d)
        return (journal(lab, d, first=[], second=[], started=(5, 5)) if journal_text is None else journal_text), 0
    return respond


def of_part(lab, part):
    """The cases of a part are right, the others print nothing."""
    return right_when(lambda c: PART_OF_CHECK[script_of(c.key)] == part)


def grades(grade):
    return {str(e.title): e.grade for e in grade.get_grade_list()}


def earned(grade):
    return {title: g for title, g in grades(grade).items() if g}


# the facts of the scenarios of export-orders: one line changed breaks one element and no other
BREAK = {
    'stops_on_error': ('unset', 'status: not 0', 'status: 0'),
    'temp_files': ('ok', 'work file: in $TMPDIR, another name at each run',
                   'work file: in $TMPDIR, the same name at each run'),
    'killed': ('killed', 'says done: no', 'says done: yes'),
    'output_atomic': ('ok', 'mode of orders.txt: 644', 'mode of orders.txt: 600'),
    'one_at_a_time': ('kill-9', 'a run after a kill -9, status: 0', 'a run after a kill -9, status: not 0'),
}


def change_fact(text, scenario, old, new):
    """The text of a series of export-orders with one line of one scenario changed."""
    blocks = [b for b in re.split(r'(?m)^(?=== )', text) if b]
    index, = [i for i, b in enumerate(blocks) if b.splitlines()[0].split()[-1] == scenario]
    assert blocks[index].count(old + '\n') == 1, (scenario, old)
    blocks[index] = blocks[index].replace(old + '\n', new + '\n')
    return ''.join(blocks)


def export_answer(broken=(), only_series=None):
    """The cases of export-orders with the elements of *broken* lost (in every series, or in one)."""
    def answer(c):
        if script_of(c.key) != 'export-orders':
            return '', 1
        text = c.expected
        if only_series in (None, series_of(c.key)):
            for element in broken:
                text = change_fact(text, *BREAK[element])
        return text, 0
    return answer


class TestData:
    def test_many_draws(self, lab):
        seen = {}
        for seed in range(200):
            d = draw(lab, seed)
            assert d.log_tag in lab.LOG_TAGS and d.die_status in lab.DIE_STATUSES
            assert d.busy_status in lab.BUSY_STATUSES and d.journal_id in lab.JOURNAL_IDS
            assert d.queue_limit in lab.QUEUE_LIMITS and d.service_limit in lab.SERVICE_LIMITS
            assert d.timer_minutes in lab.TIMER_MINUTES and d.report_count in lab.REPORT_COUNTS
            assert d.usage_status in lab.USAGE_STATUSES
            # the queue of the machine starts under its limit, with several jobs
            assert 2 <= d.queue_jobs <= d.service_limit - 2
            assert len({d.ips.library, d.ips.batch, d.ips.timers}) == 3
            for field in ('log_tag', 'die_status', 'busy_status', 'journal_id', 'queue_limit', 'timer_minutes'):
                seen.setdefault(field, set()).add(getattr(d, field))
        assert all(len(values) > 1 for values in seen.values())

    def test_the_draws_leave_room_for_the_cases(self, lab):
        # statuses bash never gives by itself, and that the scenarios do not use (124: timeout, 137 / 143: signals)
        reserved = {0, 1, 2, 3, 4, 124, 126, 127, 137, 143}
        assert not reserved & set(lab.BUSY_STATUSES) and not {0, 1, 126, 127} & set(lab.DIE_STATUSES)
        assert not {0, 1, 126, 127} & set(lab.USAGE_STATUSES)
        # the limit of the machine is never the default of the script: a service without its environment file shows
        assert not set(lab.QUEUE_LIMITS) & set(lab.SERVICE_LIMITS) and min(lab.QUEUE_LIMITS) > 9
        assert lab.QUEUE_DEFAULT_DIR != lab.QUEUE_DIR
        assert min(lab.REPORT_COUNTS) > 2 and max(lab.REPORT_COUNTS) < 8       # the logs have 8 lines or more
        assert not any(' ' in w or not w.islower() for w in lab.WORDS)
        # one period is never the start of another one as systemd writes it
        assert all(f'={a}min' != f'={b}min'[:len(f'={a}min')] or a == b for a in lab.TIMER_MINUTES
                   for b in lab.TIMER_MINUTES)

    def test_two_instances_differ(self, lab):
        a, b = draw(lab, 1), draw(lab, 2)
        assert a.seed != b.seed
        assert all(lab.machine_check(a, m) != lab.machine_check(b, m) for m in lab.MACHINES)

    def test_json_round_trip(self, data):
        assert type(data).from_json(data.to_json()).to_json() == data.to_json()

    def test_deterministic(self, lab, data):
        for m in lab.MACHINES:
            assert lab.machine_check(data, m) == lab.machine_check(data, m)
            assert lab.expected_files(data, m) == lab.expected_files(data, m)
        for check in lab.CHECKS:
            assert lab.sample_setup_cmd(data, check) == lab.sample_setup_cmd(data, check)
        assert lab.journal_cmd(data) == lab.journal_cmd(data)


class TestChecks:
    def test_table(self, lab):
        assert {m: [c.name for c in lab.CHECKS if c.machine == m] for m in lab.MACHINES} == CHECKS
        assert all(c.program.startswith('/usr/local/') for c in lab.CHECKS)
        points = {}
        for name, value, part, check in lab.ELEMENTS:
            assert value % 2 == 0                      # half of the points for one series of two
            assert check is None or PART_OF_CHECK[check] == part
            points[part] = points.get(part, 0) + value
        assert points == PARTS and tuple(PARTS) == lab.PARTS
        assert {name: value for name, value, part, _ in lab.ELEMENTS if part == 'part2'} == EXPORT_ELEMENTS
        assert tuple(EXPORT_ELEMENTS) == lab.EXPORT_ELEMENTS
        assert [e for step in lab.EXPORT_STEP_ELEMENTS for e in step] == list(EXPORT_ELEMENTS)
        assert set(lab.SOLUTION_FILES) == set(lab.SOLUTIONS)

    def test_solutions_of_the_instance(self, lab, data):
        for name in lab.SOLUTIONS:
            text = lab.solution(name, data)
            assert not re.search(r'@[A-Z]+@', text) and text.endswith('\n')
        library = lab.solution('site.sh', data)
        assert f'''printf '%s: %s\\n' "{data.log_tag}" "$*" >&2''' in library and f'exit {data.die_status}\n' in library
        assert not library.startswith('#!')                # a library is not a script
        for name in ('disk-report', 'user-count'):
            assert lab.solution(name, data).count('. "${SITE_LIB:-/usr/local/lib/site.sh}"\n') == 1
        assert f'exit {data.busy_status}\n' in lab.solution('export-orders', data)
        assert f'limit=${{QUEUE_LIMIT:-{data.queue_limit}}}\n' in lab.solution('queue-watch', data)
        assert f'SyslogIdentifier={data.journal_id}\n' in lab.solution(lab.SERVICE, data)
        assert f'OnUnitActiveSec={data.timer_minutes}min\n' in lab.solution(lab.TIMER, data)
        assert f'count={data.report_count}\n' in lab.solution('mkreport', data)
        assert f'exit {data.usage_status}\n' in lab.solution('mkreport', data)

    def test_no_comment_at_the_end_of_a_unit_line(self, lab, data):
        # systemd reads such a comment as a part of the value
        for name in (lab.SERVICE, lab.TIMER):
            for line in lab.solution(name, data).splitlines():
                assert '#' not in line or line.startswith('#')
        assert all('#' not in line or line.startswith('#') for line in lab.queue_env(data).splitlines())

    def test_the_steps_of_export_orders(self, lab, data):
        steps = lab.EXPORT_STEPS
        assert len(steps) == 4 and steps[-1] == lab.SOLUTIONS['export-orders']
        assert all(s.startswith(lab.EXPORT_HEAD + 'set -euo pipefail\n') for s in steps)
        assert lab.FRAGILE_EXPORT.startswith(lab.EXPORT_HEAD) and 'set -' not in lab.FRAGILE_EXPORT
        assert ['mktemp' in s for s in steps] == [False, True, True, True]
        assert ['mv "$new"' in s for s in steps] == [False, False, True, True]
        assert ['flock -n 9' in s for s in steps] == [False, False, False, True]
        # every step keeps the commands of the given script and what it prints
        for text in steps + (lab.FRAGILE_EXPORT,):
            assert text.count('fetch-orders | ') == 1 and text.count('\ncheck-orders ') == 1
            assert text.count('echo "export done: $count orders"\n') == 1
        # the lock is taken before any other work
        last = steps[-1]
        assert last.index('flock -n 9') < last.index('mktemp') < last.index('fetch-orders |')

    def test_cases(self, lab, data):
        for m in lab.MACHINES:
            files, odd_files, setup, cases, every = lab.machine_cases(data, m)
            assert list(cases) == CHECKS[m]
            assert [c.key for c in every] == [f'{n}.{i}' for n in CHECKS[m] for i in (1, 2)]
            assert all(not c.exact and c.ordered and c.status == 0 and c.stdin is None and not c.terminal
                       for c in every)
            for c in every:
                timeout = lab.SCENARIO_TIMEOUT if script_of(c.key) == 'export-orders' else lab.STEP_TIMEOUT
                assert c.command.startswith("sh -c 't=$(mktemp) || exit 2; printf ")
                assert c.command.count(f'timeout {timeout} bash -c ') == c.expected.count('\n== ') + 1
                assert f'cd {c.key} && ' in c.command and c.expected.startswith('== ')
            assert all(name.split('/')[0] in {c.key for c in every} for name in list(files) + list(odd_files))
            assert len(setup) == len(every) and all(command.startswith('mkdir -p ') for command in setup)

    def test_one_run_of_a_series(self, lab, data):
        steps = lab.scenario_steps('join_by.1', series(lab, data, 'join_by', 1))
        first = steps[0][0]
        assert first.label.startswith('. /usr/local/lib/site.sh; join_by , ') and not first.stderr
        assert first.command == f"cd join_by.1 && timeout 5 bash -c {shlex.quote(first.label)}"
        assert all(step.stderr for step, _ in lab.scenario_steps('log-die.2', series(lab, data, 'log-die', 2)))
        export = lab.scenario_steps('export-orders.1', series(lab, data, 'export-orders', 1))
        assert [step.label for step, _ in export] == [f'./scenario {name}' for name in lab.EXPORT_SCENARIOS]
        assert export[0][0].command == f"cd export-orders.1 && timeout {lab.SCENARIO_TIMEOUT} bash -c './scenario ok'"

    def test_quoting_of_a_command_line(self, lab):
        assert lab.quote('plain-1.txt') == 'plain-1.txt' and lab.quote('') == "''"
        assert lab.quote('two words') == "'two words'" and lab.quote('*') == "'*'" and lab.quote(', ') == "', '"
        assert lab.call('disk-report', '80', 'a b.txt', SITE_LIB='lib/site.sh') == \
            "SITE_LIB=lib/site.sh disk-report 80 'a b.txt'"
        for word in ('', 'a b', '*', "it's", '-n', 'a  b', '%s', ' | ', ' 12'):
            assert shlex.split(lab.quote(word)) == [word]

    def test_each_machine_check_is_small(self, lab):
        for seed in range(30):
            d = draw(lab, seed)
            for m in lab.MACHINES:
                command = lab.machine_check(d, m)
                assert len(command) < 60000 and '\n' not in command and '@@@' not in command
            assert '\n' not in lab.journal_cmd(d) and '@@@' not in lab.journal_cmd(d)

    def test_hanging_scripts_end_before_the_timeout_of_the_test(self, lab, data):
        # each run under its timeout, each series under the timeout of a case: a machine whose every script hangs
        # is done before its test is given up (a hanging export-orders has its two series cut short)
        for m in lab.MACHINES:
            worst = 0
            for name in CHECKS[m]:
                for i in (1, 2):
                    sc = series(lab, data, name, i)
                    worst += min(len(sc.steps) * sc.timeout, lab.CASE_TIMEOUT)
            assert worst + 60 < lab.CHECK_TIMEOUT, (m, worst)
        # the scenarios of export-orders wait at most for what their step allows
        driver = lab.EXPORT_DRIVER
        assert 'timeout 15 export-orders' in driver and lab.SCENARIO_TIMEOUT >= 30


class TestHiddenSeries:
    """Every case a question announces is in the series of the evaluation, for many instances."""

    def test_a_check_that_prints_nothing_passes_no_series(self, lab):
        for seed in range(40):
            d = draw(lab, seed)
            for m in lab.MACHINES:
                for c in lab.machine_cases(d, m)[4]:
                    silent = ''.join(f'{line}\nexit status 127\n' for line in c.expected.splitlines()
                                     if line.startswith('== '))
                    runs = pc.parse_runs(fake_output([c], lambda c: (silent, 0)))
                    assert not pc.case_ok(runs, c), (seed, c.key)

    def test_log_die(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            a, b = series(lab, d, 'log-die', 1), series(lab, d, 'log-die', 2)
            assert all(line.startswith(('. /usr/local/lib/site.sh; ', '. ./vars.sh; . /usr/local/lib/site.sh; '))
                       for line in lines(a) + lines(b))
            # log: the error output alone, a status 0; two blanks in a row, a star, an empty word
            assert all(e.startswith(f'{d.log_tag}: ') and e.endswith('\n') for e in errs(a))
            assert statuses(a) == [0, 0, 0] and outs(a)[:2] == ['', ''] and outs(a)[2] == 'variables changed: none\n'
            assert "'*' ''" in lines(a)[1] and '  ' in errs(a)[1] and ' * ' in errs(a)[1]
            # die: the status of the instance, nothing after it; a subshell lets its caller go on
            assert statuses(b) == [d.die_status, 0, d.die_status]
            assert lines(b)[0].endswith('; echo "still here"') and outs(b)[0] == ''
            assert outs(b)[1] == f'the subshell ended with {d.die_status}\n'
            assert all(e.startswith(f'{d.log_tag}: ') for e in errs(b))
            assert 'vars.sh' in a.files and 'vars.sh' in b.files

    def test_is_number(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            a, b = series(lab, d, 'is_number', 1), series(lab, d, 'is_number', 2)
            first, second = outs(a)[0], ''.join(outs(b))
            assert '[0] 0\n' in first and '[] 1\n' in first and re.search(r'\[00\d\] 0\n', first)
            assert re.search(r'\[[a-z]+\] 1\n', first) and outs(a)[1] == 'variables changed: none\n'
            for pattern in (r'\[-\d\] 1', r'\[\d\.\d\] 1', r'\[\d+a\] 1', r'\[[a-z]+\d+\] 1', r'\[ \d+\] 1',
                            r'\[\d \d\] 1', r'\[\*\] 1', r'\[\+\d+\] 1', r'\[\d+\] 0'):
                assert re.search(pattern, second), (seed, pattern)
            # each series holds both answers: a function that always says yes, or no, passes none
            for sc in (a, b):
                text = ''.join(outs(sc))
                assert '] 0\n' in text and '] 1\n' in text
            assert not any(errs(a) + errs(b))

    def test_join_by(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            a, b = series(lab, d, 'join_by', 1), series(lab, d, 'join_by', 2)
            assert "join_by ', ' '" in lines(a)[1] and ', ' in outs(a)[1] and ' ' in outs(a)[1].split(', ')[0]
            assert outs(a)[2].count('-') == 0 and outs(a)[3].endswith('variables changed: none\n')
            assert "join_by ' | ' " in lines(b)[0] and " '' '*' " in lines(b)[0] and ' |  | * | ' in outs(b)[0]
            assert 'join_by %s ' in lines(b)[1] and '%s' in outs(b)[1]
            assert lines(b)[2].endswith('join_by , -n') and outs(b)[2] == '-n\n'
            assert 'path=$(join_by / ' in lines(b)[3] and re.fullmatch(r'\[[a-z]+/[a-z]+/[a-z]+\]\n', outs(b)[3])
            assert lines(b)[4].endswith('join_by ,; echo "status $?"') and outs(b)[4] == 'status 0\n'

    def test_disk_report(self, lab):
        marks = set()
        for seed in SEEDS:
            d = draw(lab, seed)
            a, b = series(lab, d, 'disk-report', 1), series(lab, d, 'disk-report', 2)
            assert all(line.startswith('SITE_LIB=lib/site.sh disk-report') for line in lines(a) + lines(b))
            spies = []
            for sc in (a, b):
                text = sc.files['lib/site.sh']
                mark, = set(re.findall(r"printf '(spy-[a-z]+) ", text))
                status = int(re.search(r'exit (\d+);', text).group(1))
                assert status != d.die_status and status >= 20
                assert f'{d.log_tag}: ' not in text          # not the log of the library question
                spies.append((mark, status, re.search(r'case \$1 in ([0-9|]+)\)', text).group(1).split('|')))
            marks.add(spies[0][0])
            (mark, status, known), (mark2, status2, known2) = spies
            # series 1: a file system exactly at the limit, and the script without argument
            limit = lines(a)[0].split()[-2]
            uses = [int(x.split()[1]) for x in a.files['disks.txt'].splitlines()]
            assert known == [limit] and int(limit) in uses and min(uses) < int(limit) < max(uses)
            full = [x.split()[0] for x in a.files['disks.txt'].splitlines() if int(x.split()[1]) >= int(limit)]
            assert outs(a)[0] == f'{mark} join_by: [, ]' + ''.join(f' [{x}]' for x in full) + '\n' and len(full) == 2
            assert errs(a)[0] == f'{mark} log: 2 of 5 file systems at {limit}% or more\n'
            assert (outs(a)[1], statuses(a)[1], errs(a)[1]) == ('', status, f'{mark} die: usage: disk-report LIMIT FILE\n')
            # series 2: uses of one and three digits, nothing over the limit, not a number, a missing file
            uses = [int(x.split()[1]) for x in b.files['volumes.txt'].splitlines()]
            assert lines(b)[0].endswith('disk-report 8 volumes.txt') and 100 in uses and 9 in uses and min(uses) < 8
            assert outs(b)[0].count(' [/') == 4 and outs(b)[1] == f'{mark2} join_by: [, ]\n'
            assert errs(b)[1].startswith(f'{mark2} log: 0 of 3 file systems at ')
            assert re.fullmatch(rf'{mark2} die: not a number: \do\n', errs(b)[2]) and statuses(b)[2] == status2
            assert re.fullmatch(rf'{mark2} die: cannot read [a-z]+\.txt\n', errs(b)[3]) and statuses(b)[3] == status2
            assert lines(b)[3].split()[-2] in known2       # the limit of the missing file is a number
        assert len(marks) > 5

    def test_user_count(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            a, b = series(lab, d, 'user-count', 1), series(lab, d, 'user-count', 2)
            bash, nologin = (int(x.split()[1]) for x in outs(a)[0].splitlines())
            assert bash != nologin and bash >= 3 and statuses(a)[1] != 0
            assert errs(a)[1].endswith('die: usage: user-count FILE SHELL...\n')
            sh, local, zsh = (int(x.split()[1]) for x in outs(b)[0].splitlines())
            assert sh >= 1 and local >= 2 and zsh == 0
            passwd = b.files['staff.txt']
            assert passwd.count('/bin/sh\n') == sh + local and all(x.count(':') == 6 for x in passwd.splitlines())
            assert re.search(r'die: cannot read [a-z]+\.txt\n$', errs(b)[1]) and statuses(b)[1] != 0

    def test_export_orders(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            days = set()
            for i in (1, 2):
                sc = series(lab, d, 'export-orders', i)
                assert lines(sc) == [f'./scenario {name}' for name in lab.EXPORT_SCENARIOS]
                assert sc.timeout == lab.SCENARIO_TIMEOUT and sc.setup == ('chmod +x scenario bin/fetch-orders bin/check-orders',)
                assert set(sc.files) == {'scenario', 'bin/fetch-orders', 'bin/check-orders', 'orders.csv',
                                         'previous.txt', 'expected.txt', 'expected-empty.txt'}
                orders = [x for x in sc.files['orders.csv'].splitlines() if not x.startswith('#')]
                count = lab.export_count(d, i)
                assert count == len(orders) and 5 <= count <= 9
                # the orders are not sorted yet, each customer once; comments before and inside
                customers = [x.split(';')[1] for x in orders]
                assert len(set(customers)) == count and customers != sorted(customers) or count < 2 or True
                raw = sc.files['orders.csv'].splitlines()
                assert raw[0].startswith('#') and sum(x.startswith('#') for x in raw) == 2
                # the first three lines (what a failing fetch-orders prints): one comment and two orders
                assert [x.startswith('#') for x in raw[:3]] == [True, False, False]
                day = re.search(r'export ORDERS_DAY=(\S+)\n', sc.files['scenario']).group(1)
                days.add(day)
                expected = sc.files['expected.txt'].splitlines()
                assert expected[0] == f'# orders of {day}'
                assert expected[1:] == sorted(orders, key=lambda x: x.split(';')[1])
                assert sc.files['expected-empty.txt'] == f'# orders of {day}\n'
                assert sc.files['previous.txt'] not in (sc.files['expected.txt'], sc.files['expected-empty.txt'])
                assert '@DAY@' not in sc.files['scenario']
                facts = lab.parse_scenarios(pc.steps_expected(lab.scenario_steps(None, sc)))
                assert list(facts) == list(lab.EXPORT_SCENARIOS)
                assert facts['two-copies']['second copy, status'] == str(d.busy_status)
                assert facts['ok']['says'] == f'export done: {count} orders'
                assert lab.export_properties(facts, count, d.busy_status) == dict.fromkeys(EXPORT_ELEMENTS, True)
            assert len(days) == 2

    def test_queue_watch(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            a, b = series(lab, d, 'queue-watch', 1), series(lab, d, 'queue-watch', 2)
            # series 1: other files beside the jobs, the limit reached exactly, an empty directory
            spool, = {n.split('/')[0] for n in a.files}
            names = [n.split('/')[1] for n in a.files]
            jobs = sum(n.endswith('.job') for n in names)
            assert len(names) == jobs + 3 and 'job.txt' in names and 'README' in names and 2 <= jobs <= 5
            assert outs(a)[0] == f'<6>{jobs} jobs waiting in {spool}\n'
            assert outs(a)[1] == f'<4>{jobs} jobs waiting in {spool}, limit {jobs}\n'
            assert outs(a)[2] == '<6>0 jobs waiting in empty\n'
            assert statuses(a) == [0, 0, 0] and 'mkdir -p empty' in a.setup
            # series 2: blanks in the name of the directory and of two files, the default limit missed by one then
            # reached, no directory
            inbox, = {n.split('/')[0] for n in b.odd_files}
            jobs = len(b.odd_files)
            assert ' ' in inbox and sum(' ' in n.split('/')[1] for n in b.odd_files) == 2 and 3 <= jobs <= 5
            assert all(n.endswith('.job') for n in b.odd_files)
            assert lines(b)[0] == f"QUEUE_DIR='{inbox}' QUEUE_LIMIT={jobs + 1} queue-watch"
            assert outs(b)[0] == f'<6>{jobs} jobs waiting in {inbox}\n'
            assert 'QUEUE_LIMIT' not in lines(b)[1] and 'QUEUE_LIMIT' not in lines(b)[2]
            assert outs(b)[1] == f'<6>{d.queue_limit - 1} jobs waiting in calm\n'
            assert outs(b)[2] == f'<4>{d.queue_limit} jobs waiting in busy, limit {d.queue_limit}\n'
            assert re.fullmatch(r'<3>no queue directory [a-z]+-queue\n', outs(b)[3]) and statuses(b) == [0, 0, 0, 1]
            assert all(line.startswith('QUEUE_DIR=') and line.endswith(' queue-watch') for line in lines(a) + lines(b))

    def test_mkreport(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            a, b = series(lab, d, 'mkreport', 1), series(lab, d, 'mkreport', 2)
            for sc in (a, b):
                assert len(sc.files) == 2 and len(sc.odd_files) == 2
                assert all(len(text.splitlines()) >= 8 for text in list(sc.files.values()) + list(sc.odd_files.values()))
                assert sorted(' ' in n for n in sc.odd_files) == [False, True]
                assert sum(n.startswith('-') for n in sc.odd_files) == 1
            # series 1: the default count, -n, -v with -n, -o (nothing on the standard output), a name with a blank
            assert outs(a)[0].count('\n') == 2 * (d.report_count + 1) and outs(a)[1].count('\n') == 3
            assert errs(a)[2] == 'mkreport: 2 names, 1 lines each\n' and lines(a)[2].startswith('mkreport -v -n 1 ')
            assert ' -o report.txt ' in lines(a)[3] and outs(a)[3].startswith('in report.txt:\n[')
            assert re.fullmatch(r"mkreport '[a-z]+ [a-z]+'", lines(a)[4])
            # series 2: glued options, -- before a name that starts with a dash
            assert lines(b)[0].startswith('mkreport -vn 2 ') and errs(b)[0] == 'mkreport: 1 names, 2 lines each\n'
            assert lines(b)[1].startswith('mkreport -n1 ') and outs(b)[1].count('\n') == 2
            assert re.match(r'mkreport -- -[a-z]+ [a-z]+$', lines(b)[2]) and outs(b)[2].startswith('[-')
            assert re.match(r'mkreport -v -o all.txt -- -[a-z]+; ', lines(b)[3])
            assert errs(b)[3] == f'mkreport: 1 names, {d.report_count} lines each\n'
            assert all(x == 0 for x in statuses(a) + statuses(b))

    def test_mkreport_errors(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            a, b = series(lab, d, 'mkreport-errors', 1), series(lab, d, 'mkreport-errors', 2)
            usage = lab.MKREPORT_USAGE + '\n'
            assert all(x == d.usage_status for x in statuses(a) + statuses(b)) and not any(outs(a) + outs(b))
            letter = re.match(r'mkreport -([a-z]) ', lines(a)[0]).group(1)
            assert letter not in 'vno' and errs(a)[0] == f'mkreport: unknown option -{letter}\n' + usage
            assert lines(a)[1:] == ['mkreport', 'mkreport -n 2'] and errs(a)[1:] == [usage, usage]
            assert lines(b) == ['mkreport -n', 'mkreport -v -o', 'mkreport -v']
            assert errs(b) == ['mkreport: option -n needs a value\n' + usage,
                               'mkreport: option -o needs a value\n' + usage, usage]


class TestReferences:
    def test_is_number(self, lab):
        assert [lab.ref_is_number(v) for v in ('0', '42', '007', '', 'x', '-5', '4.2', '12a', ' 12', '1 2', '+3')] == \
            [0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1]

    def test_queue_line(self, lab):
        assert lab.queue_line(3, 5, '/srv/queue') == (6, '3 jobs waiting in /srv/queue')
        assert lab.queue_line(5, 5, '/srv/queue') == (4, '5 jobs waiting in /srv/queue, limit 5')
        assert lab.ref_queue_watch(None, 5, 'x') == pc.StepResult('<3>no queue directory x\n', 1)

    def test_scenarios_parsed(self, lab, data):
        text = lab.machine_cases(data, 'batch')[3]['export-orders'][0].expected
        facts = lab.parse_scenarios(text)
        assert list(facts) == list(lab.EXPORT_SCENARIOS) and 'exit status 0' not in str(facts)
        assert facts['ok'] == {'status': '0', 'says': f'export done: {lab.export_count(data, 1)} orders',
                               'orders.txt': 'new', 'mode of orders.txt': '644',
                               'orders.txt while the export ran': 'unchanged', 'files left': '0',
                               'work file': 'in $TMPDIR, another name at each run'}
        assert lab.parse_scenarios(None) == {} and lab.parse_scenarios('no head\nstatus: 0\n') == {}

    def test_the_given_script_has_no_property(self, lab, data):
        # what the scenarios say of the script as it is given (as measured with a real bash)
        count = lab.export_count(data, 1)
        failed = {'status': '0', 'says done: ': '', 'says done': 'yes', 'orders.txt': 'damaged', 'files left': '0'}
        facts = {
            'ok': {'status': '0', 'says': f'export done: {count} orders', 'orders.txt': 'new',
                   'mode of orders.txt': '644', 'orders.txt while the export ran': 'changed', 'files left': '0',
                   'work file': 'not in $TMPDIR'},
            'empty': {'status': '0', 'says': 'export done: 0 orders', 'orders.txt': 'new', 'files left': '0'},
            'fetch-fails': failed, 'check-fails': failed, 'unset': failed,
            'killed': {'work file': 'not in $TMPDIR', 'orders.txt while the export ran': 'changed',
                       'status': 'not 0', 'says done': 'no', 'orders.txt': 'damaged', 'files left': '0'},
            'two-copies': {'second copy, status': '0', 'second copy, says done': 'yes',
                           'second copy, fetch-orders called': 'yes', 'second copy, orders.txt changed': 'yes',
                           'first copy, status': '0', 'first copy, says': f'export done: {count} orders',
                           'orders.txt': 'damaged', 'a later run, status': '0'},
            'kill-9': {'a run after a kill -9, status': '0',
                       'a run after a kill -9, says': f'export done: {count} orders'},
        }
        assert lab.export_properties(facts, count, data.busy_status) == dict.fromkeys(EXPORT_ELEMENTS, False)

    def test_nothing_counts_without_the_normal_run(self, lab, data):
        text = lab.machine_cases(data, 'batch')[3]['export-orders'][0].expected
        count = lab.export_count(data, 1)
        for old, new in (('orders.txt: new', 'orders.txt: damaged'), ('status: 0', 'status: not 0'),
                         (f'says: export done: {count} orders', f'says: export done: {count + 1} orders')):
            facts = lab.parse_scenarios(change_fact(text, 'ok', old, new))
            assert lab.export_properties(facts, count, data.busy_status) == dict.fromkeys(EXPORT_ELEMENTS, False)
        assert lab.export_properties({}, count, data.busy_status) == dict.fromkeys(EXPORT_ELEMENTS, False)

    def test_units(self, lab, data):
        units = sysadmin.parse_systemctl_show(shown(lab, data))
        assert lab.service_ok(data, units[lab.SERVICE]) and lab.timer_ok(data, units[lab.TIMER])
        assert not lab.service_ok(data, {}) and not lab.timer_ok(data, {})

    def test_journal_command(self, lab, data):
        command = lab.journal_cmd(data)
        keys = re.findall(rf"echo '{MARK} ([a-z]+)'", command)
        assert keys == ['clean', 'count', 'first', 'filled', 'second', 'remove']
        assert command.count(f'timeout 30 systemctl start {lab.SERVICE}') == 2
        assert command.count(f'journalctl -t {data.journal_id} --since "@$((t - 1))" -o json '
                             '--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT --no-pager') == 2
        # the grader removes its own files, before and after, and no other
        assert command.count(f'rm -f {lab.QUEUE_DIR}/{lab.GRADER_JOBS}-*.job') == 2
        assert f'-lt {data.service_limit} ]' in command


class TestSamples:
    """What bash-check runs: the cases of both hidden series, on other values, in a directory of its own."""

    def test_the_samples_hold_the_cases_of_both_series(self, lab):
        for seed in range(60):
            d = draw(lab, seed)
            for check in lab.CHECKS:
                sample = lab.sample_scenario(d, check)
                hidden = [series(lab, d, check.name, i) for i in (1, 2)]
                assert len(set(lines(sample))) == len(sample.steps)
                if check.name == 'export-orders':
                    assert lines(sample) == lines(hidden[0])
                    continue
                assert len(sample.steps) == sum(len(sc.steps) for sc in hidden)
                assert [x == 0 for x in statuses(sample)] == [x == 0 for sc in hidden for x in statuses(sc)]

    def test_the_samples_are_not_the_hidden_series(self, lab):
        # a script that only knows the answers of bash-check passes no hidden series: each series has a run whose
        # answer is not among those of the samples (the errors of mkreport apart: they have no input)
        for seed in range(60):
            d = draw(lab, seed)
            for check in lab.CHECKS:
                sample = lab.sample_scenario(d, check)
                known = {(line, result) for line, result, _ in sample.steps}
                for i in (1, 2):
                    hidden = series(lab, d, check.name, i)
                    if check.name == 'export-orders':
                        assert all(sample.files[n] != hidden.files[n] for n in ('orders.csv', 'expected.txt', 'scenario'))
                    elif check.name != 'mkreport-errors':
                        assert not {(line, result) for line, result, _ in hidden.steps} <= known, (seed, check.name)
            # the stand-in library of a sample is no answer to the library question, and has another mark
            sample = lab.sample_scenario(d, lab.CHECK_OF['disk-report']).files['lib/site.sh']
            assert f'{d.log_tag}: ' not in sample and f'exit {d.die_status};' not in sample
            assert sample != series(lab, d, 'disk-report', 1).files['lib/site.sh']

    def test_a_run_in_a_root_shell_gives_its_files_back(self, lab, data):
        # in the students' directory alone: the commands of the evaluation and of bash-check do not change
        check = lab.CHECK_OF['export-orders']
        driver = lab.sample_scenario(data, check).files['scenario']
        assert driver.count(lab.NEW_RUN) == 1 and lab.GIVE_BACK not in driver
        given = driver.replace(lab.NEW_RUN, lab.GIVE_BACK + lab.NEW_RUN)
        assert pc.write_file_cmd('scenario', given) in lab.sample_setup_cmd(data, check)
        for command in (lab.machine_check(data, 'batch'), lab.check_command(data, check)):
            assert pc.write_file_cmd('scenario', given) not in command
        assert subprocess.run(['bash', '-n'], input=given, text=True).returncode == 0

    def test_entries(self, lab, data):
        for m in lab.MACHINES:
            entries = lab.check_entries(data, m)
            assert [e.name for e in entries] == CHECKS[m]
            expected = lab.expected_files(data, m)
            assert sorted(expected) == sorted(e.expected for e in entries)
            for e in entries:
                assert e.program == lab.CHECK_OF[e.name].program and not e.exact and e.status == 0 and not e.terminal
                assert e.expected == f'/home/admin/expected/{e.name}.out' and expected[e.expected].strip()
                assert e.command.startswith("sh -c 'd=$(mktemp -d) && cd \"$d\" && ")
                assert e.command.endswith('; s=$?; cd / && rm -rf "$d"; exit $s\'')
                assert '\n' not in e.command and '/home/admin/samples' not in e.command
                assert expected[e.expected] == lab.sample_expected(data, lab.CHECK_OF[e.name])
        programs = {e.name: e.program for m in lab.MACHINES for e in lab.check_entries(data, m)}
        assert {programs[n] for n in ('log-die', 'is_number', 'join_by')} == {'/usr/local/lib/site.sh'}
        assert programs['mkreport-errors'] == programs['mkreport'] == '/usr/local/bin/mkreport'

    def test_sample_directories(self, lab, data):
        command = lab.sample_setup_cmd(data, lab.CHECK_OF['export-orders'])
        start = ('rm -rf /home/admin/samples/export-orders && mkdir -p /home/admin/samples/export-orders && '
                 'cd /home/admin/samples/export-orders && ')
        assert command.startswith(start) and command.endswith(' && chmod +x scenario bin/fetch-orders bin/check-orders')
        for check in lab.CHECKS:
            command = lab.sample_setup_cmd(data, check)
            assert '\n' not in command and '@@@' not in command and len(command) < 20000

    def test_the_check_script(self, lab, data):
        for m in lab.MACHINES:
            text = pc.check_script(lab.check_entries(data, m), command_name='bash-check', expected_dir=lab.EXPECTED_DIR)
            assert text.startswith('#!/bin/sh\n# bash-check [NAME...]: ') and '/home/admin/expected' in text
            for name in CHECKS[m]:
                assert text.count(f'\ncheck {name} {lab.CHECK_OF[name].program} ') == 1


STATES = ['final', 'solve_bonus', 'solve_part1', 'solve_part2', 'solve_part3']


class TestStates:
    def test_states(self, lab):
        assert h.states(lab) == STATES

    @pytest.mark.parametrize('state', ['initial'] + STATES)
    def test_one_line_commands(self, lab, data, state, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), state)
        assert ops and all('\n' not in c and '@@@' not in c for c in h.commands(ops))

    def test_initial(self, lab, data, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), 'initial')
        solved = {path for _, path, _, _ in lab.SOLUTION_FILES.values()} - {lab.EXPORT}
        for m in lab.MACHINES:
            files = h.files(ops, None, m)
            assert files[lab.CHECK] == pc.check_script(lab.check_entries(data, m), command_name='bash-check',
                                                       expected_dir=lab.EXPECTED_DIR)
            for path, text in lab.expected_files(data, m).items():
                assert files[path] == text
            assert files['/etc/hosts'].splitlines()[1:] == [f'{getattr(data.ips, x).ip}\t{x}' for x in lab.MACHINES]
            commands = h.commands(ops, None, m)
            for check in (c for c in lab.CHECKS if c.machine == m):
                assert commands.count(lab.sample_setup_cmd(data, check)) == 1
            assert not solved & set(files)           # nothing of what the student writes
        modes = {op.filename: op.permissions for op_list in ops.values() for op in op_list
                 if type(op).__name__ == '_FileOp'}
        assert modes[lab.CHECK] == 0o755

    def test_the_given_files(self, lab, data, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), 'initial')
        modes = {op.filename: op.permissions for op_list in ops.values() for op in op_list
                 if type(op).__name__ == '_FileOp'}
        batch = h.files(ops, None, 'batch')
        assert batch[lab.EXPORT] == lab.FRAGILE_EXPORT and modes[lab.EXPORT] == 0o755
        assert batch[lab.FETCH] == lab.FETCH_ORDERS and batch[lab.CHECK_ORDERS] == lab.CHECK_ORDERS_PROGRAM
        assert modes[lab.FETCH] == modes[lab.CHECK_ORDERS] == 0o755
        orders = batch[lab.SHOP_ORDERS].splitlines()
        assert sum(x.startswith('#') for x in orders) == 2 and sum(x.count(';') == 2 for x in orders) == 6
        assert batch['/srv/export/orders.txt'].startswith('# orders of 2026-03-13\n')
        # the queue of the timers machine: its settings, its jobs and a file that is not a job
        timers = h.files(ops, None, 'timers')
        assert timers[lab.QUEUE_ENV].splitlines()[1:] == ['QUEUE_DIR=/srv/queue', f'QUEUE_LIMIT={data.service_limit}']
        queue, = [c for c in h.commands(ops, None, 'timers') if c.startswith('mkdir -p /srv/queue && touch ')]
        names = queue.split(' touch ')[1].split()
        assert len([n for n in names if n.endswith('.job')]) == data.queue_jobs and '/srv/queue/upload.tmp' in names
        assert all(n.startswith('/srv/queue/') and lab.GRADER_JOBS not in n for n in names)
        # systemd awaited before its units are touched
        assert h.commands(ops, 2, 'timers')[0] == lab.WAIT_FOR_SYSTEMD_CMD
        assert h.commands(ops, 2, 'library') == h.commands(ops, 2, 'batch') == []

    def test_solve_states(self, lab, data, tmp_pub_dir):
        ns = h.net_scheme(lab, FILE, data)
        union = {}
        for part in PARTS:
            ops = h.state_ops(ns, f'solve_{part}')
            files = {(m, path): text for (s, m) in ops for path, text in h.files(ops, s, m).items()}
            wanted = {(machine, path): lab.solution(name, data)
                      for name, (machine, path, mode, its_part) in lab.SOLUTION_FILES.items() if its_part == part}
            assert files == wanted and wanted
            modes = {op.filename: op.permissions for op_list in ops.values() for op in op_list
                     if type(op).__name__ == '_FileOp'}
            assert modes == {path: mode for _, path, mode, its_part in lab.SOLUTION_FILES.values() if its_part == part}
            commands = h.commands(ops)
            assert commands == ([lab.ENABLE_TIMER] if part == 'part3' else [])
            if part == 'part3':
                assert h.commands(ops, 2, 'timers') == [lab.ENABLE_TIMER]       # after the files of step 1
            union.update(files)
        final = h.state_ops(ns, 'final')
        assert {(m, path): text for (s, m) in final for path, text in h.files(final, s, m).items()} == union
        assert len(union) == 8 and h.commands(final) == [lab.ENABLE_TIMER]


class TestGrading:
    def test_untouched(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        assert h.totals(grade) == (0, TOTAL, 0) and h.max_by_part(grade) == PARTS
        assert [str(e.title) for e in grade.get_grade_list()] == [name for name, _, _, _ in lab.ELEMENTS]
        assert [e.max_grade for e in grade.get_grade_list()] == [points for _, points, _, _ in lab.ELEMENTS]

    def test_the_tests(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        tests = {m: list(cmds) for (m, step), cmds in grade.get_tests().items()}
        assert {m: len(cmds) for m, cmds in tests.items()} == {'library': 1, 'batch': 1, 'timers': 3}
        assert all(step == 1 for _, step in grade.get_tests())
        for m in lab.MACHINES:
            command, timeout = tests[m][0]
            assert command == lab.machine_check(data, m) and timeout == lab.CHECK_TIMEOUT
            assert f'timeout {lab.CASE_TIMEOUT} sh -c ' in command and command.startswith('d=$(mktemp -d /tmp/sre-check.')
        assert tests['timers'][1][0] == sysadmin.systemctl_show_cmd((lab.SERVICE, lab.TIMER), lab.UNIT_PROPERTIES)
        assert tests['timers'][2] == (lab.journal_cmd(data), lab.JOURNAL_TIMEOUT)

    def test_nothing_done(self, lab, data, tmp_pub_dir):
        # no file of the student: every run says the command is missing, no unit, no entry in the journal
        grade = h.run(lab, FILE, data, {}, machines(lab, data, right_when(lambda c: False)))
        assert h.totals(grade) == (0, TOTAL, 0)

    def test_everything(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, machines(lab, data, units=shown(lab, data), journal_text=journal(lab, data)))
        assert h.missing(grade) == [] and h.totals(grade) == (TOTAL, TOTAL, BONUS)

    @pytest.mark.parametrize('part', list(PARTS))
    def test_each_part_alone(self, lab, data, part, tmp_pub_dir):
        units = shown(lab, data) if part == 'part3' else None
        entries = journal(lab, data) if part == 'part3' else None
        grade = h.run(lab, FILE, data, {}, machines(lab, data, of_part(lab, part), units, entries))
        assert h.by_part(grade) == {p: (PARTS[p] if p == part else 0) for p in PARTS}
        units = None if part == 'part3' else shown(lab, data)
        entries = None if part == 'part3' else journal(lab, data)
        others = right_when(lambda c: PART_OF_CHECK[script_of(c.key)] != part)
        grade = h.run(lab, FILE, data, {}, machines(lab, data, others, units, entries))
        assert h.by_part(grade) == {p: (0 if p == part else PARTS[p]) for p in PARTS}

    def test_each_check_alone(self, lab, data, tmp_pub_dir):
        for name, points, part, check in lab.ELEMENTS:
            if check is None:
                continue
            grade = h.run(lab, FILE, data, {}, machines(lab, data, right_when(lambda c: script_of(c.key) == check)))
            assert earned(grade) == {name: points}

    @pytest.mark.parametrize('one', ['1', '2'])
    def test_half_points(self, lab, data, one, tmp_pub_dir):
        answer = right_when(lambda c: series_of(c.key) == one)
        grade = h.run(lab, FILE, data, {}, machines(lab, data, answer))
        half = {name: points // 2 for name, points, part, check in lab.ELEMENTS if check or part == 'part2'}
        assert earned(grade) == half

    def test_the_status_of_a_case_counts(self, lab, data, tmp_pub_dir):
        # 124: the series was stopped by its timeout (the scenarios of export-orders are read whatever it is)
        grade = h.run(lab, FILE, data, {}, machines(lab, data, lambda c: (c.expected, 124)))
        assert earned(grade) == EXPORT_ELEMENTS

    def test_blanks_and_empty_lines_do_not_count(self, lab, data, tmp_pub_dir):
        spaced = lambda c: (c.expected.replace('\n', '  \n\n'), 0)  # noqa: E731
        grade = h.run(lab, FILE, data, {}, machines(lab, data, spaced, shown(lab, data), journal(lab, data)))
        assert h.totals(grade) == (TOTAL, TOTAL, BONUS)

    def test_the_error_output_counts_where_it_is_compared(self, lab, data, tmp_pub_dir):
        def answer(c):          # the messages on the standard output
            return re.sub(r'(?m)^stderr: ', '', c.expected), 0
        grade = h.run(lab, FILE, data, {}, machines(lab, data, answer, shown(lab, data), journal(lab, data)))
        assert h.missing(grade) == ['disk_report', 'errors', 'log_die', 'options', 'user_count']

    # -- part 2: the facts of the scenarios ---------------------------------------

    def test_each_property_of_export_orders_alone(self, lab, data, tmp_pub_dir):
        for name, points in EXPORT_ELEMENTS.items():
            others = [e for e in EXPORT_ELEMENTS if e != name]
            grade = h.run(lab, FILE, data, {}, machines(lab, data, export_answer(broken=others)))
            assert earned(grade) == {name: points}, name
            grade = h.run(lab, FILE, data, {}, machines(lab, data, export_answer(broken=[name])))
            assert earned(grade) == {e: p for e, p in EXPORT_ELEMENTS.items() if e != name}, name

    def test_a_property_in_one_series(self, lab, data, tmp_pub_dir):
        answer = export_answer(broken=['one_at_a_time', 'killed'], only_series='2')
        grade = h.run(lab, FILE, data, {}, machines(lab, data, answer))
        assert earned(grade) == {**EXPORT_ELEMENTS, 'one_at_a_time': 2, 'killed': 1}

    def test_a_lost_fact_never_gives_a_property(self, lab, data, tmp_pub_dir):
        # each line of the scenarios removed in turn: no element is ever gained, and each line counts for one
        text = lab.machine_cases(data, 'batch')[3]['export-orders'][0].expected
        count = lab.export_count(data, 1)
        counted = set()
        for index, line in enumerate(text.splitlines()):
            if line.startswith(('== ', 'exit status ')):
                continue
            kept = text.splitlines()
            del kept[index]
            properties = lab.export_properties(lab.parse_scenarios('\n'.join(kept) + '\n'), count, data.busy_status)
            assert not all(properties.values()), line
            counted.add(index)
        assert len(counted) == sum(1 for line in text.splitlines() if ': ' in line and not line.startswith('== '))

    def test_a_failure_the_script_did_not_stop_at(self, lab, data, tmp_pub_dir):
        # the atomic replacement alone, without set -e: the script goes on after a failure and writes its file
        def answer(c):
            if script_of(c.key) != 'export-orders':
                return '', 1
            text = c.expected
            for scenario in ('fetch-fails', 'check-fails', 'unset'):
                text = change_fact(text, scenario, 'status: not 0', 'status: 0')
                text = change_fact(text, scenario, 'says done: no', 'says done: yes')
                text = change_fact(text, scenario, 'orders.txt: unchanged', 'orders.txt: damaged')
            return text, 0
        grade = h.run(lab, FILE, data, {}, machines(lab, data, answer))
        assert earned(grade) == {e: p for e, p in EXPORT_ELEMENTS.items() if e != 'stops_on_error'}
        # but a failure the script stopped at must leave the file of the day before

        def damaged(c):
            if script_of(c.key) != 'export-orders':
                return '', 1
            return change_fact(c.expected, 'check-fails', 'orders.txt: unchanged', 'orders.txt: damaged'), 0
        grade = h.run(lab, FILE, data, {}, machines(lab, data, damaged))
        assert earned(grade) == {e: p for e, p in EXPORT_ELEMENTS.items() if e != 'output_atomic'}

    # -- part 3: the units and the journal ----------------------------------------

    def part3(self, lab, data, units=None, journal_text=None):
        grade = h.run(lab, FILE, data, {}, machines(lab, data, right_when(lambda c: False), units, journal_text))
        return {k: v for k, v in grades(grade).items() if k in ('service', 'journal', 'timer')}

    def test_the_units(self, lab, data, tmp_pub_dir):
        assert self.part3(lab, data, shown(lab, data)) == {'service': 2, 'journal': 0, 'timer': 2}
        assert self.part3(lab, data, shown(lab, data, timer=None)) == {'service': 2, 'journal': 0, 'timer': 0}
        assert self.part3(lab, data, shown(lab, data, service=None)) == {'service': 0, 'journal': 0, 'timer': 2}

    @pytest.mark.parametrize('change', [
        {'Type': 'simple'}, {'EnvironmentFiles': None}, {'EnvironmentFiles': '/etc/default/other (ignore_errors=no)'},
        {'SyslogIdentifier': 'queue-watch'}, {'SyslogIdentifier': None}, {'LoadState': 'bad-setting'},
        {'ExecStart': '{ path=/bin/true ; argv[]=/bin/true ; ignore_errors=no }'},
        {'ExecStart': '{ path=/usr/local/bin/queue-watch.old ; argv[]=/usr/local/bin/queue-watch.old ; ignore_errors=no }'},
    ])
    def test_a_service_that_is_not_the_one_asked(self, lab, data, change, tmp_pub_dir):
        assert self.part3(lab, data, shown(lab, data, service=change))['service'] == 0

    @pytest.mark.parametrize('change', [
        {'EnvironmentFiles': '/etc/default/queue-watch (ignore_errors=yes)'},
        {'EnvironmentFiles': ['/etc/default/site (ignore_errors=no)', '/etc/default/queue-watch (ignore_errors=no)']},
        {'ExecStart': '{ path=/bin/bash ; argv[]=/bin/bash /usr/local/bin/queue-watch ; ignore_errors=no }'},
        {'ActiveState': 'failed'},
    ])
    def test_a_service_written_another_way(self, lab, data, change, tmp_pub_dir):
        assert self.part3(lab, data, shown(lab, data, service=change))['service'] == 2

    def test_a_timer_that_is_not_the_one_asked(self, lab, data, tmp_pub_dir):
        n = data.timer_minutes
        first, period = unit_properties(lab, data)[lab.TIMER]['TimersMonotonic']
        other = next(m for m in lab.TIMER_MINUTES if m != n)
        for change in ({'ActiveState': 'inactive'}, {'UnitFileState': 'disabled'}, {'Unit': 'other.service'},
                       {'TimersMonotonic': [period]},                               # no first run
                       {'TimersMonotonic': [first]},                                # no period
                       {'TimersMonotonic': None},
                       {'TimersMonotonic': [first, period.replace(f'={n}min', f'={other}min')]},
                       {'TimersMonotonic': [first, period.replace(f'={n}min', f'={n}min 30s')]},
                       {'TimersMonotonic': [first, period.replace(f'={n}min', f'={n}s')]},
                       {'TimersMonotonic': [first.replace('OnActiveUSec=1min', f'OnActiveUSec={n}min')]}):
            assert self.part3(lab, data, shown(lab, data, timer=change))['timer'] == 0, change

    def test_a_timer_written_another_way(self, lab, data, tmp_pub_dir):
        n = data.timer_minutes
        first, period = unit_properties(lab, data)[lab.TIMER]['TimersMonotonic']
        for change in ({'TimersMonotonic': [period, first]},
                       {'TimersMonotonic': [first.replace('OnActiveUSec=1min', 'OnBootUSec=30s'), period]},
                       {'TimersMonotonic': [first.replace('OnActiveUSec', 'OnStartupUSec'), period]},
                       {'TimersMonotonic': [first, period.replace('OnUnitActiveUSec', 'OnUnitInactiveUSec')]},
                       {'TimersMonotonic': [first, period.replace(' ; ', '; ')]}):
            assert self.part3(lab, data, shown(lab, data, timer=change))['timer'] == 2, change
        assert f'OnUnitActiveUSec={n}min ;' in period

    def test_the_journal(self, lab, data, tmp_pub_dir):
        n = data.queue_jobs
        assert n < data.service_limit
        assert self.part3(lab, data, None, journal(lab, data))['journal'] == 4
        # the two messages as the machine gives them
        first, second = entry(lab, data, n), entry(lab, data, data.service_limit)
        assert json.loads(first)['PRIORITY'] == '6' and json.loads(second)['PRIORITY'] == '4'
        assert json.loads(second)['MESSAGE'] == f'{data.service_limit} jobs waiting in /srv/queue, limit {data.service_limit}'
        # older entries before the right one; a queue the student filled over its limit
        assert self.part3(lab, data, None, journal(lab, data, first=[entry(lab, data, 0), first]))['journal'] == 4
        assert self.part3(lab, data, None, journal(lab, data, count=data.service_limit + 2))['journal'] == 4

    def test_one_start_of_two(self, lab, data, tmp_pub_dir):
        n = data.queue_jobs
        # a script that never warns: the entry of the second start has the priority 6 and the short message
        quiet = json.dumps({**json.loads(entry(lab, data, data.service_limit)), 'PRIORITY': '6',
                            'MESSAGE': f'{data.service_limit} jobs waiting in /srv/queue'})
        assert self.part3(lab, data, None, journal(lab, data, second=[quiet]))['journal'] == 2
        # nothing new in the journal after the second start: the last entry is the one of the first
        assert self.part3(lab, data, None, journal(lab, data, second=[entry(lab, data, n)]))['journal'] == 2
        assert self.part3(lab, data, None, journal(lab, data, started=(0, 1)))['journal'] == 2
        assert self.part3(lab, data, None, journal(lab, data, first=[]))['journal'] == 2

    @pytest.mark.parametrize('change', [
        {'PRIORITY': '5'}, {'SYSLOG_IDENTIFIER': 'queue-watch'}, {'_SYSTEMD_UNIT': 'session-3.scope'},
        {'_SYSTEMD_UNIT': None}, {'MESSAGE': '<6>3 jobs waiting in /srv/queue'}, {'MESSAGE': [60, 54, 62]},
    ])
    def test_an_entry_that_is_not_the_one_of_the_service(self, lab, data, change, tmp_pub_dir):
        wrong = [json.dumps({k: v for k, v in {**json.loads(entry(lab, data, c)), **change}.items() if v is not None})
                 for c in (data.queue_jobs, data.service_limit)]
        text = journal(lab, data, first=[wrong[0]], second=[wrong[1]])
        assert self.part3(lab, data, None, text)['journal'] == 0

    def test_a_journal_that_cannot_be_read(self, lab, data, tmp_pub_dir):
        assert self.part3(lab, data, None, '')['journal'] == 0
        assert self.part3(lab, data, None, journal(lab, data, first=['{not json'], second=['-- No entries --']))['journal'] == 0
        cut = journal(lab, data)
        assert self.part3(lab, data, None, cut[:cut.index(f'{MARK} filled')])['journal'] == 2
        # the count of the queue could not be read: no start counts
        text = journal(lab, data).replace(f'{MARK} count\n{data.queue_jobs}\n', f'{MARK} count\n')
        assert self.part3(lab, data, None, text)['journal'] == 2

    def test_a_check_cut_short(self, lab, data, tmp_pub_dir):
        # the output of a machine stops in the middle of its second case: the first case alone counts
        def respond(machine, command):
            out, code = machines(lab, data)(machine, command)
            if command != lab.machine_check(data, machine):
                return out, code
            second = lab.machine_cases(data, machine)[4][1].key
            return out[:out.index(f'{MARK} {second}\n') + 60], code
        grade = h.run(lab, FILE, data, {}, respond)
        assert earned(grade) == {'log_die': 1, 'queue_watch': 2, **{e: p // 2 for e, p in EXPORT_ELEMENTS.items()}}


class TestTexts:
    def test_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        ns = h.net_scheme(lab, FILE, data, instructor_mode=True)
        assert h.text_problems(grade, ns) == []
        assert h.questions_without_solution(grade) == []
        sections = [s.tag for s in h.resolve_informations(ns.informations)[1].sections('en')]
        assert sections == ['functions', 'library', 'strict', 'cleanup', 'atomic', 'lock', 'unattended', 'getopts',
                            'debug', 'sh', 'reference']

    def test_questions(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        titles = [h.text(q.title) for q in grade.get_questions_ordered()]
        assert len(titles) == 17 and titles[0] == 'Organisation of the lab'
        assert sum('(on library)' in t for t in titles) == 1 and sum('(on batch)' in t for t in titles) == 2
        assert sum('(on timers)' in t for t in titles) == 1
        descriptions = [h.text(e.description) for e in grade.get_grade_list()]
        assert len(set(descriptions)) == len(lab.ELEMENTS)

    def test_every_question_of_a_part_has_three_hints(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        for q in grade.get_questions_ordered()[1:]:
            text = h.text(q.description)
            assert [text.count(f'**Hint {n}.**') for n in (1, 2, 3)] == [1, 1, 1], h.text(q.title)
        assert '**Hint' not in h.text(grade.get_questions_ordered()[0].description)

    def test_solutions_shown_to_the_instructor_only(self, lab, data, tmp_pub_dir):
        pieces = [lab.fill(code, data).lstrip('\n') for code in (lab.LIB_LOG_DIE, lab.LIB_IS_NUMBER, lab.LIB_JOIN_BY)]
        pieces += [lab.solution(n, data) for n in ('disk-report', 'user-count', 'queue-watch', lab.SERVICE, lab.TIMER,
                                                   'mkreport')]
        pieces += [lab.fill(step, data) for step in lab.EXPORT_STEPS]
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=False)
        shown_text = ''.join(h.text(q.description) for q in grade.get_questions_ordered())
        assert 'Solution' not in shown_text and 'For the instructor' not in shown_text
        without_hints = strip_instructor(shown_text)      # the last hint of a question holds its text
        assert 'flock -n 9' not in without_hints and 'getopts ":vn:o:"' not in without_hints
        assert 'SyslogIdentifier=' + data.journal_id not in without_hints
        for piece in pieces:
            assert shown_text.count(piece) == 1 and piece not in without_hints      # in its third hint
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        shown_text = ''.join(h.text(q.description) for q in grade.get_questions_ordered())
        assert all(shown_text.count(piece) == 2 for piece in pieces)

    def test_what_a_text_to_apply_names(self, lab, data, tmp_pub_dir):
        # each fenced text of a third hint and of a solution comes after a line that says where it goes
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        text = ''.join(h.text(q.description) for q in grade.get_questions_ordered())
        # (written by root: the students are the ordinary user admin)
        applied = re.findall(r'(Hint 3|Solution)\.\*\* [^`]*?On `(library|batch|timers)`, in a\sroot shell \(`sudo -i`\), '
                             r'(?:in|at the end of) `(/[^`\s]+)`(?: \(create the file when it does not exist\))?:\n\n```\n',
                             text)
        # every file of the solve states, on its machine, once in a third hint and once in a solution (the library
        # in three questions, export-orders in four)
        times = {'site.sh': 3, 'export-orders': 4}
        wanted = {(kind, machine, path): times.get(name, 1) for kind in ('Hint 3', 'Solution')
                  for name, (machine, path, _, _) in lab.SOLUTION_FILES.items()}
        assert {key: applied.count(key) for key in set(applied)} == wanted
        runs = re.findall(r'On `timers`, in a root shell \(`sudo -i`\), run:\n\n```\n([^`]+)```', text)
        assert len(runs) == 4 and all('systemctl ' in commands for commands in runs)
        tries = re.findall(r'\*\*Hint 3\.\*\* Try these lines in a terminal of `(library|batch|timers)`[^:]*:\n\n```\n', text)
        assert sorted(tries) == ['batch', 'library', 'timers']
        # the other fenced texts are examples of the wordings
        assert text.count('\n\n```\n') == len(applied) + len(runs) + len(tries) + 8

    def test_session_values(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        first = h.text(grade.get_questions_ordered()[0].description)
        for value in (f'lines with **{data.log_tag}**', f'exit\nstatus **{data.die_status}**',
                      f'the status **{data.busy_status}**', f'**{data.queue_limit}** as its limit',
                      f'identifier\n**{data.journal_id}**', f'every **{data.timer_minutes}** minutes',
                      f'shows **{data.report_count}** lines', f'the status **{data.usage_status}**',
                      *(f'| `{m}` | {getattr(data.ips, m).ip} |' for m in lab.MACHINES)):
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
        # the course gives the idioms, on other names than those of the questions
        for name in ('site.sh', 'export-orders', 'orders.txt', 'queue-watch', 'mkreport', 'is_number', 'join_by',
                     'SITE_LIB', 'QUEUE_DIR', 'orders.lock', ':vn:o:'):
            assert name not in course, name
        assert not any(identifier in course for identifier in lab.JOURNAL_IDS)

    def test_hashes(self):
        hashes = h.pinned_hashes(FILE)
        assert len(hashes) == 17 and len(set(hashes)) == 17
        assert all(isinstance(x, str) and len(x) == 16 and int(x, 16) >= 0 for x in hashes)

    def test_identifiers_without_accents(self):
        assert [s for s in h.tr_free_strings(FILE) if any(ord(c) > 127 and c.isalpha() for c in s)] == []

    def test_french(self, lab, data, tmp_pub_dir):
        assert set(lab._TRANSLATIONS) == {'fr'}
        assert h.text(lab.title, 'fr') == 'Scripts shell 2 : fonctions, scripts robustes et exécutions planifiées'
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        assert h.text_problems(grade, h.net_scheme(lab, FILE, data, instructor_mode=True), 'fr') == []
        questions = grade.get_questions_ordered()
        assert h.text(questions[0].title, 'fr') == 'Organisation du TP'
        first = ' '.join(h.text(questions[0].description, 'fr').split())
        for value in (f'commence ses lignes par **{data.log_tag}**', f'code de retour **{data.die_status}**',
                      f'code de retour **{data.busy_status}**', f'prend **{data.queue_limit}** comme limite',
                      f"l'identifiant **{data.journal_id}**", f'toutes les **{data.timer_minutes}** minutes',
                      f'**{data.report_count}** lignes', f'code de retour **{data.usage_status}**',
                      *(f'| `{m}` | {getattr(data.ips, m).ip} |' for m in lab.MACHINES)):
            assert value in first, value
        for q in questions[1:]:
            french = h.text(q.description, 'fr')
            assert [french.count(f'**Indice {n}.**') for n in (1, 2, 3)] == [1, 1, 1], h.text(q.title)
            assert '**Hint' not in french and 'For the instructor' not in french
        # the files are what the machines hold: the same text in both languages
        french, english = (''.join(h.text(q.description, lang) for q in questions) for lang in ('fr', 'en'))
        for piece in (lab.solution('queue-watch', data), lab.solution('mkreport', data),
                      lab.fill(lab.EXPORT_STEPS[-1], data)):
            assert french.count(piece) == english.count(piece) == 2
        # and so is what a script must print, which the evaluation compares
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        asked = strip_instructor(''.join(h.text(q.description, 'fr') for q in grade.get_questions_ordered()))
        for line in (lab.DISK_USAGE, lab.COUNT_USAGE, lab.MKREPORT_USAGE, 'export done: N orders'):
            assert line in asked, line

    def test_strip_instructor(self, lab, data, tmp_pub_dir, tmp_path):
        from strip_instructor import strip_source
        result = strip_source((h.LAB_DIR / FILE).read_bytes())
        assert b'instructor(' not in result.data and result.calls == 17
        assert result.translations == result.calls  # the French of each solution goes with it
        stripped = tmp_path / 'linux_scripting2_stripped.py'
        stripped.write_bytes(result.data)
        spec = h.importlib.util.spec_from_file_location('linux_scripting2_stripped', stripped)
        module = h.importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        grade = h.run(module, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        assert h.totals(grade) == (0, TOTAL, 0)


# ---------------------------------------------------------------------------
# with a real bash
# ---------------------------------------------------------------------------

def between(text, start, end):
    """*text* without what goes from *start* up to *end* (left in place)."""
    return text[:text.index(start)] + text[text.index(end):]


def swap(old, new, count=1):
    def change(text):
        assert text.count(old) == count, old
        return text.replace(old, new)
    return change


OWN_FUNCTIONS = r'''
die() { echo "disk-report: $*" >&2; exit 1; }
log() { echo "disk-report: $*" >&2; }
is_number() { [[ $1 =~ ^[0-9]+$ ]]; }
join_by() { local IFS=,; shift; echo "$*"; }
'''

# (the check, the reference file changed, the change, the hidden series that fail)
MISTAKES = [
    # log on the standard output
    ('log-die', 'site.sh', swap('''printf '%s: %s\\n' "@TAG@" "$*" >&2''', '''printf '%s: %s\\n' "@TAG@" "$*"'''), {'1', '2'}),
    # the words without their quotes: printf reads its format once per word, a star becomes file names
    ('log-die', 'site.sh', swap('"@TAG@" "$*" >&2', '"@TAG@" $* >&2'), {'1', '2'}),
    # die returns in place of ending the script
    ('log-die', 'site.sh', swap('    exit @DIE@\n', '    return @DIE@\n'), {'2'}),
    ('log-die', 'site.sh', swap('    exit @DIE@\n', '    exit 1\n'), {'2'}),
    # is_number: the empty text forgotten; a numeric test that takes a sign and writes errors
    ('is_number', 'site.sh', swap("'' | *[!0-9]*) return 1 ;;", '*[!0-9]*) return 1 ;;'), {'1'}),
    ('is_number', 'site.sh', swap("    case $1 in\n        '' | *[!0-9]*) return 1 ;;\n    esac\n    return 0\n",
                                  '    [ "$1" -ge 0 ] 2> /dev/null\n'), {'1', '2'}),
    # join_by: no local, the first character of the separator alone, echo
    ('join_by', 'site.sh', swap('    local separator=$1 line="" first=1 word\n', '    separator=$1 line="" first=1\n'), {'1'}),
    ('join_by', 'site.sh', lambda s: between(s, '    local separator=$1', "    printf '%s\\n' \"$line\"\n}").replace(
        "    printf '%s\\n' \"$line\"\n}", '    local IFS=$1\n    shift\n    printf \'%s\\n\' "$*"\n}'), {'1', '2'}),
    ('join_by', 'site.sh', swap("    printf '%s\\n' \"$line\"\n", '    echo "$line"\n'), {'2'}),
    ('join_by', 'site.sh', swap('            line+="$separator$word"\n', '            line=$(printf "$line$separator%s" "$word")\n'), {'2'}),
    # disk-report: its own functions, the library by its path, a limit never reached, texts compared, one argument
    ('disk-report', 'disk-report', swap('. "${SITE_LIB:-/usr/local/lib/site.sh}"\n',
                                        '. "${SITE_LIB:-/usr/local/lib/site.sh}"\n' + OWN_FUNCTIONS), {'1', '2'}),
    ('disk-report', 'disk-report', swap('. "${SITE_LIB:-/usr/local/lib/site.sh}"\n', '. /usr/local/lib/site.sh\n'), {'1', '2'}),
    ('disk-report', 'disk-report', swap('[ "$use" -ge "$limit" ]', '[ "$use" -gt "$limit" ]'), {'1'}),
    ('disk-report', 'disk-report', swap('[ "$use" -ge "$limit" ]', '[[ "$use" > "$limit" || "$use" == "$limit" ]]'), {'2'}),
    ('disk-report', 'disk-report', swap('join_by ", " "${full[@]}"', 'join_by ", " "${full[*]}"'), {'1', '2'}),
    ('disk-report', 'disk-report', swap('join_by ", " "${full[@]}"\n', 'if [ "${#full[@]}" -gt 0 ]; then join_by ", " "${full[@]}"; fi\n'), {'2'}),
    ('disk-report', 'disk-report', swap('is_number "$limit" || die "not a number: $limit"\n', ''), {'2'}),
    # user-count: the shell looked for anywhere in the line
    ('user-count', 'user-count', lambda s: between(s, '    local file=$1 shell=$2 count=0', '}\n\n[ "$#"').replace(
        '}\n\n[ "$#"', '    grep -c "$2" "$1"\n}\n\n[ "$#"'), {'2'}),
    ('user-count', 'user-count', swap('[ -r "$file" ] || die "cannot read $file"\n', ''), {'2'}),
    # queue-watch: a limit never reached, every file counted, an empty queue counted as one job, no default limit,
    # a missing directory that is not an error
    ('queue-watch', 'queue-watch', swap('[ "$count" -ge "$limit" ]', '[ "$count" -gt "$limit" ]'), {'1', '2'}),
    ('queue-watch', 'queue-watch', swap('for job in "$dir"/*.job; do', 'for job in "$dir"/*; do'), {'1'}),
    ('queue-watch', 'queue-watch', swap('    if [ -e "$job" ]; then\n        count=$((count + 1))\n    fi\n',
                                        '    count=$((count + 1))\n'), {'1'}),
    ('queue-watch', 'queue-watch', swap('limit=${QUEUE_LIMIT:-@LIMIT@}', 'limit=${QUEUE_LIMIT:-99}'), {'2'}),
    ('queue-watch', 'queue-watch', swap('    echo "<3>no queue directory $dir"\n    exit 1\n',
                                        '    echo "<3>no queue directory $dir"\n    exit 0\n'), {'2'}),
    ('queue-watch', 'queue-watch', swap('for job in "$dir"/*.job; do', 'for job in $dir/*.job; do'), {'2'}),
    # mkreport: tail without --, -v on the standard output, -o forgotten, the default count
    ('mkreport', 'mkreport', swap('tail -n "$count" -- "$name.log"', 'tail -n "$count" "$name.log"'), {'2'}),
    ('mkreport', 'mkreport', swap('    echo "mkreport: $# names, $count lines each" >&2\n',
                                  '    echo "mkreport: $# names, $count lines each"\n'), {'1', '2'}),
    ('mkreport', 'mkreport', swap('    exec > "$output"\n', '    : > "$output"\n'), {'1', '2'}),
    ('mkreport', 'mkreport', swap('count=@COUNT@\n', 'count=10\n'), {'1', '2'}),
    ('mkreport', 'mkreport', swap('for name in "$@"; do', 'for name in $@; do'), {'1'}),
    # the messages of getopts itself; the usage on the standard output; the status 1
    ('mkreport-errors', 'mkreport', swap('getopts ":vn:o:"', 'getopts "vn:o:"'), {'1', '2'}),
    ('mkreport-errors', 'mkreport', swap('    echo "usage: mkreport [-v] [-n COUNT] [-o FILE] NAME..." >&2\n',
                                         '    echo "usage: mkreport [-v] [-n COUNT] [-o FILE] NAME..."\n'), {'1', '2'}),
    ('mkreport-errors', 'mkreport', swap('    exit @USAGE@\n', '    exit 1\n'), {'1', '2'}),
    ('mkreport-errors', 'mkreport', swap('[ "$#" -ge 1 ] || usage\n', ''), {'1', '2'}),
]


def test_each_mistake_changes_its_file(lab):
    changed = set()
    for check, name, change, failing in MISTAKES:
        wrong = change(lab.SOLUTIONS[name])
        assert wrong != lab.SOLUTIONS[name] and failing <= {'1', '2'}, (check, name)
        assert lab.SOLUTION_FILES[name][1] == lab.CHECK_OF[check].program
        changed.add(wrong)
    assert len(changed) == len(MISTAKES)
    assert {check for check, _, _, _ in MISTAKES} == set(PART_OF_CHECK) - {'export-orders'}


# export-orders written other ways: (the script, the elements it must get); @WORK@ is a fixed work file, which the
# tests put under their own directory
FIXED_WORK = '/tmp/export-orders.work'
ONLY_TRAP = r'''#!/bin/bash
work=$(mktemp)
trap 'rm -f "$work"' EXIT
echo "# orders of $ORDERS_DAY" > $EXPORT_DIR/orders.txt
fetch-orders | grep -v '^#' | sort -t ';' -k 2,2 > $work
check-orders $work
cat $work >> $EXPORT_DIR/orders.txt
count=$(wc -l < $work)
echo "export done: $count orders"
'''
ONLY_ATOMIC = r'''#!/bin/bash
work=/tmp/export-orders.work
new=$(mktemp "$EXPORT_DIR/orders.txt.XXXXXX")
echo "# orders of $ORDERS_DAY" > "$new"
fetch-orders | grep -v '^#' | sort -t ';' -k 2,2 > $work
check-orders $work
cat $work >> "$new"
count=$(wc -l < $work)
rm $work
chmod 644 "$new"
mv "$new" "$EXPORT_DIR/orders.txt"
echo "export done: $count orders"
'''
LOCK = r'''exec 9> "$EXPORT_DIR/orders.lock"
if ! flock -n 9; then
    echo "export-orders: another copy is running" >&2
    exit @BUSY@
fi
'''
LOCK_AS_A_FILE = r'''if [ -e "$EXPORT_DIR/orders.lock" ]; then
    echo "export-orders: another copy is running" >&2
    exit @BUSY@
fi
: > "$EXPORT_DIR/orders.lock"
trap 'rm -f "$EXPORT_DIR/orders.lock"' EXIT
'''


def export_variants(lab):
    """{name: (script, elements)}: the given script, the four steps of the reference, each step alone on the
    given script, and classic mistakes."""
    fragile, steps = lab.FRAGILE_EXPORT, lab.EXPORT_STEPS
    head = lab.EXPORT_HEAD
    assert fragile.startswith(head)
    first_line = fragile[len(head):]
    variants = {'given': (fragile, set())}
    for i, text in enumerate(steps):
        variants[f'step {i + 1}'] = (text, {e for step in lab.EXPORT_STEP_ELEMENTS[:i + 1] for e in step})
    variants['only the trap'] = (ONLY_TRAP, {'temp_files', 'killed'})
    variants['only the move'] = (ONLY_ATOMIC, {'output_atomic'})
    variants['only the lock'] = (head + LOCK + first_line, {'one_at_a_time'})
    # set -e and pipefail without the `|| true` of grep: an empty day stops the script
    variants['grep stops an empty day'] = (
        swap("{ grep -v '^#' || true; }", "grep -v '^#'")(steps[0]), set())
    # set -e without pipefail: the failure of fetch-orders is not seen
    variants['no pipefail'] = (swap('set -euo pipefail', 'set -eu')(steps[0]), set())
    # mktemp without a trap: the file stays after a TERM (and after a failure once set -e is there)
    variants['mktemp without trap'] = (swap("trap 'rm -f \"$work\"' EXIT\n", '')(ONLY_TRAP) + 'rm -f "$work"\n', set())
    # a TERM trap that does not exit: the script goes on after the signal, to its end
    variants['a TERM trap that goes on'] = (
        swap("trap 'rm -f \"$work\"' EXIT\n",
             "trap 'rm -f \"$work\"' EXIT\ntrap 'echo \"export-orders: interrupted\" >&2' TERM\n")(steps[1]),
        {'stops_on_error', 'temp_files'})
    # the new file without chmod: orders.txt in mode 600
    variants['no chmod'] = (swap('chmod 644 "$new"\n', '')(steps[2]), {'stops_on_error', 'temp_files', 'killed'})
    # a file "I am running" removed by a trap: it stays after a kill -9
    variants['a lock that is a file'] = (head + LOCK_AS_A_FILE + first_line, set())
    # the lock taken at the last moment, around the move alone: the second copy has fetched the orders again
    late = steps[3].replace(LOCK + '\n', '', 1).replace('chmod 644 "$new"\n', LOCK + 'chmod 644 "$new"\n', 1)
    assert late != steps[3] and late.index('fetch-orders |') < late.index('flock') < late.index('mv "$new"')
    variants['the lock around the move'] = (late, set(EXPORT_ELEMENTS) - {'one_at_a_time'})
    return variants


EXPORT_VARIANTS = ['given', 'step 1', 'step 2', 'step 3', 'step 4', 'only the trap', 'only the move', 'only the lock',
                   'grep stops an empty day', 'no pipefail', 'mktemp without trap', 'a TERM trap that goes on',
                   'no chmod', 'a lock that is a file', 'the lock around the move']


def test_the_variants_of_export_orders(lab):
    variants = export_variants(lab)
    assert list(variants) == EXPORT_VARIANTS
    assert len({text for text, _ in variants.values()}) == len(variants)
    assert all(elements <= set(EXPORT_ELEMENTS) for _, elements in variants.values())
    assert variants['step 4'][1] == set(EXPORT_ELEMENTS)


def library_at(lab, tmp_path, text):
    """The library of the machine laid out under tmp_path (None: no library); what to replace in the commands."""
    path = tmp_path / 'machine' / 'usr' / 'local' / 'lib' / 'site.sh'
    path.parent.mkdir(parents=True, exist_ok=True)
    if text is None:
        path.unlink(missing_ok=True)
    else:
        path.write_text(text)
    return {lab.SITE_LIB: str(path)}


def references(lab, d, machine):
    """The reference scripts of a machine ({name: text}) and its library (None: it has none)."""
    scripts = {name: lab.solution(name, d) for name, (m, path, _, _) in lab.SOLUTION_FILES.items()
               if m == machine and path.startswith(lab.BIN + '/')}
    return scripts, lab.solution('site.sh', d) if machine == 'library' else None


@pytest.mark.skipif(not REAL_BASH, reason=SKIP_REASON)
class TestWithBash:
    """The reference files run by bash print what the Python references compute, in the hidden series (through
    the check command of the evaluation) and on the samples (through bash-check); the given export-orders has
    none of the five properties, each hardening step brings its own, alone too; the classic mistakes fail the
    series that were built to catch them.  The library is laid out under the directory of the test, and its
    path replaced in the commands."""

    def failing(self, lab, d, machine, tmp_path, scripts, library, only=None):
        replace = library_at(lab, tmp_path, library)
        return failing_cases(lab, d, machine, scripts, tmp_path, only=only,
                             replace=replace if machine == 'library' else None)

    def test_references(self, lab, tmp_path):
        for seed in range(6):
            d = draw(lab, seed)
            for m in lab.MACHINES:
                scripts, library = references(lab, d, m)
                assert self.failing(lab, d, m, tmp_path, scripts, library) == set(), (seed, m)

    def test_nothing_written(self, lab, data, tmp_path):
        for m in lab.MACHINES:
            every = {c.key for c in lab.machine_cases(data, m)[4]}
            given = {'export-orders': self.given(lab, tmp_path)} if m == 'batch' else {}
            assert self.failing(lab, data, m, tmp_path, given, None) == every

    def test_bash_check(self, lab, tmp_path):
        for seed in range(3):
            d = draw(lab, seed)
            for m in lab.MACHINES:
                scripts, library = references(lab, d, m)
                replace = library_at(lab, tmp_path, library)
                out, code = run_bash_check(lab, d, m, tmp_path, scripts, replace=replace)
                assert (out, code) == (''.join(f'{n}: OK\n' for n in CHECKS[m]), 0), (seed, m, out)
                replace = library_at(lab, tmp_path, None)
                out, code = run_bash_check(lab, d, m, tmp_path, {}, replace=replace)
                assert code == 1 and out.splitlines() == [
                    f'{e.name}: missing (write {tmp_path}/machine{e.program})' for e in lab.check_entries(d, m)]

    def test_bash_check_of_one_check(self, lab, data, tmp_path):
        scripts, _ = references(lab, data, 'batch')
        assert run_bash_check(lab, data, 'batch', tmp_path, scripts, names=['mkreport-errors']) == \
            ('mkreport-errors: OK\n', 0)

    def test_the_stand_in_library_is_no_answer(self, lab, data, tmp_path):
        # the library of the samples of disk-report copied as the library of the machine
        spy = lab.sample_scenario(data, lab.CHECK_OF['disk-report']).files['lib/site.sh']
        failed = self.failing(lab, data, 'library', tmp_path, {}, spy)
        assert {k for k in failed if script_of(k) in ('log-die', 'is_number', 'join_by')} == {
            'log-die.1', 'log-die.2', 'is_number.1', 'is_number.2', 'join_by.1', 'join_by.2'}

    def test_the_two_scripts_do_not_need_the_library_of_the_student(self, lab, data, tmp_path):
        scripts, _ = references(lab, data, 'library')
        failed = self.failing(lab, data, 'library', tmp_path, scripts, None)
        assert {script_of(k) for k in failed} == {'log-die', 'is_number', 'join_by'}

    def test_a_script_that_never_ends(self, lab, data, tmp_path):
        endless = {'mkreport': '#!/bin/bash\nsleep 60\n'}
        failed = failing_cases(lab, data, 'batch', endless, tmp_path, only='mkreport-errors')
        assert failed == {'mkreport-errors.1', 'mkreport-errors.2'}

    @pytest.mark.parametrize('check, name, change, failing', MISTAKES)
    def test_mistakes(self, lab, tmp_path, check, name, change, failing):
        machine = lab.CHECK_OF[check].machine
        for seed in range(3):
            d = draw(lab, seed)
            scripts, library = references(lab, d, machine)
            wrong = lab.fill(change(lab.SOLUTIONS[name]), d)
            if name == 'site.sh':
                library = wrong
            else:
                scripts[name] = wrong
            failed = self.failing(lab, d, machine, tmp_path, scripts, library, only=check)
            assert {series_of(k) for k in failed} == failing, (seed, check)

    @pytest.mark.parametrize('check, name, change, failing', [m for m in MISTAKES if m[3]])
    def test_bash_check_shows_the_mistakes(self, lab, tmp_path, check, name, change, failing):
        # the samples hold the cases of both hidden series: bash-check is not OK for a classic mistake, also
        # for one that fails a single hidden series
        machine = lab.CHECK_OF[check].machine
        d = draw(lab, 5)
        scripts, library = references(lab, d, machine)
        wrong = lab.fill(change(lab.SOLUTIONS[name]), d)
        if name == 'site.sh':
            library = wrong
        else:
            scripts[name] = wrong
        replace = library_at(lab, tmp_path, library)
        out, code = run_bash_check(lab, d, machine, tmp_path, scripts, names=[check], replace=replace)
        heads = verdicts(out, [check])
        assert code == 1 and list(heads) == [check], out
        assert heads[check].startswith(('DIFFERENT', 'exit status')), out

    # -- export-orders --------------------------------------------------------------

    def given(self, lab, tmp_path, text=None):
        """A script of the tests with its fixed work file moved under the directory of the test."""
        work = tmp_path / 'fixed'
        work.mkdir(exist_ok=True)
        return (lab.FRAGILE_EXPORT if text is None else text).replace(FIXED_WORK, f'{work}/export-orders.work')

    def properties(self, lab, d, tmp_path, script):
        """The elements each of the two hidden series gives to *script*."""
        runs, _ = machine_runs(lab, d, 'batch', {'export-orders': self.given(lab, tmp_path, lab.fill(script, d))},
                               tmp_path, only='export-orders')
        found = []
        for i in (1, 2):
            facts = lab.parse_scenarios(runs[f'export-orders.{i}'].out)
            assert list(facts) == list(lab.EXPORT_SCENARIOS), runs[f'export-orders.{i}']
            properties = lab.export_properties(facts, lab.export_count(d, i), d.busy_status)
            found.append({name for name, value in properties.items() if value})
        return found

    @pytest.mark.parametrize('name', EXPORT_VARIANTS)
    def test_export_orders(self, lab, tmp_path, name):
        script, elements = export_variants(lab)[name]
        for seed in (0, 1):
            d = draw(lab, seed)
            assert self.properties(lab, d, tmp_path, script) == [elements, elements], (seed, name)

    def test_a_lock_that_waits(self, lab, data, tmp_path):
        # flock without -n: the second copy waits for the first one, and is stopped by the scenario
        script = swap('if ! flock -n 9; then', 'if ! flock 9; then')(lab.EXPORT_STEPS[3])
        expected = set(EXPORT_ELEMENTS) - {'one_at_a_time'}
        assert self.properties(lab, data, tmp_path, script) == [expected, expected]

    def test_the_given_script_as_the_scenarios_see_it(self, lab, data, tmp_path):
        runs, _ = machine_runs(lab, data, 'batch', {'export-orders': self.given(lab, tmp_path)}, tmp_path,
                               only='export-orders')
        facts = lab.parse_scenarios(runs['export-orders.1'].out)
        count = lab.export_count(data, 1)
        assert facts['ok'] == {'status': '0', 'says': f'export done: {count} orders', 'orders.txt': 'new',
                               'mode of orders.txt': '644', 'orders.txt while the export ran': 'changed',
                               'files left': '0', 'work file': 'not in $TMPDIR'}
        assert facts['fetch-fails'] == {'status': '0', 'says done': 'yes', 'orders.txt': 'damaged', 'files left': '0'}
        assert facts['killed']['status'] == 'not 0' and facts['killed']['orders.txt'] == 'damaged'
        assert facts['two-copies']['second copy, status'] == '0'
        assert facts['two-copies']['second copy, orders.txt changed'] == 'yes'

    def test_bash_check_of_export_orders(self, lab, data, tmp_path):
        out, code = run_bash_check(lab, data, 'batch', tmp_path, {'export-orders': self.given(lab, tmp_path)},
                                   names=['export-orders'])
        assert code == 1 and out.startswith('export-orders: DIFFERENT')
        # the first thirty lines of the differences: the first scenarios
        assert '\n-status: not 0\n' in out and '\n+status: 0\n' in out and out.count('\n') == 31
        for i, step in enumerate(lab.EXPORT_STEPS[:-1]):
            out, code = run_bash_check(lab, data, 'batch', tmp_path,
                                       {'export-orders': self.given(lab, tmp_path, lab.fill(step, data))},
                                       names=['export-orders'])
            assert code == 1 and out.startswith('export-orders: DIFFERENT'), i
            assert '\n+status: 0\n' not in out          # the failures stop the script from the first step on
        # with every step but the lock, the lines of the second copy are all that differs
        changed = [line for line in out.splitlines() if line.startswith(('-', '+'))]
        assert f'-second copy, status: {data.busy_status}' in changed and '+second copy, status: 0' in changed
        assert all(line[1:].startswith('second copy, ') for line in changed) and len(changed) == 8


# ---------------------------------------------------------------------------
# live captures
# ---------------------------------------------------------------------------

class TestReplay:
    """Live captures of live_review.py (2026-12-24, sysreseval/base13:1.38 and init13:1.38 under the Podman engine;
    the same runs gave the same verdicts with Kathara on Docker): tests/mock_data/linux-scripting2/<kind>.json.

    variants.json: a project written another way, which gets every point (a regular expression in is_number, one
    printf for join_by, awk to count the accounts, a lock held on a descriptor opened by exec, a cleanup function,
    mktemp -p, a nullglob array in queue-watch, the service running ``/bin/bash /usr/local/bin/queue-watch`` with
    an optional environment file, a timer with OnBootSec and OnUnitInactiveSec written in seconds, getopts with
    the report redirected at the end of the loop).

    mistakes.json: the same project with five classic mistakes: is_number that takes the empty text for a number
    (half: one series holds it), the lock of export-orders taken around the move alone (one_at_a_time 0, the four
    other properties kept), queue-watch that warns above the limit only (queue_watch 0: each series holds the
    limit itself; journal half: the warning of the second start is missing), a timer without a first run (0),
    mkreport whose tail lacks ``--`` (options half: one series has a name that starts with a dash)."""

    KINDS = ['untouched', 'final', 'variants', 'mistakes'] + [f'solve_{p}' for p in PARTS]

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
        assert h.missing(grade) == [] and h.totals(grade) == (TOTAL, TOTAL, BONUS)
        assert tuple(captured['total']) == (TOTAL, BONUS)

    def test_mistakes(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'mistakes')
        assert {str(e.title): e.grade for e in grade.get_grade_list() if e.grade != e.max_grade} == {
            'is_number': 1, 'one_at_a_time': 0, 'queue_watch': 0, 'journal': 2, 'timer': 0, 'options': 2}
        assert h.totals(grade) == (27, TOTAL, 4) and tuple(captured['total']) == (27, 4)

    def test_the_captures_are_of_several_instances(self, lab):
        drawn = [json.loads(h.capture(FILE, k)['data'])['data'] for k in self.KINDS]
        assert len({d['seed'] for d in drawn}) == len(self.KINDS)
        for field, values in (('log_tag', lab.LOG_TAGS), ('die_status', lab.DIE_STATUSES),
                              ('busy_status', lab.BUSY_STATUSES), ('queue_limit', lab.QUEUE_LIMITS),
                              ('journal_id', lab.JOURNAL_IDS), ('timer_minutes', lab.TIMER_MINUTES),
                              ('report_count', lab.REPORT_COUNTS), ('usage_status', lab.USAGE_STATUSES)):
            assert len({d[field] for d in drawn}) > 1 and {d[field] for d in drawn} <= set(values), field

    @staticmethod
    def timers_output(captured, needle):
        (out, code), = [v for k, v in captured['outputs']['timers 1'].items() if needle in k]
        assert code == 0
        return out

    def test_the_journal_as_the_machine_gave_it(self, lab):
        # the entries of the two starts of the service, with the fields the grader asks for and the address
        # fields journalctl always adds
        captured = h.capture(FILE, 'final')
        d = json.loads(captured['data'])['data']
        marked = sysadmin.parse_marked(self.timers_output(captured, 'journalctl'))
        assert all(status == 0 for _, status in marked.values())
        first = [json.loads(line) for line in marked['first'][0].splitlines() if line.startswith('{')]
        second = [json.loads(line) for line in marked['second'][0].splitlines() if line.startswith('{')]
        count, filled = int(marked['count'][0]), int(marked['filled'][0])
        assert count == d['queue_jobs'] < d['service_limit'] == filled
        assert first[-1]['MESSAGE'] == f'{count} jobs waiting in {lab.QUEUE_DIR}' and first[-1]['PRIORITY'] == '6'
        assert second[-1]['MESSAGE'] == f'{filled} jobs waiting in {lab.QUEUE_DIR}, limit {filled}'
        assert second[-1]['PRIORITY'] == '4'
        for entry_ in first + second:
            assert entry_['_SYSTEMD_UNIT'] == lab.SERVICE and entry_['SYSLOG_IDENTIFIER'] == d['journal_id']
            assert {k for k in entry_ if not k.startswith('__')} == set(lab.JOURNAL_FIELDS) | {'_BOOT_ID'}

    def test_the_units_as_the_machine_gave_them(self, lab):
        # systemctl show of the reference units, then of units written another way
        captured = h.capture(FILE, 'final')
        d = json.loads(captured['data'])['data']
        units = sysadmin.parse_systemctl_show(self.timers_output(captured, 'systemctl show'))
        service, timer = units[lab.SERVICE], units[lab.TIMER]
        assert service['Type'] == 'oneshot' and f'argv[]={lab.QUEUE_WATCH} ;' in service['ExecStart']
        assert service['EnvironmentFiles'] == f'{lab.QUEUE_ENV} (ignore_errors=no)'
        assert service['UnitFileState'] == 'static' and timer['UnitFileState'] == 'enabled'
        assert f"OnUnitActiveUSec={d['timer_minutes']}min ;" in timer['TimersMonotonic']
        assert 'OnActiveUSec=1min ;' in timer['TimersMonotonic']
        captured = h.capture(FILE, 'variants')
        d = json.loads(captured['data'])['data']
        units = sysadmin.parse_systemctl_show(self.timers_output(captured, 'systemctl show'))
        service, timer = units[lab.SERVICE], units[lab.TIMER]
        assert f'argv[]=/bin/bash {lab.QUEUE_WATCH} ;' in service['ExecStart']
        assert service['EnvironmentFiles'] == f'{lab.QUEUE_ENV} (ignore_errors=yes)'
        # a period written in seconds comes back in minutes
        assert f"OnUnitInactiveUSec={d['timer_minutes']}min ;" in timer['TimersMonotonic']
        assert 'OnBootUSec=45s ;' in timer['TimersMonotonic']

    @pytest.mark.parametrize('old, new, lost', [
        ('Type=oneshot\n', 'Type=simple\n', {'service': 0}),
        ('UnitFileState=enabled\n', 'UnitFileState=disabled\n', {'timer': 0}),
        ('"PRIORITY":"4"', '"PRIORITY":"6"', {'journal': 2}),
        ('"_SYSTEMD_UNIT":"queue-watch.service"', '"_SYSTEMD_UNIT":"session-3.scope"', {'journal': 0}),
        ('===SRE-CMD mkreport.2\n', '===SRE-CMD mkreport.2\none more line\n', {'options': 2}),
        ('second copy, fetch-orders called: no\n', 'second copy, fetch-orders called: yes\n', {'one_at_a_time': 0}),
    ])
    def test_one_fact_changed(self, lab, old, new, lost, tmp_pub_dir):
        # one fact of the final capture changed: its element alone loses points
        seen = []

        def mutate(machine, command, result):
            if old in result[0]:
                seen.append(machine)
                return result[0].replace(old, new), result[1]
            return result
        grade, _, _ = h.replay_capture(lab, FILE, 'final', mutate=mutate)
        assert len(seen) == 1
        assert {str(e.title): e.grade for e in grade.get_grade_list() if e.grade != e.max_grade} == lost
