"""The host performance lab (lab/sre/_DRAFT_misc/host-performance.py) without a machine: what each project draws, the scripts of
its states (read by bash), what a student can read, and the real reports of projects replayed through grade()
(tests/mock_data/host-performance/: untouched, `final`, typical mistakes, other right ways)."""
import base64
import datetime
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.instructor_text import hint_levels, keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import host_perf as perf  # noqa: E402
import uml  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'host-performance.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'host-performance'

POINTS = {'part1': 15, 'part2': 20, 'part3': 16, 'part4': 18, 'part5': 14, 'part6': 18,
          'bonus_pressure': 6, 'bonus_slices': 4, 'bonus_zram': 4}
BONUS_PARTS = {'bonus_pressure', 'bonus_slices', 'bonus_zram'}
# the machine of each part: a part never needs another one (part 1 has typed answers only)
MACHINE_OF = {'part2': 'memory', 'part3': 'disk', 'part4': 'limits', 'part5': 'history', 'part6': 'tickets',
              'bonus_pressure': 'disk', 'bonus_slices': 'limits', 'bonus_zram': 'memory'}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('host_performance_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    return lab.Data.generate()


@pytest.fixture(scope='module')
def drawn(lab):
    return [lab.Data.generate() for _ in range(300)]


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _state_ops(ns, name):
    """{machine: [ops, in order]} registered by the state *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault(machine, []).extend(op_list)
    return ops


def _scripts(op_list):
    """The bash scripts these operations run in the guest."""
    found = [re.match(r'echo ([A-Za-z0-9+/=]+) \| \S*sre-guest run ', str(op)) for op in op_list if isinstance(op, str)]
    return [base64.b64decode(m[1]).decode() for m in found if m]


def _tools(op_list):
    """The orders given to `sre-guest`, without the scripts."""
    return [str(op).split()[1] for op in op_list if isinstance(op, str) and str(op).startswith(uml.TOOL_PATH)]


def _file(script, path):
    """The text that the lines of uml.write_file() put in *path*."""
    return base64.b64decode(re.search(rf'echo (\S+) \| base64 -d > {re.escape(path)}\n', script)[1]).decode()


def _simulate(lab, data, outputs, answers='final'):
    """grade() pass after pass like run_tests(); *outputs*: (machine, command, step) → (stdout, code)."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            grade._answers = dict(answers) if isinstance(answers, dict) else dict(grade.get_cheat_answers(answers) or {}) if answers else {}
        else:
            assert current == keys, "the registered tests changed between two passes"
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = outputs(m, key[0], s)
        step += 1
    return grade


def _totals(grade):
    elements = grade.get_grade_list()
    return sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus)


def _lost(grade):
    return {str(e.title) for e in grade.get_grade_list() if e.grade != e.max_grade}


def _in(report, section, pattern, new):
    """*report* with *pattern* replaced in the section `===SRE-CMD <section>` alone (unchanged when it has none)."""
    head, start, rest = report.partition(f'===SRE-CMD {section}\n')
    body, end, tail = rest.partition(f'===SRE-CMD-RC {section} ')
    return head + start + re.sub(pattern, new, body) + end + tail


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# what a project draws
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        assert lab.Data.from_json(data.to_json()) == data

    def test_a_name_has_one_place(self, drawn):
        for d in drawn:
            names = [*{name for case in d.case_services.values() for name in case}, d.victim, d.culprit, *d.memory_quiet, d.writer, d.copier,
                     *d.disk_quiet, d.spinner, d.reader, d.saver, *d.ticket_services.values(), *d.ticket_quiet]
            disks = [*d.triage_disks, *d.disk_names, d.store_disk, d.swap_disk]
            assert len(set(names)) == len(names) == 31 and len(set(disks)) == len(disks) == 7

    def test_the_names_are_not_those_of_the_course(self, lab, ns):
        course = set(re.findall(r'[a-z0-9-]+', ns.informations.resolve('en').lower()))
        assert not course & {*lab.SERVICE_NAMES, *lab.DISK_NAMES, *lab.JOB_NAMES, *lab.CLEANER_NAMES}
        for name in (*lab.SERVICE_NAMES, *lab.DISK_NAMES, *lab.CLEANER_NAMES, lab.SHOP):
            perf.check_name(name)

    def test_part_1_has_one_answer(self, lab, drawn):
        for d in drawn:
            assert sorted(d.cases) == sorted(lab.RESOURCES) and d.spinning != d.waiting and min(d.spinning, d.waiting) >= 3
            for resource, names in d.case_services.items():
                assert len(names) == 5 and [n for n in names if n in d.guilty.values()] == [d.guilty[resource]]
            assert d.triage_priorities[d.swap_area] == max(d.triage_priorities) and len(set(d.triage_priorities)) == 3
            assert min(*d.triage_delays, d.disk_delay, d.ticket_delay) >= perf.MIN_DELAY_MS

    def test_what_is_in_memory_fits_in_the_first_swap_area(self, lab):
        """Else the kernel uses a second one, and the question has two answers."""
        assert lab.HOLD_MB + 60 < lab.SWAP_MB < min(lab.DISKS['triage'].values()) - 40

    def test_part_5(self, lab, drawn):
        for d in drawn:
            end = d.bad_start + d.bad_minutes
            assert d.bad_day != d.peak_day and 9 * 60 <= d.bad_start and end <= 18 * 60
            assert d.bad_start % 10 == 0 == d.peak_start % 10 and d.peak_start + 40 <= 18 * 60

    def test_only_the_cause_starts_with_the_incident(self, lab, drawn):
        for d in drawn:
            lines = [line.split() for line in lab.job_lines(d)]
            assert lines == sorted(lines)
            near = [name for day, time, name, word, *_ in lines if day == d.days[d.bad_day] and word == 'started'
                    and abs(int(time[:2]) * 60 + int(time[3:5]) - d.bad_start) <= 20]
            assert near == [d.jobs[0]]
            # nor is it the only one of that day, nor a job of that day only
            assert len({name for day, _, name, *_ in lines if day == d.days[d.bad_day]}) >= 5
            assert {day for day, _, name, *_ in lines if name == d.jobs[0]} == set(d.days)

    def test_the_times_of_the_package_add_up(self, lab, drawn):
        """An interval that would come out right without the empty line `OnCalendar=` proves nothing."""
        assert {d.collect_minutes for d in drawn} == set(lab.INTERVALS)
        for minutes in lab.INTERVALS:
            both = '{ OnCalendar=*-*-* *:00/10:00 ; next_elapse=n/a }\n{ OnCalendar=*-*-* *:00/%d:00 ; next_elapse=n/a }' % minutes
            assert minutes < 10 and perf.timer_period({'TimersCalendar': both}) is None

    def test_the_days_end_yesterday(self, lab):
        d = lab.Data.generate(today=datetime.date(2027, 1, 2))
        assert d.days == ['2026-12-30', '2026-12-31', '2027-01-01']

    def test_the_tickets_have_three_causes(self, lab, drawn):
        assert all(len(set(d.tickets)) == 3 for d in drawn) and {f for d in drawn for f in d.tickets} == set(lab.FAULTS)


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestStates:
    def test_initial_starts_every_guest_with_its_disks(self, lab, ns):
        ops = _state_ops(ns, 'initial')
        assert set(ops) == set(lab.MACHINES)
        for machine, op_list in ops.items():
            conf = [json.loads(op.content) for op in op_list if getattr(op, 'filename', '') == uml.CONF_PATH]
            assert [c['disks'] for c in conf] == [lab.DISKS[machine]] and _tools(op_list) == ['start']
            assert len(_scripts(op_list)) == 1

    @pytest.mark.parametrize('part', range(1, 7))
    def test_a_part_starts_again_as_at_the_beginning(self, lab, ns, part):
        machine = lab.MACHINES[part - 1]
        first = _state_ops(ns, 'initial')[machine]
        ops = _state_ops(ns, f'restart_part{part}')
        assert set(ops) == {machine}
        assert _tools(ops[machine]) == ['reset', 'start'] and _scripts(ops[machine]) == _scripts(first)

    def test_what_students_may_apply(self, lab):
        assert lab.allow_user_states
        assert set(lab.NetScheme.get_user_allowed_states()) == {f'restart_part{n}' for n in range(1, 7)}

    @pytest.mark.parametrize('part', sorted(MACHINE_OF))
    def test_a_solution_stays_on_its_machine(self, ns, part):
        assert set(_state_ops(ns, f'solve_{part}')) == {MACHINE_OF[part]}

    def test_final_is_every_solution(self, ns):
        final = {machine: ''.join(_scripts(op_list)) for machine, op_list in _state_ops(ns, 'final').items()}
        for part, machine in MACHINE_OF.items():
            for script in _scripts(_state_ops(ns, f'solve_{part}')[machine]):
                assert script in final[machine], part
        assert _state_ops(ns, 'solve_part1') == {} and 'triage' not in final

    def test_save_and_restore(self, lab, ns):
        saved, restored = _state_ops(ns, 'save'), _state_ops(ns, 'restore')
        for machine in lab.MACHINES:
            assert _tools(saved[machine]) == ['pack'] and _tools(restored[machine]) == ['unpack']

    def test_every_script_is_read_by_bash(self, lab, tmp_pub_dir):
        for tickets in (lab.FAULTS[:3], lab.FAULTS[2:]):
            d = lab.Data.generate()
            d.tickets = list(tickets)
            net = lab.NetScheme(data=d, running_lab_name=_running_name())
            for state in ('initial', 'final'):
                for machine, op_list in _state_ops(net, state).items():
                    for script in _scripts(op_list):
                        done = subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True)
                        assert done.returncode == 0, f"{state} {machine}: {done.stderr}"

    @pytest.mark.parametrize('fault', ['quota', 'cache', 'sync', 'forks', 'tasks'])
    def test_a_fault_is_on_the_machine_only_when_it_is_drawn(self, lab, fault):
        def faults(d):
            script, s = lab.given_tickets(d), d.ticket_services
            return {'quota': f"{s['quota']}.service.d/50-test.conf" in script,
                    'cache': 'cache_mb = 170' in _file(script, f"/etc/{s['cache']}.conf"),
                    'sync': 'defaults,sync' in script, 'forks': 'interval = 0' in _file(script, f"/etc/{s['forks']}.conf"),
                    'tasks': 'TasksMax=12' in _file(script, f"/etc/systemd/system/{s['tasks']}.service")}
        d = lab.Data.generate()
        others = [f for f in lab.FAULTS if f != fault]
        d.tickets = [fault, *others[:2]]
        assert {f for f, there in faults(d).items() if there} == set(d.tickets)
        d.tickets = others[:3]
        assert not faults(d)[fault]

    def test_each_load_has_the_service_it_is_about(self, lab, drawn):
        for d in drawn[:50]:
            for number, fault in enumerate(d.tickets, 1):
                group = lab.ticket_groups(d)[f'ticket{number}']
                assert set(group) == {d.ticket_services[fault], *d.ticket_quiet}


# ---------------------------------------------------------------------------
# the questions and the grade
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        parts = {}
        for e in grade.get_grade_list():
            assert bool(e.bonus) == (str(e.grade_part) in BONUS_PARTS)
            parts[str(e.grade_part)] = parts.get(str(e.grade_part), 0) + e.max_grade
        assert parts == POINTS and _totals(grade) == (0, 0)

    def test_every_question_has_a_fixed_hash(self):
        text = _LAB_PATH.read_text()
        assert len(re.findall(r'self\.question_(?:form|dummy|text)\(', text)) == 13       # the tickets: one call, three hashes
        hashes = re.findall(r'"([0-9a-f]{16})"', text)
        assert len(hashes) == len(set(hashes)) == 15

    @pytest.mark.parametrize('typed, minutes', [('14:30', 870), ('9:05', 545), ('14h30', 870), ('14:30:00', 870), ('14', None), ('', None)])
    def test_a_time(self, lab, typed, minutes):
        assert lab.minutes_of(typed) == minutes

    @pytest.mark.parametrize('typed, right', [
        ('2026-12-07', True), ('07', True), ('7', True), ('07/12/2026', True), ('12/07/26', True), ('2026-12-08', False), ('', False), ('17', False)])
    def test_a_day(self, lab, typed, right):
        assert lab.same_day(typed, '2026-12-07') == right

    def test_what_a_student_reads(self, lab, drawn, tmp_pub_dir):
        """The solutions are for the instructor, a hint is shown once it is taken, no placeholder is left in a text, and no
        question names what is to be found."""
        for d in drawn[:12]:
            grade = _simulate(lab, d, _nothing, answers=None)
            for q in grade.get_questions_ordered():
                text = q.description.resolve('en')
                assert not re.search(r'(?<!@@)\{[a-z_]\w*\}', text), q.question_hash
                for taken in range(4):
                    shown = keep_fragments(text, instructor=False, hints=taken)
                    assert 'Solution.' not in shown
                    if 'Solution.' in text:
                        assert hint_levels(shown) == list(range(1, taken + 1)), q.question_hash
                plain = keep_fragments(text, instructor=False, hints=0)
                assert not [name for name in (*d.guilty.values(), d.cleaner, d.victim, d.culprit, d.writer, d.jobs[0], d.ticket_services['cache'],
                                              d.ticket_services['forks']) if re.search(rf'\b{name}\b', plain)]

    def test_the_answers_typed_are_not_in_the_hints(self, lab, drawn, tmp_pub_dir):
        for d in drawn[:12]:
            questions = _simulate(lab, d, _nothing, answers=None).get_questions_ordered()
            for q, words in ((questions[1], [*d.guilty.values(), f'/srv/{d.triage_disks[d.swap_area]}/swapfile']),
                             (questions[3], [d.victim, d.culprit]), (questions[5], [d.writer, d.copier]),
                             (questions[7], [d.jobs[0]])):
                shown = keep_fragments(q.description.resolve('en'), instructor=False, hints=3)
                assert not [word for word in words if word in shown]

    def test_what_the_questions_name(self, lab, ns, data, tmp_pub_dir):
        """The section of the course that each question refers to, and the states."""
        questions = ' '.join(q.description.resolve('en') for q in _simulate(lab, data, _nothing, answers=None).get_questions_ordered())
        course = ns.informations.resolve('en')
        assert set(re.findall(r'@@ref:(\w+)@@', questions + course)) <= set(re.findall(r'@@sec:(\w+)@@', course))
        for n in range(1, 7):
            state = getattr(lab.NetScheme, f'restart_part{n}')
            assert state._sre_state_description.resolve('en').startswith(f'Start part {n} again')
        assert '*Start part N again*' in questions


class TestReplay:
    """What the grader read on a test host: {"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>":
    [stdout, exit code]}}, "answers", "total"}."""

    @staticmethod
    def _captured(lab, kind):
        captured = json.loads((MOCK / f'{kind}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        return captured, lab.Data.from_json(json.dumps(stored))

    def _replay(self, lab, kind, change=None, answers=None):
        """*change*: (machine, function of the text of its reports), which changes one of them at least."""
        captured, data = self._captured(lab, kind)
        changed = []

        def output(machine, command, step):
            out, code = captured['outputs'][f"{machine} {step}"][command]
            if change and machine == change[0]:
                new = change[1](out, data)
                changed.append(new != out)
                out = new
            return out, code

        grade = _simulate(lab, data, output, answers=captured['answers'] if answers is None else answers(captured['answers'], data))
        if change is None and answers is None:
            assert _totals(grade) == tuple(captured['total'])
        assert change is None or any(changed), "the change of the test changes nothing"
        return grade

    def test_untouched(self, lab, tmp_pub_dir):
        assert _totals(self._replay(lab, 'untouched')) == (0, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade = self._replay(lab, 'final')
        assert _lost(grade) == set() and _totals(grade) == (101, 14)

    def test_mistakes(self, lab, tmp_pub_dir):
        """What is done now and lost at a reboot, or written and not in effect; answers that are nearly right."""
        grade = self._replay(lab, 'wrong')
        assert {str(e.title) for e in grade.get_grade_list() if e.grade} == {
            'cpu_service', 'memory_service', 'disk_name', 'cleaner_stopped', 'swap_now', 'cpu_now', 'ticket1_running', 'ticket2_cause',
            'ticket3_running'}

    def test_other_right_ways(self, lab, tmp_pub_dir):
        """Commands and files other than those of the solutions, after a reboot of each machine."""
        assert _lost(self._replay(lab, 'other')) == set()

    @pytest.mark.parametrize('machine, change, lost', [
        ('memory', lambda s, d: _in(s, f'show.{d.cleaner}.timer', r'ActiveState=\w+', 'ActiveState=active'), {'cleaner_stopped'}),
        ('memory', lambda s, d: _in(s, f'show.{d.cleaner}.timer', r'UnitFileState=\w+', 'UnitFileState=enabled'), {'cleaner_disabled'}),
        ('memory', lambda s, d: _in(s, f'kernel.{d.victim}.service', r'oom_score_adj -\d+', 'oom_score_adj 0'), {'protected'}),
        ('memory', lambda s, d: _in(s, 'swaps', r'/dev/ubdb.*\n', ''), {'swap_now'}),
        ('memory', lambda s, d: _in(s, 'fstab', r'.*\bswap\b.*\n', ''), {'swap_at_boot'}),
        ('memory', lambda s, d: _in(s, 'swappiness', r'\d+', '60'), {'swappiness'}),
        ('memory', lambda s, d: _in(s, 'swaps', r'(/dev/zram0.*\s)\d+\n', r'\1-3\n'), {'zram_now'}),
        ('disk', lambda s, d: _in(s, 'running', r'directory = \S+', f'directory = /srv/{d.slow_name}/events'), {'directory'}),
        ('disk', lambda s, d: _in(s, 'settings', r'(?m)^flush.*$', 'flush = 0'), {'flush'}),
        ('disk', lambda s, d: _in(s, 'show.pressure-alert.timer', r'UnitFileState=\w+', 'UnitFileState=disabled'), {'alert_timer'}),
        ('limits', lambda s, d: _in(s, f'kernel.{d.spinner}.service', r'cpu\.max \d+', 'cpu.max max'), {'cpu_now'}),
        ('limits', lambda s, d: _in(s, f'kernel.{d.saver}.service', r'wbps=\d+', 'wbps=max'), {'write_now'}),
        ('history', lambda s, d: _in(s, 'show.sysstat.service', r'UnitFileState=\w+', 'UnitFileState=disabled'), {'collection'}),
    ], ids=['cleaner-started-again', 'cleaner-at-boot', 'not-restarted', 'no-swap', 'swap-lost-at-boot', 'swappiness', 'zram-last',
            'old-directory', 'old-flush', 'alert-at-boot', 'no-quota', 'no-write-limit', 'collection-at-boot'])
    def test_one_thing_missing(self, lab, tmp_pub_dir, machine, change, lost):
        assert _lost(self._replay(lab, 'final', (machine, change))) == lost

    @pytest.mark.parametrize('question, field, value, lost', [
        (1, 'cpu_count', lambda d: str(d.spinning + 1), 'cpu_count'),
        (1, 'memory_area', lambda d: f'/srv/{d.triage_disks[d.swap_area - 1]}/swapfile', 'memory_area'),
        (3, 'victim', lambda d: d.culprit, 'victim'),
        (5, 'service', lambda d: d.copier, 'service'),
        (7, 'day', lambda d: d.days[d.peak_day], 'day'),
        (7, 'job', lambda d: d.jobs[1], 'job'),
    ])
    def test_a_wrong_answer(self, lab, tmp_pub_dir, question, field, value, lost):
        key = re.findall(r'"([0-9a-f]{16})"', _LAB_PATH.read_text())[question]

        def answers(given, d):
            form = json.loads(given[key]) if isinstance(given[key], str) else dict(given[key])
            assert field in form
            return {**given, key: json.dumps({**form, field: value(d)})}
        assert _lost(self._replay(lab, 'final', answers=answers)) == {lost}
