"""Offline tests of the first awk lab (lab/sre/_DRAFT_misc/awk1.py): the data and the hidden inputs drawn from
them (every case a question announces is really there, every expected output is non-empty), the states, the
grading contract (each program on its own two hidden inputs, each part alone, half points, the order of the
lines), the texts, and, where gawk is installed, the reference programs and the classic mistakes run for real.
"""
import random
import shutil
import subprocess
from collections import Counter

import pytest

import linux_admin_helpers as h
import program_check as pc
from SRE.instructor_text import keep_fragments

FILE = 'awk1.py'
PARTS = {'part1': 8, 'part2': 8, 'part3': 10, 'bonus': 4}
TOTAL, BONUS = 26, 4
MARK = '===SRE-CMD'
SEEDS = range(150)
GAWK = shutil.which('gawk')


@pytest.fixture(scope='module')
def lab():
    return h.load_lab(FILE)


@pytest.fixture(scope='module')
def data(lab):
    random.seed(20261215)
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def draw(lab, seed):
    random.seed(seed)
    return lab.Data.generate()


def machine_cases(lab, d, machine):
    files = lab.hidden_files(d, machine)
    return files, [c for p in lab.PROGRAMS if p.machine == machine for c in lab.program_cases(d, files, p)]


def program_of(case):
    return case.key.rsplit('.', 1)[0]


def fake_output(cases, answer):
    """The output of check_cmd as the machine prints it; answer(case) -> (stdout, status)."""
    parts = []
    for c in cases:
        out, status = answer(c)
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
    return lambda c: (c.expected, 0) if predicate(c) else ('', 2)


class TestData:
    def test_many_draws(self, lab):
        for seed in range(60):
            d = draw(lab, seed)
            assert len(set(d.users)) == 5 and all(2000 < uid < 3000 for uid in d.uids)
            assert sorted(d.shells) == sorted(['/bin/bash', '/bin/bash', '/bin/sh', '/usr/sbin/nologin', ''])
            kind, _, word = d.job.partition('-')
            assert kind in lab.JOB_KINDS and word in lab.WORDS
            assert 27 <= d.hot <= 32 and 18 <= d.dry <= 25 and 3 <= d.top_n <= 5
            assert len({d.ips.server, d.ips.sensors, d.ips.web}) == 3

    def test_json_round_trip(self, data):
        assert type(data).from_json(data.to_json()).to_json() == data.to_json()

    def test_deterministic(self, lab, data):
        assert lab.samples(data) == lab.samples(data)
        for m in lab.MACHINES:
            assert lab.hidden_files(data, m) == lab.hidden_files(data, m)
            assert machine_cases(lab, data, m)[1] == machine_cases(lab, data, m)[1]


class TestPrograms:
    def test_table(self, lab):
        names = [p.name for p in lab.PROGRAMS]
        assert len(set(names)) == len(names) and set(lab.SOLUTIONS) == set(names)
        points = Counter()
        for p in lab.PROGRAMS:
            assert p.points % 2 == 0  # half points for one input of two
            points[p.part] += p.points
        assert dict(points) == PARTS
        assert {p.name for p in lab.PROGRAMS if not p.ordered} == {'per-client', 'bytes-per-status',
                                                                   'daily-visitors'}

    def test_solutions_of_the_instance(self, lab, data):
        for p in lab.PROGRAMS:
            text = lab.solution(p.name, data)
            assert '@' not in text and text.startswith(f'# {p.name}.awk: ') and text.endswith('\n')
        assert f'"{data.job}"' in lab.solution('job', data)
        assert f'$3 > {data.hot} || $4 < {data.dry}' in lab.solution('alerts', data)
        assert f'head -n {data.top_n}' in lab.solution('top-clients', data)

    def test_each_machine_check_is_small(self, lab):
        # one environment string carries every test of a machine: far below the 128 KiB of Linux
        for seed in range(20):
            d = draw(lab, seed)
            for m in lab.MACHINES:
                files, cases = machine_cases(lab, d, m)
                command = pc.check_cmd(files, cases)
                assert len(command) < 60000 and '\n' not in command and '@@@' not in command


class TestHiddenInputs:
    """Every case a question announces is in the files of the evaluation, for many instances."""

    def test_expected_outputs_never_empty(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for m in lab.MACHINES:
                for c in machine_cases(lab, d, m)[1]:
                    assert pc.normalize(c.expected), (seed, c.key)

    def test_passwd(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                rows = [line.split(':') for line in lab.hidden_passwd(d, i).splitlines()]
                assert all(len(r) == 7 for r in rows)
                uids = {int(r[2]) for r in rows}
                assert {999, 1000, 60001, 65534} <= uids and (60000 if i == 1 else 59999) in uids
                shells = {r[6] for r in rows}
                assert {'', '/usr/sbin/nologin', '/sbin/nologin', '/bin/false', '/bin/sync'} <= shells
                assert any(' ' in r[4] for r in rows)
                assert len({r[0] for r in rows}) == len(rows)

    def test_hosts(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_hosts(d, i).splitlines()
                entries = [line for line in lines if line.split() and not line.split()[0].startswith('#')]
                assert any('\t' in line for line in entries) and any('  ' in line for line in entries)
                assert any(len(line.split()) == 2 for line in entries)
                assert any(':' in line.split()[0] for line in entries)
                assert any(line[:1] in ' \t' and line.strip().startswith('#') for line in lines)
                assert any(line and not line.strip() for line in lines)
            assert any(line[:1] in ' \t' and not line.strip().startswith('#') and line.strip()
                       for line in lab.hidden_hosts(d, 2).splitlines())

    def test_jobs(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                text = lab.hidden_jobs(d, i)
                starts = text.count(f' job {d.job} started')
                assert starts == i == text.count(f' job {d.job} finished')
                assert f' job {d.job}-check started' in text
                run = lab.ref_job(text, d).splitlines()
                assert any(' finished ' in line and f' job {d.job} ' not in line for line in run)  # another job
                first_check = text.index(f' job {d.job}-check started')
                assert first_check < text.index(f' job {d.job} started')

    def test_readings(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            rows1 = list(lab._readings(lab.hidden_readings(d, 1)))
            celsius = [c for _, _, c, _ in rows1]
            assert {f'{d.hot}.0', '9.5', '4.0'} <= set(celsius)
            assert any(float(c) > d.hot for c in celsius)
            assert all(float(c) > 0 for c in celsius)          # a minimum started at 0 is wrong here
            humidity = [int(h_) for _, _, _, h_ in rows1]
            assert d.dry in humidity and any(10 <= x < d.dry for x in humidity)
            rows2 = list(lab._readings(lab.hidden_readings(d, 2)))
            assert all(float(c) < 0 for _, _, c, _ in rows2)   # a maximum started at 0 is wrong here
            assert any(int(h_) < d.dry for _, _, _, h_ in rows2) and any(int(h_) == d.dry for *_, h_ in rows2)
            for rows in (rows1, rows2):
                assert all(c != '-0.0' and len(s) <= 10 for _, s, c, _ in rows)
                # a humidity of one digit, an alert by its humidity alone: a string comparison with DRY misses it
                assert any(int(h_) < 10 and float(c) <= d.hot for _, _, c, h_ in rows)

    def test_access(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                text = lab.hidden_access(d, i)
                fields = [line.split() for line in text.splitlines()]
                assert any(f[8] == '304' and f[9] == '-' for f in fields)
                paths = Counter(f[6] for f in fields).most_common(2)
                assert paths[0][1] > paths[1][1]
                clients = sorted(Counter(f[0] for f in fields).values(), reverse=True)
                assert len(set(clients[:d.top_n + 1])) == d.top_n + 1
                assert clients[0] >= 10 and clients[d.top_n - 1] <= 9   # sort -r puts the first one last
                hours = {f[3][13:15] for f in fields}
                assert not hours & {'03', '04'}
                assert len({f[3][1:12] for f in fields}) == (2 if i == 1 else 3)
                assert len(text) < 14000 and len(fields) <= 70


class TestSamples:
    """The data of the machines (what awk-check runs the programs on) hold the cases the questions name, so that
    awk-check shows the classic mistakes."""

    def test_readings(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            rows = list(lab._readings(lab.sample_readings(d)))
            assert all(float(c) > 0 for _, _, c, _ in rows)                       # a minimum started at 0
            assert any(c == f'{d.hot}.0' and int(h_) > d.dry for _, _, c, h_ in rows)
            assert any(c == '9.5' for _, _, c, _ in rows) and any(c == '4.0' for _, _, c, _ in rows)
            assert any(int(h_) == d.dry and float(c) <= d.hot for _, _, c, h_ in rows)
            assert any(int(h_) < 10 and float(c) <= d.hot for _, _, c, h_ in rows)
            assert all(float(c) < 0 for _, _, c, _ in lab._readings(lab.sample_freezer(d)))  # a maximum at 0

    def test_access(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            clients = sorted(Counter(line.split()[0] for line in lab.sample_access(d).splitlines()).values(),
                             reverse=True)
            assert len(set(clients[:d.top_n + 1])) == d.top_n + 1
            assert clients[0] >= 100 and clients[d.top_n - 1] <= 99

    def test_server_accounts(self, lab, data, tmp_pub_dir):
        # UID 999 and 1000, 65534, /bin/false and /bin/sync are those of the image (base13 1.38)
        server1 = h.commands(h.state_ops(h.net_scheme(lab, FILE, data), 'initial'), 1, 'server')
        uids = {uid for _, uid, _ in lab.server_accounts(data)}
        assert {60000, 60001} <= uids and '' in {shell for *_, shell in lab.server_accounts(data)}
        assert any(c.startswith('useradd -r ') and ' -s /sbin/nologin ' in c for c in server1)


class TestStates:
    def test_states(self, lab):
        assert h.states(lab) == ['final', 'solve_bonus', 'solve_part1', 'solve_part2', 'solve_part3']

    @pytest.mark.parametrize('state', ['initial', 'final', 'solve_part1', 'solve_part2', 'solve_part3',
                                       'solve_bonus'])
    def test_one_line_commands(self, lab, data, state, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), state)
        assert ops and all('\n' not in c for c in h.commands(ops))

    def test_initial(self, lab, data, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), 'initial')
        server1 = h.commands(ops, 1, 'server')
        accounts = lab.server_accounts(data)
        assert [c for c in server1 if c.startswith('useradd -m')] == [
            f"useradd -m -u {uid} -s {shell or '/bin/sh'} {login}" for login, uid, shell in accounts]
        assert [c for c in server1 if c.startswith('usermod')] == [
            f"usermod -s '' {login}" for login, _, shell in accounts if not shell]
        assert 'useradd -r -M -s /sbin/nologin scanner' in server1
        assert h.commands(ops, 2, 'server') == ['cat /etc/passwd']
        assert set(h.files(ops, 3, 'server')) == {'/home/admin/awk/expected/humans.out', '/home/admin/awk/expected/logins.out'}
        samples = lab.samples(data)
        for p in lab.PROGRAMS:
            files = h.files(ops, 1, p.machine)
            assert files[lab.CHECK].count(f'check {p.name} ') == 1
            if p.sample != lab.PASSWD:
                assert files[p.sample] == samples[p.sample]
                assert files[f'/home/admin/awk/expected/{p.name}.out'] == p.reference(samples[p.sample], data)
        sensors = h.files(ops, 1, 'sensors')
        assert sensors[lab.FREEZER] == samples[lab.FREEZER]
        assert sensors['/home/admin/awk/expected/stats-freezer.out'] == lab.ref_stats(samples[lab.FREEZER])
        assert sensors[lab.CHECK].count('check stats-freezer /home/admin/awk/stats.awk ') == 1
        assert h.files(ops, 1, 'web')[lab.HOSTS] != samples[lab.HOSTS]  # the sample is server's alone

    def test_initial_reads_passwd_back(self, lab, data, tmp_pub_dir):
        """The multi-pass initial: the expected outputs of humans and logins come from the real /etc/passwd."""
        ns = h.net_scheme(lab, FILE, data)
        ns._ops, ns._host_ops = {}, {}
        ns.reset_state_results()
        ns.initial()
        passwd = lab.hidden_passwd(data, 1)
        results = ns._cmd_results[('server', 2)]
        key = next(k for k in results if k[0] == 'cat /etc/passwd')
        results[key] = (passwd, 0)
        ns._ops = {}
        ns.initial()
        *writes, chown = ns._ops[3]['server']       # given to the students once they are written
        assert str(chown) == 'chown -R admin:admin /home/admin/awk'
        files = {op.filename: op.content for op in writes}
        content = {k: v.decode() if isinstance(v, bytes) else v for k, v in files.items()}
        assert content['/home/admin/awk/expected/humans.out'] == lab.ref_humans(passwd)
        assert content['/home/admin/awk/expected/logins.out'] == lab.ref_logins(passwd)

    def test_solve_states(self, lab, data, tmp_pub_dir):
        ns = h.net_scheme(lab, FILE, data)
        union = {}
        for part in ('part1', 'part2', 'part3', 'bonus'):
            ops = h.state_ops(ns, f'solve_{part}')
            assert h.commands(ops) == []
            files = {(m, path): text for (s, m) in ops for path, text in h.files(ops, s, m).items()}
            assert files == {(p.machine, p.path): lab.solution(p.name, data) for p in lab.PROGRAMS if p.part == part}
            union.update(files)
        final = h.state_ops(ns, 'final')
        assert {(m, path): text for (s, m) in final for path, text in h.files(final, s, m).items()} == union

    def test_check_scripts(self, lab):
        for m in lab.MACHINES:
            script = pc.check_script(lab.check_entries(m))
            for p in lab.PROGRAMS:
                assert (f'check {p.name} {p.path} ' in script) == (p.machine == m)
            assert f'awk -f /home/admin/awk/per-client.awk {lab.ACCESS_LOG}' in pc.check_script(lab.check_entries('web'))
        assert [e.name for e in lab.check_entries('sensors')] == ['stats', 'stats-freezer', 'alerts', 'fahrenheit']
        assert lab.check_entries('sensors')[1].command == f'awk -f /home/admin/awk/stats.awk {lab.FREEZER}'


class TestGrading:
    def test_untouched(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        assert h.totals(grade) == (0, TOTAL, 0) and h.max_by_part(grade) == PARTS

    def test_missing_programs(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, responder(lab, data, right_when(lambda c: False)))
        assert h.totals(grade) == (0, TOTAL, 0)

    def test_everything(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, responder(lab, data, right_when(lambda c: True)))
        assert h.missing(grade) == [] and h.totals(grade) == (TOTAL, TOTAL, BONUS)

    @pytest.mark.parametrize('part', list(PARTS))
    def test_each_part_alone(self, lab, data, part, tmp_pub_dir):
        alone = right_when(lambda c: lab.PROGRAM[program_of(c)].part == part)
        grade = h.run(lab, FILE, data, {}, responder(lab, data, alone))
        assert h.by_part(grade) == {p: (PARTS[p] if p == part else 0) for p in PARTS}
        others = right_when(lambda c: lab.PROGRAM[program_of(c)].part != part)
        grade = h.run(lab, FILE, data, {}, responder(lab, data, others))
        assert h.by_part(grade) == {p: (0 if p == part else PARTS[p]) for p in PARTS}

    def test_each_program_alone(self, lab, data, tmp_pub_dir):
        for p in lab.PROGRAMS:
            grade = h.run(lab, FILE, data, {}, responder(lab, data, right_when(lambda c: program_of(c) == p.name)))
            assert {e.title: e.grade for e in grade.get_grade_list() if e.grade} == {p.key: p.points}

    def test_half_points(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, responder(lab, data, right_when(lambda c: c.key.endswith('.1'))))
        assert h.totals(grade) == (TOTAL // 2, TOTAL, BONUS // 2)
        assert all(e.grade * 2 == e.max_grade for e in grade.get_grade_list())

    def test_status_counts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, responder(lab, data, lambda c: (c.expected, 1)))
        assert h.totals(grade) == (0, TOTAL, 0)

    def test_order_of_the_lines(self, lab, data, tmp_pub_dir):
        def reversed_lines(c):
            return ''.join(reversed(c.expected.splitlines(keepends=True))), 0
        grade = h.run(lab, FILE, data, {}, responder(lab, data, reversed_lines))
        lost = {p.key for p in lab.PROGRAMS if p.ordered and any(
            len(pc.normalize(c.expected)) > 1 for c in lab.program_cases(data, lab.hidden_files(data, p.machine), p))}
        assert set(h.missing(grade)) == lost
        assert {'per_client', 'bytes_per_status', 'daily_visitors', 'top_page'}.isdisjoint(lost)
        assert {'stats', 'top_clients', 'hourly', 'humans'} <= lost

    def test_blanks_ignored(self, lab, data, tmp_pub_dir):
        def trailing_blanks(c):
            return ''.join(line.rstrip('\n') + '  \n\n' for line in c.expected.splitlines(keepends=True)), 0
        grade = h.run(lab, FILE, data, {}, responder(lab, data, trailing_blanks))
        assert h.totals(grade) == (TOTAL, TOTAL, BONUS)


class TestTexts:
    def test_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        ns = h.net_scheme(lab, FILE, data, instructor_mode=True)
        assert h.text_problems(grade, ns) == []
        assert h.questions_without_solution(grade) == []
        sections = [s.tag for s in h.resolve_informations(ns.informations)[1].sections('en')]
        assert sections == ['awk', 'fields', 'patterns', 'values', 'printing', 'computing', 'arrays', 'sorting',
                            'method', 'ref']

    def test_solutions_shown_to_the_instructor_only(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=False)
        shown = ''.join(h.text(q.description) for q in grade.get_questions_ordered())
        assert 'Solution' not in shown and 'For the instructor' not in shown
        shown = keep_fragments(shown, instructor=True, hints=0)   # without the hints: the last level gives the program
        assert not any(lab.solution(p.name, data).splitlines()[2] in shown for p in lab.PROGRAMS
                       if len(lab.solution(p.name, data).splitlines()) > 2)
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        shown = ''.join(h.text(q.description) for q in grade.get_questions_ordered())
        assert all(lab.solution(p.name, data) in shown for p in lab.PROGRAMS)

    def test_session_values(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        first = h.text(grade.get_questions_ordered()[0].description)
        for value in (data.job, f'{data.hot} °C', f'{data.dry} %', f'the {data.top_n} most active',
                      str(data.ips.web.ip)):
            assert value in first

    def test_course_is_the_same_for_every_instance(self, lab, tmp_pub_dir):
        courses = set()
        for seed in (1, 2):
            d = draw(lab, seed)
            d.compute_post_generate()
            ns = h.net_scheme(lab, FILE, d)
            courses.add(h.text(h.resolve_informations(ns.informations)[0]))
        assert len(courses) == 1

    def test_hashes(self):
        hashes = h.pinned_hashes(FILE)
        assert len(hashes) == 16 and len(set(hashes)) == 16
        assert all(isinstance(x, str) and len(x) == 16 and int(x, 16) >= 0 for x in hashes)

    def test_identifiers_without_accents(self):
        assert [s for s in h.tr_free_strings(FILE) if any(ord(c) > 127 and c.isalpha() for c in s)] == []

    def test_strip_instructor(self, lab, data, tmp_pub_dir, tmp_path):
        from strip_instructor import strip_source
        result = strip_source((h.LAB_DIR / FILE).read_bytes())
        assert result.warnings == [] and b'instructor(' not in result.data and result.calls
        stripped = tmp_path / 'awk1_stripped.py'
        stripped.write_bytes(result.data)
        spec = h.importlib.util.spec_from_file_location('awk1_stripped', stripped)
        module = h.importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        grade = h.run(module, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        assert h.totals(grade) == (0, TOTAL, 0)


# the classic mistakes: (program, a wrong version of its reference program) -> the inputs it fails
MISTAKES = [
    ('humans', lambda s: s.replace('$3 >= 1000 && $3 <= 60000', '$3 >= 1000'), {1, 2}),
    ('humans', lambda s: s.replace('$3 <= 60000', '$3 < 60000'), {1}),
    ('logins', lambda s: s.replace('    if (shell == "")\n        shell = "/bin/sh"\n', ''), {1, 2}),
    ('logins', lambda s: s.replace(' || $7 == "/sbin/nologin"', ''), {1, 2}),
    ('hosts', lambda s: s.replace('NF == 0 || $1 ~ /^#/', '/^#/'), {1, 2}),
    ('job', lambda s: s.split('\n')[0] + '\n/@JOB@/, /finished/\n', {1, 2}),
    ('job', lambda s: s.split('\n')[0] + '\n/job @JOB@ started/, /job @JOB@ finished/ { print; if ($4 == "@JOB@" && $5 == "finished") exit }\n',
     {2}),  # only the first run
    ('stats', lambda s: s.replace('n == 1 || $3 > max', '$3 > max'), {2}),
    ('stats', lambda s: s.replace('n == 1 || $3 < min', '$3 < min'), {1}),
    ('stats', lambda s: s.replace('NR > 1 {', '{'), {1, 2}),
    ('alerts', lambda s: s.replace('$3 > @HOT@', '$3 > "@HOT@"'), {1}),
    ('alerts', lambda s: s.replace('$3 > @HOT@', '$3 >= @HOT@'), {1}),
    ('alerts', lambda s: s.replace('$4 < @DRY@', '$4 < "@DRY@"'), {1, 2}),
    ('alerts', lambda s: s.replace('$4 < @DRY@', '$4 <= @DRY@'), {1, 2}),
    ('fahrenheit', lambda s: s.replace('BEGIN { FS = OFS = "," }', 'BEGIN { FS = "," }'), {1, 2}),
    ('bytes-per-status', lambda s: s.replace('{ bytes[$9] += $10 }', '$10 != "-" { bytes[$9] += $10 }'), {1, 2}),
    ('daily-visitors', lambda s: s.replace('!seen[day, $1]++ ', ''), {1, 2}),
    ('hourly', lambda s: s.replace('requests[hour] + 0', 'requests[hour]'), {1, 2}),
    ('top-clients', lambda s: s.replace('sort -k1,1nr', 'sort -r'), {1, 2}),
]


@pytest.mark.skipif(GAWK is None, reason='gawk is not installed (the macOS awk is another awk)')
class TestWithGawk:
    """The reference programs run by gawk give what the Python references compute, on the hidden inputs and
    on the samples; the classic mistakes fail the inputs that were built to catch them."""

    def run_awk(self, tmp_path, program, text):
        (tmp_path / 'p.awk').write_text(program)
        (tmp_path / 'in').write_text(text)
        r = subprocess.run([GAWK, '-f', str(tmp_path / 'p.awk'), str(tmp_path / 'in')], capture_output=True,
                           text=True, timeout=30, env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'})
        return r.stdout, r.returncode

    def test_references(self, lab, tmp_path):
        for seed in range(12):
            d = draw(lab, seed)
            samples = lab.samples(d)
            for p in lab.PROGRAMS:
                texts = [lab.HIDDEN[p.kind](d, i) for i in (1, 2)] + ([samples[p.sample]] if p.sample in samples else [])
                for text in texts:
                    out, code = self.run_awk(tmp_path, lab.solution(p.name, d), text)
                    assert code == 0 and pc.same_output(out, p.reference(text, d), p.ordered), (seed, p.name)

    def test_the_whole_check(self, lab, tmp_path):
        d = draw(lab, 7)
        for p in lab.PROGRAMS:
            (tmp_path / f'{p.name}.awk').write_text(lab.solution(p.name, d))
        for m in lab.MACHINES:
            files, cases = machine_cases(lab, d, m)
            cases = [pc.ProgramCase(c.key, c.command.replace(lab.AWK_DIR, str(tmp_path)), c.expected, c.ordered)
                     for c in cases]
            out = subprocess.run(['sh', '-c', pc.check_cmd(files, cases)], capture_output=True, text=True,
                                 timeout=120).stdout
            runs = pc.parse_runs(out)
            assert [c.key for c in cases if not pc.case_ok(runs, c)] == []

    @pytest.mark.parametrize('name, change, failing', MISTAKES)
    def test_mistakes(self, lab, tmp_path, name, change, failing):
        p = lab.PROGRAM[name]
        for seed in range(6):
            d = draw(lab, seed)
            template = change(lab.SOLUTIONS[name])
            assert template != lab.SOLUTIONS[name]
            wrong = (template.replace('@JOB@', d.job).replace('@HOT@', str(d.hot)).replace('@DRY@', str(d.dry))
                     .replace('@N@', str(d.top_n)))
            failed = set()
            for i in (1, 2):
                text = lab.HIDDEN[p.kind](d, i)
                out, code = self.run_awk(tmp_path, wrong, text)
                if code != 0 or not pc.same_output(out, p.reference(text, d), p.ordered):
                    failed.add(i)
            assert failed == failing, (seed, name)


class TestReplay:
    """Live captures of live_review.py (x08, 2026-12-19, sysreseval/base13:1.38 under the Podman engine, recorded
    again when the hidden readings and access logs changed; those of 2026-12-15 on x27 / x28 gave the same
    verdicts with Kathara too): tests/mock_data/awk1/<kind>.json. variants.json: a project whose programs were
    written another way (the UID as a number, one regex for the refused shells or for the comments, split() of a
    line or of the date, a sort pipe for top-page, printf, 1.8 for fahrenheit, the (in) test), and four classic
    mistakes: job.awk with a lazy range, stats.awk with the minimum and the maximum started at 0 (the first file
    is all above zero, the second all below), alerts.awk comparing strings, top-clients.awk sorted as text
    (sort -r)."""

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
        assert {e.title: e.grade for e in grade.get_grade_list() if e.grade != e.max_grade} == {
            'job': 0, 'stats': 0, 'alerts': 0, 'top_clients': 0}
        assert h.totals(grade) == (18, TOTAL, 2) and tuple(captured['total']) == (18, 2)

    def test_one_program_broken(self, lab, tmp_pub_dir):
        # the output of top-page.awk on the second hidden log changed: that element alone loses half
        def mutate(machine, command, result):
            if machine != 'web':
                return result
            out = result[0].replace('===SRE-CMD top-page.2\n', '===SRE-CMD top-page.2\n0 /nowhere\n', 1)
            return out, result[1]
        grade, _, _ = h.replay_capture(lab, FILE, 'final', mutate=mutate)
        assert h.missing(grade) == ['top_page'] and h.totals(grade) == (TOTAL - 1, TOTAL, BONUS)
