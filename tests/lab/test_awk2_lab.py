"""Offline tests of the second awk lab (lab/sre/_DRAFT_misc/awk2.py): the data and the hidden inputs drawn from
them (every case a question announces is really there, every expected output is non-empty), the states, the
grading contract (each program on its own runs, ssh-report's report, status and run by name, each part alone,
half points, the order of the lines), the texts, and, where gawk is installed, the reference programs and the
classic mistakes run for real.
"""
import dataclasses
import os
import random
import re
import shutil
import subprocess
from collections import Counter

import pytest

import linux_admin_helpers as h
import program_check as pc
from SRE.instructor_text import keep_fragments

FILE = 'awk2.py'
PARTS = {'part1': 10, 'part2': 12, 'part3': 10, 'bonus': 4}
TOTAL, BONUS = 32, 4
MARK = '===SRE-CMD'
SEEDS = range(150)
GAWK = shutil.which('gawk')


@pytest.fixture(scope='module')
def lab():
    return h.load_lab(FILE)


@pytest.fixture(scope='module')
def data(lab):
    random.seed(20261216)
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def draw(lab, seed):
    random.seed(seed)
    return lab.Data.generate()


def program_of(case):
    return case.key.rsplit('.', 1)[0]


def status_of(lab, d, files, case):
    """The exit status a right program ends with on this case."""
    if case.status is not None:
        return case.status
    if program_of(case) == 'ssh-report':
        return lab.report_of(files[f"auth.{case.key[-1]}"], d)[1]
    return 0


def fake_output(cases, answer):
    parts = []
    for c in cases:
        out, status = answer(c)
        body = out if not out or out.endswith('\n') else out + '\n'
        parts.append(f"{MARK} {c.key}\n{body}{MARK}-RC {c.key} {status}\n{MARK} {c.key}.err\n{MARK}-RC {c.key}.err 0\n")
    return ''.join(parts)


def responder(lab, d, answer):
    """answer(case, right_status) -> (stdout, status)"""
    def respond(machine, command):
        files, _, cases = lab.machine_cases(d, machine)
        assert command == pc.check_cmd(files, cases)
        return fake_output(cases, lambda c: answer(c, status_of(lab, d, files, c))), 0
    return respond


def right_when(predicate):
    return lambda c, status: (c.expected, status) if predicate(c) else ('', 2)


class TestData:
    def test_many_draws(self, lab):
        for seed in range(60):
            d = draw(lab, seed)
            assert len(set(d.keys)) == 2 and set(d.keys) <= set(lab.SECRET_KEYS)
            assert 5 <= d.fail_limit <= 12
            assert len({d.ips.app, d.ips.admin, d.ips.bastion}) == 3

    def test_json_round_trip(self, data):
        assert type(data).from_json(data.to_json()).to_json() == data.to_json()

    def test_deterministic(self, lab, data):
        assert lab.samples(data) == lab.samples(data)
        for m in lab.MACHINES:
            assert lab.machine_cases(data, m) == lab.machine_cases(data, m)


class TestPrograms:
    def test_table(self, lab):
        names = [p.name for p in lab.PROGRAMS]
        assert len(set(names)) == len(names) and set(lab.SOLUTIONS) == set(names)
        points = Counter()
        for p in lab.PROGRAMS:
            assert p.points % 2 == 0
            points[p.part] += p.points
        assert dict(points) == PARTS
        assert {p.name for p in lab.PROGRAMS if not p.ordered} == {'drops-by-name'}
        assert lab.PROGRAM['ssh-report'].path == '/usr/local/bin/ssh-report'

    def test_solutions_of_the_instance(self, lab, data):
        for p in lab.PROGRAMS:
            text = lab.solution(p.name, data)
            assert not re.search(r'@[A-Z0-9]+@', text) and text.endswith('\n')
            assert (text.startswith('#!/usr/bin/awk -f\n') if p.name == 'ssh-report'
                    else text.startswith(f'# {p.name}.awk: '))
        assert all(f'/{k}=[^ ]*/' in lab.solution('mask', data) for k in data.keys)
        assert f'exit (worst >= {data.fail_limit})' in lab.solution('ssh-report', data)

    def test_each_machine_check_is_small(self, lab):
        for seed in range(20):
            d = draw(lab, seed)
            for m in lab.MACHINES:
                files, _, cases = lab.machine_cases(d, m)
                command = pc.check_cmd(files, cases)
                assert len(command) < 60000 and '\n' not in command and '@@@' not in command


class TestHiddenInputs:
    """Every case a question announces is in the files of the evaluation, for many instances."""

    def test_expected_outputs_never_empty(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for m in lab.MACHINES:
                for c in lab.machine_cases(d, m)[2]:
                    assert pc.normalize(c.expected), (seed, c.key)

    def test_access(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                months = {line.split()[3][4:7] for line in lab.hidden_access(d, i).splitlines()}
                assert months == set(lab.MONTHS)

    def test_ini(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_ini(d, i).splitlines()
                assert '' in lines and '   ' in lines
                assert any(x.startswith(';') for x in lines) and any(x.startswith('#') for x in lines)
                assert any(x.startswith(' ') and x.strip().startswith(';') for x in lines)
                assert any(x.startswith((' ', '\t')) and '=' in x for x in lines)
                assert any(x.strip().endswith('=') for x in lines)                       # an empty value
                assert any(x.count('=') > 1 for x in lines)                              # '=' in a value
                assert any(re.fullmatch(r'\[ \w+ \]', x) for x in lines)
                assert any(' = ' in x for x in lines) and any(re.match(r'\w+=\S', x) for x in lines)
                first_section = next(k for k, x in enumerate(lines) if x.startswith('['))
                assert any('=' in x for x in lines[:first_section])
                assert lab.ref_ini('\n'.join(lines)).startswith('name=')

    def test_app_log(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            k1, k2 = d.keys
            for i in (1, 2):
                lines = lab.hidden_app(d, i).splitlines()
                assert any(f' {k1}=' in x and f' {k2}=' in x for x in lines)
                assert any(x.count(f' {k1}=') == 2 for x in lines)
                assert any(re.search(rf' ({k1}|{k2})=\S+$', x) for x in lines)
                assert any('<' in x and '@' in x for x in lines) and any(' user=' in x for x in lines)
                masked = lab.ref_mask('\n'.join(lines), d)
                assert ' user=' in masked and not re.search(rf'({k1}|{k2})=(?!\*\*\*)', masked)

    def test_inventory_and_drops(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                inventory, drops = lab.hidden_inventory(d, i)
                rows = [x.split() for x in inventory.splitlines() if x.split() and not x.startswith('#')]
                assert '' in inventory.splitlines() and sum(x.startswith('#') for x in inventory.splitlines()) == 2
                names = Counter(r[1] for r in rows)
                twice = [n for n, c in names.items() if c == 2]
                assert len(twice) == 1
                sources = [next(t[4:] for t in x.split() if t.startswith('SRC=')) for x in drops.splitlines()]
                assert sum(1 for x in drops.splitlines() if not x.split()[4].startswith('SRC=')) >= 1
                known = {r[0] for r in rows}
                assert set(r[0] for r in rows if r[1] == twice[0]) <= set(sources)    # both addresses drop
                assert known - set(sources) and set(sources) - known                   # a silent one, unknowns

    def test_df(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            files, (low, high) = lab.hidden_df(d)
            assert len(files) == 3 and all(n.startswith('df/') and n.endswith('.txt') for n in files)
            uses = [int(x.split()[4][:-1]) for t in files.values() for x in t.splitlines()[1:]]
            assert {low, high, 100} <= set(uses) and any(u < 10 for u in uses)
            assert 70 <= low < high <= 95

    def test_ldif(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                text = lab.hidden_ldif(d, i)
                assert '\n\n\n' in text and '\n# ' in text and 'memberUid: ' in text
                records = re.split(r'\n{2,}', text.strip('\n'))
                accounts = [r for r in records if 'objectClass: posixAccount' in r]
                assert any('mail: ' not in r for r in accounts)
                assert any(r.index('uidNumber:') < r.index('\nuid: ') for r in accounts)
                assert any(r.index('uidNumber:') > r.index('\nuid: ') for r in accounts)
                assert any('objectClass: inetOrgPerson' in r and 'posixAccount' not in r for r in records)
                assert not any(x.strip() == '' and x for x in text.splitlines())  # no line of blanks

    def test_assets(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_assets(d, i).splitlines()[1:]
                assert any(',,' in x for x in lines) and any(x.endswith(',') for x in lines)
                assert any(re.search(r',"[^"]*,[^"]*",', x) for x in lines)

    def test_auth(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                text = lab.hidden_auth(d, i)
                output, status = lab.report_of(text, d)
                counts = [int(x.split()[1]) for x in output.splitlines()[1:-2]]
                assert counts[0] == (d.fail_limit if i == 1 else d.fail_limit - 1) and status == (i == 1)
                assert len(set(counts)) == len(counts) and counts == sorted(counts, reverse=True)
                if i == 1:
                    assert ' Accepted password for ' in text and re.search(r' Accepted publickey for .* ssh2: ', text)
                else:  # no accepted login: a count printed without + 0 is empty
                    assert ' Accepted ' not in text and output.splitlines()[-2] == 'accepted logins 0'
                names = re.findall(r'Failed password for invalid user (\S+)', text)
                assert len(names) > len(set(names)) >= 2 and ' Invalid user ' in text
                assert output.splitlines()[-1] == f'invalid users {len(set(names))}'

    def test_sessions(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                events = [x.split() for x in lab.hidden_sessions(d, i).splitlines()]
                assert all(e[0].startswith('2026-01-') for e in events)
                open_now = {}
                orphan = crossing = 0
                for e in events:
                    if e[2] == 'connect':
                        assert e[3] not in open_now           # one session of a user at a time
                        open_now[e[3]] = e[0]
                    elif e[3] in open_now:
                        crossing += open_now.pop(e[3]) != e[0]
                    else:
                        orphan += 1
                assert orphan == 1 and crossing >= 1 and len(open_now) == 2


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
        samples = lab.samples(data)
        for path, text in samples.items():
            assert h.files(ops, 1, lab.machine_of(path))[path] == text
        for p in lab.PROGRAMS:
            files = h.files(ops, 1, p.machine)
            assert files[lab.CHECK].count(f'check {p.name} ') == 1
            assert files[f'/home/admin/awk/expected/{p.name}.out'] == p.sample_reference(data, samples)
        assert len([x for x in samples if x.startswith(lab.DF_DIR + '/')]) == 4
        check = h.files(ops, 1, 'bastion')[lab.CHECK]
        status = lab.report_of(samples[lab.AUTH_LOG], data)[1]
        assert status == 1 and f"check ssh-report /usr/local/bin/ssh-report /home/admin/awk/expected/ssh-report.out no 1 " \
                               f"on_terminal ssh-report {lab.AUTH_LOG}\n" in check
        assert ("check ssh-report-rotated /usr/local/bin/ssh-report /home/admin/awk/expected/ssh-report-rotated.out no 0 "
                f"on_terminal ssh-report {lab.AUTH_LOG_OLD}\n") in check
        assert 'script -qec' in check and 'on_terminal awk' not in check                # ssh-report alone
        assert not any('script -qec' in h.files(ops, 1, m)[lab.CHECK] for m in ('app', 'admin'))
        assert h.files(ops, 1, 'bastion')['/home/admin/awk/expected/ssh-report-rotated.out'] == lab.ref_report(
            samples[lab.AUTH_LOG_OLD], data)
        assert [e.name for e in lab.check_entries(data, 'bastion')] == ['ssh-report', 'ssh-report-rotated', 'sessions']

    def test_solve_states(self, lab, data, tmp_pub_dir):
        ns = h.net_scheme(lab, FILE, data)
        union = {}
        for part in ('part1', 'part2', 'part3', 'bonus'):
            ns._ops, ns._host_ops = {}, {}
            ns.reset_state_results()
            getattr(ns, f'solve_{part}')()
            files = {(m, op.filename): (op.content, op.permissions) for s in ns._ops for m, ops in ns._ops[s].items()
                     for op in ops}
            expected = {(p.machine, p.path): (lab.solution(p.name, data).encode(),
                                              0o755 if p.name == 'ssh-report' else 0o644)
                        for p in lab.PROGRAMS if p.part == part}
            assert {k: (v[0] if isinstance(v[0], bytes) else v[0].encode(), v[1]) for k, v in files.items()} == expected
            union.update(expected)
        final = h.state_ops(ns, 'final')
        assert {(m, path): text.encode() for (s, m) in final for path, text in h.files(final, s, m).items()} == {
            k: v[0] for k, v in union.items()}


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
            got = {e.title: e.grade for e in grade.get_grade_list() if e.grade}
            expected = {'report': 6, 'exit_status': 2, 'run_by_name': 2} if p.name == 'ssh-report' else {p.key: p.points}
            assert got == expected

    def test_half_points(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, responder(lab, data, right_when(lambda c: c.key.endswith('.1'))))
        assert {e.title: e.grade for e in grade.get_grade_list()} == {
            'iso_dates': 2, 'ini': 2, 'mask': 1, 'drops_by_name': 2, 'over': 2, 'ldif': 2,
            'report': 3, 'exit_status': 1, 'run_by_name': 0, 'assets': 1, 'sessions': 1}

    def test_the_report_whatever_its_status(self, lab, data, tmp_pub_dir):
        def wrong_status(c, status):
            return c.expected, (1 - status if program_of(c) == 'ssh-report' else status)
        grade = h.run(lab, FILE, data, {}, responder(lab, data, wrong_status))
        assert set(h.missing(grade)) == {'exit_status', 'run_by_name'}
        assert {e.title: e.grade for e in grade.get_grade_list() if e.title in ('report', 'exit_status')} == {
            'report': 6, 'exit_status': 0}

    def test_a_status_without_its_report(self, lab, data, tmp_pub_dir):
        def no_report(c, status):
            return ('', status) if program_of(c) == 'ssh-report' else (c.expected, status)
        grade = h.run(lab, FILE, data, {}, responder(lab, data, no_report))
        assert h.by_part(grade)['part3'] == 0

    def test_order_of_the_lines(self, lab, data, tmp_pub_dir):
        def reversed_lines(c, status):
            return ''.join(reversed(c.expected.splitlines(keepends=True))), status
        grade = h.run(lab, FILE, data, {}, responder(lab, data, reversed_lines))
        assert set(h.missing(grade)) == {'iso_dates', 'ini', 'mask', 'over', 'ldif', 'report', 'exit_status',
                                         'run_by_name', 'assets', 'sessions'}


class TestTexts:
    def test_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        ns = h.net_scheme(lab, FILE, data, instructor_mode=True)
        assert h.text_problems(grade, ns) == []
        assert h.questions_without_solution(grade) == []
        sections = [s.tag for s in h.resolve_informations(ns.informations)[1].sections('en')]
        assert sections == ['reminder', 'strings', 'regex', 'parsing', 'files', 'params', 'records', 'scripts',
                            'gawk', 'ref']

    def test_solutions_shown_to_the_instructor_only(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=False)
        shown = ''.join(h.text(q.description) for q in grade.get_questions_ordered())
        assert 'Solution' not in shown and 'For the instructor' not in shown
        # without the hints: the last level gives the program
        assert 'gsub(/^[ \\t]+' not in keep_fragments(shown, instructor=True, hints=0)
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        shown = ''.join(h.text(q.description) for q in grade.get_questions_ordered())
        assert all(lab.solution(p.name, data) in shown for p in lab.PROGRAMS)

    def test_session_values(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        first = h.text(grade.get_questions_ordered()[0].description)
        for value in (f'`{data.keys[0]}`', f'`{data.keys[1]}`', f'**{data.fail_limit}**', str(data.ips.bastion.ip)):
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
        assert len(hashes) == 11 and len(set(hashes)) == 11
        assert all(isinstance(x, str) and len(x) == 16 and int(x, 16) >= 0 for x in hashes)
        assert not set(hashes) & set(h.pinned_hashes('awk1.py'))

    def test_identifiers_without_accents(self):
        assert [s for s in h.tr_free_strings(FILE) if any(ord(c) > 127 and c.isalpha() for c in s)] == []

    def test_strip_instructor(self, lab, data, tmp_pub_dir, tmp_path):
        from strip_instructor import strip_source
        result = strip_source((h.LAB_DIR / FILE).read_bytes())
        assert result.warnings == [] and b'instructor(' not in result.data and result.calls
        stripped = tmp_path / 'awk2_stripped.py'
        stripped.write_bytes(result.data)
        spec = h.importlib.util.spec_from_file_location('awk2_stripped', stripped)
        module = h.importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        grade = h.run(module, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        assert h.totals(grade) == (0, TOTAL, 0)


# the classic mistakes: (program, a change of its reference program, the runs it fails)
MISTAKES = [
    ('iso-dates', lambda s: s.replace('month[names[i]] = sprintf("%02d", i)', 'month[names[i]] = i'), {1, 2}),
    ('ini', lambda s: s.replace('    gsub(/^[ \\t]+|[ \\t]+$/, "", value)\n', ''), {1, 2}),
    ('ini', lambda s: s.replace('/^[ \\t]*([;#]|$)/ { next }', '/^([;#]|$)/ { next }'), {1, 2}),
    ('ini', lambda s: s.replace('value = substr($0, i + 1)', 'split($0, kv, "="); value = kv[2]'), {1, 2}),
    ('mask', lambda s: s.replace('gsub(/@KEY1@', 'sub(/@KEY1@'), {1, 2}),
    ('drops-by-name', lambda s: s.replace('    for (i = 1; i <= NF; i++)\n        if ($i ~ /^SRC=/)\n'
                                          '            source = substr($i, 5)\n', '    source = substr($5, 5)\n'),
     {1, 2}),
    ('over', lambda s: s.replace('$5 + 0 >= limit', '$5 >= limit'), {1, 2}),
    ('over', lambda s: s.replace('    sub(/.*\\//, "", server)\n', ''), {1, 2}),
    ('ldif', lambda s: s.replace('/^uid: /', '/^uid/'), {1, 2}),
    ('ssh-report', lambda s: s.replace('(password|publickey)', 'publickey'), {1}),  # the second log: no login
    ('ssh-report', lambda s: s.replace('invalid[$(NF - 5)] = 1', 'invalid[n_invalid++] = 1'), {1, 2}),
    ('ssh-report', lambda s: s.replace('accepted + 0', 'accepted'), {2}),
    # on a terminal the sorted lines come last (the same runs into a file are right)
    ('ssh-report', lambda s: s.replace('    close("sort -k2,2nr")                    # the sorted lines before what follows\n',
                                       ''), {1, 2}),
    ('assets', lambda s: s.replace('BEGIN { FPAT = "([^,]*)|(\\"[^\\"]*\\")" }', 'BEGIN { FS = "," }'), {1, 2}),
    ('sessions', lambda s: s.replace('$3 == "disconnect" && ($4 in since)', '$3 == "disconnect"'), {1, 2}),
]


@pytest.mark.skipif(GAWK is None, reason='gawk is not installed (the macOS awk is another awk)')
class TestWithGawk:
    """The reference programs, as the grader runs them (check_cmd with sh) and as awk-check runs them, print what
    the Python references compute; the classic mistakes fail the runs that were built to catch them."""

    def place(self, lab, tmp_path, d, programs):
        for name, text in programs.items():
            target = tmp_path / 'bin' / 'ssh-report' if name == 'ssh-report' else tmp_path / 'awk' / f'{name}.awk'
            target.parent.mkdir(exist_ok=True)
            target.write_text(text)
            target.chmod(0o755)

    def local(self, lab, tmp_path, command):
        return command.replace(lab.REPORT, str(tmp_path / 'bin' / 'ssh-report')).replace(lab.AWK_DIR,
                                                                                         str(tmp_path / 'awk'))

    def runs(self, lab, tmp_path, d, machine):
        files, _, cases = lab.machine_cases(d, machine)
        cases = [dataclasses.replace(c, command=self.local(lab, tmp_path, c.command)) for c in cases]
        env = dict(os.environ, PATH=f"{tmp_path / 'bin'}:{os.path.dirname(GAWK)}:/usr/bin:/bin", LC_ALL='C')
        out = subprocess.run(['sh', '-c', pc.check_cmd(files, cases)], capture_output=True, text=True, env=env,
                             timeout=120).stdout
        return files, cases, pc.parse_runs(out)

    def test_references(self, lab, tmp_path):
        if os.path.realpath(shutil.which('awk') or '') != os.path.realpath(GAWK):
            pytest.skip('awk is not gawk here (the grader runs "awk")')
        for seed in range(8):
            d = draw(lab, seed)
            self.place(lab, tmp_path, d, {p.name: lab.solution(p.name, d) for p in lab.PROGRAMS})
            for m in lab.MACHINES:
                files, cases, runs = self.runs(lab, tmp_path, d, m)
                assert [c.key for c in cases if not pc.case_ok(runs, c)] == [], (seed, m)
                for c in cases:
                    assert runs[c.key].status == status_of(lab, d, files, c), (seed, c.key)

    @pytest.mark.parametrize('name, change, failing', MISTAKES)
    def test_mistakes(self, lab, tmp_path, name, change, failing):
        if os.path.realpath(shutil.which('awk') or '') != os.path.realpath(GAWK):
            pytest.skip('awk is not gawk here (the grader runs "awk")')
        p = lab.PROGRAM[name]
        for seed in range(5):
            d = draw(lab, seed)
            template = change(lab.SOLUTIONS[name])
            assert template != lab.SOLUTIONS[name]
            wrong = (template.replace('@KEY1@', d.keys[0]).replace('@KEY2@', d.keys[1])
                     .replace('@LIMIT@', str(d.fail_limit)))
            self.place(lab, tmp_path, d, {name: wrong})
            _, cases, runs = self.runs(lab, tmp_path, d, p.machine)
            failed = {int(c.key[-1]) for c in cases if program_of(c) == name and c.key[-1].isdigit()
                      and not pc.case_ok(runs, c)}
            assert failed == failing, (seed, name)


class TestSamples:
    def test_df_samples_hold_the_cases(self, lab):
        for seed in range(30):
            d = draw(lab, seed)
            uses = [int(x.split()[4][:-1]) for t in lab.sample_df(d).values() for x in t.splitlines()[1:]]
            assert {lab.SAMPLE_LIMIT, 9, 100} <= set(uses)

    def test_auth_samples_hold_both_cases(self, lab):
        # awk-check runs ssh-report on both: a status 1 with accepted logins, a status 0 without any
        for seed in SEEDS:
            d = draw(lab, seed)
            samples = lab.samples(d)
            output, status = lab.report_of(samples[lab.AUTH_LOG], d)
            assert status == 1 and ' Accepted password for ' in samples[lab.AUTH_LOG]
            assert re.search(r' Accepted publickey for .* ssh2: ', samples[lab.AUTH_LOG])
            output, status = lab.report_of(samples[lab.AUTH_LOG_OLD], d)
            assert status == 0 and output.splitlines()[-2] == 'accepted logins 0'
            assert ' Accepted ' not in samples[lab.AUTH_LOG_OLD] and 'invalid users 0' not in output


class TestReplay:
    """Live captures of live_review.py (x08, 2026-12-19, sysreseval/base13:1.38 under the Podman engine, recorded
    again when the second hidden auth.log lost its accepted logins, and on 2026-12-23 when ssh-report was run on a
    terminal; those of 2026-12-15 on x27 / x28 gave the same verdicts with Kathara too):
    tests/mock_data/awk2/<kind>.json. variants.json: programs written another way
    (index() for the month, sub() for the INI, match() for SRC=, split() of a record, PROCINFO and a function in
    ssh-report, FPAT with "[^"]+"), mask.awk with sub() for one key, over.awk comparing strings, ssh-report without
    its execute bit and printing the accepted logins without + 0 (the report of the second log and its status
    lost), sessions.awk without the (user in since) test. noclose.json: the same with an executable ssh-report that
    pipes into sort and never closes it."""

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
            'mask': 0, 'over': 0, 'report': 3, 'exit_status': 1, 'run_by_name': 0, 'sessions': 0}
        assert h.totals(grade) == (20, TOTAL, 2) and tuple(captured['total']) == (20, 2)

    def test_a_report_without_close(self, lab, tmp_pub_dir):
        # the programs of the variants, but an ssh-report that never closes its sort: on the terminal of the
        # evaluation the sorted lines come last, no report is right
        grade, _, captured = h.replay_capture(lab, FILE, 'noclose')
        out = next(iter(captured['outputs']['bastion 1'].values()))[0]
        assert re.search(r'failed logins by address\naccepted logins 2\ninvalid users 2\n[0-9.]+ \d+\n', out)
        assert {e.title: e.grade for e in grade.get_grade_list() if e.grade != e.max_grade} == {
            'mask': 0, 'over': 0, 'report': 0, 'exit_status': 0, 'run_by_name': 0, 'sessions': 0}
        assert h.totals(grade) == tuple(captured['total'][:1]) + (TOTAL, captured['total'][1])

    def test_the_status_of_the_report(self, lab, tmp_pub_dir):
        # the report of the first log printed right but with the status 0: only that status is lost
        def mutate(machine, command, result):
            if machine != 'bastion':
                return result
            return result[0].replace('===SRE-CMD-RC ssh-report.1 1\n', '===SRE-CMD-RC ssh-report.1 0\n', 1), result[1]
        grade, _, _ = h.replay_capture(lab, FILE, 'final', mutate=mutate)
        assert h.missing(grade) == ['exit_status'] and h.totals(grade) == (TOTAL - 1, TOTAL, BONUS)
