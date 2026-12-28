"""Offline tests of the first sed lab (lab/sre/_DRAFT_misc/sed1.py): the data and the hidden inputs drawn from
them (every case a question announces is really there, every expected output is non-empty), the states, the
grading contract (each script on its own two hidden inputs, compared exactly, each part alone, half points),
the texts, and, where GNU sed is installed, the reference scripts and the classic mistakes run for real.
"""
import random
from collections import Counter

import pytest

import linux_admin_helpers as h
import program_check as pc
from sed_helpers import (GNU_SED, SKIP_REASON, check_files_in_french, failing_cases, gnu_env, machine_cases,
                         program_of, responder, right_when, run_sed_check)
from SRE.instructor_text import strip_instructor

FILE = 'sed1.py'
PARTS = {'part1': 10, 'part2': 10, 'part3': 8, 'bonus': 4}
TOTAL, BONUS = 28, 4
SEEDS = range(150)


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


class TestData:
    def test_many_draws(self, lab):
        for seed in range(200):
            d = draw(lab, seed)
            assert d.section in lab.SECTIONS and d.block in lab.BLOCKS
            assert 3 <= d.step <= 6 and 2 <= d.tb_lines <= 4
            assert d.value in dict(lab.SETTINGS)[d.key]
            assert '2026-01-10' <= d.day <= '2026-12-06'
            assert len({d.ips.server, d.ips.mail, d.ips.config}) == 3

    def test_two_instances_differ(self, lab):
        a, b = draw(lab, 1), draw(lab, 2)
        assert (a.section, a.day, a.block, a.key) != (b.section, b.day, b.block, b.key)

    def test_json_round_trip(self, data):
        assert type(data).from_json(data.to_json()).to_json() == data.to_json()

    def test_files_do_not_follow_the_locale(self, lab):
        for seed in range(12):
            check_files_in_french(lab, draw(lab, seed))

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
        assert {p.machine for p in lab.PROGRAMS if p.part != 'bonus'} == set(lab.MACHINES)
        assert len({p.machine for p in lab.PROGRAMS if p.part == 'part1'}) == 1

    def test_solutions_of_the_instance(self, lab, data):
        for p in lab.PROGRAMS:
            text = lab.solution(p.name, data)
            assert '@' not in text and text.startswith(f'# {p.name}.sed') and text.endswith('\n')
        assert f'/^\\[{data.section}\\]$/' in lab.solution('section', data)
        assert f'/^{data.day} /,$p' in lab.solution('since', data)
        assert f'1~{data.step}p' in lab.solution('sample', data)
        assert f'MANAGED BLOCK {data.block}$/d' in lab.solution('block-delete', data)
        assert f'{data.key} = {data.value}\n' in lab.solution('setting', data)
        assert f',+{data.tb_lines}p' in lab.solution('tracebacks', data)

    def test_cases_are_exact(self, lab, data):
        for m in lab.MACHINES:
            assert all(c.exact for c in machine_cases(lab, data, m)[1])
            assert all(e.exact for e in lab.check_entries(m))

    def test_commands(self, lab, data):
        _, cases = machine_cases(lab, data, 'config')
        by_key = {c.key: c.command for c in cases}
        assert by_key['banner.1'] == 'sed -f /home/admin/sed/banner.sed banner.1'
        assert by_key['banner.2'] == ("sh -c 'sed -f /home/admin/sed/banner.sed \"$1\" | sed -f /home/admin/sed/banner.sed' "
                                      "sh banner.2")
        assert by_key['tracebacks.1'] == 'sed -n -f /home/admin/sed/tracebacks.sed worker.1'
        checks = {e.name: e.command for e in lab.check_entries('config')}
        assert checks['banner'] == ("sh -c 'sed -f /home/admin/sed/banner.sed \"$1\" | sed -f /home/admin/sed/banner.sed' "
                                    "sh /etc/app/app.conf")
        assert checks['setting'] == 'sed -f /home/admin/sed/setting.sed /etc/app/app.conf'

    def test_each_machine_check_is_small(self, lab):
        # one environment string carries every test of a machine: far below the 128 KiB of Linux
        for seed in range(30):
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
                    assert c.expected.strip(), (seed, c.key)

    def test_conf(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_conf(d, i).splitlines()
                assert any(line.startswith('   #') for line in lines) and any(line.startswith('\t#') for line in lines)
                assert '#' in lines and '' in lines and any(line and not line.strip(' \t') for line in lines)
                assert any(line.startswith(('    ', '\t')) and '=' in line for line in lines)
                assert sum(1 for line in lines if '#' in line and not line.lstrip(' \t').startswith('#')) == 2

    def test_ini(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_ini(d, i).splitlines()
                header = f'[{d.section}]'
                assert lines.count(header) == 1
                assert lines.index(f'[{d.section}-backup]') < lines.index(header)
                assert any(header in line and line.startswith('#') for line in lines[:lines.index(header)])
                after = [line for line in lines[lines.index(header) + 1:] if line.startswith('[')]
                assert (after == []) == (i == 2)
                own = lab.ref_section('\n'.join(lines) + '\n', d).splitlines()
                assert ('' in own[:-1]) == (i == 1)  # an empty line before the end of the section

    def test_logs(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_log(d, i).splitlines()
                levels = [line.split(' ')[2] for line in lines]
                assert levels.count('ERROR') >= 2
                assert (levels[0] == 'ERROR') == (i == 1)
                if i == 2:
                    assert ' ERROR ' in lines[0] and levels.index('ERROR') > 1  # not at the end of the line
                first_of_day = next(k for k, line in enumerate(lines) if line.startswith(d.day + ' '))
                assert any(f' {d.day} ' in line for line in lines[:first_of_day])  # a blank after the date
                assert (lines[-1].startswith(d.day)) == (i == 2)
                assert [line[:19] for line in lines] == sorted(line[:19] for line in lines)  # the times go on

    def test_mbox(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                text = lab.hidden_mbox(d, i)
                headers = [line.split(':')[0] for line in lab.ref_subjects(text).splitlines()]
                assert set(headers) == {'Subject', 'subject', 'SUBJECT'}
                messages = text.count('\nFrom ') + 1
                assert len(headers) == messages - 1  # one message without Subject
                assert '\nX-Original-Subject: ' in text and '\n>From ' in text
                quoted = text.count('\nSubject: ') - headers.count('Subject')
                assert quoted >= 2

    def test_orders(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                records = len(lab.hidden_orders(d, i).splitlines()) - 1
                assert (records % d.step == 0) == (i == 1) and records >= 3 * d.step

    def test_main_cf(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_main_cf(d, i).splitlines()
                begin = lines.index(f'# BEGIN MANAGED BLOCK {d.block}')
                assert lines.index(f'# BEGIN MANAGED BLOCK {d.block}-relay') < begin
                if i == 1:
                    assert lines.index(f'# BEGIN MANAGED BLOCK {d.block}2') > begin
                else:
                    assert lines[-1] == f'# END MANAGED BLOCK {d.block}'

    def test_banner_and_setting(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            assert len(lab.hidden_banner(d, 1).splitlines()) == 1
            lines = lab.hidden_banner(d, 2).splitlines()
            assert lines[2] == lab.BANNER and lines[0] != lab.BANNER and lines[-1] != lab.END_MARK
            for i in (1, 2):
                lines = lab.hidden_app(d, i).splitlines()
                active = [line for line in lines if lab._is_active_setting(line, d.key)]
                assert len(active) == 1 and active[0].startswith('\t') == (i == 1)
                assert any(line.startswith(f'#{d.key} = ') for line in lines)
                assert any(line.startswith('# ') and d.key in line for line in lines)
                assert any(line.startswith(f'{d.key}_extra = ') for line in lines)

    def test_macs(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_macs(d, i).splitlines()
                assert sum(map(lab._is_windows_mac, lines)) >= 5
                assert sum(1 for line in lines if line.count(':') == 5) == 2
                assert any(line.startswith('0A-1B-') for line in lines)
                assert any(line.count('-') == 4 and not line.startswith('#') for line in lines)
                assert any(line.startswith('#') and '-' in line and any(c.isupper() for c in line) for line in lines)

    def test_worker(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_worker(d, i).splitlines()
                starts = [k for k, line in enumerate(lines) if line.startswith('Traceback')]
                assert len(starts) == (2 if i == 1 else 3)
                assert all(b - a > d.tb_lines + 1 for a, b in zip(starts, starts[1:]))
                assert any('Traceback' in line and not line.startswith('Traceback') for line in lines)

    def test_clients(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_clients(d, i).splitlines()
                assert any('\\' in line and '\t' in line for line in lines)
                assert any('\t' in line and len(lab.sed_l(line)) > 70 for line in lines)
                assert any(line.endswith(' ') and '\t' not in line for line in lines)
                assert any(line.endswith('\t') for line in lines)
                assert any(line and '\t' not in line and not line.endswith(' ') for line in lines)

    def test_samples_hold_the_cases(self, lab):
        # sed-check runs the scripts on the samples: they hold the cases that show the classic mistakes
        for seed in SEEDS:
            d = draw(lab, seed)
            s = lab.samples(d)
            own = lab.ref_section(s[lab.BACKUP_INI], d).splitlines()
            assert '' in own[:-1]
            log = s[lab.BACKUP_LOG].splitlines()
            assert log[0].split(' ')[2] == 'INFO' and ' ERROR ' in log[0]
            first_of_day = next(k for k, line in enumerate(log) if line.startswith(d.day + ' '))
            assert any(f' {d.day} ' in line for line in log[:first_of_day])
            app = s[lab.APP_CONF].splitlines()
            assert app[0] != lab.BANNER and app[2] == lab.BANNER and app[-1] != lab.END_MARK
            assert [line for line in app if lab._is_active_setting(line, d.key)][0].startswith('\t')

    def test_sed_l(self, lab):
        assert lab.sed_l('a\tb \\c') == 'a\\tb \\\\c$'
        assert lab.sed_l('café') == 'caf\\303\\251$'


class TestReferences:
    """The Python references on small texts (the real sed runs them in TestWithGnuSed)."""

    def test_section(self, lab, data):
        text = f'a = 1\n[{data.section}-backup]\nx = 1\n[{data.section}]\n# c\ny = 2\n\n[next]\nz = 3\n'
        assert lab.ref_section(text, data) == f'[{data.section}]\n# c\ny = 2\n\n'

    def test_banner(self, lab):
        assert lab.ref_banner('x = 1\n') == f'{lab.BANNER}\nx = 1\n{lab.END_MARK}\n'
        once = lab.ref_banner('a\nb\n')
        assert lab.ref_banner(once) == once

    def test_tracebacks(self, lab, data):
        text = 'a\nTraceback x\n' + ''.join(f'{k}\n' for k in range(6))
        assert lab.ref_tracebacks(text, data) == 'Traceback x\n' + ''.join(f'{k}\n' for k in range(data.tb_lines))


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
        for p in lab.PROGRAMS:
            files = h.files(ops, 1, p.machine)
            assert files[lab.CHECK].count(f'check {p.name} ') == 1
            assert files[p.sample] == samples[p.sample]
            assert files[f'/home/admin/sed/expected/{p.name}.out'] == p.reference(samples[p.sample], data)
            assert p.reference(samples[p.sample], data).strip()
        for m in lab.MACHINES:
            assert '#!/bin/sh\n# sed-check [NAME...]' in h.files(ops, 1, m)[lab.CHECK]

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
            script = pc.check_script(lab.check_entries(m), command_name='sed-check')
            for p in lab.PROGRAMS:
                assert (f'check {p.name} {p.path} ' in script) == (p.machine == m)
            assert 'compared as they are' in script
        assert f'sed -n -f /home/admin/sed/subjects.sed {lab.MBOX}' in pc.check_script(lab.check_entries('mail'))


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
        alone = right_when(lambda c: lab.PROGRAM[program_of(c.key)].part == part)
        grade = h.run(lab, FILE, data, {}, responder(lab, data, alone))
        assert h.by_part(grade) == {p: (PARTS[p] if p == part else 0) for p in PARTS}
        others = right_when(lambda c: lab.PROGRAM[program_of(c.key)].part != part)
        grade = h.run(lab, FILE, data, {}, responder(lab, data, others))
        assert h.by_part(grade) == {p: (0 if p == part else PARTS[p]) for p in PARTS}

    def test_each_program_alone(self, lab, data, tmp_pub_dir):
        for p in lab.PROGRAMS:
            grade = h.run(lab, FILE, data, {}, responder(lab, data, right_when(lambda c: program_of(c.key) == p.name)))
            assert {e.title: e.grade for e in grade.get_grade_list() if e.grade} == {p.key: p.points}

    def test_half_points(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, responder(lab, data, right_when(lambda c: c.key.endswith('.1'))))
        assert h.totals(grade) == (TOTAL // 2, TOTAL, BONUS // 2)
        assert all(e.grade * 2 == e.max_grade for e in grade.get_grade_list())

    def test_status_counts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, responder(lab, data, lambda c: (c.expected, 1)))
        assert h.totals(grade) == (0, TOTAL, 0)

    def test_blanks_and_empty_lines_count(self, lab, data, tmp_pub_dir):
        def trailing_blank(c):
            return c.expected.replace('\n', ' \n', 1), 0
        grade = h.run(lab, FILE, data, {}, responder(lab, data, trailing_blank))
        assert h.totals(grade) == (0, TOTAL, 0)
        grade = h.run(lab, FILE, data, {}, responder(lab, data, lambda c: (c.expected + '\n', 0)))
        assert h.totals(grade) == (0, TOTAL, 0)

    def test_missing_final_newline_tolerated(self, lab, data, tmp_pub_dir):
        def without_final_newline(c):  # an output ending with an empty line would lose that line instead
            return (c.expected if c.expected.endswith('\n\n') else c.expected[:-1]), 0
        grade = h.run(lab, FILE, data, {}, responder(lab, data, without_final_newline))
        assert h.totals(grade) == (TOTAL, TOTAL, BONUS)


class TestTexts:
    def test_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        ns = h.net_scheme(lab, FILE, data, instructor_mode=True)
        assert h.text_problems(grade, ns) == []
        assert h.questions_without_solution(grade) == []
        sections = [s.tag for s in h.resolve_informations(ns.informations)[1].sections('en')]
        assert sections == ['sed', 'cmdline', 'addresses', 'regex', 'commands', 'text', 'portability', 'method',
                            'ref']

    def test_solutions_shown_to_the_instructor_only(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=False)
        shown = ''.join(h.text(q.description) for q in grade.get_questions_ordered())
        assert 'Solution' not in shown and 'For the instructor' not in shown
        without_hints = strip_instructor(shown)  # the last hint of a question holds its script
        assert not any(lab.solution(p.name, data).splitlines()[1] in without_hints for p in lab.PROGRAMS)
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        shown = ''.join(h.text(q.description) for q in grade.get_questions_ordered())
        assert all(lab.solution(p.name, data) in shown for p in lab.PROGRAMS)

    def test_session_values(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        first = h.text(grade.get_questions_ordered()[0].description)
        for value in (f'`[{data.section}]`', data.day, f'every **{data.step}th**', f'`{data.block}`',
                      f'sets `{data.key}` to `{data.value}`', f'**{data.tb_lines}** lines', str(data.ips.config.ip)):
            assert value in first

    def test_course_is_the_same_for_every_instance(self, lab, tmp_pub_dir):
        courses = set()
        for seed in (1, 2):
            d = draw(lab, seed)
            d.compute_post_generate()
            ns = h.net_scheme(lab, FILE, d)
            courses.add(h.text(h.resolve_informations(ns.informations)[0]))
        assert len(courses) == 1
        course = courses.pop()
        assert not any(f'[{s}]' in course for s in lab.SECTIONS)
        assert not any(f'BLOCK {b}' in course for b in lab.BLOCKS)

    def test_hashes(self):
        hashes = h.pinned_hashes(FILE)
        assert len(hashes) == 15 and len(set(hashes)) == 15
        assert all(isinstance(x, str) and len(x) == 16 and int(x, 16) >= 0 for x in hashes)

    def test_identifiers_without_accents(self):
        assert [s for s in h.tr_free_strings(FILE) if any(ord(c) > 127 and c.isalpha() for c in s)] == []

    def test_strip_instructor(self, lab, data, tmp_pub_dir, tmp_path):
        from strip_instructor import strip_source
        result = strip_source((h.LAB_DIR / FILE).read_bytes())
        assert b'instructor(' not in result.data and result.calls
        assert result.translations == result.calls  # the French of each solution goes with it
        assert all('_solve_programs' in w or 'SOLUTIONS' in w for w in result.warnings), result.warnings
        stripped = tmp_path / 'sed1_stripped.py'
        stripped.write_bytes(result.data)
        spec = h.importlib.util.spec_from_file_location('sed1_stripped', stripped)
        module = h.importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        grade = h.run(module, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        assert h.totals(grade) == (0, TOTAL, 0)


# the classic mistakes: (script, a wrong version of its reference script) -> the inputs it fails
MISTAKES = [
    ('active', lambda s: s.replace('/^[[:space:]]*#/d', '/^#/d'), {1, 2}),
    ('active', lambda s: s.replace('/^[[:space:]]*#/d', '/#/d'), {1, 2}),
    ('active', lambda s: s.replace('/^[[:space:]]*$/d', '/^$/d'), {1, 2}),
    ('section', lambda s: s.replace('/^\\[@S@\\]$/', '/\\[@S@/'), {1, 2}),
    ('section', lambda s: s.split('\n')[0] + '\n/^\\[@S@\\]$/,/^\\[/p\n', {1}),
    # a section that ends at its first empty line: the first file has one between two settings
    ('section', lambda s: s.split('\n')[0] + '\n/^\\[@S@\\]$/,/^$/p\n', {1}),
    ('since', lambda s: s.replace('/^@D@ /', '/@D@/'), {1, 2}),
    ('since', lambda s: s.replace('/^@D@ /', '/@D@ /'), {1, 2}),  # the date of the message has a blank after it
    ('first-error', lambda s: s.replace('    q\n', ''), {1, 2}),
    ('first-error', lambda s: s.replace('/^[^ ]* [^ ]* ERROR /', '/ERROR/'), {2}),
    ('first-error', lambda s: s.replace('/^[^ ]* [^ ]* ERROR /', '/ ERROR /'), {2}),  # ERROR inside the message
    ('subjects', lambda s: s.replace('/^subject:/Ip', '/^Subject:/p'), {1, 2}),
    ('subjects', lambda s: s.split('\n')[0] + '\n/^subject:/Ip\n', {1, 2}),
    ('sample', lambda s: s.replace('1~@N@p', '0~@N@p'), {1, 2}),
    ('block-delete', lambda s: s.replace('@B@$/', '@B@/'), {1, 2}),
    ('banner', lambda s: s.replace('    /^# Managed by sed - local changes will be lost$/!i\\\n', '    i\\\n'), {2}),
    ('banner', lambda s: s.replace('    /^# end of managed file$/!a\\\n', '    a\\\n'), {2}),
    ('setting', lambda s: s.replace('/^[[:space:]]*@K@[[:space:]]*=/', '/@K@/'), {1, 2}),
    ('setting', lambda s: s.replace('/^[[:space:]]*@K@[[:space:]]*=/', '/^@K@ *=/'), {1}),
    ('setting', lambda s: s.replace('/^[[:space:]]*@K@[[:space:]]*=/', '/^ *@K@ *=/'), {1}),  # the tab
    ('macs', lambda s: s.replace('/^[0-9A-F]\\{2\\}\\(-[0-9A-F]\\{2\\}\\)\\{5\\}$/', ''), {1, 2}),
    ('macs', lambda s: s.replace('\\(-[0-9A-F]\\{2\\}\\)\\{5\\}$/', '-/'), {1, 2}),
    ('tracebacks', lambda s: s.replace('/^Traceback/', '/Traceback/'), {1, 2}),
    ('invisible', lambda s: s.replace('l 0', 'l'), {1, 2}),
    ('invisible', lambda s: s.replace('/\\t\\|[[:blank:]]$/', '/\\t/'), {1, 2}),
]


def _instance_text(template, d):
    return (template.replace('@S@', d.section).replace('@D@', d.day).replace('@N@', str(d.step))
            .replace('@B@', d.block).replace('@K@', d.key).replace('@V@', d.value).replace('@T@', str(d.tb_lines)))


@pytest.mark.skipif(GNU_SED is None, reason=SKIP_REASON)
class TestWithGnuSed:
    """The reference scripts run by GNU sed print what the Python references compute, on the hidden inputs
    (through the very check command of the evaluation) and on the samples (through sed-check); the classic
    mistakes fail the inputs that were built to catch them."""

    def test_references(self, lab, tmp_path):
        env = gnu_env(tmp_path)
        for seed in range(12):
            d = draw(lab, seed)
            for m in lab.MACHINES:
                scripts = {p.name: lab.solution(p.name, d) for p in lab.PROGRAMS if p.machine == m}
                assert failing_cases(lab, d, m, scripts, tmp_path, env) == set(), seed

    def test_sed_check(self, lab, tmp_path):
        env = gnu_env(tmp_path)
        for seed in range(4):
            d = draw(lab, seed)
            for m in lab.MACHINES:
                names = [p.name for p in lab.PROGRAMS if p.machine == m]
                out, code = run_sed_check(lab, d, m, tmp_path, env, {n: lab.solution(n, d) for n in names})
                assert (out, code) == (''.join(f'{n}: OK\n' for n in names), 0), (seed, m, out)
                out, code = run_sed_check(lab, d, m, tmp_path, env, {})
                assert code == 1 and out.splitlines() == [
                    f'{n}: missing (write {tmp_path}/machine{lab.PROGRAM[n].path})' for n in names]

    @pytest.mark.parametrize('name, change, failing', MISTAKES)
    def test_sed_check_shows_the_mistake(self, lab, tmp_path, name, change, failing):
        # the samples hold the cases of the evaluation, and banner.sed runs twice: sed-check is not OK
        env = gnu_env(tmp_path)
        p = lab.PROGRAM[name]
        for seed in range(3):
            d = draw(lab, seed)
            out, code = run_sed_check(lab, d, p.machine, tmp_path, env,
                                      {name: _instance_text(change(lab.SOLUTIONS[name]), d)})
            assert code == 1 and any(line.startswith(f'{name}: DIFFERENT') for line in out.splitlines()), (seed, out)

    @pytest.mark.parametrize('name, change, failing', MISTAKES)
    def test_mistakes(self, lab, tmp_path, name, change, failing):
        env = gnu_env(tmp_path)
        p = lab.PROGRAM[name]
        template = change(lab.SOLUTIONS[name])
        assert template != lab.SOLUTIONS[name]
        for seed in range(6):
            d = draw(lab, seed)
            failed = failing_cases(lab, d, p.machine, {name: _instance_text(template, d)}, tmp_path, env)
            assert {int(k.rsplit('.', 1)[1]) for k in failed if program_of(k) == name} == failing, (seed, name)


class TestReplay:
    """Live captures of live_review.py --solve-states (2026-12-19, after the review: sysreseval/base13:1.38 under
    the Podman engine): tests/mock_data/sed1/<kind>.json. variants.json: a project whose scripts were written by
    hand, some in other correct ways (active, subjects, sample, macs, tracebacks), some with the classic mistakes
    of the questions: section ends at the first empty line, since and first-error unanchored (the date and ERROR
    inside messages), block-delete's marks not anchored at their end, banner not guarded (run twice), setting
    with spaces only before the name (the tab), invisible with l (the long line). sed-check showed DIFFERENT for
    each mistake and OK for the others."""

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
            'section': 2, 'since': 0, 'first_error': 1, 'block_delete': 0, 'banner': 2, 'setting': 1, 'invisible': 0}
        assert h.totals(grade) == (16, TOTAL, 2)
        assert tuple(captured['total']) == (16, 2)

    def test_one_output_changed(self, lab, tmp_pub_dir):
        # a line more in the output of section.2 on its machine: that element alone loses half of its points
        def mutate(machine, command, result):
            if machine != 'server':
                return result
            marker = '===SRE-CMD section.2\n'
            assert marker in result[0]
            return result[0].replace(marker, marker + 'one line more\n', 1), result[1]
        grade, _, _ = h.replay_capture(lab, FILE, 'final', mutate=mutate)
        assert h.missing(grade) == ['section'] and h.totals(grade) == (TOTAL - 2, TOTAL, BONUS)
