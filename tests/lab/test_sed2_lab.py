"""Offline tests of the second sed lab (lab/sre/_DRAFT_misc/sed2.py): the data and the hidden inputs drawn from
them (every case a question announces is really there, every expected output is non-empty), the in-place
cases (one run, then two runs in a row; a directory edited with -i.bak), the states, the grading contract
(exact outputs, each part alone, half points), the texts, and, where GNU sed is installed, the reference
scripts, sed-check and the classic mistakes run for real.
"""
import random
from collections import Counter

import pytest

import linux_admin_helpers as h
import program_check as pc
from sed_helpers import (GNU_SED, SKIP_REASON, check_files_in_french, failing_cases, gnu_env, machine_cases,
                         program_of, responder, right_when, run_sed_check)
from SRE.instructor_text import strip_instructor

FILE = 'sed2.py'
PARTS = {'part1': 10, 'part2': 10, 'part3': 10, 'bonus': 4}
TOTAL, BONUS = 30, 4
SEEDS = range(150)


@pytest.fixture(scope='module')
def lab():
    return h.load_lab(FILE)


@pytest.fixture(scope='module')
def data(lab):
    random.seed(20261217)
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
            assert 2 <= d.field <= 5 and 2201 <= d.ssh_port <= 2299 and 8081 <= d.listen_port <= 8099
            old, new = d.old_domain.split('.')[0], d.new_domain.split('.')[0]
            assert old != new and old in lab.WORDS and new in lab.WORDS
            assert d.old_domain.endswith('.example.com') and d.new_domain.endswith('.example.org')
            assert d.host[:-1] in lab.HOST_KINDS and d.host[-1].isdigit() and d.host[-1] != '0'
            assert d.host_address.startswith('203.0.113.')
            assert len({d.ips.app, d.ips.web, d.ips.gateway}) == 3

    def test_two_instances_differ(self, lab):
        a, b = draw(lab, 1), draw(lab, 2)
        assert (a.old_domain, a.ssh_port, a.host_address, a.listen_port) != (
            b.old_domain, b.ssh_port, b.host_address, b.listen_port)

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
        assert {p.name for p in lab.PROGRAMS if p.in_place} == {'sshd', 'hosts', 'sites'}
        assert {p.machine for p in lab.PROGRAMS if p.part == 'part3'} == {'gateway'}

    def test_solutions_of_the_instance(self, lab, data):
        for p in lab.PROGRAMS:
            text = lab.solution(p.name, data)
            assert '@' not in text and text.startswith(f'# {p.name}.sed') and text.endswith('\n')
        assert f'REDACTED/{data.field}\n' in lab.solution('nth', data)
        assert f"s/\\b{data.old_domain.replace('.', chr(92) + '.')}\\b/{data.new_domain}/g" in lab.solution('domain', data)
        assert f'Port {data.ssh_port}/I' in lab.solution('sshd', data)
        assert f'$a\\\n{data.host_address}\\t{data.host}\n' in lab.solution('hosts', data)
        assert f'\\1{data.listen_port}\\3' in lab.solution('sites', data)

    def test_commands(self, lab, data):
        _, cases = machine_cases(lab, data, 'gateway')
        by_key = {c.key: c.command for c in cases}
        assert by_key['sshd.1'] == "sh -c 'sed -i -f /home/admin/sed/sshd.sed \"$1\" && cat \"$1\"' sh sshd.1"
        assert by_key['hosts.2'] == ("sh -c 'sed -i -f /home/admin/sed/hosts.sed \"$1\" && sed -i -f /home/admin/sed/hosts.sed "
                                     "\"$1\" && cat \"$1\"' sh hosts.2")
        assert by_key['sites.1'] == ("sh -c 'sed -E -i.bak -f /home/admin/sed/sites.sed \"$1\"/*.conf && for f in "
                                     "\"$1\"/*; do echo \"== ${f##*/}\"; cat \"$f\"; done' sh sites.1")
        assert by_key['slug.2'] == 'sed -E -f /home/admin/sed/slug.sed titles.2'
        assert all(c.exact for m in lab.MACHINES for c in machine_cases(lab, data, m)[1])
        assert all(e.exact for m in lab.MACHINES for e in lab.check_entries(m))

    def test_sed_check_works_on_copies(self, lab):
        entries = {e.name: e.command for e in lab.check_entries('gateway')}
        for name in ('sshd', 'hosts', 'sites'):
            assert 'mktemp' in entries[name] and f'-f /home/admin/sed/{name}.sed {lab.PROGRAM[name].sample}' not in entries[name]
            # sshd.sed and hosts.sed twice in a row, as the evaluation runs them on their second input
            assert entries[name].count(f'-f /home/admin/sed/{name}.sed') == (1 if name == 'sites' else 2)
        assert entries['slug'] == f'sed -E -f /home/admin/sed/slug.sed {lab.TITLES}'

    def test_each_machine_check_is_small(self, lab):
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

    def test_billing(self, lab):
        dates = lab._DATE_RE
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_billing(d, i).splitlines()
                assert any(len(dates.findall(line)) >= 2 for line in lines)
                assert any(dates.match(line) for line in lines)
                assert any(dates.fullmatch(line[-10:]) for line in lines)

    def test_billing_traps(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                text = lab.hidden_billing(d, i)
                after = lab.ref_iso_dates(text, d)
                adjacent = [line for line in text.splitlines() if line.startswith('billing period ')][0]
                assert lab.ref_iso_dates(adjacent).count('-') == 4 and ',' in adjacent
                for line in after.splitlines():
                    if line.startswith(('batch x', 'export ', 'legacy date ')):
                        assert '/' in line
                assert 'batch x' in text and 'legacy date ' in text and 'export ' in text

    def test_auth(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_auth(d, i).splitlines()
                masked = lab.ref_mask('\n'.join(lines) + '\n').splitlines()
                assert any(line.count('password=********') == 2 for line in masked)
                assert any(line.endswith('password=******** refused') for line in masked)
                assert any('mypassword=' in line and 'old_password=' in line and '*' not in line for line in masked)
                assert any(line.count('XXXX-XXXX-XXXX-') == 1 and line.count('XXXX XXXX XXXX ') == 1
                           for line in masked)
                assert any(line.endswith(' kept') and 'reference' in line and 'XXXX' not in line for line in masked)
                assert any(line.endswith(' kept') and 'ticket' in line and 'XXXX' not in line for line in masked)
                assert any('password=a&b=' in line for line in lines)
                assert any('password=********\tfrom ' in line for line in masked)  # a tab after a value
                assert [line[:19] for line in lines] == sorted(line[:19] for line in lines)

    def test_customers(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                rows = [r.split(',') for r in lab.hidden_customers(d, i).splitlines()]
                assert rows[0] == lab.CSV_HEADER.split(',') and all(len(r) == 6 for r in rows)
                assert any(r[d.field - 1] == '' and all(r[:d.field - 1]) for r in rows[1:])
                assert any(all(x == '' for x in r[:d.field - 1]) and r[d.field - 1] for r in rows[1:])

    def test_index(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            word = d.old_domain.split('.')[0]
            for i in (1, 2):
                text = lab.hidden_index(d, i)
                after = lab.ref_domain(text, d)
                for kept in (f'my{d.old_domain}', f'{d.old_domain}munity.net', d.old_domain.upper(),
                             f'{word}xexamplexcom'):
                    assert kept in text and kept in after
                assert f'www.{d.new_domain}' in after or f'@{d.new_domain}' in after
                assert f'https://{d.new_domain}/' in after and f'{d.new_domain}:2121' in after

    def test_settings(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_settings(d, i).splitlines()
                assert any(line.startswith('#') for line in lines) and any(line.startswith(';') for line in lines)
                assert '' in lines and any(line and not line.strip() for line in lines)
                assert any(' = ' in line for line in lines) and any('=' in line and ' ' not in line for line in lines)
                env = lab.ref_env('\n'.join(lines) + '\n')
                assert 'API_QUERY="https://api.example.net/v1?key=' in env and '&mode=full"' in env
                assert 'BANNER="Welcome to ' in env

    def test_access(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                text = lab.hidden_access(d, i)
                out = lab.ref_requests(text).splitlines()
                assert len(out) == len(text.splitlines()) - 3
                assert '"-" 400' in text and '"GET /index.html" 200' in text and '"\\x16' in text
                assert all(len(line.split()) == 3 for line in out)

    def test_sshd(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                text = lab.hidden_sshd(d, i)
                lines = text.splitlines()
                first_match = next(k for k, line in enumerate(lines) if line.lower().startswith('match '))
                assert '#Match User anoncvs' in lines[:first_match] and '#GatewayPorts no' in lines
                assert lines[first_match].startswith('match ' if i == 1 else 'Match ')
                comment = lines.index('#Match User anoncvs')
                between = lab.ref_sshd('\n'.join(lines[comment:first_match]) + '\n', d).splitlines()
                assert (between != lines[comment:first_match]) == (i == 2)  # a setting after #Match
                after = lab.ref_sshd(text, d).splitlines()
                assert after[first_match:] == lines[first_match:]
                assert f'Port {d.ssh_port}' in after and 'PermitRootLogin no' in after
                assert 'PasswordAuthentication no' in after and '#GatewayPorts no' in after
                assert any('PasswordAuthentication yes' in line for line in after[first_match:])
                assert lab.ref_sshd(lab.ref_sshd(text, d), d) == lab.ref_sshd(text, d)
                if i == 1:
                    assert any(line.startswith('permitrootlogin ') for line in lines)
                else:
                    assert '# PermitRootLogin yes' in lines and '\tPermitRootLogin yes' in lines
                    assert sum(line.lower().startswith('match ') for line in lines) == 2

    def test_hosts(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_hosts(d, i).splitlines()
                assert lab._names_host(lines[-1], d.host) == (i == 1)
                assert sum(lab._names_host(line, d.host) for line in lines) == 1
                assert any(line.startswith('#') and d.host in line for line in lines)
                assert any(f'# was {d.host}' in line for line in lines)
                assert any(f' {d.host}0 {d.host}-old' in line for line in lines)
                after = lab.ref_hosts('\n'.join(lines) + '\n', d)
                assert after.endswith(f'\n{d.host_address}\t{d.host}\n') and lab.ref_hosts(after, d) == after

    def test_sites(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                files = lab.hidden_sites(d, i)
                assert len(files) == (3 if i == 1 else 4) and all(k.startswith(f'sites.{i}/') for k in files)
                text = ''.join(files.values())
                for form in ('listen 80;', 'listen 80 default_server;', 'listen [::]:80', 'listen 8080;',
                             'listen 443 ssl;', '80.example.net;'):
                    assert form in text
                shown = lab.ref_sites(files, d)
                assert shown.count('== ') == 2 * len(files) and shown.count(lab.SITES_MARK) == len(files)
                assert 'listen 8080;' in shown and f'listen {d.listen_port};' in shown

    def test_samples_hold_the_cases(self, lab):
        # sed-check runs the scripts on the samples: sshd_config and hosts hold the cases of both hidden inputs
        for seed in SEEDS:
            d = draw(lab, seed)
            s = lab.samples(d)
            lines = s[lab.SSHD_CONFIG].splitlines()
            matches = [k for k, line in enumerate(lines) if line.lower().startswith('match ')]
            assert len(matches) == 2 and lines[matches[0]].startswith('match ')
            assert any(line.startswith('permitrootlogin ') for line in lines)
            assert '# PermitRootLogin yes' in lines and '\tPermitRootLogin yes' in lines[:matches[0]]
            assert lines[matches[0] - 1].startswith('PermitRootLogin ')  # after the #Match comment
            hosts = s[lab.CONFIG_HOSTS].splitlines()
            # the second hidden case: run twice, a d before the $a deletes the line the first run appended
            assert not lab._names_host(hosts[-1], d.host) and sum(lab._names_host(x, d.host) for x in hosts) == 1
            assert any(f'password=' in line and '\t' in line for line in s[lab.AUTH_LOG].splitlines())
            assert '   ' in s[lab.SETTINGS].splitlines()

    def test_titles(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_titles(d, i).splitlines()
                assert lines[0].startswith('  ') and lines[0].endswith('!') and lines[1].startswith('(draft)')
                assert all(lab.ref_slug(line + '\n').strip('\n') for line in lines)
                assert any(c.isdigit() for c in ''.join(lines))
                assert any(c.isupper() for c in lines[2])  # a word with a capital, which [a-z]+ misses


class TestReferences:
    def test_nth(self, lab, data):
        d = data
        line = ','.join(f'f{k}' for k in range(1, 7))
        assert lab.ref_nth(f'{lab.CSV_HEADER}\n{line}\n', d).splitlines()[1].split(',')[d.field - 1] == 'REDACTED'

    def test_mask(self, lab):
        assert lab.ref_mask('a password=x&y b mypassword=c 1111-2222-3333-4444 1111 2222-3333 4444\n') == (
            'a password=******** b mypassword=c XXXX-XXXX-XXXX-4444 1111 2222-3333 4444\n')

    def test_slug_and_title_case(self, lab):
        assert lab.ref_slug('  Quick start: sed & awk!\n') == 'quick-start-sed-awk\n'
        assert lab.ref_title_case("hELLO o'neil, e-mail 2026\n") == "Hello O'Neil, E-Mail 2026\n"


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
        assert sum(1 for path in samples if path.startswith(lab.SITES_DIR + '/')) == 4
        for p in lab.PROGRAMS:
            files = h.files(ops, 1, p.machine)
            assert files[lab.CHECK].count(f'check {p.name} ') == 1
            expected = files[f'/home/admin/sed/expected/{p.name}.out']
            assert expected == lab.sample_expected(p, samples, data) and expected.strip()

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

    def test_blanks_count(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, responder(lab, data, lambda c: (c.expected.replace('\n', ' \n', 1), 0)))
        assert h.totals(grade) == (0, TOTAL, 0)


class TestTexts:
    def test_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        ns = h.net_scheme(lab, FILE, data, instructor_mode=True)
        assert h.text_problems(grade, ns) == []
        assert h.questions_without_solution(grade) == []
        sections = [s.tag for s in h.resolve_informations(ns.informations)[1].sections('en')]
        assert sections == ['subst', 'regex', 'case', 'several', 'inplace', 'config', 'portability', 'method', 'ref']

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
        for value in (f'field **{data.field}**', f'`{data.old_domain}` to `{data.new_domain}`',
                      f'port **{data.ssh_port}**', f'`{data.host}` the address {data.host_address}',
                      f'port **{data.listen_port}**', str(data.ips.gateway.ip)):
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
        assert not any(f'{w}.example.com' in course for w in lab.WORDS)
        assert not any(f'{k}{n}' in course for k in lab.HOST_KINDS for n in range(1, 10))

    def test_hashes(self):
        hashes = h.pinned_hashes(FILE)
        assert len(hashes) == 14 and len(set(hashes)) == 14
        assert all(isinstance(x, str) and len(x) == 16 and int(x, 16) >= 0 for x in hashes)

    def test_identifiers_without_accents(self):
        assert [s for s in h.tr_free_strings(FILE) if any(ord(c) > 127 and c.isalpha() for c in s)] == []

    def test_strip_instructor(self, lab, data, tmp_pub_dir, tmp_path):
        from strip_instructor import strip_source
        result = strip_source((h.LAB_DIR / FILE).read_bytes())
        assert b'instructor(' not in result.data and result.calls
        assert result.translations == result.calls  # the French of each solution goes with it
        assert all('_solve_programs' in w for w in result.warnings), result.warnings
        stripped = tmp_path / 'sed2_stripped.py'
        stripped.write_bytes(result.data)
        spec = h.importlib.util.spec_from_file_location('sed2_stripped', stripped)
        module = h.importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        grade = h.run(module, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        assert h.totals(grade) == (0, TOTAL, 0)


# the classic mistakes: (script, a wrong version of its reference script) -> the inputs it fails
MISTAKES = [
    ('iso-dates', lambda s: s.replace('s#\\b([0-9]{2})/([0-9]{2})/([0-9]{4})\\b#\\3-\\2-\\1#g',
                                      's#(^|[^0-9])([0-9]{2})/([0-9]{2})/([0-9]{4})([^0-9]|$)#\\1\\4-\\3-\\2\\5#g'), {1, 2}),
    ('iso-dates', lambda s: s.replace('#g\n', '#\n'), {1, 2}),
    ('iso-dates', lambda s: s.replace('\\b', ''), {1, 2}),
    ('mask', lambda s: s.replace('s/\\bpassword=', 's/password='), {1, 2}),
    ('mask', lambda s: s.replace('password=[^[:blank:]]*', 'password=.*'), {1, 2}),
    ('mask', lambda s: s.replace('\\1[0-9]{4}\\1', '[- ][0-9]{4}[- ]'), {1, 2}),
    ('mask', lambda s: s.replace('password=[^[:blank:]]*', 'password=[^ ]*'), {1, 2}),  # a tab after a value
    ('nth', lambda s: s.replace('[^,]*', '[^,]\\{1,\\}'), {1, 2}),
    ('nth', lambda s: s.replace('1!s/', 's/'), {1, 2}),
    ('domain', lambda s: s.replace('s/\\b@OLD@\\b/', 's/\\b@OLD_TEXT@\\b/'), {1, 2}),  # the dots not escaped
    ('domain', lambda s: s.replace('\\b', ''), {1, 2}),
    ('env', lambda s: s.replace('^([a-z][a-z0-9_]*)', '^(.*)'), {1, 2}),
    ('env', lambda s: s.replace('\\E', ''), {1, 2}),
    ('env', lambda s: s.replace('/^[[:space:]]*([#;]|$)/d\n', ''), {1, 2}),
    ('env', lambda s: s.replace('/^[[:space:]]*([#;]|$)/d\n', '/^[#;]/d\n/^$/d\n'), {1, 2}),  # lines of blanks
    ('requests', lambda s: s.replace(' HTTP\\/[0-9.]+"', '[^"]*"'), {1, 2}),
    ('sshd', lambda s: s.replace('/^Match/I,$!{', '{'), {1, 2}),
    ('sshd', lambda s: s.replace('/I\n', '/\n'), {1}),
    ('sshd', lambda s: s.replace('s/^[#[:space:]]*PermitRootLogin', 's/^#*PermitRootLogin'), {2}),
    # a range from an unanchored /Match/ starts at the #Match comment: the setting after it stays
    ('sshd', lambda s: s.replace('/^Match/I,$!{', '/Match/,$!{'), {2}),
    ('sshd', lambda s: s.replace('/^Match/I,$!{', '/^Match/,$!{'), {1}),  # the first block written match
    # the d before the $a: the last line of the first file lost, and the second run of the second file deletes
    # the line the first run appended
    ('hosts', lambda s: '\n'.join([s.split('\n')[0], s.split('\n')[3], s.split('\n')[1], s.split('\n')[2], '']),
     {1, 2}),
    ('hosts', lambda s: s.replace('/^[^#]*[[:blank:]]@H@\\([[:blank:]]\\|$\\)/d\n', ''), {1, 2}),
    ('hosts', lambda s: s.replace('/^[^#]*[[:blank:]]@H@\\([[:blank:]]\\|$\\)/d', '/\\b@H@\\b/d'), {1, 2}),
    ('sites', lambda s: s.replace('s/^([[:space:]]*listen[[:space:]]+(\\[::\\]:)?)80([; ])/\\1@P2@\\3/',
                                  's/listen 80/listen @P2@/'), {1, 2}),
    ('sites', lambda s: s.replace('$a\\\n# port changed by sed\n', ''), {1, 2}),
    ('slug', lambda s: s.replace('s/^-//\n', ''), {1, 2}),
    ('title-case', lambda s: s.replace('\\L\\u&', '\\u\\L&'), {1, 2}),
    ('title-case', lambda s: s.replace('[[:alpha:]]+', '[a-z]+'), {1, 2}),  # the capitals are not in [a-z]
]


def _instance_text(template, d):
    return (template.replace('@N@', str(d.field)).replace('@OLD_TEXT@', d.old_domain)
            .replace('@OLD@', d.old_domain.replace('.', '\\.')).replace('@NEW@', d.new_domain)
            .replace('@P@', str(d.ssh_port)).replace('@H@', d.host).replace('@A@', d.host_address)
            .replace('@P2@', str(d.listen_port)))


@pytest.mark.skipif(GNU_SED is None, reason=SKIP_REASON)
class TestWithGnuSed:
    """The reference scripts run by GNU sed print what the Python references compute, on the hidden inputs
    (through the very check command of the evaluation, sed -i included) and on the samples (through
    sed-check, which works on copies); the classic mistakes fail the inputs that were built to catch them."""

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
                samples = {p: (tmp_path / 'machine' / p.lstrip('/')).read_text() for p in lab.samples(d)
                           if lab.machine_of(p) == m}
                assert samples == {p: t for p, t in lab.samples(d).items() if lab.machine_of(p) == m}  # copies only
                out, code = run_sed_check(lab, d, m, tmp_path, env, {})
                assert code == 1 and out.splitlines() == [
                    f'{n}: missing (write {tmp_path}/machine{lab.PROGRAM[n].path})' for n in names]

    @pytest.mark.parametrize('name, change, failing', MISTAKES)
    def test_sed_check_shows_the_mistake(self, lab, tmp_path, name, change, failing):
        # the samples hold the cases of the evaluation, and sshd.sed / hosts.sed run twice: sed-check is not OK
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
    the Podman engine): tests/mock_data/sed2/<kind>.json. variants.json: a project whose scripts were written by
    hand, some in other correct ways (iso-dates and domain with \\< \\>, requests, sites with 80\\b, slug), some
    with the classic mistakes of the questions: mask's value up to a space (the tab), nth without the empty
    fields, env printing the lines of blanks, sshd from an unanchored /Match/, hosts with the d before the $a,
    title-case with [a-z]+. sed-check showed DIFFERENT for each mistake and OK for the others."""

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
            'mask': 0, 'nth': 0, 'env': 0, 'sshd': 2, 'hosts': 0, 'title_case': 0}
        assert h.totals(grade) == (14, TOTAL, 2)
        assert tuple(captured['total']) == (14, 2)

    def test_one_output_changed(self, lab, tmp_pub_dir):
        # a line more in the output of hosts.2 on its machine: that element alone loses half of its points
        def mutate(machine, command, result):
            if machine != 'gateway':
                return result
            marker = '===SRE-CMD hosts.2\n'
            assert marker in result[0]
            return result[0].replace(marker, marker + 'one line more\n', 1), result[1]
        grade, _, _ = h.replay_capture(lab, FILE, 'final', mutate=mutate)
        assert h.missing(grade) == ['hosts'] and h.totals(grade) == (TOTAL - 2, TOTAL, BONUS)
