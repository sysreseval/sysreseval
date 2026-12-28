"""Offline tests of the third sed lab (lab/sre/_DRAFT_misc/sed3.py): the data and the hidden inputs drawn from
them (every case a question announces is really there, every expected output is non-empty), render run with
sh and by its name, split.sed and the files it writes, the states, the grading contract (exact outputs, each
part alone, half points), the texts, and, where GNU sed is installed, the reference scripts, sed-check and the
classic mistakes run for real.
"""
import random
import re
from collections import Counter

import pytest

import linux_admin_helpers as h
import program_check as pc
from sed_helpers import (GNU_SED, SKIP_REASON, check_files_in_french, failing_cases, gnu_env, machine_cases,
                         program_of, responder, right_when, run_sed_check)
from SRE.instructor_text import strip_instructor

FILE = 'sed3.py'
PARTS = {'part1': 10, 'part2': 10, 'part3': 8, 'bonus': 4}
TOTAL, BONUS = 28, 4
SEEDS = range(150)


@pytest.fixture(scope='module')
def lab():
    return h.load_lab(FILE)


@pytest.fixture(scope='module')
def data(lab):
    random.seed(20261218)
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def draw(lab, seed):
    random.seed(seed)
    return lab.Data.generate()


def element_of(key):
    """The grade element a case counts for (render run by its name has its own)."""
    return 'render_by_name' if key == 'render.name' else program_of(key).replace('-', '_')


class TestData:
    def test_many_draws(self, lab):
        for seed in range(200):
            d = draw(lab, seed)
            assert d.word in lab.WATCH_WORDS and d.user in lab.NAMES and d.topic in lab.WORDS
            assert len({d.ips.logs, d.ips.build, d.ips.ops}) == 3

    def test_two_instances_differ(self, lab):
        a, b = draw(lab, 1), draw(lab, 2)
        assert (a.word, a.user, a.topic) != (b.word, b.user, b.topic)

    def test_no_word_inside_another(self, lab):
        # paragraphs.sed looks for a word of WORDS as text: no other word may hold it
        assert not [(a, b) for a in lab.WORDS for b in lab.WORDS if a != b and a in b]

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
        points['part3'] += lab.BY_NAME_POINTS
        assert dict(points) == PARTS
        assert [p.name for p in lab.PROGRAMS if p.executable] == ['render']
        assert lab.PROGRAM['render'].path == '/usr/local/bin/render'

    def test_solutions_of_the_instance(self, lab, data):
        for p in lab.PROGRAMS:
            text = lab.solution(p.name, data)
            assert '@' not in text and text.endswith('\n')
            assert text.startswith('#!/bin/sh\n# render VARS TEMPLATE') if p.executable else text.startswith(f'# {p.name}.sed')
        assert f'/{data.word}/{{' in lab.solution('before', data)
        assert f'/Accepted .* for {data.user} from /h' in lab.solution('last', data)
        assert f'/{data.topic}/!d' in lab.solution('paragraphs', data)

    def test_cases(self, lab, data):
        files, every = machine_cases(lab, data, 'ops')
        by_key = {c.key: c for c in every}
        assert by_key['render.1'].command == 'sh /usr/local/bin/render vars.1 template.1'
        assert by_key['render.name'].command == 'render vars.1 template.1'
        assert by_key['render.name'].expected == by_key['render.1'].expected
        assert by_key['split.2'].command == ("sh -c 'rm -f errors.log warnings.log; sed -n -f /home/admin/sed/split.sed "
                                             "\"$1\" && echo \"== errors.log\" && cat errors.log && echo "
                                             "\"== warnings.log\" && cat warnings.log' sh applog.2")
        assert all(c.exact for m in lab.MACHINES for c in machine_cases(lab, data, m)[1])
        assert all(e.exact for m in lab.MACHINES for e in lab.check_entries(m))
        entries = {e.name: e.command for e in lab.check_entries('ops')}
        assert entries['render'] == f'timeout 5 render {lab.VARS} {lab.TEMPLATE}' and 'mktemp -d' in entries['split']

    def test_sed_check_commands(self, lab):
        # every run of sed-check under timeout (a loop is an exit status, not a hang); tac and last on two files
        entries = {e.name: e.command for m in lab.MACHINES for e in lab.check_entries(m)}
        for name, command in entries.items():
            p = lab.PROGRAM[name]
            assert command.count('timeout 5 ') == (2 if name in ('tac', 'last') else 1), name
            if not p.executable:
                assert f'timeout 5 sed {p.options}-f {p.path} ' in command, name
        assert entries['tac'] == ("sh -c 'echo \"== deploy.log\" && timeout 5 sed -f /home/admin/sed/tac.sed /var/log/deploy.log"
                                  " && echo \"== deploy.log.1\" && timeout 5 sed -f /home/admin/sed/tac.sed "
                                  "/var/log/deploy.log.1'")
        assert '/var/log/auth.log ' in entries['last'] and entries['last'].endswith("/var/log/auth.log.1'")
        assert entries['thousands'] == f'timeout 5 sed -f /home/admin/sed/thousands.sed {lab.STATS}'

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

    def test_deploy(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            assert '' in lab.hidden_deploy(d, 1).splitlines()
            assert len(lab.hidden_deploy(d, 2).splitlines()) == 1

    def test_kern(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_kern(d, i).splitlines()
                holding = [k for k, line in enumerate(lines) if d.word in line]
                assert (0 in holding) == (i == 1) and (len(lines) - 1 in holding) == (i == 2)
                assert any(b == a + 1 for a, b in zip(holding, holding[1:]))
                assert len(holding) >= 4
                stamps = [(lab.MONTHS.index(line[:3]), line[4:15]) for line in lines]
                assert stamps == sorted(stamps)

    def test_ini(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_ini(d, i).splitlines()
                assert (not lines[0].startswith('[')) == (i == 1)
                assert any(line.startswith('[web.') for line in lines)
                # both kinds of comment in every file: a script deleting one kind only fails both runs
                assert any(line.startswith(';') for line in lines) and any(line.startswith('#') for line in lines)
                assert any('=' in line.split('=', 1)[1] and ']' in line for line in lines if '=' in line)
                if i == 2:
                    assert any(a.startswith('[') and b == '' and c.startswith('[')
                               for a, b, c in zip(lines, lines[1:], lines[2:]))

    def test_auth(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                text = lab.hidden_auth(d, i)
                lines = text.splitlines()
                last = lab.ref_last(text, d).rstrip('\n')
                assert (lines[-1] == last) == (i == 2)
                assert any(f'Failed password for {d.user} ' in line for line in lines)
                longer = [k for k, line in enumerate(lines) if 'Accepted' in line and f' for {d.user}' in line
                          and f' for {d.user} ' not in line]
                assert len(longer) == 1 and (longer[0] > lines.index(last)) == (i == 1)

    def test_dockerfile(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_dockerfile(d, i).splitlines()
                continued = [line.endswith('\\') for line in lines]
                assert any(all(continued[k:k + 4]) for k in range(len(lines)))  # a command on five lines
                assert any(line.startswith('\t') for line in lines) and any(line.startswith('    ') for line in lines)
                assert any('\\' in line and not line.endswith('\\') for line in lines)
                assert continued[-1] == (i == 2)

    def test_readme(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_readme(d, i).splitlines()
                assert (lines[:2] == ['', '']) == (i == 1)
                assert (lines[-2:] == ['', '']) == (i == 2) and (lines[-1] != '') == (i == 1)
                assert '   ' in lines
                assert any(lines[k:k + 3] == ['', '', ''] for k in range(len(lines)))

    def test_ldif(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_ldif(d, i).splitlines()
                assert any(line.startswith('  ') for line in lines)
                assert any(a.startswith(' ') and b.startswith(' ') for a, b in zip(lines, lines[1:]))
                assert lines[-1].startswith(' ') == (i == 2)
                assert '' in lines and lines[0].startswith('#')

    def test_stats(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                text = lab.hidden_stats(d, i)
                after = lab.ref_thousands(text)
                assert 'th request' in text and ',' in after.split('th request')[0].split('\n')[-1]
                assert '(' in text and ' 999 ' in text and ' 123 ' in text

    def test_render(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                variables, template = lab.hidden_vars(d, i), lab.hidden_template(d, i)
                values = ''.join(line.split('=', 1)[1] for line in variables.splitlines() if '=' in line)
                assert all(c in values for c in '/&\\|= ')
                out = lab.ref_render(variables, template)
                assert '{{BUILD_ID}}' in out and '{{ HOST }}' in out and '{HOST}' in out
                assert '{{HOST}}' not in out and '{{HOSTNAME}}' not in out

    def test_applog(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_applog(d, i).splitlines()
                levels = [line.split(' ')[2] for line in lines]
                assert ('WARN' in levels) == (i == 1) and 'ERROR' in levels
                assert any(level == 'INFO' and ' ERROR ' in line for level, line in zip(levels, lines))
                assert [line[:19] for line in lines] == sorted(line[:19] for line in lines)

    def test_inventory(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                lines = lab.hidden_inventory(d, i).splitlines()
                assert lines[-3:] == [lines[-1]] * 3 and lines[-4] != lines[-1]
                assert any(lines[k:k + 2] == ['', ''] for k in range(len(lines)))
                assert lines.count(lines[0]) >= 2 and lab.ref_uniq('\n'.join(lines) + '\n').count(lines[0] + '\n') == 2

    def test_notes(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            for i in (1, 2):
                text = lab.hidden_notes(d, i)
                lines = text.splitlines()
                assert (lines[:2] == ['', '']) == (i == 2) and (lines[-1] == '') == (i == 1)
                paragraphs = [p.split('\n') for p in text.strip('\n').split('\n\n') if p.strip('\n')]
                holding = [k for k, p in enumerate(paragraphs) if any(d.topic in line for line in p)]
                assert holding == ([0, 3] if i == 1 else [1, 4])
                out = lab.ref_paragraphs(text, d)
                assert out == ''.join('\n' + ''.join(line + '\n' for line in paragraphs[k]) for k in holding)
                gaps = [len(gap) for gap in re.findall(r'\n(\n+)(?=.)', text)]  # empty lines between paragraphs
                assert 1 in gaps and max(gaps) >= 2


class TestSamples:
    """The data of the machines (what sed-check runs the scripts on) hold the edge cases of the hidden inputs, so
    that sed-check shows the classic mistakes: both edges in one file where they fit, else a second file."""

    def test_edges(self, lab):
        for seed in SEEDS:
            d = draw(lab, seed)
            s = lab.samples(d)
            lines = {path: text.splitlines() for path, text in s.items()}
            assert '' in lines[lab.DEPLOY_LOG] and len(lines[lab.DEPLOY_LOG_OLD]) == 1
            kern = lines[lab.KERN_LOG]
            holding = [k for k, line in enumerate(kern) if d.word in line]
            assert holding[0] == 0 and holding[-1] == len(kern) - 1
            assert any(b == a + 1 for a, b in zip(holding, holding[1:]))
            ini = lines[lab.APP_INI]
            assert not ini[0].startswith('[') and any(line.startswith('[web.') for line in ini)
            assert any(line.startswith(';') for line in ini) and any(line.startswith('#') for line in ini)
            assert any(a.startswith('[') and b == '' and c.startswith('[') for a, b, c in zip(ini, ini[1:], ini[2:]))
            for path, last in ((lab.AUTH_LOG, False), (lab.AUTH_LOG_OLD, True)):
                text = s[path]
                login = lab.ref_last(text, d).rstrip('\n')
                assert (lines[path][-1] == login) == last
                longer = [k for k, line in enumerate(lines[path]) if 'Accepted' in line and f' for {d.user}' in line
                          and f' for {d.user} ' not in line]
                assert len(longer) == 1 and (longer[0] > lines[path].index(login)) == (not last)
            docker = lines[lab.DOCKERFILE]
            assert docker[-1].endswith('\\') and any(line.startswith('\t') for line in docker)
            readme = lines[lab.README]
            assert readme[:2] == ['', ''] and readme[-2:] == ['', ''] and '   ' in readme
            ldif = lines[lab.LDIF]
            assert ldif[-1].startswith(' ') and any(line.startswith('  ') for line in ldif)
            notes = s[lab.NOTES]
            assert notes.startswith('\n\n') and not notes.endswith('\n\n')
            paragraphs = [p.split('\n') for p in notes.strip('\n').split('\n\n') if p.strip('\n')]
            held = [k for k, p in enumerate(paragraphs) if any(d.topic in line for line in p)]
            assert held == [0, len(paragraphs) - 1]

    def test_two_files_for_tac_and_last(self, lab, data):
        s = lab.samples(data)
        assert lab.machine_of(lab.DEPLOY_LOG_OLD) == 'logs' and lab.machine_of(lab.AUTH_LOG_OLD) == 'logs'
        tac = lab.sample_expected(lab.PROGRAM['tac'], s, data)
        assert tac == ('== deploy.log\n' + lab.ref_tac(s[lab.DEPLOY_LOG]) + '== deploy.log.1\n'
                       + s[lab.DEPLOY_LOG_OLD])
        last = lab.sample_expected(lab.PROGRAM['last'], s, data)
        assert last == ('== auth.log\n' + lab.ref_last(s[lab.AUTH_LOG], data) + '== auth.log.1\n'
                        + s[lab.AUTH_LOG_OLD].splitlines(keepends=True)[-1])

    def test_hidden_inputs_unchanged_by_the_samples(self, lab):
        # the samples of variant 3 (paragraphs) do not move the hidden inputs of ops, so its test command
        d = draw(lab, 7)
        notes = [lab.hidden_notes(d, i) for i in (1, 2)]
        assert notes[0].endswith('\n\n') and notes[1].startswith('\n\n') and not notes[1].endswith('\n\n')


class TestReferences:
    def test_tac_and_before(self, lab, data):
        assert lab.ref_tac('a\n\nb\n') == 'b\n\na\n'
        w = data.word
        assert lab.ref_before(f'{w} 1\nx\n{w} 2\n{w} 3\ny\n', data) == f'{w} 1\nx\n{w} 2\n{w} 2\n{w} 3\n'

    def test_prefix(self, lab):
        assert lab.ref_prefix('k=1\n; c\n\n[db]\nh=a=b\n[e]\n\n[w.f]\np=80\n') == 'k=1\ndb.h=a=b\nw.f.p=80\n'

    def test_join_squeeze_unfold(self, lab):
        assert lab.ref_join('a \\\n  b \\\n\tc\nd\\\n') == 'a  b  c\nd\\\n'
        assert lab.ref_squeeze('\n\na\n\n   \n\n\nb\n\n') == '\na\n\n   \n\nb\n\n'
        assert lab.ref_unfold('dn: a\nd: one\n  two\n three\ncn: b\n x\n') == 'dn: a\nd: one twothree\ncn: bx\n'

    def test_thousands(self, lab):
        assert lab.ref_thousands('the 1234567th, 12 123 1234 (9876543210)\n') == (
            'the 1,234,567th, 12 123 1,234 (9,876,543,210)\n')

    def test_render(self, lab):
        assert lab.ref_render('# c\nHOST=a/b&c\\d\n\nHOSTNAME=x\n', '{{HOST}} {{HOSTNAME}} {{HOST}} {{X}}\n') == (
            'a/b&c\\d x a/b&c\\d {{X}}\n')

    def test_uniq_and_paragraphs(self, lab, data):
        assert lab.ref_uniq('a\na\n\n\nb\na\n') == 'a\n\nb\na\n'
        q = data.topic
        assert lab.ref_paragraphs(f'\n\n{q} a\n\nb\n\n\nc\n{q} d', data) == f'\n{q} a\n\nc\n{q} d\n'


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
            modes = {op.filename: op.permissions for op_list in ops.values() for op in op_list}
            assert all(mode == (0o755 if path == lab.RENDER else 0o644) for path, mode in modes.items())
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

    def test_each_element_alone(self, lab, data, tmp_pub_dir):
        maxima = {p.key: p.points for p in lab.PROGRAMS} | {'render_by_name': lab.BY_NAME_POINTS}
        for element in maxima:
            grade = h.run(lab, FILE, data, {}, responder(lab, data, right_when(lambda c: element_of(c.key) == element)))
            assert {e.title: e.grade for e in grade.get_grade_list() if e.grade} == {element: maxima[element]}

    def test_half_points(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, responder(lab, data, right_when(lambda c: c.key.endswith('.1'))))
        assert h.totals(grade) == ((TOTAL - lab.BY_NAME_POINTS) // 2, TOTAL, BONUS // 2)
        assert {e.title: e.grade for e in grade.get_grade_list() if e.grade * 2 != e.max_grade} == {'render_by_name': 0}

    def test_render_not_executable(self, lab, data, tmp_pub_dir):
        # run with sh it works, by its name the shell refuses it (status 126): only render_by_name is lost
        answer = lambda c: ('', 126) if c.key == 'render.name' else (c.expected, 0)  # noqa: E731
        grade = h.run(lab, FILE, data, {}, responder(lab, data, answer))
        assert h.missing(grade) == ['render_by_name'] and h.totals(grade) == (TOTAL - 2, TOTAL, BONUS)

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
        assert sections == ['buffers', 'hold', 'multiline', 'branch', 'files', 'scripts', 'portability', 'method',
                            'ref']

    def test_solutions_shown_to_the_instructor_only(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=False)
        shown = ''.join(h.text(q.description) for q in grade.get_questions_ordered())
        assert 'Solution' not in shown and 'For the instructor' not in shown
        without_hints = strip_instructor(shown)  # the last hint of a question holds its script
        assert "sed -n 's/[\\/&]" not in without_hints and '1!G\nh\n$!d' not in without_hints
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        shown = ''.join(h.text(q.description) for q in grade.get_questions_ordered())
        assert all(lab.solution(p.name, data) in shown for p in lab.PROGRAMS)
        assert 'into `s/{{NAME}}/value/g`' in shown  # double braces through .format()

    def test_session_values(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        first = h.text(grade.get_questions_ordered()[0].description)
        for value in (f'looks for `{data.word}`', f'logins of `{data.user}`', f'for `{data.topic}`',
                      str(data.ips.ops.ip)):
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
        assert not any(w in course for w in lab.WATCH_WORDS)
        assert not any(f' {n} ' in course for n in lab.NAMES)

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
        assert all('_solve_programs' in w for w in result.warnings), result.warnings
        stripped = tmp_path / 'sed3_stripped.py'
        stripped.write_bytes(result.data)
        spec = h.importlib.util.spec_from_file_location('sed3_stripped', stripped)
        module = h.importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        grade = h.run(module, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        assert h.totals(grade) == (0, TOTAL, 0)


# the classic mistakes: (script, a wrong version of its reference script) -> the cases it fails
MISTAKES = [
    ('tac', lambda s: s.replace('1!G\n', 'G\n'), {'1', '2'}),
    ('before', lambda s: s.replace('    1!p\n', '    p\n'), {'1'}),
    ('before', lambda s: s.replace('    p\n}\nh\n', '    p\n    d\n}\nh\n'), {'1', '2'}),
    ('prefix', lambda s: s.replace('\\1./', '\\1/').replace('\\2\\1/', '\\2.\\1/'), {'1'}),
    ('prefix', lambda s: s.replace('/^$/d\n', ''), {'1', '2'}),
    ('prefix', lambda s: s.replace('/^[;#]/d', '/^;/d'), {'1', '2'}),  # one kind of comment only
    ('prefix', lambda s: s.replace('/^[;#]/d', '/^#/d'), {'1', '2'}),
    ('last', lambda s: s.replace('/Accepted .* for @U@ from /h', '/@U@/h'), {'1'}),
    ('last', lambda s: s.replace(' for @U@ from /h', ' for @U@/h'), {'1'}),
    ('join', lambda s: s.replace('    ta\n', ''), {'1', '2'}),
    ('join', lambda s: s.replace('[[:blank:]]*/ /', '/ /'), {'1', '2'}),
    ('join', lambda s: s.replace('    ta\n', '    ba\n'), {'2'}),  # $!N with b: no end on a last backslash (124)
    ('squeeze', lambda s: s.replace('/^$/N\n/\\n$/D\n', '/^$/d\n'), {'1', '2'}),
    ('squeeze', lambda s: s.replace('/^$/N\n/\\n$/D\n', '/^[[:space:]]*$/N\n/\\n[[:space:]]*$/D\n'), {'1', '2'}),
    ('unfold', lambda s: s.replace('s/\\n //', 's/\\n *//'), {'1', '2'}),
    ('unfold', lambda s: s.replace('ta\n', ''), {'1', '2'}),
    ('thousands', lambda s: s.split('\n')[0] + '\ns/\\([0-9]\\)\\([0-9]\\{3\\}\\)\\($\\|[^0-9]\\)/\\1,\\2\\3/g\n',
     {'1', '2'}),
    ('thousands', lambda s: s.replace('s/\\([0-9]\\)\\([0-9]\\{3\\}\\)\\($\\|[^0-9]\\)/\\1,\\2\\3/',
                                      's/\\B[0-9]\\{3\\}\\>/,&/'), {'1', '2'}),
    ('render', lambda s: s.replace("s/[\\/&]/\\\\&/g; ", ''), {'1', '2', 'name'}),
    ('render', lambda s: s.replace("s/[\\/&]/\\\\&/g; ", "s/\\//\\\\\\//g; "), {'1', '2', 'name'}),
    ('split', lambda s: s.replace('/^[^ ]* [^ ]* ERROR /', '/ERROR/'), {'1', '2'}),
    ('uniq', lambda s: s.replace('!P\n', '!p\n'), {'1', '2'}),
    ('paragraphs', lambda s: s.replace('    $!d\n', '    d\n'), {'2'}),
]


@pytest.mark.skipif(GNU_SED is None, reason=SKIP_REASON)
class TestWithGnuSed:
    """The reference scripts run by GNU sed print what the Python references compute, on the hidden inputs
    (through the very check command of the evaluation, render by its name included) and on the samples
    (through sed-check); the classic mistakes fail the cases that were built to catch them."""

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

    def test_render_without_execute_bit(self, lab, tmp_path):
        env = gnu_env(tmp_path)
        d = draw(lab, 3)
        scripts = {p.name: lab.solution(p.name, d) for p in lab.PROGRAMS if p.machine == 'ops'}
        failed = failing_cases(lab, d, 'ops', scripts, tmp_path, env, executable=False)
        assert failed == {'render.name'}

    @pytest.mark.parametrize('name, change, failing', MISTAKES)
    def test_mistakes(self, lab, tmp_path, name, change, failing):
        env = gnu_env(tmp_path)
        p = lab.PROGRAM[name]
        template = change(lab.SOLUTIONS[name])
        assert template != lab.SOLUTIONS[name]
        for seed in range(6):
            d = draw(lab, seed)
            wrong = template.replace('@W@', d.word).replace('@U@', d.user).replace('@Q@', d.topic)
            failed = failing_cases(lab, d, p.machine, {name: wrong}, tmp_path, env)
            assert {k.rsplit('.', 1)[1] for k in failed if program_of(k) == name} == failing, (seed, name)

    @pytest.mark.parametrize('name, change, failing', MISTAKES)
    def test_sed_check_shows_the_mistakes(self, lab, tmp_path, name, change, failing):
        # the data of the machines hold the edges of the hidden inputs: sed-check is not OK for a classic
        # mistake, also for one that fails a single hidden run (a loop: exit status 124 after 5 s)
        env = gnu_env(tmp_path)
        p = lab.PROGRAM[name]
        for seed in range(2):
            d = draw(lab, seed)
            wrong = change(lab.SOLUTIONS[name]).replace('@W@', d.word).replace('@U@', d.user).replace('@Q@', d.topic)
            out, code = run_sed_check(lab, d, p.machine, tmp_path, env, {name: wrong})
            line = next(x for x in out.splitlines() if x.startswith(f'{name}: '))
            assert code == 1 and line.startswith((f'{name}: DIFFERENT', f'{name}: exit status')), (seed, out)


class TestReplay:
    """Live captures of live_review.py --solve-states (recorded again on 2026-12-19, after the hidden INI files
    got both kinds of comment, sysreseval/base13:1.38 under the Podman engine; the first ones of 2026-12-16 gave the
    same results with Kathara on Docker): tests/mock_data/sed3/<kind>.json. variants.json: a project whose
    scripts were written by hand, some in other correct ways (tac with #n, prefix by /^\\[/, join with N and b,
    squeeze as cat -s, split with \\S, uniq with N), some with the classic mistakes of the questions (before
    without 1!, last on any line of the user, unfold removing every blank, thousands with \\B…\\>, render not
    executable, paragraphs with d for $!d)."""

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
        assert {e.title: e.grade for e in grade.get_grade_list() if e.grade != e.max_grade} == {'before': 1, 'last': 1, 'unfold': 0, 'thousands': 0, 'render_by_name': 0, 'paragraphs': 1}
        assert h.totals(grade) == (20, TOTAL, 3)
        assert tuple(captured['total']) == (20, 3)

    def test_one_output_changed(self, lab, tmp_pub_dir):
        # a line more in the output of render.2 on its machine: that element alone loses half of its points
        def mutate(machine, command, result):
            if machine != 'ops':
                return result
            marker = '===SRE-CMD render.2\n'
            assert marker in result[0]
            return result[0].replace(marker, marker + 'one line more\n', 1), result[1]
        grade, _, _ = h.replay_capture(lab, FILE, 'final', mutate=mutate)
        assert h.missing(grade) == ['render'] and h.totals(grade) == (TOTAL - 2, TOTAL, BONUS)
