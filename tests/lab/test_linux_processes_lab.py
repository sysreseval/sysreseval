"""Offline tests of the Linux processes and systemd lab (lab/sre/_DRAFT_misc/linux-processes.py): the data,
the programs and units written at start, the state operations, the grading contract, the texts, and the
replay of real evaluations.

The archives of tests/mock_data/linux-processes/lab/ were recorded on x03 (2026-12-12, Kathara on Docker,
sysreseval/init13:1.38, after the review of that day): an untouched project, each part alone
(``solve_part1`` to ``solve_part5``, ``solve_bonus``) and the reference solution, graded with the nice value
of that time (10, the default of ``Data.nice_value``); untouched.json and final.json are the captures of
live_review.py --mock-dir of the second review (x06, 2026-12-19, Podman).  The first archives (s12,
2026-11-29, a test image) were replaced because the evaluation got a fourth step (the service a kill -9
left dead is started again).  Facts measured on s12: ``systemctl mask`` refuses a unit whose file is in
/etc/systemd/system (the telemetry unit is written in /usr/lib/systemd/system), NoNewPrivileges /
ProtectSystem=strict / PrivateTmp work in the privileged machines, a script shows under its own name in
ps and ss.  An alternative solution (pidof, pkill -HUP, stop + disable, Restart=always, a quoted
Environment, a full copy of the vendor unit in /etc) got every element it attempted.
"""
import random
import re

import pytest

import linux_admin_helpers as h

FILE = 'linux-processes.py'
PARTS = {'part1': 7, 'part2': 7, 'part3': 8, 'part4': 10, 'part5': 5, 'bonus': 4}
TOTAL, BONUS = 37, 4
ZERO = {k: 0 for k in PARTS}


@pytest.fixture(scope='module')
def lab():
    return h.load_lab(FILE)


@pytest.fixture(scope='module')
def data(lab):
    random.seed(20261201)
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


class TestData:
    def test_names_fit_in_comm(self, lab):
        # ps / pgrep -x / ss see 15 characters of a process name
        names = [n for pair in lab.LISTENERS + lab.PARENTS for n in pair] + list(lab.CMDLINE_AGENTS) \
            + list(lab.ENV_AGENTS) + list(lab.ROGUES) + [lab.RENICE, lab.CONFD, lab.TELEMETRY] + list(lab.FAILING)
        assert all(len(n) <= 15 for n in names)

    def test_draws(self, lab):
        seen = set()
        for _ in range(300):
            d = lab.Data.generate()
            assert 20000 <= d.listener_port <= 29999 and 18000 <= d.inventory_port <= 18999
            assert 2 <= d.confd_level <= 9  # never the level of the file at start (1)
            assert (d.listener, d.listener_user) in lab.LISTENERS
            # raised from 0, never one of the course's example values (nice 5, renice 15)
            assert 6 <= d.nice_value <= 14
            seen.add(d.nice_value)
        assert seen == set(range(6, 15))

    def test_json_round_trip(self, lab, data):
        assert type(data).from_json(data.to_json()).to_json() == data.to_json()

    def test_nice_value_of_a_project_started_before(self, lab, data):
        # a data.json written before the value was drawn: the 10 of that time
        stored = h.json.loads(data.to_json())
        del stored['data']['nice_value']
        assert type(data).from_json(h.json.dumps(stored)).nice_value == 10

    def test_units(self, lab, data):
        unit = lab.inventory_unit(data, hardened=True)
        assert f'Environment=PORT={data.inventory_port}' in unit and 'User=inventory' in unit
        assert 'ProtectSystem=strict' in unit and 'ProtectSystem' not in lab.inventory_unit(data)
        assert 'report-generator' in lab.REPORT_VENDOR_UNIT and 'ExecStart=\n' in lab.REPORT_DROPIN


class TestStates:
    @pytest.mark.parametrize('state', ['initial', 'final', 'solve_part1', 'solve_part2', 'solve_part3', 'solve_part4',
                                       'solve_part5', 'solve_bonus'])
    def test_one_line_commands(self, lab, data, state, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), state)
        assert ops and all('\n' not in c for c in h.commands(ops))

    def test_initial(self, lab, data, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), 'initial')
        web = h.files(ops, None, 'web')
        assert f'/usr/lib/systemd/system/{lab.TELEMETRY}.service' in web  # so that it can be masked
        # a page that Apache at start and nginx after part 3 both answer with 200 (nginx refuses the index.php
        # of the image with 403)
        assert web[lab.SITE_PAGE_FILE] == lab.SITE_PAGE and lab.SITE_PAGE_FILE.endswith('/index.html')
        assert lab.REPORT_UNIT in h.files(ops, None, 'legacy')
        assert lab.INVENTORY_UNIT not in h.files(ops, None, 'app')  # the students write it
        assert any(f'API_KEY={data.env_token}' in c for c in h.commands(ops, 2, 'proc'))
        assert any(f'pgrep -o -x {lab.CONFD} > {lab.CONFD_PIDFILE}' in c for c in h.commands(ops, 3, 'proc'))
        for m in lab.MACHINES:
            assert any('isc-dhcp-server' in c for c in h.commands(ops, 1, m))
            # after systemd has booted: masked, and only its own failure cleared (not the unit of question 3)
            step3 = h.commands(ops, 3, m)
            assert step3.index(lab.WAIT_FOR_SYSTEMD_CMD) < next(i for i, c in enumerate(step3) if 'mask' in c)
            assert any('systemctl mask isc-dhcp-server' in c and 'systemctl reset-failed isc-dhcp-server' in c
                       for c in step3)
            assert not any(re.search(r'reset-failed(;| *$)', c) for c in step3)

    def test_the_nice_value_of_the_instance(self, lab, data, tmp_pub_dir):
        for state in ('solve_part2', 'final'):
            proc = h.commands(h.state_ops(h.net_scheme(lab, FILE, data), state), None, 'proc')
            assert any(f'renice -n {data.nice_value} -p $(pgrep -x {lab.RENICE})' in c for c in proc)

    def test_final_uses_the_dropin(self, lab, data, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), 'final')
        assert '/etc/systemd/system/report.service.d/override.conf' in h.files(ops, None, 'legacy')
        assert not any(lab.REPORT_UNIT in c for c in h.commands(ops, None, 'legacy'))


class TestGrading:
    def test_untouched(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        assert h.totals(grade) == (0, TOTAL, 0) and h.max_by_part(grade) == PARTS

    def test_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        grade = h.run(lab, FILE, data, grade.get_cheat_answers('final'), lambda m, c: None)
        assert {k: v for k, v in h.by_part(grade).items() if v} == {'part1': 7, 'part3': 2, 'part4': 1}

    def test_the_kill_comes_between_two_checks(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        steps = {s: list(cmds) for (m, s), cmds in grade.get_tests().items() if m == 'app'}
        assert any('kill -9' in c for c, _ in steps[2]) and not any('kill -9' in c for c, _ in steps[1])
        assert any(c.startswith('sleep 5;') for c, _ in steps[3])

    def test_the_service_left_dead_is_started_again(self, lab, data, tmp_pub_dir):
        # step 4, registered on every pass (run() checks it), and only for a service a signal killed
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        restore = [c for (m, s), cmds in grade.get_tests().items() for c, _ in cmds if (m, s) == ('app', 4)]
        assert len(restore) == 1 and grade.max_step == 4
        assert 'Result --value inventory)" = signal' in restore[0] and 'systemctl start inventory' in restore[0]

    def test_a_path_is_accepted_for_the_program_and_the_parent(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        answers = grade.get_cheat_answers('final')
        q1 = h.json.loads(answers['a1ebb28f3e0bf1c5'])
        q1.update(program=f'/usr/local/bin/{data.listener}', parent=f'/usr/local/bin/{data.parent}')
        answers['a1ebb28f3e0bf1c5'] = h.json.dumps(q1)
        grade = h.run(lab, FILE, data, answers, lambda m, c: None)
        assert h.by_part(grade)['part1'] == PARTS['part1']

    def test_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        ns = h.net_scheme(lab, FILE, data, instructor_mode=True)
        assert h.text_problems(grade, ns) == []
        assert h.questions_without_solution(grade) == []
        sections = [s.tag for s in h.resolve_informations(ns.informations)[1].sections('en')]
        assert sections == ['processes', 'signals', 'priority', 'systemd', 'unit', 'dropin', 'debug', 'further',
                            'ref']

    def test_course_examples(self, lab, data, tmp_pub_dir):
        # every comment of a unit file on a line of its own (a trailing one becomes part of the value), and
        # examples that are not the answers of parts 4 and 5
        ns = h.net_scheme(lab, FILE, data)
        course = h.text(h.resolve_informations(ns.informations)[0])
        for block in re.findall(r'```\n(\[(?:Unit|Service)\].*?)```', course, flags=re.S):
            assert not [line for line in block.splitlines() if '#' in line and not line.startswith('#')]
        for answer in ('inventory', 'report-gen', 'StateDirectory=report', 'PORT=', f'renice -n {data.nice_value}'):
            assert answer not in course

    def test_course_priorities_raise_the_value(self, lab, data, tmp_pub_dir):
        # lowering a nice value needs CAP_SYS_NICE, which root lacks in some containers: the example raises it
        ns = h.net_scheme(lab, FILE, data)
        for lang in ('en', 'fr'):
            course = h.text(h.resolve_informations(ns.informations)[0], lang)
            assert 'nice -n 5 ./long-job' in course and 'renice -n 15 -p 1234' in course
            assert 'CAP_SYS_NICE' in course and 'Permission denied' in course
            assert 'renice -n 5 ' not in course and not re.search(r'(?<![a-z])nice -n 15', course)
            # a drop-in written without an editor
            assert "| systemctl edit\n--stdin myapp" in course and '--drop-in=' in course

    def test_reniced_reads_the_drawn_value(self, lab, data, tmp_pub_dir):
        def ps(value):
            line = f'  300     1 root   {value} S    {lab.RENICE}  /bin/bash /usr/local/bin/{lab.RENICE}\n'
            return lambda m, c: (line, 0) if m == 'proc' and c.startswith('ps -eo') else None
        other = 10 if data.nice_value != 10 else 11
        for value, points in ((data.nice_value, 2), (other, 0), (19, 0)):
            grade = h.run(lab, FILE, data, {}, ps(value))
            assert next(e.grade for e in grade.get_grade_list() if str(e.title) == 'reniced') == points
            reniced = next(e for e in grade.get_grade_list() if str(e.title) == 'reniced')
            assert h.text(reniced.description) == f'the batch job runs with nice {data.nice_value}'

    def test_question_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        ns = h.net_scheme(lab, FILE, data)
        numbering = h.resolve_informations(ns.informations)[1]
        shown = {str(q.question_hash): {lang: h.text(h.resolve_text(h.TranslatedText.from_value(q.description, lang),
                                                                    numbering), lang) for lang in ('en', 'fr')}
                 for q in grade.get_questions_ordered()}
        signals = shown['4da1366e9ac925ff']
        assert f'give it the nice value **{data.nice_value}**' in signals['en'] and 'raise it\n   straight' in signals['en']
        assert f'donnez-lui la valeur nice **{data.nice_value}**' in signals['fr']
        # the drop-in section before the troubleshooting one, in the order of the course
        assert shown['39ff8dd9e2a1a961']['en'].lstrip().startswith('Sections 6 and 7.')
        assert shown['39ff8dd9e2a1a961']['fr'].lstrip().startswith('Sections 6 et 7.')

    def test_no_solution_for_students(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        for q in grade.get_questions_ordered():
            shown = h.text(q.description)
            assert '**Solution.**' not in shown and data.env_token not in shown and data.inventory_build not in shown

    def test_hashes(self):
        hashes = h.pinned_hashes(FILE)
        assert len(hashes) == 7 and len(set(hashes)) == 7 and all(len(x) == 16 for x in hashes)

    def test_identifiers_without_accents(self):
        assert [s for s in h.tr_free_strings(FILE) if any(ord(c) > 127 and c.isalpha() for c in s)] == []

    def test_strip_instructor(self, lab, data, tmp_pub_dir, tmp_path):
        from strip_instructor import strip_source
        result = strip_source((h.LAB_DIR / FILE).read_bytes())
        assert result.warnings == [] and b'instructor(' not in result.data
        assert result.calls and result.translations == result.calls  # the French solutions go too
        stripped = tmp_path / 'linux_processes_stripped.py'
        stripped.write_bytes(result.data)
        spec = h.importlib.util.spec_from_file_location('linux_processes_stripped', stripped)
        module = h.importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        assert h.totals(h.run(module, FILE, data, {}, lambda m, c: None, instructor_mode=True)) == (0, TOTAL, 0)


class TestRealEvaluations:
    """What running projects really answered (x03, 2026-12-12)."""

    def test_untouched(self, lab, tmp_pub_dir):
        assert h.totals(h.replay(lab, FILE, 'initial')[0]) == (0, TOTAL, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade, _ = h.replay(lab, FILE, 'final')
        assert h.missing(grade) == [] and h.by_part(grade) == PARTS

    @pytest.mark.parametrize('part', ['part1', 'part2', 'part3', 'part4', 'part5'])
    def test_each_part_alone(self, lab, tmp_pub_dir, part):
        grade, _ = h.replay(lab, FILE, f'solve_{part}')
        assert h.by_part(grade) == dict(ZERO, **{part: PARTS[part]})

    def test_bonus_alone(self, lab, tmp_pub_dir):
        # the hardened unit and the drop-in solve parts 4 (but its form) and 5 too
        grade, _ = h.replay(lab, FILE, 'solve_bonus')
        assert h.by_part(grade) == dict(ZERO, part4=9, part5=5, bonus=4)

    @pytest.mark.parametrize('machine, needle, change, lost', [
        ('proc', 'ps -eo', lambda r: (r[0] + '    999       1 root   0 S    {rogue}  /bin/bash x\n', r[1]),
         {'rogue_killed'}),
        ('proc', 'cat /run/confd.status', lambda r: (r[0].replace('pid=', 'pid=9'), r[1]), {'reloaded'}),
        ('web', "grep -i '^server:'", lambda r: ('Server: Apache/2.4.66 (Debian)\n', 0), {'nginx'}),
        ('web', 'systemctl show', lambda r: (r[0].replace('UnitFileState=masked', 'UnitFileState=disabled'), r[1]),
         {'telemetry_masked'}),
        ('app', 'sleep 5;', lambda r: (r[0].replace('ActiveState=active', 'ActiveState=failed'), r[1]),
         {'unit_restart'}),
        ('app', 'curl -s -m 5 http', lambda r: (r[0].replace('inventory OK build', 'nothing'), r[1]),
         {'unit_port', 'hardened'}),
        ('legacy', 'date +%s', lambda r: (r[0].replace('===SRE-CMD age\n', '===SRE-CMD age\n9'), r[1]),
         {'heartbeat', 'dropin'}),
        # the wrong program of the vendor unit made to run the right one through a link: refused
        ('legacy', 'date +%s', lambda r: (r[0].replace('/usr/local/bin/report-gen ', '/usr/local/bin/report-generator '),
                                          r[1]), {'right_program'}),
        # what the restart of step 4 answers is not graded
        ('app', 'Result --value inventory', lambda r: ('', 1), set()),
    ])
    def test_each_element_on_its_output(self, lab, tmp_pub_dir, machine, needle, change, lost):
        raw = h.archive('linux-processes', 'final')
        data = h.archive_data(lab, raw)

        def changed(result):
            out = change(result)
            return (out[0].replace('{rogue}', data.rogue), out[1])
        grade, _ = h.replay(lab, FILE, 'final', mutate=h.mutate_when(h.on(machine, needle), changed))
        assert set(h.missing(grade)) == lost

    def test_vendor_unit_changed(self, lab, tmp_pub_dir):
        grade, _ = h.replay(lab, FILE, 'final', mutate=h.mutate_when(
            h.on('legacy', 'date +%s'), lambda r: (re.sub(r'[0-9a-f]{64}  /usr/lib', '0' * 64 + '  /usr/lib', r[0]),
                                                   r[1])))
        assert h.missing(grade) == ['dropin']


class TestReplay:
    """The captures of live_review.py --mock-dir (tests/mock_data/linux-processes/<kind>.json), recorded again on
    x06 on 2026-12-19 (Podman, sysreseval/init13:1.38) with the lab as the second review left it: the nice value
    of part 2 drawn (14 in the final capture), the page of web answered with 200."""

    def test_final_reniced_with_the_drawn_value(self, lab, tmp_pub_dir):
        grade, data, _ = h.replay_capture(lab, FILE, 'final')
        assert data.nice_value != 10 and h.missing(grade) == []
        line = f' {data.nice_value} SNs  {lab.RENICE} '
        ten = h.mutate_when(h.on('proc', 'ps -eo'), lambda r: (r[0].replace(line, line.replace(
            f' {data.nice_value} ', ' 10 ', 1)), r[1]))
        assert h.missing(h.replay_capture(lab, FILE, 'final', mutate=ten)[0]) == ['reniced']

    def test_untouched(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'untouched')
        assert h.totals(grade) == (0, TOTAL, 0) and tuple(captured['total']) == (0, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'final')
        assert h.missing(grade) == [] and h.totals(grade) == (TOTAL, TOTAL, BONUS)
        assert tuple(captured['total']) == (TOTAL, BONUS)

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        grade, _, _ = h.replay_capture(lab, FILE, 'final', answers=False)
        assert h.missing(grade) == sorted(t for t in (str(e.title) for e in grade.get_grade_list())
                                          if t.startswith('answer_'))
