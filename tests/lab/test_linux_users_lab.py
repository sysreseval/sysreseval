"""Offline tests of the Linux accounts lab (lab/sre/_DRAFT_misc/linux-users.py): the data, the accounts
and files created at start, the state operations, the grading contract, the texts, and the replay of real
evaluations.

The archives of tests/mock_data/linux-users/lab/ were recorded on s12 (2026-11-29, base13 1.38 test
images): an untouched project, each part alone (``solve_part1`` to ``solve_part6``, ``solve_bonus``),
and the reference solution.  An alternative solution (adduser, passwd -l, gpasswd, symbolic chmod,
umask in .bashrc, setfacl ...:rx) was checked live the same day: every machine-graded element.
Those archives are older than the configurations of 2026-12-19 (a password hashed with SHA-512, a directory
the others enter but cannot list: NEW) and than the test of that directory, which replay_old() leaves at its
placeholder, as sre re-eval does. The live captures untouched.json / final.json of the same directory were
recorded on x05 on 2026-12-19, after the second review (TestReplay).
"""
import json
import random
import re

import pytest

import linux_admin_helpers as h

FILE = 'linux-users.py'
PARTS = {'part1': 11, 'part2': 11, 'part3': 9, 'part4': 12, 'part5': 10, 'part6': 6, 'bonus': 4}
TOTAL, BONUS = 59, 4
ZERO = {k: 0 for k in PARTS}
FORMS = {'answer_orphan': 1, 'answer_octal': 1, 'answer_suid': 1}
# the configurations that replaced the two dropdowns (answer_scheme, answer_xdir) on 2026-12-19: the
# archives of s12 never did them
NEW = {'sha512_hash', 'handouts_traverse'}


@pytest.fixture(scope='module')
def lab():
    return h.load_lab(FILE)


def replay_old(lab, tag, answers=True, mutate=None):
    """h.replay() of an archive of s12, recorded before the access test of /srv/handouts: that one command is
    left at its placeholder (what sre re-eval does), every other one must be in the archive."""
    raw = h.archive(FILE[:-3], tag)
    data = h.archive_data(lab, raw)
    recorded = {(m, cmd): tuple(result) for (m, _s), cmds in raw['tests'].items()
                for (cmd, _t), result in cmds.items()}

    def respond(machine, command):
        result = recorded.get((machine, command))
        if result is None:
            assert machine == 'fileserver' and f' {lab.HANDOUTS} ' in command, command
            return None
        return mutate(machine, command, result) if mutate else result

    return h.run(lab, FILE, data, (raw.get('answers') or {}) if answers else {}, respond), data


def with_values(data, **values):
    """A copy of *data* with some fields changed (through JSON: the dataclass has slots)."""
    stored = json.loads(data.to_json())
    stored['data'].update(values)
    return type(data).from_json(json.dumps(stored))


def course(lab, data, lang):
    ns = h.net_scheme(lab, FILE, data)
    return h.text(h.resolve_informations(ns.informations)[0], lang)


def question(lab, data, title, instructor_mode=True):
    """The question whose title ends with *title* (the titles start with their section number)."""
    grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=instructor_mode)
    return next(q for q in grade.get_questions_ordered() if h.text(q.title).endswith(title))


@pytest.fixture(scope='module')
def data(lab):
    random.seed(20261130)
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


class TestData:
    def test_many_draws(self, lab):
        drawn = [lab.Data.generate() for _ in range(50)]
        for d in drawn:
            people = d.p1_users + [d.pw_user] + d.webops_members + [d.owner, d.member, d.outsider]
            assert len(set(people)) == len(people) == 8
            fixed = {lab.NEWHIRE, lab.CONTRACTOR, lab.LEAVER, lab.OLDUSER, lab.OPSLEAD, lab.ARCHIVER,
                     lab.DOCWRITER, lab.AUDITOR, 'student', 'etudiant', 'admin'}
            assert not fixed & set(people)
            assert all(2000 < u < 3000 for u in d.p1_uids) and all(3000 < g < 4000 for g in d.p1_gids)
            assert d.p1_groups[0] != d.p1_groups[1]
            assert d.expire_date > lab.date.today().isoformat()
            assert d.webops_service in lab.WEBOPS_SERVICES and d.archiver_program in lab.ARCHIVER_PROGRAMS
            assert d.umask in lab.UMASKS
        # the passwords of two accounts are two draws, which give the same text in one project in 360 000
        assert sum(d.pw_password != d.leaver_password for d in drawn) >= 49

    def test_the_draws(self, lab, tmp_pub_dir):
        seen = {'service': set(), 'program': set(), 'umask': set()}
        for _ in range(300):
            d = lab.Data.generate()
            seen['service'].add(d.webops_service)
            seen['program'].add(d.archiver_program)
            seen['umask'].add(d.umask)
        assert seen == {'service': set(lab.WEBOPS_SERVICES), 'program': set(lab.ARCHIVER_PROGRAMS),
                        'umask': set(lab.UMASKS)}
        # never a value of the course (its examples: apache2, tar, 022, 077)
        assert 'apache2' not in lab.WEBOPS_SERVICES and '/usr/bin/tar' not in lab.ARCHIVER_PROGRAMS
        assert not {'022', '077', '002'} & set(lab.UMASKS)

    def test_the_course_holds_no_drawn_value(self, lab, data, tmp_pub_dir):
        for lang in ('en', 'fr'):
            text = course(lab, data, lang)
            assert text == course(lab, with_values(data, webops_service='cron', archiver_program='/usr/bin/zstd',
                                                   umask='037'), lang)
            assert not any(f'restart {s}' in text for s in lab.WEBOPS_SERVICES)
            assert not any(p in text for p in lab.ARCHIVER_PROGRAMS)
            assert not any(f'umask {u}' in text or f'`{u}`' in text for u in lab.UMASKS)

    def test_a_project_of_before_keeps_its_values(self, lab, data):
        stored = json.loads(data.to_json())
        for name in ('webops_service', 'archiver_program', 'umask'):
            del stored['data'][name]
        old = type(data).from_json(json.dumps(stored))
        assert (old.webops_service, old.archiver_program, old.umask) == ('nginx', '/usr/bin/rsync', '027')
        assert lab.webops_command(old) == '/usr/bin/systemctl restart nginx'

    @pytest.mark.parametrize('umask, modes', [('027', ('rw-r-----', 'rwxr-x---')), ('007', ('rw-rw----', 'rwxrwx---')),
                                              ('037', ('rw-r-----', 'rwxr-----'))])
    def test_the_modes_of_the_umask(self, lab, data, umask, modes):
        # measured on x05 (2026-12-19): su - u, then touch f and mkdir d, with umask N in ~/.profile
        assert lab.umask_modes(with_values(data, umask=umask)) == modes

    def test_json_round_trip(self, lab, data):
        assert type(data).from_json(data.to_json()).to_json() == data.to_json()

    def test_files(self, lab, data):
        accounts = lab.accounts_entries(data)
        assert [e['path'] for e in accounts if e.get('owner', '').startswith('#')] == [data.orphan_file]
        fs = {e['path']: e for e in lab.fileserver_entries(data)}
        for path in lab.ledger_dirs():
            assert fs[path]['mode'] == 0o750 and (fs[path]['owner'], fs[path]['group']) == (data.owner, lab.FINANCE)
        for path in lab.ledger_files(data):
            assert fs[path]['mode'] == 0o640
        assert fs[lab.REPORTS]['mode'] == 0o755 and fs[lab.KEY]['mode'] == 0o644
        # the web tree starts with modes to fix
        assert any(e['mode'] not in (0o755, 0o644) for p, e in fs.items() if p.startswith(lab.PUBLIC))
        # everybody lists the directory of part 4 at start
        assert fs[lab.HANDOUTS]['mode'] == 0o755 and fs[lab.HANDOUT]['mode'] == 0o644


class TestStates:
    @pytest.mark.parametrize('state', ['initial', 'final', 'solve_part1', 'solve_part2', 'solve_part3', 'solve_part4',
                                       'solve_part5', 'solve_part6', 'solve_bonus'])
    def test_one_line_commands(self, lab, data, state, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), state)
        assert ops and all('\n' not in c for c in h.commands(ops))

    def test_initial(self, lab, data, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), 'initial')
        accounts = h.commands(ops, 1, 'accounts')
        assert any(c == f'useradd -m -s /bin/bash {data.pw_user}' for c in accounts)  # no password yet
        assert any(f"echo '{lab.LEAVER}:{data.leaver_password}' | chpasswd" in c for c in accounts)
        assert not any(u in ' '.join(accounts) for u in data.p1_users)  # part 1 creates them
        assert '/usr/local/sbin/sre_login_probe.py' in h.files(ops, 1, 'accounts')
        assert any(f'chmod 4755 {data.suid_binary}' in c for c in h.commands(ops, 2, 'fileserver'))
        # the trees are built once their owners exist
        assert any('sre_tree_builder.py' in c for c in h.commands(ops, 2, 'fileserver'))

    def test_the_states_follow_the_draws(self, lab, data, tmp_pub_dir):
        d = with_values(data, webops_service='cron', archiver_program='/usr/bin/zstd', umask='037')
        ns = h.net_scheme(lab, FILE, d)
        rules = h.files(h.state_ops(ns, 'solve_part3'), 1, 'gateway')
        assert rules[f'/etc/sudoers.d/{lab.WEBOPS}'] == '%webops ALL=(root) /usr/bin/systemctl restart cron\n'
        assert rules[f'/etc/sudoers.d/{lab.ARCHIVER}'] == 'archiver ALL=(root) NOPASSWD: /usr/bin/zstd\n'
        assert any(c.startswith("echo 'umask 037' >> ") for c in h.commands(h.state_ops(ns, 'solve_part5')))
        assert f"echo '{lab.CONTRACTOR}:{lab.contractor_password(d)}' | chpasswd -c SHA512" in h.commands(
            h.state_ops(ns, 'solve_part2'))
        assert f'chmod o=x {lab.HANDOUTS}' in h.commands(h.state_ops(ns, 'solve_part4'))

    def test_sudoers_files_of_the_solution(self, lab, data, tmp_pub_dir):
        ns = h.net_scheme(lab, FILE, data)
        ops = h.state_ops(ns, 'final')
        rules = {p: c for p, c in h.files(ops, 1, 'gateway').items() if p.startswith('/etc/sudoers.d/')}
        assert set(rules) == {f'/etc/sudoers.d/{x}' for x in (lab.WEBOPS, lab.ARCHIVER, lab.DOCWRITER)}
        for (s, m), op_list in ops.items():
            for op in op_list:
                if type(op).__name__ == '_FileOp' and op.filename.startswith('/etc/sudoers.d/'):
                    assert op.permissions == 0o440


class TestGrading:
    def test_untouched(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        assert h.totals(grade) == (0, TOTAL, 0) and h.max_by_part(grade) == PARTS

    def test_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        cheat = grade.get_cheat_answers('final')
        grade = h.run(lab, FILE, data, cheat, lambda m, c: None)
        assert {str(e.title): e.grade for e in grade.get_grade_list() if e.grade} == FORMS
        for state in ('solve_part2', 'solve_part4', 'solve_part5'):
            assert set(grade.get_cheat_answers(state)) < set(cheat)

    def test_no_dropdown_left(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        for q in grade.get_questions_ordered():
            for lang in ('en', 'fr'):
                assert not re.search(r'@@\{\w+~?\d*:>', h.text(q.description, lang))
        assert {e.scope for e in grade.get_grade_list()} == {h.params.BOTH_EVAL_SCOPE}
        assert not {'answer_scheme', 'answer_xdir'} & {str(e.title) for e in grade.get_grade_list()}

    def test_the_texts_follow_the_draws(self, lab, data, tmp_pub_dir):
        d = with_values(data, webops_service='cron', archiver_program='/usr/bin/zstd', umask='007')
        sudo_q, special_q, bonus_q = (question(lab, d, t) for t in (
            'Giving rights with sudo', 'Special bits and umask', 'Bonus: a default ACL, sudoedit'))
        for lang in ('en', 'fr'):
            sudo = h.text(sudo_q.description, lang)
            assert '`/usr/bin/systemctl restart cron`' in sudo and '`/usr/bin/zstd`' in sudo
            assert f'`sudo -l -U {d.webops_members[0]} /usr/bin/systemctl restart cron`' in sudo
            assert 'nginx' not in sudo and 'rsync' not in sudo
            special = h.text(special_q.description, lang)
            assert '`rw-rw----`' in special and '`rwxrwx---`' in special and "umask 007" in special
            bonus = h.text(bonus_q.description, lang)
            assert f'`/etc/sudoers.d/{lab.DOCWRITER}`' in bonus.split('**Solution.**')[0]

    def test_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        ns = h.net_scheme(lab, FILE, data, instructor_mode=True)
        assert h.text_problems(grade, ns) == []
        assert h.questions_without_solution(grade) == []
        sections = [s.tag for s in h.resolve_informations(ns.informations)[1].sections('en')]
        assert sections == ['accounts', 'manage', 'passwords', 'sudo', 'perms', 'special', 'umask', 'acl', 'check',
                            'ref']

    def test_no_solution_for_students(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        for q in grade.get_questions_ordered():
            shown = h.text(q.description)
            assert '**Solution.**' not in shown and data.orphan_file not in shown and data.suid_binary not in shown

    def test_hashes(self):
        hashes = h.pinned_hashes(FILE)
        assert len(hashes) == 8 and len(set(hashes)) == 8 and all(len(x) == 16 for x in hashes)

    def test_identifiers_without_accents(self):
        assert [s for s in h.tr_free_strings(FILE) if any(ord(c) > 127 and c.isalpha() for c in s)] == []

    def test_strip_instructor(self, lab, data, tmp_pub_dir, tmp_path):
        from strip_instructor import strip_source
        result = strip_source((h.LAB_DIR / FILE).read_bytes())
        assert result.warnings == [] and b'instructor(' not in result.data
        assert result.calls and result.translations == result.calls  # the French solutions go too
        stripped = tmp_path / 'linux_users_stripped.py'
        stripped.write_bytes(result.data)
        spec = h.importlib.util.spec_from_file_location('linux_users_stripped', stripped)
        module = h.importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        assert h.totals(h.run(module, FILE, data, {}, lambda m, c: None, instructor_mode=True)) == (0, TOTAL, 0)


class TestRealEvaluations:
    """What running projects really answered (s12, 2026-11-29)."""

    def test_untouched(self, lab, tmp_pub_dir):
        assert h.totals(replay_old(lab, 'initial')[0]) == (0, TOTAL, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade, _ = replay_old(lab, 'final')
        assert set(h.missing(grade)) == NEW and h.by_part(grade) == dict(PARTS, part2=10, part4=11)

    @pytest.mark.parametrize('part', ['part1', 'part2', 'part3', 'part4', 'part5', 'part6'])
    def test_each_part_alone(self, lab, tmp_pub_dir, part):
        grade, _ = replay_old(lab, f'solve_{part}')
        # recorded before the configurations of 2026-12-19, one point each in parts 2 and 4
        assert h.by_part(grade) == dict(ZERO, **{part: PARTS[part] - (part in ('part2', 'part4'))})

    def test_bonus_alone(self, lab, tmp_pub_dir):
        # the bonus applies the ACL of part 6 first (its default ACL builds on it); its sudoers file is not
        # one of part 3 (sudoers_files is gated on part 3's own rules since the review of 2026-12-12)
        grade, _ = replay_old(lab, 'solve_bonus')
        assert h.by_part(grade) == dict(ZERO, part6=6, bonus=4)

    def test_typed_answers_count(self, lab, tmp_pub_dir):
        grade, _ = replay_old(lab, 'final', answers=False)
        assert set(h.missing(grade)) == set(FORMS) | NEW

    @pytest.mark.parametrize('machine, needle, change, lost', [
        ('accounts', '--as student su ', lambda r: (r[0].replace('"ok": true', '"ok": false'), r[1]),
         {'password_login'}),
        ('accounts', f'su {"leaver"}', lambda r: (r[0].replace('"ok": false', '"ok": true'), r[1]), {'locked'}),
        ('gateway', 'sudo -l -U', lambda r: (r[0].replace('(root) NOPASSWD: /usr/bin/rsync',
                                                          '(root) NOPASSWD: /usr/bin/rsync, /usr/bin/tar'), r[1]),
         {'nopasswd_rule'}),
        ('gateway', 'sudo -l -U', lambda r: (r[0].replace('===SRE-CMD-RC visudo 0', '===SRE-CMD-RC visudo 1'), r[1]),
         {'sudoers_files'}),
        ('fileserver', 'stat -c', lambda r: (r[0].replace('group=webdev', 'group=root'), r[1]), {'setgid_works'}),
        ('fileserver', 'stat -c', lambda r: (r[0].replace('kept=yes', 'kept=no'), r[1]), {'sticky_works'}),
        ('fileserver', 'stat -c', lambda r: (r[0].replace('0027', '0002'), r[1]), {'umask'}),
        ('fileserver', 'stat -c', lambda r: (r[0].replace('readable=yes', 'readable=no'), r[1]), {'default_acl'}),
    ])
    def test_each_element_on_its_output(self, lab, tmp_pub_dir, machine, needle, change, lost):
        grade, _ = replay_old(lab, 'final', mutate=h.mutate_when(h.on(machine, needle), change))
        assert set(h.missing(grade)) == lost | NEW

    def test_full_admin_through_the_group_sudo(self, lab, tmp_pub_dir):
        # a direct rule "opslead ALL=(ALL:ALL) ALL": sudo -l is the same, id -nG lists the private group only
        grade, _ = replay_old(lab, 'final', mutate=h.mutate_when(
            h.on('gateway', 'sudo -l -U'), lambda r: (r[0].replace('opslead sudo\n', 'opslead\n'), r[1])))
        assert set(h.missing(grade)) == {'full_admin'} | NEW

    @staticmethod
    def _bad_mode(name):
        # what visudo -f leaves (a new file in 0640, sudo 1.9.16) and what visudo -c then says
        def change(r):
            out = r[0].replace(f'440 {name}\n', f'640 {name}\n')
            out = out.replace(f'/etc/sudoers.d/{name}: parsed OK',
                              f'/etc/sudoers.d/{name}: bad permissions, should be mode 0440')
            return out.replace('===SRE-CMD-RC visudo 0', '===SRE-CMD-RC visudo 1'), r[1]
        return change

    def test_a_bonus_file_in_0640_takes_nothing_from_part3(self, lab, tmp_pub_dir):
        grade, _ = replay_old(lab, 'final', mutate=h.mutate_when(h.on('gateway', 'sudo -l -U'),
                                                                 self._bad_mode('docwriter')))
        assert set(h.missing(grade)) == NEW

    def test_a_part3_file_in_0640(self, lab, tmp_pub_dir):
        grade, _ = replay_old(lab, 'final', mutate=h.mutate_when(h.on('gateway', 'sudo -l -U'),
                                                                 self._bad_mode('webops')))
        assert set(h.missing(grade)) == {'sudoers_files'} | NEW

    def test_auditor_in_finance_instead_of_an_acl(self, lab, tmp_pub_dir):
        # the auditor reads through the group finance (forbidden): no ACL entry of the auditor
        grade, _ = replay_old(lab, 'final', mutate=h.mutate_when(
            h.on('fileserver', 'stat -c'), lambda r: (re.sub(r'(?m)^user:auditor:.*\n', '', r[0]), r[1])))
        assert set(h.missing(grade)) == {'acl_entries', 'auditor_reads', 'owner_kept'} | NEW

    @pytest.mark.parametrize('typed, lost', [('750', []), ('0750', []), (' 0750 ', []), ('755', ['answer_octal'])])
    def test_octal_answer(self, lab, tmp_pub_dir, typed, lost):
        raw = h.archive('linux-users', 'final')
        grade, data = replay_old(lab, 'final')
        key = next(k for k, v in raw['answers'].items() if isinstance(v, str) and '"octal"' in v)
        answers = dict(raw['answers'], **{key: json.dumps(dict(json.loads(raw['answers'][key]), octal=typed))})
        recorded = {(m, c): tuple(r) for (m, _s), cmds in raw['tests'].items() for (c, _t), r in cmds.items()}
        grade = h.run(lab, FILE, data, answers, lambda m, c: recorded.get((m, c)))
        assert set(h.missing(grade)) == set(lost) | NEW

    def test_access_of_the_outsider(self, lab, tmp_pub_dir):
        grade, data = replay_old(lab, 'final')
        report = f'{lab.REPORTS}/{data.report_names[0]}'
        line = f'{data.outsider} r {report} no'
        grade, _ = replay_old(lab, 'final', mutate=h.mutate_when(
            h.on('fileserver', 'test -r'), lambda r: (r[0].replace(line, line[:-2] + 'yes'), r[1])))
        assert set(h.missing(grade)) == {'reports_access'} | NEW

    def test_the_answers_of_the_dropdowns_count_no_more(self, lab, tmp_pub_dir):
        # the archive's answers still hold scheme and xdir: nothing reads them
        raw = h.archive('linux-users', 'final')
        assert any(isinstance(v, str) and '"scheme"' in v for v in raw['answers'].values())
        grade, _ = replay_old(lab, 'final')
        assert not {'answer_scheme', 'answer_xdir'} & {str(e.title) for e in grade.get_grade_list()}


class TestReplay:
    """The live captures of x05 (2026-12-19, sysreseval/base13:1.38, Podman), recorded by the second review's
    live_review.py --mock-dir after its changes: tests/mock_data/linux-users/untouched.json and final.json (the
    project's data, the outputs the grader read, the answers by question hash, the total)."""

    def test_untouched(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'untouched', answers=False)
        assert h.totals(grade) == (0, TOTAL, 0) and tuple(captured['total']) == (0, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'final')
        assert h.missing(grade) == [] and h.by_part(grade) == PARTS
        assert h.totals(grade) == (TOTAL, TOTAL, BONUS) and tuple(captured['total']) == (TOTAL, BONUS)

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        grade, _, _ = h.replay_capture(lab, FILE, 'final', answers=False)
        assert set(h.missing(grade)) == set(FORMS)
        assert h.totals(grade) == (TOTAL - sum(FORMS.values()), TOTAL, BONUS)

    def test_the_password_of_contractor_hashed_with_yescrypt(self, lab, tmp_pub_dir):
        grade, data, captured = h.replay_capture(lab, FILE, 'final', mutate=h.mutate_when(
            h.on('accounts', 'getent shadow'), lambda r: (r[0].replace(f'{lab.CONTRACTOR}:$6$', f'{lab.CONTRACTOR}:$y$'),
                                                          r[1])))
        assert h.missing(grade) == ['sha512_hash']

    @pytest.mark.parametrize('probe, answer', [('x', 'no'), ('r', 'yes')])
    def test_the_directory_of_part_4(self, lab, tmp_pub_dir, probe, answer):
        _, data, _ = h.replay_capture(lab, FILE, 'final')
        line = f'{data.outsider} {probe} {lab.HANDOUTS} '
        grade, _, _ = h.replay_capture(lab, FILE, 'final', mutate=h.mutate_when(
            h.on('fileserver', f' {lab.HANDOUTS} '),
            lambda r: (re.sub(rf'(?m)^{re.escape(line)}(yes|no)$', line + answer, r[0]), r[1])))
        assert h.missing(grade) == ['handouts_traverse']

    def test_the_drawn_umask(self, lab, tmp_pub_dir):
        _, data, _ = h.replay_capture(lab, FILE, 'final')
        grade, _, _ = h.replay_capture(lab, FILE, 'final', mutate=h.mutate_when(
            h.on('fileserver', 'stat -c'), lambda r: (r[0].replace(f'0{data.umask}', '0022'), r[1])))
        assert h.missing(grade) == ['umask']
