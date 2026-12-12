"""Offline tests of the Linux accounts lab (lab/sre/_DRAFT_misc/linux-users.py): the data, the accounts
and files created at start, the state operations, the grading contract, the texts, and the replay of real
evaluations.

The archives of tests/mock_data/linux-users/lab/ were recorded on s12 (2026-11-29, base13 1.38 test
images): an untouched project, each part alone (``solve_part1`` to ``solve_part6``, ``solve_bonus``),
and the reference solution.  An alternative solution (adduser, passwd -l, gpasswd, symbolic chmod,
umask in .bashrc, setfacl ...:rx) was checked live the same day: every machine-graded element.
The live captures untouched.json / final.json of the same directory were recorded on x02 on 2026-12-12,
after the review of that day (TestReplay).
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
FORMS = {'answer_orphan': 1, 'answer_scheme': 1, 'answer_octal': 1, 'answer_xdir': 1, 'answer_suid': 1}


@pytest.fixture(scope='module')
def lab():
    return h.load_lab(FILE)


@pytest.fixture(scope='module')
def data(lab):
    random.seed(20261130)
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


class TestData:
    def test_many_draws(self, lab):
        for _ in range(50):
            d = lab.Data.generate()
            people = d.p1_users + [d.pw_user] + d.webops_members + [d.owner, d.member, d.outsider]
            assert len(set(people)) == len(people) == 8
            fixed = {lab.NEWHIRE, lab.CONTRACTOR, lab.LEAVER, lab.OLDUSER, lab.OPSLEAD, lab.ARCHIVER,
                     lab.DOCWRITER, lab.AUDITOR, 'student', 'etudiant', 'admin'}
            assert not fixed & set(people)
            assert all(2000 < u < 3000 for u in d.p1_uids) and all(3000 < g < 4000 for g in d.p1_gids)
            assert d.p1_groups[0] != d.p1_groups[1] and d.pw_password != d.leaver_password
            assert d.expire_date > lab.date.today().isoformat()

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

    def test_choices_for_the_instructor_only(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        scopes = {str(e.title): e.scope for e in grade.get_grade_list()}
        assert scopes['answer_scheme'] == scopes['answer_xdir'] == h.params.EXO_EVAL_SCOPE
        assert scopes['answer_orphan'] == h.params.BOTH_EVAL_SCOPE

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
        assert h.totals(h.replay(lab, FILE, 'initial')[0]) == (0, TOTAL, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade, _ = h.replay(lab, FILE, 'final')
        assert h.missing(grade) == [] and h.by_part(grade) == PARTS

    @pytest.mark.parametrize('part', ['part1', 'part2', 'part3', 'part4', 'part5', 'part6'])
    def test_each_part_alone(self, lab, tmp_pub_dir, part):
        grade, _ = h.replay(lab, FILE, f'solve_{part}')
        assert h.by_part(grade) == dict(ZERO, **{part: PARTS[part]})

    def test_bonus_alone(self, lab, tmp_pub_dir):
        # the bonus applies the ACL of part 6 first (its default ACL builds on it); its sudoers file is not
        # one of part 3 (sudoers_files is gated on part 3's own rules since the review of 2026-12-12)
        grade, _ = h.replay(lab, FILE, 'solve_bonus')
        assert h.by_part(grade) == dict(ZERO, part6=6, bonus=4)

    def test_typed_answers_count(self, lab, tmp_pub_dir):
        grade, _ = h.replay(lab, FILE, 'final', answers=False)
        assert set(h.missing(grade)) == set(FORMS)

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
        grade, _ = h.replay(lab, FILE, 'final', mutate=h.mutate_when(h.on(machine, needle), change))
        assert set(h.missing(grade)) == lost

    def test_full_admin_through_the_group_sudo(self, lab, tmp_pub_dir):
        # a direct rule "opslead ALL=(ALL:ALL) ALL": sudo -l is the same, id -nG lists the private group only
        grade, _ = h.replay(lab, FILE, 'final', mutate=h.mutate_when(
            h.on('gateway', 'sudo -l -U'), lambda r: (r[0].replace('opslead sudo\n', 'opslead\n'), r[1])))
        assert h.missing(grade) == ['full_admin']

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
        grade, _ = h.replay(lab, FILE, 'final', mutate=h.mutate_when(h.on('gateway', 'sudo -l -U'),
                                                                     self._bad_mode('docwriter')))
        assert h.missing(grade) == []

    def test_a_part3_file_in_0640(self, lab, tmp_pub_dir):
        grade, _ = h.replay(lab, FILE, 'final', mutate=h.mutate_when(h.on('gateway', 'sudo -l -U'),
                                                                     self._bad_mode('webops')))
        assert h.missing(grade) == ['sudoers_files']

    def test_auditor_in_finance_instead_of_an_acl(self, lab, tmp_pub_dir):
        # the auditor reads through the group finance (forbidden): no ACL entry of the auditor
        grade, _ = h.replay(lab, FILE, 'final', mutate=h.mutate_when(
            h.on('fileserver', 'stat -c'), lambda r: (re.sub(r'(?m)^user:auditor:.*\n', '', r[0]), r[1])))
        assert h.missing(grade) == ['acl_entries', 'auditor_reads', 'owner_kept']

    @pytest.mark.parametrize('typed, lost', [('750', []), ('0750', []), (' 0750 ', []), ('755', ['answer_octal'])])
    def test_octal_answer(self, lab, tmp_pub_dir, typed, lost):
        raw = h.archive('linux-users', 'final')
        grade, data = h.replay(lab, FILE, 'final')
        key = next(k for k, v in raw['answers'].items() if isinstance(v, str) and '"octal"' in v)
        answers = dict(raw['answers'], **{key: json.dumps(dict(json.loads(raw['answers'][key]), octal=typed))})
        recorded = {(m, c): tuple(r) for (m, _s), cmds in raw['tests'].items() for (c, _t), r in cmds.items()}
        grade = h.run(lab, FILE, data, answers, lambda m, c: recorded[(m, c)])
        assert h.missing(grade) == lost

    def test_access_of_the_outsider(self, lab, tmp_pub_dir):
        grade, data = h.replay(lab, FILE, 'final')
        report = f'{lab.REPORTS}/{data.report_names[0]}'
        line = f'{data.outsider} r {report} no'
        grade, _ = h.replay(lab, FILE, 'final', mutate=h.mutate_when(
            h.on('fileserver', 'test -r'), lambda r: (r[0].replace(line, line[:-2] + 'yes'), r[1])))
        assert h.missing(grade) == ['reports_access']

    def test_scheme_answer(self, lab, tmp_pub_dir):
        raw = h.archive('linux-users', 'final')
        grade, data = h.replay(lab, FILE, 'final')
        key = next(k for k, v in raw['answers'].items() if isinstance(v, str) and '"scheme"' in v)
        answers = dict(raw['answers'], **{key: json.dumps({'orphan': data.orphan_file, 'scheme': 'sha512'})})
        recorded = {(m, c): tuple(r) for (m, _s), cmds in raw['tests'].items() for (c, _t), r in cmds.items()}
        grade = h.run(lab, FILE, data, answers, lambda m, c: recorded[(m, c)])
        assert h.missing(grade) == ['answer_scheme']


class TestReplay:
    """The live captures of x02 (2026-12-12, sysreseval/base13:1.38, Kathara on Docker), recorded by the
    review's live_review.py --mock-dir after its changes: tests/mock_data/linux-users/untouched.json and
    final.json (the project's data, the outputs the grader read, the answers by question hash, the total)."""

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
