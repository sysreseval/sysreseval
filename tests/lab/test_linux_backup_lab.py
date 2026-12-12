"""Offline tests of the archives and backups lab (lab/sre/_DRAFT_misc/linux-backup.py): the data and the trees
drawn from it, the state operations, the grading contract, the texts, and the replay of real evaluations.

The archives of tests/mock_data/linux-backup/lab/ were recorded on s12 (2026-11-29, base13 1.38 test
image): an untouched project, each part alone (``solve_part1`` to ``solve_part5``, ``solve_bonus``) and
the reference solution.  The form answers were checked on the live machine, and an alternative solution
(``cd`` + ``tar`` without ``-C``, ``gzip -c``, ``--exclude=cache``, ``rsync -az -e ssh``, a relative
``--link-dest``) got every machine-graded element.  The machine of part 2 is ``recover``: a machine named
``restore`` would hide the lifecycle state ``restore()`` of the NetScheme.

The review of 2026-12-12 added the live captures of tests/mock_data/linux-backup/{untouched,final}.json (x06,
base13 1.38: TestReplay) and the tests of its grading changes: the nightly line checks the month and the day of
the week, a key restricted to a forced command is proved by the probe, the xz archive holds /etc/app only, the
archive of the invoice may be typed without .tar.gz.
"""
import random

import pytest

import linux_admin_helpers as h

FILE = 'linux-backup.py'
PARTS = {'part1': 8, 'part2': 9, 'part3': 5, 'part4': 7, 'part5': 5, 'bonus': 4}
TOTAL, BONUS = 34, 4
ZERO = {k: 0 for k in PARTS}


@pytest.fixture(scope='module')
def lab():
    return h.load_lab(FILE)


@pytest.fixture(scope='module')
def data(lab):
    random.seed(20261204)
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


class TestData:
    def test_machine_names(self, lab):
        from SRE.lib_sre import NetScheme0
        assert not [m for m in lab.MACHINES if hasattr(NetScheme0, m)]

    def test_draws(self, lab):
        for _ in range(50):
            d = lab.Data.generate()
            archives = lab.daily_archives(d)
            assert sum(d.invoice in v for v in archives.values()) == 1 and d.invoice in archives[d.invoice_archive]
            assert d.corrupted in lab.checked_files(d)
            assert d.outdated in lab.sync_wanted(d) and d.obsolete not in lab.sync_source(d)
            assert d.changed_doc != d.new_doc

    def test_json_round_trip(self, lab, data):
        assert type(data).from_json(data.to_json()).to_json() == data.to_json()

    def test_deterministic(self, lab, data):
        assert lab.big_log(data) == lab.big_log(data)  # a fixed window, not "the last 24 hours"
        assert lab.recover_entries(data) == lab.recover_entries(data)

    def test_trees(self, lab, data):
        sums = next(e for e in lab.recover_entries(data) if e['path'].endswith('SHA256SUMS'))['content']
        damaged = [e['path'] for e in lab.recover_entries(data) if e['path'].startswith(lab.CHECKED + '/')
                   and e['path'].endswith('.csv') and lab._sha(e['content']) not in sums]
        assert damaged == [f'{lab.CHECKED}/{data.corrupted}']
        snap = [e for e in lab.snap_entries(data)]
        old = {e['path'].split('/monday/')[1]: e for e in snap if '/monday/' in e['path']}
        src = {e['path'].split(lab.DOCS + '/')[1]: e for e in snap if e['path'].startswith(lab.DOCS + '/')}
        assert data.new_doc not in old and data.new_doc in src
        for path, entry in old.items():
            if path != data.changed_doc:  # rsync links only identical files: same content and date
                assert entry['content'] == src[path]['content'] and entry['mtime'] == src[path]['mtime']


class TestStates:
    @pytest.mark.parametrize('state', ['initial', 'final', 'solve_part1', 'solve_part2', 'solve_part3', 'solve_part4',
                                       'solve_part5', 'solve_bonus'])
    def test_one_line_commands(self, lab, data, state, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), state)
        assert ops and all('\n' not in c for c in h.commands(ops))

    def test_initial(self, lab, data, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), 'initial')
        build = h.commands(ops, 2, 'recover')
        assert any(c.startswith(f'tar -czpf {lab.SITE_ARCHIVE} ') and c.endswith('rm -rf /var/tmp/sre-site')
                   for c in build)
        assert any(f"echo '{lab.STORE}:{data.store_password}' | chpasswd" in c for c in h.commands(ops, 1, 'vault'))

    def test_password_not_left_on_web(self, lab, data, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), 'solve_part4')
        assert any('rm -f /tmp/.sre-askpass' in c for c in h.commands(ops, 2, 'web'))


class TestGrading:
    def test_untouched(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        assert h.totals(grade) == (0, TOTAL, 0) and h.max_by_part(grade) == PARTS

    def test_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        grade = h.run(lab, FILE, data, grade.get_cheat_answers('final'), lambda m, c: None)
        assert {k: v for k, v in h.by_part(grade).items() if v} == {'part2': 4}

    def test_vault_checked_after_the_backup(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        tests = grade.get_tests()
        assert ('vault', 2) in tests and ('vault', 1) not in tests
        assert any(lab.BACKUP_SCRIPT in c for c, _ in tests[('web', 1)])

    def test_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        ns = h.net_scheme(lab, FILE, data, instructor_mode=True)
        assert h.text_problems(grade, ns) == []
        assert h.questions_without_solution(grade) == []
        sections = [s.tag for s in h.resolve_informations(ns.informations)[1].sections('en')]
        assert sections == ['backup', 'tar', 'compression', 'checksums', 'rsync', 'remote', 'snapshots', 'further',
                            'ref']

    def test_no_solution_for_students(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        for q in grade.get_questions_ordered():
            shown = h.text(q.description)
            assert '**Solution.**' not in shown and data.invoice_archive not in shown and data.corrupted not in shown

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
        stripped = tmp_path / 'linux_backup_stripped.py'
        stripped.write_bytes(result.data)
        spec = h.importlib.util.spec_from_file_location('linux_backup_stripped', stripped)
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

    @pytest.mark.parametrize('part', ['part1', 'part2', 'part3', 'part4', 'part5'])
    def test_each_part_alone(self, lab, tmp_pub_dir, part):
        grade, _ = h.replay(lab, FILE, f'solve_{part}')
        assert h.by_part(grade) == dict(ZERO, **{part: PARTS[part]})

    def test_bonus_alone(self, lab, tmp_pub_dir):
        grade, _ = h.replay(lab, FILE, 'solve_bonus')
        assert h.by_part(grade) == dict(ZERO, bonus=4)

    @pytest.mark.parametrize('machine, needle, change, lost', [
        ('archive', 'gzip -t', lambda r: (r[0].replace(' www/config.php', ' srv/www/config.php'), r[1]),
         {'www_archive', 'www_metadata'}),
        ('archive', 'gzip -t', lambda r: (r[0].replace('-rw-r----- www-data/www-data', '-rw-r--r-- root/root'), r[1]),
         {'www_metadata'}),
        ('archive', 'gzip -t', lambda r: (r[0].replace('===SRE-CMD-RC app_test 0', '===SRE-CMD-RC app_test 1'), r[1]),
         {'xz_archive'}),
        ('web', 'date +%s%N', lambda r: ('date: cannot write\nrc=255\n', 0), {'script_sends', 'site_copied'}),
        ('archive', 'gzip -t', lambda r: (r[0].replace('===SRE-CMD-RC app 0',
                                                         '-rw-r----- root/root 939 2026-10-30 21:35 etc/passwd\n'
                                                         '===SRE-CMD-RC app 0'), r[1]),
         {'xz_archive'}),  # an archive of all /etc holds etc/app too: refused
        ('web', 'BatchMode=yes', lambda r: (r[0].replace('0 3 * * *', '0 3 * * 1'), r[1]), {'nightly'}),  # weekly
        ('web', 'BatchMode=yes', lambda r: (r[0].replace('0 3 * * *', '0 3 * 6 *'), r[1]), {'nightly'}),  # June only
        ('web', 'BatchMode=yes', lambda r: (r[0].replace('0 3 * * *', '0 3 * * 0-7'), r[1]), set()),
    ])
    def test_each_element_on_its_output(self, lab, tmp_pub_dir, machine, needle, change, lost):
        grade, _ = h.replay(lab, FILE, 'final', mutate=h.mutate_when(h.on(machine, needle), change))
        assert set(h.missing(grade)) == lost

    @staticmethod
    def _login_refused(probe_arrived):
        def mutate(machine, command, result):
            if machine == 'web' and 'BatchMode=yes' in command:   # ssh store@vault true: refused
                return result[0].replace('===SRE-CMD-RC login 0', '===SRE-CMD-RC login 1'), result[1]
            if machine == 'vault' and not probe_arrived:          # nor did the probe arrive
                return result[0].replace(result[0].split('===SRE-CMD-RC probe')[0].split('\n', 1)[1], ''), result[1]
            return result
        return mutate

    def test_key_with_a_forced_command(self, lab, tmp_pub_dir):
        """A key restricted to a forced command (rrsync, command=...) refuses `ssh store@vault true`, while
        the script still sends the probe with no password: the key login is proved by the probe."""
        grade, _ = h.replay(lab, FILE, 'final', mutate=self._login_refused(probe_arrived=True))
        assert h.missing(grade) == []

    def test_login_refused_and_nothing_sent(self, lab, tmp_pub_dir):
        grade, _ = h.replay(lab, FILE, 'final', mutate=self._login_refused(probe_arrived=False))
        assert set(h.missing(grade)) == {'key_login', 'script_sends'}

    @pytest.mark.parametrize('typed, scores', [('day-7.tar.gz', True), ('day-7', True), ('/backup/daily/day-7.tar.gz', True),
                                               ('day-7.tar', False), ('day-6', False)])
    def test_invoice_archive_typed(self, lab, tmp_pub_dir, typed, scores):
        raw = h.archive('linux-backup', 'final')
        data = h.archive_data(lab, raw)
        assert data.invoice_archive == 'day-7.tar.gz'
        recorded = {(m, c): tuple(r) for (m, _s), cmds in raw['tests'].items() for (c, _t), r in cmds.items()}
        answers = dict(raw['answers'])
        answers['5aceb40917a9dc04'] = h.json.dumps({'invoice': typed, 'corrupted': data.corrupted,
                                                   'date': data.member_day})
        grade = h.run(lab, FILE, data, answers, lambda m, c: recorded[(m, c)])
        assert ('answer_invoice' in h.missing(grade)) is not scores

    def test_snapshot_copied_instead_of_linked(self, lab, tmp_pub_dir):
        def new_inodes(result):
            out = []
            for line in result[0].splitlines():
                parts = line.split('\t')
                if len(parts) == 10:
                    parts[6] = str(int(parts[6]) + 1000000)
                out.append('\t'.join(parts))
            return ('\n'.join(out) + '\n', result[1])
        raw = h.archive('linux-backup', 'final')
        data = h.archive_data(lab, raw)
        recorded = {(m, c): tuple(r) for (m, _s), cmds in raw['tests'].items() for (c, _t), r in cmds.items()}

        def respond(machine, command):
            result = recorded[(machine, command)]
            if machine == 'snap':
                new, _, old = result[0].partition('===SRE-CMD old')
                return (new_inodes((new, 0))[0] + '===SRE-CMD old' + old, result[1])
            return result
        grade = h.run(lab, FILE, data, raw['answers'], respond)
        assert h.missing(grade) == ['snapshot_linked']


class TestReplay:
    """The live captures of live_review.py (x06, 2026-12-12, sysreseval/base13:1.38, Kathara on Docker), made with
    the lab as reviewed: tests/mock_data/linux-backup/{untouched,final}.json."""

    def test_untouched(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'untouched')
        assert h.totals(grade) == (0, TOTAL, 0) and tuple(captured['total']) == (0, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'final')
        assert h.missing(grade) == [] and h.by_part(grade) == PARTS
        assert h.totals(grade) == (TOTAL, TOTAL, BONUS) and tuple(captured['total']) == (TOTAL, BONUS)

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        grade, _, _ = h.replay_capture(lab, FILE, 'final', answers=False)
        assert set(h.missing(grade)) == {'answer_invoice', 'answer_corrupted', 'answer_date'}
