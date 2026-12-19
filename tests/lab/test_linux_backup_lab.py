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

The second review (2026-12-19) drew per instance the extension and the directory part 3 leaves out, the account
of ``vault`` and the names of the two snapshots of part 5 (TestDraws; the archives of s12 hold the values fixed
before, the defaults of ``Data``), and said in part 4 where the files land: a script that copies the directory
itself, or the visible files only, missed the probe (measured on x07).  The live captures of
tests/mock_data/linux-backup/{untouched,final}.json were made again then (x07, base13 1.38, the Podman engine).
"""
import datetime
import random
import re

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


class TestDraws:
    """The values drawn per instance since the second review (rule 16), and the defaults that keep the projects
    started before (their data.json has none of these fields) on the values fixed then."""

    def test_defaults_are_the_values_fixed_before(self, lab):
        d = lab.Data()
        assert (d.scratch_ext, d.cache_dir, d.store_account, d.snap_old, d.snap_new) == \
            ('tmp', 'cache', 'store', 'monday', 'tuesday')
        assert lab.backup_script(d).endswith('rsync -a --delete /var/www/site/ store@vault:/srv/backups/web/\n')

    def test_many_instances(self, lab):
        seen = {k: set() for k in ('ext', 'dir', 'account', 'days')}
        for _ in range(300):
            d = lab.Data.generate()
            assert d.scratch_ext in lab.SCRATCH_EXTS and d.cache_dir in lab.CACHE_DIRS
            assert d.scratch_ext != 'log' and d.cache_dir != 'build'          # the examples of the course
            assert d.store_account in lab.ACCOUNTS and d.store_account not in ('backup', *lab.MACHINES)
            # two days in a row, listed by the shell in the order of time (du gives the shared files to the
            # first name it meets: the old snapshot), never a date of the course or of the archive of part 2
            old, new = (datetime.date.fromisoformat(x) for x in (d.snap_old, d.snap_new))
            assert new - old == datetime.timedelta(days=1) and sorted([d.snap_new, d.snap_old])[0] == d.snap_old
            assert not {d.snap_old, d.snap_new} & {'2026-11-30', '2026-12-01', '2026-11-01'}
            source = lab.sync_source(d)
            left = [p for p in source if lab.left_out(d, p)]
            assert sorted(p.split('/')[0] for p in left if '/' in p) == [d.cache_dir, d.cache_dir]
            assert len([p for p in left if p.endswith('.' + d.scratch_ext)]) == 2
            assert set(lab.sync_wanted(d)) == set(source) - set(left) and d.outdated in lab.sync_wanted(d)
            for key, value in (('ext', d.scratch_ext), ('dir', d.cache_dir), ('account', d.store_account),
                               ('days', d.snap_old)):
                seen[key].add(value)
        assert len(seen.pop('days')) > 15
        assert seen == {'ext': set(lab.SCRATCH_EXTS), 'dir': set(lab.CACHE_DIRS), 'account': set(lab.ACCOUNTS)}

    def test_the_course_is_the_same_for_every_instance(self, lab, tmp_pub_dir):
        random.seed(11)
        a, b = lab.Data.generate(), lab.Data.generate()
        texts = [h.text(h.resolve_informations(h.net_scheme(lab, FILE, d).informations)[0]) for d in (a, b)]
        assert texts[0] == texts[1]
        for d in (a, b):
            for value in (f'*.{d.scratch_ext}', f'{d.cache_dir}/', f'{d.store_account}@', d.snap_old, d.snap_new):
                assert not re.search(r'(?<![\w.-])' + re.escape(value), texts[0]), value

    def test_the_questions_and_states_use_the_draws(self, lab, tmp_pub_dir):
        random.seed(13)
        d = lab.Data.generate()
        grade = h.run(lab, FILE, d, {}, lambda m, c: None, instructor_mode=True)
        shown = '\n'.join(h.text(q.description) for q in grade.get_questions_ordered())
        for value in (f"--exclude '*.{d.scratch_ext}' --exclude '{d.cache_dir}/'", f'(`*.{d.scratch_ext}`)',
                      f'`{d.cache_dir}/`', f'the account `{d.store_account}` of `vault`', f'ssh-copy-id {d.store_account}@vault',
                      f'{d.store_account}@vault:{lab.VAULT_DIR}/', f'`{lab.SNAP_ROOT}/{d.snap_old}`',
                      f'--link-dest={lab.SNAP_ROOT}/{d.snap_old} {lab.DOCS}/ {lab.SNAP_ROOT}/{d.snap_new}/'):
            assert value in shown, value
        tests = {c for (m, _s), cmds in grade.get_tests().items() for c, _t in cmds}
        assert any(f'{d.store_account}@vault true' in c for c in tests)
        assert any(f'{lab.SNAP_ROOT}/{d.snap_new}' in c for c in tests)
        ops = h.state_ops(h.net_scheme(lab, FILE, d), 'final')
        assert f"--exclude '*.{d.scratch_ext}' --exclude '{d.cache_dir}/'" in ' '.join(h.commands(ops, None, 'sync'))
        assert h.files(ops, None, 'web')[lab.BACKUP_SCRIPT] == lab.backup_script(d)
        snap = [e['path'] for e in lab.snap_entries(d)]
        assert all(not p.startswith(lab.SNAP_ROOT + '/') or p.startswith(f'{lab.SNAP_ROOT}/{d.snap_old}/') for p in snap)

    def test_part4_says_where_the_files_land(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        for lang in ('en', 'fr'):
            text = next(h.text(q.description, lang) for q in grade.get_questions_ordered()
                        if lab.BACKUP_SCRIPT in h.text(q.description, lang) and 'ssh-keygen' in h.text(q.description, lang))
            assert f'`{lab.VAULT_DIR}/<' in text and f'`{lab.PROBE}`' in text and f'`{lab.VAULT_DIR}/site/`' in text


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
        assert any(f"echo '{data.store_account}:{data.store_password}' | chpasswd" in c
                   for c in h.commands(ops, 1, 'vault'))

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
    """The live captures of live_review.py (x07, 2026-12-19, sysreseval/base13:1.38, the Podman engine), made with
    the values drawn since the second review: tests/mock_data/linux-backup/{untouched,final}.json."""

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

    def test_the_capture_holds_drawn_values(self, lab, tmp_pub_dir):
        _, data, _ = h.replay_capture(lab, FILE, 'final')
        default = lab.Data()
        for name in ('scratch_ext', 'cache_dir', 'store_account', 'snap_old', 'snap_new'):
            assert getattr(data, name) != getattr(default, name), name

    @staticmethod
    def _in_the_mirror(line):
        """A find line added to the snapshot of the mirror on sync."""
        def change(result):
            out = result[0].replace('===SRE-CMD mirror\n', '===SRE-CMD mirror\n' + line + '\n', 1)
            return out, result[1]
        return change

    @pytest.mark.parametrize('what', ['extension', 'directory', 'another extension'])
    def test_what_the_mirror_leaves_out(self, lab, tmp_pub_dir, what):
        _, data, _ = h.replay_capture(lab, FILE, 'final')
        name = {'extension': f'./tmp-amber.{data.scratch_ext}', 'directory': f'./{data.cache_dir}',
                'another extension': './tmp-amber.' + next(e for e in lab.SCRATCH_EXTS if e != data.scratch_ext)}[what]
        kind = 'd' if what == 'directory' else 'f'
        line = f'{kind}\t644\troot\troot\t8\t1795867833.0\t1\t1\t\t{name}'
        grade, _, _ = h.replay_capture(lab, FILE, 'final',
                                       mutate=h.mutate_when(h.on('sync', 'SRE-CMD mirror'), self._in_the_mirror(line)))
        # a file of the drawn extension or the drawn directory copied: the element is lost; any other name is
        # a file the mirror should not have either, but only the exclusions are this element's
        assert set(h.missing(grade)) == ({'mirror_excludes'} if what != 'another extension' else set())
