"""Offline tests of the Linux shell lab (lab/sre/_DRAFT_misc/linux-shell.py): the data and the files
drawn from it (each "only" file really unique, the leaders of the logs clear), the topology, the state
operations, the grading contract, the texts, and the replay of real evaluations.

The archives of tests/mock_data/linux-shell/lab/ were recorded on s12 (2026-11-29, base13 1.38 test
images): an untouched project, part 6 alone, parts 5 and 6, the bonus alone, and the reference solution.
They hold no run of the script on a regular file (a test of the bonus since 2026-12-19): replay_old() leaves
it at its placeholder, which passes, as sre re-eval does, so that those evaluations keep their grade.
"""
import json
import random
from collections import Counter

import pytest

import linux_admin_helpers as h

FILE = 'linux-shell.py'
PARTS = {'part1': 6, 'part2': 8, 'part3': 8, 'part4': 5, 'part5': 12, 'part6': 12, 'bonus': 4}
TOTAL, BONUS = 51, 4
FORMS = {'part1': 6, 'part2': 8, 'part3': 8, 'part4': 5}


@pytest.fixture(scope='module')
def lab():
    return h.load_lab(FILE)


def replay_old(lab, tag, answers=True, mutate=None):
    """h.replay() of an archive of s12, recorded before the bonus ran the script on a regular file: that one
    command is left at its placeholder (what sre re-eval does), every other one must be in the archive."""
    raw = h.archive(FILE[:-3], tag)
    data = h.archive_data(lab, raw)
    recorded = {(m, cmd): tuple(result) for (m, _s), cmds in raw['tests'].items()
                for (cmd, _t), result in cmds.items()}

    def respond(machine, command):
        result = recorded.get((machine, command))
        if result is None:
            assert machine == 'workbench' and command.startswith(f'{lab.SCRIPT} {lab.NOT_A_DIRECTORY} '), command
            return None
        return mutate(machine, command, result) if mutate else result

    return h.run(lab, FILE, data, (raw.get('answers') or {}) if answers else {}, respond), data


def with_values(lab, data, **values):
    """A copy of *data* with some fields changed (through JSON: the dataclass has slots)."""
    stored = json.loads(data.to_json())
    stored['data'].update(values)
    return type(data).from_json(json.dumps(stored))


@pytest.fixture(scope='module')
def data(lab):
    random.seed(20261129)
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


class TestData:
    def test_many_draws(self, lab):
        for _ in range(30):
            d = lab.Data.generate()
            assert len(set(d.users)) == 5 and len(set(d.uids)) == 5
            assert all(2000 < uid < 3000 for uid in d.uids)  # never an account of the image (1000-1002)
            assert d.current_release in lab.releases(d)[:-1]
            assert d.newest_report in lab.report_names(d)
            assert d.largest_dir in lab.INVENTORY_DIRS
            assert len({d.big_file, d.recent_file, d.owned_file, d.writable_file, d.token_file}) == 5
            assert d.shell_of(d.shell_user) in lab.SHELLS and d.shell_of(d.uid_user) == '/bin/bash'
            assert d.cf_counts['a'] != d.cf_counts['b']

    def test_json_round_trip(self, lab, data):
        assert type(data).from_json(data.to_json()).to_json() == data.to_json()

    def test_the_age_of_the_old_logs_is_drawn(self, lab):
        seen = set()
        for _ in range(300):
            d = lab.Data.generate()
            seen.add(d.old_log_days)
            assert d.old_log_days not in (7, 30)  # the examples of the course
            ages = {e['path'].rsplit('/', 1)[1]: e['age_days'] for e in lab.workbench_entries(d)
                    if e['path'].startswith(lab.OLDLOGS + '/')}
            logs = lab.oldlogs(d)
            # no log between N - 1 and N + 1 days old: -mtime +N and -mtime +(N-1) take the same files
            assert all(ages[n] >= d.old_log_days + 3 for n in logs['old'])
            assert all(ages[n] <= 3.2 < d.old_log_days - 1 for n in logs['recent'])
        assert seen == set(lab.OLD_LOG_DAYS)

    def test_a_project_of_before_keeps_7_days(self, lab, data):
        stored = json.loads(data.to_json())
        del stored['data']['old_log_days']
        assert type(data).from_json(json.dumps(stored)).old_log_days == 7 == lab.Data().old_log_days

    def test_files_are_deterministic(self, lab, data):
        assert lab.explore_entries(data) == lab.explore_entries(data)
        assert lab.workbench_entries(data) == lab.workbench_entries(data)


class TestExploreFiles:
    def test_unique_paths(self, lab, data):
        paths = Counter(e['path'] for e in lab.explore_entries(data) if e['kind'] != 'dir')
        assert [p for p, n in paths.items() if n > 1] == []

    def test_each_only_file_is_unique(self, lab, data):
        archive = [e for e in lab.explore_entries(data) if e['path'].startswith(lab.ARCHIVE + '/')
                   and e['kind'] == 'file']
        big = [e['path'] for e in archive if e.get('size', len(e.get('content', ''))) > 5 * 1024 * 1024]
        assert big == [data.big_file]
        recent = [e['path'] for e in archive if e.get('age_days', 99) < 7]
        assert recent == [data.recent_file]
        assert [e['path'] for e in archive if e.get('owner')] == [data.owned_file]
        assert [e['path'] for e in archive if e.get('mode', 0o644) & 0o002] == [data.writable_file]
        assert [e['path'] for e in archive if e.get('gzip')] == [data.disguised]
        assert [e['path'] for e in archive if data.token_word in e.get('content', '')] == [data.token_file]
        confs = [e['path'] for e in archive if e['path'].endswith('.conf')]
        assert len(confs) == data.conf_count
        dirs = [e['path'] for e in lab.explore_entries(data) if e['kind'] == 'dir' and e['path'].endswith('.conf')]
        assert len(dirs) == 1  # the decoy: counted by a find without -type f

    def test_reports_and_release(self, lab, data):
        reports = [e for e in lab.explore_entries(data) if e['path'].startswith(lab.REPORTS + '/')]
        newest = min(reports, key=lambda e: e['age_days'])
        assert newest['path'].endswith('/' + data.newest_report)
        link = next(e for e in lab.explore_entries(data) if e['path'] == lab.CURRENT)
        assert link['target'] == f'releases/{data.current_release}'

    def test_logs(self, lab, data):
        access = lab.access_log(data)
        counts = lab.requests_by_ip(access)
        leader, n = max(counts.items(), key=lambda x: x[1])
        assert leader == data.top_client
        assert all(c * 1.5 <= n for ip, c in counts.items() if ip != leader)
        assert lab.count_404(access) == data.count_404
        failed = lab.failed_by_user(lab.auth_log(data))
        assert max(failed, key=failed.get) == data.failed_user
        app = lab.app_log(data)
        assert app.count('[ERROR]') == data.error_count

    def test_inventory(self, lab, data):
        sizes = lab.inventory_sizes(data)
        assert max(sizes, key=lambda k: sum(sizes[k])) == data.largest_dir
        assert max(sizes, key=lambda k: max(sizes[k])) != data.largest_dir  # ls -l would mislead

    def test_manual_line(self, lab, data):
        assert data.manual_line().startswith(f'step {data.manual_line_no}: ')


class TestTopologyAndStates:
    def test_machines(self, lab, data):
        assert set(lab.NetScheme._machine_specs) == set(lab.MACHINES) == {'explore', 'workbench'}
        for spec in lab.NetScheme._machine_specs.values():
            assert spec['image'].endswith('/base13:' + h.params.docker_image_versions.get(
                'base13', h.params.default_docker_image_version))

    @pytest.mark.parametrize('state', ['initial', 'final', 'solve_part1', 'solve_part2', 'solve_part3',
                                       'solve_part4', 'solve_part5', 'solve_part6', 'solve_bonus'])
    def test_one_line_commands(self, lab, data, state, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), state)
        assert ops and all('\n' not in c for c in h.commands(ops))

    def test_initial(self, lab, data, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), 'initial')
        useradds = [c for c in h.commands(ops, 1, 'explore') if c.startswith('useradd')]
        assert len(useradds) == 5
        # the tree of explore is built once its users exist
        assert any('sre_tree_builder.py' in c for c in h.commands(ops, 2, 'explore'))
        assert not any('sre_tree_builder.py' in c for c in h.commands(ops, 1, 'explore'))

    def test_final_is_every_part(self, lab, data, tmp_pub_dir):
        ns = h.net_scheme(lab, FILE, data)
        final = h.commands(h.state_ops(ns, 'final'))
        parts = sum((h.commands(h.state_ops(ns, s)) for s in ('solve_part5', 'solve_part6', 'solve_bonus')), [])
        assert sorted(final) == sorted(parts)

    def test_one_state_per_part(self, lab):
        assert h.states(lab) == ['final', 'solve_bonus'] + [f'solve_part{n}' for n in range(1, 7)]

    @pytest.mark.parametrize('state', ['solve_part1', 'solve_part2', 'solve_part3', 'solve_part4'])
    def test_form_states_touch_nothing(self, lab, data, state, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), state)
        assert h.commands(ops) == ['true'] and h.files(ops) == {}

    def test_the_bonus_follows_the_drawn_age(self, lab, data, tmp_pub_dir):
        d = with_values(lab, data, old_log_days=12)
        bonus = h.commands(h.state_ops(h.net_scheme(lab, FILE, d), 'solve_bonus'))
        assert [c for c in bonus if '-mtime' in c] == [
            f"find {lab.OLDLOGS} -type f -name '*.log' -mtime +12 -exec gzip {{}} \\;"]
        grade = h.run(lab, FILE, d, {}, lambda m, c: None, instructor_mode=True)
        text = next(h.text(q.description) for q in grade.get_questions_ordered()
                    if h.text(q.title).endswith('Bonus: a careful script, old logs compressed'))
        assert 'modified more than 12 days ago' in text and '-mtime +12 ' in text and '+7' not in text

    def test_part6_script_without_the_checks_of_the_bonus(self, lab, data, tmp_pub_dir):
        ns = h.net_scheme(lab, FILE, data)
        part6 = h.files(h.state_ops(ns, 'solve_part6'))[lab.SCRIPT]
        bonus = h.files(h.state_ops(ns, 'solve_bonus'))[lab.SCRIPT]
        final = h.files(h.state_ops(ns, 'final'))[lab.SCRIPT]
        assert part6 == lab.SCRIPT_PART6 and '$#' not in part6 and '>&2' not in part6
        assert bonus == final == lab.SCRIPT_SOLUTION and '$#' in bonus and 'exit 1' in bonus
        # the solution texts follow the states: part 6 shows the plain script, the bonus the careful one
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        texts = {h.text(q.title): h.text(q.description) for q in grade.get_questions_ordered()}
        part6 = next(v for k, v in texts.items() if k.endswith('Redirections and a first script'))
        bonus = next(v for k, v in texts.items() if k.endswith('Bonus: a careful script, old logs compressed'))
        assert lab.SCRIPT_PART6 in part6 and lab.SCRIPT_SOLUTION not in part6
        assert lab.SCRIPT_SOLUTION in bonus


class TestGrading:
    def test_untouched(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        assert h.totals(grade) == (0, TOTAL, 0) and h.max_by_part(grade) == PARTS

    def test_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        cheat = grade.get_cheat_answers('final')
        grade = h.run(lab, FILE, data, cheat, lambda m, c: None)
        assert {k: v for k, v in h.by_part(grade).items() if v} == FORMS
        # each form state fills its own form, and only it
        merged = {}
        for part in FORMS:
            grade = h.run(lab, FILE, data, {}, lambda m, c: None)
            own = grade.get_cheat_answers(f'solve_{part}')
            assert len(own) == 1
            merged.update(own)
            grade = h.run(lab, FILE, data, own, lambda m, c: None)
            assert {k: v for k, v in h.by_part(grade).items() if v} == {part: FORMS[part]}
        assert merged == cheat

    def test_typed_variants(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        cheat = grade.get_cheat_answers('final')
        forms = {k: json.loads(v) for k, v in cheat.items()}
        key1 = next(k for k, v in forms.items() if 'release' in v)
        forms[key1]['release'] = f'/srv/releases/{data.current_release}/'
        key4 = next(k for k, v in forms.items() if 'largest' in v)
        forms[key4]['largest'] = f'{lab.INVENTORY}/{data.largest_dir}'
        key2 = next(k for k, v in forms.items() if 'big' in v)
        forms[key2]['big'] = data.big_file + '/'
        forms[key1]['newest'] = f'{lab.REPORTS}/{data.newest_report}'  # a path, as the session sheet asks
        answers = {k: json.dumps(v) for k, v in forms.items()}
        grade = h.run(lab, FILE, data, answers, lambda m, c: None)
        assert {k: v for k, v in h.by_part(grade).items() if v} == FORMS

    def test_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        ns = h.net_scheme(lab, FILE, data, instructor_mode=True)
        assert h.text_problems(grade, ns) == []
        assert h.questions_without_solution(grade) == []
        sections = [s.tag for s in h.resolve_informations(ns.informations)[1].sections('en')]
        assert sections == ['shell', 'tree', 'read', 'handle', 'find', 'grep', 'pipes', 'system', 'script', 'ref']
        # part 3 quotes the form of a login that does not exist ("invalid" would lead an awk '{print $9}')
        logs = next(q for q in grade.get_questions_ordered() if h.text(q.title).endswith('Searching inside files'))
        for lang in ('en', 'fr'):
            assert '`Failed password for invalid user ...`' in h.text(logs.description, lang)

    def test_no_solution_for_students(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=False)
        for q in grade.get_questions_ordered():
            shown = h.text(q.description)
            assert 'Solution' not in shown and 'Answers.' not in shown and data.hidden_token not in shown

    def test_hashes(self):
        hashes = h.pinned_hashes(FILE)
        assert len(hashes) == 8 and len(set(hashes)) == 8
        assert all(isinstance(x, str) and len(x) == 16 and int(x, 16) >= 0 for x in hashes)

    def test_identifiers_without_accents(self):
        assert [s for s in h.tr_free_strings(FILE) if any(ord(c) > 127 and c.isalpha() for c in s)] == []

    def test_strip_instructor(self, lab, data, tmp_pub_dir, tmp_path):
        from strip_instructor import strip_source
        result = strip_source((h.LAB_DIR / FILE).read_bytes())
        assert result.warnings == [] and b'instructor(' not in result.data
        assert result.calls and result.translations == result.calls  # the French solutions go too
        stripped = tmp_path / 'linux_shell_stripped.py'
        stripped.write_bytes(result.data)
        spec = h.importlib.util.spec_from_file_location('linux_shell_stripped', stripped)
        module = h.importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        grade = h.run(module, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        assert h.totals(grade) == (0, TOTAL, 0)


class TestRealEvaluations:
    """What running projects really answered (s12, 2026-11-29)."""

    def test_untouched(self, lab, tmp_pub_dir):
        grade, _ = replay_old(lab, 'initial')
        assert h.totals(grade) == (0, TOTAL, 0)

    def test_final(self, lab, tmp_pub_dir):
        # recorded before the bonus ran the script on a regular file: the placeholder of that test passes
        grade, _ = replay_old(lab, 'final')
        assert h.missing(grade) == [] and h.by_part(grade) == PARTS
        assert lab._refused(lab.REFUSED_FILE_OUTPUT)

    def test_parts_alone(self, lab, tmp_pub_dir):
        # recorded when the part-6 solution script already refused a missing argument (bonus 1); since the
        # review of 2026-12-12 it does not (TestReplay.test_part6_alone_gives_no_bonus)
        grade, _ = replay_old(lab, 'part6')
        assert h.by_part(grade) == {'part1': 0, 'part2': 0, 'part3': 0, 'part4': 0, 'part5': 0, 'part6': 12,
                                    'bonus': 2}
        grade, _ = replay_old(lab, 'parts_5_6')
        assert h.by_part(grade) == {'part1': 0, 'part2': 0, 'part3': 0, 'part4': 0, 'part5': 12, 'part6': 12,
                                    'bonus': 2}
        # the bonus writes the script too: its two script elements of part 6
        grade, _ = replay_old(lab, 'bonus')
        assert h.by_part(grade) == {'part1': 0, 'part2': 0, 'part3': 0, 'part4': 0, 'part5': 0, 'part6': 6,
                                    'bonus': 4}

    def test_typed_answers_count(self, lab, tmp_pub_dir):
        grade, _ = replay_old(lab, 'final', answers=False)
        assert h.totals(grade) == (TOTAL - sum(FORMS.values()), TOTAL, BONUS)

    @pytest.mark.parametrize('needle, change, lost', [
        ('count-files /tmp/sre-count-files/a', lambda r: (r[0].replace('===SRE-CMD a\n', '===SRE-CMD a\n1'), r[1]),
         {'script_counts', 'script_usage'}),
        ('readlink -f', lambda r: (r[0].replace('/srv/work/site\n', '/srv/work/inbox\n', 1), r[1]), {'symlink'}),
    ])
    def test_each_element_on_its_output(self, lab, tmp_pub_dir, needle, change, lost):
        grade, data = replay_old(lab, 'final', mutate=h.mutate_when(h.on('workbench', needle), change))
        assert set(h.missing(grade)) == lost

    def test_errors_file_with_the_results(self, lab, tmp_pub_dir):
        grade, data = replay_old(lab, 'final')
        path = lab.data_files(data)[0]
        grade, _ = replay_old(lab, 'final', mutate=h.mutate_when(
            h.on('workbench', 'cat /srv/work/lists/errors.txt'),
            lambda r: (r[0].replace('===SRE-CMD errors\n', f'===SRE-CMD errors\n{path}\n'), r[1])))
        assert h.missing(grade) == ['error_output']

    def test_tmp_kept(self, lab, tmp_pub_dir):
        grade, data = replay_old(lab, 'final')
        tmp = lab.inbox_names(data)['tmp'][0]

        def add_tmp(result):
            line = f"f\t644\troot\troot\t10\t1795975016.0\t1\t1\t\t./inbox/{tmp}"
            return (line + "\n" + result[0], result[1])
        grade, _ = replay_old(lab, 'final', mutate=h.mutate_when(h.on('workbench', 'cd /srv/work '), add_tmp))
        assert h.missing(grade) == ['tmp_removed']


class TestReplay:
    """Live captures of live_review.py (x05, 2026-12-19, sysreseval/base13:1.38, Podman), after the second
    review: tests/mock_data/linux-shell/<kind>.json (untouched, final, solve_part6)."""

    def test_untouched(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'untouched')
        assert h.totals(grade) == (0, TOTAL, 0) and tuple(captured['total']) == (0, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'final')
        assert h.missing(grade) == [] and h.totals(grade) == (TOTAL, TOTAL, BONUS)
        assert tuple(captured['total']) == (TOTAL, BONUS)

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        grade, _, _ = h.replay_capture(lab, FILE, 'final', answers=False)
        assert {t for t in h.missing(grade)} == {t for t in h.missing(grade) if t.startswith('answer_')}
        assert h.totals(grade) == (TOTAL - sum(FORMS.values()), TOTAL, BONUS)

    def test_part6_alone_gives_no_bonus(self, lab, tmp_pub_dir):
        # the plain script of part 6 counts the files but does not refuse a missing argument
        grade, _, captured = h.replay_capture(lab, FILE, 'solve_part6')
        assert h.by_part(grade) == {'part1': 0, 'part2': 0, 'part3': 0, 'part4': 0, 'part5': 0, 'part6': 12,
                                    'bonus': 0}
        assert tuple(captured['total']) == (12, 0)

    @pytest.mark.parametrize('measured', ['status=0\nout=2 err=0\n', 'status=1\nout=2 err=0\n',
                                          'status=1\nout=0 err=0\n', ''])
    def test_a_regular_file_not_refused(self, lab, tmp_pub_dir, measured):
        # e.g. a script that refuses a missing argument and prints 1 for /etc/passwd (status 0, x05 2026-12-19)
        grade, _, captured = h.replay_capture(lab, FILE, 'final', mutate=h.mutate_when(
            h.on('workbench', f'{lab.SCRIPT} {lab.NOT_A_DIRECTORY} '), lambda r: (measured, r[1])))
        assert h.missing(grade) == ['script_usage']

    def test_the_file_refused(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'final')
        out = next(r[0] for k, cmds in captured['outputs'].items() for c, r in cmds.items()
                   if c.startswith(f'{lab.SCRIPT} {lab.NOT_A_DIRECTORY} '))
        assert lab._refused(out) and 'script_usage' not in h.missing(grade)
