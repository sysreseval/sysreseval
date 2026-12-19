"""Offline tests of the Debian packages lab (lab/sre/_DRAFT_misc/linux-packages.py): the data and the packages
built from it, the state operations, the grading contract, the texts, and the replay of real evaluations.

The archives of tests/mock_data/linux-packages/lab/ were recorded on s12 (2026-11-29, base13 1.38 test
image): an untouched project, each part alone (``solve_part1`` to ``solve_part5``, ``solve_bonus``) and
the reference solution.  tests/mock_data/linux-packages/untouched.json and final.json are live captures of
live_review.py on x07 (2026-12-19, base13 1.38, the Podman engine), made with the values drawn since the
second review (rule 16), replayed by TestReplay; the archives of s12 hold the values fixed before, which
are the defaults of ``Data``.  The form answers were checked against dpkg on the live machines, and an
alternative solution (a one-line source with a dearmored key, ``dpkg -i`` in the wrong order then
``dpkg --configure -a``, ``--only-upgrade``, ``dpkg -r`` / ``dpkg -P``, ``autoremove --purge``) got
every machine-graded element.

The second review (2026-12-19) drew per instance the standard command of part 1, the library of part 2, the
roles and versions of part 4, the two packages of part 5 and the pin priority (TestDraws), and made
``repo_declared`` need the signed index (a Signed-By naming another key leaves none).
"""
import json
import random
import re

import pytest

import linux_admin_helpers as h
import debpkg  # noqa: E402  (lib/ is put on the path by the helpers)

FILE = 'linux-packages.py'
PARTS = {'part1': 6, 'part2': 5, 'part3': 6, 'part4': 6, 'part5': 6, 'bonus': 4}
TOTAL, BONUS = 29, 4
ZERO = {k: 0 for k in PARTS}


@pytest.fixture(scope='module')
def lab():
    return h.load_lab(FILE)


@pytest.fixture(scope='module')
def data(lab):
    random.seed(20261203)
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


class TestData:
    def test_draws(self, lab):
        for _ in range(50):
            d = lab.Data.generate()
            assert len(set(d.query_names)) == 4
            pkgs = lab.query_packages(d)
            assert pkgs[3].depends == (d.query_names[1],)  # the dependency asked in part 1
            assert all(p.conffiles == (d.conf_path(i),) for i, p in enumerate(pkgs))

    def test_json_round_trip(self, lab, data):
        assert type(data).from_json(data.to_json()).to_json() == data.to_json()

    def test_mirror_versions(self, lab, data):
        names = {(p.name, p.version) for p in lab.mirror_packages(data)}
        roles = data.role_versions()
        assert {(n, v) for n, (versions, _) in roles.items() for v in versions} <= names
        assert (data.held_pkg, data.held_versions[0]) in names and (data.downgraded_pkg, data.downgrade_target) in names
        assert roles[data.upgraded_pkg][1] != data.upgraded_versions[-1]
        assert roles[data.downgraded_pkg][1] == data.downgraded_versions[-1] != data.downgrade_target
        tools = next(p for p in lab.mirror_packages(data) if p.name == lab.TOOLS)
        assert tools.depends == (f'{lab.COMMON} (>= 1.0)',)

    def test_sources_of_the_solution(self, lab):
        sources = debpkg.parse_sources(lab.corp_sources())
        assert sources[0].options['signed-by'] == '/etc/apt/keyrings/corp.asc' and sources[0].suites == ('./',)
        assert "\\n" in lab.configure_repo_cmd() and '\n' not in lab.configure_repo_cmd()


class TestDraws:
    """The values drawn per instance since the second review (rule 16), and the defaults that keep the projects
    started before (their data.json has none of these fields) on the values fixed then."""

    COURSE_VERSIONS = {'1.0', '3.5', '4.2', '4.7'}

    def test_defaults_are_the_values_fixed_before(self, lab):
        d = lab.Data()
        assert (d.std_command, d.std_package, d.lib_name) == ('/usr/bin/ssh', 'openssh-client', 'corp-libgreet')
        assert (d.held_pkg, d.upgraded_pkg, d.downgraded_pkg) == ('corp-agent', 'corp-cli', 'corp-db')
        assert d.role_versions() == {'corp-agent': (('2.0', '2.1'), '2.0'), 'corp-cli': (('1.0', '1.1', '1.2'), '1.0'),
                                     'corp-db': (('3.0', '3.1', '3.2'), '3.2')}
        assert (d.downgrade_target, d.removed_pkg, d.purged_pkg, d.priority) == ('3.1', 'corp-legacy', 'corp-old', 900)

    def test_many_instances(self, lab):
        seen = {k: set() for k in ('std', 'lib', 'roles', 'removed', 'purged', 'priority', 'target_index')}
        for _ in range(400):
            d = lab.Data.generate()
            assert d.std_command in lab.STD_COMMANDS and d.std_command != '/usr/bin/ssh'
            assert d.lib_name in lab.LIB_POOL
            assert sorted((d.held_pkg, d.upgraded_pkg, d.downgraded_pkg)) == sorted(lab.ROLE_PACKAGES)
            lists = (d.held_versions, d.upgraded_versions, d.downgraded_versions)
            assert [len(v) for v in lists] == [2, 3, 3]
            for versions in lists:   # increasing (one digit each side of the dot), one major per package
                assert versions == sorted(versions) and len(set(versions)) == len(versions)
                assert len({v.split('.')[0] for v in versions}) == 1
            assert len({v[0].split('.')[0] for v in lists}) == 3
            assert not self.COURSE_VERSIONS & {v for versions in lists for v in versions}
            assert d.downgrade_target in d.downgraded_versions[:-1]
            assert d.removed_pkg != d.purged_pkg and {d.removed_pkg, d.purged_pkg} <= set(lab.CONF_POOL)
            assert d.priority % 10 == 0 and 600 <= d.priority <= 980 and d.priority not in (500, 700, 990, 1000)
            for key, value in (('std', d.std_command), ('lib', d.lib_name), ('removed', d.removed_pkg),
                               ('purged', d.purged_pkg), ('priority', d.priority),
                               ('roles', (d.held_pkg, d.upgraded_pkg, d.downgraded_pkg)),
                               ('target_index', d.downgraded_versions.index(d.downgrade_target))):
                seen[key].add(value)
        assert len(seen['std']) == len(lab.STD_COMMANDS) - 1 and len(seen['roles']) == 6
        assert len(seen['lib']) == len(lab.LIB_POOL) and seen['target_index'] == {0, 1}
        assert len(seen['priority']) > 20 and len(seen['removed']) == len(seen['purged']) == len(lab.CONF_POOL)

    def test_the_packages_follow_the_draws(self, lab):
        random.seed(7)
        d = lab.Data.generate()
        lib, greet = lab.local_packages(d)
        assert lib.name == d.lib_name and greet.depends == (f'{d.lib_name} (>= {d.libgreet_version})',)
        assert f'/usr/share/{d.lib_name}/greeting.txt' in lib.files
        assert f'cat /usr/share/{d.lib_name}/greeting.txt' in greet.files['/usr/bin/corp-greet']
        conf = [p for p in lab.cleanup_packages(d) if p.conffiles]
        assert [p.name for p in conf] == [d.removed_pkg, d.purged_pkg]

    def test_the_course_is_the_same_for_every_instance(self, lab, tmp_pub_dir):
        random.seed(11)
        a, b = lab.Data.generate(), lab.Data.generate()
        texts = [h.text(h.resolve_informations(h.net_scheme(lab, FILE, d).informations)[0]) for d in (a, b)]
        assert texts[0] == texts[1]
        for d in (a, b):
            drawn = [d.std_command, d.lib_name, d.removed_pkg, d.purged_pkg, str(d.priority)]
            drawn += d.held_versions + d.upgraded_versions + d.downgraded_versions
            for value in drawn:
                assert not re.search(r'(?<![\w.-])' + re.escape(value) + r'(?![\w.-])', texts[0]), value

    def test_the_questions_use_the_draws(self, lab, tmp_pub_dir):
        random.seed(13)
        d = lab.Data.generate()
        grade = h.run(lab, FILE, d, {}, lambda m, c: None, instructor_mode=True)
        shown = '\n'.join(h.text(q.description) for q in grade.get_questions_ordered())
        for value in (d.std_command, f'`{d.held_pkg}` must stay', f'`{d.upgraded_pkg}` must be upgraded',
                      f'version {d.downgraded_versions[-1]} of `{d.downgraded_pkg}`', f'**{d.downgrade_target}**',
                      f'remove `{d.removed_pkg}`, but keep', f'remove `{d.purged_pkg}` and every trace',
                      f'**{d.priority}**', f'Pin-Priority: {d.priority}', f'apt install {d.downgraded_pkg}={d.downgrade_target}'):
            assert value in shown, value
        cheat = {k: json.loads(v) for k, v in grade.get_cheat_answers('final').items()}
        assert next(v for v in cheat.values() if 'ssh' in v)['ssh'] == lab.STD_COMMANDS[d.std_command]
        assert next(v for v in cheat.values() if 'needs' in v)['needs'] == d.lib_name

    def test_the_states_follow_the_draws(self, lab, tmp_pub_dir):
        random.seed(17)
        d = lab.Data.generate()
        ops = h.state_ops(h.net_scheme(lab, FILE, d), 'final')
        upgrade = ' '.join(h.commands(ops, None, 'upgrade'))
        assert f'apt-mark hold {d.held_pkg} ' in upgrade
        assert f'--allow-downgrades {d.downgraded_pkg}={d.downgrade_target} ' in upgrade
        cleanup = ' '.join(h.commands(ops, None, 'cleanup'))
        assert f'apt-get remove -y -qq {d.removed_pkg} ' in cleanup and f'apt-get purge -y -qq {d.purged_pkg} ' in cleanup
        assert h.files(ops, None, 'client')['/etc/apt/preferences.d/corp'].endswith(f'Pin-Priority: {d.priority}\n')


class TestStates:
    @pytest.mark.parametrize('state', ['initial', 'final', 'solve_part1', 'solve_part2', 'solve_part3', 'solve_part4',
                                       'solve_part5', 'solve_bonus'])
    def test_one_line_commands(self, lab, data, state, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), state)
        assert ops and all('\n' not in c for c in h.commands(ops))

    def test_initial(self, lab, data, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), 'initial')
        for m in lab.APT_MACHINES:
            assert any(f'mv /etc/apt/sources.list.d/* {lab.DISABLED_SOURCES}/' in c for c in h.commands(ops, 1, m))
        assert any(c == 'rm -rf /var/tmp/sre-debs; nginx' for c in h.commands(ops, 3, 'mirror'))
        # the upgrade machine waits for the repository (step 3) before fetching its key
        assert any('curl -sf http://mirror/repo-key.asc' in c for c in h.commands(ops, 4, 'upgrade'))
        start = 'apt-get install -y -qq ' + ' '.join(f'{n}={v}' for n, (_, v) in sorted(data.role_versions().items()))
        assert any(c.startswith(start) for c in h.commands(ops, 5, 'upgrade'))
        assert any(f'apt-mark auto {lab.LIBVIEW}' in c for c in h.commands(ops, 3, 'cleanup'))
        assert not any('client' == m for (s, m) in ops if s > 1)  # nothing prepared on the client


class TestGrading:
    def test_untouched(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        assert h.totals(grade) == (0, TOTAL, 0) and h.max_by_part(grade) == PARTS

    def test_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        grade = h.run(lab, FILE, data, grade.get_cheat_answers('final'), lambda m, c: None)
        assert {k: v for k, v in h.by_part(grade).items() if v} == {'part1': 6, 'part2': 1}

    def test_typed_variants(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        cheat = {k: json.loads(v) for k, v in grade.get_cheat_answers('final').items()}
        q1 = next(k for k, v in cheat.items() if 'owner' in v)
        cheat[q1]['owner'] = f"{data.query_names[0]}: /usr/bin/{data.query_commands[0]}"   # dpkg -S pasted
        q2 = next(k for k, v in cheat.items() if 'needs' in v)
        cheat[q2]['needs'] = f"{data.lib_name} (>= {data.libgreet_version})"               # the Depends line
        grade = h.run(lab, FILE, data, {k: json.dumps(v) for k, v in cheat.items()}, lambda m, c: None)
        assert {k: v for k, v in h.by_part(grade).items() if v} == {'part1': 6, 'part2': 1}

    def test_pasted_depends_lines(self, lab, data, tmp_pub_dir):
        # the line Depends: of dpkg -s (part 1) and of dpkg -I (part 2) pasted whole
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        cheat = {k: json.loads(v) for k, v in grade.get_cheat_answers('final').items()}
        q1 = next(k for k, v in cheat.items() if 'owner' in v)
        cheat[q1]['dependency'] = f"Depends: {data.query_names[1]}"
        cheat[q1]['ssh'] = f"{data.std_package}: {data.std_command}"                      # dpkg -S pasted
        q2 = next(k for k, v in cheat.items() if 'needs' in v)
        cheat[q2]['needs'] = f"Depends: {data.lib_name} (>= {data.libgreet_version})"
        grade = h.run(lab, FILE, data, {k: json.dumps(v) for k, v in cheat.items()}, lambda m, c: None)
        assert {k: v for k, v in h.by_part(grade).items() if v} == {'part1': 6, 'part2': 1}

    def test_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        ns = h.net_scheme(lab, FILE, data, instructor_mode=True)
        assert h.text_problems(grade, ns) == []
        assert h.questions_without_solution(grade) == []
        sections = [s.tag for s in h.resolve_informations(ns.informations)[1].sections('en')]
        assert sections == ['packages', 'dpkg', 'local', 'apt', 'sources', 'versions', 'remove', 'build', 'further',
                            'ref']

    def test_no_solution_for_students(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        for q in grade.get_questions_ordered():
            shown = h.text(q.description)
            assert '**Solution.**' not in shown and data.conf_path(2) not in shown and data.query_versions[1] not in shown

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
        stripped = tmp_path / 'linux_packages_stripped.py'
        stripped.write_bytes(result.data)
        spec = h.importlib.util.spec_from_file_location('linux_packages_stripped', stripped)
        module = h.importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        assert h.totals(h.run(module, FILE, data, {}, lambda m, c: None, instructor_mode=True)) == (0, TOTAL, 0)


def _without_repository(out):
    """The client's output when the packages were installed by hand: no source, no list of the
    mirror, apt-cache policy naming only the dpkg status, corp-common manual."""
    lines = out.split('\n')
    kept, section = [], None
    for line in lines:
        if line.startswith('===SRE-CMD '):
            section = line.split()[1]
        elif section in ('sources', 'lists') and not line.startswith('===SRE-CMD-RC'):
            continue
        elif section == 'auto' and line == 'corp-common':
            continue
        elif section == 'policy' and 'http://mirror/debian' in line:
            continue
        kept.append(line.replace(' *** 1.1 900', ' *** 1.1 100'))
    return '\n'.join(kept)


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
        assert h.by_part(grade) == dict(ZERO, part3=6, bonus=4)

    @pytest.mark.parametrize('machine, needle, change, lost', [
        # trusted=yes beside the key: nothing of part 3 is given (the bonus, read on the policy, stays)
        ('client', 'apt-mark showauto', lambda r: (r[0].replace('Signed-By: /etc/apt/keyrings/corp.asc',
                                                                'Signed-By: /etc/apt/keyrings/corp.asc\nTrusted: yes'),
                                                   r[1]), {'repo_declared', 'repo_fetched', 'tools_installed',
                                                           'dependency_auto'}),
        # a Signed-By naming another key: apt 3.0.4 refuses the signature and keeps no InRelease in its lists
        ('client', 'apt-mark showauto', lambda r: (r[0].replace('mirror_debian_._InRelease\n', ''), r[1]),
         {'repo_declared', 'repo_fetched'}),
        # trusted=yes instead of the key (apt 3.0 then keeps Release, not InRelease, in its lists)
        ('client', 'apt-mark showauto', lambda r: (r[0].replace('Signed-By: /etc/apt/keyrings/corp.asc', 'Trusted: yes')
                                                   .replace('mirror_debian_._InRelease', 'mirror_debian_._Release'),
                                                   r[1]), {'repo_declared', 'repo_fetched', 'tools_installed',
                                                           'dependency_auto'}),
        # corp-tools and corp-common installed by hand with dpkg -i, no repository declared
        ('client', 'apt-mark showauto', lambda r: (_without_repository(r[0]), r[1]),
         {'repo_declared', 'repo_fetched', 'tools_installed', 'dependency_auto', 'pin_priority'}),
        ('client', 'apt-mark showauto', lambda r: (r[0].replace('\ncorp-common\n', '\n'), r[1]), {'dependency_auto'}),
        ('client', 'apt-mark showauto', lambda r: (r[0].replace(' 900 http://mirror', ' 500 http://mirror'), r[1]),
         {'pin_priority'}),
        ('upgrade', 'apt-mark showhold', lambda r: (r[0].replace('\ncorp-agent\n', '\n'), r[1]), {'agent_held'}),
        ('upgrade', 'apt-mark showhold', lambda r: (r[0].replace('corp-db\t3.1', 'corp-db\t3.2'), r[1]),
         {'db_downgraded'}),
        ('cleanup', 'dpkg-query', lambda r: (r[0].replace('corp-legacy\t1.0\trc', 'corp-legacy\t1.0\tii'), r[1]),
         {'removed_kept'}),
        ('cleanup', 'dpkg-query', lambda r: (r[0].replace('===SRE-CMD-RC dpkg', 'corp-libview\t1.0\tii \n'
                                                                                '===SRE-CMD-RC dpkg'), r[1]),
         {'autoremoved'}),
        ('localdeb', 'dpkg --audit', lambda r: (r[0].replace('===SRE-CMD audit\n', '===SRE-CMD audit\nThe following '
                                                                                   'packages are only half configured\n'),
                                                r[1]), {'nothing_half'}),
    ])
    def test_each_element_on_its_output(self, lab, tmp_pub_dir, machine, needle, change, lost):
        grade, _ = h.replay(lab, FILE, 'final', mutate=h.mutate_when(h.on(machine, needle), change))
        assert set(h.missing(grade)) == lost


class TestReplay:
    """The live captures of live_review.py (x07, 2026-12-19, sysreseval/base13:1.38, the Podman engine), made with
    the values drawn since the second review: tests/mock_data/linux-packages/untouched.json and final.json, graded
    again by the current lab."""

    def test_untouched(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'untouched')
        assert h.totals(grade) == (0, TOTAL, 0) and tuple(captured['total']) == (0, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'final')
        assert h.missing(grade) == [] and h.by_part(grade) == PARTS
        assert h.totals(grade) == (TOTAL, TOTAL, BONUS) and tuple(captured['total']) == (TOTAL, BONUS)

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        grade, _, _ = h.replay_capture(lab, FILE, 'final', answers=False)
        assert set(h.missing(grade)) == {'answer_owner', 'answer_version', 'answer_conffile', 'answer_dependency',
                                         'answer_ssh', 'answer_needs'}
        assert h.totals(grade) == (TOTAL - 7, TOTAL, BONUS)   # part 1 (6) and the answer of part 2 (1)

    def test_the_capture_holds_drawn_values(self, lab, tmp_pub_dir):
        _, data, _ = h.replay_capture(lab, FILE, 'final')
        default = lab.Data()
        assert data.std_command != default.std_command and data.priority != default.priority
        assert data.role_versions() != default.role_versions() and data.downgrade_target != default.downgrade_target
        assert (data.removed_pkg, data.purged_pkg) != (default.removed_pkg, default.purged_pkg)

    @pytest.mark.parametrize('machine, needle, change, lost', [
        # the package to put back left at its newest version (the downgrade done before apt upgrade)
        ('upgrade', 'apt-mark showhold', lambda d, r: (r[0].replace(f'{d.downgraded_pkg}\t{d.downgrade_target}\t',
                                                                    f'{d.downgraded_pkg}\t{d.downgraded_versions[-1]}\t'),
                                                       r[1]), {'db_downgraded'}),
        # another package held than the one asked
        ('upgrade', 'apt-mark showhold', lambda d, r: (r[0].replace(f'===SRE-CMD hold\n{d.held_pkg}\n',
                                                                    f'===SRE-CMD hold\n{d.upgraded_pkg}\n'), r[1]),
         {'agent_held'}),
        # the package to upgrade left at its first version
        ('upgrade', 'apt-mark showhold', lambda d, r: (r[0].replace(f'{d.upgraded_pkg}\t{d.upgraded_versions[-1]}\t',
                                                                    f'{d.upgraded_pkg}\t{d.upgraded_versions[0]}\t'),
                                                       r[1]), {'cli_upgraded'}),
        # the priority of the course (700) instead of the one asked
        ('client', 'apt-mark showauto', lambda d, r: (r[0].replace(f' {d.priority} http://mirror', ' 700 http://mirror'),
                                                      r[1]), {'pin_priority'}),
        # the two packages of part 5 the other way round: the purged one kept as rc, the removed one purged
        ('cleanup', 'dpkg-query', lambda d, r: (r[0].replace(f'{d.removed_pkg}\t1.0\trc', f'{d.purged_pkg}\t1.0\trc')
                                                .replace(f'/etc/{d.removed_pkg}.conf', f'/etc/{d.purged_pkg}.conf'), r[1]),
         {'removed_kept', 'purged'}),
        # no signed index in the lists (a Signed-By naming another key)
        ('client', 'apt-mark showauto', lambda d, r: (r[0].replace('mirror_debian_._InRelease\n', ''), r[1]),
         {'repo_declared', 'repo_fetched'}),
    ])
    def test_each_drawn_element_on_its_output(self, lab, tmp_pub_dir, machine, needle, change, lost):
        _, data, _ = h.replay_capture(lab, FILE, 'final')
        grade, _, _ = h.replay_capture(lab, FILE, 'final',
                                       mutate=h.mutate_when(h.on(machine, needle), lambda r: change(data, r)))
        assert set(h.missing(grade)) == lost
