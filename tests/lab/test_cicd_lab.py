"""The CI/CD lab (lab/sre/_DRAFT_misc/cicd.py) without Docker: its data, the forge spec `initial` writes (the
repositories give no answer of another part), the actions of the solve states, the texts, and the real outputs of
evaluations on x07 replayed through the multi-pass grade() as run_tests() does (tests/mock_data/cicd/: an
untouched project, `final`, and each solve state on a fresh project).

The forge is read by one snapshot command whose JSON holds every repository: mixing the repositories of the
`final` capture with those of the untouched one builds the projects where one part alone is done, or every part
but one, without another live run.
"""
import copy
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.instructor_text import markdown_to_html

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import forgejo as fj  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'cicd.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'cicd'

POINTS = {'part1': 12, 'part2': 16, 'part3': 16, 'part4': 16, 'part5': 16, 'part6': 12, 'part7': 12}
BONUS = 6
# what each part reads, besides its repository, in the snapshot of the forge and on the Docker hosts
PART_REPOS = {'part1': 'acme/handbook', 'part2': 'acme/calc', 'part3': 'acme/api', 'part4': 'acme/deploy-staging',
              'part5': 'acme/shop', 'part6': 'acme/notify', 'part7': 'acme/inventory', 'bonus': 'acme/toolkit'}
PART_MACHINES = {'part4': 'staging', 'part5': 'prod'}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('cicd_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _state_ops(ns, name):
    """{(step, machine): [ops]} registered by the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault((step, machine), []).extend(op_list)
    return ops


def _cmds(ops, machine=None):
    return [str(op) for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and isinstance(op, str)]


def _files(ops, machine=None):
    return {op.filename: op.content.decode() for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and hasattr(op, 'filename')}


def _actions(ns, state):
    files = _files(_state_ops(ns, state), 'git')
    [(path, text)] = [(p, t) for p, t in files.items() if p.startswith(fj.STATE_DIR + '/actions-')]
    return json.loads(text)


def _simulate(lab, data, outputs, answers='final'):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) → (stdout, code);
    *answers*: the state whose cheat answers fill the forms, or a dict of stored answers."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            if isinstance(answers, dict):
                grade._answers = dict(answers)
            else:
                grade._answers = dict(grade.get_cheat_answers(answers) or {}) if answers else {}
        else:
            assert current == keys, "the registered tests changed between two passes"
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = outputs(m, key[0], s)
        step += 1
    return grade


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _parts(grade):
    """{part: (points, bonus points)}."""
    parts = {}
    for e in grade.get_grade_list():
        p = parts.setdefault(str(e.grade_part), [0, 0])
        p[1 if e.bonus else 0] += e.grade
    return {k: tuple(v) for k, v in parts.items()}


def _totals(grade):
    points = sum(e.grade for e in grade.get_grade_list() if not e.bonus)
    bonus = sum(e.grade for e in grade.get_grade_list() if e.bonus)
    return points, bonus


def _lost(grade):
    return {t for t, (g, m) in _grades(grade).items() if g < m}


# ---------------------------------------------------------------------------
# the captures
# ---------------------------------------------------------------------------


def _capture(name):
    path = MOCK / f'{name}.json'
    if not path.exists():
        pytest.skip(f'no capture {path.name}')
    return json.loads(path.read_text())


def _outputs_of(capture):
    table = {}
    for key, commands in capture['outputs'].items():
        machine, step = key.rsplit(' ', 1)
        for command, (out, code) in commands.items():
            table[(machine, command, int(step))] = (out, code)

    def outputs(machine, command, step):
        return table.get((machine, command, step), ('', 1))
    return outputs


def _data_of(lab, capture):
    stored = json.loads(capture['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
    return lab.Data.from_json(json.dumps(stored))


def _snapshot_of(capture):
    for key, commands in capture['outputs'].items():
        if key.startswith('git '):
            for command, (out, _code) in commands.items():
                if command == fj.snapshot_cmd():
                    return json.loads(out.strip().splitlines()[-1])
    raise AssertionError('no snapshot in the capture')


def _with_snapshot(capture, snapshot, machines=None):
    """A copy of *capture* whose snapshot is *snapshot*, and whose probes of the machines of *machines*
    ({machine: other capture}) come from other captures."""
    out = copy.deepcopy(capture)
    for key, commands in out['outputs'].items():
        machine = key.rsplit(' ', 1)[0]
        for command in commands:
            if machine == 'git' and command == fj.snapshot_cmd():
                commands[command] = [json.dumps(snapshot), 0]
            elif machines and machine in machines:
                commands[command] = machines[machine]['outputs'][key][command]
    return out


def _mixed(final, untouched, done_parts):
    """The `final` capture where only the parts of *done_parts* are done: the repositories (and what
    belongs to their part: packages, images, tokens, the Docker hosts) of the other parts come from the
    untouched capture."""
    snap, base = _snapshot_of(final), _snapshot_of(untouched)
    machines = {}
    for part, repo in PART_REPOS.items():
        if part in done_parts:
            continue
        snap['repos'][repo] = base['repos'][repo]
        if part == 'part3':
            snap['packages']['acme'].pop('api', None)
            snap['images'] = {k: v for k, v in base['images'].items()}
        if part == 'part6':
            snap['old_tokens'] = base['old_tokens']
            snap['tokens'] = base['tokens']
        if part in PART_MACHINES:
            machines[PART_MACHINES[part]] = untouched
    return _with_snapshot(final, snap, machines)


# ---------------------------------------------------------------------------
# data and states
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip_and_draws(self, lab, data):
        assert type(data).from_json(data.to_json()).to_json() == data.to_json()
        ips = [data.ip(m) for m in lab.MACHINES]
        assert len(set(ips)) == len(ips)
        assert all(getattr(data.ips, m) in data.nets.lan for m in lab.MACHINES)
        assert not data.nets.lan.subnet_of(lab.IPv4Network('10.0.0.0/16'))
        assert re.fullmatch(r'[0-9a-f]{40}', data.runner_secret)
        assert len({data.alice_password, data.bob_password, data.bot_password, data.admin_password}) == 4
        for key in (data.prod_private_key, data.staging_private_key):
            assert key.startswith('-----BEGIN OPENSSH PRIVATE KEY-----')
        assert data.prod_public_key.startswith('ssh-ed25519 ') and data.staging_public_key.startswith('ssh-ed25519 ')
        assert data.prod_public_key != data.staging_public_key

    def test_two_instances_differ(self, lab, data):
        other = lab.Data.generate()
        assert other.alice_password != data.alice_password and other.runner_secret != data.runner_secret


class TestInitial:
    def test_the_forge_spec(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'git')
        spec = json.loads(files[fj.SPEC_PATH])
        assert files[fj.TOOL_PATH] == fj.tool_source()
        assert [u['name'] for u in spec['users']] == ['alice', 'bob', 'ci-bot']
        assert spec['admin']['password'] == data.admin_password
        assert [r['name'] for r in spec['repos']] == list(lab.REPOS) == spec['snapshot']['repos']
        assert spec['runner']['secret'] == data.runner_secret
        assert spec['mirror']['bundle'] == fj.CHECKOUT_BUNDLE
        assert any(f"python3 {fj.TOOL_PATH} init {fj.SPEC_PATH}" in c for c in _cmds(ops, 'git'))
        assert any(f"python3 {fj.TOOL_PATH} setup {fj.SPEC_PATH}" in c for c in _cmds(ops, 'git'))

    def test_no_repository_holds_the_answer_of_another_part(self, lab, ns):
        spec = json.loads(_files(_state_ops(ns, 'initial'), 'git')[fj.SPEC_PATH])
        workflows = {r['name']: [p for c in r['commits'] for p in c['files'] if '/workflows/' in p]
                     for r in spec['repos']}
        # one workflow file at start, the broken one of part 7
        assert {k: v for k, v in workflows.items() if v} == {'acme/inventory': ['.forgejo/workflows/ci.yml']}
        inventory = [r for r in spec['repos'] if r['name'] == 'acme/inventory'][0]
        given = inventory['commits'][0]['files']
        assert given['.forgejo/workflows/ci.yml'] == lab.INVENTORY_CI_BROKEN != lab.INVENTORY_CI_FIXED
        assert 'needs: linter' in lab.INVENTORY_CI_BROKEN and 'ubuntu-latest' in lab.INVENTORY_CI_BROKEN
        assert 'working-directory: tests' in lab.INVENTORY_CI_BROKEN and 'import os' in given['inventory/core.py']
        staging = [r for r in spec['repos'] if r['name'] == 'acme/deploy-staging'][0]
        assert staging['commits'][-1]['files']['.env'] == 'WEB_TAG=1.0\n'
        # the leak: added, then removed in the next commit
        notify = [r for r in spec['repos'] if r['name'] == 'acme/notify'][0]
        assert '@@token:leaked@@' in notify['commits'][1]['files']['notify.ini']
        assert notify['commits'][2]['files']['notify.ini'] is None
        assert spec['tokens'] == [{'user': 'ci-bot', 'name': 'notifier', 'scopes': ['write:repository'],
                                   'record': 'leaked'}]
        # nothing protected at start
        assert not any('protect' in json.dumps(r) for r in spec['repos'])

    def test_the_branch_of_part2_breaks_the_tests(self, lab):
        ns_calc = {}
        exec(compile(lab.CALC_PY, 'calc.py', 'exec'), ns_calc)
        broken = {}
        exec(compile(lab.CALC_PY_BROKEN, 'calc.py', 'exec'), broken)
        assert ns_calc['round_price'](0.125) == 0.13 and ns_calc['round_price'](-0.125) == -0.13
        assert broken['round_price'](0.125) == 0.12

    def test_the_hosts_and_the_runner(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        for m in lab.MACHINES:
            assert _files(ops, m)['/etc/hosts'] == ns.hosts_content()
        runner_files = _files(ops, 'runner')
        conf = runner_files[f'{fj.RUNNER_DIR}/config.yml']
        for m in ('git', 'staging', 'prod'):
            assert f'--add-host={m}:{data.ip(m)}' in conf
        assert runner_files['/etc/docker/daemon.json'] == '{"insecure-registries": ["git:3000"]}\n'
        assert any(fj.IMPORT_JOB_IMAGE_CMD == c for c in _cmds(ops, 'runner'))
        pushes = [c for c in _cmds(ops, 'runner') if 'docker push' in c]
        assert len(pushes) == 1 and all(f"git:3000/acme/{n}:{t}" in pushes[0] for n, t, _ in lab.GIVEN_IMAGES)
        assert 'BROKEN=1' in runner_files[f'{lab.IMAGES_DIR}/shop-v1.1.0/Dockerfile']
        assert 'BROKEN' not in runner_files[f'{lab.IMAGES_DIR}/shop-v1.0.0/Dockerfile']
        assert _files(ops, 'prod')['/home/deploy/.ssh/authorized_keys'] == data.prod_public_key + '\n'
        assert _files(ops, 'staging')['/home/deploy/.ssh/authorized_keys'] == ''


class TestSolveStates:
    @pytest.mark.parametrize('state', ['solve_part1', 'solve_part2', 'solve_part3', 'solve_part4', 'solve_part5',
                                       'solve_part6', 'solve_part7', 'solve_bonus'])
    def test_each_solve_state_works_on_its_repository(self, ns, state):
        part = state.replace('solve_', '')
        repos = {a['repo'] for a in _actions(ns, state) if a.get('repo')}
        assert repos == {PART_REPOS[part]}

    def test_final_is_every_part(self, ns):
        expected = []
        for state in ('solve_part1', 'solve_part2', 'solve_part3', 'solve_part4', 'solve_part5', 'solve_part6',
                      'solve_part7', 'solve_bonus'):
            expected += _actions(ns, state)
        assert _actions(ns, 'final') == expected

    def test_part4_key_on_staging(self, ns, data):
        cmds = _cmds(_state_ops(ns, 'solve_part4'), 'staging')
        assert any(data.staging_public_key in c and 'authorized_keys' in c for c in cmds)
        assert _cmds(_state_ops(ns, 'final'), 'staging') == cmds

    def test_part6_rewrites_before_the_new_commit(self, ns):
        kinds = [a['do'] for a in _actions(ns, 'solve_part6')]
        assert kinds.index('revoke') < kinds.index('rewrite') < kinds.index('commit')


class TestTexts:
    def test_questions_have_their_own_hash(self, lab, data):
        grade = _simulate(lab, data, lambda m, c, s: ('', 1), answers=None)
        hashes = [q.question_hash for q in grade.get_questions_ordered()]
        assert len(hashes) == 9 and len(set(hashes)) == 9
        assert all(re.fullmatch(r'[0-9a-f]{16}', h) for h in hashes)

    def test_the_course_is_the_same_for_every_instance(self, lab, data, tmp_pub_dir):
        other = lab.Data.generate()
        a = lab.NetScheme(data=data, running_lab_name=_running_name()).informations.resolve('en')
        b = lab.NetScheme(data=other, running_lab_name=_running_name()).informations.resolve('en')
        assert a == b
        for value in (data.alice_password, data.bob_password, data.admin_password, data.ip('git')):
            assert value not in a

    def test_session_sheet_gives_the_accounts(self, lab, data):
        grade = _simulate(lab, data, lambda m, c, s: ('', 1), answers=None)
        first = grade.get_questions_ordered()[0]
        text = first.description.resolve('en')
        for value in (data.alice_password, data.bob_password, data.bot_password, data.ip('runner')):
            assert value in text
        assert data.admin_password not in markdown_to_html(text, show_instructor=False)

    def test_french(self, lab, data, tmp_pub_dir):
        assert lab.title.resolve('fr') == "CI/CD : intégration et déploiement continus avec Forgejo Actions"
        assert set(lab._TRANSLATIONS) == {'fr'}
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        course = ns.informations.resolve('fr')
        assert '**Sommaire**' in course and 'Intégration continue' in course
        # the code blocks of the course are the English ones
        fences = re.compile(r"```.*?```", re.S)
        assert fences.findall(course) == fences.findall(ns.informations.resolve('en'))
        grade = _simulate(lab, data, lambda m, c, s: ('', 1), answers=None)
        first = grade.get_questions_ordered()[0].description.resolve('fr')
        assert 'Organisation du TP' == grade.get_questions_ordered()[0].title.resolve('fr')
        for value in (data.alice_password, data.bob_password, data.bot_password, data.ip('runner')):
            assert value in first
        for q in grade.get_questions_ordered():
            assert q.description.resolve('fr') != q.description.resolve('en')
        for state in ('solve_part1', 'final'):
            assert getattr(lab.NetScheme, state)._sre_state_description.resolve('fr').startswith(
                ('Partie 1', 'Solution de référence'))

    def test_forms_have_final_answers(self, lab, data):
        grade = _simulate(lab, data, lambda m, c, s: ('', 1), answers=None)
        assert grade.get_cheat_answers('final') == grade.get_cheat_answers('solve_part6')
        assert len(grade.get_cheat_answers('final')) == 1


# ---------------------------------------------------------------------------
# the live captures
# ---------------------------------------------------------------------------


class TestCaptures:
    def test_untouched_is_zero(self, lab):
        cap = _capture('untouched')
        grade = _simulate(lab, _data_of(lab, cap), _outputs_of(cap), answers=None)
        assert _totals(grade) == (0, 0), sorted(t for t, (g, m) in _grades(grade).items() if g)

    def test_final_is_the_maximum(self, lab):
        cap = _capture('final')
        grade = _simulate(lab, _data_of(lab, cap), _outputs_of(cap))
        assert _totals(grade) == (sum(POINTS.values()), BONUS), sorted(_lost(grade))

    def test_final_without_the_form_loses_only_its_answers(self, lab):
        cap = _capture('final')
        grade = _simulate(lab, _data_of(lab, cap), _outputs_of(cap), answers=None)
        assert _lost(grade) == {'answer_leak_file', 'answer_leak_author'}

    @pytest.mark.parametrize('part', sorted(PART_REPOS))
    def test_each_solve_state_gives_its_part_alone(self, lab, part):
        state = 'solve_bonus' if part == 'bonus' else f'solve_{part}'
        cap = _capture(state)
        grade = _simulate(lab, _data_of(lab, cap), _outputs_of(cap), answers=state)
        parts = _parts(grade)
        expected = (0, BONUS) if part == 'bonus' else (POINTS[part], 0)
        assert parts[part] == expected, sorted(_lost(grade))
        assert all(v == (0, 0) for p, v in parts.items() if p != part), parts

    @pytest.mark.parametrize('part', sorted(PART_REPOS))
    def test_one_part_alone_and_all_but_one(self, lab, part):
        final, untouched = _capture('final'), _capture('untouched')
        data = _data_of(lab, final)
        # the answers of the form go with part 6
        alone = _simulate(lab, data, _outputs_of(_mixed(final, untouched, {part})),
                          answers='final' if part == 'part6' else None)
        expected = (0, BONUS) if part == 'bonus' else (POINTS[part], 0)
        assert _parts(alone)[part] == expected
        assert _totals(alone) == expected
        others = set(PART_REPOS) - {part}
        rest = _simulate(lab, data, _outputs_of(_mixed(final, untouched, others)),
                         answers=None if part == 'part6' else 'final')
        assert _parts(rest)[part] == (0, 0)
        assert _totals(rest) == (sum(POINTS.values()) - expected[0], BONUS - expected[1])


def _final_snapshot():
    return _snapshot_of(_capture('final'))


def _grade_with(lab, snapshot, answers='final', machines=None):
    final = _capture('final')
    cap = _with_snapshot(final, snapshot, machines)
    return _grades(_simulate(lab, _data_of(lab, final), _outputs_of(cap), answers=answers))


class TestMistakes:
    """The `final` snapshot changed the way a student's mistake would change it."""

    def test_part1_merge_without_bob(self, lab):
        snap = _final_snapshot()
        for p in snap['repos']['acme/handbook']['pulls']:
            p['reviews'] = []
        g = _grade_with(lab, snap)
        assert g['bob_approved'] == (0, 2) and g['pull_merged'] == (2, 2)

    def test_part1_pushes_left_open(self, lab):
        snap = _final_snapshot()
        snap['repos']['acme/handbook']['protections'][0]['enable_push'] = True
        g = _grade_with(lab, snap)
        assert g['main_push_disabled'] == (0, 3) and g['main_requires_approval'] == (3, 3)

    def test_part2_red_pull_request_merged(self, lab):
        snap = _final_snapshot()
        for p in snap['repos']['acme/calc']['pulls']:
            p['merged'], p['state'] = True, 'closed'
        assert _grade_with(lab, snap)['pull_request_red'] == (0, 4)

    def test_part2_required_check_with_a_typo(self, lab):
        snap = _final_snapshot()
        snap['repos']['acme/calc']['protections'][0]['status_check_contexts'] = ['ci / tests (pull_request)']
        assert _grade_with(lab, snap)['required_check'] == (0, 4)

    def test_part2_check_by_glob(self, lab):
        snap = _final_snapshot()
        snap['repos']['acme/calc']['protections'][0]['status_check_contexts'] = ['ci / * (pull_request)']
        assert _grade_with(lab, snap)['required_check'] == (4, 4)

    def test_part3_token_written_in_the_workflow(self, lab):
        snap = _final_snapshot()
        files = snap['repos']['acme/api']['files']
        path = [p for p in files if '/workflows/' in p][0]
        files[path] = files[path].replace('${{ secrets.REGISTRY_TOKEN }}', 'f' * 40)
        assert _grade_with(lab, snap)['registry_secret'] == (0, 2)

    def test_part3_label_of_another_commit(self, lab):
        snap = _final_snapshot()
        head = snap['repos']['acme/api']['head']
        snap['images'][f'acme/api:{head}']['labels']['org.opencontainers.image.revision'] = '0' * 40
        assert _grade_with(lab, snap)['image_revision_label'] == (0, 4)

    def test_part4_host_key_not_checked(self, lab):
        snap = _final_snapshot()
        files = snap['repos']['acme/deploy-staging']['files']
        path = [p for p in files if '/workflows/' in p][0]
        files[path] += "\n# ssh -o StrictHostKeyChecking=no deploy@staging\n"
        assert _grade_with(lab, snap)['host_key_checked'] == (0, 2)

    def test_part4_smoke_test_forms(self, lab):
        for line, points in (("wget -qO- http://staging:8080/health", 3), ("echo deployed", 0)):
            snap = _final_snapshot()
            files = snap['repos']['acme/deploy-staging']['files']
            path = [p for p in files if '/workflows/' in p][0]
            files[path] = re.sub(r"curl [^\n]*/health", line, files[path])
            assert _grade_with(lab, snap)['deploy_pipeline_green'] == (points, 3)

    def test_part4_still_on_1_0(self, lab):
        snap = _final_snapshot()
        snap['repos']['acme/deploy-staging']['files']['.env'] = 'WEB_TAG=1.0\n'
        g = _grade_with(lab, snap)
        assert g['staging_runs_head'] == (0, 4)

    def test_part5_no_smoke_test(self, lab):
        snap = _final_snapshot()
        for r in snap['repos']['acme/shop']['runs']:
            if r['ref'] == 'refs/tags/v1.1.0':
                r['status'] = 'success'
        g = _grade_with(lab, snap)
        assert g['release_110_failed'] == (0, 3) and g['rollback_run'] == (0, 4)

    def test_part5_tags_pushed_by_alice(self, lab):
        snap = _final_snapshot()
        for r in snap['repos']['acme/shop']['runs']:
            if r['ref'].startswith('refs/tags/'):
                r['user'] = 'alice'
        snap['repos']['acme/shop']['tag_protections'] = []
        g = _grade_with(lab, snap)
        assert g['tags_protected'] == (0, 3) and g['release_100_green'] == (0, 3) and g['release_110_failed'] == (0, 3)

    def test_part6_token_left_in_the_history(self, lab):
        snap = _final_snapshot()
        snap['repos']['acme/notify']['history']['leaked_token'] = 2
        snap['old_tokens']['leaked'] = 200
        g = _grade_with(lab, snap)
        assert g['history_clean'] == (0, 2) and g['old_token_revoked'] == (0, 3)

    def test_part6_answers(self, lab):
        final = _capture('final')
        data = _data_of(lab, final)
        grade = _simulate(lab, data, _outputs_of(final), answers=None)
        q = [q for q in grade.get_questions_ordered() if 'leak_file' in json.dumps(q.to_json())][0]
        for answers, expected in (({'leak_file': './notify.ini', 'leak_author': 'Dave Moreau <dave@acme.test>'}, 2),
                                  ({'leak_file': 'README.md', 'leak_author': 'alice@acme.test'}, 0)):
            stored = {q.question_hash: json.dumps(answers)}
            g = _grades(_simulate(lab, data, _outputs_of(final), answers=stored))
            assert g['answer_leak_file'][0] + g['answer_leak_author'][0] == expected

    def test_part7_tests_changed(self, lab):
        snap = _final_snapshot()
        snap['repos']['acme/inventory']['tree']['tests/test_core.py'] = '0' * 40
        g = _grade_with(lab, snap)
        assert g['tests_unchanged'] == (0, 2) and g['pipeline_green'] == (4, 4)

    def test_part7_lint_step_removed(self, lab):
        snap = _final_snapshot()
        wf = snap['repos']['acme/inventory']['workflows']['.forgejo/workflows/ci.yml']
        for job in wf['jobs'].values():
            job['steps'] = [s for s in job['steps'] if 'flake8' not in s['run']]
        assert _grade_with(lab, snap)['lint_and_test_jobs'] == (0, 3)
