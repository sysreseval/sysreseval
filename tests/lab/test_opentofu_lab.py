"""The OpenTofu lab (lab/sre/_DRAFT_misc/opentofu.py) without Docker.

The grading tests replay evaluations recorded by live_review.py on real projects (tests/mock_data/opentofu/:
OpenTofu 1.13.13 with the provider kreuzwerker/docker 4.7.0 in a lab machine, devops13 1.45, Kathara,
2026-12-24): an untouched project, `final`, each solve state on a project of its own, and the pair
`pair-untouched` / `pair-final`, two evaluations of ONE project (the same drawn values, the same containers).
The pair is what the tests mix part by part: the probe of a directory, the containers and networks of a part,
its facts and its pages come from one evaluation or from the other. The mistakes of a student are the
`pair-final` evaluation changed the way the mistake changes what the grader reads.
"""
import copy
import datetime
import importlib.util
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.hints import entry
from SRE.instructor_text import hint_levels, keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import docker_helpers as dh  # noqa: E402
import tofu_helpers as th  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'opentofu.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'opentofu'

POINTS = {'part1': 14, 'part2': 14, 'part3': 14, 'part4': 16, 'part5': 14, 'part6': 16, 'part7': 12,
          'bonus_refactor': 6}
BONUS_PARTS = ('bonus_refactor',)
TOTAL = sum(v for k, v in POINTS.items() if k not in BONUS_PARTS)       # 100
BONUS = sum(v for k, v in POINTS.items() if k in BONUS_PARTS)           # 6
STATES = {p: f'solve_{p}' for p in POINTS}
# the key of a part in lab.DIRS, and the function that gives its solution
DIR_KEYS = {**{p: p for p in POINTS if p not in BONUS_PARTS}, 'bonus_refactor': 'bonus'}
SOLUTIONS = {p: f'sol_{p}' for p in POINTS}
HASHES = {
    'OpenTofu: this session': '2d0407de01ab10dc',
    'A first project': 'a98cc9cc5f7b3886',
    'Variables, locals and outputs': 'a62b10db4a9bd4b2',
    'A module used three times': 'ceab543cd8de366a',
    'The state and the real world': '838e897ec41b97d9',
    'Two environments, one code': '2ef3a94656ed3a11',
    'Secrets': 'f31b670e15ff9457',
    'A project that no longer applies': 'e0452c0e23be2134',
    'Bonus: changing the code, keeping the objects': '862cc6109f022b59',
}
FORM_HASH = HASHES['Secrets']
# the facts the grader reads in one command, and the part each belongs to
FACT_PARTS = {'tfvars': 'part2', 'net_id': 'part4', 'marker4': 'part4', 'marker_front': 'bonus_refactor',
              'marker_archive': 'bonus_refactor', 'holder': 'part7', 'redis_auth': 'part6', 'redis_open': 'part6'}


def _expected(part):
    return (0, POINTS[part]) if part in BONUS_PARTS else (POINTS[part], 0)


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('opentofu_lab_under_test', _LAB_PATH)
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


def _cmds(ops, machine=None, step=None):
    return [str(op) for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and (step is None or s == step) and isinstance(op, str)]


def _file_versions(ops, machine=None):
    """{path: [(step, content)]} in the order the state writes them."""
    versions = {}
    for (s, m), op_list in ops.items():
        for op in op_list:
            if (machine is None or m == machine) and hasattr(op, 'filename'):
                versions.setdefault(op.filename, []).append((s, op.content.decode()))
    return versions


def _files(ops, machine=None):
    return {path: versions[-1][1] for path, versions in _file_versions(ops, machine).items()}


def _simulate(lab, data, outputs, answers=None, hints=()):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code); *answers*:
    the state whose cheat answers fill the form, or a dict of stored answers."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    grade._hints = [dict(h) for h in hints]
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
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _nothing(machine, command, step):
    return '', 1


def _questions(lab, data, instructor=False):
    """(grade, questions) of one evaluation without any output; *instructor*: the texts of an instructor-mode
    project (the tmp_pub_dir of the test holds its marker)."""
    if instructor:
        marker = Path(params.instructor_mode_marker_filename(_running_name()))
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    grade = _simulate(lab, data, _nothing)
    return grade, grade.get_questions_ordered()


def _stored(values):
    """The answers of the form as an answers file stores them."""
    return {FORM_HASH: json.dumps(values)}


def _text(value):
    return value.resolve('en') if hasattr(value, 'resolve') else str(value)


# ---------------------------------------------------------------------------
# the recorded evaluations
# ---------------------------------------------------------------------------


def _capture(name):
    return json.loads((MOCK / f'{name}.json').read_text())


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


def _replay(lab, capture, answers=None, hints=()):
    return _simulate(lab, _data_of(lab, capture), _outputs_of(capture), answers=answers, hints=hints)


def _owner(data, name):
    """The part an object of the Docker daemon of infra belongs to: the word its name starts with."""
    words = {data.stack: 'part1', data.prefix2: 'part2', data.prefix3: 'part3', data.prefix4: 'part4',
             data.prefix5: 'part5', data.prefix6: 'part6', data.prefix7: 'part7', data.prefix8: 'bonus_refactor'}
    return words.get(str(name).split('-')[0])


def _sections(out):
    """[(mark line, [lines])] of a snapshot of the Docker daemon."""
    sections = []
    for line in out.splitlines():
        if line.startswith(dh.SECTION_MARK):
            sections.append((line, []))
        elif sections:
            sections[-1][1].append(line)
    return sections


def _join(sections):
    return ''.join(f"{mark}\n" + ''.join(f"{line}\n" for line in lines) for mark, lines in sections)


def _mix_snapshot(final_out, base_out, data, done):
    """The snapshot of *final_out* where the containers and networks of the parts that are not in *done* are
    those of *base_out*."""
    base = dict(_sections(base_out))
    mixed = []
    for mark, lines in _sections(final_out):
        if mark[len(dh.SECTION_MARK):] in ('containers', 'networks'):
            def owner(line):
                return _owner(data, json.loads(line)['Name'])
            lines = ([line for line in lines if owner(line) is None or owner(line) in done]
                     + [line for line in base[mark] if owner(line) is not None and owner(line) not in done])
        mixed.append((mark, lines))
    return _join(mixed)


def _mix_facts(final_out, base_out, done):
    final, base = dh.parse_blocks(final_out), dh.parse_blocks(base_out)
    assert set(final) == set(base) == set(FACT_PARTS)
    return ''.join(f"{dh.BLOCK_MARK}{key}\n{(final if FACT_PARTS[key] in done else base)[key]}\n" for key in final)


def _is_facts(command):
    return command.startswith(f"echo '{dh.BLOCK_MARK}tfvars'")


def _part_of(lab, data, machine, command):
    """The part a command of the grader belongs to (the snapshot and the facts are shared: None)."""
    if machine == 'client':
        ports = {'part1': [data.port1], 'part2': [data.port2], 'part3': list(data.services.values()),
                 'part5': list(data.environments.values()), 'part7': [data.port7_alt]}
        return next((part for part, values in ports.items()
                     if any(f"http://infra:{port}/" in command for port in values)), None)
    if command == dh.snapshot_cmd() or _is_facts(command):
        return None
    return next((part for part, key in DIR_KEYS.items()
                 if f"cd {lab.DIRS[key]} " in command or f"{lab.DIRS[key]}/" in command), None)


def _mixed(lab, done):
    """The evaluation `pair-final` where only the parts of *done* are done; the rest is `pair-untouched`."""
    final, base = _capture('pair-final'), _capture('pair-untouched')
    assert final['data'] == base['data']
    data = _data_of(lab, final)
    out = copy.deepcopy(final)
    for key, commands in out['outputs'].items():
        machine = key.rsplit(' ', 1)[0]
        assert set(commands) == set(base['outputs'][key])
        for command in commands:
            other = base['outputs'][key][command]
            if machine == 'infra' and command == dh.snapshot_cmd():
                commands[command] = [_mix_snapshot(commands[command][0], other[0], data, done), 0]
            elif machine == 'infra' and _is_facts(command):
                commands[command] = [_mix_facts(commands[command][0], other[0], done), 0]
            else:
                part = _part_of(lab, data, machine, command)
                assert part is not None, command[:100]
                if part not in done:
                    commands[command] = other
    return out


def _change(capture, machine, select, change):
    """*capture* with the output of the one command of *machine* that *select* accepts given to *change*."""
    found = 0
    for key, commands in capture['outputs'].items():
        if key.rsplit(' ', 1)[0] != machine:
            continue
        for command in commands:
            if select(command):
                commands[command] = [change(commands[command][0]), commands[command][1]]
                found += 1
    assert found == 1, found
    return capture


def _with_fact(capture, key, value):
    def change(out):
        blocks = dh.parse_blocks(out)
        assert key in blocks
        blocks[key] = value
        return ''.join(f"{dh.BLOCK_MARK}{k}\n{v}\n" for k, v in blocks.items())
    return _change(capture, 'infra', _is_facts, change)


def _with_container(capture, name, change):
    """*capture* whose container *name* of the snapshot went through *change* (a function of its dict)."""
    def edit(out):
        sections, seen = _sections(out), 0
        for mark, lines in sections:
            if mark[len(dh.SECTION_MARK):] == 'containers':
                for i, line in enumerate(lines):
                    doc = json.loads(line)
                    if doc['Name'] == name:
                        change(doc)
                        lines[i] = json.dumps(doc, separators=(',', ':'))
                        seen += 1
        assert seen == 1, name
        return _join(sections)
    return _change(capture, 'infra', lambda command: command == dh.snapshot_cmd(), edit)


def _with_probe_block(capture, lab, part, block, value):
    """*capture* whose probe of the directory of *part* has its block *block* replaced."""
    directory = lab.DIRS[DIR_KEYS[part]]

    def change(out):
        blocks = dh.parse_blocks(out)
        assert block in blocks
        blocks[block] = value
        return ''.join(f"{dh.BLOCK_MARK}{k}\n{v}\n" for k, v in blocks.items())
    return _change(capture, 'infra', lambda command: command == th.probe_cmd(directory), change)


# ---------------------------------------------------------------------------
# the data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json()
        assert again.nets.legacy == data.nets.legacy and again.ips.infra == data.ips.infra

    def test_draws(self, lab):
        for _ in range(200):
            d = lab.Data.generate()
            words = [d.stack, d.prefix2, d.prefix3, d.prefix4, d.prefix5, d.prefix6, d.prefix7, d.prefix8]
            assert len(set(words)) == 8 and set(words) <= set(lab.WORDS)
            ports = [d.port1, d.port2, *d.services.values(), *d.environments.values(), d.port7_old,
                     d.port7_taken, d.port7_alt]
            assert len(ports) == len(set(ports)) == 10
            assert all(lab.PORT_LOW <= port <= lab.PORT_HIGH for port in ports)
            # what the validations of part 2 must refuse
            assert not lab.PORT_LOW <= d.bad_port <= lab.PORT_HIGH and 1024 <= d.bad_port <= 9999
            assert len(set(d.colors)) == 3 and d.bad_color not in d.colors and d.color == d.colors[0]
            assert len(d.services) == 3 and len(d.environments) == 2
            assert 'default' not in d.environments
            assert d.memory_mb % 16 == 0 and 64 <= d.memory_mb <= 192
            # written between quotes of sh and of HCL, and typed in a form whose field is [0-9A-Za-z._-]*
            for secret in (d.redis_password, d.other_password):
                assert re.fullmatch(r'[A-Za-z0-9]{20}', secret)
            assert d.redis_password != d.other_password
            assert re.fullmatch(r'[0-9A-Za-z._-]+', d.license_key)
            assert re.fullmatch(r'[a-z0-9-]{16,}', d.passphrase), "pbkdf2 wants 16 characters"
            assert d.nets.lan.subnet_of(ipaddress.ip_network('192.168.0.0/16'))
            assert d.nets.legacy.subnet_of(ipaddress.ip_network('10.128.0.0/9'))
            assert d.legacy_gateway == str(d.nets.legacy.network_address + 1)
            assert d.ip('infra') != d.ip('client')

    def test_two_instances_differ(self, lab):
        a, b = lab.Data.generate(), lab.Data.generate()
        assert a.license_key != b.license_key and a.redis_password != b.redis_password
        assert a.marker4 != b.marker4 and a.passphrase != b.passphrase

    def test_names_of_the_parts_never_collide(self, lab):
        for _ in range(50):
            d = lab.Data.generate()
            names = [d.net1, d.web1, d.cache1, d.name2, *(d.service_name(s) for s in d.services), d.api,
                     d.legacy_net, d.tenant, *(d.environment_name(e) for e in d.environments), d.cache6, d.portal,
                     d.worker, d.squatter, d.front, d.archive]
            assert len(names) == len(set(names))
            assert all(_owner(d, name) for name in names)


# ---------------------------------------------------------------------------
# the course and the questions
# ---------------------------------------------------------------------------


class TestCourse:
    def test_course_is_generic(self, lab, tmp_pub_dir):
        a = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        b = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        assert str(a.informations) == str(b.informations)

    def test_course_examples_outside_the_draws(self, lab, ns):
        course = _text(ns.informations)
        # the ports of the examples are never one a part may draw
        for port in re.findall(r'\b(\d{4})\b', course):
            assert not lab.PORT_LOW <= int(port) <= lab.PORT_HIGH, port
        # the examples take none of the names an instance is made of
        for word in lab.WORDS:
            assert not re.search(rf'\b{word}-', course), word

    def test_course_shows_the_cli_configuration_as_given(self, ns):
        assert th.cli_config().strip() in _text(ns.informations)

    def test_sections(self, ns):
        course = _text(ns.informations)
        for tag in ('iac', 'workflow', 'docker', 'variables', 'modules', 'state', 'workspaces', 'secrets',
                    'refactor', 'debug'):
            assert f':{tag}@@' in course, tag


class TestQuestions:
    def test_every_question_has_its_own_fixed_hash(self, lab, data, tmp_pub_dir):
        _grade, questions = _questions(lab, data)
        assert [q.question_hash for q in questions] == list(HASHES.values())
        for q, title in zip(questions, HASHES):
            assert _text(q.title).endswith(title), _text(q.title)

    def test_the_session_question_comes_first(self, lab, data, tmp_pub_dir):
        _grade, questions = _questions(lab, data)
        text = _text(questions[0].description)
        assert data.ip('infra') in text and data.ip('client') in text and f"`{lab.ROOT}`" in text
        for directory in lab.DIRS.values():
            assert f"| `{directory.rsplit('/', 1)[1]}` |" in text
        assert data.passphrase in text and data.license_key not in text and data.redis_password not in text

    def test_one_form_with_its_cheat_answers(self, lab, data, tmp_pub_dir):
        grade, _questions_list = _questions(lab, data)
        expected = _stored({'license_key': data.license_key})
        for state in ('final', 'solve_part6'):
            assert grade.get_cheat_answers(state) == expected
        for state in ('solve_part1', 'solve_part7', 'solve_bonus_refactor'):
            assert not grade.get_cheat_answers(state)

    def test_the_typed_answer_is_in_no_text_of_a_student(self, lab, data, tmp_pub_dir):
        # the texts of a project that is not in instructor mode: the question and its three hints
        _grade, questions = _questions(lab, data)
        for q in questions:
            assert data.license_key not in _text(q.description), _text(q.title)

    def test_the_last_hint_and_the_solution_hold_the_script_of_the_part(self, lab, data, tmp_pub_dir):
        student = {q.question_hash: _text(q.description) for q in _questions(lab, data)[1]}
        instructor = {q.question_hash: _text(q.description) for q in _questions(lab, data, instructor=True)[1]}
        for question_hash, part in zip(list(HASHES.values())[1:], POINTS):
            script = "\n".join(getattr(lab, SOLUTIONS[part])(data))
            assert student[question_hash].count(script) == 1, part          # the hint of level 3
            assert instructor[question_hash].count(script) == 2, part       # and the solution
        assert data.license_key in instructor[FORM_HASH] and data.license_key in instructor[list(HASHES.values())[0]]


# ---------------------------------------------------------------------------
# the hints
# ---------------------------------------------------------------------------

LEVELS = (1, 2, 3)


class TestHints:
    """Three free levels on every question of a part, none on the session sheet."""

    def test_three_levels_on_every_question_of_a_part(self, lab, data, tmp_pub_dir):
        _, questions = _questions(lab, data)
        assert hint_levels(_text(questions[0].description)) == []
        assert len(questions) == len(HASHES)
        for q in questions[1:]:
            text = _text(q.description)
            assert hint_levels(text) == list(LEVELS), _text(q.title)
            assert [text.count(f"**Hint {n}.**") for n in LEVELS] == [1, 1, 1], _text(q.title)

    def test_a_student_is_shown_the_levels_taken_and_no_solution(self, lab, data, tmp_pub_dir):
        # the texts of a project in instructor mode hold everything: what is cut for a student is seen
        _, questions = _questions(lab, data, instructor=True)
        for q in questions[1:]:
            text = _text(q.description)
            assert '**Solution.**' in text
            for taken in (0, *LEVELS):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert [f"**Hint {n}.**" in shown for n in LEVELS] == [n <= taken for n in LEVELS], _text(q.title)
                assert '**Solution.**' not in shown
                assert keep_fragments(shown, instructor=False, hints=None) == shown

    @pytest.mark.parametrize('name', ['pair-untouched', 'pair-final', 'final'])
    def test_the_hints_are_free(self, lab, tmp_pub_dir, name):
        # a recorded evaluation graded with every level of every question taken: the same grade on each element
        capture = _capture(name)
        data = _data_of(lab, capture)
        _, questions = _questions(lab, data)
        taken = [entry(q.question_hash, n) for q in questions[1:] for n in LEVELS]
        assert len(taken) == 3 * (len(HASHES) - 1)
        plain, hinted = _replay(lab, capture, answers='final'), _replay(lab, capture, answers='final', hints=taken)
        assert _grades(hinted) == _grades(plain) and _totals(hinted) == _totals(plain)
        assert getattr(hinted, '_hints_text', None) is None


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------

# what a given project must not show: the work of another part
GIVEN_NEVER = ('networks_advanced', 'validation', 'for_each', 'terraform.workspace', 'sensitive', 'encryption',
               'import {', 'moved {', 'removed {', 'output "', 'locals {', 'module "')


class TestInitial:
    def test_machines_and_the_cli_configuration(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'infra')
        assert files[th.CLI_CONFIG_FILE] == th.cli_config()
        assert files['/etc/resolv.conf'] == 'nameserver 127.0.0.1\n'
        for machine in lab.MACHINES:
            hosts = _files(ops, machine)['/etc/hosts']
            assert f"{data.ip('infra')}" in hosts and 'infra' in hosts and 'client' in hosts
        assert 'def ' in files[f"{lab.APP_DIR}/app.py"] and files[f"{lab.APP_DIR}/Dockerfile"] == lab.APP_DOCKERFILE
        commands = _cmds(ops, 'infra')
        assert any(dh.LOAD_CMD in c for c in commands)
        assert any(f"docker build -q -t {lab.APP_IMAGE} {lab.APP_DIR}" in c for c in commands)
        assert not _cmds(ops, 'client', step=3) and not _cmds(ops, 'client', step=4)

    def test_four_parts_start_from_an_empty_directory(self, lab, ns):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'infra')
        for key in ('part1', 'part2', 'part3', 'part5'):
            assert not [p for p in files if p.startswith(lab.DIRS[key] + '/')], key
            assert not any(f"cd {lab.DIRS[key]} " in c for c in _cmds(ops, 'infra')), key
        assert any(all(d in c for d in lab.DIRS.values()) and c.startswith('mkdir -p ') for c in _cmds(ops, 'infra'))

    def test_a_given_project_never_shows_the_work_of_another_part(self, lab, ns):
        versions = _file_versions(_state_ops(ns, 'initial'), 'infra')
        given = {path: [text for _step, text in texts] for path, texts in versions.items()
                 if path.startswith(lab.ROOT + '/')}
        assert {path.split('/')[3] for path in given} == {'state', 'secrets', 'repair', 'refactor'}
        for path, texts in given.items():
            for text in texts:
                assert text.startswith(th.REQUIRED_PROVIDERS), path
                assert [word for word in GIVEN_NEVER if word in text] == [], path
                assert text.count('{') == text.count('}'), path

    def test_part4_the_changes_made_by_hand(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        given = _files(ops, 'infra')[f"{lab.DIRS['part4']}/main.tf"]
        assert 'restart = "unless-stopped"' in given and 'memory' not in given and data.legacy_net not in given
        by_hand = "\n".join(_cmds(ops, 'infra', step=4))
        assert (f"docker update --restart=no --memory {data.memory_mb}m --memory-swap {data.memory_mb}m "
                f"{data.api}") in by_hand
        assert f"docker network create --subnet {data.nets.legacy} {data.legacy_net}" in by_hand
        assert f"> {lab.NET_ID_FILE}" in by_hand
        assert f"docker run -d --name {data.tenant} --network {data.legacy_net} " in by_hand
        assert f"docker exec {data.api} sh -c 'echo {data.marker4} > {lab.MARKER_PATH}'" in by_hand

    def test_part6_the_license_key_is_in_no_file(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        for path, versions in _file_versions(ops).items():
            assert all(data.license_key not in text for _step, text in versions), path
        with_key = [c for c in _cmds(ops) if data.license_key in c]
        assert len(with_key) == 1 and with_key[0] in _cmds(ops, 'infra', step=4)
        assert f"TF_VAR_license_key={data.license_key}" in with_key[0] and ' apply ' in with_key[0]
        # a first apply with another value at step 3: the second leaves a backup of the state
        first = [c for c in _cmds(ops, 'infra', step=3) if 'TF_VAR_license_key=' in c]
        assert len(first) == 1 and f"cd {lab.DIRS['part6']} " in first[0]
        given = _files(ops, 'infra')[f"{lab.DIRS['part6']}/main.tf"]
        assert f'"--requirepass", "{data.redis_password}"]' in given
        assert data.passphrase not in given and data.other_password not in given

    def test_part7_the_apply_left_waiting_then_the_broken_files(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        path = f"{lab.DIRS['part7']}/main.tf"
        versions = _file_versions(ops, 'infra')[path]
        assert [step for step, _text_ in versions] == [3, 4, 5]
        applied, waiting, broken = (text for _step, text in versions)
        assert f"external = {data.port7_old}" in applied and 'APP_VERSION' not in applied
        assert f"external = {data.port7_old}" in waiting and '"APP_VERSION=2"' in waiting
        assert f"external = {data.port7_taken}" in broken
        assert 'docker_image.application.image_id' in broken and 'environment = [' in broken
        assert data.worker not in applied and data.worker not in waiting and str(data.port7_alt) not in broken
        holder = th.holder_start_cmd(lab.DIRS['part7'], lab.HOLDER_RECORD, lab.HOLDER_LOG)
        assert holder in _cmds(ops, 'infra', step=4)
        assert any(f"docker run -d --name {data.squatter} -p {data.port7_taken}:80 nginx:alpine" in c
                   for c in _cmds(ops, 'infra', step=5))

    def test_bonus_the_two_containers_and_their_data(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'infra')
        main = files[f"{lab.DIRS['bonus']}/main.tf"]
        assert 'resource "docker_container" "old"' in main and f'name  = "{data.front}"' in main
        assert 'resource "docker_container" "archive"' in main and f'name  = "{data.archive}"' in main
        assert files[f"{lab.DIRS['bonus']}/{lab.UNIT_DIR}/main.tf"] == lab.UNIT_MODULE
        by_hand = "\n".join(_cmds(ops, 'infra', step=4))
        assert f"echo {data.marker_front} > {lab.MARKER_PATH}" in by_hand
        assert f"echo {data.marker_archive} > {lab.MARKER_PATH}" in by_hand

    def test_the_given_projects_are_applied_before_anything_is_done_by_hand(self, lab, ns):
        ops = _state_ops(ns, 'initial')
        step3 = _cmds(ops, 'infra', step=3)
        for key in ('part4', 'part6', 'part7', 'bonus'):
            assert th.init_cmd(lab.DIRS[key]) in step3
            assert any(c.startswith(f"cd {lab.DIRS[key]} ") and ' apply ' in c for c in step3), key


class TestStates:
    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_a_solve_state_runs_the_solution_of_its_part(self, lab, ns, data, part):
        ops = _state_ops(ns, STATES[part])
        assert {machine for (_step, machine) in ops} == {'infra'}
        [(path, script)] = _files(ops).items()
        key = DIR_KEYS[part]
        assert path == f"{lab.SOLVE_DIR}/{key}.sh"
        assert script == "\n".join(getattr(lab, SOLUTIONS[part])(data)) + "\n"
        assert script.startswith(f"cd {lab.DIRS[key]}\n")
        assert [d for k, d in lab.DIRS.items() if k != key and d in script] == []
        [command] = _cmds(ops)
        assert command.startswith(f"sh {path} ") and command.endswith(f"rm -f {path}")

    def test_final_is_every_part(self, lab, ns, data):
        ops = _state_ops(ns, 'final')
        scripts = _files(ops)
        assert list(scripts) == [f"{lab.SOLVE_DIR}/{DIR_KEYS[part]}.sh" for part in POINTS]
        for part in POINTS:
            assert scripts[f"{lab.SOLVE_DIR}/{DIR_KEYS[part]}.sh"] == _files(_state_ops(ns, STATES[part]))[
                f"{lab.SOLVE_DIR}/{DIR_KEYS[part]}.sh"]

    def test_which_states_a_student_may_apply(self, lab):
        allowed = {name for name in dir(lab.NetScheme)
                   if getattr(getattr(lab.NetScheme, name), '_is_sre_state', False)
                   and getattr(lab.NetScheme, name)._sre_state_user_allowed}
        assert allowed == {'restore_images'}

    def test_restore_images_changes_no_project(self, lab, ns):
        ops = _state_ops(ns, 'restore_images')
        assert not any(lab.ROOT in c for c in _cmds(ops)) and not any(lab.ROOT in p for p in _files(ops))
        assert any(dh.LOAD_CMD in c for c in _cmds(ops))


class TestSolutions:
    def test_solutions_are_plain_shell(self, lab, data):
        for part in POINTS:
            script = "\n".join(getattr(lab, SOLUTIONS[part])(data)) + "\n"
            done = subprocess.run(['sh', '-n'], input=script, capture_output=True, text=True, timeout=20)
            assert done.returncode == 0, (part, done.stderr)

    def test_files_of_the_solutions(self, lab, data):
        files = {'part1': lab.first_files, 'part2': lab.variables_files, 'part3': lab.modules_files,
                 'part4': lab.state_files, 'part5': lab.environments_files, 'part6': lab.secrets_files,
                 'bonus_refactor': lab.refactor_files}
        for part, function in files.items():
            for path, text in function(data).items():
                assert text.count('{') == text.count('}') and text.endswith('\n'), (part, path)
                assert '@' not in text, (part, path)          # a placeholder of the lab left in a file
        assert '@' not in lab.repair_main(data, 'fixed')

    def test_part2_values(self, lab, data):
        files = lab.variables_files(data)
        assert th.tfvars_values(files['terraform.tfvars']) == {'color': data.color, 'port': str(data.port2)}
        for color in data.colors:
            assert f'"{color}"' in files['variables.tf']
        assert data.bad_color not in files['variables.tf']
        script = "\n".join(lab.sol_part2(data))
        assert f"-var 'color={data.colors[1]}'" in script and f"-var 'color={data.bad_color}'" in script

    def test_part4_adopts_the_memory_and_imports_the_network_as_it_is(self, lab, data):
        files = lab.state_files(data)
        assert f"memory      = {data.memory_mb}\n" in files['main.tf']
        assert f"memory_swap = {data.memory_mb}\n" in files['main.tf']
        assert 'restart     = "unless-stopped"' in files['main.tf']
        assert f'id = "{data.legacy_net}"' in files['legacy.tf']
        assert f'subnet  = "{data.nets.legacy}"' in files['legacy.tf']
        assert f'gateway = "{data.legacy_gateway}"' in files['legacy.tf']

    def test_part6_reads_the_license_key_and_writes_no_secret(self, lab, data):
        script = "\n".join(lab.sol_part6(data))
        assert data.license_key not in script
        assert f'export TF_VAR_license_key="$({lab.license_key_cmd()})"' in script
        for text in lab.secrets_files(data).values():
            assert data.redis_password not in text and data.passphrase not in text
        assert f"rm -f {th.BACKUP_FILE}" in script

    def test_part7_ends_the_waiting_command_before_anything_else(self, lab, data):
        lines = lab.sol_part7(data)
        assert lines.index('pkill -x tofu') < lines.index('tofu validate') < lines.index('tofu apply -auto-approve')
        assert 'force-unlock' not in "\n".join(lines) and '-lock=false' not in "\n".join(lines)
        fixed = lab.repair_main(data, 'fixed')
        assert f"external = {data.port7_alt}" in fixed and 'docker_image.app.image_id' in fixed
        assert fixed.count('env   = [') == 2 and 'environment' not in fixed

    def test_bonus_moves_one_container_and_forgets_the_other(self, lab, data):
        main = lab.refactor_files(data)['main.tf']
        assert f"from = {lab.OLD_ADDRESS}" in main and f"to   = {lab.FRONT_ADDRESS}" in main
        assert 'from = docker_container.archive' in main and 'destroy = false' in main
        assert f'name  = "{data.front}"' in main and data.archive not in main


# ---------------------------------------------------------------------------
# the grader
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        best = {}
        for e in grade.get_grade_list():
            best[str(e.grade_part)] = best.get(str(e.grade_part), 0) + e.max_grade
            assert e.bonus == (str(e.grade_part) in BONUS_PARTS), e.title
        assert best == POINTS
        titles = [str(e.title) for e in grade.get_grade_list()]
        assert len(titles) == len(set(titles)) == 45

    def test_nothing_scores_zero(self, lab, data, tmp_pub_dir):
        assert _totals(_simulate(lab, data, _nothing)) == (0, 0)
        assert _totals(_simulate(lab, data, _nothing, answers='final')) == (3, 0)     # the typed answer alone

    def test_everything_is_asked_at_the_first_step(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        assert set(grade.get_tests()) == {('infra', 1), ('client', 1)} and grade.max_step == 1
        assert len(grade.get_tests()[('client', 1)]) == 8          # one page per published port
        # one probe per directory, two more for the workspaces, and the snapshot, the facts, the raw state
        # and the scan of part 6
        assert len(grade.get_tests()[('infra', 1)]) == 8 + 2 + 4

    def test_the_grader_changes_nothing(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        for (command, _timeout) in grade.get_tests()[('infra', 1)]:
            for verb in re.findall(r'\btofu ([a-z-]+(?: [a-z]+)?)', command):
                assert verb.split()[0] in ('show', 'output', 'validate', 'plan', 'workspace'), verb
                assert verb != 'workspace select' and verb != 'workspace new'
            assert ' apply' not in command and 'destroy' not in command and 'force-unlock' not in command
            if 'tofu plan' in command:
                assert command.count('tofu plan') == command.count('-lock=false')

    def test_each_fact_ends_its_own_line(self, lab, data, tmp_pub_dir):
        # a terraform.tfvars without a final newline must not take the mark of the next fact with it
        grade = _simulate(lab, data, _nothing)
        [facts] = [c for (c, _t) in grade.get_tests()[('infra', 1)] if _is_facts(c)]
        assert facts.count(dh.BLOCK_MARK) == facts.count('; echo; } 2>&1') == len(FACT_PARTS)
        done = subprocess.run(['sh', '-c', dh.blocks_cmd({'a': "printf 'x = 1'; echo", 'b': "printf y; echo"})],
                              capture_output=True, text=True, timeout=20)
        assert dh.parse_blocks(done.stdout) == {'a': 'x = 1', 'b': 'y'}

    def test_the_secrets_of_part6_travel_encoded(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        scans = [c for (c, _t) in grade.get_tests()[('infra', 1)] if "echo 'scan done'" in c]
        assert len(scans) == 1 and data.redis_password not in scans[0] and data.license_key not in scans[0]


# ---------------------------------------------------------------------------
# the recorded evaluations
# ---------------------------------------------------------------------------


class TestReplay:
    def test_untouched(self, lab, tmp_pub_dir):
        for name in ('untouched', 'pair-untouched'):
            grade = _replay(lab, _capture(name))
            assert _totals(grade) == (0, 0), sorted(t for t, (g, _m) in _grades(grade).items() if g)

    def test_final(self, lab, tmp_pub_dir):
        for name in ('final', 'pair-final'):
            grade = _replay(lab, _capture(name), answers='final')
            assert _totals(grade) == (TOTAL, BONUS), sorted(_lost(grade))

    def test_final_without_the_form_loses_its_answer_alone(self, lab, tmp_pub_dir):
        assert _lost(_replay(lab, _capture('final'))) == {'secrets_license_answer'}

    def test_recorded_totals(self, lab, tmp_pub_dir):
        for name, total in (('untouched', [0, 0]), ('final', [TOTAL, BONUS]), ('pair-untouched', [0, 0]),
                            ('pair-final', [TOTAL, BONUS])):
            assert [int(v) for v in _capture(name)['total']] == total, name

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_each_solve_state_gives_its_part_alone(self, lab, part, tmp_pub_dir):
        state = STATES[part]
        grade = _replay(lab, _capture(state), answers=state)
        parts = _parts(grade)
        assert parts[part] == _expected(part), sorted(_lost(grade))
        assert all(value == (0, 0) for name, value in parts.items() if name != part), parts

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_one_part_alone_and_all_but_one(self, lab, part, tmp_pub_dir):
        data = _data_of(lab, _capture('pair-final'))
        # the answer of the form goes with part 6
        alone = _simulate(lab, data, _outputs_of(_mixed(lab, {part})), answers='final' if part == 'part6' else None)
        assert _parts(alone)[part] == _expected(part), sorted(_lost(alone))
        assert _totals(alone) == _expected(part)
        rest = _simulate(lab, data, _outputs_of(_mixed(lab, set(POINTS) - {part})),
                         answers=None if part == 'part6' else 'final')
        assert _parts(rest)[part] == (0, 0)
        assert _totals(rest) == (TOTAL - _expected(part)[0], BONUS - _expected(part)[1])

    def test_mixing_everything_is_the_evaluation_itself(self, lab, tmp_pub_dir):
        data = _data_of(lab, _capture('pair-final'))
        assert _totals(_simulate(lab, data, _outputs_of(_mixed(lab, set(POINTS))), answers='final')) == (TOTAL, BONUS)
        assert _totals(_simulate(lab, data, _outputs_of(_mixed(lab, set())))) == (0, 0)


class TestMistakes:
    """`pair-final` changed the way a mistake of a student changes what the grader reads."""

    def _final(self, lab):
        capture = _capture('pair-final')
        return capture, _data_of(lab, capture)

    def _lost(self, lab, capture, data, answers='final'):
        return _lost(_simulate(lab, data, _outputs_of(capture), answers=answers))

    def test_part4_the_files_applied_as_given(self, lab, tmp_pub_dir):
        # the restart policy is back, the memory limit is still on the container, the plan still wants to
        # remove it and the network is not imported: the restart policy alone is paid
        capture = _mixed(lab, set(POINTS) - {'part4'})
        data = _data_of(lab, capture)

        def back(container):
            container['HostConfig']['RestartPolicy']['Name'] = 'unless-stopped'
        grade = _simulate(lab, data, _outputs_of(_with_container(capture, data.api, back)), answers='final')
        assert _parts(grade)['part4'] == (3, 0)
        assert _grades(grade)['state_restart'] == (3, 3) and _grades(grade)['state_memory'] == (0, 3)

    def test_part4_a_plan_that_still_changes_the_container(self, lab, tmp_pub_dir):
        capture, data = self._final(lab)
        plan = "rc=2\n  # docker_container.api will be updated in-place\nPlan: 0 to add, 1 to change, 0 to destroy."
        lost = self._lost(lab, _with_probe_block(capture, lab, 'part4', 'plan', plan), data)
        assert lost == {'state_memory', 'state_same_container', 'state_plan'}

    def test_part4_the_container_created_again(self, lab, tmp_pub_dir):
        capture, data = self._final(lab)
        assert self._lost(lab, _with_fact(capture, 'marker4', ''), data) == {'state_same_container'}

    def test_part4_the_network_created_again(self, lab, tmp_pub_dir):
        capture, data = self._final(lab)
        assert self._lost(lab, _with_fact(capture, 'net_id', 'f' * 64), data) == {'state_same_network'}

    def test_part6_another_answer(self, lab, tmp_pub_dir):
        capture, data = self._final(lab)
        for value in ('to-be-given', data.license_key.upper(), ''):
            lost = self._lost(lab, capture, data, answers=_stored({'license_key': value}))
            assert lost == {'secrets_license_answer'}, value
        assert self._lost(lab, capture, data, answers=_stored({'license_key': f" {data.license_key}\n"})) == set()

    def test_part6_the_backup_left_in_clear(self, lab, tmp_pub_dir):
        capture, data = self._final(lab)
        changed = _change(capture, 'infra', lambda c: "echo 'scan done'" in c,
                          lambda out: f"password\t{th.BACKUP_FILE}\nlicense\t{th.BACKUP_FILE}\n" + out)
        assert self._lost(lab, changed, data) == {'secrets_no_clear_copy'}

    def test_part6_the_password_in_a_tfvars_file(self, lab, tmp_pub_dir):
        capture, data = self._final(lab)
        changed = _change(capture, 'infra', lambda c: "echo 'scan done'" in c,
                          lambda out: "password\tterraform.tfvars\n" + out)
        assert self._lost(lab, changed, data) == {'secrets_code', 'secrets_no_clear_copy'}

    def test_part6_a_scan_cut_short_pays_nothing_of_the_files(self, lab, tmp_pub_dir):
        capture, data = self._final(lab)
        changed = _change(capture, 'infra', lambda c: "echo 'scan done'" in c, lambda out: '')
        assert self._lost(lab, changed, data) == {'secrets_code', 'secrets_no_clear_copy'}

    def test_part6_redis_without_its_password(self, lab, tmp_pub_dir):
        capture, data = self._final(lab)
        assert self._lost(lab, _with_fact(capture, 'redis_open', '+PONG'), data) == {'secrets_variable'}

    def test_part7_the_waiting_command_still_there(self, lab, tmp_pub_dir):
        capture, data = self._final(lab)
        assert self._lost(lab, _with_fact(capture, 'holder', 'alive'), data) == {'repair_lock'}
        capture, data = self._final(lab)
        assert self._lost(lab, _with_fact(capture, 'holder', 'none'), data) == {'repair_lock'}

    def test_part7_the_container_of_the_other_team_removed(self, lab, tmp_pub_dir):
        capture, data = self._final(lab)

        def stopped(container):
            container['Running'], container['Status'] = False, 'exited'
        lost = self._lost(lab, _with_container(capture, data.squatter, stopped), data)
        assert lost == {'repair_plan'}

    def test_bonus_the_front_created_again(self, lab, tmp_pub_dir):
        capture, data = self._final(lab)
        lost = self._lost(lab, _with_fact(capture, 'marker_front', ''), data)
        assert lost == {'refactor_kept', 'refactor_forgotten'}

    def test_bonus_the_archive_destroyed(self, lab, tmp_pub_dir):
        capture, data = self._final(lab)
        assert self._lost(lab, _with_fact(capture, 'marker_archive', ''), data) == {'refactor_forgotten'}


# ---------------------------------------------------------------------------
# one changed fact, and exactly the elements it costs
# ---------------------------------------------------------------------------

PLAN_WITH_A_CHANGE = "rc=2\n  # docker_image.app will be updated in-place\nPlan: 0 to add, 1 to change, 0 to destroy."
PLAN_ACCEPTED = "rc=2\n  # docker_container.app must be replaced\nPlan: 1 to add, 0 to change, 1 to destroy."
PLAN_FAILED = "rc=1\nError: Unsupported argument"


def _probe_of(lab, part, workspace=None):
    """The probe of the directory of *part*: the one of the workspace in use, or the one of *workspace*."""
    directory = lab.DIRS[DIR_KEYS[part]]
    guard = f"[ -d {th.WORKSPACES_DIR}/"

    def select(command):
        if not command.startswith(f"if ! cd {directory} "):
            return False
        return guard not in command if workspace is None else f"{guard}{workspace} ]" in command
    return select


def _with_probe(capture, lab, part, block, change, workspace=None):
    """*capture* whose probe of *part* has its block *block* given to *change*; None removes the block."""
    def edit(out):
        blocks = dh.parse_blocks(out)
        assert block in blocks
        value = change(blocks[block]) if callable(change) else change
        if value is None:
            del blocks[block]
        else:
            blocks[block] = value
        return ''.join(f"{dh.BLOCK_MARK}{k}\n{v}\n" for k, v in blocks.items())
    return _change(capture, 'infra', _probe_of(lab, part, workspace), edit)


def _resource(name=None, address=None, change=None):
    """A change of the block `show`: the one resource that Docker calls *name*, or of *address*, given to
    *change*, or taken out of the state without one."""
    def edit(text):
        resources = json.loads(text)
        found = [r for r in resources
                 if (r['values'].get('name') == name if address is None else r['address'] == address)]
        assert len(found) == 1, (name, address)
        if change is None:
            resources.remove(found[0])
        else:
            change(found[0])
        return json.dumps(resources, separators=(',', ':'))
    return edit


def _stopped(container):
    container['Running'], container['Status'] = False, 'exited'


def _on_port(port):
    def change(container):
        seen = 0
        for table in (container['Ports'], container['HostConfig']['PortBindings']):
            for bindings in table.values():
                for binding in bindings:
                    binding['HostPort'] = str(port)
                    seen += 1
        assert seen
    return change


def _off(network):
    def change(container):
        del container['Networks'][network]
    return change


def _with_env(name, value):
    def change(container):
        env = container['Config']['Env']
        found = [i for i, item in enumerate(env) if item.startswith(f"{name}=")]
        assert len(found) == 1, name
        env[found[0]] = f"{name}={value}"
    return change


def _with_page(capture, port, **changes):
    """*capture* where the page of the port *port* of infra answers its document with *changes*."""
    def edit(out):
        lines = out.split('\n')
        found = [i for i, line in enumerate(lines) if line.startswith('{')]
        assert len(found) == 1
        lines[found[0]] = json.dumps({**json.loads(lines[found[0]]), **changes})
        return '\n'.join(lines)
    return _change(capture, 'client', lambda command: f"http://infra:{port}/" in command, edit)


def _without_network(capture, name):
    """*capture* whose snapshot of the Docker daemon has no network *name*."""
    def edit(out):
        sections, seen = _sections(out), 0
        for mark, lines in sections:
            if mark[len(dh.SECTION_MARK):] == 'networks':
                kept = [line for line in lines if json.loads(line)['Name'] != name]
                seen += len(lines) - len(kept)
                lines[:] = kept
        assert seen == 1, name
        return _join(sections)
    return _change(capture, 'infra', lambda command: command == dh.snapshot_cmd(), edit)


def _with_raw_state(capture, lab, change):
    """*capture* whose description of the state file of part 6 went through *change* (None: the file is gone)."""
    directory = lab.DIRS['part6']

    def edit(out):
        lines = out.splitlines()
        found = [i for i, line in enumerate(lines) if json.loads(line)['file'] == th.STATE_FILE]
        assert len(found) == 1
        doc = json.loads(lines[found[0]])
        lines[found[0]] = json.dumps({'file': th.STATE_FILE, 'missing': True} if change is None else change(doc))
        return ''.join(f"{line}\n" for line in lines)
    return _change(capture, 'infra', lambda command: command == th.raw_state_cmd(directory), edit)


class TestOneFactAtATime:
    """`pair-final` with one fact changed loses the elements that fact is for, and no other."""

    @pytest.fixture
    def final(self, lab, tmp_pub_dir):
        capture = _capture('pair-final')
        return capture, _data_of(lab, capture)

    @staticmethod
    def _lost(lab, capture, data):
        return _lost(_simulate(lab, data, _outputs_of(capture), answers='final'))

    # -- part 1 -------------------------------------------------------------------------------

    def test_part1_a_project_never_initialised(self, lab, final):
        capture, data = final
        assert self._lost(lab, _with_probe(capture, lab, 'part1', 'lock', ''), data) == {'first_init'}

    def test_part1_a_network_made_by_hand(self, lab, final):
        capture, data = final
        changed = _with_probe(capture, lab, 'part1', 'show', _resource(data.net1))
        assert self._lost(lab, changed, data) == {'first_network', 'first_plan'}

    @pytest.mark.parametrize('which', ['web1', 'cache1'])
    def test_part1_a_container_outside_the_network(self, lab, final, which):
        capture, data = final
        changed = _with_container(capture, getattr(data, which), _off(data.net1))
        assert self._lost(lab, changed, data) == {'first_network'}

    def test_part1_the_application_started_by_hand(self, lab, final):
        capture, data = final
        changed = _with_probe(capture, lab, 'part1', 'show', _resource(data.web1))
        assert self._lost(lab, changed, data) == {'first_containers', 'first_port', 'first_page', 'first_plan'}

    def test_part1_redis_started_by_hand(self, lab, final):
        capture, data = final
        changed = _with_probe(capture, lab, 'part1', 'show', _resource(data.cache1))
        assert self._lost(lab, changed, data) == {'first_containers', 'first_plan'}

    @pytest.mark.parametrize('which', ['web1', 'cache1'])
    def test_part1_a_container_that_stopped(self, lab, final, which):
        capture, data = final
        changed = _with_container(capture, getattr(data, which), _stopped)
        assert self._lost(lab, changed, data) == {'first_containers'}

    def test_part1_another_port(self, lab, final):
        capture, data = final
        changed = _with_container(capture, data.web1, _on_port(data.port1 + 1))
        assert self._lost(lab, changed, data) == {'first_port'}

    @pytest.mark.parametrize('changes', [{'service': 'another'}, {'store': 'memory'}])
    def test_part1_another_page(self, lab, final, changes):
        capture, data = final
        assert self._lost(lab, _with_page(capture, data.port1, **changes), data) == {'first_page'}

    def test_part1_a_plan_with_a_change(self, lab, final):
        capture, data = final
        changed = _with_probe(capture, lab, 'part1', 'plan', PLAN_WITH_A_CHANGE)
        assert self._lost(lab, changed, data) == {'first_plan'}

    # -- part 2 -------------------------------------------------------------------------------

    @pytest.mark.parametrize('key', ['container_name', 'url'])
    def test_part2_an_output_with_another_value(self, lab, final, key):
        capture, data = final

        def change(text):
            outputs = json.loads(text)
            outputs[key] += 'x'
            return json.dumps(outputs)
        changed = _with_probe(capture, lab, 'part2', 'output', change)
        assert self._lost(lab, changed, data) == {'variables_outputs'}

    def test_part2_the_container_started_by_hand(self, lab, final):
        capture, data = final
        changed = _with_probe(capture, lab, 'part2', 'show', _resource(data.name2))
        assert self._lost(lab, changed, data) == {'variables_container', 'variables_page', 'variables_tfvars',
                                                  'variables_other_color'}

    def test_part2_a_container_that_stopped_or_on_another_port(self, lab, final):
        capture, data = final
        assert self._lost(lab, _with_container(capture, data.name2, _stopped), data) == {'variables_container'}
        capture = _capture('pair-final')
        changed = _with_container(capture, data.name2, _on_port(data.port2 + 1))
        assert self._lost(lab, changed, data) == {'variables_container'}

    def test_part2_another_colour(self, lab, final):
        capture, data = final
        other = data.colors[1]
        assert self._lost(lab, _with_page(capture, data.port2, color=other), data) == {'variables_page'}
        capture = _capture('pair-final')
        changed = _with_container(capture, data.name2, _with_env('APP_COLOR', other))
        assert self._lost(lab, changed, data) == {'variables_page'}

    def test_part2_values_given_on_the_command_line(self, lab, final):
        # the container is right, but terraform.tfvars does not hold the value: a plan without -var differs
        capture, data = final
        for text in (f'port = {data.port2}\n', f'color = "{data.color}"\n',
                     f'color = "{data.colors[1]}"\nport = {data.port2}\n',
                     f'color = "{data.color}"\nport = {data.port2 + 1}\n'):
            changed = _with_fact(_capture('pair-final'), 'tfvars', text)
            assert self._lost(lab, changed, data) == {'variables_tfvars'}, text
        changed = _with_probe(capture, lab, 'part2', 'plan', PLAN_WITH_A_CHANGE)
        assert self._lost(lab, changed, data) == {'variables_tfvars'}

    def test_part2_a_colour_that_is_no_variable(self, lab, final):
        # another value of the variable changes nothing: the colour is written in the resource
        capture, data = final
        changed = _with_probe(capture, lab, 'part2', 'plan:other', "rc=0\nNo changes.")
        assert self._lost(lab, changed, data) == {'variables_other_color'}

    def test_part2_a_probe_cut_before_its_last_plans(self, lab, final):
        capture, data = final
        for key in ('other', 'badcolor', 'badport'):
            capture = _with_probe(capture, lab, 'part2', f'plan:{key}', None)
        assert self._lost(lab, capture, data) == {'variables_other_color', 'variables_color_refused',
                                                  'variables_port_refused'}

    @pytest.mark.parametrize('key, element', [('badcolor', 'variables_color_refused'),
                                              ('badport', 'variables_port_refused')])
    def test_part2_a_forbidden_value(self, lab, final, key, element):
        capture, data = final
        # accepted: no validation; refused for another reason: no validation either
        for plan in (PLAN_ACCEPTED, PLAN_FAILED):
            changed = _with_probe(_capture('pair-final'), lab, 'part2', f'plan:{key}', plan)
            assert self._lost(lab, changed, data) == {element}, plan

    # -- part 3 -------------------------------------------------------------------------------

    def test_part3_another_module(self, lab, final):
        capture, data = final

        def change(text):
            modules = json.loads(text)
            for module in modules['Modules']:
                if module['Key'] == lab.MODULE_CALL:
                    module['Source'] = './modules/other'
            return json.dumps(modules)
        changed = _with_probe(capture, lab, 'part3', 'modules', change)
        assert self._lost(lab, changed, data) == {'modules_module'}

    def test_part3_a_service_outside_the_module(self, lab, final):
        capture, data = final
        service = sorted(data.services)[0]

        def root(resource):
            resource['address'] = f"{resource['type']}.{resource['name']}"
        changed = _with_probe(capture, lab, 'part3', 'show', _resource(data.service_name(service), change=root))
        assert self._lost(lab, changed, data) == {'modules_addresses', 'modules_containers', 'modules_pages',
                                                  'modules_urls'}

    def test_part3_a_service_that_stopped_or_on_another_port(self, lab, final):
        capture, data = final
        for service, port in data.services.items():
            name = data.service_name(service)
            changed = _with_container(_capture('pair-final'), name, _stopped)
            assert self._lost(lab, changed, data) == {'modules_containers'}, service
            changed = _with_container(_capture('pair-final'), name, _on_port(port + 1))
            assert self._lost(lab, changed, data) == {'modules_containers'}, service

    def test_part3_a_page_of_another_service(self, lab, final):
        capture, data = final
        for port in data.services.values():
            changed = _with_page(_capture('pair-final'), port, service='another')
            assert self._lost(lab, changed, data) == {'modules_pages'}, port

    def test_part3_an_output_that_is_not_the_map(self, lab, final):
        capture, data = final

        def change(text):
            outputs = json.loads(text)
            outputs['urls'].pop(sorted(outputs['urls'])[0])
            return json.dumps(outputs)
        changed = _with_probe(capture, lab, 'part3', 'output', change)
        assert self._lost(lab, changed, data) == {'modules_urls'}

    # -- part 4 -------------------------------------------------------------------------------

    def test_part4_a_container_that_stopped_or_without_its_policy(self, lab, final):
        capture, data = final
        assert self._lost(lab, _with_container(capture, data.api, _stopped), data) == {
            'state_restart', 'state_same_container'}

        def no_policy(container):
            container['HostConfig']['RestartPolicy']['Name'] = 'no'
        changed = _with_container(_capture('pair-final'), data.api, no_policy)
        assert self._lost(lab, changed, data) == {'state_restart', 'state_same_container'}

    def test_part4_the_limit_removed_from_the_container(self, lab, final):
        capture, data = final

        def unlimited(container):
            container['HostConfig']['Memory'] = 0
        changed = _with_container(capture, data.api, unlimited)
        assert self._lost(lab, changed, data) == {'state_memory', 'state_same_container', 'state_plan'}

    def test_part4_a_container_out_of_the_state_or_a_plan_that_fails(self, lab, final):
        capture, data = final
        changed = _with_probe(capture, lab, 'part4', 'show', _resource(data.api))
        assert self._lost(lab, changed, data) == {'state_memory', 'state_same_container', 'state_plan'}
        changed = _with_probe(_capture('pair-final'), lab, 'part4', 'plan', PLAN_FAILED)
        assert self._lost(lab, changed, data) == {'state_memory', 'state_same_container', 'state_plan'}

    def test_part4_a_plan_that_changes_something_else(self, lab, final):
        capture, data = final
        changed = _with_probe(capture, lab, 'part4', 'plan', PLAN_WITH_A_CHANGE)
        assert self._lost(lab, changed, data) == {'state_plan'}

    def test_part4_a_network_that_is_not_imported(self, lab, final):
        capture, data = final
        changed = _with_probe(capture, lab, 'part4', 'show', _resource(data.legacy_net))
        assert self._lost(lab, changed, data) == {'state_import', 'state_same_network', 'state_plan'}

    def test_part4_the_network_of_the_other_team(self, lab, final):
        # gone from Docker, or their container stopped or detached: the import did not keep it
        capture, data = final
        assert self._lost(lab, _without_network(capture, data.legacy_net), data) == {'state_same_network'}
        for change in (_stopped, _off(data.legacy_net)):
            changed = _with_container(_capture('pair-final'), data.tenant, change)
            assert self._lost(lab, changed, data) == {'state_same_network'}

    # -- part 5 -------------------------------------------------------------------------------

    def test_part5_a_workspace_that_is_missing(self, lab, final):
        capture, data = final
        missing = sorted(data.environments)[0]

        def change(text):
            kept = [line for line in text.splitlines() if line.strip('* ') != missing]
            assert len(kept) == len(text.splitlines()) - 1
            return "\n".join(kept)
        changed = _with_probe(capture, lab, 'part5', 'workspaces', change)
        assert self._lost(lab, changed, data) == {'environments_workspaces'}

    def test_part5_each_environment(self, lab, final):
        capture, data = final
        for suffix, (environment, port) in zip('ab', data.environments.items()):
            name = data.environment_name(environment)
            state, page = f'environments_state_{suffix}', f'environments_page_{suffix}'
            changed = _with_probe(_capture('pair-final'), lab, 'part5', 'show', _resource(name), workspace=environment)
            assert self._lost(lab, changed, data) == {state, page, 'environments_names', 'environments_plans'}
            for change in (_stopped, _on_port(port + 1)):
                changed = _with_container(_capture('pair-final'), name, change)
                assert self._lost(lab, changed, data) == {state}
            changed = _with_page(_capture('pair-final'), port, service='another')
            assert self._lost(lab, changed, data) == {page}
            changed = _with_container(_capture('pair-final'), name, _with_env('APP_NAME', 'another'))
            assert self._lost(lab, changed, data) == {'environments_names'}
            changed = _with_probe(_capture('pair-final'), lab, 'part5', 'plan', PLAN_WITH_A_CHANGE,
                                  workspace=environment)
            assert self._lost(lab, changed, data) == {'environments_plans'}

    # -- part 6 -------------------------------------------------------------------------------

    ALL_BUT_THE_ANSWER = {'secrets_sensitive', 'secrets_variable', 'secrets_code', 'secrets_encrypted',
                          'secrets_no_clear_copy'}

    def test_part6_a_state_that_cannot_be_read(self, lab, final):
        # without the passphrase nothing of the state is read: only the typed answer is left
        capture, data = final
        changed = _with_probe(capture, lab, 'part6', 'show', _resource(data.cache6))
        assert self._lost(lab, changed, data) == self.ALL_BUT_THE_ANSWER
        changed = _with_probe(_capture('pair-final'), lab, 'part6', 'show', _resource(address=lab.LICENSE_ADDRESS))
        assert self._lost(lab, changed, data) == self.ALL_BUT_THE_ANSWER

    def test_part6_a_value_that_is_not_marked(self, lab, final):
        capture, data = final

        def clear_command(resource):
            resource['sensitive']['command'] = [False, False, False]

        def clear_input(resource):
            resource['sensitive'] = {}
        changed = _with_probe(capture, lab, 'part6', 'show', _resource(data.cache6, change=clear_command))
        assert self._lost(lab, changed, data) == {'secrets_sensitive'}
        changed = _with_probe(_capture('pair-final'), lab, 'part6', 'show',
                              _resource(address=lab.LICENSE_ADDRESS, change=clear_input))
        assert self._lost(lab, changed, data) == {'secrets_sensitive'}

    def test_part6_a_password_that_is_no_variable(self, lab, final):
        capture, data = final
        changed = _with_probe(capture, lab, 'part6', 'plan:password', "rc=0\nNo changes.")
        assert self._lost(lab, changed, data) == {'secrets_variable', 'secrets_code'}
        changed = _with_probe(_capture('pair-final'), lab, 'part6', 'plan:password', None)
        assert self._lost(lab, changed, data) == {'secrets_variable', 'secrets_code'}

    def test_part6_redis_with_another_password(self, lab, final):
        capture, data = final
        changed = _with_fact(capture, 'redis_auth', '-WRONGPASS invalid username-password pair')
        assert self._lost(lab, changed, data) == {'secrets_variable'}

    def test_part6_a_state_in_clear_or_gone(self, lab, final):
        capture, data = final

        def clear(doc):
            return {'file': doc['file'], 'keys': ['lineage', 'resources', 'serial', 'version'], 'providers': []}

        def another_provider(doc):
            return {**doc, 'providers': ['key_provider.openbao.main']}

        def named_only(doc):
            # the provider named in the file, the resources still readable in it
            return {**doc, 'keys': ['lineage', 'meta', 'resources', 'serial', 'version']}
        for change in (None, clear, another_provider, named_only):
            changed = _with_raw_state(_capture('pair-final'), lab, change)
            assert self._lost(lab, changed, data) == {'secrets_encrypted', 'secrets_no_clear_copy'}

    def test_part6_a_plan_with_a_change(self, lab, final):
        capture, data = final
        changed = _with_probe(capture, lab, 'part6', 'plan', PLAN_WITH_A_CHANGE)
        assert self._lost(lab, changed, data) == {'secrets_no_clear_copy'}

    # -- part 7 -------------------------------------------------------------------------------

    def test_part7_a_project_that_does_not_validate(self, lab, final):
        capture, data = final
        changed = _with_probe(capture, lab, 'part7', 'validate', '{"valid":false,"errors":["Unsupported argument"]}')
        assert self._lost(lab, changed, data) == {'repair_valid'}

    def test_part7_the_portal(self, lab, final):
        capture, data = final
        lost = {'repair_portal', 'repair_plan'}
        changed = _with_probe(capture, lab, 'part7', 'show', _resource(data.portal))
        assert self._lost(lab, changed, data) == lost
        for change in (_stopped, _on_port(data.port7_old)):
            changed = _with_container(_capture('pair-final'), data.portal, change)
            assert self._lost(lab, changed, data) == lost
        changed = _with_page(_capture('pair-final'), data.port7_alt, service='another')
        assert self._lost(lab, changed, data) == lost

    def test_part7_the_worker(self, lab, final):
        capture, data = final
        lost = {'repair_worker', 'repair_plan'}
        changed = _with_probe(capture, lab, 'part7', 'show', _resource(data.worker))
        assert self._lost(lab, changed, data) == lost
        for change in (_stopped, _with_env('APP_NAME', 'another')):
            changed = _with_container(_capture('pair-final'), data.worker, change)
            assert self._lost(lab, changed, data) == lost

    def test_part7_a_plan_with_a_change_or_the_other_team_moved(self, lab, final):
        capture, data = final
        changed = _with_probe(capture, lab, 'part7', 'plan', PLAN_WITH_A_CHANGE)
        assert self._lost(lab, changed, data) == {'repair_plan'}
        changed = _with_container(_capture('pair-final'), data.squatter, _on_port(data.port7_taken + 1))
        assert self._lost(lab, changed, data) == {'repair_plan'}

    # -- bonus --------------------------------------------------------------------------------

    def test_bonus_a_front_that_did_not_move(self, lab, final):
        capture, data = final
        everything = {'refactor_moved', 'refactor_kept', 'refactor_forgotten'}

        def old(resource):
            resource['address'] = lab.OLD_ADDRESS

        def another(resource):
            resource['values']['name'] = 'another'

        def both(text):
            resources = json.loads(text)
            front = next(r for r in resources if r['address'] == lab.FRONT_ADDRESS)
            resources.append({**copy.deepcopy(front), 'address': lab.OLD_ADDRESS})
            return json.dumps(resources, separators=(',', ':'))
        for change in (_resource(address=lab.FRONT_ADDRESS, change=old),
                       _resource(address=lab.FRONT_ADDRESS, change=another), both):
            changed = _with_probe(_capture('pair-final'), lab, 'bonus_refactor', 'show', change)
            assert self._lost(lab, changed, data) == everything

    def test_bonus_a_front_that_stopped(self, lab, final):
        capture, data = final
        changed = _with_container(capture, data.front, _stopped)
        assert self._lost(lab, changed, data) == {'refactor_kept', 'refactor_forgotten'}

    def test_bonus_an_archive_still_managed_or_stopped(self, lab, final):
        capture, data = final

        def managed(text):
            resources = json.loads(text)
            front = next(r for r in resources if r['address'] == lab.FRONT_ADDRESS)
            kept = copy.deepcopy(front)
            kept['address'], kept['name'] = 'docker_container.archive', 'archive'
            kept['values']['name'] = data.archive
            resources.append(kept)
            return json.dumps(resources, separators=(',', ':'))
        changed = _with_probe(capture, lab, 'bonus_refactor', 'show', managed)
        assert self._lost(lab, changed, data) == {'refactor_forgotten'}
        changed = _with_container(_capture('pair-final'), data.archive, _stopped)
        assert self._lost(lab, changed, data) == {'refactor_forgotten'}

    def test_bonus_a_plan_with_a_change(self, lab, final):
        capture, data = final
        changed = _with_probe(capture, lab, 'bonus_refactor', 'plan', PLAN_WITH_A_CHANGE)
        assert self._lost(lab, changed, data) == {'refactor_forgotten'}
