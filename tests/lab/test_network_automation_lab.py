"""The network automation lab (lab/sre/_DRAFT_misc/network-automation.py) without Docker.

The grading tests replay two evaluations of ONE real project (tests/mock_data/network-automation/: FRR 10.3 in lab
machines, netdev13 1.66, Kathara, 2026-12-29): untouched, then after `final`.  The tool of the evaluation prints one JSON
document with one key per program and every other command belongs to one part, so the tests mix the two part by part.
`programs.json` holds the document of the same tool, on the same project, for six other sets of programs: five with one
mistake per program, and one written in another way that is right.
"""
import ast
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

import netauto  # noqa: E402
from frr import parse_frr_config  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'network-automation.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'network-automation'

ELEMENTS = {
    'part1': {'neighbors_down': 5, 'neighbors_missing': 4, 'neighbors_unreachable': 4, 'neighbors_status': 3},
    'part2': {'render_files': 6, 'render_options': 3, 'render_refused': 3, 'pods_sessions': 5, 'pods_routes': 3},
    'part3': {'edge_networks': 4, 'edge_nothing_lost': 4, 'edge_agrees': 3, 'edge_sessions': 3},
    'part4': {'change_kept': 5, 'change_unchanged': 2, 'change_lost': 5, 'change_late': 4, 'change_refused': 4},
    'part5': {'drift_found': 5, 'drift_no_false_alarm': 3, 'drift_goes_on': 2, 'drift_fixed': 4},
    'part6': {'rollout_checked': 3, 'rollout_in_order': 5, 'rollout_put_back': 4, 'rollout_stopped': 4,
              'rollout_resumed': 4},
    'bonus_git': {'backup_saved': 2, 'backup_quiet': 2, 'backup_change': 2},
    'bonus_confirmed': {'confirmed_kept': 3, 'confirmed_back': 5},
    'bonus_parallel': {'survey_lines': 2, 'survey_in_time': 2},
}
POINTS = {part: sum(elements.values()) for part, elements in ELEMENTS.items()}
TOTAL = sum(v for k, v in POINTS.items() if not k.startswith('bonus'))              # 104
BONUS = sum(v for k, v in POINTS.items() if k.startswith('bonus'))                  # 18
STATES = {part: f'solve_{part}' for part in POINTS}
HASHES = {
    'Network automation: this session': '4467c375cd7e972c',
    'neighbors.py: which sessions are down?': 'fff326edef4f1b3f',
    'render.py and its template': '3ebdb43e9b9367eb',
    'frr-reload.py, by hand': '67f2d221c3adc6b1',
    'change.py: check, or go back': '6516c505e7b15656',
    'drift.py: who was changed by hand?': 'e9c07b3c84280b24',
    'rollout.py: stop before it is everywhere': '7bb9513b5ba63c0d',
    'Bonus: backup.py': '990b4b6a23510e47',
    'Bonus: confirmed.py': '0a4d991d1f10488c',
    'Bonus: survey.py': '36b07f5a99366496',
}
PART_HASHES = dict(zip(POINTS, list(HASHES.values())[1:]))
# the part each key of the document of the tool belongs to, and each machine that is read outside it
PROBE_PARTS = {'neighbors': 'part1', 'render': 'part2', 'change': 'part4', 'drift': 'part5', 'rollout': 'part6',
               'backup': 'bonus_git', 'confirmed': 'bonus_confirmed', 'survey': 'bonus_parallel'}
MACHINE_PARTS = {'pod1': 'part2', 'pod2': 'part2', 'pod3': 'part2', 'edge': 'part3', 'isp': 'part3', 'dc': 'part3'}
PROGRAMS = {'part1': ['neighbors.py'], 'part2': ['render.py'], 'part3': [], 'part4': ['change.py'],
            'part5': ['drift.py'], 'part6': ['rollout.py'], 'bonus_git': ['backup.py'],
            'bonus_confirmed': ['confirmed.py'], 'bonus_parallel': ['survey.py']}
LEVELS = (1, 2, 3)


def _expected(part):
    return (0, POINTS[part]) if part.startswith('bonus') else (POINTS[part], 0)


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('network_automation_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    return lab.Data.generate()


@pytest.fixture()
def quick(lab, monkeypatch):
    """Many draws without their key."""
    monkeypatch.setattr(lab, 'generate_ed25519_keypair', lambda name: ('PRIVATE', f'ssh-ed25519 AAAA {name}'))


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


@pytest.fixture(autouse=True)
def _pub(tmp_pub_dir):
    """The projects of the tests are in a directory of their own."""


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
    return [str(op) for (_s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and isinstance(op, str)]


def _file_ops(ops, machine=None):
    return [op for (_s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and hasattr(op, 'filename')]


def _files(ops, machine=None):
    return {op.filename: op.content.decode() for op in _file_ops(ops, machine)}


def _holders(ops, text):
    """The machines whose files or commands hold *text*."""
    return {m for (_s, m), op_list in ops.items() for op in op_list
            if text in (op.content.decode() if hasattr(op, 'content') else str(op))}


def _simulate(lab, data, outputs, hints=()):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code).  The tests registered
    may grow from one pass to the next, never change."""
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
    grade._default_language = lab.default_language
    grade._hints = [dict(h) for h in hints]
    known, step = {}, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        assert all(current.get(key) == commands for key, commands in known.items()), "a test of a done step changed"
        known = {key: commands for key, commands in current.items() if key[1] <= step}
        if step > grade.max_step:
            return grade
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = outputs(m, key[0], s)
        step += 1


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _parts(grade):
    parts = {}
    for e in grade.get_grade_list():
        parts.setdefault(str(e.grade_part), [0, 0])[1 if e.bonus else 0] += e.grade
    return {k: tuple(v) for k, v in parts.items()}


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _questions(lab, data, instructor=False):
    if instructor:
        marker = Path(params.instructor_mode_marker_filename(_running_name()))
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    return _simulate(lab, data, lambda *_a: ('', 1)).get_questions_ordered()


def _text(value, lang='en'):
    return value.resolve(lang) if hasattr(value, 'resolve') else str(value)


def _texts(lab, data, **kwargs):
    return {q.question_hash: _text(q.description) for q in _questions(lab, data, **kwargs)}


# ---------------------------------------------------------------------------
# the recorded evaluations
# ---------------------------------------------------------------------------


def _capture(name):
    return json.loads((MOCK / f'pair-{name}.json').read_text())


def _documents():
    return json.loads((MOCK / 'programs.json').read_text())


def _data_of(lab, capture):
    stored = json.loads(capture['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
    return lab.Data.from_json(json.dumps(stored))


def _replay(lab, capture, hints=()):
    table = {}
    for key, commands in capture['outputs'].items():
        machine, step = key.rsplit(' ', 1)
        for command, (out, code) in commands.items():
            table[(machine, command, int(step))] = (out, code)
    met = set()

    def outputs(machine, command, step):
        met.add((machine, command, step))
        return table[(machine, command, step)]          # a command that is not in the recording: an error here
    grade = _simulate(lab, _data_of(lab, capture), outputs, hints=hints)
    assert met == set(table)
    return grade


def _tool(capture):
    """The entry of the capture that holds the document of the tool: ``[output, status]``."""
    return capture['outputs']['ctl_h 2'][netauto.PROBE_CMD]


def _with_document(document):
    """The final evaluation, the tool having printed *document*."""
    capture = _capture('final')
    _tool(capture)[0] = json.dumps(document)
    return capture


def _mixed(done):
    """The final evaluation where only the parts of *done* are done, the rest being the untouched one."""
    final, base = _capture('final'), _capture('untouched')
    assert final['data'] == base['data']
    after, before = (json.loads(_tool(c)[0]) for c in (final, base))
    _tool(final)[0] = json.dumps({key: (after if part in done else before)[key] for key, part in PROBE_PARTS.items()})
    for key, commands in final['outputs'].items():
        part = MACHINE_PARTS.get(key.rsplit(' ', 1)[0])
        if part and part not in done:
            assert set(commands) == set(base['outputs'][key])
            commands.update(base['outputs'][key])
    return final


def _facts(*path, to):
    """The final evaluation whose document has *to* at *path*."""
    document = json.loads(_tool(_capture('final'))[0])
    place = document
    for key in path[:-1]:
        place = place[key]
    value = to(copy.deepcopy(place[path[-1]])) if callable(to) else to
    assert place[path[-1]] != value
    place[path[-1]] = value
    return _with_document(document)


def _output(machine, word, change):
    """The final evaluation where the output of the command of *machine* holding *word* went through *change*."""
    capture = _capture('final')
    [command] = [c for c in capture['outputs'][f'{machine} 1'] if word in c]
    pair = capture['outputs'][f'{machine} 1'][command]
    after = change(pair[0])
    assert after != pair[0]
    pair[0] = after
    return capture


# ---------------------------------------------------------------------------
# the data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json()
        assert again.plan == data.plan and again.fabric == data.fabric

    def test_draws(self, lab, quick):
        for _ in range(150):
            d = lab.Data.generate()
            sites = (d.fabric, d.pods, d.border)
            routers = [router for site in sites for router in site['routers']]
            assert [r['name'] for r in routers] == list(lab.VISIBLE_ROUTERS)
            for key in ('address', 'asn', 'router_id'):
                values = [r[key] for r in routers]
                assert len(values) == len(set(values)), key
            # every link has its two ends in one /31, and its own
            ends = [ipaddress.ip_interface(i['address']) for r in routers for i in r['interfaces'].values()]
            assert len(ends) == len(set(ends)) == 2 * len({e.network for e in ends})
            for r in routers:
                for neighbor in r['neighbors']:
                    other = d.router(neighbor['description'])
                    assert neighbor['asn'] == other['asn']
                    assert neighbor['address'] in {i['address'].split('/')[0] for i in other['interfaces'].values()}
            # the networks of the parts: not those of an inventory, and none twice
            known = {n for r in routers for n in r['networks']} - {d.old}
            drawn = [d.old, d.new, *d.release]
            assert len(set(drawn)) == 6 and not known & set(drawn)
            assert d.old in d.router('edge')['networks'] and d.new not in d.router('edge')['networks']
            # part 2: the timers of the pods are not those of the model
            assert (d.pods['keepalive'], d.pods['hold']) != (d.fabric['keepalive'], d.fabric['hold'])
            assert d.pods['hold'] > 3 * d.pods['keepalive']
            one, two = (netauto.neighbor_of(d.router(a), b) for a, b in (('pod1', 'pod2'), ('pod2', 'pod1')))
            assert one['password'] == two['password'] and 'password' not in netauto.neighbor_of(d.router('pod2'), 'pod3')
            assert ipaddress.ip_address(d.attacked) in ipaddress.ip_network('203.0.113.0/24')

    def test_the_evaluation_has_nothing_of_the_students(self, lab, quick):
        """Another block, other AS numbers, another password, other names: a value copied from a file is wrong there."""
        for _ in range(100):
            d = lab.Data.generate()
            plan = json.dumps(d.plan)
            assert f'"{d.net}.' not in plan and d.password not in plan
            asns = {r['asn'] for site in (d.fabric, d.pods, d.border) for r in site['routers']}
            assert not asns & set(map(int, re.findall(r'"asn": (\d+)', plan)))
            assert not {f'"{name}"' for name in lab.VISIBLE_ROUTERS} & set(re.findall(r'"\w+"', plan))
            assert not set(lab.HIDDEN) & set(lab.VISIBLE_ROUTERS)

    def test_the_hidden_machines_carry_the_names_of_the_plan(self, lab, quick):
        """FRR shows the name of its machine, whatever `hostname` its file holds."""
        d = lab.Data.generate()
        for group, machines in lab.GROUPS.items():
            assert [entry['name'] for entry in d.plan[group]] == list(machines)

    def test_two_projects_differ(self, lab, quick):
        a, b = (lab.Data.generate() for _ in range(2))
        assert a.password != b.password
        assert (a.net, a.old, a.new, a.attacked) != (b.net, b.old, b.new, b.attacked)
        assert a.plan != b.plan


class TestTopology:
    def test_the_interfaces_are_those_of_the_inventories(self, lab, data):
        """eth1 of an inventory is the link the topology plugs there, for the routers the students see and the hidden
        ones."""
        links = lab.NetScheme._topology
        sites = [r for site in (data.fabric, data.pods, data.border) for r in site['routers']]
        hidden = [r for group in lab.GROUPS for r in data.plan[group]]
        for router in (*sites, *hidden):
            plugged = {f"eth{ends[router['name']]}": {m for m in ends if m != router['name']}
                       for net, ends in links.items() if router['name'] in ends and not net.startswith('mgmt')}
            assert {name: {i['description'].removeprefix('to ')} for name, i in router['interfaces'].items()} == plugged

    def test_the_interfaces_of_a_machine_are_numbered_from_zero(self, lab):
        """Kathara refuses a hole."""
        numbers = {}
        for ends in lab.NetScheme._topology.values():
            for machine, number in ends.items():
                numbers.setdefault(machine, []).append(number)
        assert all(sorted(some) == list(range(len(some))) for some in numbers.values())

    def test_who_has_a_terminal(self, lab):
        specs = lab.NetScheme._machine_specs
        assert {m for m in specs if specs[m].get('hidden')} == set(lab.HIDDEN)
        assert {m for m in specs if specs[m].get('allow_connection', True) is False} == {*lab.HIDDEN, 'isp', 'dc'}
        # no network of the students reaches a hidden machine
        for ends in lab.NetScheme._topology.values():
            assert set(ends) <= set(lab.HIDDEN) or not set(ends) & set(lab.HIDDEN)


# ---------------------------------------------------------------------------
# the course and the questions
# ---------------------------------------------------------------------------


class TestCourse:
    def test_course_is_generic(self, lab, quick):
        a, b = (lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name()) for _ in range(2))
        assert _text(a.informations) == _text(b.informations)

    def test_every_reference_has_its_section(self, lab, data, ns):
        course = _text(ns.informations)
        texts = [course, *_texts(lab, data, instructor=True).values()]
        tags = {t for text in texts for t in re.findall(r'@@ref:([a-z]+)@@', text)}
        assert len(tags) >= 10
        for tag in tags:
            assert re.search(rf'@@sec[^@]*:{tag}@@', course), tag

    def test_the_course_does_not_hold_a_solution(self, lab, ns):
        """No function of a solution in the course: the parts stay to be written."""
        course = _text(ns.informations)
        for name, text in lab.SOLUTIONS.items():
            for node in ast.parse(text).body:
                if isinstance(node, ast.FunctionDef) and node.name not in ('git', 'main'):
                    assert f'def {node.name}(' not in course, (name, node.name)

    def test_the_examples_of_the_course_are_python(self, ns):
        examples = re.findall(r'(?ms)^```python\n(.*?)^```', _text(ns.informations))
        assert examples
        for example in examples:
            ast.parse(example)


class TestQuestions:
    def test_every_question_has_its_own_fixed_hash(self, lab, data):
        questions = _questions(lab, data)
        assert [q.question_hash for q in questions] == list(HASHES.values())
        for q, title in zip(questions, HASHES):
            assert _text(q.title).endswith(title), _text(q.title)

    def test_the_session_sheet(self, lab, data):
        text = _texts(lab, data)[HASHES['Network automation: this session']]
        addresses = {}
        for names, some in re.findall(r'(?m)^\| (`[^|]*`) \| ([0-9., ]+) \|', text):
            addresses.update(zip(re.findall('`(.*?)`', names), some.split(', '), strict=True))
        routers = {m: data.router(m)['address'] for m in (*lab.FABRIC, *lab.PODS, 'edge')}
        assert addresses == {'ctl': f'{data.net}.0.5', **routers}
        assert f'`{data.password}`' in text

    def test_no_text_of_a_student_tells_the_hidden_side(self, lab, data):
        for text in _texts(lab, data).values():
            assert not [name for name in lab.HIDDEN if re.search(rf'\b{name}\b', text)]
            assert data.plan['password'] not in text

    def test_part_3_gives_its_networks_and_not_the_route(self, lab, data):
        question = keep_fragments(_texts(lab, data)[PART_HASHES['part3']], instructor=False, hints=0)
        assert data.old in question and data.new in question
        assert data.attacked not in question                        # it is what --test must show the student

    def test_the_limits_of_the_survey(self, lab, data):
        text = _texts(lab, data)[PART_HASHES['bonus_parallel']]
        survey = data.plan['survey']
        assert (len(survey['expected']), survey['pause'], survey['limit']) == (12, 2, 12)
        assert 'has 12 routers' in text and 'takes 2 seconds' in text and 'within 12 seconds' in text


class TestHints:
    """Three free levels on every question of a part, none on the session sheet."""

    def test_three_levels_on_every_question_of_a_part(self, lab, data):
        questions = _questions(lab, data)
        assert hint_levels(_text(questions[0].description)) == []
        for q in questions[1:]:
            text = _text(q.description)
            assert hint_levels(text) == list(LEVELS), _text(q.title)
            assert [text.count(f"**Hint {n}.**") for n in LEVELS] == [1, 1, 1], _text(q.title)

    def test_a_student_is_shown_the_levels_taken_and_no_solution(self, lab, data):
        for question_hash, text in list(_texts(lab, data, instructor=True).items())[1:]:
            assert '**Solution.**' in text
            for taken in (0, *LEVELS):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert [f"**Hint {n}.**" in shown for n in LEVELS] == [n <= taken for n in LEVELS], question_hash
                assert '**Solution.**' not in shown

    @pytest.mark.parametrize('part', [p for p in PROGRAMS if PROGRAMS[p]])
    def test_the_last_hint_and_the_solution_hold_the_functions_of_the_state(self, lab, data, part):
        """What the state installs is the skeleton with the functions of the text."""
        text = _texts(lab, data, instructor=True)[PART_HASHES[part]]
        solution = text[text.index('**Solution.**'):]
        last = text[text.index('**Hint 3.**'):text.index('**Solution.**')]
        [name] = PROGRAMS[part]
        given = {node.name: ast.unparse(node) for node in ast.parse(lab.SKELETONS[name]).body
                 if isinstance(node, ast.FunctionDef)}
        for node in ast.parse(lab.SOLUTIONS[name]).body:
            if isinstance(node, ast.FunctionDef) and given.get(node.name) != ast.unparse(node):
                source = ast.get_source_segment(lab.SOLUTIONS[name], node)
                assert source in solution and source in last, (name, node.name)

    @pytest.mark.parametrize('name', ['untouched', 'final'])
    def test_the_hints_are_free(self, lab, name):
        capture = _capture(name)
        taken = [entry(question_hash, n) for question_hash in PART_HASHES.values() for n in LEVELS]
        assert _grades(_replay(lab, capture, hints=taken)) == _grades(_replay(lab, capture))


class TestTitles:
    def test_written_in_english_first_with_french(self, lab):
        assert lab.default_language == 'en' and set(lab._TRANSLATIONS) == {'fr'}
        assert _text(lab.title).startswith("Network automation:")
        assert _text(lab.title, 'fr').startswith("Automatisation réseau : ")
        state = lab.NetScheme.restart_fabric._sre_state_description
        assert _text(state).startswith("spine1, spine2, leaf1 and leaf2 as at the start")
        assert _text(state, 'fr').startswith("spine1, spine2, leaf1 et leaf2 comme au début")

    def test_the_session_sheet_names_the_state_of_the_fabric(self, lab, data):
        sheet = _questions(lab, data)[0].description
        for lang in ('en', 'fr'):
            state = _text(lab.NetScheme.restart_fabric._sre_state_description, lang).split(' (')[0]
            assert f"*{state}*" in _text(sheet, lang)

    def test_no_english_left_in_the_french(self, lab, data, ns):
        texts = [ns.informations, *(q.description for q in _questions(lab, data, instructor=True))]
        for text in texts:
            prose = re.sub(r'```.*?```|`[^`]*`', '', _text(text, 'fr'), flags=re.S)
            assert not re.findall(r'\b(?:the|and|with|which|that|is|of|when|from|router(?!-id)|status)\b', prose)

    def test_the_french_hints_and_solutions_hold_the_same_code(self, lab, data):
        for q in _questions(lab, data, instructor=True)[1:]:
            english, french = _text(q.description), _text(q.description, 'fr')
            assert hint_levels(french) == list(LEVELS) and '**Hint' not in french, _text(q.title)
            assert [french.count(f"**Indice {n}.**") for n in LEVELS] == [1, 1, 1], _text(q.title)
            assert french.count('**Solution.**') == 1, _text(q.title)
            code = [re.findall(r'```.*?```', text[text.index(last):], re.S)
                    for text, last in ((english, '**Hint 3.**'), (french, '**Indice 3.**'))]
            assert code[0] and code[0] == code[1], _text(q.title)

    def test_the_entry_of_the_directory(self, lab, ns):
        titles = json.loads((_LAB_PATH.parent / 'titles.json').read_text(encoding='utf-8'))
        assert titles[_LAB_PATH.name] == {'en': _text(lab.title), 'fr': _text(lab.title, 'fr')}
        assert titles['@weights'][_LAB_PATH.name] == ns.get_weight()
        assert titles['@languages'][_LAB_PATH.name] == ['en', 'fr']
        assert titles['@save_restore'][_LAB_PATH.name] is True


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestInitial:
    @pytest.fixture()
    def ops(self, ns):
        return _state_ops(ns, 'initial')

    def test_the_configuration_of_each_router(self, lab, data, ops):
        for machine in lab.VISIBLE_ROUTERS:
            [file] = [op for op in _file_ops(ops, machine) if op.filename == '/etc/frr/frr.conf']
            assert (file.permissions, file.owner) == (0o640, 'frr:frr')
            config = parse_frr_config(file.content.decode())
            assert config['hostname'] == machine
            if machine in lab.PODS:                                 # part 2 starts empty
                assert 'router bgp' not in file.content.decode() and set(config['interfaces']) == {'eth0'}
            else:
                assert netauto.check_configuration(file.content.decode(), data.router(machine),
                                                   data.site_of(machine)) == {'base': True, 'options': True}

    def test_what_nobody_saved(self, lab, data, ops):
        """Two changes typed by hand, after the start of the daemons, and in no file."""
        shut, route = f"neighbor {data.peer('spine2', 'leaf1')} shutdown", f"ip route {data.attacked}/32 blackhole"
        assert _holders(ops, shut) == {'spine2'} and _holders(ops, route) == {'edge'}
        for machine, line in (('spine2', shut), ('edge', route)):
            assert not [text for text in _files(ops, machine).values() if line in text]
            [step] = [s for (s, m), some in ops.items() if m == machine and any(line in str(op) for op in some)]
            [start] = [s for (s, m), some in ops.items() if m == machine and 'systemctl start frr' in str(some)]
            assert start < step

    def test_who_holds_what(self, lab, data, ops):
        # the plan and the tool are on the hidden control machine alone, the password of its routers nowhere else
        assert _holders(ops, data.plan['password']) == set(lab.HIDDEN)
        assert _holders(ops, 'netauto_probe') == {'ctl_h'} and netauto.PLAN_PATH in _files(ops, 'ctl_h')
        assert json.loads(_files(ops, 'ctl_h')[netauto.PLAN_PATH]) == data.plan
        assert _holders(ops, data.private_key) == {'ctl', 'ctl_h'}
        for machine in ('ctl', 'ctl_h'):
            [key] = [op for op in _file_ops(ops, machine) if op.filename == netauto.KEY]
            assert key.permissions == 0o600

    def test_a_program_may_call_ssh_itself_on_both_control_machines(self, lab, ops):
        assert _files(ops, 'ctl')['/root/.ssh/config'] == _files(ops, 'ctl_h')['/root/.ssh/config']
        assert _files(ops, 'ctl_h')['/root/.ssh/config'].startswith('Host *\n')

    def test_the_skeletons(self, lab, ops):
        files = {op.filename: op for op in _file_ops(ops, 'ctl')}
        for name, text in lab.SKELETONS.items():
            file = files[f'{netauto.DIRECTORY}/{name}']
            assert (file.content.decode(), file.permissions) == (text, 0o755)
            assert text.startswith('#!/usr/bin/env python3\n') and ast.parse(text)
            assert 'raise NotImplementedError(' in text
            # nothing a part asks for
            assert not re.search(r'send_command|--test|--reload|running-config|porcelain|nohup|pool\.map', text), name
        # part 1 is graded where fleet.py does not exist
        assert 'fleet' not in lab.SKELETONS['neighbors.py']

    def test_the_given_module_solves_nothing(self, ops):
        text = _files(ops, 'ctl')[f'{netauto.DIRECTORY}/fleet.py']
        assert {n.name for n in ast.parse(text).body if isinstance(n, ast.FunctionDef)} == {'inventory', 'run', 'put'}
        assert not re.search(r'frr|vtysh|reload|bgp', text)


class TestGivenFiles:
    def test_the_inventories(self, lab, data):
        yaml = pytest.importorskip('yaml')
        files = lab.given_files(data)
        fabric, silent, pods = (yaml.safe_load(files[f'{name}.yml']) for name in ('fabric', 'silent', 'pods'))
        assert fabric == data.fabric and pods == data.pods
        assert [r['name'] for r in silent['routers']] == ['spine1', 'spine2', 'leaf1', 'leaf3', 'leaf2']
        ghost = silent['routers'].pop(3)
        assert silent == fabric
        assert ghost['address'] not in {r['address'] for s in (data.fabric, data.pods, data.border) for r in s['routers']}

    def test_the_configurations_of_the_fabric(self, lab, data):
        """What the routers run, but written as a person would: comparing texts fails."""
        files = lab.given_files(data)
        for name in lab.FABRIC:
            text, started = files[f'configs/{name}.conf'], lab.start_config(data, name)
            assert netauto.check_configuration(text, data.router(name), data.fabric)['base']
            assert text != started and sorted(set(started.splitlines()) - {'!'}) == sorted(
                {line for line in text.splitlines() if not line.startswith('!')})

    def test_the_files_to_try(self, lab, data):
        files, leaf1 = lab.given_files(data), data.router('leaf1')
        running = set(lab.start_config(data, 'leaf1').splitlines())

        def more(name):
            return {line.strip() for line in files[name].splitlines() if line not in running and line[0] != '!'}

        network, spine1 = f'network {data.release[2]}', data.peer('leaf1', 'spine1')
        assert more('changes/leaf1-good.conf') == {
            network, f'ip address {data.net}.1.103/32', f'bgp router-id {data.net}.1.103'}
        assert more('changes/leaf1-lost.conf') == {network, f"neighbor {spine1} remote-as {data.router('spine1')['asn'] + 70}"}
        assert more('changes/leaf1-late.conf') == {network, f'ip route {spine1}/32 blackhole'}
        assert more('changes/leaf1-refused.conf') == {network, f'neighbor {data.net}.2.{netauto.GHOST} timers 5 15'}
        assert files['changes/leaf2-cut.conf'].count(' description management\n shutdown\n') == 1
        assert files['release-1/leaf1.conf'] == files['changes/leaf1-lost.conf']
        assert {n for n in lab.FABRIC if files[f'release-1/{n}.conf'] != files[f'release-2/{n}.conf']} == {'leaf1'}
        assert leaf1['networks'] + [data.release[2]] == parse_frr_config(files['release-2/leaf1.conf'])['router_bgp']['networks']


class TestStates:
    MACHINES = {'part2': {'ctl', 'pod2'}, 'part3': {'edge'}}

    @pytest.mark.parametrize('part', sorted(STATES))
    def test_a_solve_state_stays_on_the_machines_of_its_part(self, lab, ns, part):
        ops = _state_ops(ns, STATES[part])
        assert {m for (_step, m) in ops} == self.MACHINES.get(part, {'ctl'})
        written = {name: text for name, text in _files(ops, 'ctl').items() if name.endswith('.py')}
        assert written == {f'{netauto.DIRECTORY}/{name}': lab.SOLUTIONS[name] for name in PROGRAMS[part]}

    def test_final_is_every_part(self, ns):
        final = _state_ops(ns, 'final')

        def everything(ops):
            return {(m, getattr(op, 'filename', None), op.content if hasattr(op, 'content') else str(op))
                    for (_s, m), some in ops.items() for op in some}
        assert everything(final) == set().union(*(everything(_state_ops(ns, state)) for state in STATES.values()))

    def test_what_the_students_may_apply(self, lab):
        assert lab.allow_user_states
        assert set(lab.NetScheme.get_user_allowed_states()) == {'restart_fabric', 'restart_pods', 'restart_edge'}

    @pytest.mark.parametrize('state, machines', [('restart_fabric', ['spine1', 'spine2', 'leaf1', 'leaf2']),
                                                 ('restart_pods', ['pod1', 'pod2', 'pod3']), ('restart_edge', ['edge'])])
    def test_a_restart_puts_its_routers_back_and_leaves_the_programs(self, lab, data, ns, state, machines):
        ops = _state_ops(ns, state)
        assert {m for (_step, m) in ops} == set(machines)
        for machine in machines:
            assert _files(ops, machine)['/etc/frr/frr.conf'] == lab.start_config(data, machine)
            for line in lab.typed_by_hand(data, machine):
                assert any(line in command for command in _cmds(ops, machine)[1:])

    def test_a_save_keeps_the_running_configurations(self, lab, data, ns):
        saved, restored = _state_ops(ns, 'save'), _state_ops(ns, 'restore')
        for machine in lab.VISIBLE_ROUTERS:
            assert any('show running-config' in c and lab.RUNNING_FILE in c for c in _cmds(saved, machine))
            assert any(f'--reload {lab.RUNNING_FILE}' in c for c in _cmds(restored, machine))
        # part 3: a restart hides whether the sessions were kept; edge announces its prefix again afterwards
        assert any(lab.KEPT_FILE in c for c in _cmds(saved, 'edge'))
        [again] = [c for c in _cmds(restored, 'edge') if lab.KEPT_FILE in c]
        assert again.index(f'no network {data.new}') < again.index("-c 'network " + data.new)


class TestSolutions:
    def test_the_programs_compile_and_keep_what_was_given(self, lab):
        assert set(lab.SOLUTIONS) == set(lab.SKELETONS) == {name for some in PROGRAMS.values() for name in some}
        for name, text in lab.SOLUTIONS.items():
            compile(text, name, 'exec')
            assert 'NotImplementedError' not in text
            skeleton = lab.SKELETONS[name]
            assert text.startswith(skeleton[:skeleton.index('\n\n\n')])         # its docstring and imports
            assert text.endswith(lab._MAIN)

    def test_render_and_its_template(self, lab, data, tmp_path):
        """The solution of part 2, really run, on the inventories of the students and of the evaluation."""
        yaml = pytest.importorskip('yaml')
        pytest.importorskip('jinja2')
        (tmp_path / 'templates').mkdir()
        (tmp_path / 'render.py').write_text(lab.SOLUTIONS['render.py'])
        (tmp_path / 'templates' / 'router.conf.j2').write_text(lab.TEMPLATE)

        def render(name, site):
            (tmp_path / f'{name}.yml').write_text(site if isinstance(site, str) else yaml.safe_dump(site))
            (tmp_path / name).mkdir()
            done = subprocess.run([sys.executable, str(tmp_path / 'render.py'), str(tmp_path / f'{name}.yml'),
                                   str(tmp_path / name)], capture_output=True, text=True, timeout=60)
            return done.returncode, {p.name: p.read_text() for p in (tmp_path / name).iterdir()}, done.stderr

        for name, site, given in (('pods', data.pods, lab.given_files(data)['pods.yml']),
                                  ('full', data.plan['render']['full'], data.plan['render']['full'])):
            status, files, _ = render(name, given)
            assert status == 0 and set(files) == {f"{r['name']}.conf" for r in site['routers']}
            for router in site['routers']:
                assert netauto.check_configuration(files[f"{router['name']}.conf"], router, site) == {
                    'base': True, 'options': True}
        status, files, error = render('broken', data.plan['render']['broken'])
        assert status == 1 and files == {} and data.plan['render']['broken']['routers'][3]['name'] in error

    def test_the_commands_of_part_3(self, lab, data, tmp_path):
        """The file that sed edits is the one asked for."""
        text = lab.start_config(data, 'edge')
        [line] = [c for c in lab.edge_commands(data).splitlines() if c.startswith('sed -i ')]
        edited = subprocess.run(['sh', '-c', line.replace('sed -i ', 'sed ').rsplit(' ', 1)[0]], input=text, text=True,
                                capture_output=True, check=True, timeout=20).stdout
        assert [(a, b) for a, b in zip(text.splitlines(), edited.splitlines()) if a != b] == [
            (f'  network {data.old}', f'  network {data.new}')]


# ---------------------------------------------------------------------------
# the replays of the live evaluations
# ---------------------------------------------------------------------------


class TestReplays:
    def test_the_elements(self, lab):
        grade = _replay(lab, _capture('final'))
        elements = {}
        for e in grade.get_grade_list():
            assert bool(e.bonus) is str(e.grade_part).startswith('bonus')
            elements.setdefault(str(e.grade_part), {})[str(e.title)] = e.max_grade
        assert elements == ELEMENTS and (TOTAL, BONUS) == (104, 18)

    def test_untouched_is_zero(self, lab):
        grade = _replay(lab, _capture('untouched'))
        assert _totals(grade) == (0, 0) and all(got == 0 for got, _ in _grades(grade).values())

    def test_final_is_the_maximum(self, lab):
        grade = _replay(lab, _capture('final'))
        assert _totals(grade) == (TOTAL, BONUS) and _lost(grade) == set()

    @pytest.mark.parametrize('out', ['', 'rubbish', '{', '[1]', 'null', '{"render": 3, "change": null, "rollout": []}'])
    def test_nothing_readable(self, lab, data, out):
        assert _totals(_simulate(lab, data, lambda *_a: (out, 0))) == (0, 0)

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_each_part_alone(self, lab, part):
        parts = _parts(_replay(lab, _mixed({part})))
        assert parts == {p: _expected(p) if p == part else (0, 0) for p in POINTS}

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_everything_but_one_part(self, lab, part):
        parts = _parts(_replay(lab, _mixed(set(POINTS) - {part})))
        assert parts == {p: (0, 0) if p == part else _expected(p) for p in POINTS}

    @pytest.mark.parametrize('program', sorted(PROBE_PARTS))
    def test_a_program_the_tool_could_not_read(self, lab, program):
        """An error of the tool on one program costs that one alone."""
        grade = _replay(lab, _facts(program, to={'errors': ['OSError: gone']}))
        assert {name.split('_')[0] for name in _lost(grade)} == {program}

    def test_without_a_program_the_tool_is_not_run(self, lab, data):
        """Nothing readable on ctl: no command of the second step, the parts done on the routers still count."""
        final = _capture('final')
        table = {(key.rsplit(' ', 1)[0], command): tuple(pair) for key, some in final['outputs'].items()
                 for command, pair in some.items()}
        table[('ctl', netauto.PROGRAMS_CMD)] = ('', 1)
        seen = []

        def outputs(machine, command, step):
            seen.append((machine, step))
            return table[(machine, command)]
        parts = _parts(_simulate(lab, _data_of(lab, final), outputs))
        assert not [m for m, _ in seen if m == 'ctl_h']
        assert parts['part3'] == (14, 0) and parts['part2'] == (8, 0)
        assert sum(sum(points) for points in parts.values()) == 22


# What each set of programs gets wrong, and what that must cost: {set: {program: (mistake, elements lost)}}.
PROGRAM_SETS = {
    'forgotten': {
        'neighbors.py': ("the silent router ends it", {'neighbors_unreachable'}),
        'render.py': ("no StrictUndefined", {'render_refused'}),
        'change.py': ("no time given to the sessions", {'change_kept', 'change_late'}),
        'drift.py': ("repairs without --fix", {'drift_found'}),
        'rollout.py': ("goes on after a failure", {'rollout_stopped'}),
        'backup.py': ("a commit at each run", {'backup_quiet'}),
        'survey.py': ("one router after the other", {'survey_in_time'})},
    'half_right': {
        'neighbors.py': ("a neighbour the router does not know is called down", {'neighbors_missing'}),
        'router.conf.j2': ("no passwords", {'render_options'}),
        'change.py': ("stops waiting once the neighbours are there", {'change_late'}),
        'drift.py': ("the silent router ends it", {'drift_goes_on'}),
        'rollout.py': ("tells the silent router and changes the others", {'rollout_checked'}),
        'backup.py': ("saves /etc/frr/frr.conf", {'backup_change'}),
        'confirmed.py': ("never stops the job", {'confirmed_kept'}),
        'survey.py': ("lines in the order of the answers", {'survey_lines'})},
    'careless': {
        'neighbors.py': ("status 0 always", {'neighbors_status'}),
        'render.py': ("writes each file as it goes", {'render_refused'}),
        'change.py': ("the way back has the header of vtysh", {'change_lost', 'change_late', 'change_refused'}),
        'drift.py': ("compares the texts", {'drift_no_false_alarm'}),
        'rollout.py': ("no time given to the sessions", {'rollout_in_order', 'rollout_put_back', 'rollout_stopped',
                                                         'rollout_resumed'}),
        'backup.py': ("the date in the files", {'backup_quiet', 'backup_change'}),
        'confirmed.py': ("a job that ends with its connection", {'confirmed_kept', 'confirmed_back'}),
        'survey.py': ("the silent router ends it", {'survey_lines', 'survey_in_time'})},
    'too_strict': {
        'neighbors.py': ("a line for a session that is up", {'neighbors_status'}),
        'router.conf.j2': ("no timers", {'render_files'}),
        'change.py': ("wants a neighbour that was down before", {'change_kept'}),
        # accepted: on the routers of part 6 the saved and the running configuration are the same (part 4 tells them apart)
        'rollout.py': ("goes back to the saved configuration", set()),
        'backup.py': ("empties the file of the silent router", {'backup_change'})},
    'unprepared': {
        'change.py': ("a refused line ends it", {'change_refused'}),
        'rollout.py': ("every router at once", {'rollout_in_order', 'rollout_stopped'})},
    'another_way': {
        'neighbors.py': ("Paramiko, and the table for people", set()),
        'render.py': ("a traceback as the refusal", set()),
        'router.conf.j2': ("another order, no comment", set()),
        'change.py': ("ssh itself, without fleet.py", set()),
        'rollout.py': ("more lines, another status", set())},
}


class TestPrograms:
    """The documents of the tool for programs with known mistakes, run on real routers."""

    @pytest.mark.parametrize('name', sorted(PROGRAM_SETS))
    def test_a_mistake_costs_its_own_elements(self, lab, name):
        lost = _lost(_replay(lab, _with_document(_documents()[name])))
        assert lost == set().union(*(elements for _, elements in PROGRAM_SETS[name].values()))

    def test_every_recording_is_told(self):
        assert set(_documents()) == set(PROGRAM_SETS)


class TestMistakes:
    """Mistakes on the routers of parts 2 and 3, and facts of the tool changed by hand."""

    @pytest.mark.parametrize('machine, word, change, lost', [
        ('pod1', 'summary', lambda out, _d: out.replace('"Established"', '"Active"'), {'pods_sessions'}),
        ('pod3', 'show ip route', lambda out, _d: '{}', {'pods_routes'}),
        # dc does not receive the new network, or still receives the old one: the change is not done
        ('dc', 'show ip route', lambda out, d: out.replace(d.new, '192.0.2.0/24'),
         {'edge_networks', 'edge_agrees', 'edge_sessions'}),
        ('dc', 'show ip route', lambda out, d: json.dumps({**json.loads(out), d.old: json.loads(out)[d.new]}),
         {'edge_networks', 'edge_agrees', 'edge_sessions'}),
        # frr-reload.py --test still has something to say: the file and the router do not agree
        ('edge', '--test', lambda out, _d: 'Lines To Add\n', {'edge_agrees'}),
        # the emergency route only in the router, or only in the file
        ('edge', 'cat /etc/frr/frr.conf', lambda out, d: out.replace(f'ip route {d.attacked}/32 blackhole', ''),
         {'edge_nothing_lost'}),
    ])
    def test_the_routers(self, lab, machine, word, change, lost):
        data = _data_of(lab, _capture('final'))
        assert _lost(_replay(lab, _output(machine, word, lambda out: change(out, data)))) == lost

    def test_the_emergency_route_thrown_away(self, lab):
        """The file applied as it was: the route typed by hand is gone from the router."""
        data = _data_of(lab, _capture('final'))
        capture = _output('edge', 'running-config', lambda out: re.sub(rf'(?m)^ip route {re.escape(data.attacked)}.*\n', '', out))
        assert _lost(_replay(lab, capture)) == {'edge_nothing_lost'}

    def test_sessions_that_were_cut(self, lab):
        """`systemctl restart frr`: the prefix came with the new session."""
        def younger(out):
            neighbor, prefix = json.loads(out)
            for peer in neighbor.values():
                peer['bgpTimerUpEstablishedEpoch'] = max(p['lastUpdate']['epoch'] for p in prefix['paths']) - 1
            return json.dumps([neighbor, prefix])
        assert _lost(_replay(lab, _output('isp', 'show bgp neighbors', younger))) == {'edge_sessions'}

    @pytest.mark.parametrize('path, to, lost', [
        # a program that prints more than what is asked, or in capitals with a colon: accepted
        (('neighbors', 'faults', 'out'), lambda out: 'Checking...\n' + out, set()),
        (('change', 'good', 'run', 'out'), lambda out: 'working\n' + out.replace(' changed', ': CHANGED.'), set()),
        # the right words and the wrong status
        (('change', 'lost', 'run', 'status'), 0, {'change_lost'}),
        (('change', 'good', 'run', 'status'), 1, {'change_kept'}),
        (('rollout', 'wrong', 'run', 'status'), 0, {'rollout_stopped'}),
        (('rollout', 'again', 'run', 'status'), None, {'rollout_resumed'}),
        (('neighbors', 'clean', 'status'), 1, {'neighbors_status'}),
        (('neighbors', 'clean', 'out'), 'no fault\n', {'neighbors_status'}),
        # the right words and a router that is not as they say
        (('change', 'good', 'running'), [], {'change_kept'}),
        (('change', 'good', 'saved'), [], {'change_kept'}),
        (('change', 'same', 'events'), [['12:00:00.000', '10.0.0.1', 'Down']], {'change_unchanged'}),
        (('change', 'late', 'as_before'), False, {'change_late'}),
        (('change', 'refused', 'as_before'), False, {'change_refused'}),
        (('change', 'late', 'events'), [], {'change_late'}),                    # put back without having applied it
        (('drift', 'left_alone'), lambda some: {**some, 'lima': False}, {'drift_found'}),
        (('drift', 'differences'), lambda some: {**some, 'cairo': ['Lines To Add']}, {'drift_fixed'}),
        (('rollout', 'silent', 'routers', 'tunis', 'as_before'), False, {'rollout_checked'}),
        (('rollout', 'wrong', 'routers', 'quito', 'as_before'), False, {'rollout_put_back'}),
        (('rollout', 'wrong', 'routers', 'quito', 'events'), [], {'rollout_in_order', 'rollout_put_back',
                                                                  'rollout_stopped'}),
        (('rollout', 'wrong', 'routers', 'milan', 'as_before'), False, {'rollout_stopped'}),
        (('backup', 'after_first', 'commits'), 3, {'backup_saved', 'backup_quiet', 'backup_change'}),
        (('backup', 'after_third', 'complete'), lambda some: {**some, 'lima': False}, {'backup_change'}),
        (('confirmed', 'cut', 'as_before'), False, {'confirmed_back'}),
        (('confirmed', 'cut', 'cut_off'), False, {'confirmed_back'}),           # it never applied the file
        (('confirmed', 'good', 'running'), [], {'confirmed_kept'}),
        (('survey', 'run', 'seconds'), 12.4, {'survey_in_time'}),
        (('render', 'broken', 'run', 'status'), 0, {'render_refused'}),
        (('render', 'full', 'syntax'), lambda some: {name: 1 for name in some}, {'render_files'}),
    ])
    def test_the_facts(self, lab, path, to, lost):
        assert _lost(_replay(lab, _facts(*path, to=to))) == lost
