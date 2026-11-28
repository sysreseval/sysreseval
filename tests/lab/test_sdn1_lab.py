"""Offline tests of lab/sre/_DRAFT_misc/sdn1.py (SDN 1: Open vSwitch, OpenFlow and controllers), without Docker.

tests/mock_data/sdn1/lab/ holds real evaluations of the lab (s13, 2026-11-28, the published images
netdev13:1.36 / base13:1.36: Open vSwitch 3.5.0, OS-Ken 3.0.1), exported with ``sre cat --json``: a fresh
project (``lab_eval_initial``, 0), the same project once ``final`` was applied (``lab_eval_final``, 75 + 6
bonus), one fresh project per part state applied alone (``lab_eval_part1`` ... ``lab_eval_bonus``) and
deliberate mistakes on those projects (``lab_eval_mistake_*``, each on the reference solution of its part:
an allow-all entry of priority 1000 on sw2, the return of the web flow removed, sw3 back in standalone
mode, the controller of ctl3 stopped, h43 joined to h41 by extra entries on sw4, sw4 in standalone mode, an
allow-all entry pushed through the REST API on both switches of part 5).  The commands of the grader
depend on the lab data only, so a replay with the data of an evaluation must register exactly its
archived commands and give its archived grades.  After a deliberate change of the grader's commands,
capture them again.
"""
import ast
import copy
import importlib.util
import json
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))
sys.path.insert(0, str(_REPO / 'src'))
sys.path.insert(0, str(_REPO / 'src' / 'tools'))

from SRE import form_spec, params  # noqa: E402
from SRE.informations import resolve_informations, resolve_text  # noqa: E402
from SRE.instructor_text import markdown_to_html, strip_instructor, unwrap_instructor  # noqa: E402
import check_sre_translations  # noqa: E402
import strip_instructor as strip_tool  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'sdn1.py'
_MOCK = _REPO / 'tests' / 'mock_data' / 'sdn1' / 'lab'

#: part -> (behavioural points, form points)
POINTS = {'part1': (8, 4), 'part2': (14, 3), 'part3': (11, 5), 'part4': (12, 3), 'part5': (12, 3), 'bonus': (6, 0)}
TOTAL = 75
FORM_ELEMENTS = {'answer_dpid1', 'answer_config', 'answer_switching', 'answer_action', 'answer_ofport',
                 'answer_priority', 'answer_tie', 'answer_miss', 'answer_install', 'answer_send', 'answer_loss',
                 'answer_dpid3', 'answer_ovsdb_port', 'answer_protocol', 'answer_system_id', 'answer_dpid5b',
                 'answer_ofport5b'}
CHOICE_ELEMENTS = {'answer_config', 'answer_switching', 'answer_action', 'answer_tie', 'answer_miss',
                   'answer_install', 'answer_send', 'answer_loss', 'answer_protocol'}
BONUS_ELEMENTS = {'bonus_meter', 'bonus_flow', 'bonus_rate'}
STATES = ('solve_part1', 'solve_part2', 'solve_part3', 'solve_part4', 'solve_part5', 'solve_bonus', 'final')


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('sdn1_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime(2000, 1, 1),
                                       username='check')


def _evaluation(name: str) -> dict:
    return json.loads((_MOCK / f'lab_eval_{name}.json').read_text())


def _data_of(lab, evaluation):
    data = lab.Data.from_dict(copy.deepcopy(evaluation['data']))
    type(data).compute_pre_generate(data.flavor)
    data.compute_post_generate()
    return data


def _outputs(evaluation) -> dict:
    """{(machine, step, command, timeout): (output, code)} of an archived evaluation."""
    return {(batch['machine'], batch['step'], command['command'], command['timeout']):
            (command['output'], command['code'])
            for batch in evaluation['tests'] for command in batch['commands']}


def _replay(lab, evaluation, answers=None, patch=None):
    """grade() pass after pass like run_tests(), the results of each step taken from *evaluation*
    (*patch*: a function changing the {key: (output, code)} table first)."""
    outputs = _outputs(evaluation)
    if patch is not None:
        patch(outputs)
    ns = lab.NetScheme(data=_data_of(lab, evaluation), running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    step, registered = 1, set()
    while True:
        grade.reset_before_grade()
        grade.grade()
        if step == 1 and answers:
            grade._answers = dict(grade.get_cheat_answers(answers) or {})
        if step > grade.max_step:
            break
        for (machine, s), commands in grade.get_tests().items():
            if s != step:
                continue
            for key in list(commands):
                full = (machine, s, key[0], key[1])
                assert full in outputs, f"not in the archived evaluation (capture it again?): {full[:2]} {key[0][:100]}"
                commands[key] = outputs[full]
                registered.add(full)
        step += 1
    missing = set(outputs) - registered
    assert not missing, f"archived commands no longer registered: {[k[2][:80] for k in missing]}"
    return grade


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.max_grade for e in elements if not e.bonus),
            sum(e.grade for e in elements if e.bonus))


def _parts(grade) -> dict:
    result = Counter()
    for e in grade.get_grade_list():
        result[str(e.grade_part)] += e.grade
    return {part: result.get(part, 0) for part in POINTS}


def _lost(grade) -> dict:
    return {str(e.title): e.max_grade - e.grade for e in grade.get_grade_list() if e.grade != e.max_grade}


def _patch_output(machine, step, needle, change, index=0):
    """A patch replacing the output of the *index*-th command of *machine* at *step* holding *needle*."""
    def patch(outputs):
        keys = sorted(k for k in outputs if k[0] == machine and k[1] == step and needle in k[2])
        assert keys, (machine, step, needle)
        output, code = outputs[keys[index]]
        outputs[keys[index]] = (change(output), code)
    return patch


def _in_part(grade, title, part):
    return any(str(e.title) == title and str(e.grade_part) == part for e in grade.get_grade_list())


def _text(value, lang='fr'):
    return value.resolve(lang) if hasattr(value, 'resolve') else (value.get(lang) if isinstance(value, dict) else value)


# ---------------------------------------------------------------------------
# replays of the live evaluations
# ---------------------------------------------------------------------------


class TestReplay:
    def test_initial(self, lab):
        grade = _replay(lab, _evaluation('initial'))
        assert _totals(grade) == (0, TOTAL, 0)

    def test_final(self, lab):
        grade = _replay(lab, _evaluation('final'), answers='final')
        assert _totals(grade) == (TOTAL, TOTAL, 6) and _lost(grade) == {}
        assert _parts(grade) == {part: sum(points) for part, points in POINTS.items()}
        assert sum(sum(p) for name, p in POINTS.items() if name != 'bonus') == TOTAL

    def test_final_without_answers(self, lab):
        grade = _replay(lab, _evaluation('final'))
        assert set(_lost(grade)) == FORM_ELEMENTS
        assert _totals(grade) == (TOTAL - sum(f for _, f in POINTS.values()), TOTAL, 6)

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_part_alone(self, lab, part):
        """Each part state applied alone on a fresh project gives its points and nothing else."""
        grade = _replay(lab, _evaluation(part), answers=f'solve_{part}')
        assert _parts(grade) == {name: (sum(POINTS[name]) if name == part else 0) for name in POINTS}

    @pytest.mark.parametrize('mistake, part, lost', [
        ('acl_allow_all', 'part2', {'acl_web', 'acl_db', 'acl_admin', 'acl_default'}),  # every trace forwarded
        ('acl_no_return', 'part2', {'acl_web', 'acl_default'}),  # no reply of web2; acl_default gated on it
        ('sw3_standalone', 'part3', {'sw3_secure', 'sw3_ping'}),
        ('controller_stopped', 'part3', {'sw3_connected', 'sw3_secure', 'sw3_table_miss', 'sw3_learned',
                                         'sw3_ping'}),
        ('rm_h43_joined', 'part4', {'rm_isolated'}),  # h43 reaches h41
        ('rm_standalone', 'part4', {'rm_listener', 'rm_flows', 'rm_pair', 'rm_isolated'}),
        ('rest_allow_all', 'part5', {'tenant_red', 'tenant_blue', 'tenant_flows'}),  # NORMAL at 1000: no isolation
    ])
    def test_mistake(self, lab, mistake, part, lost):
        """A deliberate mistake on the reference solution of its part loses exactly its elements."""
        grade = _replay(lab, _evaluation(f'mistake_{mistake}'), answers=f'solve_{part}')
        assert {t for t in _lost(grade) if _in_part(grade, t, part)} == lost
        assert all(v == 0 for name, v in _parts(grade).items() if name != part)

    def test_scopes_and_bonus(self, lab):
        grade = _replay(lab, _evaluation('final'), answers='final')
        for e in grade.get_grade_list():
            assert (e.scope == params.EXO_EVAL_SCOPE) == (str(e.title) in CHOICE_ELEMENTS), e.title
        assert {str(e.title) for e in grade.get_grade_list() if e.bonus} == BONUS_ELEMENTS

    @pytest.mark.parametrize('patch, lost', [
        # h13 answers h11: no VLAN isolation
        (lambda d: _patch_output('h11', 1, d.ip('h13'), lambda out: out.replace('0 received', '1 received')
                                 + f"\n64 bytes from {d.ip('h13')}: icmp_seq=1 ttl=64\n"), {'sw1_vlans': 4}),
        # the SSH port of web2 reachable from client2 (a trace that forwards)
        (lambda d: _patch_output('sw2', 1, f"nw_src={d.ip('client2')},nw_dst={d.ip('web2')},tcp_src=40000,tcp_dst=22",
                                 lambda out: out.replace('Datapath actions: drop', 'Datapath actions: 2')),
         {'acl_web': 4}),
        # the meter at another rate
        (lambda d: _patch_output('sw5a', 1, 'dump-meters', lambda out: re.sub(r'rate=\d+', 'rate=1000', out)),
         {'bonus_meter': 2, 'bonus_flow': 2, 'bonus_rate': 2}),
        # sw3 not connected
        (lambda d: _patch_output('sw3', 2, 'list Bridge', lambda out: out.replace('"is_connected"', '"was"')
                                 .replace('true,', 'false,')),
         {'sw3_connected': 3, 'sw3_secure': 2, 'sw3_table_miss': 2, 'sw3_learned': 2, 'sw3_ping': 2}),
        # the passive OpenFlow listener of sw4 on another port
        (lambda d: _patch_output('sw4', 1, 'list Bridge', lambda out: out.replace(f'ptcp:{d.listen4}', 'ptcp:6634')),
         {'rm_listener': 2, 'rm_flows': 2}),
        # eth3 of sw4 with the number OVS chose instead of the one asked
        (lambda d: _patch_output('sw4', 1, 'list Bridge', lambda out: out.replace(
            f'"ofport":{d.ofports4["eth3"]},', '"ofport":3,').replace(f',{d.ofports4["eth3"]},', ',3,')),
         {'rm_bridge': 2}),
    ])
    def test_one_thing_wrong(self, lab, patch, lost):
        evaluation = _evaluation('final')
        grade = _replay(lab, evaluation, answers='final', patch=patch(_data_of(lab, evaluation)))
        assert _lost(grade) == lost

    def test_system_id_answer_forms(self, lab):
        evaluation = _evaluation('final')
        data = _data_of(lab, evaluation)
        for typed in (data.system_id4, f'"{data.system_id4}"', f'  {data.system_id4.upper()} '):
            grade = _replay(lab, evaluation, answers='final')
            hashes = [h for h, v in grade.get_cheat_answers('final').items() if 'system_id' in v]
            assert len(hashes) == 1
            answer = json.loads(grade.get_cheat_answers('final')[hashes[0]])
            answer['system_id'] = typed
            grade._answers[hashes[0]] = json.dumps(answer)
            grade.reset_before_grade()
            grade.grade()
            assert 'answer_system_id' not in _lost(grade), typed


# ---------------------------------------------------------------------------
# data, topology, states
# ---------------------------------------------------------------------------


class TestLab:
    def test_data(self, lab):
        for _ in range(200):
            d = lab.Data.generate()
            assert lab.Data.from_dict(d.to_dict()).to_dict() == d.to_dict()
            assert d.vlan_a != d.vlan_b and all(101 <= v <= 899 and v % 100 for v in (d.vlan_a, d.vlan_b))
            assert set(d.ofports2) == set(lab.SW2_PORTS.values()) and len(set(d.ofports2.values())) == 4
            assert set(d.ofports4) == set(lab.SW4_PORTS.values()) and len(set(d.ofports4.values())) == 3
            for ofports in (d.ofports2, d.ofports4, d.ofports5a, d.ofports5b):
                assert all(5 <= p < 49 for p in ofports.values())
            assert len(set(d.ofports5a.values())) == 5 and len(set(d.ofports5b.values())) == 3
            assert d.dpid5a != d.dpid5b and all(1000 <= x < 9999 for x in (d.dpid5a, d.dpid5b))
            assert d.dpid3 >= 0x10000000 and d.dpid1 >= 0x10000000
            assert 16001 <= d.listen4 < 17000 and re.fullmatch(r'[0-9a-f-]{36}', d.system_id4)
            assert d.meter_rate % 500 == 0 and d.meter_rate not in (1000, 5000) and 2500 <= d.meter_rate <= 9500
            macs = {d.mac(h) for h in lab.HOSTS}
            assert len(macs) == len(lab.HOSTS) and all(m.startswith('02:53:44:') for m in macs)
            nets = [d.nets.lan1, d.nets.lan2, d.nets.lan3, d.nets.lan4, d.nets.lan5, d.nets.lan5g, d.nets.ctrl3,
                    d.nets.mgmt4, d.nets.ctrl5]
            assert len({str(n) for n in nets}) == 9 and all(n.is_private for n in nets)

    def test_machines(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        assert len(ns._machine_specs) == 28 and ns.get_weight() == 28
        no_terminal = {m for m, spec in ns._machine_specs.items() if spec.get('allow_connection') is False}
        assert no_terminal == {'sw4', 'ctl5', 'sw5a', 'sw5b'}
        sdn_image = {m for m, spec in ns._machine_specs.items() if 'image' in spec}
        assert sdn_image == {'sw1', 'sw2', 'sw3', 'adm4', 'sw4', 'sw5a', 'sw5b', 'ctl3', 'ctl5'}
        topology = ns._topology
        for net, machines in topology.items():
            for m, iface in machines.items():
                assert isinstance(iface, tuple) == (m in lab.HOSTS), (net, m)
        assert topology['sw2_db2']['sw2'] == 2 and topology['trunk5'] == {'sw5a': 1, 'sw5b': 1}
        assert topology['mgmt4'] == {'adm4': 0, 'sw4': 0} and topology['sw4_h43']['sw4'] == 3

    def test_states(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())

        def ops(state):
            ns._ops, ns._host_ops = {}, {}
            ns.reset_state_results()
            getattr(ns, state)()
            return {(step, m): [str(op) for op in op_list if isinstance(op, str)]
                    for step, machines in ns._ops.items() for m, op_list in machines.items()}

        initial = ops('initial')
        for sw in lab.SWITCHES:
            assert any('ovs-ctl --system-id=random start' in c for c in initial[(1, sw)]), sw
        sw2 = ' '.join(initial[(1, 'sw2')])
        assert 'fail-mode=secure' in sw2 and all(f'ofport_request={p}' in sw2 for p in data.ofports2.values())
        assert not any('add-br' in c for c in initial[(1, 'sw1')] + initial[(1, 'sw4')])
        sw4 = ' '.join(initial[(1, 'sw4')])
        assert f"set-manager ptcp:6640:{data.ip('sw4')}" in sw4 and data.system_id4 in sw4
        assert any('os_ken.app.ofctl_rest' in c for c in initial[(1, 'ctl5')])
        assert any(f"set-controller br0 tcp:{data.ip('ctl5')}:6653" in c for c in initial[(2, 'sw5a')])
        final = ops('final')
        assert any(f'tag={data.vlan_a}' in c for c in final[(1, 'sw1')])
        assert any('replace-flows br0 /root/acl.flows' in c for c in final[(1, 'sw2')])
        assert any('os_ken.app.simple_switch_13' in c for c in final[(1, 'ctl3')])
        assert any('fail-mode=secure' in c for c in final[(2, 'sw3')])
        adm4 = ' '.join(final[(1, 'adm4')])
        assert f"ovs-vsctl --db=tcp:{data.ip('sw4')}:6640 --timeout=5 --may-exist add-br br0" in adm4
        assert f"set-controller br0 ptcp:{data.listen4}" in adm4
        assert all(f'ofport_request={p}' in adm4 for p in data.ofports4.values())
        assert f"replace-flows tcp:{data.ip('sw4')}:{data.listen4} /root/sw4.flows" in adm4
        assert (1, 'sw4') not in final  # everything of part 4 from adm4
        rest = ' '.join(final[(1, 'ops5')])
        assert rest.count('flowentry/add') == 8 + 2 and 'meterentry/add' in rest and 'meterentry/modify' in rest

    def test_reference_flows(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        acl = ns.acl_flows().splitlines()
        assert acl[0] == 'priority=500,arp,actions=NORMAL' and acl[-1] == 'priority=0,actions=drop'
        assert len(acl) == 10 and all('actions=' in line for line in acl)
        remote = ns.remote_flows().splitlines()
        p41, p42, p43 = (data.ofport4(h) for h in ('h41', 'h42', 'h43'))
        assert remote == [f'priority=100,in_port={p41},actions=output:{p42}',
                          f'priority=100,in_port={p42},actions=output:{p41}', 'priority=0,actions=drop']
        assert not any(f'in_port={p43},' in line or line.endswith(f'output:{p43}') for line in remote)

    def test_english_identifiers(self, lab, data):
        french = re.compile(r'(routeur|reseau|sonde|serveur|partie|commutateur|controleur|locataire|rouge|bleu)', re.I)
        names = list(lab.NetScheme._machine_specs) + list(lab._LINKS)
        names += [n for n in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, n), '_is_sre_state', False)]
        names += [f.name for f in data.__dataclass_fields__.values()] + list(vars(data.ips)) + list(vars(data.nets))
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        grade = lab.Grade(net_scheme=ns)
        grade.reset_before_grade()
        grade.grade()
        names += [str(e.title) for e in grade.get_grade_list()] + [str(p.title) for p in grade.get_grade_parts()]
        fields = [f for q in grade.get_questions_ordered() for f in form_spec.form_fields(_text(q.description))]
        names += [f['name'] for f in fields] + [c for f in fields for c in f.get('choices', [])]
        assert 'final' in names and 'solve_bonus' in names and 'solve_part4' in names
        bad = [n for n in names if french.search(n) or not re.fullmatch(r'[a-z0-9_.:-]+', n)]
        assert bad == []

    def test_dropdowns_never_right_first(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        grade = lab.Grade(net_scheme=ns)
        grade.reset_before_grade()
        grade.grade()
        answers = {}
        for value in grade.get_cheat_answers('final').values():
            answers.update(json.loads(value))
        for q in grade.get_questions_ordered():
            for f in form_spec.form_fields(_text(q.description)):
                if f.get('choices'):
                    assert f['choices'][0] != answers[f['name']], f['name']

    def test_hashes_are_new(self, lab):
        """Random question hashes, none of them taken from sdn.py (whose questions they replace)."""
        def hashes(path):
            return set(re.findall(r'hash="([0-9a-f]{16})"', path.read_text()))
        mine = hashes(_LAB_PATH)
        assert len(mine) == 12
        assert not mine & hashes(_LAB_PATH.with_name('sdn.py'))
        assert not mine & hashes(_LAB_PATH.with_name('sdn2.py'))


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------


def _instructor_literals():
    """The literals of the tr() calls inside instructor(...)."""
    literals = []
    for node in ast.walk(ast.parse(_LAB_PATH.read_text())):
        if isinstance(node, ast.Call) and getattr(node.func, 'id', '') == 'instructor':
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and getattr(sub.func, 'id', '') == 'tr' and sub.args \
                        and isinstance(sub.args[0], ast.Constant):
                    literals.append(sub.args[0].value)
    return literals


def _texts(lab, data, instructor=True):
    name = _running_name()
    marker = Path(params.instructor_mode_marker_filename(name))
    if instructor:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    elif marker.exists():
        marker.unlink()
    ns = lab.NetScheme(data=data, running_lab_name=name)
    grade = lab.Grade(net_scheme=ns)
    grade.reset_before_grade()
    grade.grade()
    course, numbering = resolve_informations(ns.informations)
    return course, numbering, grade


class TestTexts:
    def test_course(self, lab, data, tmp_pub_dir):
        course, numbering, _ = _texts(lab, data)
        assert [s.tag for s in numbering.sections('fr') if s.level == 1] == [
            'why', 'architecture', 'openflow', 'ovs', 'controllers', 'beyond', 'lab']
        assert [s.tag for s in numbering.sections('fr') if s.level == 2][-1:] == ['rest']
        assert 'remote' in [s.tag for s in numbering.sections('fr')]
        text = _text(course)
        assert '@@' not in text and 'Partie 1' not in text
        # no value of the instance: the course of another instance is the same text
        other = lab.Data.generate()
        other.compute_post_generate()
        other_course, _, _ = _texts(lab, other)
        assert _text(other_course) == text

    def test_translations(self, lab):
        """Every tr() text is translated in _TRANSLATIONS['en'] (the markup kept: checked for every lab of the
        directory by test_draft_misc_translations.py), the twelve instructor texts among them."""
        tree = check_sre_translations.ast.parse(_LAB_PATH.read_text())
        tr_strings = check_sre_translations.get_tr_strings(tree)
        assert set(lab._TRANSLATIONS) == {'en'} and lab.default_language == 'fr'
        english = lab._TRANSLATIONS['en']
        assert set(english) == set(tr_strings) and all(english.values())
        literals = _instructor_literals()
        assert len(literals) == 12 and set(literals) <= set(english)
        assert all(english[k] != k for k in literals)
        # three section titles, the names of the OpenFlow messages and JSON-RPC read the same in English
        assert {k for k in english if english[k] == k} == {'OpenFlow', 'Open vSwitch', 'Architecture',
                                                           'PACKET_IN', 'FLOW_MOD', 'PACKET_OUT', 'JSON-RPC'}
        for fr, en in english.items():
            assert set(re.findall(r'\{(\w+)', fr)) == set(re.findall(r'\{(\w+)', en)), fr[:60]
        assert lab.title.resolve('en') == 'SDN 1: Open vSwitch, OpenFlow and controllers'
        for state in STATES:
            description = getattr(lab.NetScheme, state)._sre_state_description
            assert description.resolve('en') != description.resolve('fr'), state

    def test_fragments_in_both_languages(self, lab, data, tmp_pub_dir):
        _, _, grade = _texts(lab, data)
        questions = grade.get_questions_ordered()
        assert len(questions) == 12
        with_fields = [q for q in questions if form_spec.form_fields(_text(q.description))]
        assert len(with_fields) == 5
        for q in questions:
            fr, en = _text(q.description, 'fr'), _text(q.description, 'en')
            assert form_spec.form_fields(fr) == form_spec.form_fields(en)
            assert strip_instructor(fr) != fr, _text(q.title)
            assert unwrap_instructor(fr) != unwrap_instructor(en), _text(q.title)

    def test_no_instructor_text_for_students(self, lab, data, tmp_pub_dir):
        _, _, grade = _texts(lab, data, instructor=False)
        for q in grade.get_questions_ordered():
            text = _text(q.description)
            assert '**Solution' not in text and "Pour l'enseignant" not in text and '**Réponses' not in text
            assert data.system_id4 not in text

    def test_rendering(self, lab, data, tmp_pub_dir):
        course, numbering, grade = _texts(lab, data)
        texts = {'informations': _text(course)}
        for index, q in enumerate(grade.get_questions_ordered()):
            texts[f'question {index}'] = _text(resolve_text(q.description, numbering))
        for name, text in texts.items():
            assert "{'" not in text and '@@ref' not in text, name
            assert not re.search(r"(?<![${%@])\{[a-z_][a-z0-9_]*\}", strip_instructor(text)), name
            for show in (False, True):
                assert '```' not in markdown_to_html(text, show_instructor=show), (name, show)

    def test_stripped_lab_file(self, lab, tmp_path):
        result = strip_tool.strip_source(_LAB_PATH.read_bytes())
        assert b'instructor(' not in result.data
        assert not result.warnings, result.warnings
        assert result.calls == 12 and result.translations == 12
        for text in (b'**Solution', b"Pour l'enseignant", b'For the instructor'):
            assert text not in result.data
        stripped = tmp_path / 'sdn1_stripped.py'
        stripped.write_bytes(result.data)
        spec = importlib.util.spec_from_file_location('sdn1_stripped', stripped)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        kept = module._TRANSLATIONS['en']
        literals = set(_instructor_literals())
        assert not set(kept) & literals
        assert len(kept) == len(lab._TRANSLATIONS['en']) - len(literals)
        grade = _replay(module, _evaluation('final'), answers='final')
        assert _totals(grade) == (TOTAL, TOTAL, 6)
