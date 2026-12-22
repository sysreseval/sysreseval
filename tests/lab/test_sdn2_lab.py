"""Offline tests of lab/sre/_DRAFT_misc/sdn2.py (SDN 2: pipelines, groups and controller applications),
without Docker.

tests/mock_data/sdn2/lab/ holds real evaluations of the lab (s13, 2026-11-28, the published images
netdev13:1.36 / base13:1.36: Open vSwitch 3.5.0, OS-Ken 3.0.1), exported with ``sre cat --json``: a fresh
project (``lab_eval_initial``, 0), the same project once ``final`` was applied (``lab_eval_final``, 64 + 6
bonus), one fresh project per part state applied alone (``lab_eval_part1`` ... ``lab_eval_bonus``) and
deliberate mistakes on those projects (``lab_eval_mistake_*``, each on the reference solution of its part:
the admission of sw1 without its IP address check, a single NORMAL entry on sw1, the replies of the web
servers no longer rewritten, sw3b sending on the primary link without a group, the application of ctl4
without its cookie, the controller of ctl5 without ``--ca-certs``).  The commands of the grader depend on
the lab data only, so a replay with the data of an evaluation must register exactly its archived commands
and give its archived grades.  After a deliberate change of the grader's commands, capture them again.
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
from SRE.instructor_text import (  # noqa: E402
    keep_fragments,
    markdown_to_html,
    strip_instructor,
    unwrap_instructor,
)
import check_sre_translations  # noqa: E402
import strip_instructor as strip_tool  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'sdn2.py'
_MOCK = _REPO / 'tests' / 'mock_data' / 'sdn2' / 'lab'

#: part -> (behavioural points, form points)
POINTS = {'part1': (13, 3), 'part2': (13, 3), 'part3': (13, 3), 'part4': (13, 3), 'bonus': (6, 0)}
TOTAL = 64
FORM_ELEMENTS = {'answer_flood', 'answer_goto', 'answer_ofport1', 'answer_copy', 'answer_backup', 'answer_sticky',
                 'answer_ofport3', 'answer_none', 'answer_who', 'answer_event', 'answer_phase', 'answer_ofport4'}
CHOICE_ELEMENTS = {'answer_flood', 'answer_goto', 'answer_copy', 'answer_backup', 'answer_sticky', 'answer_none',
                   'answer_who', 'answer_event', 'answer_phase'}
BONUS_ELEMENTS = {'tls_ssl', 'tls_connected', 'tls_traffic'}
STATES = ('solve_part1', 'solve_part2', 'solve_part3', 'solve_part4', 'solve_bonus', 'final')


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('sdn2_lab_under_test', _LAB_PATH)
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
        ('ps_no_ip_check', 'part1', {'ps_ip_spoof'}),
        ('ps_single_table', 'part1', {'ps_pipeline', 'ps_ip_spoof', 'ps_mac_spoof', 'ps_arp_spoof'}),
        ('lb_no_reply_rewrite', 'part2', {'lb_served', 'lb_both'}),
        ('ff_one_side', 'part3', {'ff_groups', 'ff_normal', 'ff_failover', 'ff_restore'}),
        ('app_no_cookie', 'part4', {'app_table_miss', 'app_learning', 'app_policy'}),
        ('tls_no_ca', 'bonus', {'tls_connected', 'tls_traffic'}),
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
        # the trace of sw3a without link3p still on the primary port: no failover there
        (lambda d: _patch_output('sw3a', 3, 'ofproto/trace', lambda out: out.replace(
            f"output:{d.ofport3('sw3a', 'backup')}", f"output:{d.ofport3('sw3a', 'primary')}")), {'ff_failover': 5}),
        # sw5 pointed at the controller in plain TCP
        (lambda d: _patch_output('sw5', 2, 'list Bridge', lambda out: out.replace('"ssl:', '"tcp:')),
         {'tls_ssl': 2, 'tls_connected': 2, 'tls_traffic': 2}),
        # another application than policy_switch.py on ctl4
        (lambda d: _patch_output('ctl4', 2, 'ps -eo args', lambda out: out.replace('policy_switch.py', 'other.py')),
         {'app_running': 2, 'app_table_miss': 1, 'app_learning': 4, 'app_policy': 4, 'app_server': 2}),
        # both buckets of the select group towards web2a
        (lambda d: _patch_output('sw2', 1, 'dump-groups', lambda out: out.replace(
            f"output:{d.ofport2('web2b')}", f"output:{d.ofport2('web2a')}")),
         {'lb_group': 3, 'lb_flow': 2, 'lb_served': 4, 'lb_both': 4}),
        # every request answered by web2a
        (lambda d: _patch_output('client2', 1, 'curl', lambda out: out.replace('SERVER=web2b', 'SERVER=web2a')),
         {'lb_both': 4}),
    ])
    def test_one_thing_wrong(self, lab, patch, lost):
        evaluation = _evaluation('final')
        grade = _replay(lab, evaluation, answers='final', patch=patch(_data_of(lab, evaluation)))
        assert _lost(grade) == lost


def _in_part(grade, title, part):
    return any(str(e.title) == title and str(e.grade_part) == part for e in grade.get_grade_list())


# ---------------------------------------------------------------------------
# data, topology, states
# ---------------------------------------------------------------------------


class TestLab:
    def test_data(self, lab):
        for _ in range(200):
            d = lab.Data.generate()
            assert lab.Data.from_dict(d.to_dict()).to_dict() == d.to_dict()
            for ofports, ports in ((d.ofports1, lab.SW1_PORTS), (d.ofports2, lab.SW2_PORTS),
                                   (d.ofports3a, lab.SW3_PORTS), (d.ofports3b, lab.SW3_PORTS),
                                   (d.ofports4, lab.SW4_PORTS)):
                assert set(ofports) == set(ports.values()) and len(set(ofports.values())) == len(ports)
                assert all(5 <= p < 49 for p in ofports.values())
            assert 0x10000000 <= d.cookie4 <= 0xFFFFFFFF
            names = lab.HOSTS + ('vip2',)
            macs = {d.mac(h) for h in names}
            assert len(macs) == len(names) and all(m.startswith('02:53:44:') for m in macs)
            assert d.ips.vip2 not in [getattr(d.ips, h) for h in lab.P2_HOSTS]
            nets = [d.nets.lan1, d.nets.lan2, d.nets.lan3, d.nets.lan4, d.nets.lan5, d.nets.ctrl4, d.nets.ctrl5]
            assert len({str(n) for n in nets}) == 7 and all(n.is_private for n in nets)

    def test_machines(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        assert len(ns._machine_specs) == 22 and ns.get_weight() == 22
        no_terminal = {m for m, spec in ns._machine_specs.items() if spec.get('allow_connection') is False}
        assert no_terminal == {'sw4'}
        sdn_image = {m for m, spec in ns._machine_specs.items() if 'image' in spec}
        assert sdn_image == {'sw1', 'sw2', 'sw3a', 'sw3b', 'sw4', 'sw5', 'ctl4', 'ctl5'}
        topology = ns._topology
        for net, machines in topology.items():
            for m, iface in machines.items():
                assert isinstance(iface, tuple) == (m in lab.HOSTS), (net, m)
        assert topology['link3p'] == {'sw3a': 1, 'sw3b': 1} and topology['link3s'] == {'sw3a': 2, 'sw3b': 2}
        assert topology['ctrl4'] == {'ctl4': 0, 'sw4': 0} and topology['sw4_srv4']['sw4'] == 4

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
        sw1 = ' '.join(initial[(1, 'sw1')])
        assert 'fail-mode=secure' in sw1 and all(f'ofport_request={p}' in sw1 for p in data.ofports1.values())
        assert 'fail-mode' not in ' '.join(initial[(1, 'sw2')])
        assert any(f"ip neigh replace {data.ip('vip2')} lladdr {data.mac('vip2')}" in c
                   for c in initial[(1, 'client2')])
        for sw in ('sw3a', 'sw3b'):
            commands = ' '.join(initial[(1, sw)])
            assert 'fail-mode=secure' in commands
            assert commands.count('ingress_policing_rate=2000') == 2
        sw4 = ' '.join(initial[(1, 'sw4')])
        assert f"set-controller br0 tcp:{data.ip('ctl4')}:6653" in sw4 and 'max_backoff=2000' in sw4
        assert not any('set-controller' in c for c in initial[(1, 'sw5')])
        final = ops('final')
        assert any('replace-flows br0 /root/pipeline.flows' in c for c in final[(1, 'sw1')])
        assert any('add-group br0' in c and 'type=select' in c for c in final[(1, 'sw2')])
        for sw in ('sw3a', 'sw3b'):
            assert any('type=fast_failover' in c and 'ip link set eth1 up' in c for c in final[(1, sw)])
        assert any('/root/apps/policy_switch.py' in c for c in final[(1, 'ctl4')])
        assert any('--ca-certs /root/pki/cacert.pem' in c for c in final[(1, 'ctl5')])
        assert any(f"set-controller br0 ssl:{data.ip('ctl5')}:6653" in c for c in final[(2, 'sw5')])

    def test_files_of_the_states(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        ns._ops, ns._host_ops = {}, {}
        ns.reset_state_results()
        ns.initial()
        ns.final()
        files = {}
        for machines in ns._ops.values():
            for m, op_list in machines.items():
                for op in op_list:
                    if not isinstance(op, str) and hasattr(op, 'filename'):
                        files[(m, op.filename)] = op
        assert ('ctl4', '/root/apps/hub.py') in files and ('ctl4', '/root/apps/policy_switch.py') in files
        for m, pki in (('ctl5', '/root/pki'), ('sw5', '/etc/openvswitch/pki')):
            name = m
            assert (m, f'{pki}/cacert.pem') in files and (m, f'{pki}/{name}-cert.pem') in files
            assert files[(m, f'{pki}/{name}-privkey.pem')].permissions == 0o600

    def test_applications_compile(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        compile(lab.HUB_SOURCE, 'hub.py', 'exec')
        source = ns.policy_app()
        compile(source, 'policy_switch.py', 'exec')
        assert f'COOKIE = {data.cookie4:#x}' in source and data.mac('guest4') in source
        assert data.mac('h41') in source and data.mac('h42') in source and data.mac('srv4') not in source

    def test_reference_flows(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        pipeline = ns.pipeline_flows().splitlines()
        assert len(pipeline) == 2 * 3 + 1 + 3 + 2
        assert sum('goto_table:1' in line for line in pipeline) == 6 and 'NORMAL' not in ns.pipeline_flows()
        assert pipeline[-2] == 'table=1,priority=50,dl_dst=ff:ff:ff:ff:ff:ff,actions=FLOOD'
        group = ns.lb_group()
        assert group.startswith('group_id=1,type=select,') and group.count('bucket=') == 2
        assert ns.lb_flows().count('\n') == 3 and f"nw_dst={data.ip('vip2')}" in ns.lb_flows()
        for sw in ('sw3a', 'sw3b'):
            primary, backup = data.ofport3(sw, 'primary'), data.ofport3(sw, 'backup')
            assert ns.ff_group(sw).endswith(f'bucket=watch_port:{primary},actions=output:{primary},'
                                            f'bucket=watch_port:{backup},actions=output:{backup}')
            assert 'FLOOD' not in ns.ff_flows(sw) and ns.ff_flows(sw).count('\n') == 3

    def test_processes(self, lab):
        ps = ('COMMAND\n/usr/bin/python3 /usr/bin/osken-manager --log-file /var/log/x.log /root/apps/policy_switch.py\n'
              'osken-manager os_ken.app.simple_switch_13\nvi /root/apps/osken-manager.txt\nps -eo args\n')
        found = lab._processes(ps, 'osken-manager')
        assert len(found) == 2 and 'policy_switch.py' in found[0] and 'simple_switch_13' in found[1]
        assert lab._processes('', 'osken-manager') == []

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
        assert 'final' in names and 'solve_bonus' in names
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
        def hashes(path):
            return set(re.findall(r'hash="([0-9a-f]{16})"', path.read_text()))
        mine = hashes(_LAB_PATH)
        assert len(mine) == 10
        assert not mine & hashes(_LAB_PATH.with_name('sdn1.py'))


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
            'recap', 'pipeline', 'groups', 'apps', 'security', 'beyond', 'lab']
        assert [s.tag for s in numbering.sections('fr') if s.level == 2] == [
            'tables', 'portsec', 'grouptypes', 'lb', 'failover', 'osken', 'ofmessages', 'run', 'tls', 'roles']
        text = _text(course)
        assert '@@' not in text and 'Partie 1' not in text
        other = lab.Data.generate()
        other.compute_post_generate()
        other_course, _, _ = _texts(lab, other)
        assert _text(other_course) == text

    def test_translations(self, lab):
        tree = check_sre_translations.ast.parse(_LAB_PATH.read_text())
        tr_strings = check_sre_translations.get_tr_strings(tree)
        assert set(lab._TRANSLATIONS) == {'en'} and lab.default_language == 'fr'
        english = lab._TRANSLATIONS['en']
        assert set(english) == set(tr_strings) and all(english.values())
        literals = _instructor_literals()
        assert len(literals) == 10 and set(literals) <= set(english)
        assert all(english[k] != k for k in literals)
        assert {k for k in english if english[k] == k} == set()
        for fr, en in english.items():
            assert set(re.findall(r'\{(\w+)', fr)) == set(re.findall(r'\{(\w+)', en)), fr[:60]
        assert lab.title.resolve('en') == 'SDN 2: pipelines, groups and controller applications'
        for state in STATES:
            description = getattr(lab.NetScheme, state)._sre_state_description
            assert description.resolve('en') != description.resolve('fr'), state

    def test_fragments_in_both_languages(self, lab, data, tmp_pub_dir):
        _, _, grade = _texts(lab, data)
        questions = grade.get_questions_ordered()
        assert len(questions) == 10
        with_fields = [q for q in questions if form_spec.form_fields(_text(q.description))]
        assert len(with_fields) == 4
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
            # the program of the solution; without the hints: the last level gives its main lines
            assert 'FORBIDDEN' not in keep_fragments(text, instructor=True, hints=0)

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
        assert result.calls == 10 and result.translations == 10
        for text in (b'**Solution', b"Pour l'enseignant", b'For the instructor'):
            assert text not in result.data
        stripped = tmp_path / 'sdn2_stripped.py'
        stripped.write_bytes(result.data)
        spec = importlib.util.spec_from_file_location('sdn2_stripped', stripped)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        kept = module._TRANSLATIONS['en']
        literals = set(_instructor_literals())
        assert not set(kept) & literals
        assert len(kept) == len(lab._TRANSLATIONS['en']) - len(literals)
        grade = _replay(module, _evaluation('final'), answers='final')
        assert _totals(grade) == (TOTAL, TOTAL, 6)
