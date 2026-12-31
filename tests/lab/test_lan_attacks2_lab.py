"""The switch-security lab (lab/sre/_DRAFT_misc/lan-attacks2.py) without Docker.

The grading reads the switch (structural) and a hidden probe (behavioural), through the helpers of
lib/switch_security.py, lib/bridging.py, lib/arp.py and lib/dhcp.py.  To check the grading logic
offline, the reader helpers are patched to the value a switch with (or without) each part's defence
would give, and the few plain ``self.test`` reads (a ping, the HTTPS curls, MACsec) are fed
synthetic outputs.  With those it checks that each part alone gives its points, everything but it
the total minus its points, an untouched project 0, and a fully solved project the maximum + bonus.
The raw-output parsers are tested in tests/test_switch_security.py.  ``TestReplay`` replays real
evaluations once recorded in tests/mock_data/lan-attacks2/.
"""
import datetime
import importlib.util
import json
import re
import sys
import types
from pathlib import Path

import pytest

from SRE import params

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import switch_security as ss   # noqa: E402
import bridging                # noqa: E402
import arp                     # noqa: E402
import dhcp                    # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'lan-attacks2.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'lan-attacks2'

POINTS = {'part1': 14, 'part2': 14, 'part3': 14, 'part4': 16, 'part5': 14, 'part6': 12, 'part7': 16,
          'bonus': 6}
BONUS_PARTS = ('bonus',)
NON_BONUS_TOTAL = sum(v for k, v in POINTS.items() if k not in BONUS_PARTS)   # 100
BONUS_TOTAL = sum(v for k, v in POINTS.items() if k in BONUS_PARTS)           # 6
ALL_PARTS = set(POINTS)
SOLVE_STATE = {p: f'solve_{p}' for p in POINTS}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('lan_attacks2_lab_under_test', _LAB_PATH)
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


# ---------------------------------------------------------------------------
# the patched reader helpers and the synthetic self.test outputs
# ---------------------------------------------------------------------------


def _patch_readers(monkeypatch, lab, data, solved):
    d = data

    def port_settings(grade, sw, step=1):
        if sw == 'sw1':
            on = 'part1' in solved
            locked = {'locked': on, 'learning': not on}
            return {'eth0': dict(locked), 'eth1': dict(locked)}
        if sw == 'sw4':
            on = 'part4' in solved
            return {'eth0': {'root_block': on, 'guard': on}, 'eth1': {}}
        return {}

    def ruleset_has(grade, machine, *needles, step=1):
        return (('part2' in solved and machine == 'sw2') or ('part5' in solved and machine == 'sw5')
                or ('part6' in solved and machine == 'sw6'))

    def dhcp_probe(grade, machine, spec, step=1, timeout=30):
        offers = [types.SimpleNamespace(server_id=str(d.ips.srv2.ip))]
        if 'part2' not in solved:
            offers.append(types.SimpleNamespace(server_id=str(d.ips.rogue2.ip)))
        return {'eth0': {'d2': offers}}

    def get_bridge_vlans(grade, machine, step=1):
        pvid = d.native_vlan if 'part3' in solved else d.user_vlan_a
        return {'eth0': {pvid: {'pvid': True, 'untagged': True},
                         d.user_vlan_b: {'pvid': False, 'untagged': False}}}

    def vlan_hop(grade, machine, send, sniff, marker, tags=(), step=1, **kw):
        return {'arrived': 'part3' not in solved}

    def is_root(grade, sw, step=1):
        return 'part4' in solved

    def send_bpdu(grade, machine, iface, step=1, **kw):
        return {'sent': 4}

    def source_spoof(grade, machine, step=1, **kw):
        return {'legit_arrived': True, 'spoof_arrived': 'part6' not in solved}

    def arp_spoof(grade, machine, iface, claim_ip, as_mac, target_ip, target_mac, count=3, step=1):
        return {'errors': [], 'result': {'sent': count}}

    def get_neigh(grade, machine, step=1):
        mac = d.macs.a5 if 'part5' in solved else d.macs.spy5
        return {str(d.ips.a5.ip): {'lladdr': bridging.normalize_mac(mac), 'state': 'REACHABLE'}}

    monkeypatch.setattr(ss, 'port_settings', port_settings)
    monkeypatch.setattr(ss, 'ruleset_has', ruleset_has)
    monkeypatch.setattr(ss, 'vlan_hop', vlan_hop)
    monkeypatch.setattr(ss, 'is_root', is_root)
    monkeypatch.setattr(ss, 'send_bpdu', send_bpdu)
    monkeypatch.setattr(ss, 'source_spoof', source_spoof)
    monkeypatch.setattr(dhcp, 'dhcp_probe', dhcp_probe)
    monkeypatch.setattr(bridging, 'get_bridge_vlans', get_bridge_vlans)
    monkeypatch.setattr(arp, 'arp_spoof', arp_spoof)
    monkeypatch.setattr(arp, 'get_neigh', get_neigh)


def _cmd_outputs(lab, data, solved):
    """Synthetic outputs for the plain self.test reads (ping, HTTPS curls, MACsec)."""
    def outputs(machine, command, step):
        if 'ping' in command and 'macsec' not in command:
            if command.rstrip().endswith(str(data.ips.h1_m.ip)):     # the MACsec ping of the bonus
                return ('', 0 if 'bonus' in solved else 1)
            return ('2 packets transmitted, 2 received\n', 0)        # a1->h1, the priming ping
        if 'ip -o link show macsec0' in command:
            return (('5: macsec0@eth0: <...> \n' if 'bonus' in solved else ''), 0)
        if 'https://' in command and '-D -' in command:
            if 'part7' in solved:
                return ('HTTP/2 200 \r\nstrict-transport-security: max-age=31536000\r\n\r\n', 0)
            return ('', 1)
        if 'https://' in command and 'http_code' in command:
            return (('200' if 'part7' in solved else '000'), 0)
        if 'http://' in command and 'http_code' in command:
            return (('308' if 'part7' in solved else '200'), 0)
        return ('', 1)
    return outputs


def _simulate(lab, data, monkeypatch, solved):
    """Multi-pass grade() like run_tests(), with the readers patched and the plain reads synthetic;
    the solve states of *solved* fill the forms."""
    _patch_readers(monkeypatch, lab, data, solved)
    outputs = _cmd_outputs(lab, data, solved)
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
            merged = {}
            for part in solved:
                merged.update(grade.get_cheat_answers(SOLVE_STATE[part]) or {})
            grade._answers = merged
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


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.secret == data.secret
        assert (again.user_vlan_a, again.native_vlan) == (data.user_vlan_a, data.native_vlan)
        assert str(again.nets.lan1) == str(data.nets.lan1)

    def test_draws(self, data):
        assert data.secret.startswith('FLAG-')
        vlans = {data.user_vlan_a, data.user_vlan_b, data.native_vlan}
        assert len(vlans) == 3 and 1 not in vlans
        assert data.native_vlan not in (data.user_vlan_a, data.user_vlan_b)
        for m in ('a1', 'h1', 'victim5', 'a5', 'spy5', 'a6', 'h6'):
            assert bridging.normalize_mac(getattr(data.macs, m)).startswith('02:53:52')

    def test_two_instances_differ(self, lab):
        a, b = lab.Data.generate(), lab.Data.generate()
        assert a.secret != b.secret
        assert (a.nets.lan1, a.user_vlan_a) != (b.nets.lan1, b.user_vlan_a)


# ---------------------------------------------------------------------------
# the course holds no value of the instance
# ---------------------------------------------------------------------------


class TestCourse:
    def test_course_is_generic(self, lab, tmp_pub_dir):
        a = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        b = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        assert str(a.informations) == str(b.informations)

    def test_course_holds_no_instance_value(self, lab, data, tmp_pub_dir):
        course = str(lab.NetScheme(data=data, running_lab_name=_running_name()).informations)
        assert data.secret not in course
        for m in ('a1', 'srv2', 'victim5', 'a6', 'web7'):
            assert str(getattr(data.ips, m).ip) not in course
        # A VLAN id is a small number, and the course has small numbers of its own (a port, the id of an example):
        # one project in sixteen draws one of them.  So a project is given ids this text does not hold, in the ranges
        # of the lab: one that is found in its course comes from the project.
        free = [vlan for vlan in range(10, 200) if not re.search(rf'\b({vlan}|{900 + vlan})\b', course)]
        other = lab.Data.generate()
        other.user_vlan_a, other.user_vlan_b, other.native_vlan = free[0], free[1], 900 + free[2]
        course = str(lab.NetScheme(data=other, running_lab_name=_running_name()).informations)
        for vlan in (other.user_vlan_a, other.user_vlan_b, other.native_vlan):
            assert re.search(rf'\b{vlan}\b', course) is None


# ---------------------------------------------------------------------------
# initial and the solve states
# ---------------------------------------------------------------------------


class TestInitial:
    def test_bridges_without_defences(self, ns):
        ops = _state_ops(ns, 'initial')
        for sw in ('sw1', 'sw2', 'sw3', 'sw4', 'sw5', 'sw6', 'sw7'):
            assert any('ip link add name br0 type bridge' in c for c in _cmds(ops, sw))
        # no part's defence is present at the start
        assert not any('locked on' in c for c in _cmds(ops, 'sw1'))
        assert not any('root_block' in c for c in _cmds(ops, 'sw4'))
        assert 'dhcpsnoop' not in '\n'.join(_cmds(ops, 'sw2'))
        assert 'dai' not in '\n'.join(_cmds(ops, 'sw5'))
        assert 'srcguard' not in '\n'.join(_cmds(ops, 'sw6'))
        # the trap: the trunk's native VLAN is the victim's user VLAN
        assert any(f'vid {ns.data.user_vlan_a} pvid untagged' in c for c in _cmds(ops, 'sw3'))

    def test_servers_and_probes(self, ns):
        ops = _state_ops(ns, 'initial')
        assert any('dnsmasq' in c for c in _cmds(ops, 'srv2'))
        assert any('dnsmasq' in c for c in _cmds(ops, 'rogue2'))
        assert dhcp.DHCP_PROBE_PATH in _files(ops, 'a2')
        assert ss.SWITCH_PROBE_PATH in _files(ops, 'probe3')
        assert arp.ARP_PROBE_PATH in _files(ops, 'spy5')
        # web7 serves cleartext HTTP with the secret, the CA is on the probe
        assert any('listen 80' in v for v in _files(ops, 'web7').values())
        assert '/usr/local/share/ca.crt' in _files(ops, 'probe7')


SOLVE_MACHINES = {
    'solve_part1': {'sw1'}, 'solve_part2': {'sw2'}, 'solve_part3': {'sw3'}, 'solve_part4': {'sw4'},
    'solve_part5': {'sw5'}, 'solve_part6': {'sw6'}, 'solve_part7': {'web7'},
    'solve_bonus': {'a1', 'h1'},
}


class TestStates:
    @pytest.mark.parametrize('state', sorted(SOLVE_MACHINES))
    def test_machines(self, ns, state):
        assert {m for (_s, m) in _state_ops(ns, state)} == SOLVE_MACHINES[state]

    def test_each_solve_touches_only_its_defence(self, ns):
        assert any('locked on' in c for c in _cmds(_state_ops(ns, 'solve_part1'), 'sw1'))
        assert 'dhcpsnoop' in '\n'.join(_cmds(_state_ops(ns, 'solve_part2'), 'sw2'))
        assert any(f'vid {ns.data.native_vlan} pvid untagged' in c
                   for c in _cmds(_state_ops(ns, 'solve_part3'), 'sw3'))
        part4 = _cmds(_state_ops(ns, 'solve_part4'), 'sw4')
        assert any('root_block on' in c for c in part4) and any('guard on' in c for c in part4)
        assert 'dai' in '\n'.join(_cmds(_state_ops(ns, 'solve_part5'), 'sw5'))
        assert 'srcguard' in '\n'.join(_cmds(_state_ops(ns, 'solve_part6'), 'sw6'))
        assert any('443 ssl' in v for v in _files(_state_ops(ns, 'solve_part7'), 'web7').values())
        assert any('macsec' in c for c in _cmds(_state_ops(ns, 'solve_bonus'), 'a1'))


# ---------------------------------------------------------------------------
# the grade
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, monkeypatch, tmp_pub_dir):
        grade = _simulate(lab, data, monkeypatch, set())
        parts = {}
        for e in grade.get_grade_list():
            parts.setdefault(str(e.grade_part), [0, set()])
            parts[str(e.grade_part)][0] += e.max_grade
            parts[str(e.grade_part)][1].add(bool(e.bonus))
        assert {p: v[0] for p, v in parts.items()} == POINTS
        assert all(v[1] == {p in BONUS_PARTS} for p, v in parts.items())

    def test_untouched_scores_zero(self, lab, data, monkeypatch, tmp_pub_dir):
        grade = _simulate(lab, data, monkeypatch, set())
        assert _totals(grade) == (0, 0)

    def test_final_reaches_the_maximum(self, lab, data, monkeypatch, tmp_pub_dir):
        grade = _simulate(lab, data, monkeypatch, ALL_PARTS)
        assert _lost(grade) == set()
        assert _totals(grade) == (NON_BONUS_TOTAL, BONUS_TOTAL)

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_each_part_alone(self, lab, data, monkeypatch, part, tmp_pub_dir):
        grade = _simulate(lab, data, monkeypatch, {part})
        want = (POINTS[part], 0) if part not in BONUS_PARTS else (0, POINTS[part])
        assert _totals(grade) == want

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_everything_but_one_part(self, lab, data, monkeypatch, part, tmp_pub_dir):
        grade = _simulate(lab, data, monkeypatch, ALL_PARTS - {part})
        non_bonus = NON_BONUS_TOTAL - (POINTS[part] if part not in BONUS_PARTS else 0)
        bonus = BONUS_TOTAL - (POINTS[part] if part in BONUS_PARTS else 0)
        assert _totals(grade) == (non_bonus, bonus)

    def test_forms_have_their_final_cheat_answers(self, lab, data, monkeypatch, tmp_pub_dir):
        grade = _simulate(lab, data, monkeypatch, set())
        final = grade.get_cheat_answers('final')
        forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
        assert len(forms) == 1 and all(q.question_hash in final for q in forms)

    def test_every_question_has_its_own_fixed_hash(self, lab):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 9


# ---------------------------------------------------------------------------
# hints: free (rule 18)
# ---------------------------------------------------------------------------


class TestHints:
    def test_hints_are_free(self, lab, data, monkeypatch, tmp_pub_dir):
        """Taking every hint does not change the grade (no penalty)."""
        import SRE.hints as hints_mod
        grade = _simulate(lab, data, monkeypatch, set())
        before = _totals(grade)
        # a second grade with every hint taken, same (untouched) reads
        _patch_readers(monkeypatch, lab, data, set())
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        g2 = lab.Grade(net_scheme=ns)
        g2._default_language = lab.default_language
        g2.reset_before_grade()
        g2.grade()
        taken = []
        for q in g2.get_questions_ordered():
            for level in (1, 2, 3):
                try:
                    taken.append(hints_mod.entry(q.question_hash, level))
                except Exception:
                    pass
        g2._hints = taken
        g2.reset_before_grade()
        g2.grade()
        assert _totals(g2) == before


# ---------------------------------------------------------------------------
# replay of real evaluations (once recorded on a test host)
# ---------------------------------------------------------------------------


def _replay(lab, kind):
    """Run grade() against the real command outputs captured live (tests/mock_data/lan-attacks2/),
    with the real reader helpers (no patching): this replays the live 0 / maximum through the real
    parsers.  Returns (grade, captured)."""
    captured = json.loads((MOCK / f'{kind}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"
    data = lab.Data.from_json(json.dumps(stored))
    outputs, answers = captured['outputs'], captured.get('answers', {})
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    first, step = True, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        if first:
            grade._answers = answers
            first = False
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                group = outputs.get(f"{m} {s}", {})
                for c in list(cmds):
                    v = group.get(c[0])
                    cmds[c] = tuple(v) if v is not None else ('', 1)
        step += 1
    return grade, captured


@pytest.mark.skipif(not (MOCK / 'untouched.json').exists(),
                    reason='no live captures in tests/mock_data/lan-attacks2/ yet')
class TestReplay:
    def test_untouched(self, lab, tmp_pub_dir):
        grade, cap = _replay(lab, 'untouched')
        assert _totals(grade) == (0, 0) == tuple(cap['total'])

    def test_final(self, lab, tmp_pub_dir):
        grade, cap = _replay(lab, 'final')
        assert _lost(grade) == set()
        assert _totals(grade) == (NON_BONUS_TOTAL, BONUS_TOTAL) == tuple(cap['total'])
