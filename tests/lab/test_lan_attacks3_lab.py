"""The IPv6 LAN-security lab (lab/sre/_DRAFT_misc/lan-attacks3.py) without Docker.

The grading reads the switch and a hidden probe through the helpers of lib/ipv6_lan.py and lib/ipv6.py.
As for lan-attacks2, the reader helpers are patched to the value a switch with (or without) each
part's defence would give, so the grading logic can be checked offline (each part alone = its points,
everything but it = total minus its points, untouched 0, final max + bonus).  The raw-output parsers
and the attack frame builders are tested in tests/test_ipv6_lan.py.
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

import ipv6_lan as il        # noqa: E402
import ipv6 as ipv6lib       # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'lan-attacks3.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'lan-attacks3'

POINTS = {'part1': 20, 'part2': 18, 'part3': 16, 'part4': 16, 'bonus': 6}
BONUS_PARTS = ('bonus',)
NON_BONUS_TOTAL = sum(v for k, v in POINTS.items() if k not in BONUS_PARTS)   # 70
BONUS_TOTAL = sum(v for k, v in POINTS.items() if k in BONUS_PARTS)           # 6
ALL_PARTS = set(POINTS)
SOLVE_STATE = {p: f'solve_{p}' for p in POINTS}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('lan_attacks3_lab_under_test', _LAB_PATH)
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


def _norm_mac(mac):
    import bridging
    return bridging.normalize_mac(mac)


def _patch_readers(monkeypatch, lab, data, solved):
    d = data

    def ruleset_has(grade, machine, *needles, step=1):
        want = {'sw1': 'part1', 'sw2': 'part2', 'sw3': 'part3', 'sw4': 'part4'}.get(machine)
        return want in solved

    def route_mentions(grade, machine, text, step=1):
        if str(lab.BOGUS_PREFIX.network_address).startswith(text.lower()):     # not 'bad': fd3c:bad7:… is drawn too
            return 'part1' not in solved          # the bogus prefix: installed unless RA guard
        return True                                # the real prefix is always learned

    def neigh_lladdr(grade, machine, ip, step=1):
        mac = d.macs.server2 if 'part2' in solved else d.macs.spy2
        return _norm_mac(mac)

    def count_routes(grade, machine, prefix, step=1):
        return 2 if 'part4' in solved else 40

    def ipv6_probe(grade, machine, spec, step=1, timeout=30):
        # two dnsmasq instances share a fallback DUID: they are told apart by their source address
        replies = [types.SimpleNamespace(msg_type='ADVERTISE', src='fe80::5e2', server_duid='dup')]
        if 'part3' not in solved:
            replies.append(types.SimpleNamespace(msg_type='ADVERTISE', src='fe80::6839', server_duid='dup'))
        return [], {'s3': replies}

    def noop(grade, machine, step=1, **kw):
        return {'sent': 4}

    monkeypatch.setattr(il, 'ruleset_has', ruleset_has)
    monkeypatch.setattr(il, 'route_mentions', route_mentions)
    monkeypatch.setattr(il, 'neigh_lladdr', neigh_lladdr)
    monkeypatch.setattr(il, 'count_routes', count_routes)
    monkeypatch.setattr(il, 'fake_ra', noop)
    monkeypatch.setattr(il, 'fake_na', noop)
    monkeypatch.setattr(il, 'ra_flood', noop)
    monkeypatch.setattr(ipv6lib, 'ipv6_probe', ipv6_probe)


def _cmd_outputs(lab, data, solved):
    def outputs(machine, command, step):
        if 'ping' in command and 'macsec0' not in command:
            if command.rstrip().endswith(str(data.ips6.server2_m.ip)):     # the MACsec ping
                return ('', 0 if 'bonus' in solved else 1)
            return ('2 packets transmitted, 2 received\n', 0)              # the priming ping
        if 'ip -o link show macsec0' in command:
            return (('6: macsec0@eth0: <...>\n' if 'bonus' in solved else ''), 0)
        return ('', 1)
    return outputs


def _simulate(lab, data, monkeypatch, solved):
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


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert str(again.nets6.net1) == str(data.nets6.net1)
        assert str(again.ips6.server2) == str(data.ips6.server2)

    def test_draws(self, data):
        nets = {str(data.nets6.net1), str(data.nets6.net2), str(data.nets6.net3), str(data.nets6.mnet2)}
        assert len(nets) == 4
        for m in ('victim2', 'server2', 'spy2'):
            assert _norm_mac(getattr(data.macs, m)).startswith('02:53:52')

    def test_two_instances_differ(self, lab):
        a, b = lab.Data.generate(), lab.Data.generate()
        assert str(a.nets6.net1) != str(b.nets6.net1)


class TestCourse:
    def test_course_is_generic(self, lab, tmp_pub_dir):
        a = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        b = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        assert str(a.informations) == str(b.informations)

    def test_course_holds_no_instance_value(self, lab, data, tmp_pub_dir):
        course = str(lab.NetScheme(data=data, running_lab_name=_running_name()).informations)
        for m in ('router1', 'victim2', 'server2', 'server3'):
            assert str(getattr(data.ips6, m).ip) not in course


class TestInitial:
    def test_bridges_and_servers(self, ns):
        ops = _state_ops(ns, 'initial')
        for sw in ('sw1', 'sw2', 'sw3', 'sw4'):
            assert any('ip link add name br0 type bridge' in c for c in _cmds(ops, sw))
        assert any('radvd' in c for v in _files(ops, 'router1').values() for c in [v]) \
            or any('radvd' in c for c in _cmds(ops, 'router1'))
        assert any('dnsmasq' in c for c in _cmds(ops, 'server3'))
        assert any('dnsmasq' in c for c in _cmds(ops, 'rogue3'))
        assert il.ATTACK_PROBE_PATH in _files(ops, 'probe1')
        assert il.ATTACK_PROBE_PATH in _files(ops, 'spy2')

    def test_no_defence_at_start(self, ns):
        ops = _state_ops(ns, 'initial')
        assert 'raguard' not in '\n'.join(_cmds(ops, 'sw1'))
        assert 'ndinspect' not in '\n'.join(_cmds(ops, 'sw2'))
        assert 'dhcp6snoop' not in '\n'.join(_cmds(ops, 'sw3'))
        assert 'ralimit' not in '\n'.join(_cmds(ops, 'sw4'))


SOLVE_MACHINES = {
    'solve_part1': {'sw1'}, 'solve_part2': {'sw2'}, 'solve_part3': {'sw3'}, 'solve_part4': {'sw4'},
    'solve_bonus': {'victim2', 'server2'},
}


class TestStates:
    @pytest.mark.parametrize('state', sorted(SOLVE_MACHINES))
    def test_machines(self, ns, state):
        assert {m for (_s, m) in _state_ops(ns, state)} == SOLVE_MACHINES[state]

    def test_each_solve_touches_only_its_defence(self, ns):
        assert 'raguard' in '\n'.join(_cmds(_state_ops(ns, 'solve_part1'), 'sw1'))
        assert 'ndinspect' in '\n'.join(_cmds(_state_ops(ns, 'solve_part2'), 'sw2'))
        assert 'dhcp6snoop' in '\n'.join(_cmds(_state_ops(ns, 'solve_part3'), 'sw3'))
        assert 'ralimit' in '\n'.join(_cmds(_state_ops(ns, 'solve_part4'), 'sw4'))
        assert any('macsec' in c for c in _cmds(_state_ops(ns, 'solve_bonus'), 'victim2'))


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
        assert _totals(_simulate(lab, data, monkeypatch, set())) == (0, 0)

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

    def test_every_question_has_its_own_fixed_hash(self, lab):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 6


# ---------------------------------------------------------------------------
# replay of the live evaluations (tests/mock_data/lan-attacks3/), real readers
# ---------------------------------------------------------------------------


def _replay(lab, kind):
    """Run grade() against the real command outputs captured live, with the real reader helpers (no
    patching): the live 0 / maximum replayed through the real parsers.  Returns (grade, captured)."""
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
                    reason='no live captures in tests/mock_data/lan-attacks3/ yet')
class TestReplay:
    def test_untouched(self, lab, tmp_pub_dir):
        grade, cap = _replay(lab, 'untouched')
        assert _totals(grade) == (0, 0) == tuple(cap['total'])

    def test_final(self, lab, tmp_pub_dir):
        grade, cap = _replay(lab, 'final')
        assert _lost(grade) == set()
        assert _totals(grade) == (NON_BONUS_TOTAL, BONUS_TOTAL) == tuple(cap['total'])
