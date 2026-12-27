"""The ICMP tunnelling lab (lab/sre/_DRAFT_misc/icmp-tunnel.py) without Docker.

The grading mixes typed secrets (parts 1-2), offline Suricata (part 3 and the bonus) and behavioural
probes (parts 4-5), so the part-independence tests feed **synthetic** command outputs: for a chosen set
of solved parts, :func:`_synthetic` returns, for every command the grader registers, the output a
correctly configured (or an untouched) site would give.  With those it checks offline that each part
alone gives its points, everything but it gives the total minus its points, an untouched project scores
0 and a fully solved project reaches the maximum.  ``TestReplay`` replays real evaluation outputs once
they are recorded in tests/mock_data/icmp-tunnel/.
"""
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import params

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import icmp_tunnel as itlib  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'icmp-tunnel.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'icmp-tunnel'

POINTS = {'part1': 16, 'part2': 16, 'part3': 20, 'part4': 24, 'part5': 24, 'bonus': 6}
BONUS_PARTS = ('bonus',)
NON_BONUS_TOTAL = sum(v for k, v in POINTS.items() if k not in BONUS_PARTS)   # 100
BONUS_TOTAL = sum(v for k, v in POINTS.items() if k in BONUS_PARTS)           # 6

# part key -> (solve state that fills its forms, the token of _synthetic for its site; None = form only)
PART_SPECS = {
    'part1': ('solve_part1', None),
    'part2': ('solve_part2', None),
    'part3': ('solve_part3', 'part3'),
    'part4': ('solve_part4', 'part4'),
    'part5': ('solve_part5', 'part5'),
    'bonus': ('solve_bonus', 'bonus'),
}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('icmp_tunnel_lab_under_test', _LAB_PATH)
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


def _simulate(lab, data, outputs, answer_states=(), hints=()):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code).
    *hints*: entries put in grade._hints before every pass (as load_hints() does)."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade._hints = list(hints)
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            merged = {}
            for state in answer_states:
                merged.update(grade.get_cheat_answers(state) or {})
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


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# synthetic outputs: what each site gives with / without its part solved
# ---------------------------------------------------------------------------


def _alert(sid):
    return ('SRE-RC=0\nSRE-ALERT {"sid": %d, "src": "10.0.0.1", "dst": "10.0.0.2", "action": "allowed"}\n'
            % sid, 0)


_NO_ALERT = ('SRE-RC=0\n', 0)


def _synthetic(lab, data, solved):
    """An outputs(machine, command, step) for the set *solved* of solved tokens."""
    cap = itlib.icmp_cap_ruleset()                 # has "echo-request" (so cap_present is true)
    policy = itlib.icmp_policy_ruleset()           # has "echo-request" and "drop"
    forward_only = itlib.forward_icmp_only_ruleset()   # no "echo-request"

    def outputs(machine, command, step):
        if machine == "sensor":
            if "p3tunnel" in command:
                return _alert(itlib.DETECT_SID) if "part3" in solved else _NO_ALERT
            if "p3ping" in command:
                return _NO_ALERT                   # a correct rule never fires on a normal ping
        if machine == "sensor_b":
            if "bonusreply" in command:
                return _alert(itlib.REVERSE_SID) if "bonus" in solved else _NO_ALERT
            if "bonusping" in command:
                return _NO_ALERT
        if machine == "fw" and "nft list ruleset" in command:
            return (cap if "part4" in solved else forward_only, 0)
        if machine == "edge" and "nft list ruleset" in command:
            return (policy if "part5" in solved else "", 0)
        if machine == "probe":
            if "ptunnel-ng" in command:            # the tunnel driver
                return (("TUNNEL DOWN\n" if "part4" in solved
                         else f"TUNNEL TOKEN={data.relay_token}\n"), 0)
            if "PING4" in command:
                return ("PING4 UP\n", 0)           # a small ping survives the cap
            if "PING5" in command:
                return (("PING5 DOWN\n" if "part5" in solved else "PING5 UP\n"), 0)
            if "tracepath" in command:
                return ("HOP UP\n", 0)             # time-exceeded is kept (drop echo only)
            if "-M do" in command:
                return ("PMTU UP\n", 0)            # destination-unreachable is kept
        return ("", 1)

    return outputs


def _solve_all(lab, data, parts):
    tokens = {PART_SPECS[p][1] for p in parts if PART_SPECS[p][1] is not None}
    states = tuple(PART_SPECS[p][0] for p in parts)
    return _simulate(lab, data, _synthetic(lab, data, tokens), answer_states=states)


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.tunnel_token == data.tunnel_token and again.capture_token == data.capture_token
        assert again.relay_token == data.relay_token and again.payload_size == data.payload_size
        for net in lab.NETS:
            assert str(getattr(again.nets, net)) == str(getattr(data.nets, net))

    def test_draws(self, data, lab):
        assert 320 <= data.payload_size <= 880
        assert re.fullmatch(r'[0-9a-f]{10}', data.tunnel_token)
        assert re.fullmatch(r'[0-9a-f]{10}', data.capture_token)
        assert len({data.tunnel_token, data.relay_token, data.capture_token}) == 3
        nets = [getattr(data.nets, n) for n in lab.NETS]
        assert len({str(n) for n in nets}) == len(nets)        # the seven hubs are disjoint
        for net_name, parts in lab.PARTS.items():
            net = getattr(data.nets, net_name)
            for key in parts:
                assert getattr(data.ips, key) in net

    def test_two_instances_differ(self, lab):
        a, b = lab.Data.generate(), lab.Data.generate()
        assert a.tunnel_token != b.tunnel_token and a.capture_token != b.capture_token


# ---------------------------------------------------------------------------
# the course holds no value of the instance
# ---------------------------------------------------------------------------


class TestCourse:
    def test_course_is_generic(self, lab, tmp_pub_dir):
        a = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        b = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        assert str(a.informations) == str(b.informations)

    def test_course_holds_no_secret(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        course = str(ns.informations)
        for token in (data.tunnel_token, data.relay_token, data.capture_token):
            assert token not in course
        for net_name, parts in lab.PARTS.items():
            for key in parts:
                assert str(getattr(data.ips, key).ip) not in course


# ---------------------------------------------------------------------------
# the files and commands of initial and of each state
# ---------------------------------------------------------------------------


class TestInitial:
    def test_the_gateways_forward_icmp_and_block_tcp(self, lab, ns):
        ops = _state_ops(ns, 'initial')
        for gw in ('fw_open', 'fw'):
            assert any('ip protocol tcp drop' in c for c in _cmds(ops, gw))
        # edge forwards everything at start: no echo filter yet
        assert not any('echo-request' in c for c in _cmds(ops, 'edge'))

    def test_the_relay_serves_the_token_and_is_hidden(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        assert itlib.TOKEN_SERVICE_PATH in _files(ops, 'server')
        assert any(data.tunnel_token in c for c in _cmds(ops, 'server'))
        assert lab.NetScheme._machine_specs['server'].get('hidden') is True
        assert lab.NetScheme._machine_specs['probe'].get('hidden') is True

    def test_the_captures_and_the_sensor_are_set_up(self, ns):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'sensor')
        assert itlib.suricata.SURICATA_YAML in files
        cmds = _cmds(ops, 'sensor')
        assert any(itlib.CAPTURE_PCAP in c for c in cmds) and any(itlib.PING_PCAP in c for c in cmds)
        assert any(itlib.RULES_PATH in c for c in cmds)       # an empty rules file for the student
        assert any(itlib.RULES_PATH in c for c in _cmds(ops, 'sensor_b'))

    def test_a_smaller_mtu_beyond_edge(self, lab, ns):
        ops = _state_ops(ns, 'initial')
        assert any(f'mtu {lab.CORE_MTU}' in c for c in _cmds(ops, 'core'))

    def test_no_mitigation_leaks_into_a_gateway(self, ns):
        ops = _state_ops(ns, 'initial')
        for gw in ('fw', 'edge'):
            assert not any('echo-request' in c for c in _cmds(ops, gw))


SOLVE_MACHINES = {
    'solve_part1': set(), 'solve_part2': set(), 'solve_part3': {'sensor'},
    'solve_part4': {'fw'}, 'solve_part5': {'edge'}, 'solve_bonus': {'sensor_b'},
    'final': {'sensor', 'fw', 'edge', 'sensor_b'},
}


class TestStates:
    @pytest.mark.parametrize('state', sorted(SOLVE_MACHINES))
    def test_machines(self, ns, state):
        assert {m for (_s, m) in _state_ops(ns, state)} == SOLVE_MACHINES[state]

    def test_each_solve_touches_only_its_defence(self, ns):
        rule3 = _files(_state_ops(ns, 'solve_part3'), 'sensor')[itlib.RULES_PATH]
        assert 'itype:8' in rule3 and f'sid:{itlib.DETECT_SID}' in rule3
        fw = _cmds(_state_ops(ns, 'solve_part4'), 'fw')
        assert any('echo-request' in c and 'ip length' in c for c in fw)
        edge = _cmds(_state_ops(ns, 'solve_part5'), 'edge')
        assert any('echo-request' in c and 'drop' in c for c in edge)
        ruleb = _files(_state_ops(ns, 'solve_bonus'), 'sensor_b')[itlib.RULES_PATH]
        assert 'itype:0' in ruleb and f'sid:{itlib.REVERSE_SID}' in ruleb


# ---------------------------------------------------------------------------
# the grade
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        parts = {}
        for e in grade.get_grade_list():
            parts.setdefault(str(e.grade_part), [0, set()])
            parts[str(e.grade_part)][0] += e.max_grade
            parts[str(e.grade_part)][1].add(bool(e.bonus))
        assert {p: v[0] for p, v in parts.items()} == POINTS
        assert all(v[1] == {p in BONUS_PARTS} for p, v in parts.items())

    def test_untouched_scores_zero(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _synthetic(lab, data, set()))
        assert _totals(grade) == (0, 0)

    def test_final_reaches_the_maximum(self, lab, data, tmp_pub_dir):
        grade = _solve_all(lab, data, PART_SPECS)
        assert _lost(grade) == set()
        assert _totals(grade) == (NON_BONUS_TOTAL, BONUS_TOTAL)

    @pytest.mark.parametrize('part', sorted(PART_SPECS))
    def test_each_part_alone(self, lab, data, part, tmp_pub_dir):
        grade = _solve_all(lab, data, {part})
        want = (POINTS[part], 0) if part not in BONUS_PARTS else (0, POINTS[part])
        assert _totals(grade) == want

    @pytest.mark.parametrize('part', sorted(PART_SPECS))
    def test_everything_but_one_part(self, lab, data, part, tmp_pub_dir):
        grade = _solve_all(lab, data, set(PART_SPECS) - {part})
        non_bonus = NON_BONUS_TOTAL - (POINTS[part] if part not in BONUS_PARTS else 0)
        bonus = BONUS_TOTAL - (POINTS[part] if part in BONUS_PARTS else 0)
        assert _totals(grade) == (non_bonus, bonus)

    def test_a_cap_that_also_kills_ping_loses_half_of_part_4(self, lab, data, tmp_pub_dir):
        """A student who stops the tunnel but also breaks ping gets tunnel_capped, not ping_preserved."""
        def outputs(machine, command, step):
            base = _synthetic(lab, data, {'part4'})(machine, command, step)
            if machine == "probe" and "PING4" in command:
                return ("PING4 DOWN\n", 0)
            return base
        grade = _simulate(lab, data, outputs, answer_states=('solve_part4',))
        assert _totals(grade) == (POINTS['part4'] - 12, 0)
        assert _grades(grade)['tunnel_capped'] == (12, 12)
        assert _grades(grade)['ping_preserved'] == (0, 12)

    def test_blocking_all_icmp_keeps_only_echo_blocked(self, lab, data, tmp_pub_dir):
        """Dropping every ICMP blocks echo but also breaks traceroute and PMTU: 8 of 24."""
        def outputs(machine, command, step):
            base = _synthetic(lab, data, {'part5'})(machine, command, step)
            if machine == "probe" and ("tracepath" in command or "-M do" in command):
                return (("HOP DOWN\n" if "tracepath" in command else "PMTU DOWN\n"), 0)
            return base
        grade = _simulate(lab, data, outputs, answer_states=('solve_part5',))
        assert _totals(grade) == (POINTS['part5'] - 16, 0)
        assert _grades(grade)['echo_blocked'] == (8, 8)
        assert _grades(grade)['traceroute_preserved'] == (0, 8)
        assert _grades(grade)['pmtu_preserved'] == (0, 8)

    def test_a_rule_that_also_fires_on_ping_loses_the_no_false_positive(self, lab, data, tmp_pub_dir):
        def outputs(machine, command, step):
            if machine == "sensor" and "p3ping" in command:
                return _alert(itlib.DETECT_SID)        # a too-broad rule fires on the ping too
            return _synthetic(lab, data, {'part3'})(machine, command, step)
        grade = _simulate(lab, data, outputs)
        assert _grades(grade)['tunnel_detected'] == (12, 12)
        assert _grades(grade)['no_false_positive'] == (0, 8)

    def test_forms_have_their_final_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        final = grade.get_cheat_answers('final')
        forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
        assert len(forms) == 2 and all(q.question_hash in final for q in forms)

    def test_every_question_has_its_own_fixed_hash(self, lab):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 7


# ---------------------------------------------------------------------------
# the hints (rule 18): levels 1-3 on every question of a part, free
# ---------------------------------------------------------------------------


class TestHints:
    def test_free_hints_do_not_change_the_grade(self, lab, data, tmp_pub_dir):
        """Taking every level of every hint leaves the maximum unchanged (the hints are free)."""
        from SRE import hints as hints_mod
        states = tuple(s for s, _ in PART_SPECS.values())
        tokens = {t for _, t in PART_SPECS.values() if t is not None}
        no_hints = _simulate(lab, data, _synthetic(lab, data, tokens), answer_states=states)
        taken = [hints_mod.entry(q.question_hash, level)
                 for q in no_hints.get_questions_ordered() for level in (1, 2, 3)]
        with_hints = _simulate(lab, data, _synthetic(lab, data, tokens), answer_states=states, hints=taken)
        assert _totals(with_hints) == _totals(no_hints) == (NON_BONUS_TOTAL, BONUS_TOTAL)


# ---------------------------------------------------------------------------
# replay of real evaluations (once recorded on a test host)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not (MOCK / 'untouched.json').exists(),
                    reason='no live captures in tests/mock_data/icmp-tunnel/ yet')
class TestReplay:
    @staticmethod
    def _replay(lab, kind):
        captured = json.loads((MOCK / f'{kind}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"
        data = lab.Data.from_json(json.dumps(stored))

        def output(machine, command, step):
            return tuple(captured['outputs'][f"{machine} {step}"][command])

        return data, output, captured

    def test_untouched(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'untouched')
        grade = _simulate(lab, data, output)
        assert _totals(grade) == (0, 0) == tuple(captured['total'])

    def test_final(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'final')
        grade = _simulate(lab, data, output, answer_states=('final',))
        assert _lost(grade) == set()
        assert _totals(grade) == (NON_BONUS_TOTAL, BONUS_TOTAL) == tuple(captured['total'])
