"""The denial-of-service lab (lab/sre/_DRAFT_misc/dos.py) without Docker.

The grading is behavioural, so the part-independence tests feed **synthetic** command outputs: for a
chosen set of solved parts, :func:`_synthetic` returns, for every command the grader registers, the
output a target with (or without) that part's defence would give under the capped attack. With those
it checks, offline, that each part alone gives its points and everything but it gives the total minus
its points, that an untouched project scores 0, and that a fully solved project reaches the maximum.
``TestReplay`` replays real evaluation outputs once they are recorded in tests/mock_data/dos/.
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

import dos as doslib  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'dos.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'dos'

POINTS = {'part1': 14, 'part2': 16, 'part3': 14, 'part4': 14, 'part5': 18, 'part6': 12, 'part7': 12,
          'bonus': 6}
BONUS_PARTS = ('bonus',)
NON_BONUS_TOTAL = sum(v for k, v in POINTS.items() if k not in BONUS_PARTS)   # 100
BONUS_TOTAL = sum(v for k, v in POINTS.items() if k in BONUS_PARTS)           # 6

# part key -> (solve state that fills its answers, the token of _synthetic for its machine side)
PART_SPECS = {
    'part1': ('solve_part1', 'part1'),
    'part2': ('solve_part2', 'part2'),
    'part3': ('solve_part3', 'part3'),
    'part4': ('solve_part4', 'part4'),
    'part5': ('solve_part5', 'part5'),
    'part6': ('solve_part6', 'part6'),
    'part7': ('solve_part7', None),     # a quiz: graded on the form alone
    'bonus': ('solve_bonus', 'bonus'),
}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('dos_lab_under_test', _LAB_PATH)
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


def _simulate(lab, data, outputs, answer_states=()):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code);
    *answer_states*: the solve states whose cheat answers fill the forms (merged)."""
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
# synthetic outputs: what each target gives with / without its part solved
# ---------------------------------------------------------------------------

_BARE_NGINX ="nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nhttp {\n    server { listen 80; }\n}\n"
_HARD_NGINX = ("nginx -T\nhttp {\n    client_header_timeout 5s;\n    client_body_timeout 5s;\n"
               "    limit_conn_zone $binary_remote_addr zone=perip:10m;\n    limit_conn perip 10;\n"
               "    server { listen 80; }\n}\n")
_DIG_REFUSED = ";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 1\n;; flags: qr rd; QUERY: 1, ANSWER: 0\n"
_DIG_NOERROR = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr rd ra; QUERY: 1, ANSWER: 1\n"


def _served(ok):
    label = "LEGIT UP" if ok else "LEGIT DOWN"
    return "\n".join([label] * 3) + "\n"


def _synthetic(lab, data, solved):
    """An outputs(machine, command, step) for the set *solved* of solved tokens (part1..part6, bonus)."""
    ip1 = str(data.ips.target1.ip)
    ip2 = str(data.ips.target2.ip)
    victim = str(data.ips.victim.ip)
    synproxy = doslib.synproxy_ruleset(lab.SERVICE_PORT)
    ctcount = doslib.conn_limit_ruleset(lab.SERVICE_PORT, lab.CONN_LIMIT)
    icmp = doslib.icmp_limit_ruleset(lab.ICMP_RATE)
    size = lab.amp_expected_size(data.txt_chunks)

    def outputs(machine, command, step):
        if machine == "target1" and "tcp_syncookies" in command:
            return ("1\n" if "part1" in solved else "0\n", 0)
        if machine == "target1" and "nft list ruleset" in command:
            return (icmp if "bonus" in solved else "", 0)
        if machine == "target2" and "nft list ruleset" in command:
            return (synproxy if "part2" in solved else "", 0)
        if machine == "target3" and "nft list ruleset" in command:
            return (ctcount if "part3" in solved else "", 0)
        if machine == "target4" and "nginx -T" in command:
            return (_HARD_NGINX if "part4" in solved else _BARE_NGINX, 0)
        if machine == "target5" and "named-checkconf" in command:
            if "part5" in solved:
                return ("options {\n\trecursion no;\n\trate-limit {\n\t\tresponses-per-second 5;\n\t};\n};\n", 0)
            return ("options {\n\trecursion yes;\n};\n", 0)
        if machine == "provider" and "ip route show" in command:
            return (f"blackhole {victim} \n" if "part6" in solved else "", 0)
        if machine == "probe":
            if "sre_slowloris.py" in command:
                return (("held 0 of 60\n" if "part4" in solved else "held 60 of 60\n"), 0)
            if "hping3" in command and f" {ip1} " in command:
                return (_served("part1" in solved), 0)
            if "hping3" in command and f" {ip2} " in command:
                # behind synproxy without nf_conntrack_tcp_loose=0 ("handshake"), only the connects succeed
                return (_served("part2" in solved and ("handshake" not in solved or "curl" not in command)), 0)
            if "SAME " in command:
                return (("SAME DOWN\nOTHER UP\n" if "part3" in solved else "SAME UP\nOTHER UP\n"), 0)
            if "+bufsize" in command:
                return (f";; MSG SIZE  rcvd: {size}\n", 0)
            if "example.com" in command:
                return (_DIG_REFUSED if "part5" in solved else _DIG_NOERROR, 0)
            if "VICTIM" in command:
                return (("VICTIM DOWN\n" if "part6" in solved else "VICTIM UP\n"), 0)
            if "ping -q" in command:
                return (("120 packets transmitted, 5 received\n" if "bonus" in solved
                         else "120 packets transmitted, 118 received\n"), 0)
        return ("", 1)

    return outputs


def _solve_all(lab, data, parts):
    """A grade for the set of solved *parts* (keys of PART_SPECS): the matching solve states fill the
    forms and the matching tokens drive the synthetic outputs."""
    tokens = {PART_SPECS[p][1] for p in parts if PART_SPECS[p][1] is not None}
    states = tuple(PART_SPECS[p][0] for p in parts)
    return _simulate(lab, data, _synthetic(lab, data, tokens), answer_states=states)


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.txt_chunks == data.txt_chunks
        assert str(again.nets.lan) == str(data.nets.lan) and str(again.nets.vnet) == str(data.nets.vnet)

    def test_addresses_and_draws(self, data):
        assert 8 <= data.txt_chunks <= 12
        assert data.nets.lan != data.nets.vnet
        for name in ('attacker', 'probe', 'probe2', 'target1', 'target2', 'target3', 'target4',
                     'target5', 'provider_lan'):
            assert getattr(data.ips, name) in data.nets.lan
        assert data.ips.victim in data.nets.vnet and data.ips.provider_vnet in data.nets.vnet

    def test_two_instances_differ(self, lab):
        a, b = lab.Data.generate(), lab.Data.generate()
        assert a.nets.lan != b.nets.lan or a.nets.vnet != b.nets.vnet


# ---------------------------------------------------------------------------
# the course holds no value of the instance
# ---------------------------------------------------------------------------


class TestCourse:
    def test_course_is_generic(self, lab, tmp_pub_dir):
        a = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        b = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        assert str(a.informations) == str(b.informations)

    def test_course_holds_no_address(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        course = str(ns.informations)
        for name in ('target1', 'target2', 'target3', 'target4', 'target5', 'victim', 'attacker'):
            assert str(getattr(data.ips, name).ip) not in course


# ---------------------------------------------------------------------------
# the files and commands of initial and of each state
# ---------------------------------------------------------------------------


class TestInitial:
    def test_targets_set_up_without_defences(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        # SYN cookies off on the two SYN-flood targets
        assert any('tcp_syncookies=0' in c for c in _cmds(ops, 'target1'))
        assert any('tcp_syncookies=0' in c for c in _cmds(ops, 'target2'))
        # the resolver is open and authoritative for the big TXT record
        resolver = _files(ops, 'target5')
        assert 'recursion yes' in resolver['/etc/bind/named.conf.options']
        assert lab.DNS_BIG_LABEL in resolver[f'/etc/bind/db.{lab.DNS_ZONE}']
        # nginx has no hardening yet, bind/sink/echo scripts are in place
        assert 'limit_conn' not in _files(ops, 'target4')['/etc/nginx/nginx.conf']
        assert doslib.SINK_PATH in _files(ops, 'target3')
        assert doslib.SLOWLORIS_PATH in _files(ops, 'probe')
        # the provider forwards, the victim has a default route through it
        assert any('ip_forward=1' in c for c in _cmds(ops, 'provider'))

    def test_the_flood_of_part_1_has_an_effect(self, ns, data):
        """target1 can answer spoofed addresses: without a default route it drops their SYNs."""
        ops = _state_ops(ns, 'initial')
        gateway = str(data.ips.provider_lan.ip)
        text = '\n'.join([*_cmds(ops, 'target1'), *_files(ops, 'target1').values()])
        assert re.search(rf'(default|0\.0\.0\.0/0) via {re.escape(gateway)}\b', text)
        for machine in ('target2', 'target3', 'target4', 'target5'):
            assert gateway not in '\n'.join([*_cmds(ops, machine), *_files(ops, machine).values()])

    def test_no_defence_leaks_into_a_target(self, ns):
        """No target starts with the ruleset another part asks the student to write."""
        ops = _state_ops(ns, 'initial')
        for machine in ('target1', 'target2', 'target3'):
            assert not any('synproxy' in c or 'ct count' in c or 'limit rate' in c
                           for c in _cmds(ops, machine))


SOLVE_MACHINES = {
    'solve_part1': {'target1'}, 'solve_part2': {'target2'}, 'solve_part3': {'target3'},
    'solve_part4': {'target4'}, 'solve_part5': {'target5'}, 'solve_part6': {'provider'},
    'solve_part7': set(), 'solve_bonus': {'target1'},
    'final': {'target1', 'target2', 'target3', 'target4', 'target5', 'provider'},
}


class TestStates:
    @pytest.mark.parametrize('state', sorted(SOLVE_MACHINES))
    def test_machines(self, ns, state):
        assert {m for (_s, m) in _state_ops(ns, state)} == SOLVE_MACHINES[state]

    def test_each_solve_touches_only_its_defence(self, ns):
        assert any('tcp_syncookies=1' in c for c in _cmds(_state_ops(ns, 'solve_part1'), 'target1'))
        part2 = _cmds(_state_ops(ns, 'solve_part2'), 'target2')
        # the three settings synproxy needs, the one of conntrack once the ruleset is loaded
        assert any('tcp_syncookies=1' in c for c in part2) and any('tcp_timestamps=1' in c for c in part2)
        loaded = next(i for i, c in enumerate(part2) if 'synproxy' in c)
        assert loaded < next(i for i, c in enumerate(part2) if 'nf_conntrack_tcp_loose=0' in c)
        assert any('ct count' in c for c in _cmds(_state_ops(ns, 'solve_part3'), 'target3'))
        assert 'limit_conn' in _files(_state_ops(ns, 'solve_part4'), 'target4')['/etc/nginx/nginx.conf']
        assert 'recursion no' in _files(_state_ops(ns, 'solve_part5'), 'target5')['/etc/bind/named.conf.options']
        assert any('blackhole' in c for c in _cmds(_state_ops(ns, 'solve_part6'), 'provider'))
        assert any('limit rate' in c for c in _cmds(_state_ops(ns, 'solve_bonus'), 'target1'))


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

    def test_a_handshake_alone_is_not_a_service(self, lab, data, tmp_pub_dir):
        """synproxy without nf_conntrack_tcp_loose=0: nc -z succeeds and every request is reset."""
        grade = _simulate(lab, data, _synthetic(lab, data, {'part2', 'handshake'}))
        assert _totals(grade) == (POINTS['part2'] - 8, 0)
        assert _grades(grade)['synproxy_configured'] == (8, 8)
        assert _grades(grade)['synproxy_survived'] == (0, 8)

    def test_part2_names_the_three_settings(self, lab, data, tmp_pub_dir):
        """The course, the task, the solution and the last hint, in both languages."""
        settings = ('tcp_syncookies=1', 'tcp_timestamps=1', 'net.netfilter.nf_conntrack_tcp_loose=0')
        source = lab._TRANSLATIONS['fr']
        texts = [t for t in source if 'tcp_timestamps=1' in t]
        assert len(texts) == 4
        for text in texts:
            for setting in settings:
                assert setting in text and setting in source[text]

    def test_forms_have_their_final_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        final = grade.get_cheat_answers('final')
        forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
        assert len(forms) == 2 and all(q.question_hash in final for q in forms)

    def test_every_question_has_its_own_fixed_hash(self, lab):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 9


# ---------------------------------------------------------------------------
# replay of real evaluations (once recorded on a test host)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not (MOCK / 'untouched.json').exists(),
                    reason='no live captures in tests/mock_data/dos/ yet')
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
