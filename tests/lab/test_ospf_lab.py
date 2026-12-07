"""The OSPF lab (lab/sre/_DRAFT_misc/ospf.py) without Docker: its eight independent sites (data,
topology, the configuration `initial` writes, each solve state on its own site only), the texts (the
course the same for every instance, every machine named with its site's prefix in every language), and
the real outputs of evaluations on s02 (2026-12-07) replayed through the multi-pass grade() like run_tests() does
(tests/mock_data/ospf/: untouched, `final` and each `solve_partN`, which must give its own part only),
plus the FRR 10.3 leftovers of a stub conversion seen live (type 5 LSAs kept in the database of r5).
"""
import datetime
import importlib.util
import json
import re
import sys
from ipaddress import IPv4Network
from pathlib import Path

import pytest

from SRE import params
from SRE.common import QuestionType

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'ospf.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'ospf'

POINTS = {'part1': 5, 'part2': 9, 'part3': 8, 'part4': 4, 'part5': 7, 'part6': 5, 'part7': 5, 'part8': 3,
          'part9': 4}
PART_OF_STATE = {f"solve_part{n}": key for n, key in enumerate(POINTS, start=1)}
# elements graded from the answers of the forms (11 points, none of them a bonus)
FORM_ELEMENTS = {'discovery_router_id_r2', 'discovery_default_cost', 'discovery_timers',
                 'discovery_neighbor_state', 'discovery_protocol_number', 'discovery_multicast_address',
                 'area0_ecmp_r3', 'costs_via_r2', 'area2_summary_prefix', 'external_route_metric',
                 'external_route_type', 'convergence_link_down', 'convergence_silent_failure'}
BARE_NAME = re.compile(r'(?<![\w-])(?:[rm][1-7]|net[1-7]|core|l(?:14|17|24|35|46|67))(?![\w])')


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('ospf_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    return lab.Data.generate()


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


def _cmds(ops):
    return {(s, m, str(op)) for (s, m), op_list in ops.items() for op in op_list if isinstance(op, str)}


def _files(ops, machine):
    return {op.filename: op.content.decode() for (s, m), op_list in ops.items() for op in op_list
            if m == machine and hasattr(op, 'filename')}


def _simulate(lab, data, outputs, answers='final', instructor=False):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) → (stdout, code);
    *answers*: the state whose cheat answers fill the forms (None: no answer)."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    ns.instructor_texts = instructor
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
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


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _parts(grade):
    """{part key: points obtained (bonus included)}."""
    titles = {str(p.title): p for p in grade.get_grade_parts()}
    result = {key: 0 for key in titles}
    for e in grade.get_grade_list():
        result[str(e.grade_part)] += e.grade
    return result


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# data and topology
# ---------------------------------------------------------------------------


class TestData:
    def test_networks_are_disjoint_private_and_outside_the_excluded_ranges(self, lab, data):
        nets = [getattr(data.nets, net) for net in lab.NETWORKS]
        assert len(nets) == len(lab.NETWORKS) == 32
        for i, a in enumerate(nets):
            assert a.is_private and not a.overlaps(lab.EXT_PUBLIC)
            assert not a.overlaps(IPv4Network("10.0.0.0/16")) and not a.overlaps(IPv4Network("172.17.0.0/16"))
            for b in nets[i + 1:]:
                assert not a.overlaps(b)

    def test_area2_fits_exactly_its_summary(self, lab, data):
        nets = [getattr(data.nets, f"a2_{n}") for n in lab.AREA2_NETS]
        assert data.nets.a2_range.prefixlen == 22
        assert all(n.subnet_of(data.nets.a2_range) for n in nets)
        # the smallest prefix holding the four networks is the /22 itself (a /23 holds only net6 and net7)
        supernet = nets[0]
        while not all(n.subnet_of(supernet) for n in nets):
            supernet = supernet.supernet()
        assert supernet == data.nets.a2_range

    def test_every_interface_is_in_its_network_and_distinct(self, lab, data):
        for net in lab.NETWORKS:
            prefix = getattr(data.nets, net)
            members = [getattr(data.ips, lab.ip_attr(r, net)) for r, nets in lab.ROUTERS.items() if net in nets]
            members += [getattr(data.ips, h) for h, (h_net, _r) in {**lab.HOSTS, **lab.ISPS}.items() if h_net == net]
            assert members and all(m.network == prefix for m in members)
            assert len({m.ip for m in members}) == len(members)

    def test_the_drawn_cost_always_sends_the_traffic_through_r2(self, lab):
        # direct path cost + auto, path through r2: 3 * auto (step 2 of part 3), for every reference drawn
        for ref in (200000, 500000, 1000000):
            assert 250 > 2 * lab.expected_auto_cost(ref, 10000)

    def test_drawn_values(self, data):
        assert 250 <= data.cost_l14 <= 800 and 2 <= data.hello_l24 <= 5
        assert len(data.md5_key) <= 16

    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.nets.a2_range == data.nets.a2_range and again.md5_key == data.md5_key


class TestTopology:
    def test_machines_and_weight(self, lab, ns):
        assert len(lab.ROUTERS) == 24 and len(lab.HOSTS) == 12 and len(lab.ISPS) == 2
        assert set(ns.get_machine_names()) == set(lab.ROUTERS) | set(lab.HOSTS) | set(lab.ISPS)
        assert ns.get_weight() == 24 * 6 + 14

    def test_every_machine_carries_the_prefix_of_a_site(self, lab):
        for machine in [*lab.ROUTERS, *lab.HOSTS, *lab.ISPS]:
            assert lab.site_of(machine) in lab.SITES
        assert set(lab.PART_SITES.values()) == set(lab.SITES)

    def test_interfaces_follow_the_order_of_ROUTERS(self, lab):
        for router, nets in lab.ROUTERS.items():
            for n, net in enumerate(nets):
                assert lab.NetScheme._topology[net][router] == n

    def test_hosts_point_to_their_router(self, lab, ns, data):
        for host, (net, router) in lab.HOSTS.items():
            ((addresses, routes),) = ns.net_config[host]
            assert routes[0][1] == getattr(data.ips, lab.ip_attr(router, net)).ip
            assert lab.site_of(router) == lab.site_of(host)

    def test_hosts_files_name_the_machines_of_their_site_only(self, lab, ns):
        for site, content in ns.hosts_content.items():
            names = {name for line in content.splitlines() for name in line.split()[1:]}
            assert all(n == 'internet' or n.startswith(f"{site}_") for n in names)
            assert ('internet' in names) == bool(lab.SITES[site].get('isp'))


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


class TestStates:
    def test_initial_configures_the_given_routers_only(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        for router in lab.ROUTERS:
            conf = _files(ops, router)['/etc/frr/frr.conf']
            assert ("router ospf" in conf) == (router in lab.PRECONFIGURED), router
        conf = {r: _files(ops, r)['/etc/frr/frr.conf'] for r in lab.ROUTERS}
        assert "ip ospf priority 0" in conf['dr_r3']
        assert f"ip ospf cost {lab.TI_L14_COST}" in conf['ti_r1'] and f"ip ospf cost {lab.TI_L14_COST}" in conf['ti_r4']
        assert "redistribute static" in conf['st_r1'] and "redistribute static" not in conf['ex_r1']
        assert f"ip route {lab.EXT_PUBLIC}" in conf['ex_r1'] and f"ip route {lab.EXT_PUBLIC}" in conf['st_r1']
        assert str(data.nets.a2_l46) not in conf['a2_r4'] and str(data.nets.a2_l14) in conf['a2_r4']
        assert "ospf router-id" not in conf['a0_r2']
        # a LAN of hosts is passive in interface mode: FRR 10.3 calls passive-interface deprecated
        assert "interface eth0\n ip ospf passive\nexit" in conf['a0_r1'] and "passive" not in conf['au_r1']
        assert not any("passive-interface" in c for c in conf.values())
        # part 7: the student puts l35 of st_r3 in area 1; st_r1 announces E1 (part 6's form is about E2)
        assert str(data.nets.st_l35) not in conf['st_r3'] and str(data.nets.st_core) in conf['st_r3']
        assert " redistribute static metric-type 1\n" in conf['st_r1']
        assert " default-information originate metric-type 1\n" in conf['st_r1']

    def test_the_solve_states_set_passive_interfaces_in_interface_mode(self, lab, ns):
        cmds = {(m, c) for n in (2, 5, 7) for _s, m, c in _cmds(_state_ops(ns, f"solve_part{n}"))}
        passive = {m for m, c in cmds if '-c "interface eth0" -c "ip ospf passive"' in c}
        assert passive == {'a0_r4', 'a2_r6', 'a2_r7', 'st_r5'}
        assert not any("passive-interface" in c for _m, c in cmds)

    def test_each_solve_state_works_on_its_own_site(self, lab, ns):
        for n in range(1, 10):
            cmds = _cmds(_state_ops(ns, f"solve_part{n}"))
            assert all(lab.site_of(m) == lab.PART_SITES[n] for _s, m, _c in cmds), n
            assert bool(cmds) == (n != 1)

    def test_final_is_every_solve_state(self, ns):
        union = set()
        for n in range(1, 10):
            union |= _cmds(_state_ops(ns, f"solve_part{n}"))
        assert _cmds(_state_ops(ns, 'final')) == union

    def test_the_dr_election_restarts_r1_and_r2_after_the_priorities(self, ns):
        cmds = _cmds(_state_ops(ns, 'solve_part4'))
        assert {(s, m) for s, m, c in cmds if 'clear ip ospf process' in c} == {(2, 'dr_r1'), (2, 'dr_r2')}

    def test_every_form_has_cheat_answers_for_final_and_its_own_solve_state(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        forms = {q.question_hash for q in grade.get_questions_ordered() if q.question_type == QuestionType.FORM.value}
        assert len(forms) == 6
        assert set(grade.get_cheat_answers('final')) == forms
        per_state = {n: set(grade.get_cheat_answers(f"solve_part{n}") or {}) for n in range(1, 10)}
        assert sum(len(v) for v in per_state.values()) == 6 and set().union(*per_state.values()) == forms
        assert {n for n, v in per_state.items() if v} == {1, 2, 3, 5, 6, 9}


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------


class TestTexts:
    def test_in_site(self, lab):
        assert lab.in_site('a0', "`r3` voit `r1` sur `core`") == "`a0_r3` voit `a0_r1` sur `a0_core`"
        assert lab.in_site('co', "`r2-eth1`, `net4`, `l14`") == "`co_r2-eth1`, `co_net4`, `co_l14`"
        text = "@@{rid_r2:[0-9.]+}@@ `costs_l14_value` rX X.X.X.X eth1 md5 E2 r10"
        assert lab.in_site('a0', text) == text
        assert lab.in_site('st', {'fr': "r5", 'en': "r5"}) == {'fr': "st_r5", 'en': "st_r5"}

    def test_the_course_is_the_same_for_every_instance(self, lab, tmp_pub_dir):
        texts = [lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name()).informations
                 for _ in range(2)]
        assert texts[0] == texts[1]

    @pytest.mark.parametrize('instructor', [False, True])
    def test_every_machine_of_a_question_is_named_with_its_site(self, lab, data, tmp_pub_dir, instructor):
        grade = _simulate(lab, data, _nothing, instructor=instructor)
        questions = grade.get_questions_ordered()[1:]          # the session sheet names every site itself
        texts = [q.title for q in questions] + [q.description for q in questions]
        texts += [e.description for e in grade.get_grade_list()] + [p.description for p in grade.get_grade_parts()]
        for text in texts:
            for lang, value in (text.items() if isinstance(text, dict) else [('fr', text)]):
                assert not BARE_NAME.search(value), (lang, BARE_NAME.search(value).group(0), value[:200])
                assert not re.search(r'\b(a0|co|dr|a2|ex|st|au|ti)_(a0|co|dr|a2|ex|st|au|ti)_', value)

    def test_solutions_exist_in_every_language(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, instructor=True)
        for q in grade.get_questions_ordered()[1:]:
            for lang in ('fr', 'en', 'de'):
                assert re.search(r'\*\*(Solution|Lösung)\.\*\*', q.description[lang]), (lang, q.title)


# ---------------------------------------------------------------------------
# replay of the evaluations of s02 (recorded 2026-12-07, after the second review)
# ---------------------------------------------------------------------------


def _replay(lab, kind):
    captured = json.loads((MOCK / f'{kind}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
    data = lab.Data.from_json(json.dumps(stored))

    def output(machine, command, step):
        return tuple(captured['outputs'][f"{machine} {step}"][command])

    return data, output, captured


class TestReplay:
    """The outputs the grader read on s02 (Docker, netdev13 1.38, FRR 10.3, 2026-12-07): {"data": the project's
    data_json, "outputs": {"<machine> <step>": {"<command>": [stdout, exit code]}}, "answers", "total"}."""

    def test_untouched(self, lab, tmp_pub_dir):
        data, output, captured = _replay(lab, 'untouched')
        grade = _simulate(lab, data, output, answers=None)
        assert _totals(grade) == (0, 0) == tuple(captured['total'])

    def test_final(self, lab, tmp_pub_dir):
        data, output, captured = _replay(lab, 'final')
        grade = _simulate(lab, data, output)
        assert _lost(grade) == set() and _totals(grade) == (50, 1) == tuple(captured['total'])

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        data, output, _ = _replay(lab, 'final')
        grade = _simulate(lab, data, output, answers=None)
        assert _lost(grade) == FORM_ELEMENTS and _totals(grade) == (50 - 11, 1)

    @pytest.mark.parametrize('state', sorted(PART_OF_STATE))
    def test_each_solve_state_gives_its_own_part_only(self, lab, tmp_pub_dir, state):
        data, output, _ = _replay(lab, state)
        grade = _simulate(lab, data, output, answers=state)
        parts = _parts(grade)
        own = PART_OF_STATE[state]
        assert parts[own] == POINTS[own] + (1 if own == 'part7' else 0)
        assert {key: v for key, v in parts.items() if key != own} == {key: 0 for key in parts if key != own}


class TestStubLeftovers:
    """FRR 10.3 keeps the type 5 LSAs received before `area 1 stub` in the database of r5 (measured on x02,
    still there 439 s later, gone after `clear ip ospf process` on r5): the grading reads the routes."""

    EXTERNAL_SECTION = (
        "\n                AS External Link States\n\n"
        "Link ID         ADV Router      Age  Seq#       CkSum  Route\n"
        "0.0.0.0        1.1.1.1          280 0x80000001 0x299b E2 0.0.0.0/0 [0x0]\n"
        "203.0.113.0    1.1.1.1          280 0x80000001 0x5429 E2 203.0.113.0/24 [0x0]\n")

    def _patched(self, lab, extra_database='', extra_routes=''):
        data, output, _ = _replay(lab, 'final')

        def patched(machine, command, step):
            out, code = output(machine, command, step)
            if machine == 'st_r5' and command == 'vtysh -c "show ip ospf database"':
                out += extra_database
            if machine == 'st_r5' and command == 'vtysh -c "show ip ospf route"':
                out += extra_routes
            return out, code

        return _grades(_simulate(lab, data, patched))

    def test_the_type_5_lsas_left_in_the_database_do_not_count(self, lab, tmp_pub_dir):
        grades = self._patched(lab, extra_database=self.EXTERNAL_SECTION)
        assert grades['stub_no_external_route'] == (1, 1)

    def test_an_external_route_on_r5_loses_the_element(self, lab, tmp_pub_dir):
        route = ("\n============ OSPF external routing table ===========\n"
                 "N E2 203.0.113.0/24        [40/20] tag: 0\n"
                 "                           via 10.2.2.5, eth1\n")
        grades = self._patched(lab, extra_routes=route)
        assert grades['stub_no_external_route'] == (0, 1)

    def test_an_e1_route_on_r5_loses_the_element_too(self, lab, tmp_pub_dir):
        """st_r1 announces its externals as E1 (since 2026-12-07); the format of FRR 10.3 seen on s02."""
        route = ("\n============ OSPF external routing table ===========\n"
                 "N E1 203.0.113.0/24        [30] tag: 0\n"
                 "                           via 10.2.2.5, eth1\n")
        grades = self._patched(lab, extra_routes=route)
        assert grades['stub_no_external_route'] == (0, 1)
