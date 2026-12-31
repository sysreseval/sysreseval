"""The LAN attacks lab (lab/sre/_DRAFT_misc/lan-attacks.py) without Docker: its data, topology and
states, and the multi-pass grade() fed with outputs in the format of the real tools (ip -j neigh, nft
list table arp filter, ping, the DHCP and ARP probes, the accept_redirects sysctls, ip route get),
rendered for the configuration of each part: an untouched project gives 0, `final` every point, each
part alone exactly its points, and the regressions of the review of 2026-12-10 (the filter part never
scores on the permanent entry, the gateway's MAC of part 2 never depends on parts 4 / 5, the ICMP redirect
check) and of 2026-12-30 (a filter with a set, m2 let through, the values typed, the drawn order).  The lib
helpers: tests/test_arp.py.
"""
import base64
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.form_spec import form_fields
from SRE.instructor_text import fragment_spans, hint_levels, keep_fragments, set_instructor_context, strip_instructor

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

from arp import arp_filter_accepts_mac, arp_filter_input_drops  # noqa: E402
from bridging import normalize_mac  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'lan-attacks.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'lan-attacks'

POINTS = {'part1': 6, 'part2': 20, 'part3': 28, 'part4': 28, 'part5': 20, 'part6': 18, 'part7': 17, 'part8': 18}
TOTAL = sum(POINTS.values())
#: what each part configures on the machines (parts 1 to 3 are answered in their forms only)
CONFIG = {'part1': set(), 'part2': set(), 'part3': set(), 'part4': {'filter'}, 'part5': {'static'},
          'part6': {'arpwatch'}, 'part7': {'rogue'}, 'part8': {'redirect'}}
EVERYTHING = set().union(*CONFIG.values())


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('lan_attacks_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


def _data(lab, flavor=None):
    d = lab.Data.generate(flavor)
    d.compute_post_generate()
    return d


@pytest.fixture(scope='module')
def data(lab):
    return _data(lab)


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _state_ops(ns, name):
    """{machine: [ops]} registered by the state method *name*, in step order."""
    ns._ops, ns._host_ops = {}, {}
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault(machine, []).extend(op_list)
    return ops


def _cmds(ops, machine):
    return " ".join(op for op in ops.get(machine, []) if isinstance(op, str))


# ---------------------------------------------------------------------------
# the machines' outputs for a configuration
# ---------------------------------------------------------------------------


def _probe_mode(command):
    try:
        return json.loads(base64.urlsafe_b64decode(command.split()[-1])).get('mode')
    except ValueError:
        return None


def machines(data, config):
    """outputs(machine, command, step) of a project where *config* is done: 'filter' (part 4), 'static'
    (part 5), 'arpwatch' (part 6), 'rogue' (part 7), 'redirect' (part 8: accept_redirects=0 on all and
    eth0), and the variants 'filter_wrong_mac' (part 4 written with mx's MAC: m1 resolves nothing),
    'filter_gateway_only' (question 8 done, not question 9: m2 stays outside), 'filter_set' (both
    addresses in one set),
    'nft_redirect' (ICMP redirects dropped by nftables, the sysctls left), 'probe_failed' (spy's
    redirect probe printed nothing)."""
    gw_ip, gw_mac = str(data.ips.router.ip), normalize_mac(data.macs.router)
    spy_mac, mx_mac, mx_ip = normalize_mac(data.macs.spy), normalize_mac(data.macs.mx), str(data.ips.mx.ip)
    ext1, m1 = str(data.ips.ext1.ip), str(data.ips.m1.ip)
    decoy = str(data.nets.lan.network_address + 77)
    good_filters = {'filter', 'filter_gateway_only', 'filter_set'} & set(config)
    filtered = bool(good_filters) or 'filter_wrong_mac' in config
    resolves = 'filter_wrong_mac' not in config
    protected = 'static' in config or bool(good_filters)
    m2_mac = normalize_mac(data.macs.m2)

    def neigh(step):
        if not resolves and 'static' not in config:
            return json.dumps([{"dst": gw_ip, "dev": "eth0", "state": ["FAILED"]}])
        mac = gw_mac if step == 2 or protected else spy_mac
        state = "PERMANENT" if 'static' in config else "REACHABLE"
        return json.dumps([{"dst": gw_ip, "dev": "eth0", "lladdr": mac, "state": [state]}])

    def outputs(machine, command, step):
        if command == "ip -j neigh show":
            return neigh(step), 0
        if machine == 'm2':
            assert command == f"ip neigh flush to {m1} dev eth0; ping -c 2 -w 3 {m1}"
            ok = not filtered or 'filter' in config or 'filter_set' in config
            return (f"64 bytes from {m1}: icmp_seq=1 ttl=64" if ok else "100% packet loss"), (0 if ok else 1)
        if command.startswith("ping") or "; ping" in command:
            ok = (resolves or 'static' in config) and (step != 4 or protected)
            return (f"64 bytes from {gw_ip}: icmp_seq=1 ttl=64" if ok else "100% packet loss"), (0 if ok else 1)
        if command == "nft list table arp filter 2>/dev/null":
            if not filtered:
                return "", 1
            if 'filter_set' in config:
                rules = [f"{{ {m2_mac}, {gw_mac} }}"]
            elif 'filter' in config:
                rules = [gw_mac, m2_mac]
            else:
                rules = [gw_mac if good_filters else mx_mac]
            return ("table arp filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n"
                    + "".join(f"\t\tarp saddr ether {rule} accept\n" for rule in rules) + "\t}\n}\n"), 0
        if command == "pgrep -x arpwatch":
            return ("123\n", 0) if 'arpwatch' in config else ("", 1)
        if 'dhcp_probe.py' in command:
            offers = [{"server_id": gw_ip, "routers": [gw_ip], "msg_type": "OFFER"}]
            if 'rogue' in config:
                offers.append({"server_id": mx_ip, "routers": [mx_ip], "msg_type": "OFFER"})
            return json.dumps({"errors": [], "replies": {"eth0": {"d": offers}}}), 0
        if command.startswith("cat /proc/sys/") and "accept_redirects" in command:
            return ("0\n" if 'redirect' in config else "1\n"), 0
        if 'arp_probe.py' in command and _probe_mode(command) == 'redirect':
            if 'probe_failed' in config:
                return "", 1
            return json.dumps({"errors": [], "result": {"sent": 2}}), 0
        if command.startswith("ip route get"):
            via = gw_ip if ('redirect' in config or 'nft_redirect' in config) else decoy
            return f"{ext1} via {via} dev eth0 src {m1} uid 0 \n    cache \n", 0
        return "", 0

    return outputs


def _simulate(lab, data, outputs, answers=None):
    """Multi-pass grade() like run_tests(); *answers*: the state whose cheat answers fill the forms (a
    list of states: their answers merged; None: no answer)."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    keys, step = None, 1
    states = [answers] if isinstance(answers, str) else list(answers or [])
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            merged = {}
            for state in states:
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


def _parts(grade):
    parts = {}
    for e in grade.get_grade_list():
        parts.setdefault(str(e.grade_part), 0)
        parts[str(e.grade_part)] += e.grade
    return parts


def _total(grade):
    return sum(e.grade for e in grade.get_grade_list())


# ---------------------------------------------------------------------------
# data, topology, states
# ---------------------------------------------------------------------------


class TestData:
    def test_fixed_flavor(self, lab):
        d = _data(lab, lab.Flavor(ip_choice="fixed"))
        assert str(d.nets.lan) == "192.168.1.0/24"
        assert str(d.ips.m1.ip) == "192.168.1.1" and str(d.ips.router.ip) == "192.168.1.254"
        assert str(d.ips.pc.ip) == "192.168.1.50"                             # pc's reserved DHCP address
        macs = {normalize_mac(getattr(d.macs, k)) for k in ('m1', 'm2', 'mx', 'pc', 'router', 'spy')}
        assert len(macs) == 6 and '' not in macs                              # all set, all distinct

    def test_random_flavor_private(self, lab):
        d = _data(lab, lab.Flavor(ip_choice="random"))
        assert d.nets.lan.is_private and d.nets.ext.is_private
        assert int(d.ips.m1.ip) - int(d.nets.lan.network_address) == 1        # same host numbers
        assert int(d.ips.router.ip) - int(d.nets.lan.network_address) == 254

    def test_no_form_and_random_addresses_by_default(self, lab):
        assert lab.flavor_form_at_startup is False
        assert lab.Flavor() == lab.Flavor.random and lab.Flavor.fixed.ip_choice == "fixed"
        assert len({str(_data(lab).nets.lan) for _ in range(5)}) > 1

    def test_the_address_of_pc_is_drawn(self, lab):
        """Part 1 asks for it: another one per project, never the one of another machine, of a DHCP range or
        of the decoy of the redirect check."""
        parts = set()
        for _ in range(60):
            d = _data(lab)
            parts.add(int(d.ips.pc.ip) - int(d.nets.lan.network_address))
        assert len(parts) > 10 and parts <= set(lab.PC_DHCP_PARTS)
        taken = {part for name, part in lab.HOST_PARTS.items() if name != 'pc'} | {lab.REDIRECT_DECOY_PART}
        for first, last in (lab.DHCP_RANGE, lab.ROGUE_DHCP_RANGE):
            taken |= set(range(first, last + 1))
        assert not taken & set(lab.PC_DHCP_PARTS)

    def test_the_decoy_is_no_machine_and_outside_the_dhcp_ranges(self, lab):
        used = set(lab.HOST_PARTS.values()) | set(lab.PC_DHCP_PARTS)
        ranges = set(range(lab.DHCP_RANGE[0], lab.DHCP_RANGE[1] + 1)) | set(
            range(lab.ROGUE_DHCP_RANGE[0], lab.ROGUE_DHCP_RANGE[1] + 1))
        assert lab.REDIRECT_DECOY_PART not in used | ranges

    def test_round_trip(self, lab, data):
        assert lab.Data.from_json(data.to_json()).to_json() == data.to_json()


class TestTopology:
    def test_networks_and_machines(self, ns, data):
        nets = {n.name: n for n in ns.get_networks()}
        assert nets['s1'].mode == 'switch' and nets['ext'].mode == 'switch'
        machines = {m.name: m for m in ns.get_machines()}
        assert machines['spy'].hidden is True
        assert all(not machines[m].hidden for m in ('m1', 'm2', 'mx', 'pc', 'router', 'ext1'))
        for m in ('m1', 'm2', 'mx', 'pc', 'router', 'spy'):                   # fixed MACs on s1
            assert normalize_mac(nets['s1'].net_adapters[machines[m]].mac) == normalize_mac(getattr(data.macs, m))


class TestStates:
    def test_initial(self, ns, data):
        ops = _state_ops(ns, 'initial')
        spy_files = [op.filename for op in ops['spy'] if hasattr(op, 'filename')]
        assert {'/usr/local/sbin/arp_probe.py', '/usr/local/sbin/dhcp_probe.py'} <= set(spy_files)
        assert f"default via {data.ips.router.ip}" in _cmds(ops, 'm1')
        assert "dnsmasq" in _cmds(ops, 'router') and f"--dhcp-host={normalize_mac(data.macs.pc)}" in _cmds(ops, 'router')
        assert "dhclient" in _cmds(ops, 'pc')

    def test_pc_is_not_in_the_hosts_files(self, ns, data):
        """Finding pc's address is the question of part 1: no /etc/hosts gives it."""
        ops = _state_ops(ns, 'initial')
        hosts = [op.content.decode() for m, op_list in ops.items() for op in op_list
                 if getattr(op, 'filename', None) == '/etc/hosts']
        pc = re.compile(rf'(?<![0-9.]){re.escape(str(data.ips.pc.ip))}(?![0-9])')      # .25 is not .254, the router
        assert hosts and all(pc.search(h) is None and 'pc.lab' not in h for h in hosts)
        assert all(f"{data.ips.m1.ip}\t\tm1.lab\tm1" in h for h in hosts)

    @pytest.mark.parametrize('state, machine, needle', [
        ('solve_part4', 'm1', 'nft -f /etc/nftables.conf'), ('solve_part5', 'm1', 'nud permanent'),
        ('solve_part6', 'router', 'arpwatch'), ('solve_part7', 'mx', 'dnsmasq'),
        ('solve_part8', 'm1', 'accept_redirects=0')])
    def test_each_solve_state_configures_its_part_only(self, ns, state, machine, needle):
        ops = _state_ops(ns, state)
        assert set(ops) == {machine} and needle in _cmds(ops, machine)

    @pytest.mark.parametrize('state', ['solve_part1', 'solve_part2', 'solve_part3'])
    def test_the_form_parts_change_no_machine(self, ns, state):
        assert _state_ops(ns, state) == {}

    def test_final_is_every_part(self, ns, data):
        ops = _state_ops(ns, 'final')
        m1 = _cmds(ops, 'm1')
        assert "nft -f /etc/nftables.conf" in m1 and "nud permanent" in m1 and "accept_redirects=0" in m1
        assert "arpwatch" in _cmds(ops, 'router')
        assert f"--dhcp-option=3,{data.ips.mx.ip}" in _cmds(ops, 'mx')

    @pytest.mark.parametrize('state', ['solve_part4', 'final'])
    def test_the_filter_is_written_in_the_file_then_loaded(self, ns, data, state):
        """The file replaces the ruleset (applied twice, no rule is doubled) and holds what the grade reads."""
        ops = _state_ops(ns, state)['m1']
        files = [op for op in ops if getattr(op, 'filename', None) == '/etc/nftables.conf']
        assert len(files) == 1 and ops.index(files[0]) < ops.index("nft -f /etc/nftables.conf")
        conf = files[0].content.decode()
        assert conf.startswith("#!/usr/sbin/nft -f\nflush ruleset\n") and "table arp filter {" in conf
        assert arp_filter_input_drops(conf)
        assert arp_filter_accepts_mac(conf, data.macs.router) and arp_filter_accepts_mac(conf, data.macs.m2)


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, machines(data, set()))
        maxima = {}
        for e in grade.get_grade_list():
            maxima[str(e.grade_part)] = maxima.get(str(e.grade_part), 0) + e.max_grade
            assert not e.bonus
        assert maxima == POINTS

    def test_untouched_is_zero(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, machines(data, set()))
        assert _total(grade) == 0, {k: v for k, v in _grades(grade).items() if v[0]}

    def test_final_is_the_maximum(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, machines(data, EVERYTHING), answers='final')
        assert all(got == best for got, best in _grades(grade).values()), _grades(grade)
        assert _total(grade) == TOTAL == 155

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_each_part_alone(self, lab, data, part, tmp_pub_dir):
        state = 'solve_' + part
        grade = _simulate(lab, data, machines(data, CONFIG[part]), answers=state)
        assert _parts(grade) == {p: (POINTS[p] if p == part else 0) for p in POINTS}

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_everything_but_one_part(self, lab, data, part, tmp_pub_dir):
        others = [p for p in POINTS if p != part]
        config = set().union(*(CONFIG[p] for p in others))
        grade = _simulate(lab, data, machines(data, config), answers=['solve_' + p for p in others])
        assert _total(grade) == TOTAL - POINTS[part]
        assert _parts(grade)[part] == 0

    def test_the_static_entry_alone_gives_nothing_of_the_filter_part(self, lab, data, tmp_pub_dir):
        grades = _grades(_simulate(lab, data, machines(data, {'static'})))
        assert grades['static_permanent'] == (10, 10)
        assert grades['poison_blocked'] == (0, 6) and grades['still_reaches_gateway'] == (0, 4)

    def test_a_filter_with_a_wrong_mac_costs_nothing_in_part2(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, machines(data, {'filter_wrong_mac'}), answers='solve_part2')
        assert _parts(grade)['part2'] == POINTS['part2'] and _parts(grade)['part4'] == 6   # policy drop only

    def test_the_filter_with_a_set_gets_every_point(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, machines(data, {'filter_set'}), answers='solve_part4')
        assert _parts(grade)['part4'] == POINTS['part4'] == _total(grade)

    def test_a_filter_for_the_gateway_only_leaves_m2_outside(self, lab, data, tmp_pub_dir):
        grades = _grades(_simulate(lab, data, machines(data, {'filter_gateway_only'}), answers='solve_part4'))
        assert grades['m2_allowed'] == (0, 2) and grades['q_tradeoff'] == (2, 2)
        assert grades['filter_accepts_gateway'] == (8, 8) and grades['poison_blocked'] == (6, 6)

    def test_m2_counts_only_with_the_filter(self, lab, data, tmp_pub_dir):
        """Without a filter m2 reaches m1 too: that gives nothing, nor does the work of part 5."""
        for config in (set(), {'static'}, {'filter_wrong_mac'}):
            assert _grades(_simulate(lab, data, machines(data, config)))['m2_allowed'] == (0, 2)

    @pytest.mark.parametrize('field, element, best, answers', [
        ('req_mac', 'q_frame', 4, {'ff:ff:ff:ff:ff:ff': 2, 'FF-FF-FF-FF-FF-FF': 2, '00:00:00:00:00:00': 0, '': 0}),
        ('opcode', 'q_capture', 12, {'2': 4, ' 2 ': 4, '1': 0, '': 0}),
        ('client_ip', 'q_payoff', 8, {'M1': 3, 'MX': 0, '': 0}),
        ('m2_state', 'q_tradeoff', 2, {'FAILED': 1, 'incomplete': 1, 'REACHABLE': 0, 'STALE': 0, '': 0}),
        ('alert_title', 'q_detect', 10, {
            'changed ethernet address': 6, 'Changed  Ethernet address (m2.lab) eth0': 6, 'flip flop': 6,
            'Subject: changed ethernet address (m2.lab) eth0': 6, 'new station': 0, 'ethernet mismatch': 0, '': 0})])
    def test_the_values_read_on_the_machines(self, lab, data, field, element, best, answers, tmp_pub_dir):
        """What the student types, the other fields of the form being right."""
        grade = _simulate(lab, data, machines(data, set()))
        hashes = [q.question_hash for q in grade.get_questions_ordered()
                  if field in [f['name'] for f in getattr(q, 'fields', None) or []]]
        assert len(hashes) == 1
        cheat = json.loads(grade.get_cheat_answers('final')[hashes[0]])
        addresses = {'M1': str(data.ips.m1.ip), 'MX': str(data.ips.mx.ip)}
        points = max(answers.values())
        for typed, expected in answers.items():
            given = {hashes[0]: json.dumps(dict(cheat, **{field: addresses.get(typed, typed)}))}
            grades = _grades(_simulate_with_answers(lab, data, given))
            assert grades[element] == (best - points + expected, best), typed

    def test_the_redirect_dropped_by_nftables_counts_for_the_behaviour_only(self, lab, data, tmp_pub_dir):
        grades = _grades(_simulate(lab, data, machines(data, {'nft_redirect'})))
        assert grades['redirect_ignored'] == (6, 6) and grades['redirect_hardened'] == (0, 6)

    def test_a_failed_redirect_probe_gives_nothing(self, lab, data, tmp_pub_dir):
        grades = _grades(_simulate(lab, data, machines(data, {'redirect', 'probe_failed'})))
        assert grades['redirect_ignored'] == (0, 6) and grades['redirect_hardened'] == (6, 6)

    def test_the_redirect_check_is_cleaned_up_in_the_same_command(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, machines(data, set()))
        m1 = {s: [k[0] for k in cmds] for (m, s), cmds in grade.get_tests().items() if m == 'm1'}
        decoy = str(data.nets.lan.network_address + 77)
        assert any(c.startswith("ip route flush cache; ip neigh replace " + decoy) for c in m1[6])
        check = [c for c in m1[8] if c.startswith("ip route get")]
        assert len(check) == 1 and f"ip neigh del {decoy} dev eth0" in check[0] and "ip route flush cache" in check[0]

    def test_forms_have_their_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, machines(data, set()))
        forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
        final = grade.get_cheat_answers('final')
        assert len(forms) == 13 and all(q.question_hash in final for q in forms)
        by_state = {}
        for state in ('solve_part%d' % n for n in range(1, 9)):
            for h in grade.get_cheat_answers(state) or {}:
                by_state.setdefault(h, []).append(state)
        assert sorted(by_state) == sorted(final) and all(len(v) == 1 for v in by_state.values())

    def test_every_question_has_a_fixed_hash(self):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 19


def _with_seed(lab, data, seed):
    """The same project with another drawn order of the options (None: a data.json of before the field)."""
    stored = json.loads(data.to_json())
    del stored['data']['choice_seed']
    if seed is not None:
        stored['data']['choice_seed'] = seed
    return lab.Data.from_json(json.dumps(stored))


class TestOrderOfTheChoices:
    @staticmethod
    def _choices(lab, data):
        """{question hash + field: values in the order shown}, the same in both languages."""
        grade = _simulate(lab, data, machines(data, set()))
        shown = {}
        for language in ('fr', 'en'):
            shown[language] = {(q.question_hash, f['name']): f['choices'] for q in grade.get_questions_ordered()
                               for f in form_fields(str(q.description.resolve(language))) if 'choices' in f}
        assert shown['fr'] == shown['en'] and shown['fr']
        return shown['fr']

    def test_drawn_per_project_and_kept(self, lab, data, tmp_pub_dir):
        assert 1 <= data.choice_seed <= 2**31 and len({_data(lab).choice_seed for _ in range(5)}) == 5
        assert self._choices(lab, data) == self._choices(lab, lab.Data.from_json(data.to_json()))
        orders = [self._choices(lab, _with_seed(lab, data, seed)) for seed in range(1, 41)]
        for field, written in self._choices(lab, _with_seed(lab, data, None)).items():
            assert all(sorted(order[field]) == sorted(written) for order in orders)
            assert {order[field].index(written[0]) for order in orders} == set(range(len(written))), field

    def test_the_grade_does_not_see_the_order(self, lab, data, tmp_pub_dir):
        for seed in (None, 3, 4):
            project = _with_seed(lab, data, seed)
            assert _total(_simulate(lab, project, machines(project, EVERYTHING), answers='final')) == TOTAL


def _simulate_with_answers(lab, data, answers):
    """_simulate() with explicit answers {hash: json}, on an untouched project."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    outputs, step = machines(data, set()), 1
    while True:
        grade.reset_before_grade()
        grade._answers = dict(answers)
        grade.grade()
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = outputs(m, key[0], s)
        step += 1
    return grade


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------


class TestTexts:
    def test_the_course_is_the_same_for_every_instance(self, lab, tmp_pub_dir):
        first = _data(lab)
        # (two projects may draw the same network)
        second = next(d for d in (_data(lab) for _ in range(50)) if d.nets.lan != first.nets.lan)
        a = lab.NetScheme(data=first, running_lab_name=_running_name()).informations
        b = lab.NetScheme(data=second, running_lab_name=_running_name()).informations
        assert str(a) == str(b)

    def test_no_mac_of_the_gateway_in_the_student_texts(self, lab, data, tmp_pub_dir):
        """The gateway's MAC is the answer of part 2: no question gives it outside its solution."""
        grade = _simulate(lab, data, machines(data, set()))
        gw_mac = normalize_mac(data.macs.router)
        for q in grade.get_questions_ordered():
            for text in (q.title, q.description):
                for language in ('fr', 'en'):
                    shown = re.sub(r'@@instructor@@.*?@@/instructor@@', '', str(text.resolve(language)), flags=re.S)
                    assert gw_mac not in shown.lower(), q.title

    def test_the_filter_is_a_file_in_every_text(self, lab, data, ns):
        """The course and the last hint of question 8 show the file of the solution, the MAC left to the student;
        the statement names the file only, and the solution of question 9 widens the filter in that file."""
        ns.instructor_texts = True
        grade = lab.Grade(net_scheme=ns)
        grade._default_language = lab.default_language
        try:
            grade.reset_before_grade()
            grade.grade()
        finally:
            set_instructor_context(False)
        questions = {q.question_hash: q for q in grade.get_questions_ordered()}
        question, side_effect = questions["b4d8b546218f7b2f"], questions["cd83503d903f6a9d"]
        conf, wide = ns.nft_arp_conf(), ns.nft_arp_conf(with_m2=True)
        assert lab.mac_text(data.macs.m2) not in conf
        for language, mac in (('fr', 'MAC_DE_LA_PASSERELLE'), ('en', 'GATEWAY_MAC')):
            text = str(question.description.resolve(language))
            task = strip_instructor(text)
            hints = keep_fragments(text, instructor=False, hints=None)[len(task.rstrip()):]
            solution = ''.join(text[start:end] for start, end in fragment_spans(text)
                               if not hint_levels(text[start:end]))
            assert f"```\n{conf}```" in solution and "nft -f /etc/nftables.conf" in solution
            shown = f"```\n{conf.replace(lab.mac_text(data.macs.router), mac)}```"
            assert all(shown in part for part in (hints, str(ns.informations.resolve(language))))
            assert "`/etc/nftables.conf`" in task and "```" not in task and "nft add" not in task
            assert hints.count("nft -f /etc/nftables.conf") == 2          # levels 2 and 3
            widened = str(side_effect.description.resolve(language))
            assert f"```\n{wide}```" in widened and "nft add" not in widened


    def test_the_statements_of_the_defences_leave_the_commands_to_the_hints(self, lab, data, tmp_pub_dir):
        """Questions 8, 10 and 17 say what to obtain and where the course treats it; their last hint gives the
        lines."""
        grade = _simulate(lab, data, machines(data, set()))
        questions = {q.question_hash: q for q in grade.get_questions_ordered()}
        for question_hash, line, tag in (("b4d8b546218f7b2f", "arp saddr ether", "protection-filter"),
                                         ("1040e0176e9be2ec", "ip neigh replace", "protection-static"),
                                         ("c0228947624b0d0e", "sysctl -w net.ipv4.conf.all", "icmp-redirect")):
            for language in ('fr', 'en'):
                text = str(questions[question_hash].description.resolve(language))
                task = strip_instructor(text)
                assert line not in task and f"@@ref:{tag}@@" in task
                assert line in keep_fragments(text, instructor=False, hints=None)

    def test_the_course_on_the_arp_sysctls(self, ns):
        """drop_gratuitous_arp does not stop a forged reply addressed to the victim (measured live), and the
        course points to the defence of the switch."""
        for language, words in (('fr', ("ne l'arrête pas", "inspection ARP dynamique", "`STALE`")),
                                ('en', ("does not stop it", "dynamic ARP inspection", "`STALE`"))):
            course = str(ns.informations.resolve(language))
            assert all(word in course for word in words) and "192.168." not in course


# ---------------------------------------------------------------------------
# replay of the live captures
# ---------------------------------------------------------------------------

#: the elements graded on the forms alone (what a project loses with blank forms)
FORM_ELEMENTS = {'q_recon', 'q_gateway', 'q_frame', 'resolves_gateway', 'q_why_insecure', 'q_poison', 'q_capture',
                 'q_payoff', 'q_tradeoff', 'q_static', 'q_arp_sysctls', 'q_detect', 'q_rogue_dhcp', 'q_icmp_redirect'}


def _replay_grade(lab, captured, answers):
    """grade() fed with the outputs of a capture, the forms filled with *answers* ({hash: json})."""
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
    flavor = stored['data'].get('flavor')
    if isinstance(flavor, dict) and '__flavor_type__' in flavor:              # the start form's choice
        flavor['__flavor_type__'] = f"{lab.Flavor.__module__}.{lab.Flavor.__qualname__}"
    data = lab.Data.from_json(json.dumps(stored))
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    step = 1
    while True:
        grade.reset_before_grade()
        grade._answers = dict(answers)
        grade.grade()
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    out, code = captured['outputs'][f"{m} {s}"][key[0]]
                    cmds[key] = (out, code)
        step += 1
    return grade


class TestReplay:
    """The outputs the grader read on a real host (2026-12-30, Podman, base13 1.55, kernel 6.12): one fresh
    project per run of live_review.py (untouched, `final`, each solve state), extracted from the evaluation
    archives into tests/mock_data/lan-attacks/<run>.json ({"data", "outputs": {"<machine> <step>":
    {"<command>": [stdout, exit code]}}, "answers" by question hash, "total"})."""

    @staticmethod
    def _captured(run):
        return json.loads((MOCK / f'{run}.json').read_text())

    def test_untouched(self, lab, tmp_pub_dir):
        captured = self._captured('untouched')
        grade = _replay_grade(lab, captured, captured['answers'])
        assert _total(grade) == 0 == captured['total'][0]

    def test_the_untouched_m1_takes_the_forged_redirect(self, lab, tmp_pub_dir):
        """On an untouched m1 the redirect of spy is applied: the route to ext1 goes through the decoy."""
        captured = self._captured('untouched')
        route = [out for cmd, (out, _) in captured['outputs']['m1 8'].items() if cmd.startswith("ip route get")]
        assert len(route) == 1 and "cache <redirected>" in route[0]

    def test_m2_before_and_after_the_filter(self, lab, tmp_pub_dir):
        """m2's ping of m1, on the machines: an untouched m1 answers, and so does m1 with the filter of `final`."""
        for run in ('untouched', 'final'):
            pings = [out for cmd, (out, _) in self._captured(run)['outputs']['m2 2'].items() if 'ping' in cmd]
            assert len(pings) == 1 and "bytes from" in pings[0]

    def test_final(self, lab, tmp_pub_dir):
        captured = self._captured('final')
        grade = _replay_grade(lab, captured, captured['answers'])
        assert all(got == best for got, best in _grades(grade).values()), _grades(grade)
        assert _total(grade) == TOTAL == captured['total'][0]

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        grade = _replay_grade(lab, self._captured('final'), {})
        lost = {title for title, (got, best) in _grades(grade).items() if got != best}
        assert lost == FORM_ELEMENTS
        assert _total(grade) == TOTAL - 91

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_each_solve_state(self, lab, part, tmp_pub_dir):
        captured = self._captured('solve_' + part)
        grade = _replay_grade(lab, captured, captured['answers'])
        assert _parts(grade) == {p: (POINTS[p] if p == part else 0) for p in POINTS}
        assert _total(grade) == captured['total'][0]
