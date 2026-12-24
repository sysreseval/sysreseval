"""The IPv6 transition lab (lab/sre/_DRAFT_misc/ipv6-transition.py) without Docker: what an instance
draws, the texts its plan derives, its states, its grade elements and questions, its hints, and the
real outputs of nine evaluations on a room workstation replayed through the multi-pass grade() like
run_tests() does (tests/mock_data/ipv6_transition/: an untouched project, `final`, and each solve
state on a project of its own).
"""
import datetime
import importlib.util
import itertools
import json
import re
import sys
from ipaddress import IPv4Network, IPv6Address, IPv6Network
from pathlib import Path

import pytest

from SRE import params
from SRE.form_spec import form_fields
from SRE.informations import resolve_informations, resolve_text
from SRE.instructor_text import HINT_CLASS, hint_levels, keep_fragments, markdown_to_html, strip_instructor

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import nat64  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'ipv6-transition.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'ipv6_transition'

ELEMENTS = {
    'part1': {'dual_stack_delay': 3, 'dual_stack_refused': 2, 'dual_stack_fast_fetch': 2,
              'dual_stack_ipv4_first': 3},
    'part2': {'nat64_configuration': 3, 'nat64_running': 2, 'nat64_routes': 2, 'nat64_ping': 3, 'nat64_http': 3,
              'nat64_masquerade': 2, 'rfc6052_well_known': 1, 'rfc6052_other_length': 2},
    'part3': {'dns64_synthesis': 4, 'dns64_native_kept': 2, 'dns64_ignore_aaaa': 3, 'dns64_validation': 3,
              'dns64_http': 2},
    'part4': {'clat_running': 3, 'clat_router_ipv4': 3, 'clat_lan_ping': 3, 'clat_lan_http': 3,
              'clat_assigned_address': 2, 'clat_seen_address': 2},
    'part5': {'dslite_b4_tunnel': 2, 'dslite_aftr_tunnel': 2, 'dslite_routes': 2, 'dslite_ping': 3,
              'dslite_nat_at_aftr': 3, 'dslite_large_transfer': 4},
    'part6': {'fault_route': 5, 'fault_dns64': 5, 'fault_application': 6},
    'bonus': {'pref64_prefix': 4, 'pref64_lifetime': 2},
}
POINTS = {part: sum(elements.values()) for part, elements in ELEMENTS.items()}
BONUS_PARTS = ('bonus',)
# the elements a form decides, with the field they read
FORM_ELEMENTS = {'dual_stack_delay': 'delay', 'rfc6052_well_known': 'wkp_address',
                 'rfc6052_other_length': 'nsp_address', 'clat_seen_address': 'seen'}
# the session sheet, the six parts, the bonus: drawn at random when the lab was written, never changed since
HASHES = ['22ddbdd5e2c06402', '4b35c73ede498332', '6c995d39e292a848', '0939387179ae1817', '43f5b579f756a495',
          'b91360f87f961bfa', 'b99adf5a3c40a22a', 'f8dd2d25df7f6002']
SOLVE_MACHINES = {
    'solve_part1': {'a_gw', 'a_old'}, 'solve_part2': {'b_gw'}, 'solve_part3': {'c_dns'}, 'solve_part4': {'d_cpe'},
    'solve_part5': {'e_b4', 'e_aftr'}, 'solve_part6': {'f_gw', 'f_dns', 'f_pc'}, 'solve_bonus': {'g_gw'},
}
SOLVE_PART = {state: state.removeprefix('solve_') for state in SOLVE_MACHINES}
GIVEN = {'isp', 'internet'}
DRAWS = 150


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('ipv6_transition_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


@pytest.fixture(scope='module')
def draws(lab):
    """Instances as `sre start` draws them."""
    return [lab.Data.generate() for _ in range(DRAWS)]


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


def _machines(ops):
    return {machine for (_step, machine) in ops}


def _cmds(ops, machine=None):
    return [str(op) for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and isinstance(op, str)]


def _files(ops, machine=None):
    return {op.filename: op.content.decode() for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and hasattr(op, 'filename')}


def _en(text):
    return text.resolve('en') if hasattr(text, 'resolve') else str(text)


LANGUAGES = ('en', 'fr')
HINT_LABELS = {'en': 'Hint', 'fr': 'Indice'}
INSTRUCTOR_LABELS = {'en': ('**Instructor.**', '**Solution'), 'fr': ("**Pour l'enseignant.**", '**Solution')}
both_languages = pytest.mark.parametrize('lang', LANGUAGES)


def _text(text, lang):
    """*text* as a reader of *lang* gets it (a text without that language: its first one)."""
    return text.resolve(lang) if hasattr(text, 'resolve') else str(text)


def _simulate(lab, data, outputs, answers='final', fields=None):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) → (stdout, code);
    *answers*: the state whose cheat answers fill the forms (None: no answer); *fields*: {field: value}
    that replace some of them."""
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
            grade._answers = dict(grade.get_cheat_answers(answers) or {}) if answers else {}
            for q_hash, stored in grade._answers.items():        # a form's answers are stored as JSON
                form = json.loads(stored)
                grade._answers[q_hash] = json.dumps({k: (fields or {}).get(k, v) for k, v in form.items()})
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


def _by_part(grade):
    parts = dict.fromkeys(POINTS, 0)
    for e in grade.get_grade_list():
        parts[str(e.grade_part)] += e.grade
    return parts


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# What an instance draws
# ---------------------------------------------------------------------------

def _values(container) -> dict:
    return dict(vars(container))


class TestDraws:
    def test_ipv4_networks_do_not_overlap(self, lab, draws):
        for d in draws:
            nets = _values(d.nets)
            assert set(nets) == {'core', 'wan_a', 'lan_a', 'wan_b', 'aftr_e', 'plat_pool', 'quiz', 'lan_d', 'lan_e',
                                 'b_pool'}
            for one, other in itertools.combinations(nets.values(), 2):
                assert not one.overlaps(other)
            for name in ('lan_d', 'lan_e', 'b_pool'):
                assert nets[name].is_private
                assert not any(nets[name].overlaps(example) for example in lab.PRIVATE_EXAMPLES), name
            for name in ('core', 'wan_a', 'lan_a', 'wan_b', 'aftr_e', 'plat_pool', 'quiz'):
                assert nets[name].subnet_of(lab.PUBLIC_V4), name
            assert not any(net.overlaps(nat64.DSLITE_NET) for net in nets.values())

    def test_what_the_well_known_prefix_must_carry_is_global(self, lab, draws):
        """tayga refuses a non-global IPv4 address under 64:ff9b::/96: the server of part 2 and the
        address of its form are public."""
        for d in draws:
            assert nat64.well_known_prefix_allows(d.ips.internet.ip)
            assert nat64.well_known_prefix_allows(d.ips.quiz.ip)

    def test_ipv6_networks(self, lab, draws):
        for d in draws:
            nets = _values(d.nets6)
            site, plat, gone, quiz = (nets.pop(name) for name in ('site', 'plat', 'gone', 'quiz'))
            assert len(nets) == 13 and all(net.prefixlen == 64 and net.subnet_of(site) for net in nets.values())
            assert len(set(nets.values())) == 13
            assert site.prefixlen == 48 and site.subnet_of(lab.V6_SPACE)
            assert plat.prefixlen == 96 and plat.subnet_of(site)
            assert plat == IPv6Network(f"{site.network_address}".rstrip(':') + ':64::/96')
            # neither the operator's prefix nor the wrong one of part 6 is the /64 of a link
            for subnet in (lab.PLAT_SUBNET, lab.SWAPPED_SUBNET):
                reserved = IPv6Network((int(site.network_address) | (subnet << 64), 64))
                assert reserved not in nets.values()
            assert gone.prefixlen == 48 and not gone.overlaps(site)
            assert quiz.prefixlen == d.quiz_length and d.quiz_length in lab.QUIZ_LENGTHS
            assert not quiz.overlaps(site) and not quiz.overlaps(gone)
            assert not site.overlaps(nat64.WELL_KNOWN_PREFIX)

    def test_addresses(self, lab, draws):
        for d in draws:
            v4 = _values(d.ips)
            nets = list(_values(d.nets).values())
            assert len({a.ip for a in v4.values()}) == len(v4)
            for name, address in v4.items():
                assert sum(address.ip in net for net in nets) == 1 and address.network in nets, name
                assert address.ip not in (address.network.network_address, address.network.broadcast_address), name
            v6 = _values(d.ips6)
            assert len({a.ip for a in v6.values()}) == len(v6)
            stale = v6.pop('stale')
            assert stale.ip in d.nets6.gone
            links = [net for name, net in _values(d.nets6).items() if name not in ('site', 'plat', 'gone', 'quiz')]
            for name, address in v6.items():
                assert address.network in links, name
                assert address.ip not in d.nets6.plat, name

    def test_every_interface_has_its_addresses(self, lab, draws):
        for d in draws[:20]:
            plan = lab.Plan(d)
            config = plan.net_config()
            assert set(config) == set(plan.resolvers()) == {m for net in lab._TOPOLOGY.values() for m in net}
            for machine, interfaces in config.items():
                wired = [net for net, members in lab._TOPOLOGY.items() if machine in members]
                assert len(interfaces) == len(wired), machine
                for (addresses, routes) in interfaces:
                    for network, gateway in routes:
                        # a gateway is on a link of the machine, in the family of the route
                        assert gateway.version == network.version
                        assert any(gateway.network == a.network for i in interfaces for a in i[0]), machine

    def test_the_operator_nat64(self, lab, draws):
        """Its dynamic pool is the lower half of its /24; the address it keeps for the CLAT of part
        4 is in the other half."""
        for d in draws:
            plan = lab.Plan(d)
            pool = d.nets.plat_pool
            assert plan.plat_dynamic == IPv4Network(f"{pool.network_address}/25")
            assert d.ips.plat_tayga.ip in plan.plat_dynamic
            assert d.ips.clat_public.ip in pool and d.ips.clat_public.ip not in plan.plat_dynamic
            assert d.ips6.d_clat.ip in d.nets6.wan_d and d.ips6.d_clat.ip != d.ips6.d_cpe.ip

    def test_the_delay_of_part_1(self, lab, draws):
        seen = set()
        for d in draws:
            assert d.syn_retries in lab.SYN_RETRIES
            assert lab.Plan(d).fallback == {2: 7, 3: 15, 4: 31}[d.syn_retries]
            seen.add(d.syn_retries)
        assert seen == set(lab.SYN_RETRIES)

    def test_the_second_address_of_part_2_needs_the_rule_of_octet_8(self, lab, draws):
        """Writing the 32 bits right after the prefix gives another address, for each length drawn."""
        lengths = set()
        for d in draws:
            plan, quiz, length = lab.Plan(d), d.nets6.quiz, d.quiz_length
            naive = IPv6Address(int(quiz.network_address) | int(d.ips.quiz.ip) << (96 - length))
            assert plan.quiz_nsp != naive and plan.quiz_nsp in quiz
            assert int(plan.quiz_nsp).to_bytes(16, 'big')[8] == 0
            assert nat64.extract_ipv4(quiz, plan.quiz_nsp) == d.ips.quiz.ip
            assert nat64.extract_ipv4(nat64.WELL_KNOWN_PREFIX, plan.quiz_wkp) == d.ips.quiz.ip
            lengths.add(length)
        assert lengths == set(lab.QUIZ_LENGTHS)

    def test_the_wrong_prefix_of_part_6(self, lab, draws):
        faults = set()
        for d in draws:
            plan = lab.Plan(d)
            assert plan.wrong_plat != plan.plat and plan.wrong_plat.prefixlen == 96
            if d.dns64_fault == 'well-known':
                assert plan.wrong_plat == nat64.WELL_KNOWN_PREFIX
            else:
                assert plan.wrong_plat.subnet_of(d.nets6.site)
                assert f"{plan.wrong_plat.network_address}".endswith(':46::')
            faults.add(d.dns64_fault)
        assert faults == set(lab.DNS64_FAULTS)

    def test_the_lifetime_of_the_bonus(self, lab, draws):
        for d in draws:
            assert 1200 <= d.pref64_lifetime <= 3600 and d.pref64_lifetime % 8 == 0
            assert d.pref64_lifetime != 1800                       # the example of the course
            assert nat64.pref64_lifetime(d.pref64_lifetime) == d.pref64_lifetime

    def test_names(self, lab, draws):
        labels = [lab.V4ONLY_NAMES, lab.DUAL_NAMES, lab.STALE_NAMES, lab.CHILD_NAMES, ('ns',)]
        assert all(not set(one) & set(other) for one, other in itertools.combinations(labels, 2))
        for d in draws:
            assert d.tld in lab.TLDS and d.app_name in lab.APP_NAMES
            plan = lab.Plan(d)
            assert plan.forged == f"www.{d.child}.{d.tld}" and plan.banner == f"portal of {d.tld}"

    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json()
        assert again.ips6.d_clat == data.ips6.d_clat and again.nets6.plat == data.nets6.plat
        assert again.keys == data.keys and again.dnskey() == data.dnskey()


# ---------------------------------------------------------------------------
# The texts the plan derives
# ---------------------------------------------------------------------------

class TestPlan:
    def test_the_zone(self, lab, data):
        plan = lab.Plan(data)
        records = {}
        for name, kind, value in plan.zone_records():
            records.setdefault(name, {}).setdefault(kind, []).append(str(value))
        assert set(records[data.host_v4only]) == {'A'}
        assert records[data.host_dual] == {'A': [str(plan.server4)], 'AAAA': [str(plan.server6)]}
        assert records[data.host_stale] == {'A': [str(plan.server4)], 'AAAA': [str(data.ips6.stale.ip)]}
        assert set(records[data.child]) == {'NS', 'DS'} and records[data.child]['DS'] == [data.forged_ds]
        files = plan.zone_files()
        assert f"{lab.ZONE_DIR}/db.{data.tld}" in files and f"{lab.ZONE_DIR}/db.{plan.child_zone}" in files
        assert 'recursion no;' in files[lab.NAMED_OPTIONS]
        assert f'db.{data.tld}.signed' in files[lab.NAMED_LOCAL]      # the parent signed, the child not
        assert f'db.{plan.child_zone}.signed' not in files[lab.NAMED_LOCAL]

    def test_the_operator(self, lab, data):
        plan = lab.Plan(data)
        options = plan.isp_named_options()
        assert nat64.parse_dns64_prefixes(options) == [plan.plat]
        assert f"clients {{ {data.nets6.wan_d}; }}" in options        # a DNS64 for site D only
        assert str(data.ips.e_aftr.ip) in plan.isp_blackhole_rules() and 'frag-needed' in plan.isp_blackhole_rules()

    def test_the_nat64_of_part_2(self, lab, data):
        plan = lab.Plan(data)
        conf = nat64.parse_tayga_conf(plan.tayga_conf())
        assert conf.errors == [] and conf.prefix == nat64.WELL_KNOWN_PREFIX
        assert conf.dynamic_pool == data.nets.b_pool and conf.ipv4_addr in data.nets.b_pool
        # with the well-known prefix and a private address, tayga wants its IPv6 address said
        assert conf.ipv6_addr == data.ips6.b_tayga.ip and conf.ipv6_addr in data.nets6.lan_b
        assert conf.ipv6_addr not in (data.ips6.b_gw_lan.ip, data.ips6.b_pc.ip, data.ips6.b_probe.ip)
        assert f"ip saddr {data.nets.b_pool} " in plan.b_nat_rules()

    def test_the_resolver_of_part_3(self, lab, data):
        plan = lab.Plan(data)
        given, solved = plan.unbound_conf(), plan.unbound_conf(solved=True)
        assert 'module-config: "iterator"' in given and 'dns64' not in given and 'trust-anchor' not in given
        assert 'module-config: "dns64 validator iterator"' in solved
        assert f"dns64-prefix: {plan.plat}\n" in solved and f"dns64-ignore-aaaa: {plan.stale}\n" in solved
        for text in (given, solved):
            assert 'val-log-level: 1' in text and f"stub-addr: {plan.server6}\n" in text
        added = [line for line in solved.splitlines() if line not in given.splitlines()]
        assert added == plan.unbound_lines().splitlines()
        assert data.dnskey() in plan.anchor()

    def test_the_clat_of_part_4(self, lab, data):
        plan = lab.Plan(data)
        conf = nat64.parse_clatd_conf(plan.clatd_conf())
        assert nat64.clatd_value_is(conf, 'clat-v6-addr', data.ips6.d_clat.ip)
        assert nat64.clatd_value_is(conf, 'plat-prefix', plan.plat)
        assert f"ip saddr {data.nets.lan_d} oifname \"{nat64.CLAT_DEVICE}\"" in plan.d_nat_rules()

    def test_the_tunnel_of_part_5(self, lab, data):
        plan = lab.Plan(data)
        b4, aftr = plan.b4_commands(), plan.aftr_commands()
        assert any(f"local {data.ips6.e_b4.ip} remote {data.ips6.e_aftr.ip}" in c for c in b4)
        assert any(f"local {data.ips6.e_aftr.ip} remote {data.ips6.e_b4.ip}" in c for c in aftr)
        assert b4[-1] == 'ip route replace default via 192.0.0.1'
        assert aftr[-1] == f"ip route replace {data.nets.lan_e} via 192.0.0.2"
        assert plan.tunnel_mss == 1420 and 'maxseg size set 1420' in plan.mss_rules()
        assert f"ip saddr {data.nets.lan_e} oifname \"eth0\" masquerade" in plan.aftr_nat_rules()
        typed = lab._typed(b4)
        assert 'ip link del' not in typed and ' replace ' not in typed and typed.count('\n') == len(b4) - 2

    def test_the_faults_of_part_6(self, lab, data):
        plan = lab.Plan(data)
        assert nat64.parse_dns64_prefixes(plan.f_named_options()) == [plan.wrong_plat]
        assert nat64.parse_dns64_prefixes(plan.f_named_options(fixed=True)) == [plan.plat]
        assert f"SERVER={plan.server4}\n" in plan.app_conf()
        assert f"SERVER={plan.v4only}\n" in plan.app_conf(fixed=True)
        assert plan.app_conf_file in plan.app_script() and '"http://$SERVER/status"' in plan.app_script()

    def test_the_advertisements_of_the_bonus(self, lab, data):
        plan = lab.Plan(data)
        assert 'nat64prefix' not in plan.radvd_conf()
        solved = plan.radvd_conf(solved=True)
        assert plan.nat64prefix_line() in solved
        assert solved.replace(f"    {plan.nat64prefix_line()}\n", '') == plan.radvd_conf()
        assert f"AdvValidLifetime {data.pref64_lifetime};" in plan.nat64prefix_line()

    def test_the_values_of_the_texts(self, lab, data):
        values = lab.Plan(data).values()
        assert all('\n' not in str(v) for v in values.values())
        assert values['fallback'] == nat64.connect_timeout(data.syn_retries) and values['mtu'] == 1460


# ---------------------------------------------------------------------------
# The scheme and the states
# ---------------------------------------------------------------------------

class TestScheme:
    def test_machines(self, lab, ns):
        names = set(ns.get_machine_names())
        assert names == {m for net in lab._TOPOLOGY.values() for m in net} and len(names) == 26
        specs = lab.NetScheme._machine_specs
        assert {m for m, spec in specs.items() if spec.get('hidden')} == set(lab.PROBES)
        assert {m for m, spec in specs.items() if spec.get('allow_connection') is False} == GIVEN
        assert not any(spec.get('privileged') or spec.get('bridged') for spec in specs.values())
        # tayga and clatd are in netdev13 alone
        translators = {m for m, spec in specs.items() if str(spec.get('image', '')).split(':')[0].endswith('netdev13')}
        assert translators == set(lab.TUN_MACHINES)
        assert {m for m, spec in specs.items() if 'image' in spec} == translators

    def test_one_probe_per_site(self, lab):
        for site, machines in lab.SITES.items():
            lans = [members for net, members in lab._TOPOLOGY.items()
                    if f"{site}_probe" in members and net.startswith('lan_')]
            assert len(lans) == 1, site
            assert set(machines) & set(lans[0]), site

    def test_links_and_lans(self, lab):
        assert set(lab.NetScheme._network_specs) == set(lab._LINKS)
        for net, members in lab._TOPOLOGY.items():
            assert (len(members) == 2) == (net in lab._LINKS), net

    def test_no_site_shares_a_machine(self, lab):
        every = [m for machines in lab.SITES.values() for m in machines]
        assert len(every) == len(set(every))
        assert set(every) | set(lab.PROBES) | GIVEN == {m for net in lab._TOPOLOGY.values() for m in net}


class TestStates:
    def test_names_and_who_may_apply_them(self, lab):
        mine = set(lab.NetScheme.get_state_methods()) - set(params.lifecycle_state_names)
        assert mine == set(SOLVE_MACHINES) | {'final'}
        assert not lab.NetScheme.get_user_allowed_states()
        for state in sorted(mine):
            assert _en(getattr(lab.NetScheme, state)._sre_state_description), state

    @pytest.mark.parametrize('state', sorted(SOLVE_MACHINES))
    def test_a_solve_state_works_on_its_own_site(self, ns, state):
        assert _machines(_state_ops(ns, state)) == SOLVE_MACHINES[state]

    def test_final_is_every_solve_state(self, ns):
        final = _state_ops(ns, 'final')
        assert _machines(final) == set().union(*SOLVE_MACHINES.values())
        together = []
        for state in sorted(SOLVE_MACHINES):
            together += _cmds(_state_ops(ns, state))
        assert sorted(_cmds(final)) == sorted(together)

    @pytest.mark.parametrize('state', ['initial', 'final'] + sorted(SOLVE_MACHINES))
    def test_every_command_is_one_line(self, ns, state):
        """The transport cuts a command at its newlines, and @@@ separates the commands of a batch."""
        commands = _cmds(_state_ops(ns, state))
        assert commands and all('\n' not in c and '@@@' not in c for c in commands)

    def test_initial_reaches_every_machine(self, lab, ns):
        ops = _state_ops(ns, 'initial')
        assert _machines(ops) == set(ns.get_machine_names())
        for machine in lab.TUN_MACHINES:
            assert nat64.MAKE_TUN_CMD in _cmds(ops, machine)
        for machine in ns.get_machine_names():
            assert '/etc/resolv.conf' in _files(ops, machine), machine

    def test_initial_does_nothing_of_a_part(self, lab, data, ns):
        """What each site starts with: the files and commands of its solution are not there."""
        plan = lab.Plan(data)
        ops = _state_ops(ns, 'initial')
        assert not any('unreachable' in c for c in _cmds(ops, 'a_gw'))
        assert lab.GAI_CONF not in _files(ops, 'a_old') and not any('gai.conf' in c for c in _cmds(ops, 'a_old'))
        b_gw = _files(ops, 'b_gw')
        assert nat64.TAYGA_CONF not in b_gw and b_gw[nat64.TAYGA_DEFAULTS] == nat64.TAYGA_DEFAULTS_BY_HAND
        assert not any('tayga' in c and '--mktun' in c for c in _cmds(ops, 'b_gw'))
        assert _files(ops, 'c_dns')[lab.UNBOUND_CONF] == plan.unbound_conf()
        assert nat64.CLATD_CONF not in _files(ops, 'd_cpe') and not any('clatd' in c for c in _cmds(ops, 'd_cpe'))
        for machine in ('e_b4', 'e_aftr'):
            assert not any('ip6tnl' in c or 'tunnel' in c or 'nft' in c for c in _cmds(ops, machine)), machine
        assert 'nat64prefix' not in _files(ops, 'g_gw')[lab.RADVD_CONF]

    def test_initial_sets_the_three_faults_of_part_6(self, lab, data, ns):
        plan = lab.Plan(data)
        ops = _state_ops(ns, 'initial')
        assert f"ip -6 route replace {plan.plat} via {data.ips6.f_dead.ip}" in _cmds(ops, 'f_gw')
        assert nat64.parse_dns64_prefixes(_files(ops, 'f_dns')[lab.NAMED_OPTIONS]) == [plan.wrong_plat]
        assert _files(ops, 'f_pc')[plan.app_conf_file] == plan.app_conf()
        # the dead next hop is an address of the LAN that no machine has
        assert data.ips6.f_dead.ip in data.nets6.lan_f
        assert data.ips6.f_dead.ip not in {a.ip for name, a in vars(data.ips6).items() if name != 'f_dead'}

    def test_weights(self, ns):
        """The memory measured after `final` (3.9 MiB a unit): the machines that run named, clatd or
        unbound weigh what they take, every other machine the default."""
        weights = {machine.name: machine.get_weight() for machine in ns.get_machines()}
        heavy = {'isp': 6, 'internet': 5, 'f_dns': 5, 'd_cpe': 6, 'c_dns': 2}
        assert {name: w for name, w in weights.items() if w != 1} == heavy
        assert ns.get_weight() == 45 and len(weights) == 26

    def test_named_runs_one_worker_thread(self, ns):
        """named starts one worker per processor of the host by default (165 MiB on 12 processors):
        the three machines that run it are given one, before named is started."""
        ops = _state_ops(ns, 'initial')
        for machine in ('isp', 'internet', 'f_dns'):
            assert _files(ops, machine)[nat64.NAMED_DEFAULTS] == nat64.render_named_defaults(1)
            order = [op if isinstance(op, str) else op.filename for (_s, m), op_list in ops.items() if m == machine
                     for op in op_list]
            assert order.index(nat64.NAMED_DEFAULTS) < max(i for i, op in enumerate(order)
                                                           if 'systemctl restart named' in op)
        for machine in _machines(ops) - {'isp', 'internet', 'f_dns'}:
            assert nat64.NAMED_DEFAULTS not in _files(ops, machine)

    def test_the_operator_is_given_whole(self, lab, data, ns):
        plan = lab.Plan(data)
        ops = _state_ops(ns, 'initial')
        conf = nat64.parse_tayga_conf(_files(ops, 'isp')[nat64.TAYGA_CONF])
        assert conf.prefix == plan.plat and conf.dynamic_pool == plan.plat_dynamic
        assert conf.maps == [(data.ips.clat_public.ip, data.ips6.d_clat.ip)]
        commands = _cmds(ops, 'isp')
        assert f"ip -6 route replace blackhole {data.nets6.gone}" in commands
        assert 'tayga --config /etc/tayga.conf' in commands
        web = _files(ops, 'internet')['/etc/nginx/nginx.conf']
        assert f'return 200 "{plan.banner}\\n"' in web

    def test_part_1_starts_from_the_delay_drawn(self, data, ns):
        commands = _cmds(_state_ops(ns, 'initial'), 'a_pc')
        assert f"sysctl -w net.ipv4.tcp_syn_retries={data.syn_retries}" in commands
        assert 'sysctl -w net.ipv4.tcp_syn_linear_timeouts=0' in commands

    def test_the_solutions_write_what_the_plan_says(self, lab, data, ns):
        plan = lab.Plan(data)
        assert _files(_state_ops(ns, 'solve_part2'))[nat64.TAYGA_CONF] == plan.tayga_conf()
        assert _files(_state_ops(ns, 'solve_part3'))[lab.UNBOUND_CONF] == plan.unbound_conf(solved=True)
        assert _files(_state_ops(ns, 'solve_part4'))[nat64.CLATD_CONF] == plan.clatd_conf()
        part5 = _state_ops(ns, 'solve_part5')
        assert _cmds(part5, 'e_b4')[:len(plan.b4_commands())] == plan.b4_commands()
        assert _files(part5, 'e_b4') == {lab.MSS_RULES: plan.mss_rules()}
        assert _files(part5, 'e_aftr') == {lab.NAT_RULES: plan.aftr_nat_rules()}     # the only NAT is at the AFTR
        part6 = _state_ops(ns, 'solve_part6')
        assert _files(part6, 'f_pc') == {plan.app_conf_file: plan.app_conf(fixed=True)}
        assert _files(_state_ops(ns, 'solve_bonus'))[lab.RADVD_CONF] == plan.radvd_conf(solved=True)


# ---------------------------------------------------------------------------
# Grade elements and questions
# ---------------------------------------------------------------------------

class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        found = {}
        for e in grade.get_grade_list():
            found.setdefault(str(e.grade_part), {})[str(e.title)] = e.max_grade
            assert bool(e.bonus) == (str(e.grade_part) in BONUS_PARTS), e.title
        assert found == ELEMENTS and list(found) == list(ELEMENTS)
        assert sum(POINTS[p] for p in POINTS if p not in BONUS_PARTS) == 90 and POINTS['bonus'] == 6
        assert _totals(grade) == (0, 0)

    def test_every_registered_command_is_one_line(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        commands = [key[0] for cmds in grade.get_tests().values() for key in cmds]
        assert len(commands) == 36 and all('\n' not in c and '@@@' not in c for c in commands)
        # the graded traffic comes from the hidden machines, the rest reads the students' own machines
        machines = {m for (m, _step) in grade.get_tests()}
        assert set(lab.PROBES) <= machines and not machines & GIVEN

    def test_every_question_has_its_fixed_hash(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        assert [q.question_hash for q in grade.get_questions_ordered()] == HASHES
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        assert len(calls) == len(re.findall(r'hash="([0-9a-f]{16})"', text)) == len(HASHES)

    def test_the_forms_and_their_cheat_answers(self, lab, data, tmp_pub_dir):
        plan = lab.Plan(data)
        grade = _simulate(lab, data, _nothing, answers=None)
        forms = {q.question_hash: q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)}
        assert list(forms) == [HASHES[1], HASHES[2], HASHES[4]]
        final = {h: json.loads(v) for h, v in grade.get_cheat_answers('final').items()}
        assert final == {HASHES[1]: {'delay': str({2: 7, 3: 15, 4: 31}[data.syn_retries])},
                         HASHES[2]: {'wkp_address': str(plan.quiz_wkp), 'nsp_address': str(plan.quiz_nsp)},
                         HASHES[4]: {'seen': str(data.ips.clat_public.ip)}}
        # a solve state fills the form of its own part and no other
        for state, own in (('solve_part1', HASHES[1]), ('solve_part2', HASHES[2]), ('solve_part4', HASHES[4])):
            assert {h: json.loads(v) for h, v in grade.get_cheat_answers(state).items()} == {own: final[own]}
        for state in ('solve_part3', 'solve_part5', 'solve_part6', 'solve_bonus'):
            assert not grade.get_cheat_answers(state)
        assert sorted(FORM_ELEMENTS.values()) == sorted(k for answers in final.values() for k in answers)

    def test_no_form_is_a_menu(self, lab):
        assert '@@{{' in _LAB_PATH.read_text() and ':>' not in ''.join(
            re.findall(r'@@\{+[^@]*\}+@@', _LAB_PATH.read_text()))


# ---------------------------------------------------------------------------
# The course, the questions, the hints
# ---------------------------------------------------------------------------

def _instructor_mode():
    """instructor() gives '' unless the project is in instructor mode."""
    marker = Path(params.instructor_mode_marker_filename(_running_name()))
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.touch()


@pytest.fixture()
def questions(lab, data, tmp_pub_dir):
    """The questions as an instructor reads them (hints and solutions included)."""
    _instructor_mode()
    return _simulate(lab, data, _nothing, answers=None).get_questions_ordered()


class TestTexts:
    @both_languages
    def test_the_course_is_the_same_for_every_instance(self, lab, data, tmp_pub_dir, lang):
        one = lab.NetScheme(data=data, running_lab_name=_running_name()).informations
        other = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name()).informations
        assert _text(one, lang) == _text(other, lang) and len(_text(one, lang)) > 20000

    @both_languages
    def test_the_course_names_no_value_of_the_instance(self, lab, data, ns, lang):
        course = _text(ns.informations, lang)
        plan = lab.Plan(data)
        # the names of the instance are English words ("works", "plant"): looked for as a domain
        for value in (f".{data.tld}", plan.plat, data.nets6.site.network_address, plan.server4, data.nets.b_pool,
                      data.ips.clat_public.ip, data.nets6.gone):
            assert str(value) not in course, value

    @both_languages
    def test_the_sections_of_the_course(self, ns, lang):
        text, _numbering = resolve_informations(ns.informations)
        assert '@@sec' not in _text(text, lang) and '@@ref' not in _text(text, lang)
        assert _text(text, lang).count('\n## ') >= 10                  # numbered sections, one per technique

    @both_languages
    def test_a_student_reads_no_solution(self, lab, data, tmp_pub_dir, lang):
        """Without the marker of an instructor-mode project, instructor() gives nothing: what is
        left between marks is the hints alone."""
        grade = _simulate(lab, data, _nothing, answers=None)
        for q in grade.get_questions_ordered():
            text = _text(q.description, lang)
            assert keep_fragments(text, instructor=True, hints=None) == keep_fragments(text, instructor=False,
                                                                                    hints=None)
            assert keep_fragments(text, instructor=True, hints=0) == strip_instructor(text)
            assert not any(label in text for label in INSTRUCTOR_LABELS[lang])

    @both_languages
    def test_every_value_is_filled_in(self, questions, lang):
        for q in questions:
            text = _text(q.description, lang)
            assert not re.search(r'\{[a-z_0-9]+\}', text), (_text(q.title, lang), re.findall(r'\{[a-z_0-9]+\}', text))
            assert 'IPv4Address' not in text and 'IPv6Network' not in text

    @both_languages
    def test_an_instructor_has_a_solution_for_every_part(self, questions, lang):
        assert len(questions) == len(HASHES)
        for q in questions:
            text = _text(q.description, lang)
            assert strip_instructor(text) != keep_fragments(text, instructor=True, hints=0), _text(q.title, lang)

    @both_languages
    def test_each_part_has_three_levels_of_hints(self, questions, lang):
        assert hint_levels(_text(questions[0].description, lang)) == []     # the session sheet
        for q in questions[1:]:
            text = _text(q.description, lang)
            assert hint_levels(text) == [1, 2, 3], _text(q.title, lang)
            # one text per level on the task; a form has a level-1 text of its own after its fields
            fields = bool(form_fields(strip_instructor(text)))
            labels = [text.count(f"**{HINT_LABELS[lang]} {level}.**") for level in (1, 2, 3)]
            assert labels == [1 + fields, 1, 1], _text(q.title, lang)

    @both_languages
    def test_a_student_is_shown_the_levels_taken_only(self, questions, lang):
        for q in questions[1:]:
            text = _text(q.description, lang)
            assert keep_fragments(text, instructor=False, hints=0) == strip_instructor(text)
            for taken in (0, 1, 2, 3):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert [shown.count(f"**{HINT_LABELS[lang]} {n}.**") for n in (1, 2, 3)] == \
                    [text.count(f"**{HINT_LABELS[lang]} {n}.**") if n <= taken else 0 for n in (1, 2, 3)]
                assert hint_levels(shown) == list(range(1, taken + 1))
                assert keep_fragments(shown, instructor=False, hints=None) == shown     # no instructor text

    @both_languages
    def test_no_hint_gives_a_value_of_the_forms(self, lab, data, questions, lang):
        """Where to read or how to compute, never the value: the delay, the two addresses of part 2,
        the address the server sees in part 4."""
        plan = lab.Plan(data)
        secrets = {HASHES[1]: [f"{plan.fallback} s", f"= {plan.fallback}", f"**{plan.fallback}**"],
                   HASHES[2]: [str(plan.quiz_wkp), str(plan.quiz_nsp), nat64.dotted_form(plan.wkp, data.ips.quiz.ip)],
                   HASHES[4]: [str(data.ips.clat_public.ip)]}
        by_hash = {q.question_hash: _text(q.description, lang) for q in questions}
        for q_hash, values in secrets.items():
            with_hints = keep_fragments(by_hash[q_hash], instructor=False, hints=None)
            solution = keep_fragments(by_hash[q_hash], instructor=True, hints=None)
            for value in values:
                assert value not in with_hints, (q_hash, value)
            assert any(value in solution for value in values), q_hash       # the instructor has it

    @both_languages
    def test_a_hint_holds_no_field_of_the_form(self, questions, lang):
        for q in questions:
            text = _text(q.description, lang)
            assert (form_fields(keep_fragments(text, instructor=False, hints=None))
                    == form_fields(strip_instructor(text))), _text(q.title, lang)

    @both_languages
    def test_the_references_to_the_course_resolve(self, ns, questions, lang):
        _, numbering = resolve_informations(ns.informations)
        marks = (params.instructor_begin_mark, params.instructor_args_end_mark, params.instructor_end_mark)
        for q in questions:
            description = resolve_text(q.description, numbering)     # an unknown tag raises
            html = markdown_to_html(_text(description, lang), hints=None)
            assert '@@ref' not in html and not any(m in html for m in marks), _text(q.title, lang)
            if q is not questions[0]:
                assert html.count(f'class="{HINT_CLASS}"') >= 3
            assert HINT_CLASS not in markdown_to_html(_text(description, lang))     # no level taken

    def test_the_lab_is_english_first_with_its_french(self, lab):
        assert lab.default_language == 'en' and set(lab._TRANSLATIONS) == {'fr'}
        assert dict(lab.title) == {'en': "IPv6 transition: dual stack, NAT64, DNS64, 464XLAT and DS-Lite",
                                   'fr': "Transition IPv6 : double pile, NAT64, DNS64, 464XLAT et DS-Lite"}

    def test_the_french_is_another_text_with_the_same_structure(self, ns, questions):
        """Every text has its French, and a French text has the sections, the code blocks, the form
        fields and the hint levels of its English."""
        course_en, course_fr = (_text(resolve_informations(ns.informations)[0], lang) for lang in LANGUAGES)
        assert course_en != course_fr and 'double pile' in course_fr and 'Dual stack' not in course_fr
        assert course_fr.count('\n## ') == course_en.count('\n## ')
        assert course_fr.count('```') == course_en.count('```')
        for q in questions:
            en, fr = (_text(q.description, lang) for lang in LANGUAGES)
            assert en != fr and _text(q.title, 'en') != _text(q.title, 'fr'), _en(q.title)
            assert fr.count('```') == en.count('```'), _en(q.title)
            assert form_fields(fr) == form_fields(en), _en(q.title)
            assert hint_levels(fr) == hint_levels(en), _en(q.title)
            assert '**Hint ' not in fr and '**Instructor.**' not in fr, _en(q.title)


# ---------------------------------------------------------------------------
# Real evaluations replayed
# ---------------------------------------------------------------------------

class TestReplay:
    """The outputs the grader read on a room workstation (tests/mock_data/ipv6_transition/<kind>.json,
    recorded by the live review: {"data": the project's data_json, "outputs": {"<machine> <step>":
    {"<command>": [stdout, exit code]}}, "answers", "total"}), each kind on a project of its own."""

    @staticmethod
    def _replay(lab, kind):
        captured = json.loads((MOCK / f'{kind}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        data = lab.Data.from_json(json.dumps(stored))

        def output(machine, command, step):
            out, code = captured['outputs'][f"{machine} {step}"][command]
            return out, code

        return data, output, captured

    def test_untouched(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'untouched')
        grade = _simulate(lab, data, output, answers=None)
        assert _totals(grade) == (0, 0) == tuple(captured['total'])
        assert all(got == 0 for got, _best in _grades(grade).values())

    def test_untouched_with_the_forms_filled(self, lab, tmp_pub_dir):
        """The answers alone give the points of the form elements, nothing else."""
        data, output, _ = self._replay(lab, 'untouched')
        grade = _simulate(lab, data, output)
        assert {title for title, (got, _best) in _grades(grade).items() if got} == set(FORM_ELEMENTS)

    def test_final(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'final')
        grade = _simulate(lab, data, output)
        assert _lost(grade) == set() and _totals(grade) == (90, 6) == tuple(captured['total'])

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        data, output, _ = self._replay(lab, 'final')
        grade = _simulate(lab, data, output, answers=None)
        assert _lost(grade) == set(FORM_ELEMENTS) and _totals(grade) == (82, 6)

    @pytest.mark.parametrize('state', sorted(SOLVE_MACHINES))
    def test_each_part_alone(self, lab, tmp_pub_dir, state):
        """A solve state on a fresh project gives its part in full and nothing of another."""
        data, output, captured = self._replay(lab, state)
        grade = _simulate(lab, data, output, answers=state)
        own = SOLVE_PART[state]
        assert _by_part(grade) == {part: (POINTS[part] if part == own else 0) for part in POINTS}
        expected = (0, POINTS[own]) if own in BONUS_PARTS else (POINTS[own], 0)
        assert _totals(grade) == expected == tuple(captured['total'])

    def test_every_capture_is_another_instance(self, lab):
        seeds = {json.loads((MOCK / f'{kind}.json').read_text())['data'] for kind in
                 ['untouched', 'final'] + sorted(SOLVE_MACHINES)}
        assert len(seeds) == 9

    # -- the typed answers ---------------------------------------------------------------------------

    @pytest.mark.parametrize('typed, accepted', [
        ('{exact}', True), ('{exact},4', True), ('{exact}.9', True), ('{above}', True), ('{below}', True),
        ('{linear}', True), ('{far}', False), ('{short}', False), ('0.2', False), ('', False)])
    def test_the_delay(self, lab, tmp_pub_dir, typed, accepted):
        data, output, _ = self._replay(lab, 'final')
        # the two delays a measure may give (they are 4 s apart for 3 and 4 retries, the same for 2):
        # the values refused are taken outside both, whatever the capture drew
        exact = nat64.connect_timeout(data.syn_retries)
        linear = nat64.connect_timeout(data.syn_retries, nat64.DEFAULT_SYN_LINEAR_TIMEOUTS)
        value = typed.format(exact=exact, above=exact + 1, below=exact - 1, linear=linear,
                             far=max(exact, linear) + 3, short=min(exact, linear) - 3)
        grade = _simulate(lab, data, output, fields={'delay': value})
        assert _lost(grade) == (set() if accepted else {'dual_stack_delay'}), value

    def test_the_addresses_of_part_2_in_any_spelling(self, lab, tmp_pub_dir):
        data, output, _ = self._replay(lab, 'final')
        plan = lab.Plan(data)
        spellings = {'wkp_address': nat64.dotted_form(plan.wkp, data.ips.quiz.ip),
                     'nsp_address': plan.quiz_nsp.exploded.upper()}
        assert _lost(_simulate(lab, data, output, fields=spellings)) == set()

    def test_the_address_written_without_the_rule_of_octet_8(self, lab, tmp_pub_dir):
        data, output, _ = self._replay(lab, 'final')
        quiz = data.nets6.quiz
        naive = IPv6Address(int(quiz.network_address) | int(data.ips.quiz.ip) << (96 - quiz.prefixlen))
        grade = _simulate(lab, data, output, fields={'nsp_address': str(naive)})
        assert _lost(grade) == {'rfc6052_other_length'}
        grade = _simulate(lab, data, output, fields={'wkp_address': str(lab.Plan(data).quiz_nsp)})
        assert _lost(grade) == {'rfc6052_well_known'}

    @pytest.mark.parametrize('field', ['lan', 'tunnel', 'aftr'])
    def test_another_address_than_the_one_the_server_sees(self, lab, tmp_pub_dir, field):
        data, output, _ = self._replay(lab, 'final')
        wrong = {'lan': data.ips.d_app.ip, 'tunnel': nat64.CLAT_HOST_ADDRESS, 'aftr': data.ips.plat_tayga.ip}[field]
        grade = _simulate(lab, data, output, fields={'seen': str(wrong)})
        assert _lost(grade) == {'clat_seen_address'}

    # -- one answer of the machines changed at a time ------------------------------------------------

    @staticmethod
    def _changed(output, machine, start, change):
        """The outputs of a capture with the one command of *machine* that starts with *start*
        answered by change(stdout, code)."""
        hits = []

        def changed(m, command, step):
            out, code = output(m, command, step)
            if m == machine and command.startswith(start):
                hits.append(command)
                return change(out, code)
            return out, code

        return changed, hits

    def _lost_with(self, lab, machine, start, change, count=1):
        data, output, _ = self._replay(lab, 'final')
        changed, hits = self._changed(output, machine, start, lambda out, code: change(data, out, code))
        lost = _lost(_simulate(lab, data, changed))
        assert len(set(hits)) == count, (machine, start, sorted(set(hits)))
        return lost

    def test_part_1_a_site_that_lost_ipv6_altogether(self, lab, tmp_pub_dir):
        """Without IPv6 on the LAN every connection "fails at once" too: no point for that."""
        lost = self._lost_with(lab, 'a_probe', 'curl -g -s -S -6 --connect-timeout 4 -m 8',
                               lambda d, out, code: ('curl: (7) Could not connect to server\n'
                                                     'SRE-HTTP code=000 time=0.000100 size=0 ip=\nSRE-RC=7\n', 0))
        assert lost == {'dual_stack_refused', 'dual_stack_fast_fetch'}

    def test_part_1_a_fetch_that_still_waits(self, lab, tmp_pub_dir):
        lost = self._lost_with(lab, 'a_probe', 'S=$(date',
                               lambda d, out, code: (re.sub(r'ms=\d+', 'ms=5012', out), code))
        assert lost == {'dual_stack_fast_fetch'}

    def test_part_1_ipv6_first_on_the_old_host(self, lab, tmp_pub_dir):
        def swapped(d, out, code):
            lines = out.splitlines()
            v6 = [line for line in lines if ':' in line.split()[0]]
            return '\n'.join(v6 + [line for line in lines if line not in v6]) + '\n', code

        assert self._lost_with(lab, 'a_old', 'getent ahosts', swapped) == {'dual_stack_ipv4_first'}

    def test_part_2_without_the_masquerade(self, lab, tmp_pub_dir):
        """The server answers an address of the pool: it could not have answered at all, but a
        site whose pool is routed by the operator would look like this."""
        def from_the_pool(d, out, code):
            return re.sub(r'^\S+$', str(d.nets.b_pool.network_address + 7), out, count=1, flags=re.M), code

        assert self._lost_with(lab, 'b_probe', 'curl', from_the_pool) == {'nat64_masquerade'}

    def test_part_2_another_prefix_in_the_file(self, lab, tmp_pub_dir):
        lost = self._lost_with(lab, 'b_gw', 'cat /etc/tayga.conf',
                               lambda d, out, code: (out.replace('prefix 64:ff9b::/96', 'prefix 2001:db8:1:ffff::/96'),
                                                     code))
        assert lost == {'nat64_configuration'}

    def test_part_2_the_daemon_stopped(self, lab, tmp_pub_dir):
        assert self._lost_with(lab, 'b_gw', 'pidof tayga', lambda d, out, code: ('', 1)) == {'nat64_running'}

    def test_part_3_a_synthesis_without_validation(self, lab, tmp_pub_dir):
        """dns64 without the validator: no `ad` flag, and the forged name is answered."""
        def unvalidated(d, out, code):
            return re.sub(r'(;; flags:[^;]*?) ad\b', r'\1', out), code

        data, output, _ = self._replay(lab, 'final')
        plan = lab.Plan(data)
        changed, hits = self._changed(output, 'c_probe', 'dig', lambda out, code: unvalidated(data, out, code))
        lost = _lost(_simulate(lab, data, changed))
        assert len(set(hits)) == 5 and lost == {'dns64_validation'}
        assert plan.forged in ''.join(hits)

    def test_part_3_the_dead_address_still_answered(self, lab, tmp_pub_dir):
        data, output, _ = self._replay(lab, 'final')
        plan = lab.Plan(data)

        def stale(m, command, step):
            out, code = output(m, command, step)
            if m == 'c_probe' and command.startswith('dig') and f"{plan.stale} AAAA" in command:
                assert str(plan.plat_server) in out
                out = out.replace(str(plan.plat_server), str(data.ips6.stale.ip))
            return out, code

        assert _lost(_simulate(lab, data, stale)) == {'dns64_ignore_aaaa'}

    def test_part_4_a_clat_with_an_address_of_its_own(self, lab, tmp_pub_dir):
        """clatd left to choose its address: the operator's NAT64 gives it one of its dynamic pool."""
        def dynamic(d, out, code):
            return out.replace(str(d.ips.clat_public.ip), str(lab.Plan(d).plat_dynamic.network_address + 9)), code

        assert self._lost_with(lab, 'd_probe', 'curl', dynamic) == {'clat_assigned_address'}

    def test_part_4_no_forwarding_for_the_lan(self, lab, tmp_pub_dir):
        data, output, _ = self._replay(lab, 'final')

        def alone(m, command, step):
            out, code = output(m, command, step)
            if m == 'd_probe' and command.startswith('curl'):
                return 'curl: (28) Connection timed out\nSRE-HTTP code=000 time=4.001 size=0 ip=\nSRE-RC=28\n', 0
            if m == 'd_probe' and command.startswith('ping'):
                return re.sub(r'\d+ received', '0 received', out), 1
            return out, code

        assert _lost(_simulate(lab, data, alone)) == {'clat_lan_ping', 'clat_lan_http', 'clat_assigned_address'}

    def test_part_5_a_nat_on_the_b4(self, lab, tmp_pub_dir):
        """The page still arrives, but the AFTR saw the tunnel address of the B4: fine for the
        server. What the server sees is the AFTR either way; a NAT at the B4 only is not."""
        def from_the_lan(d, out, code):
            return out.replace(str(d.ips.e_aftr.ip), str(d.ips.e_probe.ip)), code

        lost = self._lost_with(lab, 'e_probe', 'curl -g -s -S --connect-timeout 4 -m 8 -w', from_the_lan)
        assert lost == {'dslite_nat_at_aftr'}

    def test_part_5_without_the_mss_rule(self, lab, tmp_pub_dir):
        lost = self._lost_with(lab, 'e_probe', 'curl -g -s -S --connect-timeout 4 -m 8 -o /dev/null',
                               lambda d, out, code: ('curl: (28) Operation timed out after 8002 milliseconds with 0 '
                                                     'bytes received\nSRE-HTTP code=200 time=8.002 size=0 ip='
                                                     f"{d.ips.internet.ip}\nSRE-RC=28\n", 0))
        assert lost == {'dslite_large_transfer'}

    def test_part_5_a_tunnel_left_down(self, lab, tmp_pub_dir):
        def down(d, out, code):
            links = json.loads(out)
            for link in links:
                if link.get('ifname') == lab.TUNNEL_DEVICE:
                    link['flags'] = [flag for flag in link['flags'] if flag not in ('UP', 'LOWER_UP')]
            return json.dumps(links), code

        assert self._lost_with(lab, 'e_aftr', 'ip -j -d link show', down) == {'dslite_aftr_tunnel', 'dslite_routes'}

    def test_part_6_each_fault_left(self, lab, tmp_pub_dir):
        data, output, _ = self._replay(lab, 'final')
        plan = lab.Plan(data)
        assert self._lost_with(lab, 'f_probe', 'ping',
                               lambda d, out, code: (re.sub(r'\d+ received', '0 received', out), 1)) == {'fault_route'}
        wrong = str(nat64.embed_ipv4(plan.wrong_plat, plan.server4))
        assert self._lost_with(
            lab, 'f_probe', 'dig',
            lambda d, out, code: (out.replace(str(plan.plat_server), wrong), code)) == {'fault_dns64'}
        assert self._lost_with(lab, 'f_pc', plan.app,
                               lambda d, out, code: ('curl: (7) Could not connect to server\n', 7)
                               ) == {'fault_application'}

    def test_bonus_another_lifetime(self, lab, tmp_pub_dir):
        def other(d, out, code):
            assert f'"lifetime": {d.pref64_lifetime}' in out
            return out.replace(f'"lifetime": {d.pref64_lifetime}', '"lifetime": 65528'), code

        assert self._lost_with(lab, 'g_probe', '', other) == {'pref64_lifetime'}

    def test_bonus_the_prefix_of_another_operator(self, lab, tmp_pub_dir):
        def other(d, out, code):
            return out.replace(str(d.nets6.plat), '64:ff9b::/96'), code

        assert self._lost_with(lab, 'g_probe', '', other) == {'pref64_prefix', 'pref64_lifetime'}
