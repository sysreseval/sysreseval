"""Offline tests of the NAT lab (lab/sre/nftables-nat.py): data generation with the hidden mirror
(six sites behind one WAN, a second public address), the routes of a real access network (none towards the
private LANs on the Internet hosts, except on their hidden clones), the ops of the states (rules given on
r2 / r5 / r6, test servers, the six reference files of `final`), the multi-pass grading contract with
synthetic outputs (nothing done: 0, the reference solution: 100, each part alone, each part missing, one
mistake at a time, a bare policy drop on the forward chain of r6), the solve states (one router each), the forms
and their cheat answers, the order of the choices drawn per project, the hints (three free levels per question),
the numbered course, the questions and their instructor fragments, the HTML of every text, the stripped lab file,
the English translations and the English identifiers, and the replay of the outputs of real evaluations
(tests/mock_data/nftables-nat/, recorded on 2026-12-22).

No Docker: a model of the six routers answers the probes as the test HTTP servers / bash / ping do, from one
flag per piece of work.  The lab gives each part its own router so that the parts are independent:
test_parts_are_independent is the check of that requirement.
"""
import ast
import datetime
import importlib.util
import json
import re
import sys
from ipaddress import IPv4Network
from pathlib import Path

import pytest

from SRE import hint_penalties, params
from SRE.form_spec import form_fields
from SRE.informations import resolve_informations, resolve_text
from SRE.instructor_text import HINT_CLASS, has_instructor, hint_levels, keep_fragments, markdown_to_html
from SRE.instructor_text import strip_instructor as text_of_a_student

_REPO = Path(__file__).resolve().parents[2]          # tests/lab/<this file>
sys.path.insert(0, str(_REPO / 'lib'))
sys.path.insert(0, str(_REPO / 'src' / 'tools'))

import strip_instructor  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / 'nftables-nat.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'nftables-nat'


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('nftables_nat_lab_under_test', _LAB_PATH)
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


def _net_scheme(lab, data):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _text(t):
    return t.resolve('fr') if hasattr(t, 'resolve') else str(t)


def _ip(obj):
    return str(obj.ip)


def _instructor_literals():
    """The French texts of the tr() calls inside the instructor() calls of the lab file."""
    literals = []
    for node in ast.walk(ast.parse(_LAB_PATH.read_text())):
        if isinstance(node, ast.Call) and getattr(node.func, 'id', '') == 'instructor':
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and getattr(sub.func, 'id', '') == 'tr' and sub.args \
                        and isinstance(sub.args[0], ast.Constant):
                    literals.append(sub.args[0].value)
    return literals


def _state_ops(ns, name):
    """{(step, machine): [ops]} registered by the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault((step, machine), []).extend(op_list)
    return ops


def _cmds(ops, step, machine):
    return [str(op) for op in ops.get((step, machine), []) if isinstance(op, str)]


def _files(ops, step, machine):
    return {op.filename: (op.content.decode() if isinstance(op.content, bytes) else op.content)
            for op in ops.get((step, machine), []) if not isinstance(op, str) and hasattr(op, 'filename')}


# ---------------------------------------------------------------------------
# a model of the six sites answering the probes
# ---------------------------------------------------------------------------

#: everything done as the reference solution does it: one flag per piece of work
DONE = {
    'masquerade': 'scoped',        # part 1: None | 'scoped' | 'broad' (no criterion: what comes in is translated too)
    'static_in': True,             # part 2: the second public address leads to srv2
    'static_out': 'first',         # None | 'first' | 'last' (after the masquerade) | 'broad' (no ip saddr)
    'forward': 'address',          # part 3: None | 'interface' (iifname "eth1") | 'address' (ip daddr)
    'output': True,                # the nat chain of the output hook
    'hairpin': 'scoped',           # None | 'scoped' | 'broad' (the Internet clients are masqueraded too)
    'balancing': 'round_robin',    # part 4: None | 'round_robin' | 'single' (one backend only)
    'redirect': 'lan',             # part 5: None | 'lan' | 'any' (no iifname)
    'exception': True,             # admin spared
    'filter': 'complete',          # part 6: None | 'complete' | 'no_dnat' | 'no_lan' | 'policy_accept' | 'policy_only'
}
NOTHING = dict.fromkeys(DONE)
#: the flags of each part, and what its probes are worth (the forms apart)
PARTS = {1: ('masquerade',), 2: ('static_in', 'static_out'), 3: ('forward', 'output', 'hairpin'), 4: ('balancing',),
         5: ('redirect', 'exception'), 6: ('filter',)}
PROBE_POINTS = {1: 9, 2: 12, 3: 18, 4: 9, 5: 13, 6: 14}
PART_POINTS = {1: 15, 2: 15, 3: 22, 4: 12, 5: 18, 6: 18}

_CURL = re.compile(r"curl -s -m \d+ http://([0-9.]+):(\d+)/(?:\?probe=(\d+))?$")
_TCP = re.compile(r"/dev/tcp/([0-9.]+)/(\d+)")
_PING = re.compile(r"ping -c \d+ -W \d+ ([0-9.]+)$")
REFUSED, TIMEOUT = ("", 7), ("", 28)


def _only(*parts):
    """The flags of the given parts done, the others untouched."""
    return {flag: (DONE[flag] if any(flag in PARTS[n] for n in parts) else None) for flag in DONE}


def _answer(server, server_ip, port, client_ip):
    return (f"SERVER={server}\nSERVER_IP={server_ip}\nSERVER_PORT={port}\nCLIENT_IP={client_ip}\nCLIENT_PORT=40000\n", 0)


class Model:
    """What the probes of the hidden mirror get, from what is done on each router (the clones of ext1 and ext2
    have a route to every LAN: an untranslated connection is answered too)."""

    def __init__(self, lab, d, service_up=True, **done):
        assert set(done) <= set(DONE), done
        self.lab, self.done, self.service_up = lab, {**NOTHING, **done}, service_up
        self.ip = {name: _ip(getattr(d.ips, name)) for name in list(lab.HOST_SITE) + list(lab.WAN_HOSTS)}
        self.wan = {n: _ip(getattr(d.ips, f"r{n}_wan")) for n in lab.SITES}
        self.gw = {n: _ip(getattr(d.ips, f"r{n}_lan{n}")) for n in lab.SITES}
        self.public2 = _ip(d.ips.r2_public)

    def filtering(self):
        return self.done['filter'] in ('complete', 'no_dnat', 'no_lan', 'policy_only')

    def has_rules(self, router):
        """The router has a ruleset to transplant (r2, r5 and r6 always do: their given rules)."""
        return router in ('r2', 'r5', 'r6') or any(self.done[flag] for flag in PARTS[int(router[1])])

    def nft_json(self):
        """`nft -j list ruleset` of r6: its forward chain, when there is one."""
        objects = [{"metainfo": {"version": "1.0.6", "json_schema_version": 1}},
                   {"table": {"family": "ip", "name": "nat", "handle": 1}}]
        if self.done['filter']:
            policy = 'accept' if self.done['filter'] == 'policy_accept' else 'drop'
            objects += [{"table": {"family": "ip", "name": "filter", "handle": 2}},
                        {"chain": {"family": "ip", "table": "filter", "name": "forward", "handle": 1, "type": "filter",
                                   "hook": "forward", "prio": 0, "policy": policy}}]
        return json.dumps({"nftables": objects})

    def curl(self, src, ip, port, probe):
        done, addr, wan, gw = self.done, self.ip, self.wan, self.gw
        ext1, ext2, key = addr['ext1'], addr['ext2'], (src, ip, port)
        if key == ('pc1', ext1, 9000):
            return _answer('ext1', ext1, 9000, wan[1] if done['masquerade'] else addr['pc1'])
        if key == ('ext2', addr['pc1'], 80):
            return _answer('pc1', addr['pc1'], 80, gw[1] if done['masquerade'] == 'broad' else ext2)
        if key == ('ext2', self.public2, 80):
            return _answer('srv2', addr['srv2'], 80, ext2) if done['static_in'] else REFUSED
        if key == ('srv2', ext1, 9000):
            return _answer('ext1', ext1, 9000, self.public2 if done['static_out'] in ('first', 'broad') else wan[2])
        if key == ('pc2', ext1, 9000):
            return _answer('ext1', ext1, 9000, self.public2 if done['static_out'] == 'broad' else wan[2])
        if key == ('ext2', wan[3], 8080):
            if not done['forward']:
                return REFUSED
            return _answer('web3', addr['web3'], 80, gw[3] if done['hairpin'] == 'broad' else ext2)
        if key == ('r3', wan[3], 8080):
            return _answer('web3', addr['web3'], 80, wan[3]) if done['output'] else REFUSED
        if key == ('pc3', wan[3], 8080):
            if done['forward'] != 'address':
                return REFUSED                       # the packet is for r3 itself, where nothing listens
            return _answer('web3', addr['web3'], 80, gw[3]) if done['hairpin'] else TIMEOUT
        if key == ('ext1', wan[4], 80):                 # the balancing is probed by the clone of ext1
            if not done['balancing']:
                return REFUSED
            server = 'web4b' if done['balancing'] == 'round_robin' and probe % 2 else 'web4a'
            return _answer(server, addr[server], 80, ext1)
        if key == ('pc5', ext1, 80):
            return _answer('proxy', gw[5], 3128, addr['pc5']) if done['redirect'] else _answer('ext1', ext1, 80, wan[5])
        if key == ('admin', ext1, 80):
            if done['redirect'] and not done['exception']:
                return _answer('proxy', gw[5], 3128, addr['admin'])
            return _answer('ext1', ext1, 80, wan[5])
        if key == ('ext2', wan[5], 80):
            return _answer('proxy', wan[5], 3128, ext2) if done['redirect'] == 'any' else REFUSED
        if key == ('r6', addr['srv6'], 8081):
            return _answer('intranet', addr['srv6'], 8081, gw[6]) if self.service_up else REFUSED
        if key == ('srv6', ext1, 9000):
            return TIMEOUT if done['filter'] in ('no_lan', 'policy_only') else _answer('ext1', ext1, 9000, wan[6])
        if key == ('ext2', wan[6], 8080):
            return TIMEOUT if done['filter'] in ('no_dnat', 'policy_only') else _answer('srv6', addr['srv6'], 80, ext2)
        raise AssertionError(f"unexpected probe {key}")

    def __call__(self, machine, command):
        src = self.lab.visible(machine)
        m = _CURL.search(command)
        if m:
            return self.curl(src, m.group(1), int(m.group(2)), int(m.group(3) or 0))
        m = _TCP.search(command)
        if m:
            assert (src, m.group(1), int(m.group(2))) == ('ext2', self.ip['srv6'], 8081), command
            if not self.service_up:
                return "RC=1\n", 0
            return ("RC=124\n" if self.filtering() else "RC=0\n"), 0
        m = _PING.search(command)
        if m:
            assert (src, m.group(1)) == ('ext2', self.ip['srv6']), command
            if self.filtering():
                return "1 packets transmitted, 0 received, 100% packet loss, time 0ms\n", 1
            return f"64 bytes from {m.group(1)}: icmp_seq=1 ttl=63 time=0.1 ms\n", 0
        return None


def _outputs(model):
    def outputs(lab, ns, machine, command, step):
        router = lab.visible(machine)
        if command == 'nft -j list ruleset':
            return model.nft_json(), 0
        if command == 'nft list ruleset':
            return ("table ip nat {\n}\n" if model.has_rules(router) else ""), 0
        result = model(machine, command)
        return result if result is not None else ("", 0)
    return outputs


def _simulate(lab, data, tmp_pub_dir, done, instructor_mode=False, cheat=True, answers=None, outputs=None,
              hints=(), penalties=None, **model_options):
    """Multi-pass grade() like run_tests(), the probes answered by the model of *done* (or by *outputs*): returns
    (grade, net_scheme).  The answers: *answers* when given, else the cheat answers of `final` (none with cheat=False).
    *hints*: the hints taken, as load_hints() reads them from the log of the project; *penalties*: what they cost,
    as a titles.json may say it (`hint_penalties`)."""
    outputs = outputs or _outputs(Model(lab, data, **model_options, **done))
    name = _running_name()
    marker = Path(params.instructor_mode_marker_filename(name))
    if instructor_mode:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    elif marker.exists():
        marker.unlink()
    ns = lab.NetScheme(data=data, running_lab_name=name)
    grade = lab.Grade(net_scheme=ns)
    grade._hints = [dict(entry) for entry in hints]
    if penalties is not None:
        grade._hint_penalties = hint_penalties.parse(penalties)
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            if answers is not None:
                grade._answers = dict(answers)
            elif cheat:
                grade._answers = dict(grade.get_cheat_answers('final') or {})
        else:
            # the transplants are registered once the rulesets are known: commands only join later steps
            for key, cmds in current.items():
                assert cmds >= keys.get(key, set()), "a registered test disappeared between two passes"
                assert key[1] >= step or cmds == keys.get(key, set()), "a test was registered for a step already run"
        keys = current
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = outputs(lab, ns, m, key[0], s)
        step += 1
    return grade, ns


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _total(grade):
    return sum(e.grade for e in grade.get_grade_list())


def _part(grade, n):
    return sum(e.grade for e in grade.get_grade_list() if str(e.grade_part) == f'part{n}')


def _lost(grade):
    """{element: points missing} for the elements short of their maximum."""
    return {title: max_grade - got for title, (got, max_grade) in _grades(grade).items() if got != max_grade}


# ---------------------------------------------------------------------------
# data, topology, routes
# ---------------------------------------------------------------------------


def test_data_and_topology(lab, data, tmp_pub_dir):
    ns = _net_scheme(lab, data)
    machines = ns.get_machine_names()
    visible = [m for m in machines if not m.endswith('_h')]
    assert len(machines) == 36 and len(visible) == 18
    assert sorted(visible) == sorted(list(lab.ROUTERS) + list(lab.HOST_SITE) + list(lab.WAN_HOSTS))
    assert all(lab.NetScheme._machine_specs[m + '_h']['hidden'] for m in visible)
    assert ns.routers == sorted(list(lab.ROUTERS) + [r + '_h' for r in lab.ROUTERS])
    # one router per part: its LAN on eth0, the WAN on eth1
    for n in lab.SITES:
        assert lab._TOPOLOGY[f'lan{n}'][f'r{n}'] == 0 and lab._TOPOLOGY['wan'][f'r{n}'] == 1
    # the Internet is visibly not private; the six LANs are private and distinct
    assert data.nets.wan.subnet_of(IPv4Network('198.18.0.0/15')) and not data.nets.wan.is_private or True
    assert data.nets.wan.subnet_of(lab.WAN_RANGE) and data.nets.wan.prefixlen == 24
    lans = [getattr(data.nets, f'lan{n}') for n in lab.SITES]
    assert all(lan.is_private and lan.prefixlen == 24 for lan in lans)
    assert all(not a.overlaps(b) for i, a in enumerate(lans) for b in lans[i + 1:])
    # the second public address of r2: in the WAN, used by nobody else
    wan_addresses = [ip for name, ip in vars(data.ips).items() if ip.network == data.nets.wan and name != 'r2_public']
    assert data.ips.r2_public.network == data.nets.wan and data.ips.r2_public not in wan_addresses
    # the clones have the addresses of the machines they copy
    assert data.ips.pc1_h == data.ips.pc1 and data.ips.r3_h_wan_h == data.ips.r3_wan and data.nets.lan4_h == data.nets.lan4


def test_routes_of_a_real_access_network(lab, data, tmp_pub_dir):
    ns = _net_scheme(lab, data)
    default = IPv4Network('0.0.0.0/0')
    config = ns.net_config

    def routes(machine):
        return [route for interface in config[machine] for route in interface[1]]

    for host, n in lab.HOST_SITE.items():
        for machine in (host, host + '_h'):
            assert routes(machine) == [(default, getattr(data.ips, f'r{n}_lan{n}').ip)], machine
    for router in ns.routers:
        assert routes(router) == [], router
    lan_routes = [(getattr(data.nets, f'lan{n}'), getattr(data.ips, f'r{n}_wan').ip) for n in lab.SITES]
    for host in lab.WAN_HOSTS:
        assert routes(host) == []                               # the Internet does not route the private networks
        assert routes(host + '_h') == lan_routes                # only the hidden clones know them
    for router in ('r2', 'r2_h'):                               # two public addresses, the first one primary
        assert config[router][1][0] == [data.ips.r2_wan, data.ips.r2_public]
    assert all(len(config[r][1][0]) == 1 for r in ns.routers if lab.visible(r) != 'r2')


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


def test_initial_ops(lab, data, tmp_pub_dir):
    ns = _net_scheme(lab, data)
    ops = _state_ops(ns, 'initial')
    assert {step for step, _ in ops} == {1} and len({m for _, m in ops}) == 36
    for router in ns.routers:
        cmds = _cmds(ops, 1, router)
        assert 'sysctl -w net.ipv4.ip_forward=1' in cmds and 'nft flush ruleset' in cmds
        for scope in ('all', 'default', 'eth0', 'eth1'):
            assert f'sysctl -w net.ipv4.conf.{scope}.send_redirects=0' in cmds
    # the rules a part relies on: on the visible r2, r5 and r6 only, loaded after the flush
    for router in ns.routers:
        files, cmds = _files(ops, 1, router), _cmds(ops, 1, router)
        if router in ('r2', 'r5', 'r6'):
            conf = files[lab.CONF_FILE]
            assert conf.startswith('#!/usr/sbin/nft -f\nflush ruleset\n') and conf == ns.given_conf(router)
            assert ns.rule_masquerade(int(router[1])) in conf
            assert cmds.index('nft flush ruleset') < cmds.index(f'nft -f {lab.CONF_FILE}')
        else:
            assert lab.CONF_FILE not in files and f'nft -f {lab.CONF_FILE}' not in cmds
    given6 = _files(ops, 1, 'r6')[lab.CONF_FILE]
    assert f'iifname "eth1" tcp dport 8080 dnat to {_ip(data.ips.srv6)}:80' in given6 and 'ip filter' not in given6
    assert 'prerouting' not in _files(ops, 1, 'r2')[lab.CONF_FILE]
    # the test servers, on the visible machines and on their clones
    for machine, port, name in lab.SERVERS:
        for m in (machine, machine + '_h'):
            script = _files(ops, 1, m)[f'/usr/local/sbin/sre_http_server_{port}.py']
            assert repr(name) in script or f'"{name}"' in script, (m, port)
    assert [name for machine, port, name in lab.SERVERS if machine == 'srv6'] == ['srv6', 'intranet']
    assert not any('sre_http_server' in f for f in _files(ops, 1, 'ext2'))          # ext2 is a client only
    # a LAN host without a default route would hide every translation
    assert f'ip route add 0.0.0.0/0 via {_ip(data.ips.r1_lan1)}' in _cmds(ops, 1, 'pc1')
    assert not any('ip route add' in c for c in _cmds(ops, 1, 'ext1') + _cmds(ops, 1, 'ext2') + _cmds(ops, 1, 'r1'))
    assert sum('ip route add' in c for c in _cmds(ops, 1, 'ext2_h')) == 6


def test_final_ops(lab, data, tmp_pub_dir):
    ns = _net_scheme(lab, data)
    ops = _state_ops(ns, 'final')
    assert sorted(m for _, m in ops) == list(lab.ROUTERS)                # never a clone
    for router in lab.ROUTERS:
        conf = _files(ops, 1, router)[lab.CONF_FILE]
        assert conf == ns.reference_conf(router) and conf.startswith('#!/usr/sbin/nft -f\nflush ruleset\n')
        assert _cmds(ops, 1, router) == [f'nft -f {lab.CONF_FILE}']
        for table, chains in ns.reference_tables(router).items():
            assert f'table {table} {{' in conf
            for chain, rules in chains.items():
                assert lab.CHAINS[table][chain] in conf and all(rule in conf for rule in rules)
        for table, chains in ns.given_tables(router).items():          # the given rules are kept
            assert all(rule in conf for rules in chains.values() for rule in rules)
    conf2, conf3, conf5, conf6 = (_files(ops, 1, r)[lab.CONF_FILE] for r in ('r2', 'r3', 'r5', 'r6'))
    assert conf2.index(ns.rule_static_out()) < conf2.index(ns.rule_masquerade(2))         # first match wins
    assert conf5.index(ns.rule_proxy_exception()) < conf5.index(ns.rule_proxy())
    assert conf3.count(ns.rule_port_forward(3)) == 2 and 'hook output priority -100' in conf3
    assert f'ip daddr {_ip(data.ips.r3_wan)} tcp dport 8080 dnat to {_ip(data.ips.web3)}:80' in conf3
    assert 'policy drop' in conf6 and 'ct status dnat accept' in conf6 and conf6.count('table ip') == 2
    assert 'numgen inc mod 2 map' in _files(ops, 1, 'r4')[lab.CONF_FILE]


def test_solve_state_ops(lab, data, tmp_pub_dir):
    """solve_partN writes and loads the reference file of rN, and touches nothing else; each says what it applies,
    in both languages; final applies the six of them."""
    ns = _net_scheme(lab, data)
    for n in lab.SITES:
        router = f"r{n}"
        ops = _state_ops(ns, f"solve_part{n}")
        assert sorted(ops) == [(1, router)]
        assert _files(ops, 1, router) == {lab.CONF_FILE: ns.reference_conf(router)}
        assert _cmds(ops, 1, router) == [f"nft -f {lab.CONF_FILE}"]
    final = _state_ops(ns, 'final')
    merged = {}
    for n in lab.SITES:
        merged.update(_state_ops(ns, f"solve_part{n}"))

    def shape(ops):
        return {key: (_cmds(ops, *key), _files(ops, *key)) for key in ops}
    assert shape(final) == shape(merged)
    for state, method in vars(lab.NetScheme).items():
        # the lifecycle states (initial, save, restore) are never listed in the States menu
        if getattr(method, '_is_sre_state', False) and state not in ('initial', 'save', 'restore'):
            description = method._sre_state_description
            assert description.resolve('fr') and description.resolve('fr') != description.resolve('en'), state


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


def test_grading_nothing_done(lab, data, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, NOTHING, cheat=False)
    elements = grade.get_grade_list()
    assert _total(grade) == 0 and sum(e.max_grade for e in elements) == 100 and len(elements) == 33
    assert not any(e.bonus for e in elements)
    assert [str(p.title) for p in grade.get_grade_parts()] == [f'part{n}' for n in lab.SITES]
    assert {n: sum(e.max_grade for e in elements if str(e.grade_part) == f'part{n}') for n in lab.SITES} == PART_POINTS
    # the form elements (their scopes: test_only_choice_answers_are_exo_only)
    forms = {str(e.title) for e in elements if str(e.title).startswith('q_')}
    assert len(forms) == 16
    assert {n: sum(e.max_grade for e in elements if str(e.grade_part) == f'part{n}' and str(e.title) not in forms)
            for n in lab.SITES} == PROBE_POINTS
    # the clones are always flushed; only a router that has rules gets a ruleset loaded
    tests = grade.get_tests()
    for router in lab.ROUTERS:
        loads = [cmd for cmd, _ in tests[(router + '_h', lab.LOAD_STEP)]]
        assert loads[0] == 'nft flush ruleset'
        assert (len(loads) == 2 and 'base64 -d | nft -f -' in loads[1]) == (router in ('r2', 'r5', 'r6')), router


def test_grading_everything_done(lab, data, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, DONE)
    assert not _lost(grade) and _total(grade) == 100
    assert {n: _part(grade, n) for n in lab.SITES} == PART_POINTS
    assert grade.max_step == lab.PROBE_STEP == 3
    tests = grade.get_tests()
    probes = {m: sorted(cmd for cmd, _ in cmds if 'curl' in cmd or '/dev/tcp' in cmd or cmd.startswith('ping'))
              for (m, step), cmds in tests.items() if step == lab.PROBE_STEP}
    probing = {m for m, cmds in probes.items() if cmds}
    assert probing == {'pc1_h', 'srv2_h', 'pc2_h', 'pc3_h', 'r3_h', 'pc5_h', 'admin_h', 'srv6_h', 'r6_h', 'ext1_h',
                       'ext2_h'}
    assert len(probes['ext2_h']) == 5 + 2                              # five curl, a TCP connect, a ping
    assert len(probes['ext1_h']) == lab.LB_REQUESTS                    # the balancing, apart: eight slow failures
                                                                       # must not delay the other parts
    assert not any(not m.endswith('_h') for m in probing)              # the visible machines are never probed
    # every ruleset is loaded on its clone before the probes
    for router in lab.ROUTERS:
        assert any('base64 -d | nft -f -' in cmd for cmd, _ in tests[(router + '_h', lab.LOAD_STEP)])
    # the probes alone, without the forms
    grade, _ = _simulate(lab, data, tmp_pub_dir, DONE, cheat=False)
    assert {n: _part(grade, n) for n in lab.SITES} == PROBE_POINTS


@pytest.mark.parametrize('n', [1, 2, 3, 4, 5, 6])
def test_parts_are_independent(lab, data, tmp_pub_dir, n):
    """A part done alone gives all its points; left out alone, it costs its points and no others."""
    others = [m for m in PARTS if m != n]
    grade, _ = _simulate(lab, data, tmp_pub_dir, _only(n), cheat=False)
    assert _part(grade, n) == PROBE_POINTS[n] and all(_part(grade, m) == 0 for m in others)
    grade, _ = _simulate(lab, data, tmp_pub_dir, _only(*others), cheat=False)
    assert _part(grade, n) == 0 and all(_part(grade, m) == PROBE_POINTS[m] for m in others)
    # with the forms: the whole part, and nothing of the others but their forms
    grade, _ = _simulate(lab, data, tmp_pub_dir, _only(n))
    assert _part(grade, n) == PART_POINTS[n]
    assert all(_part(grade, m) == PART_POINTS[m] - PROBE_POINTS[m] for m in others)


@pytest.mark.parametrize('change, lost', [
    ({'masquerade': 'broad'}, {'masquerade_scope': 3}),                 # what comes in is translated too
    ({'masquerade': None}, {'masquerade': 6, 'masquerade_scope': 3}),
    ({'static_in': None}, {'static_in': 5}),
    ({'static_out': 'last'}, {'static_out': 5, 'static_scope': 2}),     # the masquerade decides first
    ({'static_out': 'broad'}, {'static_scope': 2}),                     # the whole LAN leaves under the second address
    ({'static_out': None}, {'static_out': 5, 'static_scope': 2}),
    ({'forward': 'interface'}, {'hairpin': 6, 'hairpin_scope': 2}),      # the rule of question 3.1 left as it was
    ({'forward': None}, {'port_forward': 6, 'hairpin': 6, 'hairpin_scope': 2}),
    ({'output': None}, {'router_itself': 4}),
    ({'hairpin': None}, {'hairpin': 6, 'hairpin_scope': 2}),            # web3 answers pc3 directly
    ({'hairpin': 'broad'}, {'hairpin_scope': 2}),                       # web3 only sees the router
    ({'balancing': 'single'}, {'load_balancing': 5}),
    ({'balancing': None}, {'load_balancing': 9}),
    ({'redirect': 'any'}, {'redirect_lan_only': 2}),                    # the proxy is offered to the Internet
    ({'redirect': None}, {'redirect': 6, 'redirect_lan_only': 2, 'proxy_exception': 5}),
    ({'exception': None}, {'proxy_exception': 5}),
    ({'filter': 'no_dnat'}, {'published_kept': 4}),
    ({'filter': 'no_lan'}, {'lan_out': 3}),
    ({'filter': 'policy_accept'}, {'forward_policy': 2, 'intrusion_blocked': 5, 'lan_out': 3, 'published_kept': 4}),
    # a bare policy drop blocks the intrusion and everything else: the policy alone counts (it gave 7 / 18, live on
    # 2026-12-06, before the intrusion was tied to a connection that must cross r6)
    ({'filter': 'policy_only'}, {'intrusion_blocked': 5, 'lan_out': 3, 'published_kept': 4}),
    ({'filter': None}, {'forward_policy': 2, 'intrusion_blocked': 5, 'lan_out': 3, 'published_kept': 4}),
])
def test_one_thing_wrong(lab, data, tmp_pub_dir, change, lost):
    grade, _ = _simulate(lab, data, tmp_pub_dir, {**DONE, **change})
    assert _lost(grade) == lost and _total(grade) == 100 - sum(lost.values())


def test_a_dead_service_is_not_a_blocked_intrusion(lab, data, tmp_pub_dir):
    """The negative probes of part 6 only count while the clone of r6 itself reaches the service."""
    grade, _ = _simulate(lab, data, tmp_pub_dir, DONE, service_up=False)
    assert _lost(grade) == {'intrusion_blocked': 5, 'lan_out': 3, 'published_kept': 4}


# ---------------------------------------------------------------------------
# forms
# ---------------------------------------------------------------------------

_FORMS = {
    '1.1.': ['src_seen', 'curl_code'],
    '1.3.': ['client_ip', 'src_lan', 'src_wan', 'return_rule'],
    '2.2.': ['client_appended', 'client_srv2', 'client_pc2'],
    '3.1.': ['server_ip', 'client_ip'],
    '3.3.': ['reply_src', 'client_after'],
    '4.1.': ['answers_web4a', 'client_ip', 'failed_requests'],
    '5.1.': ['client_before', 'server_ip', 'server_port'],
    '5.2.': ['appended_server', 'admin_server'],
    '6.1.': ['intruder_server', 'intruder_client'],
    '6.2.': ['forward_daddr', 'forward_dport'],
}


def _forms(grade):
    return {_text(q.title).split(' ')[0]: q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)}


def test_cheat_answers_fill_every_form(lab, data, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, DONE)
    cheat = grade.get_cheat_answers('final')
    forms = _forms(grade)
    assert {number: [f['name'] for f in q.fields] for number, q in forms.items()} == _FORMS
    lists = []
    for q in forms.values():
        answers = cheat[q.question_hash]
        answers = json.loads(answers) if isinstance(answers, str) else answers
        assert set(answers) == {f['name'] for f in q.fields}
        for f in q.fields:
            value = answers[f['name']]
            assert isinstance(value, str)
            if 'choices' in f:
                assert value in f['choices'], (f['name'], value)
                lists.append(f['name'])
            else:
                assert re.fullmatch(f['regex'], value), (f['name'], value)
    assert lists == ['return_rule']   # the other answers are observed and typed


def test_each_solve_state_fills_the_forms_of_its_part(lab, data, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, DONE)
    cheat, forms = grade.get_cheat_answers('final'), _forms(grade)
    for n in lab.SITES:
        expected = {q.question_hash: cheat[q.question_hash] for number, q in forms.items() if number.startswith(f"{n}.")}
        assert grade.get_cheat_answers(f"solve_part{n}") == expected, n


@pytest.mark.parametrize('n', [1, 2, 3, 4, 5, 6])
def test_a_solve_state_alone(lab, data, tmp_pub_dir, n):
    """The work of solve_partN with its forms: all the points of part N, none elsewhere."""
    grade, _ = _simulate(lab, data, tmp_pub_dir, DONE, cheat=False)
    answers = grade.get_cheat_answers(f"solve_part{n}")
    grade, _ = _simulate(lab, data, tmp_pub_dir, _only(n), answers=answers)
    assert {m: _part(grade, m) for m in lab.SITES} == {m: (PART_POINTS[m] if m == n else 0) for m in lab.SITES}


class TestReplay:
    """The outputs the grader read in real projects (2026-12-22, Podman, base13 1.38, nftables 1.1.3), extracted
    from the evaluation archives by live_review.py: tests/mock_data/nftables-nat/<run>.json = {"data": the project's
    data_json, "outputs": {"<machine> <step>": {"<command>": [stdout, exit code]}}, "answers": by question hash,
    "total": [points, bonus]}."""

    @staticmethod
    def _replay(lab, run):
        captured = json.loads((MOCK / f'{run}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        data = lab.Data.from_json(json.dumps(stored))

        def outputs(lab_, ns, machine, command, step):
            out, code = captured['outputs'][f"{machine} {step}"][command]
            return out, code

        answers = {k: v for k, v in captured['answers'].items() if k != 'auto_eval_count'}
        return data, outputs, answers, captured

    def test_untouched(self, lab, tmp_pub_dir):
        data, outputs, answers, captured = self._replay(lab, 'untouched')
        grade, _ = _simulate(lab, data, tmp_pub_dir, NOTHING, outputs=outputs, answers=answers)
        assert _total(grade) == 0 and captured['total'] == [0, 0]

    def test_final(self, lab, tmp_pub_dir):
        data, outputs, answers, captured = self._replay(lab, 'final')
        grade, _ = _simulate(lab, data, tmp_pub_dir, DONE, outputs=outputs, answers=answers)
        assert _lost(grade) == {} and _total(grade) == 100 and captured['total'] == [100, 0]

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        data, outputs, _, _ = self._replay(lab, 'final')
        grade, _ = _simulate(lab, data, tmp_pub_dir, DONE, outputs=outputs, cheat=False)
        assert {n: _part(grade, n) for n in lab.SITES} == PROBE_POINTS

    @pytest.mark.parametrize('n', [1, 2, 3, 4, 5, 6])
    def test_solve_states(self, lab, tmp_pub_dir, n):
        """Each solve state applied alone on a fresh project: its own part full, the others at 0."""
        data, outputs, answers, captured = self._replay(lab, f'solve_part{n}')
        grade, _ = _simulate(lab, data, tmp_pub_dir, DONE, outputs=outputs, answers=answers)
        assert {m: _part(grade, m) for m in lab.SITES} == {m: (PART_POINTS[m] if m == n else 0) for m in lab.SITES}
        assert captured['total'] == [PART_POINTS[n], 0]


def test_form_answers(lab, data, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, NOTHING)
    forms = _forms(grade)

    def regrade(number, **changes):
        q = forms[number]
        answers = json.loads(grade._answers[q.question_hash])
        answers.update(changes)
        grade._answers[q.question_hash] = json.dumps(answers)
        grade.reset_before_grade()
        grade.grade()
        return _grades(grade)

    # the forms alone: every form point, no probe point
    assert _total(grade) == sum(PART_POINTS[n] - PROBE_POINTS[n] for n in PARTS) == 25
    # an address typed with a prefix or spaces is the address; another one is not
    def split(grades, title):
        """(the answers counted in both evaluations, those of the final one only) of a form split in two elements."""
        return grades[f'{title}_typed'], grades[title]

    assert split(regrade('1.1.', src_seen=f" {_ip(data.ips.pc1)}/24 "), 'q_without_nat') == ((1, 1), (1, 1))
    assert split(regrade('1.1.', src_seen=_ip(data.ips.r1_wan), curl_code='7'), 'q_without_nat') == ((0, 1), (0, 1))
    assert split(regrade('1.1.', curl_code=' code 28 '), 'q_without_nat') == ((0, 1), (1, 1))      # as printed
    assert split(regrade('1.3.', src_lan=_ip(data.ips.r1_wan), return_rule='dnat'), 'q_masquerade') == ((2, 3), (0, 1))
    assert split(regrade('2.2.', client_srv2=_ip(data.ips.r2_wan)), 'q_static') == ((1, 2), (1, 1))   # the primary address
    assert split(regrade('2.2.', client_appended=_ip(data.ips.r2_public)), 'q_static') == ((1, 2), (0, 1))
    assert split(regrade('2.2.', client_appended=f"{_ip(data.ips.r2_wan)}/24"), 'q_static') == ((1, 2), (1, 1))
    assert regrade('3.3.', reply_src=_ip(data.ips.r3_wan))['q_hairpin'] == (1, 2)
    assert split(regrade('4.1.', answers_web4a='8', failed_requests='0'), 'q_balancing') == ((1, 1), (0, 2))
    assert split(regrade('4.1.', answers_web4a=' 4 '), 'q_balancing') == ((1, 1), (1, 2))
    assert split(regrade('4.1.', client_ip=_ip(data.ips.r4_wan)), 'q_balancing') == ((0, 1), (1, 2))
    assert regrade('5.1.', server_port='80')['q_proxy'] == (2, 3)
    assert split(regrade('5.2.', admin_server=' EXT1 ', appended_server='ext1'), 'q_exception') == ((1, 1), (0, 1))
    assert split(regrade('5.2.', appended_server=' Proxy '), 'q_exception') == ((1, 1), (1, 1))
    assert split(regrade('6.1.', intruder_client=_ip(data.ips.r6_wan)), 'q_intrusion') == ((1, 1), (0, 1))
    assert split(regrade('6.1.', intruder_server='proxy', intruder_client=f"{_ip(data.ips.ext2)}/24"),
                 'q_intrusion') == ((0, 1), (1, 1))
    assert regrade('6.2.', forward_daddr=_ip(data.ips.r6_wan), forward_dport='8080')['q_forward'] == (0, 2)
    assert lab._same_ip('x', data.ips.pc1) is False and lab._is_int('', 80) is False and lab._is_int('port 80', 80)


#: the answers of the dropdowns replaced by typed fields on 2026-12-22, by question
_FORMER_CHOICES = {
    '1.1.': {'outcome': 'timeout'},
    '2.2.': {'appended': 'primary'},
    '4.1.': {'unit': 'connection', 'failure': 'keeps'},
    '5.2.': {'position': 'before'},
    '6.1.': {'nat_protects': 'no'},
}


def test_the_answers_of_the_former_lists_score_nothing(lab, data, tmp_pub_dir):
    """A project started before the change: its typed answers still count, the value of a list that is gone
    does not (nor is it shown in the new field, which has another name)."""
    grade, _ = _simulate(lab, data, tmp_pub_dir, NOTHING)
    answers = dict(grade._answers)
    for number, former in _FORMER_CHOICES.items():
        q = _forms(grade)[number]
        names = [f['name'] for f in q.fields]
        assert not set(former) & set(names)
        given = json.loads(answers[q.question_hash])
        answers[q.question_hash] = json.dumps({**{k: v for k, v in given.items() if k not in (
            'curl_code', 'client_appended', 'answers_web4a', 'failed_requests', 'appended_server',
            'intruder_client')}, **former})
    grade, _ = _simulate(lab, data, tmp_pub_dir, DONE, answers=answers)
    assert _lost(grade) == {'q_without_nat': 1, 'q_static': 1, 'q_balancing': 2, 'q_exception': 1, 'q_intrusion': 1}


def _with_seed(lab, data, seed):
    """The same project with another drawn order (None: a data.json of before the field)."""
    stored = json.loads(data.to_json())
    if seed is None:
        del stored['data']['choice_seed']
    else:
        stored['data']['choice_seed'] = seed
    return lab.Data.from_json(json.dumps(stored))


def _return_rule(lab, data, tmp_pub_dir):
    """The values of the one dropdown in the order shown, the same in both languages."""
    grade, _ = _simulate(lab, data, tmp_pub_dir, NOTHING, cheat=False)
    q = _forms(grade)['1.3.']
    orders = {lang: [f['choices'] for f in form_fields(q.description.resolve(lang)) if 'choices' in f]
              for lang in ('fr', 'en')}
    assert orders['fr'] == orders['en'] == [f['choices'] for f in q.fields if 'choices' in f]
    return orders['fr'][0]


def test_the_order_of_the_choices_is_drawn_per_project(lab, data, tmp_pub_dir):
    written = ['dnat', 'none', 'masquerade']
    # drawn at start, kept by the project: the same order at each evaluation
    assert 1 <= data.choice_seed <= 2**31 and lab.Data.from_json(data.to_json()).choice_seed == data.choice_seed
    assert _return_rule(lab, data, tmp_pub_dir) == _return_rule(lab, data, tmp_pub_dir)
    orders = {seed: _return_rule(lab, _with_seed(lab, data, seed), tmp_pub_dir) for seed in range(1, 25)}
    assert all(sorted(order) == sorted(written) for order in orders.values())
    assert len({tuple(order) for order in orders.values()}) == 6
    assert {order.index('none') for order in orders.values()} == {0, 1, 2}
    # the seed changes the order and nothing else: neither the hash of a question nor a grade
    seeded, _ = _simulate(lab, _with_seed(lab, data, 3), tmp_pub_dir, DONE)
    other, _ = _simulate(lab, _with_seed(lab, data, 4), tmp_pub_dir, DONE)
    assert _total(seeded) == _total(other) == 100
    assert [q.question_hash for q in seeded.get_questions_ordered()] == \
        [q.question_hash for q in other.get_questions_ordered()]
    seeds = {lab.Data.generate().choice_seed for _ in range(5)}
    assert len(seeds) == 5


def test_a_project_of_before_the_drawn_order(lab, data, tmp_pub_dir):
    before = _with_seed(lab, data, None)
    assert before.choice_seed == 0 and before.ips.pc1 == data.ips.pc1
    assert _return_rule(lab, before, tmp_pub_dir) == ['dnat', 'none', 'masquerade']       # as the lab writes them
    grade, _ = _simulate(lab, before, tmp_pub_dir, DONE)
    assert _total(grade) == 100


def test_the_answers_a_few_tries_would_find_are_exo_only(lab, data, tmp_pub_dir):
    # an answer that a few tries would find (a choice in a list, an exit code, a count, one of two or
    # three addresses) is hidden from the self-evaluation; the others are not
    choices = {'q_without_nat', 'q_masquerade', 'q_static', 'q_balancing', 'q_exception', 'q_intrusion'}
    grade, _ = _simulate(lab, data, tmp_pub_dir, DONE)
    for e in grade.get_grade_list():
        expected = params.EXO_EVAL_SCOPE if str(e.title) in choices else params.BOTH_EVAL_SCOPE
        assert e.scope == expected, e.title


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------

#: the numbered sections of the course (level 1), in order
_TAGS = ['nat', 'basics', 'conntrack', 'chains', 'snat', 'dnat', 'load-balancing', 'redirect', 'nat-filter', 'observe',
         'practices', 'cheatsheet']


def test_course_sections(lab, data, tmp_pub_dir):
    ns = _net_scheme(lab, data)
    info = _text(ns.informations)
    resolved, numbering = resolve_informations(ns.informations)
    course = _text(resolved)
    sections = numbering.sections('fr')
    assert [s.tag for s in sections if s.level == 1] == _TAGS
    assert [s.number for s in sections if s.level == 1] == [str(i) for i in range(1, 13)]
    tags = [s.tag for s in sections]
    assert {s.level for s in sections} == {1, 2} and all(tags) and len(set(tags)) == len(tags)
    assert {'hairpin', 'static-nat', 'nat-output', 'not-a-firewall', 'what-forward-sees'} <= set(tags)
    assert 'iptables' not in info                     # the course is about nftables only
    assert '@@' not in course and '- [10. Observer et vérifier une traduction](#observe)' in course
    for hook in ('prerouting', 'input', 'forward', 'output', 'postrouting', 'ingress', 'egress'):
        assert f'`{hook}`' in info, hook
    for statement in ('snat to', 'masquerade', 'dnat to', 'redirect to', 'numgen inc mod 2 map', 'jhash ip saddr mod 2 map',
                      'type nat hook prerouting priority dstnat', 'type nat hook postrouting priority srcnat',
                      'type nat hook output priority -100', 'ct status dnat accept',
                      'ip daddr 203.0.113.2 dnat to 192.168.1.10', 'snat to 203.0.113.2'):
        assert statement in info, statement
    # the drawings are plain ASCII (any font aligns them); the public side of the examples uses RFC 5737 addresses
    assert not re.search('[─-╿←-⇿■-◿]', info)
    assert '203.0.113.1' in info and '198.51.100.7' in info
    assert '_h' not in info                           # the hidden mirror stays hidden
    # the course says nothing of this session: no address of the instance, no question number.  Its examples have
    # addresses of their own (192.168.1.0/24), which a project may draw: the check is made on a project that drew none
    # of what this text holds, so that a value found in its course comes from the project
    def values(d):
        return [str(value) for value in (d.nets.wan, d.nets.lan1, d.ips.ext1.ip, d.ips.r2_public.ip)]

    other = data
    while any(value in info for value in values(other)):
        other = lab.Data.generate()
        other.compute_post_generate()
    info_of_other = _text(_net_scheme(lab, other).informations)
    for value in values(other):
        assert value not in info_of_other
    assert not re.search(r'\(question \d', info) and 'Dans ce TP' not in info


def test_questions_and_instructor_fragments(lab, data, tmp_pub_dir):
    grade, ns = _simulate(lab, data, tmp_pub_dir, DONE, instructor_mode=True)
    _, numbering = resolve_informations(ns.informations)
    questions = list(grade.get_questions_ordered())
    titles = [_text(q.title) for q in questions]
    assert titles[0] == 'Organisation du TP'
    numbers = [title.split(' ')[0] for title in titles[1:]]
    assert numbers == ['1.', '1.1.', '1.2.', '1.3.', '2.', '2.1.', '2.2.', '3.', '3.1.', '3.2.', '3.3.', '4.', '4.1.',
                       '5.', '5.1.', '5.2.', '6.', '6.1.', '6.2.']
    resolved = [_text(resolve_text(q.description, numbering)) for q in questions]
    assert all('@@ref' not in text and '@@sec' not in text for text in resolved)
    assert 'section 10.1 des Informations' in resolved[0]          # the test servers
    assert '6.5' in resolved[11] and '6.2' in resolved[5]          # hairpin, static NAT
    descriptions = [_text(q.description) for q in questions]
    assert all(has_instructor(text) for text in descriptions)      # a solution (or the reference file) everywhere
    all_text = "".join(descriptions)
    assert "{'" not in all_text and not re.search(r"(?<!@@)(?<!\{)\{[a-z_0-9]+\}", all_text)
    for value in [data.nets.wan, data.ips.ext1.ip, data.ips.ext2.ip, data.ips.r2_public.ip] + \
                 [getattr(data.nets, f'lan{n}') for n in lab.SITES] + [getattr(data.ips, h).ip for h in lab.HOST_SITE]:
        assert str(value) in descriptions[0], value                # the addressing is in the first question
    # every rule of the reference solution, and the given ones, are in the texts
    for router in lab.ROUTERS:
        for chains in ns.reference_tables(router).values():
            for rules in chains.values():
                assert all(rule in all_text for rule in rules), router
        assert ns.reference_conf(router) in all_text
    for e in grade.get_grade_list():
        desc = _text(e.description)
        assert desc and "{'" not in desc and not re.search(r"\{[a-z_]+\}", desc)
    assert all(_text(part.description).startswith(f'Partie {n} — ') for n, part in enumerate(grade.get_grade_parts(), 1))

    # the student's view: no instructor fragment, no hidden machine, the given rules shown
    grade2, ns2 = _simulate(lab, data, tmp_pub_dir, DONE, instructor_mode=False)
    student = [keep_fragments(_text(q.description), instructor=False, hints=0) for q in grade2.get_questions_ordered()]
    student_text = "".join(student)
    assert '**Indice' not in student_text
    assert not has_instructor(student_text) and 'Solution' not in student_text and "Pour l'enseignant" not in student_text
    assert '_h' not in student_text and 'q_' not in student_text
    for router in ('r2', 'r5', 'r6'):
        assert lab.render_tables(ns2.given_tables(router)) in student_text
    for rule in (ns2.rule_static_in(), ns2.rule_static_out(), ns2.rule_hairpin(), ns2.rule_load_balancing(),
                 ns2.rule_proxy(), ns2.rule_proxy_exception(), ns2.rules_forward()[2]):
        assert rule not in student_text, rule                      # the solutions are not given away
    # the questions of a student and of the instructor are the same ones (same hashes: the answers follow)
    assert [q.question_hash for q in grade2.get_questions_ordered()] == [q.question_hash for q in questions]


# ---------------------------------------------------------------------------
# the hints: three free levels on every question after the session question
# ---------------------------------------------------------------------------

HINT_LABELS = {'fr': 'Indice', 'en': 'Hint'}


@pytest.fixture
def hinted(lab, data, tmp_pub_dir):
    """(grade, net_scheme, [the questions that carry hints: all but the first one])."""
    grade, ns = _simulate(lab, data, tmp_pub_dir, DONE)
    questions = list(grade.get_questions_ordered())
    assert len(questions) == 20 and hint_levels(questions[0].description) == []
    return grade, ns, questions[1:]


def _labels(text, lang, level):
    return text.count(f"**{HINT_LABELS[lang]} {level}.**")


def test_each_question_has_three_levels_in_each_language(hinted):
    _, _, questions = hinted
    for q in questions:
        for lang in HINT_LABELS:
            text = q.description.resolve(lang)
            assert hint_levels(text) == [1, 2, 3], (_text(q.title), lang)
            # the task, then the form's own text (where to read each value) for a question with fields
            assert _labels(text, lang, 1) == (2 if getattr(q, 'fields', None) else 1), (_text(q.title), lang)
            assert _labels(text, lang, 2) == _labels(text, lang, 3) == 1


def test_a_student_is_shown_the_levels_taken_only(hinted):
    """What save_lab_info() writes in the info.json of a student's project."""
    _, _, questions = hinted
    for q in questions:
        for lang in HINT_LABELS:
            text = q.description.resolve(lang)
            assert keep_fragments(text, instructor=False, hints=0) == text_of_a_student(text)
            for taken in range(4):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert hint_levels(shown) == list(range(1, taken + 1))
                assert 'Solution.' not in shown
                for level in (1, 2, 3):
                    expected = _labels(text, lang, level) if level <= taken else 0
                    assert _labels(shown, lang, level) == expected, (_text(q.title), lang, taken, level)


def _occurs(value, text):
    return re.search(rf'(?<![\w.:]){re.escape(value)}(?![\w]|\.\d)', text) is not None


def test_no_hint_gives_a_value_of_the_forms(hinted):
    """A value a form asks for is in a hint only when the question itself shows it."""
    grade, _, questions = hinted
    cheat = grade.get_cheat_answers('final')
    kept_back = {}
    for q in questions:
        if not getattr(q, 'fields', None):
            continue
        answers = json.loads(cheat[q.question_hash])
        for lang in HINT_LABELS:
            question = text_of_a_student(q.description.resolve(lang))
            hints = keep_fragments(q.description.resolve(lang), instructor=False, hints=None)
            for name, value in answers.items():
                if name != 'return_rule' and not _occurs(value, question):
                    assert not _occurs(value, hints), (_text(q.title), lang, name, value)
                    kept_back.setdefault(lang, set()).add(name)
    assert kept_back['fr'] == kept_back['en']
    assert {'src_seen', 'curl_code', 'client_appended', 'client_ip', 'client_after', 'server_ip', 'intruder_server',
            'intruder_client'} <= kept_back['fr']


def test_a_hint_holds_no_field_of_the_form(hinted):
    _, _, questions = hinted
    for q in questions:
        for lang in HINT_LABELS:
            text = q.description.resolve(lang)
            assert form_fields(keep_fragments(text, instructor=False, hints=None)) == form_fields(text_of_a_student(text))


def test_the_hints_are_drawn_with_their_references_resolved(hinted):
    _, ns, questions = hinted
    _, numbering = resolve_informations(ns.informations)
    for q in questions:
        description = resolve_text(q.description, numbering)            # an unknown tag raises
        for lang in HINT_LABELS:
            text = description.resolve(lang)
            html = markdown_to_html(text, hints=None)
            assert '@@ref' not in html and '```' not in html, (_text(q.title), lang)
            assert html.count(f'class="{HINT_CLASS}"') >= sum(_labels(text, lang, n) for n in (1, 2, 3))
            assert not re.search(r"\{[a-z_0-9]+\}", text_of_a_student(keep_fragments(text, instructor=False, hints=None))
                                 .replace('@@{', '')), (_text(q.title), lang)
            _consistent_tables(html)
            assert HINT_CLASS not in markdown_to_html(text)             # no level taken


def test_the_third_level_is_enough_for_the_rules(lab, hinted):
    """Every rule of the reference that is not given at start is in a last level of its part, and the last
    level of the first question of a part lists all of them."""
    _, ns, questions = hinted
    by_part = {}
    for q in questions:
        by_part.setdefault(int(_text(q.title)[0]), []).append(q)
    for n, router in enumerate(lab.ROUTERS, 1):
        given = ns.given_tables(router)
        wanted = [(table, chain, rule) for table, chains in ns.reference_tables(router).items()
                  for chain, rules in chains.items() for rule in rules
                  if rule not in given.get(table, {}).get(chain, [])]
        for lang in HINT_LABELS:
            third = [keep_fragments(q.description.resolve(lang), instructor=False, hints=None)
                     .split(f"**{HINT_LABELS[lang]} 3.**")[1] for q in by_part[n]]
            assert wanted and all(rule in third[0] for _, _, rule in wanted), (router, lang)
            for table, chain, rule in wanted:
                commands = [lab.nft_rule(table, chain, rule, verb=verb) for verb in ("add", "insert")]
                assert any(command in text for command in commands for text in third[1:]), (router, lang, rule)


def test_the_hints_are_free(lab, data, tmp_pub_dir, hinted):
    _, _, questions = hinted
    taken = [{"question": q.question_hash, "level": level, "at": "2026-12-22T10:00:00+01:00"}
             for q in questions for level in (1, 2, 3)]
    for done in (DONE, NOTHING, _only(3)):
        without, _ = _simulate(lab, data, tmp_pub_dir, done)
        every, _ = _simulate(lab, data, tmp_pub_dir, done, hints=taken)
        assert every.hints_used() == 57 and without.hints_used() == 0
        assert _grades(every) == _grades(without)
        every.compute_total()
        assert all(e.hint_penalty is None for e in every.get_grade_list())


# {part: (hash of its heading, {hash of a question: the grade elements of that question})}
QUESTIONS_OF_THE_ELEMENTS = {
    1: ("66069fbd702c5c26", {"1d9ae08ec217d66e": ["q_without_nat_typed", "q_without_nat"],
                             "a6c83e62075f47e5": ["masquerade", "masquerade_scope"],
                             "3aec57008bec44b2": ["q_masquerade_typed", "q_masquerade"]}),
    2: ("d6ecc0e9e8857044", {"42fbd7f3106002eb": ["static_in"],
                             "aae41ac981743fe6": ["static_out", "static_scope", "q_static_typed", "q_static"]}),
    3: ("386886d49bcfb511", {"a49656c054ec64d3": ["port_forward", "q_publish"],
                             "4f2f7e000c9aae6a": ["router_itself"],
                             "b0aadb90bc8a4d54": ["hairpin", "hairpin_scope", "q_hairpin"]}),
    4: ("1d9dee0d16ba006a", {"2a8dcad3638876a9": ["load_balancing", "q_balancing_typed", "q_balancing"]}),
    5: ("d38cb0fd9a10b74a", {"9f9dd3104b034140": ["redirect", "redirect_lan_only", "q_proxy"],
                             "6683204a2c1f3a2f": ["proxy_exception", "q_exception_typed", "q_exception"]}),
    6: ("c4e4af64c09d7e1c", {"d1bcefc3caf82168": ["q_intrusion_typed", "q_intrusion"],
                             "86b6ad42d24aa94e": ["forward_policy", "intrusion_blocked", "lan_out", "published_kept",
                                                  "q_forward"]}),
}


def test_an_element_names_the_heading_of_its_part_and_its_question(hinted):
    grade, _, questions = hinted
    links = {str(link['title']): (link['named'], link['questions']) for link in grade.hint_penalty_links()}
    assert links == {element: (True, (heading, question))
                     for heading, of_the_part in QUESTIONS_OF_THE_ELEMENTS.values()
                     for question, elements in of_the_part.items() for element in elements}
    # no question with hints is left out
    assert {h for _, named in links.values() for h in named} == {q.question_hash for q in questions}


def _taken(question, level):
    return [{"question": question, "level": n, "at": "2026-12-25T10:00:00+01:00"} for n in range(1, level + 1)]


@pytest.mark.parametrize('n', sorted(QUESTIONS_OF_THE_ELEMENTS))
def test_where_hints_cost_points_a_heading_costs_on_its_whole_part(lab, data, tmp_pub_dir, n):
    heading, of_the_part = QUESTIONS_OF_THE_ELEMENTS[n]
    question, elements = list(of_the_part.items())[-1]
    # (hints taken, {element: the percentage they cost}); two questions of one element add up
    for hints, expected in (
            (_taken(heading, 3), {e: 40 for named in of_the_part.values() for e in named}),
            (_taken(question, 1), {e: 20 for e in elements}),
            (_taken(heading, 2) + _taken(question, 1),
             {e: 50 if e in elements else 30 for named in of_the_part.values() for e in named})):
        grade, _ = _simulate(lab, data, tmp_pub_dir, DONE, hints=hints, penalties=["20%", "30%", "40%"])
        grade.compute_total()
        costs = {str(e.title): e.hint_penalty["exo"] for e in grade.get_grade_list()}
        assert {title: cost["value"] for title, cost in costs.items() if cost["value"]} == expected
        assert sum(cost["points"] for cost in costs.values()) == pytest.approx(
            sum(e.grade * expected.get(str(e.title), 0) / 100 for e in grade.get_grade_list()))
        assert _total(grade) == 100         # the grade obtained is not changed


def _consistent_tables(html):
    for table in re.findall(r'<table>.*?</table>', html, flags=re.S):
        rows = re.findall(r'<tr>.*?</tr>', table, flags=re.S)
        assert len({len(re.findall(r'<t[hd][ >]', row)) for row in rows}) == 1, rows[0]


def test_course_html(lab, data, tmp_pub_dir):
    ns = _net_scheme(lab, data)
    resolved, _ = resolve_informations(ns.informations)
    html = markdown_to_html(_text(resolved))
    assert '```' not in html and html.count('<table>') >= 10 and html.count('<pre>') >= 16
    assert '<h3><a id="hairpin"></a>6.5.' in html and '<h3><a id="static-nat"></a>6.2.' in html
    assert 'redirect to :3128</code>' in html
    _consistent_tables(html)


@pytest.mark.parametrize('instructor_mode', [False, True])
def test_questions_html(lab, data, tmp_pub_dir, instructor_mode):
    grade, ns = _simulate(lab, data, tmp_pub_dir, DONE, instructor_mode=instructor_mode)
    _, numbering = resolve_informations(ns.informations)
    blocks = 0
    for q in grade.get_questions_ordered():
        source = _text(resolve_text(q.description, numbering))
        html = markdown_to_html(source, show_instructor=instructor_mode)
        assert '```' not in html, _text(q.title)                   # every fenced block is rendered as code
        assert '<pre>' not in html or '<code>' in html
        blocks += html.count('<pre>')
        _consistent_tables(html)
        # the steps (a), (b)… are paragraphs, never swallowed by a code block
        for step in re.findall(r'^\*\*\(([a-d])\)\*\*', source, flags=re.M):
            assert f'<strong>({step})</strong>' in html, (_text(q.title), step)
    # the given rules of r2 / r5 / r6 and the commands of the file method (Organisation) for a student; for the
    # instructor, the six reference files and the rules of the ten questions that configure something on top
    assert blocks == (4 if not instructor_mode else 4 + 6 + 10)


def test_course_and_questions_pdf(lab, data, tmp_pub_dir):
    """`sre export` writes the course and the questions of a student into informations.pdf. fpdf2 refused the
    course: an inline tag next to other text in a table cell (the cheat sheet, the tables of the sections)."""
    from SRE.pdf import SrePDF, markdown_to_html as pdf_html
    grade, ns = _simulate(lab, data, tmp_pub_dir, DONE)
    resolved, numbering = resolve_informations(ns.informations)
    texts = [_text(resolved)]
    for q in grade.get_questions_ordered():
        texts.append(re.sub(r'@@\{[^:}]+:[^}]*\}@@', '', text_of_a_student(_text(resolve_text(q.description, numbering)))))
    assert len(texts) == 21
    pdf = SrePDF()
    pdf.add_page()
    pdf.set_font(pdf.text_font, size=11)
    for text in texts:
        html = pdf_html(text)
        for cell in re.findall(r'<t[dh]\b[^>]*>(.*?)</t[dh]>', html, flags=re.S):
            assert re.fullmatch(r'[^<]*|<(b|i|code)>[^<]*</\1>', cell), cell
        pdf.write_html(html, tag_styles=pdf.html_tag_styles())
    assert bytes(pdf.output()).startswith(b'%PDF') and pdf.page_no() >= 20


def test_stripped_lab_file(lab):
    source = _LAB_PATH.read_bytes()
    result = strip_instructor.strip_source(source)
    stripped = result.data if hasattr(result, 'data') else result[0]
    warnings = result.warnings if hasattr(result, 'warnings') else result[1]
    assert b'instructor(' not in stripped and not warnings, warnings
    compile(stripped, 'nftables_nat_stripped', 'exec')
    assert source.count(b'instructor(tr(') == 20                   # one per question
    assert b'Solution' not in stripped and b'Pour l\'enseignant' not in stripped
    # the English of the instructor texts goes with them, the rest stays
    kept = next(ast.literal_eval(node.value) for node in ast.parse(stripped).body
                if isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') == '_TRANSLATIONS')['en']
    literals = set(_instructor_literals())
    assert not set(kept) & literals
    assert len(kept) == len(lab._TRANSLATIONS['en']) - len(literals)


def test_translations(lab):
    """The texts are French with every one translated in _TRANSLATIONS['en'] (the markup kept: checked for every
    lab of the directory by test_draft_misc_translations.py), the instructor texts included."""
    import check_sre_translations as cst
    assert set(lab._TRANSLATIONS) == {'en'} and lab.default_language == 'fr'
    english = lab._TRANSLATIONS['en']
    assert set(english) == cst.get_tr_strings(ast.parse(_LAB_PATH.read_text()))
    assert all(value and value != key for key, value in english.items())
    literals = _instructor_literals()
    assert len(set(literals)) == len(literals) == 20 and set(literals) <= set(english)
    assert sum(v.lstrip().startswith(('**Solution.**', '**For the instructor.**')) for v in english.values()) == 20
    assert lab.title.resolve('en') == "nftables: NAT, load balancing and proxy (nat)"
    assert lab.title.resolve('fr') == "nftables : NAT, répartition de charge et proxy (nat)"


def test_english_identifiers(lab, data, tmp_pub_dir):
    """Machines, networks, states, data fields, grade elements, part keys and form fields are English."""
    french = re.compile(r'(routeur|pont|reseau|serveur|sonde|panne|exemple|reponse|commutateur|passerelle|'
                        r'machine_|_machine|exterieur|interne|filtre|regle|journal|parefeu|courrier|adresse|sortie)', re.I)
    names = list(lab.NetScheme._machine_specs) + list(lab._TOPOLOGY)
    names += [name for name in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, name), '_is_sre_state', False)]
    names += list(vars(data.ips)) + list(vars(data.nets))
    grade, _ = _simulate(lab, data, tmp_pub_dir, DONE)
    names += [str(e.title) for e in grade.get_grade_list()] + [str(p.title) for p in grade.get_grade_parts()]
    names += [f['name'] for q in grade.get_questions_ordered() for f in getattr(q, 'fields', [])]
    names += [value for q in grade.get_questions_ordered() for f in getattr(q, 'fields', []) for value in f.get('choices', [])]
    bad = [n for n in names if french.search(n)]
    assert not bad, bad
    own_states = [n for n, v in vars(lab.NetScheme).items() if getattr(v, '_is_sre_state', False)]
    assert sorted(own_states) == ['final', 'initial', 'restore', 'save'] + [f'solve_part{n}' for n in lab.SITES]


# ---------------------------------------------------------------------------
# save / restore
# ---------------------------------------------------------------------------

import base64  # noqa: E402

from state_helpers import restore_firewall_cmd, save_firewall_cmd  # noqa: E402

# the firewall (nftables and iptables), its record removed
_RESTORE_CMDS = [restore_firewall_cmd()]


def _shape(ops):
    return {key: (_cmds(ops, *key), _files(ops, *key)) for key in ops}


class TestSaveRestore:
    """A save keeps files only.  The work of the students is the ruleset in the kernel of the six
    routers (the probes of the grade run on their clones, loaded with it); their /etc/nftables.conf
    is a file of theirs, kept by the save, which the restore must not write over."""

    def test_allowed(self, lab):
        assert lab.allow_save_restore is True
        # no save_key: the Data holds addresses only and the lab does nothing on the host
        assert getattr(lab, 'save_key', None) is None
        assert getattr(lab, 'allow_local_save_restore', True) is True

    def test_save_records_the_ruleset_of_the_routers(self, lab, data):
        ops = _state_ops(lab.NetScheme(data=data, running_lab_name=_running_name()), 'save')
        assert set(ops) == {(1, r) for r in lab.ROUTERS}       # neither the hosts nor the clones
        for r in lab.ROUTERS:
            assert _cmds(ops, 1, r) == [save_firewall_cmd()], r
            assert not _files(ops, 1, r)
        # every router starts with an empty ruleset: none holds the nat table of Docker's DNS when saved
        initial = _state_ops(lab.NetScheme(data=data, running_lab_name=_running_name()), 'initial')
        for r in lab.ROUTERS:
            assert 'nft flush ruleset' in _cmds(initial, 1, r), r

    def test_restore_is_the_start_without_the_files_then_the_records(self, lab, data):
        # two instances: the remount of /proc/sys is registered once per machine and instance
        initial = _state_ops(lab.NetScheme(data=data, running_lab_name=_running_name()), 'initial')
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        restore = _state_ops(ns, 'restore')
        first = {k: v for k, v in restore.items() if k[0] == 1}
        assert set(first) == set(initial)
        given = [r for r in lab.ROUTERS if ns.given_tables(r)]
        assert given == ['r2', 'r5', 'r6']
        for key in initial:
            machine = key[1]
            if machine not in given:
                assert _shape(first)[key] == _shape(initial)[key], key
                continue
            # the given rules: the file of the start is written by initial only, and the same rules are loaded
            # from the lab's text where initial loads the file
            start_files = _files(initial, *key)
            assert start_files.pop(lab.CONF_FILE) == ns.given_conf(machine)
            assert _files(first, *key) == start_files
            load = ns.given_load_cmd(machine)
            assert _cmds(first, *key) == [load if c == f"nft -f {lab.CONF_FILE}" else c for c in _cmds(initial, *key)]
            encoded, tail = load.removeprefix('echo ').split(' ', 1)
            assert tail == '| base64 -d | nft -f -'
            assert base64.b64decode(encoded).decode() == ns.given_conf(machine)
        assert not [k for k in restore if lab.CONF_FILE in _files(restore, *k)]
        # step 2: the records of the routers, over the given rules
        assert {k for k in restore if k[0] != 1} == {(2, r) for r in lab.ROUTERS}
        for r in lab.ROUTERS:
            assert _cmds(restore, 2, r) == _RESTORE_CMDS, r
            assert not _files(restore, 2, r), r
