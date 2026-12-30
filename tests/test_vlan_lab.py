"""Offline tests of the VLAN lab (lab/sre/vlan.py): data generation for both flavors,
topology, the ops of the states, the two-pass grading contract with synthetic outputs (nothing
done: 0, everything done: 120, tampering not rewarded), the question whose hints count on each grade
element, instructor texts, English identifiers.

No Docker: the outputs of the containers are rendered from the generated data in the format of
the real tools (ip -j, nft, iptables, the echo page, the switch console).
"""
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import hint_penalties, params
from SRE.instructor_text import hint_levels

sys.path.insert(0, str(Path(__file__).parent.parent / 'lib'))
sys.path.insert(0, str(Path(__file__).parent.parent / 'src' / 'tools'))
sys.path.insert(0, str(Path(__file__).parent / 'lab'))

import strip_instructor  # noqa: E402
from hint_helpers import has_solution  # noqa: E402

_LAB_PATH = Path(__file__).parent.parent / 'lab' / 'sre' / 'vlan.py'
_MOCK = Path(__file__).parent / 'mock_data' / 'vlan'


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('vlan_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate(lab.Flavor.random)      # not the addresses every project has: one written in the lab fails
    if d.ttl_m5 == lab.TTL_M5:
        d.ttl_m5 += 1               # never the value of the handout: a lab that uses it in place of the drawn one fails
    d.compute_post_generate()
    return d


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


def _text(t, lang='fr'):
    return t.resolve(lang) if hasattr(t, 'resolve') else str(t)


def _state_ops(ns, name):
    """{(step, machine): [ops]} registered by the state method *name* (host ops under machine None)."""
    ns._ops, ns._host_ops = {}, {}
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault((step, machine), []).extend(op_list)
    for step, op_list in ns._host_ops.items():
        ops.setdefault((step, None), []).extend(op_list)
    return ops


def _cmds(ops, step, machine):
    return [str(op) for op in ops.get((step, machine), []) if isinstance(op, str)]


def _files(ops, step, machine):
    return {op.filename: (op.content.decode() if isinstance(op.content, bytes) else op.content)
            for op in ops.get((step, machine), []) if not isinstance(op, str) and hasattr(op, 'filename')}


def _ip(obj):
    return str(obj.ip)


# ---------------------------------------------------------------------------
# synthetic outputs
# ---------------------------------------------------------------------------


def _link(name, kind=None, parent=None, vid=None, master=None, up=True, mac="02:00:00:00:00:01", filtering=0):
    link = {"ifindex": 1, "ifname": name, "flags": ["BROADCAST", "MULTICAST"] + (["UP", "LOWER_UP"] if up else []),
            "mtu": 1500, "link_type": "ether", "address": mac}
    if parent:
        link["link"] = parent
    if master:
        link["master"] = master
    if kind == 'vlan':
        link["linkinfo"] = {"info_kind": "vlan", "info_data": {"protocol": "802.1Q", "id": vid, "flags": ["REORDER_HDR"]}}
    elif kind == 'bridge':
        link["linkinfo"] = {"info_kind": "bridge", "info_data": {"vlan_filtering": filtering}}
    elif kind:
        link["linkinfo"] = {"info_kind": kind}
    return link


def _addr(name, *addresses):
    return {"ifindex": 1, "ifname": name, "flags": ["UP"],
            "addr_info": [{"family": "inet", "local": str(a).split('/')[0], "prefixlen": int(str(a).split('/')[1]),
                           "scope": "global", "label": name} for a in addresses]}


def _links_done(lab, machine):
    odd, even = lab.VLAN_ODD, lab.VLAN_EVEN
    if machine in ('b1', 'b2'):
        return [_link('lo', 'loopback'), _link('eth0', 'veth'),
                _link(f'eth0.{odd}', 'vlan', 'eth0', odd, master='brodd'),
                _link(f'eth0.{even}', 'vlan', 'eth0', even, master='breven'),
                _link('eth1', 'veth', master='brodd'), _link('eth2', 'veth', master='breven'),
                _link('brodd', 'bridge', mac="02:00:00:00:00:b1"), _link('breven', 'bridge')]
    if machine == 'b3':
        return ([_link('lo', 'loopback')] + [_link(f'eth{i}', 'veth', master='br0') for i in range(3)]
                + [_link('br0', 'bridge', filtering=1), _link(f'br0.{odd}', 'vlan', 'br0', odd)])
    if machine in ('router', 'router2'):
        return [_link('lo', 'loopback'), _link('eth0', 'veth'), _link('eth1', 'veth'),
                _link(f'eth1.{odd}', 'vlan', 'eth1', odd), _link(f'eth1.{even}', 'vlan', 'eth1', even)]
    return [_link('lo', 'loopback'), _link('eth0', 'veth')]


def _links_nothing(machine):
    n = {'b1': 3, 'b2': 3, 'b3': 3, 'router': 2, 'router2': 2}.get(machine, 1)
    return [_link('lo', 'loopback')] + [_link(f'eth{i}', 'veth') for i in range(n)]


def _bridge_vlans(**ports):
    """``bridge -j vlan show``: each port with its VLANs, ``111`` tagged, ``'111u'`` PVID and untagged."""
    def vlan(v):
        return {"vlan": int(v[:-1]), "flags": ["PVID", "Egress Untagged"]} if isinstance(v, str) else {"vlan": v}
    return json.dumps([{"ifname": name, "vlans": [vlan(v) for v in vlans]} for name, vlans in ports.items()])


def _b3_vlans_done(**changed):
    return _bridge_vlans(**{'eth0': ['1u', 111, 222], 'eth1': ['111u'], 'eth2': ['222u'], 'br0': ['1u', 111], **changed})


def _addrs_done(lab, d, machine):
    odd, even = lab.VLAN_ODD, lab.VLAN_EVEN
    if machine == 'b3':
        return [_addr('eth0'), _addr('br0', d.ips.b3_trunk), _addr(f'br0.{odd}', d.ips.b3_odd)]
    if machine in ('b1', 'b2'):
        return [_addr('eth0', getattr(d.ips, f'{machine}_trunk')), _addr('brodd', getattr(d.ips, f'{machine}_odd'))]
    if machine in ('router', 'router2'):
        return [_addr('eth0', getattr(d.ips, f'{machine}_ext')), _addr('eth1', getattr(d.ips, f'{machine}_trunk')),
                _addr(f'eth1.{odd}', getattr(d.ips, f'{machine}_odd')), _addr(f'eth1.{even}', getattr(d.ips, f'{machine}_even'))]
    return [_addr('eth0', getattr(d.ips, machine))]


def _addrs_nothing(d, machine):
    if machine in ('b1', 'b2'):
        return [_addr('eth0', getattr(d.ips, f'{machine}_trunk'))]
    if machine in ('router', 'router2'):
        return [_addr('eth0', getattr(d.ips, f'{machine}_ext')), _addr('eth1', getattr(d.ips, f'{machine}_trunk'))]
    if machine in ('m9', 'b3'):
        return [_addr('eth0')]
    return [_addr('eth0', getattr(d.ips, machine))]


def _switch_output(lab, command, m9_vlan):
    """port/allprint and vlan/allprint of the trunk switch: five trunk ports and the port of m9."""
    odd, even = lab.VLAN_ODD, lab.VLAN_EVEN
    machines = [('b1', 1), ('b2', 2), ('b3', 3), ('router', 4), ('router2', 5), ('m9', 6)]
    if command == 'port/allprint':
        out = []
        for name, port in machines:
            vlan = m9_vlan if name == 'm9' else 0
            iface = 'eth1' if name.startswith('router') else 'eth0'
            out += [f"Port {port:04d} untagged_vlan={vlan:04d} ACTIVE - NOT Unnamed Allocatable",
                    " Current User: root Access Control: (User: NONE - Group: NONE)",
                    f"  -- endpoint ID 00{port:02d} module unix prog   : kathara {name}:{iface} user=0 pid=1000"]
        return "\n".join(out) + "\n"
    if command == 'vlan/allprint':
        out = ["VLAN 0000"] + [f" -- Port {p:04d} tagged=0 active=1 status=Forwarding" for _, p in machines if m9_vlan or p != 6]
        for vid in (odd, even):
            out.append(f"VLAN {vid:04d}")
            out += [f" -- Port {p:04d} tagged=1 active=1 status=Forwarding" for _, p in machines[:5]]
            if vid == m9_vlan:
                out.append(" -- Port 0006 tagged=0 active=1 status=Forwarding")
        return "\n".join(out) + "\n"
    return ""


def _echo(server, server_ip, port, client_ip, ttl):
    return f"SERVER={server}\nSERVER_IP={server_ip}\nSERVER_PORT={port}\nCLIENT_IP={client_ip}\nCLIENT_PORT=40000\nTTL={ttl}\n"


def _nft_done(lab, d):
    return f"""table ip nat {{
	chain POSTROUTING {{
		type nat hook postrouting priority srcnat; policy accept;
	}}
}}
table bridge {lab.BROUTER_TABLE} {{
	chain {lab.BROUTER_CHAIN} {{
		type filter hook prerouting priority dstnat; policy accept;
		iifname "eth1" ip saddr {_ip(d.ips.m3)} meta pkttype set host ether daddr set 02:00:00:00:00:b1
		iifname "eth1" ip daddr {_ip(d.ips.ext2)} tcp dport {lab.HTTP_PORTS[1]} meta pkttype set host ether daddr set 02:00:00:00:00:b1
	}}
}}
table ip mangle {{
	chain PREROUTING {{
		type filter hook prerouting priority mangle; policy accept;
		ip saddr {_ip(d.ips.m3)} counter packets 13 bytes 842 # xt target TTL
	}}
}}
"""


def _synthetic(lab, ns, machine, command):
    """(output, code) of *command* on *machine* in a project where everything is done."""
    d = ns.data
    if command == 'ip -j -d link show':
        return json.dumps(_links_done(lab, machine)), 0
    if command.startswith('ip -j -4 addr show'):
        return json.dumps(_addrs_done(lab, d, machine)), 0
    if command == 'bridge -j vlan show':
        return _b3_vlans_done() + "\n", 0
    if command == 'ip route':
        if machine == 'b2':
            return f"default via {_ip(d.ips.router2_trunk)} dev eth0\n{d.nets.trunk} dev eth0 proto kernel scope link src {_ip(d.ips.b2_trunk)}\n", 0
        if machine == 'm9':
            return f"default via {_ip(d.ips.router_odd)} dev eth0\n{d.nets.odd} dev eth0 proto kernel scope link src {_ip(d.ips.m9)}\n", 0
        return "", 0
    if command == 'cat /proc/sys/net/ipv4/ip_forward':
        return "1\n", 0
    if command == 'cat /proc/sys/net/ipv4/ip_default_ttl':
        return (f"{d.ttl_m5}\n" if machine == 'm5' else "64\n"), 0
    if machine == 'trunk':
        return _switch_output(lab, command, lab.VLAN_ODD), 0
    if command.startswith('ping '):
        ip = command.split()[-1]
        return f"PING {ip} ({ip}) 56(84) bytes of data.\n64 bytes from {ip}: icmp_seq=1 ttl=64 time=0.1 ms\n", 0
    if command.startswith('curl '):
        m = re.search(r'http://([^:/]+):(\d+)/', command)
        host, port = m.group(1), int(m.group(2))
        server = 'ext1' if host == _ip(d.ips.ext1) else 'ext2'
        via_router2 = machine in ('b2', 'm3') or (machine == 'm5' and server == 'ext2' and port == lab.HTTP_PORTS[1])
        client = d.ips.router2_ext if via_router2 else d.ips.router_ext
        ttl = d.ttl_m5 - 1 if machine == 'm5' else lab.DEFAULT_TTL - 1   # m3: routed by b2 (-1) + TTL +1
        return _echo(server, host, port, _ip(client), ttl), 0
    if command == 'nft list ruleset':
        return (_nft_done(lab, d) if machine == 'b2' else ""), 0
    if command.startswith('iptables -t mangle -S'):
        return ("-P PREROUTING ACCEPT\n-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n"
                f"-A PREROUTING -s {_ip(d.ips.m3)}/32 -j TTL --ttl-inc 1\n"), 0
    return "", 0


def _nothing(lab, ns, machine, command):
    """(output, code) right after the initial state."""
    d = ns.data
    if command == 'ip -j -d link show':
        return json.dumps(_links_nothing(machine)), 0
    if command.startswith('ip -j -4 addr show'):
        return json.dumps(_addrs_nothing(d, machine)), 0
    if command == 'bridge -j vlan show':
        return "[]\n", 0
    if command == 'ip route':
        if machine == 'b2':
            return f"default via {_ip(d.ips.router_trunk)} dev eth0\n", 0
        return "", 0
    if command == 'cat /proc/sys/net/ipv4/ip_forward':
        return "0\n", 0
    if command == 'cat /proc/sys/net/ipv4/ip_default_ttl':
        return "64\n", 0
    if machine == 'trunk':
        return _switch_output(lab, command, 0), 0
    if command.startswith('ping '):
        return "2 packets transmitted, 0 received, 100% packet loss, time 1012ms\n", 1
    if command.startswith('curl '):
        return "", 7
    if command.startswith('iptables -t mangle -S'):
        return "-P PREROUTING ACCEPT\n-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n", 0
    return "", 0


def _simulate(lab, data, tmp_pub_dir, outputs, instructor_mode=False, cheat=True, hints=(), penalties=None):
    """Multi-pass grade() like run_tests(): returns (grade, net_scheme).  *hints*: the hints taken, as load_hints()
    reads them from the log of the project; *penalties*: what they cost, as a titles.json may say it
    (`hint_penalties`, with `hint_penalties_by_order`)."""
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
        grade._hint_penalties_by_order = True
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            if cheat:
                grade._answers = dict(grade.get_cheat_answers('final') or {})
        else:
            assert current == keys, "the registered tests changed between two passes"
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = outputs(lab, ns, m, key[0])
        step += 1
    return grade, ns


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


# ---------------------------------------------------------------------------
# data and topology
# ---------------------------------------------------------------------------


def test_data_generation_and_round_trip(lab, data):
    d = data
    nets = [d.nets.odd, d.nets.even, d.nets.trunk, d.nets.ext]
    assert len(set(nets)) == 4 and all(n.prefixlen == 24 and n.is_private for n in nets)
    for m in ('m1', 'm3', 'm5', 'm7', 'm9'):
        assert getattr(d.ips, m) in d.nets.odd and int(str(getattr(d.ips, m).ip).split('.')[-1]) == lab.HOST_PARTS[m]
    for m in ('m2', 'm4', 'm6', 'm8'):
        assert getattr(d.ips, m) in d.nets.even
    assert d.ips.b3_trunk in d.nets.trunk and d.ips.b3_odd in d.nets.odd
    assert d.ips.b1_odd in d.nets.odd and d.ips.b2_odd in d.nets.odd and d.ips.b1_trunk in d.nets.trunk
    assert str(d.ips.router_odd.ip).endswith('.254') and str(d.ips.router2_even.ip).endswith('.200')
    assert d.ips.ext1 in d.nets.ext and d.ips.router2_ext in d.nets.ext and d.ips.router_trunk in d.nets.trunk
    js = d.to_json()
    assert lab.Data.from_json(js).to_json() == js and lab.Data.unpack(d.pack()).to_json() == js


def test_the_ttl_of_m5_is_drawn(lab, data):
    """One value per project whatever its networks, away from the default TTL and from every number of the course; 90
    in a project started before the value was drawn."""
    for flavor in (None, lab.Flavor.fixed, lab.Flavor.random):
        drawn = {lab.Data.generate(flavor=flavor).ttl_m5 for _ in range(200)}
        assert len(drawn) > 10 and drawn <= set(lab.TTL_M5_RANGE), flavor
    course = _text(lab.NetScheme(data=data, running_lab_name=_running_name()).informations)
    numbers = {int(n) for n in re.findall(r'\b\d+\b', course)}
    assert not numbers & {n - k for n in lab.TTL_M5_RANGE for k in (0, 1)}
    old = data.to_dict()
    del old['ttl_m5']
    assert lab.Data.from_dict(old).ttl_m5 == 90


def test_every_project_has_the_handout_networks(lab):
    """No form at the start, and the default flavor is the one of the handout; the random one can still be asked."""
    for flavor in (None, lab.Flavor(), lab.Flavor.fixed, lab.Flavor.from_form_dict({'ip_choice': 'fixed'})):
        d = lab.Data.generate(flavor=flavor)
        assert (str(d.nets.odd), str(d.nets.even), str(d.nets.trunk), str(d.nets.ext)) == (
            '192.168.11.0/24', '192.168.22.0/24', '10.10.10.0/24', '172.17.1.0/24')
        assert str(d.ips.m9) == '192.168.11.9/24' and str(d.ips.m7) == '192.168.11.7/24'
        assert str(d.ips.m8) == '192.168.22.8/24' and str(d.ips.b3_trunk) == '10.10.10.103/24' and str(d.ips.b2_odd) == '192.168.11.102/24'
        assert str(d.ips.router_even) == '192.168.22.254/24' and str(d.ips.ext1) == '172.17.1.51/24'
    assert not lab.flavor_form_at_startup and 'ip_choice' in _text(lab.Flavor.flavor_form)
    for flavor in (lab.Flavor.random, lab.Flavor.from_form_dict({'ip_choice': 'random'})):
        assert len({str(lab.Data.generate(flavor=flavor).nets.odd) for _ in range(20)}) > 1


def test_topology_and_machines(lab, data):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    assert ns.get_machine_names() == ['router', 'router2', 'b1', 'b2', 'b3', 'm1', 'm2', 'm3', 'm4', 'm5', 'm6',
                                      'm7', 'm8', 'm9', 'ext1', 'ext2']
    assert set(ns.get_visible_machine_names()) == set(ns.get_machine_names())   # no hidden machine
    ifaces = ns.host_interfaces_from_topology()
    assert ifaces['b1'] == ['trunk', 'link1', 'link2'] and ifaces['b2'] == ['trunk', 'odd', 'even']
    assert ifaces['router'] == ['ext', 'trunk'] and ifaces['router2'] == ['ext', 'trunk'] and ifaces['m9'] == ['trunk']
    assert ifaces['b3'] == ['trunk', 'link3', 'link4'] and ifaces['m7'] == ['link3'] and ifaces['m8'] == ['link4']
    trunk = ns.get_network('trunk')
    assert trunk.mode == params.network_mode_managed and trunk.allow_connection
    assert set(trunk.vlans) == {'b1', 'b2', 'b3', 'router', 'router2'} and all(v == [111, 222] for v in trunk.vlans.values())
    assert ns.get_network('odd').mode == 'switch' and ns.get_network('ext').mode == 'switch'
    assert all(ns.get_network(f'link{i}').mode == params.network_mode_cable for i in range(1, 5))
    assert lab.allow_user_states and lab.export_kathara_project
    assert not getattr(lab, 'allow_save_restore', False)


def _instructor_literals():
    """The French literals of the tr() calls inside instructor(...)."""
    import ast
    literals = []
    for node in ast.walk(ast.parse(_LAB_PATH.read_text())):
        if isinstance(node, ast.Call) and getattr(node.func, 'id', '') == 'instructor':
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and getattr(sub.func, 'id', '') == 'tr' and sub.args \
                        and isinstance(sub.args[0], ast.Constant):
                    literals.append(sub.args[0].value)
    return literals


def test_translations(lab, data, tmp_pub_dir):
    """The texts are French with every one translated in _TRANSLATIONS['en'] (the markup kept: checked for
    every lab of the directory by test_draft_misc_translations.py); the import-time texts carry their
    English inline."""
    import ast
    import check_sre_translations as cst
    assert set(lab._TRANSLATIONS) == {'en'} and lab.default_language == 'fr'
    english = lab._TRANSLATIONS['en']
    assert set(english) == cst.get_tr_strings(ast.parse(_LAB_PATH.read_text())) and all(english.values())
    literals = _instructor_literals()
    assert len(literals) == 12 and set(literals) <= set(english)
    assert sum(v.lstrip().startswith(('**Solution.**', '**For the instructor.**')) for v in english.values()) == 12
    assert lab.title.resolve('en') == "VLANs: 802.1Q, router on a stick, bridges and brouter"
    form_en = _text(lab.Flavor.flavor_form, 'en')
    assert '>>>random|' in form_en and '>>>fixed}@@' in form_en and '@@{name::Start the project}@@' in form_en
    assert _text(lab.Flavor.flavor_form).count('@@{name::Démarrer le projet}@@') == 1
    grade, ns = _simulate(lab, data, tmp_pub_dir, _synthetic, instructor_mode=True)
    for q in grade.get_questions_ordered():
        fr, en = _text(q.description, 'fr'), _text(q.description, 'en')
        assert has_solution(fr) and has_solution(en) and fr != en, _text(q.title)
        assert "{'" not in en and not re.search(r"(?<![{%$])\{[a-z_][a-z_0-9]*\}(?!\})", en), en[:80]
    for e in grade.get_grade_list():
        assert _text(e.description, 'en') != _text(e.description, 'fr'), _text(e.description)


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


def test_initial_ops(lab, data):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    ops = _state_ops(ns, 'initial')
    d = data
    for m in ns.get_machine_names():
        cmds = _cmds(ops, 1, m)
        assert any('ip_forward=0' in c for c in cmds) and not any('ip_forward=1' in c for c in cmds), m
        assert lab.ECHO_PATH if hasattr(lab, 'ECHO_PATH') else True
        files = _files(ops, 1, m)
        assert '/usr/local/sbin/sre_server_echo.py' in files and 'def parse_syn' in files['/usr/local/sbin/sre_server_echo.py']
        assert any('sre_server_echo.py' in c and ' 80 8080' in c for c in cmds), m
        assert files['/etc/resolv.conf'] == ""
        hosts = files['/etc/hosts']
        assert f"{_ip(d.ips.ext1)}\t\text1" in hosts and f"{_ip(d.ips.router2_trunk)}\t\trouter2_trunk" in hosts
    assert f"ip address add {d.ips.m3} dev eth0" in _cmds(ops, 1, 'm3')
    assert f"ip route add default via {_ip(d.ips.router_odd)}" in _cmds(ops, 1, 'm3')
    assert f"ip route add default via {_ip(d.ips.router_even)}" in _cmds(ops, 1, 'm4')
    assert f"ip address add {d.ips.b2_trunk} dev eth0" in _cmds(ops, 1, 'b2')
    for m in ('m9', 'b3'):                                                  # left to the students
        assert not any('ip address add' in c or 'bridge' in c for c in _cmds(ops, 1, m))
    assert f"ip address add {d.ips.m7} dev eth0" in _cmds(ops, 1, 'm7')
    assert f"ip route add default via {_ip(d.ips.router_even)}" in _cmds(ops, 1, 'm8')
    assert "ip link set eth0 up; ip link set eth1 up; ip link set eth2 up" in _cmds(ops, 1, 'b3')
    assert f"{_ip(d.ips.b3_trunk)}\t\tb3_trunk" in _files(ops, 1, 'm1')['/etc/hosts']
    assert f"ip address add {d.ips.router2_ext} dev eth0" in _cmds(ops, 1, 'router2')
    assert f"ip address add {d.ips.router_trunk} dev eth1" in _cmds(ops, 1, 'router')
    assert not any('eth1.111' in c or 'brodd' in c or 'nft' in c for m in ns.get_machine_names() for c in _cmds(ops, 1, m))


def test_final_ops(lab, data):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    ops = _state_ops(ns, 'final')
    d = data
    for m in ('b1', 'b2'):
        cmds = _cmds(ops, 1, m)
        assert "ip link add link eth0 name eth0.111 type vlan id 111" in cmds
        assert "ip link set eth2 master breven" in cmds and "ip link set eth0.222 master breven" in cmds
        assert "ip link set eth1 master brodd" in cmds and "ip link set eth0.111 master brodd" in cmds
        odd = getattr(d.ips, f'{m}_odd')
        assert f"ip address del {odd} dev eth0.111" in cmds and f"ip address add {odd} dev brodd" in cmds
        assert cmds.index(f"ip address add {odd} dev eth0.111") < cmds.index(f"ip address del {odd} dev eth0.111")
    for m in ('router', 'router2'):
        cmds = _cmds(ops, 1, m)
        assert f"ip address add {getattr(d.ips, m + '_odd')} dev eth1.111" in cmds
        assert f"ip address add {getattr(d.ips, m + '_even')} dev eth1.222" in cmds
        assert "sysctl -w net.ipv4.ip_forward=1" in cmds and "iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE" in cmds
    m9 = _cmds(ops, 1, 'm9')
    assert f"ip address add {d.ips.m9} dev eth0" in m9 and f"ip route add default via {_ip(d.ips.router_odd)}" in m9
    switch = [op for op in ops.get((1, None), []) if hasattr(op, 'network')]
    assert [(op.network, op.command) for op in switch] == [('trunk', f'port/setvlan @m9 {lab.VLAN_ODD}')]
    b3 = _cmds(ops, 1, 'b3')
    assert b3[0].startswith("ip link del br0 2>/dev/null;") and b3[0].endswith("; true")     # applicable again
    assert b3[1:] == [
        "ip link add br0 type bridge vlan_filtering 1",
        "ip link set eth0 master br0", "ip link set eth1 master br0", "ip link set eth2 master br0", "ip link set br0 up",
        "bridge vlan add dev eth0 vid 111", "bridge vlan add dev eth0 vid 222",
        "bridge vlan add dev eth1 vid 111 pvid untagged", "bridge vlan del dev eth1 vid 1",
        "bridge vlan add dev eth2 vid 222 pvid untagged", "bridge vlan del dev eth2 vid 1",
        f"ip address add {d.ips.b3_trunk} dev br0", "bridge vlan add dev br0 vid 111 self",
        "ip link add link br0 name br0.111 type vlan id 111", f"ip address add {d.ips.b3_odd} dev br0.111",
        "ip link set br0.111 up"]
    # each method on its own machines
    for m in ns.get_machine_names():
        assert m == 'b3' or not any('bridge vlan' in c or 'vlan_filtering' in c for c in _cmds(ops, 1, m)), m
    b2 = _cmds(ops, 1, 'b2')
    assert f"ip route replace default via {_ip(d.ips.router2_trunk)}" in b2 and "sysctl -w net.ipv4.ip_forward=1" in b2
    assert any(c.startswith("nft 'add chain bridge brouter prerouting { type filter hook prerouting") for c in b2)
    assert (f'nft add rule bridge brouter prerouting iifname "eth1" ip saddr {_ip(d.ips.m3)} meta pkttype set host '
            'ether daddr set $(cat /sys/class/net/brodd/address)') in b2
    assert any(f'ip daddr {_ip(d.ips.ext2)} tcp dport 8080 meta pkttype set host' in c for c in b2)
    assert f"iptables -t mangle -A PREROUTING -s {_ip(d.ips.m3)} -j TTL --ttl-inc 1" in b2
    assert b2.index("nft add table bridge brouter") > b2.index("nft delete table bridge brouter 2>/dev/null; iptables -t mangle -F PREROUTING; true")
    assert _cmds(ops, 1, 'm5') == [f"sysctl -w net.ipv4.ip_default_ttl={d.ttl_m5}"]
    assert not any('brodd' in c or 'nft' in c for c in _cmds(ops, 1, 'b1') if 'nft' in c)
    for name in ('initial', 'final'):
        assert not getattr(lab.NetScheme, name)._sre_state_user_allowed


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


def test_grading_nothing_done(lab, data, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, _nothing, cheat=False)
    grades = _grades(grade)
    assert sum(g for g, _ in grades.values()) == 0, {k: v for k, v in grades.items() if v[0]}
    assert sum(mx for _, mx in grades.values()) == 120 and len(grades) == 35
    assert [str(p.title) for p in grade._grade_parts] == [f'part{i}' for i in range(1, 8)]


def test_grading_untouched_trunk_answers(lab, data, tmp_pub_dir):
    """A real untouched project: initial addresses the trunk, so b1 already reaches b2 and router there
    (live on x07, 2026-12-06: trunk_reachable 1 / 1).  The point waits for the VLAN sub-interfaces."""
    trunk = {_ip(data.ips.b2_trunk), _ip(data.ips.router_trunk)}

    def untouched(lab_, ns, machine, command):
        if machine == 'b1' and command.startswith('ping ') and command.split()[-1] in trunk:
            return _synthetic(lab_, ns, machine, command)
        return _nothing(lab_, ns, machine, command)

    grade, _ = _simulate(lab, data, tmp_pub_dir, untouched, cheat=False)
    grades = _grades(grade)
    assert sum(g for g, _ in grades.values()) == 0, {k: v for k, v in grades.items() if v[0]}


def test_grading_trunk_point_needs_the_vlan_interfaces(lab, data, tmp_pub_dir):
    """Everything done but eth0.<even> missing on b1: trunk_reachable is lost with vlan_interfaces."""
    def no_even(lab_, ns, machine, command):
        out, code = _synthetic(lab_, ns, machine, command)
        if machine == 'b1' and command == 'ip -j -d link show':
            out = json.dumps([link for link in json.loads(out) if link['ifname'] != f'eth0.{lab_.VLAN_EVEN}'])
        return out, code

    grade, _ = _simulate(lab, data, tmp_pub_dir, no_even)
    grades = _grades(grade)
    assert grades['trunk_reachable'] == (0, 1) and grades['vlan_interfaces'] == (3, 4)


def test_grading_everything_done(lab, data, tmp_pub_dir):
    grade, ns = _simulate(lab, data, tmp_pub_dir, _synthetic)
    grades = _grades(grade)
    short = {k: v for k, v in grades.items() if v[0] != v[1]}
    assert not short, short
    assert sum(g for g, _ in grades.values()) == 120
    tests = grade.get_tests()
    assert all(s == 1 for _, s in tests)     # one step: every test is independent
    assert ('trunk', 1) in tests and {c for c, _ in tests[('trunk', 1)]} == {'port/allprint', 'vlan/allprint'}
    curls = [c for m in ('m3', 'm5', 'm4', 'b2', 'm9', 'm2', 'm1') for c, _ in tests.get((m, 1), []) if c.startswith('curl')]
    assert len(curls) == 10 and all(' -m 5 ' in c for c in curls)


B3_ELEMENTS = ('b3_bridge', 'b3_trunk_port', 'b3_access_ports', 'b3_connectivity', 'b3_addresses', 'b3_reachable')


def _b3_grades(lab, data, tmp_pub_dir, links=None, vlans=None, addrs=None):
    """The points of part 5 with these outputs of b3 (the others: everything done), and those of the rest."""
    def outputs(lab_, ns, machine, command):
        if machine == 'b3':
            if links is not None and command == 'ip -j -d link show':
                return json.dumps(links), 0
            if vlans is not None and command == 'bridge -j vlan show':
                return vlans, 0
            if addrs is not None and command.startswith('ip -j -4 addr show'):
                return json.dumps(addrs), 0
        return _synthetic(lab_, ns, machine, command)

    grades = _grades(_simulate(lab, data, tmp_pub_dir, outputs)[0])
    return tuple(grades[t][0] for t in B3_ELEMENTS), sum(g for t, (g, _) in grades.items() if t not in B3_ELEMENTS)


def test_grading_b3_done_the_way_of_b1(lab, data, tmp_pub_dir):
    """Sub-interfaces and one bridge per VLAN on b3: the same pings answer, and part 5 gives nothing."""
    links = [_link('lo', 'loopback'), _link('eth0', 'veth'), _link('eth0.111', 'vlan', 'eth0', 111, master='brodd'),
             _link('eth0.222', 'vlan', 'eth0', 222, master='breven'), _link('eth1', 'veth', master='brodd'),
             _link('eth2', 'veth', master='breven'), _link('brodd', 'bridge'), _link('breven', 'bridge')]
    default = {name: ['1u'] for name in ('eth1', 'eth2', 'eth0.111', 'eth0.222', 'brodd', 'breven')}
    addrs = [_addr('eth0', data.ips.b3_trunk), _addr('brodd', data.ips.b3_odd)]
    assert _b3_grades(lab, data, tmp_pub_dir, links, _bridge_vlans(**default), addrs) == ((0,) * 6, 100)


@pytest.mark.parametrize('change, expected', [
    ({'eth1': ['1u']}, (3, 4, 2, 4, 3, 2)),                         # eth1 left in VLAN 1
    ({'eth0': ['1u', 111]}, (3, 2, 4, 4, 3, 2)),                    # VLAN 222 missing on the trunk
    ({'eth0': ['1u', '111u', 222]}, (3, 2, 4, 4, 3, 2)),            # VLAN 111 untagged on the trunk
    ({'eth2': ['222u', 111]}, (3, 4, 2, 4, 3, 2)),                  # an access port in a second VLAN
    ({'br0': ['1u']}, (3, 4, 4, 4, 2, 2)),                          # `self` forgotten
])
def test_grading_the_vlans_of_the_ports_of_b3(lab, data, tmp_pub_dir, change, expected):
    """The pings are left answering: what is looked at is the element that reads `bridge vlan show`."""
    assert _b3_grades(lab, data, tmp_pub_dir, vlans=_b3_vlans_done(**change)) == (expected, 100)


def test_grading_vlan_1_left_on_an_access_port(lab, data, tmp_pub_dir):
    vlans = json.loads(_b3_vlans_done())
    vlans[1]['vlans'].insert(0, {"vlan": 1, "flags": ["Egress Untagged"]})      # `bridge vlan del dev eth1 vid 1` forgotten
    assert _b3_grades(lab, data, tmp_pub_dir, vlans=json.dumps(vlans)) == ((3, 4, 2, 4, 3, 2), 100)


@pytest.mark.parametrize('case', ['filtering off', 'bridge down', 'eth0.111 left', 'eth2 not a port', 'eth0.111 down'])
def test_grading_the_bridge_of_b3(lab, data, tmp_pub_dir, case):
    """Without the bridge asked for, what the machines reach is not counted either."""
    links = _links_done(lab, 'b3')
    if case == 'filtering off':
        links = [_link('br0', 'bridge', filtering=0) if link['ifname'] == 'br0' else link for link in links]
    elif case == 'bridge down':
        links = [_link('br0', 'bridge', filtering=1, up=False) if link['ifname'] == 'br0' else link for link in links]
    elif case == 'eth2 not a port':
        links = [_link('eth2', 'veth') if link['ifname'] == 'eth2' else link for link in links]
    else:
        links.append(_link('eth0.111', 'vlan', 'eth0', 111, up=case.endswith('left')))
    assert _b3_grades(lab, data, tmp_pub_dir, links=links) == ((0, 4, 4, 0, 3, 0), 100)


def test_grading_the_addresses_of_b3(lab, data, tmp_pub_dir):
    d = data
    on_eth0 = [_addr('eth0', d.ips.b3_trunk), _addr('br0'), _addr('br0.111', d.ips.b3_odd)]
    assert _b3_grades(lab, data, tmp_pub_dir, addrs=on_eth0)[0] == (3, 4, 4, 4, 2, 2)
    both_on_br0 = [_addr('eth0'), _addr('br0', d.ips.b3_trunk, d.ips.b3_odd)]
    assert _b3_grades(lab, data, tmp_pub_dir, addrs=both_on_br0)[0] == (3, 4, 4, 4, 2, 2)


def test_grading_b1_with_a_vlan_aware_bridge(lab, data, tmp_pub_dir):
    """`vlan_filtering` is for b3 alone: the bridges of b1 with it lose their points, those of b2 keep theirs."""
    def outputs(lab_, ns, machine, command):
        out, code = _synthetic(lab_, ns, machine, command)
        if machine == 'b1' and command == 'ip -j -d link show':
            out = out.replace('"vlan_filtering": 0', '"vlan_filtering": 1')
        return out, code

    grades = _grades(_simulate(lab, data, tmp_pub_dir, outputs)[0])
    assert grades['breven_ports'] == (2, 4) and grades['brodd_ports'] == (2, 4)
    assert sum(g for g, _ in grades.values()) == 116


def test_the_texts_keep_each_method_on_its_machines(lab, data, tmp_pub_dir):
    """The session question and those of b1 / b2 exclude `bridge vlan`, in both languages; those of b3 ask for it."""
    questions = list(_simulate(lab, data, tmp_pub_dir, _synthetic)[0].get_questions_ordered())
    for lang, without in (('fr', ('sans `bridge vlan`', 'pas de `bridge vlan`', 'ni `bridge vlan`')),
                          ('en', ('without `bridge vlan`', 'no `bridge vlan`'))):
        for number in (0, 2, 3, 4):               # the session question, the sub-interfaces, breven, brodd
            assert any(w in _text(questions[number].description, lang) for w in without), (lang, number)
    # the number a text gives a question is the one shown in its title
    titles = [_text(q.title) for q in questions]
    assert titles[8].endswith("b3 : un seul pont pour les deux VLAN") and titles[8].startswith('8'), titles
    assert titles[9].endswith("Les adresses de b3 sur son pont") and titles[9].startswith('9'), titles
    assert titles[10].endswith("Brouter sur b2") and titles[10].startswith('10'), titles
    assert 'ni sous-interface sur `eth0`, ni pont par VLAN' in _text(questions[8].description)


def test_grading_router2_joined_through_the_brouter(lab, data, tmp_pub_dir):
    """Once b2 routes the packets of m3 (question 8), it sends m3 an ICMP redirect for router2, which is on the same
    network: `ping -w` stops at it, before the reply (the two captures, live 2026-12-22, after 20 s of silence)."""
    router2 = _ip(data.ips.router2_odd)

    def redirected(lab_, ns, machine, command):
        if machine == 'm3' and command.startswith('ping ') and command.split()[-1] == router2:
            stopped = ' -w ' in command
            return (_MOCK / f"ping_m3_router2_redirect{'_w' if stopped else ''}.txt").read_text(), int(stopped)
        return _synthetic(lab_, ns, machine, command)

    grade, _ = _simulate(lab, data, tmp_pub_dir, redirected)
    assert _grades(grade)['router2_vlan_interfaces'] == (4, 4)


def test_every_answer_is_typed(lab, data, tmp_pub_dir):
    """No dropdown (its right answer was the first option until 2026-12-27): a typed answer counts in a
    self-evaluation too."""
    grade, _ = _simulate(lab, data, tmp_pub_dir, _synthetic)
    forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
    assert [[f['name'] for f in q.fields] for q in forms] == [
        ['len_eth0', 'len_sub', 'vid', 'tag_size'], ['ttl_m5', 'ttl_m3', 'routers_m3', 'ttl_m5_after']]
    assert not any('choices' in f for q in forms for f in q.fields)
    assert {e.scope for e in grade.get_grade_list()} == {params.BOTH_EVAL_SCOPE}


def _form_grades(lab, data, tmp_pub_dir, **answers):
    """The points of the two forms with these answers in place of the right ones."""
    grade, _ = _simulate(lab, data, tmp_pub_dir, _synthetic)
    for question_hash, stored in list(grade._answers.items()):
        stored = json.loads(stored)
        grade._answers[question_hash] = json.dumps({k: answers.get(k, v) for k, v in stored.items()})
    grade.reset_before_grade()
    grade.grade()
    grades = _grades(grade)
    return tuple(grades[t][0] for t in ('q_capture_tag_typed', 'q_capture_tag', 'q_ttl_observed_typed', 'q_ttl_observed',
                                        'q_ttl_after'))


@pytest.mark.parametrize('answers, expected', [
    ({}, (2, 3, 2, 3, 1)),
    ({'len_eth0': '102 octets', 'routers_m3': 'B2, router2'}, (2, 3, 2, 3, 1)),
    ({'routers_m3': 'b2 puis router2'}, (2, 3, 2, 3, 1)),
    ({'len_eth0': '98', 'len_sub': '102'}, (2, 0, 2, 3, 1)),       # the two captures exchanged
    ({'len_eth0': '64', 'len_sub': '64'}, (2, 0, 2, 3, 1)),        # the length of the ICMP message
    ({'len_eth0': '102', 'len_sub': '102'}, (2, 2, 2, 3, 1)),
    ({'routers_m3': 'router2 b2'}, (2, 3, 2, 0, 1)),
    ({'routers_m3': 'router2'}, (2, 3, 2, 0, 1)),
    ({'routers_m3': 'b2 router router2'}, (2, 3, 2, 0, 1)),
    ({'routers_m3': ''}, (2, 3, 2, 0, 1)),
    ({'ttl_m5_after': '63'}, (2, 3, 2, 3, 0)),
])
def test_the_typed_answers(lab, data, tmp_pub_dir, answers, expected):
    assert _form_grades(lab, data, tmp_pub_dir, **answers) == expected


def test_the_lengths_are_those_of_the_captures(lab):
    """The two captures made on b1 (live 2026-10-09): the first length of each line."""
    for name, expected in (('tcpdump_e_eth0_tagged.txt', lab.PING_FRAME + lab.TAG_SIZE), ('tcpdump_e_eth0_111.txt', lab.PING_FRAME)):
        lines = [line for line in (_MOCK / name).read_text().splitlines() if 'ICMP echo' in line]
        assert lines and {int(re.search(r'length (\d+)', line)[1]) for line in lines} == {expected}


PART6 = ('router2_nat', 'b2_default_route', 'router2_vlan_interfaces', 'b2_forwarding', 'brouter_m3', 'brouter_rules',
         'brouter_port_8080')


def _part6(lab, data, tmp_pub_dir, by_router2, rules=None, router2_done=True):
    """The points of part 6 when only the requests of *by_router2* (``(machine, server, port)``) leave by router2,
    with *rules* in the ruleset of b2."""
    d = data

    def outputs(lab_, ns, machine, command):
        if command.startswith('curl '):
            host, port = re.search(r'http://([^:/]+):(\d+)/', command).groups()
            server = 'ext1' if host == _ip(d.ips.ext1) else 'ext2'
            client = d.ips.router2_ext if (machine, server, int(port)) in by_router2 else d.ips.router_ext
            return _echo(server, host, port, _ip(client), 63), 0
        if machine == 'b2' and command == 'nft list ruleset' and rules is not None:
            return rules, 0
        if not router2_done and (machine == 'router2' or machine == 'b2' and (command == 'ip route' or 'ip_forward' in command)
                                 or command.startswith('ping ') and command.split()[-1] in (_ip(d.ips.router2_odd), _ip(d.ips.router2_even))):
            return _nothing(lab_, ns, machine, command)
        return _synthetic(lab_, ns, machine, command)

    grades = _grades(_simulate(lab, data, tmp_pub_dir, outputs)[0])
    return tuple(grades[t][0] for t in PART6)


def test_part_6_gives_nothing_before_the_brouter(lab, data, tmp_pub_dir):
    """Once question 6 is done everything leaves by router: a student who stops at question 7 had 7 of the 28
    points (live 2026-12-27), for what the brouter must leave alone."""
    assert _part6(lab, data, tmp_pub_dir, set(), rules='', router2_done=False) == (0, 0, 0, 0, 0, 0, 0)
    # (a) and (b) alone: their own points, none of the brouter's
    assert _part6(lab, data, tmp_pub_dir, {('b2', 'ext1', 80)}, rules='') == (4, 2, 4, 1, 0, 0, 0)


def test_the_two_flows_of_the_brouter(lab, data, tmp_pub_dir):
    b2, m3, web = ('b2', 'ext1', 80), ('m3', 'ext1', 80), ('m5', 'ext2', 8080)
    assert _part6(lab, data, tmp_pub_dir, {b2, m3, web}) == (4, 2, 4, 1, 6, 2, 9)
    assert _part6(lab, data, tmp_pub_dir, {b2, m3})[4:] == (6, 2, 0)
    assert _part6(lab, data, tmp_pub_dir, {b2, web})[4:] == (0, 2, 9)
    # too much is diverted: the flows that had to stay lose their points
    assert _part6(lab, data, tmp_pub_dir, {b2, m3, web, ('m5', 'ext1', 80)})[4:] == (4, 2, 9)
    assert _part6(lab, data, tmp_pub_dir, {b2, m3, web, ('m5', 'ext2', 80)})[4:] == (6, 2, 7)
    assert _part6(lab, data, tmp_pub_dir, {b2, m3, web, ('m5', 'ext1', 8080)})[4:] == (6, 2, 7)
    assert _part6(lab, data, tmp_pub_dir, {b2, m3, web, ('m4', 'ext2', 8080)})[4:] == (6, 2, 8)


def test_a_brouter_rule_may_name_m3_by_its_mac_address(lab, data, tmp_pub_dir):
    flows = {('b2', 'ext1', 80), ('m3', 'ext1', 80), ('m5', 'ext2', 8080)}
    by_ip = f"ip saddr {_ip(data.ips.m3)} "
    rules = _nft_done(lab, data)
    assert rules.count(by_ip + 'meta') == 1
    mac = _links_nothing('m3')[1]['address']                       # what `ip link` says of m3 here
    for named, points in ((mac, 2), ('02:00:00:00:00:05', 1)):
        written = rules.replace(by_ip + 'meta', f"ether saddr {named} meta protocol ip meta")
        assert _part6(lab, data, tmp_pub_dir, flows, rules=written)[4:] == (6, points, 9), named


def test_tampering_is_not_rewarded(lab, data, tmp_pub_dir):
    """Half a brouter rule, m3 still leaving by router, an address left on eth0.111: points lost."""
    d = data

    def outputs(l, n, machine, command):
        if command == 'nft list ruleset' and machine == 'b2':
            return _nft_done(l, d).replace('meta pkttype set host ', ''), 0
        if command.startswith('curl ') and machine == 'm3':
            return _echo('ext1', _ip(d.ips.ext1), 80, _ip(d.ips.router_ext), 63), 0
        if command.startswith('ip -j -4 addr show') and machine == 'b1':
            return json.dumps(_addrs_done(l, d, 'b1') + [_addr('eth0.111', d.ips.b1_odd)]), 0
        if machine == 'trunk':
            return _switch_output(l, command, 0), 0
        return _synthetic(l, n, machine, command)

    grades = _grades(_simulate(lab, data, tmp_pub_dir, outputs)[0])
    assert grades['brouter_rules'] == (0, 2) and grades['brouter_m3'] == (0, 6) and grades['ttl_increment'] == (2, 6)
    assert grades['brodd_addresses'] == (2, 4) and grades['m9_port_vlan'] == (0, 5)
    assert grades['brouter_port_8080'] == (9, 9) and grades['snat_router'] == (6, 6)


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------


def test_texts_and_instructor_fragments(lab, data, tmp_pub_dir):
    grade, ns = _simulate(lab, data, tmp_pub_dir, _synthetic, instructor_mode=True)
    info = _text(ns.informations)
    assert info.count('\n## ') == 11 and 'bridge vlan add dev br0 vid 30 self' in info and 'meta pkttype set host' in info and '0x8100' in info
    # instance data belongs to the first question: the course is the same text for every instance
    for flavor in (lab.Flavor.fixed, lab.Flavor.random):
        other = lab.Data.generate(flavor)
        other.compute_post_generate()
        assert _text(_simulate(lab, other, tmp_pub_dir, _synthetic, instructor_mode=True)[1].informations) == info
    assert 'Plan du TP' not in info           # and so does the summary of the questions
    questions = list(grade.get_questions_ordered())
    assert len(questions) == 12
    with_instructor = [q for q in questions if has_solution(_text(q.description))]
    assert len(with_instructor) == 12
    all_text = info + "".join(_text(q.description) for q in questions)
    assert "{'" not in all_text and not re.search(r"\{[a-z_0-9]+\}", all_text)
    first = _text(questions[0].description)
    for value in (data.nets.odd, data.nets.trunk, data.ips.m7.ip, data.ips.m8.ip, data.ips.m9.ip, data.ips.b3_trunk.ip,
                  data.ips.b3_odd.ip, data.ips.router2_ext.ip, data.ips.b2_odd.ip):
        assert str(value) in first
    assert f"ip saddr {_ip(data.ips.m3)} meta pkttype set host" in all_text
    for e in grade.get_grade_list():
        desc = _text(e.description)
        assert "{'" not in desc and not re.search(r"\{[a-z_]+\}", desc)
    grade2, ns2 = _simulate(lab, data, tmp_pub_dir, _synthetic, instructor_mode=False)
    student_text = _text(ns2.informations) + "".join(_text(q.description) for q in grade2.get_questions_ordered())
    assert not has_solution(student_text) and 'Pour l\'enseignant' not in student_text


def test_the_course_does_not_use_the_values_of_the_lab(lab, data, tmp_pub_dir):
    """Its examples have a VLAN, addresses and bridges of their own: none can be copied as an answer."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    for lang in ('fr', 'en'):
        info = _text(ns.informations, lang)
        for value in (str(lab.VLAN_ODD), str(lab.VLAN_EVEN), 'brodd', 'breven', 'brimpair', 'brpair', '192.168.', '10.10.10.',
                      '--ttl-inc 1', 'saddr {', str(lab.PING_FRAME + lab.TAG_SIZE)):
            assert value not in info, (lang, value)
        # the addresses of the examples are in a network no random draw takes
        for address in re.findall(r'\b\d+\.\d+\.\d+\.\d+\b', info):
            assert address.startswith('10.0.'), (lang, address)
        assert info.count('\n### ') == 1          # what is not needed for the lab has a section of its own


def test_the_address_to_ping_has_no_prefix(lab, data, tmp_pub_dir):
    """`ping` refuses 192.0.2.1/24 (Name or service not known): question 4 gives the address of b2 without it."""
    question = list(_simulate(lab, data, tmp_pub_dir, _synthetic)[0].get_questions_ordered())[4]
    assert f"`m1` joint `b2` (`{_ip(data.ips.b2_odd)}`)" in _text(question.description)
    assert f"`m1` reaches `b2` (`{_ip(data.ips.b2_odd)}`)" in _text(question.description, 'en')


def test_cheat_answers_fill_every_form(lab, data, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, _synthetic)
    cheat = grade.get_cheat_answers('final')
    forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
    assert len(forms) == 2
    for q in forms:
        answers = cheat[q.question_hash]
        answers = json.loads(answers) if isinstance(answers, str) else answers
        for field in q.fields:
            assert field['name'] in answers, field['name']
            if 'choices' in field:
                assert answers[field['name']] in field['choices'], (field['name'], answers[field['name']])


# {hash of the question: the grade elements its hints count on}; four parts have two questions
ELEMENTS_OF_THE_QUESTIONS = {
    "3fa915242bf2e087": ("trunk_reachable",),
    "b44f064c438abb82": ("vlan_interfaces", "vlan_odd_ping", "q_capture_tag_typed", "q_capture_tag"),
    "bb651a8009f3eba4": ("breven_ports", "even_connectivity"),
    "6b63da48ba0a387e": ("brodd_ports", "brodd_addresses", "odd_connectivity"),
    "1ca2c63580242dfc": ("router_vlan_interfaces", "router_forwarding", "inter_vlan"),
    "f8eb9acd04d10126": ("snat_router",),
    "8913809b01ea8167": ("m9_port_vlan", "m9_config", "m9_connectivity"),
    "a22291b0f00a6399": ("b3_bridge", "b3_trunk_port", "b3_access_ports", "b3_connectivity"),
    "64127ad432a574f2": ("b3_addresses", "b3_reachable"),
    "4f563a1d8d0fe622": ("router2_nat", "b2_default_route", "router2_vlan_interfaces", "b2_forwarding", "brouter_m3",
                         "brouter_rules", "brouter_port_8080"),
    "06b8d2c000f09c49": ("q_ttl_observed_typed", "q_ttl_observed", "ttl_increment", "default_ttl_m5", "q_ttl_after"),
}


def test_an_element_names_its_question(lab, data, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, _synthetic)
    links = {str(link['title']): (link['named'], link['questions']) for link in grade.hint_penalty_links()}
    assert links == {element: (True, (question,))
                     for question, elements in ELEMENTS_OF_THE_QUESTIONS.items() for element in elements}
    assert set(links) == set(_grades(grade))
    # no question with hints is left out
    assert set(ELEMENTS_OF_THE_QUESTIONS) == {q.question_hash for q in grade.get_questions_ordered()
                                              if hint_levels(q.description)}


@pytest.mark.parametrize('question', ELEMENTS_OF_THE_QUESTIONS)
def test_where_hints_cost_points_those_of_a_question_cost_on_its_elements_alone(lab, data, tmp_pub_dir, question):
    taken = [{"question": question, "level": n, "at": "2026-12-27T10:00:00+01:00"} for n in (1, 2, 3)]
    grade, _ = _simulate(lab, data, tmp_pub_dir, _synthetic, hints=taken, penalties=["20%", "30%", "40%"])
    grade.compute_total()
    costs = {str(e.title): e.hint_penalty["exo"]["value"] for e in grade.get_grade_list()}
    assert {title: cost for title, cost in costs.items() if cost} == dict.fromkeys(ELEMENTS_OF_THE_QUESTIONS[question], 40)


def test_the_hints_are_free_in_the_lab_itself(lab, data, tmp_pub_dir):
    taken = [{"question": question, "level": n, "at": "2026-12-27T10:00:00+01:00"}
             for question in ELEMENTS_OF_THE_QUESTIONS for n in (1, 2, 3)]
    grade, _ = _simulate(lab, data, tmp_pub_dir, _synthetic, hints=taken)
    grade.compute_total()
    assert not hasattr(lab, 'hint_penalties')
    assert all(e.hint_penalty is None for e in grade.get_grade_list())


def test_stripped_lab_file(lab, tmp_path):
    source = _LAB_PATH.read_bytes()
    result = strip_instructor.strip_source(source)
    stripped = result.data if hasattr(result, 'data') else result[0]
    warnings = result.warnings if hasattr(result, 'warnings') else result[1]
    assert b'instructor(' not in stripped and not warnings, warnings
    compile(stripped, 'vlan_stripped', 'exec')
    # the English of the instructor texts goes with them, every other entry stays
    stripped_path = tmp_path / 'vlan_stripped.py'
    stripped_path.write_bytes(stripped)
    spec = importlib.util.spec_from_file_location('vlan_lab_stripped', stripped_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    kept = module._TRANSLATIONS['en']
    instructor_literals = set(_instructor_literals())
    assert not set(kept) & instructor_literals
    assert len(kept) == len(lab._TRANSLATIONS['en']) - len(instructor_literals)


def test_english_identifiers(lab, data):
    """Machines, networks, states, data fields, grade elements and part keys are English (tr() texts are French)."""
    french = re.compile(r'(routeur|pont|impair|\bpair\b|reseau|serveur|sonde|panne|exemple|reponse|commutateur|'
                        r'passerelle|machine_|_machine|exterieur)', re.I)
    names = list(lab.NetScheme._machine_specs) + list(lab._TOPOLOGY) + list(lab.NetScheme._network_specs)
    names += [name for name in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, name), '_is_sre_state', False)]
    names += [f.name for f in data.__dataclass_fields__.values()] if hasattr(data, '__dataclass_fields__') else []
    names += list(vars(data.ips)) + list(vars(data.nets)) + [f.name for f in lab.Flavor.__dataclass_fields__.values()]
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade.reset_before_grade()
    grade.grade()
    names += [str(e.title) for e in grade.get_grade_list()] + [str(p.title) for p in grade._grade_parts]
    bad = [n for n in names if french.search(n) or not re.fullmatch(r'[a-z0-9_.]+', n)]
    assert not bad, bad


# ---------------------------------------------------------------------------
# what the grader read on two real projects
# ---------------------------------------------------------------------------


def _replay(lab, tmp_pub_dir, kind, change=lambda machine, command, out: out):
    """The evaluation of a capture (tests/mock_data/vlan/<kind>.json, base13 1.38 with the Podman engine, 2026-12-27:
    {"data", "outputs": {"<machine> <step>": {"<command>": [stdout, exit code]}}, "answers", "total"}), the output of a
    command changed by *change*."""
    captured = json.loads((_MOCK / f'{kind}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"       # the lab ran as `srelab`
    stored['data']['flavor']['__flavor_type__'] = f"{lab.Flavor.__module__}.{lab.Flavor.__qualname__}"
    data = lab.Data.from_json(json.dumps(stored))
    steps = {}
    for key, commands in captured['outputs'].items():
        for command, result in commands.items():
            steps.setdefault((key.split()[0], command), result)

    def outputs(lab_, ns, machine, command):
        out, code = steps[machine, command]                  # a KeyError: a command the capture does not have
        return change(machine, command, out), code

    grade, _ = _simulate(lab, data, tmp_pub_dir, outputs, cheat=kind != 'untouched')
    return grade, captured


def test_replay_of_an_untouched_project(lab, tmp_pub_dir):
    grade, captured = _replay(lab, tmp_pub_dir, 'untouched')
    assert sum(g for g, _ in _grades(grade).values()) == 0 == captured['total'][0]


def test_replay_of_the_final_state(lab, tmp_pub_dir):
    grade, captured = _replay(lab, tmp_pub_dir, 'final')
    assert {t: g for t, g in _grades(grade).items() if g[0] != g[1]} == {}
    assert sum(g for g, _ in _grades(grade).values()) == 120 == captured['total'][0]
    # the answers of the capture are those the lab computes for that project
    answers = {h: json.loads(a) for h, a in captured['answers'].items() if isinstance(a, str)}
    assert answers == {h: json.loads(a) for h, a in grade.get_cheat_answers('final').items()}


def test_replay_with_a_rule_by_mac_address(lab, tmp_pub_dir):
    """The rule of m3 names its MAC address, as `ip link` of the capture gives it (120 live on 2026-12-27)."""
    links = json.loads((_MOCK / 'final.json').read_text())['outputs']['m3 1']
    mac = next(link['address'] for out, _ in links.values() if out.startswith('[')
               for link in json.loads(out) if link['ifname'] == 'eth0')

    def by_mac(machine, command, out):
        if (machine, command) != ('b2', 'nft list ruleset'):
            return out
        changed, n = re.subn(r'ip saddr \S+ meta', f'ether saddr {mac} meta protocol ip meta', out)
        assert n == 1
        return changed

    grade, _ = _replay(lab, tmp_pub_dir, 'final', by_mac)
    assert _grades(grade)['brouter_rules'] == (2, 2)
