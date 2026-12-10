"""Offline tests of the bridge / STP lab (lab/sre/_DRAFT_misc/bridge.py): data generation for
both flavors (fixed MAC addresses), the five sites of the topology, the ops of the states (one
solve state per part, each on its own site), the two-pass grading contract with synthetic outputs
(nothing done: 0, everything done: 100, each part alone: its points and nothing else, tampering
not rewarded), instructor texts, English identifiers, and the replay of the captures of a live
run (untouched: 0, final: 100, each solve state: its own part).

No Docker: the outputs of the containers are rendered from the generated data in the format of
the real tools (ip -j -d link with the STP fields, bridge -j fdb, nft list ruleset, ping).
"""
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.instructor_text import has_instructor

sys.path.insert(0, str(Path(__file__).parent.parent / 'lib'))
sys.path.insert(0, str(Path(__file__).parent.parent / 'src' / 'tools'))

import strip_instructor  # noqa: E402
from bridging import normalize_mac  # noqa: E402

_LAB_PATH = Path(__file__).parent.parent / 'lab' / 'sre' / '_DRAFT_misc' / 'bridge.py'
_MOCK_DIR = Path(__file__).parent / 'mock_data' / 'bridge'

MACHINES = {'m21', 'm22', 'm23', 'b2', 'm31', 'm32', 'm33', 'b3', 'm41', 'm42', 'm43', 'b4', 'm51', 'm52', 'b5',
            'm61', 'm62', 'b6a', 'b6b', 'gw', 'ext1'}
PART_MAXIMA = {'part1': 4, 'part2': 23, 'part3': 13, 'part4': 14, 'part5': 14, 'part6': 32}
#: the hash= of the nine questions, in order: the stored answers follow them, never the wording
QUESTION_HASHES = ['e509aaa32ad38066', '51083d5d95846312', '8989ae1e04f27d30', 'c804d2e1ad0b5ad2', '338cdd86da44c550',
                   '5242eed1f9d9071b', '3635e81495b525a6', '5b965e4d571f16fa', '43db0a3f26906627']
#: the forms each solve state fills in (by the index of the question)
FORMS_OF_STATE = {'solve_part1': [1], 'solve_part2': [3, 4], 'solve_part3': [5], 'solve_part4': [], 'solve_part5': [7],
                  'solve_part6': [8], 'final': [1, 3, 4, 5, 7, 8]}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('bridge_lab_under_test', _LAB_PATH)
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


def _mac(obj):
    return normalize_mac(obj)


def _port_mac(d, machine, port):
    return _mac(getattr(d.macs, f'{machine}_{port}'))


def _br_mac(d, machine):
    return min(_port_mac(d, machine, 'eth0'), _port_mac(d, machine, 'eth1'))


# ---------------------------------------------------------------------------
# synthetic outputs
# ---------------------------------------------------------------------------


def _bridge_id(priority, mac):
    """As iproute2 prints it: hexadecimal priority, octets without their leading zero."""
    return f"{priority:04x}." + ":".join(part.lstrip('0') or '0' for part in mac.split(':'))


def _link(name, kind=None, master=None, up=True, mac="02:00:00:00:00:01", info_data=None, slave=None):
    link = {"ifindex": 1, "ifname": name, "flags": ["BROADCAST", "MULTICAST"] + (["UP", "LOWER_UP"] if up else []),
            "mtu": 1500, "link_type": "ether", "address": mac}
    if master:
        link["master"] = master
    linkinfo = {}
    if kind:
        linkinfo["info_kind"] = kind
        if info_data is not None:
            linkinfo["info_data"] = info_data
    if slave is not None:
        linkinfo["info_slave_kind"] = "bridge"
        linkinfo["info_slave_data"] = slave
    if linkinfo:
        link["linkinfo"] = linkinfo
    return link


def _bridge_data(mac, stp=1, priority=32768, root_priority=32768, root_mac=None, root_port=0, ageing=30000):
    root_mac = mac if root_mac is None else root_mac
    return {"forward_delay": 1500, "hello_time": 200, "max_age": 2000, "ageing_time": ageing, "stp_state": stp,
            "priority": priority, "vlan_filtering": 0, "bridge_id": _bridge_id(priority, mac),
            "root_id": _bridge_id(root_priority, root_mac), "root_port": root_port, "root_path_cost": 0 if root_port == 0 else 2,
            "topology_change": 0}


def _port_data(no, state, bridge_id, root_id):
    return {"state": state, "priority": 32, "cost": 2, "id": f"0x80{no:02x}", "no": f"0x{no:x}",
            "designated_port": 0x8000 + no, "designated_cost": 0, "bridge_id": bridge_id, "root_id": root_id}


def _links_bridge(d, machine, ports=('eth0', 'eth1'), ageing=30000, up=True):
    """br0 without STP on *machine* (parts 2 to 5): the ports named in *ports*, forwarding."""
    br_mac = _br_mac(d, machine)
    info = _bridge_data(br_mac, stp=0, ageing=ageing)
    links = [_link('lo', 'loopback'), _link('br0', 'bridge', mac=br_mac, info_data=info, up=up)]
    for i, name in enumerate(('eth0', 'eth1')):
        if name in ports:
            links.append(_link(name, 'tun', master='br0', mac=_port_mac(d, machine, name),
                               slave=_port_data(i + 1, 'forwarding', info['bridge_id'], info['root_id'])))
        else:
            links.append(_link(name, 'tun', mac=_port_mac(d, machine, name)))
    return links


def _links_stp(d, machine, priority, root_machine, root_priority, blocked=None, stp=True):
    """The bridge br0 of *machine* (b6a or b6b) in the loop of part 6: root id of *root_machine*,
    *blocked* port blocking, the other forwarding."""
    own, root = _br_mac(d, machine), _br_mac(d, root_machine)
    is_root = root_machine == machine
    info = _bridge_data(own, stp=int(stp), priority=priority, root_priority=root_priority, root_mac=root,
                        root_port=0 if is_root else 1)
    links = [_link('lo', 'loopback'), _link('br0', 'bridge', mac=own, info_data=info)]
    for i, name in enumerate(('eth0', 'eth1')):
        state = 'blocking' if name == blocked else 'forwarding'
        links.append(_link(name, 'tun', master='br0', mac=_port_mac(d, machine, name),
                           slave=_port_data(i + 1, state, info['bridge_id'], info['root_id'])))
    return links


def _stp_links_done(lab, d, machine, root_priority=None):
    """After `solve_part6`: the first root keeps the default priority and blocks eth1, the other
    one is the root with the lowered priority."""
    first_root, final_root = lab.stp_roots(d)
    root_priority = lab.ROOT_PRIORITY if root_priority is None else root_priority
    if machine == final_root:
        return _links_stp(d, machine, root_priority, final_root, root_priority)
    return _links_stp(d, machine, lab.DEFAULT_PRIORITY, final_root, root_priority, blocked='eth1')


def _links_nothing(lab, d, machine):
    if machine in lab.BRIDGES:
        return [_link('lo', 'loopback'), _link('eth0', 'tun', up=False, mac=_port_mac(d, machine, 'eth0')),
                _link('eth1', 'tun', up=False, mac=_port_mac(d, machine, 'eth1'))]
    return [_link('lo', 'loopback'), _link('eth0', 'tun')]


def _fdb(d, machine, entries):
    """bridge -j fdb show br br0: the permanent entries of the ports plus the learned ones."""
    out = []
    for port in ('eth0', 'eth1'):
        mac = _port_mac(d, machine, port)
        out.append({"mac": mac, "ifname": port, "master": "br0", "flags": [], "state": "permanent"})
        out.append({"mac": mac, "ifname": port, "vlan": 1, "master": "br0", "flags": [], "state": "permanent"})
    for mac, port in entries:
        out.append({"mac": _mac(mac), "ifname": port, "master": "br0", "flags": [], "state": ""})
    return json.dumps(out)


def _addr(name, *addresses):
    return {"ifindex": 1, "ifname": name, "flags": ["UP"],
            "addr_info": [{"family": "inet", "local": str(a).split('/')[0], "prefixlen": int(str(a).split('/')[1]),
                           "scope": "global", "label": name} for a in addresses]}


def _nft_done(lab, d):
    return f"""table ip nat {{
	chain POSTROUTING {{
		type nat hook postrouting priority srcnat; policy accept;
	}}
}}
table bridge {lab.FILTER_TABLE} {{
	chain {lab.FILTER_CHAIN} {{
		type filter hook forward priority filter; policy accept;
		ether saddr {_mac(d.macs.m42)} ether daddr {_mac(d.macs.gw_lan4)} counter packets 4 bytes 392 drop
	}}
}}
"""


def _ping_ok(ip):
    return f"PING {ip} ({ip}) 56(84) bytes of data.\n64 bytes from {ip}: icmp_seq=1 ttl=64 time=0.3 ms\n", 0


def _ping_ko(ip):
    return f"PING {ip} ({ip}) 56(84) bytes of data.\n\n--- {ip} ping statistics ---\n2 packets transmitted, 0 received, 100% packet loss, time 1012ms\n", 1


def _outputs(parts):
    """The outputs of a project where the sites of *parts* (numbers 2 to 6) are solved and the
    others are as `initial` left them: ``outputs(lab, ns, machine, command) -> (output, code)``."""
    parts = set(parts)

    def outputs(lab, ns, machine, command):
        d = ns.data
        # gw only pings b5 (part 5); every other probe runs on a machine of its own site
        site = lab.SITE_OF.get(machine, 5)
        solved = site in parts
        if command == 'ip -j -d link show':
            if machine in lab.BRIDGES and solved:
                if machine in lab.STP_BRIDGES:
                    return json.dumps(_stp_links_done(lab, d, machine)), 0
                return json.dumps(_links_bridge(d, machine, ageing=3000 if machine == 'b3' else 30000)), 0
            return json.dumps(_links_nothing(lab, d, machine)), 0
        if command.startswith('bridge -j fdb show br'):
            if solved:
                return _fdb(d, machine, [(d.macs.m31, 'eth0'), (d.macs.m32, 'eth1'), (d.macs.m33, 'eth1')]), 0
            return "", 1
        if command.startswith('ip -j -4 addr show'):
            if machine == 'b5':
                return json.dumps([_addr('lo'), _addr('eth0'), _addr('eth1')]
                                  + ([_addr('br0', d.ips.b5)] if solved else [])), 0
            return json.dumps([_addr('eth0', getattr(d.ips, machine, d.ips.ext1))]), 0
        if command == 'ip route':
            if machine == 'b5' and solved:
                return f"default via {_ip(d.ips.gw_lan5)} dev br0\n{d.nets.lan5} dev br0 proto kernel scope link src {_ip(d.ips.b5)}\n", 0
            return "", 0
        if command == 'nft list ruleset':
            return (_nft_done(lab, d) if machine == 'b4' and solved else ""), 0
        if lab.PING in command:
            ip = command.split()[-1]
            # without the bridge of its site every probe of the evaluation crosses nothing
            if not solved or (machine == 'm42' and ip == _ip(d.ips.ext1)):
                return _ping_ko(ip)
            return _ping_ok(ip)
        return "", 0

    return outputs


_synthetic = _outputs((2, 3, 4, 5, 6))      # everything done
_nothing = _outputs(())                      # right after the initial state


def _simulate(lab, data, tmp_pub_dir, outputs, instructor_mode=False, state='final', answers=None):
    """Multi-pass grade() like run_tests(), with the cheat answers of *state* (``None``: the
    stored *answers*, or no answer): returns (grade, net_scheme)."""
    name = _running_name()
    marker = Path(params.instructor_mode_marker_filename(name))
    if instructor_mode:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    elif marker.exists():
        marker.unlink()
    ns = lab.NetScheme(data=data, running_lab_name=name)
    grade = lab.Grade(net_scheme=ns)
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            if state:
                grade._answers = dict(grade.get_cheat_answers(state) or {})
            elif answers:
                grade._answers = dict(answers)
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


def _by_part(grade):
    """{part title: points} of an evaluation."""
    totals = {part: 0 for part in PART_MAXIMA}
    for e in grade.get_grade_list():
        totals[str(e.grade_part)] += e.grade
    return totals


def _override(parts, **special):
    """`_outputs(parts)` with the answer of some commands replaced: ``special[key](lab, ns,
    machine, command)`` returns an ``(output, code)`` or ``None`` (the usual answer); keys are free."""
    usual = _outputs(parts)

    def outputs(lab, ns, machine, command):
        for replace in special.values():
            answer = replace(lab, ns, machine, command)
            if answer is not None:
                return answer
        return usual(lab, ns, machine, command)

    return outputs


# ---------------------------------------------------------------------------
# data and topology
# ---------------------------------------------------------------------------


def test_data_generation_and_round_trip(lab, data):
    d = data
    nets = [getattr(d.nets, name) for name in ('lan2', 'lan3', 'lan4', 'lan5', 'lan6', 'ext')]
    assert set(vars(d.nets)) == {'lan2', 'lan3', 'lan4', 'lan5', 'lan6', 'ext'}
    assert len(set(nets)) == 6 and all(n.prefixlen == 24 and n.is_private for n in nets)
    assert not any(a.overlaps(b) for i, a in enumerate(nets) for b in nets[i + 1:])
    assert set(vars(d.ips)) == set(lab.HOSTS) | {'b5', 'gw_lan2', 'gw_lan4', 'gw_lan5', 'gw_lan6', 'gw_ext', 'ext1'}
    for m in lab.HOSTS:                      # m<N><k> is .k in the network of the site of part N
        assert getattr(d.ips, m) in getattr(d.nets, f'lan{m[1]}') and _ip(getattr(d.ips, m)).endswith(f'.{m[2]}')
    assert d.ips.b5 in d.nets.lan5 and _ip(d.ips.b5).endswith('.110')
    for n in (2, 4, 5, 6):
        assert getattr(d.ips, f'gw_lan{n}') in getattr(d.nets, f'lan{n}') and _ip(getattr(d.ips, f'gw_lan{n}')).endswith('.254')
    assert not hasattr(d.ips, 'gw_lan3')     # the site of part 3 has no gateway
    assert d.ips.gw_ext in d.nets.ext and d.ips.ext1 in d.nets.ext and _ip(d.ips.ext1).endswith('.51')
    keys = sorted(set(lab.MAC_KEYS.values()))
    assert set(vars(d.macs)) == set(keys) and len(keys) == 29       # 13 hosts, 4 of gw, 2 per bridge machine
    macs = [_mac(getattr(d.macs, key)) for key in keys]
    assert len(set(macs)) == 29
    assert all(m.startswith('02:53:52:') and int(m[:2], 16) % 2 == 0 for m in macs)   # unicast, locally administered
    for b in lab.BRIDGES:
        assert lab.bridge_mac(d, b) == _br_mac(d, b)
    first_root, final_root = lab.stp_roots(d)
    assert {first_root, final_root} == {'b6a', 'b6b'} and lab.bridge_mac(d, first_root) < lab.bridge_mac(d, final_root)
    js = d.to_json()
    assert lab.Data.from_json(js).to_json() == js and lab.Data.unpack(d.pack()).to_json() == js
    assert _mac(lab.Data.from_json(js).macs.m33) == _mac(d.macs.m33)


def test_the_first_root_is_drawn(lab):
    """Which of b6a / b6b is elected with equal priorities depends on the MAC addresses drawn: both
    happen, and the reloaded data gives the same answer."""
    seen = set()
    for _ in range(40):
        d = lab.Data.generate()
        first_root, final_root = lab.stp_roots(d)
        assert lab.stp_roots(lab.Data.from_json(d.to_json())) == (first_root, final_root)
        seen.add(first_root)
    assert seen == {'b6a', 'b6b'}


def test_fixed_flavor_uses_one_network_per_part(lab):
    for flavor in (lab.Flavor(ip_choice='fixed'), lab.Flavor.fixed, lab.Flavor.from_form_dict({'ip_choice': 'fixed'})):
        d = lab.Data.generate(flavor=flavor)
        assert [str(getattr(d.nets, f'lan{n}')) for n in range(2, 7)] == [f'192.168.{n}.0/24' for n in range(2, 7)]
        assert str(d.nets.ext) == '10.10.10.0/24' and str(d.ips.ext1) == '10.10.10.51/24'
        assert str(d.ips.m21) == '192.168.2.1/24' and str(d.ips.m43) == '192.168.4.3/24'
        assert str(d.ips.b5) == '192.168.5.110/24' and str(d.ips.gw_lan6) == '192.168.6.254/24'
    assert lab.flavor_form_at_startup and 'ip_choice' in _text(lab.Flavor.flavor_form)
    assert lab.Flavor.random.ip_choice == 'random' and lab.Flavor().ip_choice == 'random'


def test_topology_and_machines(lab, data):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    assert set(ns.get_machine_names()) == MACHINES and len(MACHINES) == 21
    assert set(ns.get_visible_machine_names()) == set(ns.get_machine_names())   # no hidden machine
    ifaces = ns.host_interfaces_from_topology()
    for n, bridges in ((2, ['b2']), (3, ['b3']), (4, ['b4']), (5, ['b5']), (6, ['b6a', 'b6b'])):
        for b in bridges:                     # eth0 on the upper switch (the gw side), eth1 on the lower one
            assert ifaces[b] == [f's{n}1', f's{n}2'], b
    assert ifaces['gw'] == ['s21', 's41', 's51', 's61', 'ext'] and ifaces['ext1'] == ['ext']
    assert ifaces['m21'] == ['s21'] and ifaces['m23'] == ['s22'] and ifaces['m62'] == ['s62']
    assert set(lab._TOPOLOGY) == {f's{n}{k}' for n in range(2, 7) for k in (1, 2)} | {'ext'}
    for net in lab._TOPOLOGY:
        assert ns.get_network(net).mode == 'switch'
    assert all(ns.get_machine(m).allow_connection for m in lab.BRIDGES)
    topology = ns._topology
    assert topology['s21'] == {'m21': (0, data.macs.m21), 'gw': (0, data.macs.gw_lan2), 'b2': (0, data.macs.b2_eth0)}
    assert topology['s22'] == {'m22': (0, data.macs.m22), 'm23': (0, data.macs.m23), 'b2': (1, data.macs.b2_eth1)}
    assert 'gw' not in topology['s31'] and topology['s41']['gw'] == (1, data.macs.gw_lan4)
    assert topology['s61']['b6b'] == (0, data.macs.b6b_eth0) and topology['s62']['b6a'] == (1, data.macs.b6a_eth1)
    assert topology['ext'] == {'gw': 4, 'ext1': 0}
    states = [name for name in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, name), '_is_sre_state', False)]
    assert set(states) >= {'initial', 'final'} | {f'solve_part{i}' for i in range(1, 7)}
    assert not any(getattr(lab.NetScheme, name)._sre_state_user_allowed for name in states)   # nothing for the students
    assert not getattr(lab, 'allow_user_states', False)
    assert lab.export_kathara_project and set(lab._TRANSLATIONS) == {'en'}
    assert not getattr(lab, 'allow_save_restore', False)
    assert ns.get_weight() == 21


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


def test_initial_ops(lab, data):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    ops = _state_ops(ns, 'initial')
    d = data
    for m in ns.get_machine_names():
        cmds = _cmds(ops, 1, m)
        forward = 'ip_forward=1' if m == 'gw' else 'ip_forward=0'
        assert any(forward in c for c in cmds), m
        files = _files(ops, 1, m)
        assert files['/etc/resolv.conf'] == ""
        hosts = files['/etc/hosts']
        assert f"{_ip(d.ips.ext1)}\t\text1.lab\text1" in hosts and f"{_ip(d.ips.b5)}\t\tb5.lab\tb5" in hosts
        assert f"{_ip(d.ips.m33)}\t\tm33.lab\tm33" in hosts and f"127.0.1.1\t{m}" in hosts
        site = lab.SITE_OF.get(m)
        if site in lab.GW_SITES:              # `gw` names the gateway of the site of the machine
            assert f"{_ip(getattr(d.ips, f'gw_lan{site}'))}\t\tgw.lab\tgw" in hosts, m
        elif m == 'ext1':
            assert f"{_ip(d.ips.gw_ext)}\t\tgw.lab\tgw" in hosts
        else:
            assert 'gw.lab\tgw\n' not in hosts, m      # the site of part 3, and gw itself
    for m in lab.HOSTS:
        site = lab.SITE_OF[m]
        assert f"ip address add {getattr(d.ips, m)} dev eth0" in _cmds(ops, 1, m)
        route = [c for c in _cmds(ops, 1, m) if 'ip route add default' in c]
        assert route == ([f"ip route add default via {_ip(getattr(d.ips, f'gw_lan{site}'))}"] if site != 3 else []), m
    gw = _cmds(ops, 1, 'gw')
    for n, dev in ((2, 'eth0'), (4, 'eth1'), (5, 'eth2'), (6, 'eth3')):
        assert f"ip link set {dev} up; ip address add {getattr(d.ips, f'gw_lan{n}')} dev {dev}" in gw
    assert f"ip link set eth4 up; ip address add {d.ips.gw_ext} dev eth4" in gw
    assert f"ip route add default via {_ip(d.ips.gw_ext)}" in _cmds(ops, 1, 'ext1')
    for m in lab.BRIDGES:
        assert "ip link set eth0 down; ip link set eth1 down" in _cmds(ops, 1, m)
        assert not any('br0' in c or 'nft' in c or 'ip address add' in c for c in _cmds(ops, 1, m)), m
        cap = [c for c in _cmds(ops, 1, m) if 'tc qdisc' in c]
        if m in ('b6a', 'b6b'):               # a storm of the loop of part 6 stays bounded
            assert cap == [f"tc qdisc replace dev {dev} root tbf rate {lab.STORM_CAP_RATE} burst 32kbit latency 50ms"
                           for dev in ('eth0', 'eth1')]
        else:
            assert not cap, m
    assert lab.STORM_CAP_RATE == '1mbit'
    # the echo servers (HTTP 80 / 8080, UDP 530 / 630) on every machine but the bridges
    assert set(lab.SERVER_MACHINES) == set(ns.get_machine_names()) - set(lab.BRIDGES)
    for m in lab.SERVER_MACHINES:
        script = _files(ops, 1, m)['/usr/local/sbin/sre_server_echo.py']
        assert 'def serve_udp' in script and 'def parse_syn' in script
        assert any(c.endswith(f"sre_server_echo.py {m} 80 8080 udp:530 udp:630'") for c in _cmds(ops, 1, m)), m
    for m in lab.BRIDGES:
        assert '/usr/local/sbin/sre_server_echo.py' not in _files(ops, 1, m)
        assert not any('sre_server_echo' in c for c in _cmds(ops, 1, m))


BRIDGE_CMDS = ["ip link set eth0 up", "ip link set eth1 up", "ip link add br0 type bridge", "ip link set eth0 master br0",
               "ip link set eth1 master br0", "ip link set br0 up"]


def _expected_solve_ops(lab, d):
    """{state: {machine: [commands]}} of the six solve states."""
    first_root, final_root = lab.stp_roots(d)
    stp = ["ip link del br0 2>/dev/null; true", "ip link set eth0 up", "ip link set eth1 up",
           "ip link add br0 type bridge stp_state 1", "ip link set eth0 master br0", "ip link set eth1 master br0",
           "ip link set br0 up"]
    return {
        'solve_part1': {},
        'solve_part2': {'b2': ["ip link del br0 2>/dev/null; true"] + BRIDGE_CMDS},
        'solve_part3': {'b3': ["ip link del br0 2>/dev/null; true"] + BRIDGE_CMDS
                        + ["ip link set br0 type bridge ageing_time 3000"]},
        'solve_part4': {'b4': ["ip link del br0 2>/dev/null; nft delete table bridge filter 2>/dev/null; true"] + BRIDGE_CMDS
                        + ["nft add table bridge filter",
                           "nft 'add chain bridge filter forward { type filter hook forward priority 0; policy accept; }'",
                           f"nft add rule bridge filter forward ether saddr {_mac(d.macs.m42)} "
                           f"ether daddr {_mac(d.macs.gw_lan4)} drop"]},
        'solve_part5': {'b5': ["ip link del br0 2>/dev/null; ip address flush dev eth0; ip address flush dev eth1; true"]
                        + BRIDGE_CMDS + [f"ip address add {d.ips.b5} dev br0",
                                         f"ip route replace default via {_ip(d.ips.gw_lan5)}"]},
        'solve_part6': {first_root: stp, final_root: stp + [f"ip link set br0 type bridge priority {lab.ROOT_PRIORITY}"]},
    }


def test_solve_states_ops(lab, data):
    """Each solve state configures the bridge machine(s) of its own site and nothing else; `final`
    is all of them; none is offered to the students."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    expected = _expected_solve_ops(lab, data)
    everything = {}
    for state, machines in expected.items():
        ops = _state_ops(ns, state)
        assert {m for (_step, m) in ops} == set(machines), state
        for m, cmds in machines.items():
            assert _cmds(ops, 1, m) == cmds, (state, m)
            assert not _files(ops, 1, m)
        everything.update(machines)
        assert not getattr(lab.NetScheme, state)._sre_state_user_allowed
        assert _text(getattr(lab.NetScheme, state)._sre_state_description, 'en').startswith(f"Part {state[-1]}: ")
    assert set(everything) == set(lab.BRIDGES)
    ops = _state_ops(ns, 'final')
    assert {m: _cmds(ops, 1, m) for (_step, m) in ops} == everything
    assert not lab.NetScheme.final._sre_state_user_allowed and not lab.NetScheme.initial._sre_state_user_allowed
    assert _text(lab.NetScheme.final._sre_state_description, 'en') == "Complete solution: the six parts (wait 30 s for STP)"


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


def test_grading_nothing_done(lab, data, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, _nothing, state=None)
    grades = _grades(grade)
    assert sum(g for g, _ in grades.values()) == 0, {k: v for k, v in grades.items() if v[0]}
    assert sum(mx for _, mx in grades.values()) == 100 and len(grades) == 30
    assert [str(p.title) for p in grade._grade_parts] == list(PART_MAXIMA)
    maxima = {part: 0 for part in PART_MAXIMA}
    for e in grade.get_grade_list():
        maxima[str(e.grade_part)] += e.max_grade
    assert maxima == PART_MAXIMA


def test_grading_everything_done(lab, data, tmp_pub_dir):
    grade, ns = _simulate(lab, data, tmp_pub_dir, _synthetic)
    d = ns.data
    grades = _grades(grade)
    short = {k: v for k, v in grades.items() if v[0] != v[1]}
    assert not short, short
    assert sum(g for g, _ in grades.values()) == 100 and _by_part(grade) == PART_MAXIMA
    tests = grade.get_tests()
    assert grade.max_step == 2
    assert [(m, [c for c, _ in cmds]) for (m, s), cmds in tests.items() if s == 2] \
        == [('b3', ['bridge -j fdb show br br0'])]            # the MAC table is read after the pings
    pings = [(m, c) for (m, s), cmds in tests.items() for c, _ in cmds if lab.PING in c]
    assert len(pings) == 16
    assert ('m42', f"{lab.PING} {_ip(d.ips.ext1)}") in pings and ('gw', f"{lab.PING} {_ip(d.ips.b5)}") in pings
    for src, dest in (('m62', d.ips.m61), ('m61', d.ips.m62), ('m62', d.ips.ext1)):
        assert (src, f"ip neigh flush all; {lab.PING} {_ip(dest)}") in pings     # part 6: stale switch entries
    assert not any('flush' in c for m, c in pings if m not in ('m61', 'm62'))
    # every probe of a part runs on a machine of its own site (gw: the ping to b5 only)
    assert [c for m, c in pings if m == 'gw'] == [f"{lab.PING} {_ip(d.ips.b5)}"]
    assert {m for m, _ in pings} == {'m21', 'm22', 'm32', 'm33', 'm41', 'm42', 'm43', 'm51', 'm52', 'gw', 'b5', 'm61', 'm62'}


@pytest.mark.parametrize('part', [1, 2, 3, 4, 5, 6])
def test_each_part_alone(lab, data, tmp_pub_dir, part):
    """Only the site of one part is solved (what its solve state does, with the answers it fills
    in): that part gives all its points, every other part gives none."""
    grade, _ = _simulate(lab, data, tmp_pub_dir, _outputs(() if part == 1 else (part,)), state=f'solve_part{part}')
    expected = {name: (maximum if name == f'part{part}' else 0) for name, maximum in PART_MAXIMA.items()}
    assert _by_part(grade) == expected, {k: v for k, v in _grades(grade).items() if v[0]}


@pytest.mark.parametrize('state', sorted(FORMS_OF_STATE))
def test_cheat_answers_of_each_state(lab, data, tmp_pub_dir, state):
    """A state fills in the forms of its own part only, with a value for every field."""
    grade, _ = _simulate(lab, data, tmp_pub_dir, _synthetic, state=None)
    questions = list(grade.get_questions_ordered())
    cheat = grade.get_cheat_answers(state) or {}
    assert set(cheat) == {questions[i].question_hash for i in FORMS_OF_STATE[state]}
    for i in FORMS_OF_STATE[state]:
        q = questions[i]
        answers = cheat[q.question_hash]
        answers = json.loads(answers) if isinstance(answers, str) else answers
        assert set(answers) == {field['name'] for field in q.fields}
        for field in q.fields:
            if 'choices' in field:
                assert answers[field['name']] in field['choices'], (field['name'], answers[field['name']])
            elif 'regex' in field:
                assert re.fullmatch(field['regex'], answers[field['name']]), (field['name'], answers[field['name']])


# ---------------------------------------------------------------------------
# replay of a live run
# ---------------------------------------------------------------------------

#: the runs of live_review.py --solve-states on s04 (2026-12-10, base13 1.38), each a fresh project with its own
#: drawn networks and MAC addresses, and the points each must give per part
LIVE_RUNS = {'untouched': {}, 'final': PART_MAXIMA,
             **{f'solve_part{n}': {f'part{n}': PART_MAXIMA[f'part{n}']} for n in range(1, 7)}}


def _replay(lab, tmp_pub_dir, run, answers=True):
    """The evaluation of the live run *run* played again from its capture (tests/mock_data/bridge/<run>.json,
    written by live_review.py --mock-dir: {"data": the data_json of the project, "outputs": {"<machine> <step>":
    {command: [stdout, exit code]}}, "answers" by question hash, "total": [points, bonus]}): (grade, captured)."""
    captured = json.loads((_MOCK_DIR / f'{run}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"       # the lab ran as `srelab`
    if stored['data'].get('flavor'):
        stored['data']['flavor']['__flavor_type__'] = f"{lab.Flavor.__module__}.{lab.Flavor.__qualname__}"
    data = lab.Data.from_json(json.dumps(stored))
    by_command = {}
    for key, commands in captured['outputs'].items():
        machine = key.rsplit(' ', 1)[0]
        for command, (output, code) in commands.items():
            assert (machine, command) not in by_command, f"{machine}: {command!r} is registered at two steps"
            by_command[machine, command] = (output, code)
    grade, _ = _simulate(lab, data, tmp_pub_dir, lambda lab, ns, machine, command: by_command[machine, command],
                         state=None, answers=captured['answers'] if answers else None)
    return grade, captured


@pytest.mark.parametrize('run', sorted(LIVE_RUNS))
def test_replay_of_the_live_runs(lab, tmp_pub_dir, run):
    """What the grader read on a real host: an untouched project gives 0, `final` every point, and
    each solve state the points of its own part and nothing elsewhere."""
    grade, captured = _replay(lab, tmp_pub_dir, run)
    expected = {part: LIVE_RUNS[run].get(part, 0) for part in PART_MAXIMA}
    assert _by_part(grade) == expected, {k: v for k, v in _grades(grade).items() if v[0] != v[1]}
    assert captured['total'] == [sum(expected.values()), 0]


def test_replay_of_final_without_the_forms(lab, tmp_pub_dir):
    """The configuration of `final` without any answer loses the points of the forms and no other."""
    grade, _ = _replay(lab, tmp_pub_dir, 'final', answers=False)
    grades = _grades(grade)
    assert {title for title, (points, maximum) in grades.items() if points != maximum} \
        == {title for title in grades if title.startswith('q_')}
    assert sum(points for points, _ in grades.values()) == 100 - 34


def test_question_hashes_are_pinned(lab, data, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, _nothing, state=None)
    questions = list(grade.get_questions_ordered())
    assert [q.question_hash for q in questions] == QUESTION_HASHES
    assert [bool(getattr(q, 'fields', None)) for q in questions] == [False, True, False, True, True, True, False, True, True]


def test_only_choice_answers_are_exo_only(lab, data, tmp_pub_dir):
    # an answer picked from a short list is hidden from the self-evaluation (every choice could be
    # tried), a typed answer is not
    choices = {'q_no_bridge', 'q_transparency', 'q_latency', 'q_fdb', 'q_address_on_bridge', 'q_root_election',
               'q_blocked_port', 'q_without_stp'}
    grade, _ = _simulate(lab, data, tmp_pub_dir, _synthetic)
    for e in grade.get_grade_list():
        expected = params.EXO_EVAL_SCOPE if str(e.title) in choices else params.BOTH_EVAL_SCOPE
        assert e.scope == expected, e.title


def test_split_form_elements(lab, data, tmp_pub_dir):
    """The typed answers of a mixed form question are graded apart, each element keeping the points of
    its answers: a wrong typed answer costs the `_typed` element only, a wrong choice the other one."""
    split = ('q_transparency_typed', 'q_transparency', 'q_latency_typed', 'q_latency', 'q_fdb_typed', 'q_fdb')
    grade, _ = _simulate(lab, data, tmp_pub_dir, _synthetic)
    grades = _grades(grade)
    assert [grades[t] for t in split] == [(1, 1), (5, 5), (2, 2), (3, 3), (2, 2), (2, 2)]
    wrong = {'br0_mac': '00:00:00:00:00:01', 'rtt_direct': 'x', 'port_m33': 'eth0'}
    for q in grade.get_questions_ordered():
        names = {f['name'] for f in (getattr(q, 'fields', None) or [])}
        if names & set(wrong):
            answers = json.loads(grade._answers[q.question_hash])
            answers.update({k: v for k, v in wrong.items() if k in names})
            grade._answers[q.question_hash] = json.dumps(answers)
    grade.reset_before_grade()
    grade.grade()
    grades = _grades(grade)
    assert [grades[t] for t in split] == [(0, 1), (5, 5), (1, 2), (3, 3), (2, 2), (1, 2)]


def test_tampering_is_not_rewarded(lab, data, tmp_pub_dir):
    """The root never changed (both bridges at the default priority), a drop rule in another hook
    and about m43, the address of b5 on a port of its bridge: the right elements lose their
    points, nothing else."""
    d = data
    first_root, final_root = lab.stp_roots(d)

    def stp(l, n, machine, command):
        if command == 'ip -j -d link show' and machine == first_root:
            return json.dumps(_links_stp(d, machine, l.DEFAULT_PRIORITY, first_root, l.DEFAULT_PRIORITY)), 0
        if command == 'ip -j -d link show' and machine == final_root:
            return json.dumps(_links_stp(d, machine, l.DEFAULT_PRIORITY, first_root, l.DEFAULT_PRIORITY, blocked='eth1')), 0

    def nft(l, n, machine, command):
        if command == 'nft list ruleset' and machine == 'b4':
            text = _nft_done(l, d).replace('type filter hook forward', 'type filter hook input')
            return text.replace(_mac(d.macs.m42), _mac(d.macs.m43)), 0

    def address(l, n, machine, command):
        if command.startswith('ip -j -4 addr show') and machine == 'b5':
            return json.dumps([_addr('lo'), _addr('eth0', d.ips.b5), _addr('eth1'), _addr('br0')]), 0

    grades = _grades(_simulate(lab, data, tmp_pub_dir, _override((2, 3, 4, 5, 6), stp=stp, nft=nft, address=address))[0])
    assert grades['stp_bridges'] == (4, 4) and grades['stp_connectivity'] == (4, 4)
    assert grades['new_root'] == (0, 7) and grades['old_root_blocks'] == (0, 5) and grades['q_blocked_port'] == (0, 3)
    assert grades['q_root_election'] == (3, 3) and grades['q_bpdu'] == (4, 4)
    assert grades['filter_rule'] == (0, 4) and grades['filter_m2_blocked'] == (5, 5) and grades['filter_others_ok'] == (3, 3)
    assert grades['address_site_bridge'] == (2, 2) and grades['bridge_address'] == (0, 4)
    assert grades['bridge_reachable'] == (0, 3) and grades['bridge_default_route'] == (0, 2)
    assert grades['bridged_connectivity'] == (6, 6) and grades['ageing_time'] == (4, 4) and grades['fdb_learned'] == (3, 3)


@pytest.mark.parametrize('priority, points', [(0, 7), (1, 7), (4096, 7), (28672, 7), (32768, 3), (61440, 3)])
def test_any_priority_below_the_default_makes_the_root(lab, data, tmp_pub_dir, priority, points):
    """The new root is recognised by a priority below the default, 0 included (0 was read as "no
    priority" before 2026-12-10); at the default or above, only the forwarding ports count."""
    d = data
    first_root, final_root = lab.stp_roots(d)

    def stp(l, n, machine, command):
        if command == 'ip -j -d link show' and machine in l.STP_BRIDGES:
            return json.dumps(_stp_links_done(l, d, machine, root_priority=priority)), 0

    grades = _grades(_simulate(lab, data, tmp_pub_dir, _override((6,), stp=stp), state='solve_part6')[0])
    assert grades['new_root'] == (points, 7)
    assert grades['old_root_blocks'] == (5, 5)


def test_a_bridge_without_a_filter_gives_part_4_its_bridge_only(lab, data, tmp_pub_dir):
    """br0 on b4 and nothing else: m42 still reaches the outside, so neither "m42 is blocked" nor
    "the others still pass" count; only the bridge of the site does."""
    def nft(l, n, machine, command):
        if command == 'nft list ruleset':
            return "", 0

    def ping(l, n, machine, command):
        if l.PING in command and machine == 'm42':
            return _ping_ok(command.split()[-1])

    grade, _ = _simulate(lab, data, tmp_pub_dir, _override((4,), nft=nft, ping=ping), state=None)
    grades = _grades(grade)
    assert grades['filter_site_bridge'] == (2, 2)
    assert grades['filter_m2_blocked'] == (0, 5) and grades['filter_others_ok'] == (0, 3) and grades['filter_rule'] == (0, 4)
    assert _by_part(grade) == {**{name: 0 for name in PART_MAXIMA}, 'part4': 2}


def test_m42_cut_from_everything_is_not_the_filter(lab, data, tmp_pub_dir):
    """A rule that drops everything m42 sends (it no longer reaches m41 either): "blocked" needs
    its positive probe, and only m43's way out still counts."""
    def ping(l, n, machine, command):
        if l.PING in command and (machine == 'm42' or command.endswith(' ' + _ip(n.data.ips.m42))):
            return _ping_ko(command.split()[-1])

    grades = _grades(_simulate(lab, data, tmp_pub_dir, _override((4,), ping=ping), state=None)[0])
    assert grades['filter_m2_blocked'] == (0, 5) and grades['filter_others_ok'] == (2, 3)
    assert grades['filter_site_bridge'] == (2, 2) and grades['filter_rule'] == (4, 4)


def test_an_address_on_a_port_without_a_bridge_gives_part_5_nothing(lab, data, tmp_pub_dir):
    """b5 is no bridge: its address on eth0 answers m51 and gw, and it has its default route. None
    of that is what the part asks (m52, behind the missing bridge, is not reached)."""
    d = data

    def links(l, n, machine, command):
        if command == 'ip -j -d link show' and machine == 'b5':
            return json.dumps([_link('lo', 'loopback'), _link('eth0', 'tun', mac=_port_mac(d, 'b5', 'eth0')),
                               _link('eth1', 'tun', up=False, mac=_port_mac(d, 'b5', 'eth1'))]), 0

    def address(l, n, machine, command):
        if command.startswith('ip -j -4 addr show') and machine == 'b5':
            return json.dumps([_addr('lo'), _addr('eth0', d.ips.b5), _addr('eth1')]), 0
        if command == 'ip route' and machine == 'b5':
            return f"default via {_ip(d.ips.gw_lan5)} dev eth0\n", 0

    def ping(l, n, machine, command):
        if l.PING in command and machine in ('m51', 'gw', 'b5'):
            return _ping_ok(command.split()[-1])

    grade, _ = _simulate(lab, data, tmp_pub_dir, _override((), links=links, address=address, ping=ping), state=None)
    assert sum(g for g, _ in _grades(grade).values()) == 0, {k: v for k, v in _grades(grade).items() if v[0]}


def test_blocked_port_is_graded_against_the_live_state(lab, data, tmp_pub_dir):
    """A student who enslaved eth1 first on the new root sees eth0 of the old root blocking: the
    answer eth0 is right for them, eth1 (the cheat answer) is not."""
    d = data
    first_root, final_root = lab.stp_roots(d)

    def stp(l, n, machine, command):
        if command == 'ip -j -d link show' and machine == first_root:
            return json.dumps(_links_stp(d, machine, l.DEFAULT_PRIORITY, final_root, l.ROOT_PRIORITY, blocked='eth0')), 0

    grade, _ = _simulate(lab, data, tmp_pub_dir, _override((2, 3, 4, 5, 6), stp=stp))
    assert _grades(grade)['q_blocked_port'] == (0, 3) and _grades(grade)['old_root_blocks'] == (5, 5)
    q8 = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)][-1]
    answers = json.loads(grade._answers[q8.question_hash])
    answers['blocked_port'] = f"{first_root}_eth0"
    grade._answers[q8.question_hash] = json.dumps(answers)
    grade.reset_before_grade()
    grade.grade()
    assert _grades(grade)['q_blocked_port'] == (3, 3)


def test_partial_bridges(lab, data, tmp_pub_dir):
    """One port only on b2 (nothing crosses it), the bridge of b3 down, the default ageing time."""
    d = data

    def links(l, n, machine, command):
        if command == 'ip -j -d link show' and machine == 'b2':
            return json.dumps(_links_bridge(d, 'b2', ports=('eth0',))), 0
        if command == 'ip -j -d link show' and machine == 'b3':
            return json.dumps(_links_bridge(d, 'b3', up=False)), 0

    def ping(l, n, machine, command):
        if l.PING in command and l.SITE_OF.get(machine) in (2, 3):
            return _ping_ko(command.split()[-1])

    grades = _grades(_simulate(lab, data, tmp_pub_dir, _override((2, 3, 4, 5, 6), links=links, ping=ping))[0])
    assert grades['bridge_ports'] == (2, 4) and grades['bridge_up'] == (2, 2) and grades['bridged_connectivity'] == (0, 6)
    assert grades['mac_site_bridge'] == (0, 2) and grades['ageing_time'] == (0, 4)
    for title in ('filter_m2_blocked', 'bridge_address', 'new_root', 'old_root_blocks'):
        assert grades[title][0] == grades[title][1], title


def test_rule_by_ip_is_accepted(lab, data, tmp_pub_dir):
    d = data

    def nft(l, n, machine, command):
        if command == 'nft list ruleset' and machine == 'b4':
            return f"""table bridge f {{
	chain fw {{
		type filter hook forward priority 0; policy accept;
		ip saddr {_ip(d.ips.m42)} ip daddr != {d.nets.lan4} drop
	}}
}}
""", 0

    assert _grades(_simulate(lab, data, tmp_pub_dir, _override((4,), nft=nft))[0])['filter_rule'] == (4, 4)


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------


def test_texts_and_instructor_fragments(lab, data, tmp_pub_dir):
    grade, ns = _simulate(lab, data, tmp_pub_dir, _synthetic, instructor_mode=True)
    info = _text(ns.informations)
    assert info.count('\n## ') == 7 and 'ageing_time 3000' in info and '01:80:c2:00:00:00' in info
    assert not any(str(net) in info for net in vars(data.nets).values())     # instance data belongs to the first question
    assert 'Plan du TP' not in info           # and so does the summary of the questions
    # the course is numbered by the lib/informations.py markers, resolved by save_lab_info()
    from SRE.informations import resolve_informations, resolve_text
    resolved, numbering = resolve_informations(ns.informations)
    course = _text(resolved)
    assert [s.number for s in numbering.sections('fr') if s.level == 1] == [str(i) for i in range(1, 8)]
    assert [s.tag for s in numbering.sections('fr')] == ['recap', 'transparent-bridge', 'linux-bridges', 'observing',
                                                         'filtering', 'stp', 'cheatsheet']
    assert '## <a id="linux-bridges"></a>3. Les ponts sous Linux' in course and '- [6. Boucles, redondance et STP](#stp)' in course
    assert '@@' not in course
    questions = list(grade.get_questions_ordered())
    resolved_questions = [_text(resolve_text(q.description, numbering)) for q in questions]
    assert all('@@ref' not in q and '@@sec' not in q for q in resolved_questions)
    for i in (2, 5, 6, 7):                    # every part that asks for a bridge points at its section
        assert re.search(r'section\s+3\s+des\s+Informations', resolved_questions[i]), i
    assert 'section 5 des' in resolved_questions[6] and 'section 6 des Informations' in resolved_questions[8]
    assert len(questions) == 9
    with_instructor = [q for q in questions if has_instructor(_text(q.description))]
    assert len(with_instructor) == 9
    all_text = info + "".join(_text(q.description) for q in questions)
    assert "{'" not in all_text and not re.search(r"\{[a-z_0-9]+\}", all_text)
    first = _text(questions[0].description)
    for value in (*vars(data.nets).values(), data.ips.m22.ip, data.ips.b5.ip, data.ips.gw_ext.ip, data.ips.m62.ip,
                  data.ips.gw_lan4.ip):
        assert str(value) in first
    # the machines of the lab of before the five sites are gone from every text
    assert not _OLD_NAMES.search(all_text), _OLD_NAMES.findall(all_text)[:5]
    for mac in (data.macs.m33, data.macs.gw_lan4, data.macs.b6b_eth1, data.macs.b2_eth0):
        assert _mac(mac) in first                      # for the instructor only
    assert f"ether saddr {_mac(data.macs.m42)} ether daddr {_mac(data.macs.gw_lan4)} drop" in all_text
    first_root, final_root = lab.stp_roots(data)
    # ip prints a bridge id with the octets unpadded, tcpdump pads them: the solutions quote both
    assert _bridge_id(lab.ROOT_PRIORITY, lab.bridge_mac(data, final_root)) in all_text
    assert _bridge_id(lab.DEFAULT_PRIORITY, lab.bridge_mac(data, first_root)) in all_text
    assert f"8000.{lab.bridge_mac(data, first_root)}.8002" in all_text
    assert f"bridge_id {_bridge_id(lab.DEFAULT_PRIORITY, lab.bridge_mac(data, 'b2'))}" in all_text
    assert 'tc qdisc' in first and 'redundancy' not in all_text
    assert 'nc -u -w 1 m22 530' in course and 'curl http://m22:8080/' in course and 'ss -tulnp' in course
    assert 'section 4 des' in resolved_questions[0] and 'ports 530 et 630' in first
    # the course gives the generic form of the nft commands, and examples that are not the answers
    assert 'nft add rule bridge <table> <chaîne> <critère> [<critère>...] <verdict>' in course
    assert '02:53:52' not in info and '192.168.' not in info and '192.0.2.110/24' in info
    for e in grade.get_grade_list():
        desc = _text(e.description)
        assert "{'" not in desc and not re.search(r"\{[a-z_]+\}", desc)
    grade2, ns2 = _simulate(lab, data, tmp_pub_dir, _synthetic, instructor_mode=False)
    student_text = _text(ns2.informations) + "".join(_text(q.description) for q in grade2.get_questions_ordered())
    assert not has_instructor(student_text) and 'Pour l\'enseignant' not in student_text
    for key in vars(data.macs):
        assert _mac(getattr(data.macs, key)) not in student_text, key      # the students read the MACs on the machines
    assert 'solve_part' not in student_text


def test_the_course_is_the_same_for_every_instance(lab):
    """The Informations tab holds no value of the instance, in either language."""
    courses = []
    for flavor in (lab.Flavor.random, lab.Flavor.random, lab.Flavor.fixed):
        d = lab.Data.generate(flavor=flavor)
        d.compute_post_generate()
        ns = lab.NetScheme(data=d, running_lab_name=_running_name())
        courses.append((_text(ns.informations, 'fr'), _text(ns.informations, 'en')))
    assert courses[0] == courses[1] == courses[2] and courses[0][0] != courses[0][1]


def test_a_form_never_merges_with_a_list_of_its_description(lab, data, tmp_pub_dir):
    """A description ending with a bullet list is followed by a paragraph before the fields (the
    fields are bullets too: without it the two lists are drawn as one)."""
    grade, _ = _simulate(lab, data, tmp_pub_dir, _nothing, state=None)
    for q in grade.get_questions_ordered():
        if not getattr(q, 'fields', None):
            continue
        for lang in ('fr', 'en'):
            before = _text(q.description, lang).split('@@{')[0].rstrip().split('\n')
            field_line = before[-1]
            assert field_line.startswith('- '), (q.question_hash, lang)
            above = [line for line in before[:-1] if line.strip()]
            assert not above[-1].lstrip().startswith(('- ', '  ')), (q.question_hash, lang, above[-1])


def test_priority_answers(lab):
    assert lab._is_priority('4096', 4096) and lab._is_priority('0x1000', 4096) and lab._is_priority('1000', 4096)
    assert not lab._is_priority('4095', 4096) and not lab._is_priority('', 4096) and not lab._is_priority('abcd', 4096)
    assert lab._is_priority('32768', 32768) and lab._is_priority('8000', 32768)
    assert lab._same_mac('02-53-52-0A-0B-0C', '02:53:52:0a:0b:0c') and not lab._same_mac('', '')
    assert lab._float_in('0,35', 0, 1000) and lab._float_in(' 2 ms', 1.99, 2.01) and not lab._float_in('x', 0, 1)
    # a bridge id as `ip -d link` prints it: the octets without their leading zero
    assert lab.ip_bridge_id(32768, '02:53:52:0a:00:c0') == '8000.2:53:52:a:0:c0'
    assert lab.ip_bridge_id(4096, '00:00:5e:00:53:0a') == '1000.0:0:5e:0:53:a' and lab.ip_bridge_id(0, '02:53:52:11:22:33')[:5] == '0000.'


def test_stripped_lab_file(lab):
    source = _LAB_PATH.read_bytes()
    result = strip_instructor.strip_source(source)
    stripped = result.data if hasattr(result, 'data') else result[0]
    warnings = result.warnings if hasattr(result, 'warnings') else result[1]
    assert b'instructor(' not in stripped and not warnings, warnings
    compile(stripped, 'bridge_stripped', 'exec')


INSTRUCTOR_TEXTS = 9        # the organisation question and the eight questions of the parts
#: a machine, switch or network of the lab of before the five sites (not an octet of a MAC address)
_OLD_NAMES = re.compile(r"(?<![:\w.-])(?:m[1-5]|b1|s[1-4]|lan)(?![:\w.-])")


def _instructor_literals():
    import ast
    literals = []
    for node in ast.walk(ast.parse(_LAB_PATH.read_text())):
        if isinstance(node, ast.Call) and getattr(node.func, 'id', '') == 'instructor':
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and getattr(sub.func, 'id', '') == 'tr' and sub.args \
                        and isinstance(sub.args[0], ast.Constant):
                    literals.append(sub.args[0].value)
    return literals


def test_translations(lab, data, tmp_pub_dir, tmp_path):
    """The texts are French with every one translated in _TRANSLATIONS['en'] (the markup kept: checked for
    every lab of the directory by test_draft_misc_translations.py); the stripped module keeps the English
    of every text but the instructor ones."""
    import ast
    import check_sre_translations as cst
    assert set(lab._TRANSLATIONS) == {'en'} and lab.default_language == 'fr'
    english = lab._TRANSLATIONS['en']
    assert set(english) == cst.get_tr_strings(ast.parse(_LAB_PATH.read_text())) and all(english.values())
    assert all(value != key for key, value in english.items())
    literals = _instructor_literals()
    assert len(literals) == INSTRUCTOR_TEXTS and set(literals) <= set(english)
    assert sum(v.lstrip().startswith(('**Solution.**', '**For the instructor.**')) for v in english.values()) \
        == INSTRUCTOR_TEXTS
    # evaluated at import time: the English is inline
    assert lab.title.resolve('en') == "Ethernet bridges: Linux bridge, MAC table, filtering and STP"
    form_en = _text(lab.Flavor.flavor_form, 'en')
    assert 'Random, specific to this instance>>>random' in form_en and '@@{name::Start the project}@@' in form_en
    assert _text(lab.Flavor.flavor_form).endswith('@@{name::Démarrer le projet}@@')
    grade, _ = _simulate(lab, data, tmp_pub_dir, _synthetic, instructor_mode=True)
    for q in grade.get_questions_ordered():
        fr, en = _text(q.description, 'fr'), _text(q.description, 'en')
        assert has_instructor(fr) and has_instructor(en) and fr != en, _text(q.title)
        assert "{'" not in en and not re.search(r"(?<![{%$])\{[a-z_][a-z_0-9]*\}(?!\})", en), en[:80]
        assert not _OLD_NAMES.search(en), (_text(q.title, 'en'), _OLD_NAMES.findall(en)[:5])
    # the stripped module: the English of the instructor texts goes with them
    stripped = tmp_path / 'bridge_stripped.py'
    stripped.write_bytes(strip_instructor.strip_source(_LAB_PATH.read_bytes()).data)
    spec = importlib.util.spec_from_file_location('bridge_lab_stripped', stripped)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    kept = module._TRANSLATIONS['en']
    assert not set(kept) & set(literals)
    assert len(kept) == len(english) - len(set(literals))


def test_english_identifiers(lab, data):
    """Machines, networks, states, data fields, grade elements and part keys are English (tr() texts are French)."""
    french = re.compile(r'(routeur|pont|reseau|serveur|sonde|panne|exemple|reponse|commutateur|passerelle|'
                        r'machine_|_machine|exterieur|filtre|racine)', re.I)
    names = list(lab.NetScheme._machine_specs) + list(lab._TOPOLOGY) + list(lab.NetScheme._network_specs)
    names += [name for name in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, name), '_is_sre_state', False)]
    names += list(vars(data.ips)) + list(vars(data.nets)) + list(vars(data.macs)) + list(lab.STP_BRIDGES)
    names += [f.name for f in lab.Flavor.__dataclass_fields__.values()]
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade.reset_before_grade()
    grade.grade()
    names += [str(e.title) for e in grade.get_grade_list()] + [str(p.title) for p in grade._grade_parts]
    for q in grade.get_questions_ordered():
        names += [f['name'] for f in getattr(q, 'fields', None) or []]
    bad = [n for n in names if french.search(n) or not re.fullmatch(r'[a-z0-9_.]+', n)]
    assert not bad, bad
