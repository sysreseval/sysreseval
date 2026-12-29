"""Offline tests of the IPv6 lab (lab/sre/_DRAFT_misc/ipv6.py): data generation, topology and
expected configuration, state ops, the two-pass grading contract with synthetic outputs (nothing
done: 0, everything done: 100), the forms, the instructor texts, the English translations and the
stripped lab file.

No Docker: the outputs of the containers are rendered from the generated data in the format of
the real tools (ip, ip -j, dhclient lease file, dhcpd command line, the probe's JSON). The real outputs
of two evaluations (an untouched project, then the lab after `final`) are also replayed from
tests/mock_data/ipv6/{untouched,final}.json, as they are and edited: a few lines written as another
configuration prints them.
"""
import ast
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import form_spec, params
from SRE.instructor_text import markdown_to_html

sys.path.insert(0, str(Path(__file__).parent.parent / 'lib'))
sys.path.insert(0, str(Path(__file__).parent.parent / 'src' / 'tools'))
sys.path.insert(0, str(Path(__file__).parent / 'lab'))

import ipv6  # noqa: E402
import pmtu  # noqa: E402
from hint_helpers import has_solution  # noqa: E402
from net_config import get_net_config_from_topology, net_config_entry_family, render_persistent_net_config_entry  # noqa: E402

_LAB_PATH = Path(__file__).parent.parent / 'lab' / 'sre' / '_DRAFT_misc' / 'ipv6.py'
MOCK = Path(__file__).parent / 'mock_data' / 'ipv6'

PARTS = {'partie1': 12, 'partie2': 23, 'partie3': 16, 'partie4': 24, 'partie5': 15, 'partie6': 10}
STATIC = {'m1', 'r1', 'r2', 'm2', 'srv'}
#: the machines each solution state works on, and the parts whose forms it fills: a state sets up the
#: whole parts its own part needs, but solve_part4, which only sets up the address of srv and radvd
MACHINES = {1: {'m1', 'r1'}, 2: STATIC, 3: STATIC | {'pc1'}, 4: {'srv', 'r2', 'pc1', 'pc2'}, 5: STATIC, 6: {'r1', 'r2'}}
FILLED = {1: {1}, 2: {1, 2}, 3: {1, 2, 3}, 4: {4}, 5: {1, 2, 5}, 6: {6}}
Q_LEASE, Q_FIX = 'f74980f51ef14102', '3dcf79b569c3f0dc'
CLAMP, WAN_MTU = 'MSS clamping nftables sur r1 et/ou r2', 'MTU des interfaces WAN de r1 et r2 abaissé'


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('ipv6_lab_under_test', _LAB_PATH)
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


def _gw(g):
    return str(g.ip if hasattr(g, 'ip') else g)


def _text(t, lang='fr'):
    return t.resolve(lang) if hasattr(t, 'resolve') else str(t)


def _state_ops(ns, name):
    """{(step, machine): [ops]} registered by the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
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
            for op in ops.get((step, machine), []) if not isinstance(op, str)}


# ---------------------------------------------------------------------------
# synthetic outputs of the "everything done" project
# ---------------------------------------------------------------------------

def _ip_a(ns, m):
    lines = []
    for i, entry in enumerate(ns.net_config[m]):
        lines.append(f"{i + 2}: eth{i}@if{i + 10}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP")
        if entry:
            for a in entry[0]:
                lines.append(f"    inet {a} brd {a.network.broadcast_address} scope global eth{i}" if a.version == 4
                             else f"    inet6 {a} scope global")
        lines.append(f"    inet6 fe80::53:52ff:fe00:{i + 1}/64 scope link proto kernel_ll")
    return "\n".join(lines) + "\n"


def _ip_route(ns, m, v6):
    lines = []
    for i, entry in enumerate(ns.net_config[m]):
        if not entry:
            continue
        for a in entry[0]:
            if (a.version == 6) == v6:
                lines.append(f"{a.network} dev eth{i} proto kernel metric 256 pref medium" if v6
                             else f"{a.network} dev eth{i} proto kernel scope link src {a.ip}")
        for net, gw in entry[1]:
            if (net.version == 6) == v6:
                dst = 'default' if net.prefixlen == 0 else str(net)
                lines.append(f"{dst} via {gw.ip} dev eth{i}" + (" metric 1024 pref medium" if v6 else ""))
    return "\n".join(lines) + "\n"


def _ip_j_addr(entries):
    return json.dumps([{"ifindex": 2, "ifname": "eth0", "addr_info": [{"family": "inet6", **e} for e in entries]}])


def _probe_json(lab, d):
    ll_r2 = str(ipv6.link_local_from_mac(d.macs.r2_lan3))
    ra = {"src": ll_r2, "hop_limit": 64, "managed": True, "other": True, "router_lifetime": 30,
          "prefixes": [{"prefix": str(d.nets6.lan3), "on_link": True, "autonomous": True, "valid": 86400, "preferred": 14400}],
          "mtu": None, "rdnss": [str(d.ips6.srv.ip)], "dnssl": [lab.DOMAIN], "source_mac": ipv6.mac_str(d.macs.r2_lan3)}

    def reply(msg_type, addresses):
        return {"msg_type": msg_type, "src": "fe80::53:52ff:fe00:5", "server_duid": "00:01:00:01:2e:4f:00:00:02:00:00:00:00:01",
                "addresses": addresses, "dns_servers": [str(d.ips6.srv.ip)], "domain_search": [lab.DOMAIN], "preference": 0}
    pool_addr = str(ipv6.IPv6Address(int(d.ips6.pool_min.ip) + 7))
    lifetimes = {"preferred": d.lease6 * 5 // 8, "valid": d.lease6}
    return json.dumps({"errors": [], "link_local": "fe80::53:52ff:fe00:9", "ra": [ra], "dhcp6": {
        "info": [reply("REPLY", [])],
        "dyn": [reply("ADVERTISE", [{"address": pool_addr, **lifetimes}])],
        "fixe": [reply("ADVERTISE", [{"address": str(d.ips6.pc2_fixe.ip), **lifetimes}])]}})


def _synthetic(lab, ns, machine, command):
    """(output, code) of *command* on *machine* in a project where everything is done."""
    d = ns.data
    n = d.wan_mtu
    tun_mtu = n - lab.TUN_OVERHEAD
    if command == 'ip a':
        return _ip_a(ns, machine), 0
    if command == 'ip route':
        return _ip_route(ns, machine, False), 0
    if command == 'ip -6 route':
        return _ip_route(ns, machine, True), 0
    if command == 'ip link show':
        return "\n".join(f"{i + 2}: eth{i}@if{i + 10}: <UP>" for i in range(len(ns.net_config[machine]))) + "\n", 0
    if command == 'ip -j -6 addr show dev eth0':
        ll = {"prefixlen": 64, "scope": "link", "valid_life_time": 4294967295, "preferred_life_time": 4294967295}
        if machine == 'pc1':
            a = ipv6.slaac_address(d.nets6.lan3, d.macs.pc1)
            return _ip_j_addr([{"local": str(a.ip), "prefixlen": 64, "scope": "global", "dynamic": True, "mngtmpaddr": True,
                                "protocol": "kernel_ra", "valid_life_time": 86000, "preferred_life_time": 14000},
                               {"local": str(ipv6.link_local_from_mac(d.macs.pc1)), **ll}]), 0
        if machine == 'pc2':
            return _ip_j_addr([{"local": str(d.ips6.pc2_fixe.ip), "prefixlen": 128, "scope": "global", "dynamic": True,
                                "valid_life_time": d.lease6, "preferred_life_time": d.lease6 // 2},
                               {"local": str(ipv6.link_local_from_mac(d.macs.pc2)), **ll}]), 0
        mac = d.macs.m1 if machine == 'm1' else d.macs.r1_lan1
        return _ip_j_addr([{"local": str(ipv6.link_local_from_mac(mac)), **ll}]), 0
    if command == 'ip -j -6 route show':
        return json.dumps([{"dst": str(d.nets6.lan3), "dev": "eth0", "protocol": "kernel", "metric": 256},
                           {"dst": "default", "gateway": str(ipv6.link_local_from_mac(d.macs.r2_lan3)), "dev": "eth0",
                            "protocol": "ra", "metric": 1024, "expires": 27}]), 0
    if command == 'cat /proc/sys/net/ipv6/conf/all/forwarding':
        return ('1\n' if machine in lab.ROUTERS6 else '0\n'), 0
    if command == 'cat /etc/network/interfaces':
        return render_persistent_net_config_entry(ns.net_config[machine]), 0
    if command == 'pidof radvd':
        return '123\n', 0
    if command.startswith(f'python3 {ipv6.IPV6_PROBE_PATH}'):
        return _probe_json(lab, d), 0
    if command == 'cat /etc/resolv.conf':
        return f"search {lab.DOMAIN}\nnameserver {d.ips6.srv.ip}\n", 0
    if command.startswith('cat /var/lib/dhcp/dhclient6'):
        return (f'lease6 {{\n  interface "eth0";\n  ia-na 15:7f:62:a1 {{\n    iaaddr {d.ips6.pc2_fixe.ip} {{\n'
                f'      preferred-life 375;\n      max-life {d.lease6};\n    }}\n  }}\n'
                f'  option dhcp6.client-id {ipv6.duid_ll(d.macs.pc2)};\n}}\n'), 0
    if command.startswith('for p in $(pidof dhcpd)'):
        return "/usr/sbin/dhcpd -user dhcpd -group dhcpd -f -6 -pf /run/dhcp-server/dhcpd6.pid -cf /etc/dhcp/dhcpd6.conf eth0 \n", 0
    if command == 'nft list ruleset':
        return pmtu.nft_mss_clamp(lab.CLAMP_TABLE, mss4=pmtu.mss_for(n), mss6=pmtu.mss_for(n, ipv6=True)), 0
    if command == 'ip -j -d link show':
        local = str(d.ips.r1_wan1.ip if machine == 'r1' else d.ips.r2_wan2.ip)
        remote = str(d.ips.r2_wan2.ip if machine == 'r1' else d.ips.r1_wan1.ip)
        return json.dumps([{"ifname": "eth0", "mtu": 1500}, {"ifname": "eth1", "mtu": 1500},
                           {"ifname": "sit1", "mtu": tun_mtu, "flags": ["UP"],
                            "linkinfo": {"info_kind": "sit", "info_data": {"local": local, "remote": remote}}}]), 0
    if command.startswith('ping '):
        return "64 bytes from x: icmp_seq=1 ttl=62 time=0.5 ms\n3 packets transmitted, 3 received\n", 0
    if 'getent ahostsv6 m1' in command:
        return f"{d.ips6.m1.ip}      STREAM m1\n", 0
    if '===V4A' in command:
        flow = json.dumps({"end": {"sum_received": {"bytes": 5_000_000, "bits_per_second": 2e7, "seconds": 2}}})
        return "\n".join(f"==={tag}\n{flow}" for tag in ('V4A', 'V4R', 'V6A', 'V6R')) + "\n", 0
    if '===T6' in command:
        return ("===T6\n2 packets transmitted, 2 received, 0% packet loss\n"
                "===FIT\n2 packets transmitted, 2 received, 0% packet loss\n"
                f"===OVER\nping: sendmsg: Message too long\n1 packets transmitted, 0 received\n"), 0
    return '', 0


def _simulate(lab, data, tmp_pub_dir, instructor_mode=False, everything=True):
    """Multi-pass grade() like run_tests(): returns (grade, net_scheme)."""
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
            if everything:
                grade._answers = dict(grade.get_cheat_answers('final') or {})
        else:
            assert current == keys, "the registered tests changed between two passes"
        if step > grade.max_step:
            break
        if everything:
            for (m, s), cmds in grade.get_tests().items():
                if s == step:
                    for key in list(cmds):
                        cmds[key] = _synthetic(lab, ns, m, key[0])
        step += 1
    return grade, ns


def _replay(lab, kind, answers=None, edit=None, forms=None):
    """The grade of a capture. *answers*: the state whose cheat answers fill the forms; *forms*: fields that
    replace them, {hash: {field: value}}; *edit* (machine, command, stdout) → stdout stands for another
    configuration."""
    captured = json.loads((MOCK / f'{kind}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
    data = lab.Data.from_json(json.dumps(stored))
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
    grade.reset_before_grade()
    grade.grade()
    filled = dict(grade.get_cheat_answers(answers) or {}) if answers else {}
    for question, fields in (forms or {}).items():
        filled[question] = json.dumps({**json.loads(filled.get(question, '{}')), **fields})
    grade._answers = filled
    step = 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        if step > grade.max_step:
            break
        for (machine, s), commands in grade.get_tests().items():
            if s <= step:
                for key in list(commands):
                    out, code = captured['outputs'][f'{machine} {s}'][key[0]]
                    commands[key] = (edit(machine, key[0], out) if edit else out), code
        step += 1
    assert not getattr(edit, 'unused', None), "a change of the edit met no command"
    return grade


def _edit(*changes):
    """An edit of a capture: each (machine, start of the command, regular expression, replacement) must match."""
    unused = set(range(len(changes)))

    def edit(machine, command, out):
        for i, (m, start, pattern, replacement) in enumerate(changes):
            if m == machine and command.startswith(start):
                out, n = re.subn(pattern, replacement, out, flags=re.M)
                assert n, (machine, command[:60], pattern)
                unused.discard(i)
        return out
    edit.unused = unused
    return edit


def _totals(grade):
    elements = grade.get_grade_list()
    return sum(e.grade for e in elements), sum(e.max_grade for e in elements)


def _lost(grade):
    """{title: grade} of the elements below their maximum."""
    return {str(e.title): e.grade for e in grade.get_grade_list() if e.grade != e.max_grade}


# ---------------------------------------------------------------------------
# data and topology
# ---------------------------------------------------------------------------

class TestData:
    def test_round_trip(self, lab, data):
        assert lab.Data.from_json(data.to_json()).to_json() == data.to_json()
        assert lab.Data.unpack(data.pack()).to_json() == data.to_json()

    def test_a_project_of_before_keeps_the_written_order(self, lab, data):
        stored = json.loads(data.to_json())
        del stored['data']['choice_seed']
        assert lab.Data.from_json(json.dumps(stored)).choice_seed == 0 != data.choice_seed

    def test_prefixes(self, lab, data):
        n6 = data.nets6
        assert n6.site1.prefixlen == 48 and n6.site2.prefixlen == 48 and not n6.site1.overlaps(n6.site2)
        assert n6.lan1.subnet_of(n6.site1) and n6.lan2.subnet_of(n6.site2) and n6.lan3.subnet_of(n6.site2)
        assert n6.lan2 != n6.lan3 and {n6.lan1.prefixlen, n6.wan1.prefixlen, n6.tun.prefixlen} == {64}
        for net in (n6.wan1, n6.wan2, n6.tun):
            assert not net.overlaps(n6.site1) and not net.overlaps(n6.site2)
        assert data.wan_mtu in lab.MTU_CHOICES and data.lease6 in lab.LEASE6_CHOICES

    def test_addresses(self, lab, data):
        i6 = data.ips6
        assert i6.r1_lan1.ip == data.nets6.lan1[1] and i6.r2_lan3.ip == data.nets6.lan3[1]
        assert i6.wan_wan1.ip == data.nets6.wan1[1] and i6.r1_wan1.ip == data.nets6.wan1[2]
        assert i6.pool_min.ip in data.nets6.lan3 and i6.pool_max.ip in data.nets6.lan3
        assert int(i6.pool_max.ip) - int(i6.pool_min.ip) == lab.POOL_SIZE - 1
        for a in (i6.srv, i6.h3, i6.pc2_fixe):
            assert a.ip in data.nets6.lan3 and not (i6.pool_min.ip <= a.ip <= i6.pool_max.ip)
        assert len({i6.srv.ip, i6.h3.ip, i6.pc2_fixe.ip, i6.r2_lan3.ip}) == 4
        assert len({str(data.macs.m1), str(data.macs.r1_lan1), str(data.macs.r2_lan3), str(data.macs.pc1),
                    str(data.macs.pc2), str(data.macs.probe)}) == 6
        assert ipv6.mac_str(data.macs.pc1).startswith(lab.MAC_PREFIX)


class TestNetScheme:
    def test_machines_and_adapters(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        assert sorted(ns.get_machine_names()) == ['h1', 'h2', 'h3', 'm1', 'm2', 'pc1', 'pc2', 'r1', 'r2', 'srv', 'wan']
        assert sorted(m.name for m in ns.get_visibles_machines()) == ['m1', 'm2', 'pc1', 'pc2', 'r1', 'r2', 'srv', 'wan']
        r2 = ns.get_machine('r2')
        assert sorted((a.network.name, a.interface) for a in r2.net_adapters.values()) == [('lan2', 1), ('lan3', 2), ('wan2', 0)]
        macs = {(a.network.name, a.machine.name): a.mac for net in ns.get_networks() for a in net.net_adapters.values()}
        assert macs[('lan1', 'm1')] == data.macs.m1 and macs[('lan1', 'r1')] == data.macs.r1_lan1
        assert macs[('lan3', 'r2')] == data.macs.r2_lan3 and macs[('lan3', 'pc1')] == data.macs.pc1
        assert macs[('lan3', 'pc2')] == data.macs.pc2 and macs[('lan1', 'h1')] is None
        assert ns.get_machine('srv').privileged and ns.get_machine('srv').image == params.sre_docker_image('init13')
        assert 'net.ipv6.conf.default.addr_gen_mode=0' in ns.get_machine('pc1').sysctls
        assert 'net.ipv6.conf.default.accept_ra=0' in ns.get_machine('m1').sysctls
        assert 'net.ipv6.conf.default.accept_ra=0' not in ns.get_machine('pc1').sysctls

    def test_ipv4_entries_match_the_topology(self, lab, data, tmp_pub_dir):
        """The hand-written entries agree with get_net_config_from_topology on the IPv4 family,
        except on wan (aggregate routes are only written for IPv6)."""
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        generated = get_net_config_from_topology(ns, gateway='wan', default_route=None)
        for m, entry in ns.net_config.items():
            if m in lab.AUTO_HOSTS:
                assert entry == [None]
                continue
            got = net_config_entry_family(entry, 4)
            exp = generated[m]
            assert [e[0] for e in got] == [e[0] for e in exp], m
            assert [sorted((str(n), _gw(g)) for n, g in e[1]) for e in got] == \
                   [sorted((str(n), _gw(g)) for n, g in e[1]) for e in exp], m

    def test_initial_state(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        ops = _state_ops(ns, 'initial')
        # IPv4 everywhere but pc1 / pc2, IPv6 on the operator and the probes only
        assert any(c.startswith(f'ip addr add {data.ips.m1}') for c in _cmds(ops, 1, 'm1'))
        assert not any(str(data.ips6.m1) in c for c in _cmds(ops, 1, 'm1'))
        assert any(c.startswith(f'ip addr add {data.ips6.wan_wan1}') for c in _cmds(ops, 1, 'wan'))
        assert f'ip route add {data.nets6.site2} via {data.ips6.r2_wan2.ip}' in _cmds(ops, 1, 'wan')
        assert any(c.startswith(f'ip addr add {data.ips6.h3}') for c in _cmds(ops, 1, 'h3'))
        assert _cmds(ops, 1, 'pc1')[0] == 'ip link set eth0 up' and not any('ip addr add' in c for c in _cmds(ops, 1, 'pc1'))
        # forwarding: IPv4 on the routers, IPv6 on wan only; the privileged srv gets plain sysctl
        for m in ('r1', 'wan', 'r2'):
            assert 'sysctl -w net.ipv4.ip_forward=1' in _cmds(ops, 1, m)
        assert 'sysctl -w net.ipv6.conf.all.forwarding=1' in _cmds(ops, 1, 'wan')
        for m in ('r1', 'r2', 'm1', 'srv', 'h1'):
            assert 'sysctl -w net.ipv6.conf.all.forwarding=0' in _cmds(ops, 1, m)
        assert not any(c.startswith('mount') for c in _cmds(ops, 1, 'srv'))
        # router advertisements: ignored by the static machines, used by pc1 / pc2
        for m in ('m1', 'r1', 'wan', 'r2', 'm2', 'srv', 'h1', 'h2', 'h3'):
            assert 'sysctl -w net.ipv6.conf.eth0.accept_ra=0' in _cmds(ops, 1, m), m
        assert 'sysctl -w net.ipv6.conf.eth2.accept_ra=0' in _cmds(ops, 1, 'r2')
        assert {'sysctl -w net.ipv6.conf.eth0.accept_ra=2', 'sysctl -w net.ipv6.conf.eth0.autoconf=1',
                'sysctl -w net.ipv6.conf.eth0.addr_gen_mode=0'} <= set(_cmds(ops, 1, 'pc1'))
        assert {'sysctl -w net.ipv6.conf.eth0.accept_ra=2', 'sysctl -w net.ipv6.conf.eth0.autoconf=0'} <= set(_cmds(ops, 1, 'pc2'))
        assert 'sysctl -w net.ipv6.icmp.echo_ignore_multicast=1' in _cmds(ops, 1, 'h3')
        # operator: MTU and the probes' black hole; probe, DNS, hosts files
        assert f'ip link set dev eth0 mtu {data.wan_mtu}; ip link set dev eth1 mtu {data.wan_mtu}' in _cmds(ops, 1, 'wan')
        assert str(data.ips6.h1.ip) in _files(ops, 1, 'wan')[lab.PROBE_RULES]
        assert ipv6.IPV6_PROBE_PATH in _files(ops, 1, 'h3')
        unbound = _files(ops, 1, 'srv')['/etc/unbound/unbound.conf']
        assert f'IN AAAA {data.ips6.m1.ip}' in unbound and f'IN AAAA {ipv6.slaac_address(data.nets6.lan3, data.macs.pc1).ip}' in unbound
        hosts = _files(ops, 1, 'm1')['/etc/hosts']
        assert f'{data.ips6.m2.ip}' in hosts and 'pc1' not in hosts
        assert 'pc1' in _files(ops, 1, 'pc1')['/etc/hosts'] and _files(ops, 1, 'pc1')['/etc/resolv.conf'] == ''
        assert f'nameserver {data.ips.srv.ip}' in _files(ops, 1, 'm1')['/etc/resolv.conf']
        interfaces = _files(ops, 1, 'r1')['/etc/network/interfaces']
        assert 'inet static' in interfaces and 'inet6' not in interfaces

    def test_final_state(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        ops = _state_ops(ns, 'final')
        assert f'ip addr add {data.ips6.r2_lan3} dev eth2' in _cmds(ops, 1, 'r2')
        assert f'ip route add ::/0 via {data.ips6.wan_wan2.ip}' in _cmds(ops, 1, 'r2')
        assert 'sysctl -w net.ipv6.conf.all.forwarding=1' in _cmds(ops, 1, 'r1')
        assert 'inet6 static' in _files(ops, 1, 'm1')['/etc/network/interfaces']
        radvd = _files(ops, 1, 'r2')['/etc/radvd.conf']
        assert 'AdvManagedFlag on;' in radvd and 'AdvOtherConfigFlag on;' in radvd and f'RDNSS {data.ips6.srv.ip}' in radvd
        conf = _files(ops, 1, 'srv')[ipv6.DHCPD6_CONF]
        assert f'range6 {data.ips6.pool_min.ip} {data.ips6.pool_max.ip};' in conf
        assert f'host-identifier option dhcp6.client-id {ipv6.duid_ll(data.macs.pc2)};' in conf
        assert f'fixed-address6 {data.ips6.pc2_fixe.ip};' in conf and f'default-lease-time {data.lease6};' in conf
        assert f'systemctl restart {ipv6.DHCPD6_UNIT}' in _cmds(ops, 1, 'srv')
        assert any('nft -f' in c for c in _cmds(ops, 1, 'r1')) and any('type sit' in c for c in _cmds(ops, 1, 'r2'))
        pc1, pc2 = _cmds(ops, 2, 'pc1'), _cmds(ops, 2, 'pc2')
        # pc1 has its SLAAC address before its client asks for the DNS
        assert len(pc1) == 2 and 'mngtmpaddr' in pc1[0]
        assert 'dhclient -6 -S' in pc1[1] and '>/tmp/dhclient6.log 2>&1' in pc1[1]
        assert len(pc2) == 1 and 'dhclient -6 -D LL' in pc2[0] and 'rm -f /run/dhclient6*.pid /var/lib/dhcp/dhclient6*.leases' in pc2[0]
        assert not any(op for (step, m), op in ops.items() if step > 2)

    @staticmethod
    def _flat(ops):
        """[(step, machine, command or (file, content))] of the ops of a state, in order."""
        return [(step, machine, op if isinstance(op, str) else (op.filename, op.content))
                for (step, machine), op_list in ops.items() for op in op_list]

    def test_final_is_the_six_parts(self, lab, data, tmp_pub_dir):
        def ops(name):   # a scheme of its own, as each command of `sre` has
            return self._flat(_state_ops(lab.NetScheme(data=data, running_lab_name=_running_name()), name))
        final = ops('final')
        assert set(final) == {op for part in range(1, 7) for op in ops(f'solve_part{part}')}
        # each part once: a route added a second time is an error
        added = [op for op in final if isinstance(op[2], str) and ' add ' in op[2]]
        assert len(added) == len(set(added)) > 10
        # radvd.conf of part 3, then the one of part 4 with its two flags
        radvd = [content for _, machine, op in final if machine == 'r2' and op[0] == '/etc/radvd.conf' for content in op[1:]]
        assert ['AdvManagedFlag on' in str(c) for c in radvd] == [False, True]

    @pytest.mark.parametrize('part', range(1, 7))
    def test_each_part_touches_its_machines(self, lab, data, tmp_pub_dir, part):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        assert {machine for _, machine in _state_ops(ns, f'solve_part{part}')} == MACHINES[part]

    def test_state_descriptions(self, lab):
        """Each state says what it sets up, in both languages, with the parts it does again."""
        for name in [f'solve_part{part}' for part in range(1, 7)] + ['final']:
            state = getattr(lab.NetScheme, name)
            assert not state._sre_state_user_allowed
            assert set(state._sre_state_description) == {'fr', 'en'}
        for part, filled in FILLED.items():
            text = _text(getattr(lab.NetScheme, f'solve_part{part}')._sre_state_description, 'en')
            assert text.startswith(f'Part {part}: solution')
            assert set(re.findall(r'\d', re.sub(r'dhcpd6|IPv6|6in4|lan1|[mr][12]|pc[12]', '', text))) == {str(p) for p in filled}

    def test_user_states(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        assert f'nft -f {lab.TN_RULES}' in _cmds(_state_ops(ns, 'trou_noir'), 1, 'wan')[0]
        assert 'nft delete table inet trou_noir' in _cmds(_state_ops(ns, 'icmp_retabli'), 1, 'wan')[0]
        assert lab.NetScheme.trou_noir._sre_state_user_allowed and not lab.NetScheme.final._sre_state_user_allowed


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------

class TestGrading:
    def test_everything_done_scores_100(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        not_max = [(str(e.title), e.grade, e.max_grade) for e in grade.get_grade_list() if e.grade != e.max_grade]
        assert not_max == []
        assert _totals(grade) == (100, 100)
        parts = {}
        for e in grade.get_grade_list():
            parts[e.grade_part] = parts.get(e.grade_part, 0) + e.max_grade
        assert parts == {'partie1': 12, 'partie2': 23, 'partie3': 16, 'partie4': 24, 'partie5': 15, 'partie6': 10}

    def test_only_choice_answers_are_exo_only(self, lab, data, tmp_pub_dir):
        # an answer picked from a short list is hidden from the self-evaluation (every choice could be
        # tried), a typed answer is not
        choices = {'adr_q_nd', 'route_q', 'slaac_q_ra', 'dhcp6_q_protocole', 'dhcp6_q_bail', 'pmtu_q_ptb',
                   'pmtu_q_fragmentation', 'tn_q_correctif'}
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        for e in grade.get_grade_list():
            expected = params.EXO_EVAL_SCOPE if str(e.title) in choices else params.BOTH_EVAL_SCOPE
            assert e.scope == expected, e.title
        # a split element keeps its points: the typed half then the dropdown half
        by_title = {str(e.title): e.max_grade for e in grade.get_grade_list()}
        split = ('adr_q_nd', 'route_q', 'slaac_q_ra', 'dhcp6_q_protocole', 'dhcp6_q_bail', 'pmtu_q_ptb',
                 'pmtu_q_fragmentation')
        assert [by_title[f'{t}_typed'] + by_title[t] for t in split] == [2, 1, 2, 1, 1, 1, 1]

    def test_nothing_done_scores_nothing(self, lab, data, tmp_pub_dir):
        # forwarding is off on the hosts from the start: route_hotes waits for their default routes
        # (it gave 1 point to an untouched project, live on x01, 2026-12-06)
        grade, _ = _simulate(lab, data, tmp_pub_dir, everything=False)
        scored = {str(e.title): e.grade for e in grade.get_grade_list() if e.grade}
        assert scored == {}

    def test_probe_spec_depends_on_data_only(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir, everything=False)
        commands = [cmd for (m, s), cmds in grade.get_tests().items() if m == 'h3' for cmd, _ in cmds]
        probe_cmd = [c for c in commands if c.startswith('python3')]
        assert len(probe_cmd) == 1
        spec = json.loads(__import__('base64').urlsafe_b64decode(probe_cmd[0].split()[-1]))
        assert [q['id'] for q in spec['queries']] == ['info', 'dyn', 'fixe']
        assert spec['queries'][2]['duid'] == ipv6.duid_ll(data.macs.pc2)

    def test_tampering_is_not_rewarded(self, lab, data, tmp_pub_dir):
        """A pc2 address added by hand (no dynamic flag) or outside the pool scores nothing."""
        name = _running_name()
        ns = lab.NetScheme(data=data, running_lab_name=name)
        grade = lab.Grade(net_scheme=ns)
        step = 1
        while True:
            grade.reset_before_grade()
            grade.grade()
            if step > grade.max_step:
                break
            for (m, s), cmds in grade.get_tests().items():
                if s == step:
                    for key in list(cmds):
                        out = _synthetic(lab, ns, m, key[0])
                        if m == 'pc2' and key[0] == 'ip -j -6 addr show dev eth0':
                            out = (_ip_j_addr([{"local": str(data.ips6.pc2_fixe.ip), "prefixlen": 64, "scope": "global",
                                                "valid_life_time": 4294967295, "preferred_life_time": 4294967295}]), 0)
                        cmds[key] = out
            step += 1
        by_title = {str(e.title): e.grade for e in grade.get_grade_list()}
        assert by_title['dhcp6_pc2_adresse'] == 0 and by_title['dhcp6_pc2_fixe'] == 0
        assert by_title['dhcp6_reservation'] == 3


class TestReplay:
    """The real outputs of an untouched project and of the lab after `final`."""

    def test_untouched(self, lab, tmp_pub_dir):
        grade = _replay(lab, 'untouched')
        assert _totals(grade) == (0, 100)

    def test_final(self, lab, tmp_pub_dir):
        grade = _replay(lab, 'final', answers='final')
        assert _lost(grade) == {} and _totals(grade) == (100, 100)

    def test_the_captures_are_whole(self):
        assert json.loads((MOCK / 'untouched.json').read_text())['total'] == [0, 0]
        assert json.loads((MOCK / 'final.json').read_text())['total'] == [100, 0]

    @pytest.mark.parametrize('part', range(1, 7))
    def test_the_answers_of_one_state(self, lab, tmp_pub_dir, part):
        """A state fills the forms of the parts it sets up, the others are left empty."""
        grade = _replay(lab, 'final', answers=f'solve_part{part}')
        lost = _lost(grade)
        assert {e.grade_part for e in grade.get_grade_list() if str(e.title) in lost} == \
            set(PARTS) - {f'partie{p}' for p in FILLED[part]}
        final = grade.get_cheat_answers('final')
        assert all(final[question] == answer for question, answer in grade.get_cheat_answers(f'solve_part{part}').items())


class TestStaticConfiguration:
    """Part 2: an address counts on its own interface."""

    def test_two_addresses_exchanged_on_r2(self, lab, tmp_pub_dir):
        edit = _edit(('r2', 'ip a', r'^(    inet6 fd\S+):1::1/64 ', r'\1:X::1/64 '),
                     ('r2', 'ip a', r'^(    inet6 fd\S+):2::1/64 ', r'\1:1::1/64 '),
                     ('r2', 'ip a', r'^(    inet6 fd\S+):X::1/64 ', r'\1:2::1/64 '))
        assert _lost(_replay(lab, 'final', 'final', edit)) == {'route_r2': 2}

    def test_one_more_address(self, lab, tmp_pub_dir):
        edit = _edit(('r2', 'ip a', r'^(    inet6 )(fd\S+):1::1/64 (.*)$', r'\g<0>\n\1\2:1::99/64 \3'))
        assert _lost(_replay(lab, 'final', 'final', edit)) == {}

    def test_r1_with_its_lan1_address_only(self, lab, tmp_pub_dir):
        """The state of r1 after part 1: its address is paid there."""
        edit = _edit(('r1', 'ip a', r'^    inet6 fd\S+::2/64 scope global $', ''), ('r1', 'ip -6 route', r'^default .*$', ''))
        assert _lost(_replay(lab, 'final', 'final', edit)) == {'route_r1': 0}

    def test_files_with_the_addresses_on_the_wrong_interface(self, lab, tmp_pub_dir):
        edit = _edit(('r1', 'cat /etc/network/interfaces', r'^iface eth0 inet6', 'iface ethX inet6'),
                     ('r1', 'cat /etc/network/interfaces', r'^iface eth1 inet6', 'iface eth0 inet6'),
                     ('r1', 'cat /etc/network/interfaces', r'^iface ethX inet6', 'iface eth1 inet6'),
                     ('m1', 'cat /etc/network/interfaces', r'^iface eth0 inet6', 'iface eth1 inet6'))
        # `cat /etc/network/interfaces.d/*` is empty: left as it is
        only_files = lambda m, c, out: out if c.endswith('/*') else edit(m, c, out)   # noqa: E731
        assert _lost(_replay(lab, 'final', 'final', only_files)) == {'route_persistant_m1': 0, 'route_persistant_r1': 0}
        assert not edit.unused

    def test_files_written_another_way(self, lab, tmp_pub_dir):
        """The IPv6 stanza first, the prefix length on its own line."""
        def edit(machine, command, out):
            if command != 'cat /etc/network/interfaces' or machine not in ('m1', 'r1'):
                return out
            blocks = out.strip().split('\n\n')
            v6 = [re.sub(r'address (\S+)/64', r'address \1\n    netmask 64', b) for b in blocks if 'inet6' in b]
            assert len(v6) == (1 if machine == 'm1' else 2) and all('netmask 64' in b for b in v6)
            return '\n\n'.join(v6 + [b for b in blocks if 'inet6' not in b]) + '\n'
        assert _lost(_replay(lab, 'final', 'final', edit)) == {}


class TestDhcpv6:
    """Part 4: what DHCPv6 brought, not what a hand or part 3 wrote."""

    @staticmethod
    def _without_server(hand_written):
        """No dhcpd on srv (parts 1 to 3 done); pc1 and pc2 resolve m1 when *hand_written* (their resolv.conf
        typed), and pc2 has an address typed by hand."""
        def edit(machine, command, out):
            if machine == 'h3' and command.startswith('python3'):
                probe = json.loads(out)
                probe['dhcp6'] = {'dyn': [], 'fixe': [], 'info': []}
                for ra in probe['ra']:
                    ra.update(managed=False, other=False)
                return json.dumps(probe)
            if (machine == 'srv' and 'pidof dhcpd' in command) or (machine == 'pc2' and 'dhclient6' in command):
                return ''
            if machine == 'pc2' and command == 'ip -j -6 addr show dev eth0':
                assert '"dynamic":true,' in out
                return out.replace('"dynamic":true,', '')
            if machine in ('pc1', 'pc2') and ('resolv.conf' in command or 'getent' in command) and not hand_written:
                return ''
            return out
        return edit

    def test_resolv_conf_written_by_hand(self, lab, tmp_pub_dir):
        lost = _lost(_replay(lab, 'final', 'final', self._without_server(True)))
        assert lost == _lost(_replay(lab, 'final', 'final', self._without_server(False)))
        assert {'dhcp6_pc1_resolv', 'dhcp6_pc1_dns', 'dhcp6_pc2_dns', 'dhcp6_pc2_route'} <= set(lost)
        assert set(lost.values()) == {0} and all(title.startswith('dhcp6_') for title in lost)

    def test_name_in_the_hosts_file(self, lab, tmp_pub_dir):
        """`getent` answers from /etc/hosts too: pc1 has received no DNS server."""
        edit = _edit(('pc1', 'cat /etc/resolv.conf', r'^(search|nameserver) .*\n', ''))
        assert _lost(_replay(lab, 'final', 'final', edit)) == {'dhcp6_pc1_resolv': 0, 'dhcp6_pc1_dns': 0}

    def test_pc2_default_route_without_an_address(self, lab, tmp_pub_dir):
        """The route of pc2 comes with the advertisements of part 3."""
        edit = _edit(('pc2', 'ip -j -6 addr show dev eth0', r'\{"family":"inet6","local":"fd[^}]*\},', ''),
                     ('pc2', 'cat /var/lib/dhcp/dhclient6', r'(?s).+', ''), ('pc2', 'cat /etc/resolv.conf', r'(?s).+', ''),
                     ('pc2', 'timeout 5 getent', r'(?s).+', ''))
        assert set(_lost(_replay(lab, 'final', 'final', edit))) == \
            {'dhcp6_pc2_adresse', 'dhcp6_pc2_route', 'dhcp6_pc2_dns', 'dhcp6_pc2_fixe'}

    @pytest.mark.parametrize('duid', ['', ' ', '-'])
    def test_blank_duid(self, lab, tmp_pub_dir, duid):
        """128 and the lifetime are in the texts: they earn nothing without the DUID."""
        captured = json.loads(json.loads((MOCK / 'untouched.json').read_text())['data'])
        lifetime = str(captured['data']['lease6'])
        grade = _replay(lab, 'untouched', forms={Q_LEASE: {'duid_pc2': duid, 'prefixlen': '128', 'valid': lifetime}})
        assert _totals(grade) == (0, 100)

    @pytest.mark.parametrize('notation', [str.upper, lambda duid: duid.replace(':', '-'),
                                          lambda duid: ':'.join(f'{int(b, 16):x}' for b in duid.split(':'))])
    def test_notations_of_the_duid(self, lab, tmp_pub_dir, notation):
        answers = _replay(lab, 'final', 'final').get_cheat_answers('final')
        duid = json.loads(answers[Q_LEASE])['duid_pc2']
        assert _lost(_replay(lab, 'final', 'final', forms={Q_LEASE: {'duid_pc2': notation(duid)}})) == {}


class TestBlackHole:
    """Part 5: the declared correction is the one in place."""

    NO_CLAMP = [(r, 'nft list ruleset', r'(?s).+', '') for r in ('r1', 'r2')]

    @staticmethod
    def _wan_mtu(lab):
        """`ip link` once the MTU of the operator is set on eth1 of r1 and eth0 of r2."""
        mtu = json.loads(json.loads((MOCK / 'final.json').read_text())['data'])['data']['wan_mtu']
        return [(r, 'ip -j -d link show', rf'("ifname":"{dev}","flags":[^]]*\],"mtu":)1500', rf'\g<1>{mtu}')
                for r, dev in lab.WAN_IFACE.items()]

    def test_answer_alone(self, lab, tmp_pub_dir):
        for fix in (CLAMP, WAN_MTU):
            assert _totals(_replay(lab, 'untouched', forms={Q_FIX: {'correctif': fix}})) == (0, 100)

    def test_no_correction(self, lab, tmp_pub_dir):
        """Pings alone work after part 2; the transfers, which fail then, are left as captured."""
        lost = _lost(_replay(lab, 'final', 'final', _edit(*self.NO_CLAMP)))
        assert lost == {'tn_connectivite': 0, 'tn_config': 0, 'tn_q_correctif': 0}

    def test_clamp_on_one_router(self, lab, tmp_pub_dir):
        assert _lost(_replay(lab, 'final', 'final', _edit(self.NO_CLAMP[0]))) == {}

    def test_mtu_of_the_wan_interfaces(self, lab, tmp_pub_dir):
        edits = [*self.NO_CLAMP, *self._wan_mtu(lab)]
        assert _lost(_replay(lab, 'final', 'final', _edit(*edits), {Q_FIX: {'correctif': WAN_MTU}})) == {}
        assert _lost(_replay(lab, 'final', 'final', _edit(*edits))) == {'tn_q_correctif': 0}

    def test_other_answers(self, lab, tmp_pub_dir):
        for answer in (WAN_MTU, 'net.ipv4.tcp_mtu_probing sur m1 et m2', 'route avec mtu sur m1 et m2', ''):
            assert _lost(_replay(lab, 'final', 'final', forms={Q_FIX: {'correctif': answer}})) == {'tn_q_correctif': 0}

    def test_both_corrections(self, lab, tmp_pub_dir):
        for answer in (CLAMP, WAN_MTU):
            edit = _edit(*self._wan_mtu(lab))
            assert _lost(_replay(lab, 'final', 'final', edit, {Q_FIX: {'correctif': answer}})) == {}


# ---------------------------------------------------------------------------
# forms
# ---------------------------------------------------------------------------

class TestForms:
    def _forms(self, lab, data, seed):
        """{(field, language): [stored values]} of the dropdowns of a project with that seed."""
        data = lab.Data.from_json(data.to_json())
        data.choice_seed = seed
        grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
        grade.reset_before_grade()
        grade.grade()
        forms = {}
        for question in grade.get_questions_ordered():
            if not getattr(question, 'fields', None):
                continue
            for lang, text in dict(question.description).items():
                for match in form_spec.FIELD_RE.finditer(text):
                    chunk = form_spec.parse_field_spec(match[1], match[2])
                    if chunk.kind == 'select':
                        forms[(chunk.name, lang)] = [value for _, value in chunk.options]
        return forms, {k: v for form in grade.get_cheat_answers('final').values() if form.startswith('{')
                       for k, v in json.loads(form).items()}

    def test_dropdowns_are_shuffled(self, lab, data, tmp_pub_dir):
        written, answers = self._forms(lab, data, 0)
        assert len(written) == 2 * 17
        orders = [self._forms(lab, data, seed)[0] for seed in range(1, 13)]
        for (name, lang), values in written.items():
            assert answers[name] in values
            assert all(sorted(o[(name, lang)]) == sorted(values) for o in orders)
            assert all(o[(name, 'fr')] == o[(name, 'en')] for o in orders)   # one order for every language
            assert len({tuple(o[(name, lang)]) for o in orders}) > 1

    def test_the_instructor_texts_print_the_answers(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        answers = grade.get_cheat_answers('final')
        checked = 0
        for question in grade.get_questions_ordered():
            if not getattr(question, 'fields', None):
                continue
            for lang in ('fr', 'en'):
                text = _text(question.description, lang)
                printed, labels = form_spec.FIELD_RE.sub('', text), {}
                for match in form_spec.FIELD_RE.finditer(text):
                    labels[match[1]] = {v: label for label, v in form_spec.parse_field_spec(match[1], match[2]).options or ()}
                for name, value in json.loads(answers[question.question_hash]).items():
                    assert labels[name].get(value, value) in printed, (name, lang)
                    checked += 1
        assert checked > 60


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------

def _all_texts(grade, ns, lang='fr'):
    texts = [('informations', _text(ns.informations, lang))]
    for q in grade.get_questions_ordered():
        texts.append((_text(q.title, lang), _text(q.description, lang)))
    for e in grade.get_grade_list():
        texts.append((str(e.title), _text(e.description, lang) if e.description else ''))
    return texts


def _instructor_literals():
    """The literals of the tr() calls inside instructor() (the texts strip-instructor removes)."""
    literals = []
    for node in ast.walk(ast.parse(_LAB_PATH.read_text())):
        if isinstance(node, ast.Call) and getattr(node.func, 'id', '') == 'instructor':
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and getattr(sub.func, 'id', '') == 'tr' and sub.args \
                        and isinstance(sub.args[0], ast.Constant):
                    literals.append(sub.args[0].value)
    return literals


class TestTexts:
    def test_hashes_and_fragments(self, lab, data, tmp_pub_dir):
        g0, ns0 = _simulate(lab, data, tmp_pub_dir, instructor_mode=False)
        g1, ns1 = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        assert [q.question_hash for q in g0.get_questions_ordered()] == [q.question_hash for q in g1.get_questions_ordered()]
        assert len(g1.get_questions_ordered()) == 20
        assert not any(has_solution(t) for _, t in _all_texts(g0, ns0))
        with_fragment = [w for w, t in _all_texts(g1, ns1) if has_solution(t)]
        assert len(with_fragment) >= 15 and 'informations' not in with_fragment

    def test_texts_are_formatted(self, lab, data, tmp_pub_dir):
        g1, ns1 = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        for where, text in _all_texts(g1, ns1):
            assert "{'" not in text, where
            assert not re.search(r"(?<!\{)\{[a-z_0-9]+\}(?!\})", text), where
            assert '@@{' not in text or where != 'informations'
            markdown_to_html(text, show_instructor=True)
            markdown_to_html(text, show_instructor=False)
        # the course is numbered by the SRE.informations markers, resolved by save_lab_info()
        from SRE.informations import resolve_informations
        resolved, numbering = resolve_informations(ns1.informations)
        informations = _text(resolved)
        for section in ('## <a id="ndp"></a>7. La découverte de voisins', '## <a id="dhcpv6"></a>9. DHCPv6',
                        '## <a id="mtu"></a>12. MTU', '## <a id="troubleshooting"></a>16. '):
            assert section in informations
        assert 'Plan du TP' not in informations   # the summary of the questions is in the first question
        assert [s.number for s in numbering.sections('fr') if s.level == 1] == [str(i) for i in range(1, 17)]
        assert '- [9. DHCPv6](#dhcpv6)' in informations and '(section [9](#dhcpv6))' in informations

    def test_student_texts_never_show_the_operator_mtu(self, lab, data, tmp_pub_dir):
        """The same project rendered with two MTU values gives the same student texts (the MTU
        is what the students measure); the instructor texts do change."""
        texts = {}
        for mtu in (lab.MTU_CHOICES[0], lab.MTU_CHOICES[-1]):
            variant = lab.Data.from_json(data.to_json())
            variant.wan_mtu = mtu
            for mode in (False, True):
                grade, ns = _simulate(lab, variant, tmp_pub_dir, instructor_mode=mode)
                texts[(mtu, mode)] = [_text(q.description) for q in grade.get_questions_ordered()] + [_text(ns.informations)]
        assert texts[(lab.MTU_CHOICES[0], False)] == texts[(lab.MTU_CHOICES[-1], False)]
        assert texts[(lab.MTU_CHOICES[0], True)] != texts[(lab.MTU_CHOICES[-1], True)]

    def test_form_fields_are_well_formed(self, lab, data, tmp_pub_dir):
        g1, _ = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        fields = 0
        for q in g1.get_questions_ordered():
            for m in re.finditer(r'@@\{([^:}]+):([^}]*)\}@@', _text(q.description)):
                fields += 1
                assert '}' not in m.group(2)
        assert fields > 30

    def test_translations(self, lab, data, tmp_pub_dir):
        """The texts are French with every one translated in _TRANSLATIONS['en'] (the markup kept: checked for
        every lab of the directory by test_draft_misc_translations.py); the dropdown answers printed by the
        instructor texts take the labels of the English forms."""
        import check_sre_translations as cst
        assert set(lab._TRANSLATIONS) == {'en'} and lab.default_language == 'fr'
        english = lab._TRANSLATIONS['en']
        assert set(english) == cst.get_tr_strings(ast.parse(_LAB_PATH.read_text())) and all(english.values())
        # the instructor texts: 20 of the 24 literals inside instructor(), the three verdicts of question 5.4
        # and the end of its expected answer aside
        assert sum(v.lstrip().startswith(('**Solution.**', '**For the instructor.**', '**Answers.**', '**Expected.**'))
                   for v in english.values()) == 20 and len(set(_instructor_literals())) == 24
        assert lab.title.resolve('en') == "IPv6: addressing, static routing, SLAAC, DHCPv6, MTU and 6in4 tunnel"
        assert lab.NetScheme.trou_noir._sre_state_description.resolve('en').startswith('PMTUD black hole')
        forms = "\n".join(english.values())
        assert all(f"{label}>>>{option}" in forms for option, label in lab.ANSWERS_EN.items())
        g1, ns1 = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        for q in g1.get_questions_ordered():
            fr, en = _text(q.description, 'fr'), _text(q.description, 'en')
            assert fr != en and has_solution(fr) == has_solution(en), _text(q.title)
            outside_forms = re.sub(r'@@\{.*?\}@@', '', en)
            assert not [o for o in lab.ANSWERS_EN if o in outside_forms], _text(q.title)
            assert form_spec.form_fields(fr) == form_spec.form_fields(en), _text(q.title)
        for where, text in _all_texts(g1, ns1, 'en'):
            assert "{'" not in text and not re.search(r"(?<!\{)\{[a-z_0-9]+\}(?!\})", text), where
            markdown_to_html(text, show_instructor=True)

    def test_strip_instructor(self, lab, data, tmp_pub_dir, tmp_path):
        from strip_instructor import strip_source
        result = strip_source(_LAB_PATH.read_bytes())
        assert result.calls >= 20 and result.warnings == []
        stripped = tmp_path / 'ipv6_stripped.py'
        stripped.write_bytes(result.data)
        spec = importlib.util.spec_from_file_location('ipv6_lab_stripped', stripped)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        kept, literals = module._TRANSLATIONS['en'], set(_instructor_literals())
        assert not set(kept) & literals
        assert len(kept) == len(lab._TRANSLATIONS['en']) - len(literals)
        grade, _ = _simulate(module, data, tmp_pub_dir, instructor_mode=True)
        assert _totals(grade) == (100, 100)
        assert not any(has_solution(_text(q.description)) for q in grade.get_questions_ordered())


class TestStripped:
    def test_no_solution_is_left(self):
        """The file given without its solutions: neither a state, nor its commands, nor an answer."""
        from strip_instructor import strip_source
        source = _LAB_PATH.read_bytes()
        stripped = strip_source(source, full=True).data.decode()
        for gone in ('instructor(tr(', 'cheat_answers', 'def final', 'def solve_part', 'scope global | grep mngtmpaddr',
                     'type sit local {local}', 'dhclient -6 -D LL -1', '"msg1": "SOLICIT"'):
            assert gone in source.decode() and gone not in stripped, gone
