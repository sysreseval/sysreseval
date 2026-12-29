"""Offline tests of the third static routing lab (lab/sre/_DRAFT_misc/static_routing3.py, FRR and vtysh): the
draws and the address plan, the topology with the hidden copy of the bfd site, what `initial` gives (FRR on the
routers to configure, the image's vtysh.conf kept on cfg_r1, the kernel routes of rib_r1, the six faults of part
8), the solve states (each touches its site only, FRR through vtysh), the multi-pass grading contract with
synthetic outputs (nothing done: 0, everything: 100, each part alone, each part missing, wrong solutions: kernel
routes left, configurations not saved, far routes without recursion, ECMP without the hash policy, the per-daemon
save, forwarding fixed by sysctl), the gate of the hidden copy and the thresholds of its ping series, the
questions and their fixed hashes, a course that holds no value of the instance, and the live captures graded
again: the states, wrong configurations that must lose their elements, other right ones that must lose nothing.

No Docker: a model of the eight sites answers every command the grading registers, from one flag per site
(done or not).  The shapes of its outputs are those captured live on 2026-12-16 in the probe of the lab
(tests/mock_data/frr/static3_*, tests/mock_data/static_routes/static3_*).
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
from SRE.informations import resolve_informations
from SRE.instructor_text import set_instructor_context, unwrap_instructor

_REPO = Path(__file__).resolve().parents[2]          # tests/lab/<this file>
sys.path.insert(0, str(_REPO / 'lib'))

from policy_routing import ROUTE_TABLES_CMD  # noqa: E402
from static_routes import SYSCTL_FILES_CMD  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'static_routing3.py'
SITES = ('cli', 'rib', 'flt', 'rec', 'ecmp', 'bfd', 'cfg', 'fix')
POINTS = {'part1': 10, 'part2': 12, 'part3': 10, 'part4': 12, 'part5': 12, 'part6': 16, 'part7': 10, 'part8': 18}
PART_OF = {site: f"part{n}" for n, site in enumerate(SITES, start=1)}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('static_routing3_lab_under_test', _LAB_PATH)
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


def _state_ops(ns, name):
    """{(step, machine): [ops]} registered by the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault((step, machine), []).extend(op_list)
    return ops


def _cmds(ops, machine, step=1):
    return [str(op) for op in ops.get((step, machine), []) if isinstance(op, str)]


def _files(ops, machine, step=1):
    return {op.filename: (op.content.decode() if isinstance(op.content, bytes) else op.content)
            for op in ops.get((step, machine), []) if not isinstance(op, str) and hasattr(op, 'filename')}


# ---------------------------------------------------------------------------
# a model of the eight sites
# ---------------------------------------------------------------------------


def _a(x):
    return str(x).split('/')[0]


def _dst(dst):
    dst = str(dst)
    return "default" if dst == "0.0.0.0/0" else (_a(dst) if dst.endswith('/32') else dst)


def _connected(dev, net):
    return {"dst": str(net), "dev": dev, "protocol": "kernel", "scope": "link", "prefsrc": "x", "flags": []}


def _frr(dst, gw, dev="eth0"):
    """A route of FRR in the kernel (``ip -j route``, FRR 10.3)."""
    return {"dst": _dst(dst), "nhid": 10, "gateway": _a(gw), "dev": dev, "protocol": "static", "metric": 20,
            "flags": []}


def _frr_multipath(dst, gateways):
    return {"dst": _dst(dst), "nhid": 45, "protocol": "static", "metric": 20, "flags": [],
            "nexthops": [{"gateway": _a(g), "dev": f"eth{i}", "weight": 1, "flags": []} for i, g in enumerate(gateways)]}


def _frr_null(kind, dst):
    return {"type": kind, "dst": _dst(dst), "protocol": "static", "metric": 20, "flags": []}


def _by_hand(dst, gw, dev="eth0"):
    """A route added with ``ip route add`` (``proto boot``: no protocol key)."""
    return {"dst": _dst(dst), "gateway": _a(gw), "dev": dev, "flags": []}


def _ping(dest, ok=True, error=None):
    """A ping output: replies, or one ICMP error (from, message), or silence."""
    lines = [f"PING {_a(dest)} ({_a(dest)}) 56(84) bytes of data."]
    if ok:
        lines.append(f"64 bytes from {_a(dest)}: icmp_seq=1 ttl=63 time=0.4 ms")
        summary = "1 packets transmitted, 1 received, 0% packet loss, time 0ms"
    elif error:
        lines.append(f"From {_a(error[0])} icmp_seq=1 {error[1]}")
        summary = "1 packets transmitted, 0 received, +1 errors, 100% packet loss, time 0ms"
    else:
        summary = "1 packets transmitted, 0 received, 100% packet loss, time 0ms"
    return "\n".join(lines + ["", f"--- {_a(dest)} ping statistics ---", summary, ""])


def _series(lost, slow, count=90):
    lines = [f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time={25.0 if i < slow else 0.5} ms"
             for i in range(count - lost)]
    return "\n".join(lines + [f"{count} packets transmitted, {count - lost} received, time 9000ms"])


def _config(hostname, *lines):
    """An FRR configuration as ``write memory`` saves it (FRR 10.3)."""
    return "\n".join(["frr version 10.3", "frr defaults traditional", f"hostname {hostname}", "no ipv6 forwarding",
                      "service integrated-vtysh-config", "!", *lines, "!", "end", ""])


def _running(config):
    return "Building configuration...\n\nCurrent configuration:\n!\n" + config


def _candidates(prefix, routes):
    """``show ip route PREFIX json``: *routes* = [(nexthop, distance, selected)]."""
    if not routes:
        return "{}"
    return json.dumps({str(prefix): [
        {"prefix": str(prefix), "protocol": "static", "distance": dist,
         **({"selected": True, "installed": True} if selected else {}),
         "nexthops": [{"ip": str(nh), "interfaceName": "eth0", "active": True, "fib": True}]}
        for nh, dist, selected in routes]})


class Model:
    """Answers every command of the grading for a project where the sites of *done* are solved.  Its
    dictionaries may be changed before the grading to play a wrong solution."""

    def __init__(self, lab, data, done, series=(8, 30)):
        self.lab, self.d, self.p, self.done = lab, data, lab.Plan(data), set(done)
        self.series = series
        self._build()

    def ok(self, site):
        return site in self.done

    def _build(self):
        lab, d, p, ip = self.lab, self.d, self.p, self.p.ip
        self.tables, self.conf, self.run, self.addrs, self.pings, self.ping1 = {}, {}, {}, {}, {}, {}
        self.candidates, self.sysctls, self.files, self.gets, self.peers, self.cat = {}, {}, {}, {}, {}, {}
        # part 1
        done = self.ok('cli')
        isp, lan, lo = ip('cli_isp', 'cli_up').ip, ip('cli_r1', 'cli_lan'), p.cli_loopback
        self.tables['cli_r1'] = [_connected("eth0", p.subnet('cli_up'))] + ([_frr("0.0.0.0/0", isp)] if done else [])
        self.addrs[('cli_r1', 'eth1')] = [(_a(lan), 24)] if done else []
        self.addrs[('cli_r1', 'lo')] = [("127.0.0.1", 8)] + ([(_a(lo), 32)] if done else [])
        self.conf['cli_r1'] = _config('cli_r1', *(
            ["interface eth0", f" description {p.cli_circuit}", "exit", "!", "interface eth1",
             f" ip address {lan}", "exit", "!", "interface lo", f" ip address {lo}", "exit", "!",
             f"ip route 0.0.0.0/0 {isp}"] if done else []))
        self.pings[('cli_h1', _a(p.server('cli')))] = done
        # part 2
        done = self.ok('rib')
        a, b = ip('rib_a', 'rib_la').ip, ip('rib_b', 'rib_lb').ip
        r1_lan, r1_la = ip('rib_r1', 'rib_lan').ip, ip('rib_r1', 'rib_la').ip
        self.tables['rib_r1'] = [_connected("eth0", p.subnet('rib_lan'))] + (
            [_frr(p.rib_n1, a, "eth1"), _frr(p.rib_n2, b, "eth2"), _frr("0.0.0.0/0", a, "eth1"),
             _frr_null('blackhole', p.rib_summary), _frr_null('unreachable', p.rib_n3)] if done else
            [_by_hand(p.rib_n1, a, "eth1"), _by_hand(p.rib_n2, b, "eth2"), _by_hand("0.0.0.0/0", a, "eth1")])
        self.conf['rib_r1'] = _config('rib_r1', *(
            [f"ip route 0.0.0.0/0 {a}", f"ip route {p.rib_n1} {a}", f"ip route {p.rib_n2} {b}",
             f"ip route {p.rib_summary} blackhole", f"ip route {p.rib_n3} reject"] if done else []))
        for host in (p.lan_host(p.rib_n1), p.lan_host(p.rib_n2), p.server('rib')):
            self.pings[('rib_h1', _a(host))] = True          # the kernel routes reach them too: the grading gates
        self.ping1[('rib_h1', _a(p.rib_unused_host))] = (_ping(p.rib_unused_host, False) if done else
                                                         _ping(p.rib_unused_host, False, (r1_la, 'Time to live exceeded')))
        n3 = p.lan_host(p.rib_n3)
        self.ping1[('rib_h1', _a(n3))] = (_ping(n3, False, (r1_lan, 'Destination Host Unreachable')) if done else
                                          _ping(n3, False, (a, 'Destination Net Unreachable')))
        # part 3
        done = self.ok('flt')
        isp1, isp2 = ip('flt_isp1', 'flt_u1').ip, ip('flt_isp2', 'flt_u2').ip
        self.tables['flt_r1'] = [_connected("eth0", p.subnet('flt_lan'))] + (
            [_frr("0.0.0.0/0", isp1, "eth1")] if done else [])
        self.candidates[('flt_r1', '0.0.0.0/0')] = _candidates(
            "0.0.0.0/0", [(isp1, 1, True), (isp2, d.flt_distance, False)] if done else [])
        self.conf['flt_r1'] = _config('flt_r1', *(
            [f"ip route 0.0.0.0/0 {isp1}", f"ip route 0.0.0.0/0 {isp2} {d.flt_distance}"] if done else []))
        self.pings[('flt_h1', _a(ip('flt_srv', 'flt_net')))] = done
        # part 4
        done = self.ok('rec')
        loopback, p2 = p.rec_loopback.ip, ip('rec_p2', 'rec_l2').ip
        self.tables['rec_r1'] = [_connected("eth0", p.subnet('rec_l1'))] + (
            [_frr(f"{loopback}/32", p2, "eth1")] + [_frr(net, p2, "eth1") for net in p.rec_far_nets] if done else [])
        self.conf['rec_r1'] = _config('rec_r1', *(
            [f"ip route {net} {loopback}" for net in p.rec_far_nets] + [f"ip route {loopback}/32 {p2}"]
            if done else []))
        for net in p.rec_far_nets:
            self.pings[('rec_r1', _a(p.lan_host(net)))] = done
        # part 5
        done = self.ok('ecmp')
        ea, eb = ip('ecmp_a', 'ecmp_la').ip, ip('ecmp_b', 'ecmp_lb').ip
        far = p.subnet('ecmp_far')
        self.tables['ecmp_r1'] = [_connected("eth0", p.subnet('ecmp_la'))] + (
            [_frr_multipath(far, [ea, eb])] if done else [])
        self.conf['ecmp_r1'] = _config('ecmp_r1', *([f"ip route {far} {ea}", f"ip route {far} {eb}"] if done else []))
        self.sysctls['ecmp_r1'] = {lab.ECMP_SYSCTL: "1" if done else "0"}
        self.files[('ecmp_r1', SYSCTL_FILES_CMD)] = f"{lab.ECMP_SYSCTL} = 1\n" if done else ""
        srv = _a(ip('ecmp_srv', 'ecmp_far'))
        for port in lab.ECMP_FLOWS:
            self.gets[('ecmp_r1', srv, port)] = (eb if done and port % 2 else ea) if done else None
        # part 6
        done = self.ok('bfd')
        for r, other, lan, c_net in (('bfd_r1', 'bfd_r2', p.bfd_lan2, 'bfd_c2'), ('bfd_r2', 'bfd_r1', p.bfd_lan1,
                                                                                  'bfd_c1')):
            primary, backup = ip(other, c_net).ip, ip(other, 'bfd_b12').ip
            self.conf[r] = _config(r, *(
                ["bfd", " profile lab", f"  detect-multiplier {d.bfd_multiplier}",
                 f"  transmit-interval {d.bfd_interval}", f"  receive-interval {d.bfd_interval}", " exit", " !",
                 "exit", "!", f"ip route {lan} {primary} bfd profile lab", f"ip route {lan} {backup} 200"]
                if done else []))
            self.peers[r] = json.dumps([{"peer": str(primary), "status": "up", "receive-interval": d.bfd_interval,
                                         "transmit-interval": d.bfd_interval,
                                         "detect-multiplier": d.bfd_multiplier}]) if done else "[]"
            self.candidates[(r, str(lan))] = _candidates(lan, [(primary, 1, True), (backup, 200, False)] if done
                                                         else [])
        # part 7
        done = self.ok('cfg')
        x = ip('cfg_x', 'cfg_l1').ip
        self.tables['cfg_r1'] = [_connected("eth0", p.subnet('cfg_l1'))] + (
            [_frr(p.cfg_a, x), _frr(p.cfg_b, x)] if done else [])
        self.conf['cfg_r1'] = _config('cfg_r1', *([f"ip route {p.cfg_a} {x}", f"ip route {p.cfg_b} {x}"]
                                                  if done else []))
        self.cat[('cfg_r1', "cat /etc/frr/vtysh.conf")] = (lab.INTEGRATED if done else "no " + lab.INTEGRATED) + "\n"
        self.cat[('cfg_r1', "ls /etc/frr")] = ("daemons\nfrr.conf\nfrr.conf.sav\nsupport_bundle_commands.conf\n"
                                              "vtysh.conf\n")
        # part 8
        done = self.ok('fix')
        lan1, lan2, lan3 = p.subnet('fix_lan1'), p.subnet('fix_lan2'), p.subnet('fix_lan3')
        r1_l12, r2_l12 = ip('fix_r1', 'fix_l12').ip, ip('fix_r2', 'fix_l12').ip
        r2_l23, r3_l23 = ip('fix_r2', 'fix_l23').ip, ip('fix_r3', 'fix_l23').ip
        h3 = ip('fix_h3', 'fix_lan3').ip
        self.sysctls['fix_r2'] = {"net.ipv4.ip_forward": "1" if done else "0"}
        self.conf['fix_r1'] = _config('fix_r1', f"ip route {lan2} {r2_l12}",
                                      f"ip route {lan3} {r2_l12 if done else r3_l23}")
        self.conf['fix_r2'] = _config('fix_r2', *(([] if done else ["no ip forwarding"])
                                                  + [f"ip route {lan1} {r1_l12}", f"ip route {lan3} {r3_l23}"]
                                                  + ([] if done else [f"ip route {h3}/32 Null0"])))
        self.conf['fix_r3'] = _config('fix_r3', *(([] if done else ["interface eth0", " shutdown", "exit", "!"])
                                                  + [f"ip route {lan2} {r2_l23}",
                                                     f"ip route {lan1} {r2_l23}" + ("" if done else " eth0")]))
        self.tables['fix_r1'] = [_frr(lan2, r2_l12, "eth1")] + ([_frr(lan3, r2_l12, "eth1")] if done else [])
        self.tables['fix_r2'] = ([_frr(lan1, r1_l12, "eth1")] if done else [_by_hand(lan1, p.fix_bad_gateway, "eth1"),
                                                                           _frr_null('blackhole', f"{h3}/32")]) \
            + [_frr(lan3, r3_l23, "eth2")]
        self.tables['fix_r3'] = [_frr(lan2, r2_l23, "eth1")] + ([_frr(lan1, r2_l23, "eth1")] if done else [])
        self.cat[('fix_r3', "ip -j link show dev eth0")] = json.dumps(
            [{"ifname": "eth0", "flags": ["BROADCAST", "MULTICAST"] + (["UP", "LOWER_UP"] if done else [])}])
        hosts = (ip('fix_h1', 'fix_lan1').ip, ip('fix_h2', 'fix_lan2').ip, h3)
        for src in ('fix_h1', 'fix_h2', 'fix_h3'):
            for dest in hosts:
                self.pings[(src, str(dest))] = done
        # the running configurations are the saved ones unless a test says otherwise
        self.run = {m: _running(text) for m, text in self.conf.items()}

    def unsaved(self, machine):
        """The configuration of *machine* typed but never saved: its frr.conf is the one of `initial`."""
        self.conf[machine] = f"frr defaults traditional\nhostname {machine}\n!\n"

    def __call__(self, machine, command, step=1):
        if command == ROUTE_TABLES_CMD:
            return json.dumps(self.tables.get(machine, [])), 0
        m = re.fullmatch(r"ip -j route get (\S+) ipproto udp sport (\d+) dport 53 2>/dev/null", command)
        if m:
            gw = self.gets.get((machine, m.group(1), int(m.group(2))))
            return json.dumps([{"dst": m.group(1), "gateway": str(gw), "dev": "eth0", "flags": [], "cache": []}]), 0
        m = re.fullmatch(r"ping -n -c (\d+) -i 0\.3 -W 2 (?:-I (\S+) )?(\S+)", command)
        if m:
            dest = m.group(3)
            if m.group(1) == '1':
                return self.ping1[(machine, dest)], 1
            ok = self.pings[(machine, dest)]
            return _ping(dest, ok), (0 if ok else 1)
        m = re.fullmatch(r"ip -j -4 addr show dev (\S+)", command)
        if m:
            addrs = self.addrs[(machine, m.group(1))]
            return json.dumps([{"ifname": m.group(1), "addr_info": [{"family": "inet", "local": a, "prefixlen": n}
                                                                    for a, n in addrs]}]), 0
        if command.startswith("sysctl -e "):
            values = self.sysctls[machine]
            return "".join(f"{name} = {values[name]}\n" for name in command.split()[2:]), 0
        if (machine, command) in self.files:
            return self.files[(machine, command)], 0
        if (machine, command) in self.cat:
            return self.cat[(machine, command)], 0
        if command == 'vtysh -c "show running-config"':
            return self.run[machine], 0
        if command == "cat /etc/frr/frr.conf":
            return self.conf[machine], 0
        if command == 'vtysh -c "show bfd peers json"':
            return self.peers[machine], 0
        m = re.fullmatch(r'vtysh -c "show ip route (\S+) json"', command)
        if m:
            return self.candidates[(machine, m.group(1))], 0
        if machine.endswith('_h'):
            if command.startswith("printf %s ") or command.startswith("setsid -f "):
                return "", 0
            if command.startswith("ping -n -c 90 "):
                lost, slow = self.series
                return _series(lost, slow), 0
        raise AssertionError(f"command not modelled: {machine}: {command}")


def _grade_with(lab, data, model):
    """Multi-pass grade() like run_tests(), the commands answered by *model*: returns the grade."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    while grade.step <= grade.max_step:
        grade.reset_before_grade()
        grade.grade()
        grade.step += 1
        for (machine, step), cmds in grade.get_tests().items():
            if step == grade.step:
                for key in list(cmds):
                    cmds[key] = model(machine, key[0], step)
    return grade


def _simulate(lab, data, done, **model_options):
    return _grade_with(lab, data, Model(lab, data, done, **model_options))


def _parts(grade):
    totals = {}
    for e in grade.get_grade_list():
        totals[str(e.grade_part)] = totals.get(str(e.grade_part), 0) + e.grade
    return totals


def _totals(grade):
    regular = sum(e.grade for e in grade.get_grade_list() if not e.bonus)
    bonus = sum(e.grade for e in grade.get_grade_list() if e.bonus)
    return regular, bonus


def _lost(grade, part=None):
    """The points lost per element (of the grade part *part* only when it is given)."""
    return {str(e.title): e.max_grade - e.grade for e in grade.get_grade_list()
            if e.grade != e.max_grade and (part is None or str(e.grade_part) == part)}


# ---------------------------------------------------------------------------
# data and topology
# ---------------------------------------------------------------------------


def test_draws_and_plan(lab):
    for _ in range(300):
        d = lab.Data.generate()
        p = lab.Plan(d)
        blocks = [p.block(site) for site in lab.SITES]
        assert len(set(blocks)) == 8 and all(b.subnet_of(IPv4Network("10.0.0.0/8")) for b in blocks)
        # every network of a site is in its block, and the networks of a site never overlap
        for site in lab.SITES:
            nets = [p.subnet(n) for n in dict.fromkeys(n for ns in lab.IFACES.values() for n in ns)
                    if lab.site_of(n) == site]
            nets = list(dict.fromkeys(nets))
            assert all(n.subnet_of(p.block(site)) for n in nets)
            assert not any(x.overlaps(y) for i, x in enumerate(nets) for y in nets[i + 1:])
        # part 1: cli_r1's LAN address is not cli_h1's
        assert p.ip('cli_r1', 'cli_lan') != p.ip('cli_h1', 'cli_lan')
        assert 10000 <= d.cli_circuit <= 99999 and p.cli_loopback.network.prefixlen == 32
        # part 2: three distinct networks outside the block of the customers, three customers + the unused /24
        assert len({p.rib_n1, p.rib_n2, p.rib_n3}) == 3
        assert sorted(p.rib_customers + [p.rib_unused]) == list(p.rib_summary.subnets(new_prefix=24))
        assert not any(n.overlaps(p.rib_summary) for n in (p.rib_n1, p.rib_n2, p.rib_n3, p.lan('rib')))
        assert p.rib_unused_host.ip in p.rib_unused
        # part 3: a distance that is no example of the course (200) and below the BFD backup's
        assert 110 <= d.flt_distance <= 190
        # part 4 and 7: two distinct networks each
        assert len(set(p.rec_far_nets)) == 2 and p.cfg_a != p.cfg_b
        assert not any(n.overlaps(p.subnet('rec_core')) for n in p.rec_far_nets)
        # part 6: timers outside the defaults of the course (300 ms x 3) and of its example (50 ms x 6)
        assert d.bfd_interval in (100, 150, 200) and 3 <= d.bfd_multiplier <= 5


def test_data_round_trip(lab, data):
    again = lab.Data.from_json(data.to_json())
    assert lab.Plan(again).rib_summary == lab.Plan(data).rib_summary and again.cli_circuit == data.cli_circuit


def test_two_instances_differ(lab):
    """Rule 16: what a student configures or types differs from one instance to the next."""
    d1, d2 = lab.Data.generate(), lab.Data.generate()
    while d2.base == d1.base:
        d2 = lab.Data.generate()
    p1, p2 = lab.Plan(d1), lab.Plan(d2)
    assert p1.ip('cli_r1', 'cli_lan') != p2.ip('cli_r1', 'cli_lan') and p1.rib_summary != p2.rib_summary
    assert p1.rec_loopback != p2.rec_loopback and p1.cfg_a != p2.cfg_a


def test_topology_and_hidden_copy(lab, data, tmp_pub_dir):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    machines = set(ns.get_machine_names())
    hidden = {m for m, spec in lab._MACHINE_SPECS.items() if spec.get('hidden')}
    assert hidden == {'bfd_r1_h', 'bfd_r2_h', 'bfd_carrier_h'} and len(machines) == 31 + 3
    assert all(lab._MACHINE_SPECS[m]['allow_connection'] is False for m in hidden)
    for net in ('bfd_c1', 'bfd_c2', 'bfd_b12'):
        assert lab._TOPOLOGY[f"{net}_h"] == {f"{m}_h": i for m, i in lab._TOPOLOGY[net].items()}
    frr = {m for m, spec in lab._MACHINE_SPECS.items() if 'netdev13' in spec.get('image', '')}
    assert frr == set(lab.FRR_ROUTERS) | {'bfd_r1_h', 'bfd_r2_h'}
    assert {m for site in lab.SITES for m in lab.TO_CONFIGURE[site]} == set(lab.FRR_ROUTERS)
    specs = lab.NetScheme._network_specs
    assert specs['bfd_c1']['mode'] == specs['bfd_c2']['mode'] == 'cable-hub'
    assert specs['cli_up']['mode'] == 'cable' and 'flt_net' not in specs and specs['bfd_b12']['color'] == 'orange'
    assert ns.get_weight() == 13 * 6 + 21


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


def test_initial(lab, data, tmp_pub_dir):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    p, ip = lab.Plan(data), lab.Plan(data).ip
    ops = _state_ops(ns, 'initial')
    # /proc/sys writable everywhere, forwarding on the routers only
    assert any("mount -o rw,remount /proc/sys" in c for c in _cmds(ops, 'ecmp_r1'))
    assert "sysctl -w net.ipv4.ip_forward=0" in _cmds(ops, 'cli_h1')
    assert "sysctl -w net.ipv4.ip_forward=1" in _cmds(ops, 'rec_p2')
    # FRR on every router to configure, started at step 2; integrated configuration but on cfg_r1
    for m in lab.FRR_ROUTERS + ('bfd_r1_h', 'bfd_r2_h'):
        files = _files(ops, m)
        assert "systemctl start frr" in _cmds(ops, m, step=2)
        assert files['/etc/frr/frr.conf'].startswith("frr defaults traditional\n")
        assert ("bfdd=yes" in files['/etc/frr/daemons']) == m.startswith('bfd_')
        assert files.get('/etc/frr/vtysh.conf') == (None if m == 'cfg_r1' else lab.FRR_VTYSH_CONF)
    # part 1: eth1 of cli_r1 has no address
    assert not any("dev eth1" in c for c in _cmds(ops, 'cli_r1'))
    # part 2: the three routes added by hand
    a = ip('rib_a', 'rib_la').ip
    assert f"ip route add default via {a}" in _cmds(ops, 'rib_r1')
    assert f"ip route add {p.rib_summary} via {ip('rib_r1', 'rib_la').ip}" in _cmds(ops, 'rib_a')
    # part 8: the faults
    conf = {m: _files(ops, m)['/etc/frr/frr.conf'] for m in ('fix_r1', 'fix_r2', 'fix_r3')}
    assert "no ip forwarding" in conf['fix_r2'] and f"{ip('fix_h3', 'fix_lan3').ip}/32 Null0" in conf['fix_r2']
    assert "interface eth0\n shutdown\n" in conf['fix_r3']
    assert f"ip route {p.subnet('fix_lan1')} {ip('fix_r2', 'fix_l23').ip} eth0" in conf['fix_r3']
    assert f"ip route {p.subnet('fix_lan3')} {ip('fix_r3', 'fix_l23').ip}" in conf['fix_r1']
    assert f"ip route add {p.subnet('fix_lan1')} via {p.fix_bad_gateway.ip}" in _cmds(ops, 'fix_r2')
    assert not any("default" in c for c in _cmds(ops, 'fix_r1'))     # resolve-via-default would hide fault 3
    # the hidden copy
    assert f"ip addr add {ip('bfd_r1', 'bfd_c1')} dev eth0" in _cmds(ops, 'bfd_r1_h')
    assert "ip link set eth0 master br0" in " ".join(_cmds(ops, 'bfd_carrier_h'))


@pytest.mark.parametrize('n, site', list(enumerate(SITES, start=1)))
def test_each_solve_state_touches_its_site_only(lab, data, tmp_pub_dir, n, site):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    ops = _state_ops(ns, f'solve_part{n}')
    assert ops and {lab.site_of(m) for _step, m in ops} == {site}
    assert set(_state_ops(ns, 'final')) >= set(ops)
    # FRR is configured through vtysh and saved; the only ip route commands delete routes added by hand
    commands = [c for key in ops for c in _cmds(ops, key[1], key[0])]
    assert any(c.startswith("vtysh ") and c.endswith("-c 'write memory'") for c in commands)
    assert not any(c.startswith("ip route add") for c in commands)


def test_solution_of_part7_keeps_route_b_in_the_file(lab, data, tmp_pub_dir, tmp_path):
    """The sed of the solve state puts route B under route A in an frr.conf as vtysh writes it."""
    import subprocess
    p = lab.Plan(data)
    x = p.ip('cfg_x', 'cfg_l1').ip
    sed = [c for c in lab.NetScheme(data=data, running_lab_name=_running_name()).solution_commands(7)['cfg_r1']
           if c.startswith("sed -i ")][0]
    conf = tmp_path / "frr.conf"
    conf.write_text(_config('cfg_r1', f"ip route {p.cfg_a} {x}"))
    script = sed.replace("/etc/frr/frr.conf", str(conf))
    gnu = subprocess.run(["sh", "-c", "sed --version"], capture_output=True, text=True).returncode == 0
    if not gnu:
        pytest.skip("GNU sed only (the machines of the lab)")
    subprocess.run(["sh", "-c", script], check=True)
    lines = conf.read_text().splitlines()
    assert lines[lines.index(f"ip route {p.cfg_a} {x}") + 1] == f"ip route {p.cfg_b} {x}"


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


def test_untouched_is_zero(lab, data, tmp_pub_dir):
    grade = _simulate(lab, data, set())
    assert _totals(grade) == (0, 0), {k: v for k, v in _parts(grade).items() if v}


def test_everything_gives_the_maximum(lab, data, tmp_pub_dir):
    grade = _simulate(lab, data, set(SITES))
    assert _totals(grade) == (100, 0) and _lost(grade) == {}
    assert _parts(grade) == POINTS


@pytest.mark.parametrize('site', SITES)
def test_each_part_alone_and_missing(lab, data, tmp_pub_dir, site):
    alone = _parts(_simulate(lab, data, {site}))
    expected = POINTS[PART_OF[site]]
    assert alone[PART_OF[site]] == expected and sum(alone.values()) == expected
    missing = _simulate(lab, data, set(SITES) - {site})
    assert sum(_parts(missing).values()) == 100 - expected and _parts(missing)[PART_OF[site]] == 0


def test_the_copy_runs_only_with_tracked_routes(lab, data, tmp_pub_dir):
    grade = _simulate(lab, data, set())
    assert max(step for _m, step in grade.get_tests()) == 1
    grade = _simulate(lab, data, {'bfd'})
    steps = {(m, step) for m, step in grade.get_tests()}
    assert {('bfd_r1_h', 2), ('bfd_r2_h', 2), ('bfd_carrier_h', 3), ('bfd_r1_h', 4)} <= steps
    cut = [c for (c, _t) in grade.get_tests()[('bfd_carrier_h', 3)]]
    assert cut == ["setsid -f sh -c 'sleep 2; ip link set eth1 down; sleep 4; ip link set eth1 up' >/dev/null 2>&1"]
    transplant = [c for (c, _t) in grade.get_tests()[('bfd_r1_h', 2)]][0]
    assert transplant.startswith("printf %s ") and "systemctl restart frr" in transplant


@pytest.mark.parametrize('series, points', [((8, 30), 6), ((3, 49), 6), ((9, 36), 6), ((39, 0), 0), ((0, 0), 0),
                                            ((16, 30), 0), ((15, 15), 6), ((10, 14), 0)])
def test_failover_thresholds(lab, data, tmp_pub_dir, series, points):
    """Measured on x01 (2026-12-16): 3 of 90 lost at 100 ms x 3 (49 slow), 9 at 200 ms x 5 (36 slow); 39 without
    BFD (static_routing2); a run without any slow reply means the cut did not happen (or no backup): no point."""
    grade = _simulate(lab, data, {'bfd'}, series=series)
    assert {str(e.title): e.grade for e in grade.get_grade_list()}['bfd_failover'] == points


def test_wrong_solutions(lab, data, tmp_pub_dir):
    p, ip = lab.Plan(data), lab.Plan(data).ip
    # part 2: FRR's routes configured but the routes added by hand left: they hide FRR's (zebra keeps K)
    model = Model(lab, data, {'rib'})
    a, b = ip('rib_a', 'rib_la').ip, ip('rib_b', 'rib_lb').ip
    model.tables['rib_r1'] = [r for r in model.tables['rib_r1'] if r.get('type')] + [
        _by_hand(p.rib_n1, a), _by_hand(p.rib_n2, b), _by_hand("0.0.0.0/0", a)]
    lost = _lost(_grade_with(lab, data, model), 'part2')
    assert lost == {'rib_frr_routes': 3, 'rib_no_kernel_routes': 2, 'rib_h1_reaches': 2}
    # nothing saved: only the saved elements are lost
    model = Model(lab, data, set(SITES))
    for m in ('cli_r1', 'rib_r1', 'flt_r1', 'rec_r1', 'ecmp_r1', 'bfd_r1'):
        model.unsaved(m)
    lost = _lost(_grade_with(lab, data, model))
    assert lost == {'cli_saved': 2, 'rib_saved': 1, 'flt_saved': 2, 'rec_saved': 2, 'ecmp_saved': 2, 'bfd_saved': 2}
    # part 3: the backup at another distance than the drawn one
    model = Model(lab, data, {'flt'})
    isp1, isp2 = ip('flt_isp1', 'flt_u1').ip, ip('flt_isp2', 'flt_u2').ip
    model.candidates[('flt_r1', '0.0.0.0/0')] = _candidates("0.0.0.0/0", [(isp1, 1, True), (isp2, 250, False)])
    model.conf['flt_r1'] = _config('flt_r1', f"ip route 0.0.0.0/0 {isp1}", f"ip route 0.0.0.0/0 {isp2} 250")
    assert _lost(_grade_with(lab, data, model), 'part3') == {'flt_backup': 3, 'flt_saved': 2}
    # part 4: the far networks through rec_p2 directly: no recursion
    model = Model(lab, data, {'rec'})
    p2, loopback = ip('rec_p2', 'rec_l2').ip, p.rec_loopback.ip
    model.conf['rec_r1'] = _config('rec_r1', *[f"ip route {net} {p2}" for net in p.rec_far_nets],
                                   f"ip route {loopback}/32 {p2}")
    model.run['rec_r1'] = _running(model.conf['rec_r1'])
    assert _lost(_grade_with(lab, data, model), 'part4') == {'rec_far_routes': 3, 'rec_resolved': 2, 'rec_reaches': 2,
                                                   'rec_saved': 2}
    # part 5: two routes but no hash policy: every flow takes one path
    model = Model(lab, data, {'ecmp'})
    model.sysctls['ecmp_r1'] = {lab.ECMP_SYSCTL: "0"}
    model.files[('ecmp_r1', SYSCTL_FILES_CMD)] = ""
    srv = _a(ip('ecmp_srv', 'ecmp_far'))
    for port in lab.ECMP_FLOWS:
        model.gets[('ecmp_r1', srv, port)] = ip('ecmp_a', 'ecmp_la').ip
    assert _lost(_grade_with(lab, data, model), 'part5') == {'ecmp_hash_policy': 2, 'ecmp_hash_saved': 1, 'ecmp_flows': 2}
    # part 5: two routes at different distances: a backup, no multipath
    model = Model(lab, data, {'ecmp'})
    far, ea, eb = p.subnet('ecmp_far'), ip('ecmp_a', 'ecmp_la').ip, ip('ecmp_b', 'ecmp_lb').ip
    model.conf['ecmp_r1'] = _config('ecmp_r1', f"ip route {far} {ea}", f"ip route {far} {eb} 20")
    model.run['ecmp_r1'] = _running(model.conf['ecmp_r1'])
    model.tables['ecmp_r1'] = [_frr(far, ea)]
    assert _lost(_grade_with(lab, data, model), 'part5') == {'ecmp_routes': 2, 'ecmp_multipath': 3, 'ecmp_flows': 2}
    # part 7: vtysh.conf left as it was: the route typed in vtysh saved in the files of the daemons only
    model = Model(lab, data, {'cfg'})
    x = ip('cfg_x', 'cfg_l1').ip
    model.cat[('cfg_r1', "cat /etc/frr/vtysh.conf")] = "no service integrated-vtysh-config\n"
    model.cat[('cfg_r1', "ls /etc/frr")] = "daemons\nfrr.conf\nstaticd.conf\nvtysh.conf\nzebra.conf\n"
    model.conf['cfg_r1'] = _config('cfg_r1', f"ip route {p.cfg_b} {x}")
    assert _lost(_grade_with(lab, data, model), 'part7') == {'cfg_integrated': 2, 'cfg_route_a': 2, 'cfg_no_split_files': 2}
    # part 7: every route right but the files of the daemons still there
    model = Model(lab, data, {'cfg'})
    model.cat[('cfg_r1', "ls /etc/frr")] = "daemons\nfrr.conf\nstaticd.conf\nvtysh.conf\nzebra.conf\n"
    assert _lost(_grade_with(lab, data, model), 'part7') == {'cfg_no_split_files': 2}
    # part 8: forwarding turned on with sysctl, `no ip forwarding` still in frr.conf
    model = Model(lab, data, {'fix'})
    model.conf['fix_r2'] = "no ip forwarding\n" + model.conf['fix_r2']
    assert _lost(_grade_with(lab, data, model), 'part8') == {'fix_forwarding': 2}
    # part 8: fix_r1 fixed but not saved
    model = Model(lab, data, {'fix'})
    model.conf['fix_r1'] = _config('fix_r1', f"ip route {p.subnet('fix_lan2')} {ip('fix_r2', 'fix_l12').ip}",
                                   f"ip route {p.subnet('fix_lan3')} {ip('fix_r3', 'fix_l23').ip}")
    assert _lost(_grade_with(lab, data, model), 'part8') == {'fix_r1_next_hop': 2}
    # part 6: routes without bfd keep the copy idle, and frr.conf holds others
    model = Model(lab, data, {'bfd'})
    for r in ('bfd_r1', 'bfd_r2'):
        model.run[r] = _running(_config(r, f"ip route {p.bfd_lan2} {ip('bfd_r2', 'bfd_c2').ip}"))
    grade = _grade_with(lab, data, model)
    assert max(step for _m, step in grade.get_tests()) == 1 \
        and _lost(grade, 'part6') == {'bfd_failover': 6, 'bfd_saved': 2}
    # part 6: the default timers instead of the drawn ones
    model = Model(lab, data, {'bfd'})
    for r in ('bfd_r1', 'bfd_r2'):
        peers = json.loads(model.peers[r])
        peers[0].update({"receive-interval": 300, "transmit-interval": 300, "detect-multiplier": 3})
        model.peers[r] = json.dumps(peers)
    assert _lost(_grade_with(lab, data, model), 'part6') == {'bfd_timers': 3}


@pytest.mark.parametrize("added", [False, True])
def test_the_given_route_of_part8_is_not_one_of_the_student(lab, data, tmp_pub_dir, added):
    """Everything repaired but the route added by hand that `fix_r2` starts with: its own element and the pings it
    breaks are lost.  A route that the student added is worth no ping at all."""
    p, ip = lab.Plan(data), lab.Plan(data).ip
    model = Model(lab, data, {'fix'})
    lan1, lan3 = p.subnet('fix_lan1'), p.subnet('fix_lan3')
    model.tables['fix_r2'] = [_by_hand(lan1, p.fix_bad_gateway, "eth1"), _frr(lan3, ip('fix_r3', 'fix_l23').ip, "eth2")]
    h1 = str(ip('fix_h1', 'fix_lan1').ip)
    for src, dest in model.pings:
        if src.startswith('fix_') and (src == 'fix_h1' or dest == h1):
            model.pings[(src, dest)] = False
    if added:
        model.tables['fix_r1'].append(_by_hand(lan3, ip('fix_r2', 'fix_l12').ip, "eth1"))
    assert _lost(_grade_with(lab, data, model), 'part8') == {'fix_kernel_route': 2, 'fix_pings': 6 if added else 4}


def test_frr_conf_that_differs_from_the_running_configuration(lab, data, tmp_pub_dir):
    """The routes and the sessions a restart would bring back are not those asked: the saved element is lost, alone."""
    p, ip = lab.Plan(data), lab.Plan(data).ip
    model = Model(lab, data, {'rec', 'bfd'})
    # part 4: a far network still sent to rec_p1 as well
    model.conf['rec_r1'] = _config('rec_r1', *[f"ip route {net} {p.rec_loopback.ip}" for net in p.rec_far_nets],
                                   f"ip route {p.rec_far_nets[0]} {ip('rec_p1', 'rec_l1').ip}",
                                   f"ip route {p.rec_loopback.ip}/32 {ip('rec_p2', 'rec_l2').ip}")
    # part 6: the routes with their profile, whose timers are other ones
    asked = f"receive-interval {data.bfd_interval}"
    assert asked in model.conf['bfd_r2'] and asked in model.run['bfd_r2']
    model.conf['bfd_r2'] = model.conf['bfd_r2'].replace(asked, "receive-interval 300")
    grade = _grade_with(lab, data, model)
    assert _lost(grade, 'part4') == {'rec_saved': 2} and _lost(grade, 'part6') == {'bfd_saved': 2}


def test_a_netmask_in_frr_conf(lab, data, tmp_pub_dir):
    """`ip route ADDRESS NETMASK NEXTHOP` written by hand in frr.conf is the route FRR prints with a /length."""
    p, ip = lab.Plan(data), lab.Plan(data).ip
    model = Model(lab, data, {'cli', 'cfg'})
    isp, x = ip('cli_isp', 'cli_up').ip, ip('cfg_x', 'cfg_l1').ip
    for m, old, new in (('cli_r1', f"ip route 0.0.0.0/0 {isp}", f"ip route 0.0.0.0 0.0.0.0 {isp}"),
                        ('cfg_r1', f"ip route {p.cfg_b} {x}",
                         f"ip route {p.cfg_b.network_address} {p.cfg_b.netmask} {x}")):
        assert old in model.conf[m]
        model.conf[m] = model.conf[m].replace(old, new)
    grade = _grade_with(lab, data, model)
    assert _lost(grade, 'part1') == _lost(grade, 'part7') == {}
    # another network under the same netmask is not the route asked
    model.conf['cfg_r1'] = model.conf['cfg_r1'].replace(f"ip route {p.cfg_b.network_address} ", "ip route 10.0.0.0 ")
    assert _lost(_grade_with(lab, data, model), 'part7') == {'cfg_route_b': 2}


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize('lang', ['en', 'fr'])
def test_solutions_leave_vtysh_before_a_shell_command(lab, data, tmp_pub_dir, monkeypatch, lang):
    """A block that opens vtysh is typed whole: after `write memory` only `exit` may come before another command."""
    monkeypatch.setattr(params, 'instructor_mode_marker_filename', lambda name: __file__)   # the solutions are kept
    try:
        questions = _simulate(lab, data, set()).get_questions_ordered()
    finally:
        set_instructor_context(False)
    seen = 0
    for question in questions:
        text = unwrap_instructor(question.description.resolve(lang))
        for block in re.findall(r"^```\n(.*?)^```", text, re.S | re.M):
            lines = [line.strip() for line in block.splitlines()]
            if 'vtysh' in lines and 'write memory' in lines:
                rest = lines[lines.index('write memory') + 1:]
                assert not rest or rest[0] == 'exit', block
                seen += any(line.startswith('sysctl -w ') for line in rest)
    assert seen == 1     # part 5


def test_course_on_routes_that_are_not_listed(lab, data, tmp_pub_dir):
    """Measured on FRR 10.3: the routes of a dead interface leave `show ip route` (`inactive` for a default route
    whose backup is another default route), and beside another default route the primary must name its interface."""
    course = lab.NetScheme(data=data, running_lab_name=_running_name()).informations
    texts = {lang: " ".join(resolve_informations(course)[0].resolve(lang).split()) for lang in ('en', 'fr')}
    for lang, facts in {
            'en': ("(`show ip route` no longer lists them;", "Not listed at all: its interface is down, or",
                   "Name the interface in the line of such a primary route"),
            'fr': ("(`show ip route` ne les liste plus ;", "Pas listée du tout : son interface est tombée, ou",
                   "Nommez l'interface dans la ligne d'une telle route principale")}.items():
        for fact in facts:
            assert fact in texts[lang], (lang, fact)
        assert texts[lang].count("ip route 198.51.100.0/24 192.0.2.2 eth1") == 2


def test_questions_have_fixed_unique_hashes_and_no_form(lab, data, tmp_pub_dir):
    source = _LAB_PATH.read_text()
    hashes = re.findall(r'hash="([0-9a-f]{16})"', source)
    assert len(hashes) == 9 == len(set(hashes))
    assert "question_form(" not in source and "question_text(" not in source
    grade = _simulate(lab, data, set())
    assert grade.get_cheat_answers('final') in (None, {})
    assert len(grade.get_questions_ordered()) == 9


def test_course_holds_no_value_of_the_instance(lab, tmp_pub_dir):
    texts = []
    for _ in range(2):
        d = lab.Data.generate()
        d.compute_post_generate()
        ns = lab.NetScheme(data=d, running_lab_name=_running_name())
        texts.append(resolve_informations(ns.informations)[0].resolve('en'))
    first, second = texts
    assert first == second
    d = lab.Data.generate()
    for site in lab.SITES:
        assert f"10.{d.base + lab.SITES[site]}." not in first
    assert f"CID-{d.cli_circuit}" not in first and f" {d.flt_distance} " not in first
    assert first.count("@@sec") == 0 and "## " in first
    # the facts measured on FRR 10.3 that the course states
    for fact in ("Nexthop has invalid gateway", "Resolve via default: on", "Network not in table",
                 "one file per daemon", "Lines To Add", "proto static metric 20",
                 "fib_multipath_hash_policy", "hostname NAME"):
        assert fact in first, fact


# ---------------------------------------------------------------------------
# replay of the live captures
# ---------------------------------------------------------------------------

_MOCK = _REPO / 'tests' / 'mock_data' / 'static_routing3'


class TestReplay:
    """What the grader read on x02 (2026-12-17, Kathara / Docker, base13 / netdev13 1.38, live_review.py; the same
    verdicts on x01 with Podman): tests/mock_data/static_routing3/<run>.json = {"data": the project's data_json,
    "outputs": {"<machine> <step>": {"<command>": [stdout, exit code]}}, "answers", "total": [points, bonus]}, one
    fresh project per run."""

    @staticmethod
    def _grade(lab, run):
        captured = json.loads((_MOCK / f'{run}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        data = lab.Data.from_json(json.dumps(stored))
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        grade = lab.Grade(net_scheme=ns)
        while grade.step <= grade.max_step:
            grade.reset_before_grade()
            grade.grade()
            grade.step += 1
            for (machine, step), cmds in grade.get_tests().items():
                if step == grade.step:
                    for key in list(cmds):
                        out, code = captured['outputs'][f"{machine} {step}"][key[0]]
                        cmds[key] = (out, code)
        return grade, captured

    def test_untouched(self, lab, tmp_pub_dir):
        grade, captured = self._grade(lab, 'untouched')
        assert _totals(grade) == (0, 0) == tuple(captured['total'])

    def test_final(self, lab, tmp_pub_dir):
        grade, captured = self._grade(lab, 'final')
        assert not _lost(grade) and _totals(grade) == (100, 0) == tuple(captured['total'])

    @pytest.mark.parametrize('n, site', list(enumerate(SITES, start=1)))
    def test_solve_state(self, lab, tmp_pub_dir, n, site):
        grade, captured = self._grade(lab, f'solve_part{n}')
        assert {k: v for k, v in _parts(grade).items() if v} == {PART_OF[site]: POINTS[PART_OF[site]]}
        assert _totals(grade) == tuple(captured['total'])

    @pytest.mark.parametrize('run, part, lost', [
        # one next hop too many: the route through the old router (or a wrong one) left beside the right one
        ('trial_lines_left', 2, {'rib_frr_routes': 1, 'rib_h1_reaches': 2, 'rib_saved': 1}),    # its ping refused
        ('trial_two_next_hops', 2, {'rib_frr_routes': 2, 'rib_saved': 1}),                       # the pings answered
        ('trial_repairs', 3, {'flt_primary': 3, 'flt_h1_reaches': 2, 'flt_saved': 2}),
        ('trial_lines_left', 4, {'rec_loopback_route': 3, 'rec_resolved': 2, 'rec_saved': 2}),
        # saved with a mistake, corrected in vtysh, not saved again
        ('trial_not_saved_by_hand', 2, {'rib_saved': 1}),
        ('trial_not_saved_by_hand', 3, {'flt_saved': 2}),
        ('trial_not_saved_by_hand', 4, {'rec_saved': 2}),
        ('trial_lines_left', 5, {'ecmp_saved': 2}),        # a distance of 20
        ('trial_lines_left', 6, {'bfd_saved': 2}),         # `bfd` without its profile
        # the faulty lines left beside the right ones
        ('trial_lines_left', 8, {'fix_r1_next_hop': 2, 'fix_r3_interface': 2}),
        # routes added with `ip route add`, FRR untouched: every host reaches the others
        ('trial_not_saved_by_hand', 8, {'fix_forwarding': 2, 'fix_shutdown': 2, 'fix_r1_next_hop': 2,
                                        'fix_r3_interface': 2, 'fix_null_route': 2, 'fix_pings': 6}),
    ])
    def test_wrong_configurations(self, lab, tmp_pub_dir, run, part, lost):
        """Typed on real projects (Podman, netdev13 1.66, FRR 10.3, 2026-12-29)."""
        assert _lost(self._grade(lab, run)[0], f'part{part}') == lost

    @pytest.mark.parametrize('run, parts', [
        # interfaces named, Null0, other distances, another profile name, `ip route 0.0.0.0 0.0.0.0` in vtysh...
        ('trial_other_ways', range(1, 8)),
        # the next hop of fix_r1 resolved by another route, the route of fix_r3 bound to eth1
        ('trial_repairs', (8,)),
        # `ip route 10.x.y.0 255.255.255.0 NEXTHOP` in frr.conf, applied by systemctl reload frr
        ('trial_lines_left', (7,)), ('trial_two_next_hops', (7,)),
    ])
    def test_other_right_configurations(self, lab, tmp_pub_dir, run, parts):
        grade, _captured = self._grade(lab, run)
        assert {n: _lost(grade, f'part{n}') for n in parts} == {n: {} for n in parts}

    def test_live_outputs_of_frr(self, lab, tmp_pub_dir):
        """A few outputs of FRR 10.3 the course and the grading rely on, as the final project gave them."""
        captured = json.loads((_MOCK / 'final.json').read_text())
        outputs = {f"{key} {cmd}": out for key, cmds in captured['outputs'].items() for cmd, (out, _code) in cmds.items()}
        cfg = [out for key, out in outputs.items() if key.startswith('cfg_r1 1 ls /etc/frr')][0].split()
        assert 'frr.conf' in cfg and not any(f in cfg for f in lab.SPLIT_FILES)
        tables = json.loads([out for key, out in outputs.items() if key.startswith('ecmp_r1 1 ip -j route show')][0])
        multipath = [r for r in tables if r.get('protocol') == 'static' and r.get('nexthops')]
        assert len(multipath) == 1 and len(multipath[0]['nexthops']) == 2
