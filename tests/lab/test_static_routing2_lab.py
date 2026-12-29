"""Offline tests of the second static routing lab (lab/sre/_DRAFT_misc/static_routing2.py): the draws and the
address plan, the topology, what `initial` gives (the seven faults of part 8, the summary of part 3, ifupdown on
the routers of part 7), the solve states (each touches its site only), the multi-pass grading contract with
synthetic outputs (nothing done: 0, everything: 100, each part alone, each part missing, wrong configurations that
lose their elements only and other right ones that lose nothing),
the questions and their fixed hashes, and a course that holds no value of the instance.  The lab had a ninth
site until 2026-12-16, the BFD bonus with FRR, now part 6 of static_routing3.py.

No Docker: a model of the eight sites answers every command the grading registers, from one flag per site
(done or not).  The shapes of its outputs are those captured live on 2026-12-12 (tests/mock_data/static_routes).
"""
import datetime
import importlib.util
import json
import re
import sys
from ipaddress import IPv4Interface, IPv4Network, ip_address
from pathlib import Path

import pytest

from SRE import params
from SRE.informations import resolve_informations

_REPO = Path(__file__).resolve().parents[2]          # tests/lab/<this file>
sys.path.insert(0, str(_REPO / 'lib'))

from policy_routing import ROUTE_TABLES_CMD  # noqa: E402
from static_routes import (  # noqa: E402
    INTERFACES_FILES_CMD, SYSCTL_FILES_CMD, interfaces_routes, minimal_cover, stanza_has_route,
)

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'static_routing2.py'
SITES = ('lpm', 'sum', 'null', 'p2p', 'lan', 'src', 'bak', 'fix')
POINTS = {'part1': 10, 'part2': 10, 'part3': 12, 'part4': 10, 'part5': 14, 'part6': 10, 'part7': 14, 'part8': 20}
PART_OF = {site: f"part{n}" for n, site in enumerate(SITES, start=1)}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('static_routing2_lab_under_test', _LAB_PATH)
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


def _connected(dev, net):
    return {"dst": str(net), "dev": dev, "protocol": "kernel", "scope": "link", "prefsrc": "x", "flags": []}


def _via(dst, gw, dev="eth0", metric=None, **extra):
    route = {"dst": "default" if str(dst) == "0.0.0.0/0" else (_a(dst) if str(dst).endswith('/32') else str(dst)),
             "gateway": _a(gw), "dev": dev, "flags": []}
    if metric is not None:
        route["metric"] = metric
    route.update(extra)
    return route


def _null(kind, dst):
    return {"type": kind, "dst": _a(dst) if str(dst).endswith('/32') else str(dst), "flags": []}


def _route_get(dst, gw, prefsrc="x"):
    if gw is None:
        return ""
    return json.dumps([{"dst": _a(dst), "gateway": _a(gw), "dev": "eth0", "prefsrc": _a(prefsrc), "flags": [],
                        "uid": 0, "cache": []}])


def _ping(dest, ok=True, error=None, source=None):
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


class Model:
    """Answers every command of the grading for a project where the sites of *done* are solved."""

    def __init__(self, lab, data, done):
        self.lab, self.p, self.done = lab, lab.Plan(data), set(done)
        self.answers = {}
        self._build()

    def ok(self, site):
        return site in self.done

    def _build(self):
        p, ip, A = self.p, self.p.ip, self.answers
        tables, gets, pings, addrs, sysctls, files = {}, {}, {}, {}, {}, {}
        # part 1
        a, b = ip('lpm_a', 'lpm_la').ip, ip('lpm_b', 'lpm_lb').ip
        srv = ip('lpm_srv', 'lpm_far').ip
        done = self.ok('lpm')
        tables['lpm_r1'] = [_via("0.0.0.0/0", a), _via(p.block('lpm'), b, "eth1"),
                            _connected("eth0", p.subnet('lpm_la')), _connected("eth1", p.subnet('lpm_lb'))]
        if done:
            tables['lpm_r1'] += [_via(f"{srv}/32", a), _via(p.lpm_new, a)]
        for dest, solved in ((srv, a), (p.lpm_far_other.ip, b), (p.lpm_new_host.ip, a), (p.lpm_other.ip, b)):
            gets[('lpm_r1', str(dest))] = solved if done else b
        pings[('lpm_r1', str(srv))] = pings[('lpm_r1', str(p.lpm_new_host.ip))] = done
        # part 2
        done = self.ok('sum')
        r2, r3 = ip('sum_r2', 'sum_l12').ip, ip('sum_r3', 'sum_l13').ip
        tables['sum_r1'] = [_connected("eth0", p.subnet('sum_l12'))]
        if done:
            tables['sum_r1'] += [_via(s, r2) for s in p.sum_summaries] + [_via(p.sum_r3_net, r3, "eth1")]
        for net in p.sum_r2_nets:
            pings[('sum_r1', _a(p.lan_host(net)))] = done
        pings[('sum_r1', _a(p.lan_host(p.sum_r3_net)))] = done
        gets[('sum_r1', _a(p.lan_host(p.sum_r3_net)))] = r3 if done else None
        # part 3
        done = self.ok('null')
        r1_lan, r2_l12 = ip('null_r1', 'null_lan').ip, ip('null_r2', 'null_l12').ip
        tables['null_r2'] = [_via("0.0.0.0/0", ip('null_r1', 'null_l12'))] + ([_null('unreachable', p.null_summary)]
                                                                            if done else [])
        tables['null_r1'] = [_via(p.null_summary, r2_l12, "eth1")] + (
            [_null('prohibit', p.null_quarantined), _null('blackhole', p.null_bogon)] if done else [])
        self.null_outputs = {
            _a(p.null_unused_host): _ping(p.null_unused_host, False,
                                          (r2_l12, 'Destination Host Unreachable' if done else 'Time to live exceeded')),
            _a(p.lan_host(p.null_quarantined)): (_ping(p.lan_host(p.null_quarantined), False,
                                                       (r1_lan, 'Packet filtered')) if done
                                                 else _ping(p.lan_host(p.null_quarantined))),
            _a(p.null_bogon_host): (_ping(p.null_bogon_host, False) if done
                                    else _ping(p.null_bogon_host, False, (r1_lan, 'Destination Net Unreachable'))),
        }
        self.null_series = dict(self.null_outputs)      # what a series of pings gets: by default the same
        for net in p.null_open_lans:
            pings[('null_h1', _a(p.lan_host(net)))] = True
        # part 4
        done = self.ok('p2p')
        addrs[('p2p_r1', 'eth0')] = [(_a(p.p2p_r1), 31)] if done else []
        addrs[('p2p_r2', 'eth0')] = [(_a(p.p2p_r2), 31)] if done else []
        addrs[('p2p_r2', 'eth1')] = addrs[('p2p_r3', 'eth0')] = []
        pings[('p2p_r1', _a(p.p2p_r2))] = pings[('p2p_r2', _a(p.p2p_id3))] = done
        pings[('p2p_r1', _a(p.lan_host(p.p2p_lan3)))] = done
        tables['p2p_r3'] = [_via("0.0.0.0/0", p.p2p_id2)] if done else []
        # part 5
        done = self.ok('lan')
        lab_net, r2_lan = p.subnet('lan_lab'), ip('lan_r2', 'lan_lan').ip
        tables['lan_h1'] = [_via("0.0.0.0/0", ip('lan_r1', 'lan_lan'))] + ([_via(lab_net, r2_lan)] if done else [])
        pings[('lan_h1', _a(ip('lan_x2', 'lan_lab')))] = True
        sysctls['lan_r1'] = {"net.ipv4.conf.all.send_redirects": "0" if done else "1",
                             "net.ipv4.conf.eth0.send_redirects": "0" if done else "1"}
        pings[('lan_dev', _a(ip('lan_x1', 'lan_wan')))] = done
        files[('lan_h1', INTERFACES_FILES_CMD)] = self.lab._interfaces_file(
            p, 'lan_h1', gateway=ip('lan_r1', 'lan_lan'), routes={'eth0': [f"{lab_net} via {r2_lan}"]} if done else None)
        files[('lan_r1', SYSCTL_FILES_CMD)] = self.lab.LAN_SYSCTL_CONF if done else ""
        # part 6
        done = self.ok('src')
        mgmt, l12 = p.src_mgmt.ip, ip('src_r1', 'src_l12').ip
        pings[('src_mon', str(mgmt))] = pings[('src_mon', _a(ip('src_r1', 'src_lan')))] = done
        self.echo = f"SERVER=src_mon\nCLIENT_IP={mgmt if done else l12}\n"
        gets[('src_r1', _a(ip('src_mon', 'src_net')))] = (ip('src_r2', 'src_l12').ip, mgmt if done else l12)
        # part 7
        done = self.ok('bak')
        for r, other, far, c_net in (('bak_r1', 'bak_r2', 'bak_lan2', 'bak_c2'), ('bak_r2', 'bak_r1', 'bak_lan1',
                                                                                  'bak_c1')):
            primary, backup = ip(other, c_net).ip, ip(other, 'bak_b12').ip
            tables[r] = [_connected("eth1", p.subnet('bak_c1'))] + (
                [_via(p.subnet(far), primary, "eth1", 10), _via(p.subnet(far), backup, "eth2", 100)] if done else [])
            files[(r, INTERFACES_FILES_CMD)] = self.lab._interfaces_file(
                p, r, routes={'eth1': [f"{p.subnet(far)} via {primary} metric 10"],
                              'eth2': [f"{p.subnet(far)} via {backup} metric 100"]} if done else None)
            sysctls[r] = {"net.ipv4.conf.eth1.ignore_routes_with_linkdown": "1" if done else "0",
                          "net.ipv4.conf.all.ignore_routes_with_linkdown": "0"}
            host = ip('bak_h2', 'bak_lan2') if r == 'bak_r1' else ip('bak_h1', 'bak_lan1')
            gets[(r, _a(host))] = primary if done else None
        pings[('bak_h1', _a(ip('bak_h2', 'bak_lan2')))] = done
        # part 8
        done = self.ok('fix')
        h1, h2, h3 = ip('fix_h1', 'fix_lan1').ip, ip('fix_h2', 'fix_lan2').ip, ip('fix_h3', 'fix_lan3').ip
        sysctls['fix_r2'] = {"net.ipv4.ip_forward": "1" if done else "0"}
        addrs[('fix_h2', 'eth0')] = [(str(h2), 24 if done else 16)]
        gets[('fix_r1', str(h3))] = ip('fix_r2', 'fix_l12').ip if done else p.fix_bad_gateway.ip
        gets[('fix_r3', str(h1))] = ip('fix_r2', 'fix_l23').ip if done else None
        gets[('fix_h1', str(h3))] = ip('fix_r1', 'fix_lan1').ip if done else p.fix_bad_default.ip
        r3_l23 = ip('fix_r3', 'fix_l23').ip
        tables['fix_r2'] = ([_via(p.subnet('fix_lan1'), ip('fix_r1', 'fix_l12'), "eth1")]
                            + ([_via(p.subnet('fix_lan3'), r3_l23, "eth2")] if done else
                               [_via(p.fix_lan3_low, r3_l23, "eth2"), _null('blackhole', f"{h3}/32")]))
        for src in ('fix_h1', 'fix_h2', 'fix_h3'):
            for dest in (h1, h2, h3):
                pings[(src, str(dest))] = done
        self.tables, self.gets, self.pings, self.addrs, self.sysctls, self.files = (tables, gets, pings, addrs,
                                                                                   sysctls, files)

    def __call__(self, machine, command, step=1):
        if command == ROUTE_TABLES_CMD:
            return json.dumps(self.tables.get(machine, [])), 0
        m = re.fullmatch(r"ip -j route get (\S+) 2>/dev/null", command)
        if m:
            answer = self.gets.get((machine, m.group(1)))
            if isinstance(answer, tuple):
                return _route_get(m.group(1), answer[0], answer[1]), 0
            text = _route_get(m.group(1), answer)
            return text, (0 if text else 2)
        m = re.fullmatch(r"ping -n -c (\d+) -i 0\.3 -W 2 (?:-I (\S+) )?(\S+)", command)
        if m:
            dest = m.group(3)
            if machine == 'null_h1' and m.group(1) == '1':
                return self.null_outputs[dest], 1
            ok = self.pings[(machine, dest)]
            return _ping(dest, ok), (0 if ok else 1)
        m = re.fullmatch(r"ping -n -i 0\.005 -w 2 (\S+) 2>&1 \| grep -m 1 '\^From'", command)
        if m:
            assert machine == 'null_h1' and step == 2
            errors = [line for line in self.null_series[m.group(1)].splitlines() if line.startswith("From")]
            return "".join(f"{line}\n" for line in errors[:1]), (0 if errors else 1)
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
        if command.startswith("curl "):
            assert machine == 'src_r1'
            return self.echo, 0
        raise AssertionError(f"command not modelled: {machine}: {command}")


def _simulate(lab, data, done, change=None):
    """Multi-pass grade() like run_tests(), the commands answered by the model, which *change* (a function) may
    alter first: returns the grade."""
    model = Model(lab, data, done)
    if change is not None:
        change(model)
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


def _parts(grade):
    totals = {}
    for e in grade.get_grade_list():
        totals[str(e.grade_part)] = totals.get(str(e.grade_part), 0) + e.grade
    return totals


def _totals(grade):
    regular = sum(e.grade for e in grade.get_grade_list() if not e.bonus)
    bonus = sum(e.grade for e in grade.get_grade_list() if e.bonus)
    return regular, bonus


def _lost(grade):
    return {str(e.title): e.max_grade - e.grade for e in grade.get_grade_list() if e.grade != e.max_grade}


# ---------------------------------------------------------------------------
# data and topology
# ---------------------------------------------------------------------------


def test_draws_and_plan(lab):
    for _ in range(300):
        d = lab.Data.generate()
        p = lab.Plan(d)
        blocks = [p.block(site) for site in lab.SITES]
        assert len(set(blocks)) == 8 and all(b.subnet_of(IPv4Network("10.0.0.0/8")) for b in blocks)
        # part 1: lpm_new, lpm_far and the other address are distinct networks of the /16
        assert p.lpm_new.subnet_of(p.block('lpm')) and p.lpm_other.ip in p.block('lpm')
        assert len({p.lpm_new, p.subnet('lpm_far'), p.subnet('lpm_la'), p.subnet('lpm_lb'),
                    p.lpm_other.network}) == 5
        # part 2: a /22 and a /23 exactly; the /21 would swallow sum_r3's network
        assert minimal_cover(p.sum_r2_nets) == p.sum_summaries
        assert p.sum_r3_net.subnet_of(p.sum_block21) and not any(p.sum_r3_net.subnet_of(s) for s in p.sum_summaries)
        assert all(n.subnet_of(p.block('sum')) for n in p.sum_r2_nets)
        assert not any(n.overlaps(p.subnet(x)) for n in p.sum_r2_nets + [p.sum_r3_net] for x in ('sum_l12', 'sum_l13'))
        # part 3: three LANs + the unused /24 = the /22, the quarantined LAN is one of them, the bogon elsewhere
        assert sorted(p.null_lans + [p.null_unused]) == list(p.null_summary.subnets(new_prefix=24))
        assert p.null_quarantined in p.null_lans and len(p.null_open_lans) == 2
        assert p.null_bogon.subnet_of(IPv4Network("198.18.0.0/15")) and p.null_bogon_host.ip in p.null_bogon
        assert not p.null_summary.overlaps(p.subnet('null_lan')) and not p.null_summary.overlaps(p.subnet('null_l12'))
        # part 4: a /31 of 10.x.12.0/24
        assert p.p2p_r1.network == p.p2p_r2.network and p.p2p_r1.network.prefixlen == 31
        # part 8: fix_h3 outside the /25 of the faulty route
        assert ip_address(_a(p.ip('fix_h3', 'fix_lan3'))) not in p.fix_lan3_low


def test_data_round_trip(lab, data):
    again = lab.Data.from_json(data.to_json())
    assert lab.Plan(again).sum_summaries == lab.Plan(data).sum_summaries and again.bogon == data.bogon


def test_topology(lab, data, tmp_pub_dir):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    machines = set(ns.get_machine_names())
    assert not any(spec.get('hidden') for spec in lab._MACHINE_SPECS.values()) and len(machines) == 33
    assert not any('image' in spec for spec in lab._MACHINE_SPECS.values())      # base13 everywhere: no FRR
    assert not any(lab.site_of(net) == 'bfd' for net in lab._TOPOLOGY)
    assert lab._MACHINE_SPECS['lan_dev']['allow_connection'] is False
    assert ns.get_weight() == 33


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


def test_initial(lab, data, tmp_pub_dir):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    p, ip = lab.Plan(data), lab.Plan(data).ip
    ops = _state_ops(ns, 'initial')
    # /proc/sys made writable everywhere, forwarding on the routers only
    assert any("mount -o rw,remount /proc/sys" in c for c in _cmds(ops, 'lan_r1'))
    assert "sysctl -w net.ipv4.ip_forward=0" in _cmds(ops, 'lan_h1')
    # the p2p links have no address
    assert not any(c.startswith("ip addr add") and "dev eth" in c for c in _cmds(ops, 'p2p_r1'))
    # part 3: the summary towards null_r2, null_r2's default route back
    assert f"ip route add {p.null_summary} via {ip('null_r2', 'null_l12').ip}" in _cmds(ops, 'null_r1')
    # part 7: the routers through ifupdown, the slow link
    assert "ifup eth0 eth1 eth2" in _cmds(ops, 'bak_r1')
    assert "address" in _files(ops, 'bak_r1')['/etc/network/interfaces']
    assert "tc qdisc replace dev eth2 root netem delay 20ms" in _cmds(ops, 'bak_r2')
    # part 8: the seven faults
    fix = {m: _cmds(ops, m) for m in ('fix_h1', 'fix_r1', 'fix_r2', 'fix_h2', 'fix_r3')}
    assert f"ip route add default via {p.fix_bad_default.ip}" in fix['fix_h1']
    assert f"ip route add {p.subnet('fix_lan3')} via {p.fix_bad_gateway.ip}" in fix['fix_r1']
    assert "sysctl -w net.ipv4.ip_forward=0" in fix['fix_r2']
    assert f"ip route add blackhole {ip('fix_h3', 'fix_lan3').ip}/32" in fix['fix_r2']
    assert f"ip route add {p.fix_lan3_low} via {ip('fix_r3', 'fix_l23').ip}" in fix['fix_r2']
    assert f"ip addr add {p.fix_h2_wrong} dev eth0" in fix['fix_h2']
    assert not any(str(p.subnet('fix_lan1')) in c for c in fix['fix_r3'])
    # nothing of FRR is left
    assert not any("frr" in c for (_step, _m), op_list in ops.items() for c in op_list if isinstance(c, str))


@pytest.mark.parametrize('n, site', list(enumerate(SITES, start=1)))
def test_each_solve_state_touches_its_site_only(lab, data, tmp_pub_dir, n, site):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    ops = _state_ops(ns, f'solve_part{n}')
    assert ops and {lab.site_of(m) for _step, m in ops} == {site}
    assert set(_state_ops(ns, 'final')) >= set(ops)


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


def test_untouched_is_zero(lab, data, tmp_pub_dir):
    grade = _simulate(lab, data, set())
    assert _totals(grade) == (0, 0), _lost(grade)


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


def _lost_with(lab, data, change):
    """What a project where everything is solved loses once *change* has altered it: {element name: points}."""
    grade = _simulate(lab, data, set(SITES), change)
    return _lost(grade)


def test_a_wider_summary_is_not_exact(lab, data, tmp_pub_dir):
    """A /21 to sum_r2 (plus the /24 of sum_r3) reaches everything but is no exact summary."""
    p, ip = lab.Plan(data), lab.Plan(data).ip

    def change(model):
        model.tables['sum_r1'] = [_via(p.sum_block21, ip('sum_r2', 'sum_l12')),
                                  _via(p.sum_r3_net, ip('sum_r3', 'sum_l13'), "eth1")]
    assert _lost_with(lab, data, change) == {'sum_exact_summaries': 4}


def test_the_rest_of_lpm_far_stays_with_lpm_b(lab, data, tmp_pub_dir):
    """A /25 (or any other prefix) to lpm_a holds the server and leaves the other address the grader asks for alone,
    but moves the neighbours of the server too."""
    p, ip = lab.Plan(data), lab.Plan(data).ip
    a, srv, far = ip('lpm_a', 'lpm_la'), ip('lpm_srv', 'lpm_far').ip, p.subnet('lpm_far')
    host, new = _via(f"{srv}/32", a), _via(p.lpm_new, a)

    def with_routes(*routes):
        def change(model):
            model.tables['lpm_r1'] = model.tables['lpm_r1'][:4] + list(routes)
        return _lost_with(lab, data, change)
    assert with_routes(host, new) == {}
    for length in (25, 28, 31):
        wide = _via(IPv4Network(f"{srv}/{length}", strict=False), a)
        assert p.lpm_far_other.ip not in IPv4Network(wide['dst']) and IPv4Network(wide['dst']).subnet_of(far)
        assert with_routes(wide, new) == {'lpm_far_still_via_b': 2, 'lpm_two_routes': 2}
        assert with_routes(host, wide, new) == {'lpm_far_still_via_b': 2, 'lpm_two_routes': 2}


def test_an_error_missed_by_the_single_ping(lab, data, tmp_pub_dir):
    """A ping the student left running takes the one error per second null_r1 and null_r2 send to null_h1: the
    single ping of the grader is silent, the series gets the error."""
    p = lab.Plan(data)
    unused, quarantined = _a(p.null_unused_host), _a(p.lan_host(p.null_quarantined))

    def silent_once(model):
        for dest in (unused, quarantined):
            model.null_outputs[dest] = _ping(dest, False)
    assert _lost_with(lab, data, silent_once) == {}

    def silent(model):                                  # two blackholes: silence is not the error asked for
        silent_once(model)
        model.null_series = dict(model.null_outputs)
    assert _lost_with(lab, data, silent) == {'null_host_unreachable': 3, 'null_packet_filtered': 2}

    def other_errors(model):                            # the two types exchanged
        r1, r2 = p.ip('null_r1', 'null_lan').ip, p.ip('null_r2', 'null_l12').ip
        for dest, source, message in ((unused, r2, 'Packet filtered'),
                                      (quarantined, r1, 'Destination Host Unreachable')):
            model.null_outputs[dest] = model.null_series[dest] = _ping(dest, False, (source, message))
    assert _lost_with(lab, data, other_errors) == {'null_host_unreachable': 3, 'null_packet_filtered': 2}


def test_the_series_of_part3_is_registered_on_every_project(lab, data, tmp_pub_dir):
    for done in (set(), set(SITES)):
        commands = [key[0] for key in _simulate(lab, data, done).get_tests()[('null_h1', 2)]]
        assert len(commands) == 2 and all(" -i 0.005 -w 2 " in c for c in commands)


@pytest.mark.parametrize('command', ['ip', '/sbin/ip', '/usr/sbin/ip', '/bin/ip'])
def test_saved_routes_with_the_path_of_ip(lab, data, tmp_pub_dir, command):
    def change(model):
        for machine in ('lan_h1', 'bak_r1', 'bak_r2'):
            key = (machine, INTERFACES_FILES_CMD)
            assert "    up ip route add " in model.files[key]
            model.files[key] = model.files[key].replace("    up ip route add ", f"    up {command} route add ")
    assert _lost_with(lab, data, change) == {}


def test_a_saved_route_that_ip_refuses(lab, data, tmp_pub_dir):
    """`ip route add 10.x.3.10/24` answers "Invalid prefix for given prefix length": ifup adds nothing."""
    p = lab.Plan(data)
    lab_net, host = str(p.subnet('lan_lab')), _a(p.ip('lan_x2', 'lan_lab'))

    def change(model):
        key = ('lan_h1', INTERFACES_FILES_CMD)
        assert f"route add {lab_net} via" in model.files[key]
        model.files[key] = model.files[key].replace(f"route add {lab_net} via", f"route add {host}/24 via")
    assert _lost_with(lab, data, change) == {'lan_route_saved': 2}


def test_either_linkdown_setting(lab, data, tmp_pub_dir):
    """The kernel ignores the routes of a link without carrier when the setting of the interface or the one of
    `all` is on."""
    name = "net.ipv4.conf.{}.ignore_routes_with_linkdown"

    def with_values(*values):
        def change(model):
            for router, (eth1, every) in zip(('bak_r1', 'bak_r2'), values):
                model.sysctls[router] = {name.format('eth1'): eth1, name.format('all'): every}
        return _lost_with(lab, data, change)
    for values in ((('0', '1'), ('0', '1')), (('1', '0'), ('0', '1')), (('1', '1'), ('1', '1'))):
        assert with_values(*values) == {}
    for values in ((('0', '0'), ('0', '0')), (('0', '1'), ('0', '0')), (('1', '0'), ('0', '0'))):
        assert with_values(*values) == {'bak_ignore_linkdown': 2}


def test_the_whole_of_lan3(lab, data, tmp_pub_dir):
    """Part 8: a host route in place of the blackhole makes every ping work and leaves the rest of the upper half
    of lan3 without a route."""
    p, ip = lab.Plan(data), lab.Plan(data).ip
    gw, lan3, h3 = ip('fix_r3', 'fix_l23'), p.subnet('fix_lan3'), ip('fix_h3', 'fix_lan3').ip

    def with_networks(*networks):
        def change(model):
            model.tables['fix_r2'] = model.tables['fix_r2'][:1] + [_via(n, gw, "eth2") for n in networks]
        return _lost_with(lab, data, change)
    assert with_networks(f"{h3}/32", p.fix_lan3_low) == {'fix_r2_lan3': 2}
    for right in ((lan3,), (lan3, p.fix_lan3_low), tuple(lan3.subnets(new_prefix=25)), ("0.0.0.0/0",),
                  (lan3.supernet(new_prefix=23),)):
        assert with_networks(*right) == {}


def test_interfaces_file_reads_its_directory(lab, data, tmp_pub_dir):
    """The file the lab gives starts with the `source` line of Debian's own, and its stanzas are still read, with
    a line added at the end of the file too (`cat` gives the grader a stanza moved to the directory in that same
    place, after the main file)."""
    p, ip = lab.Plan(data), lab.Plan(data).ip
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    ops = _state_ops(ns, 'initial')
    for machine in ('lan_h1', 'bak_r1', 'bak_r2'):
        text = _files(ops, machine)['/etc/network/interfaces']
        assert text.splitlines()[0] == "source /etc/network/interfaces.d/*"
    lab_net, gw = p.subnet('lan_lab'), ip('lan_r2', 'lan_lan').ip
    given, line = _files(ops, 'lan_h1')['/etc/network/interfaces'], f"    up ip route add {lab_net} via {gw}\n"
    solved = lab._interfaces_file(p, 'lan_h1', gateway=ip('lan_r1', 'lan_lan'),
                                  routes={'eth0': [f"{lab_net} via {gw}"]})
    for text in (solved, given + line):
        assert stanza_has_route(interfaces_routes(text), 'eth0', lab_net, gw)
    assert not stanza_has_route(interfaces_routes(given), 'eth0', lab_net, gw)


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------


def test_questions_have_fixed_unique_hashes_and_no_form(lab, data, tmp_pub_dir):
    source = _LAB_PATH.read_text()
    hashes = re.findall(r'hash="([0-9a-f]{16})"', source)
    assert len(hashes) == 9 == len(set(hashes))
    assert "question_form(" not in source and "question_text(" not in source
    grade = _simulate(lab, data, set())
    assert grade.get_cheat_answers('final') in (None, {})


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
    assert "198.18." not in first and "198.19." not in first
    assert first.count("@@sec") == 0 and "## " in first


# ---------------------------------------------------------------------------
# replay of the live captures
# ---------------------------------------------------------------------------

_MOCK = _REPO / 'tests' / 'mock_data' / 'static_routing2'
RUNS = ['untouched', 'final'] + [f'solve_part{n}' for n in range(1, 9)]


class TestReplay:
    """What the grader read on a test host (2026-12-29, Kathara / Docker, live_review.py):
    tests/mock_data/static_routing2/<run>.json = {"data": the project's data_json, "outputs": {"<machine> <step>":
    {"<command>": [stdout, exit code]}}, "answers", "total": [points, bonus]}, one fresh project per run."""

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
        assert not _lost(grade) and _totals(grade) == (100, 0) and captured['total'][0] == 100

    @pytest.mark.parametrize('n, site', list(enumerate(SITES, start=1)))
    def test_solve_state(self, lab, tmp_pub_dir, n, site):
        grade, captured = self._grade(lab, f'solve_part{n}')
        expected = POINTS[PART_OF[site]]
        assert {k: v for k, v in _parts(grade).items() if v} == {PART_OF[site]: expected}
        assert _totals(grade) == (captured['total'][0], 0)

    def test_the_series_of_part3(self, lab, tmp_pub_dir):
        """What it gets live: the error of the type once the routes are there; before, the loop of the unused network
        (Time to live exceeded) and the replies of the quarantined one, so no line at all."""
        def series(run):
            grade, _captured = self._grade(lab, run)
            outputs = {key[0].split()[6]: out for key, out in grade.get_tests()[('null_h1', 2)].items()}
            p = lab.Plan(grade.get_data())
            return (outputs[_a(p.null_unused_host)], outputs[_a(p.lan_host(p.null_quarantined))],
                    p.ip('null_r2', 'null_l12').ip, p.ip('null_r1', 'null_lan').ip)
        unused, quarantined, r2, r1 = series('solve_part3')
        assert unused == (f"From {r2} icmp_seq=1 Destination Host Unreachable\n", 0)
        assert quarantined == (f"From {r1} icmp_seq=1 Packet filtered\n", 0)
        unused, quarantined, r2, _r1 = series('untouched')
        assert unused == (f"From {r2} icmp_seq=1 Time to live exceeded\n", 0) and quarantined == ("", 1)
