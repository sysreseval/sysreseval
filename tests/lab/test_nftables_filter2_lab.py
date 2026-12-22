"""Offline tests of the network-firewall lab (lab/sre/nftables-filter2.py): data generation with the
hidden mirror, topology, the ops of the states (echo servers, DNS servers, sshd, mail banners,
resolvers, the solve states), the multi-pass grading contract with synthetic outputs (nothing done: 0,
the reference solution: 100 + the bonus, a bare policy drop: the policy points only, each part alone and
each part left out, one mistake at a time, variants of the rules, a ban placed too late), the three
phases of the hidden mirror, the texts in both languages, the instructor fragments, the hints (three
free levels per part, never a value a form asks for), the order of the choices drawn per project, the
stripped lab file and the English identifiers, and the replay of the outputs a real project gave.

No Docker: the `nft -j list ruleset` of ext1, ext3 and the router are built from the generated data in
the JSON shape of nftables 1.0.6, and a model of the three firewalls answers the probes as the echo
servers / dig / bash / ping do; one switch per piece of work (_work) builds both from the same choice.
The model gave, before the lab ever ran, the points a workstation then gave for real on 2026-11-11 (0,
100 + 6, 97 with a drop in output, 98 with one general stateful rule, a bonus of 3 with the ban rules
placed too late); the rulesets captured that day (tests/mock_data/firewall/nft_json_filter2_*_live.json)
are graded as they are by test_live_captures_get_full_marks, and the outputs of whole evaluations of a
real project (2026-12-22, tests/mock_data/nftables-filter2/) by TestReplay.
"""
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import form_spec, params
from SRE.hints import entry as hint_entry
from SRE.informations import resolve_informations, resolve_text
from SRE.instructor_text import (
    HINT_CLASS, has_instructor, hint_levels, keep_fragments, markdown_to_html,
)
from SRE.instructor_text import strip_instructor as public_text

_REPO = Path(__file__).resolve().parents[2]          # tests/lab/<this file>
sys.path.insert(0, str(_REPO / 'lib'))
sys.path.insert(0, str(_REPO / 'src' / 'tools'))

import check_sre_translations  # noqa: E402
import strip_instructor  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / 'nftables-filter2.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'nftables-filter2'

#: points of each part (part 7: the bonus), and those of its form
PART_POINTS = {1: 5, 2: 20, 3: 12, 4: 13, 5: 20, 6: 30, 7: 6}
FORM_POINTS = {1: 5, 2: 0, 3: 0, 4: 2, 5: 0, 6: 2, 7: 1}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('nftables_filter2_lab_under_test', _LAB_PATH)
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


def _ip(obj):
    return str(obj.ip)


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
# synthetic rulesets (nft -j list ruleset, nftables 1.0.6 shapes)
# ---------------------------------------------------------------------------


def _match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def _payload(proto, field):
    return {"payload": {"protocol": proto, "field": field}}


def _meta(key):
    return {"meta": {"key": key}}


def _ct(*states):
    return _match({"ct": {"key": "state"}}, list(states) if len(states) > 1 else states[0], "in")


ACCEPT, DROP = {"accept": None}, {"drop": None}
REJECT = {"reject": {"type": "icmpx", "expr": "port-unreachable"}}       # inet table, no ip match in the rule: icmpx


def _ruleset(family, chains, rules, sets=()):
    """chains: [(name, hook or None, policy)], rules: [(chain, expr)], sets: [set object]."""
    objs = [{"metainfo": {"version": "1.0.6", "release_name": "Lester Gooch #5", "json_schema_version": 1}},
            {"table": {"family": family, "name": "filter", "handle": 1}}]
    for obj in sets:
        objs.append({"set": dict(obj, family=family, table="filter")})
    for handle, (name, hook, policy) in enumerate(chains, 1):
        chain = {"family": family, "table": "filter", "name": name, "handle": handle}
        if hook:
            chain.update(type="filter", hook=hook, prio=0, policy=policy)
        objs.append({"chain": chain})
    for handle, (chain, expr) in enumerate(rules, 20):
        objs.append({"rule": {"family": family, "table": "filter", "chain": chain, "handle": handle, "expr": expr}})
    return json.dumps({"nftables": objs})


def _internal(d):
    return {"prefix": {"addr": str(d.nets.int.network_address), "len": d.nets.int.prefixlen}}


def _host_json(lab, d, family='inet', generic_ct=False, output='reject', policy='drop', by_name=False, input_rules=True,
               tcp_return=True, lo=True, legacy_server_rules=False):
    """ext1 after `final` (or a variant: one general stateful rule, a drop in output, iifname, two ICMP rules, no
    input chain, an input chain without its TCP return rule or without lo, the server rules of question 3 as they
    were on ext1 before the server got a machine of its own)."""
    ext2 = _ip(d.ips.ext2)
    chains, rules = [], []
    if input_rules:
        chains.append(('input', 'input', policy))
        if lo:
            rules.append(('input', [_match(_meta("iifname" if by_name else "iif"), "lo"), ACCEPT]))
        if generic_ct:
            rules.append(('input', [_ct("established", "related"), ACCEPT]))
        else:
            rules.append(('input', [_match(_payload("ip", "saddr"), ext2), _match(_payload("udp", "sport"), 53),
                                    _ct("established"), ACCEPT]))
            if tcp_return:
                rules.append(('input', [_match(_meta("l4proto"), "tcp"), _ct("established", "related"), ACCEPT]))
        if by_name:
            rules += [('input', [_match(_payload("icmp", "type"), "echo-request"), ACCEPT]),
                      ('input', [_match(_payload("icmp", "type"), "echo-reply"), ACCEPT])]
        else:
            rules.append(('input', [_match(_payload("icmp", "type"), {"set": ["echo-reply", "echo-request"]}), ACCEPT]))
        if legacy_server_rules:
            rules += [('input', [_match(_payload("tcp", "dport"), 80), ACCEPT]),
                      ('input', [_match(_payload("ip", "saddr"), _internal(d)), _match(_payload("tcp", "dport"), 22), ACCEPT])]
    if output:
        chains.append(('output', 'output', 'accept'))
        if by_name:      # one rule: ip daddr != ext2 tcp dport 25 reject
            rules.append(('output', [_match(_payload("ip", "daddr"), ext2, "!="), _match(_payload("tcp", "dport"), 25), REJECT]))
        else:
            rules += [('output', [_match(_payload("ip", "daddr"), ext2), _match(_payload("tcp", "dport"), 25), ACCEPT]),
                      ('output', [_match(_payload("tcp", "dport"), 25), REJECT if output == 'reject' else DROP])]
    return _ruleset(family, chains, rules) if chains else ""


def _server_json(lab, d, family='inet', policy='drop'):
    """ext3 after `final`: its input chain."""
    rules = [('input', [_match(_meta("iif"), "lo"), ACCEPT]),
             ('input', [_match(_payload("tcp", "dport"), 80), ACCEPT]),
             ('input', [_match(_payload("ip", "saddr"), _internal(d)), _match(_payload("tcp", "dport"), 22), ACCEPT])]
    return _ruleset(family, [('input', 'input', policy)], rules)


def _iface(key, name):
    return _match(_meta(key), name)


def _router_json(lab, d, family='inet', router_input=True, forward=True, forward_policy='drop', flows=True, ban='first',
                 by_index=False, set_name=None, banned=()):
    """The router after `final` (or a variant: no input chain, no forward chain, a forward chain that accepts, a
    forward chain holding the ban rules only, the ban rules after the stateful rule or missing, iif / oif, a crafted
    set name, elements in the set)."""
    dmz1, dmz2, ext2, int1 = (_ip(getattr(d.ips, m)) for m in ('dmz1', 'dmz2', 'ext2', 'int1'))
    iif, oif = ('iif', 'oif') if by_index else ('iifname', 'oifname')
    set_name = set_name or lab.BAN_SET
    chains, rules, sets = [], [], []
    if router_input:
        chains.append(('input', 'input', 'drop'))
        rules += [('input', [_iface('iif', 'lo'), ACCEPT]),
                  ('input', [_match(_meta(iif), {"set": ["eth1", "eth2"]}), _match(_payload("icmp", "type"), "echo-request"), ACCEPT]),
                  ('input', [_match(_payload("icmp", "type"), "echo-reply"), ACCEPT]),
                  ('input', [_match(_payload("ip", "saddr"), dmz1), _match(_payload("udp", "sport"), 53), _ct("established"), ACCEPT]),
                  ('input', [_iface(iif, 'eth0'), _match(_meta("l4proto"), "tcp"), _ct("established", "related"), ACCEPT]),
                  ('input', [_iface(iif, 'eth2'), _match(_payload("ip", "saddr"), int1), _match(_payload("tcp", "dport"), 22), ACCEPT])]
    if forward:
        chains.append(('forward', 'forward', forward_policy))
        established = [('forward', [_ct("established", "related"), ACCEPT])] if flows else []
        ban_rules = [('forward', [_iface(iif, 'eth0'), _iface(oif, 'eth2'), _match(_payload("ip", "saddr"), "@" + set_name), DROP]),
                     ('forward', [_iface(iif, 'eth0'), _iface(oif, 'eth2'), _match(_payload("tcp", "dport"), 22),
                                  {"set": {"op": "add", "elem": _payload("ip", "saddr"), "set": "@" + set_name}}])]
        flow_rules = [('forward', [_iface(iif, 'eth2'), _iface(oif, 'eth1'), _match(_payload("icmp", "type"), "echo-request"), ACCEPT]),
                      ('forward', [_iface(iif, 'eth2'), _iface(oif, 'eth0'), _match(_payload("ip", "daddr"), ext2),
                                   _match(_payload("udp", "dport"), 53), ACCEPT]),
                      ('forward', [_iface(iif, 'eth2'), _iface(oif, 'eth0'), _match(_payload("tcp", "dport"), 80), ACCEPT]),
                      ('forward', [_match(_meta(iif), {"set": ["eth0", "eth2"]}), _iface(oif, 'eth1'), _match(_payload("ip", "daddr"), dmz1),
                                   _match(_payload("tcp", "dport"), 80), ACCEPT]),
                      ('forward', [_iface(iif, 'eth1'), _iface(oif, 'eth0'), _match(_payload("ip", "saddr"), dmz2),
                                   _match(_payload("udp", "dport"), 53), ACCEPT]),
                      ('forward', [_iface(iif, 'eth2'), _iface(oif, 'eth1'), _match(_payload("ip", "daddr"), dmz2),
                                   _match(_payload("udp", "dport"), 53), ACCEPT])] if flows else []
        if ban == 'first':
            rules += ban_rules + established + flow_rules
        elif ban == 'last':
            rules += established + flow_rules + ban_rules
        else:
            rules += established + flow_rules
        if ban:
            # nftables 1.0.6 lists the `timeout` flag only for a set declared `flags dynamic,timeout`
            ban_set = {"name": set_name, "type": "ipv4_addr", "handle": 9, "size": 65535, "flags": ["timeout"],
                       "timeout": lab.BAN_SECONDS}
            if banned:
                ban_set["elem"] = [{"elem": {"val": address, "expires": 40}} for address in banned]
            sets.append(ban_set)
    return _ruleset(family, chains, rules, sets) if chains else ""


# ---------------------------------------------------------------------------
# a model of the three firewalls, as the probes see them on the hidden clones
# ---------------------------------------------------------------------------

_CURL = re.compile(r"curl -s -m \d+ http://([0-9.]+):(\d+)/")
_DIG = re.compile(r"dig \+time=\d+ \+tries=1 \+short -p 53 @([0-9.]+) (\S+) A")
_TCP = re.compile(r"/dev/tcp/([0-9.]+)/(\d+)")
_PING = re.compile(r"ping -c \d+ -W \d+ ([0-9.]+)")


class Model:
    """The pieces of work done, as the probes of the three phases see them.  host: the input chain of ext1
    (question 2, probed at step 3, its output chains opened; host_tcp: with its TCP return rule, host_lo: with lo,
    generic_ct: one general stateful rule instead of the DNS and TCP rules); output: its output chain ('reject',
    'drop' or None, probed at step 9, its input chains opened); server: the input chain of ext3 (question 3, step
    3); router: the input chain of the router (question 5); forward: its forward chain (question 6); ban: 'first'
    (the reference), 'last' (after the stateful rule) or None; the router filters from step 5 to step 7."""

    def __init__(self, lab, d, host=True, server=True, output='reject', router=True, forward=True, ban='first',
                 generic_ct=False, host_tcp=True, host_lo=True, resolver=None):
        self.lab, self.d = lab, d
        self.host, self.server, self.output = host, server, output
        self.router, self.forward, self.ban = router, forward, ban
        self.generic_ct, self.host_tcp, self.host_lo = generic_ct, host_tcp, host_lo
        self.resolver = resolver
        self.banned = set()
        self.owner = {_ip(getattr(d.ips, m)): m for m in lab.HOSTS}
        self.owner.update({_ip(getattr(d.ips, f"router_{zone}")): 'router' for zone in lab.ZONES})

    def zone(self, machine):
        return self.lab.ZONE_OF.get(machine, 'router')

    def router_phase(self, step):
        return self.lab.ROUTER_PROBE_STEP <= step <= self.lab.BAN_STEP

    def listens(self, machine, port):
        return (port in (80, 8080) or (port == 22 and machine in self.lab.SSH_SERVERS)
                or (port == 25 and machine in self.lab.MAIL_SERVERS))

    def crossing(self, src, dst, step, kind, port=None):
        """True when the forward chain lets a NEW exchange src -> dst through, and its replies back."""
        if 'router' in (src, dst) or self.zone(src) == self.zone(dst) or not self.router_phase(step):
            return True
        a, b = self.zone(src), self.zone(dst)
        if self.ban == 'first' and ((a == 'ext' and b == 'int' and src in self.banned)
                                    or (a == 'int' and b == 'ext' and dst in self.banned)):
            return False
        if not self.forward:
            return True
        if kind == 'icmp':
            return (a, b) == ('int', 'dmz')
        if kind == 'udp':
            return ((a, b) == ('int', 'ext') and dst == 'ext2') or (src == 'dmz2' and b == 'ext') or (a == 'int' and dst == 'dmz2')
        return ((a, b) == ('int', 'ext') and port == 80) or (a in ('ext', 'int') and dst == 'dmz1' and port == 80)

    def filters(self, machine, step):
        """True when the input chain of *machine* filters at *step*."""
        if machine == 'ext1':
            return self.host and step == self.lab.HOST_PROBE_STEP
        if machine == 'ext3':
            return self.server and step == self.lab.HOST_PROBE_STEP
        if machine == 'router':
            return self.router and self.router_phase(step)
        return False

    def tcp(self, src, dst, port, step):
        if src == dst:
            if self.filters(src, step) and src == 'ext1' and not self.host_lo:
                return 'dropped'
            return 'open' if self.listens(dst, port) else 'refused'
        if src == 'ext1' and self.output and step == self.lab.OUTPUT_PROBE_STEP and port == 25 and dst != 'ext2':
            return 'refused' if self.output == 'reject' else 'dropped'
        if self.ban and self.router_phase(step) and port == 22 and self.zone(src) == 'ext' and self.zone(dst) == 'int':
            self.banned.add(src)            # the trap: the packet reached the `add @banned` rule
        if not self.crossing(src, dst, step, 'tcp', port):
            return 'dropped'
        if self.filters(dst, step):
            allowed = ((dst == 'ext3' and (port == 80 or (port == 22 and self.zone(src) == 'int')))
                       or (dst == 'router' and port == 22 and src == 'int1'))
            if not allowed:
                return 'dropped'
        if self.filters(src, step):
            if src == 'router' and self.zone(dst) != 'ext':
                return 'dropped'            # the router only accepts the TCP replies arriving on eth0
            if src == 'ext1' and not (self.host_tcp or self.generic_ct):
                return 'dropped'            # no rule lets the SYN-ACK in
        return 'open' if self.listens(dst, port) else 'refused'

    def dns(self, src, dst, step):
        if dst not in self.lab.DNS_SERVERS or not self.crossing(src, dst, step, 'udp'):
            return False
        if self.filters(dst, step):
            return False                    # a new UDP exchange towards a filtering machine
        if self.filters(src, step):
            return self.generic_ct or dst == {'ext1': 'ext2', 'router': 'dmz1'}[src]
        return True

    def ping(self, src, dst, step):
        if not self.crossing(src, dst, step, 'icmp'):
            return False
        if self.filters(dst, step) and dst == 'router':
            return self.zone(src) in ('dmz', 'int')
        return True

    def __call__(self, machine, command, step):
        lab, d = self.lab, self.d
        src = lab.visible(machine)
        m = _CURL.search(command)
        if m:
            ip, port = m.group(1), int(m.group(2))
            dst = src if ip == '127.0.0.1' else self.owner[ip]
            if self.tcp(src, dst, port, step) != 'open':
                return "", 28
            ttl = 64 if (dst == src or 'router' in (src, dst) or self.zone(src) == self.zone(dst)) else 63
            return f"SERVER={dst}\nSERVER_IP={ip}\nSERVER_PORT={port}\nCLIENT_IP=192.0.2.1\nCLIENT_PORT=40000\nTTL={ttl}\n", 0
        m = _DIG.search(command)
        if m:
            assert m.group(2) == f"{lab.DNS_NAME}.{lab.DOMAIN}"
            if self.dns(src, self.owner[m.group(1)], step):
                return _ip(getattr(d.ips, lab.DNS_NAME)) + "\n", 0
            return f";; communications error to {m.group(1)}#53: timed out\n;; no servers could be reached\n", 9
        m = _TCP.search(command)
        if m:
            verdict = self.tcp(src, self.owner[m.group(1)], int(m.group(2)), step)
            return {"open": "RC=0\n", "refused": "RC=1\n", "dropped": "RC=124\n"}[verdict], 0
        m = _PING.search(command)
        if m:
            ip = m.group(1)
            if self.ping(src, self.owner[ip], step):
                return f"PING {ip} ({ip}) 56(84) bytes of data.\n64 bytes from {ip}: icmp_seq=1 ttl=63 time=0.3 ms\n", 0
            return f"PING {ip} ({ip}) 56(84) bytes of data.\n\n--- {ip} ping statistics ---\n1 packets transmitted, 0 received, 100% packet loss, time 0ms\n", 1
        return None


def _outputs(model, host_json="", router_json="", server_json=""):
    """The outputs function of _simulate for a model and the JSON of the three rulesets ('' = nothing loaded)."""
    def outputs(lab, ns, machine, command, step):
        listings = {'ext1': host_json, 'ext3': server_json, 'router': router_json}
        if command == 'nft -j list ruleset' and machine in listings:
            return listings[machine], 0
        if command == 'nft list ruleset' and machine in listings:
            return ("table inet filter {\n}\n" if listings[machine] else ""), 0
        if command == 'cat /etc/resolv.conf' and machine == 'int1':
            return ns.resolv_conf(model.resolver or lab.RESOLVER['int1']), 0
        probe = model(machine, command, step)
        return probe if probe is not None else ("", 0)
    return outputs


def _work(lab, d, host=True, server=True, output='reject', router=True, forward=True, ban='first', generic_ct=False,
          host_tcp=True, host_lo=True, resolver='dmz2', family='inet', by_name=False, by_index=False, banned=()):
    """The outputs of a project where the pieces of work given are done (the reference by default): the listings
    and the model are built from the same choice.  resolver: the DNS server of int1 (question 6 (h))."""
    host_json = (_host_json(lab, d, family=family, generic_ct=generic_ct, output=output, by_name=by_name,
                            input_rules=host, tcp_return=host_tcp, lo=host_lo) if (host or output) else "")
    server_json = _server_json(lab, d, family=family) if server else ""
    router_json = (_router_json(lab, d, family=family, router_input=router, forward=bool(forward or ban),
                                forward_policy='drop' if forward else 'accept', flows=forward, ban=ban,
                                by_index=by_index, banned=banned) if (router or forward or ban) else "")
    model = Model(lab, d, host=host, server=server, output=output, router=router, forward=forward, ban=ban,
                  generic_ct=generic_ct, host_tcp=host_tcp, host_lo=host_lo, resolver=resolver)
    return _outputs(model, host_json, router_json, server_json)


def _parts_done(lab, d, parts):
    """_work for the parts *parts* done and the others untouched."""
    return _work(lab, d, host=2 in parts, server=3 in parts, output='reject' if 4 in parts else None,
                 router=5 in parts, forward=6 in parts, ban='first' if 7 in parts else None,
                 resolver='dmz2' if 6 in parts else None)


def _simulate(lab, data, tmp_pub_dir, outputs, instructor_mode=False, cheat=True, answers=None, hints=()):
    """Multi-pass grade() like run_tests(): returns (grade, net_scheme).  The answers: *answers* when given, else the
    cheat answers of `final` (none with cheat=False).  hints: the entries of the hints taken (SRE.hints)."""
    name = _running_name()
    marker = Path(params.instructor_mode_marker_filename(name))
    if instructor_mode:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    elif marker.exists():
        marker.unlink()
    ns = lab.NetScheme(data=data, running_lab_name=name)
    grade = lab.Grade(net_scheme=ns)
    grade._hints = [dict(e) for e in hints]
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


def _cheat(lab, data, tmp_pub_dir, states):
    """The cheat answers of the solve states *states*, merged (each form belongs to one part)."""
    grade, _ = _simulate(lab, data, tmp_pub_dir, _work(lab, data), cheat=False)
    answers = {}
    for state in states:
        answers.update(grade.get_cheat_answers(state) or {})
    return answers


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _totals(grade):
    """(points of the regular elements, points of the bonus elements)."""
    elements = grade.get_grade_list()
    return sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus)


def _part(grade, title):
    return sum(e.grade for e in grade.get_grade_list() if str(e.grade_part) == title)


def _parts(grade):
    return [_part(grade, f'part{i}') for i in range(1, 8)]


def _lost(grade):
    """{element: points below its maximum}."""
    return {str(e.title): e.max_grade - e.grade for e in grade.get_grade_list() if e.grade != e.max_grade}


# ---------------------------------------------------------------------------
# data and topology
# ---------------------------------------------------------------------------


def test_data_generation_and_round_trip(lab, data):
    d = data
    nets = [d.nets.ext, d.nets.dmz, d.nets.int]
    assert all(n.prefixlen == 24 for n in nets) and len(set(nets)) == 3
    for machine, zone in lab.ZONE_OF.items():
        net = getattr(d.nets, zone)
        assert getattr(d.ips, machine).ip == net.network_address + lab.HOST_PARTS[machine]
        assert getattr(d.ips, machine).network == net
        assert getattr(d.ips, machine + '_h') == getattr(d.ips, machine)
    for zone in lab.ZONES:
        router = getattr(d.ips, f"router_{zone}")
        assert router.ip == getattr(d.nets, zone).network_address + lab.ROUTER_PARTS[zone]
        assert getattr(d.ips, f"router_h_{zone}_h") == router and getattr(d.nets, zone + '_h') == getattr(d.nets, zone)
    assert d.ips.ext3.ip == d.nets.ext.network_address + 53
    blob = d.to_json()
    again = lab.Data.from_json(blob)
    assert again.to_json() == blob and again.ips.dmz2 == d.ips.dmz2
    assert lab.ip_of(d, 'int1_h') == d.ips.int1 and lab.visible('router_h') == 'router' and lab.clone('ext1') == 'ext1_h'
    for _ in range(5):
        other = lab.Data.generate()
        for zone in lab.ZONES:
            assert not getattr(other.nets, zone).overlaps(lab.IPv4Network("172.17.0.0/16"))


def test_topology_and_machines(lab, data):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    visible = ['ext1', 'ext2', 'ext3', 'router', 'dmz1', 'dmz2', 'int1', 'int2']
    assert ns.get_machine_names() == visible + [m + '_h' for m in visible]
    nets = {n.name: n for n in ns.get_networks()}
    assert set(nets) == {'ext', 'dmz', 'int', 'ext_h', 'dmz_h', 'int_h'}
    assert all(n.mode == params.default_network_mode for n in nets.values())      # hubs: no network plugin needed
    assert [m.name for m in nets['ext'].get_machines()] == ['ext1', 'ext2', 'ext3', 'router']
    assert [m.name for m in nets['dmz'].get_machines()] == ['dmz1', 'dmz2', 'router']
    assert [m.name for m in nets['int_h'].get_machines()] == ['int1_h', 'int2_h', 'router_h']
    assert [n.name for n in ns.get_visible_networks()] == ['ext', 'dmz', 'int']
    machines = {m.name: m for m in ns.get_machines()}
    assert all(machines[m].hidden and not machines[m].allow_connection for m in machines if m.endswith('_h'))
    assert not any(machines[m].hidden for m in visible)
    for suffix in ('', '_h'):       # the interfaces of the router: eth0 outside, eth1 the DMZ, eth2 inside
        adapters = machines['router' + suffix].net_adapters
        assert {net.name: a.interface for net, a in adapters.items()} == {'ext' + suffix: 0, 'dmz' + suffix: 1, 'int' + suffix: 2}


def test_initial_ops(lab, data):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    ops = _state_ops(ns, 'initial')
    d = data
    for m in ns.get_machine_names():
        name = lab.visible(m)
        cmds, files = _cmds(ops, 1, m), _files(ops, 1, m)
        assert 'nft flush ruleset' in cmds
        assert any(f'sysctl -w net.ipv4.ip_forward={1 if name == "router" else 0}' in c for c in cmds), m
        start = [c for c in cmds if 'sre_server_echo.py' in c and 'python3' in c]
        assert len(start) == 1 and start[0].endswith(f" {name} 80 8080'"), (m, start)
        assert files['/etc/hosts'] == f"127.0.0.1\tlocalhost\n127.0.1.1\t{name}\n"       # names: by DNS only
        resolver = lab.RESOLVER[name]
        address = '127.0.0.1' if resolver is None else _ip(getattr(d.ips, resolver))
        assert files['/etc/resolv.conf'] == f"search lab\nnameserver {address}\noptions timeout:1 attempts:1\n"
        unbound = [c for c in cmds if 'unbound -c' in c]
        assert bool(unbound) == (name in lab.DNS_SERVERS) == ('/etc/unbound/unbound.conf' in files)
        assert ('/usr/local/sbin/sre_tcp_server_25.py' in files) == (name in lab.MAIL_SERVERS)
        if name in lab.MAIL_SERVERS:
            assert files['/var/lib/sre_tcp_server_25.answer'] == f"220 {name}.lab ESMTP\r\n"
        assert (_cmds(ops, 2, m) == ['systemctl start ssh']) == (name in lab.SSH_SERVERS)
    assert lab.SSH_SERVERS == ('ext1', 'ext3', 'router')
    conf = _files(ops, 1, 'dmz2_h')['/etc/unbound/unbound.conf']
    for machine in lab.HOSTS:
        assert f'local-data: "{machine}.lab. IN A {_ip(getattr(d.ips, machine))}"' in conf
    assert f'local-data: "router-dmz.lab. IN A {_ip(d.ips.router_dmz)}"' in conf and 'local-zone: "lab." static' in conf
    assert lab.RESOLVER == {'ext1': 'ext2', 'ext2': None, 'ext3': 'ext2', 'dmz1': None, 'dmz2': None, 'int1': 'ext2',
                            'int2': 'ext2', 'router': 'dmz1'}
    for suffix in ('', '_h'):
        assert f"ip address add {d.ips.ext1} dev eth0" in _cmds(ops, 1, 'ext1' + suffix)
        assert f"ip address add {d.ips.ext3} dev eth0" in _cmds(ops, 1, 'ext3' + suffix)
        assert f"ip route add default via {_ip(d.ips.router_dmz)}" in _cmds(ops, 1, 'dmz2' + suffix)
        assert f"ip route add default via {_ip(d.ips.router_int)}" in _cmds(ops, 1, 'int1' + suffix)
        router = _cmds(ops, 1, 'router' + suffix)
        for zone, iface in (('ext', 'eth0'), ('dmz', 'eth1'), ('int', 'eth2')):
            assert f"ip link set {iface} up; ip address add {getattr(d.ips, 'router_' + zone)} dev {iface}" in router


def test_final_ops(lab, data):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    ops = _state_ops(ns, 'final')
    assert sorted(ops) == [(1, 'ext1'), (1, 'ext3'), (1, 'int1'), (1, 'router')]
    host, server, router = _cmds(ops, 1, 'ext1'), _cmds(ops, 1, 'ext3'), _cmds(ops, 1, 'router')
    assert host[0] == 'nft flush ruleset' and host[1:] == ns.cmds_host() and len(host) == 10
    assert server[0] == 'nft flush ruleset' and server[1:] == ns.cmds_server() and len(server) == 6
    assert router[0] == 'nft flush ruleset' and router[1:] == ns.cmds_router() and len(router) == 20
    assert all(c.startswith('nft ') for c in host + server + router)
    text = "\n".join(host + server + router)
    d = data
    assert f"input ip saddr {_ip(d.ips.ext2)} udp sport 53 ct state established accept" in text
    assert f"input ip saddr {d.nets.int} tcp dport 22 accept" in "\n".join(server)
    assert "tcp dport 80" not in "\n".join(host) and "tcp dport 22" not in "\n".join(host)    # the server is ext3
    assert f"output ip daddr {_ip(d.ips.ext2)} tcp dport 25 accept" in text and "output tcp dport 25 reject" in text
    assert "nft 'add rule inet filter input iifname { eth1, eth2 } icmp type echo-request accept'" in text
    assert f"input iifname eth2 ip saddr {_ip(d.ips.int1)} tcp dport 22 accept" in text
    assert "nft 'add chain inet filter forward { type filter hook forward priority 0; policy drop; }'" in text
    assert f"nft 'add rule inet filter forward iifname {{ eth0, eth2 }} oifname eth1 ip daddr {_ip(d.ips.dmz1)} tcp dport 80 accept'" in text
    assert "nft 'add set inet filter banned { type ipv4_addr; flags dynamic,timeout; timeout 60s; }'" in text
    # the two inserts: the drop on the set ends up first, before the rule feeding it
    assert router[-2:] == ["nft 'insert rule inet filter forward iifname eth0 oifname eth2 tcp dport 22 add @banned { ip saddr }'",
                           "nft insert rule inet filter forward iifname eth0 oifname eth2 ip saddr @banned drop"]
    # every brace and every quoted word is inside single quotes: the shell passes them to nft untouched
    for c in host + server + router:
        assert ('{' in c) == c.startswith("nft '") and '"' not in c
    assert _files(ops, 1, 'int1')['/etc/resolv.conf'].splitlines()[1] == f"nameserver {_ip(d.ips.dmz2)}"


def test_solve_state_ops(lab, data):
    """Each solve state applies its part only: its chain destroyed and declared again, the other chains kept."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    replace = ["nft add table inet filter"]
    expected = {
        'solve_part2': ('ext1', 'input', ns.cmds_host_input()),
        'solve_part3': ('ext3', 'input', ns.cmds_server()),
        'solve_part4': ('ext1', 'output', ns.cmds_host_output()),
        'solve_part5': ('router', 'input', ns.cmds_router_input()),
        'solve_part6': ('router', 'forward', ns.cmds_router_forward()),
    }
    for state, (machine, chain, commands) in expected.items():
        ops = _state_ops(ns, state)
        machines = {m for (_, m) in ops}
        assert machines == ({machine, 'int1'} if state == 'solve_part6' else {machine}), state
        assert _cmds(ops, 1, machine) == replace + [f"nft destroy chain inet filter {chain}"] + commands, state
    assert _files(_state_ops(ns, 'solve_part6'), 1, 'int1')['/etc/resolv.conf'].splitlines()[1] == f"nameserver {_ip(data.ips.dmz2)}"
    assert _state_ops(ns, 'solve_part1') == {}
    ban = _cmds(_state_ops(ns, 'solve_part7'), 1, 'router')
    assert ban[:2] == replace + ["nft 'add chain inet filter forward { type filter hook forward priority 0; }'"]
    assert ban[2].startswith("nft -a list chain inet filter forward | sed -n 's/.*@banned .*# handle \\([0-9]*\\)$/\\1/p'")
    assert ban[2].endswith("| while read h; do nft delete rule inet filter forward handle $h; done")
    assert ban[3:] == ns.cmds_router_ban()
    # every state but initial says what it applies, in both languages (the States menu shows it)
    for state, method in vars(lab.NetScheme).items():
        # the lifecycle states (initial, save, restore) are never listed in the States menu
        if getattr(method, '_is_sre_state', False) and state not in ('initial', 'save', 'restore'):
            description = method._sre_state_description
            assert _text(description, 'fr') and _text(description, 'fr') != _text(description, 'en'), state


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


def test_grading_nothing_done(lab, data, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, _parts_done(lab, data, ()), cheat=False)
    grades = _grades(grade)
    assert _totals(grade) == (0, 0), {k: v for k, v in grades.items() if v[0]}
    elements = grade.get_grade_list()
    assert sum(e.max_grade for e in elements if not e.bonus) == 100 and len(elements) == 42
    assert [str(e.title) for e in elements if e.bonus] == ['ban_set', 'ban_rules', 'ban_works', 'q_ban']
    assert sum(e.max_grade for e in elements if e.bonus) == 6
    assert [str(p.title) for p in grade.get_grade_parts()] == [f'part{i}' for i in range(1, 8)]
    tests = grade.get_tests()
    # empty rulesets: the clones are flushed in the three phases, nothing is loaded, no chain is opened
    for machine, step in (('ext1_h', lab.HOST_LOAD_STEP), ('ext3_h', lab.HOST_LOAD_STEP), ('router_h', lab.HOST_LOAD_STEP),
                          ('ext1_h', lab.ROUTER_LOAD_STEP), ('router_h', lab.ROUTER_LOAD_STEP),
                          ('ext1_h', lab.OUTPUT_LOAD_STEP), ('router_h', lab.OUTPUT_LOAD_STEP)):
        assert [c for c, _ in tests[(machine, step)]] == ['nft flush ruleset'], (machine, step)


def test_grading_everything_done(lab, data, tmp_pub_dir):
    grade, ns = _simulate(lab, data, tmp_pub_dir, _work(lab, data))
    grades = _grades(grade)
    short = {k: v for k, v in grades.items() if v[0] != v[1]}
    assert not short, short
    assert _totals(grade) == (100, 6)
    assert _parts(grade) == [PART_POINTS[i] for i in range(1, 8)]
    tests = grade.get_tests()
    assert grade.max_step == lab.OUTPUT_PROBE_STEP == 9

    def commands(machine, step):
        return [c for c, _ in tests[(machine, step)]]

    # phase 1: ext1 loaded without its output chain, ext3 loaded, the router open
    host_load = commands('ext1_h', lab.HOST_LOAD_STEP)
    assert host_load[0] == 'nft flush ruleset' and 'base64 -d | nft -f -' in host_load[1]
    assert host_load[2:] == ['nft flush chain inet filter output', "nft 'chain inet filter output { policy accept; }'"]
    server_load = commands('ext3_h', lab.HOST_LOAD_STEP)
    assert server_load[0] == 'nft flush ruleset' and len(server_load) == 2 and 'base64 -d | nft -f -' in server_load[1]
    assert commands('router_h', lab.HOST_LOAD_STEP) == ['nft flush ruleset']
    # phase 2: ext1 open, the router loaded, its fed set emptied
    assert commands('ext1_h', lab.ROUTER_LOAD_STEP) == ['nft flush ruleset']
    router_load = commands('router_h', lab.ROUTER_LOAD_STEP)
    assert router_load[0] == 'nft flush ruleset' and 'base64 -d | nft -f -' in router_load[1]
    assert router_load[2:] == ['nft flush set inet filter banned']
    # phase 3: ext1 loaded again without its input chain, the router open
    output_load = commands('ext1_h', lab.OUTPUT_LOAD_STEP)
    assert output_load[0] == 'nft flush ruleset' and output_load[1] == host_load[1]
    assert output_load[2:] == ['nft flush chain inet filter input', "nft 'chain inet filter input { policy accept; }'"]
    assert commands('router_h', lab.OUTPUT_LOAD_STEP) == ['nft flush ruleset']
    # nothing but the listings runs on the machines of the students
    visible = {m for (m, s) in tests if not m.endswith('_h')}
    assert visible == {'ext1', 'ext3', 'router', 'int1'} and all(s == 1 for (m, s) in tests if not m.endswith('_h'))
    assert {m for (m, s) in tests if s == lab.HOST_PROBE_STEP} == {'ext1_h', 'ext3_h', 'ext2_h', 'dmz1_h', 'int1_h', 'int2_h'}
    assert {m for (m, s) in tests if s == lab.ROUTER_PROBE_STEP} == {'router_h', 'ext1_h', 'ext2_h', 'dmz1_h', 'dmz2_h',
                                                                    'int1_h', 'int2_h'}
    assert [(m, len(c)) for (m, s), c in tests.items() if s == lab.TRAP_STEP] == [('ext1_h', 1)]
    assert [(m, len(c)) for (m, s), c in tests.items() if s == lab.BAN_STEP] == [('int2_h', 2)]
    # the listing of the clone and the two mail probes
    assert [(m, len(c)) for (m, s), c in tests.items() if s == lab.OUTPUT_PROBE_STEP] == [('ext1_h', 3)]


def _bare_outputs(lab, d, host=False, server=False, router_input=False, forward=False):
    """Base chains with the policy drop and no rule: every probe crossing a dropping chain fails."""
    host_json = lab_json = ""
    if host:
        host_json = _ruleset('inet', [('input', 'input', 'drop')], [])
    server_json = _ruleset('inet', [('input', 'input', 'drop')], []) if server else ""
    chains = ([('input', 'input', 'drop')] if router_input else []) + ([('forward', 'forward', 'drop')] if forward else [])
    lab_json = _ruleset('inet', chains, []) if chains else ""
    owner = {_ip(getattr(d.ips, m)): m for m in lab.HOSTS}
    owner.update({_ip(getattr(d.ips, f"router_{z}")): 'router' for z in lab.ZONES})

    def blocked(src, dst, step):
        if step == lab.HOST_PROBE_STEP:
            return (host and 'ext1' in (src, dst)) or (server and dst == 'ext3')
        if lab.ROUTER_PROBE_STEP <= step <= lab.BAN_STEP:
            if router_input and 'router' in (src, dst):
                return True
            return forward and 'router' not in (src, dst) and lab.ZONE_OF[src] != lab.ZONE_OF[dst]
        return False                    # step 9: the input chains of ext1 are opened

    def outputs(lab_, ns, machine, command, step):
        listings = {'ext1': host_json, 'ext3': server_json, 'router': lab_json}
        if command == 'nft -j list ruleset' and machine in listings:
            return listings[machine], 0
        if command == 'cat /etc/resolv.conf':
            return ns.resolv_conf(lab.RESOLVER['int1']), 0
        src = lab.visible(machine)
        for regexp, kind in ((_CURL, 'curl'), (_DIG, 'dig'), (_TCP, 'tcp'), (_PING, 'ping')):
            m = regexp.search(command)
            if not m:
                continue
            dst = src if m.group(1) == '127.0.0.1' else owner[m.group(1)]
            bad = blocked(src, dst, step)
            if kind == 'curl':
                return ("", 28) if bad else (f"SERVER={dst}\nTTL=63\n", 0)
            if kind == 'dig':
                return ("", 9) if bad or dst not in lab.DNS_SERVERS else (_ip(d.ips.ext1) + "\n", 0)
            if kind == 'tcp':
                port = int(m.group(2))
                listens = port in (80, 8080) or (port == 22 and dst in lab.SSH_SERVERS) or (port == 25 and dst in lab.MAIL_SERVERS)
                return ("RC=124\n" if bad else ("RC=0\n" if listens else "RC=1\n")), 0
            return ("1 packets transmitted, 0 received" if bad else "64 bytes from x"), 0
        return "", 0
    return outputs


def test_a_bare_policy_drop_scores_only_the_policy(lab, data, tmp_pub_dir):
    """The four input / forward chains with the policy drop and no rule: what they block counts only when the
    neighbouring flow that must pass does, so only the three policy elements score (it was 29 / 100 live on a test host,
    2026-12-06, before the elements that block were tied to a flow of their own part)."""
    outputs = _bare_outputs(lab, data, host=True, server=True, router_input=True, forward=True)
    grade, _ = _simulate(lab, data, tmp_pub_dir, outputs, cheat=False)
    scoring = {k: v for k, v in _grades(grade).items() if v[0]}
    assert scoring == {'host_policy_drop': (3, 3), 'router_policy_drop': (3, 3), 'forward_policy_drop': (2, 2)}
    assert _totals(grade) == (8, 0)


@pytest.mark.parametrize('n', [1, 2, 3, 4, 5, 6, 7])
def test_parts_are_independent(lab, data, tmp_pub_dir, n):
    """A part done alone gives all its points and nothing to the others; left out alone, it costs its points and no
    others.  The forms: those of the solve states of the parts done."""
    others = [m for m in PART_POINTS if m != n]
    grade, _ = _simulate(lab, data, tmp_pub_dir, _parts_done(lab, data, [n]),
                         answers=_cheat(lab, data, tmp_pub_dir, [f'solve_part{n}']))
    assert _part(grade, f'part{n}') == PART_POINTS[n], _grades(grade)
    assert all(_part(grade, f'part{m}') == 0 for m in others), _grades(grade)
    grade, _ = _simulate(lab, data, tmp_pub_dir, _parts_done(lab, data, others),
                         answers=_cheat(lab, data, tmp_pub_dir, [f'solve_part{m}' for m in others]))
    assert _part(grade, f'part{n}') == 0, _grades(grade)
    assert all(_part(grade, f'part{m}') == PART_POINTS[m] for m in others), _grades(grade)
    # without the forms: the points of the probes and of the rulesets only
    grade, _ = _simulate(lab, data, tmp_pub_dir, _parts_done(lab, data, [n]), cheat=False)
    assert _part(grade, f'part{n}') == PART_POINTS[n] - FORM_POINTS[n]


@pytest.mark.parametrize('change, lost', [
    ({'host_tcp': False}, {'host_tcp_out': 4}),                         # part 4 no longer pays for it (it lost 3)
    ({'host_lo': False}, {'host_loopback': 2}),                         # nor for this (it lost 6)
    ({'host': False}, {'host_policy_drop': 3, 'host_loopback': 2, 'host_dns_default': 4, 'host_dns_restricted': 3,
                       'host_tcp_out': 4, 'host_ping': 4}),
    ({'generic_ct': True}, {'host_dns_restricted': 2}),                 # every DNS server is answered
    ({'server': False}, {'host_http_open': 4, 'host_alt_closed': 2, 'host_ssh_internal': 3, 'host_ssh_others': 3}),
    ({'output': 'drop'}, {'out_mail_reject': 3}),
    ({'output': None}, {'out_mail_allowed': 3, 'out_mail_blocked': 3, 'out_mail_reject': 3, 'out_rule': 2}),
    ({'router': False}, {'router_policy_drop': 3, 'router_loopback': 1, 'router_ping_inside': 4, 'router_ping_outside': 2,
                         'router_ping_out': 2, 'router_dns': 2, 'router_tcp_out': 2, 'router_ssh_admin': 2,
                         'router_ssh_others': 2}),
    ({'resolver': None}, {'forward_int_dns_dmz': 1}),
    ({'ban': 'last'}, {'ban_rules': 1, 'ban_works': 2}),                # the replies of ext1 still pass
    ({'ban': None}, {'ban_set': 1, 'ban_rules': 2, 'ban_works': 2}),
])
def test_one_thing_wrong(lab, data, tmp_pub_dir, change, lost):
    grade, _ = _simulate(lab, data, tmp_pub_dir, _work(lab, data, **change))
    assert _lost(grade) == lost


def test_spellings_and_policies(lab, data, tmp_pub_dir):
    d = data
    # other spellings: the ip family, iifname lo, two ICMP rules, one negated reject rule, iif / oif
    grade, _ = _simulate(lab, data, tmp_pub_dir, _work(lab, d, family='ip', by_name=True, by_index=True))
    assert _totals(grade) == (100, 6), _lost(grade)
    # the rules of ext1 under a policy accept: ext1 does not filter, what it lets through does not count
    host_json = _host_json(lab, d, policy='accept')
    outputs = _outputs(Model(lab, d, host=False, resolver=lab.DMZ_DNS), host_json, _router_json(lab, d), _server_json(lab, d))
    grade, _ = _simulate(lab, data, tmp_pub_dir, outputs)
    grades = _grades(grade)
    assert grades['host_policy_drop'] == (0, 3) and grades['host_tcp_out'] == (0, 4)
    assert _part(grade, 'part2') == 1 and _part(grade, 'part3') == 12      # the DNS rule is still there; ext3 apart
    # the same for ext3
    outputs = _outputs(Model(lab, d, server=False, resolver=lab.DMZ_DNS), _host_json(lab, d), _router_json(lab, d),
                       _server_json(lab, d, policy='accept'))
    grade, _ = _simulate(lab, data, tmp_pub_dir, outputs)
    assert _part(grade, 'part3') == 0 and _totals(grade) == (88, 6)
    # a forward chain that accepts: nothing is filtered, the stateful rule is there
    outputs = _outputs(Model(lab, d, forward=False, ban=None), _host_json(lab, d),
                       _router_json(lab, d, forward_policy='accept', ban=None), _server_json(lab, d))
    grade, _ = _simulate(lab, data, tmp_pub_dir, outputs, cheat=False)
    grades = _grades(grade)
    assert grades['forward_policy_drop'] == (0, 2) and grades['forward_established'] == (2, 2) and _part(grade, 'part6') == 2


def test_a_ban_in_progress_does_not_reach_the_clone(lab, data, tmp_pub_dir):
    """The set of the real router holds ext2 (the student was testing): the clone starts with an empty set,
    so the model, which knows nothing of that element, is right and the grade is whole."""
    d = data
    grade, _ = _simulate(lab, data, tmp_pub_dir, _work(lab, d, banned=(_ip(d.ips.ext2),)))
    assert _totals(grade) == (100, 6)
    assert [c for c, _ in grade.get_tests()[('router_h', lab.ROUTER_LOAD_STEP)]][-1] == 'nft flush set inet filter banned'
    # a set name that is not a plain identifier never reaches a shell command
    router_json = _router_json(lab, d, set_name='x;reboot')
    outputs = _outputs(Model(lab, d, resolver=lab.DMZ_DNS), _host_json(lab, d), router_json, _server_json(lab, d))
    grade, _ = _simulate(lab, data, tmp_pub_dir, outputs)
    commands = [c for (m, s), cmds in grade.get_tests().items() for c, _ in cmds]
    assert not any('reboot' in c for c in commands) and not any('flush set' in c for c in commands)


def test_live_captures_get_full_marks(lab, tmp_pub_dir, monkeypatch):
    """The rulesets `final` left on ext1 and on the router of a real project on 2026-11-11 (the router with the
    address of ext1 in its set: a ban in progress; ext1 still with the server rules of question 3, which had no
    machine of its own then), graded with the addresses of that project and the server of ext3 built here."""
    captured = [lab.IPv4Network(n) for n in ('172.31.243.0/24', '10.230.6.0/24', '192.168.147.0/24')]
    monkeypatch.setattr(lab, 'random_ipv4networks', lambda **kwargs: captured)
    d = lab.Data.generate()
    d.compute_post_generate()
    assert (_ip(d.ips.ext2), _ip(d.ips.dmz1), _ip(d.ips.int1)) == ('172.31.243.52', '10.230.6.101', '192.168.147.10')
    mock = _REPO / 'tests' / 'mock_data' / 'firewall'
    host_json = (mock / 'nft_json_filter2_host_live.json').read_text()
    router_json = (mock / 'nft_json_filter2_router_live.json').read_text()
    assert '"expires"' in router_json
    outputs = _outputs(Model(lab, d, resolver=lab.DMZ_DNS), host_json, router_json, _server_json(lab, d))
    grade, ns = _simulate(lab, d, tmp_pub_dir, outputs)
    assert _totals(grade) == (100, 6), _lost(grade)
    assert [c for c, _ in grade.get_tests()[('router_h', lab.ROUTER_LOAD_STEP)]][-1] == 'nft flush set inet filter banned'

    # the builder of this file gives the same JSON as nft for the reference solution (the handles apart)
    def shape(text):
        objects = json.loads(text)['nftables']
        rules = [(o['rule']['chain'], o['rule']['expr']) for o in objects if 'rule' in o]
        sets = [{k: v for k, v in o['set'].items() if k not in ('handle', 'elem')} for o in objects if 'set' in o]
        chains = [{k: v for k, v in o['chain'].items() if k != 'handle'} for o in objects if 'chain' in o]
        return rules, sets, chains
    assert shape(_host_json(lab, d, legacy_server_rules=True)) == shape(host_json)
    assert shape(_router_json(lab, d)) == shape(router_json)


class TestReplay:
    """The outputs the grader read on a workstation (2026-12-22, Podman, base13, nftables 1.1.3), extracted from
    the evaluation archives by live_review.py: tests/mock_data/nftables-filter2/<run>.json = {"data": the project's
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
        grade, _ = _simulate(lab, data, tmp_pub_dir, outputs, answers=answers)
        assert _totals(grade) == (0, 0) == tuple(captured['total'])

    def test_final(self, lab, tmp_pub_dir):
        data, outputs, answers, captured = self._replay(lab, 'final')
        grade, _ = _simulate(lab, data, tmp_pub_dir, outputs, answers=answers)
        assert _lost(grade) == {} and _totals(grade) == (100, 6) == tuple(captured['total'])

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        data, outputs, _, _ = self._replay(lab, 'final')
        grade, _ = _simulate(lab, data, tmp_pub_dir, outputs, cheat=False)
        assert _lost(grade) == {'q_before_typed': 4, 'q_before': 1, 'q_output': 2, 'q_forward': 2, 'q_ban': 1}

    @pytest.mark.parametrize('n', [1, 2, 3, 4, 5, 6, 7])
    def test_solve_states(self, lab, tmp_pub_dir, n):
        """Each solve state applied alone on a fresh project: its own part full, the others at 0."""
        data, outputs, answers, captured = self._replay(lab, f'solve_part{n}')
        grade, _ = _simulate(lab, data, tmp_pub_dir, outputs, answers=answers)
        assert _parts(grade) == [PART_POINTS[i] if i == n else 0 for i in range(1, 8)], _grades(grade)
        assert sum(_totals(grade)) == PART_POINTS[n] == sum(captured['total'])


#: the forms: the fields of each question, in order
FORM_FIELDS = [['ttl', 'client_ip', 'resolver', 'router_resolver'], ['drop_code', 'reject_code'],
               ['stateless_hole', 'reply_ct_state'], ['banned_address']]


def _forms(grade):
    return [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]


def _regrade(grade, question, answers):
    """The grades once the form *question* holds *answers* (the probes are not run again)."""
    grade._answers[question.question_hash] = json.dumps(answers)
    grade.reset_before_grade()
    grade.grade()
    return _grades(grade)


def test_form_answers(lab, data, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, _work(lab, data))
    forms = _forms(grade)
    assert [[f['name'] for f in q.fields] for q in forms] == FORM_FIELDS
    # one dropdown left: the others are typed answers
    assert [f['name'] for q in forms for f in q.fields if 'choices' in f] == ['stateless_hole']
    q1, q4, q6, q7 = forms
    right = {"ttl": "TTL=63 ", "client_ip": f"{_ip(data.ips.int1)}/24", "resolver": _ip(data.ips.ext2),
             "router_resolver": f" {_ip(data.ips.dmz1)} "}
    grades = _regrade(grade, q1, right)
    assert grades['q_before_typed'] == (4, 4) and grades['q_before'] == (1, 1)
    grades = _regrade(grade, q1, dict(right, ttl="64", resolver=_ip(data.ips.dmz1), router_resolver=_ip(data.ips.ext2)))
    assert grades['q_before_typed'] == (1, 4) and grades['q_before'] == (0, 1)
    # the exit codes of curl: 28 after a drop, 7 after a reject, each in its own field
    for drop_code, reject_code, points in (("28", "7", 2), (" code 28", "code 7", 2), ("7", "28", 0), ("28", "28", 1),
                                           ("1", "7", 1), ("6", "6", 0), ("", "", 0)):
        assert _regrade(grade, q4, {"drop_code": drop_code, "reject_code": reject_code})['q_output'] == (points, 2)
    for state, points in (("established", 2), (" Established ", 2), ("related", 1), ("new", 1), ("", 1)):
        assert _regrade(grade, q6, {"stateless_hole": "any_port", "reply_ct_state": state})['q_forward'] == (points, 2)
    for address, points in ((_ip(data.ips.ext1), 1), (str(data.ips.ext1), 1), (_ip(data.ips.int1), 0),
                            (_ip(data.ips.ext2), 0), (_ip(data.ips.router_ext), 0), ("", 0), ("ext1", 0)):
        assert _regrade(grade, q7, {"banned_address": address})['q_ban'] == (points, 1), address
    assert lab._same_ip('x', data.ips.int1) is False and lab._is_int('', 63) is False
    assert lab._nameservers("search lab\nnameserver 192.0.2.1\n# nameserver 192.0.2.9\nnameserver\n") == ['192.0.2.1']
    assert lab._blocked('dropped') and lab._blocked('refused') and not lab._blocked('open') and not lab._blocked('error')


def test_the_answers_of_the_former_dropdowns_score_nothing(lab, data, tmp_pub_dir):
    """The typed fields have names of their own: the values of the dropdowns they replaced give no point, under
    their former names as under the new ones."""
    grade, _ = _simulate(lab, data, tmp_pub_dir, _work(lab, data))
    q1, q4, q6, q7 = _forms(grade)
    assert _regrade(grade, q1, {"ruleset": "empty"})['q_before'] == (0, 1)
    assert _regrade(grade, q1, {"router_resolver": "empty"})['q_before'] == (0, 1)
    assert _regrade(grade, q4, {"with_drop": "timeout", "with_reject": "refused"})['q_output'] == (0, 2)
    assert _regrade(grade, q4, {"drop_code": "timeout", "reject_code": "refused"})['q_output'] == (0, 2)
    # the dropdown that stays keeps its field: an answer given before the change still counts
    assert _regrade(grade, q6, {"stateless_hole": "any_port", "reply_state": "established"})['q_forward'] == (1, 2)
    assert _regrade(grade, q7, {"ban_effect": "ban_source"})['q_ban'] == (0, 1)


def _choices(lab, d, lang='fr'):
    """The options of the dropdown of question 6 for the data *d*, as the form shows them: [(label, value)]."""
    grade = lab.Grade(net_scheme=lab.NetScheme(data=d, running_lab_name=_running_name()))
    grade.reset_before_grade()
    grade.grade()
    chunks = form_spec.parse_form_description(public_text(_text(_forms(grade)[2].description, lang)))
    return [tuple(o) for c in form_spec.field_chunks(chunks) if c.name == 'stateless_hole' for o in c.options]


def test_the_order_of_the_choices_is_drawn_per_project(lab, data):
    stored = json.loads(data.to_json())
    assert 1 <= stored['data']['choice_seed'] <= 2**31
    order = _choices(lab, data)
    assert len(order) == 4 and {value for _, value in order} == {'any_port', 'nothing', 'port_80', 'everything'}
    # the same order at each evaluation (the data read again), and in both languages
    assert _choices(lab, lab.Data.from_json(data.to_json())) == order
    assert [value for _, value in _choices(lab, data, 'en')] == [value for _, value in order]
    # another project, another order: the right answer is found at every place

    def with_seed(seed):
        return lab.Data.from_json(json.dumps(dict(stored, data=dict(stored['data'], choice_seed=seed))))
    orders = [[value for _, value in _choices(lab, with_seed(seed))] for seed in range(1, 41)]
    assert {o.index('any_port') for o in orders} == {0, 1, 2, 3}
    drawn = {lab.Data.generate().choice_seed for _ in range(5)}
    assert len(drawn) > 1 and 0 not in drawn


def test_a_project_started_before_the_seed_keeps_the_written_order(lab, data):
    stored = json.loads(data.to_json())
    del stored['data']['choice_seed']
    old = lab.Data.from_json(json.dumps(stored))
    assert old.choice_seed == 0 and old.ips.ext1 == data.ips.ext1
    assert [value for _, value in _choices(lab, old)] == ['any_port', 'nothing', 'port_80', 'everything']


def test_answers_with_few_candidates_are_exo_only(lab, data, tmp_pub_dir):
    # an answer picked from a list, or typed with few candidates, is hidden from the self-evaluation
    # (they could all be tried); the other typed answers are not
    choices = {'q_before', 'q_output', 'q_forward', 'q_ban'}
    grade, _ = _simulate(lab, data, tmp_pub_dir, _work(lab, data))
    for e in grade.get_grade_list():
        expected = params.EXO_EVAL_SCOPE if str(e.title) in choices else params.BOTH_EVAL_SCOPE
        assert e.scope == expected, e.title


def test_cheat_answers_fill_every_form(lab, data, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, _work(lab, data))
    cheat = grade.get_cheat_answers('final')
    forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
    assert len(forms) == 4
    for q in forms:
        answers = cheat[q.question_hash]
        answers = json.loads(answers) if isinstance(answers, str) else answers
        for field in q.fields:
            assert field['name'] in answers, field['name']
            if 'choices' in field:
                assert answers[field['name']] in field['choices'], (field['name'], answers[field['name']])
            elif 'regex' in field:
                assert re.fullmatch(field['regex'], answers[field['name']]), (field['name'], answers[field['name']])
    # each solve state fills the form of its own part, as final does, and no other
    for state, form in (('solve_part1', forms[0]), ('solve_part4', forms[1]), ('solve_part6', forms[2]),
                        ('solve_part7', forms[3])):
        assert grade.get_cheat_answers(state) == {form.question_hash: cheat[form.question_hash]}, state
    for state in ('solve_part2', 'solve_part3', 'solve_part5'):
        assert not grade.get_cheat_answers(state), state


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------

#: the numbered sections of the course (level 1), in order; the questions refer to eight of them by tag
_TAGS = ['zones', 'hooks', 'ruleset', 'selectors', 'conntrack', 'verdicts', 'output', 'forward', 'sets', 'logging',
         'testing', 'practices', 'cheatsheet']
#: sub-sections the texts refer to (the reading guide, cross-references inside the course)
_SUB_TAGS = ['matrix', 'hook-list', 'three-paths', 'chain-roles', 'families', 'files', 'output-view', 'zone-chains',
             'router-input', 'spoofing', 'dynamic-sets', 'vmaps', 'locate', 'trace']


@pytest.mark.parametrize('lang', ['fr', 'en'])
def test_texts_and_instructor_fragments(lab, data, tmp_pub_dir, lang):
    grade, ns = _simulate(lab, data, tmp_pub_dir, _work(lab, data), instructor_mode=True)
    info = _text(ns.informations, lang)
    assert info.count('\n## ') == len(_TAGS) and 'ct state established,related' in info and '@banned' in info
    for value in (data.nets.ext, data.nets.dmz, data.nets.int, data.ips.ext2.ip):
        assert str(value) not in info                      # instance data belongs to the first question
    # the examples of the course use the documentation ranges, never an address an instance could draw
    assert not re.search(r'\b(10\.\d+|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d+\.\d+\b', info)
    resolved, numbering = resolve_informations(ns.informations)
    course = _text(resolved, lang)
    sections = numbering.sections(lang)
    assert [s.number for s in sections if s.level == 1] == [str(i) for i in range(1, len(_TAGS) + 1)]
    assert [s.tag for s in sections if s.level == 1] == _TAGS
    tags = [s.tag for s in sections]
    assert {s.level for s in sections} == {1, 2} and all(tags) and len(set(tags)) == len(tags)
    assert set(_SUB_TAGS) <= set(tags) and 'iptables' not in tags and 'iptables' not in info
    for hook in ('prerouting', 'input', 'forward', 'output', 'postrouting', 'ingress', 'egress'):
        assert f'**`{hook}`**' in info, hook                # every hook is presented, ingress and egress included
    assert '## <a id="conntrack"></a>5. ' in course and '(#sets)' in course and '@@' not in course
    questions = list(grade.get_questions_ordered())
    assert len(questions) == 8
    resolved_questions = [_text(resolve_text(q.description, numbering), lang) for q in questions]
    assert all('@@ref' not in q and '@@sec' not in q for q in resolved_questions)
    section = 'section' if lang == 'fr' else 'section'
    # the test servers (section 11) and the file method (sub-section 3.x, files)
    assert f'({section} 11 ' in resolved_questions[0] and re.search(rf'\({section} 3\.\d+ ', resolved_questions[0])
    assert f'({section}\n3 ' in resolved_questions[2] and f'({section} 5)' in resolved_questions[2]
    assert f'({section} 6 ' in resolved_questions[4]        # question 4: drop or reject in the output chain
    assert f'({section} 2 ' in resolved_questions[5] and f'({section} 4)' in resolved_questions[5]
    assert f'({section} 8 ' in resolved_questions[6] and f'({section} 11)' in resolved_questions[6]
    assert re.search(rf'{section}\s+9\s', resolved_questions[7])      # question 7: the sets
    # an instructor text is told from a hint: has_instructor() is true for both
    assert all(has_instructor(keep_fragments(_text(q.description, lang), instructor=True, hints=0)) for q in questions)
    all_text = info + "".join(_text(q.description, lang) for q in questions)
    assert "{'" not in all_text and not re.search(r"(?<!@@)\{[a-z_0-9]+\}", all_text)
    first = _text(questions[0].description, lang)
    for value in (data.nets.ext, data.nets.dmz, data.nets.int, data.ips.ext1.ip, data.ips.ext3.ip, data.ips.dmz2.ip,
                  data.ips.int2.ip, data.ips.router_ext.ip, data.ips.router_dmz.ip, data.ips.router_int.ip):
        assert str(value) in first
    assert '`ext3`' in _text(questions[3].description, lang) and 'ext1' not in _text(questions[3].title, lang)
    for cmd in ns.cmds_host() + ns.cmds_server() + ns.cmds_router():
        assert cmd in all_text, cmd                        # every command of the solution is in a question text
    for e in grade.get_grade_list():
        desc = _text(e.description, lang)
        assert desc and "{'" not in desc and not re.search(r"\{[a-z_]+\}", desc)
    for part in grade.get_grade_parts():
        assert _text(part.description, lang).startswith('Partie' if lang == 'fr' else 'Part ')
    # the student's view: no instructor fragment, no hidden machine, the ban commands still given
    grade2, ns2 = _simulate(lab, data, tmp_pub_dir, _work(lab, data), instructor_mode=False)
    with_hints = _text(ns2.informations, lang) + "".join(
        keep_fragments(_text(q.description, lang), instructor=False, hints=None) for q in grade2.get_questions_ordered())
    student_text = _text(ns2.informations, lang) + "".join(
        keep_fragments(_text(q.description, lang), instructor=False, hints=0) for q in grade2.get_questions_ordered())
    assert not has_instructor(student_text) and 'Solution' not in with_hints
    assert '_h`' not in with_hints and 'ext1_h' not in with_hints and 'router_h' not in with_hints
    # the commands of the bonus are in its question, those of the forward chain in a hint only
    assert ns2.cmds_router_ban()[1] in student_text and ns2.cmds_router_forward()[3] not in student_text
    assert ns2.cmds_router_forward()[3] in with_hints
    html = markdown_to_html(info)
    assert html.count('<table>') == 12 and '<code>nft -f /root/firewall.nft</code>' in html
    assert '```' not in html and html.count('<pre>') == 23      # every fenced block is rendered as code


def test_french_and_english_differ(lab, data, tmp_pub_dir):
    grade, ns = _simulate(lab, data, tmp_pub_dir, _work(lab, data), instructor_mode=True)
    texts = [ns.informations] + [q.description for q in grade.get_questions_ordered()]
    texts += [q.title for q in grade.get_questions_ordered()] + [e.description for e in grade.get_grade_list()]
    for text in texts:
        assert _text(text, 'fr') != _text(text, 'en'), _text(text, 'fr')[:60]
    assert _text(lab.title, 'en') == "nftables: network firewall (client, server, router and DMZ)"
    assert check_sre_translations.check_file(_LAB_PATH) == 0
    # the forms of both languages have the same fields and the same choice values (the answers are stored once)
    with_fields = 0
    for q in grade.get_questions_ordered():
        fields = form_spec.form_fields(_text(q.description, 'fr'))
        assert fields == form_spec.form_fields(_text(q.description, 'en'))
        with_fields += bool(fields)
    assert with_fields == 4
    assert 'device' not in _text(grade.get_questions_ordered()[7].description, 'en')     # a dispositif is a setup


HINT_LABELS = {'fr': 'Indice', 'en': 'Hint'}


def _labels(text, lang, level):
    return text.count(f"**{HINT_LABELS[lang]} {level}.**")


@pytest.fixture
def questions(lab, data, tmp_pub_dir):
    """The questions of the seven parts (the presentation of the lab, without hint, left out)."""
    grade, _ = _simulate(lab, data, tmp_pub_dir, _work(lab, data))
    first, *parts = grade.get_questions_ordered()
    assert len(parts) == 7 and all(hint_levels(_text(first.description, lang)) == [] for lang in HINT_LABELS)
    return parts


def test_each_part_has_three_levels_of_hints(questions):
    for q in questions:
        for lang in HINT_LABELS:
            text = q.description[lang]
            assert hint_levels(text) == [1, 2, 3], (q.title['fr'], lang)
            # a form has one more text of level 1, after its fields
            assert [_labels(text, lang, n) for n in (1, 2, 3)] == [1 + bool(getattr(q, 'fields', None)), 1, 1]
            for taken in (0, 1, 2, 3):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert [bool(_labels(shown, lang, n)) for n in (1, 2, 3)] == [n <= taken for n in (1, 2, 3)]
            assert keep_fragments(text, instructor=False, hints=0) == public_text(text)


def test_a_hint_holds_no_field_and_no_value_of_a_form(lab, data, questions, tmp_pub_dir):
    grade, _ = _simulate(lab, data, tmp_pub_dir, _work(lab, data))
    cheat = grade.get_cheat_answers('final')
    checked = set()
    for q in questions:
        for lang in HINT_LABELS:
            base = public_text(q.description[lang])
            hinted = keep_fragments(q.description[lang], instructor=False, hints=None)
            assert form_spec.form_fields(hinted) == form_spec.form_fields(base)
            for name, value in json.loads(cheat.get(q.question_hash, '{}')).items():
                pattern = rf'(?<![\w.]){re.escape(value)}(?!\w|\.\d)'
                if name == 'reply_ct_state':
                    # the state is in the rule the last level gives; the text about the field does not say it
                    assert not re.search(pattern, hinted[hinted.index('@@{reply_ct_state'):]), lang
                elif not re.search(pattern, base):       # a value the question shows may be repeated
                    assert not re.search(pattern, hinted), (name, lang)
                    checked.add(name)
    # the others are in their question: the address of dmz1 (1), the values of the choices (6), the address of ext1 (7)
    assert checked == {'ttl', 'client_ip', 'resolver', 'drop_code', 'reject_code'}


def test_the_hints_are_drawn_with_their_references_resolved(lab, data, questions):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    _, numbering = resolve_informations(ns.informations)
    marks = (params.instructor_begin_mark, params.instructor_args_end_mark, params.instructor_end_mark)
    last_level = {2: ns.cmds_host_input(), 3: ns.cmds_server(), 4: ns.cmds_host_output(), 5: ns.cmds_router_input(),
                  6: ns.cmds_router_forward()}
    for number, q in enumerate(questions, 1):
        description = resolve_text(q.description, numbering)     # an unknown tag raises
        for lang in HINT_LABELS:
            html = markdown_to_html(description[lang], hints=None)
            assert '@@ref' not in html and '```' not in html and not any(m in html for m in marks), (number, lang)
            assert html.count(f'class="{HINT_CLASS}"') >= sum(_labels(description[lang], lang, n) for n in (1, 2, 3))
            assert HINT_CLASS not in markdown_to_html(description[lang])     # no level taken
            # the last level is enough to do the part: every command of the reference solution, not before
            for command in last_level.get(number, []):
                assert command in keep_fragments(q.description[lang], instructor=False, hints=3), command
                assert command not in keep_fragments(q.description[lang], instructor=False, hints=2), command


def test_the_hints_are_free(lab, data, questions, tmp_pub_dir):
    taken = [hint_entry(q.question_hash, level, at='2026-01-01T00:00:00') for q in questions for level in (1, 2, 3)]
    for parts in (range(1, 8), (2, 5), ()):         # the outputs built twice: the model keeps the ban
        without, _ = _simulate(lab, data, tmp_pub_dir, _parts_done(lab, data, parts))
        with_all, _ = _simulate(lab, data, tmp_pub_dir, _parts_done(lab, data, parts), hints=taken)
        assert _grades(with_all) == _grades(without)
    source = _LAB_PATH.read_text()
    assert 'hints_used(' not in source and 'set_hints_text(' not in source


def test_stripped_lab_file(lab):
    source = _LAB_PATH.read_bytes()
    result = strip_instructor.strip_source(source)
    stripped = result.data if hasattr(result, 'data') else result[0]
    warnings = result.warnings if hasattr(result, 'warnings') else result[1]
    assert b'instructor(' not in stripped and not warnings, warnings
    compile(stripped, 'nftables_filter2_stripped', 'exec')
    assert source.count(b'instructor(tr(') == 8
    assert b'Solution' not in stripped and b'Pour l\'enseignant' not in stripped       # their translations are gone too


def test_english_identifiers(lab, data):
    """Machines, networks, states, data fields, grade elements and part keys are English (tr() texts are French)."""
    french = re.compile(r'(routeur|pont|reseau|serveur|sonde|panne|exemple|reponse|commutateur|passerelle|'
                        r'machine_|_machine|exterieur|interne|filtre|regle|journal|parefeu|courrier|banni)', re.I)
    names = list(lab.NetScheme._machine_specs) + list(lab._TOPOLOGY) + list(lab.NetScheme._network_specs)
    names += [name for name in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, name), '_is_sre_state', False)]
    names += list(vars(data.ips)) + list(vars(data.nets))
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade.reset_before_grade()
    grade.grade()
    names += [str(e.title) for e in grade.get_grade_list()] + [str(p.title) for p in grade.get_grade_parts()]
    names += [f['name'] for q in grade.get_questions_ordered() for f in getattr(q, 'fields', [])]
    bad = [n for n in names if french.search(n)]
    assert not bad, bad
    own_states = [n for n, v in vars(lab.NetScheme).items() if getattr(v, '_is_sre_state', False)]
    # save / restore are the empty lifecycle states of NetScheme0
    assert sorted(own_states) == ['final', 'initial', 'restore', 'save'] + [f'solve_part{i}' for i in range(1, 8)]


# ---------------------------------------------------------------------------
# save / restore
# ---------------------------------------------------------------------------

from state_helpers import (  # noqa: E402
    SAVED_NETWORK_DIR, restore_files_cmd, restore_firewall_cmd, restore_nft_tables_cmd, restore_routes_cmd,
    restore_sysctls_cmd, save_files_cmd, save_firewall_cmd, save_routes_cmd,
)

# the firewall (nftables and iptables), then the two files a save leaves out; each record removed
_RESTORE_CMDS = [restore_firewall_cmd(), restore_nft_tables_cmd(), restore_sysctls_cmd(), restore_routes_cmd(),
                 restore_files_cmd(), f"rm -rf {SAVED_NETWORK_DIR}"]


def _shape(ops):
    return {key: (_cmds(ops, *key), _files(ops, *key)) for key in ops}


class TestSaveRestore:
    """A save keeps files only.  The work of the students is the ruleset in the kernel of ext1,
    ext3 and the router (the grade reads it, never their files) and the resolver of int1
    (question 6 (h)), in /etc/resolv.conf, which a save leaves out with /etc/hosts."""

    def test_allowed(self, lab):
        assert lab.allow_save_restore is True
        # no save_key: the Data holds addresses only and the lab does nothing on the host
        assert getattr(lab, 'save_key', None) is None
        assert getattr(lab, 'allow_local_save_restore', True) is True

    def test_save_records_the_ruleset_and_the_files_of_every_visible_machine(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        assert set(lab.VISIBLE_MACHINES) == {m for m in ns.get_machine_names() if lab.visible(m) == m}
        ops = _state_ops(ns, 'save')
        assert set(ops) == {(1, m) for m in lab.VISIBLE_MACHINES}         # nothing on the clones
        for m in lab.VISIBLE_MACHINES:
            assert _cmds(ops, 1, m) == [save_firewall_cmd(), f"rm -rf {SAVED_NETWORK_DIR}", save_routes_cmd(),
                                        save_files_cmd(['/etc/hosts', '/etc/resolv.conf'])], m
            assert not _files(ops, 1, m)
        # every machine starts with an empty ruleset: none holds the nat table of Docker's DNS when saved
        initial = _state_ops(lab.NetScheme(data=data, running_lab_name=_running_name()), 'initial')
        for m in lab.VISIBLE_MACHINES:
            assert 'nft flush ruleset' in _cmds(initial, 1, m), m
            assert set(lab.SAVED_FILES) <= set(_files(initial, 1, m)), m

    def test_every_file_the_grade_reads_is_recorded(self, lab, data, tmp_pub_dir):
        """int1's /etc/resolv.conf scores in question 6: lost by a save, it would come back naming ext2."""
        grade, _ = _simulate(lab, data, tmp_pub_dir, _work(lab, data))
        read = {(m, command.split()[1]) for (m, _s), commands in grade.get_tests().items()
                for command, _timeout in commands if command.startswith('cat /')}
        assert ('int1', '/etc/resolv.conf') in read
        for machine, path in read:
            assert machine in lab.VISIBLE_MACHINES and path in lab.SAVED_FILES, (machine, path)

    def test_restore_is_the_start_then_the_records(self, lab, data):
        # two instances: the remount of /proc/sys is registered once per machine and instance
        initial = _state_ops(lab.NetScheme(data=data, running_lab_name=_running_name()), 'initial')
        restore = _state_ops(lab.NetScheme(data=data, running_lab_name=_running_name()), 'restore')
        # steps 1 and 2: the start (sshd is started at step 2), step 3: the records
        assert max(k[0] for k in initial) == 2
        assert _shape({k: v for k, v in restore.items() if k[0] <= 2}) == _shape(initial)
        assert {k for k in restore if k[0] > 2} == {(3, m) for m in lab.VISIBLE_MACHINES}
        for m in lab.VISIBLE_MACHINES:
            assert _cmds(restore, 3, m) == _RESTORE_CMDS, m
            assert not _files(restore, 3, m), m
        # no file of the students is ever written by the start configuration
        assert not [k for k in restore if {'/etc/nftables.conf', '/root/firewall.nft'} & set(_files(restore, *k))]
