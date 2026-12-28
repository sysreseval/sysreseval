"""Offline tests of the host-firewall lab (lab/sre/nftables-filter1.py): data generation
with the hidden mirror, topology, the ops of the states (echo servers everywhere, flushed rulesets,
the solve states), the multi-pass grading contract with synthetic outputs (nothing done: 0, the
firewall of m1 alone: 100, that of m4 alone: 40 and the bonus, the reference solution: 140 and
the bonus, each question alone and each one left out, the "blocked" elements of m1 waiting for
their witness, the three loads of m4, rule order, variants of the syntax, partial and wrong
answers), the forms (typed answers, the order of the options), texts, instructor fragments, hints,
the English translations, English identifiers, and the replay of live captures.

No Docker.  A ruleset is a list of named rules per chain (`Firewall`, one for m1, one for m4): its
`nft -j list ruleset` is built from the generated data in the JSON shape of nftables 1.0.6, and the
probes are answered by walking the same named rules, packet by packet (request through one chain,
reply through the other, with the conntrack state a real kernel gives each packet): what the
grader reads and what it probes cannot disagree.  `World` runs the commands of the clones in
their order: the loads of m4 on its clone, the chains they open or close, the sets they empty.
"""
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import params
from SRE.form_spec import field_chunks, form_fields, parse_form_description
from SRE.hints import entry as hint_entry
from SRE.informations import resolve_informations, resolve_text
from SRE.instructor_text import HINT_CLASS, has_instructor, hint_levels, keep_fragments, markdown_to_html
from SRE.instructor_text import strip_instructor as without_fragments

sys.path.insert(0, str(Path(__file__).parent.parent / 'lib'))
sys.path.insert(0, str(Path(__file__).parent.parent / 'src' / 'tools'))

import strip_instructor  # noqa: E402

_LAB_PATH = Path(__file__).parent.parent / 'lab' / 'sre' / 'nftables-filter1.py'
_MOCK = Path(__file__).parent / 'mock_data' / 'nftables-filter1'


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('nftables_filter1_lab_under_test', _LAB_PATH)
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
# a ruleset of m1 or m4: its JSON listing and its behaviour
# ---------------------------------------------------------------------------

# The rules of the reference solution, by name, in the order `final` leaves them.
INPUT_9 = ['open', 'ct', 'lo', 'icmp', 'udp', 'reject', 'jump']                 # m1: questions 2 to 9
INPUT_M4 = ['ban_drop', 'trap', 'blocklist', 'allowed', 'ports_drop']           # m4: questions 11, 13, 14 (policy accept)
OUTPUT_10 = ['ct', 'forbidden', 'lo', 'echo', 'web', 'udp', 'reject']           # m4: question 10
OUTPUT_FULL = ['ct', 'forbidden', 'lo', 'echo', 'web_set', 'udp', 'reject']     # ... and 12
LISTENING = (80, 8080, 8888)        # the HTTP ports of the echo server of every machine


def _match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def _payload(proto, field):
    return {"payload": {"protocol": proto, "field": field}}


def _meta(key):
    return {"meta": {"key": key}}


def _packet(src, dst, proto, dport=None, state='new'):
    """A packet seen by a chain of the firewall: machine names, `proto` tcp / udp / echo-request /
    echo-reply / icmp-error, the destination port of a request (a reply goes to an ephemeral port:
    None)."""
    return SimpleNamespace(src=src, dst=dst, proto=proto, dport=dport, state=state, lo=(src == dst))


class Firewall:
    """The ruleset loaded on *host* (m1 or m4, and so on its clone): `input` / `output` are the named
    rules of the two base chains in order (`None`: no such chain), `table=False` an empty ruleset,
    the other arguments spell variants.  `json()` is its `nft -j list ruleset`; `tcp()` / `udp()` /
    `ping()` are what the probes observe.  `opened` holds the hooks whose chains the grader emptied
    and opened on the clone, `closed` those it gave the policy drop, `banned` the addresses in the fed
    set of the clone."""

    def __init__(self, lab, d, host, input=None, output=None, table=True, policy='drop', out_policy='drop',
                 family='inet', variants=False, ct_states=('established', 'related'),
                 out_ct_states=('established', 'related'), log_limit=(5, 'minute'), log_group=0, jump='jump',
                 blocklist=None, ports=None, pairs=None, ban_seconds=None, banned_now=(), other_log_chain=False):
        self.lab, self.d, self.host, self.table = lab, d, host, table
        self.input, self.output = (None if input is None else list(input)), (None if output is None else list(output))
        self.policy, self.out_policy, self.family, self.variants = policy, out_policy, family, variants
        self.ct_states, self.out_ct_states = tuple(ct_states), tuple(out_ct_states)
        self.log_limit, self.log_group, self.jump, self.other_log_chain = log_limit, log_group, jump, other_log_chain
        self.blocklist = (lab.BLOCKED_HOST, lab.BLOCKED_NET) if blocklist is None else tuple(blocklist)
        self.ports = (lab.CLOSED_PORT, lab.SET_PORT) if ports is None else tuple(ports)
        self.pairs = tuple(lab.ALLOWED) if pairs is None else tuple(pairs)
        self.ban_seconds = lab.BAN_SECONDS if ban_seconds is None else ban_seconds
        self.banned_now = tuple(banned_now)         # banned on the real machine while it was listed
        self.banned = set()                         # banned on the clone
        self.opened = set()                         # hooks emptied and opened on the clone
        self.closed = set()                         # hooks given the policy drop on the clone

    def policy_of(self, hook):
        """The policy of the base chain of *hook* where the ruleset is loaded now."""
        if hook in self.opened:
            return 'accept'
        return 'drop' if hook in self.closed else self.policy if hook == 'input' else self.out_policy

    # -- behaviour: one packet through one chain ------------------------------------------

    def chain(self, hook, pkt):
        """'accept' / 'drop' / 'reject': the verdict of the chain of *hook* for *pkt*."""
        rules = self.input if hook == 'input' else self.output
        if not self.table or rules is None or hook in self.opened:
            return 'accept'
        prefix = 'in_' if hook == 'input' else 'out_'
        for name in rules:
            verdict = getattr(self, prefix + name)(pkt)
            if verdict is not None:
                return verdict
        return self.policy_of(hook)

    def in_ban_drop(self, p):
        return 'drop' if p.src in self.banned else None

    def in_trap(self, p):
        if p.proto == 'tcp' and p.dport == self.lab.TRAP_PORT:
            self.banned.add(p.src)                  # the packet reached the `add @banned` statement
            return 'drop'
        return None

    def in_allowed(self, p):
        return 'accept' if p.proto == 'tcp' and (p.src, p.dport) in self.pairs else None

    def in_ports_drop(self, p):
        return 'drop' if p.proto == 'tcp' and p.dport in (self.lab.CLOSED_PORT, self.lab.SET_PORT) else None

    def in_blocklist(self, p):
        networks = {'guest1': 'guest', 'ext1': 'ext', 'ext2': 'ext', 'ext3': 'ext'}
        return 'drop' if p.src in self.blocklist or networks.get(p.src) in self.blocklist else None

    def in_open(self, p):
        return 'accept' if p.proto == 'tcp' and p.dport == self.lab.OPEN_PORT else None

    def in_ct(self, p):
        return 'accept' if p.state in self.ct_states else None

    def in_lo(self, p):
        return 'accept' if p.lo else None

    def in_icmp(self, p):
        return 'accept' if p.proto == 'echo-reply' else None

    def in_ping(self, p):
        return 'accept' if p.proto in ('echo-request', 'echo-reply') else None      # too wide for question 4

    def in_any(self, p):
        return 'accept'

    def in_udp(self, p):
        return 'accept' if p.proto == 'udp' and p.src == self.lab.UDP_SERVER else None

    def in_reject(self, p):
        return 'reject' if p.src == self.lab.REJECTED else None

    def in_jump(self, p):
        return 'drop'                               # the logging chain drops whatever reaches it

    def out_ct(self, p):
        return 'accept' if p.state in self.out_ct_states else None

    def out_forbidden(self, p):
        return 'reject' if p.dst == self.lab.FORBIDDEN else None

    def out_forbidden_drop(self, p):
        return 'drop' if p.dst == self.lab.FORBIDDEN else None

    def out_lo(self, p):
        return 'accept' if p.lo else None

    def out_echo(self, p):
        return 'accept' if p.proto == 'echo-request' else None

    def out_web(self, p):
        return 'accept' if p.proto == 'tcp' and p.dport == self.lab.CLOSED_PORT else None

    def out_web_set(self, p):
        return 'accept' if p.proto == 'tcp' and p.dport in self.ports else None

    def out_set_port(self, p):                      # the added port named by a rule, not by the set
        return 'accept' if p.proto == 'tcp' and p.dport == self.lab.SET_PORT else None

    def out_udp(self, p):
        return 'accept' if p.proto == 'udp' and p.dport in self.lab.UDP_PORTS else None

    def out_reject(self, p):
        return 'reject'

    # -- behaviour: what a probe observes -------------------------------------------------

    def _exchange(self, src, dst, request, reply, dport):
        """'open' / 'refused' / 'dropped' for a request of *src* answered by *dst*, one of them the
        host.  It filters what it emits in output and what it receives in input; a reply is
        `established`, the error message of a `reject` is `related` and has to get out of the host
        (or back to it through lo)."""
        host = self.host

        def error_heard(to):
            if self.chain('output', _packet(host, to, 'icmp-error', state='related')) != 'accept':
                return False
            return to != host or self.chain('input', _packet(host, host, 'icmp-error', state='related')) == 'accept'

        if src == host:
            verdict = self.chain('output', _packet(host, dst, request, dport))
            if verdict != 'accept':
                return 'refused' if verdict == 'reject' and error_heard(host) else 'dropped'
        if dst == host:
            verdict = self.chain('input', _packet(src, host, request, dport))
            if verdict != 'accept':
                return 'refused' if verdict == 'reject' and error_heard(src) else 'dropped'
            if self.chain('output', _packet(host, src, reply, state='established')) != 'accept':
                return 'dropped'
        if src == host and self.chain('input', _packet(dst, host, reply, state='established')) != 'accept':
            return 'dropped'
        return 'open'

    def tcp(self, src, dst, port):
        verdict = self._exchange(src, dst, 'tcp', 'tcp', port)
        return 'refused' if verdict == 'open' and port not in LISTENING else verdict

    def udp(self, src, dst, port):
        return self._exchange(src, dst, 'udp', 'udp', port) == 'open'

    def ping(self, src, dst):
        return self._exchange(src, dst, 'echo-request', 'echo-reply', None) == 'open'

    # -- the listing ----------------------------------------------------------------------

    def listing(self):
        """`nft list ruleset`, without the rules: the grader reads the base chains and their policy."""
        if not self.table:
            return ""
        chains = [f"\tchain {name} {{\n\t\ttype filter hook {hook} priority filter; policy {self.policy_of(hook)};\n\t}}\n"
                  for hook, name, rules in (('input', self.lab.CHAIN, self.input), ('output', self.lab.OUT_CHAIN, self.output))
                  if rules is not None]
        return f"table {self.family} filter {{\n{''.join(chains)}}}\n"

    def _expr(self, hook, name):
        lab, d = self.lab, self.d
        ip = lambda machine: _ip(getattr(d.ips, machine))       # noqa: E731
        accept, drop = {"accept": None}, {"drop": None}
        states = lambda s: _match({"ct": {"key": "state"}}, list(s) if len(s) > 1 else s[0], "in")     # noqa: E731
        if hook == 'input':
            return {
                'ban_drop': [_match(_payload("ip", "saddr"), "@" + lab.BAN_SET), drop],
                'trap': [_match(_payload("tcp", "dport"), lab.TRAP_PORT),
                         {"set": {"op": "add", "elem": _payload("ip", "saddr"), "set": "@" + lab.BAN_SET}}, drop],
                'allowed': [_match({"concat": [_payload("ip", "saddr"), _payload("tcp", "dport")]}, "@" + lab.ALLOW_SET), accept],
                'ports_drop': [_match(_payload("tcp", "dport"), {"set": [lab.CLOSED_PORT, lab.SET_PORT]}), drop],
                'blocklist': [_match(_payload("ip", "saddr"), "@" + lab.BLOCK_SET), drop],
                'open': [_match(_payload("tcp", "dport"), {"set": [lab.OPEN_PORT, 9090]} if self.variants else lab.OPEN_PORT), accept],
                'ct': [states(self.ct_states), accept],
                'lo': [_match(_meta("iifname" if self.variants else "iif"), "lo"), accept],
                'icmp': [_match(_payload("icmp", "type"), "echo-reply"), accept],
                'ping': [_match(_payload("ip", "protocol"), "icmp"), accept],
                'any': [{"counter": {"packets": 3, "bytes": 180}}, accept],
                'udp': [_match(_payload("ip", "saddr"), ip(lab.UDP_SERVER)),
                        _match(_payload("ip", "protocol"), "udp") if self.variants else _match(_meta("l4proto"), "udp"), accept],
                'reject': [_match(_payload("ip", "saddr"), ip(lab.REJECTED)),
                           {"reject": {"type": "tcp reset"}} if self.variants else {"reject": {"type": "icmp", "expr": "port-unreachable"}}],
                'jump': [{self.jump: {"target": lab.LOG_CHAIN}}],
            }[name]
        return {
            'ct': [states(self.out_ct_states), accept],
            'forbidden': [_match(_payload("ip", "daddr"), ip(lab.FORBIDDEN)), {"reject": {"type": "icmp", "expr": "port-unreachable"}}],
            'forbidden_drop': [_match(_payload("ip", "daddr"), ip(lab.FORBIDDEN)), drop],
            'lo': [_match(_meta("oifname" if self.variants else "oif"), "lo"), accept],
            'echo': [_match(_payload("icmp", "type"), "echo-request"), accept],
            'web': [_match(_payload("tcp", "dport"), lab.CLOSED_PORT), accept],
            'web_set': [_match(_payload("tcp", "dport"), "@" + lab.PORT_SET), accept],
            'set_port': [_match(_payload("tcp", "dport"), lab.SET_PORT), accept],
            'udp': [_match(_payload("udp", "dport"), {"set": list(lab.UDP_PORTS)}), accept],
            'reject': [{"reject": {"type": "icmpx", "expr": "port-unreachable"}}],
        }[name]

    def _sets(self):
        """The set objects the rules refer to, as nftables 1.0.6 lists them."""
        lab, d, used = self.lab, self.d, set(self.input or []) | {'out_' + name for name in self.output or []}
        base = {"family": self.family, "table": lab.TABLE}
        sets = []
        if 'out_web_set' in used:
            sets.append({"set": dict(base, name=lab.PORT_SET, type="inet_service", handle=40, elem=list(self.ports))})
        if 'blocklist' in used:
            elements = []
            for item in self.blocklist:
                if hasattr(d.nets, item):
                    network = getattr(d.nets, item)
                    elements.append({"prefix": {"addr": str(network.network_address), "len": network.prefixlen}})
                else:
                    elements.append(_ip(getattr(d.ips, item)))
            sets.append({"set": dict(base, name=lab.BLOCK_SET, type="ipv4_addr", handle=41, flags=["interval"], elem=elements)})
        if 'allowed' in used:
            pairs = [{"concat": [_ip(getattr(d.ips, machine)), port]} for machine, port in self.pairs]
            sets.append({"set": dict(base, name=lab.ALLOW_SET, type=["ipv4_addr", "inet_service"], handle=42, elem=pairs)})
        if used & {'trap', 'ban_drop'}:
            banned = dict(base, name=lab.BAN_SET, type="ipv4_addr", handle=43, size=65535, flags=["timeout"],
                          timeout=self.ban_seconds)
            if self.banned_now:
                banned["elem"] = [{"elem": {"val": _ip(getattr(d.ips, machine)), "expires": 41}} for machine in self.banned_now]
            sets.append({"set": banned})
        return sets

    def json(self):
        """`nft -j list ruleset` of the host."""
        if not self.table:
            return ""
        lab, family, table = self.lab, self.family, self.lab.TABLE
        objs = [{"metainfo": {"version": "1.0.6", "release_name": "Lester Gooch #5", "json_schema_version": 1}},
                {"table": {"family": family, "name": table, "handle": 2}}]
        objs += self._sets()
        if self.other_log_chain:        # a logging chain input does not jump to, listed before the real one
            objs.append({"chain": {"family": family, "table": table, "name": "audit", "handle": 6}})
        if self.input is not None:
            objs.append({"chain": {"family": family, "table": table, "name": lab.CHAIN, "handle": 1, "type": "filter",
                                   "hook": "input", "prio": 0, "policy": self.policy}})
        if 'jump' in (self.input or []):
            objs.append({"chain": {"family": family, "table": table, "name": lab.LOG_CHAIN, "handle": 7}})
        if self.output is not None:
            objs.append({"chain": {"family": family, "table": table, "name": lab.OUT_CHAIN, "handle": 8, "type": "filter",
                                   "hook": "output", "prio": 0, "policy": self.out_policy}})
        handle = 100

        def rule(chain, expr):
            nonlocal handle
            handle += 1
            return {"rule": {"family": family, "table": table, "chain": chain, "handle": handle, "expr": expr}}

        if self.other_log_chain:
            objs.append(rule("audit", [{"log": {"prefix": "audit: "}}]))
        for name in self.input or []:
            objs.append(rule(lab.CHAIN, self._expr('input', name)))
        if 'jump' in (self.input or []):
            log_expr = []
            if self.log_limit is not None:
                log_expr.append({"limit": {"rate": self.log_limit[0], "per": self.log_limit[1]}})
            log = {"prefix": lab.LOG_PREFIX}
            if self.log_group is not None:
                log["group"] = self.log_group
            log_expr.append({"log": log})
            objs.append(rule(lab.LOG_CHAIN, log_expr))
            objs.append(rule(lab.LOG_CHAIN, [{"counter": {"packets": 17, "bytes": 1020}}, {"drop": None}]))
        for name in self.output or []:
            objs.append(rule(lab.OUT_CHAIN, self._expr('output', name)))
        return json.dumps({"nftables": objs})


def m1_fw(lab, d, input=INPUT_9, **kw):
    """The ruleset of m1: the reference solution of questions 2 to 9 unless told otherwise."""
    return Firewall(lab, d, 'm1', input=input, **kw)


def m4_fw(lab, d, input=INPUT_M4, output=OUTPUT_FULL, policy='accept', **kw):
    """The ruleset of m4: the reference solution of questions 10 to 14 unless told otherwise."""
    return Firewall(lab, d, 'm4', input=input, output=output, policy=policy, **kw)


def empty(lab, d, host):
    return Firewall(lab, d, host, table=False)


def _echo(name, server_ip, port, client_ip, ttl=64):
    return f"SERVER={name}\nSERVER_IP={server_ip}\nSERVER_PORT={port}\nCLIENT_IP={client_ip}\nCLIENT_PORT=40000\nTTL={ttl}\n"


def _ping_ok(ip):
    return f"PING {ip} ({ip}) 56(84) bytes of data.\n64 bytes from {ip}: icmp_seq=1 ttl=64 time=0.3 ms\n", 0


def _ping_ko(ip):
    return f"PING {ip} ({ip}) 56(84) bytes of data.\n\n--- {ip} ping statistics ---\n1 packets transmitted, 0 received, 100% packet loss, time 0ms\n", 1


_CURL = re.compile(r"curl -s -m \d+ http://([0-9.]+):(\d+)/")
_NC = re.compile(r"printf x \| nc -u -w \d+ ([0-9.]+) (\d+)")
_TCP = re.compile(r"/dev/tcp/([0-9.]+)/(\d+)")
_PING = re.compile(r"ping -c \d+ -W \d+ ([0-9.]+)")
_OPEN_CHAIN = re.compile(r"^nft flush chain (?:inet|ip) filter (input|output)$")
_CLOSE_CHAIN = re.compile(r"^nft 'chain (?:inet|ip) filter (input|output) \{ policy drop; \}'$")


class World:
    """The two firewalls and what the commands run on their machines and clones give."""

    def __init__(self, lab, d, m1, m4, clone_loaded=True):
        self.lab, self.d, self.m1, self.m4, self.clone_loaded = lab, d, m1, m4, clone_loaded
        self.names = {_ip(getattr(d.ips, name)): name for name in lab.HOSTS}
        self.commands = []          # (machine, step, command) in the order they ran

    def firewall(self, host):
        return {'m1': self.m1, 'm4': self.m4}.get(host)

    def run(self, machine, command, step):
        self.commands.append((machine, step, command))
        host = self.lab.visible(machine)
        fw = self.firewall(host)
        if machine in ('m1', 'm4'):
            if command == 'nft -j list ruleset':
                return fw.json(), 0
            if command == 'nft list ruleset':
                return fw.listing(), 0
            return "", 0
        if fw is not None:              # a clone of a firewall: the grader's own commands
            if command == 'nft list ruleset':
                return (fw.listing() if self.clone_loaded else ""), 0
            if 'base64 -d | nft -f -' in command:       # the transplant: the listing as it is
                fw.opened, fw.closed, fw.banned = set(), set(), set(fw.banned_now)
                return "", 0
            m = _OPEN_CHAIN.match(command)
            if m:
                fw.opened.add(m.group(1))
                return "", 0
            m = _CLOSE_CHAIN.match(command)
            if m:
                fw.closed.add(m.group(1))
                return "", 0
            if command.startswith('nft flush set '):
                fw.banned = set()
                return "", 0
        probe = self.answer(host, command)
        return probe if probe is not None else ("", 0)

    def answer(self, src, command):
        """The output of a probe command run on the clone of *src*, `None` for any other command."""
        d = self.d
        own = '127.0.0.1' if src in ('m1', 'm4') else _ip(getattr(d.ips, src))

        def target(ip):
            dst = src if ip == '127.0.0.1' else self.names[ip]
            fw = self.firewall(src) or self.firewall(dst)
            return dst, fw

        m = _CURL.search(command)
        if m:
            ip, port = m.group(1), int(m.group(2))
            dst, fw = target(ip)
            client = '127.0.0.1' if ip == '127.0.0.1' else _ip(getattr(d.ips, src))
            return (_echo(dst, ip, port, client), 0) if fw.tcp(src, dst, port) == 'open' else ("", 28)
        m = _NC.search(command)
        if m:
            ip, port = m.group(1), int(m.group(2))
            dst, fw = target(ip)
            return (_echo(dst, ip, port, own), 0) if fw.udp(src, dst, port) else ("", 0)
        m = _TCP.search(command)
        if m:
            dst, fw = target(m.group(1))
            verdict = fw.tcp(src, dst, int(m.group(2)))
            return {"open": "RC=0\n", "refused": "RC=1\n", "dropped": "RC=124\n"}[verdict], 0
        m = _PING.search(command)
        if m:
            ip = m.group(1)
            dst, fw = target(ip)
            return _ping_ok(ip) if fw.ping(src, dst) else _ping_ko(ip)
        return None


def _grade_passes(lab, data, run, cheat='final', instructor_mode=False, answers=None, hints=()):
    """Multi-pass grade() like run_tests(): *run(machine, command, step)* gives each output.  The
    answers are those of the state *cheat*, or *answers*; *hints*: the hints taken."""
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
    keys = None
    while grade.step <= grade.max_step:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): list(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            if answers is not None:
                grade._answers = dict(answers)
            elif cheat:
                grade._answers = dict(grade.get_cheat_answers(cheat) or {})
        else:
            # a command may join a later step once the ruleset is known (the load on the clone, the
            # chains it opens, the flush of its fed sets), never leave, and never join a step that already ran
            for key, cmds in current.items():
                assert set(cmds) >= set(keys.get(key, [])), "a registered test disappeared between two passes"
                assert key[1] > grade.step or cmds == keys.get(key, []), f"a test was registered for the past step {key}"
        keys = current
        grade.step += 1
        for (m, s), cmds in grade.get_tests().items():
            if s == grade.step:
                for key in list(cmds):          # in registration order, as exetests runs them
                    cmds[key] = run(m, key[0], s)
    return grade, ns


def _simulate(lab, data, tmp_pub_dir, m1=None, m4=None, instructor_mode=False, cheat='final', clone_loaded=True,
              answers=None, hints=()):
    """The evaluation of a project whose firewalls are *m1* and *m4* (default: the reference
    solution; `empty(lab, data, host)` for a fresh machine): returns (grade, net_scheme, world)."""
    m1 = m1_fw(lab, data) if m1 is None else m1
    m4 = m4_fw(lab, data) if m4 is None else m4
    world = World(lab, data, m1, m4, clone_loaded=clone_loaded)
    grade, ns = _grade_passes(lab, data, world.run, cheat=cheat, instructor_mode=instructor_mode, answers=answers,
                              hints=hints)
    return grade, ns, world


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _totals(grade):
    """(points of the regular elements, points of the bonus elements)."""
    elements = grade.get_grade_list()
    return sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus)


def _part(grade, number, forms=True):
    """The points of part *number* (without the form elements when *forms* is false: the forms are
    filled by the cheat answers whatever the ruleset; `q_port_set` is read on the machine)."""
    return sum(e.grade for e in grade.get_grade_list()
               if str(e.grade_part) == f'part{number}' and (forms or not _is_form(e)))


def _is_form(element):
    return str(element.title).startswith('q_') and str(element.title) != 'q_port_set'


def _parts(grade, numbers, forms=True):
    return sum(_part(grade, number, forms) for number in numbers)


def _short(grade):
    return {k: v for k, v in _grades(grade).items() if v[0] != v[1]}


EARLIER = range(1, 10)          # the parts of questions 1 to 9, on m1: 100 points
LATER = range(10, 15)           # the parts of questions 10 to 14, on m4: 40 points and the bonus
FULL_9 = {1: 0, 2: 6, 3: 8, 4: 10, 5: 8, 6: 9, 7: 14, 8: 18, 9: 10}     # the points of each part of m1, its form left out
FULL = {10: 14, 11: 7, 12: 6, 13: 8, 14: 5}                             # ... and of each part of m4
ALONE = {3: ['lo'], 4: ['icmp'], 5: ['udp'], 6: ['reject'], 7: ['ct'], 8: ['open'], 9: ['jump']}    # question: its rules


# ---------------------------------------------------------------------------
# data and topology
# ---------------------------------------------------------------------------


def test_data_generation_and_round_trip(lab, data):
    d = data
    nets = [d.nets.lan, d.nets.ext, d.nets.guest]
    assert all(n.prefixlen == 24 for n in nets)
    assert not any(a.overlaps(b) for i, a in enumerate(nets) for b in nets[i + 1:])
    assert d.nets.lan_h == d.nets.lan and d.nets.ext_h == d.nets.ext and d.nets.guest_h == d.nets.guest
    for key, part in lab.HOST_PARTS.items():
        net = getattr(d.nets, lab.ADDRESSED[key])
        assert getattr(d.ips, key).ip == net.network_address + part and getattr(d.ips, key).network == net
    assert d.ips.m4.ip == d.nets.lan.network_address + 4
    assert d.ips.m1_h == d.ips.m1 and d.ips.m4_h == d.ips.m4 and d.ips.ext1_h == d.ips.ext1 and d.ips.ext3_h == d.ips.ext3
    assert d.ips.guest1_h == d.ips.guest1
    assert d.ips.gw_h_lan_h == d.ips.gw_lan and d.ips.gw_h_ext_h == d.ips.gw_ext and d.ips.gw_h_guest_h == d.ips.gw_guest
    blob = d.to_json()
    again = lab.Data.from_json(blob)
    assert again.to_json() == blob and again.ips.m2 == d.ips.m2 and again.nets.guest == d.nets.guest
    assert lab.ip_of(d, 'm3_h') == d.ips.m3 and lab.visible('gw_h') == 'gw' and lab.clone('m1') == 'm1_h'
    assert lab.allowed_pairs(d) == [(_ip(d.ips.ext2), 80), (_ip(d.ips.m3), 8888)]
    for _ in range(5):
        other = lab.Data.generate()
        assert not other.nets.lan.overlaps(lab.IPv4Network("172.17.0.0/16"))
        assert not other.nets.ext.overlaps(lab.IPv4Network("10.0.0.0/16"))


def test_a_project_started_before_the_drawn_fields(lab, data, tmp_pub_dir):
    """Its data.json has no ping size nor order of the options: ping's own size, the order written."""
    stored = json.loads(data.to_json())
    del stored['data']['log_ping_size'], stored['data']['choice_seed']
    old = lab.Data.from_json(json.dumps(stored))
    assert (old.log_ping_size, old.choice_seed) == (56, 0) and old.ips.m1 == data.ips.m1
    grade, _, _ = _simulate(lab, old, tmp_pub_dir)
    assert _totals(grade) == (140, 6) and _order_of_the_options(lab, old) == WRITTEN_ORDER
    assert json.loads(grade.get_cheat_answers('solve_part9')[_form(grade, 'dropped_bytes').question_hash]) == {
        "dropped_bytes": "1680"}
    draws = [lab.Data.generate() for _ in range(5)]
    assert all(100 <= d.log_ping_size <= 900 and d.choice_seed > 0 for d in draws)
    assert len({d.log_ping_size for d in draws}) > 1 and len({d.choice_seed for d in draws}) > 1


def test_constants(lab):
    """Two firewalls; the steps of the evaluation in order; the machines of questions 10 to 14."""
    assert (lab.FIREWALL, lab.SECOND_FIREWALL) == ('m1', 'm4')
    assert (1 < lab.LOAD_STEP < lab.PROBE_STEP < lab.SET_LOAD_STEP < lab.SET_PROBE_STEP < lab.TRAP_STEP < lab.BAN_STEP
            < lab.PORT_LOAD_STEP < lab.PORT_PROBE_STEP)
    assert {lab.FORBIDDEN, lab.BLOCKED_HOST, lab.BLOCKED_NET_HOST}.isdisjoint({'m1', 'm4', 'gw'})
    assert lab.UDP_SERVER == 'ext1' and lab.REJECTED == 'm2'
    assert lab.SET_PORT not in (lab.OPEN_PORT, lab.CLOSED_PORT) and lab.SET_PORT in lab.HTTP_PORTS
    assert lab.TRAP_PORT not in lab.HTTP_PORTS
    assert dict(lab.ALLOWED) == {lab.FORBIDDEN: lab.CLOSED_PORT, 'm3': lab.SET_PORT}


def test_topology_and_machines(lab, data):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    visible = ['m1', 'm2', 'm3', 'm4', 'gw', 'ext1', 'ext2', 'ext3', 'guest1']
    assert ns.get_machine_names() == visible + [m + '_h' for m in visible]
    assert sorted(lab.VISIBLE_MACHINES) == sorted(visible)
    nets = {n.name: n for n in ns.get_networks()}
    assert set(nets) == {'lan', 'ext', 'guest', 'lan_h', 'ext_h', 'guest_h'} and all(n.mode == 'switch' for n in nets.values())
    assert [m.name for m in nets['lan'].get_machines()] == ['m1', 'm2', 'm3', 'm4', 'gw']
    assert [m.name for m in nets['ext_h'].get_machines()] == ['gw_h', 'ext1_h', 'ext2_h', 'ext3_h']
    assert [m.name for m in nets['guest'].get_machines()] == ['gw', 'guest1']
    assert [n.name for n in ns.get_visible_networks()] == ['lan', 'ext', 'guest']
    machines = {m.name: m for m in ns.get_machines()}
    assert all(machines[m].hidden and not machines[m].allow_connection for m in machines if m.endswith('_h'))
    assert not any(machines[m].hidden for m in lab.VISIBLE_MACHINES)
    assert ns.get_weight() == 18


def test_initial_ops(lab, data):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    ops = _state_ops(ns, 'initial')
    d = data
    for m in ns.get_machine_names():
        cmds = _cmds(ops, 1, m)
        files = _files(ops, 1, m)
        assert 'nft flush ruleset' in cmds
        assert any(f'sysctl -w net.ipv4.ip_forward={1 if lab.visible(m) == "gw" else 0}' in c for c in cmds), m
        start = [c for c in cmds if 'sre_server_echo.py' in c and 'python3' in c]
        assert len(start) == 1 and f" {lab.visible(m)} 80 8080 8888 udp:530 udp:630'" in start[0], (m, start)
        assert '/usr/local/sbin/sre_server_echo.py' in files and files['/etc/resolv.conf'] == ''
        hosts = files['/etc/hosts']
        assert f"{_ip(d.ips.m2)}\t\tm2.lab\tm2" in hosts and f"{_ip(d.ips.gw_lan)}\t\tgw.lab\tgw" in hosts
        assert f"{_ip(d.ips.m4)}\t\tm4.lab\tm4" in hosts
        assert f"{_ip(d.ips.ext3)}\t\text3.lab\text3" in hosts and f"{_ip(d.ips.guest1)}\t\tguest1.lab\tguest1" in hosts
        assert f"127.0.1.1\t{lab.visible(m)}" in hosts
    for suffix in ('', '_h'):
        assert f"ip address add {d.ips.m1} dev eth0" in _cmds(ops, 1, 'm1' + suffix)
        assert f"ip address add {d.ips.m4} dev eth0" in _cmds(ops, 1, 'm4' + suffix)
        assert f"ip route add default via {_ip(d.ips.gw_lan)}" in _cmds(ops, 1, 'm4' + suffix)
        assert f"ip route add default via {_ip(d.ips.gw_lan)}" in _cmds(ops, 1, 'm3' + suffix)
        gw = _cmds(ops, 1, 'gw' + suffix)
        assert f"ip link set eth1 up; ip address add {d.ips.gw_ext} dev eth1" in gw
        assert f"ip link set eth2 up; ip address add {d.ips.gw_guest} dev eth2" in gw
        for m in ('ext1', 'ext2', 'ext3'):
            assert f"ip address add {getattr(d.ips, m)} dev eth0" in _cmds(ops, 1, m + suffix)
            assert f"ip route add default via {_ip(d.ips.gw_ext)}" in _cmds(ops, 1, m + suffix)
        assert f"ip address add {d.ips.guest1} dev eth0" in _cmds(ops, 1, 'guest1' + suffix)
        assert f"ip route add default via {_ip(d.ips.gw_guest)}" in _cmds(ops, 1, 'guest1' + suffix)


def test_final_ops(lab, data):
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    ops = _state_ops(ns, 'final')
    assert list(ops) == [(1, 'm1'), (1, 'm4')]
    m1, m4 = _cmds(ops, 1, 'm1'), _cmds(ops, 1, 'm4')
    assert m1[0] == 'nft flush ruleset' and m1[1:] == ns.cmds_m1() and len(m1) == 13
    assert m4[0] == 'nft flush ruleset' and m4[1:] == ns.cmds_m4() and len(m4) == 27
    assert ns.cmds_all() == ns.cmds_m1() + ns.cmds_m4()
    text = "\n".join(m1)
    assert "nft 'add chain inet filter input { type filter hook input priority 0; policy drop; }'" in text
    assert f"ip saddr {_ip(data.ips.ext1)} meta l4proto udp accept" in text
    assert f"ip saddr {_ip(data.ips.m2)} reject" in text
    assert "nft insert rule inet filter input ct state established,related accept" in text
    assert "nft insert rule inet filter input tcp dport 8080 accept" in text
    assert 'limit rate 5/minute log prefix "input drop: " group 0' in text and "jump logdrop" in text
    assert all(c.startswith('nft ') for c in m1 + m4)
    assert not any('output' in c or '@' in c for c in m1)             # nothing of questions 10 to 14 on m1
    # m4: an empty ruleset at start, so its table first; question 10: the chain is created open,
    # filled, and its policy goes to drop last
    assert ns.cmds_table() == ["nft add table inet filter"] and m4[1] == "nft add table inet filter"
    ext2, ext3, m3 = _ip(data.ips.ext2), _ip(data.ips.ext3), _ip(data.ips.m3)
    chain = "nft 'add chain inet filter output {{ type filter hook output priority 0; policy {}; }}'"
    assert ns.cmds_output() == [chain.format('accept'),
                                f"nft add rule inet filter output ip daddr {ext2} reject",
                                "nft insert rule inet filter output ct state established,related accept",
                                "nft add rule inet filter output oif lo accept",
                                "nft add rule inet filter output icmp type echo-request accept",
                                "nft add rule inet filter output tcp dport 80 accept",
                                "nft 'add rule inet filter output udp dport { 530, 630 } accept'",
                                "nft add rule inet filter output reject",
                                chain.format('drop')]
    assert ns.cmds_input_chain() == ["nft 'add chain inet filter input { type filter hook input priority 0; policy accept; }'"]
    assert ns.cmds_blocklist() == ["nft 'add set inet filter blocklist { type ipv4_addr; flags interval; }'",
                                   f"nft 'add element inet filter blocklist {{ {ext3} }}'",
                                   "nft add rule inet filter input ip saddr @blocklist drop",
                                   f"nft 'add element inet filter blocklist {{ {data.nets.guest} }}'"]
    assert ns.cmds_port_set() == ["nft 'add set inet filter web_ports { type inet_service; }'",
                                  "nft 'add element inet filter web_ports { 80 }'",
                                  "nft replace rule inet filter output handle $(nft -a list chain inet filter output"
                                  " | awk '/tcp dport 80 accept/ {print $NF}') tcp dport @web_ports accept",
                                  "nft 'add element inet filter web_ports { 8888 }'"]
    assert ns.cmds_allowed() == ["nft 'add set inet filter allowed { type ipv4_addr . inet_service; }'",
                                 f"nft 'add element inet filter allowed {{ {ext2} . 80, {m3} . 8888 }}'",
                                 "nft add rule inet filter input ip saddr . tcp dport @allowed accept",
                                 "nft 'add rule inet filter input tcp dport { 80, 8888 } drop'"]
    assert ns.cmds_ban() == ["nft 'add set inet filter banned { type ipv4_addr; flags dynamic,timeout; timeout 60s; }'",
                             "nft 'insert rule inet filter input tcp dport 23 add @banned { ip saddr } drop'",
                             "nft insert rule inet filter input ip saddr @banned drop"]
    # the input chain of m4 is declared before its first rule; the named rules of the model are
    # those commands, in the order they leave
    assert m4.index(ns.cmds_input_chain()[0]) < m4.index(ns.cmds_blocklist()[2])
    assert INPUT_M4 == ['ban_drop', 'trap', 'blocklist', 'allowed', 'ports_drop']


def test_solve_state_ops(lab, data):
    """Each solve state writes the work of one question, declaring again the table and the chain it
    needs; on m1 without a policy, so that the one in place is kept."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    destroy = "nft destroy chain inet filter output"
    before_the_jump = ("h=$(nft -a list chain inet filter input | awk '/jump logdrop/ {{print $NF; exit}}'); if [ -n \"$h\" ]; "
                       "then nft insert rule inet filter input handle $h {rule}; else nft add rule inet filter input {rule}; fi")

    def appended(commands):
        return [before_the_jump.format(rule=c.removeprefix('nft add rule inet filter input ')) for c in commands]

    assert ns.cmds_chain() == ["nft add table inet filter",
                               "nft 'add chain inet filter input { type filter hook input priority 0; }'"]
    expected = {
        'solve_part2': ('m1', ns.cmds_policy()),
        'solve_part3': ('m1', ns.cmds_chain() + appended(ns.cmds_lo())),
        'solve_part4': ('m1', ns.cmds_chain() + appended(ns.cmds_icmp())),
        'solve_part5': ('m1', ns.cmds_chain() + appended(ns.cmds_udp_server())),
        'solve_part6': ('m1', ns.cmds_chain() + appended(ns.cmds_reject())),
        'solve_part7': ('m1', ns.cmds_chain() + ns.cmds_established()),         # inserted at the head
        'solve_part8': ('m1', ns.cmds_chain() + ns.cmds_open_port()),           # this one too
        'solve_part9': ('m1', ns.cmds_chain() + ns.cmds_log()),
        'solve_part10': ('m4', ns.cmds_table() + [destroy] + ns.cmds_output()),
        'solve_part11': ('m4', ns.cmds_table() + ns.cmds_input_chain() + ns.cmds_blocklist()),
        'solve_part12': ('m4', ns.cmds_table() + ns.cmds_port_set_alone()),
        'solve_part13': ('m4', ns.cmds_table() + ns.cmds_input_chain() + ns.cmds_allowed()),
        'solve_part14': ('m4', ns.cmds_table() + ns.cmds_input_chain() + ns.cmds_ban()),
    }
    assert not _state_ops(ns, 'solve_part1')            # a form alone: its cheat answers
    for state, (machine, cmds) in expected.items():
        ops = _state_ops(ns, state)
        assert list(ops) == [(1, machine)] and _cmds(ops, 1, machine) == cmds, state
    for state in ['solve_part1', *expected]:
        method = getattr(lab.NetScheme, state)
        assert method._is_sre_state and not method._sre_state_user_allowed, state
        assert _text(method._sre_state_description) and _text(method._sre_state_description, 'en'), state
    assert _text(lab.NetScheme.final._sre_state_description, 'en').startswith('Complete solution')


def test_the_port_set_with_or_without_question_10(lab, data):
    """The commands of solve_part12: the chain without a policy, the set, then the rule of question 10
    replaced where it is, a rule inserted where there is none, nothing when it is there already."""
    chain, create, first, rule, second = lab.NetScheme(data=data, running_lab_name=_running_name()).cmds_port_set_alone()
    assert chain == "nft 'add chain inet filter output { type filter hook output priority 0; }'"
    assert (create, first, second) == ("nft 'add set inet filter web_ports { type inet_service; }'",
                                       "nft 'add element inet filter web_ports { 80 }'",
                                       "nft 'add element inet filter web_ports { 8888 }'")
    assert rule.startswith("nft list chain inet filter output | grep -q 'tcp dport @web_ports accept' || {")
    assert "then nft replace rule inet filter output handle $h tcp dport @web_ports accept" in rule
    assert "else nft insert rule inet filter output tcp dport @web_ports accept" in rule


# ---------------------------------------------------------------------------
# grading: the two ends, and the two firewalls
# ---------------------------------------------------------------------------


def test_grading_nothing_done(lab, data, tmp_pub_dir):
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, empty(lab, data, 'm1'), empty(lab, data, 'm4'), cheat=None)
    grades = _grades(grade)
    assert sum(g for g, _ in grades.values()) == 0, {k: v for k, v in grades.items() if v[0]}
    elements = grade.get_grade_list()
    assert sum(e.max_grade for e in elements if not e.bonus) == 140 and sum(e.max_grade for e in elements if e.bonus) == 6
    assert len(grades) == 52
    assert [str(p.title) for p in grade.get_grade_parts()] == [f'part{i}' for i in range(1, 15)]
    assert [sum(e.max_grade for e in elements if str(e.grade_part) == f'part{i}') for i in range(1, 15)] == [
        6, 10, 8, 10, 10, 12, 14, 18, 12, 16, 9, 6, 9, 6]
    assert {str(e.grade_part) for e in elements if e.bonus} == {'part14'}
    tests = grade.get_tests()
    # empty rulesets: the clones are flushed, nothing is loaded, nothing is opened
    assert [c for c, _ in tests[('m1_h', 2)]] == ['nft flush ruleset']
    assert [c for c, _ in tests[('m4_h', 2)]] == ['nft flush ruleset']
    assert [c for c, _ in tests[('m4_h', 4)]] == ['nft flush ruleset']
    assert [c for c, _ in tests[('m4_h', 8)]] == ['nft flush ruleset']
    assert grade.get_errors() == []


def test_grading_everything_done(lab, data, tmp_pub_dir):
    grade, ns, world = _simulate(lab, data, tmp_pub_dir)
    assert not _short(grade), _short(grade)
    assert _totals(grade) == (140, 6)
    tests = grade.get_tests()
    assert grade.max_step == 9 and grade.get_errors() == []
    m1_load = [c for c, _ in tests[('m1_h', 2)]]
    # m1: its input chain given the policy drop, whatever the one the student wrote
    assert m1_load[0] == 'nft flush ruleset' and 'base64 -d | nft -f -' in m1_load[1]
    assert m1_load[2:] == ["nft 'chain inet filter input { policy drop; }'"]
    # load A of m4: its input chains emptied and opened; load B: its output chains, and its fed set emptied
    load_a, load_b = [c for c, _ in tests[('m4_h', 2)]], [c for c, _ in tests[('m4_h', 4)]]
    assert load_a[0] == 'nft flush ruleset' and 'base64 -d | nft -f -' in load_a[1]
    assert load_a[2:] == ['nft flush chain inet filter input', "nft 'chain inet filter input { policy accept; }'"]
    assert load_b[0] == 'nft flush ruleset' and load_b[1] == load_a[1]
    assert load_b[2:] == ['nft flush chain inet filter output', "nft 'chain inet filter output { policy accept; }'",
                          'nft flush set inet filter banned']
    # load C (question 12 alone): its input chains opened, its output chains given the policy drop
    load_c = [c for c, _ in tests[('m4_h', 8)]]
    assert load_c == load_a + ["nft 'chain inet filter output { policy drop; }'"]
    assert {m for (m, s) in tests if s in (2, 4, 8)} == {'m1_h', 'm4_h'}
    assert {m: len(c) for (m, s), c in tests.items() if s == 3} == {
        'm1_h': 9, 'm2_h': 3, 'm3_h': 3, 'ext1_h': 3, 'm4_h': 7, 'ext2_h': 1}
    assert {m: len(c) for (m, s), c in tests.items() if s == 5} == {
        'm4_h': 1, 'ext1_h': 2, 'ext2_h': 2, 'ext3_h': 1, 'guest1_h': 1, 'm3_h': 1}
    # the bonus: one connection to the trap port, then two probes (and the listing of the clone)
    assert {m: len(c) for (m, s), c in tests.items() if s == 6} == {'ext1_h': 1}
    assert {m: len(c) for (m, s), c in tests.items() if s == 7} == {'m4_h': 1, 'ext1_h': 1, 'm3_h': 1}
    assert {m: len(c) for (m, s), c in tests.items() if s == 9} == {'m4_h': 2}          # the listing, the port of the set
    assert not any(m in lab.VISIBLE_MACHINES and m not in ('m1', 'm4') for (m, s) in tests)   # the firewalls are read, never probed
    # every probe of m1 aims at m1 or leaves it, every other one at m4 or leaves it
    for machine, step, command in world.commands:
        target = re.search(r"(?:http://|/dev/tcp/|nc -u -w \d+ |ping -c \d+ -W \d+ )([0-9.]+)", command)
        if target and machine.endswith('_h'):
            host = 'm1' if step == 3 and (machine == 'm1_h' or target.group(1) == _ip(data.ips.m1)) else 'm4'
            assert lab.visible(machine) == host or target.group(1) in (_ip(getattr(data.ips, host)), '127.0.0.1'), \
                (machine, step, command)


def test_m1_alone_is_worth_100(lab, data, tmp_pub_dir):
    """The firewall of questions 2 to 9 on m1, m4 untouched: 100 points, nothing of the later parts
    (their forms apart)."""
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m4=empty(lab, data, 'm4'))
    assert _parts(grade, EARLIER) == 100
    assert [_part(grade, n, forms=False) for n in LATER] == [0, 0, 0, 0, 0]
    assert _totals(grade) == (100 + 2 + 2 + 1, 1)                # the forms of questions 10, 11, 13 and 14
    answers = {}
    for number in EARLIER:
        answers.update(grade.get_cheat_answers(f'solve_part{number}') or {})
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m4=empty(lab, data, 'm4'), answers=answers)
    assert _totals(grade) == (100, 0)                             # the cheat answers of those states: forms 1 to 9


def test_m4_alone_is_worth_40_and_the_bonus(lab, data, tmp_pub_dir):
    """The firewall of questions 10 to 14 on m4, m1 untouched: nothing of m1 is needed."""
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m1=empty(lab, data, 'm1'))
    assert _parts(grade, LATER) == 46 and {n: _part(grade, n, forms=False) for n in LATER} == FULL
    assert _parts(grade, EARLIER, forms=False) == 0


def test_each_question_of_m1_alone(lab, data, tmp_pub_dir):
    """Each question of m1 done alone gives its own points and nothing elsewhere, whatever the policy
    of the chain its author created: the evaluation puts the policy drop on the copy."""
    for number, rules in ALONE.items():
        grade, _, _ = _simulate(lab, data, tmp_pub_dir, m1_fw(lab, data, input=rules, policy='accept'), empty(lab, data, 'm4'))
        assert {n: _part(grade, n, forms=False) for n in EARLIER} == \
               {n: (FULL_9[n] if n == number else 0) for n in EARLIER}, (number, _grades(grade))
        # the policy drop beside it: question 2 is done too
        grade, _, _ = _simulate(lab, data, tmp_pub_dir, m1_fw(lab, data, input=rules), empty(lab, data, 'm4'))
        assert {n: _part(grade, n, forms=False) for n in EARLIER} == \
               {n: (FULL_9[n] if n in (2, number) else 0) for n in EARLIER}, (number, _grades(grade))


def test_one_question_of_m1_left_out_costs_only_its_part(lab, data, tmp_pub_dir):
    for number, rules in ALONE.items():
        m1 = m1_fw(lab, data, input=[r for r in INPUT_9 if r not in rules])
        grade, _, _ = _simulate(lab, data, tmp_pub_dir, m1)
        assert {n: _part(grade, n, forms=False) for n in EARLIER} == {**FULL_9, number: 0}, (number, _short(grade))
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m1_fw(lab, data, policy='accept'))
    assert {n: _part(grade, n, forms=False) for n in EARLIER} == {**FULL_9, 2: 0}, _short(grade)
    assert _grades(grade)['policy_drop'] == (0, 4) and _grades(grade)['base_chain'] == (0, 2)


def test_the_stateful_rule_does_not_answer_questions_4_and_5(lab, data, tmp_pub_dir):
    """`ct state established,related accept` lets in the replies to the pings and to the UDP of m1: the
    points of questions 4 and 5 wait for a rule about their own protocol."""
    grades = _grades(_simulate(lab, data, tmp_pub_dir, m1_fw(lab, data, input=['ct']), empty(lab, data, 'm4'))[0])
    for title in ('ping_out', 'ping_in_blocked', 'icmp_rule', 'udp_from_server', 'udp_rule'):
        assert grades[title][0] == 0, title
    # a rule on the whole protocol lets the replies in: the pings of m1 count, m1 answers those of m2
    grades = _grades(_simulate(lab, data, tmp_pub_dir, m1_fw(lab, data, input=['ping']), empty(lab, data, 'm4'))[0])
    assert grades['ping_out'] == (5, 5) and grades['ping_in_blocked'] == (0, 3) and grades['icmp_rule'] == (0, 2)
    # so does a rule without any protocol
    grades = _grades(_simulate(lab, data, tmp_pub_dir, m1_fw(lab, data, input=['any']), empty(lab, data, 'm4'))[0])
    assert grades['ping_out'] == (5, 5) and grades['udp_from_server'] == (4, 4) and grades['udp_rule'] == (0, 2)


def test_each_question_of_m4_alone(lab, data, tmp_pub_dir):
    """Each question of m4 done alone gives its own points and nothing elsewhere: the parts the solve
    states prove live."""
    cases = [
        (dict(input=None, output=OUTPUT_10), {10}),
        (dict(input=['blocklist'], output=None), {11}),
        (dict(input=None, output=['web_set'], out_policy='accept'), {12}),
        (dict(input=None, output=OUTPUT_FULL), {10, 12}),
        (dict(input=['allowed', 'ports_drop'], output=None), {13}),
        (dict(input=['ban_drop', 'trap'], output=None), {14}),
    ]
    for arguments, parts in cases:
        grade, _, _ = _simulate(lab, data, tmp_pub_dir, m1=empty(lab, data, 'm1'), m4=m4_fw(lab, data, **arguments))
        assert {n: _part(grade, n, forms=False) for n in LATER} == {n: (FULL[n] if n in parts else 0) for n in LATER}, \
            (arguments, _short(grade))
        assert _parts(grade, EARLIER, forms=False) == 0


def test_question_12_without_question_10(lab, data, tmp_pub_dir):
    """An output chain of policy accept refuses nothing: the port counts when the rule of the set lets it
    through the copy, given the policy drop."""
    def grades(**arguments):
        return _grades(_simulate(lab, data, tmp_pub_dir, m1=empty(lab, data, 'm1'),
                                 m4=m4_fw(lab, data, input=None, **arguments))[0])
    alone = grades(output=['web_set'], out_policy='accept', ports=(80,))        # the port not added yet
    assert alone['port_set_works'] == (0, 3) and alone['q_port_set'] == (0, 1)
    empty_chain = grades(output=[], out_policy='accept')                        # everything goes out, no rule
    assert empty_chain['port_set_works'] == (0, 3) and empty_chain['out_policy'] == (0, 2)
    named = grades(output=['set_port'], out_policy='accept')                    # the port opened by a rule, no set
    assert named['port_set_works'] == (0, 3) and named['q_port_set'] == (0, 1)
    both = grades(output=['web_set', 'set_port'], out_policy='accept')          # by the set and by a rule
    assert both['port_set_works'] == (3, 3) and both['q_port_set'] == (0, 1)
    # a copy that could not be given the policy drop lets everything out: it proves nothing
    world = World(lab, data, empty(lab, data, 'm1'), m4_fw(lab, data, input=None, output=['web_set'], out_policy='accept'))
    grade, _ = _grade_passes(lab, data, lambda m, c, s: ("", 1) if 'policy drop' in c else world.run(m, c, s))
    assert _grades(grade)['port_set_works'] == (0, 3)


def test_an_archive_of_before_is_graded_as_before(lab, data, tmp_pub_dir):
    """An archive has none of the commands added on 2026-12-22 (the policies set on the copies, the third
    load of m4): the grader reads placeholders and the listing of the copy, as the student left it."""
    def before(m1, m4):
        world = World(lab, data, m1, m4)

        def run(machine, command, step):
            return ("", 0) if step >= lab.PORT_LOAD_STEP or 'policy drop' in command else world.run(machine, command, step)
        return _grade_passes(lab, data, run, cheat=None, answers={})[0]

    forms = {t: v for t, v in _short(before(m1_fw(lab, data), m4_fw(lab, data))).items()}
    assert set(forms) == {t for t in _grades(before(empty(lab, data, 'm1'), empty(lab, data, 'm4')))
                          if t.startswith('q_') and t != 'q_port_set'}
    grades = _grades(before(m1_fw(lab, data, policy='accept'), m4_fw(lab, data)))
    assert grades['lo_works'] == (0, 5) and grades['port_open'] == (0, 12) and grades['lo_rule'] == (3, 3)


def test_the_two_loads_keep_the_questions_of_m4_apart(lab, data, tmp_pub_dir):
    """A mistake in the output chain of m4 costs nothing to questions 11, 13 and 14, a mistake in
    its input chain nothing to questions 10 and 12."""
    # no stateful rule in output: m4 answers nobody (port 8080, the pairs...) except on the clone of load B
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m4=m4_fw(lab, data, output=[r for r in OUTPUT_FULL if r != 'ct']))
    assert {n: _part(grade, n, forms=False) for n in (11, 13, 14)} == {11: 7, 13: 8, 14: 5}, _short(grade)
    assert _grades(grade)['out_replies'] == (0, 3) and _grades(grade)['out_ct_rule'] == (0, 2)
    # the output policy drop alone
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m4=m4_fw(lab, data, output=[]))
    assert {n: _part(grade, n, forms=False) for n in (11, 13, 14)} == {11: 7, 13: 8, 14: 5}, _short(grade)
    # ext2 blocklisted by mistake: its replies would no longer get in, but question 10 sees an open input
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m4=m4_fw(lab, data, blocklist=('ext3', 'guest', 'ext2')))
    assert _part(grade, 10, forms=False) == 14 and _part(grade, 12, forms=False) == 6, _short(grade)
    # an input policy drop with nothing else: question 10 is whole
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m4=m4_fw(lab, data, input=[], policy='drop'))
    assert _part(grade, 10, forms=False) == 14 and _part(grade, 12, forms=False) == 6, _short(grade)
    # ... and nothing of m4 reaches m1
    for m4 in (m4_fw(lab, data, output=[]), m4_fw(lab, data, input=[], policy='drop')):
        assert _parts(_simulate(lab, data, tmp_pub_dir, m4=m4)[0], EARLIER) == 100


def test_the_open_chain_commands_never_carry_a_crafted_name(lab, data, tmp_pub_dir):
    class Crafted(Firewall):
        def json(self):
            return super().json().replace('"name": "output"', '"name": "o;reboot"').replace(
                '"chain": "output"', '"chain": "o;reboot"')

    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m4=Crafted(lab, data, 'm4', input=INPUT_M4, output=OUTPUT_FULL,
                                                                policy='accept'))
    commands = [c for (m, s), cmds in grade.get_tests().items() for c, _ in cmds]
    assert not any('reboot' in c for c in commands)


# ---------------------------------------------------------------------------
# grading of m1: the "blocked" elements and their witnesses
# ---------------------------------------------------------------------------


def test_question_2_alone_gives_only_its_points(lab, data, tmp_pub_dir):
    """The drop policy alone: what must be blocked is, but the four "blocked" elements of questions
    4, 6, 7 and 8 wait for a witness of their own question."""
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m1_fw(lab, data, input=[]), empty(lab, data, 'm4'))
    grades = _grades(grade)
    assert grades['policy_drop'] == (4, 4) and grades['base_chain'] == (2, 2)
    for name in ('ping_in_blocked', 'drop_m3', 'inbound_still_blocked', 'closed_port_blocked'):
        assert grades[name][0] == 0, name
    assert _parts(grade, range(1, 15), forms=False) == 6


def test_each_blocked_element_waits_for_its_witness(lab, data, tmp_pub_dir):
    cases = [('ping_in_blocked', ['icmp'], 3), ('drop_m3', ['reject'], 3), ('inbound_still_blocked', ['ct'], 2),
             ('closed_port_blocked', ['open'], 3)]
    for name, rules, points in cases:
        grade, _, _ = _simulate(lab, data, tmp_pub_dir, m1_fw(lab, data, input=rules), empty(lab, data, 'm4'))
        assert _grades(grade)[name] == (points, points), (name, rules)
        # a rule that lets everything in beside it: nothing is blocked, nothing counts
        grade, _, _ = _simulate(lab, data, tmp_pub_dir, m1_fw(lab, data, input=rules + ['any']), empty(lab, data, 'm4'))
        assert _grades(grade)[name][0] == 0, (name, 'any')


def test_rule_order_matters(lab, data, tmp_pub_dir):
    """The 8080 rule after the reject of m2: m2 is refused on 8080 and the order points are lost;
    the drop of question 13 before its accept: the pairs are closed too."""
    order = ['ct', 'lo', 'icmp', 'udp', 'reject', 'open', 'jump']
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m1_fw(lab, data, input=order))
    grades = _grades(grade)
    assert grades['open_rule_order'] == (1, 3) and grades['port_open'] == (8, 12)
    assert grades['reject_m2'] == (4, 4) and grades['reject_rule'] == (2, 2)
    assert _parts(grade, EARLIER) == 94 and _totals(grade) == (134, 6)
    # question 8 done with a handle, right before the reject (after the stateful rule): every point
    order = ['ct', 'lo', 'icmp', 'udp', 'open', 'reject', 'jump']
    assert _totals(_simulate(lab, data, tmp_pub_dir, m1_fw(lab, data, input=order))[0]) == (140, 6)
    # the drop of the two ports before the accept of the pairs: nobody gets them
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m4=m4_fw(lab, data, input=['ban_drop', 'trap', 'blocklist', 'ports_drop',
                                                                               'allowed']))
    grades = _grades(grade)
    assert grades['allowed_set'] == (2, 2) and grades['allowed_pairs'] == (0, 4) and grades['allowed_only'] == (0, 2)
    assert {n: _part(grade, n, forms=False) for n in (10, 11, 12, 14)} == {10: 14, 11: 7, 12: 6, 14: 5}
    # the pairs without the drop: an open machine answers everybody, the pairs count for nothing
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m4=m4_fw(lab, data, input=['ban_drop', 'trap', 'blocklist', 'allowed']))
    grades = _grades(grade)
    assert grades['allowed_set'] == (2, 2) and grades['allowed_pairs'] == (0, 4) and grades['allowed_only'] == (0, 2)


def test_syntax_variants_are_accepted(lab, data, tmp_pub_dir):
    """ip family, iifname / oifname, ip protocol udp, reject with tcp reset, a set of ports, goto, log without group."""
    m1 = m1_fw(lab, data, family='ip', variants=True, jump='goto', log_group=None)
    m4 = m4_fw(lab, data, family='ip', variants=True)
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m1, m4)
    assert _totals(grade) == (140, 6), _short(grade)


def test_question_9_reads_the_chain_input_jumps_to(lab, data, tmp_pub_dir):
    """A second logging chain listed before the one input jumps to: question 9 keeps its points."""
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, m1_fw(lab, data, other_log_chain=True))
    assert _totals(grade) == (140, 6), _short(grade)
    grades = _grades(grade)
    assert grades['log_chain'] == (4, 4) and grades['log_jump'] == (3, 3) and grades['log_limit'] == (3, 3)


def test_a_ban_in_progress_on_m4_is_ignored(lab, data, tmp_pub_dir):
    """The listing of m4 holds a banned address (the student was testing): the set is emptied on the
    clone, so the probes of that machine are those of a fresh ruleset."""
    for banned in (('ext1',), ('m3', 'ext2')):
        grade, _, _ = _simulate(lab, data, tmp_pub_dir, m4=m4_fw(lab, data, banned_now=banned))
        assert _totals(grade) == (140, 6), (banned, _short(grade))
        assert 'nft flush set inet filter banned' in [c for c, _ in grade.get_tests()[('m4_h', 4)]]


def test_a_ruleset_that_did_not_load_on_the_clone_is_reported(lab, data, tmp_pub_dir):
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, clone_loaded=False)
    errors = [e[1] for e in grade.get_errors()]
    assert len(errors) == 3, errors
    assert sum('was not loaded on its hidden copy m1_h' in e for e in errors) == 1
    assert sum('was not loaded on its hidden copy m4_h' in e for e in errors) == 2
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, empty(lab, data, 'm1'), empty(lab, data, 'm4'), clone_loaded=False)
    assert grade.get_errors() == []


def test_partial_rulesets(lab, data, tmp_pub_dir):
    d = data
    # established only, a log without limit then with a wrong limit
    grades = _grades(_simulate(lab, data, tmp_pub_dir, m1_fw(lab, d, ct_states=('established',), log_limit=None))[0])
    assert grades['ct_rule'] == (2, 4) and grades['log_limit'] == (0, 3) and grades['log_chain'] == (4, 4)
    grades = _grades(_simulate(lab, data, tmp_pub_dir, m1_fw(lab, d, log_limit=(10, 'second')))[0])
    assert grades['log_limit'] == (1, 3) and grades['log_jump'] == (3, 3)
    # the jump is not the last rule of input: a rule of question 6 comes after it
    order = ['open', 'ct', 'lo', 'icmp', 'udp', 'jump', 'reject']
    grades = _grades(_simulate(lab, data, tmp_pub_dir, m1_fw(lab, d, input=order))[0])
    assert grades['log_jump'] == (2, 3) and grades['reject_m2'] == (0, 4)
    # the rules without a chain on the hook (a chain created without its `type` line): nothing filters
    grades = _grades(_simulate(lab, data, tmp_pub_dir, m1_fw(lab, d, input=None))[0])
    assert grades['policy_drop'] == (0, 4) and grades['lo_works'] == (0, 5) and grades['port_open'] == (0, 12)


def test_the_steps_of_question_10(lab, data, tmp_pub_dir):
    """(a) the chain and a drop, (b) a reject, (c) the stateful rule, (d) the accept rules and the
    final reject, then the policy: each step adds its points; a final reject with the policy left
    at accept filters as well (only the policy point is missing)."""
    states = [
        (dict(output=['forbidden_drop'], out_policy='accept'), dict(out_forbidden=(2, 3), out_replies=(0, 3), out_lo=(0, 1))),
        (dict(output=['forbidden'], out_policy='accept'), dict(out_forbidden=(3, 3), out_replies=(0, 3))),
        (dict(output=['ct', 'forbidden'], out_policy='accept'), dict(out_forbidden=(3, 3), out_replies=(3, 3), out_ct_rule=(2, 2))),
        (dict(output=OUTPUT_10, out_policy='accept'), dict(out_whitelist=(3, 3), out_policy=(0, 2), out_lo=(1, 1))),
        (dict(output=OUTPUT_10, out_policy='drop'), dict(out_whitelist=(3, 3), out_policy=(2, 2), out_lo=(1, 1))),
        (dict(output=OUTPUT_FULL, out_policy='accept'), dict(out_policy=(0, 2), out_lo=(1, 1), port_set_works=(3, 3))),
        # filters nothing: question 12 is graded with the policy drop of the copy
        (dict(output=OUTPUT_FULL[:-1], out_policy='accept'), dict(out_lo=(0, 1), port_set_works=(3, 3))),
    ]
    for arguments, expected in states:
        grade, _, _ = _simulate(lab, data, tmp_pub_dir, m4=m4_fw(lab, data, **arguments))
        grades = _grades(grade)
        assert {k: grades[k] for k in expected} == expected, arguments
        assert _parts(grade, EARLIER) == 100 and {n: _part(grade, n, forms=False) for n in (11, 13, 14)} == {11: 7, 13: 8, 14: 5}
    # no final reject: what is not allowed is dropped by the policy (a delay instead of a refusal)
    grades = _grades(_simulate(lab, data, tmp_pub_dir, m4=m4_fw(lab, data, output=OUTPUT_FULL[:-1]))[0])
    assert grades['out_whitelist'] == (2, 3) and grades['out_forbidden'] == (3, 3)
    # no `oif lo`: the other port of the local server is refused
    grades = _grades(_simulate(lab, data, tmp_pub_dir, m4=m4_fw(lab, data, output=[r for r in OUTPUT_FULL if r != 'lo']))[0])
    assert grades['out_lo'] == (0, 1)
    # `established` without `related` in output: the structure point only
    grades = _grades(_simulate(lab, data, tmp_pub_dir, m4=m4_fw(lab, data, out_ct_states=('established',)))[0])
    assert grades['out_ct_rule'] == (1, 2)


def test_one_later_feature_missing_costs_only_its_own_elements(lab, data, tmp_pub_dir):
    """The full solution of m4 without one feature, or with a wrong one: its part falls, every other
    part is whole."""
    cases = [
        (dict(input=[r for r in INPUT_M4 if r != 'blocklist']), {11: 0}),
        (dict(output=OUTPUT_10), {12: 0}),                                  # the port set was never made
        (dict(input=[r for r in INPUT_M4 if r not in ('allowed', 'ports_drop')]), {13: 0}),
        (dict(input=[r for r in INPUT_M4 if r not in ('trap', 'ban_drop')]), {14: 0}),
        (dict(input=[r for r in INPUT_M4 if r != 'ban_drop']), {14: 1}),    # the set is fed, nothing reads it
        (dict(ports=(80,)), {12: 1}),                                       # the set is there, the new port is not in it
        (dict(blocklist=('ext3',)), {11: 4}),                               # the network was not added: its probe and the element point
        (dict(pairs=(('ext2', 80),)), {13: 4}),                             # one pair only: 1 + 2 + 1
        (dict(ban_seconds=600), {14: 4}),                                   # another delay than the one asked
    ]
    for arguments, changed in cases:
        grade, _, _ = _simulate(lab, data, tmp_pub_dir, m4=m4_fw(lab, data, **arguments))
        assert _parts(grade, EARLIER) == 100, (arguments, _short(grade))
        assert {n: _part(grade, n, forms=False) for n in LATER} == {**FULL, **changed}, (arguments, _short(grade))


# ---------------------------------------------------------------------------
# forms
# ---------------------------------------------------------------------------


def _form(grade, field):
    """The question whose form holds *field*."""
    return next(q for q in grade.get_questions_ordered() if any(f['name'] == field for f in getattr(q, 'fields', [])))


def _regrade(grade, field, **answers):
    """The grades once the form of *field* holds the cheat answers of `final` changed by *answers*."""
    question = _form(grade, field)
    cheat = json.loads(grade.get_cheat_answers('final')[question.question_hash])
    assert set(answers) <= set(cheat)
    grade._answers[question.question_hash] = json.dumps({**cheat, **answers})
    grade.reset_before_grade()
    grade.grade()
    return _grades(grade)


def test_form_answers(lab, data, tmp_pub_dir):
    grade, _, _ = _simulate(lab, data, tmp_pub_dir)
    d = data
    grades = _regrade(grade, 'ttl_lan', ttl_lan=" 64 ", ttl_ext="TTL=63", client_ip=f"{_ip(d.ips.m1)}/24")
    assert grades['q_before_typed'] == (4, 4) and grades['q_before'] == (2, 2)
    grades = _regrade(grade, 'ttl_lan', ttl_ext="64", client_ip=_ip(d.ips.gw_ext))
    assert grades['q_before_typed'] == (1, 4) and grades['q_before'] == (2, 2)
    grades = _regrade(grade, 'ttl_lan', client_ip_m2=_ip(d.ips.m1))
    assert grades['q_before_typed'] == (4, 4) and grades['q_before'] == (0, 2)
    # question 5: the address of ext1; `none` is what a client without an answer gets
    for answer, points in ((f" {d.ips.ext1} ", 2), ("aucune", 0), ("none", 0), (_ip(d.ips.m1), 0), ("", 0)):
        assert _regrade(grade, 'client_ip_ext1', client_ip_ext1=answer)['q_udp'] == (points, 2), answer
    # question 6: a point for each exit code
    for answers, points in ((dict(curl_from_m2="code 7"), 3), (dict(curl_from_m2="28"), 2), (dict(curl_from_m3="7"), 2),
                            (dict(curl_from_m1="7"), 2), (dict(curl_from_m2="", curl_from_m3="", curl_from_m1=""), 0)):
        assert _regrade(grade, 'curl_from_m2', **answers)['q_reject'] == (points, 3), answers
    # question 10: the two exit codes go together, the third answer alone
    for answers, points in ((dict(curl_drop="28", curl_reject="7"), 2), (dict(curl_drop="7"), 1), (dict(curl_reject="28"), 1),
                            (dict(from_forbidden="no_route"), 1), (dict(curl_drop="7", from_forbidden=""), 0)):
        assert _regrade(grade, 'curl_drop', **answers)['q_output'] == (points, 2), answers
    # question 11: the element that holds the address of guest1, the replies the blocklist stops on m4
    for answers, points in ((dict(guest_element=f" {d.nets.guest} "), 2), (dict(guest_element=_ip(d.ips.guest1)), 1),
                            (dict(guest_element=str(d.ips.guest1)), 1), (dict(guest_element=str(d.nets.ext)), 1),
                            (dict(curl_ext3="7"), 1), (dict(guest_element="x"), 1)):
        assert _regrade(grade, 'guest_element', **answers)['q_blocklist'] == (points, 2), answers
    assert _regrade(grade, 'curl_missing_pair', curl_missing_pair="0")['q_allowed'] == (0, 1)
    for answer, points in ((str(d.ips.m3), 1), (_ip(d.ips.ext1), 0), ("m3", 0)):
        assert _regrade(grade, 'banned_address', banned_address=answer)['q_ban'] == (points, 1), answer
    assert lab._same_ip('x', data.ips.m1) is False and lab._is_int('', 64) is False
    assert lab._set_pairs({'items': [{'concat': ['192.0.2.2', 80]}, {'concat': [8888, '192.0.2.3']}, {'concat': [1, 2]}, 7]}) == {
        ('192.0.2.2', 80), ('192.0.2.3', 8888)}


@pytest.mark.parametrize('answer, right', [
    ('S.', True), ('[S.]', True), ('Flags [S.]', True), ('Flags [S.],', True), (' s. ', True), ('SYN-ACK', True), ('SYN ACK', True),
    ('S', False), ('[S]', False), ('R.', False), ('.', False), ('SYN', False), ('', False)])
def test_the_flags_of_the_reply(lab, data, tmp_pub_dir, answer, right):
    grade, _, _ = _simulate(lab, data, tmp_pub_dir)
    assert _regrade(grade, 'reply_flags', reply_flags=answer)['q_policy'] == (4 * right, 4)


def test_the_bytes_of_the_counter(lab, data, tmp_pub_dir):
    """The 20 pings with their headers, and a few SYN of 60 bytes sent again meanwhile."""
    grade, _, _ = _simulate(lab, data, tmp_pub_dir)
    exact = 20 * (data.log_ping_size + 28)
    for answer, right in ((exact, True), (f"{exact} bytes", True), (exact + 60, True), (exact + 300, True),
                          (exact + 360, False), (exact + 1, False), (exact - 60, False), (20 * data.log_ping_size, False),
                          (5 * (data.log_ping_size + 28), False), ('', False)):
        assert _regrade(grade, 'dropped_bytes', dropped_bytes=str(answer))['q_log'] == (2 * right, 2), answer


def test_the_answers_of_the_former_dropdowns_score_nothing(lab, data, tmp_pub_dir):
    """A project started before the dropdowns became typed fields holds their answers under the former
    names: the forms lose those points, the typed answers and the dropdown kept their own."""
    grade, _, _ = _simulate(lab, data, tmp_pub_dir)
    former = {
        'ttl_lan': {"ttl_lan": "64", "ttl_ext": "63", "client_ip": _ip(data.ips.m1), "ruleset": "empty"},
        'reply_flags': {"why": "replies_dropped"}, 'client_ip_ext1': {"ext1_queries": "yes"},
        'curl_from_m2': {"from_m2": "refused", "from_m3": "timeout", "from_m1": "timeout"},
        'dropped_bytes': {"where_logs": "nflog"},
        'curl_drop': {"with_drop": "timeout", "with_reject": "refused", "from_forbidden": "synack_rejected"},
        'guest_element': {"no_interval": "refused", "own_connections": "replies_dropped"},
        'curl_missing_pair': {"pair_missing": "timeout"}, 'banned_address': {"ban_effect": "all_dropped"}}
    answers = {_form(grade, field).question_hash: json.dumps(old) for field, old in former.items()}
    grade, _, _ = _simulate(lab, data, tmp_pub_dir, answers=answers)
    assert _short(grade) == {'q_before': (0, 2), 'q_policy': (0, 4), 'q_udp': (0, 2), 'q_reject': (0, 3), 'q_log': (0, 2),
                             'q_output': (1, 2), 'q_blocklist': (0, 2), 'q_allowed': (0, 1), 'q_ban': (0, 1)}


def test_the_policy_read_in_a_listing(lab):
    chain = "\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n"
    assert lab._policy_drop("table inet filter {\n" + chain + "}\n", 'input')
    assert lab._policy_drop("table ip6 v6 {\n}\ntable ip filter {\n" + chain + "}\n", 'input')
    assert not lab._policy_drop("table ip6 filter {\n" + chain + "}\n", 'input')                 # does not see IPv4
    assert not lab._policy_drop("table inet filter {\n" + chain + "}\n", 'output')
    assert not lab._policy_drop("table inet filter {\n" + chain.replace('policy drop', 'policy accept') + "}\n", 'input')
    assert not lab._policy_drop('', 'input') and not lab._policy_drop(None, 'input')


# the options of `from_forbidden` as the lab writes them
WRITTEN_ORDER = ['synack_rejected', 'input_rejects', 'no_route']


def _order_of_the_options(lab, data):
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
    grade.reset_before_grade()
    grade.grade()
    orders = []
    for lang in ('fr', 'en'):
        chunks = field_chunks(parse_form_description(_text(_form(grade, 'from_forbidden').description, lang)))
        (select,) = [c for c in chunks if c.kind == 'select']
        labels = {value: label for label, value in select.options}
        assert 'SYN-ACK' in labels['synack_rejected']           # each label with its value
        orders.append([value for _, value in select.options])
    assert orders[0] == orders[1]                               # the same order in both languages
    return orders[0]


def test_the_order_of_the_options_is_drawn_per_project(lab, data):
    def with_seed(seed):
        stored = json.loads(data.to_json())
        stored['data']['choice_seed'] = seed
        return lab.Data.from_json(json.dumps(stored))
    assert _order_of_the_options(lab, data) == _order_of_the_options(lab, data)     # from one evaluation to the next
    orders = [_order_of_the_options(lab, with_seed(seed)) for seed in range(1, 25)]
    assert all(sorted(order) == sorted(WRITTEN_ORDER) for order in orders)
    assert {order.index('synack_rejected') for order in orders} == {0, 1, 2}


def test_only_choice_answers_are_exo_only(lab, data, tmp_pub_dir):
    # an answer picked from a short list is hidden from the self-evaluation (every choice could be
    # tried), a typed answer is not
    choices = {'q_before', 'q_policy', 'q_udp', 'q_reject', 'q_log', 'q_output', 'q_blocklist', 'q_port_set',
               'q_allowed', 'q_ban'}
    grade, _, _ = _simulate(lab, data, tmp_pub_dir)
    for e in grade.get_grade_list():
        expected = params.EXO_EVAL_SCOPE if str(e.title) in choices else params.BOTH_EVAL_SCOPE
        assert e.scope == expected, e.title


def test_cheat_answers_fill_every_form(lab, data, tmp_pub_dir):
    grade, _, _ = _simulate(lab, data, tmp_pub_dir)
    cheat = grade.get_cheat_answers('final')
    forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
    assert [[f['name'] for f in q.fields] for q in forms] == [
        ['ttl_lan', 'ttl_ext', 'client_ip', 'client_ip_m2'], ['reply_flags'], ['client_ip_ext1'],
        ['curl_from_m2', 'curl_from_m3', 'curl_from_m1'], ['dropped_bytes'],
        ['curl_drop', 'curl_reject', 'from_forbidden'], ['guest_element', 'curl_ext3'], ['curl_missing_pair'],
        ['banned_address']]
    assert [f['name'] for q in forms for f in q.fields if 'choices' in f] == ['from_forbidden']     # the one dropdown left
    for q in forms:
        answers = cheat[q.question_hash]
        answers = json.loads(answers) if isinstance(answers, str) else answers
        for field in q.fields:
            assert field['name'] in answers, field['name']
            if 'choices' in field:
                assert answers[field['name']] in field['choices'], (field['name'], answers[field['name']])
                assert len(field['choices']) >= 3, field['name']
            elif 'regex' in field:
                assert re.fullmatch(field['regex'], answers[field['name']]), (field['name'], answers[field['name']])
    # each solve state fills the forms of its own questions, and only those
    of_part = dict(zip((1, 2, 5, 6, 9, 10, 11, 13, 14), forms))
    for number in (*EARLIER, *LATER):
        own = {of_part[number].question_hash} if number in of_part else set()
        assert set(grade.get_cheat_answers(f'solve_part{number}') or {}) == own, number


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------

_LEVEL_1 = ['intro', 'hooks', 'structure', 'selectors', 'verdicts', 'conntrack', 'nft-cli', 'logging', 'output', 'sets',
            'limits', 'nat', 'testing', 'practices', 'from-iptables', 'cheatsheet']


def test_texts_and_instructor_fragments(lab, data, tmp_pub_dir):
    grade, ns, _ = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
    info = _text(ns.informations)
    assert info.count('\n## ') == 16 and 'ct state established,related' in info and 'nflog:0' in info
    assert str(data.nets.lan) not in info     # instance data belongs to the first question
    # the examples of the course use the documentation ranges, never an address an instance could draw
    assert not re.search(r'\b(10\.\d+|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d+\.\d+\b', info)
    resolved, numbering = resolve_informations(ns.informations)
    course = _text(resolved)
    sections = numbering.sections('fr')
    assert [s.number for s in sections if s.level == 1] == [str(i) for i in range(1, 17)]
    assert [s.tag for s in sections if s.level == 1] == _LEVEL_1
    assert {s.level for s in sections} == {1, 2} and all(s.tag for s in sections)
    hooks = [s.tag for s in sections if s.number.startswith('2.')]
    assert hooks == ['hooks-ip', 'ingress', 'families']        # the ingress / egress hooks have their own section
    assert [s.tag for s in sections if s.number.startswith('9.')] == ['why-output', 'output-view', 'output-state',
                                                                     'output-policies', 'skuid']
    assert [s.tag for s in sections if s.number.startswith('10.')] == ['anonymous-sets', 'named-sets', 'dynamic-sets', 'maps']
    for hook in ('prerouting', 'input', 'forward', 'output', 'postrouting', 'ingress', 'egress'):
        assert f'**`{hook}`**' in info, hook
    # for whoever knows iptables: the model, one firewall in both languages, the tables of equivalents
    assert [s.tag for s in sections if s.number.startswith('15.')] == ['ipt-model', 'ipt-example', 'ipt-commands',
                                                                      'ipt-options', 'ipt-translate', 'ipt-coexist']
    for needle in ('-m multiport --dports 80,443', 'tcp dport { 80, 443 }', 'iptables-restore-translate -f',
                   'iptables-nft', 'iptables-legacy', '`-j LOG --log-prefix "input drop: "`'):
        assert needle in info, needle
    assert '## <a id="conntrack"></a>6. Le suivi de connexion' in course
    assert '- [9. Filtrer ce qui sort : la chaîne output](#output)' in course and '- [7. La commande nft](#nft-cli)' in course
    assert '    - [2.2. Les hooks ingress et egress (pour aller plus loin)](#ingress)' in course
    assert '- [11. Limiter le trafic (pour aller plus loin)](#limits)' in course
    assert '@@' not in course
    # the course says what the lab relies on (facts checked on a live host)
    for needle in ('Could not connect to server', 'ping: sendmsg: Operation not permitted', "You must add 'flags interval'",
                   'flags interval', 'ip saddr . tcp dport @allowed', 'flags dynamic,timeout', 'meta skuid', 'oif "lo" accept'):
        assert needle in info, needle
    # the client messages of a reject: nc / ssh on one side, curl on the other (curl 8.14 of base13)
    flat_info = ' '.join(info.split())
    assert '`nc` et `ssh` disent `Connection refused`' in flat_info and '`curl` dit `Could not connect to server`' in flat_info
    assert 'ce qui **sort** de `m4`' in flat_info and 'le hook **`output`** de `m4`' in flat_info
    questions = list(grade.get_questions_ordered())
    assert len(questions) == 15
    assert [_text(q.title) for q in questions[10:]] == [
        "10. Filtrer ce qui sort : la chaîne output", "11. Ensembles nommés : une liste noire",
        "12. Un ensemble de ports pour la sortie", "13. Associations adresse . port : une liste blanche",
        "14. Bonus — ensemble dynamique : bannir les curieux"]
    # (without their hints, which name sections too)
    resolved_questions = [' '.join(without_fragments(_text(resolve_text(q.description, numbering))).split()) for q in questions]
    assert all('@@ref' not in q and '@@sec' not in q for q in resolved_questions)
    assert 'section 13 des Informations' in resolved_questions[0] and 'section 3 des Informations' in resolved_questions[2]
    assert 'section 2 des' in resolved_questions[3] and 'sections 6 et 7 des Informations' in resolved_questions[7]
    assert 'section 7 des Informations' in resolved_questions[8] and 'section 8 des Informations' in resolved_questions[9]
    assert 'section 9 des Informations' in resolved_questions[10] and 'section 10 des Informations' in resolved_questions[11]
    assert 'section 7.3 des Informations' in resolved_questions[12]
    assert 'section 10.2 des Informations' in resolved_questions[13] and 'section 10.3 des Informations' in resolved_questions[14]
    with_instructor = [q for q in questions if has_instructor(_text(q.description))]
    assert len(with_instructor) == 15
    all_text = info + "".join(_text(q.description) for q in questions)
    assert "{'" not in all_text and not re.search(r"\{[a-z_0-9]+\}", all_text)
    first = _text(questions[0].description)
    for value in (data.nets.lan, data.nets.ext, data.nets.guest, data.ips.m1.ip, data.ips.m2.ip, data.ips.m4.ip,
                  data.ips.ext1.ip, data.ips.ext2.ip, data.ips.ext3.ip, data.ips.guest1.ip, data.ips.gw_ext.ip,
                  data.ips.gw_guest.ip):
        assert str(value) in first
    assert '140/140' in first and 'Les parties sont indépendantes' in first and 'solve_part1' in first
    for cmd in ns.cmds_all():
        assert cmd in all_text, cmd                   # every command of the solution is in an instructor text
    for e in grade.get_grade_list():
        desc = _text(e.description)
        assert "{'" not in desc and not re.search(r"\{[a-z_]+\}", desc)
    grade2, ns2, _ = _simulate(lab, data, tmp_pub_dir, instructor_mode=False)
    student_questions = [_text(q.description) for q in grade2.get_questions_ordered()]
    student_text = _text(ns2.informations) + "".join(student_questions)
    assert keep_fragments(student_text, instructor=False, hints=None) == student_text       # hints, no solution
    assert "Pour l'enseignant" not in student_text and '**Solution.**' not in student_text
    assert '_h' not in student_text and 'm1_h' not in student_text     # the hidden mirror stays hidden
    assert 'nft insert rule' in student_text and 'handle N' in student_text
    # questions 10 to 14 are done on m4, with the instance values
    flat = [' '.join(without_fragments(q).split()) for q in student_questions]
    assert 'sur **`m4`**' in flat[10] and str(data.ips.m4.ip) in flat[10] and str(data.ips.ext2.ip) in flat[10]
    assert str(data.ips.ext3.ip) in flat[11] and str(data.nets.guest) in flat[11]
    assert 'politique **`accept`**' in flat[11] and 'Si vous n\'avez pas fait la question 10, créez d\'abord' in flat[12]
    assert f"{data.ips.ext2.ip} . 80" in flat[13] and f"{data.ips.m3.ip} . 8888" in flat[13]
    assert 'tcp dport { 80, 8888 } drop' in flat[13]
    assert "**deux pare-feux**" in flat[0] and "Questions 1 à 9, sur `m1`".lower() in flat[0].lower()
    # question 6 asks for the exit codes of curl and does not give them (a 7 or a 28 of a drawn address is none)
    no_address = re.sub(r'\b\d+(\.\d+){3}(/\d+)?\b', '', flat[6])
    assert 'curl -m 5 http://m1/; echo "code $?"' in flat[6] and not re.search(r'\b(7|28)\b', no_address.replace('question 7', ''))
    # a question of m1 done alone says what to do first, and the evaluation closes the chain of the copy
    assert all('créez-la d\'abord comme à la question 2' in q for q in flat[3:10])
    assert not any('créez-la d\'abord comme à la question 2' in q for q in flat[:3] + flat[10:])
    html = markdown_to_html(info)
    assert '<table>' in html and '<code>' in html and 'nc -u -w 1 m2 530</code>' in html


# ---------------------------------------------------------------------------
# the hints of the questions: three free levels on each part, never the value a form asks for
# ---------------------------------------------------------------------------

HINT_LABELS = {'fr': 'Indice', 'en': 'Hint'}
FORM_PARTS = (1, 2, 5, 6, 9, 10, 11, 13, 14)        # the questions with a form: one more level-1 text after it


@pytest.fixture
def questions(lab, data, tmp_pub_dir):
    """The fifteen questions of an untouched project: the session question, then one per part."""
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
    grade.reset_before_grade()
    grade.grade()
    questions = list(grade.get_questions_ordered())
    assert len(questions) == 15
    return questions


def _labels(text, lang, level):
    return text.count(f"**{HINT_LABELS[lang]} {level}.**")


def _hint_texts(text):
    """The hints alone: what is left of *text* with every level once its own lines are removed."""
    own = set(without_fragments(text).splitlines())
    lines = keep_fragments(text, instructor=False, hints=None).splitlines()
    return '\n'.join(line for line in lines if line not in own)


def test_each_part_has_three_levels_of_hints(questions):
    assert hint_levels(questions[0].description) == []
    for number, q in enumerate(questions[1:], 1):
        for lang in HINT_LABELS:
            text = _text(q.description, lang)
            assert hint_levels(text) == [1, 2, 3], (number, lang)
            expected = (1 + (number in FORM_PARTS), 1, 1)
            assert tuple(_labels(text, lang, level) for level in (1, 2, 3)) == expected, (number, lang)
            for taken in (0, 1, 2, 3):                  # what a student is shown: the levels taken only
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert tuple(_labels(shown, lang, level) for level in (1, 2, 3)) == \
                       tuple(n if level <= taken else 0 for level, n in enumerate(expected, 1)), (number, lang, taken)


def test_the_hints_hold_no_field_and_their_references_exist(lab, data, questions):
    _, numbering = resolve_informations(lab.NetScheme(data=data, running_lab_name=_running_name()).informations)
    for number, q in enumerate(questions[1:], 1):
        description = resolve_text(q.description, numbering)            # an unknown tag raises
        for lang in HINT_LABELS:
            text = _text(q.description, lang)
            with_hints = keep_fragments(text, instructor=False, hints=None)
            assert form_fields(with_hints) == form_fields(without_fragments(text)), (number, lang)
            html = markdown_to_html(_text(description, lang), hints=None)
            assert '@@ref' not in html and '```' not in html and html.count(f'class="{HINT_CLASS}"') >= 3, (number, lang)
            assert HINT_CLASS not in markdown_to_html(_text(description, lang)), (number, lang)      # no level taken
            assert not re.search(r'\{\w+\}|\{\{|\}\}', _hint_texts(text)), (number, lang)             # no format brace left


def test_no_hint_gives_an_answer(lab, data, questions):
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
    grade.reset_before_grade()
    grade.grade()
    answers = grade.get_cheat_answers('final')
    checked, shown_by_the_question = 0, set()
    for q in questions[1:]:
        for lang in HINT_LABELS:
            text = _text(q.description, lang)
            hints, shown = _hint_texts(text), without_fragments(text)
            for word in ('SYN-ACK', '[S.]', 'synack', '(7)', '(28)', 'code 7', 'code 28'):
                assert word not in hints, (q.title, lang, word)
            if not form_fields(shown):
                continue
            for name, value in json.loads(answers[q.question_hash]).items():
                if name == 'from_forbidden':                                # a word the student never sees
                    continue
                pattern = rf'(?<![\w./]){re.escape(value)}(?![\w./])'
                if value in ('7', '28'):                # an exit code: "question 7" is no answer
                    pattern = rf'(?<!question ){pattern}'
                elif re.search(pattern, shown):
                    shown_by_the_question.add(name)     # an address or a network of the task
                    continue
                assert not re.search(pattern, hints), (q.title, lang, name)
                checked += 1
    assert shown_by_the_question <= {'client_ip_ext1', 'guest_element', 'client_ip', 'client_ip_m2', 'banned_address'}
    assert checked >= 2 * 10


def test_the_hints_cost_nothing(lab, data, tmp_pub_dir, questions):
    every = [hint_entry(q.question_hash, level) for q in questions[1:] for level in (1, 2, 3)]
    for m1, m4 in ((m1_fw(lab, data), m4_fw(lab, data)),
                   (m1_fw(lab, data, input=['ct', 'open'], policy='accept'), empty(lab, data, 'm4'))):
        without, _, _ = _simulate(lab, data, tmp_pub_dir, m1, m4)
        taken, _, _ = _simulate(lab, data, tmp_pub_dir, m1, m4, hints=every)
        assert taken.hints_used() == 14 * 3 and without.hints_used() == 0
        assert _grades(taken) == _grades(without)
        assert taken._hints_text is None                 # no word about a cost beside the button


def test_the_last_hint_is_enough(lab, data, questions):
    """The lines of level 3 are the commands of the reference solution (checked live as written)."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    chain4 = ns.cmds_table() + ns.cmds_input_chain()
    commands = {2: ns.cmds_policy(), 3: ns.cmds_lo(), 4: ns.cmds_icmp(), 5: ns.cmds_udp_server(), 6: ns.cmds_reject(),
                7: ns.cmds_established(), 8: ns.cmds_open_port(), 9: ns.cmds_log(), 10: ns.cmds_output()[1:],
                11: chain4 + ns.cmds_blocklist(), 12: ns.cmds_port_set(), 13: chain4 + ns.cmds_allowed(),
                14: chain4 + ns.cmds_ban()}
    for number, lines in commands.items():
        for lang in HINT_LABELS:
            text = keep_fragments(_text(questions[number].description, lang), instructor=False, hints=None)
            level_3 = text.split(f"**{HINT_LABELS[lang]} 3.**")[1]
            assert '```\n' + '\n'.join(lines) + '\n```' in level_3, (number, lang)
    for lang in HINT_LABELS:                    # question 12 without question 10: the rule is added, not replaced
        text = keep_fragments(_text(questions[12].description, lang), instructor=False, hints=None)
        assert '\n'.join(ns.cmds_table() + ns.cmds_output()[:1] + ns.cmds_port_set()[:2]
                         + ['nft add rule inet filter output tcp dport @web_ports accept'] + ns.cmds_port_set()[3:]) in text


# ---------------------------------------------------------------------------
# replay of the live captures
# ---------------------------------------------------------------------------


class TestReplay:
    """The outputs the grader read on a test host on 2026-12-22 (sysreseval/base13:1.38, Podman, one
    fresh project per run, live_review.py --mock-dir: tests/mock_data/nftables-filter1/<run>.json =
    {"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>": [stdout, exit code]}},
    "answers" (question hashes only), "total"}).  Every command the grader registers must be in the
    capture: a changed probe fails here."""

    @staticmethod
    def _replay(lab, run, cheat):
        captured = json.loads((_MOCK / f'{run}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        data = lab.Data.from_json(json.dumps(stored))

        def run_command(machine, command, step):
            out, code = captured['outputs'][f"{machine} {step}"][command]
            return out, code

        grade, _ = _grade_passes(lab, data, run_command, cheat=cheat)
        return grade, captured

    def test_untouched(self, lab, tmp_pub_dir):
        grade, captured = self._replay(lab, 'untouched', None)
        assert _totals(grade) == (0, 0) == tuple(captured['total'])

    def test_final(self, lab, tmp_pub_dir):
        grade, captured = self._replay(lab, 'final', 'final')
        assert not _short(grade) and _totals(grade) == (140, 6) == tuple(captured['total'])

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        grade, _ = self._replay(lab, 'final', None)
        assert set(_short(grade)) == {t for t in _grades(grade) if t.startswith('q_') and t != 'q_port_set'}
        assert _totals(grade) == (140 - 22, 6 - 1)

    def test_each_solve_state_gives_its_own_part(self, lab, tmp_pub_dir):
        maxima = {n: sum(e.max_grade for e in self._replay(lab, 'final', 'final')[0].get_grade_list()
                         if str(e.grade_part) == f'part{n}') for n in range(1, 15)}
        for number in range(1, 15):
            state = f'solve_part{number}'
            grade, captured = self._replay(lab, state, state)
            points = {n: _part(grade, n) for n in range(1, 15)}
            assert points == {n: (maxima[n] if n == number else 0) for n in range(1, 15)}, (state, _short(grade))
            assert sum(_totals(grade)) == sum(captured['total']), state


def _instructor_literals():
    """The French texts of the tr() calls inside instructor() calls."""
    import ast
    literals = []
    for node in ast.walk(ast.parse(_LAB_PATH.read_text())):
        if isinstance(node, ast.Call) and getattr(node.func, 'id', '') == 'instructor':
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and getattr(sub.func, 'id', '') == 'tr' and sub.args \
                        and isinstance(sub.args[0], ast.Constant):
                    literals.append(sub.args[0].value)
    return literals


def test_stripped_lab_file(lab, tmp_path):
    source = _LAB_PATH.read_bytes()
    result = strip_instructor.strip_source(source)
    stripped = result.data if hasattr(result, 'data') else result[0]
    warnings = result.warnings if hasattr(result, 'warnings') else result[1]
    assert b'instructor(' not in stripped and not warnings, warnings
    compile(stripped, 'nftables_filter1_stripped', 'exec')
    assert source.count(b'instructor(tr(') == 15
    # the English of the instructor texts goes with them, the rest of the dictionary stays
    path = tmp_path / 'nftables_filter1_stripped.py'
    path.write_bytes(stripped)
    spec = importlib.util.spec_from_file_location('nftables_filter1_stripped', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    kept = module._TRANSLATIONS['en']
    instructor_literals = set(_instructor_literals())
    assert len(instructor_literals) == 15 and not set(kept) & instructor_literals
    assert len(kept) == len(lab._TRANSLATIONS['en']) - len(instructor_literals)


def test_translations(lab):
    """The texts are French with every one translated in _TRANSLATIONS['en'] (the markup kept: checked for
    every lab of the directory by test_draft_misc_translations.py)."""
    import ast
    import check_sre_translations as cst
    assert set(lab._TRANSLATIONS) == {'en'} and lab.default_language == 'fr'
    english = lab._TRANSLATIONS['en']
    assert set(english) == cst.get_tr_strings(ast.parse(_LAB_PATH.read_text())) and all(english.values())
    assert sum(v.lstrip().startswith(('**Solution.**', '**For the instructor.**')) for v in english.values()) == 15
    assert lab.title.resolve('en') == "nftables: a host firewall"
    # the descriptions of the states, evaluated at import time, carry their English inline too
    for name in ('final', *(f'solve_part{n}' for n in range(1, 15))):
        description = getattr(lab.NetScheme, name)._sre_state_description
        assert description.resolve('en') == english[description.resolve('fr')], name


def test_english_identifiers(lab, data):
    """Machines, networks, states, data fields, grade elements and part keys are English (tr() texts are French,
    with their English in _TRANSLATIONS)."""
    french = re.compile(r'(routeur|pont|reseau|serveur|sonde|panne|exemple|reponse|commutateur|passerelle|'
                        r'machine_|_machine|exterieur|filtre|regle|journal|parefeu|invite|ensemble|liste)', re.I)
    names = list(lab.NetScheme._machine_specs) + list(lab._TOPOLOGY) + list(lab.NetScheme._network_specs)
    names += [name for name in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, name), '_is_sre_state', False)]
    names += list(vars(data.ips)) + list(vars(data.nets))
    names += [lab.BLOCK_SET, lab.PORT_SET, lab.ALLOW_SET, lab.BAN_SET, lab.OUT_CHAIN, lab.LOG_CHAIN]
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade.reset_before_grade()
    grade.grade()
    names += [str(e.title) for e in grade.get_grade_list()] + [str(p.title) for p in grade.get_grade_parts()]
    names += [f['name'] for q in grade.get_questions_ordered() for f in getattr(q, 'fields', [])]
    bad = [n for n in names if french.search(n)]
    assert not bad, bad
    own_states = [n for n, v in vars(lab.NetScheme).items() if getattr(v, '_is_sre_state', False)]
    assert set(own_states) == {'final', 'initial', 'restore', 'save', *(f'solve_part{n}' for n in range(1, 15))}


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
    """A save keeps files only.  The work of the students is the ruleset in the kernel of m1 and m4
    (the grade reads it, never /etc/nftables.conf), and a save leaves /etc/hosts and
    /etc/resolv.conf out: without a record a restored project starts from empty rulesets."""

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

    def test_restore_is_the_start_then_the_records(self, lab, data):
        # two instances: the remount of /proc/sys is registered once per machine and instance
        initial = _state_ops(lab.NetScheme(data=data, running_lab_name=_running_name()), 'initial')
        restore = _state_ops(lab.NetScheme(data=data, running_lab_name=_running_name()), 'restore')
        assert _shape({k: v for k, v in restore.items() if k[0] == 1}) == _shape(initial)
        assert {k for k in restore if k[0] != 1} == {(2, m) for m in lab.VISIBLE_MACHINES}
        for m in lab.VISIBLE_MACHINES:
            assert _cmds(restore, 2, m) == _RESTORE_CMDS, m
            assert not _files(restore, 2, m), m
        # no file of the students is ever written by the start configuration
        assert not [k for k in restore if '/etc/nftables.conf' in _files(restore, *k)]
