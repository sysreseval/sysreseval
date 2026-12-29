"""The DNS 2 lab (lab/sre/_DRAFT_misc/dns2.py) without Docker: its data, the files and commands of its states,
and its multi-pass grade() fed by a simulated world in which any set of parts is done: an untouched
project scores 0, `final` the maximum with the bonus, each part alone its own points, everything but one
part the total minus its points.

The simulated outputs are those of the real tools (dig 9.20, nsupdate, journalctl, ss), in the formats of
tests/mock_data/dns/ and parsed by lib/dns.py.
"""
import datetime
import importlib.util
import os
import re
import shlex
import subprocess
import sys
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import pytest

from SRE import params
from SRE.instructor_text import keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import dns  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'dns2.py'

POINTS = {'part1': 20, 'part2': 18, 'part3': 16, 'part4': 12, 'part5': 14}
BONUS = {'bonus': 6}
PARTS = tuple(POINTS) + tuple(BONUS)


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('dns2_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _new_data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


@pytest.fixture(scope='module')
def data(lab):
    return _new_data(lab)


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


def _cmds(ops, machine=None):
    return [str(op) for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and isinstance(op, str)]


def _files(ops, machine=None):
    return {op.filename: op.content.decode() for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and hasattr(op, 'filename')}


# ---------------------------------------------------------------------------
# a simulated world: the answers of the servers when the parts in `done` are done
# ---------------------------------------------------------------------------


def _rr(name, rtype, value, ttl=300):
    return f"{dns.fqdn(name)}\t{ttl}\tIN\t{rtype}\t{value}"


def _dig_text(status, flags, qname, qtype, answer=(), authority=(), additional=()):
    lines = [f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 4242",
             f";; flags: {flags}; QUERY: 1, ANSWER: {len(answer)}, AUTHORITY: {len(authority)}, "
             f"ADDITIONAL: {len(additional) + 1}", "", ";; QUESTION SECTION:", f";{dns.fqdn(qname)}\t\tIN\t{qtype}"]
    for title, rrs in (('ANSWER', answer), ('AUTHORITY', authority), ('ADDITIONAL', additional)):
        if rrs:
            lines += ["", f";; {title} SECTION:"] + list(rrs)
    return '\n'.join(lines) + '\n'


TIMEOUT = ";; communications error to 10.0.0.1#53: timed out\n;; no servers could be reached\n"


class World:
    """The outputs of the evaluation commands of dns2.py when the parts of *done* are done; *way*: one thing
    done another way (the outputs are those read on a real project configured so):

    ``forwarder``    resolver forwards "." to tld, without the private root
    ``rpz_name``     the RPZ blocks the name only, not its subdomains
    ``xfr_net1``     ns3 gives the zone to any machine of net1
    ``update_net1``  ns3 takes unsigned updates from net1
    ``slow_notify``  ns4 has the last serial at step 2 only
    ``old_transfer`` the transfer is older than the last lines of the journal of ns4
    ``own_address``  legacy listens on its own address only
    ``second_ns``    the second NS of oldsite.tp got an address instead of being removed
    """

    def __init__(self, lab, data, done=(), cache=True, way=''):
        self.lab, self.d, self.done = lab, data, set(done)
        self.ns = lab.NetScheme.__new__(lab.NetScheme)
        self.ns.data = data
        self.ns.reverse_zone = dns.reverse_zone_name(data.nets.net1)
        self.ns.partner_reverse = dns.reverse_zone_name(data.nets.partner)
        machines = (*lab.NET1_MACHINES, *lab.NET2_MACHINES)
        self.ip = {m: str(getattr(data.ips, m).ip) for m in machines}
        self.by_ip = {v: k for k, v in self.ip.items()}
        self.cache = cache
        self.way = way
        self.shop_serial = data.serial + (1 if 'part3' in self.done else 0)

    def __call__(self, machine, command, step):
        if command.startswith('if pgrep -x unbound'):
            return 'reference-up\n', 0
        if command == 'ss -tlnp':
            return self.ss(machine), 0
        if command.startswith('dig ') and '; sleep 1;' in command:
            return self.cache_twice(), 0
        if command.startswith('for i in'):
            return 'waited 1\n', 0
        if command.startswith('dig '):
            return self.dig(machine, command, step)
        if command.startswith("printf '%s\\n'") and '| nsupdate' in command:
            return self.nsupdate(machine, command)
        if command.startswith('journalctl -u unbound'):
            return self.unbound_log(), 0
        if command.startswith('journalctl -u named'):
            return self.named_log(machine, whole='| grep ' in command), 0
        return '', 0

    # -- the processes ------------------------------------------------------------------

    def ss(self, machine):
        running = {'resolver': ('unbound', 'part1'), 'ns1': ('named', 'part2'), 'ns4': ('named', 'part3'),
                   'split': ('named', 'part4')}
        if machine in running and running[machine][1] in self.done:
            name = running[machine][0]
            return ("State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
                    f'LISTEN 0      256          0.0.0.0:53        0.0.0.0:*    users:(("{name}",pid=236,fd=4))\n')
        return "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"

    def cache_twice(self):
        if 'part1' not in self.done:
            return TIMEOUT * 2
        line = _rr(f"mail.{self.lab.PARTNER}", 'A', self.d.partner_mail, 3600)
        later = _rr(f"mail.{self.lab.PARTNER}", 'A', self.d.partner_mail, 3599 if self.cache else 3600)
        return f"{line}\n{later}\n"

    def unbound_log(self):
        lab, d = self.lab, self.d
        if 'part1' not in self.done:
            return ''
        blocked = f"{d.blocked_label}.{lab.PARTNER}."
        return (f"Dec 19 15:00:01 resolver unbound[236]: [236:0] info: rpz: applied [{lab.RPZ_LOG_NAME}] {blocked} "
                f"rpz-nxdomain {self.ip['h1']}@40000 {blocked} A IN\n")

    def named_log(self, machine, whole):
        lab = self.lab
        if machine == 'ns4' and 'part3' in self.done and (whole or self.way != 'old_transfer'):
            return (f"Dec 19 15:00:01 ns4 named[214]: 0x7f: transfer of '{lab.SHOP}/IN' from {self.ip['ns3']}#53: "
                    f"Transfer status: success\n")
        return ''

    # -- dynamic updates -----------------------------------------------------------------

    def nsupdate(self, machine, command):
        signed = ' -y ' in command
        server = re.search(r"'server ([\d.]+)'", command).group(1)
        if self.by_ip.get(server) == 'ns3' and 'part3' in self.done:
            accepted = signed or (self.way == 'update_net1' and machine == 'h1')
            return ('', 0) if accepted else ('update failed: REFUSED\n', 2)
        return 'update failed: NOTAUTH\n', 2

    # -- dig -----------------------------------------------------------------------------

    def dig(self, machine, command, step):
        words = shlex.split(command.replace(' 2>&1', ''))
        server = next(w[1:] for w in words if w.startswith('@'))
        rest = words[words.index('@' + server) + 1:]
        keyed = '-y' in words
        if rest[0] == '-x':
            qname, qtype = dns.reverse_name(rest[1]), 'PTR'
        else:
            qname, qtype = rest[0], (rest[1] if len(rest) > 1 else 'A')
        result = self.answer(machine, server, dns.owner_key(qname), qtype.upper(), keyed, step)
        if result == 'timeout':
            return TIMEOUT, 9
        if result == 'xfr-refused':
            return '; Transfer failed.\n', 0
        if isinstance(result, list):            # an AXFR listing
            return '\n'.join(result) + '\n', 0
        status, flags, answer, authority, additional = result
        return _dig_text(status, flags, qname, qtype.upper(), answer, authority, additional), 0

    def answer(self, src, server, qname, qtype, keyed, step):
        lab, d, done = self.lab, self.d, self.done
        target = 'reference' if server == '127.0.0.1' and src in ('h1', 'h2') else (
            'local-legacy' if server == '127.0.0.1' and src == 'legacy' else self.by_ip.get(server))
        aa, ra = 'qr aa rd', 'qr rd ra'
        nx = lambda zone: ('NXDOMAIN', aa, [], [_rr(zone, 'SOA', f"ns.{zone}. hostmaster.{zone}. 1 3600 900 604800 300")], [])  # noqa: E731
        servfail = ('SERVFAIL', ra, [], [], [])
        if target == 'resolver':
            if 'part1' not in done:
                return 'timeout'
            if src == 'h2':
                return ('REFUSED', 'qr rd', [], [], [])
            partner = lab.PARTNER
            if qtype == 'NS' and not qname:
                if self.way == 'forwarder':
                    return servfail
                return ('NOERROR', ra, [_rr('.', 'NS', 'ns.root.', 3411)], [], [])
            if qname == f"www.{partner}":
                return ('NOERROR', ra, [_rr(qname, 'A', d.partner_www, 3600)], [], [])
            if qname.startswith('nx-'):
                return ('NXDOMAIN', ra, [], [_rr(partner, 'SOA', f"ns.{partner}. hostmaster.{partner}. 1 3600 900 "
                                                                  f"604800 {d.negative_ttl}", d.negative_ttl)], [])
            if qtype == 'PTR':
                return ('NOERROR', ra, [_rr(qname, 'PTR', f"{d.file_label}.{partner}.")], [], [])
            if qname == f"{d.internal_label}.{d.internal_zone}":
                return ('NOERROR', ra, [_rr(qname, 'A', str(d.ips.internal_host.ip))], [], [])
            if qname == f"{d.blocked_label}.{partner}":
                return ('NXDOMAIN', 'qr aa rd ra', [], [], [])
            if qname == f"sub.{d.blocked_label}.{partner}":
                if self.way != 'rpz_name':
                    return ('NXDOMAIN', 'qr aa rd ra', [], [], [])
                return ('NXDOMAIN', ra, [], [_rr(partner, 'SOA', f"ns.{partner}. hostmaster.{partner}. 1 3600 900 "
                                                                  f"604800 {d.negative_ttl}", d.negative_ttl)], [])
            return servfail
        if target == 'tld':
            if qname == lab.DOMAIN and qtype == 'NS':
                if 'part2' not in done:
                    return nx(lab.TLD)
                return ('NOERROR', 'qr rd', [], [_rr(lab.DOMAIN, 'NS', f"ns1.{lab.DOMAIN}.")],
                        [_rr(f"ns1.{lab.DOMAIN}", 'A', self.ip['ns1'])])
            if qname == lab.OLDSITE and qtype == 'NS':
                glue = self.ip['m2'] if ('wrong_glue' in d.faults and 'part5' not in done) else self.ip['legacy']
                return ('NOERROR', 'qr rd', [], [_rr(lab.OLDSITE, 'NS', f"ns.{lab.OLDSITE}.")],
                        [_rr(f"ns.{lab.OLDSITE}", 'A', glue)])
            if qname == f"{d.blocked_label}.{lab.PARTNER}":
                return ('NOERROR', aa, [_rr(qname, 'A', d.blocked_ip)], [], [])
            return nx(lab.TLD)
        if target == 'ns1':
            if 'part2' not in done:
                return 'timeout'
            dom = lab.DOMAIN
            table = {
                (dom, 'SOA'): [_rr(dom, 'SOA', f"ns1.{dom}. hostmaster.{dom}. {d.serial} 3600 900 604800 300")],
                (dom, 'NS'): [_rr(dom, 'NS', f"ns1.{dom}.")],
                (f"www.{dom}", 'A'): [_rr(f"www.{dom}", 'A', d.www_ip)],
                (f"mail.{dom}", 'A'): [_rr(f"mail.{dom}", 'A', d.mail_ip)],
                (dom, 'MX'): [_rr(dom, 'MX', f"10 mail.{dom}.")],
                (dom, 'TXT'): [_rr(dom, 'TXT', f'"{d.txt_code}"')],
                (f"{d.alias_label}.{dom}", 'CNAME'): [_rr(f"{d.alias_label}.{dom}", 'CNAME', f"www.{dom}.")],
                (f"{d.srv_service}.{dom}", 'SRV'): [_rr(f"{d.srv_service}.{dom}", 'SRV',
                                                        f"10 0 {d.srv_port} mail.{dom}.")],
                (self.ns.reverse_zone, 'SOA'): [_rr(self.ns.reverse_zone, 'SOA',
                                                    f"ns1.{dom}. hostmaster.{dom}. {d.serial} 3600 900 604800 300")],
            }
            if (qname, qtype) in table:
                return ('NOERROR', aa, table[(qname, qtype)], [], [])
            return nx(dom)
        if target == 'reference':
            return self.reference(src, qname, qtype)
        if target in ('ns3', 'ns4'):
            if target == 'ns4' and 'part3' not in done:
                return 'timeout'
            shop = lab.SHOP
            if qtype == 'AXFR':
                allowed = keyed or (self.way == 'xfr_net1' and src == 'h1')
                if not allowed or 'part3' not in done:
                    return 'xfr-refused'
                soa = _rr(shop, 'SOA', f"ns1.{shop}. hostmaster.{shop}. {self.shop_serial} 3600 900 604800 300")
                return [soa, _rr(shop, 'NS', f"ns1.{shop}."), _rr(shop, 'NS', f"ns2.{shop}."),
                        _rr(f"ns1.{shop}", 'A', self.ip['ns3']), _rr(f"ns2.{shop}", 'A', self.ip['ns4']),
                        _rr(f"www.{shop}", 'A', d.shop_www), soa,
                        "transfer-shop-tp.\t0\tANY\tTSIG\thmac-sha256. 1797692592 300 32 AAAA= 4242 NOERROR 0"]
            if qtype == 'SOA' and qname == shop:
                return ('NOERROR', aa, [_rr(shop, 'SOA', f"ns1.{shop}. hostmaster.{shop}. {self.shop_serial} 3600 "
                                                         f"900 604800 300")], [], [])
            if 'part3' in done and not (self.way == 'slow_notify' and target == 'ns4' and step == 1):
                if qname == f"{d.hand_label}.{shop}":
                    return ('NOERROR', aa, [_rr(qname, 'A', d.hand_ip)], [], [])
                if qname == f"{d.host_label}.{shop}":
                    return ('NOERROR', aa, [_rr(qname, 'A', d.host_ip)], [], [])
                if qname == lab.PROBE_RECORD:
                    return ('NOERROR', aa, [_rr(qname, 'TXT', f'"{d.probe_token}"')], [], [])
            return nx(shop)
        if target == 'split':
            if 'part4' not in done:
                return 'timeout'
            portal = lab.PORTAL
            inside = src == 'h1'
            if qname == f"www.{portal}":
                value = str(d.ips.portal_www_int.ip) if inside else d.portal_www_ext
                return ('NOERROR', aa, [_rr(qname, 'A', value)], [], [])
            if qname == f"{d.intra_only_label}.{portal}" and inside:
                return ('NOERROR', aa, [_rr(qname, 'A', str(d.ips.portal_only.ip))], [], [])
            return nx(portal)
        if target in ('local-legacy', 'legacy'):
            if 'part5' not in done:
                return servfail if target == 'local-legacy' else 'timeout'
            if target == 'local-legacy' and self.way == 'own_address':
                return 'timeout'
            if qtype == 'NS':
                names = ['ns', 'ns2'] if self.way == 'second_ns' else ['ns']
                return ('NOERROR', aa, [_rr(lab.OLDSITE, 'NS', f"{n}.{lab.OLDSITE}.") for n in names], [], [])
            return ('NOERROR', aa, [_rr(lab.OLDSITE, 'SOA', f"ns.{lab.OLDSITE}. hostmaster.{lab.OLDSITE}. 1 3600 900 "
                                                            f"604800 300")], [], [])
        if target == 'ns6':
            child = d.child_zone
            if 'bonus' not in done:
                return nx(lab.BRANCH)
            return ('NOERROR', 'qr rd', [], [_rr(child, 'NS', f"ns.{child}.")], [_rr(f"ns.{child}", 'A', self.ip['ns7'])])
        if target == 'ns7':
            if 'bonus' not in done:
                return 'timeout'
            return ('NOERROR', aa, [_rr(d.child_zone, 'SOA', f"ns.{d.child_zone}. hostmaster.{d.child_zone}. 1 3600 "
                                                              f"900 604800 300")], [], [])
        return 'timeout'

    def reference(self, src, qname, qtype):
        """The probes' own resolvers: the end-to-end resolutions."""
        lab, d, done = self.lab, self.d, self.done
        ra = 'qr rd ra'
        ok = lambda rrs: ('NOERROR', ra, rrs, [], [])  # noqa: E731
        servfail = ('SERVFAIL', ra, [], [], [])
        if qname == f"www.{lab.DOMAIN}":
            return ok([_rr(qname, 'A', d.www_ip)]) if 'part2' in done else ('NXDOMAIN', ra, [], [], [])
        if qtype == 'PTR':
            names = {dns.reverse_name(self.ip[m]): name for m, name in self.ns.ptr_names()}
            if 'part2' in done and qname in names:
                return ok([_rr(qname, 'PTR', names[qname] + '.')])
            return servfail
        if qname == f"www.{lab.PORTAL}":
            if 'part4' not in done:
                return servfail
            value = str(d.ips.portal_www_int.ip) if src == 'h1' else d.portal_www_ext
            return ok([_rr(qname, 'A', value)])
        if lab.OLDSITE in qname:
            if 'part5' not in done:
                return servfail
            if qtype == 'MX':
                return ok([_rr(qname, 'MX', f"10 mail.{lab.OLDSITE}.")])
            return ok([_rr(qname, 'A', d.oldsite_www if qname.startswith('www.') else d.oldsite_mail)])
        if qname == f"www.{d.child_zone}":
            return ok([_rr(qname, 'A', d.child_www)]) if 'bonus' in done else ('NXDOMAIN', ra, [], [], [])
        return servfail


def _simulate(lab, data, outputs, answers='final'):
    """Multi-pass grade() like run_tests(); *answers*: the state whose cheat answers fill the forms."""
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


def _part_totals(grade):
    totals = {}
    for e in grade.get_grade_list():
        totals[str(e.grade_part)] = totals.get(str(e.grade_part), 0) + e.grade
    return totals


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json()
        assert again.faults == data.faults and again.internal_zone == data.internal_zone

    def test_draws(self, lab):
        """Over many instances: one fault per family, distinct addresses, the partner network private and
        apart from net1 / net2, nothing in the network of the course's examples (192.0.2.0/24)."""
        doc = IPv4Network("192.0.2.0/24")
        seen_faults, seen_blocks = set(), set()
        for _ in range(150):
            d = _new_data(lab)
            assert d.faults[0] in lab.FAULTS_LOAD and d.faults[1] in lab.FAULTS_SERVE and d.faults[2] in lab.FAULTS_DATA
            seen_faults.update(d.faults)
            assert d.negative_ttl in lab.NEGATIVE_TTLS and d.negative_ttl not in (300, 3600)
            assert d.nets.partner.is_private and not d.nets.partner.overlaps(d.nets.net1)
            assert not d.nets.partner.overlaps(d.nets.net2)
            assert d.ips.partner_host.ip in d.nets.partner
            seen_blocks.add(dns.unbound_default_local_zone(d.nets.partner))
            values = [d.www_ip, d.mail_ip, d.shop_www, d.hand_ip, d.host_ip, d.portal_www_ext, d.oldsite_www,
                      d.oldsite_mail, d.child_www, d.branch_www]
            assert len(set(values)) == len(values)
            assert all(IPv4Address(v) not in doc for v in values + [d.partner_www, d.partner_mail, d.blocked_ip])
            net1 = [str(getattr(d.ips, m).ip) for m in lab.NET1_MACHINES] + [str(d.ips.r1_net1.ip)]
            extra = [str(d.ips.internal_host.ip), str(d.ips.portal_www_int.ip), str(d.ips.portal_only.ip)]
            assert len(set(net1 + extra)) == len(net1) + len(extra)
            assert re.fullmatch(r'[0-9a-f]{12}', d.txt_code)
        assert seen_faults == set(lab.FAULTS)
        assert len(seen_blocks) >= 2

    def test_two_instances_differ(self, lab):
        a, b = _new_data(lab), _new_data(lab)
        assert (a.registry_secret, a.transfer_secret, a.ddns_secret) != (b.registry_secret, b.transfer_secret,
                                                                          b.ddns_secret)
        assert a.txt_code != b.txt_code and a.probe_token != b.probe_token


# ---------------------------------------------------------------------------
# topology and states
# ---------------------------------------------------------------------------


class TestTopology:
    def test_machines(self, lab, ns):
        names = set(ns.get_machine_names())
        assert names == set(lab.NET1_MACHINES) | set(lab.NET2_MACHINES) | {'r1'}
        assert len(names) == 16
        for m in lab.SYSTEMD_MACHINES:
            assert ns._machine_specs[m]['entrypoint'] == "/sbin/init"
        for m in ('h1', 'h2'):
            assert ns._machine_specs[m]['hidden'] and not ns._machine_specs[m]['allow_connection']
        for m in ('root', 'tld', 'intra'):
            assert ns._machine_specs[m]['allow_connection'] is False


class TestStates:
    def test_initial(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        root = _files(ops, 'root')
        assert root[lab.NAMED_ROOT_HINTS] == lab.NO_HINT_ZONE
        inaddr = root[f"{lab.ZONE_DIR}/db.in-addr.arpa"]
        assert f"{ns.reverse_zone}." in inaddr and f"ns1.{lab.DOMAIN}." in inaddr
        assert f"{ns.partner_reverse}." in inaddr
        tld = _files(ops, 'tld')
        tp = tld[f"{lab.ZONE_DIR}/db.tp"]
        assert lab.DOMAIN not in tp                           # registered by part 2
        assert f"grant {lab.KEY_REGISTRY} subdomain {lab.DOMAIN}. NS A" in tld[lab.NAMED_LOCAL]
        partner = tld[f"{lab.ZONE_DIR}/db.{lab.PARTNER}"]
        assert f"604800 {data.negative_ttl} )" in partner and data.blocked_label in partner
        # the students' servers start empty, the resolver without Debian's IANA anchor
        for m in ('ns1', 'ns4', 'split', 'ns7'):
            assert 'zone "' not in _files(ops, m)[lab.NAMED_LOCAL]
            assert lab.NAMED_ROOT_HINTS not in _files(ops, m)
        assert any(lab.UNBOUND_IANA_ANCHOR in c for c in _cmds(ops, 'resolver'))
        assert lab.UNBOUND_CONF not in _files(ops, 'resolver')
        # the probes: their reference resolver, with the default local zones of the lab's networks lifted
        for probe in ('h1', 'h2'):
            conf = _files(ops, probe)[lab.REFERENCE_UNBOUND_CONF]
            assert f'local-zone: "{dns.unbound_default_local_zone(data.nets.partner)}." nodefault' in conf
            assert any(c.startswith('if pgrep -x unbound') for c in _cmds(ops, probe))
        assert ns.ip('h2') in _files(ops, 'h2')[lab.REFERENCE_UNBOUND_CONF]
        assert _files(ops, 'm2')['/etc/resolv.conf'] == f"nameserver {ns.ip('h2')}\n"
        assert _files(ops, 'm1')['/etc/resolv.conf'] == f"nameserver {ns.ip('resolver')}\n"

    def test_legacy_faults(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'legacy')
        zone, conf, options = files[lab.OLDSITE_FILE], files[lab.NAMED_LOCAL], files[lab.NAMED_OPTIONS]
        f = set(data.faults)
        assert ('CNAME' in zone) == ('cname_conflict' in f)
        assert (f"ns2.{lab.OLDSITE}." in zone) == ('ns_no_address' in f)
        assert ('listen-on { 127.0.0.1; }' in options) == ('listen_local' in f)
        assert ('allow-query { localhost; }' in conf) == ('allow_query_local' in f)
        assert (f"MX\t10 mail.{lab.OLDSITE}\n" in zone) == ('missing_dot' in f)
        assert any('chmod 600' in c for c in _cmds(ops, 'legacy')) == ('file_perm' in f)
        tp = _files(ops, 'tld')[f"{lab.ZONE_DIR}/db.tp"]
        glue = ns.ip('m2') if 'wrong_glue' in f else ns.ip('legacy')
        assert f"ns.{lab.OLDSITE}.\tIN\tA\t{glue}" in tp
        # the repair has none
        fixed = ns.legacy_files()
        assert 'CNAME' not in fixed[lab.OLDSITE_FILE] and 'listen-on { any; }' in fixed[lab.NAMED_OPTIONS]
        assert 'allow-query' not in fixed[lab.NAMED_LOCAL] and f"10 mail.{lab.OLDSITE}." in fixed[lab.OLDSITE_FILE]

    def test_each_solve_state_touches_its_machines(self, lab, ns):
        expected = {'solve_part1': {'resolver'}, 'solve_part2': {'ns1', 'tld'}, 'solve_part3': {'ns3', 'ns4', 'm1'},
                    'solve_part4': {'split'}, 'solve_part5': {'legacy', 'tld'}, 'solve_bonus': {'ns6', 'ns7'}}
        everything = set()
        for state, machines in expected.items():
            ops = _state_ops(ns, state)
            assert {m for (_s, m) in ops} == machines, state
            everything |= machines
        assert {m for (_s, m) in _state_ops(ns, 'final')} == everything

    def test_every_serial_fits_in_32_bits(self, lab, ns):
        """A serial of a zone file is a 32-bit number: named refuses a zone whose serial has 11 digits."""
        seen = 0
        for state in ('initial', 'final'):
            for path, text in _files(_state_ops(ns, state)).items():
                for m in re.finditer(r'\bSOA\s+\S+\s+\S+\s+\(\s*(\d+)', text):
                    assert 0 < int(m.group(1)) < 2 ** 32, (state, path, m.group(1))
                    seen += 1
        assert seen >= 12

    def test_solution_files(self, lab, ns, data):
        ops = _state_ops(ns, 'final')
        conf = _files(ops, 'resolver')[lab.UNBOUND_CONF]
        assert f"access-control: {data.nets.net1} allow" in conf and 'respip' in conf
        assert f'name: "{data.internal_zone}"' in conf and f"stub-addr: {ns.ip('intra')}" in conf
        assert f'local-zone: "{dns.unbound_default_local_zone(data.nets.partner)}." nodefault' in conf
        example = _files(ops, 'ns1')[lab.EXAMPLE_FILE]
        for value in (data.www_ip, data.mail_ip, data.txt_code, data.alias_label, str(data.srv_port)):
            assert value in example
        assert 'key "transfer-shop-tp"' in _files(ops, 'ns4')[lab.NAMED_LOCAL]
        ns3 = _files(ops, 'ns3')
        assert 'update-policy { grant ddns-shop-tp zonesub ANY; }' in ns3[lab.NAMED_LOCAL]
        assert data.hand_label in ns3[lab.SHOP_FILE]
        split = _files(ops, 'split')
        assert split[lab.NAMED_ROOT_HINTS] == lab.NO_HINT_ZONE
        assert 'view "internal"' in split[lab.NAMED_LOCAL] and str(data.nets.net1) in split[lab.NAMED_LOCAL]
        assert data.intra_only_label in split[lab.PORTAL_INT_FILE]
        assert data.intra_only_label not in split[lab.PORTAL_EXT_FILE]
        branch = _files(ops, 'ns6')[lab.BRANCH_FILE]
        assert f"{data.child_label}\tIN\tNS\tns.{data.child_zone}." in branch
        assert f"ns.{data.child_label}\tIN\tA\t{ns.ip('ns7')}" in branch


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


class TestGrading:
    def test_maximum(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, PARTS))
        assert _totals(grade) == (sum(POINTS.values()), sum(BONUS.values())), _lost(grade)
        assert _part_totals(grade) == {**POINTS, **BONUS}

    def test_untouched(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data), answers=None)
        assert _totals(grade) == (0, 0), {t: g for t, g in _grades(grade).items() if g[0]}

    def test_untouched_with_the_answers_does_not_score_without_the_form(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data), answers='final')
        assert _totals(grade) == (2, 0)              # the typed negative TTL alone
        assert {t for t, (g, _m) in _grades(grade).items() if g} == {'q_negative_ttl'}

    @pytest.mark.parametrize('part', PARTS)
    def test_each_part_alone(self, lab, data, tmp_pub_dir, part):
        answers = 'solve_part1' if part == 'part1' else None
        grade = _simulate(lab, data, World(lab, data, {part}), answers=answers)
        expected = {**POINTS, **BONUS}[part]
        assert _part_totals(grade)[part] == expected, _lost(grade)
        assert sum(_totals(grade)) == expected, {t: g for t, g in _grades(grade).items() if g[0]}

    @pytest.mark.parametrize('part', PARTS)
    def test_everything_but_one_part(self, lab, data, tmp_pub_dir, part):
        answers = None if part == 'part1' else 'final'
        grade = _simulate(lab, data, World(lab, data, set(PARTS) - {part}), answers=answers)
        total = sum(POINTS.values()) + sum(BONUS.values())
        assert sum(_totals(grade)) == total - {**POINTS, **BONUS}[part]
        assert _part_totals(grade)[part] == 0

    def test_a_cache_that_does_not_decrease(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, PARTS, cache=False))
        assert _lost(grade) == {'resolver_cache'}

    @pytest.mark.parametrize('way,lost', [
        ('forwarder', {'resolver_root'}), ('rpz_name', {'rpz_blocked'}), ('xfr_net1', {'transfer_refused'}),
        ('update_net1', {'update_refused'}), ('second_ns', {'oldsite_resolution'}),
        # right work, which must keep every point
        ('slow_notify', set()), ('old_transfer', set()), ('own_address', set())])
    def test_done_another_way(self, lab, data, tmp_pub_dir, way, lost):
        grade = _simulate(lab, data, World(lab, data, PARTS, way=way))
        assert _lost(grade) == lost

    def test_the_evaluation_removes_what_it_adds(self, lab, data, tmp_pub_dir):
        """Each record the probes add to shop.tp is deleted at a later step, by the same machine and with the
        same key: a zone open to unsigned updates keeps no trace of the evaluation either."""
        grade = _simulate(lab, data, World(lab, data, PARTS))
        added, deleted = {}, {}
        for (machine, step), cmds in grade.get_tests().items():
            for command, _timeout in cmds:
                if '| nsupdate' not in command:
                    continue
                key = re.search(r' -y (\S+)', command)
                for verb, name in re.findall(r"'update (add|delete) (\S+)", command):
                    where = added if verb == 'add' else deleted
                    where[(machine, name, key and key.group(1))] = step
        assert len(added) == 3 and added.keys() == deleted.keys()
        assert all(deleted[who] > step for who, step in added.items())

    @pytest.mark.parametrize('ns4,rounds', [('1 1 2', 3), ('2', 1), ('down', 1), ('1', 7)])
    def test_the_wait_for_ns4(self, lab, data, tmp_pub_dir, tmp_path, ns4, rounds):
        """The command that waits for the NOTIFY, run by sh with a dig that gives serial 2 for ns3 and, for ns4,
        the serials of *ns4* one after the other (the last one for ever)."""
        grade = _simulate(lab, data, World(lab, data))
        [(command, timeout)] = [key for (m, step), cmds in grade.get_tests().items() for key in cmds
                                if key[0].startswith('for i in')]
        ip4 = str(data.ips.ns4.ip)
        (tmp_path / 'serials').write_text('\n'.join(ns4.split()) + '\n')
        (tmp_path / 'dig').write_text(f"""#!/bin/sh
case "$*" in *@{ip4}\\ *) ;; *) echo "ns1. host. 2 3600"; exit 0;; esac
cd {shlex.quote(str(tmp_path))}
n=$(head -n 1 serials)
[ "$(wc -l < serials)" -gt 1 ] && sed 1d serials > rest && mv rest serials
[ "$n" = down ] && {{ echo ";; communications error to {ip4}#53: timed out"; exit 9; }}
echo "ns1. host. $n 3600"
""")
        (tmp_path / 'sleep').write_text("#!/bin/sh\n")
        for name in ('dig', 'sleep'):
            (tmp_path / name).chmod(0o755)
        run = subprocess.run(['sh', '-c', command], capture_output=True, text=True, timeout=30,
                             env={**os.environ, 'PATH': f"{tmp_path}:{os.environ['PATH']}"})
        assert run.stdout == f"waited {rounds}\n", run.stderr
        assert timeout > 7 * (1 + 1 + 1)            # two servers that do not answer and the pause, seven times

    def test_a_wrong_negative_ttl(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        grade = lab.Grade(net_scheme=ns)
        grade._default_language = lab.default_language
        grade.grade()
        q = next(q for q in grade.get_questions_ordered() if 'negative_ttl' in str(q.description))
        assert q.question_hash


MOCK = _REPO / 'tests' / 'mock_data' / 'dns2'
#: the run of live_review.py → the parts it fills (tests/mock_data/dns2/<run>.json)
CAPTURED_RUNS = {'untouched': (), 'final': PARTS, 'solve_part1': ('part1',), 'solve_part2': ('part2',),
                 'solve_part3': ('part3',), 'solve_part4': ('part4',), 'solve_part5': ('part5',),
                 'solve_bonus': ('bonus',)}


class TestReplay:
    """The outputs the grader read on a real project (Podman engine, base13 / init13 1.55), replayed through
    the multi-pass grade(): {"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>":
    [stdout, exit code]}}, "answers" (question hashes only), "total"}."""

    @staticmethod
    def _replay(lab, run):
        import json
        captured = json.loads((MOCK / f'{run}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        data = lab.Data.from_json(json.dumps(stored))

        def output(machine, command, step):
            return tuple(captured['outputs'][f"{machine} {step}"][command])

        return data, output, captured

    @pytest.mark.parametrize('run', CAPTURED_RUNS)
    def test_run(self, lab, tmp_pub_dir, run):
        data, output, captured = self._replay(lab, run)
        answers = None if run == 'untouched' else run
        grade = _simulate(lab, data, output, answers=answers)
        filled = CAPTURED_RUNS[run]
        expected = {part: ({**POINTS, **BONUS}[part] if part in filled else 0) for part in PARTS}
        assert _part_totals(grade) == expected, _lost(grade)
        assert list(_totals(grade)) == captured['total']

    def test_final_without_the_form(self, lab, tmp_pub_dir):
        data, output, _ = self._replay(lab, 'final')
        grade = _simulate(lab, data, output, answers=None)
        assert _lost(grade) == {'q_negative_ttl'}
        assert _totals(grade) == (sum(POINTS.values()) - 2, sum(BONUS.values()))


class TestQuestions:
    def _grade(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        grade = lab.Grade(net_scheme=ns)
        grade._default_language = lab.default_language
        grade.grade()
        return grade

    def test_hashes(self, lab, data, tmp_pub_dir):
        grade = self._grade(lab, data)
        hashes = [q.question_hash for q in grade.get_questions_ordered()]
        assert len(hashes) == 11 and len(set(hashes)) == len(hashes)
        assert all(re.fullmatch(r'[0-9a-f]{16}', h) for h in hashes)

    def test_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = self._grade(lab, data)
        for state in ('final', 'solve_part1'):
            answers = grade.get_cheat_answers(state)
            assert answers and all(str(data.negative_ttl) in v for v in answers.values())

    def _texts(self, lab, data, lang):
        """The questions as an instructor reads them, the solutions included, without the hints."""
        marker = Path(params.instructor_mode_marker_filename(_running_name()))
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
        return [keep_fragments(str(q.description.resolve(lang)), instructor=True, hints=0)
                for q in self._grade(lab, data).get_questions_ordered()]

    @pytest.mark.parametrize('lang', ['fr', 'en'])
    def test_the_solutions_give_every_step(self, lab, data, tmp_pub_dir, lang):
        """A solution typed as written is complete: every daemon is restarted, and the first question of part 3
        is solved before the zone becomes dynamic."""
        solutions = [text.split('**Solution.**')[1] for text in self._texts(lab, data, lang) if '**Solution.**' in text]
        with_restart = [t for t in solutions if 'systemctl restart' in t]
        assert len(with_restart) == 7           # root, unbound.conf, example.tp, ns4, split, legacy, ns7
        [shop] = [t for t in solutions if f"{data.hand_label}  IN  A  {data.hand_ip}" in t]
        assert 'update-policy' not in shop and f"allow-transfer {{ key {lab.KEY_TRANSFER}; }}" in shop
        steps = [shop.index(s) for s in ('rndc reconfig', 'systemctl restart named', f"rndc reload {lab.SHOP}")]
        assert steps == sorted(steps)
        assert f"`{data.serial}`" in shop and f"`{data.serial + 1}`" in shop
        assert f"rndc freeze {lab.SHOP}" in shop and f"rndc thaw {lab.SHOP}" in shop

    @pytest.mark.parametrize('lang', ['fr', 'en'])
    def test_the_capture_at_the_root_shows_a_query(self, lab, data, tmp_pub_dir, lang):
        """The resolver keeps the NS of tp. for an hour: only a flush of tp makes it ask the root again."""
        [text] = [t for t in self._texts(lab, data, lang) if 'flush_zone' in t]
        assert f"flush_zone {lab.TLD}`" in text and f"flush_zone {lab.PARTNER}" not in text

    def test_the_course_is_the_same_for_every_instance(self, lab, tmp_pub_dir):
        a, b = _new_data(lab), _new_data(lab)
        na = lab.NetScheme(data=a, running_lab_name=_running_name())
        nb = lab.NetScheme(data=b, running_lab_name=_running_name())
        for lang in ('fr', 'en'):
            ta, tb = str(na.informations.resolve(lang)), str(nb.informations.resolve(lang))
            assert ta == tb
            for value in (a.www_ip, a.txt_code, a.registry_secret, a.internal_zone, a.child_zone, str(a.nets.net1)):
                if value not in tb:
                    assert value not in ta
