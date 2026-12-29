"""The DNS 4 lab (lab/sre/_DRAFT_misc/dns4.py, encrypted DNS) without Docker: its data and certificates, the
files and commands of its states, and its multi-pass grade() fed by a simulated world in which any set of parts
is done: an untouched project scores 0, `final` the maximum with the bonus, each part alone its own points,
everything but one part the total minus its points, every fault combination of part 5 0 at start and 10 once
both faults are repaired.

The simulated outputs are those of the real tools (kdig 3.4, dig 9.20, resolvectl of systemd 257, ss, journalctl
of BIND 9.20), in the formats of tests/mock_data/dns/ and parsed by lib/dns.py.
"""
import datetime
import importlib.util
import itertools
import json
import re
import shlex
import sys
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import pytest

from SRE import params

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import dns  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'dns4.py'

POINTS = {'part1': 13, 'part2': 11, 'part3': 5, 'part4': 13, 'part5': 10}
BONUS = {'bonus': 4}
PARTS = tuple(POINTS) + tuple(BONUS)


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('dns4_lab_under_test', _LAB_PATH)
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


@pytest.fixture()
def no_certificates(lab, monkeypatch):
    """Data.generate() without the RSA keys (≈ 0.4 s an instance): stand-ins of the lib/tls.py generators."""
    counter = itertools.count()

    def fake(*_args, **_kwargs):
        n = next(counter)
        return f"CERT {n}", f"KEY {n}"
    for name in ('generate_ca_pem', 'generate_server_cert_pem', 'generate_intermediate_ca_pem'):
        monkeypatch.setattr(lab, name, fake)


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _with_faults(lab, data, cert, transport, material=False):
    """A copy of *data* with the faults (*cert*, *transport*) (and the oldres material of *cert*)."""
    d = lab.Data.from_json(data.to_json())
    d.faults = [cert, transport]
    if material:
        d.make_oldres_material(cert)
    return d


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
# a simulated world: the outputs of the evaluation commands when the parts in `done` are done
# ---------------------------------------------------------------------------


def _rr(name, rtype, value, ttl=300):
    return f"{dns.fqdn(name)}\t{ttl}\tIN\t{rtype}\t{value}"


def _dig_text(status, flags, qname, qtype, answer=()):
    lines = [f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 4242",
             f";; flags: {flags}; QUERY: 1, ANSWER: {len(answer)}, AUTHORITY: 0, ADDITIONAL: 1", "",
             ";; QUESTION SECTION:", f";{dns.fqdn(qname)}\t\tIN\t{qtype}"]
    if answer:
        lines += ["", ";; ANSWER SECTION:"] + list(answer)
    return '\n'.join(lines) + '\n'


def _kdig_answer(qname, value, server, https_host=None, path='/dns-query'):
    lines = [";; TLS session (TLS1.3)-(ECDHE-X25519)-(RSA-PSS-RSAE-SHA256)-(AES-256-GCM)"]
    if https_host:
        lines.append(f";; HTTP session (HTTP/2-POST)-({https_host}{path})-(status: 200)")
    lines += [";; ->>HEADER<<- opcode: QUERY; status: NOERROR; id: 0",
              ";; Flags: qr rd ra; QUERY: 1; ANSWER: 1; AUTHORITY: 0; ADDITIONAL: 1", "",
              ";; QUESTION SECTION:", f";; {dns.fqdn(qname)}\t\tIN\tA", "", ";; ANSWER SECTION:",
              f"{dns.fqdn(qname)}\t3600\tIN\tA\t{value}", "", ";; Received 59 B",
              f";; From {server}@{443 if https_host else 853}(TCP) in 1.2 ms"]
    return '\n'.join(lines) + '\n'


HANDSHAKE_FAILED = ";; WARNING: TLS, handshake failed (Error in the certificate.)\n;; ERROR: failed to query server\n"
REFUSED = ";; WARNING: connection refused for 10.0.0.1@853(TCP)\n;; ERROR: failed to query server 10.0.0.1@853(TCP)\n"
TOO_LONG = ";; WARNING: TLS, peer took too long to respond\n;; ERROR: failed to query server 10.0.0.1@853(TCP)\n"
KEYLESS_REFUSED = (";; ERROR: server replied with error 'REFUSED'\n"
                   ";; ERROR: failed to query server 10.0.0.1@853(TCP)\n;; AXFR for shop.tp.\n;; Received 0 B\n"
                   ";; Time 2026-12-29 16:00:01 UTC\n;; From 10.0.0.1@853(TLS) in 0.6 ms\n")
TIMEOUT = ";; communications error to 10.0.0.1#53: timed out\n;; no servers could be reached\n"
DEFAULT_STUBBY = """resolution_type: GETDNS_RESOLUTION_STUB
dns_transport_list:
  - GETDNS_TRANSPORT_TLS
tls_authentication: GETDNS_AUTHENTICATION_REQUIRED
listen_addresses:
  - 127.0.0.1
  - 0::1
upstream_recursive_servers:
  - address_data: 9.9.9.9
    tls_auth_name: "dns.quad9.net"
"""


class World:
    """The outputs of the evaluation commands of dns4.py when the parts of *done* are done.

    *stubby*: what m1's stubby.yml holds when part 2 and / or the bonus are done ('auto' = what the states write);
    *fixed*: the faults of oldres repaired (``{'cert', 'transport'}`` = part 5 done); *branch*: 'tls' (part 3),
    'recursion' (a branch that recurses itself, the forward-zone left plain) or 'no-bundle' (the TLS forward
    without CA: SERVFAIL); *xot_strict*: ns4's tls block with ca-file and remote-hostname."""

    def __init__(self, lab, data, done=(), stubby='auto', fixed=None, branch='tls', xot_strict=True):
        self.lab, self.d, self.done = lab, data, set(done)
        self.ns = lab.NetScheme.__new__(lab.NetScheme)
        self.ns.data = data
        machines = (*lab.NET1_MACHINES, *lab.NET2_MACHINES)
        self.ip = {m: str(getattr(data.ips, m).ip) for m in machines}
        self.by_ip = {v: k for k, v in self.ip.items()}
        if stubby == 'auto':
            stubby = {(True, True): 'both', (True, False): 'ca', (False, True): 'pin'}.get(
                ('part2' in self.done, 'bonus' in self.done))
        self.stubby = stubby
        self.fixed = ({'cert', 'transport'} if 'part5' in self.done else set()) if fixed is None else set(fixed)
        self.branch = branch
        self.xot_strict = xot_strict

    def __call__(self, machine, command, step):
        d, lab = self.d, self.lab
        if command.startswith('if pgrep -x unbound'):
            return 'reference-up\n', 0
        if command in ('ss -tlnp', 'ss -tulnp'):
            return self.ss(machine), 0
        if command.startswith('openssl verify'):
            return (f"{lab.RESOLVER_CERT}: OK\n", 0) if 'part1' in self.done else ("Could not open file\n", 2)
        if command.startswith(f"openssl x509 -in {lab.RESOLVER_CERT} -noout -ext subjectAltName"):
            if 'part1' not in self.done:
                return "Could not open file\n", 1
            return (f"X509v3 Subject Alternative Name: \n    DNS:{d.resolver_name}, IP Address:{self.ip['resolver']}\n",
                    0)
        if command.startswith('kdig ') and '-t AXFR' in command:
            return self.axfr(command)
        if command.startswith('kdig '):
            return self.kdig(command)
        if command.startswith('dig '):
            return self.dig(command)
        if command == f"cat {lab.STUBBY_CONF} 2>/dev/null":
            return self.stubby_yml(), 0
        if command == 'cat /etc/resolv.conf':
            return self.resolv_conf(machine), 0
        if command.startswith('timeout 5 getent hosts'):
            return self.getent(machine)
        if command.startswith('cat /etc/firefox-esr/policies/policies.json'):
            policy = self.ns.firefox_policy(doh='part2' in self.done)
            return policy + policy, 0
        if command.startswith('timeout 5 resolvectl status'):
            return self.resolvectl_status()
        if command.startswith('timeout 8 resolvectl query'):
            return self.resolvectl_query()
        if command.startswith('cat /etc/unbound/unbound.conf /etc/unbound/unbound.conf.d/*.conf'):
            return self.branch_conf(machine), 0
        if command.startswith('journalctl -u named') and machine == 'ns4':
            return self.ns4_journal(), 0
        if command.startswith('named-checkconf -p') and machine == 'ns4':
            conf = self.ns.ns4_conf() if 'part4' in self.done else self.ns.ns4_given()
            if 'part4' in self.done and not self.xot_strict:
                conf = re.sub(r'\n    ca-file "[^"]*";', '', conf)
            return conf, 0
        return '', 0

    # -- processes, files ----------------------------------------------------------------------

    def ss(self, machine):
        head = "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        if machine == 'resolver':
            ports = (53, 853, 443) if 'part1' in self.done else (53,)
            return head + ''.join(f'LISTEN 0 256 0.0.0.0:{p} 0.0.0.0:* users:(("unbound",pid=826,fd={p}))\n'
                                  for p in ports)
        if machine == 'm1' and self.stubby:
            return head + ('UNCONN 0 0 127.0.0.1:53 0.0.0.0:* users:(("stubby",pid=31,fd=3))\n'
                           'LISTEN 0 4096 127.0.0.1:53 0.0.0.0:* users:(("stubby",pid=31,fd=4))\n')
        return head

    def stubby_yml(self):
        if not self.stubby:
            return DEFAULT_STUBBY
        if self.stubby == 'opportunistic':
            return self.ns.stubby_conf(ca=True).replace('GETDNS_AUTHENTICATION_REQUIRED', 'GETDNS_AUTHENTICATION_NONE')
        return self.ns.stubby_conf(ca=self.stubby in ('ca', 'both'), pin=self.stubby in ('pin', 'both'))

    def resolv_conf(self, machine):
        if machine == 'm1' and self.stubby:
            return "nameserver 127.0.0.1\n"
        if machine == 'm3' and 'part2' in self.done:
            return "nameserver 127.0.0.53\noptions edns0 trust-ad\n"
        return f"nameserver {self.ip['resolver']}\n"

    def getent(self, machine):
        # at start m1 and m3 resolve through resolver, in clear: getent works there too
        return f"{self.d.partner_www}    {self.lab.PROBE_NAME}\n", 0

    def resolvectl_status(self):
        if 'part2' not in self.done:
            return "Failed to get global data: Unit dbus-org.freedesktop.resolve1.service not found.\n", 1
        server = f"{self.ip['isp']}#{self.d.isp_name}"
        return (f"Global\n         Protocols: +LLMNR -mDNS +DNSOverTLS DNSSEC=no/unsupported\n"
                f"  resolv.conf mode: foreign\nCurrent DNS Server: {server}\n       DNS Servers: {server}\n"
                f"        DNS Domain: ~.\n\nLink 2 (eth0)\n    Current Scopes: LLMNR/IPv4\n"
                f"         Protocols: -DefaultRoute +LLMNR -mDNS +DNSOverTLS DNSSEC=no/unsupported\n"), 0

    def resolvectl_query(self):
        if 'part2' not in self.done:
            return "www.partner.tp: resolve call failed: Unit dbus-org.freedesktop.resolve1.service not found.\n", 1
        return (f"{self.lab.PROBE_NAME}: {self.d.partner_www}                              -- link: eth0\n\n"
                "-- Information acquired via protocol DNS in 307us.\n"
                "-- Data is authenticated: no; Data was acquired via local or encrypted transport: yes\n"
                "-- Data from: network\n"), 0

    def branch_conf(self, machine):
        if machine != 'branch':
            return ''
        if 'part3' in self.done and self.branch in ('tls', 'no-bundle'):
            conf = self.ns.branch_conf()
            return conf.replace('tls-cert-bundle', '# tls-cert-bundle') if self.branch == 'no-bundle' else conf
        return self.ns.branch_given()

    def ns4_journal(self):
        ns3 = self.ip['ns3']
        lines = [f"Dec 19 15:00:01 ns4 named[214]: 0x7f: transfer of 'shop.tp/IN' from {ns3}#53: "
                 f"Transfer status: success"]
        if 'part4' in self.done:
            lines += [f"Dec 19 15:10:01 ns4 named[214]: 0x7f: transfer of 'shop.tp/IN' from {ns3}#853: connected "
                      f"using {ns3}#853 TSIG transfer-shop-tp",
                      f"Dec 19 15:10:01 ns4 named[214]: 0x7f: transfer of 'shop.tp/IN' from {ns3}#853: "
                      f"Transfer status: success"]
        return '\n'.join(lines) + '\n'

    # -- kdig, dig ------------------------------------------------------------------------------

    def kdig(self, command):
        d, lab = self.d, self.lab
        words = shlex.split(command.replace(' 2>&1', ''))
        server = next(w[1:] for w in words if w.startswith('@'))
        https = '+https' in words
        hostname = next((w.split('=', 1)[1] for w in words if w.startswith('+tls-hostname=')), None)
        qname = words[-2]
        target = self.by_ip.get(server)
        if target == 'resolver':
            if 'part1' not in self.done:
                return REFUSED, 1
            if hostname != d.resolver_name:
                return HANDSHAKE_FAILED, 1
            return _kdig_answer(qname, d.partner_www, server, https_host=hostname if https else None), 0
        if target == 'oldres':
            if hostname != d.oldres_name:
                return HANDSHAKE_FAILED, 1
            if 'cert' not in self.fixed:
                return (REFUSED if d.cert_fault == 'key_mismatch' else HANDSHAKE_FAILED), 1
            if 'transport' not in self.fixed:
                if d.transport_fault == 'tls_port' and not https:
                    return TOO_LONG, 1
                if d.transport_fault == 'wrong_endpoint' and https:
                    return (";; TLS session (TLS1.3)-(ECDHE-X25519)-(RSA-PSS-RSAE-SHA256)-(AES-256-GCM)\n"
                            f";; HTTP session (HTTP/2-POST)-({hostname}/dns-query)-(status: 404)\n"
                            ";; WARNING: can't receive reply from 10.0.0.1@443(TCP)\n"
                            ";; ERROR: failed to query server 10.0.0.1@443(TCP)\n"), 1
            return _kdig_answer(qname, d.partner_www, server, https_host=hostname if https else None), 0
        return REFUSED, 1

    def axfr(self, command):
        d, lab = self.d, self.lab
        server = next(w[1:] for w in command.split() if w.startswith('@'))
        if self.by_ip.get(server) != 'ns3' or 'part4' not in self.done:
            return REFUSED, 1
        assert '+tls-hostname=ns1.shop.tp' in command
        if ' -y ' not in command:
            return KEYLESS_REFUSED, 1
        assert f"hmac-sha256:{lab.KEY_TRANSFER}:" in command
        soa = _rr('shop.tp', 'SOA', f"ns1.shop.tp. hostmaster.shop.tp. {d.serial + 1} 3600 900 604800 300")
        return '\n'.join([";; AXFR for shop.tp.", soa, _rr('shop.tp', 'NS', 'ns1.shop.tp.'),
                          _rr(f"{d.xot_label}.shop.tp", 'A', d.xot_ip), soa,
                          "transfer-shop-tp.\t0\tANY\tTSIG\thmac-sha256. 1797694429 300 32 AAAA= 8020 NOERROR 0",
                          ";; Received 247 B (1 messages, 5 records)", f";; From {server}@853(TLS) in 1.0 ms"]) + '\n', 0

    def dig(self, command):
        d, lab = self.d, self.lab
        words = shlex.split(command.replace(' 2>&1', ''))
        server = next(w[1:] for w in words if w.startswith('@'))
        rest = words[words.index('@' + server) + 1:]
        qname, qtype = rest[0], (rest[1] if len(rest) > 1 else 'A')
        target = self.by_ip.get(server)
        if target == 'ns3' and qtype == 'AXFR':
            assert '-y' in words
            if 'part4' in self.done:
                return '; Transfer failed.\n', 0
            soa = _rr('shop.tp', 'SOA', f"ns1.shop.tp. hostmaster.shop.tp. {d.serial} 3600 900 604800 300")
            return '\n'.join([soa, _rr('shop.tp', 'NS', 'ns1.shop.tp.'), soa]) + '\n', 0
        if target == 'ns4':
            if 'part4' in self.done and qname == f"{d.xot_label}.shop.tp":
                return _dig_text('NOERROR', 'qr aa rd', qname, qtype, [_rr(qname, 'A', d.xot_ip)]), 0
            return _dig_text('NXDOMAIN', 'qr aa rd', qname, qtype), 0
        if target == 'branch':
            working = 'part3' in self.done and self.branch in ('tls', 'recursion')
            if working:
                return _dig_text('NOERROR', 'qr rd ra', qname, qtype, [_rr(qname, 'A', d.partner_www)]), 0
            return _dig_text('SERVFAIL', 'qr rd ra', qname, qtype), 0
        return TIMEOUT, 9


def _simulate(lab, data, outputs):
    """Multi-pass grade() like run_tests() (the lab has no form)."""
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
            grade._answers = {}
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


def _scored(grade):
    return {t: g for t, g in _grades(grade).items() if g[0]}


# ---------------------------------------------------------------------------
# data and certificates
# ---------------------------------------------------------------------------


def _x509(pem):
    from cryptography import x509
    return x509.load_pem_x509_certificate(pem.encode())


def _san(cert):
    from cryptography import x509
    ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return set(ext.get_values_for_type(x509.DNSName)), {str(a) for a in ext.get_values_for_type(x509.IPAddress)}


def _cn(name):
    from cryptography.x509.oid import NameOID
    return name.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def _public(pem_or_key):
    from cryptography.hazmat.primitives import serialization
    key = pem_or_key
    if isinstance(pem_or_key, str):
        key = serialization.load_pem_private_key(pem_or_key.encode(), password=None).public_key()
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json()
        assert again.faults == data.faults and again.isp_name == data.isp_name and again.ca_cert == data.ca_cert

    def test_draws(self, lab, no_certificates):
        """Over many instances: one fault per family (every one seen), names and paths of the instance away from
        the course's examples (example.org, 192.0.2.0/24, /dns-query), distinct addresses."""
        doc = IPv4Network("192.0.2.0/24")
        seen = set()
        for _ in range(150):
            d = _new_data(lab)
            assert d.faults[0] in lab.CERT_FAULTS and d.faults[1] in lab.TRANSPORT_FAULTS
            seen.update(d.faults)
            assert re.fullmatch(r'/[a-z]+-query', d.doh_path) and d.doh_path != lab.DOH_DEFAULT_PATH
            assert re.fullmatch(r'[a-z]+\d\d\.isp\.tp', d.isp_name)
            assert re.fullmatch(r'dns\d\d\.example\.tp', d.resolver_name)
            assert re.fullmatch(r'dns\.[a-z]+\.tp', d.oldres_name) and d.wrong_san_name != d.oldres_name
            assert d.doh_url == f"https://{d.isp_name}{d.doh_path}"
            for name in (d.isp_name, d.resolver_name, d.oldres_name):
                assert 'example.org' not in name
            values = [d.partner_www, d.shop_www, d.xot_ip]
            assert len(set(values)) == len(values)
            assert all(IPv4Address(v) not in doc for v in values)
            assert not d.nets.net1.overlaps(d.nets.net2) and not d.nets.net1.overlaps(doc)
            addresses = [str(getattr(d.ips, m).ip) for m in (*lab.NET1_MACHINES, *lab.NET2_MACHINES)]
            assert len(set(addresses)) == len(addresses)
            assert 0 < d.serial + 1 < 2 ** 32
        assert seen == set(lab.FAULTS)

    def test_two_instances_differ(self, lab, no_certificates):
        a, b = _new_data(lab), _new_data(lab)
        assert a.transfer_secret != b.transfer_secret
        assert (a.nets.net1, a.nets.net2) != (b.nets.net1, b.nets.net2)


class TestCertificates:
    def test_the_ca_and_the_isp(self, lab, data, ns):
        ca, isp = _x509(data.ca_cert), _x509(data.isp_cert)
        assert _cn(ca.subject) == lab.CA_CN and ca.issuer == ca.subject
        assert isp.issuer == ca.subject
        names, addresses = _san(isp)
        assert names == {data.isp_name} and addresses == {str(data.ips.isp.ip)}
        now = datetime.datetime.now(datetime.timezone.utc)
        assert isp.not_valid_before_utc < now < isp.not_valid_after_utc
        assert _public(data.isp_key) == _public(isp.public_key())
        assert ns.isp_pin() == dns.spki_pin(data.isp_cert) and len(ns.isp_pin()) == 44

    @pytest.mark.parametrize('fault', ('expired_cert', 'wrong_san', 'missing_intermediate', 'key_mismatch'))
    def test_the_material_of_oldres(self, lab, data, fault):
        d = _with_faults(lab, data, fault, 'tls_port', material=True)
        cert, ca = _x509(d.oldres_cert), _x509(d.ca_cert)
        names, addresses = _san(cert)
        assert addresses == {str(d.ips.oldres.ip)}
        assert _public(d.oldres_key) == _public(cert.public_key())
        now = datetime.datetime.now(datetime.timezone.utc)
        if fault == 'expired_cert':
            assert cert.not_valid_after_utc < now and names == {d.oldres_name} and cert.issuer == ca.subject
        else:
            assert cert.not_valid_before_utc < now < cert.not_valid_after_utc
        if fault == 'wrong_san':
            assert names == {d.wrong_san_name} and d.wrong_san_name != d.oldres_name
        if fault == 'missing_intermediate':
            inter = _x509(d.oldres_extra)
            assert _cn(cert.issuer) == lab.INTERMEDIATE_CN and inter.subject == cert.issuer
            assert inter.issuer == ca.subject and names == {d.oldres_name}
        if fault == 'key_mismatch':
            assert _public(d.oldres_extra) != _public(cert.public_key()) and cert.issuer == ca.subject
        if fault != 'missing_intermediate' and fault != 'key_mismatch':
            assert d.oldres_extra == ''


# ---------------------------------------------------------------------------
# topology and states
# ---------------------------------------------------------------------------


class TestHelpers:
    def test_getent_addresses(self, lab):
        assert lab._getent_addresses("198.51.100.7    www.partner.tp\n") == {'198.51.100.7'}
        assert lab._getent_addresses("") == set()


class TestTopology:
    def test_machines(self, lab, ns):
        names = set(ns.get_machine_names())
        assert names == set(lab.NET1_MACHINES) | set(lab.NET2_MACHINES) | {'r1'}
        assert len(names) == 14
        for m in lab.SYSTEMD_MACHINES:
            assert ns._machine_specs[m]['entrypoint'] == "/sbin/init"
        for m in lab.PROBES:
            assert ns._machine_specs[m]['hidden'] and not ns._machine_specs[m]['allow_connection']
        for m in ('root', 'tld', 'isp'):
            assert ns._machine_specs[m]['allow_connection'] is False
        assert ns._machine_specs['m1']['bridged'] and ns._machine_specs['m1']['x11_host']


class TestStates:
    def test_initial(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        # the ISP: encrypted transports only on its address, the drawn DoH path, its certificate
        isp = _files(ops, 'isp')
        conf = dns.parse_unbound_conf(isp[lab.ISP_CONF])
        assert dns.unbound_interfaces(conf) == [('127.0.0.1', 53), (ns.ip('isp'), 853), (ns.ip('isp'), 443)]
        assert dns.unbound_values(conf, 'server', 'http-endpoint') == [data.doh_path]
        assert isp[lab.ISP_CERT] == data.isp_cert and isp[lab.ISP_KEY] == data.isp_key
        # resolver: plain DNS for net1, no TLS yet
        resolver = _files(ops, 'resolver')[lab.RESOLVER_CONF]
        assert 'tls-service' not in resolver and f"access-control: {data.nets.net1} allow" in resolver
        assert _files(ops, 'resolver')[lab.CA_KEY] == data.ca_key
        # branch: forwards "." to the ISP in clear
        branch = dns.parse_unbound_conf(_files(ops, 'branch')[lab.BRANCH_CONF])
        assert dns.unbound_zone_clause(branch, 'forward-zone', '.')['forward-addr'] == [ns.ip('isp')]
        # ns3 / ns4: TSIG transfers over TCP 53
        ns3 = dns.parse_named_conf(_files(ops, 'ns3')[lab.NAMED_LOCAL])
        assert ns3['zones']['shop.tp']['allow_transfer'] == [f"key {lab.KEY_TRANSFER}"]
        assert not ns3['tls'] and ns3['zones']['shop.tp']['allow_transfer_options'] == ''
        ns4 = dns.parse_named_conf(_files(ops, 'ns4')[lab.NAMED_LOCAL])
        assert ns4['zones']['shop.tp']['primaries'] == [f"{ns.ip('ns3')} key {lab.KEY_TRANSFER}"] and not ns4['tls']
        assert _files(ops, 'ns4')[lab.NS4_CA] == data.ca_cert
        assert {m for (s, m), op_list in ops.items() if s == 2} == {'ns4'}       # ns4 starts once ns3 runs
        # tld: the names of the instance
        tld = _files(ops, 'tld')
        assert f"{data.isp_label}\tIN\tA\t{ns.ip('isp')}" in tld[f"{lab.ZONE_DIR}/db.{lab.ISP_ZONE}"]
        assert f"{data.resolver_label}\tIN\tA\t{ns.ip('resolver')}" in tld[f"{lab.ZONE_DIR}/db.{lab.SITE_ZONE}"]
        assert f"www\tIN\tA\t{data.partner_www}" in tld[f"{lab.ZONE_DIR}/db.{lab.PARTNER}"]
        # the CA: in the system store of m1 and branch, not m3's; Firefox's policy installs it, without DoH
        for m in ('m1', 'branch'):
            assert _files(ops, m)[lab.SYSTEM_CA] == data.ca_cert
        assert lab.SYSTEM_CA not in _files(ops, 'm3') and any(f"rm -f {lab.SYSTEM_CA}" in c for c in _cmds(ops, 'm3'))
        policy = dns.parse_firefox_policies(_files(ops, 'm1')[lab.FIREFOX_POLICY])
        assert policy['certificates'] == [lab.CLIENT_CA] and policy['doh_enabled'] is None
        assert any(f"ln -sf {lab.FIREFOX_POLICY} {lab.FIREFOX_DIST_POLICY}" in c for c in _cmds(ops, 'm1'))
        # m3: systemd-resolved stopped but not masked; the others masked
        assert any('systemctl disable systemd-resolved' in c for c in _cmds(ops, 'm3'))
        assert not any('mask systemd-resolved' in c for c in _cmds(ops, 'm3'))
        assert any('systemctl mask systemd-resolved' in c for c in _cmds(ops, 'resolver'))
        # resolv.conf: the site through resolver, the Internet through h2
        assert _files(ops, 'm1')['/etc/resolv.conf'] == f"nameserver {ns.ip('resolver')}\n"
        assert _files(ops, 'm2')['/etc/resolv.conf'] == f"nameserver {ns.ip('h2')}\n"
        for probe in lab.PROBES:
            assert _files(ops, probe)[lab.CLIENT_CA] == data.ca_cert
            assert any(c.startswith('if pgrep -x unbound') for c in _cmds(ops, probe))

    @pytest.mark.parametrize('cert,transport', list(itertools.product(
        ('expired_cert', 'wrong_san', 'missing_intermediate', 'key_mismatch'), ('tls_port', 'wrong_endpoint'))))
    def test_the_faults_of_oldres(self, lab, data, tmp_pub_dir, cert, transport):
        d = _with_faults(lab, data, cert, transport, material=True)
        ns = lab.NetScheme(data=d, running_lab_name=_running_name())
        files = _files(_state_ops(ns, 'initial'), 'oldres')
        conf = dns.parse_unbound_conf(files[lab.OLDRES_CONF])
        value = lambda option: dns.unbound_values(conf, 'server', option)  # noqa: E731
        assert value('tls-port') == (['8853'] if transport == 'tls_port' else ['853'])
        assert value('http-endpoint') == (['/dns'] if transport == 'wrong_endpoint' else ['/dns-query'])
        assert value('tls-service-key') == ([lab.OLDRES_STALE_KEY] if cert == 'key_mismatch' else [lab.OLDRES_KEY])
        assert value('tls-service-pem') == [lab.OLDRES_CERT]
        assert files[lab.OLDRES_CERT] == d.oldres_cert and files[lab.OLDRES_KEY] == d.oldres_key
        assert (lab.OLDRES_INTERMEDIATE in files) == (cert == 'missing_intermediate')
        assert (lab.OLDRES_STALE_KEY in files) == (cert == 'key_mismatch')
        # the repair: no fault left, the chain served after missing_intermediate
        repaired = dns.parse_unbound_conf(ns.oldres_conf())
        fixed = lambda option: dns.unbound_values(repaired, 'server', option)  # noqa: E731
        assert fixed('tls-port') == ['853'] and fixed('http-endpoint') == ['/dns-query']
        assert fixed('tls-service-key') == [lab.OLDRES_KEY]
        assert fixed('tls-service-pem') == [lab.OLDRES_CHAIN if cert == 'missing_intermediate' else lab.OLDRES_CERT]
        solution = ' '.join(_cmds(_state_ops(ns, 'solve_part5'), 'oldres'))
        if cert in ('expired_cert', 'wrong_san'):
            assert f"openssl req -new -key {lab.OLDRES_KEY} -subj /CN={d.oldres_name}" in solution
            assert f"subjectAltName=DNS:{d.oldres_name},IP:{ns.ip('oldres')}" in solution
        if cert == 'missing_intermediate':
            assert f"cat {lab.OLDRES_CERT} {lab.OLDRES_INTERMEDIATE} > {lab.OLDRES_CHAIN}" in solution
        assert 'systemctl reset-failed unbound' in solution

    def test_each_solve_state_touches_its_machines(self, lab, ns):
        expected = {'solve_part1': {'resolver'}, 'solve_part2': {'m1', 'm3'}, 'solve_part3': {'branch'},
                    'solve_part4': {'ns3', 'ns4'}, 'solve_part5': {'oldres'}, 'solve_bonus': {'m1'}}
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
        assert seen >= 7

    def test_solution_files(self, lab, ns, data):
        ops = _state_ops(ns, 'final')
        # part 1: the certificate issued on resolver, unbound on 853 and 443
        resolver = ' '.join(_cmds(ops, 'resolver'))
        assert f"-subj /CN={data.resolver_name}" in resolver
        assert f"subjectAltName=DNS:{data.resolver_name},IP:{ns.ip('resolver')}\\nextendedKeyUsage=serverAuth" \
               in resolver
        assert f"-CA {lab.CA_CERT} -CAkey {lab.CA_KEY}" in resolver and f"-out {lab.RESOLVER_CERT}" in resolver
        conf = dns.parse_unbound_conf(_files(ops, 'resolver')[lab.RESOLVER_CONF])
        assert ('0.0.0.0', 853) in dns.unbound_interfaces(conf) and ('0.0.0.0', 443) in dns.unbound_interfaces(conf)
        assert dns.unbound_values(conf, 'server', 'tls-service-pem') == [lab.RESOLVER_CERT]
        # part 2 + bonus (final): stubby with the CA file and the pin, resolved, Firefox
        stubby = dns.parse_stubby_yml(_files(ops, 'm1')[lab.STUBBY_CONF])
        assert stubby['tls_ca_file'] == lab.CLIENT_CA
        assert stubby['upstreams'] == [{'address': ns.ip('isp'), 'port': 853, 'auth_name': data.isp_name,
                                        'pins': [dns.spki_pin(data.isp_cert)]}]
        assert _files(ops, 'm1')['/etc/resolv.conf'] == "nameserver 127.0.0.1\n"
        policy = dns.parse_firefox_policies(_files(ops, 'm1')[lab.FIREFOX_POLICY])
        assert policy['doh_enabled'] is True and policy['doh_url'] == data.doh_url
        # without it Firefox asks the system's resolver, in clear, as long as the DoH server is not confirmed
        written = json.loads(_files(ops, 'm1')[lab.FIREFOX_POLICY])
        assert written['policies']['DNSOverHTTPS']['Fallback'] is False
        assert _files(ops, 'm3')[lab.RESOLVED_DROPIN] == (f"[Resolve]\nDNS={ns.ip('isp')}#{data.isp_name}\n"
                                                         "DNSOverTLS=yes\nDomains=~.\n")
        assert _files(ops, 'm3')['/etc/resolv.conf'].startswith("nameserver 127.0.0.53\n")
        # part 3 (lib/dns.py's parser cuts at the '#' of IP@853#name: the lab's own reads it)
        branch = dns.parse_unbound_conf(_files(ops, 'branch')[lab.BRANCH_CONF])
        forward = dns.unbound_zone_clause(branch, 'forward-zone', '.')
        assert forward['forward-addr'] == [f"{ns.ip('isp')}@853#{data.isp_name}"]
        assert forward['forward-tls-upstream'] == ['yes']
        assert dns.unbound_values(branch, 'server', 'tls-cert-bundle') == [lab.SYSTEM_BUNDLE]
        # part 4
        ns3 = _files(ops, 'ns3')
        conf3 = dns.parse_named_conf(ns3[lab.NAMED_OPTIONS] + ns3[lab.NAMED_LOCAL])
        assert conf3['tls'] == {lab.XOT_TLS: {'cert-file': lab.XOT_CERT, 'key-file': lab.XOT_KEY}}
        assert ('port 853 tls xot', ['any']) in conf3['listen_on'] and ('', ['any']) in conf3['listen_on']
        assert conf3['zones']['shop.tp']['allow_transfer_options'] == 'port 853 transport tls'
        assert f"{data.xot_label}\tIN\tA\t{data.xot_ip}" in ns3[lab.SHOP_FILE]
        assert f"( {data.serial + 1} " in ns3[lab.SHOP_FILE]
        conf4 = dns.parse_named_conf(_files(ops, 'ns4')[lab.NAMED_LOCAL])
        assert conf4['tls'] == {lab.NS4_TLS: {'ca-file': lab.NS4_CA, 'remote-hostname': lab.SHOP_PRIMARY}}
        assert conf4['zones']['shop.tp']['primaries'] == [
            f"{ns.ip('ns3')} port 853 key {lab.KEY_TRANSFER} tls {lab.NS4_TLS}"]
        assert any(f"rm -f {lab.SHOP_FILE}" in c for c in _cmds(ops, 'ns4'))     # transferred again, over TLS
        assert any("chown bind:bind" in c for c in _cmds(ops, 'ns3'))

    def test_stubby_of_each_state(self, lab, ns, data):
        """solve_part2 writes the CA file without the pin, solve_bonus the pin without the CA file."""
        part2 = dns.parse_stubby_yml(_files(_state_ops(ns, 'solve_part2'), 'm1')[lab.STUBBY_CONF])
        bonus = dns.parse_stubby_yml(_files(_state_ops(ns, 'solve_bonus'), 'm1')[lab.STUBBY_CONF])
        assert part2['tls_ca_file'] and part2['upstreams'][0]['pins'] == []
        assert 'tls_ca_file' not in bonus and bonus['upstreams'][0]['pins'] == [dns.spki_pin(data.isp_cert)]
        for conf in (part2, bonus):
            assert conf['tls_authentication'] == lab.STRICT_STUBBY


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


class TestGrading:
    def test_maximum(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, PARTS))
        assert _totals(grade) == (sum(POINTS.values()), sum(BONUS.values())), _lost(grade)
        assert _part_totals(grade) == {**POINTS, **BONUS}

    def test_untouched(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data))
        assert _totals(grade) == (0, 0), _scored(grade)

    @pytest.mark.parametrize('part', PARTS)
    def test_each_part_alone(self, lab, data, tmp_pub_dir, part):
        grade = _simulate(lab, data, World(lab, data, {part}))
        expected = {**POINTS, **BONUS}[part]
        assert _part_totals(grade)[part] == expected, _lost(grade)
        assert sum(_totals(grade)) == expected, _scored(grade)

    @pytest.mark.parametrize('part', PARTS)
    def test_everything_but_one_part(self, lab, data, tmp_pub_dir, part):
        grade = _simulate(lab, data, World(lab, data, set(PARTS) - {part}))
        total = sum(POINTS.values()) + sum(BONUS.values())
        assert sum(_totals(grade)) == total - {**POINTS, **BONUS}[part], _lost(grade)
        assert _part_totals(grade)[part] == 0

    @pytest.mark.parametrize('cert,transport', list(itertools.product(
        ('expired_cert', 'wrong_san', 'missing_intermediate', 'key_mismatch'), ('tls_port', 'wrong_endpoint'))))
    def test_the_fault_combinations_of_part5(self, lab, data, tmp_pub_dir, cert, transport):
        """0 at start, 0 with the transport fault alone repaired, 5 with the certificate fault alone repaired,
        10 with both."""
        d = _with_faults(lab, data, cert, transport)
        for fixed, expected in (((), 0), (('transport',), 0), (('cert',), 5), (('cert', 'transport'), 10)):
            grade = _simulate(lab, d, World(lab, d, fixed=fixed))
            assert _part_totals(grade)['part5'] == expected, (fixed, _scored(grade))
            left = {'oldres_dot'} if transport == 'tls_port' else {'oldres_doh'}
            if fixed == ('cert',):
                assert {t for t in _scored(grade)} == {'oldres_dot', 'oldres_doh'} - left

    def test_stubby_without_the_pin_and_the_pin_without_the_ca(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, {'part2'}, stubby='pin'))
        assert _part_totals(grade)['part2'] == 7 and _part_totals(grade)['bonus'] == 4
        assert _lost(grade) >= {'stubby_config', 'stubby_used'}
        grade = _simulate(lab, data, World(lab, data, {'bonus'}, stubby='both'))
        assert _part_totals(grade)['part2'] == 4 and _part_totals(grade)['bonus'] == 4

    def test_an_opportunistic_stubby_scores_nothing(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, {'part2'}, stubby='opportunistic'))
        assert _part_totals(grade)['part2'] == 7 and {'stubby_config', 'stubby_used'} <= _lost(grade)

    def test_a_branch_that_recurses_itself(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, {'part3'}, branch='recursion'))
        assert _part_totals(grade)['part3'] == 0

    def test_a_branch_without_the_ca_bundle(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, {'part3'}, branch='no-bundle'))
        assert _grades(grade)['branch_config'] == (1, 1) and _grades(grade)['branch_forwards_tls'] == (0, 4)

    def test_a_secondary_without_the_ca_file(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, {'part4'}, xot_strict=False))
        assert _lost(grade) == {'secondary_strict'} | {t for t in _grades(grade) if not t.startswith(
            ('xot_', 'plain_', 'secondary_'))}


MOCK = _REPO / 'tests' / 'mock_data' / 'dns4'
#: the run of live_review.py → the parts it fills (tests/mock_data/dns4/<run>.json, captured with the Podman engine)
CAPTURED_RUNS = {'untouched': (), 'final': PARTS, 'solve_part1': ('part1',), 'solve_part2': ('part2',),
                 'solve_part3': ('part3',), 'solve_part4': ('part4',), 'solve_part5': ('part5',),
                 'solve_bonus': ('bonus',)}


class Replay:
    """The outputs the grader read on real projects, replayed through the multi-pass grade():
    {"data", "outputs": {"<machine> <step>": {"<command>": [stdout, exit code]}}, "total"}."""

    @staticmethod
    def _replay(lab, run):
        captured = json.loads((MOCK / f'{run}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        data = lab.Data.from_json(json.dumps(stored))

        def output(machine, command, step):
            return tuple(captured['outputs'][f"{machine} {step}"][command])

        return data, output, captured


class TestReplay(Replay):
    @pytest.mark.parametrize('run', CAPTURED_RUNS)
    def test_run(self, lab, tmp_pub_dir, run):
        data, output, captured = self._replay(lab, run)
        grade = _simulate(lab, data, output)
        filled = CAPTURED_RUNS[run]
        expected = {part: ({**POINTS, **BONUS}[part] if part in filled else 0) for part in PARTS}
        assert _part_totals(grade) == expected, _lost(grade)
        assert list(_totals(grade)) == captured['total']


STUBBY_LOST = {'stubby_config', 'stubby_used', 'stubby_pin', 'stubby_pinned'}
TRANSPORTS = 'dns_transport_list:\n  - GETDNS_TRANSPORT_TLS\n'
BUNDLE = '    tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"\n'


# -- the commands whose output the tests below change


def _starts(text):
    return lambda command: command.startswith(text)


def _signed_axfr(command):
    return command.startswith('kdig ') and 'AXFR' in command and ' -y ' in command


def _keyless_axfr(command):
    return command.startswith('kdig ') and 'AXFR' in command and ' -y ' not in command


def _axfr_in_clear(command):
    return command.startswith('dig ') and 'AXFR' in command


def _last_journal_lines(command):
    return command.startswith('journalctl -u named') and 'grep' not in command


def _journal_search(command):
    return command.startswith('journalctl -u named') and 'grep' in command


# -- the changes: functions of the output


def _policy(change):
    """change(policies) made in both copies of policies.json that the command prints."""
    def edit(out):
        document = json.loads(out[:len(out) // 2])
        change(document['policies'])
        return (json.dumps(document, indent=2) + '\n') * 2
    return edit


def _forward(*lines, bundle=True):
    """The forward-addr *lines* in place of the branch's; ISP and NAME stand for its address and its name."""
    def edit(out):
        address, name = re.search(r'forward-addr: ([0-9.]+)@853#(\S+)\n', out).groups()
        new = ''.join(f"    forward-addr: {line}\n" for line in lines).replace('ISP', address).replace('NAME', name)
        assert BUNDLE in out
        out = re.sub(r'    forward-addr: .*\n', lambda _match: new, out)
        return out if bundle else out.replace(BUNDLE, '')
    return edit


def _without(text):
    """The output without the lines that hold *text*."""
    return lambda out: ''.join(line for line in out.splitlines(True) if text not in line)


class TestOtherConfigurations(Replay):
    """The outputs of the real `final` project, those of one command changed as another configuration changes them:
    what the project loses, and nothing else. Each configuration was tried on a real project."""

    def _grade_with(self, lab, *changes):
        """Each change is (machine, test of the command, function of the output); each must change something."""
        data, output, _captured = self._replay(lab, 'final')
        used = set()

        def changed(machine, command, step):
            out, code = output(machine, command, step)
            for n, (m, match, edit) in enumerate(changes):
                if m == machine and match(command):
                    new = edit(out)
                    assert new != out, f"nothing changed in the output of {command}"
                    out = new
                    used.add(n)
            return out, code

        grade = _simulate(lab, data, changed)
        assert used == set(range(len(changes))), "a command to change was not run"
        return grade

    # -- part 1

    @pytest.mark.parametrize('edit', [
        _without(':53 '), lambda out: out.replace('0.0.0.0:53 ', '127.0.0.1:53 ')], ids=['none', 'loopback'])
    def test_a_resolver_that_no_longer_serves_the_site(self, lab, tmp_pub_dir, edit):
        """The machines of the site still ask in clear on port 53."""
        assert _lost(self._grade_with(lab, ('resolver', _starts('ss '), edit))) == {'dot_listens', 'doh_listens'}

    # -- part 2 and bonus

    @pytest.mark.parametrize('transports', [
        'dns_transport_list:\n  - GETDNS_TRANSPORT_UDP\n',
        TRANSPORTS + '  - GETDNS_TRANSPORT_UDP\n  - GETDNS_TRANSPORT_TCP\n',
        'dns_transport_list: [ GETDNS_TRANSPORT_TLS, GETDNS_TRANSPORT_UDP ]\n',
        ''], ids=['udp', 'tls-udp-tcp', 'one-line', 'absent'])
    def test_a_stubby_that_may_ask_in_clear(self, lab, tmp_pub_dir, transports):
        """Without a list stubby tries TLS, then UDP and TCP."""
        grade = self._grade_with(lab, ('m1', _starts('cat /etc/stubby/'),
                                       lambda out: out.replace(TRANSPORTS, transports)))
        assert _lost(grade) == STUBBY_LOST

    def test_the_transport_of_stubby_on_one_line(self, lab, tmp_pub_dir):
        grade = self._grade_with(lab, ('m1', _starts('cat /etc/stubby/'), lambda out: out.replace(
            TRANSPORTS, 'dns_transport_list: [ GETDNS_TRANSPORT_TLS ]\n')))
        assert not _lost(grade)

    def test_a_server_of_stubby_with_more_spaces_after_the_dash(self, lab, tmp_pub_dir):
        def edit(out):
            head, servers = out.split('upstream_recursive_servers:\n')
            return head + 'upstream_recursive_servers:\n' + servers.replace('\n    ', '\n      ').replace(
                '  - address_data: ', '  -   address_data: ')
        assert not _lost(self._grade_with(lab, ('m1', _starts('cat /etc/stubby/'), edit)))

    @pytest.mark.parametrize('change', [
        lambda policies: policies.pop('Certificates'),
        lambda policies: policies['DNSOverHTTPS'].update(Enabled='false')], ids=['no-ca', 'a-string'])
    def test_a_firefox_that_cannot_use_doh(self, lab, tmp_pub_dir, change):
        grade = self._grade_with(lab, ('m1', _starts('cat /etc/firefox-esr/policies/policies.json /'),
                                       _policy(change)))
        assert _lost(grade) == {'firefox_doh'}

    def test_a_firefox_with_the_fallback(self, lab, tmp_pub_dir):
        """The question asks for "Fallback": false; it is not graded."""
        grade = self._grade_with(lab, ('m1', _starts('cat /etc/firefox-esr/policies/policies.json /'),
                                       _policy(lambda policies: policies['DNSOverHTTPS'].pop('Fallback'))))
        assert not _lost(grade)

    @pytest.mark.parametrize('doh', [True, False], ids=['doh', 'no-doh'])
    def test_a_policy_in_etc_firefox(self, lab, tmp_pub_dir, doh):
        """Firefox reads that file alone when it exists."""
        without_doh = _policy(lambda policies: policies.pop('DNSOverHTTPS'))
        written = {}

        def given(out):
            both = out if doh else without_doh(out)
            written['doh'] = both[:len(both) // 2]      # the command prints the file twice, by its link too
            return without_doh(out) if doh else out + '\n'

        grade = self._grade_with(lab, ('m1', _starts('cat /etc/firefox-esr/policies/policies.json /'), given),
                                 ('m1', _starts('cat /etc/firefox/policies/'), lambda _out: written['doh']))
        assert _lost(grade) == (set() if doh else {'firefox_doh'})

    # -- part 3

    @pytest.mark.parametrize('lines,bundle', [
        (('ISP@853#NAME', 'ISP@853'), False), (('ISP@853#NAME', 'ISP@853'), True),
        (('ISP#NAME', 'ISP@853'), False), (('ISP@853#NAME', '192.0.2.53@853'), True)],
        ids=['no-bundle', 'bundle', 'no-port', 'another-server'])
    def test_a_branch_that_does_not_check_a_server(self, lab, tmp_pub_dir, lines, bundle):
        """unbound keeps the last line of an address and port, and does not check a server without a name."""
        grade = self._grade_with(lab, ('branch', _starts('cat /etc/unbound/unbound.conf '),
                                       _forward(*lines, bundle=bundle)))
        assert _lost(grade) == {'branch_forwards_tls', 'branch_config'}

    @pytest.mark.parametrize('lines', [('ISP@853', 'ISP@853#NAME'), ('ISP', 'ISP@853#NAME'), ('ISP#NAME',)],
                             ids=['the-name-last', 'the-line-in-clear-left', 'no-port'])
    def test_a_branch_that_checks_its_server(self, lab, tmp_pub_dir, lines):
        grade = self._grade_with(lab, ('branch', _starts('cat /etc/unbound/unbound.conf '), _forward(*lines)))
        assert not _lost(grade)

    # -- part 4

    def test_a_zone_served_over_tls_without_the_key(self, lab, tmp_pub_dir):
        """allow-transfer port 853 transport tls { any; }: the key protects nothing any more."""
        _data, _output, captured = self._replay(lab, 'final')
        signed = next(out for command, (out, _code) in captured['outputs']['h2 1'].items() if _signed_axfr(command))
        grade = self._grade_with(lab, ('h2', _keyless_axfr, lambda _out: _without('TSIG')(signed)))
        assert _lost(grade) == {'xot_transfer'}         # the transfer on port 53 is still refused

    def test_a_primary_that_no_longer_serves_port_53(self, lab, tmp_pub_dir):
        """A server that does not answer has refused nothing: ns3 still has to answer everybody's questions."""
        grade = self._grade_with(lab, ('h2', _axfr_in_clear, lambda _out: (
            ";; communications error to 10.0.0.1#53: connection refused\n;; no servers could be reached\n")))
        assert _lost(grade) == {'plain_refused'}

    @pytest.mark.parametrize('old,new', [
        (r' port 853 key', ' key'), (r'primaries \{(\s+[0-9.]+) port 853 key', r'primaries port 853 {\1 key')],
        ids=['the-default-port', 'the-port-of-the-list'])
    def test_the_port_of_the_primary_written_another_way(self, lab, tmp_pub_dir, old, new):
        """853 is the default port of a primary reached over TLS."""
        grade = self._grade_with(lab, ('ns4', _starts('named-checkconf -p'), lambda out: re.sub(old, new, out)))
        assert not _lost(grade)

    def test_another_port_of_the_primary(self, lab, tmp_pub_dir):
        grade = self._grade_with(lab, ('ns4', _starts('named-checkconf -p'),
                                       lambda out: out.replace(' port 853 key', ' port 53 key')))
        assert _lost(grade) == {'secondary_strict', 'secondary_over_tls', 'xot_record'}

    def test_a_transfer_older_than_the_last_lines_of_the_journal(self, lab, tmp_pub_dir):
        """named writes about sixty lines at each start: after a few, only the search in the whole journal still
        finds the transfer."""
        no_transfer = _without('transfer of ')
        assert not _lost(self._grade_with(lab, ('ns4', _last_journal_lines, no_transfer)))
        grade = self._grade_with(lab, ('ns4', _last_journal_lines, no_transfer), ('ns4', _journal_search, no_transfer))
        assert _lost(grade) == {'secondary_over_tls', 'xot_record'}

    def test_an_archive_without_the_last_commands(self, lab, tmp_pub_dir):
        """A re-evaluation reads '' for a command that its archive does not hold: nothing is lost by it."""
        grade = self._grade_with(lab, ('h2', _keyless_axfr, lambda _out: ''), ('ns4', _journal_search, lambda _out: ''))
        assert not _lost(grade)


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
        assert len(hashes) == 10 and len(set(hashes)) == len(hashes)
        assert all(re.fullmatch(r'[0-9a-f]{16}', h) for h in hashes)

    @pytest.mark.parametrize('lang', ['fr', 'en'])
    def test_the_directories_to_create(self, lab, data, tmp_pub_dir, lang):
        """Debian ships neither /etc/systemd/resolved.conf.d nor /etc/bind/tls: the statement says to create them, and
        the solution of the first does it too (the one of the second is xot_commands())."""
        from SRE.instructor_text import keep_fragments
        marker = Path(params.instructor_mode_marker_filename(_running_name()))
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
        questions = {q.question_hash: q.description.get(lang) for q in self._grade(lab, data).get_questions_ordered()}
        for question_hash, directory in (('e331b5a1bd94e9c1', lab.RESOLVED_DROPIN.rsplit('/', 1)[0]),
                                         ('af828fa1a786304b', lab.BIND_TLS_DIR)):
            statement = keep_fragments(questions[question_hash], instructor=False, hints=0)
            assert re.search(r'(répertoire|directory) `' + re.escape(directory) + '`', statement)
        assert f"mkdir -p {lab.RESOLVED_DROPIN.rsplit('/', 1)[0]}\n" in keep_fragments(
            questions['e331b5a1bd94e9c1'], instructor=True, hints=0)

    def test_no_form(self, lab, data, tmp_pub_dir):
        grade = self._grade(lab, data)
        assert not grade.get_cheat_answers('final')

    def test_the_course_is_the_same_for_every_instance(self, lab, data, tmp_pub_dir, no_certificates):
        other = _new_data(lab)
        na = lab.NetScheme(data=data, running_lab_name=_running_name())
        nb = lab.NetScheme(data=other, running_lab_name=_running_name())
        for lang in ('fr', 'en'):
            ta, tb = str(na.informations.resolve(lang)), str(nb.informations.resolve(lang))
            assert ta == tb
            for value in (data.isp_name, data.doh_path, data.resolver_name, data.oldres_name, data.transfer_secret,
                          str(data.nets.net1), data.xot_label):
                if value not in tb:
                    assert value not in ta
