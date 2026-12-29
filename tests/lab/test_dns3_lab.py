"""The DNS 3 lab (lab/sre/_DRAFT_misc/dns3.py, DNSSEC) without Docker: its data, the files and commands of its
states, and its multi-pass grade() fed by a simulated world in which any set of parts is done: an untouched
project scores 0, `final` the maximum with the bonus, each part alone its own points, everything but one part
the total minus its points, and the nine combinations of the faults of part 5.

The simulated outputs follow the real tools (dig 9.20, unbound's journal, ssh -v of OpenSSH 10, openssl s_client
of OpenSSL 3.5), several of them read from tests/mock_data/dns/, and are parsed by lib/dns.py.  The DNSKEY, DS and
RRSIG records are built from the keys of Data (the DS with ds_rdata); the signatures themselves are not
verified by the grader, only their key tags count.
"""
import base64
import datetime
import importlib.util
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

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'dns3.py'
_MOCK = _REPO / 'tests' / 'mock_data' / 'dns'

POINTS = {'part1': 14, 'part2': 16, 'part3': 6, 'part4': 16, 'part5': 13}
BONUS = {'bonus': 8}
PARTS = tuple(POINTS) + tuple(BONUS)
FORM_POINTS = {'part1': 2, 'part3': 6}          # what the cheat answers alone give
SIG = "AAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjjKKKKllllMMMMnnnnOOOOpppp QQQQrrrrSSSSttttUUUUvvvvWWWWxxxxYYYYzzzz=="


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('dns3_lab_under_test', _LAB_PATH)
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
def fast_certificates(lab, monkeypatch):
    """The certificate of www.srv.tp computed once: RSA keys cost 0.25 s per instance."""
    ca = lab.generate_ca_pem("ca.tp")
    cert = lab.generate_server_cert_pem(ca[0], ca[1], lab.WWW_SRV)
    monkeypatch.setattr(lab, 'generate_ca_pem', lambda *a, **k: ca)
    monkeypatch.setattr(lab, 'generate_server_cert_pem', lambda *a, **k: cert)


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _with_faults(lab, data, faults):
    """A copy of *data* with the faults of part 5 set to *faults*."""
    d = lab.Data.from_json(data.to_json())
    d.faults = list(faults)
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
# a simulated world: the answers of the servers when the parts in `done` are done
# ---------------------------------------------------------------------------


def _rr(name, rtype, value, ttl=300):
    return f"{dns.fqdn(name)}\t{ttl}\tIN\t{rtype}\t{value}"


def _dig_text(status, flags, qname, qtype, answer=(), authority=()):
    lines = [f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 4242",
             f";; flags: {flags}; QUERY: 1, ANSWER: {len(answer)}, AUTHORITY: {len(authority)}, ADDITIONAL: 1",
             "", ";; QUESTION SECTION:", f";{dns.fqdn(qname)}\t\tIN\t{qtype}"]
    for title, rrs in (('ANSWER', answer), ('AUTHORITY', authority)):
        if rrs:
            lines += ["", f";; {title} SECTION:"] + list(rrs)
    return '\n'.join(lines) + '\n'


def _rrsig(name, covered, tag, signer, labels=2):
    return _rr(name, 'RRSIG', f"{covered} 13 {labels} 300 20270115000000 20261216000000 {tag} {dns.fqdn(signer)} {SIG}")


def _dig_hex(rdata):
    """An SSHFP / TLSA rdata as dig prints it: the hex in upper case, cut in pieces of 56."""
    parts = rdata.split()
    numbers, hexa = parts[:-1], parts[-1].upper()
    return ' '.join(numbers + [hexa[i:i + 56] for i in range(0, len(hexa), 56)])


TIMEOUT = ";; communications error to 10.0.0.1#53: timed out\n;; no servers could be reached\n"
NO_SSHFP = ("debug1: Server host key: ssh-ed25519 SHA256:hB4AvHqLHviSHbhnnIhdAlyAFoR61686g/4VvHlius4\n"
            "No ED25519 host key is known for www.srv.tp and you have requested strict checking.\n"
            "Host key verification failed.\n")


class World:
    """The outputs of the evaluation commands of dns3.py when the parts of *done* are done.

    *repaired*: the families of faults of part 5 repaired ('zone', 'resolver'), both when part5 is done;
    *sshfp_extra*: an SSHFP record matching no key of web published too; *m1_client*: m1 configured
    (default: part4 done).

    Part 2 done another way: *optout*: the policy says ``optout yes``; *former*: the keys of a first policy that
    ns1 still publishes, 'ed25519' (a CSK of algorithm 15) or 'ksk+zsk'; *example_ds*: what the registry
    publishes for example.tp among 'key' (the key in use) and 'other' (a key that ns1 does not serve).
    The bonus stopped on the way, *roll*: 'rollover' (``-rollover`` alone), 'swapped' (the DS too, BIND not told),
    'former' (BIND told about the former key only), 'told' (BIND told, the DS not swapped), 'done'."""

    def __init__(self, lab, data, done=(), repaired=(), sshfp_extra=False, m1_client=None, tlsa_other=False,
                 optout=False, former=None, example_ds=('key',), roll='done'):
        self.lab, self.d, self.done = lab, data, set(done)
        self.repaired = set(repaired) | ({'zone', 'resolver'} if 'part5' in self.done else set())
        self.ip = {m: str(getattr(data.ips, m).ip) for m in (*lab.NET1_MACHINES, *lab.NET2_MACHINES)}
        self.by_ip = {v: k for k, v in self.ip.items()}
        self.sshfp_extra, self.tlsa_other = sshfp_extra, tlsa_other
        self.m1_client = ('part4' in self.done) if m1_client is None else m1_client
        # the key BIND creates on ns1 for example.tp (part 2), the successor of roll.tp's key (bonus)
        tags = {data.tag(name) for name in lab.KEY_NAMES}
        self.example_key = dns.new_ecdsa_key(tags)
        self.new_roll_key = dns.new_ecdsa_key(tags)
        self.optout, self.example_ds, self.roll = optout, tuple(example_ds), roll
        self.former_keys = {
            None: [],
            'ed25519': [f"257 3 15 {base64.b64encode(bytes(range(32))).decode()}"],
            'ksk+zsk': [self.dnskey(dns.new_ecdsa_key(tags)), "256" + self.dnskey(dns.new_ecdsa_key(tags))[3:]],
        }[former]
        self.web_keys = (_MOCK / 'ssh_host_keys.pub').read_text()

    def dnskey(self, key):
        return dns.dnskey_rdata_from_public(key['public'])

    def __call__(self, machine, command, step):
        if command.startswith('if pgrep -x unbound'):
            return 'reference-up\n', 0
        if command.startswith('journalctl -u unbound') and 'validation failure' in command:
            return self.unbound_log(), 0
        if command.startswith("grep -l '^DSPublish:'"):
            told = {'ns1': self.dnskey(self.example_key) if 'part2' in self.done else None,
                    'ns6': {'done': self.dnskey(self.new_roll_key), 'told': self.dnskey(self.new_roll_key),
                            'former': self.d.dnskey('roll')}.get(self.roll) if 'bonus' in self.done else None}[machine]
            zone = {'ns1': self.lab.DOMAIN, 'ns6': self.lab.ROLL}[machine]
            assert f"/K{zone}.+*.state" in command
            return (f"{self.lab.KEY_DIR}/K{zone}.+013+{dns.keytag_of(told):05d}.state\n" if told else ''), 0
        if command.startswith('cat /etc/ssh/ssh_host_'):
            return self.web_keys, 0
        if command.startswith('timeout 15 ssh -v'):
            return self.ssh(machine), 255
        if 'openssl s_client' in command and 'dane_tlsa' in command:
            if 'part4' in self.done:
                return (_MOCK / 'openssl_dane_ok.txt').read_text(), 0
            return 'no TLSA record\n', 0
        if command.startswith('dig '):
            return self.dig(machine, command)
        return '', 0

    def unbound_log(self):
        if 'part1' not in self.done:
            return ''
        return (f"Dec 19 15:00:01 resolver unbound[236]: [236:0] info: validation failure <www.{self.lab.BOGUS}. A IN>: "
                f"No DNSKEY record from {self.ip['tld']} for key {self.lab.BOGUS}. while building chain of trust\n")

    def ssh(self, machine):
        trusted = 'part4' in self.done if machine == 'h1' else self.m1_client
        if trusted:
            return (_MOCK / 'ssh_verify_secure.txt').read_text()
        if 'part4' in self.done:
            return (_MOCK / 'ssh_verify_insecure.txt').read_text()
        return NO_SSHFP

    # -- dig -----------------------------------------------------------------------------

    def dig(self, machine, command):
        words = shlex.split(command.replace(' 2>&1', ''))
        server = next(w[1:] for w in words if w.startswith('@'))
        rest = words[words.index('@' + server) + 1:]
        qname, qtype = rest[0], (rest[1] if len(rest) > 1 else 'A')
        result = self.answer(machine, server, dns.owner_key(qname), qtype.upper(), '+dnssec' in words, '+cd' in words)
        if result == 'timeout':
            return TIMEOUT, 9
        status, flags, answer, authority = result
        return _dig_text(status, flags, qname, qtype.upper(), answer, authority), 0

    def answer(self, src, server, qname, qtype, dnssec, cd):
        target = 'reference' if server == '127.0.0.1' and src in ('h1', 'h2') else self.by_ip.get(server)
        if target == 'resolver':
            return self.resolver(qname, dnssec, cd)
        if target == 'ns1':
            return self.ns1(qname, qtype)
        if target == 'tld':
            return self.tld(qname, qtype)
        if target == 'reference':
            return self.reference(qname, qtype)
        if target == 'oldres':
            return self.oldres(qname)
        if target == 'ns6':
            return self.ns6(qname, qtype)
        return 'timeout'

    def resolver(self, qname, dnssec, cd):
        lab, d = self.lab, self.d
        validating = 'part1' in self.done
        ad = 'qr rd ra ad' if validating else 'qr rd ra'
        if qname == f"www.{lab.PARTNER}":
            rrs = [_rr(qname, 'A', d.partner_www)] + ([_rrsig(qname, 'A', d.tag('partner'), lab.PARTNER, 3)]
                                                     if dnssec else [])
            return ('NOERROR', ad, rrs, [])
        if qname == f"www.{lab.BOGUS}":
            if validating and not cd:
                return ('SERVFAIL', 'qr rd ra', [], [])
            return ('NOERROR', 'qr rd ra cd' if cd else 'qr rd ra', [_rr(qname, 'A', d.bogus_www)], [])
        if qname == f"www.{lab.PLAIN}":
            return ('NOERROR', 'qr rd ra', [_rr(qname, 'A', d.plain_www)], [])
        if qname.endswith(f".{lab.PARTNER}"):
            return ('NXDOMAIN', ad, [], [_rr(lab.PARTNER, 'SOA', f"ns.{lab.PARTNER}. hostmaster.{lab.PARTNER}. 1 3600 "
                                                                f"900 604800 300")])
        return ('SERVFAIL', 'qr rd ra', [], [])

    def ns1(self, qname, qtype):
        lab, d, dom = self.lab, self.d, self.lab.DOMAIN
        signed = 'part2' in self.done
        tag = dns.keytag_of(self.dnskey(self.example_key))
        soa = [_rr(dom, 'SOA', f"ns1.{dom}. hostmaster.{dom}. {d.serial} 3600 900 604800 300")]
        if qname == dom and qtype == 'DNSKEY':
            if not signed:
                return ('NOERROR', 'qr aa', [], soa)
            return ('NOERROR', 'qr aa', [_rr(dom, 'DNSKEY', key, 3600)
                                         for key in (self.dnskey(self.example_key), *self.former_keys)]
                    + [_rrsig(dom, 'DNSKEY', tag, dom)], [])
        if qname == dom and qtype == 'NSEC3PARAM':
            return ('NOERROR', 'qr aa', [_rr(dom, 'NSEC3PARAM', '1 0 0 -')], []) if signed else ('NOERROR', 'qr aa',
                                                                                                [], soa)
        if qname == f"www.{dom}":
            rrs = [_rr(qname, 'A', d.example_www)] + ([_rrsig(qname, 'A', tag, dom, 3)] if signed else [])
            return ('NOERROR', 'qr aa', rrs, [])
        # the flags of NSEC3PARAM stay at 0 with opt-out, those of the NSEC3 records do not (seen on BIND 9.20)
        authority = soa + ([f"AN4PIJ71DV8VL17AACID3IJV5OPVIQ93.{dom}.\t300\tIN\tNSEC3\t1 {int(self.optout)} 0 - "
                            f"21M3KS3NSMVU76CS8IAO0QCS8J7BEO6I NS SOA RRSIG DNSKEY NSEC3PARAM TYPE65534"]
                           if signed else [])
        return ('NXDOMAIN', 'qr aa', [], authority)

    def tld(self, qname, qtype):
        lab, d = self.lab, self.d
        if qtype == 'DS' and qname == lab.DOMAIN:
            published = {'key': self.dnskey(self.example_key), 'other': d.dnskey('other')}
            return ('NOERROR', 'qr aa', [_rr(qname, 'DS', dns.ds_rdata(qname, published[which]))
                                         for which in self.example_ds if 'part2' in self.done], [])
        if qtype == 'DS' and qname == lab.ROLL:
            swapped = 'bonus' in self.done and self.roll not in ('rollover', 'told')
            key = self.dnskey(self.new_roll_key) if swapped else d.dnskey('roll')
            return ('NOERROR', 'qr aa', [_rr(qname, 'DS', dns.ds_rdata(qname, key))], [])
        return ('NOERROR', 'qr aa', [], [])

    def reference(self, qname, qtype):
        """The probes' own validating resolvers: the end-to-end resolutions."""
        lab, d = self.lab, self.d
        if qname.endswith(f".{lab.DOMAIN}"):
            secure = 'part2' in self.done and 'key' in self.example_ds
            if 'part2' in self.done and self.example_ds == ('other',):
                return ('SERVFAIL', 'qr rd ra', [], [])
            if qname == f"www.{lab.DOMAIN}":
                return ('NOERROR', 'qr rd ra ad' if secure else 'qr rd ra', [_rr(qname, 'A', d.example_www)], [])
            return ('NXDOMAIN', 'qr rd ra ad' if secure and not self.optout else 'qr rd ra', [], [])
        if qname == lab.WWW_SRV and qtype == 'SSHFP':
            rrs = []
            if 'part4' in self.done:
                ed25519 = next(line for line in self.web_keys.splitlines() if line.startswith('ssh-ed25519'))
                rrs = [_rr(qname, 'SSHFP', _dig_hex(r)) for r in dns.sshfp_rdatas(ed25519)]
                if self.sshfp_extra:
                    rrs.append(_rr(qname, 'SSHFP', _dig_hex('4 2 ' + '0' * 64)))
            return ('NOERROR', 'qr rd ra ad', rrs, [])
        if qname == lab.TLSA_OWNER:
            if 'part4' not in self.done:
                return ('NXDOMAIN', 'qr rd ra ad', [], [])
            value = '3 1 1 ' + '0' * 64 if self.tlsa_other else dns.tlsa_rdata(d.web_cert_pem)
            return ('NOERROR', 'qr rd ra ad', [_rr(qname, 'TLSA', _dig_hex(value))], [])
        if qname == f"www.{lab.OLDSITE}":
            if 'zone' in self.repaired:
                return ('NOERROR', 'qr rd ra ad', [_rr(qname, 'A', d.oldsite_www)], [])
            return ('SERVFAIL', 'qr rd ra', [], [])
        if qname == f"www.{lab.ROLL}":
            return ('NOERROR', 'qr rd ra ad', [_rr(qname, 'A', d.roll_www)], [])
        return ('SERVFAIL', 'qr rd ra', [], [])

    def oldres(self, qname):
        """oldres with its drawn fault until repaired, and the zone of oldsite.tp bogus until repaired."""
        lab, d = self.lab, self.d
        fault = None if 'resolver' in self.repaired else d.resolver_fault
        zone_ok = 'zone' in self.repaired
        servfail = ('SERVFAIL', 'qr rd ra', [], [])
        values = {f"www.{lab.PARTNER}": d.partner_www, f"www.{lab.BOGUS}": d.bogus_www,
                  f"www.{lab.OLDSITE}": d.oldsite_www}
        secure = {f"www.{lab.PARTNER}": True, f"www.{lab.BOGUS}": False, f"www.{lab.OLDSITE}": zone_ok}
        if qname not in values or fault == 'stale_anchor':
            return servfail
        answer = [_rr(qname, 'A', values[qname])]
        if fault == 'domain_insecure':
            return ('NOERROR', 'qr rd ra', answer, [])
        if secure[qname]:
            return ('NOERROR', 'qr rd ra ad', answer, [])
        if fault == 'permissive':
            return ('NOERROR', 'qr rd ra', answer, [])
        return servfail

    def ns6(self, qname, qtype):
        lab, d = self.lab, self.d
        if qname != lab.ROLL or qtype != 'DNSKEY':
            return ('NOERROR', 'qr aa', [], [])
        rrs = [_rr(qname, 'DNSKEY', d.dnskey('roll'), 60), _rrsig(qname, 'DNSKEY', d.tag('roll'), lab.ROLL)]
        if 'bonus' in self.done:
            new = self.dnskey(self.new_roll_key)
            rrs += [_rr(qname, 'DNSKEY', new, 60), _rrsig(qname, 'DNSKEY', dns.keytag_of(new), lab.ROLL)]
        return ('NOERROR', 'qr aa', rrs, [])


def _answers_of(grade, states):
    answers = {}
    for state in states:
        answers.update(grade.get_cheat_answers(state) or {})
    return answers


def _simulate(lab, data, outputs, answers=('final',)):
    """Multi-pass grade() like run_tests(); *answers*: the states whose cheat answers fill the forms."""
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
            grade._answers = _answers_of(grade, answers)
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


def _states_of(parts):
    return tuple(f"solve_{p}" for p in parts if p in FORM_POINTS)


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json()
        assert again.faults == data.faults and again.nsec_chain == data.nsec_chain
        assert again.root_anchor == data.root_anchor

    def test_draws(self, lab, fast_certificates):
        """Over many instances: distinct key tags, decoys / hidden label / code word as specified, one fault
        per family and every fault seen, the addresses outside the network of the course's examples."""
        doc = IPv4Network("192.0.2.0/24")
        seen_faults, seen_counts = set(), set()
        for _ in range(150):
            d = _new_data(lab)
            tags = [d.tag(name) for name in lab.KEY_NAMES]
            assert len(set(tags)) == len(tags)
            assert int(d.bogus_ds.split()[0]) not in tags
            assert d.faults[0] in lab.FAULTS_ZONE and d.faults[1] in lab.FAULTS_RESOLVER
            seen_faults.update(d.faults)
            assert lab.DECOYS_MIN <= len(d.decoys) <= lab.DECOYS_MAX and len(set(d.decoys)) == len(d.decoys)
            assert len(d.decoy_ips) == len(d.decoys)
            assert re.fullmatch(r'[a-z]{10}', d.hidden_label)
            assert d.hidden_label not in (*d.decoys, 'www', 'mail', 'ns')
            assert re.fullmatch(r'[a-z]+-[0-9a-f]{6}', d.code_word)
            labels = d.partner_labels
            assert labels == sorted(labels) and len(labels) == len(d.decoys) + 4
            assert d.nsec_chain[0] == lab.PARTNER and len(d.nsec_chain) == len(d.decoys) + 5
            seen_counts.add(len(d.nsec_chain))
            values = [d.partner_www, d.partner_mail, d.bogus_www, d.plain_www, *d.decoy_ips, d.example_www,
                      d.example_mail, d.oldsite_www, d.oldsite_mail, d.roll_www]
            assert len(set(values)) == len(values)
            assert all(IPv4Address(v) not in doc for v in values)
            assert 0 < d.serial < 2 ** 32
        assert seen_faults == set(lab.FAULTS)
        assert seen_counts == set(range(lab.DECOYS_MIN + 5, lab.DECOYS_MAX + 6))

    def test_two_instances_differ(self, lab, fast_certificates):
        a, b = _new_data(lab), _new_data(lab)
        assert a.code_word != b.code_word and a.hidden_label != b.hidden_label
        assert (a.registry_secret, a.dane_secret, a.oldsite_secret, a.roll_secret) != (
            b.registry_secret, b.dane_secret, b.oldsite_secret, b.roll_secret)
        assert all(a.dnskey(name) != b.dnskey(name) for name in lab.KEY_NAMES)

    def test_the_certificate_of_web(self, lab, data):
        tlsa = dns.tlsa_rdata(data.web_cert_pem)
        assert re.fullmatch(r'3 1 1 [0-9a-f]{64}', tlsa)
        assert 'BEGIN' in data.web_key_pem and 'PRIVATE KEY' in data.web_key_pem


# ---------------------------------------------------------------------------
# topology and states
# ---------------------------------------------------------------------------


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
        for m in ('m1', 'resolver', 'ns1', 'web', 'legacy', 'oldres', 'ns6', 'm2'):
            assert ns._machine_specs[m].get('allow_connection', True) is not False


class TestStates:
    def test_initial_signed_zones(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        root = _files(ops, 'root')
        assert root[lab.NAMED_ROOT_HINTS] == lab.NO_HINT_ZONE
        assert f"tp.\tIN\tDS\t{data.ds('tld', 'tp')}" in root[f"{lab.ZONE_DIR}/db.root"]
        assert 'dnssec-policy "lab";' in root[lab.NAMED_LOCAL]
        tld = _files(ops, 'tld')
        tp = tld[f"{lab.ZONE_DIR}/db.tp"]
        for zone, key in ((lab.PARTNER, 'partner'), (lab.SRV, 'srv'), (lab.ROLL, 'roll')):
            assert f"{zone}.\tIN\tDS\t{data.ds(key, zone)}" in tp
        assert f"{lab.BOGUS}.\tIN\tDS\t{data.bogus_ds}" in tp
        assert f"{lab.PLAIN}.\tIN\tDS" not in tp and f"{lab.DOMAIN}.\tIN\tDS" not in tp
        assert f"ns1.{lab.DOMAIN}.\tIN\tA\t{ns.ip('ns1')}" in tp
        conf = tld[lab.NAMED_LOCAL]
        for grant in (f"grant {lab.KEY_REGISTRY} subdomain {lab.DOMAIN}. NS DS A",
                      f"grant {lab.KEY_OLDSITE} subdomain {lab.OLDSITE}. NS DS A",
                      f"grant {lab.KEY_ROLL} subdomain {lab.ROLL}. NS DS A",
                      f"grant {lab.KEY_DANE} subdomain {lab.SRV}. SSHFP TLSA"):
            assert grant in conf
        assert conf.count('dnssec-policy "lab";') == 3                  # tp., partner.tp, srv.tp
        # the keys of the signed zones, with their .state (adopted by dnssec-policy)
        for machine, zone, key in (('root', '.', 'root'), ('tld', 'tp', 'tld'), ('tld', lab.PARTNER, 'partner'),
                                   ('tld', lab.SRV, 'srv'), ('ns6', lab.ROLL, 'roll')):
            base = f"{lab.KEY_DIR}/{dns.bind_key_basename(zone, 13, data.tag(key))}"
            files = _files(ops, machine)
            assert {f"{base}.key", f"{base}.private", f"{base}.state"} <= set(files), (machine, zone)
            assert data.dnskey(key) in files[f"{base}.key"]
        # partner.tp: the decoys and the hidden name with the code word
        partner = tld[f"{lab.ZONE_DIR}/db.{lab.PARTNER}"]
        assert f'{data.hidden_label}\tIN\tTXT\t"{data.code_word}"' in partner
        assert all(f"{label}\tIN\tA\t" in partner for label in data.decoys)
        # ns1: example.tp unsigned, no policy, no key
        ns1 = _files(ops, 'ns1')
        assert 'dnssec-policy' not in ns1[lab.NAMED_LOCAL] and data.example_www in ns1[lab.EXAMPLE_FILE]
        assert not any('/K' in path for path in ns1)
        # roll.tp: the fast policy, TTLs within its max-zone-ttl
        ns6 = _files(ops, 'ns6')
        assert 'dnssec-policy "fast"' in ns6[lab.NAMED_LOCAL] and 'parent-ds-ttl 60;' in ns6[lab.NAMED_LOCAL]
        assert ns6[lab.ROLL_FILE].startswith(f"$ORIGIN {lab.ROLL}.\n$TTL 60\n")

    def test_initial_resolvers_and_clients(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        resolver = _files(ops, 'resolver')
        assert 'trust-anchor' not in resolver[lab.UNBOUND_CONF]
        assert f"access-control: {data.nets.net1} allow" in resolver[lab.UNBOUND_CONF]
        assert resolver[lab.ANCHOR_HOME] == data.root_anchor and resolver[lab.SHARED_ANCHOR] == data.root_anchor
        assert 'static-key 257 3 13' in resolver[lab.ANCHOR_BIND]
        assert any(lab.UNBOUND_IANA_ANCHOR in c for c in _cmds(ops, 'resolver'))
        assert _files(ops, 'm1')[lab.ANCHOR_HOME] == data.root_anchor
        assert _files(ops, 'm1')['/etc/resolv.conf'] == f"nameserver {ns.ip('resolver')}\n"
        assert _files(ops, 'm2')['/etc/resolv.conf'] == f"nameserver {ns.ip('isp')}\n"
        for probe in lab.PROBES:
            assert _files(ops, probe)['/etc/resolv.conf'] == "nameserver 127.0.0.1\noptions trust-ad\n"
        for m in lab.REFERENCE_MACHINES:
            files = _files(ops, m)
            assert f'trust-anchor-file: "{lab.REFERENCE_ANCHOR}"' in files[lab.REFERENCE_UNBOUND_CONF]
            assert files[lab.REFERENCE_ANCHOR] == data.root_anchor
            assert any(c.startswith('if pgrep -x unbound') for c in _cmds(ops, m))
        isp = _files(ops, 'isp')[lab.REFERENCE_UNBOUND_CONF]
        assert f"interface: {ns.ip('isp')}" in isp
        assert f"access-control: {data.nets.net1} allow" in isp and f"access-control: {data.nets.net2} allow" in isp

    def test_initial_web(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        cmds = ' '.join(_cmds(ops, 'web'))
        assert 'rm -f /etc/ssh/ssh_host_*' in cmds and 'ssh-keygen -A' in cmds and 'systemctl start nginx' in cmds
        files = _files(ops, 'web')
        assert files[lab.WEB_CERT] == data.web_cert_pem and files[lab.WEB_KEY] == data.web_key_pem
        assert 'listen 443 ssl' in files[lab.WEB_SITE] and lab.WEB_CERT in files[lab.WEB_SITE]

    @pytest.mark.parametrize('zone_fault', ('ds_mismatch', 'expired_sigs', 'missing_dnskey'))
    @pytest.mark.parametrize('resolver_fault', ('stale_anchor', 'domain_insecure', 'permissive'))
    def test_initial_faults(self, lab, data, tmp_pub_dir, zone_fault, resolver_fault):
        d = _with_faults(lab, data, (zone_fault, resolver_fault))
        ns = lab.NetScheme(data=d, running_lab_name=_running_name())
        ops = _state_ops(ns, 'initial')
        tp = _files(ops, 'tld')[f"{lab.ZONE_DIR}/db.tp"]
        published = d.ds('other' if zone_fault == 'ds_mismatch' else 'oldsite', lab.OLDSITE)
        assert f"{lab.OLDSITE}.\tIN\tDS\t{published}" in tp
        legacy = _files(ops, 'legacy')
        base = f"{lab.LEGACY_KEY_DIR}/{dns.bind_key_basename(lab.OLDSITE, 13, d.tag('oldsite'))}"
        assert {f"{base}.key", f"{base}.private"} <= set(legacy) and f"{base}.state" not in legacy
        assert legacy[lab.NAMED_LOCAL].count(lab.OLDSITE_SIGNED) == 1
        sign = next(c for c in _cmds(ops, 'legacy') if 'dnssec-signzone' in c)
        assert ('-P -s ' in sign) == (zone_fault == 'expired_sigs')
        assert ("$4 != \"DNSKEY\"" in sign) == (zone_fault == 'missing_dnskey')
        assert '-S -z -K' in sign and '-O full' in sign
        oldres = _files(ops, 'oldres')
        anchor = oldres[lab.ANCHOR_FILE]
        assert (anchor == d.root_anchor) == (resolver_fault != 'stale_anchor')
        assert ('domain-insecure: "tp"' in oldres[lab.OLDRES_DROPIN]) == (resolver_fault == 'domain_insecure')
        assert ('val-permissive-mode: yes' in oldres[lab.OLDRES_DROPIN]) == (resolver_fault == 'permissive')
        assert 'trust-anchor-file' in oldres[lab.OLDRES_CONF]

    def test_each_solve_state_touches_its_machines(self, lab, ns):
        expected = {'solve_part1': {'resolver'}, 'solve_part2': {'ns1'}, 'solve_part3': set(),
                    'solve_part4': {'web', 'm1'}, 'solve_part5': {'legacy', 'oldres'}, 'solve_bonus': {'ns6'}}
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
        assert seen >= 9

    def test_solution_files(self, lab, ns, data):
        ops = _state_ops(ns, 'final')
        resolver = _files(ops, 'resolver')
        assert f'trust-anchor-file: "{lab.ANCHOR_FILE}"' in resolver[lab.UNBOUND_CONF]
        assert 'val-log-level: 2' in resolver[lab.UNBOUND_CONF] and resolver[lab.ANCHOR_FILE] == data.root_anchor
        ns1 = _files(ops, 'ns1')[lab.NAMED_LOCAL]
        assert 'nsec3param iterations 0 optout no salt-length 0;' in ns1 and 'dnssec-policy "standard";' in ns1
        ds_script = next(c for c in _cmds(ops, 'ns1') if 'dnssec-dsfromkey' in c)
        assert f"hmac-sha256:{lab.KEY_REGISTRY}:{data.registry_secret}" in ds_script
        assert f"rndc dnssec -checkds published {lab.DOMAIN}" in ds_script
        web = ' '.join(_cmds(ops, 'web'))
        assert dns.tlsa_rdata(data.web_cert_pem) in web and f"hmac-sha256:{lab.KEY_DANE}:{data.dane_secret}" in web
        assert 'ssh-keygen -r www.srv.tp.' in web
        m1 = _files(ops, 'm1')
        assert m1['/etc/resolv.conf'] == f"nameserver {ns.ip('isp')}\noptions trust-ad\n"
        assert m1[lab.SSH_DNS_CONF] == "VerifyHostKeyDNS yes\n"
        legacy = ' '.join(_cmds(ops, 'legacy'))
        assert '-P' not in legacy.split() and data.ds('oldsite', lab.OLDSITE) in legacy
        oldres = _files(ops, 'oldres')
        assert oldres[lab.ANCHOR_FILE] == data.root_anchor
        assert 'domain-insecure' not in oldres[lab.OLDRES_DROPIN] and 'permissive' not in oldres[lab.OLDRES_DROPIN]
        roll = ' '.join(_cmds(ops, 'ns6'))
        assert f"OLD={data.tag('roll')}" in roll and 'rndc dnssec -rollover -key $OLD $Z' in roll
        assert f"hmac-sha256:{lab.KEY_ROLL}:{data.roll_secret}" in roll and 'withdrawn' in roll
        assert any(op_timeout >= 200 for op_timeout in self._timeouts(ns, 'solve_bonus'))

    @staticmethod
    def _timeouts(ns, state):
        ops = _state_ops(ns, state)
        return [getattr(op, 'timeout', 0) or 0 for op_list in ops.values() for op in op_list]


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


class TestGrading:
    def test_maximum(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, PARTS))
        assert _totals(grade) == (sum(POINTS.values()), sum(BONUS.values())), _lost(grade)
        assert _part_totals(grade) == {**POINTS, **BONUS}

    def test_untouched(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data), answers=())
        assert _totals(grade) == (0, 0), {t: g for t, g in _grades(grade).items() if g[0]}

    def test_untouched_with_the_answers_scores_the_forms_only(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data), answers=('final',))
        assert _totals(grade) == (sum(FORM_POINTS.values()), 0)
        assert {t for t, (g, _m) in _grades(grade).items() if g} == {'q_root_keytag', 'q_code_word', 'q_names'}

    @pytest.mark.parametrize('part', PARTS)
    def test_each_part_alone(self, lab, data, tmp_pub_dir, part):
        grade = _simulate(lab, data, World(lab, data, {part}), answers=_states_of({part}))
        expected = {**POINTS, **BONUS}[part]
        assert _part_totals(grade)[part] == expected, _lost(grade)
        assert sum(_totals(grade)) == expected, {t: g for t, g in _grades(grade).items() if g[0]}

    @pytest.mark.parametrize('part', PARTS)
    def test_everything_but_one_part(self, lab, data, tmp_pub_dir, part):
        done = set(PARTS) - {part}
        grade = _simulate(lab, data, World(lab, data, done), answers=_states_of(done))
        total = sum(POINTS.values()) + sum(BONUS.values())
        assert sum(_totals(grade)) == total - {**POINTS, **BONUS}[part], _lost(grade)
        assert _part_totals(grade)[part] == 0

    @pytest.mark.parametrize('zone_fault', ('ds_mismatch', 'expired_sigs', 'missing_dnskey'))
    @pytest.mark.parametrize('resolver_fault', ('stale_anchor', 'domain_insecure', 'permissive'))
    def test_the_faults_of_part5(self, lab, data, tmp_pub_dir, zone_fault, resolver_fault):
        """Every combination: 0 untouched, 13 repaired, and each family repaired alone its own element."""
        d = _with_faults(lab, data, (zone_fault, resolver_fault))
        cases = {(): 0, ('zone',): 5, ('resolver',): 5, ('zone', 'resolver'): 13}
        for repaired, points in cases.items():
            grade = _simulate(lab, d, World(lab, d, repaired=repaired), answers=())
            assert _part_totals(grade)['part5'] == points, (repaired, _grades(grade))
            assert sum(_totals(grade)) == points

    def test_an_sshfp_record_of_another_key(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, PARTS, sshfp_extra=True))
        assert _lost(grade) == {'sshfp_published'}

    def test_another_tlsa_that_dane_accepts(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, PARTS, tlsa_other=True))
        assert _lost(grade) == set()

    def test_m1_not_configured(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, World(lab, data, PARTS, m1_client=False))
        assert _lost(grade) == {'client_m1'}

    def test_opt_out_is_refused(self, lab, data, tmp_pub_dir):
        """``optout yes``: `1 0 0 -` in NSEC3PARAM all the same, `1 1 0 -` in the NSEC3 records, and no `ad` on the
        NXDOMAIN (RFC 5155, 9.2)."""
        grade = _simulate(lab, data, World(lab, data, PARTS, optout=True))
        assert _lost(grade) == {'nsec3', 'nx_validated2'}

    @pytest.mark.parametrize('former', ('ed25519', 'ksk+zsk'))
    def test_the_keys_of_a_former_policy_still_published(self, lab, data, tmp_pub_dir, former):
        """A policy corrected after the zone was signed: BIND keeps the former keys published for hours, one of them
        a second 257 key, and the DS of the key in use is the right one."""
        world = World(lab, data, PARTS, former=former)
        served = [line for line in world.dig('h1', f"dig @{world.ip['ns1']} {lab.DOMAIN} DNSKEY")[0].splitlines()
                  if re.search(r'\bDNSKEY\s257\b', line)]
        assert len(served) == 2
        assert _lost(_simulate(lab, data, world)) == set()

    def test_a_second_ds_that_matches_no_key(self, lab, data, tmp_pub_dir):
        """One DS that matches is enough for a resolver, so for the grade (a rollover by double DS has two)."""
        assert _lost(_simulate(lab, data, World(lab, data, PARTS, example_ds=('other', 'key')))) == set()

    def test_the_ds_of_another_key(self, lab, data, tmp_pub_dir):
        """The zone is bogus, and BIND was told of a DS that the registry does not publish."""
        for former in (None, 'ed25519'):
            grade = _simulate(lab, data, World(lab, data, PARTS, example_ds=('other',), former=former))
            assert _lost(grade) == {'ds_published', 'chain_validated', 'nx_validated2', 'checkds'}

    def test_checkds_without_a_ds_at_the_registry(self, lab, data, tmp_pub_dir):
        """``rndc dnssec -checkds published`` writes DSPublish: without asking the registry."""
        world = World(lab, data, PARTS, example_ds=())
        assert world('ns1', f"grep -l '^DSPublish:' {lab.KEY_DIR}/K{lab.DOMAIN}.+*.state", 1)[0]
        assert _lost(_simulate(lab, data, world)) == {'ds_published', 'chain_validated', 'nx_validated2', 'checkds'}

    @pytest.mark.parametrize('roll, lost', (
        ('rollover', {'ds_swapped', 'still_validated'}),    # the new key alone, its DS nowhere
        ('swapped', {'still_validated'}),                   # the DS changed, BIND never told
        ('former', {'still_validated'}),                    # BIND told of the DS of the key that leaves
        ('told', {'ds_swapped', 'still_validated'}),        # BIND told of a DS that the registry does not publish
        ('done', set()),
    ))
    def test_a_rollover_stopped_on_the_way(self, lab, data, tmp_pub_dir, roll, lost):
        assert _lost(_simulate(lab, data, World(lab, data, PARTS, roll=roll))) == lost

    def test_wrong_answers(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        grade = lab.Grade(net_scheme=ns)
        grade._default_language = lab.default_language
        grade.grade()
        forms = {q.question_hash: q for q in grade.get_questions_ordered() if '@@{' in str(q.description)}
        answers = {}
        for h, q in forms.items():
            if 'root_keytag' in str(q.description):
                answers[h] = {'root_keytag': str((data.tag('root') + 1) % 65536)}
            else:
                answers[h] = {'code_word': data.code_word[:-1], 'names': str(len(data.nsec_chain) + 1)}
        grade.reset_before_grade()
        grade._answers = answers
        grade.grade()
        assert {t for t, (g, _m) in _grades(grade).items() if g} == set()


class TestHelpers:
    def test_ds_published_tags(self, lab):
        out = "/var/cache/bind/Kexample.tp.+013+04242.state\n/var/lib/bind/Kexample.tp.+013+61000.state\n"
        assert dns.ds_published_tags(out) == {4242, 61000}
        assert dns.ds_published_tags('') == set()

    def test_rrsig_tags(self, lab):
        out = _dig_text('NOERROR', 'qr aa', 'roll.tp', 'DNSKEY', [
            _rr('roll.tp', 'DNSKEY', '257 3 13 AAAA'), _rrsig('roll.tp', 'DNSKEY', 18109, 'roll.tp'),
            _rrsig('roll.tp', 'SOA', 64677, 'roll.tp')])
        assert dns.rrsig_tags(dns.parse_dig(out), 'DNSKEY') == {18109}

    def test_validation_failures(self, lab):
        """The journal of a real unbound (val-log-level 2): five failures of bogus.tp, two of example.tp."""
        log = (_MOCK / 'journalctl_unbound.txt').read_text()
        assert len(dns.unbound_validation_failures(log, 'bogus.tp')) == 5
        assert len(dns.unbound_validation_failures(log, 'example.tp')) == 2
        assert dns.unbound_validation_failures(log, 'partner.tp') == []

    def test_the_nsec_chain_is_in_canonical_order(self, lab, data):
        d = lab.Data.from_json(data.to_json())
        d.decoys, d.hidden_label = ['api', 'api2', 'b-1', 'zz'], 'abcdefghij'
        assert d.partner_labels == ['abcdefghij', 'api', 'api2', 'b-1', 'mail', 'ns', 'www', 'zz']

    def test_ssh_commands(self, lab):
        forced = dns.ssh_dns_verify_cmd('www.srv.tp', verify=True)
        own = dns.ssh_dns_verify_cmd('www.srv.tp', verify=False)
        assert 'VerifyHostKeyDNS=yes' in forced and 'StrictHostKeyChecking=yes' in forced
        assert 'VerifyHostKeyDNS' not in own and 'StrictHostKeyChecking' not in own
        for cmd in (forced, own):
            assert 'UserKnownHostsFile=/dev/null' in cmd and 'BatchMode=yes' in cmd


MOCK = _REPO / 'tests' / 'mock_data' / 'dns3'
#: the run of live_review.py → the parts it fills (tests/mock_data/dns3/<run>.json)
CAPTURED_RUNS = {'untouched': (), 'final': PARTS, 'solve_part1': ('part1',), 'solve_part2': ('part2',),
                 'solve_part3': ('part3',), 'solve_part4': ('part4',), 'solve_part5': ('part5',),
                 'solve_bonus': ('bonus',)}


class TestReplay:
    """The outputs the grader read on real projects (Podman engine, base13 / init13 1.55), replayed through the
    multi-pass grade() with the cheat answers of the state of the run: {"data", "outputs": {"<machine> <step>":
    {"<command>": [stdout, exit code]}}, "total"}."""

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
        grade = _simulate(lab, data, output, answers=() if run == 'untouched' else (run,))
        filled = CAPTURED_RUNS[run]
        expected = {part: ({**POINTS, **BONUS}[part] if part in filled else 0) for part in PARTS}
        assert _part_totals(grade) == expected, _lost(grade)
        assert list(_totals(grade)) == captured['total']

    @pytest.mark.parametrize('machine, old, new, lost', (
        # the NSEC3 records of a zone signed with ``optout yes``, as BIND 9.20 wrote them
        ('h1', ' NSEC3 1 0 0 - ', ' NSEC3 1 1 0 - ', {'nsec3'}),
        # the DS of roll.tp swapped without ``rndc dnssec -checkds``: no DSPublish: line in any .state file
        ('ns6', None, '', {'still_validated'}),
        # nothing told on ns1
        ('ns1', None, '', {'checkds'}),
    ))
    def test_final_with_one_output_changed(self, lab, tmp_pub_dir, machine, old, new, lost):
        data, output, _captured = self._replay(lab, 'final')
        changed = []

        def altered(m, command, step):
            out, code = output(m, command, step)
            if m == machine and (old in out if old else command.startswith("grep -l '^DSPublish:'")):
                changed.append(command)
                out = out.replace(old, new) if old else new
            return out, code

        grade = _simulate(lab, data, altered, answers=('final',))
        assert len(changed) == 1 and _lost(grade) == lost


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

    def test_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = self._grade(lab, data)
        forms = [q for q in grade.get_questions_ordered() if '@@{' in str(q.description)]
        assert len(forms) == 2
        final = grade.get_cheat_answers('final')
        assert set(final) == {q.question_hash for q in forms}
        for state, field_name in (('solve_part1', 'root_keytag'), ('solve_part3', 'code_word')):
            answers = grade.get_cheat_answers(state)
            assert len(answers) == 1 and field_name in str(answers)
        assert str(data.tag('root')) in str(final) and data.code_word in str(final)
        assert str(len(data.nsec_chain)) in str(grade.get_cheat_answers('solve_part3'))

    def test_the_course_is_the_same_for_every_instance(self, lab, fast_certificates, tmp_pub_dir):
        a, b = _new_data(lab), _new_data(lab)
        na = lab.NetScheme(data=a, running_lab_name=_running_name())
        nb = lab.NetScheme(data=b, running_lab_name=_running_name())
        for lang in ('fr', 'en'):
            ta, tb = str(na.informations.resolve(lang)), str(nb.informations.resolve(lang))
            assert ta == tb
            for value in (a.code_word, a.hidden_label, a.registry_secret, a.example_www, a.oldsite_www,
                          str(a.nets.net1), a.dnskey('root').split()[-1]):
                if value not in tb:
                    assert value not in ta
