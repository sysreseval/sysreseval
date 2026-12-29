"""Unit tests of lib/dns.py on fixtures captured on BIND 9.18.49, unbound 1.17.1, kdig 3.2.6 and
stubby 0.3.0 (tests/mock_data/dns/): dig / kdig / nsupdate parsers, DNSSEC maths (key tags and DS
digests checked against dnssec-dsfromkey), BIND key files, configuration parsers (named.conf,
unbound.conf, stubby.yml, Firefox), logs, rndc outputs and the renderers; and, for dns2 / dns3 / dns4,
on fixtures of the Debian 13 images (BIND 9.20.30, unbound 1.26.2, kdig 3.4.6, OpenSSH 10.0, OpenSSL 3.5,
systemd 257, captured 2026-12-19): ss, SSHFP and TLSA, ssh -v and openssl -dane outputs, NSEC / NSEC3,
resolvectl, kdig AXFR over TLS and the XoT journal, rndc dnssec -status during a rollover."""
import base64
import locale
import re
import subprocess
import sys
from datetime import datetime
from ipaddress import IPv4Network
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / 'lib'))

import dns  # noqa: E402

FIX = Path(__file__).parent / 'mock_data' / 'dns'


def fixture(name: str) -> str:
    return (FIX / name).read_text()


def _key_rr(name: str) -> tuple[str, str]:
    """``(owner, rdata)`` of the DNSKEY line of a dnssec-keygen ``.key`` file."""
    line = [l for l in fixture(name).splitlines() if ' DNSKEY ' in l and not l.startswith(';')][0]
    parts = line.split()
    return parts[0], ' '.join(parts[3:])


def _ds_rdata(name: str) -> str:
    line = [l for l in fixture(name).splitlines() if ' DS ' in l][0]
    return ' '.join(line.split()[3:])


# ---------------------------------------------------------------------------
# DNSSEC maths
# ---------------------------------------------------------------------------


@pytest.mark.parametrize('key_file, ds_file, tag', [('csk.key', 'csk.ds', 57027), ('zsk.key', 'zsk.ds', 47132),
                                                    ('root.key', 'root.ds', 14813)])
def test_keytag_and_ds_match_dnssec_dsfromkey(key_file, ds_file, tag):
    owner, rdata = _key_rr(key_file)
    assert dns.keytag_of(rdata) == tag
    assert dns.ds_rdata(owner, rdata) == _ds_rdata(ds_file)
    flags = dns.parse_dnskey_rdata(rdata)[0]
    assert dns.is_sep(rdata) == (flags == 257)


def test_parse_ds_rdata_and_matches():
    owner, rdata = _key_rr('csk.key')
    ds = _ds_rdata('csk.ds')
    assert dns.parse_ds_rdata(ds) == (57027, 13, 2, ds.split()[3])
    assert dns.ds_matches([ds], [rdata], owner) == {rdata: True}
    _, other = _key_rr('zsk.key')
    assert dns.ds_matches([ds], [other], owner) == {other: False}
    # a wrong digest with the right tag does not match; SHA-1 DS accepted too
    bad = ds.replace(ds.split()[3][:4], 'ABCD') if not ds.split()[3].startswith('ABCD') else ds.replace(ds.split()[3][:4], '1234')
    assert dns.ds_matches([bad], [rdata], owner) == {rdata: False}
    sha1 = dns.ds_rdata(owner, rdata, digest_type=1)
    assert sha1.split()[2] == '1' and dns.ds_matches([sha1], [rdata], owner)[rdata]
    assert dns.ds_covers_keys([ds], [rdata, other], owner)          # the ZSK is not a SEP key: ignored
    assert not dns.ds_covers_keys([ds], [other], owner)              # no SEP key at all
    assert not dns.ds_covers_keys([], [rdata], owner)
    with pytest.raises(ValueError):
        dns.parse_ds_rdata('12 13')


def test_render_bind_key_files_reproduces_dnssec_keygen():
    owner, rdata = _key_rr('csk.key')
    private = [l.split(': ', 1)[1] for l in fixture('csk.private').splitlines() if l.startswith('PrivateKey:')][0]
    public = dns.parse_dnskey_rdata(rdata)[3]
    files = dns.render_bind_key_files(owner, private, public)
    assert set(files) == {'Kexample.test.+013+57027.key', 'Kexample.test.+013+57027.private', 'Kexample.test.+013+57027.state'}
    state = files['Kexample.test.+013+57027.state']
    assert state.startswith('; This is the state of key 57027, for example.test.\nAlgorithm: 13\nLength: 256\nLifetime: 0\nKSK: yes\nZSK: yes\n')
    assert 'DSState: omnipresent\nGoalState: omnipresent\n' in state and re.search(r'Generated: \d{14} \(', state)
    assert set(dns.render_bind_key_files(owner, private, public, state=False)) == {'Kexample.test.+013+57027.key',
                                                                                    'Kexample.test.+013+57027.private'}
    key_text = files['Kexample.test.+013+57027.key']
    assert key_text.startswith('; This is a key-signing key, keyid 57027, for example.test.\n')
    assert key_text.rstrip().endswith(f'example.test. IN DNSKEY 257 3 13 {public}')
    priv_text = files['Kexample.test.+013+57027.private']
    assert priv_text.startswith('Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: ' + private)
    assert re.search(r'\nCreated: \d{14}\nPublish: \d{14}\nActivate: \d{14}\n$', priv_text)
    root_owner, root_rdata = _key_rr('root.key')
    root_files = dns.render_bind_key_files('.', 'x', dns.parse_dnskey_rdata(root_rdata)[3])
    assert 'K.+013+14813.key' in root_files and '; This is a key-signing key, keyid 14813, for .\n' in root_files['K.+013+14813.key']


def test_bind_timestamp_is_the_one_of_dnssec_keygen():
    """The line of a real key file (`; Created: 20261007140739 (Wed Oct  7 14:07:39 2026)`)."""
    stamp, human = dns._bind_timestamp(datetime(2026, 10, 7, 14, 7, 39))
    assert f"; Created: {stamp} ({human})\n" in fixture('csk.key')
    # the day of the month is padded with a space, and nothing else is: an hour before ten
    # keeps its zero (it lost it once, with every ' 0' of the text)
    assert dns._bind_timestamp(datetime(2026, 12, 1, 9, 5, 0)) == ('20261201090500', 'Tue Dec  1 09:05:00 2026')
    assert dns._bind_timestamp(datetime(2027, 1, 31, 0, 0, 7)) == ('20270131000007', 'Sun Jan 31 00:00:07 2027')
    assert re.fullmatch(r'\d{14}', dns._bind_timestamp(None)[0])


def test_bind_timestamp_is_locale_independent():
    """English names whatever LC_TIME is (`mer. oct.` on a French host once a Qt application, or
    Python's own C locale coercion, has applied the locale of the environment)."""
    previous = locale.setlocale(locale.LC_TIME)
    try:
        locale.setlocale(locale.LC_TIME, 'fr_FR.UTF-8')
    except locale.Error:
        pytest.skip('fr_FR.UTF-8 locale not installed')
    try:
        assert dns._bind_timestamp(datetime(2026, 10, 7, 14, 7, 39)) == ('20261007140739', 'Wed Oct  7 14:07:39 2026')
    finally:
        locale.setlocale(locale.LC_TIME, previous)


def test_ecdsa_keypair_and_anchors():
    priv, pub = dns.ecdsa_p256_keypair()
    assert len(base64.b64decode(priv)) == 32 and len(base64.b64decode(pub)) == 64
    rdata = dns.dnskey_rdata_from_public(pub)
    assert rdata.startswith('257 3 13 ') and 0 <= dns.keytag_of(rdata) <= 0xFFFF
    assert dns.trust_anchor_line('.', rdata) == f'. 3600 IN DNSKEY {rdata}\n'
    assert dns.render_bind_trust_anchors('.', rdata) == f'trust-anchors {{\n\t"." static-key 257 3 13 "{pub}";\n}};\n'
    assert dns.name_wire('.') == b'\x00' and dns.name_wire('Example.TP.') == b'\x07example\x02tp\x00'


# ---------------------------------------------------------------------------
# dig
# ---------------------------------------------------------------------------


def test_parse_dig_authoritative_soa():
    r = dns.parse_dig(fixture('dig_soa_aa.txt'))
    assert r.status == 'NOERROR' and r.ok and r.flags == {'qr', 'aa', 'rd'} and r.has_flag('aa')
    assert r.question == ('example.test.', 'SOA')
    assert len(r.answer) == 1 and r.answer[0].rtype == 'SOA' and r.answer[0].ttl == 300
    assert r.soa_serial() == 2026100704 and r.ttl('SOA') == 300
    assert r.rdata('SOA')[0].startswith('ns1.example.test. admin.example.test. 2026100704')


def test_parse_dig_referral():
    r = dns.parse_dig(fixture('dig_referral.txt'))
    assert r.status == 'NOERROR' and not r.has_flag('aa') and not r.answer
    assert dns.referral(r) == ({'ns.sub.example.test'}, {'ns.sub.example.test': ['203.0.113.53']})
    assert r.rrs('NS', 'authority')[0].owner == 'sub.example.test'


def test_parse_dig_nxdomain_with_nsec():
    r = dns.parse_dig(fixture('dig_nxdomain_dnssec.txt'))
    assert r.status == 'NXDOMAIN' and not r.ok and r.soa_serial() == 2026100704
    assert [rr.rtype for rr in r.authority] == ['SOA', 'RRSIG', 'NSEC', 'RRSIG', 'NSEC', 'RRSIG']
    assert r.rrs('NSEC', 'authority')[0].rdata.startswith('mail.example.test. NS SOA MX TXT')


def test_parse_dig_dnskey_rrsig_and_records():
    r = dns.parse_dig(fixture('dig_dnskey_dnssec.txt'))
    assert [rr.rtype for rr in r.answer] == ['DNSKEY', 'RRSIG']
    assert r.rdata('DNSKEY')[0].startswith('257 3 13 ') and dns.is_sep(r.rdata('DNSKEY')[0])
    assert dns.keytag_of(r.rdata('DNSKEY')[0]) == 60454
    a = dns.parse_dig(fixture('dig_a_dnssec.txt'))
    assert a.rdata('A') == ['10.10.10.10'] and a.rrs('RRSIG')
    mx = dns.parse_dig(fixture('dig_mx.txt'))
    assert mx.rdata('MX') == ['10 mail.example.test.']
    txt = dns.parse_dig(fixture('dig_txt.txt'))
    assert [dns.txt_strings(v) for v in txt.rdata('TXT')] == ['internal-view']
    assert dns.txt_strings('"a b" "c"') == 'a bc' and dns.txt_strings('plain') == 'plain'


def test_parse_dig_errors_and_statuses():
    refused = dns.parse_dig(fixture('dig_refused.txt'))
    assert refused.status == 'REFUSED' and refused.error is None and not refused.ok
    timeout = dns.parse_dig(fixture('dig_timeout.txt'))
    assert timeout.status is None and timeout.error == 'timeout' and not timeout.ok
    assert dns.parse_dig(fixture('dig_timeout_resolver.txt')).error == 'timeout'
    failed = dns.parse_dig(fixture('dig_axfr_refused.txt'))
    assert failed.error == 'transfer failed' and failed.answer == []
    assert dns.parse_dig('').status is None and dns.parse_dig('').error is None


def test_parse_dig_axfr_listing():
    r = dns.parse_dig(fixture('dig_axfr_ok.txt'))
    assert r.error is None and r.xfr_records == 11 and len(r.tsig) == 1 and r.tsig[0].rclass == 'ANY'
    assert len(r.answer) == 11 and r.answer[0].rtype == 'SOA' and r.answer[-1].rtype == 'SOA'
    assert set(r.rdata('A')) == {'10.0.0.53', '203.0.113.25', '127.0.0.1', '127.0.0.2', '203.0.113.80'}
    assert r.rdata('TXT') == ['"secret-token"']


def test_parse_dig_noall_answer_and_ttl_decrease():
    r = dns.parse_dig(fixture('dig_noall_answer.txt'))
    assert r.status is None and len(r.answer) == 1 and r.answer[0].ttl == 300 and r.rdata('A') == ['10.10.10.10']
    t1 = dns.parse_dig(fixture('dig_ttl1.txt')).ttl('A')
    t2 = dns.parse_dig(fixture('dig_ttl2.txt')).ttl('A')
    assert t1 == 298 and t2 == 296 and t2 < t1


def test_parse_dig_resolver_answers():
    stub = dns.parse_dig(fixture('dig_stub_noerror.txt'))
    assert stub.ok and stub.flags == {'qr', 'rd', 'ra'} and stub.rdata('A') == ['198.51.100.80']
    rpz = dns.parse_dig(fixture('dig_rpz_nxdomain.txt'))
    assert rpz.status == 'NXDOMAIN' and rpz.has_flag('aa') and not rpz.authority
    local = dns.parse_dig(fixture('dig_x_default_local_zone.txt'))
    assert local.status == 'NXDOMAIN' and local.rrs('SOA', 'authority')[0].owner == '10.in-addr.arpa'
    assert local.question == ('7.30.20.10.in-addr.arpa.', 'PTR')


def test_dig_cmd():
    assert dns.dig_cmd('10.0.0.5', 'example.tp DS', norecurse=True) == \
        "dig +time=1 +tries=1 +norecurse @10.0.0.5 example.tp DS 2>&1"
    cmd = dns.dig_cmd('10.0.0.2/24', 'example.tp AXFR', key=('transfer-example-tp', 'S3cr3t='), tcp=True, port=5353,
                      timeout=2, tries=2, dnssec=True, cd=True)
    assert cmd == ("dig +time=2 +tries=2 +dnssec +cd +tcp -p 5353 -y hmac-sha256:transfer-example-tp:S3cr3t= "
                   "@10.0.0.2 example.tp AXFR 2>&1")
    assert '+short' in dns.dig_cmd('10.0.0.1', 'x A', short=True)


# ---------------------------------------------------------------------------
# kdig, nsupdate
# ---------------------------------------------------------------------------


def test_parse_kdig_sessions():
    tls = dns.parse_kdig(fixture('kdig_tls.txt'))
    assert tls.session == 'TLS' and tls.tls_info.startswith('TLS1.3') and tls.ok and tls.rdata('A') == ['192.0.2.80']
    assert tls.flags == {'qr', 'aa', 'rd', 'ra'}
    https = dns.parse_kdig(fixture('kdig_https.txt'))
    assert https.session == 'HTTPS' and https.http_status == 200 and 'HTTP/2-POST' in https.http_info
    assert https.ok and https.rdata('A') == ['192.0.2.80']
    plain = dns.parse_kdig(fixture('kdig_plain.txt'))
    assert plain.session is None and plain.ok


def test_parse_kdig_errors():
    bad = dns.parse_kdig(fixture('kdig_tls_badname.txt'))
    assert bad.session is None and bad.status is None and not bad.ok
    assert bad.error.startswith('TLS, handshake failed')
    timeout = dns.parse_kdig(fixture('kdig_timeout.txt'))
    assert timeout.error.startswith('response timeout') and not timeout.ok


def test_kdig_cmd():
    assert dns.kdig_cmd('10.0.0.53', 'www.example.tp', https=True, ca_file='/root/ca.tp.pem', hostname='dns.example.tp') == \
        "kdig @10.0.0.53 +timeout=3 +retry=0 +https +tls-ca=/root/ca.tp.pem +tls-hostname=dns.example.tp www.example.tp A 2>&1"
    assert dns.kdig_cmd('10.0.0.53', 'x.tp', tls=True) == "kdig @10.0.0.53 +timeout=3 +retry=0 +tls x.tp A 2>&1"
    assert '+tls-pin=abc=' in dns.kdig_cmd('10.0.0.53', 'x.tp', tls=True, pin='abc=')
    assert '-p 8443' in dns.kdig_cmd('10.0.0.53', 'x.tp', https=True, port=8443, dnssec=True)


@pytest.mark.parametrize('name, code, expected', [
    ('nsupdate_unsigned.txt', 2, (False, 'REFUSED')), ('nsupdate_signed.txt', 0, (True, None)),
    ('nsupdate_badkey.txt', 2, (False, 'REFUSED')), ('nsupdate_noupdatepolicy.txt', 2, (False, 'NOTAUTH')),
])
def test_parse_nsupdate(name, code, expected):
    assert dns.parse_nsupdate(fixture(name), code) == expected


def test_parse_nsupdate_other_failures():
    assert dns.parse_nsupdate('; Communication with 10.0.0.2#53 failed: timed out', 1) == (False, 'TIMEOUT')
    assert dns.parse_nsupdate('could not create key from hmac-sha256:x:y: bad base64 encoding', 1) == (False, 'BADKEY')
    assert dns.parse_nsupdate('', 1) == (False, 'ERROR')


def test_nsupdate_cmd():
    cmd = dns.nsupdate_cmd('10.0.0.5', 'tp', ['update add example.tp. 300 NS ns1.example.tp.',
                                             'update add probe.example.tp. 60 TXT "tok"'],
                           key=('registry-example-tp', 'SECRET='))
    assert cmd == ("printf '%s\\n' 'server 10.0.0.5' 'zone tp.' 'update add example.tp. 300 NS ns1.example.tp.' "
                   "'update add probe.example.tp. 60 TXT \"tok\"' send | nsupdate -t 5 -y hmac-sha256:registry-example-tp:SECRET= 2>&1")
    assert dns.nsupdate_cmd('10.0.0.5', 'tp.', ['update delete x.tp. TXT'], port=5353).startswith(
        "printf '%s\\n' 'server 10.0.0.5 5353' 'zone tp.'")
    assert ' -y ' not in dns.nsupdate_cmd('10.0.0.5', 'tp', [])


# ---------------------------------------------------------------------------
# named.conf
# ---------------------------------------------------------------------------


def test_parse_named_conf_views():
    conf = dns.parse_named_conf(fixture('named-checkconf-p.txt'))
    assert len(conf['messages']) == 2 and 'inline-signing' in conf['messages'][0]
    assert set(conf['keys']) == {'xfer', 'ddns', 'rndc-key'} and conf['keys']['xfer']['algorithm'] == 'hmac-sha256'
    assert conf['keys']['ddns']['secret'] == 'awyIFZ/0kyZj8dZt1bSJCcZa+erxuqDBv/3grnODu6Y='
    assert conf['options']['recursion'] == 'no' and conf['options']['listen-on'] == ['127.0.0.1/32']
    assert conf['dnssec_policies']['lab']['keys'] == ['csk key-directory lifetime unlimited algorithm ecdsa256']
    assert list(conf['views']) == ['internal', 'external'] and conf['views']['internal']['match_clients'] == ['127.0.0.0/8']
    ext = dns.named_zone(conf, 'example.test', 'external')
    assert dns.zone_is_primary(ext) and ext['file'] == '/tmp/zones/db.example.test.external'
    assert ext['allow_transfer'] == ['key xfer'] and dns.acl_mentions_key(ext['allow_transfer'], 'xfer')
    assert ext['update_policy'] == ['grant ddns zonesub ANY'] and ext['dnssec_policy'] == 'lab'
    assert ext['also_notify'] == ['127.0.0.2'] and ext['notify'] == 'explicit' and ext['view'] == 'external'
    internal = dns.named_zone(conf, 'example.test', 'internal')
    assert internal['allow_transfer'] == ['none'] and not dns.acl_mentions_key(internal['allow_transfer'], 'xfer')
    assert [z['view'] for z in dns.named_zones(conf, 'example.test')] == ['internal', 'external']
    assert dns.named_zone(conf, 'example.test') is internal          # first view when no top-level zone
    assert dns.named_zone(conf, 'plain.test')['view'] == 'external' and dns.named_zone(conf, 'nothing') is None
    assert conf['statements']['controls'] and conf['statements']['logging']


def test_parse_named_conf_simple_and_secondary():
    conf = dns.parse_named_conf(fixture('named-checkconf-p-simple.txt'))
    assert set(conf['zones']) == {'partner.test', 'example.test'} and conf['views'] == {}
    assert conf['zones']['example.test']['allow_transfer'] == ['key xfer']
    assert conf['options']['allow-transfer'] == ['none'] and conf['options']['listen-on'] == ['127.0.0.1/32']
    text = '''
    // the secondary of the lab
    include "/etc/bind/keys.conf";
    key "transfer-example-tp" { algorithm hmac-sha256; secret "AAAA"; };   # trailing comment
    zone "example.tp" {
        type secondary;
        file "db.example.tp";
        primaries { 10.0.0.2 key "transfer-example-tp"; 10.0.0.3; };
        allow-transfer { none; };
        inline-signing yes;
    };
    zone "0.0.10.in-addr.arpa" { type slave; masters { 10.0.0.2 port 53; }; file "db.rev"; };
    '''
    conf = dns.parse_named_conf(text)
    z = dns.named_zone(conf, 'example.tp.')
    assert dns.zone_is_secondary(z) and z['primaries'] == ['10.0.0.2 key transfer-example-tp', '10.0.0.3']
    assert dns.primaries_addresses(z) == ['10.0.0.2', '10.0.0.3'] and z['inline_signing'] is True
    rev = dns.named_zone(conf, '0.0.10.in-addr.arpa')
    assert dns.zone_is_secondary(rev) and dns.primaries_addresses(rev) == ['10.0.0.2']
    assert conf['keys']['transfer-example-tp']['secret'] == 'AAAA' and conf['statements']['include'] == '/etc/bind/keys.conf'
    assert dns.parse_named_conf('')['zones'] == {}
    broken = dns.parse_named_conf("/etc/bind/named.conf.local:3: missing ';' before '}'\n")
    assert broken['messages'] == ["/etc/bind/named.conf.local:3: missing ';' before '}'"] and broken['zones'] == {}


# ---------------------------------------------------------------------------
# unbound.conf, unbound-control, unbound log
# ---------------------------------------------------------------------------

UNBOUND_CONF = '''
# Unbound configuration file for Debian.
include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"
server:
    interface: 0.0.0.0
    interface: 10.0.0.53@853
    access-control: 10.0.0.0/24 allow   # the site
    root-hints: "/etc/unbound/root.hints"
    trust-anchor-file: "/etc/unbound/root-anchor.key"
    tls-port: 853
    module-config: "respip validator iterator"
    local-zone: "0.0.10.in-addr.arpa." nodefault
stub-zone:
    name: "example.tp"
    stub-addr: 10.0.0.2
remote-control:
    control-enable: yes
rpz:
    name: "rpz.example.tp."
    zonefile: "/etc/unbound/rpz.zone"
    rpz-log: yes
server:
    https-port: 443
'''


def test_parse_unbound_conf():
    conf = dns.parse_unbound_conf(UNBOUND_CONF)
    assert [c for c, _ in conf] == ['_include', 'server', 'stub-zone', 'remote-control', 'rpz', 'server']
    assert dns.unbound_values(conf, 'server', 'interface') == ['0.0.0.0', '10.0.0.53@853']
    assert dns.unbound_interfaces(conf) == [('0.0.0.0', 53), ('10.0.0.53', 853)]
    assert dns.unbound_values(conf, 'server', 'access-control') == ['10.0.0.0/24 allow']
    assert dns.unbound_values(conf, 'server', 'https-port') == ['443']
    assert dns.unbound_values(conf, 'server', 'root-hints') == ['/etc/unbound/root.hints']
    assert dns.unbound_zone_clause(conf, 'stub-zone', 'example.tp.') == {'name': ['example.tp'], 'stub-addr': ['10.0.0.2']}
    assert dns.unbound_zone_clause(conf, 'forward-zone', 'example.tp') is None
    assert dns.unbound_clauses(conf, 'rpz')[0]['rpz-log'] == ['yes']
    assert dns.unbound_values(conf, '_include', 'include-toplevel') == ['/etc/unbound/unbound.conf.d/*.conf']
    assert dns.unbound_values(conf, 'server', 'local-zone') == ['0.0.10.in-addr.arpa. nodefault']


def test_unbound_default_local_zone():
    assert dns.unbound_default_local_zone('10.20.30.0/24') == '10.in-addr.arpa'
    assert dns.unbound_default_local_zone(IPv4Network('192.168.7.0/24')) == '168.192.in-addr.arpa'
    assert dns.unbound_default_local_zone('172.20.5.0/24') == '20.172.in-addr.arpa'
    assert dns.unbound_default_local_zone('198.18.1.0/24') is None


def test_parse_unbound_list():
    fw = dns.parse_unbound_list(fixture('unbound_list_forwards.txt'))
    assert fw == [{'name': 'partner.test', 'kind': 'forward', 'prime': None, 'targets': ['10.255.255.254']}]
    stubs = dns.parse_unbound_list(fixture('unbound_list_stubs.txt'))
    assert stubs[0]['name'] == '' and stubs[0]['prime'] is True and 'A.ROOT-SERVERS.NET.' in stubs[0]['targets']
    assert stubs[1] == {'name': 'example.tp', 'kind': 'stub', 'prime': False, 'targets': ['127.0.0.1']}
    assert dns.parse_unbound_list('') == []


def test_parse_unbound_log_rpz():
    events = dns.parse_unbound_log(fixture('unbound_rpz.log'))
    hits = dns.rpz_hits(events)
    assert len(hits) == 3 and hits[0]['policy'] == 'lab-rpz' and hits[0]['action'] == 'rpz-nxdomain'
    assert hits[0]['qname'] == 'pub.partner.tp' and hits[1]['trigger'] == '*.pub.partner.tp' and hits[1]['qtype'] == 'A'
    assert len(dns.rpz_hits(events, 'x.pub.partner.tp.')) == 1 and dns.rpz_hits(events, 'www.partner.tp') == []


# ---------------------------------------------------------------------------
# rndc, named journal
# ---------------------------------------------------------------------------


def test_parse_rndc_dnssec_status():
    st = dns.parse_rndc_dnssec_status(fixture('rndc_dnssec_status_view.txt'))
    assert st['policy'] == 'lab' and st['error'] is None and len(st['keys']) == 1
    key = st['keys'][0]
    assert key['id'] == 60454 and key['algorithm'] == 'ECDSAP256SHA256' and key['role'] == 'CSK'
    assert key['published'] and key['key_signing'] and key['zone_signing']
    assert key['states'] == {'goal': 'omnipresent', 'dnskey': 'rumoured', 'ds': 'hidden', 'zone_rrsig': 'rumoured',
                             'key_rrsig': 'rumoured'}
    assert dns.parse_rndc_dnssec_status(fixture('rndc_dnssec_status_unsigned.txt')) == {'policy': None, 'keys': [], 'error': None}
    assert 'multiple views' in dns.parse_rndc_dnssec_status(fixture('rndc_dnssec_status_ambiguous.txt'))['error']


def test_parse_rndc_zonestatus():
    st = dns.parse_rndc_zonestatus(fixture('rndc_zonestatus_view.txt'))
    assert st['name'] == 'example.test' and st['type'] == 'primary' and st['serial'] == 2026100704
    assert st['dynamic'] is True and st['frozen'] is False and st['secure'] is True and st['inline_signing'] is False
    assert dns.parse_rndc_zonestatus(fixture('rndc_zonestatus_frozen.txt'))['frozen'] is True
    assert 'multiple views' in dns.parse_rndc_zonestatus(fixture('rndc_zonestatus_ambiguous.txt'))['error']
    assert dns.parse_rndc_zonestatus('')['error'] == 'empty'


def test_parse_named_journal():
    events = dns.parse_named_journal(fixture('named.log'))
    kinds = {}
    for e in events:
        kinds[e['kind']] = kinds.get(e['kind'], 0) + 1
    assert kinds == {'xfer_denied': 5, 'loaded': 4, 'notify_sent': 4, 'update_denied': 2, 'update': 2, 'frozen': 2,
                     'update_failed': 2}
    notifies = dns.journal_events(events, 'notify_sent', 'example.test')
    assert notifies[-1]['serial'] == 2026100704 and notifies[-1]['view'] == 'external'
    updates = dns.journal_events(events, 'update')
    assert [(u['status'], u['name'], u['rtype']) for u in updates] == [('deleting rrset', 'probe.example.test', 'TXT'),
                                                                     ('adding an RR', 'probe.example.test', 'TXT')]
    assert updates[0]['view'] == 'internal'
    frozen = dns.journal_events(events, 'frozen')
    assert [(f['status'], f['result']) for f in frozen] == [('freezing', 'success'), ('thawing', 'success')]
    assert dns.journal_events(events, 'xfer_denied', 'example.test')[0]['view'] == 'internal'
    failed = dns.journal_events(events, 'update_failed')
    assert failed[0]['status'].startswith('plain.test: not authoritative') and failed[0]['zone'] is None
    assert failed[1]['zone'] == 'example.test' and 'zone is frozen' in failed[1]['status']
    # journalctl lines (syslog prefix, no category, no view) and a secondary's transfer
    text = ("Oct 07 14:20:01 ns2 named[412]: transfer of 'example.tp/IN' from 10.0.0.2#53: Transfer status: success\n"
            "Oct 07 14:20:01 ns2 named[412]: transfer of 'example.tp/IN' from 10.0.0.2#53: Transfer completed: 1 messages, "
            "12 records, 400 bytes, 0.001 secs (400000 bytes/sec) (serial 2026100705)\n"
            "Oct 07 14:20:01 ns2 named[412]: zone example.tp/IN: transferred serial 2026100705\n"
            "Oct 07 14:20:30 ns2 named[412]: zone example.tp/IN: notify from 10.0.0.2#39411: serial 2026100706\n")
    events = dns.parse_named_journal(text)
    assert [e['kind'] for e in events] == ['transfer', 'transfer', 'transferred', 'notify_received']
    assert events[0]['status'] == 'success' and events[0]['peer'] == '10.0.0.2' and events[0]['completed'] is False
    assert events[1]['completed'] is True and events[2]['serial'] == 2026100705
    assert events[3]['peer'] == '10.0.0.2' and events[3]['status'] == 'serial 2026100706' and events[3]['view'] is None


def test_named_transfers_whatever_the_restarts(tmp_path):
    """A transfer older than several starts of named: out of the last 300 lines, still read by get_named_transfers."""
    prefix = "Dec 29 14:28:31 ns4 named[275]: "
    transfer = (f"{prefix}0x7f91b0ad7400: transfer of 'shop.tp/IN' from 10.0.0.3#853: connected using 10.0.0.3#853 TSIG t\n"
                f"{prefix}0x7f91b0ad7400: transfer of 'shop.tp/IN' from 10.0.0.3#853: Transfer status: success\n")
    journal = tmp_path / 'journal'
    journal.write_text(transfer + f"{prefix}automatic empty zone: 10.IN-ADDR.ARPA\n" * 400)
    journalctl = tmp_path / 'journalctl'
    journalctl.write_text(f'#!/bin/sh\ncase "$*" in *" -n 300"*) tail -n 300 {journal};; *) cat {journal};; esac\n')
    journalctl.chmod(0o755)

    class Machine:
        @staticmethod
        def test(machine, command, step, allow_error):
            done = subprocess.run(['sh', '-c', command], capture_output=True, text=True,
                                  env={'PATH': f'{tmp_path}:/usr/bin:/bin'})
            return done.stdout, done.returncode

    assert dns.journal_events(dns.get_named_journal(Machine, 'ns4'), 'transfer') == []
    [event] = dns.get_named_transfers(Machine, 'ns4')
    assert (event['zone'], event['port'], event['status']) == ('shop.tp', 853, 'success')
    journal.write_text('-- No entries --\n')
    assert dns.get_named_transfers(Machine, 'ns4') == []


# ---------------------------------------------------------------------------
# stubby.yml, Firefox
# ---------------------------------------------------------------------------


def test_parse_stubby_default_yml():
    conf = dns.parse_stubby_yml(fixture('stubby_default.yml'))
    assert conf['tls_authentication'] == 'GETDNS_AUTHENTICATION_REQUIRED'
    assert conf['dns_transport_list'] == ['GETDNS_TRANSPORT_TLS'] and conf['round_robin_upstreams'] == 1
    assert conf['listen'] == ['127.0.0.1', '0::1']
    assert len(conf['upstreams']) == 6
    assert conf['upstreams'][0] == {'address': '145.100.185.15', 'port': 853, 'auth_name': 'dnsovertls.sinodun.com',
                                    'pins': ['62lKu9HsDVbyiPenApnc4sfmSYTHOVfFgL3pyB+cBL4=']}
    assert conf['upstreams'][3]['address'] == '2001:610:1:40ba:145:100:185:15'
    assert 'tls_ca_file' not in conf and 'tls_ca_path' not in conf   # commented out in the default file


def test_render_and_parse_stubby_yml():
    text = dns.render_stubby_yml('10.0.0.53', 'dns.example.tp', ca_file='/root/ca.tp.pem', pinset=['abc='],
                                 listen=('127.0.0.1', '::1'))
    conf = dns.parse_stubby_yml(text)
    assert conf['upstreams'] == [{'address': '10.0.0.53', 'port': 853, 'auth_name': 'dns.example.tp', 'pins': ['abc=']}]
    assert conf['listen'] == ['127.0.0.1', '::1'] and conf['tls_ca_file'] == '/root/ca.tp.pem'
    assert conf['tls_authentication'] == 'GETDNS_AUTHENTICATION_REQUIRED'
    loose = dns.parse_stubby_yml(dns.render_stubby_yml('10.0.0.53', 'dns.example.tp', strict=False))
    assert loose['tls_authentication'] == 'GETDNS_AUTHENTICATION_NONE' and loose['upstreams'][0]['pins'] == []
    assert dns.parse_stubby_yml('')['upstreams'] == [] and dns.parse_stubby_yml('- a\n- b\n')['upstreams'] == []


def test_parse_simple_yaml():
    assert dns.parse_simple_yaml('a: 1\nb:\n  c: "x # y"  # comment\n  d:\n    - 1\n    - two\ne: yes\nf: "0::1"\n') == \
        {'a': 1, 'b': {'c': 'x # y', 'd': [1, 'two']}, 'e': True, 'f': '0::1'}
    assert dns.parse_simple_yaml('list:\n- x: 1\n  y: 2\n- x: 3\n') == {'list': [{'x': 1, 'y': 2}, {'x': 3}]}
    assert dns.parse_simple_yaml('list:\n  -   x: 1\n      y: 2\n  -   x: 3\n') == {'list': [{'x': 1, 'y': 2}, {'x': 3}]}
    assert dns.parse_simple_yaml('# only comments\n') == {}


def test_stubby_transports_and_spaces_after_the_dash():
    text = dns.render_stubby_yml('10.0.0.53', 'dns.example.tp')
    assert dns.parse_stubby_yml(text)['transports'] == ['GETDNS_TRANSPORT_TLS']
    flow = 'dns_transport_list: [ GETDNS_TRANSPORT_UDP, GETDNS_TRANSPORT_TLS ]\n'
    assert dns.parse_stubby_yml(flow)['transports'] == ['GETDNS_TRANSPORT_UDP', 'GETDNS_TRANSPORT_TLS']
    assert dns.parse_stubby_yml('listen_addresses:\n  - 127.0.0.1\n')['transports'] == []
    wide = ('upstream_recursive_servers:\n  -   address_data: 10.0.0.53\n      tls_port: 853\n'
            '      tls_auth_name: "dns.example.tp"\n      tls_pubkey_pinset:\n        - digest: "sha256"\n'
            '          value: abc=\n')
    assert dns.parse_stubby_yml(wide)['upstreams'] == [
        {'address': '10.0.0.53', 'port': 853, 'auth_name': 'dns.example.tp', 'pins': ['abc=']}]


@pytest.mark.parametrize('esr,system,enabled', [
    (True, None, True), (False, True, True), (True, False, False), (True, 'broken', False)])
def test_firefox_reads_etc_firefox_alone_when_it_exists(esr, system, enabled):
    def policy(doh):
        if doh in (None, 'broken'):
            return '{ broken' if doh else ''
        text = '{"policies": {"Certificates": {"Install": ["/root/ca.tp.pem"]}%s}}'
        return text % (', "DNSOverHTTPS": {"Enabled": true, "ProviderURL": "https://dns.example.tp/q"}' if doh else '')

    class Grade:
        def test(self, _machine, command, **_kwargs):
            if command.startswith('cat /etc/firefox/'):
                return policy(system), 0
            return (policy(esr) * 2 if 'firefox-esr' in command else ''), 0

    assert dns.get_firefox_doh(Grade(), 'm1')['enabled'] is enabled


def test_firefox_policies_and_prefs():
    policies = dns.parse_firefox_policies('{"policies": {"Certificates": {"Install": ["/root/ca.tp.pem"]}, '
                                          '"DNSOverHTTPS": {"Enabled": true, "ProviderURL": "https://dns.example.tp/dns-query", '
                                          '"Locked": false}}}')
    assert policies == {'doh_enabled': True, 'doh_url': 'https://dns.example.tp/dns-query', 'doh_locked': False,
                        'certificates': ['/root/ca.tp.pem']}
    assert dns.parse_firefox_policies('not json')['doh_enabled'] is None
    prefs = dns.parse_firefox_prefs('user_pref("network.trr.mode", 3);\nuser_pref("network.trr.uri", '
                                    '"https://dns.example.tp/dns-query");\nuser_pref("x.y", true);\n')
    assert prefs == {'network.trr.mode': 3, 'network.trr.uri': 'https://dns.example.tp/dns-query', 'x.y': True}
    assert dns.firefox_doh(policies, {}) == {'enabled': True, 'url': 'https://dns.example.tp/dns-query', 'mode': None,
                                             'source': 'policy', 'certificates': ['/root/ca.tp.pem']}
    assert dns.firefox_doh({}, prefs) == {'enabled': True, 'url': 'https://dns.example.tp/dns-query', 'mode': 3,
                                          'source': 'prefs', 'certificates': []}
    text = '{"policies": {"DNSOverHTTPS": {"Enabled": "false", "ProviderURL": "https://dns.example.tp/dns-query"}}}'
    assert dns.firefox_doh(dns.parse_firefox_policies(text), {})['enabled'] is False       # a string, not a boolean
    assert dns.firefox_doh({}, {'network.trr.mode': 0})['enabled'] is False
    assert dns.firefox_doh({'doh_enabled': False}, {'network.trr.mode': 3})['enabled'] is False  # no URI


# ---------------------------------------------------------------------------
# renderers and name helpers
# ---------------------------------------------------------------------------


def test_render_zone_file():
    text = dns.render_zone_file('example.tp', 'ns1.example.tp', 'admin.example.tp', 2026100701,
                                [('@', 'NS', 'ns1.example.tp.'), ('ns1', 'A', '10.0.0.2'), ('@', 'MX', '10 mail.example.tp.'),
                                 ('@', 'TXT', 'secret token'), ('api', 'A', '10.0.0.9', 60)], ttl=3600)
    lines = text.splitlines()
    assert lines[0] == '$ORIGIN example.tp.' and lines[1] == '$TTL 3600'
    assert lines[2] == '@\tIN\tSOA\tns1.example.tp. admin.example.tp. ( 2026100701 3600 900 604800 300 )'
    assert '@\tIN\tTXT\t"secret token"' in lines and 'api\t60\tIN\tA\t10.0.0.9' in lines and 'ns1\tIN\tA\t10.0.0.2' in lines
    assert dns.render_zone_file('x', 'ns.x', 'root.x', 1, [], with_origin=False).startswith('$TTL 3600\n@\tIN\tSOA')


def test_reverse_names():
    assert dns.reverse_zone_name('10.20.30.0/24') == '30.20.10.in-addr.arpa'
    assert dns.reverse_zone_name(IPv4Network('172.16.0.0/16')) == '16.172.in-addr.arpa'
    assert dns.reverse_name('10.20.30.7') == '7.30.20.10.in-addr.arpa'
    assert dns.reverse_label('10.20.30.7', '10.20.30.0/24') == '7' and dns.reverse_label('10.20.30.7', '10.0.0.0/8') == '7.30.20'
    with pytest.raises(ValueError):
        dns.reverse_zone_name('10.20.30.0/20')
    assert dns.fqdn('example.tp') == 'example.tp.' and dns.fqdn('.') == '.' and dns.fqdn('') == '.'
    assert dns.owner_key('Example.TP.') == 'example.tp' and dns.same_name('a.b.', 'A.B')


def test_small_renderers():
    assert dns.render_root_hints('ns.root', '10.1.2.3') == ".\t3600000\tIN\tNS\tns.root.\nns.root.\t3600000\tIN\tA\t10.1.2.3\n"
    assert dns.render_tsig_key('ddns-example-tp', 'AAAA=') == \
        'key "ddns-example-tp" {\n\talgorithm hmac-sha256;\n\tsecret "AAAA=";\n};\n'
    rpz = dns.render_rpz_zone('rpz.example.tp', ['pub.partner.tp.'])
    assert 'pub.partner.tp\tIN\tCNAME\t.' in rpz and '*.pub.partner.tp\tIN\tCNAME\t.' in rpz and '$ORIGIN rpz.example.tp.' in rpz
    assert '*.' not in dns.render_rpz_zone('rpz', ['a.b'], wildcard=False)
    secret = dns.random_tsig_secret()
    assert len(base64.b64decode(secret)) == 32 and secret != dns.random_tsig_secret()


def test_spki_pin_matches_openssl():
    assert dns.spki_pin(fixture('dns.crt')) == fixture('spki_pin.txt').strip()


def test_resolv_conf_reexport():
    assert dns.parse_resolv_conf('nameserver 127.0.0.1\nsearch example.tp\n') == {'nameservers': ['127.0.0.1'],
                                                                                   'search': ['example.tp']}


# ---------------------------------------------------------------------------
# outputs captured in the running DNS 2 lab (final state, 2026-10-07)
# ---------------------------------------------------------------------------


def test_real_journals():
    ns2 = dns.parse_named_journal(fixture('journalctl_named_ns2.txt'))
    transfers = dns.journal_events(ns2, 'transfer', 'example.tp')
    assert transfers and transfers[-1]['status'].startswith('success') or any(e['completed'] for e in transfers)
    assert dns.journal_events(ns2, 'transferred', 'example.tp')[-1]['serial'] > 2026100700
    assert dns.journal_events(ns2, 'notify_received', 'example.tp')
    ns1 = dns.parse_named_journal(fixture('journalctl_named_ns1.txt'))
    notifies = dns.journal_events(ns1, 'notify_sent', 'example.tp')
    assert notifies and {n['view'] for n in notifies} == {'internal', 'external'}
    assert dns.journal_events(ns1, 'update', 'example.tp')
    hits = dns.rpz_hits(dns.parse_unbound_log(fixture('journalctl_unbound.txt')), 'pub.partner.tp')
    assert hits and hits[0]['policy'] == 'lab-rpz' and hits[0]['action'] == 'rpz-nxdomain'


def test_real_journals_of_bind_9_20():
    """The journals of ns1 and ns2 in the DNS 2 lab on the Debian 13 image (BIND 9.20.30, final
    state, 2026-11-19): the zones signed by `dnssec-policy` are signed inline, and their lines
    name the version of the zone, "zone example.tp/IN/internal (signed): sending notifies"."""
    text = fixture('journalctl_named_ns1_bind920.txt')
    assert 'starting BIND 9.20' in text and 'example.tp/IN/internal (signed): sending notifies' in text
    ns1 = dns.parse_named_journal(text)
    notifies = dns.journal_events(ns1, 'notify_sent', 'example.tp')
    assert notifies and {n['view'] for n in notifies} == {'internal', 'external'}
    assert all(n['serial'] > 2026111900 for n in notifies)
    # the raw zone and its signed version are both loaded
    loaded = dns.journal_events(ns1, 'loaded', 'example.tp')
    assert {e['view'] for e in loaded} == {'internal', 'external'} and len(loaded) == 4
    updates = dns.journal_events(ns1, 'update', 'example.tp')
    assert {u['view'] for u in updates} == {'internal', 'external'} and {u['status'] for u in updates} >= {'adding an RR'}
    ns2 = dns.parse_named_journal(fixture('journalctl_named_ns2_bind920.txt'))
    transfers = dns.journal_events(ns2, 'transfer', 'example.tp')
    assert any(e['completed'] for e in transfers) and any(e['status'].startswith('success') for e in transfers)
    assert dns.journal_events(ns2, 'transferred', 'example.tp')[-1]['serial'] > 2026111900
    assert dns.journal_events(ns2, 'notify_received', 'example.tp')


def test_real_kdig_and_axfr():
    doh = dns.parse_kdig(fixture('kdig_https_real.txt'))
    assert doh.session == 'HTTPS' and doh.http_status == 200 and doh.ok and 'ad' in doh.flags
    assert doh.rdata('A') and doh.rdata('A')[0].startswith('198.51.100.')
    dot = dns.parse_kdig(fixture('kdig_tls_real.txt'))
    assert dot.session == 'TLS' and dot.ok and len(dot.rdata('A')) == 1
    axfr = dns.parse_dig(fixture('dig_axfr_signed_real.txt'))
    assert axfr.error is None and axfr.xfr_records and axfr.answer[0].rtype == 'SOA' and axfr.answer[-1].rtype == 'SOA'
    assert {r.rtype for r in axfr.answer} >= {'SOA', 'NS', 'A', 'MX', 'TXT', 'DNSKEY', 'RRSIG', 'NSEC'}
    refused = dns.parse_dig(fixture('dig_axfr_refused_real.txt'))
    assert refused.error == 'transfer failed' and not refused.answer


def test_real_referral_and_dnssec_status():
    ref = dns.parse_dig(fixture('dig_referral_tld.txt'))
    names, glue = dns.referral(ref)
    assert names == {'ns1.example.tp', 'ns2.example.tp'} and set(glue) == names and not ref.has_flag('aa')
    assert not ref.rrs('DS', 'authority')   # the DS of the delegation only comes with the DO bit (+dnssec)
    st = dns.parse_rndc_dnssec_status(fixture('rndc_dnssec_status_default_policy.txt'))
    assert st['policy'] == 'default' and st['keys'][0]['role'] == 'CSK' and st['keys'][0]['algorithm'] == 'ECDSAP256SHA256'
    conf = dns.parse_stubby_yml(fixture('stubby_final.yml'))
    assert conf['upstreams'][0]['auth_name'] == 'dns.example.tp' and conf['tls_ca_file'] == '/etc/ssl/certs/ca.tp.pem'
    capture = fixture('root_capture_qname_min.txt')
    assert 'A? tp.' in capture and 'www.partner.tp' not in capture.split('A? partner.tp.')[0]


# -- identity of the instance that answered (the anycast lab; dig 9.20.30, unbound 1.26.2) -----------

def test_dns_identity_cmd():
    assert dns.dns_identity_cmd('198.18.4.53') == "dig +time=1 +tries=1 +short @198.18.4.53 id.server CH TXT 2>&1"
    series = dns.dns_identities_cmd('198.18.4.53', count=4, timeout=2)
    assert series == ("for i in $(seq 4); do dig +time=2 +tries=1 +short @198.18.4.53 id.server CH TXT 2>&1; "
                      "done")


@pytest.mark.parametrize('name, expected', [
    ('dig_id_server_answer.txt', 'near_dns1'),
    ('dig_id_server_timeout.txt', None),            # unbound frozen (kill -STOP)
    ('dig_id_server_refused.txt', None),            # unbound stopped: ICMP port unreachable
    ('dig_id_server_unexpected_source.txt', None),  # reply from the unicast address: dropped by dig
])
def test_parse_dns_identity(name, expected):
    assert dns.parse_dns_identity(fixture(name)) == expected


def test_parse_dns_identities():
    assert dns.parse_dns_identities(fixture('dig_id_server_series.txt')) == [
        'ecmp_dns1', 'ecmp_dns1', 'ecmp_dns2', 'ecmp_dns2', 'ecmp_dns1', 'ecmp_dns2']
    mixed = fixture('dig_id_server_answer.txt') + fixture('dig_id_server_timeout.txt')
    assert dns.parse_dns_identities(mixed) == ['near_dns1']
    assert dns.parse_dns_identities('') == []


def test_get_dns_identity_and_identities():
    from unittest.mock import MagicMock
    grade = MagicMock()
    grade.test.return_value = (fixture('dig_id_server_answer.txt'), 0)
    assert dns.get_dns_identity(grade, 'r1', '172.25.172.53', step=3) == 'near_dns1'
    grade.test.assert_called_once_with('r1', dns.dns_identity_cmd('172.25.172.53'), step=3, timeout=5,
                                       allow_error=True)
    grade.test.return_value = (fixture('dig_id_server_series.txt'), 0)
    assert dns.get_dns_identities(grade, 'c1', '172.25.172.53', count=6) == [
        'ecmp_dns1', 'ecmp_dns1', 'ecmp_dns2', 'ecmp_dns2', 'ecmp_dns1', 'ecmp_dns2']


# ---------------------------------------------------------------------------
# the lab's own servers (dns2, dns3, dns4): renderers of named / unbound
# ---------------------------------------------------------------------------


def test_render_named_options():
    text = dns.render_named_options()
    conf = dns.parse_named_conf(text)
    assert conf['options']['recursion'] == 'no' and conf['options']['dnssec-validation'] == 'no'
    assert conf['listen_on'] == [('', ['any'])]
    local = dns.render_named_options(listen_on=('127.0.0.1',), extra=('listen-on port 853 tls xot { any; }',))
    conf = dns.parse_named_conf(local)
    assert conf['listen_on'] == [('', ['127.0.0.1']), ('port 853 tls xot', ['any'])]


def test_render_zone_block():
    text = (dns.render_tsig_key('xfr', 'S3cr3t=')
            + dns.render_zone_block('shop.tp', file='/var/lib/bind/db.shop.tp', allow_transfer=('key xfr',),
                                    update_policy=('grant ddns zonesub ANY',), allow_query=('localhost',),
                                    dnssec_policy='lab', inline_signing=True)
            + dns.render_zone_block('shop.tp', kind='secondary', file='/var/lib/bind/db.copy',
                                    primaries=('10.0.0.2 key xfr',), indent='    '))
    assert 'zone "shop.tp" {\n    type primary;' in text
    assert '        type secondary;' in text            # the indent of a zone inside a view
    conf = dns.parse_named_conf(text.replace('db.copy";\n    };', 'db.copy";\n    };', 1))
    zone = conf['zones']['shop.tp']                      # the second declaration replaces the first
    assert dns.zone_is_secondary(zone) and dns.primaries_addresses(zone) == ['10.0.0.2']
    first = dns.parse_named_conf(dns.render_zone_block('shop.tp', file='/f', allow_transfer=('key xfr',),
                                                       update_policy=('grant ddns zonesub ANY',),
                                                       allow_query=('localhost',), dnssec_policy='lab',
                                                       inline_signing=True))['zones']['shop.tp']
    assert dns.acl_mentions_key(first['allow_transfer'], 'xfr') and first['update_policy'] == ['grant ddns zonesub ANY']
    assert first['dnssec_policy'] == 'lab' and first['inline_signing'] is True
    assert first['statements']['allow-query'] == ['localhost']
    assert 'dnssec-policy default;' in dns.render_zone_block('a.tp', file='/f', dnssec_policy='default')


def test_allow_transfer_over_tls_and_tls_blocks():
    text = ('tls "xot" { cert-file "/etc/bind/tls/ns.pem"; key-file "/etc/bind/tls/ns.key"; };\n'
            'tls "to-xot" { ca-file "/etc/bind/tls/ca.pem"; remote-hostname "ns.xot.tp"; };\n'
            'options { listen-on { any; }; listen-on port 853 tls xot { any; }; };\n'
            'zone "xot.tp" { type primary; file "/f"; allow-transfer port 853 transport tls { key "xfr"; }; };\n')
    conf = dns.parse_named_conf(text)
    assert conf['tls']['xot'] == {'cert-file': '/etc/bind/tls/ns.pem', 'key-file': '/etc/bind/tls/ns.key'}
    assert conf['tls']['to-xot']['remote-hostname'] == 'ns.xot.tp'
    assert ('port 853 tls xot', ['any']) in conf['listen_on']
    zone = conf['zones']['xot.tp']
    assert zone['allow_transfer_options'] == 'port 853 transport tls' and dns.acl_mentions_key(zone['allow_transfer'], 'xfr')


def test_render_dnssec_policy():
    text = dns.render_dnssec_policy('site', nsec3=True, timings={'dnskey-ttl': 60, 'parent-ds-ttl': 60})
    policy = dns.parse_named_conf(text)['dnssec_policies']['site']
    assert policy['nsec3param'] == 'iterations 0 optout no salt-length 0'
    assert policy['dnskey-ttl'] == '60' and policy['keys'] == ['csk key-directory lifetime unlimited algorithm ecdsa256']
    assert 'nsec3param' not in dns.render_dnssec_policy('plain')


def test_render_reference_unbound():
    text = dns.render_reference_unbound(listen=('127.0.0.1', '10.0.0.9'), access=('127.0.0.0/8', '10.0.0.0/24'),
                                        nodefault=('10.in-addr.arpa',), stubs=(('acme.internal', '10.0.0.3'),))
    conf = dns.parse_unbound_conf(text)
    assert dns.unbound_interfaces(conf) == [('127.0.0.1', 53), ('10.0.0.9', 53)]
    assert dns.unbound_values(conf, 'server', 'module-config') == ['iterator']
    assert dns.unbound_values(conf, 'server', 'local-zone') == ['10.in-addr.arpa. nodefault']
    assert dns.unbound_zone_clause(conf, 'stub-zone', 'acme.internal')['stub-addr'] == ['10.0.0.3']
    assert dns.unbound_values(conf, 'remote-control', 'control-interface') == ['/run/unbound-reference.ctl']
    validating = dns.parse_unbound_conf(dns.render_reference_unbound(anchor_file='/etc/unbound/anchor.key'))
    assert dns.unbound_values(validating, 'server', 'module-config') == ['validator iterator']
    assert dns.unbound_values(validating, 'server', 'trust-anchor-file') == ['/etc/unbound/anchor.key']


def test_unbound_comments_and_tls_upstreams():
    """unbound starts a comment at a # that begins a word only: the #name of a TLS upstream stays."""
    conf = dns.parse_unbound_conf('forward-zone:\n    name: "."   # everything\n'
                                  '    forward-addr: 10.0.0.53@853#dns.isp.tp\n    forward-tls-upstream: yes\n'
                                  '# a whole comment line\nserver:\n    local-zone: "a#b." static # end\n')
    zone = dns.unbound_zone_clause(conf, 'forward-zone', '.')
    assert zone['forward-addr'] == ['10.0.0.53@853#dns.isp.tp'] and zone['forward-tls-upstream'] == ['yes']
    assert dns.unbound_values(conf, 'server', 'local-zone') == ['a#b. static']


def test_forward_target_and_primaries_tls():
    assert [dns.forward_target(v) for v in ('192.0.2.53@853#DNS.example.org.', '192.0.2.53', '192.0.2.5@53')] == [
        ('192.0.2.53', 853, 'dns.example.org'), ('192.0.2.53', None, None), ('192.0.2.5', 53, None)]
    zone = {'primaries': ['192.0.2.9 key k', '192.0.2.53 port 853 key k tls to-primary']}
    assert dns.primaries_tls(zone, '192.0.2.53') == (853, 'to-primary')
    assert dns.primaries_tls(zone, '192.0.2.9') == (None, None)
    assert dns.primaries_tls(None, '192.0.2.9') == (None, None)
    parsed = dns.parse_named_conf('zone "s.tp" { type secondary; file "/f"; '
                                  'primaries { 192.0.2.53 port 853 key "k" tls "t"; }; };')
    assert dns.primaries_tls(dns.named_zone(parsed, 's.tp'), '192.0.2.53') == (853, 't')


def test_reference_unbound_cmd():
    cmd = dns.reference_unbound_cmd()
    assert cmd.startswith('if pgrep -x unbound') and 'pgrep -f' not in cmd
    assert f"unbound -c {dns.REFERENCE_UNBOUND_CONF} </dev/null >/dev/null 2>&1" in cmd
    assert f"unbound-control -c {dns.REFERENCE_UNBOUND_CONF} reload" in cmd


def test_listening_sockets_of_real_ss_outputs():
    unbound = dns.listening_sockets(fixture('ss_tlnp_unbound.txt'), 'unbound')
    assert unbound == {('0.0.0.0', 53), ('0.0.0.0', 443), ('0.0.0.0', 853)}
    assert dns.listens_on(unbound, 853) and dns.listens_on(unbound, 53, '10.1.2.3')
    named = dns.listening_sockets(fixture('ss_tlnp_named.txt'), 'named')
    assert ('172.18.226.6', 53) in named and ('127.0.0.1', 53) in named
    assert dns.listens_on(named, 53, '172.18.226.6') and not dns.listens_on(named, 53, '10.9.9.9')
    assert dns.listening_sockets(fixture('ss_tlnp_named.txt'), 'unbound') == set()
    assert dns.listening_sockets(fixture('ss_ulnp_named.txt'), 'named')
    assert dns.listening_sockets('LISTEN 0 4096 [::]:53 [::]:* users:(("named",pid=1,fd=3))', 'named') == {('::', 53)}


# ---------------------------------------------------------------------------
# DNSSEC applications: SSHFP, TLSA, NSEC, ssh and openssl outputs (OpenSSH 10.0, OpenSSL 3.5)
# ---------------------------------------------------------------------------


def test_sshfp_rdatas_match_ssh_keygen():
    keygen = [' '.join(line.split()[3:]) for line in fixture('sshfp_keygen.txt').splitlines() if 'SSHFP' in line]
    ours = [r for line in fixture('ssh_host_keys.pub').splitlines() for r in dns.sshfp_rdatas(line)]
    assert sorted(ours) == sorted(keygen) and len(ours) == 6
    assert dns.sshfp_rdatas('ssh-unknown AAAA') == [] and dns.sshfp_rdatas('') == []


def test_normalize_hex_rdata():
    assert dns.normalize_hex_rdata('3 1 1 FCE97BE927AEB7880DA26D040D0BC5C6E75B3316F5273B34 F494AED9A768466E') == \
        fixture('dane_tlsa_311.txt').strip()
    assert dns.normalize_hex_rdata('4 2 841E00BC') == '4 2 841e00bc'


def test_tlsa_rdata_matches_openssl():
    assert dns.tlsa_rdata(fixture('dane_cert.pem')) == fixture('dane_tlsa_311.txt').strip()
    full = dns.tlsa_rdata(fixture('dane_cert.pem'), usage=3, selector=0, mtype=1)
    assert full.startswith('3 0 1 ') and len(full.split()[3]) == 64
    assert dns.tlsa_owner('www.srv.tp.') == '_443._tcp.www.srv.tp'
    assert dns.tlsa_owner('mail.srv.tp', 25) == '_25._tcp.mail.srv.tp'


def test_nsec_walk_fixture():
    lines = fixture('dig_nsec_walk.txt').splitlines()
    chain = [dns.nsec_next(line.split(' -> ')[1]) for line in lines]
    assert chain == ['mail.partner.tp', 'ns.partner.tp', 'pub.partner.tp', 'www.partner.tp', 'partner.tp']
    assert {'CDS', 'CDNSKEY', 'TYPE65534', 'DNSKEY'} <= dns.nsec_types(lines[0].split(' -> ')[1])
    apex = dns.parse_dig(fixture('dig_nsec_apex.txt'))
    assert apex.rdata('NSEC') and dns.nsec_next(apex.rdata('NSEC')[0]) == 'mail.partner.tp'


def test_nsec3_fixtures():
    nx = dns.parse_dig(fixture('dig_nsec3_nxdomain.txt'))
    assert nx.status == 'NXDOMAIN' and nx.rrs('NSEC3', 'authority')
    assert all(r.split()[:4] == ['1', '0', '0', '-'] for r in nx.rdata('NSEC3', 'authority'))
    assert dns.parse_dig(fixture('dig_nsec3param.txt')).rdata('NSEC3PARAM') == ['1 0 0 -']


def test_key_id_of_dig_multi():
    out = fixture('dig_multi_root_dnskey.txt')
    assert re.search(r'; KSK; alg = ECDSAP256SHA256 ; key id = (\d+)', out).group(1) == '27180'


def test_new_ecdsa_key_avoids_tags():
    tags = set()
    keys = [dns.new_ecdsa_key(tags) for _ in range(5)]
    found = {dns.keytag_of(dns.dnskey_rdata_from_public(k['public'])) for k in keys}
    assert found == tags and len(tags) == 5


def test_rrsig_tags_and_ds_published_tags():
    out = ("roll.tp.\t60\tIN\tDNSKEY\t257 3 13 AAAA\n"
           "roll.tp.\t60\tIN\tRRSIG\tDNSKEY 13 2 60 20270102093134 20261219135952 18109 roll.tp. AAAA\n"
           "roll.tp.\t60\tIN\tRRSIG\tSOA 13 2 60 20270102093134 20261219135952 64677 roll.tp. AAAA\n")
    assert dns.rrsig_tags(dns.parse_dig(out), 'DNSKEY') == {18109}
    states = "/var/cache/bind/Kexample.tp.+013+04242.state\nKexample.tp.+013+61000.state\nnoise\n"
    assert dns.ds_published_tags(states) == {4242, 61000} and dns.ds_published_tags('') == set()


def test_unbound_validation_failures():
    log = ("Dec 19 16:11:29 resolver unbound[246]: [246:0] info: validation failure <www.bogus.tp. A IN>: "
           "No DNSKEY record [misc failure] from 172.24.230.164 for key bogus.\n"
           "Dec 19 16:11:30 resolver unbound[246]: [246:0] info: start of service\n")
    assert len(dns.unbound_validation_failures(log, 'bogus.tp')) == 1
    assert dns.unbound_validation_failures(log, 'partner.tp') == []


def test_ssh_dns_verify_cmd():
    forced, own = dns.ssh_dns_verify_cmd('www.srv.tp', True), dns.ssh_dns_verify_cmd('www.srv.tp', False)
    assert 'VerifyHostKeyDNS=yes' in forced and 'StrictHostKeyChecking=yes' in forced
    assert 'VerifyHostKeyDNS' not in own and 'BatchMode=yes' in own and 'UserKnownHostsFile=/dev/null' in own


def test_parse_ssh_dns_verify():
    insecure = dns.parse_ssh_dns_verify(fixture('ssh_verify_insecure.txt'))
    assert insecure == {'secure': 0, 'insecure': 2, 'matched': True, 'failed': True, 'trusted': False}
    secure = dns.parse_ssh_dns_verify(fixture('ssh_verify_secure.txt'))
    assert secure == {'secure': 2, 'insecure': 0, 'matched': True, 'failed': False, 'trusted': True}
    assert dns.parse_ssh_dns_verify('')['trusted'] is False


def test_parse_openssl_dane():
    ok = dns.parse_openssl_dane(fixture('openssl_dane_ok.txt'))
    assert ok['verified'] and ok['matched'].startswith('DANE TLSA 3 1 1 ') and ok['error'] is None
    bad = dns.parse_openssl_dane(fixture('openssl_dane_fail.txt'))
    assert not bad['verified'] and bad['error'] == 'no matching DANE TLSA records'
    assert dns.parse_openssl_dane('no TLSA record')['verified'] is False


def test_dane_check_cmd():
    cmd = dns.dane_check_cmd('10.0.0.5', 443, 'www.srv.tp.', resolver='127.0.0.1')
    assert 'dig +short +split=0' in cmd and '_443._tcp.www.srv.tp TLSA' in cmd
    assert '-connect 10.0.0.5:443 -servername www.srv.tp -dane_tlsa_domain www.srv.tp' in cmd
    assert "echo 'no TLSA record'" in cmd


# ---------------------------------------------------------------------------
# encrypted transports: systemd-resolved, kdig AXFR over TLS, XoT journal (systemd 257, kdig 3.4, BIND 9.20)
# ---------------------------------------------------------------------------


def test_parse_resolvectl_status():
    status = dns.parse_resolvectl_status(fixture('resolvectl_status_dot.txt'))
    assert status['dns_over_tls'] is True and status['dnssec'] == 'no/unsupported'
    assert status['servers'] == ['172.18.226.187#dns.example.tp']
    assert status['current_server'] == '172.18.226.187#dns.example.tp'
    assert status['domains'] == ['~.'] and status['resolv_conf_mode'] == 'foreign'
    two = 'Global\n       DNS Servers: 10.0.0.1#a.tp\n                    10.0.0.2#b.tp\n   Protocols: -DNSOverTLS\n'
    status = dns.parse_resolvectl_status(two)
    assert status['servers'] == ['10.0.0.1#a.tp', '10.0.0.2#b.tp'] and status['dns_over_tls'] is False
    assert dns.parse_resolvectl_status('')['dns_over_tls'] is None


def test_parse_resolvectl_query():
    query = dns.parse_resolvectl_query(fixture('resolvectl_query_dot.txt'))
    assert query == {'addresses': ['198.51.100.169'], 'encrypted': True, 'authenticated': False, 'error': None}
    failed = dns.parse_resolvectl_query('www.partner.tp: resolve call failed: Received invalid reply\n')
    assert failed['addresses'] == [] and failed['error'] == 'Received invalid reply'


def test_parse_kdig_axfr_over_tls():
    xfr = dns.parse_kdig_axfr(fixture('kdig_axfr_tls.txt'))
    assert xfr.ok and xfr.transport == 'TLS' and xfr.port == 853 and xfr.tsig
    assert xfr.rdata('A', 'www.xot.tp') == ['192.0.2.7'] and len(xfr.records) == 5
    refused = dns.parse_kdig_axfr(fixture('kdig_axfr_tls_nokey.txt'))
    assert not refused.ok and refused.records == [] and "REFUSED" in refused.error
    plain = dns.parse_dig(fixture('dig_axfr_plain_refused_xot.txt'))
    assert plain.error == 'transfer failed' and not plain.rrs('SOA')


def test_kdig_axfr_cmd():
    cmd = dns.kdig_axfr_cmd('10.0.0.2/24', 'shop.tp', key=('xfr', 'S3cr3t='), tls=True, ca_file='/root/ca.pem',
                            hostname='ns1.shop.tp')
    assert cmd == ("kdig @10.0.0.2 +timeout=3 +retry=0 +tls-ca=/root/ca.pem +tls-hostname=ns1.shop.tp "
                   "-y hmac-sha256:xfr:S3cr3t= -t AXFR shop.tp. 2>&1")
    assert '+tls ' in dns.kdig_axfr_cmd('10.0.0.2', 'shop.tp', tls=True)
    assert 'tls' not in dns.kdig_axfr_cmd('10.0.0.2', 'shop.tp')


def test_xot_journal_gives_the_port():
    events = dns.journal_events(dns.parse_named_journal(fixture('journalctl_named_xot.txt')), 'transfer', 'xot.tp')
    assert events and all(e['port'] == 853 and e['peer'] == '10.108.83.153' for e in events)
    failed = dns.journal_events(dns.parse_named_journal(fixture('journalctl_named_xot.txt')), 'transfer', 'xotbad.tp')
    assert any(e['status'] == 'TLS peer certificate verification failed' for e in failed)
    plain = dns.journal_events(dns.parse_named_journal(fixture('journalctl_named_ns2_bind920.txt')), 'transfer')
    assert plain and all(e['port'] == 53 for e in plain)


def test_rndc_dnssec_status_during_a_rollover():
    status = dns.parse_rndc_dnssec_status(fixture('rndc_dnssec_status_rollover.txt'))
    assert status['policy'] == 'fast' and len(status['keys']) == 2
    new, old = status['keys']
    assert new['states']['ds'] == 'omnipresent' and new['key_signing'] is True
    assert old['states']['ds'] == 'hidden' and old['key_signing'] is False
