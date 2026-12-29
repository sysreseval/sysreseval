"""Unit tests of lib/ipv6_lan.py and lib/ipv6_attack_probe.py (the IPv6 LAN-security lab)."""
import base64
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import ipv6_lan as il   # noqa: E402

_PROBE_PATH = _REPO / 'lib' / 'ipv6_attack_probe.py'


@pytest.fixture(scope='module')
def probe():
    spec = importlib.util.spec_from_file_location('ipv6_attack_probe_under_test', _PROBE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRenderers:
    def test_ra_guard(self):
        r = il.ra_guard_ruleset('eth0')
        assert 'table bridge raguard' in r
        assert 'iifname != "eth0" icmpv6 type nd-router-advert drop' in r

    def test_ndp_inspection(self):
        r = il.ndp_inspection_ruleset({'eth0': '2001:db8::11', 'eth1': '2001:db8::1/64'})
        assert 'table bridge ndinspect' in r
        # the ND target is matched as a 128-bit hex payload (@nh,offset,len compares an integer)
        assert ('icmpv6 type nd-neighbor-advert iifname "eth0" '
                '@nh,384,128 0x20010db8000000000000000000000011 accept') in r
        assert '@nh,384,128 0x20010db8000000000000000000000001 accept' in r   # prefix stripped
        assert 'icmpv6 type nd-neighbor-advert drop;' in r

    def test_dhcpv6_snoop(self):
        r = il.dhcpv6_snoop_ruleset('eth0')
        assert 'table bridge dhcp6snoop' in r and 'iifname != "eth0" udp sport 547 drop' in r

    def test_ra_limit(self):
        r = il.ra_limit_ruleset(5)
        assert 'icmpv6 type nd-router-advert limit rate 5/second accept' in r
        assert 'icmpv6 type nd-router-advert drop' in r

    def test_dnsmasq_dhcpv6(self):
        cmd = il.dnsmasq_dhcpv6_cmd('2001:db8:3::/64', 0x100, 0x150)
        assert 'dnsmasq' in cmd and '--dhcp-range=2001:db8:3::100,2001:db8:3::150,64,2m' in cmd


class TestAttackCommands:
    def test_thc_wrappers_are_capped(self):
        assert 'timeout 5 atk6-fake_router6 eth0' in il.fake_router6_cmd('2001:db8:bad::/64', 'eth0')
        assert 'atk6-fake_router6 eth0 2001:db8:5::/64' in il.fake_router6_cmd('2001:db8:5', 'eth0')
        assert 'timeout 5 atk6-parasite6 -l eth0' in il.parasite6_cmd('eth0')
        assert 'timeout 5 atk6-flood_router26 eth0' in il.flood_router26_cmd('eth0')

    def test_probe_cmd_round_trips(self):
        for builder, mode in ((lambda: il.fake_ra_cmd('eth0', 'fe80::bad', '02:00:00:00:0b:ad',
                                                      '2001:db8:bad::'), 'fake_ra'),
                              (lambda: il.fake_na_cmd('eth0', '2001:db8::1', '02:00:00:00:00:02',
                                                      'fe80::2', '2001:db8::11', 'aa:bb:cc:dd:ee:ff'), 'fake_na'),
                              (lambda: il.ra_flood_cmd('eth0', '2001:db8:f10'), 'ra_flood')):
            cmd = builder()
            assert cmd.startswith('python3 ') and il.ATTACK_PROBE_PATH in cmd
            spec = json.loads(base64.urlsafe_b64decode(cmd.split()[-1]))
            assert spec['mode'] == mode

    def test_parse_attack_probe(self):
        assert il.parse_attack_probe('{"errors": [], "result": {"sent": 4}}') == \
            {'errors': [], 'result': {'sent': 4}}
        assert il.parse_attack_probe('x') == {'errors': [], 'result': {}}


class TestServerSources:
    def test_counts_distinct_advertise_sources(self):
        replies = {'s3': [types.SimpleNamespace(msg_type='ADVERTISE', src='fe80::1'),
                          types.SimpleNamespace(msg_type='ADVERTISE', src='fe80::66'),
                          types.SimpleNamespace(msg_type='REPLY', src='fe80::99')]}
        assert il.server_sources(([], replies)) == {'fe80::1', 'fe80::66'}
        assert il.server_sources(([], {})) == set()


class TestProbeFrames:
    def test_router_advert(self, probe):
        body = probe._router_advert('02:00:00:00:00:01', '2001:db8:bad::', 64, 1800)
        assert body[0] == 134 and body[1] == 0                   # type nd-router-advert, code 0
        assert len(body) == 56                                   # RA header + SLLA + prefix option

    def test_frame_is_ipv6_hoplimit_255(self, probe):
        ra = probe._router_advert('02:00:00:00:00:01', '2001:db8:bad::', 64, 1800)
        frame = probe._ipv6_frame(b'\x02\x00\x00\x00\x00\x01', b'\x33\x33\x00\x00\x00\x01',
                                  'fe80::bad', 'ff02::1', ra)
        assert frame[12:14] == b'\x86\xdd'                       # IPv6 ethertype
        assert frame[14 + 7] == 255                              # hop limit
        icmp = frame[14 + 40:]
        assert icmp[0] == 134 and icmp[2:4] != b'\x00\x00'       # type + a filled checksum

    def test_neighbor_advert_override(self, probe):
        body = probe._neighbor_advert('2001:db8::1', '02:00:00:00:00:02')
        assert body[0] == 136                                     # type nd-neighbor-advert
        assert body[4] & 0x20                                     # the override flag (top byte of flags)

    def test_multicast_mac(self, probe):
        assert probe._multicast_mac('ff02::1') == b'\x33\x33\x00\x00\x00\x01'

    def test_main_rejects_unknown_mode(self, probe):
        import io
        import contextlib
        arg = base64.urlsafe_b64encode(json.dumps({'mode': 'nope'}).encode()).decode()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            probe.main(['ipv6_attack_probe.py', arg])
        out = json.loads(buf.getvalue())
        assert out['result'] == {} and any('unknown mode' in e for e in out['errors'])
