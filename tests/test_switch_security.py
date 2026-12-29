"""Unit tests of lib/switch_security.py and lib/switch_probe.py (the switch-security lab).

The parsers run on captured / synthetic command outputs, the shell command builders through ``sh
-n``, and the probe's frame builders and spec encoding are checked directly (no raw sockets).
"""
import base64
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import switch_security as ss   # noqa: E402

_PROBE_PATH = _REPO / 'lib' / 'switch_probe.py'


@pytest.fixture(scope='module')
def probe():
    spec = importlib.util.spec_from_file_location('switch_probe_under_test', _PROBE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# a `bridge -d link show` output: eth0 hardened (cap + guards), eth1 bare
BRIDGE_LINK = """\
3: eth0@if5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master br0 state forwarding priority 32 cost 100
    hairpin off guard on root_block on fastleave off learning off flood on mcast_flood on neigh_suppress off vlan_tunnel off isolated off locked on mab off fdb_max_learned 16
4: eth1@if7: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master br0 state forwarding priority 32 cost 100
    hairpin off guard off root_block off fastleave off learning on flood on mcast_flood on neigh_suppress off vlan_tunnel off isolated off locked off mab off fdb_max_learned 0
"""


class TestPortSettings:
    def test_parse(self):
        s = ss.parse_port_settings(BRIDGE_LINK)
        assert set(s) == {'eth0', 'eth1'}
        assert s['eth0']['fdb_max_learned'] == 16 and s['eth0']['root_block'] is True
        assert s['eth0']['guard'] is True and s['eth0']['locked'] is True
        assert s['eth1']['fdb_max_learned'] == 0 and s['eth1']['root_block'] is False

    def test_readers(self):
        s = ss.parse_port_settings(BRIDGE_LINK)
        assert ss.fdb_capped(s, 'eth0') and not ss.fdb_capped(s, 'eth1')
        assert not ss.fdb_capped(s, 'missing')
        assert ss.root_blocked(s, 'eth0') and not ss.root_blocked(s, 'eth1')
        assert ss.bpdu_guarded(s, 'eth0') and not ss.bpdu_guarded(s, 'eth1')

    def test_port_secured(self):
        s = ss.parse_port_settings(BRIDGE_LINK)
        assert ss.port_secured(s, 'eth0')            # locked on + learning off
        assert not ss.port_secured(s, 'eth1')        # locked off
        assert not ss.port_secured(s, 'missing')

    def test_a_huge_cap_is_not_a_limit(self):
        s = ss.parse_port_settings(BRIDGE_LINK.replace('fdb_max_learned 16', 'fdb_max_learned 99999'))
        assert not ss.fdb_capped(s, 'eth0')      # above at_most: as good as no limit


class TestRenderers:
    def test_dhcp_snoop(self):
        r = ss.dhcp_snoop_ruleset('eth0')
        assert 'table bridge dhcpsnoop' in r
        assert 'iifname != "eth0" udp sport 67 drop' in r

    def test_dai(self):
        r = ss.dai_ruleset({'eth0': ('10.0.0.2', '02:53:52:aa:bb:cc'),
                            'eth1': ('10.0.0.3/24', '02-53-52-dd-ee-ff')})
        assert 'table bridge dai' in r
        assert 'arp operation reply iifname "eth0" arp saddr ip 10.0.0.2 arp saddr ether 02:53:52:aa:bb:cc accept' in r
        assert 'arp saddr ip 10.0.0.3 ' in r                      # the prefix is stripped
        assert '02:53:52:dd:ee:ff' in r                           # the MAC is normalised
        assert r.rstrip().endswith('}')
        assert 'arp operation reply drop;' in r

    def test_source_guard(self):
        r = ss.source_guard_ruleset({'eth0': ('10.0.0.2', '02:53:52:aa:bb:cc')})
        assert 'table bridge srcguard' in r
        assert 'iifname "eth0" ether saddr 02:53:52:aa:bb:cc ip saddr 10.0.0.2 accept' in r
        assert 'iifname "eth0" ip saddr != 10.0.0.2 drop' in r

    def test_nft_load_cmd_is_safe(self):
        cmd = ss.nft_load_cmd(ss.dhcp_snoop_ruleset('eth0'))
        assert cmd.startswith('printf %s ') and '| nft -f -' in cmd
        _sh_n(cmd)


def _sh_n(command):
    """`sh -n` the command (syntax only, nothing runs)."""
    r = subprocess.run(['sh', '-n', '-c', command], capture_output=True, text=True)
    assert r.returncode == 0, f"sh -n failed for {command!r}: {r.stderr}"


class TestAttackCommands:
    def test_builders_are_valid_shell(self):
        _sh_n(ss.mac_flood_cmd('eth0'))
        _sh_n(ss.dhcp_starve_cmd('eth0'))
        _sh_n(ss.arp_spoof_cmd('10.0.0.2', '10.0.0.1', 'eth0'))

    def test_mac_flood_is_capped(self):
        assert 'timeout 5 macof -i eth0' in ss.mac_flood_cmd('eth0', seconds=5)


class TestProbeCommands:
    def test_vlan_hop_cmd_round_trips(self):
        cmd = ss.vlan_hop_cmd('eth0', 'eth1', 'SRE-HOP-1234', tags=())
        assert cmd.startswith('python3 ') and ss.SWITCH_PROBE_PATH in cmd
        spec = json.loads(base64.urlsafe_b64decode(cmd.split()[-1]))
        assert spec['mode'] == 'vlan_hop' and spec['tags'] == [] and spec['marker'] == 'SRE-HOP-1234'

    def test_source_spoof_cmd_round_trips(self):
        cmd = ss.source_spoof_cmd('eth0', 'eth1', '10.0.0.2', '02:53:52:aa:bb:cc', '10.0.0.9',
                                  '02:53:52:aa:bb:cc', '10.0.0.3', '02:53:52:dd:ee:ff', 'SRE-SRC-1',
                                  port=9999)
        spec = json.loads(base64.urlsafe_b64decode(cmd.split()[-1]))
        assert spec['mode'] == 'source_spoof' and spec['legit_ip'] == '10.0.0.2'
        assert spec['spoof_ip'] == '10.0.0.9' and spec['port'] == 9999

    def test_bpdu_cmd_round_trips(self):
        spec = json.loads(base64.urlsafe_b64decode(ss.bpdu_cmd('eth0', root_priority=0).split()[-1]))
        assert spec['mode'] == 'bpdu' and spec['root_priority'] == 0

    def test_parse_switch_probe(self):
        doc = '{"errors": [], "result": {"arrived": false, "tags": []}}'
        assert ss.parse_switch_probe(doc) == {'errors': [], 'result': {'arrived': False, 'tags': []}}
        assert ss.parse_switch_probe('') == {'errors': [], 'result': {}}
        assert ss.parse_switch_probe('not json') == {'errors': [], 'result': {}}


class TestProbeFrames:
    def test_bpdu_frame(self, probe):
        body = probe._bpdu(0, b'\x02\x00\x00\x00\x00\x01', b'\x02\x00\x00\x00\x00\x02')
        assert body[:4] == b'\x00\x00\x00\x00'               # protocol id, version, config BPDU type
        assert len(body) == 35

    def test_ipv4_udp_carries_the_marker(self, probe):
        pkt = probe._ipv4_udp('10.0.0.2', '10.0.0.3', 9999, 9999, b'SRE-SRC-1')
        assert pkt[0] == 0x45 and b'SRE-SRC-1' in pkt        # IPv4 version/ihl, the payload

    def test_tagged_stack(self, probe):
        untagged = probe._tagged(0x0800, [], b'\x02\x00\x00\x00\x00\x02', b'\xff' * 6, b'x')
        assert untagged[12:14] == b'\x08\x00'                # no tag: ethertype right after the MACs
        double = probe._tagged(0x0800, [10, 20], b'\x02\x00\x00\x00\x00\x02', b'\xff' * 6, b'x')
        assert double[12:14] == b'\x81\x00' and double[16:18] == b'\x81\x00'  # two 802.1Q tags

    def test_main_rejects_unknown_mode(self, probe):
        out = _run_probe(probe, {'mode': 'nope'})
        assert out['result'] == {} and any('unknown mode' in e for e in out['errors'])


def _run_probe(probe, spec):
    import io
    import contextlib
    arg = base64.urlsafe_b64encode(json.dumps(spec).encode()).decode()
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        probe.main(['switch_probe.py', arg])
    return json.loads(buf.getvalue())
