"""Tests of lib/nat64.py: the addresses of RFC 6052, the configurations of tayga and clatd, DS-Lite
tunnels and routes read from iproute2's JSON, the PREF64 option, the time a client without Happy
Eyeballs waits, the parsers of the fetches, the given services.

The outputs come from the evaluations of the IPv6 transition lab on a room workstation (Debian 13,
kernel 6.12, tayga 0.9.2, clatd 2.1, curl 8.14, wget 1.25; tests/mock_data/ipv6_transition/, where
`final` is a solved project and `untouched` a fresh one).
"""
import json
import sys
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, IPv6Address, IPv6Interface, IPv6Network
from pathlib import Path
from unittest.mock import MagicMock

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import nat64  # noqa: E402

MOCK = _REPO / 'tests' / 'mock_data' / 'ipv6_transition'


def _captured(kind: str) -> dict:
    return json.loads((MOCK / f'{kind}.json').read_text())


def _output(kind: str, machine: str, start: str, step: int = 1):
    """(stdout, exit code) of the one command of *machine* that starts with *start*."""
    found = [result for command, result in _captured(kind)['outputs'][f"{machine} {step}"].items()
             if command.startswith(start)]
    assert len(found) == 1, (kind, machine, start, len(found))
    return found[0][0], found[0][1]


def _data(kind: str) -> dict:
    """The data of the project of a capture (`ips`, `nets`, `ips6`, `nets6` as their JSON forms).
    A test that reads a capture takes the values of its instance from here, never from a literal:
    a capture recorded again draws other values."""
    return json.loads(_captured(kind)['data'])['data']


def _address(interface: str) -> str:
    """`192.0.2.7/24` -> `192.0.2.7`."""
    return interface.split('/')[0]


# ---------------------------------------------------------------------------
# RFC 6052
# ---------------------------------------------------------------------------

# the table of RFC 6052 section 2.4: 192.0.2.33 under each prefix length
RFC_6052_TABLE = [
    ('2001:db8::/32', '2001:db8:c000:221::'),
    ('2001:db8:100::/40', '2001:db8:1c0:2:21::'),
    ('2001:db8:122::/48', '2001:db8:122:c000:2:2100::'),
    ('2001:db8:122:300::/56', '2001:db8:122:3c0:0:221::'),
    ('2001:db8:122:344::/64', '2001:db8:122:344:c0:2:2100::'),
    ('2001:db8:122:344::/96', '2001:db8:122:344::192.0.2.33'),
]


class TestRfc6052:
    @pytest.mark.parametrize('prefix, address', RFC_6052_TABLE)
    def test_the_table_of_the_rfc(self, prefix, address):
        assert nat64.embed_ipv4(prefix, '192.0.2.33') == IPv6Address(address)
        assert nat64.extract_ipv4(prefix, address) == IPv4Address('192.0.2.33')

    def test_the_well_known_prefix(self):
        assert str(nat64.embed_ipv4(nat64.WELL_KNOWN_PREFIX, '192.0.2.33')) == '64:ff9b::c000:221'
        assert nat64.extract_ipv4('64:ff9b::/96', '64:ff9b::c000:221') == IPv4Address('192.0.2.33')

    @pytest.mark.parametrize('length', nat64.RFC6052_LENGTHS)
    def test_octet_8_stays_zero_and_the_round_trip_holds(self, length):
        prefix = IPv6Network((int(IPv6Address('2001:db8:aaaa:bbbb:cc00::')) >> (128 - length) << (128 - length),
                              length))
        for text in ('255.255.255.255', '1.2.3.4', '203.0.113.200'):
            address = nat64.embed_ipv4(prefix, text)
            assert address in prefix
            assert int(address).to_bytes(16, 'big')[8] == (0xcc if length == 96 else 0)   # u, or part of a /96
            assert nat64.extract_ipv4(prefix, address) == IPv4Address(text)

    def test_arguments_of_other_types(self):
        expected = IPv6Address('64:ff9b::c000:221')
        assert nat64.embed_ipv4(IPv6Network('64:ff9b::/96'), IPv4Address('192.0.2.33')) == expected
        assert nat64.embed_ipv4('64:ff9b::/96', IPv4Interface('192.0.2.33/24')) == expected
        assert nat64.extract_ipv4('64:ff9b::/96', IPv6Interface('64:ff9b::c000:221/96')) == IPv4Address('192.0.2.33')

    def test_a_length_the_rfc_does_not_allow(self):
        with pytest.raises(ValueError, match='/80'):
            nat64.embed_ipv4('2001:db8::/80', '192.0.2.33')

    def test_extract_outside_the_prefix_or_from_no_address(self):
        assert nat64.extract_ipv4('64:ff9b::/96', '2001:db8::c000:221') is None
        assert nat64.extract_ipv4('64:ff9b::/96', 'not an address') is None

    def test_the_dotted_form_is_for_a_96_only(self):
        assert nat64.dotted_form('64:ff9b::/96', '192.0.2.33') == '64:ff9b::192.0.2.33'
        assert nat64.dotted_form('2001:db8:122:344::/96', '192.0.2.33') == '2001:db8:122:344::192.0.2.33'
        assert nat64.dotted_form('2001:db8:122::/48', '192.0.2.33') == '2001:db8:122:c000:2:2100::'
        assert IPv6Address(nat64.dotted_form('2001:db8:1:64::/96', '198.51.100.7')) == \
            nat64.embed_ipv4('2001:db8:1:64::/96', '198.51.100.7')

    @pytest.mark.parametrize('address, allowed', [
        ('192.0.2.33', False), ('10.1.2.3', False), ('172.16.0.1', False), ('192.168.255.1', False),
        ('100.64.0.1', False), ('127.0.0.1', False), ('169.254.1.1', False), ('224.0.0.5', False),
        ('8.8.8.8', True), ('80.22.176.102', True), ('172.32.0.1', True), ('192.167.1.1', True)])
    def test_what_the_well_known_prefix_may_carry(self, address, allowed):
        assert nat64.well_known_prefix_allows(address) is allowed

    def test_ipv4only_arpa(self):
        assert [str(a) for a in nat64.ipv4only_answers('64:ff9b::/96')] == ['64:ff9b::c000:aa', '64:ff9b::c000:ab']
        assert [str(a) for a in nat64.ipv4only_answers('2001:db8:463d:64::/96')] == \
            ['2001:db8:463d:64::c000:aa', '2001:db8:463d:64::c000:ab']       # what the operator's DNS64 answered

    @pytest.mark.parametrize('prefix', ['64:ff9b::/96', '2001:db8:463d:64::/96', '2001:db8:122::/48',
                                        '2001:db8:122:344::/64', '2001:db8::/32', '2001:db8:100::/40',
                                        '2001:db8:122:300::/56'])
    def test_the_prefix_found_from_ipv4only_arpa(self, prefix):
        answers = [str(a) for a in nat64.ipv4only_answers(prefix)]
        assert nat64.prefix_from_ipv4only(answers) == IPv6Network(prefix)
        assert nat64.prefix_from_ipv4only(answers[1:]) == IPv6Network(prefix)

    def test_no_prefix_from_other_answers(self):
        assert nat64.prefix_from_ipv4only([]) is None
        assert nat64.prefix_from_ipv4only(['2001:db8::1', 'garbage']) is None


# ---------------------------------------------------------------------------
# tayga
# ---------------------------------------------------------------------------

class TestTayga:
    def test_render(self):
        data = _data('final')
        pool = IPv4Network(data['nets']['b_pool'])
        text = nat64.render_tayga_conf('64:ff9b::/96', pool[1], pool, ipv6_addr=_address(data['ips6']['b_tayga']))
        assert text == _output('final', 'b_gw', 'cat /etc/tayga.conf')[0]

    def test_render_with_maps_and_without_pool(self):
        text = nat64.render_tayga_conf(IPv6Network('2001:db8:1:64::/96'), IPv4Interface('198.51.100.1/24'),
                                       maps=[('198.51.100.9', IPv6Interface('2001:db8:1::9/64'))], data_dir=None,
                                       tun_device='plat')
        assert text == ("tun-device plat\nipv4-addr 198.51.100.1\nprefix 2001:db8:1:64::/96\n"
                        "map 198.51.100.9 2001:db8:1::9\n")

    def test_parse_what_was_rendered(self):
        text = nat64.render_tayga_conf('2001:db8:1:64::/96', '198.51.100.1', '198.51.100.0/25',
                                       ipv6_addr='2001:db8:1::64', maps=[('198.51.100.200', '2001:db8:1::9')])
        conf = nat64.parse_tayga_conf(text)
        assert (conf.tun_device, conf.data_dir, conf.errors) == ('nat64', '/var/spool/tayga', [])
        assert conf.ipv4_addr == IPv4Address('198.51.100.1') and conf.ipv6_addr == IPv6Address('2001:db8:1::64')
        assert conf.prefix == IPv6Network('2001:db8:1:64::/96')
        assert conf.dynamic_pool == IPv4Network('198.51.100.0/25')
        assert conf.maps == [(IPv4Address('198.51.100.200'), IPv6Address('2001:db8:1::9'))]

    def test_the_file_the_package_ships(self):
        """Debian's sample file (an untouched machine): its own example values, comments ignored."""
        conf = nat64.parse_tayga_conf(_output('untouched', 'b_gw', 'cat /etc/tayga.conf')[0])
        assert conf.tun_device == 'nat64' and conf.errors == []
        assert conf.ipv4_addr == IPv4Address('192.168.255.1')
        assert conf.prefix == IPv6Network('2001:db8:1:ffff::/96')
        assert conf.dynamic_pool == IPv4Network('192.168.255.0/24')
        assert conf.ipv6_addr is None and conf.maps == []

    def test_what_a_student_types(self):
        conf = nat64.parse_tayga_conf("# mine\n  TUN-DEVICE nat64   # the device\nprefix 64:ff9b::1/96\n"
                                      "ipv4-addr 10.0.0.300\nprefix 64:ff9b::/96\nmap 10.0.0.2\n\n")
        assert conf.tun_device == 'nat64'
        assert conf.prefix == IPv6Network('64:ff9b::/96')        # host bits accepted, the last line wins
        assert conf.ipv4_addr is None and conf.errors == ['ipv4-addr 10.0.0.300']
        assert conf.maps == []
        assert nat64.parse_tayga_conf(None).prefix is None

    def test_commands(self):
        commands = nat64.nat64_commands('64:ff9b::/96', '172.26.96.0/24')
        assert commands[1] == nat64.MAKE_TUN_CMD
        assert commands[-4:] == ['ip link set nat64 up', 'ip route replace 172.26.96.0/24 dev nat64',
                                 'ip -6 route replace 64:ff9b::/96 dev nat64', 'tayga --config /etc/tayga.conf']
        assert 'tayga --config /etc/tayga.conf --mktun' in commands[3]
        assert commands.index(nat64.MAKE_TUN_CMD) < 3            # the node before the device

    def test_masquerade_rules(self):
        text = nat64.masquerade_rules('sre_nat', '172.26.96.7/24', 'eth0')
        assert text.startswith('table ip sre_nat {') and text.endswith('}\n')
        assert 'ip saddr 172.26.96.0/24 oifname "eth0" masquerade' in text
        assert 'type nat hook postrouting priority srcnat' in text

    def test_install(self):
        ns = MagicMock()
        text = nat64.install_nat64(ns, 'isp', prefix='2001:db8:1:64::/96', ipv4_addr='198.51.100.1',
                                   pool='198.51.100.0/25', route_pool='198.51.100.0/24',
                                   maps=[('198.51.100.200', '2001:db8:1::9')], step=2)
        ns.file.assert_called_once_with('isp', '/etc/tayga.conf', text, step=2)
        commands = [c.args[1] for c in ns.cmd.call_args_list]
        assert commands == nat64.nat64_commands('2001:db8:1:64::/96', '198.51.100.0/24')
        assert 'dynamic-pool 198.51.100.0/25' in text and 'map 198.51.100.200 2001:db8:1::9' in text
        assert all(c.kwargs == {'step': 2} for c in ns.cmd.call_args_list)

    def test_the_defaults_file_turns_the_helpers_off(self):
        assert 'CONFIGURE_IFACE="no"' in nat64.TAYGA_DEFAULTS_BY_HAND
        assert 'CONFIGURE_NAT44="no"' in nat64.TAYGA_DEFAULTS_BY_HAND


# ---------------------------------------------------------------------------
# clatd
# ---------------------------------------------------------------------------

class TestClatd:
    def test_render(self):
        data = _data('final')
        text = nat64.render_clatd_conf(clat_v6_addr=_address(data['ips6']['d_clat']),
                                       plat_prefix=data['nets6']['plat'], v4_conncheck_delay=None)
        assert text == _output('final', 'd_cpe', 'cat /etc/clatd.conf')[0]

    def test_parse(self):
        conf = nat64.parse_clatd_conf("# a comment\n clat-v6-addr = 2001:DB8:1::C  # mine\n"
                                      "PLAT-PREFIX=2001:db8:1:64::/96\nquiet\n")
        assert conf == {'clat-v6-addr': '2001:DB8:1::C', 'plat-prefix': '2001:db8:1:64::/96'}
        assert nat64.parse_clatd_conf(None) == {}

    def test_the_file_the_package_ships_sets_nothing(self):
        assert nat64.parse_clatd_conf(_output('untouched', 'd_cpe', 'cat /etc/clatd.conf')[0]) == {}

    def test_values_compared_as_addresses(self):
        conf = nat64.parse_clatd_conf("clat-v6-addr=2001:DB8:1:0::C\nplat-prefix=2001:db8:1:64::1/96\nclat-dev=clat\n")
        assert nat64.clatd_value_is(conf, 'clat-v6-addr', IPv6Address('2001:db8:1::c'))
        assert nat64.clatd_value_is(conf, 'plat-prefix', IPv6Network('2001:db8:1:64::/96'))
        assert not nat64.clatd_value_is(conf, 'plat-prefix', '64:ff9b::/96')
        assert not nat64.clatd_value_is(conf, 'clat-v4-addr', '192.0.0.1')              # absent
        assert not nat64.clatd_value_is({'clat-v6-addr': 'shared'}, 'clat-v6-addr', '2001:db8:1::c')


# ---------------------------------------------------------------------------
# DS-Lite: tunnels, links, routes
# ---------------------------------------------------------------------------

class TestDsLite:
    def test_the_addresses_of_the_rfc(self):
        assert nat64.B4_ADDRESS == IPv4Interface('192.0.0.2/29') and nat64.AFTR_ADDRESS == IPv4Interface('192.0.0.1/29')
        assert nat64.B4_ADDRESS.network == nat64.DSLITE_NET

    def test_mtu(self):
        assert nat64.dslite_mtu() == 1460 and nat64.dslite_mtu(encaplimit=True) == 1452
        assert nat64.dslite_mtu(1280) == 1240

    def test_commands(self):
        commands = nat64.dslite_commands('dslite', IPv6Interface('2001:db8:1::2/64'), '2001:db8:2::1',
                                         nat64.B4_ADDRESS)
        assert commands == ['ip link del dslite 2>/dev/null; true',
                            'ip link add name dslite type ip6tnl mode ipip6 local 2001:db8:1::2 '
                            'remote 2001:db8:2::1 encaplimit none',
                            'ip link set dslite up', 'ip addr replace 192.0.0.2/29 dev dslite']
        assert 'encaplimit' not in nat64.dslite_commands('t', '2001:db8::1', '2001:db8::2', '192.0.0.1/29',
                                                         encaplimit=None)[1]

    def test_the_tunnel_of_a_solved_b4(self):
        data = _data('final')
        tunnels = nat64.parse_ip6_tunnels(_output('final', 'e_b4', 'ip -j -d link show')[0])
        assert [t.name for t in tunnels] == ['dslite']                   # ip6tnl0 left out
        tunnel = tunnels[0]
        assert (tunnel.proto, tunnel.mtu, tunnel.up, tunnel.encap_limit) == ('ipip6', 1460, True, None)
        b4, aftr = data['ips6']['e_b4'], data['ips6']['e_aftr']
        assert tunnel.joins(b4, aftr) and not tunnel.joins(aftr, b4)
        assert nat64.find_tunnel(tunnels, b4, aftr) is tunnel
        assert nat64.find_tunnel(tunnels, aftr, b4) is None
        other = nat64.find_tunnel(nat64.parse_ip6_tunnels(_output('final', 'e_aftr', 'ip -j -d link show')[0]),
                                  aftr, b4)
        assert other is not None and other.up and other.mtu == 1460

    def test_no_tunnel_on_a_fresh_machine(self):
        assert nat64.parse_ip6_tunnels(_output('untouched', 'e_b4', 'ip -j -d link show')[0]) == []
        assert nat64.parse_ip6_tunnels('') == [] and nat64.parse_ip6_tunnels('not json') == []
        assert nat64.parse_ip6_tunnels('{"ifname": "x"}') == [] and nat64.parse_ip6_tunnels('[3, null]') == []

    def test_the_default_encapsulation_limit_and_other_kinds(self):
        """`ip -6 tunnel add` without `encaplimit none`: the option is there (8 bytes less), and a
        tunnel that carries IPv6 only is no DS-Lite tunnel."""
        links = json.dumps([
            {"ifname": "t1", "flags": ["POINTOPOINT", "NOARP"], "mtu": 1452,
             "linkinfo": {"info_kind": "ip6tnl", "info_data": {"proto": "ipip6", "remote": "2001:db8::2",
                                                                "local": "2001:db8::1", "encap_limit": 4}}},
            {"ifname": "t2", "flags": ["UP"], "mtu": 1452,
             "linkinfo": {"info_kind": "ip6tnl", "info_data": {"proto": "ip6ip6", "remote": "2001:db8::2",
                                                                "local": "2001:db8::1", "encap_limit": 4}}},
            {"ifname": "t3", "flags": ["UP"], "mtu": "?",
             "linkinfo": {"info_kind": "ip6tnl", "info_data": {"proto": "any", "remote": "any", "local": "any"}}}])
        t1, t2, t3 = nat64.parse_ip6_tunnels(links)
        assert (t1.encap_limit, t1.up, t1.mtu) == (4, False, 1452) and t1.joins('2001:db8::1', '2001:db8::2')
        assert not t2.joins('2001:db8::1', '2001:db8::2')
        assert (t3.local, t3.remote, t3.mtu) == (None, None, None) and not t3.joins('2001:db8::1', '2001:db8::2')
        assert not t1.joins('nonsense', '2001:db8::2')

    def test_link_is_up(self):
        links = _output('final', 'b_gw', 'ip -j -d link show')[0]
        assert nat64.link_is_up(links, 'nat64') and nat64.link_is_up(links, 'nat64', kind='tun')
        assert not nat64.link_is_up(links, 'nat64', kind='ip6tnl')
        assert not nat64.link_is_up(links, 'ip6tnl0')                    # there, but down
        assert not nat64.link_is_up(links, 'clat')
        assert nat64.link_is_up(_output('final', 'd_cpe', 'ip -j -d link show')[0], 'clat', kind='tun')
        assert nat64.link_is_up(_output('final', 'e_b4', 'ip -j -d link show')[0], 'dslite', kind='ip6tnl')
        assert not nat64.link_is_up(_output('untouched', 'b_gw', 'ip -j -d link show')[0], 'nat64')
        assert not nat64.link_is_up('', 'nat64') and not nat64.link_is_up('{}', 'nat64')
        assert not nat64.link_is_up('[1, {"ifname": "nat64", "flags": null}]', 'nat64')

    def test_a_tun_device_nobody_reads_is_up_all_the_same(self):
        links = json.dumps([{"ifname": "nat64", "flags": ["POINTOPOINT", "MULTICAST", "NOARP", "NO-CARRIER", "UP"],
                             "linkinfo": {"info_kind": "tun"}}])
        assert nat64.link_is_up(links, 'nat64', kind='tun')

    def test_routes(self):
        v4 = _output('final', 'b_gw', 'ip -j route show')[0]
        v6 = _output('final', 'b_gw', 'ip -j -6 route show')[0]
        pool = _data('final')['nets']['b_pool']
        assert nat64.routes_through(v4, 'nat64') == [pool]
        assert nat64.routes_through(v6, 'nat64') == ['64:ff9b::/96', 'fe80::/64']
        assert nat64.has_route(v4, pool, 'nat64') and not nat64.has_route(v4, pool, 'eth0')
        assert nat64.has_route(v6, '64:ff9b::/96', 'nat64') and nat64.has_route(v6, IPv6Network('64:ff9b::/96'))
        assert nat64.has_route(v4, 'default', 'eth0') and not nat64.has_route(v4, 'default', 'nat64')
        assert not nat64.has_route(v4, '172.26.0.0/16') and not nat64.has_route(v4, 'nonsense')
        clat = _output('final', 'd_cpe', 'ip -j route show')[0]
        assert nat64.has_route(clat, 'default', 'clat') and nat64.routes_through(clat, 'clat') == ['default']
        aftr = _output('final', 'e_aftr', 'ip -j route show')[0]
        assert nat64.has_route(aftr, _data('final')['nets']['lan_e'], 'dslite')
        untouched = _output('untouched', 'b_gw', 'ip -j -6 route show')[0]
        assert not nat64.has_route(untouched, '64:ff9b::/96') and nat64.routes_through(untouched, 'nat64') == []
        assert nat64.routes_through('nope', 'eth0') == [] and not nat64.has_route('nope', 'default')

    def test_an_unreachable_route_is_no_route_to_somewhere(self):
        routes = json.dumps([{"type": "unreachable", "dst": "2001:db8:43b9::/48", "dev": "lo", "metric": 1024},
                             {"type": "blackhole", "dst": "198.51.100.0/24"},
                             {"dst": "2001:db8:1::7", "dev": "eth0"}, {"dst": "192.0.2.9", "dev": "eth0"}, 7])
        assert not nat64.has_route(routes, '2001:db8:43b9::/48')
        assert not nat64.has_route(routes, '198.51.100.0/24')
        assert nat64.has_route(routes, '2001:db8:1::7/128', 'eth0') and nat64.has_route(routes, '192.0.2.9/32')


# ---------------------------------------------------------------------------
# PREF64
# ---------------------------------------------------------------------------

class TestPref64:
    def test_lifetime_is_a_multiple_of_8(self):
        assert [nat64.pref64_lifetime(s) for s in (0, 1, 8, 1800, 1801, 65528, 70000, -5)] == \
            [0, 8, 8, 1800, 1808, 65528, 65528, 0]

    def test_option_bytes(self):
        option = nat64.pref64_option('64:ff9b::/96', 1800)
        assert option == bytes.fromhex('2602' '0708' '0064ff9b' '00000000' '00000000')   # 1800 / 8 = 225 = 0xe1 << 3
        assert nat64.parse_pref64_option(option) == {'prefix': '64:ff9b::/96', 'lifetime': 1800}

    @pytest.mark.parametrize('prefix, code', [('2001:db8:6cad:64::/96', 0), ('2001:db8:122:344::/64', 1),
                                              ('2001:db8:122:300::/56', 2), ('2001:db8:122::/48', 3),
                                              ('2001:db8:100::/40', 4), ('2001:db8::/32', 5)])
    def test_every_length(self, prefix, code):
        option = nat64.pref64_option(prefix, 1704)
        assert len(option) == 16 and option[3] & 0x7 == code
        assert nat64.parse_pref64_option(option) == {'prefix': prefix, 'lifetime': 1704}

    def test_what_is_no_pref64_option(self):
        option = nat64.pref64_option('64:ff9b::/96', 600)
        assert nat64.parse_pref64_option(option[:15]) is None
        assert nat64.parse_pref64_option(bytes([3]) + option[1:]) is None                 # another option
        assert nat64.parse_pref64_option(option[:1] + bytes([3]) + option[2:]) is None    # another length
        assert nat64.parse_pref64_option(option[:3] + bytes([option[3] | 0x7]) + option[4:]) is None   # code 7
        with pytest.raises(ValueError):
            nat64.pref64_option('64:ff9b::/80', 600)

    RADVD = ("interface eth1\n{\n    AdvSendAdvert on;\n    prefix 2001:db8:1:20::/64\n    {\n        AdvOnLink on;\n"
             "    };\n};\n")

    def test_the_statement_goes_at_the_end_of_the_interface_block(self):
        text = nat64.add_nat64prefix(self.RADVD, '2001:db8:1:64::/96', 1704)
        assert text == self.RADVD[:-3] + "    nat64prefix 2001:db8:1:64::/96 { AdvValidLifetime 1704; };\n};\n"
        assert nat64.add_nat64prefix(self.RADVD.rstrip('\n'), '2001:db8:1:64::7/96') == \
            self.RADVD[:-3] + "    nat64prefix 2001:db8:1:64::/96 { };\n};\n"

    def test_a_file_without_a_block(self):
        with pytest.raises(ValueError):
            nat64.add_nat64prefix("# empty\n", '64:ff9b::/96')


# ---------------------------------------------------------------------------
# A client without Happy Eyeballs
# ---------------------------------------------------------------------------

class TestFallbackDelay:
    def test_the_timer(self):
        assert nat64.syn_timer_firings(0, 6) == [1, 3, 7, 15, 31, 63]
        assert nat64.syn_timer_firings(4, 9) == [1, 2, 3, 4, 5, 7, 11, 19, 35]
        assert nat64.syn_timer_firings(1, 5) == [1, 2, 4, 8, 16]
        assert nat64.syn_timer_firings(2, 6) == [1, 2, 3, 5, 9, 17]

    # (tcp_syn_retries, tcp_syn_linear_timeouts) -> seconds, measured with curl to an address that
    # never answers (kernel 6.12): 3.0, 7.1, 15.4, 31.4 / 3.0, 7.1, 19.4, 35.6 / 8.2 / 17.4
    @pytest.mark.parametrize('retries, linear, seconds', [
        (1, 0, 3), (2, 0, 7), (3, 0, 15), (4, 0, 31), (1, 4, 3), (2, 4, 7), (3, 4, 19), (4, 4, 35),
        (2, 1, 8), (3, 2, 17)])
    def test_what_was_measured(self, retries, linear, seconds):
        assert nat64.connect_timeout(retries, linear) == seconds

    def test_the_default_of_linux(self):
        assert nat64.connect_timeout(6, 0) == 127 and nat64.connect_timeout(6, 4) == 131

    def test_both_settings_are_accepted(self):
        assert nat64.fallback_delays(2) == {7} and nat64.fallback_delays(3) == {15, 19}
        assert nat64.fallback_delays(4) == {31, 35}

    @pytest.mark.parametrize('text, value', [('15', 15.0), (' 15.4 ', 15.4), ('15,4 s', 15.4), ('7 seconds', 7.0),
                                             ('31 secondes', 31.0), ('3S', 3.0), ('1 sec', 1.0)])
    def test_seconds_as_typed(self, text, value):
        assert nat64.parse_seconds(text) == value

    @pytest.mark.parametrize('text', ['', None, 'fifteen', '15 minutes', '-3', '1.2.3', '15 s s'])
    def test_what_is_no_number_of_seconds(self, text):
        assert nat64.parse_seconds(text) is None

    def test_tolerance(self):
        assert nat64.delay_matches('15', 3) and nat64.delay_matches('15,4', 3) and nat64.delay_matches('16.5', 3)
        assert nat64.delay_matches('19.4 s', 3) and nat64.delay_matches('13.5', 3)
        assert not nat64.delay_matches('17', 3) and not nat64.delay_matches('13.4', 3)
        assert not nat64.delay_matches('7', 3) and not nat64.delay_matches('', 3) and not nat64.delay_matches('0.2', 3)
        assert nat64.delay_matches('7.15', 2) and not nat64.delay_matches('11', 2)
        assert nat64.delay_matches('15.5', 3, tolerance=0.5) and not nat64.delay_matches('15.6', 3, tolerance=0.5)


# ---------------------------------------------------------------------------
# Fetches
# ---------------------------------------------------------------------------

class TestHttp:
    def test_command(self):
        command = nat64.http_cmd('http://[64:ff9b::5016:b066]/ip')
        assert command.startswith('curl -g -s -S --connect-timeout 4 -m 8 -w ')
        assert "'http://[64:ff9b::5016:b066]/ip' 2>&1; echo \"SRE-RC=$?\"" in command
        assert '@@@' not in command
        assert ' -6 ' in nat64.http_cmd('http://x/', family=6) and ' -4 ' in nat64.http_cmd('http://x/', family=4)
        assert ' -4 ' not in nat64.http_cmd('http://x/', family=5)
        assert '-o /dev/null' in nat64.http_cmd('http://x/big', discard=True)
        assert '--connect-timeout 2 -m 20 ' in nat64.http_cmd('http://x/', connect_timeout=2, max_time=20)
        assert nat64.http_cmd('http://x/ip') == nat64.http_cmd('http://x/ip')

    def test_the_commands_are_those_of_the_captures(self):
        data = _data('final')
        server4 = data['ips']['internet'].split('/')[0]
        outputs = _captured('final')['outputs']
        assert nat64.http_cmd(f"http://{server4}/ip") in outputs['e_probe 1']
        assert nat64.http_cmd(f"http://{server4}/big", discard=True) in outputs['e_probe 1']
        assert nat64.http_cmd(f"http://{server4}/ip", family=4) in outputs['d_cpe 1']

    def test_an_answer(self):
        """The page `/ip` through the NAT64 of site B: the server saw the address of `b_gw`."""
        data = _data('final')
        seen, server = _address(data['ips']['b_gw_wan']), _address(data['ips']['internet'])
        fetch = nat64.parse_http(_output('final', 'b_probe', 'curl')[0])
        assert fetch.ok and (fetch.code, fetch.rc, fetch.size) == (200, 0, len(seen) + 1)
        assert fetch.body == seen and fetch.address() == IPv4Address(seen)
        assert IPv6Address(fetch.remote_ip) == nat64.embed_ipv4('64:ff9b::/96', server)
        assert 0 < fetch.time < 1 and not fetch.refused_at_once

    def test_the_fields_of_an_answer(self):
        fetch = nat64.parse_http('203.0.113.7\nSRE-HTTP code=200 time=0.000367 size=12 ip=64:ff9b::c000:221\n'
                                 'SRE-RC=0\n')
        assert fetch.ok and (fetch.body, fetch.code, fetch.rc, fetch.size) == ('203.0.113.7', 200, 0, 12)
        assert fetch.remote_ip == '64:ff9b::c000:221' and fetch.time == pytest.approx(0.000367)

    def test_a_page_that_is_no_address(self):
        fetch = nat64.parse_http(_output('final', 'c_probe', 'curl')[0])
        assert fetch.ok and fetch.body == f"portal of {_data('final')['tld']}" and fetch.address() is None

    def test_a_discarded_megabyte(self):
        fetch = nat64.parse_http(_output('final', 'e_probe', 'curl -g -s -S --connect-timeout 4 -m 8 -o /dev/null')[0])
        assert fetch.ok and fetch.size == nat64.BIG_SIZE and fetch.body == ''

    def test_refused_at_once_and_timed_out(self):
        refused = nat64.parse_http(_output('final', 'a_probe', 'curl -g -s -S -6 --connect-timeout 4 -m 5')[0])
        assert refused.refused_at_once and not refused.ok and (refused.code, refused.rc) == (0, 7)
        assert refused.time < 0.1 and refused.address() is None
        timed_out = nat64.parse_http(_output('untouched', 'a_probe', 'curl -g -s -S -6 --connect-timeout 4 -m 5')[0])
        assert (timed_out.rc, timed_out.code) == (28, 0) and not timed_out.refused_at_once and not timed_out.ok
        assert timed_out.time == pytest.approx(4.0, abs=0.1)

    def test_no_output(self):
        fetch = nat64.parse_http('')
        assert (fetch.ok, fetch.rc, fetch.code, fetch.body, fetch.time) == (False, None, 0, '', None)
        assert not nat64.parse_http(None).ok
        assert not nat64.parse_http('SRE-HTTP code=200 time=0.1 size=3 ip=::1\n').ok      # no exit status

    def test_get_http(self):
        grade = MagicMock()
        grade.test.return_value = (_output('final', 'b_probe', 'curl')[0], 0)
        fetch = nat64.get_http(grade, 'b_probe', 'http://[64:ff9b::5016:b066]/ip', step=2, max_time=10)
        assert fetch.ok
        grade.test.assert_called_once_with('b_probe', nat64.http_cmd('http://[64:ff9b::5016:b066]/ip', max_time=10),
                                           step=2, timeout=16, allow_error=True)


class TestWget:
    def test_command(self):
        data = _data('final')
        url = f"http://{data['host_stale']}.{data['tld']}/"
        command = nat64.wget_cmd(url, timeout=5)
        assert command in _captured('final')['outputs']['a_probe 1']
        assert f"wget -q -T 5 -t 1 -O - {url}" in command and '@@@' not in command and '\n' not in command

    def test_at_once(self):
        fetch = nat64.parse_wget(_output('final', 'a_probe', 'S=$(date')[0])
        assert fetch.ok and 0 <= fetch.seconds < 1 and fetch.body == f"portal of {_data('final')['tld']}"

    def test_after_the_timeout_of_the_first_address(self):
        """An untouched site A: wget gives the IPv6 address up after its own 5 s, then IPv4 answers."""
        fetch = nat64.parse_wget(_output('untouched', 'a_probe', 'S=$(date')[0])
        assert fetch.ok and fetch.seconds == pytest.approx(5.0, abs=0.3)
        assert fetch.body == f"portal of {_data('untouched')['tld']}"

    def test_the_fields_of_a_fetch(self):
        fetch = nat64.parse_wget('portal of depot\n\nSRE-WGET rc=0 ms=5010\n')
        assert fetch.ok and fetch.seconds == pytest.approx(5.01) and fetch.body == 'portal of depot'

    def test_failure_and_nothing(self):
        fetch = nat64.parse_wget('\nSRE-WGET rc=4 ms=10007\n')
        assert not fetch.ok and fetch.rc == 4 and fetch.seconds == pytest.approx(10.007) and fetch.body == ''
        nothing = nat64.parse_wget('')
        assert (nothing.ok, nothing.rc, nothing.seconds) == (False, None, None)

    def test_get_wget(self):
        grade = MagicMock()
        grade.test.return_value = ('page\n\nSRE-WGET rc=0 ms=12\n', 0)
        assert nat64.get_wget(grade, 'a_probe', 'http://x/', timeout=5).body == 'page'
        grade.test.assert_called_once_with('a_probe', nat64.wget_cmd('http://x/', timeout=5), step=1, timeout=16,
                                           allow_error=True)


class TestAhosts:
    def test_ipv6_first_by_default(self):
        assert nat64.ahosts_families(_output('untouched', 'a_old', 'getent ahosts')[0]) == [6, 4]

    def test_ipv4_first_with_the_precedence_line(self):
        assert nat64.ahosts_families(_output('final', 'a_old', 'getent ahosts')[0]) == [4, 6]

    def test_other_outputs(self):
        assert nat64.ahosts_families('') == [] and nat64.ahosts_families(None) == []
        assert nat64.ahosts_families('192.0.2.1 STREAM x\n192.0.2.1 DGRAM\nfoo bar\n\n192.0.2.2 RAW\n') == [4, 4]


# ---------------------------------------------------------------------------
# The given services
# ---------------------------------------------------------------------------

class TestGivenServices:
    def test_web_server(self):
        ns = MagicMock()
        nat64.install_web_server(ns, 'internet', 'portal of granary', step=3)
        (machine, path, text), kwargs = ns.file.call_args
        assert (machine, path, kwargs) == ('internet', '/etc/nginx/nginx.conf', {'step': 3})
        assert 'location = /ip { return 200 "$remote_addr\\n"; }' in text
        assert 'location / { return 200 "portal of granary\\n"; }' in text
        assert 'listen 80 default_server;' in text and 'listen [::]:80 default_server;' in text
        assert text.count('{') == text.count('}') and '%(' not in text
        commands = [c.args[1] for c in ns.cmd.call_args_list]
        assert f"head -c {1024 * 1024} /dev/urandom > /var/www/sre/big" in commands[0]
        assert commands[1].startswith('nginx -t ')

    @pytest.mark.parametrize('banner', ['a"; evil', 'two\nlines', 'x$y', '', "it's"])
    def test_a_banner_that_would_break_the_configuration(self, banner):
        with pytest.raises(ValueError):
            nat64.install_web_server(MagicMock(), 'internet', banner)

    def test_named_options_of_a_plain_resolver(self):
        text = nat64.render_named_options()
        assert text.startswith('options {\n') and text.endswith('\n};\n')
        assert '    recursion yes;\n    allow-recursion { any; };\n' in text
        assert 'listen-on-v6 { any; };' in text and 'dnssec-validation no;' in text and 'dns64' not in text

    def test_named_options_of_a_dns64_for_some_clients(self):
        text = nat64.render_named_options(dns64_prefix='2001:db8:1:64::1/96',
                                          dns64_clients=['2001:db8:1:bb::/64', '2001:db8:1:cc::7'])
        assert '    dns64 2001:db8:1:64::/96 { clients { 2001:db8:1:bb::/64; 2001:db8:1:cc::7; }; };\n' in text
        assert nat64.parse_dns64_prefixes(text) == [IPv6Network('2001:db8:1:64::/96')]
        assert '{ clients { any; }; }' in nat64.render_named_options(dns64_prefix='64:ff9b::/96')

    def test_named_options_of_an_authoritative_server(self):
        text = nat64.render_named_options(recursion=False, listen_v6=False, extra=['version "none";', 'notify no'])
        assert 'recursion no;' in text and 'allow-recursion' not in text and 'listen-on-v6 { none; };' in text
        assert '    version "none";\n    notify no;\n};\n' in text

    def test_named_defaults(self):
        text = nat64.render_named_defaults()
        assert text.splitlines()[-1] == 'OPTIONS="-u bind -n 1"' and 'RESOLVCONF=no\n' in text
        assert [line for line in text.splitlines() if line and not line.startswith('#')] == [
            'RESOLVCONF=no', 'OPTIONS="-u bind -n 1"']
        assert 'OPTIONS="-u bind -n 2"\n' in nat64.render_named_defaults(2)
        assert nat64.NAMED_DEFAULTS == '/etc/default/named'
        with pytest.raises(ValueError):
            nat64.render_named_defaults(0)

    def test_static_stub(self):
        text = nat64.render_static_stub('granary.', [IPv6Interface('2001:db8:1::53/64'), '198.51.100.53'])
        assert text == ('zone "granary" {\n    type static-stub;\n'
                        '    server-addresses { 2001:db8:1::53; 198.51.100.53; };\n};\n')

    def test_dns64_prefixes_of_a_configuration(self):
        text = ('options {\n    // dns64 2001:db8:9::/96 { };\n    # dns64 2001:db8:8::/96 { };\n'
                '    /* dns64 2001:db8:7::/96 {\n };  */\n    dns64 2001:DB8:1:46::/96 { clients { any; }; };\n'
                '    dns64 64:ff9b::/96 { };\n    dns64 nonsense/96 { };\n};\n')
        assert nat64.parse_dns64_prefixes(text) == [IPv6Network('2001:db8:1:46::/96'), IPv6Network('64:ff9b::/96')]
        assert nat64.parse_dns64_prefixes('') == [] and nat64.parse_dns64_prefixes(None) == []

    def test_forwarding(self, monkeypatch):
        remounted = []
        monkeypatch.setattr(nat64, 'remount_proc_sys', lambda ns, machine: remounted.append(machine))
        ns = MagicMock()
        nat64.enable_forwarding(ns, 'gw', ipv4=True, ipv6=False, step=2)
        assert remounted == ['gw']
        assert [c.args for c in ns.cmd.call_args_list] == [('gw', 'sysctl -w net.ipv4.ip_forward=1'),
                                                           ('gw', 'sysctl -w net.ipv6.conf.all.forwarding=0')]
        ns = MagicMock()
        nat64.enable_forwarding(ns, 'gw')
        assert ns.cmd.call_args_list == []
