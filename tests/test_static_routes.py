"""Tests for lib/static_routes.py.  The fixtures of tests/mock_data/static_routes were captured on 2026-12-12
in a probe lab on x02 (Kathara / Docker; the same outputs on x01 with Podman), images base13 / netdev13 1.38,
Linux 6.12.121: `ip -j route get` after an accepted ICMP redirect and with a `src` hint, two routes of one
prefix with their metrics, a default route `onlink`, a /31 address, and what a host's ping prints when a
router answers with the summary + default loop and with each null route."""
import sys
from ipaddress import IPv4Network
from pathlib import Path
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))
sys.path.insert(0, str(Path(__file__).parent.parent / 'lib'))

from static_routes import (  # noqa: E402
    DEFAULT_NETWORK, NULL_ROUTE_MESSAGES, addresses_of, carrier_cut_cmd, covered, exact_cover, file_write_cmd,
    frr_static_routes, get_route_get, get_sysctls, interfaces_routes, longest_match, minimal_cover, null_routes, parse_route_command,
    parse_route_get, parse_sysctls, ping_losses, ping_rtts, ping_series_rtt_cmd, route_flags, route_gateways,
    route_get_cmd, route_metric, route_prefix, route_type, routes_for, routes_via, stanza_has_route,
    static_routes, sysctls_cmd,
)
from traceroute import parse_ping  # noqa: E402
from wireguard import parse_ip_routes_json  # noqa: E402

MOCK = Path(__file__).parent / 'mock_data' / 'static_routes'


def fixture(name: str) -> str:
    return (MOCK / name).read_text()


class TestRoutes:
    def test_prefix_of_default_host_and_network_routes(self):
        assert route_prefix({"dst": "default"}) == DEFAULT_NETWORK
        assert route_prefix({"dst": "10.99.42.3"}) == IPv4Network("10.99.42.3/32")
        assert route_prefix({"dst": "10.99.36.0/22"}) == IPv4Network("10.99.36.0/22")
        assert route_prefix({"dst": "fe80::/64"}) is None
        assert route_prefix({}) is None and route_prefix(None) is None

    def test_two_routes_of_a_prefix_with_their_metrics(self):
        routes = parse_ip_routes_json(fixture("routes_backup_metrics.json"))
        both = routes_for(routes, "10.99.1.0/24")
        assert [route_metric(r) for r in both] == [10, 100]
        assert [route_gateways(r) for r in both] == [["10.99.12.1"], ["10.99.21.1"]]
        assert routes_via(routes, "10.99.21.1") == [both[1]]
        assert static_routes(routes) == both

    def test_connected_and_frr_routes_are_not_static_ones(self):
        routes = [{"dst": "10.99.1.0/24", "dev": "eth0", "protocol": "kernel", "scope": "link"},
                  {"dst": "10.99.74.0/24", "nhid": 10, "gateway": "10.99.71.2", "dev": "eth0", "protocol": "static",
                   "metric": 20}]
        assert static_routes(routes) == []
        assert route_gateways(routes[0]) == []

    def test_null_routes_and_their_types(self):
        routes = [{"type": "unreachable", "dst": "10.99.36.0/22", "flags": []},
                  {"type": "blackhole", "dst": "10.99.40.0/24", "flags": []},
                  {"type": "prohibit", "dst": "10.99.41.7", "flags": []},
                  {"dst": "default", "gateway": "10.99.32.1", "dev": "eth0", "flags": []}]
        assert null_routes(routes) == {IPv4Network("10.99.36.0/22"): "unreachable",
                                       IPv4Network("10.99.40.0/24"): "blackhole",
                                       IPv4Network("10.99.41.7/32"): "prohibit"}
        assert route_type(routes[3]) == "unicast" and route_gateways(routes[0]) == []

    def test_onlink_flag(self):
        route = parse_ip_routes_json(fixture("route_default_onlink.json"))[0]
        assert route_flags(route) == ["onlink"] and route_prefix(route) == DEFAULT_NETWORK
        assert route_gateways(route) == ["10.99.42.2"]


class TestFrrRoutesInTheKernel:
    """``ip -j route`` of a router whose static routes are FRR's (the probe of static_routing3, 2026-12-16, x02,
    netdev13 1.38, FRR 10.3): null routes, a multipath route, recursive and floating routes resolved, and a
    route added by hand that hides FRR's route of the same prefix."""

    def test_the_routes_of_frr(self):
        routes = parse_ip_routes_json(fixture("static3_iproute.json"))
        frr = frr_static_routes(routes)
        assert all(r["protocol"] == "static" and route_metric(r) == 20 for r in frr)
        by_prefix = {route_prefix(r): r for r in frr}
        assert route_type(by_prefix[IPv4Network("10.250.40.0/22")]) == "blackhole"
        assert route_type(by_prefix[IPv4Network("10.250.45.0/24")]) == "unreachable"
        assert sorted(route_gateways(by_prefix[IPv4Network("10.250.50.0/24")])) == ["10.250.11.2", "10.250.12.2"]
        assert route_gateways(by_prefix[IPv4Network("10.250.201.0/24")]) == ["10.250.11.2"]   # recursive, resolved
        assert null_routes(frr) == {IPv4Network("10.250.40.0/22"): "blackhole",
                                    IPv4Network("10.250.44.0/24"): "blackhole",
                                    IPv4Network("10.250.45.0/24"): "unreachable"}

    def test_a_route_added_by_hand_is_not_frr(self):
        routes = parse_ip_routes_json(fixture("static3_iproute.json"))
        by_hand = static_routes(routes)
        assert [(route_prefix(r), route_gateways(r)) for r in by_hand] == [(IPv4Network("10.250.202.0/24"),
                                                                           ["10.250.12.2"])]
        assert IPv4Network("10.250.202.0/24") not in {route_prefix(r) for r in frr_static_routes(routes)}
        assert frr_static_routes([]) == [] and frr_static_routes(None) == []


class TestPrefixes:
    def test_longest_match_picks_the_most_specific(self):
        table = ["0.0.0.0/0", "172.20.0.0/16", "172.20.16.0/20", "172.20.18.0/24", "172.20.18.9/32"]
        assert longest_match(table, "172.20.18.9") == IPv4Network("172.20.18.9/32")
        assert longest_match(table, "172.20.18.10") == IPv4Network("172.20.18.0/24")
        assert longest_match(table, "172.20.31.1") == IPv4Network("172.20.16.0/20")
        assert longest_match(table, "172.20.32.1") == IPv4Network("172.20.0.0/16")
        assert longest_match(table, "8.8.8.8") == IPv4Network("0.0.0.0/0")
        assert longest_match(table[1:], "8.8.8.8") is None
        assert covered(table[1:], "172.20.200.1") and not covered(table[1:], "8.8.8.8")

    def test_minimal_cover_of_a_22_and_a_23(self):
        nets = ["10.5.8.0/24", "10.5.9.0/24", "10.5.10.0/24", "10.5.11.0/24", "10.5.12.0/24", "10.5.13.0/24"]
        assert minimal_cover(nets) == [IPv4Network("10.5.8.0/22"), IPv4Network("10.5.12.0/23")]

    def test_exact_cover(self):
        nets = ["10.5.8.0/24", "10.5.9.0/24", "10.5.10.0/24", "10.5.11.0/24", "10.5.12.0/24", "10.5.13.0/24"]
        assert exact_cover(["10.5.8.0/22", "10.5.12.0/23"], nets)
        assert exact_cover(nets, nets)
        assert not exact_cover(["10.5.8.0/21"], nets)                       # one /24 more
        assert not exact_cover(["10.5.8.0/22"], nets)                       # the /23 missing
        assert not exact_cover([], nets) and exact_cover([], [])


class TestRouteGet:
    def test_command(self):
        assert route_get_cmd("10.1.2.3/24") == "ip -j route get 10.1.2.3 2>/dev/null"
        assert route_get_cmd("10.1.2.3", "10.9.9.9/32") == "ip -j route get 10.1.2.3 from 10.9.9.9 2>/dev/null"
        with pytest.raises(ValueError):
            route_get_cmd("10.1.2.3; reboot")

    def test_after_an_accepted_redirect(self):
        info = parse_route_get(fixture("route_get_redirected.json"))
        assert info["gateway"] == "10.99.51.2" and info["redirected"] and info["cache"] == ["redirected"]

    def test_plain_lookup_and_src_hint(self):
        info = parse_route_get(fixture("route_get_plain.json"))
        assert info["gateway"] == "10.99.51.1" and not info["redirected"] and info["dev"] == "eth0"
        assert parse_route_get(fixture("route_get_src_hint.json"))["prefsrc"] == "10.99.69.1"

    def test_no_route_and_placeholder(self):
        assert parse_route_get("") == {} and parse_route_get("RTNETLINK answers: No route to host") == {}
        assert parse_route_get("[]") == {}

    def test_command_of_a_flow(self):
        assert route_get_cmd("10.1.2.3", ipproto="udp", sport=1001, dport=53) == \
            "ip -j route get 10.1.2.3 ipproto udp sport 1001 dport 53 2>/dev/null"
        assert route_get_cmd("10.1.2.3", dport="80") == "ip -j route get 10.1.2.3 dport 80 2>/dev/null"
        with pytest.raises(ValueError):
            route_get_cmd("10.1.2.3", ipproto="udp; reboot")
        with pytest.raises(ValueError):
            route_get_cmd("10.1.2.3", sport="1; reboot")

    def test_flows_of_a_multipath_route(self):
        """Four UDP flows (sports 1001-1004, dport 53) towards a server behind an FRR multipath route with
        ``fib_multipath_hash_policy`` 1 (the probe of static_routing3, 2026-12-16, x02): two next hops each."""
        flows = [parse_route_get(chunk) for chunk in fixture("static3_route_get_flows.txt").split("\n\n") if chunk.strip()]
        assert [f["gateway"] for f in flows] == ["10.250.12.2", "10.250.11.2", "10.250.12.2", "10.250.11.2"]

    def test_get_route_get_of_a_flow(self):
        grade = MagicMock()
        grade.test.return_value = (fixture("route_get_plain.json"), 0)
        get_route_get(grade, "r1", "10.99.53.10", ipproto="udp", sport=1001, dport=53)
        grade.test.assert_called_once_with("r1", "ip -j route get 10.99.53.10 ipproto udp sport 1001 dport 53 "
                                                 "2>/dev/null", step=1, allow_error=True)

    def test_get_route_get_uses_the_grade_test(self):
        grade = MagicMock()
        grade.test.return_value = (fixture("route_get_plain.json"), 0)
        assert get_route_get(grade, "h1", "10.99.53.10")["gateway"] == "10.99.51.1"
        grade.test.assert_called_once_with("h1", "ip -j route get 10.99.53.10 2>/dev/null", step=1, allow_error=True)
        grade.test.return_value = ("", 2)
        assert get_route_get(grade, "h1", "10.99.53.10") == {}


INTERFACES = """# interfaces(5) file used by ifup(8) and ifdown(8)
auto lo
iface lo inet loopback

auto eth1
iface eth1 inet static
    address 10.99.12.2/24
    up ip route add 10.99.1.0/24 via 10.99.12.1 metric 10

auto eth2
iface eth2 inet static
    address 10.99.21.2/24
    post-up ip route add 10.99.1.0/24 via 10.99.21.1 dev eth2 metric 100 ; ip route add blackhole 10.0.0.0/8
    up ip -6 route add 2001:db8::/32 via fe80::1 dev eth2

iface eth0 inet static
    address 10.99.2.1/24
    gateway 10.99.2.254
    metric 7
    up ip route add 10.77.0.0/16 \\
        via 10.99.2.250
    up echo not a route
"""


class TestInterfacesRoutes:
    def test_routes_per_stanza_with_metrics(self):
        routes = interfaces_routes(INTERFACES)
        assert set(routes) == {"lo", "eth0", "eth1", "eth2"} and routes["lo"] == []
        assert stanza_has_route(routes, "eth1", "10.99.1.0/24", "10.99.12.1", metric=10)
        assert stanza_has_route(routes, "eth2", "10.99.1.0/24", "10.99.21.1", metric=100)
        assert not stanza_has_route(routes, "eth1", "10.99.1.0/24", "10.99.21.1")
        assert not stanza_has_route(routes, "eth2", "10.99.1.0/24", "10.99.21.1", metric=10)
        assert [r["type"] for r in routes["eth2"]] == ["unicast", "blackhole"]   # the IPv6 route left out

    def test_gateway_option_and_continued_lines(self):
        routes = interfaces_routes(INTERFACES)["eth0"]
        default = next(r for r in routes if r["prefix"] == DEFAULT_NETWORK)
        assert default["gateway"] == "10.99.2.254" and default["metric"] == 7
        assert stanza_has_route({"eth0": routes}, "eth0", "10.77.0.0/16", "10.99.2.250")

    def test_parse_route_command(self):
        assert parse_route_command("ip r a 10.1.0.0/16 via 10.0.0.1 onlink src 10.0.0.9".split()) == {
            "prefix": IPv4Network("10.1.0.0/16"), "type": "unicast", "gateway": "10.0.0.1", "dev": None,
            "metric": None, "src": "10.0.0.9", "onlink": True}
        assert parse_route_command("ip route replace default via 10.0.0.1 metric 5".split())["metric"] == 5
        assert parse_route_command("ip route add unreachable 10.2.0.0/22".split())["type"] == "unreachable"
        assert parse_route_command("ip -6 route add ::/0 via fe80::1".split()) is None
        assert parse_route_command("ip route del 10.1.0.0/16".split()) is None
        assert parse_route_command("route add -net 10.1.0.0/16 gw 10.0.0.1".split()) is None
        assert parse_route_command("ip route add 10.1.0.0/40 via 10.0.0.1".split()) is None

    @pytest.mark.parametrize("ip", ["ip", "/sbin/ip", "/usr/sbin/ip"])
    def test_the_command_may_be_given_with_its_path(self, ip):
        route = parse_route_command(f"{ip} route add 10.1.0.0/16 via 10.0.0.1".split())
        assert route["prefix"] == IPv4Network("10.1.0.0/16") and route["gateway"] == "10.0.0.1"
        assert parse_route_command(f"{ip}tables route add 10.1.0.0/16 via 10.0.0.1".split()) is None

    def test_a_prefix_with_host_bits_is_no_route(self):
        """``ip`` refuses it (*Invalid prefix for given prefix length*): ifup does not put it in the table."""
        assert parse_route_command("ip route add 10.1.3.10/24 via 10.0.0.1".split()) is None
        assert parse_route_command("ip route add 10.1.3.10 via 10.0.0.1".split())["prefix"] == \
            IPv4Network("10.1.3.10/32")


class TestSysctls:
    def test_command_and_values(self):
        assert sysctls_cmd(["net.ipv4.conf.all.send_redirects", "net.ipv4.conf.eth0.send_redirects"]) == \
            "sysctl -e net.ipv4.conf.all.send_redirects net.ipv4.conf.eth0.send_redirects"
        with pytest.raises(ValueError):
            sysctls_cmd(["net.ipv4.ip_forward; reboot"])
        text = "net.ipv4.conf.all.send_redirects = 0\nnet.ipv4.conf.eth0.send_redirects = 1\n"
        assert parse_sysctls(text) == {"net.ipv4.conf.all.send_redirects": "0",
                                       "net.ipv4.conf.eth0.send_redirects": "1"}

    def test_files_the_last_setting_wins(self):
        text = ("# /etc/sysctl.conf\n#net.ipv4.ip_forward=1\nnet.ipv4.conf.eth0.proxy_arp=1\n"
                "; a comment\n-net.ipv4.conf/all/send_redirects = 0\nnet.ipv4.conf.eth0.proxy_arp = 0\n")
        assert parse_sysctls(text) == {"net.ipv4.conf.eth0.proxy_arp": "0", "net.ipv4.conf.all.send_redirects": "0"}

    def test_get_sysctls(self):
        grade = MagicMock()
        grade.test.return_value = ("net.ipv4.conf.all.send_redirects = 0\n", 0)
        assert get_sysctls(grade, "r1", ["net.ipv4.conf.all.send_redirects"]) == {
            "net.ipv4.conf.all.send_redirects": "0"}


class TestPings:
    @pytest.mark.parametrize("name, message", [("ping_unreachable.txt", "Destination Host Unreachable"),
                                               ("ping_prohibit.txt", "Packet filtered")])
    def test_what_the_sender_sees_of_each_null_route(self, name, message):
        assert NULL_ROUTE_MESSAGES[{"ping_unreachable.txt": "unreachable",
                                    "ping_prohibit.txt": "prohibit"}[name]] == message
        ping = parse_ping(fixture(name))
        assert ping["errors"] == [{"from": "10.99.32.2", "seq": 1, "message": message}] and ping["received"] == 0

    def test_blackhole_is_silent_and_the_loop_ends_on_a_ttl(self):
        silent = parse_ping(fixture("ping_blackhole.txt"))
        assert silent["errors"] == [] and silent["received"] == 0 and silent["sent"] == 1
        loop = parse_ping(fixture("ping_ttl_exceeded.txt"))
        assert loop["errors"] == [{"from": "10.99.32.2", "seq": 1, "message": "Time to live exceeded"}]

    def test_the_redirect_line_and_the_rtts(self):
        text = fixture("ping_redirect.txt")
        assert ping_rtts(text) == [0.854, 0.803] and ping_losses(text) == 0
        assert "Redirect Host(New nexthop: 10.99.51.2)" in text

    def test_series(self):
        assert ping_series_rtt_cmd("10.99.74.1", 90, 0.1, source="10.99.73.1/24") == \
            "ping -n -c 90 -i 0.1 -W 1 -I 10.99.73.1 10.99.74.1"
        series = ("64 bytes from 10.99.74.1: icmp_seq=1 ttl=64 time=0.931 ms\n"
                  "64 bytes from 10.99.74.1: icmp_seq=12 ttl=64 time=20.5 ms\n"
                  "90 packets transmitted, 81 received, 10% packet loss, time 9060ms\n")
        assert ping_rtts(series) == [0.931, 20.5] and ping_losses(series) == 9
        assert ping_losses("") is None


class TestCommands:
    def test_carrier_cut_ends_by_itself(self):
        command = carrier_cut_cmd("eth1", delay=2, seconds=4)
        assert command == ("setsid -f sh -c 'sleep 2; ip link set eth1 down; sleep 4; ip link set eth1 up' "
                           ">/dev/null 2>&1")
        with pytest.raises(ValueError):
            carrier_cut_cmd("eth1; reboot")

    def test_file_write_round_trip(self, tmp_path):
        import subprocess
        target = tmp_path / "frr.conf"
        content = "hostname r1\nip route 10.0.0.0/8 10.1.1.1 bfd\n'quoted' $x\n"
        command = file_write_cmd(str(target), content, mode="640")
        subprocess.run(["sh", "-c", command], check=True)
        assert target.read_text() == content and oct(target.stat().st_mode & 0o777) == "0o640"
        with pytest.raises(ValueError):
            file_write_cmd("/etc/../x", "")

    def test_addresses_of_a_31(self):
        assert addresses_of(fixture("addr_slash31.json")) == [("10.99.41.1", 31)]
        assert addresses_of("") == []
