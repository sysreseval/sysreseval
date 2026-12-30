"""lib/arp_probe.py and lib/arp.py without Docker: the frames the probe builds (forged ARP replies and
requests, forged ICMP redirects) parsed back, the probe run against a stand-in socket, the command
builders (a spec that depends on lab data only), and the parsers of the victim's outputs (ip neigh,
nft list table arp filter, ip route get).  The lab using them: tests/lab/test_lan_attacks_lab.py.
"""
import base64
import json
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / 'lib'))

import arp_probe  # noqa: E402
from arp import (arp_filter_accepts_mac, arp_filter_input_drops, arp_query_cmd, arp_sniff_cmd,  # noqa: E402
                 arp_spoof_cmd, icmp_redirect_cmd, is_permanent, neigh_lladdr, neigh_state, parse_arp_probe,
                 parse_ip_neigh, redirect_check_cmd, redirect_prepare_cmd, route_via)

GW_IP = "192.0.2.254"
GW_MAC = "02:53:52:b1:26:9f"
SPY_MAC = "02:53:52:54:7c:c0"
M1_IP = "192.0.2.1"
M1_MAC = "02:53:52:f0:c0:c7"
DECOY_IP = "192.0.2.77"
DEST_IP = "198.51.100.1"


def _m(mac):
    return arp_probe._mac_bytes(mac)


def _decode(cmd):
    return json.loads(base64.urlsafe_b64decode(cmd.split()[-1]))


# ===========================================================================
# lib/arp_probe.py — ARP frames
# ===========================================================================


def test_build_parse_reply_round_trip():
    frame = arp_probe.build_arp(2, _m(SPY_MAC), _m(SPY_MAC), GW_IP, _m(M1_MAC), M1_IP, _m(M1_MAC))
    got = arp_probe.parse_arp(frame)
    assert got is not None
    assert got['operation'] == 'reply'
    assert got['sender_mac'] == SPY_MAC and got['sender_ip'] == GW_IP      # the poisoned binding
    assert got['target_ip'] == M1_IP
    assert len(frame) >= 60                                                # padded to min frame size


def test_build_parse_request_round_trip():
    frame = arp_probe.build_arp(1, _m(SPY_MAC), _m(SPY_MAC), "0.0.0.0", arp_probe.ZERO_MAC, GW_IP,
                                arp_probe.BROADCAST)
    got = arp_probe.parse_arp(frame)
    assert got['operation'] == 'request'
    assert got['target_ip'] == GW_IP
    assert got['eth_dst'] == 'ff:ff:ff:ff:ff:ff'


def test_parse_arp_rejects_non_arp():
    assert arp_probe.parse_arp(b'\x00' * 14) is None
    assert arp_probe.parse_arp(b'') is None


# ===========================================================================
# lib/arp_probe.py — ICMP redirect frames
# ===========================================================================


def _redirect_frame():
    return arp_probe.build_redirect(_m(SPY_MAC), _m(M1_MAC), GW_IP, M1_IP, DECOY_IP, DEST_IP)


def test_redirect_round_trip():
    frame = _redirect_frame()
    assert frame[:6] == _m(M1_MAC) and frame[6:12] == _m(SPY_MAC)          # unicast to the victim
    assert arp_probe.parse_redirect(frame) == {'gateway_ip': GW_IP, 'target_ip': M1_IP, 'code': 1,
                                               'new_gateway': DECOY_IP, 'destination': DEST_IP}


def test_redirect_checksums_and_lengths():
    ip = _redirect_frame()[14:]
    assert arp_probe._checksum(ip[:20]) == 0                               # outer IP header
    assert struct.unpack('!H', ip[2:4])[0] == len(ip)                      # total length
    icmp = ip[20:]
    assert icmp[0] == 5 and arp_probe._checksum(icmp) == 0                 # ICMP redirect, its checksum
    inner = icmp[8:]
    assert arp_probe._checksum(inner[:20]) == 0 and len(inner) == 20 + 8   # quoted header + 8 bytes
    assert inner[9] == 1 and inner[20] == arp_probe.ICMP_ECHO_REPLY        # an echo *reply*: applied at once


def test_parse_redirect_rejects_other_frames():
    assert arp_probe.parse_redirect(b'') is None
    arp = arp_probe.build_arp(2, _m(SPY_MAC), _m(SPY_MAC), GW_IP, _m(M1_MAC), M1_IP, _m(M1_MAC))
    assert arp_probe.parse_redirect(arp) is None


def test_checksum_of_an_odd_length():
    assert arp_probe._checksum(b'\x01') == arp_probe._checksum(b'\x01\x00')


class _StandInSocket:
    """What _open() returns: records the frames sent."""
    sent = []

    def __init__(self, iface, proto):
        self.proto = proto

    def getsockname(self):
        return ('eth0', self.proto, 0, 1, _m(SPY_MAC))

    def send(self, frame):
        _StandInSocket.sent.append(frame)

    def close(self):
        pass


def test_the_probe_sends_the_redirects(monkeypatch, capsys):
    _StandInSocket.sent = []
    monkeypatch.setattr(arp_probe, '_open', _StandInSocket)
    monkeypatch.setattr(arp_probe.time, 'sleep', lambda s: None)
    cmd = icmp_redirect_cmd("eth0", M1_IP, M1_MAC, GW_IP, DECOY_IP, DEST_IP, count=3)
    assert arp_probe.main(['arp_probe.py', cmd.split()[-1]]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed['errors'] == [] and printed['result']['sent'] == 3
    assert len(_StandInSocket.sent) == 3 and _StandInSocket.sent[0] == _redirect_frame()


def test_the_probe_reports_an_error_as_json(monkeypatch, capsys):
    def refused(iface, proto):
        raise PermissionError("Operation not permitted")
    monkeypatch.setattr(arp_probe, '_open', refused)
    arp_probe.main(['arp_probe.py', icmp_redirect_cmd("eth0", M1_IP, M1_MAC, GW_IP, DECOY_IP, DEST_IP).split()[-1]])
    printed = json.loads(capsys.readouterr().out)
    assert printed['result'] == {} and printed['errors'] == ["PermissionError: Operation not permitted"]


# ===========================================================================
# lib/arp.py — command builders (spec depends on lab data only)
# ===========================================================================


def test_spoof_cmd_spec():
    spec = _decode(arp_spoof_cmd("eth0", GW_IP, SPY_MAC, M1_IP, M1_MAC, count=4))
    assert spec == {'mode': 'spoof', 'iface': 'eth0', 'claim_ip': GW_IP, 'as_mac': SPY_MAC,
                    'target_ip': M1_IP, 'target_mac': M1_MAC, 'count': 4, 'op': 'reply'}


def test_query_and_sniff_cmd_spec():
    assert _decode(arp_query_cmd("eth0", GW_IP))['mode'] == 'query'
    assert _decode(arp_sniff_cmd("eth0", 5.0)) == {'mode': 'sniff', 'iface': 'eth0', 'seconds': 5.0}


def test_redirect_cmd_spec():
    spec = _decode(icmp_redirect_cmd("eth0", M1_IP, M1_MAC, GW_IP, DECOY_IP, DEST_IP))
    assert spec == {'mode': 'redirect', 'iface': 'eth0', 'target_ip': M1_IP, 'target_mac': M1_MAC,
                    'gateway_ip': GW_IP, 'new_gateway': DECOY_IP, 'destination': DEST_IP, 'count': 2}


def test_commands_are_stable():
    assert arp_spoof_cmd("eth0", GW_IP, SPY_MAC, M1_IP, M1_MAC) == arp_spoof_cmd("eth0", GW_IP, SPY_MAC, M1_IP, M1_MAC)
    assert (icmp_redirect_cmd("eth0", M1_IP, M1_MAC, GW_IP, DECOY_IP, DEST_IP)
            == icmp_redirect_cmd("eth0", M1_IP, M1_MAC, GW_IP, DECOY_IP, DEST_IP))


def test_parse_arp_probe():
    assert parse_arp_probe(json.dumps({'errors': [], 'result': {'sent': 4}})) == {'errors': [], 'result': {'sent': 4}}
    assert parse_arp_probe("not json") == {'errors': [], 'result': {}}
    assert parse_arp_probe("") == {'errors': [], 'result': {}}


# ===========================================================================
# lib/arp.py — the ICMP redirect check on the victim
# ===========================================================================


def test_redirect_prepare_and_check_commands():
    assert redirect_prepare_cmd(DECOY_IP, "02-53-52-54-7C-C0") == (
        f"ip route flush cache; ip neigh replace {DECOY_IP} lladdr {SPY_MAC} nud permanent dev eth0")
    assert redirect_check_cmd(DEST_IP, DECOY_IP) == (
        f"ip route get {DEST_IP}; ip route flush cache; ip neigh del {DECOY_IP} dev eth0 2>/dev/null; true")


@pytest.mark.parametrize('output, via', [
    # measured on s03 (2026-12-10): an applied redirect, and the route of before
    (f"{DEST_IP} via {DECOY_IP} dev eth0 src {M1_IP} uid 0 \n    cache <redirected> expires 298sec \n", DECOY_IP),
    (f"{DEST_IP} via {GW_IP} dev eth0 src {M1_IP} uid 0 \n    cache \n", GW_IP),
    (f"192.0.2.2 dev eth0 src {M1_IP} uid 0 \n    cache \n", ''),               # on the link
    ("RTNETLINK answers: Network is unreachable\n", ''),
    ("", ''),
])
def test_route_via(output, via):
    assert route_via(output) == via


# ===========================================================================
# lib/arp.py — neighbour cache parsing
# ===========================================================================


def test_parse_ip_neigh_json():
    out = json.dumps([
        {"dst": GW_IP, "dev": "eth0", "lladdr": "02:53:52:B1:26:9F", "state": ["PERMANENT"]},
        {"dst": M1_IP, "dev": "eth0", "lladdr": M1_MAC, "state": ["REACHABLE"]},
        {"dst": "192.0.2.5", "dev": "eth0", "state": ["FAILED"]},
    ])
    neigh = parse_ip_neigh(out)
    assert neigh_lladdr(neigh, GW_IP) == GW_MAC                            # normalised (lower case)
    assert neigh_state(neigh, GW_IP) == 'PERMANENT'
    assert neigh_lladdr(neigh, "192.0.2.5") == ''                          # FAILED: no lladdr


def test_parse_ip_neigh_text():
    out = (f"{GW_IP} dev eth0 lladdr 02:53:52:b1:26:9f router REACHABLE\n"
           f"{M1_IP} dev eth0 lladdr {M1_MAC} STALE\n"
           "192.0.2.5 dev eth0  FAILED\n")
    neigh = parse_ip_neigh(out)
    assert neigh_lladdr(neigh, GW_IP) == GW_MAC
    assert neigh_state(neigh, M1_IP) == 'STALE'
    assert neigh.get("192.0.2.5", {}).get('state') == 'FAILED'


def test_parse_ip_neigh_empty():
    assert parse_ip_neigh("") == {}
    assert parse_ip_neigh("[]") == {}


def test_is_permanent():
    neigh = parse_ip_neigh(json.dumps([{"dst": GW_IP, "dev": "eth0", "lladdr": GW_MAC, "state": ["PERMANENT"]}]))
    assert is_permanent(neigh, GW_IP)
    assert is_permanent(neigh, GW_IP, GW_MAC)
    assert not is_permanent(neigh, GW_IP, SPY_MAC)                         # wrong MAC
    reachable = parse_ip_neigh(json.dumps([{"dst": GW_IP, "dev": "eth0", "lladdr": GW_MAC, "state": ["REACHABLE"]}]))
    assert not is_permanent(reachable, GW_IP)


# ===========================================================================
# lib/arp.py — nftables arp family structural helpers
# ===========================================================================

_NFT_ARP = ("table arp filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n"
            f"\t\tarp saddr ether {GW_MAC} accept\n\t}}\n}}\n")


def test_arp_filter_input_drops():
    assert arp_filter_input_drops(_NFT_ARP)
    assert not arp_filter_input_drops(_NFT_ARP.replace("policy drop", "policy accept"))
    assert not arp_filter_input_drops("")


def test_arp_filter_accepts_mac():
    assert arp_filter_accepts_mac(_NFT_ARP, GW_MAC)
    assert arp_filter_accepts_mac(_NFT_ARP, "02-53-52-B1-26-9F")           # normalised comparison
    assert not arp_filter_accepts_mac(_NFT_ARP, SPY_MAC)                   # a different MAC
    # a drop rule that merely names the MAC must not count as an accept
    dropline = _NFT_ARP.replace(f"arp saddr ether {GW_MAC} accept", f"arp saddr ether {GW_MAC} drop")
    assert not arp_filter_accepts_mac(dropline, GW_MAC)


def _nft_arp(rule, before=""):
    """The listing of an ``arp filter`` table whose input chain holds *rule*, *before* above the chain."""
    return ("table arp filter {\n" + before + "\tchain input {\n"
            "\t\ttype filter hook input priority filter; policy drop;\n\t\t" + rule + "\n\t}\n}\n")


#: a named set as nftables 1.1.3 lists it: the elements go over several lines
_NFT_SET = ("\tset allowed {\n\t\ttype ether_addr\n"
            f"\t\telements = {{ {M1_MAC},\n\t\t\t     {GW_MAC} }}\n\t}}\n\n")


@pytest.mark.parametrize('listing', [
    _nft_arp(f"arp saddr ether {{ {M1_MAC}, {GW_MAC} }} accept"),
    _nft_arp(f"arp operation request arp saddr ether {{ {GW_MAC} }} counter packets 3 bytes 84 accept"),
    _nft_arp("arp saddr ether @allowed accept", _NFT_SET),
    _nft_arp(f"arp saddr ether {{ {SPY_MAC} }} drop\n\t\tarp saddr ether {GW_MAC} accept"),
])
def test_arp_filter_accepts_mac_in_a_set(listing):
    assert arp_filter_input_drops(listing)
    assert arp_filter_accepts_mac(listing, GW_MAC)
    assert not arp_filter_accepts_mac(listing, SPY_MAC)                    # in no accepted set


@pytest.mark.parametrize('listing', [
    _nft_arp(f"arp saddr ether {{ {M1_MAC}, {GW_MAC} }} drop"),
    _nft_arp(f"arp saddr ether != {{ {M1_MAC}, {GW_MAC} }} accept"),
    _nft_arp(f"arp saddr ether != {GW_MAC} accept"),
    _nft_arp("arp saddr ether @allowed drop", _NFT_SET),
    _nft_arp("arp saddr ether != @allowed accept", _NFT_SET),
    _nft_arp("arp saddr ether @other accept", _NFT_SET),                   # not the set of the rule
    _nft_arp("arp saddr ether @allowed accept", _NFT_SET.replace("set allowed", "set not-allowed")),
    _nft_arp("arp saddr ether @allowed accept", "\tset allowed {\n\t\ttype ether_addr\n\t}\n\n"),   # empty
    _nft_arp(f'arp saddr ether {GW_MAC} drop comment "accept"'),
    _nft_arp("arp saddr ether @accepted drop", _NFT_SET.replace("allowed", "accepted")),   # only its name
    _nft_arp("", _NFT_SET),                                                # a set that no rule uses
    _nft_arp(f"arp saddr ether {{ {GW_MAC} }} accept").replace("chain input", "chain output"),
    _nft_arp(f"arp saddr ether {{ {GW_MAC} }} accept").rstrip("\n}\t"),    # a listing cut short
])
def test_arp_filter_that_does_not_accept_the_mac(listing):
    assert not arp_filter_accepts_mac(listing, GW_MAC)


def test_arp_filter_reads_the_whole_chain():
    """The first closing brace is that of a set or of a comment, not the end of the chain."""
    rules = f'arp saddr ether {{ {M1_MAC} }} accept comment "a }} brace"\n\t\tarp saddr ether {GW_MAC} accept'
    assert arp_filter_accepts_mac(_nft_arp(rules), GW_MAC)
    drops_later = _nft_arp(rules).replace("policy drop", "policy accept") + "table arp other {\n\tpolicy drop\n}\n"
    assert not arp_filter_input_drops(drops_later)                         # what follows the chain is not read
    commented_set = _NFT_SET.replace("type ether_addr", 'type ether_addr\n\t\tcomment "}"')
    assert arp_filter_accepts_mac(_nft_arp("arp saddr ether @allowed accept", commented_set), GW_MAC)
    said = _nft_arp(f'arp saddr ether {GW_MAC} accept comment "policy drop"')
    assert not arp_filter_input_drops(said.replace("policy drop;", "policy accept;"))
