"""Helpers of the IPv6 LAN-security lab (``lab/sre/_DRAFT_misc/lan-attacks3.py``).

The companion of ``switch_security.py`` for IPv6: each part is an independent site built around a
Linux bridge ``swN`` the student hardens, with a hidden grader probe.  The attacks — a rogue Router
Advertisement, Neighbour-Advertisement (NDP) spoofing, a rogue DHCPv6 server, an RA/prefix flood —
and their switch-side defences (RA guard, NDP inspection, DHCPv6 snooping, an ICMPv6 rate limit, all
nft **bridge**-family rules).  The reference-solution renderers, the grade-side readers (reusing
:mod:`ipv6`) and the capped student / grader senders are here; the grader's own raw ICMPv6 sending
is in :mod:`ipv6_attack_probe` and the reading of RAs / DHCPv6 reuses :mod:`ipv6`.  Tests:
``tests/test_ipv6_lan.py``.
"""
import base64
import ipaddress
import json
import re
import shlex
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from SRE.lib_sre import Grade0, NetScheme0
import bridging
import ipv6
import switch_security as ss

#: the nft bridge-family tables of the reference solutions
RA_GUARD_TABLE = "raguard"
DHCPV6_SNOOP_TABLE = "dhcp6snoop"
NDP_INSPECT_TABLE = "ndinspect"
RA_LIMIT_TABLE = "ralimit"
#: where the grader's IPv6 attack sender (lib/ipv6_attack_probe.py) is copied
ATTACK_PROBE_PATH = "/usr/local/sbin/ipv6_attack_probe.py"
#: the offset (bits) of the ND target address in the IPv6 network header at the bridge forward hook
#: (IPv6 header 40 bytes = 320 bits, then ICMPv6 type/code/checksum/flags 8 bytes = 64 bits)
ND_TARGET_OFFSET = 320 + 64


# ---------------------------------------------------------------------------
# state side: the reference-solution nft rulesets and the servers
# ---------------------------------------------------------------------------


def ra_guard_ruleset(router_port: str) -> str:
    """RA guard (part 1): an nft bridge table dropping Router Advertisements (ICMPv6 type 134)
    forwarded from any ingress port but *router_port*, so a rogue RA cannot hijack the hosts."""
    return (f"table bridge {RA_GUARD_TABLE} {{\n"
            f"    chain forward {{\n"
            f"        type filter hook forward priority 0; policy accept;\n"
            f"        iifname != \"{router_port}\" icmpv6 type nd-router-advert drop;\n"
            f"    }}\n"
            f"}}\n")


def ndp_inspection_ruleset(bindings: Dict[str, str]) -> str:
    """NDP inspection (part 2): an nft bridge table accepting a Neighbour Advertisement from a port
    only when its announced target address (the ND target, read raw in the network header) is that
    port's known address, and dropping every other NA.  *bindings* maps a port to its IPv6 address."""
    lines = [f"table bridge {NDP_INSPECT_TABLE} {{",
             "    chain forward {",
             "        type filter hook forward priority 0; policy accept;"]
    for port, ip in bindings.items():
        # nft's raw payload match @nh,offset,len compares an integer, not an IPv6 literal:
        # give the 128-bit target address as hex
        packed = ipaddress.IPv6Address(str(ip).split('/')[0]).packed.hex()
        lines.append(f"        icmpv6 type nd-neighbor-advert iifname \"{port}\" "
                     f"@nh,{ND_TARGET_OFFSET},128 0x{packed} accept;")
    lines.append("        icmpv6 type nd-neighbor-advert drop;")
    lines += ["    }", "}", ""]
    return "\n".join(lines)


def dhcpv6_snoop_ruleset(server_port: str) -> str:
    """DHCPv6 snooping (part 3): an nft bridge table dropping DHCPv6 **server** messages (UDP source
    port 547) forwarded from any ingress port but *server_port*."""
    return (f"table bridge {DHCPV6_SNOOP_TABLE} {{\n"
            f"    chain forward {{\n"
            f"        type filter hook forward priority 0; policy accept;\n"
            f"        iifname != \"{server_port}\" udp sport 547 drop;\n"
            f"    }}\n"
            f"}}\n")


def ra_limit_ruleset(rate: int = 5) -> str:
    """An ICMPv6 RA rate limit (part 4): an nft bridge table letting at most *rate* Router
    Advertisements a second through, the excess dropped (so an RA flood cannot fill the hosts'
    neighbour and route tables)."""
    return (f"table bridge {RA_LIMIT_TABLE} {{\n"
            f"    chain forward {{\n"
            f"        type filter hook forward priority 0; policy accept;\n"
            f"        icmpv6 type nd-router-advert limit rate {int(rate)}/second accept;\n"
            f"        icmpv6 type nd-router-advert drop;\n"
            f"    }}\n"
            f"}}\n")


def nft_load_cmd(ruleset: str) -> str:
    """Load *ruleset* with ``nft -f -`` (reuses :func:`switch_security.nft_load_cmd`)."""
    return ss.nft_load_cmd(ruleset)


def dnsmasq_dhcpv6_cmd(prefix, lo: int, hi: int, dns=None) -> str:
    """A stateful DHCPv6 server (dnsmasq) on eth0 handing out addresses in *prefix* from host part
    *lo* to *hi* (so a SOLICIT gets an ADVERTISE).  Used for the legitimate and the rogue server."""
    import ipaddress
    net = ipaddress.IPv6Network(str(prefix), strict=False)
    low = net.network_address + lo
    high = net.network_address + hi
    dns_opt = f" --dhcp-option=option6:dns-server,[{str(dns).split('/')[0]}]" if dns else ""
    return (f"dnsmasq --conf-file=/dev/null --interface=eth0 --bind-interfaces --no-ping "
            f"--dhcp-authoritative --dhcp-range={low},{high},64,2m{dns_opt}")


# --- capped student-attack command builders (thc-ipv6, in security13) --------------------------


def fake_router6_cmd(prefix, iface: str = "eth0", seconds: int = 5) -> str:
    """A capped rogue-RA run from the attacker (``atk6-fake_router6`` of thc-ipv6, Debian prefixes
    its tools with ``atk6-``): announce *prefix* as a router for *seconds*, then stop.  For the
    student to see the hosts take the bogus route."""
    net = str(prefix)
    if '/' not in net:
        net = net.rstrip(':') + "::/64"
    return f"timeout {int(seconds)} atk6-fake_router6 {shlex.quote(iface)} {shlex.quote(net)} 2>/dev/null"


def parasite6_cmd(iface: str = "eth0", seconds: int = 5) -> str:
    """A capped NDP-spoofing run from the attacker (``atk6-parasite6`` of thc-ipv6): answer every
    neighbour solicitation with the attacker's MAC for *seconds*."""
    return f"timeout {int(seconds)} atk6-parasite6 -l {shlex.quote(iface)} 2>/dev/null"


def flood_router26_cmd(iface: str = "eth0", seconds: int = 5) -> str:
    """A capped RA flood from the attacker (``atk6-flood_router26`` of thc-ipv6): a storm of RAs with
    random prefixes for *seconds* (the neighbour-table flood)."""
    return f"timeout {int(seconds)} atk6-flood_router26 {shlex.quote(iface)} 2>/dev/null"


# ---------------------------------------------------------------------------
# the grader's attack sender (lib/ipv6_attack_probe.py): install, builders, parsers
# ---------------------------------------------------------------------------


def install_attack_probe(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    """Copy ``lib/ipv6_attack_probe.py`` to :data:`ATTACK_PROBE_PATH` on *machine* (a hidden probe)."""
    script = Path(__file__).with_name("ipv6_attack_probe.py").read_text()
    net_scheme.file(machine, ATTACK_PROBE_PATH, script, permissions=0o755, step=step)


def _probe_command(spec: dict) -> str:
    encoded = base64.urlsafe_b64encode(
        json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).decode()
    return f"python3 {ATTACK_PROBE_PATH} {encoded}"


def fake_ra_cmd(iface: str, router_ll, src_mac, prefix, prefix_len: int = 64, lifetime: int = 1800,
                dst: str = "ff02::1", count: int = 3) -> str:
    """Command sending *count* forged Router Advertisements on *iface* from *router_ll* announcing
    *prefix*/*prefix_len* (and itself as a router)."""
    return _probe_command({"mode": "fake_ra", "iface": iface, "router_ll": str(router_ll),
                           "src_mac": str(src_mac), "prefix": str(prefix), "prefix_len": int(prefix_len),
                           "lifetime": int(lifetime), "dst": dst, "count": int(count)})


def fake_na_cmd(iface: str, target, target_mac, src_ip, dst_ip, dst_mac, count: int = 3) -> str:
    """Command sending *count* forged Neighbour Advertisements on *iface* claiming *target* is at
    *target_mac*, to the victim *dst_ip* / *dst_mac*."""
    return _probe_command({"mode": "fake_na", "iface": iface, "target": str(target),
                           "target_mac": str(target_mac), "src_ip": str(src_ip), "dst_ip": str(dst_ip),
                           "dst_mac": str(dst_mac), "count": int(count)})


def ra_flood_cmd(iface: str, base_prefix: str, prefix_len: int = 64, count: int = 40) -> str:
    """Command sending *count* forged RAs, each a distinct prefix under *base_prefix* (the flood)."""
    return _probe_command({"mode": "ra_flood", "iface": iface, "base_prefix": str(base_prefix),
                           "prefix_len": int(prefix_len), "count": int(count)})


def parse_attack_probe(output: str) -> dict:
    try:
        document = json.loads(output)
    except (ValueError, TypeError):
        return {"errors": [], "result": {}}
    if not isinstance(document, dict):
        return {"errors": [], "result": {}}
    return {"errors": document.get("errors") or [], "result": document.get("result") or {}}


def fake_ra(grade: Grade0, machine: str, step: int = 1, **kwargs) -> dict:
    out, _ = grade.test(machine, fake_ra_cmd(**kwargs), step=step, allow_error=True)
    return parse_attack_probe(out or "").get("result", {})


def fake_na(grade: Grade0, machine: str, step: int = 1, **kwargs) -> dict:
    out, _ = grade.test(machine, fake_na_cmd(**kwargs), step=step, allow_error=True)
    return parse_attack_probe(out or "").get("result", {})


def ra_flood(grade: Grade0, machine: str, step: int = 1, **kwargs) -> dict:
    out, _ = grade.test(machine, ra_flood_cmd(**kwargs), step=step, allow_error=True)
    return parse_attack_probe(out or "").get("result", {})


# ---------------------------------------------------------------------------
# grade side: read the victim and the switch
# ---------------------------------------------------------------------------


def ruleset_has(grade: Grade0, machine: str, *needles: str, step: int = 1) -> bool:
    """True when the live ``nft list ruleset`` of *machine* mentions every *needle* (case folded):
    reuses :func:`switch_security.ruleset_has`."""
    return ss.ruleset_has(grade, machine, *needles, step=step)


def route_mentions(grade: Grade0, machine: str, text: str, step: int = 1) -> bool:
    """True when the IPv6 routing table of *machine* mentions *text* (a bogus prefix or a fake
    router's link-local): the rogue RA installed a route."""
    out, _ = grade.test(machine, "ip -6 route show 2>/dev/null", step=step, allow_error=True)
    return text.lower() in (out or "").lower()


def count_routes(grade: Grade0, machine: str, prefix: str, step: int = 1) -> int:
    """How many IPv6 routes of *machine* mention *prefix* (the flood's base prefix): large under an
    RA flood without a rate limit, small with it."""
    out, _ = grade.test(machine, "ip -6 route show 2>/dev/null", step=step, allow_error=True)
    return sum(1 for line in (out or "").splitlines() if prefix.lower() in line.lower())


def neigh_lladdr(grade: Grade0, machine: str, ip, step: int = 1) -> Optional[str]:
    """The link-layer address *machine* has for the IPv6 address *ip* in its neighbour cache
    (``ip -j -6 neigh show``), ``None`` when there is none."""
    out, _ = grade.test(machine, "ip -j -6 neigh show 2>/dev/null", step=step, allow_error=True)
    try:
        entries = json.loads(out or "[]")
    except ValueError:
        return None
    want = str(ip).split('/')[0]
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, dict) and entry.get("dst") == want and entry.get("lladdr"):
            return bridging.normalize_mac(entry["lladdr"])
    return None


def server_sources(ras_and_replies: Tuple[list, dict]) -> set:
    """The set of source link-local addresses that answered a DHCPv6 SOLICIT with an ADVERTISE
    (from ``ipv6.ipv6_probe``): one per DHCPv6 server on the link, so a rogue server is told from the
    legitimate one.  (The server DUID is not used: two dnsmasq instances with no lease database fall
    back to the same DUID, measured live 2026-12-29; their source addresses differ.)"""
    _ras, replies = ras_and_replies
    sources = set()
    for _qid, items in (replies or {}).items():
        for reply in items:
            if reply.msg_type == "ADVERTISE" and reply.src:
                sources.add(str(reply.src))
    return sources
