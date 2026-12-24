"""IPv6 transition helpers: the IPv4-embedded IPv6 addresses of RFC 6052, the configurations of
tayga (NAT64) and clatd (the CLAT of 464XLAT), DS-Lite tunnels, the PREF64 option of a Router
Advertisement, the time a client without Happy Eyeballs waits before it falls back to IPv4, and
the given services of the IPv6 transition lab (a web server that answers the address it sees, a
recursive resolver with DNS64 for some clients only).

State side: ``install_nat64()``, ``install_web_server()``, ``MAKE_TUN_CMD``, the renderers.
Grade side: ``get_http()`` / ``get_wget()`` (one fetch, its status and its duration), the parsers.
Everything else is pure and tested in ``tests/test_nat64.py``.
"""
from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from ipaddress import (IPv4Address, IPv4Interface, IPv4Network, IPv6Address, IPv6Interface, IPv6Network,
                       ip_address)

from SRE.lib_sre import Grade0, NetScheme0
from net_config import remount_proc_sys

# ---------------------------------------------------------------------------
# RFC 6052: IPv4-embedded IPv6 addresses
# ---------------------------------------------------------------------------

#: The well-known prefix of RFC 6052; it must not carry a non-global IPv4 address.
WELL_KNOWN_PREFIX = IPv6Network("64:ff9b::/96")
#: The prefix lengths RFC 6052 allows.
RFC6052_LENGTHS = (32, 40, 48, 56, 64, 96)
#: The IPv4 addresses that are not global (RFC 6052 section 3.1 refers to RFC 1918 and to the
#: special blocks of RFC 5735): none of them may be written under the well-known prefix.
NON_GLOBAL_IPV4 = tuple(IPv4Network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"))
#: The two addresses of ``ipv4only.arpa`` (RFC 7050): a DNS64 answers their AAAA under its prefix.
IPV4ONLY_ARPA = "ipv4only.arpa"
IPV4ONLY_ADDRESSES = (IPv4Address("192.0.0.170"), IPv4Address("192.0.0.171"))


def _net6(prefix) -> IPv6Network:
    net = prefix if isinstance(prefix, IPv6Network) else IPv6Network(str(prefix), strict=False)
    if net.prefixlen not in RFC6052_LENGTHS:
        raise ValueError(f"RFC 6052 allows the prefix lengths {RFC6052_LENGTHS}, not /{net.prefixlen}")
    return net


def _ip4(address) -> IPv4Address:
    if isinstance(address, IPv4Interface):
        return address.ip
    return address if isinstance(address, IPv4Address) else IPv4Address(str(address).split('/')[0])


def _ip6(address) -> IPv6Address:
    if isinstance(address, IPv6Interface):
        return address.ip
    return address if isinstance(address, IPv6Address) else IPv6Address(str(address).split('/')[0])


def embed_ipv4(prefix, ipv4) -> IPv6Address:
    """The IPv6 address that carries *ipv4* under *prefix* (RFC 6052 section 2.2): the 32 bits
    follow the prefix, **skipping bits 64 to 71** (the octet ``u``, always zero), and the suffix
    is zero.  ``embed_ipv4('64:ff9b::/96', '192.0.2.33')`` is ``64:ff9b::c000:221``;
    ``embed_ipv4('2001:db8:122::/48', '192.0.2.33')`` is ``2001:db8:122:c000:2:2100::``."""
    net = _net6(prefix)
    v4 = int(_ip4(ipv4)).to_bytes(4, 'big')
    raw = bytearray(int(net.network_address).to_bytes(16, 'big'))
    position = net.prefixlen // 8
    for byte in v4:
        if position == 8:                 # the octet u
            position += 1
        raw[position] = byte
        position += 1
    return IPv6Address(bytes(raw))


def extract_ipv4(prefix, ipv6) -> IPv4Address | None:
    """The IPv4 address *ipv6* carries under *prefix*, ``None`` when *ipv6* is not in *prefix*
    (the suffix and the octet ``u`` are not checked: a translator ignores them)."""
    net = _net6(prefix)
    try:
        address = _ip6(ipv6)
    except ValueError:
        return None
    if address not in net:
        return None
    raw = int(address).to_bytes(16, 'big')
    position, out = net.prefixlen // 8, bytearray()
    while len(out) < 4:
        if position == 8:
            position += 1
        out.append(raw[position])
        position += 1
    return IPv4Address(bytes(out))


def dotted_form(prefix, ipv4) -> str:
    """The text form with the IPv4 address in dotted decimal, which only a /96 allows
    (``64:ff9b::192.0.2.33``); the compressed form for the other lengths."""
    net = _net6(prefix)
    if net.prefixlen != 96:
        return str(embed_ipv4(net, ipv4))
    head = str(net.network_address)
    return (head if head.endswith('::') else head + ':') + str(_ip4(ipv4))


def well_known_prefix_allows(ipv4) -> bool:
    """False for an IPv4 address that must not be written under ``64:ff9b::/96`` (non-global)."""
    address = _ip4(ipv4)
    return not any(address in net for net in NON_GLOBAL_IPV4)


def ipv4only_answers(prefix) -> list:
    """The AAAA records a DNS64 with *prefix* gives for ``ipv4only.arpa`` (RFC 7050)."""
    return [embed_ipv4(prefix, a) for a in IPV4ONLY_ADDRESSES]


def prefix_from_ipv4only(addresses, lengths=RFC6052_LENGTHS) -> IPv6Network | None:
    """The NAT64 prefix a client deduces from the AAAA records of ``ipv4only.arpa`` (RFC 7050
    section 3): the longest prefix length under which an answer carries one of the two
    well-known addresses.  ``None`` when no answer does."""
    for length in sorted(lengths, reverse=True):
        for text in addresses:
            try:
                address = _ip6(text)
            except ValueError:
                continue
            net = IPv6Network((int(address) >> (128 - length) << (128 - length), length))
            carried = extract_ipv4(net, address)
            if carried in IPV4ONLY_ADDRESSES and embed_ipv4(net, carried) == address:
                return net
    return None


# ---------------------------------------------------------------------------
# tayga
# ---------------------------------------------------------------------------

TAYGA_CONF = "/etc/tayga.conf"
TAYGA_DEFAULTS = "/etc/default/tayga"
TAYGA_DATA_DIR = "/var/spool/tayga"
TAYGA_DEVICE = "nat64"
#: ``/etc/default/tayga`` with the two helpers of Debian's init script turned off: with them,
#: ``service tayga start`` creates the device, adds the two routes and an iptables MASQUERADE rule.
TAYGA_DEFAULTS_BY_HAND = ('# Debian\'s init script (service tayga start) can create the TUN device, add the routes\n'
                          '# and add an IPv4 MASQUERADE rule by itself.  Both are turned off here.\n'
                          'CONFIGURE_IFACE="no"\nCONFIGURE_NAT44="no"\nDAEMON_OPTS=""\n'
                          'IPV4_TUN_ADDR=""\nIPV6_TUN_ADDR=""\n')
#: Creates ``/dev/net/tun`` when the machine has none (a container started by Docker has none; the
#: device needs no privilege beyond CAP_NET_ADMIN once the node exists).  Nothing where it exists.
MAKE_TUN_CMD = "[ -c /dev/net/tun ] || { mkdir -p /dev/net && mknod /dev/net/tun c 10 200; }"


def render_tayga_conf(prefix, ipv4_addr, dynamic_pool=None, *, ipv6_addr=None, tun_device: str = TAYGA_DEVICE,
                      maps=(), data_dir: str | None = TAYGA_DATA_DIR) -> str:
    """Text of ``/etc/tayga.conf``: *prefix* (the NAT64 prefix), *ipv4_addr* (tayga's own IPv4
    address, in or beside the pool), *dynamic_pool* (the IPv4 addresses lent to the IPv6 hosts),
    *ipv6_addr* (tayga's own IPv6 address: required with the well-known prefix and a private
    *ipv4_addr*), *maps* as ``(ipv4, ipv6)`` pairs (static one-to-one mappings)."""
    lines = [f"tun-device {tun_device}", f"ipv4-addr {_ip4(ipv4_addr)}"]
    if ipv6_addr is not None:
        lines.append(f"ipv6-addr {_ip6(ipv6_addr)}")
    lines.append(f"prefix {IPv6Network(str(prefix), strict=False)}")
    if dynamic_pool is not None:
        lines.append(f"dynamic-pool {IPv4Network(str(dynamic_pool), strict=False)}")
    for v4, v6 in maps:
        lines.append(f"map {_ip4(v4)} {_ip6(v6)}")
    if data_dir:
        lines.append(f"data-dir {data_dir}")
    return "\n".join(lines) + "\n"


@dataclass
class TaygaConf:
    """A parsed ``tayga.conf`` (what could not be read is ``None`` and named in ``errors``)."""
    tun_device: str | None = None
    ipv4_addr: IPv4Address | None = None
    ipv6_addr: IPv6Address | None = None
    prefix: IPv6Network | None = None
    dynamic_pool: IPv4Network | None = None
    maps: list = field(default_factory=list)          # [(IPv4Address, IPv6Address)]
    data_dir: str | None = None
    errors: list = field(default_factory=list)


def parse_tayga_conf(text: str) -> TaygaConf:
    """Read a ``tayga.conf``: one directive per line, ``#`` comments; the last value of a
    directive wins, as tayga reads it."""
    conf = TaygaConf()
    for raw in (text or '').splitlines():
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        words = line.split()
        key, args = words[0].lower(), words[1:]
        try:
            if key == 'tun-device' and args:
                conf.tun_device = args[0]
            elif key == 'ipv4-addr' and args:
                conf.ipv4_addr = IPv4Address(args[0])
            elif key == 'ipv6-addr' and args:
                conf.ipv6_addr = IPv6Address(args[0])
            elif key == 'prefix' and args:
                conf.prefix = IPv6Network(args[0], strict=False)
            elif key == 'dynamic-pool' and args:
                conf.dynamic_pool = IPv4Network(args[0], strict=False)
            elif key == 'map' and len(args) >= 2:
                conf.maps.append((IPv4Address(args[0].split('/')[0]), IPv6Address(args[1].split('/')[0])))
            elif key == 'data-dir' and args:
                conf.data_dir = args[0]
        except ValueError:
            conf.errors.append(line)
    return conf


def nat64_commands(prefix, pool, *, tun_device: str = TAYGA_DEVICE, conf: str = TAYGA_CONF,
                   data_dir: str = TAYGA_DATA_DIR) -> list:
    """The commands that bring up a tayga NAT64 from its configuration file, in order, safe to run
    again: the former daemon stopped, the TUN device made and set up, the two routes (the pool
    and the NAT64 prefix point to the device), the daemon started."""
    pool = IPv4Network(str(pool), strict=False)
    prefix = IPv6Network(str(prefix), strict=False)
    return [
        "pkill -x tayga; sleep 0.3; true",
        MAKE_TUN_CMD,
        f"mkdir -p {data_dir}",
        f"ip link show {tun_device} >/dev/null 2>&1 || tayga --config {conf} --mktun",
        f"ip link set {tun_device} up",
        f"ip route replace {pool} dev {tun_device}",
        f"ip -6 route replace {prefix} dev {tun_device}",
        f"tayga --config {conf}",
    ]


def masquerade_rules(table: str, source, oifname: str) -> str:
    """An nftables ``ip`` table that hides *source* (a network) behind the address of *oifname*."""
    return (f"table ip {table} {{\n    chain postrouting {{\n"
            f"        type nat hook postrouting priority srcnat; policy accept;\n"
            f"        ip saddr {IPv4Network(str(source), strict=False)} oifname \"{oifname}\" masquerade\n"
            f"    }}\n}}\n")


def install_nat64(net_scheme: NetScheme0, machine: str, *, prefix, ipv4_addr, pool, route_pool=None,
                  ipv6_addr=None, maps=(), step: int = 1) -> str:
    """Write ``/etc/tayga.conf`` on *machine* and start tayga with its device and routes
    (``nat64_commands()``); *route_pool* is the IPv4 network routed to the device when it is
    wider than the dynamic pool (static maps beside it).  IPv4 and IPv6 forwarding are the
    caller's.  Returns the configuration text."""
    text = render_tayga_conf(prefix, ipv4_addr, pool, ipv6_addr=ipv6_addr, maps=maps)
    net_scheme.file(machine, TAYGA_CONF, text, step=step)
    for command in nat64_commands(prefix, route_pool if route_pool is not None else pool):
        net_scheme.cmd(machine, command, step=step)
    return text


# ---------------------------------------------------------------------------
# clatd
# ---------------------------------------------------------------------------

CLATD_CONF = "/etc/clatd.conf"
CLAT_DEVICE = "clat"
#: The addresses clatd uses by default (192.0.0.0/29 is reserved for this, RFC 7335).
CLAT_HOST_ADDRESS = IPv4Address("192.0.0.1")
CLAT_TAYGA_ADDRESS = IPv4Address("192.0.0.2")


def render_clatd_conf(**options) -> str:
    """Text of ``/etc/clatd.conf``: one ``key=value`` per line; the Python names use ``_`` for
    ``-`` (``plat_prefix='2001:db8:64::/96'``, ``clat_v6_addr=...``, ``v4_conncheck_delay=2``).
    A ``None`` value is left out."""
    lines = [f"{key.replace('_', '-')}={value}" for key, value in options.items() if value is not None]
    return "\n".join(lines) + "\n"


def parse_clatd_conf(text: str) -> dict:
    """``{key: value}`` of a ``clatd.conf`` (``key=value``, ``#`` comments, blanks around ``=``)."""
    conf = {}
    for raw in (text or '').splitlines():
        line = raw.split('#', 1)[0].strip()
        if '=' not in line:
            continue
        key, value = line.split('=', 1)
        conf[key.strip().lower()] = value.strip()
    return conf


def clatd_value_is(conf: dict, key: str, expected) -> bool:
    """True when ``conf[key]`` names the same address or network as *expected*."""
    value = conf.get(key)
    if value is None:
        return False
    try:
        if '/' in str(expected):
            return IPv6Network(value, strict=False) == IPv6Network(str(expected), strict=False)
        return ip_address(value.split('/')[0]) == ip_address(str(expected))
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# DS-Lite
# ---------------------------------------------------------------------------

#: RFC 6333: the B4 takes 192.0.0.2 and the AFTR 192.0.0.1 in 192.0.0.0/29.
DSLITE_NET = IPv4Network("192.0.0.0/29")
B4_ADDRESS = IPv4Interface("192.0.0.2/29")
AFTR_ADDRESS = IPv4Interface("192.0.0.1/29")
#: IPv6 header of the tunnel, and the destination option that carries the encapsulation limit.
IP6_HEADER = 40
ENCAP_LIMIT_OPTION = 8


def dslite_mtu(link_mtu: int = 1500, encaplimit: bool = False) -> int:
    """The MTU of an IPv4-in-IPv6 tunnel over a link of *link_mtu*: 40 bytes less, and 8 more
    with the encapsulation limit option that ``ip`` puts by default."""
    return int(link_mtu) - IP6_HEADER - (ENCAP_LIMIT_OPTION if encaplimit else 0)


def dslite_commands(device: str, local, remote, address, *, encaplimit: str | None = "none") -> list:
    """The commands of one end of a DS-Lite tunnel: the ``ipip6`` device between *local* and
    *remote* (IPv6), up, with the IPv4 *address* (``B4_ADDRESS`` or ``AFTR_ADDRESS``).

    ``ip link add ... type ip6tnl`` and not ``ip -6 tunnel add``: the first makes the kernel load
    the module ``ip6_tunnel`` by itself, also from a machine that is not root of the host; the
    second asks the device ``ip6tnl0`` of a module already loaded (``add tunnel "ip6tnl0" failed:
    No such device`` otherwise)."""
    limit = f" encaplimit {encaplimit}" if encaplimit is not None else ""
    return [
        f"ip link del {device} 2>/dev/null; true",
        f"ip link add name {device} type ip6tnl mode ipip6 local {_ip6(local)} remote {_ip6(remote)}{limit}",
        f"ip link set {device} up",
        f"ip addr replace {address} dev {device}",
    ]


@dataclass
class Ip6Tunnel:
    """One ``ip6tnl`` device read from ``ip -j -d link show``."""
    name: str
    proto: str | None                 # 'ipip6' (IPv4 in IPv6), 'ip6ip6', 'any'
    local: IPv6Address | None
    remote: IPv6Address | None
    mtu: int | None
    up: bool
    encap_limit: int | None = None    # None: no encapsulation limit option

    def joins(self, local, remote) -> bool:
        """True for a tunnel between *local* and *remote* that carries IPv4."""
        try:
            return (self.proto in ('ipip6', 'any') and self.local == _ip6(local)
                    and self.remote == _ip6(remote))
        except ValueError:
            return False


def _address6(value) -> IPv6Address | None:
    try:
        return IPv6Address(str(value))
    except ValueError:
        return None


def parse_ip6_tunnels(output: str) -> list:
    """The ``ip6tnl`` devices of an ``ip -j -d link show`` output (``[]`` when none or invalid).
    The fallback device ``ip6tnl0`` the module creates is left out."""
    try:
        links = json.loads(output or '[]')
    except ValueError:
        return []
    tunnels = []
    for link in links if isinstance(links, list) else []:
        if not isinstance(link, dict):
            continue
        info = link.get('linkinfo') or {}
        if info.get('info_kind') != 'ip6tnl' or link.get('ifname') == 'ip6tnl0':
            continue
        data = info.get('info_data') or {}
        limit = data.get('encap_limit')
        tunnels.append(Ip6Tunnel(
            name=str(link.get('ifname')), proto=data.get('proto'), local=_address6(data.get('local')),
            remote=_address6(data.get('remote')), mtu=link.get('mtu') if isinstance(link.get('mtu'), int) else None,
            up='UP' in (link.get('flags') or []),
            encap_limit=limit if isinstance(limit, int) and not data.get('ip6_tnl_f_ign_encap_limit') else None))
    return tunnels


def find_tunnel(tunnels: list, local, remote) -> Ip6Tunnel | None:
    """The first tunnel of *tunnels* that carries IPv4 between *local* and *remote*."""
    return next((t for t in tunnels if t.joins(local, remote)), None)


def link_is_up(links_json: str, name: str, kind: str | None = None) -> bool:
    """True when an ``ip -j -d link show`` output lists the device *name* set up (the flag ``UP``:
    a TUN device nobody reads yet has it too), of the kind *kind* when given (``'tun'``,
    ``'ip6tnl'``)."""
    try:
        links = json.loads(links_json or '[]')
    except ValueError:
        return False
    for link in links if isinstance(links, list) else []:
        if not isinstance(link, dict) or link.get('ifname') != name:
            continue
        found = (link.get('linkinfo') or {}).get('info_kind')
        return 'UP' in (link.get('flags') or []) and (kind is None or found == kind)
    return False


def routes_through(routes_json: str, device: str) -> list:
    """The destinations (``'default'`` or a network, as ``ip -j route`` prints them) whose route
    of an ``ip -j [-6] route show`` output leaves by *device*."""
    try:
        routes = json.loads(routes_json or '[]')
    except ValueError:
        return []
    return [str(r.get('dst')) for r in routes if isinstance(r, dict) and r.get('dev') == device]


def has_route(routes_json: str, destination, device: str | None = None) -> bool:
    """True when ``ip -j [-6] route show`` lists a unicast route for *destination* (``'default'``
    or a network), through *device* when given."""
    try:
        routes = json.loads(routes_json or '[]')
    except ValueError:
        return False
    wanted = str(destination)
    if wanted != 'default':
        try:
            wanted_net = IPv4Network(wanted, strict=False) if ':' not in wanted else IPv6Network(wanted, strict=False)
        except ValueError:
            return False
    for route in routes if isinstance(routes, list) else []:
        if not isinstance(route, dict) or route.get('type') not in (None, 'unicast'):
            continue
        dst = str(route.get('dst'))
        if wanted == 'default':
            same = dst == 'default'
        else:
            try:
                if ':' in wanted:
                    same = IPv6Network(dst if '/' in dst else dst + '/128', strict=False) == wanted_net
                else:
                    same = IPv4Network(dst if '/' in dst else dst + '/32', strict=False) == wanted_net
            except ValueError:
                same = False
        if same and (device is None or route.get('dev') == device):
            return True
    return False


# ---------------------------------------------------------------------------
# PREF64 (RFC 8781)
# ---------------------------------------------------------------------------

PREF64_OPTION = 38
#: Prefix length code of the option -> prefix length.
PREF64_LENGTHS = {0: 96, 1: 64, 2: 56, 3: 48, 4: 40, 5: 32}
PREF64_MAX_LIFETIME = 65528


def pref64_lifetime(seconds: int) -> int:
    """The lifetime a PREF64 option can carry for *seconds*: a multiple of 8 s (13 bits), rounded
    up, at most 65528 s."""
    return min(PREF64_MAX_LIFETIME, -(-max(0, int(seconds)) // 8) * 8)


def pref64_option(prefix, lifetime: int) -> bytes:
    """The 16 bytes of a PREF64 option announcing *prefix* for *lifetime* seconds."""
    net = _net6(prefix)
    code = next(c for c, length in PREF64_LENGTHS.items() if length == net.prefixlen)
    scaled = pref64_lifetime(lifetime) // 8
    return (bytes([PREF64_OPTION, 2]) + ((scaled << 3) | code).to_bytes(2, 'big')
            + int(net.network_address).to_bytes(16, 'big')[:12])


def parse_pref64_option(option: bytes) -> dict | None:
    """``{'prefix': 'P/len', 'lifetime': seconds}`` of the 16 bytes of a PREF64 option, ``None``
    when they are not one."""
    if len(option) != 16 or option[0] != PREF64_OPTION or option[1] != 2:
        return None
    word = int.from_bytes(option[2:4], 'big')
    length = PREF64_LENGTHS.get(word & 0x7)
    if length is None:
        return None
    net = IPv6Network((int.from_bytes(option[4:16] + bytes(4), 'big') >> (128 - length) << (128 - length), length))
    return {'prefix': str(net), 'lifetime': (word >> 3) * 8}


def add_nat64prefix(radvd_conf: str, prefix, lifetime: int | None = None) -> str:
    """*radvd_conf* with a ``nat64prefix`` statement added at the end of its **last** interface
    block (what a student types by hand): the Router Advertisements then carry PREF64."""
    net = IPv6Network(str(prefix), strict=False)
    body = f" AdvValidLifetime {int(lifetime)}; " if lifetime is not None else " "
    statement = f"    nat64prefix {net} {{{body}}};\n"
    text = radvd_conf if radvd_conf.endswith('\n') else radvd_conf + '\n'
    end = text.rstrip().rfind('};')
    if end < 0:
        raise ValueError("add_nat64prefix: no interface block in this radvd.conf")
    return text[:end] + statement + text[end:]


# ---------------------------------------------------------------------------
# A client without Happy Eyeballs
# ---------------------------------------------------------------------------

#: ``net.ipv4.tcp_syn_linear_timeouts`` of Linux 6.5 and later: that many retransmissions of a
#: SYN are sent one second apart before the interval doubles.
DEFAULT_SYN_LINEAR_TIMEOUTS = 4


def syn_timer_firings(linear: int = 0, count: int = 12) -> list:
    """The seconds at which the retransmission timer of a SYN fires (initial RTO 1 s): the
    interval doubles after each firing, except during the first *linear* ones.
    ``[1, 3, 7, 15, 31, ...]`` for 0, ``[1, 2, 3, 4, 5, 7, 11, 19, 35, ...]`` for 4."""
    firings, now, rto = [], 0, 1
    for i in range(count):
        now += rto
        firings.append(now)
        if i >= linear:
            rto *= 2
    return firings


def connect_timeout(syn_retries: int, linear: int = 0) -> int:
    """Seconds after which ``connect()`` fails when nothing answers, with
    ``net.ipv4.tcp_syn_retries`` = *syn_retries*: the kernel gives up at the first firing of the
    timer at or after ``2^(retries + 1) - 1`` seconds (measured on Linux 6.12)."""
    limit = 2 ** (int(syn_retries) + 1) - 1
    return next(t for t in syn_timer_firings(linear, count=int(syn_retries) + linear + 3) if t >= limit)


def fallback_delays(syn_retries: int) -> set:
    """The delays a measure may give, whatever ``tcp_syn_linear_timeouts`` is (0 or the default)."""
    return {connect_timeout(syn_retries, 0), connect_timeout(syn_retries, DEFAULT_SYN_LINEAR_TIMEOUTS)}


def parse_seconds(text) -> float | None:
    """A number of seconds typed by a student (``15``, ``15.4``, ``15,4 s``); ``None`` otherwise."""
    match = re.fullmatch(r'\s*([0-9]+(?:[.,][0-9]+)?)\s*(?:s|sec|secs|seconds?|secondes?)?\s*', str(text or ''),
                         re.IGNORECASE)
    return float(match.group(1).replace(',', '.')) if match else None


def delay_matches(answer, syn_retries: int, tolerance: float = 1.5) -> bool:
    """True when *answer* is within *tolerance* seconds of one of ``fallback_delays()``."""
    value = parse_seconds(answer)
    return value is not None and any(abs(value - d) <= tolerance for d in fallback_delays(syn_retries))


# ---------------------------------------------------------------------------
# One fetch, its status and its duration (grade side)
# ---------------------------------------------------------------------------

_HTTP_MARK = "SRE-HTTP"
_HTTP_RE = re.compile(_HTTP_MARK + r" code=(\d+) time=([0-9.]+) size=(\d+) ip=(\S*)")
_RC_RE = re.compile(r"SRE-RC=(-?\d+)")
_WGET_RE = re.compile(r"SRE-WGET rc=(-?\d+) ms=(-?\d+)")


@dataclass
class HttpFetch:
    """The result of ``http_cmd()``: ``ok`` is a 200 answer with curl's exit status 0."""
    body: str = ''
    code: int = 0
    rc: int | None = None             # curl's exit status: 7 could not connect, 28 timed out
    time: float | None = None         # seconds, the whole transfer
    size: int = 0                     # bytes downloaded
    remote_ip: str = ''               # the address curl was connected to

    @property
    def ok(self) -> bool:
        return self.rc == 0 and self.code == 200

    @property
    def refused_at_once(self) -> bool:
        """The connection failed with an error (curl 7), it did not time out (curl 28)."""
        return self.rc == 7

    def address(self):
        """The body read as one IP address (the page ``/ip``), ``None`` otherwise."""
        try:
            return ip_address(self.body.strip())
        except ValueError:
            return None


def http_cmd(url: str, *, family: int | None = None, connect_timeout: int = 4, max_time: int = 8,
             discard: bool = False) -> str:
    """One ``curl`` of *url* that prints the body (not with *discard*), then a line with the
    HTTP code, the duration, the size and the peer address, then curl's exit status.  *family*
    4 or 6 forces the protocol.  The command depends on its arguments only."""
    options = ["curl", "-g", "-s", "-S"]
    if family in (4, 6):
        options.append(f"-{family}")
    options += ["--connect-timeout", str(int(connect_timeout)), "-m", str(int(max_time))]
    if discard:
        options += ["-o", "/dev/null"]
    options += ["-w", shlex.quote(r"\n" + _HTTP_MARK + r" code=%{http_code} time=%{time_total} "
                                  r"size=%{size_download} ip=%{remote_ip}\n")]
    return f"{' '.join(options)} {shlex.quote(url)} 2>&1; echo \"SRE-RC=$?\""


def parse_http(output: str) -> HttpFetch:
    """Parse the output of ``http_cmd()`` (an empty ``HttpFetch`` for anything else)."""
    text = output or ''
    fetch = HttpFetch()
    rc = _RC_RE.search(text)
    if rc:
        fetch.rc = int(rc.group(1))
    mark = _HTTP_RE.search(text)
    if mark:
        fetch.code, fetch.time, fetch.size, fetch.remote_ip = (int(mark.group(1)), float(mark.group(2)),
                                                                int(mark.group(3)), mark.group(4))
        fetch.body = text[:mark.start()].rstrip('\n')
    return fetch


def get_http(grade: Grade0, machine: str, url: str, step: int = 1, **options) -> HttpFetch:
    """Run ``http_cmd()`` on *machine* and parse it (a failure is a grading fact, not an error)."""
    command = http_cmd(url, **options)
    output, _ = grade.test(machine, command, step=step, timeout=int(options.get('max_time', 8)) + 6,
                           allow_error=True)
    return parse_http(output)


@dataclass
class WgetFetch:
    """The result of ``wget_cmd()``: wget's exit status and the time it took."""
    rc: int | None = None
    seconds: float | None = None
    body: str = ''

    @property
    def ok(self) -> bool:
        return self.rc == 0


def wget_cmd(url: str, *, timeout: int = 10) -> str:
    """One ``wget`` of *url* (one try; a client **without** Happy Eyeballs: it tries the
    addresses of the name one after the other), its body, its exit status and its duration in
    milliseconds."""
    return (f"S=$(date +%s%N); wget -q -T {int(timeout)} -t 1 -O - {shlex.quote(url)} 2>/dev/null; RC=$?; "
            f"E=$(date +%s%N); echo; echo \"SRE-WGET rc=$RC ms=$(( (E - S) / 1000000 ))\"")


def parse_wget(output: str) -> WgetFetch:
    text = output or ''
    mark = _WGET_RE.search(text)
    if not mark:
        return WgetFetch()
    return WgetFetch(rc=int(mark.group(1)), seconds=int(mark.group(2)) / 1000.0,
                     body=text[:mark.start()].strip('\n'))


def get_wget(grade: Grade0, machine: str, url: str, step: int = 1, timeout: int = 10) -> WgetFetch:
    """Run ``wget_cmd()`` on *machine* and parse it.  With two addresses to try, the command may
    last twice *timeout*."""
    output, _ = grade.test(machine, wget_cmd(url, timeout=timeout), step=step, timeout=2 * int(timeout) + 6,
                           allow_error=True)
    return parse_wget(output)


def ahosts_families(output: str) -> list:
    """The address families of a ``getent ahosts NAME`` output, in its order and without
    repeats of one address: ``[6, 4]`` for a name whose IPv6 address comes first."""
    families, seen = [], set()
    for line in (output or '').splitlines():
        words = line.split()
        if not words or words[0] in seen:
            continue
        try:
            address = ip_address(words[0])
        except ValueError:
            continue
        seen.add(words[0])
        families.append(address.version)
    return families


# ---------------------------------------------------------------------------
# The given services of the lab (state side)
# ---------------------------------------------------------------------------

WEB_ROOT = "/var/www/sre"
BIG_FILE = f"{WEB_ROOT}/big"
BIG_SIZE = 1024 * 1024
NGINX_CONF = """\
worker_processes 1;
pid /run/nginx.pid;
error_log /var/log/nginx/error.log;
events { worker_connections 256; }
http {
    access_log /var/log/nginx/access.log;
    default_type text/plain;
    server {
        listen 80 default_server;
        listen [::]:80 default_server;
        # the address the server sees: the client's, or the translator's
        location = /ip { return 200 "$remote_addr\\n"; }
        location = /big { alias %(big)s; default_type application/octet-stream; }
        location / { return 200 "%(banner)s\\n"; }
    }
}
"""


def install_web_server(net_scheme: NetScheme0, machine: str, banner: str, step: int = 1) -> None:
    """nginx on *machine*, on IPv4 and IPv6: ``/ip`` answers the address of the client as the
    server sees it, ``/big`` a file of ``BIG_SIZE`` bytes, anything else the line *banner*."""
    if not re.fullmatch(r"[A-Za-z0-9 ._:-]+", banner):
        raise ValueError("install_web_server: a banner of letters, digits, spaces and ._:- only")
    net_scheme.file(machine, "/etc/nginx/nginx.conf", NGINX_CONF % {"big": BIG_FILE, "banner": banner}, step=step)
    net_scheme.cmd(machine, f"mkdir -p {WEB_ROOT} && head -c {BIG_SIZE} /dev/urandom > {BIG_FILE} "
                            f"&& chmod 644 {BIG_FILE}", step=step)
    net_scheme.cmd(machine, "nginx -t >/dev/null 2>&1 && (nginx -s reload 2>/dev/null || nginx)", step=step)


def render_named_options(*, recursion: bool = True, dns64_prefix=None, dns64_clients=('any',),
                         listen_v6: bool = True, extra=()) -> str:
    """``named.conf.options`` of a server without validation, open to every client, on IPv4 and
    (with *listen_v6*) IPv6: a recursive resolver, or with ``recursion=False`` an authoritative
    server.  With *dns64_prefix* the resolver synthesises AAAA records under that prefix **for
    the clients of** *dns64_clients* **only** (addresses or networks), and answers
    ``ipv4only.arpa`` to them alone; *extra* are more ``options`` statements (without ``;``)."""
    lines = ['options {', '    directory "/var/cache/bind";', '    listen-on { any; };',
             f"    listen-on-v6 {{ {'any' if listen_v6 else 'none'}; }};",
             f"    recursion {'yes' if recursion else 'no'};"]
    if recursion:
        lines.append('    allow-recursion { any; };')
    lines += ['    allow-query { any; };', '    dnssec-validation no;']
    if dns64_prefix is not None:
        clients = ' '.join(f"{c};" for c in dns64_clients)
        lines.append(f"    dns64 {IPv6Network(str(dns64_prefix), strict=False)} {{ clients {{ {clients} }}; }};")
    lines += [f"    {s.rstrip(';')};" for s in extra]
    return '\n'.join(lines) + '\n};\n'


NAMED_DEFAULTS = "/etc/default/named"


def render_named_defaults(threads: int = 1) -> str:
    """Text of Debian's ``/etc/default/named`` with *threads* worker threads (``named -n``), read
    by the unit of named whichever way it is started.  named 9.20 starts one worker per processor
    of the host by default: measured on a host of 12 processors with Debian's configuration,
    165 MiB by default, 33 MiB with two workers, 18 MiB with one."""
    threads = int(threads)
    if threads < 1:
        raise ValueError(f"threads: {threads}")
    return ("#\n# run resolvconf?\nRESOLVCONF=no\n\n# startup options for the server\n"
            f"# -n {threads}: {threads} worker thread{'s' if threads > 1 else ''} (one per processor of the "
            "host without it)\n"
            f'OPTIONS="-u bind -n {threads}"\n')


def render_static_stub(zone: str, addresses) -> str:
    """``zone "<zone>" { type static-stub; ... };``: the resolver asks *addresses* for that zone
    instead of walking down from the root."""
    servers = ' '.join(f"{ip_address(str(a).split('/')[0])};" for a in addresses)
    return f'zone "{zone.rstrip(".")}" {{\n    type static-stub;\n    server-addresses {{ {servers} }};\n}};\n'


def parse_dns64_prefixes(named_conf_text: str) -> list:
    """The prefixes of the ``dns64`` statements of a named configuration text (comments of the
    forms ``//``, ``#`` and ``/* */`` ignored)."""
    text = re.sub(r"/\*.*?\*/", "", named_conf_text or '', flags=re.DOTALL)
    text = "\n".join(re.split(r"//|#", line, maxsplit=1)[0] for line in text.splitlines())
    prefixes = []
    for match in re.finditer(r"\bdns64\s+([0-9A-Fa-f:.]+/\d+)", text):
        try:
            prefixes.append(IPv6Network(match.group(1), strict=False))
        except ValueError:
            continue
    return prefixes


def enable_forwarding(net_scheme: NetScheme0, machine: str, ipv4: bool | None = None, ipv6: bool | None = None,
                      step: int = 1) -> None:
    """Set IPv4 and / or IPv6 forwarding on *machine* (``None``: left as it is)."""
    remount_proc_sys(net_scheme, machine)
    if ipv4 is not None:
        net_scheme.cmd(machine, f"sysctl -w net.ipv4.ip_forward={int(ipv4)}", step=step)
    if ipv6 is not None:
        net_scheme.cmd(machine, f"sysctl -w net.ipv6.conf.all.forwarding={int(ipv6)}", step=step)
