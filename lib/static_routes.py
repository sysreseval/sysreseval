"""Static routing helpers of the second and third static routing labs (``lab/sre/_DRAFT_misc/static_routing2.py``,
``static_routing3.py``): what ``policy_routing``, ``arp``, ``traceroute``, ``net_config`` and ``ping`` do not read yet.

* **Routes**: the prefix of a route of ``ip -j route`` (``route_prefix``: ``default`` and a host route
  printed without ``/32``), its type and metric, the routes of a prefix or through a gateway, the null
  routes (``blackhole`` / ``unreachable`` / ``prohibit``).  The tables themselves come from
  ``policy_routing.get_route_tables`` (``ip -j route show table all``).
* **Prefix arithmetic**: ``longest_match``, ``minimal_cover`` (the fewest prefixes that hold exactly a set
  of networks), ``exact_cover``.
* **One lookup**: ``route_get_cmd`` / ``parse_route_get`` / ``get_route_get`` (``ip -j route get``, with
  the ``cache`` flags: ``redirected`` after an accepted ICMP redirect; for one flow with ``ipproto`` /
  ``sport`` / ``dport``: the next hop a multipath route gives it).
* **FRR's routes in the kernel**: ``frr_static_routes`` (``proto static``, what staticd installed through
  zebra, null routes included).
* **The routes of ``/etc/network/interfaces``**: ``interfaces_routes`` reads the ``up`` / ``post-up``
  ``ip route add`` lines of each stanza with their metric (``net_config`` keeps prefix and gateway only).
* **Sysctls**: ``get_sysctls`` reads several values in one command; ``sysctl_files_values`` the
  settings written in ``/etc/sysctl.conf`` and ``/etc/sysctl.d/*.conf``.
* **A link cut that ends by itself**: ``carrier_cut_cmd`` (a port of a bridge set down, then up), and the
  replies of a ping series with their round-trip times (``ping_rtts``).

Checked live on 2026-12-12 with Podman and with Kathara / Docker (images base13 / netdev13 1.38, Linux 6.12.121,
FRR 10.3), with the same results on both engines.
Tests ``tests/test_static_routes.py``.
"""
import base64
import json
import re
import shlex
from ipaddress import IPv4Address, IPv4Network, collapse_addresses, ip_address, ip_network
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from SRE.lib_sre import Grade0
from ping import parse_ping_summary
from policy_routing import route_nexthops

NULL_ROUTE_TYPES = ("blackhole", "unreachable", "prohibit")
DEFAULT_NETWORK = IPv4Network("0.0.0.0/0")
# What the ping of a host prints when a router answers a forwarded packet with each null route
# (iputils of base13; the source is the router's address on the link the packet came in by):
# ``From 10.99.32.2 icmp_seq=1 Destination Host Unreachable``, ``... Packet filtered``, nothing.
NULL_ROUTE_MESSAGES = {"unreachable": "Destination Host Unreachable", "prohibit": "Packet filtered",
                       "blackhole": None}
INTERFACES_FILES_CMD = "cat /etc/network/interfaces /etc/network/interfaces.d/* 2>/dev/null"
SYSCTL_FILES_CMD = "cat /etc/sysctl.conf /etc/sysctl.d/*.conf 2>/dev/null"


# ---------------------------------------------------------------------------
# routes of ip -j route
# ---------------------------------------------------------------------------


def route_prefix(route: Optional[dict]) -> Optional[IPv4Network]:
    """The destination of a route of ``ip -j route``: ``'default'`` is 0.0.0.0/0, a host route is
    printed without its ``/32``; ``None`` for anything else (an IPv6 route, a broken entry)."""
    if not route:
        return None
    dst = str(route.get("dst", ""))
    if dst == "default":
        return DEFAULT_NETWORK
    try:
        net = ip_network(dst, strict=False)
    except ValueError:
        return None
    return net if net.version == 4 else None


def route_type(route: Optional[dict]) -> str:
    """``'unicast'`` (no ``type`` key) or the type ``ip`` prints: ``blackhole``, ``unreachable``,
    ``prohibit``, ``local``, ``broadcast``..."""
    return str((route or {}).get("type", "unicast"))


def route_metric(route: Optional[dict]) -> int:
    """The metric of a route (0 when ``ip`` prints none)."""
    try:
        return int((route or {}).get("metric", 0))
    except (TypeError, ValueError):
        return 0


def route_gateways(route: Optional[dict]) -> List[str]:
    """The gateways of a unicast route (several for a multipath route), ``[]`` for a route of a
    connected network or a null route."""
    return [str(n["gateway"]) for n in route_nexthops(route) if n.get("gateway")]


def routes_for(routes: Iterable[dict], prefix) -> List[dict]:
    """The routes whose destination is exactly *prefix* (any type), in the order of the listing."""
    prefix = ip_network(prefix, strict=False)
    return [r for r in routes or [] if route_prefix(r) == prefix]


def routes_via(routes: Iterable[dict], gateway) -> List[dict]:
    """The unicast routes that go through *gateway* (one of their next hops)."""
    gateway = str(ip_address(str(gateway)))
    return [r for r in routes or [] if gateway in route_gateways(r)]


def static_routes(routes: Iterable[dict]) -> List[dict]:
    """The unicast routes through a gateway, the kernel's connected routes and FRR's routes left out
    (``proto kernel`` / ``proto static`` / ``proto <daemon>``): what ``ip route add ... via`` wrote."""
    return [r for r in routes or [] if route_type(r) == "unicast" and route_gateways(r)
            and r.get("protocol", "boot") == "boot"]


def frr_static_routes(routes: Iterable[dict]) -> List[dict]:
    """The routes FRR's staticd installed through zebra (``proto static``, metric 20, a ``nhid``): its unicast
    routes, multipath ones included, and its null routes (``blackhole`` for ``blackhole`` / ``Null0``,
    ``unreachable`` for ``reject``).  A route added with ``ip route add`` has no ``protocol`` key (``proto
    boot``): :func:`static_routes`."""
    return [r for r in routes or [] if r.get("protocol") == "static" and route_prefix(r) is not None]


def null_routes(routes: Iterable[dict]) -> Dict[IPv4Network, str]:
    """``{prefix: type}`` of the ``blackhole`` / ``unreachable`` / ``prohibit`` routes."""
    result = {}
    for r in routes or []:
        if route_type(r) in NULL_ROUTE_TYPES and route_prefix(r) is not None:
            result[route_prefix(r)] = route_type(r)
    return result


def route_flags(route: Optional[dict]) -> List[str]:
    """The flags of a route (``onlink``, ``linkdown``, ``dead``...)."""
    return [str(f) for f in (route or {}).get("flags", []) or []]


# ---------------------------------------------------------------------------
# prefix arithmetic
# ---------------------------------------------------------------------------


def longest_match(prefixes: Iterable, dest) -> Optional[IPv4Network]:
    """The longest of *prefixes* that holds the address *dest* (``None``: none does)."""
    address = ip_address(str(dest).split("/")[0])
    best = None
    for p in prefixes:
        net = ip_network(p, strict=False)
        if address in net and (best is None or net.prefixlen > best.prefixlen):
            best = net
    return best


def minimal_cover(networks: Iterable) -> List[IPv4Network]:
    """The fewest prefixes that hold exactly the addresses of *networks* (``collapse_addresses``)."""
    return list(collapse_addresses(ip_network(n, strict=False) for n in networks))


def exact_cover(prefixes: Iterable, targets: Iterable) -> bool:
    """True when *prefixes* hold exactly the addresses of *targets*: none missing, none more."""
    prefixes, targets = list(prefixes), list(targets)
    if not prefixes or not targets:
        return not prefixes and not targets
    return minimal_cover(prefixes) == minimal_cover(targets)


def covered(prefixes: Iterable, address) -> bool:
    """True when one of *prefixes* holds *address*."""
    return longest_match(prefixes, address) is not None


# ---------------------------------------------------------------------------
# ip route get
# ---------------------------------------------------------------------------


_IPPROTOS = ("tcp", "udp", "icmp")


def route_get_cmd(dest, source=None, ipproto: str = None, sport: int = None, dport: int = None) -> str:
    """``ip -j route get <dest> [from <source>] [ipproto P] [sport N] [dport N]`` (the errors silenced: an
    unreachable destination prints nothing on stdout).  With a flow (*ipproto* and ports), the next hop a
    multipath route gives that flow: the same for every flow while ``net.ipv4.fib_multipath_hash_policy`` is
    0 (addresses only), spread over the next hops with 1 (ports too; measured 2026-12-16)."""
    dest = str(ip_address(str(dest).split("/")[0]))
    command = f"ip -j route get {dest}"
    if source is not None:
        command += f" from {ip_address(str(source).split('/')[0])}"
    if ipproto is not None:
        if ipproto not in _IPPROTOS:
            raise ValueError(f"bad ipproto: {ipproto!r}")
        command += f" ipproto {ipproto}"
    for word, port in (("sport", sport), ("dport", dport)):
        if port is not None:
            command += f" {word} {int(port)}"
    return command + " 2>/dev/null"


def parse_route_get(text: str) -> Dict[str, Any]:
    """``ip -j route get`` → ``{'dst', 'gateway', 'dev', 'prefsrc', 'type', 'cache': [...],
    'redirected': bool}`` (``gateway`` ``None`` for a connected destination); ``{}`` when the output
    is no route (an ``unreachable`` / ``prohibit`` prefix or no route at all: ``ip`` exits with an
    error) or until the test has run."""
    try:
        data = json.loads(text or "")
    except ValueError:
        return {}
    if isinstance(data, list):
        data = data[0] if data else {}
    if not isinstance(data, dict) or "dst" not in data:
        return {}
    cache = [str(c) for c in data.get("cache", []) or []]
    return {"dst": data.get("dst"), "gateway": data.get("gateway"), "dev": data.get("dev"),
            "prefsrc": data.get("prefsrc"), "type": data.get("type", "unicast"), "cache": cache,
            "redirected": "redirected" in cache}


def get_route_get(grade: Grade0, machine_name: str, dest, source=None, step: int = 1, ipproto: str = None,
                  sport: int = None, dport: int = None) -> Dict[str, Any]:
    """The route *machine_name* chooses for *dest*, for one flow when *ipproto* / *sport* / *dport* are given
    (see :func:`parse_route_get`, :func:`route_get_cmd`)."""
    text, code = grade.test(machine_name, route_get_cmd(dest, source, ipproto, sport, dport), step=step,
                            allow_error=True)
    return parse_route_get(text) if code == 0 else {}


# ---------------------------------------------------------------------------
# routes of /etc/network/interfaces
# ---------------------------------------------------------------------------

_HOOKS = ("up", "post-up")
_ROUTE_WORDS = ("route", "ro", "r")
_ADD_WORDS = ("add", "a", "replace", "append", "change")


def parse_route_command(words: Sequence[str]) -> Optional[Dict[str, Any]]:
    """The route of one ``ip [-4] route add|replace ...`` command given as words → ``{'prefix':
    IPv4Network, 'type': 'unicast' | 'blackhole' | ..., 'gateway': str | None, 'dev': str | None,
    'metric': int | None, 'src': str | None, 'onlink': bool}``; ``None`` for anything else (another
    command, an IPv6 route, a prefix that does not parse).  ``ip`` may be given with its path
    (``/sbin/ip``).  A prefix with host bits (``10.1.0.10/24``) gives ``None`` too: ``ip`` refuses it
    (``Invalid prefix for given prefix length``), so ifup never puts that route in the table."""
    words = list(words)
    if not words or words[0].rsplit("/", 1)[-1] != "ip":
        return None
    i = 1
    while i < len(words) and words[i].startswith("-"):
        if words[i] in ("-6", "-family") or words[i].startswith("-6"):
            return None
        i += 1
    if i + 1 >= len(words) or words[i] not in _ROUTE_WORDS or words[i + 1] not in _ADD_WORDS:
        return None
    rest = words[i + 2:]
    kind = "unicast"
    if rest and rest[0] in NULL_ROUTE_TYPES + ("unicast",):
        kind, rest = rest[0], rest[1:]
    if not rest:
        return None
    try:
        prefix = DEFAULT_NETWORK if rest[0] in ("default", "0/0") else ip_network(rest[0])
    except ValueError:
        return None
    if prefix.version != 4:
        return None
    route = {"prefix": prefix, "type": kind, "gateway": None, "dev": None, "metric": None, "src": None,
             "onlink": False}
    keys = {"via": "gateway", "dev": "dev", "src": "src", "metric": "metric", "preference": "metric",
            "priority": "metric"}
    j = 1
    while j < len(rest):
        word = rest[j]
        if word in keys and j + 1 < len(rest):
            value = rest[j + 1]
            if keys[word] == "metric":
                try:
                    route["metric"] = int(value)
                except ValueError:
                    pass
            elif keys[word] == "gateway":
                route["gateway"] = value.split("/")[0]
            else:
                route[keys[word]] = value
            j += 2
            continue
        if word == "onlink":
            route["onlink"] = True
        j += 1
    return route


def interfaces_routes(text: str) -> Dict[str, List[Dict[str, Any]]]:
    """The routes of ``/etc/network/interfaces`` (and of the files of ``interfaces.d``, given
    after it), per stanza: ``{interface: [route of parse_route_command, ...]}`` from the ``up`` /
    ``post-up`` lines, plus the ``gateway`` option as a default route (with the stanza's ``metric``
    option); only ``inet`` stanzas.  A line ending with ``\\`` goes on with the next one."""
    result: Dict[str, List[Dict[str, Any]]] = {}
    current = None
    gateway_metric: Dict[str, Optional[int]] = {}
    lines = []
    pending = ""
    for raw in (text or "").splitlines():
        line = pending + raw
        if line.rstrip().endswith("\\"):
            pending = line.rstrip()[:-1] + " "
            continue
        pending = ""
        lines.append(line)
    for line in lines:
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        words = stripped.split()
        if words[0] == "iface":
            current = words[1] if len(words) >= 3 and words[2] == "inet" else None
            if current is not None:
                result.setdefault(current, [])
            continue
        if words[0] in ("auto", "source", "source-directory", "mapping") or words[0].startswith("allow-"):
            current = None      # a new top-level statement ends the stanza
            continue
        if current is None:
            continue
        if words[0] in _HOOKS:
            for command in " ".join(words[1:]).split(";"):
                try:
                    command_words = shlex.split(command.strip())
                except ValueError:
                    continue
                route = parse_route_command(command_words)
                if route is not None:
                    result[current].append(route)
        elif words[0] == "gateway" and len(words) >= 2:
            result[current].append({"prefix": DEFAULT_NETWORK, "type": "unicast", "gateway": words[1],
                                    "dev": current, "metric": None, "src": None, "onlink": False})
        elif words[0] == "metric" and len(words) >= 2:
            try:
                gateway_metric[current] = int(words[1])
            except ValueError:
                pass
    for iface, metric in gateway_metric.items():
        for route in result.get(iface, []):
            if route["prefix"] == DEFAULT_NETWORK and route["metric"] is None and route["dev"] == iface:
                route["metric"] = metric
    return result


def get_interfaces_routes(grade: Grade0, machine_name: str, step: int = 1) -> Dict[str, List[Dict[str, Any]]]:
    """The routes written in the ``/etc/network/interfaces`` files of *machine_name*."""
    text, _code = grade.test(machine_name, INTERFACES_FILES_CMD, step=step, allow_error=True)
    return interfaces_routes(text)


def stanza_has_route(routes: Dict[str, List[Dict[str, Any]]], iface: str, prefix, gateway,
                     metric: Optional[int] = None) -> bool:
    """True when the stanza of *iface* adds a route to *prefix* through *gateway* (with *metric*
    when it is given)."""
    prefix = ip_network(prefix, strict=False)
    gateway = str(ip_address(str(gateway).split("/")[0]))
    for r in routes.get(iface, []):
        if r["type"] == "unicast" and r["prefix"] == prefix and r["gateway"] == gateway:
            if metric is None or r["metric"] == metric:
                return True
    return False


# ---------------------------------------------------------------------------
# sysctls
# ---------------------------------------------------------------------------

_SYSCTL_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-/]+$")
_SYSCTL_LINE_RE = re.compile(r"^\s*-?\s*([A-Za-z0-9_.\-/]+)\s*=\s*(\S*)\s*$")


def _normalize_sysctl_name(name: str) -> str:
    return name.strip().replace("/", ".")


def sysctls_cmd(names: Sequence[str]) -> str:
    """``sysctl -e`` of *names* (``name = value`` per line, a missing name skipped)."""
    for name in names:
        if not _SYSCTL_NAME_RE.match(name):
            raise ValueError(f"bad sysctl name: {name!r}")
    return "sysctl -e " + " ".join(names)


def parse_sysctls(text: str) -> Dict[str, str]:
    """``name = value`` lines → ``{name: value}`` (comments and other lines left out; the last
    setting of a name wins, as ``sysctl -p`` applies them in order)."""
    values = {}
    for line in (text or "").splitlines():
        stripped = line.split("#", 1)[0].split(";", 1)[0]
        m = _SYSCTL_LINE_RE.match(stripped)
        if m:
            values[_normalize_sysctl_name(m.group(1))] = m.group(2)
    return values


def get_sysctls(grade: Grade0, machine_name: str, names: Sequence[str], step: int = 1) -> Dict[str, str]:
    """The current values of the sysctls *names* on *machine_name* (``{}`` until the test has run)."""
    text, _code = grade.test(machine_name, sysctls_cmd(names), step=step, allow_error=True)
    return parse_sysctls(text)


def get_sysctl_files(grade: Grade0, machine_name: str, step: int = 1) -> Dict[str, str]:
    """The settings written in ``/etc/sysctl.conf`` and ``/etc/sysctl.d/*.conf`` of *machine_name*,
    the last one of a name winning (the order of ``sysctl --system`` within these files)."""
    text, _code = grade.test(machine_name, SYSCTL_FILES_CMD, step=step, allow_error=True)
    return parse_sysctls(text)


# ---------------------------------------------------------------------------
# a link cut that ends by itself, and the replies of a ping series
# ---------------------------------------------------------------------------

_DEV_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,15}$")
_RTT_RE = re.compile(r"icmp_seq=(\d+) ttl=\d+ time=([0-9.]+) ms")


def carrier_cut_cmd(dev: str, delay: float = 2.0, seconds: float = 4.0) -> str:
    """Set *dev* down after *delay* seconds, then up again *seconds* later, in a detached session:
    the command returns at once, and the link comes back even when nobody waits for it."""
    if not _DEV_RE.match(dev):
        raise ValueError(f"bad device name: {dev!r}")
    inner = f"sleep {delay:g}; ip link set {dev} down; sleep {seconds:g}; ip link set {dev} up"
    return f"setsid -f sh -c {shlex.quote(inner)} >/dev/null 2>&1"


def ping_series_rtt_cmd(dest, count: int, interval: float, source=None, wait: int = 1) -> str:
    """A series of *count* pings every *interval* seconds that prints each reply (``ping -n``, its
    source address forced with ``-I`` when *source* is given)."""
    dest = str(ip_address(str(dest).split("/")[0]))
    src = f" -I {ip_address(str(source).split('/')[0])}" if source is not None else ""
    return f"ping -n -c {int(count)} -i {interval:g} -W {int(wait)}{src} {dest}"


def ping_rtts(output: str) -> List[float]:
    """The round-trip times (ms) of the replies of a ping output, in the order of the replies."""
    return [float(m.group(2)) for m in _RTT_RE.finditer(output or "")]


def ping_losses(output: str) -> Optional[int]:
    """The requests of a ping output left without reply (``None`` without a summary line)."""
    sent, received = parse_ping_summary(output or "")
    if sent is None:
        return None
    return sent - received


def file_write_cmd(path: str, content: str, mode: str = "644", owner: str = None) -> str:
    """Write *content* to *path* through base64 (no quoting problem), then its mode and owner."""
    if not re.match(r"^/[A-Za-z0-9_./\-]+$", path) or ".." in path:
        raise ValueError(f"bad path: {path!r}")
    data = base64.b64encode(content.encode()).decode()
    command = f"printf %s {data} | base64 -d > {path} && chmod {mode} {path}"
    if owner:
        command += f" && chown {owner} {path}"
    return command


def host_address(value) -> IPv4Address:
    """The address of an ``IPv4Interface``, an ``IPv4Address`` or a string with or without prefix."""
    return IPv4Address(str(value).split("/")[0])


def addresses_of(text: str) -> List[Tuple[str, int]]:
    """``ip -j -4 addr show dev X`` → ``[(address, prefixlen), ...]``."""
    try:
        data = json.loads(text or "")
    except ValueError:
        return []
    result = []
    for link in data if isinstance(data, list) else []:
        for info in link.get("addr_info", []) or []:
            if info.get("family") == "inet" and info.get("local"):
                result.append((str(info["local"]), int(info.get("prefixlen", 32))))
    return result


def get_addresses(grade: Grade0, machine_name: str, dev: str, step: int = 1) -> List[Tuple[str, int]]:
    """The IPv4 addresses of *dev* on *machine_name* with their prefix lengths."""
    if not _DEV_RE.match(dev):
        raise ValueError(f"bad device name: {dev!r}")
    text, code = grade.test(machine_name, f"ip -j -4 addr show dev {dev}", step=step, allow_error=True)
    return addresses_of(text) if code == 0 else []
