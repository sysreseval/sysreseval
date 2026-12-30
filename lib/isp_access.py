"""The access network of an operator: PPPoE, subscriber RADIUS, DHCPv6 prefix delegation, carrier-grade
NAT with port blocks, per-subscriber shaping and DHCP option 82 (the ISP access lab,
``lab/sre/_DRAFT_misc/isp-access.py``, on the images ``storage13``, for the machines that run ``pppd``, and
``identity13``).

Three kinds of helpers, all without side effect at import time:

- **renderers** of the files and commands of the reference solutions (the options of ``pppoe-server``, a
  peer file, the secrets, the RADIUS client of pppd, the ``ip-up`` shaping script, the Kea and ``dhcp6c``
  configurations, the CGNAT ruleset, the DHCP server of the option 82 bonus, the MSS clamp), with a
  *fault* argument where the troubleshooting part needs a broken variant;
- **the block plan** of the CGNAT part and the line sessions log an abuse report is resolved with;
- **the grader's side**: the PPPoE subscriber probe (``lib/pppoe_probe.py``, copied to hidden machines),
  the parsers of what the machines print.

Measured on Debian 13 (ppp 2.5.2, rp-pppoe 4.0, Kea 2.6.3, wide-dhcpv6-client, nftables 1.1.3): see the
notes of the lab.
"""
import base64
import csv
import datetime
import hashlib
import io
import json
import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, IPv6Network, ip_address
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from SRE.lib_sre import Grade0, NetScheme0

# ---------------------------------------------------------------------------
# PPPoE
# ---------------------------------------------------------------------------

PPP_MTU = 1492                                       #: 1500 minus the 8 bytes of the PPPoE and PPP headers
PPP_MSS = PPP_MTU - 40                               #: the largest TCP segment of an IPv4 packet of that size
PPPOE_SERVER_OPTIONS = "/etc/ppp/pppoe-server-options"
CHAP_SECRETS = "/etc/ppp/chap-secrets"
PEERS_DIR = "/etc/ppp/peers"
PEER_NAME = "isp"
IP_UP_DIR = "/etc/ppp/ip-up.d"
RADATTR_PREFIX = "/var/run/radattr."                 #: + the ppp interface: the attributes of the Access-Accept
RADIUSCLIENT_CONF = "/etc/radiusclient/radiusclient.conf"
RADIUSCLIENT_SERVERS = "/etc/radiusclient/servers"
PPPOE_PROBE_PATH = "/usr/local/sbin/pppoe_probe.py"
PPPOE_DIAL_PATH = "/usr/local/bin/pppoe-dial"

PAP_ONLY_OPTIONS = ("refuse-chap", "refuse-mschap", "refuse-mschap-v2", "refuse-eap")


def render_pppoe_server_options(radius: bool = False, radattr: bool = False, mtu: int = PPP_MTU) -> str:
    """``/etc/ppp/pppoe-server-options``: the options of the pppd that ``pppoe-server`` starts for each
    session (read at each session: no restart after a change).  *radius* hands the authentication and
    the accounting to a RADIUS server, *radattr* writes the attributes of its answer to
    ``/var/run/radattr.pppN``."""
    lines = ["require-chap", "lcp-echo-interval 10", "lcp-echo-failure 3", f"mtu {int(mtu)}", f"mru {int(mtu)}",
             "noipv6"]
    if radius:
        lines.append("plugin radius.so")
    if radattr:
        lines.append("plugin radattr.so")
    return "\n".join(lines) + "\n"


def pppoe_server_cmd(interface: str, local, first_remote, count: int = 20, ac_name: str = "bng") -> str:
    """The ``pppoe-server`` command (kernel mode): it answers on *interface*, is *local* at its end of
    every session and gives the subscribers *count* addresses from *first_remote* on."""
    return (f"pppoe-server -I {interface} -L {_ip(local)} -R {_ip(first_remote)} -N {int(count)} "
            f"-C {ac_name} -k")


def pppoe_server_restart_cmd(interface: str, local, first_remote, count: int = 20, ac_name: str = "bng") -> str:
    """Stop the running ``pppoe-server`` (its sessions end with it) and start it again."""
    return (f"pkill -x pppoe-server; pkill -x pppd; sleep 0.5; "
            f"{pppoe_server_cmd(interface, local, first_remote, count, ac_name)}")


def render_secrets(accounts: Sequence[Tuple[str, str]]) -> str:
    """``chap-secrets`` (or ``pap-secrets``): one line ``"login" * "password" *`` per account; on a
    server the last field is the address the account may use, on a client the line names its own
    account."""
    return "".join(f'"{login}"\t*\t"{password}"\t*\n' for login, password in accounts)


def render_peer(interface: str, login: str, mtu: int = PPP_MTU, extra: Sequence[str] = ()) -> str:
    """A peer file of a PPPoE client (``/etc/ppp/peers/<name>``, started by ``pon <name>``)."""
    lines = ["plugin pppoe.so", str(interface), f'user "{login}"', "noauth", "defaultroute", "noipdefault",
             "persist", "maxfail 0", "holdoff 5", f"mtu {int(mtu)}", f"mru {int(mtu)}", "noipv6", "hide-password"]
    return "\n".join(lines + list(extra)) + "\n"


def redial_cmd(peer: str = PEER_NAME) -> str:
    """Hang up *peer*, wait until no pppd is left (a session id reused at once is refused), dial again."""
    return (f"poff {peer} >/dev/null 2>&1; i=0; while pgrep -x pppd >/dev/null && [ $i -lt 20 ]; do "
            f"sleep 0.5; i=$((i+1)); done; pon {peer}")


def wait_ppp_cmd(interface: str = "ppp0", seconds: int = 15) -> str:
    """Wait at most *seconds* until *interface* has an IPv4 address (always status 0)."""
    return (f"i=0; while ! ip -4 -o addr show dev {interface} 2>/dev/null | grep -q inet && "
            f"[ $i -lt {int(seconds) * 2} ]; do sleep 0.5; i=$((i+1)); done; true")


@dataclass(frozen=True)
class PppLink:
    """A ppp interface as ``ip -j addr show`` gives it."""
    name: str
    mtu: Optional[int]
    local: Optional[IPv4Address]
    peer: Optional[IPv4Address]
    up: bool


def parse_ppp_links(text: str) -> List[PppLink]:
    """The ppp interfaces of the output of ``ip -j addr show`` (an empty list for anything else)."""
    try:
        entries = json.loads(text or "")
    except ValueError:
        return []
    links = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or entry.get("link_type") != "ppp":
            continue
        local = peer = None
        for addr in entry.get("addr_info") or []:
            if addr.get("family") == "inet":
                local, peer = _address(addr.get("local")), _address(addr.get("address"))
                break
        flags = entry.get("flags") or []
        links.append(PppLink(name=str(entry.get("ifname", "")), mtu=entry.get("mtu"), local=local, peer=peer,
                             up="UP" in flags and "LOWER_UP" in flags))
    return links


def get_ppp_links(grade: Grade0, machine: str, step: int = 1) -> List[PppLink]:
    out, _ = grade.test(machine, "ip -j addr show", step=step, allow_error=True)
    return parse_ppp_links(out)


# ---------------------------------------------------------------------------
# the subscriber probe
# ---------------------------------------------------------------------------


def install_pppoe_probe(net_scheme: NetScheme0, machine: str, dial_tool: bool = False, step: int = 1) -> None:
    """Copy ``lib/pppoe_probe.py`` to *machine* (a privileged one); with *dial_tool* also the command
    ``pppoe-dial LOGIN PASSWORD`` students test a line with."""
    script = Path(__file__).with_name("pppoe_probe.py").read_text()
    net_scheme.file(machine, PPPOE_PROBE_PATH, script, permissions=0o755, step=step)
    if dial_tool:
        net_scheme.file(machine, PPPOE_DIAL_PATH, f'#!/bin/sh\nexec python3 {PPPOE_PROBE_PATH} --dial "$@"\n',
                        permissions=0o755, step=step)


def echo_check(check_id: str, host, port: int = 80) -> Dict[str, Any]:
    """The page of the echo server asked through the session: what the server saw of the client."""
    return {"id": check_id, "type": "http_echo", "host": _ip(host), "port": int(port)}


def download_check(check_id: str, url: str, timeout: int = 8) -> Dict[str, Any]:
    return {"id": check_id, "type": "download", "url": url, "timeout": int(timeout)}


def ping_check(check_id: str, host) -> Dict[str, Any]:
    return {"id": check_id, "type": "ping", "host": _ip(host)}


def iperf3_check(check_id: str, host, port: int, kbit: int = 0, reverse: bool = False, seconds: int = 3,
                 omit: int = 1, udp: bool = True) -> Dict[str, Any]:
    """An ``iperf3`` run through the session: UDP offering *kbit*, or TCP with ``udp=False``;
    *reverse*: the server sends.  The result is the rate the receiving end measured (``kbit``)."""
    if udp and int(kbit) <= 0:
        raise ValueError("iperf3_check: a UDP run needs the rate it offers")
    return {"id": check_id, "type": "iperf3", "host": _ip(host), "port": int(port), "kbit": int(kbit),
            "reverse": bool(reverse), "seconds": int(seconds), "omit": int(omit), "udp": bool(udp)}


def pppoe_dial(dial_id: str, user: str, password: str, auth: str = "chap",
               checks: Sequence[Dict[str, Any]] = ()) -> Dict[str, Any]:
    """One dial of a probe spec; *auth* ``'chap'`` (PAP refused by the client) or ``'pap'`` (PAP only)."""
    if auth not in ("chap", "pap"):
        raise ValueError(f"pppoe_dial: unknown authentication {auth!r}")
    return {"id": dial_id, "user": user, "password": password, "auth": auth, "checks": list(checks)}


def pppoe_probe_spec(dials: Sequence[Dict[str, Any]], interface: str = "eth0", timeout: int = 12,
                     settle: float = 1.5) -> Dict[str, Any]:
    return {"interface": interface, "timeout": timeout, "settle": settle, "dials": list(dials)}


def pppoe_probe_command(spec: Dict[str, Any]) -> str:
    encoded = base64.urlsafe_b64encode(json.dumps(spec, sort_keys=True).encode()).decode()
    return f"python3 {PPPOE_PROBE_PATH} {encoded}"


@dataclass(frozen=True)
class Dial:
    """What one dial of the probe gave."""
    rc: Optional[int] = None
    connected: bool = False            #: an access concentrator answered (a PPPoE session was opened)
    up: bool = False                   #: the session came up (IPCP)
    auth_failed: bool = False          #: pppd ended on a failed authentication
    interface: str = ""
    local: Optional[IPv4Address] = None
    peer: Optional[IPv4Address] = None
    mtu: Optional[int] = None
    log: Tuple[str, ...] = ()
    checks: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    @property
    def refused(self) -> bool:
        """A server answered and the session did not come up."""
        return self.connected and not self.up

    def check(self, check_id: str) -> Dict[str, Any]:
        return self.checks.get(check_id, {})

    def ok(self, check_id: str) -> bool:
        return bool(self.check(check_id).get("ok"))


@dataclass(frozen=True)
class ProbeRun:
    errors: Tuple[str, ...] = ()
    started: Optional[float] = None    #: epoch of the first dial
    ended: Optional[float] = None
    dials: Dict[str, Dial] = field(default_factory=dict)

    def dial(self, dial_id: str) -> Dial:
        return self.dials.get(dial_id, Dial())


def parse_pppoe_probe(output: str) -> ProbeRun:
    """The JSON document of ``pppoe_probe.py`` (an empty run for anything else: the registration pass,
    a timeout, a machine without the probe)."""
    try:
        document = json.loads((output or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        return ProbeRun()
    if not isinstance(document, dict):
        return ProbeRun()
    dials = {}
    for dial_id, d in (document.get("dials") or {}).items():
        if not isinstance(d, dict):
            continue
        checks = {str(k): v for k, v in (d.get("checks") or {}).items() if isinstance(v, dict)}
        dials[str(dial_id)] = Dial(rc=d.get("rc"), connected=bool(d.get("connected")), up=bool(d.get("up")),
                                   auth_failed=bool(d.get("auth_failed")), interface=str(d.get("interface") or ""),
                                   local=_address(d.get("local")), peer=_address(d.get("peer")), mtu=d.get("mtu"),
                                   log=tuple(str(line) for line in d.get("log") or ()), checks=checks)
    return ProbeRun(errors=tuple(str(e) for e in document.get("errors") or ()), started=_number(document.get("started")),
                    ended=_number(document.get("ended")), dials=dials)


def pppoe_probe(grade: Grade0, machine: str, spec: Dict[str, Any], step: int = 1, timeout: int = 60) -> ProbeRun:
    """Run the probe installed on *machine*.  *spec* must be built from lab data only (never from
    test results), so that the command is the same on every grade pass."""
    out, _ = grade.test(machine, pppoe_probe_command(spec), step=step, timeout=timeout, allow_error=True)
    return parse_pppoe_probe(out)


# ---------------------------------------------------------------------------
# RADIUS client of pppd, accounting, shaping
# ---------------------------------------------------------------------------


def radiusclient_server_cmd(server) -> str:
    """Name *server* in the two lines of ``radiusclient.conf`` that say where pppd's ``radius.so``
    sends its requests."""
    return (f"sed -i -E -e 's/^authserver[[:space:]].*/authserver {_ip(server)}:1812/' "
            f"-e 's/^acctserver[[:space:]].*/acctserver {_ip(server)}:1813/' {RADIUSCLIENT_CONF}")


def render_radiusclient_servers(server, secret: str) -> str:
    """``/etc/radiusclient/servers``: the shared secret of each RADIUS server."""
    return f"{_ip(server)}\t{secret}\n"


def plan_text(down_kbit: int, up_kbit: int) -> str:
    """The plan of a subscriber as the lab's RADIUS servers send it in ``Filter-Id``: download and
    upload rates in kbit/s."""
    return f"{int(down_kbit)}/{int(up_kbit)}"


def render_shaping_script() -> str:
    """An ``ip-up.d`` script (a name without a dot: ``run-parts`` skips the others) that applies the
    plan RADIUS sent for the session: a token bucket on what leaves towards the subscriber, a policer
    on what comes from them."""
    return """#!/bin/sh
# The plan of the subscriber: Filter-Id "DOWN/UP" (kbit/s), written by radattr.so for this session.
plan=$(awk '$1 == "Filter-Id" { print $2 }' /var/run/radattr.$PPP_IFACE 2>/dev/null)
down=${plan%/*}
up=${plan#*/}
[ -n "$plan" ] && [ "$down" != "$plan" ] || exit 0
tc qdisc replace dev "$PPP_IFACE" root tbf rate "${down}kbit" burst 32kb latency 50ms
tc qdisc replace dev "$PPP_IFACE" handle ffff: ingress
tc filter replace dev "$PPP_IFACE" parent ffff: protocol ip prio 1 u32 match u32 0 0 \\
    police rate "${up}kbit" burst 64kb drop flowid :1
"""


def rate_within(measured_kbit, plan_kbit: int, low: float = 0.7, high: float = 1.15) -> bool:
    """Whether a measured rate is the plan's: not above it (with the room of a burst), not far below."""
    if not isinstance(measured_kbit, (int, float)) or isinstance(measured_kbit, bool):
        return False
    return low * plan_kbit <= measured_kbit <= high * plan_kbit


def accounting_record(records: Sequence[Dict[str, str]], status: str, login: str, address=None,
                      since: Optional[float] = None) -> Optional[Dict[str, str]]:
    """The last record of ``radius.parse_detail()`` with this ``Acct-Status-Type`` and ``User-Name``
    (and ``Framed-IP-Address``, and a ``Timestamp`` not before *since*)."""
    for record in reversed(list(records)):
        if record.get("acct-status-type", "").lower() != status.lower() or record.get("user-name") != login:
            continue
        if address is not None and record.get("framed-ip-address") != _ip(address):
            continue
        if since is not None:
            stamp = _number(record.get("timestamp"))
            if stamp is None or stamp < since:
                continue
        return record
    return None


# ---------------------------------------------------------------------------
# DHCPv6 prefix delegation
# ---------------------------------------------------------------------------

KEA_CONF = "/etc/kea/kea-dhcp6.conf"
KEA_UNIT = "kea-dhcp6-server"
KEA_LEASES = "/var/lib/kea/kea-leases6.csv"
DHCP6C_CONF = "/etc/wide-dhcpv6/dhcp6c.conf"
DHCP6C_DEFAULT = "/etc/default/wide-dhcpv6-client"
DHCP6C_UNIT = "wide-dhcpv6-client"
DHCP6C_DUID_FILE = "/var/lib/dhcpv6/dhcp6c_duid"
KEA_LEASE_TYPE_PD = 2                                #: lease_type of a delegated prefix in the lease file


def render_kea_dhcp6(interface: str, subnet, pool, delegated_len: int = 56,
                     reservations: Sequence[Tuple[str, Any]] = ()) -> str:
    """``kea-dhcp6.conf`` of a server that delegates prefixes of *delegated_len* bits out of *pool* on
    the line *interface* (whose prefix is *subnet*); *reservations*: ``(duid, prefix)`` pairs that give
    a client always the same prefix."""
    pool = IPv6Network(str(pool))
    subnet6: Dict[str, Any] = {
        "id": 1, "subnet": str(IPv6Network(str(subnet))), "interface": interface,
        "pd-pools": [{"prefix": str(pool.network_address), "prefix-len": pool.prefixlen,
                      "delegated-len": int(delegated_len)}]}
    if reservations:
        subnet6["reservations"] = [{"duid": str(duid), "prefixes": [str(IPv6Network(str(prefix)))]}
                                   for duid, prefix in reservations]
    document = {"Dhcp6": {
        "interfaces-config": {"interfaces": [interface]},
        "lease-database": {"type": "memfile"},
        "renew-timer": 1000, "rebind-timer": 2000, "preferred-lifetime": 3000, "valid-lifetime": 4000,
        "subnet6": [subnet6],
        "loggers": [{"name": "kea-dhcp6", "output-options": [{"output": "syslog"}], "severity": "INFO"}]}}
    return json.dumps(document, indent=4) + "\n"


def kea_leases_cmd(lines: int = 300) -> str:
    """The header and the last rows of Kea's lease file."""
    return (f"head -n 1 {KEA_LEASES} 2>/dev/null; tail -n {int(lines)} {KEA_LEASES} 2>/dev/null "
            f"| grep -v '^address,'; true")


def parse_kea_leases(text: str) -> List[Dict[str, str]]:
    """The rows of a Kea ``memfile`` lease file as dicts, the last row of each lease only (the file is
    a journal: a lease renewed or released is written again)."""
    lines = [line for line in (text or "").splitlines() if line.strip()]
    if not lines or not lines[0].startswith("address,"):
        return []
    last: Dict[Tuple[str, str, str], Dict[str, str]] = {}
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        if not row.get("address"):
            continue
        last[(row["address"], row.get("lease_type") or "", row.get("prefix_len") or "")] = dict(row)
    return list(last.values())


def kea_prefix_holder(leases: Sequence[Dict[str, str]], prefix) -> Optional[str]:
    """The DUID that holds the delegated *prefix* (an active lease), ``None`` when nobody does."""
    prefix = IPv6Network(str(prefix))
    for row in leases:
        try:
            if (int(row.get("lease_type") or -1) != KEA_LEASE_TYPE_PD or int(row.get("state") or 0) != 0
                    or int(row.get("valid_lifetime") or 0) <= 0):
                continue
            leased = IPv6Network(f"{row['address']}/{int(row.get('prefix_len') or 128)}")
        except (ValueError, KeyError):
            continue
        if leased == prefix:
            return (row.get("duid") or "").lower()
    return None


def render_dhcp6c_conf(wan: str, lan: str, sla_id: int, sla_len: int = 8) -> str:
    """``dhcp6c.conf`` of a router that asks for a prefix on *wan* and gives its subnet number *sla_id*
    to *lan* (*sla_len* = 64 minus the length of the delegated prefix)."""
    return (f"interface {wan} {{\n    send ia-pd 0;\n}};\n\n"
            f"id-assoc pd 0 {{\n    prefix-interface {lan} {{\n        sla-id {int(sla_id)};\n"
            f"        sla-len {int(sla_len)};\n    }};\n}};\n")


def dhcp6c_interface_cmd(wan: str) -> str:
    """Name the interface ``wide-dhcpv6-client`` runs on in its defaults file."""
    return f"sed -i -E 's/^INTERFACES=.*/INTERFACES=\"{wan}\"/' {DHCP6C_DEFAULT}"


def duid_bytes(duid: str) -> bytes:
    """The bytes of a DUID written ``00:03:00:01:…``."""
    parts = [p for p in re.split(r"[:\s-]+", str(duid).strip()) if p]
    if not parts or not all(re.fullmatch(r"[0-9a-fA-F]{1,2}", p) for p in parts):
        raise ValueError(f"not a DUID: {duid!r}")
    return bytes(int(p, 16) for p in parts)


def duid_file_cmd(duid: str, path: str = DHCP6C_DUID_FILE) -> str:
    """Write the DUID ``dhcp6c`` identifies itself with: its file holds the length on 16 bits in the
    byte order of the host (little-endian on the platforms of the images), then the DUID.  ``printf``
    with octal escapes: the ``sh`` of Debian knows no ``\\x``."""
    raw = duid_bytes(duid)
    octal = "".join(f"\\{b:03o}" for b in len(raw).to_bytes(2, "little") + raw)
    directory = path.rsplit("/", 1)[0]
    return f"mkdir -p {directory} && printf '{octal}' > {path}"


def delegated_subnet(prefix, sla_id: int) -> IPv6Network:
    """The /64 number *sla_id* of a delegated *prefix*."""
    prefix = IPv6Network(str(prefix))
    if prefix.prefixlen > 64 or not 0 <= int(sla_id) < 2 ** (64 - prefix.prefixlen):
        raise ValueError(f"delegated_subnet: no /64 number {sla_id} in {prefix}")
    return IPv6Network((int(prefix.network_address) + (int(sla_id) << 64), 64))


def render_radvd_delegated(lan: str) -> str:
    """``radvd.conf`` announcing on *lan* the /64 the interface holds, whatever it is (``::/64``): the
    router does not know its prefix before the operator delegates it."""
    return (f"interface {lan} {{\n    AdvSendAdvert on;\n    MinRtrAdvInterval 3;\n    MaxRtrAdvInterval 10;\n"
            f"    prefix ::/64 {{\n    }};\n}};\n")


# ---------------------------------------------------------------------------
# CGNAT: deterministic port blocks
# ---------------------------------------------------------------------------

CGN_FIRST_PORT = 1024                                #: the ports below are never given to a subscriber
CGN_PORTS = 65536 - CGN_FIRST_PORT


def cgn_capacity(block_size: int) -> int:
    """How many subscribers one public address serves with blocks of *block_size* ports."""
    return CGN_PORTS // int(block_size)


def cgn_block(index: int, block_size: int) -> Tuple[int, int]:
    """The first and last port of subscriber number *index* (from 1)."""
    if not 1 <= int(index) <= cgn_capacity(block_size):
        raise ValueError(f"cgn_block: no block number {index} with blocks of {block_size} ports")
    first = CGN_FIRST_PORT + (int(index) - 1) * int(block_size)
    return first, first + int(block_size) - 1


def cgn_index(port: int, block_size: int) -> Optional[int]:
    """The subscriber number whose block holds *port*, ``None`` outside every block."""
    if not CGN_FIRST_PORT <= int(port) <= 65535:
        return None
    index = (int(port) - CGN_FIRST_PORT) // int(block_size) + 1
    return index if index <= cgn_capacity(block_size) else None


def cgn_subscriber(network, index: int) -> IPv4Address:
    """The address of subscriber number *index*: the address of that rank in the access *network*."""
    return IPv4Network(str(network))[int(index)]


def render_cgnat(network, public, block_size: int, count: int, oif: str, table: str = "cgnat") -> str:
    """An nftables table that translates subscribers 1 to *count* of *network* to the *public*
    address, each inside its own block of ports (TCP and UDP), and the other protocols without ports."""
    network, public = IPv4Network(str(network)), _ip(public)
    entries = []
    for index in range(1, int(count) + 1):
        first, last = cgn_block(index, block_size)
        entries.append(f"            {cgn_subscriber(network, index)} : {public} . {first}-{last}")
    return (f"table ip {table}\ndelete table ip {table}\ntable ip {table} {{\n    chain postrouting {{\n"
            f"        type nat hook postrouting priority srcnat; policy accept;\n"
            f"        oifname \"{oif}\" meta l4proto {{ tcp, udp }} snat ip to ip saddr map {{\n"
            + ",\n".join(entries) + "\n        }\n"
            f"        oifname \"{oif}\" ip saddr {network} snat to {public}\n    }}\n}}\n")


def cgnat_generator_script(network, public, block_size: int, count: int, oif: str, table: str = "cgnat",
                           path: str = "/etc/nftables.d/cgnat.nft") -> str:
    """A shell script that writes the same table as :func:`render_cgnat`: what an operator runs, since
    nobody types hundreds of map entries."""
    network = IPv4Network(str(network))
    base = str(network.network_address).rsplit(".", 1)[0]
    return f"""#!/bin/sh
# Deterministic CGNAT: subscriber {base}.N leaves as {_ip(public)}, ports {CGN_FIRST_PORT} + (N-1)*{int(block_size)} and the {int(block_size) - 1} next.
out={path}
mkdir -p "$(dirname "$out")"
{{
    cat <<'END'
table ip {table}
delete table ip {table}
table ip {table} {{
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        oifname "{oif}" meta l4proto {{ tcp, udp }} snat ip to ip saddr map {{
END
    n=1
    while [ $n -le {int(count)} ]; do
        first=$(({CGN_FIRST_PORT} + (n - 1) * {int(block_size)}))
        last=$((first + {int(block_size)} - 1))
        sep=','; [ $n -eq {int(count)} ] && sep=''
        echo "            {base}.$n : {_ip(public)} . $first-$last$sep"
        n=$((n + 1))
    done
    cat <<'END'
        }}
        oifname "{oif}" ip saddr {network} snat to {_ip(public)}
    }}
}}
END
}} > "$out"
nft -f "$out"
"""


@dataclass(frozen=True)
class LineSession:
    """One line of the access network held an address from *start* to *stop* (epochs, UTC)."""
    login: str
    index: int                         #: the rank of the address in the access network
    start: int
    stop: int


def line_sessions(rows: Sequence[Sequence[Any]]) -> List[LineSession]:
    """:class:`LineSession` objects from the rows a lab keeps in its data (``[login, index, start, stop]``)."""
    return [LineSession(str(r[0]), int(r[1]), int(r[2]), int(r[3])) for r in rows]


def stamp(epoch: int) -> str:
    """An epoch as the log and the abuse reports write it: ``2026-03-09T14:02:10Z``."""
    return datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def render_line_sessions(sessions: Sequence[LineSession], network) -> str:
    """The session log of the access network: one ``START`` and one ``STOP`` line per session, in the
    order of time."""
    events = []
    for s in sessions:
        address = cgn_subscriber(network, s.index)
        events.append((s.start, 0, f"{stamp(s.start)} START login={s.login} ip={address}"))
        events.append((s.stop, 1, f"{stamp(s.stop)} STOP  login={s.login} ip={address}"))
    return "".join(line + "\n" for _, _, line in sorted(events))


def session_holder(sessions: Sequence[LineSession], index: int, when: int) -> Optional[str]:
    """The login that held address number *index* at the epoch *when*."""
    for s in sessions:
        if s.index == int(index) and s.start <= int(when) < s.stop:
            return s.login
    return None


def abuse_login(sessions: Sequence[LineSession], block_size: int, port: int, when: int) -> Optional[str]:
    """The subscriber behind an abuse report (public port, time): the block gives the address, the
    session log who held it."""
    index = cgn_index(port, block_size)
    return None if index is None else session_holder(sessions, index, when)


def draw_line_sessions(rng, logins: Sequence[str], indexes: Sequence[int], day_start: int,
                       shared: Sequence[int]) -> List[List[Any]]:
    """The sessions of one day (rows ``[login, index, start, stop]``, in the order of time): every
    address of *indexes* is held by one login the whole day, except those of *shared*, which change
    hands twice (three logins one after the other, a few minutes between them).  *logins*: one name
    per address plus two more per shared address, all different."""
    names = list(logins)
    if len(names) != len(set(names)) or len(names) < len(indexes) + 2 * len(shared):
        raise ValueError("draw_line_sessions: not enough distinct logins")
    rows: List[List[Any]] = []
    for index in indexes:
        first = day_start + rng.randrange(60, 3000)
        last = day_start + 86400 - rng.randrange(60, 3000)
        if index in shared:
            cut1 = day_start + rng.randrange(6 * 3600, 9 * 3600, 60) + rng.randrange(60)
            cut2 = day_start + rng.randrange(14 * 3600, 18 * 3600, 60) + rng.randrange(60)
            bounds = [(first, cut1), (cut1 + rng.randrange(120, 900), cut2), (cut2 + rng.randrange(120, 900), last)]
        else:
            bounds = [(first, last)]
        for start, stop in bounds:
            rows.append([names.pop(0), int(index), start, stop])
    return sorted(rows, key=lambda r: (r[2], r[1]))


LOGIN_INITIALS = "abcdefghjklmnprstv"
LOGIN_SURNAMES = ("martin", "bernard", "dubois", "thomas", "robert", "richard", "petit", "durand", "leroy", "moreau",
                  "simon", "laurent", "lefebvre", "michel", "garcia", "david", "bertrand", "roux", "vincent",
                  "fournier", "morel", "girard", "andre", "mercier", "dupont", "lambert", "bonnet", "francois",
                  "martinez", "legrand", "garnier", "faure", "rousseau", "blanc", "guerin", "muller", "henry",
                  "roussel", "nicolas", "perrin")


def draw_logins(rng, count: int) -> List[str]:
    """*count* different subscriber logins (an initial and a surname: ``kmartin``)."""
    surnames = rng.sample(LOGIN_SURNAMES, min(int(count), len(LOGIN_SURNAMES)))
    while len(surnames) < int(count):
        surnames.append(rng.choice(LOGIN_SURNAMES))
    logins: List[str] = []
    for surname in surnames:
        login = rng.choice(LOGIN_INITIALS) + surname
        while login in logins:
            login = rng.choice(LOGIN_INITIALS) + surname
        logins.append(login)
    return logins


# ---------------------------------------------------------------------------
# MSS clamping and the server behind a path MTU black hole
# ---------------------------------------------------------------------------

MSS_FAULTS = ("no_clamp", "clamp_too_high", "wrong_interface", "wrong_hook", "one_port")


def render_mss_clamp(oif: str = "ppp0", mss: Any = "rt mtu", table: str = "mss", hook: str = "forward",
                     dport: Optional[int] = None) -> str:
    """An ``inet`` table that lowers the MSS option of the TCP SYN segments leaving by *oif* to the MTU
    of their route (``rt mtu``) or to the number *mss*."""
    value = "rt mtu" if mss == "rt mtu" else str(int(mss))
    port = f"tcp dport {int(dport)} " if dport is not None else ""
    return (f"table inet {table}\ndelete table inet {table}\ntable inet {table} {{\n    chain {hook} {{\n"
            f"        type filter hook {hook} priority mangle; policy accept;\n"
            f"        oifname \"{oif}\" {port}tcp flags syn tcp option maxseg size set {value}\n    }}\n}}\n")


def render_mss_fault(fault: str, line: str = "eth0", port: int = 8000, table: str = "mss") -> str:
    """The clamp of a router with one of :data:`MSS_FAULTS` (an empty text for ``no_clamp``)."""
    if fault == "no_clamp":
        return ""
    if fault == "clamp_too_high":
        return render_mss_clamp(mss=1460, table=table)
    if fault == "wrong_interface":
        return render_mss_clamp(oif=line, table=table)
    if fault == "wrong_hook":
        return render_mss_clamp(hook="output", table=table)
    if fault == "one_port":
        return render_mss_clamp(dport=port, table=table)
    raise ValueError(f"render_mss_fault: unknown fault {fault!r}")


WWW_DIR = "/srv/www"
WWW_BIG_FILE = "big.bin"
WWW_BIG_SIZE = 400000
WWW_NGINX_CONF = "/etc/sre-www/nginx.conf"
WWW_PORTS = (8000, 8001)                             #: the large file
WWW_IPERF_PORTS = (5201, 5202)                       #: 5201 for the students, 5202 for the grader


def render_www_nginx(ports: Sequence[int] = WWW_PORTS) -> str:
    """The configuration of the nginx that serves the large file, on IPv4 and IPv6."""
    listens = " ".join(f"listen {int(p)}; listen [::]:{int(p)};" for p in ports)
    return ("worker_processes 1;\npid /run/sre-www-nginx.pid;\nerror_log /var/log/sre-www-nginx.log;\n"
            "events { worker_connections 256; }\nhttp {\n    access_log off;\n"
            f"    server {{ {listens} root {WWW_DIR}; }}\n}}\n")


def render_pmtu_blackhole(table: str = "sre_blackhole") -> str:
    """A table that drops the ICMP errors path MTU discovery relies on, as a careless firewall does:
    the server behind it never learns that its packets are too large."""
    return (f"table inet {table}\ndelete table inet {table}\ntable inet {table} {{\n    chain input {{\n"
            "        type filter hook input priority filter; policy accept;\n"
            "        icmp type destination-unreachable icmp code frag-needed counter drop\n"
            "        icmpv6 type packet-too-big counter drop\n    }\n}\n")


def www_start_cmd(size: int = WWW_BIG_SIZE, iperf_ports: Sequence[int] = WWW_IPERF_PORTS) -> str:
    """Create the large file once and (re)start nginx and the iperf3 servers (files written before)."""
    servers = "; ".join(f"iperf3 -s -D -p {int(p)}" for p in iperf_ports)
    return (f"mkdir -p {WWW_DIR}; [ -s {WWW_DIR}/{WWW_BIG_FILE} ] || head -c {int(size)} /dev/urandom "
            f"> {WWW_DIR}/{WWW_BIG_FILE}; pkill -x iperf3; nginx -s stop -c {WWW_NGINX_CONF} 2>/dev/null; "
            f"sleep 0.3; nginx -c {WWW_NGINX_CONF}; {servers}")


def download_cmd(host, port: int = 8000, timeout: int = 8, ipv6: bool = False) -> str:
    """Download the large file and print ``<bytes received> <HTTP status>``."""
    target = f"[{_ip(host)}]" if ipv6 else _ip(host)
    return (f"curl -s -m {int(timeout)} -o /dev/null -w '%{{size_download}} %{{http_code}}' "
            f"http://{target}:{int(port)}/{WWW_BIG_FILE}")


def downloaded(output: str, size: int = WWW_BIG_SIZE) -> bool:
    """Whether :func:`download_cmd` received the whole file."""
    words = (output or "").split()
    return len(words) == 2 and words[0] == str(int(size)) and words[1] == "200"


# ---------------------------------------------------------------------------
# the faults of the troubleshooting part
# ---------------------------------------------------------------------------

CPE_FAULTS = ("wrong_password", "wrong_interface", "pap_only", "wrong_login")
RADIUS_FAULTS = ("wrong_password", "suspended", "login_typo", "hashed_password", "compare_operator")
BNG_FAULTS = ("nft_drop", "policy_rule", "ip_up_script", "wrong_address")
QUARANTINE_TABLE = "quarantine"
QUARANTINE_SCRIPT = f"{IP_UP_DIR}/90-suspended"
QUARANTINE_RULE_PRIORITY = 100


def typo(login: str) -> str:
    """*login* with its last two characters swapped (or doubled when they are the same)."""
    if len(login) < 2:
        return login + login
    if login[-1] == login[-2]:
        return login + login[-1]
    return login[:-2] + login[-1] + login[-2]


def cpe_fault_files(fault: Optional[str], line: str, lan: str, login: str, password: str,
                    wrong_password: str) -> Tuple[str, str]:
    """``(peer file, chap-secrets)`` of a PPPoE client with one of :data:`CPE_FAULTS` (``None``: none)."""
    if fault not in CPE_FAULTS + (None,):
        raise ValueError(f"cpe_fault_files: unknown fault {fault!r}")
    peer = render_peer(lan if fault == "wrong_interface" else line,
                       typo(login) if fault == "wrong_login" else login,
                       extra=PAP_ONLY_OPTIONS if fault == "pap_only" else ())
    return peer, render_secrets([(login, wrong_password if fault == "wrong_password" else password)])


def radius_fault_entry(fault: Optional[str], login: str, password: str, address, wrong_password: str,
                       plan: Optional[str] = None) -> str:
    """The entry of a subscriber in the ``users`` file of FreeRADIUS with one of :data:`RADIUS_FAULTS`
    (``None``: the correct entry)."""
    from radius import Raw, render_users_entry
    if fault not in RADIUS_FAULTS + (None,):
        raise ValueError(f"radius_fault_entry: unknown fault {fault!r}")
    name = typo(login) if fault == "login_typo" else login
    check: List[Tuple[str, str, Any]]
    if fault == "hashed_password":
        check = [("SHA1-Password", ":=", hashlib.sha1(password.encode()).hexdigest())]
    elif fault == "compare_operator":
        check = [("Cleartext-Password", "==", password)]
    else:
        check = [("Cleartext-Password", ":=", wrong_password if fault == "wrong_password" else password)]
    if fault == "suspended":
        check.append(("Auth-Type", ":=", Raw("Reject")))
    reply: List[Tuple[str, str, Any]] = []
    if address is not None:
        reply.append(("Framed-IP-Address", "=", Raw(_ip(address))))
    if plan:
        reply.append(("Filter-Id", "=", plan))
    return render_users_entry(name, check, reply)


def render_quarantine_script(address) -> str:
    """The ``ip-up.d`` script of the fault ``ip_up_script``: it cuts the session of one address."""
    return ("#!/bin/sh\n# unpaid invoice\n"
            f'[ "$PPP_REMOTE" = "{_ip(address)}" ] && tc qdisc replace dev "$PPP_IFACE" root netem loss 100%\n'
            "exit 0\n")


def bng_fault(fault: Optional[str], address) -> Tuple[List[str], Dict[str, str]]:
    """``(commands, {path: script})`` that put one of :data:`BNG_FAULTS` on a BNG for the subscriber
    whose address is *address* (nothing for ``wrong_address``: that one is in the RADIUS entry)."""
    address = _ip(address)
    if fault in (None, "wrong_address"):
        return [], {}
    if fault == "nft_drop":
        return [f"nft add table inet {QUARANTINE_TABLE}",
                f"nft 'add chain inet {QUARANTINE_TABLE} forward {{ type filter hook forward priority filter; }}'",
                f"nft add rule inet {QUARANTINE_TABLE} forward ip saddr {address} counter drop"], {}
    if fault == "policy_rule":
        return [f"ip rule add from {address}/32 prohibit priority {QUARANTINE_RULE_PRIORITY}"], {}
    if fault == "ip_up_script":
        return [], {QUARANTINE_SCRIPT: render_quarantine_script(address)}
    raise ValueError(f"bng_fault: unknown fault {fault!r}")


def bng_fault_clear_cmd(address) -> str:
    """Remove whatever :func:`bng_fault` may have put for *address* (always status 0)."""
    return (f"nft delete table inet {QUARANTINE_TABLE} 2>/dev/null; "
            f"ip rule del from {_ip(address)}/32 prohibit priority {QUARANTINE_RULE_PRIORITY} 2>/dev/null; "
            f"rm -f {QUARANTINE_SCRIPT}; true")


# ---------------------------------------------------------------------------
# IPoE: DHCP option 82
# ---------------------------------------------------------------------------


def render_dhcpd_option82(listen_net, subnet, router, lines: Sequence[Tuple[str, str, Any, Any]],
                          lease_time: int = 600) -> str:
    """``dhcpd.conf`` of an ISC server that picks the pool of a client by the circuit the relay wrote
    in option 82: *lines* = ``(class name, circuit-id, first address, last address)``; *listen_net* is
    the network of the interface the relayed requests arrive on (declared empty)."""
    listen_net, subnet = IPv4Network(str(listen_net)), IPv4Network(str(subnet))
    text = ["authoritative;", f"default-lease-time {int(lease_time)};", f"max-lease-time {int(lease_time)};"]
    for name, circuit, _, _ in lines:
        text.append(f'class "{name}" {{ match if option agent.circuit-id = "{circuit}"; }}')
    text.append(f"subnet {listen_net.network_address} netmask {listen_net.netmask} {{ }}")
    text.append(f"subnet {subnet.network_address} netmask {subnet.netmask} {{")
    text.append(f"    option routers {_ip(router)};")
    for name, _, first, last in lines:
        text.append(f'    pool {{ allow members of "{name}"; range {_ip(first)} {_ip(last)}; }}')
    text.append("}")
    return "\n".join(text) + "\n"


def dhcrelay_option82_cmd(server, lines: Sequence[str], uplink: str) -> str:
    """The relay of an access node: ``-a`` appends option 82 (the circuit-id is the name of the
    interface the request came in by)."""
    interfaces = " ".join(f"-i {name}" for name in list(lines) + [uplink])
    return f"dhcrelay -a {interfaces} {_ip(server)}"


# ---------------------------------------------------------------------------
# small conversions
# ---------------------------------------------------------------------------


def _ip(value) -> str:
    """The address of an address, an interface or a text, without prefix length."""
    return str(value).split("/")[0]


def _address(value) -> Optional[IPv4Address]:
    try:
        address = ip_address(_ip(value))
    except ValueError:
        return None
    return address if isinstance(address, IPv4Address) else None


def _number(value) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
