"""Helpers of the layer-2 switch-security lab (``lab/sre/_DRAFT_misc/lan-attacks2.py``).

Each part is an independent *site* built around a **Linux bridge** running inside a machine
``swN`` (the switch the student hardens): the switch-side defences of this lab — a per-port MAC
limit, DHCP snooping, dynamic ARP inspection, IP source guard, STP root/BPDU guard and VLAN
hygiene — are Linux-bridge features, not features of a plain collision domain.  Every host hangs
off its own bridge port (one hub per ``sw`` interface, exactly one host on it), so ``swN`` behaves
like a managed switch.

The pattern is that of ``dos.py`` / ``icmp-tunnel.py``: every attack is **capped and lab-contained**;
the student runs it from an attacker host to *see* it, then configures the defence on ``swN``; a
hidden ``probe`` grades **behaviourally** — the defence is read on ``swN`` (structural, the readers
here) **and** the attack is confirmed blocked while legitimate traffic still passes (the scapy-free
AF_PACKET probe :mod:`switch_probe`, and the reused :mod:`arp` / :mod:`dhcp` probes).

State side (``build_bridge`` and per-part setup, the reference-solution renderers), grade side
(``port_settings`` and the thin wrappers over :mod:`firewall` / :mod:`bridging`) and the capped
student-attack command builders are all here; the grader's own packet work is in
:mod:`switch_probe`.  Tests: ``tests/test_switch_security.py``.
"""
import base64
import json
import re
import shlex
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from SRE.lib_sre import Grade0, NetScheme0
import bridging
import firewall

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

BRIDGE = "br0"
#: the nft bridge-family tables of the reference solutions (one per defence, distinct names so a
#: student may load them side by side, and so a reader can name the table it looks for)
DHCP_SNOOP_TABLE = "dhcpsnoop"
DAI_TABLE = "dai"
SRCGUARD_TABLE = "srcguard"
#: where the grader's layer-2 probe (lib/switch_probe.py) is copied inside its machine
SWITCH_PROBE_PATH = "/usr/local/sbin/switch_probe.py"


# ---------------------------------------------------------------------------
# state side: the switch, the ports, the per-part setup
# ---------------------------------------------------------------------------


def build_bridge(net_scheme: NetScheme0, sw: str, ports: List[str], *, vlan_aware: bool = False,
                 stp: bool = False, address=None, step: int = 1) -> None:
    """Create the Linux bridge :data:`BRIDGE` on *sw* and enslave *ports* (its interfaces, one per
    host of the site).  *vlan_aware* turns on ``vlan_filtering`` (part 3), *stp* ``stp_state 1``
    (part 4).  *address* (``a.b.c.d/p``) is put on the bridge when the site needs the switch
    reachable.  The ports start learning (a plain switch); the student adds the hardening."""
    opts = []
    if vlan_aware:
        opts.append("vlan_filtering 1")
    if stp:
        opts.append("stp_state 1")
    net_scheme.cmd(sw, f"ip link add name {BRIDGE} type bridge {' '.join(opts)}".rstrip(), step=step)
    for port in ports:
        net_scheme.cmd(sw, f"ip link set {port} master {BRIDGE}", step=step)
        net_scheme.cmd(sw, f"ip link set {port} up", step=step)
    if address is not None:
        net_scheme.cmd(sw, f"ip addr add {address} dev {BRIDGE}", step=step)
    net_scheme.cmd(sw, f"ip link set {BRIDGE} up", step=step)


# --- reference-solution commands (the solve states and the hints) --------------------------


def set_port_security(net_scheme: NetScheme0, sw: str, port: str, mac, step: int = 1) -> None:
    """The reference solution of part 1 (port security, the kernel's **locked port**): stop dynamic
    learning on *port*, lock it so a frame from an unknown source is dropped (not learned, not
    flooded), and authorise the host's own *mac* with a static FDB entry.  A MAC flood from that
    port then cannot fill the table, while the host's own traffic still passes.  ``bridge link set``
    wants the port up and enslaved first."""
    net_scheme.cmd(sw, f"bridge link set dev {port} learning off", step=step)
    net_scheme.cmd(sw, f"bridge link set dev {port} locked on", step=step)
    net_scheme.cmd(sw, f"bridge fdb add {bridging.normalize_mac(mac)} dev {port} master static", step=step)


def set_root_block(net_scheme: NetScheme0, sw: str, port: str, step: int = 1) -> None:
    """The reference solution of part 4 (STP root guard + BPDU guard on an edge port): a superior
    BPDU on *port* is ignored (``root_block on``) and any BPDU received there is dropped
    (``guard on``), so an attacker cannot become root nor speak STP at the edge."""
    net_scheme.cmd(sw, f"bridge link set dev {port} root_block on", step=step)
    net_scheme.cmd(sw, f"bridge link set dev {port} guard on", step=step)


def dhcp_snoop_ruleset(server_port: str) -> str:
    """The reference solution of part 2 (DHCP snooping): an nft **bridge**-family table dropping DHCP
    **server** messages (``udp sport 67``) forwarded from any ingress port but *server_port*, so a
    rogue DHCP server on another port cannot answer the clients."""
    return (f"table bridge {DHCP_SNOOP_TABLE} {{\n"
            f"    chain forward {{\n"
            f"        type filter hook forward priority 0; policy accept;\n"
            f"        iifname != \"{server_port}\" udp sport 67 drop;\n"
            f"    }}\n"
            f"}}\n")


def dai_ruleset(bindings: Dict[str, Tuple[str, str]]) -> str:
    """The reference solution of part 5 (dynamic ARP inspection): an nft **bridge**-family table that
    accepts an ARP reply from a port only when its sender IP and MAC are the port's known binding,
    and drops every other ARP reply.  *bindings* maps a port name to ``(ip, mac)``."""
    lines = [f"table bridge {DAI_TABLE} {{",
             "    chain forward {",
             "        type filter hook forward priority 0; policy accept;"]
    for port, (ip, mac) in bindings.items():
        ip = str(ip).split('/')[0]
        lines.append(f"        arp operation reply iifname \"{port}\" arp saddr ip {ip} "
                     f"arp saddr ether {bridging.normalize_mac(mac)} accept;")
    lines.append("        arp operation reply drop;")
    lines += ["    }", "}", ""]
    return "\n".join(lines)


def source_guard_ruleset(bindings: Dict[str, Tuple[str, str]]) -> str:
    """The reference solution of part 6 (IP source guard): an nft **bridge**-family table that drops
    an IPv4 frame whose ingress port, source IP and source MAC are not the port's known binding, so
    a host cannot send with a neighbour's address.  *bindings* maps a port to ``(ip, mac)``."""
    lines = [f"table bridge {SRCGUARD_TABLE} {{",
             "    chain forward {",
             "        type filter hook forward priority 0; policy accept;"]
    for port, (ip, mac) in bindings.items():
        ip = str(ip).split('/')[0]
        lines.append(f"        iifname \"{port}\" ether saddr {bridging.normalize_mac(mac)} "
                     f"ip saddr {ip} accept;")
        lines.append(f"        iifname \"{port}\" ip saddr != {ip} drop;")
    lines += ["    }", "}", ""]
    return "\n".join(lines)


def nft_load_cmd(ruleset: str) -> str:
    """A shell command loading *ruleset* with ``nft -f -`` (the ruleset piped in, so no file is
    left), as ``dos.py`` does."""
    return f"printf %s {shlex.quote(ruleset)} | nft -f -"


# --- VLAN hygiene (part 3): a VLAN-aware bridge with a trunk whose native VLAN is unused --------


def set_trunk_vlans(net_scheme: NetScheme0, sw: str, port: str, *, pvid: int, tagged: List[int],
                    native_unused: bool = False, step: int = 1) -> None:
    """Configure the VLANs of *port* on the VLAN-aware bridge (part 3).

    *pvid* is the port's native (untagged) VLAN, *tagged* the VLANs carried tagged.  With
    *native_unused* the reference solution makes the trunk's native VLAN an id no host uses and
    does not also carry it tagged, so a double-tagged frame cannot hop into a user VLAN."""
    # the bridge adds VLAN 1 untagged to every port by default: remove it, then add ours
    net_scheme.cmd(sw, f"bridge vlan del dev {port} vid 1", step=step)
    net_scheme.cmd(sw, f"bridge vlan add dev {port} vid {int(pvid)} pvid untagged", step=step)
    for vid in tagged:
        net_scheme.cmd(sw, f"bridge vlan add dev {port} vid {int(vid)}", step=step)


# --- capped student-attack command builders (what the session sheet documents) -----------------


def mac_flood_cmd(iface: str = "eth0", seconds: int = 5) -> str:
    """A capped MAC-table flood from the attacker (``macof`` of dsniff, in security13): random
    source MACs for *seconds*, then stop.  For the student to *see* the switch flood; the grade
    reads the per-port cap and the probe confirms the leak is gone."""
    return f"timeout {int(seconds)} macof -i {shlex.quote(iface)} 2>/dev/null"


def dhcp_starve_cmd(iface: str = "eth0", seconds: int = 5) -> str:
    """A capped DHCP-starvation run from the attacker (``dhcpig``, in security13): request leases
    under many MACs for *seconds*.  For the student to see the pool drain."""
    return f"timeout {int(seconds)} dhcpig {shlex.quote(iface)} 2>/dev/null"


def arp_spoof_cmd(target_ip, gateway_ip, iface: str = "eth0", seconds: int = 5) -> str:
    """A capped ARP-poisoning run from the attacker (``arpspoof`` of dsniff): tell *target_ip* that
    *gateway_ip* is at the attacker's MAC, for *seconds*.  For the student to see the cache poisoned
    (the grader uses the hidden :mod:`arp` probe)."""
    t = str(target_ip).split('/')[0]
    g = str(gateway_ip).split('/')[0]
    return f"timeout {int(seconds)} arpspoof -i {shlex.quote(iface)} -t {t} {g} 2>/dev/null"


# ---------------------------------------------------------------------------
# grade side: read the hardening on the switch
# ---------------------------------------------------------------------------

_PORT_HEADER = re.compile(r"^\s*\d+:\s+(?P<name>[^:@\s]+)[@:]")


def parse_port_settings(output: str) -> Dict[str, Dict[str, object]]:
    """Parse ``bridge -d link show`` text into ``{ifname: {...}}``.

    Each port's detail line carries ``guard on/off``, ``root_block on/off``, ``learning on/off``,
    ``locked on/off``, ``mab on/off`` and ``fdb_max_learned N``.  Booleans become ``True`` / ``False``,
    ``fdb_max_learned`` an ``int`` (``0`` = no limit)."""
    result: Dict[str, Dict[str, object]] = {}
    current = None
    for line in (output or "").splitlines():
        header = _PORT_HEADER.match(line)
        if header:
            current = header.group("name")
            result[current] = {}
            continue
        if current is None:
            continue
        for key in ("guard", "root_block", "learning", "locked", "mab", "flood"):
            m = re.search(rf"\b{key}\s+(on|off)\b", line)
            if m:
                result[current][key] = (m.group(1) == "on")
        m = re.search(r"\bfdb_max_learned\s+(\d+)\b", line)
        if m:
            result[current]["fdb_max_learned"] = int(m.group(1))
    return result


def port_settings(grade: Grade0, sw: str, step: int = 1) -> Dict[str, Dict[str, object]]:
    """``{ifname: {...}}`` of the live ``bridge -d link show`` on *sw* (see :func:`parse_port_settings`)."""
    out, _ = grade.test(sw, "bridge -d link show", step=step, allow_error=True)
    return parse_port_settings(out)


def port_secured(settings: Dict[str, Dict[str, object]], port: str) -> bool:
    """True when *port* is a locked port with learning off (``locked on`` and ``learning off``): a
    frame from an unknown source is dropped, so a MAC flood cannot fill the table."""
    s = settings.get(port, {})
    return s.get("locked") is True and s.get("learning") is False


def fdb_capped(settings: Dict[str, Dict[str, object]], port: str, *, at_most: int = 4096) -> bool:
    """True when *port* has a non-zero ``fdb_max_learned`` of at most *at_most* (a sane cap, not the
    default 0 = unlimited).  Kept for kernels / iproute2 that expose the per-port limit; the lab uses
    :func:`port_secured` (the locked-port feature, available on more builds)."""
    value = settings.get(port, {}).get("fdb_max_learned", 0)
    return isinstance(value, int) and 0 < value <= at_most


def root_blocked(settings: Dict[str, Dict[str, object]], port: str) -> bool:
    """True when *port* has ``root_block on`` (STP root guard)."""
    return bool(settings.get(port, {}).get("root_block"))


def bpdu_guarded(settings: Dict[str, Dict[str, object]], port: str) -> bool:
    """True when *port* has ``guard on`` (BPDU guard: BPDUs dropped at the edge)."""
    return bool(settings.get(port, {}).get("guard"))


def ruleset_has(grade: Grade0, machine: str, *needles: str, step: int = 1) -> bool:
    """True when the live ``nft list ruleset`` of *machine* mentions every *needle* (case folded):
    a thin wrapper over :mod:`firewall`, as ``dos.py`` uses."""
    return firewall.ruleset_mentions(firewall.get_ruleset(grade, machine, step=step), *needles)


def bridge_forwards(grade: Grade0, sw: str, step: int = 1) -> bool:
    """True when :data:`BRIDGE` exists on *sw*, is up, and has at least two ports in a forwarding
    state (a liveness check: the switch still switches).  Gates the structural reads of the parts
    where the attack behaviour is awkward to prove in a VDE lab (MAC flooding, STP)."""
    links = bridging.get_ip_links(grade, sw, step=step)
    info = bridging.bridge_info(links, BRIDGE)
    if not info or not info.get("up"):
        return False
    states = bridging.port_states(info)
    forwarding = [name for name, state in states.items() if state in (None, "forwarding")]
    return len(forwarding) >= 2


def is_root(grade: Grade0, sw: str, step: int = 1) -> Optional[bool]:
    """Whether *sw*'s bridge is the STP root (its ``bridge_id`` equals its ``root_id``); ``None``
    when STP is off or the bridge cannot be read."""
    links = bridging.get_ip_links(grade, sw, step=step)
    info = bridging.bridge_info(links, BRIDGE)
    if not info or not info.get("stp"):
        return None
    return bool(info.get("is_root"))


# ---------------------------------------------------------------------------
# the grader's layer-2 probe (lib/switch_probe.py): install, command builders, parsers
# ---------------------------------------------------------------------------


def install_switch_probe(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    """Copy ``lib/switch_probe.py`` to :data:`SWITCH_PROBE_PATH` on *machine* (a hidden probe with
    an interface on the attacker's domain and one on the victim's)."""
    script = Path(__file__).with_name("switch_probe.py").read_text()
    net_scheme.file(machine, SWITCH_PROBE_PATH, script, permissions=0o755, step=step)


def _probe_command(spec: dict) -> str:
    """Shell command running the probe with *spec*; depends on *spec* only (stable across passes)."""
    encoded = base64.urlsafe_b64encode(
        json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).decode()
    return f"python3 {SWITCH_PROBE_PATH} {encoded}"


def vlan_hop_cmd(send_iface: str, sniff_iface: str, marker: str, tags=(), wait: float = 3.0,
                 count: int = 4) -> str:
    """Command sending a frame on *send_iface* with the 802.1Q tag stack *tags* (outer first; empty
    = untagged) and *marker*, and reporting whether it reaches *sniff_iface*.  An untagged frame on
    a trunk port lands in the port's native VLAN (the native-VLAN trap of part 3).  Parse the
    ``result`` with the ``arrived`` key."""
    return _probe_command({"mode": "vlan_hop", "send_iface": send_iface, "sniff_iface": sniff_iface,
                           "tags": [int(v) for v in tags], "marker": marker, "wait": wait,
                           "count": int(count)})


def source_spoof_cmd(send_iface: str, sniff_iface: str, legit_ip, legit_mac, spoof_ip, spoof_mac,
                     dst_ip, dst_mac, marker: str, port: int = 9999, wait: float = 3.0,
                     count: int = 4) -> str:
    """Command sending two IPv4/UDP frames on *send_iface* to *dst* — one with the bound source
    (*legit_ip* / *legit_mac*), one with a spoofed source (*spoof_ip* / *spoof_mac*) — and
    reporting which reaches *sniff_iface*.  Parse with :func:`source_spoof_result`."""
    return _probe_command({"mode": "source_spoof", "send_iface": send_iface, "sniff_iface": sniff_iface,
                           "legit_ip": str(legit_ip), "legit_mac": str(legit_mac),
                           "spoof_ip": str(spoof_ip), "spoof_mac": str(spoof_mac),
                           "dst_ip": str(dst_ip), "dst_mac": str(dst_mac), "port": int(port),
                           "marker": marker, "wait": wait, "count": int(count)})


def bpdu_cmd(send_iface: str, root_priority: int = 0, root_mac: str = "02:00:00:00:00:01",
             count: int = 4) -> str:
    """Command sending *count* superior STP config BPDUs on *send_iface* (an attacker trying to
    become root at *root_priority* / *root_mac*): tests the edge port's root / BPDU guard."""
    return _probe_command({"mode": "bpdu", "send_iface": send_iface, "root_priority": int(root_priority),
                           "root_mac": str(root_mac), "count": int(count)})


def parse_switch_probe(output: str) -> dict:
    """Parse the JSON printed by the probe into ``{'errors': [...], 'result': {...}}`` (``{}`` on
    empty or malformed output)."""
    try:
        document = json.loads(output)
    except (ValueError, TypeError):
        return {"errors": [], "result": {}}
    if not isinstance(document, dict):
        return {"errors": [], "result": {}}
    return {"errors": document.get("errors") or [], "result": document.get("result") or {}}


def vlan_hop(grade: Grade0, machine: str, send_iface: str, sniff_iface: str, marker: str,
             tags=(), step: int = 1, **kwargs) -> dict:
    """Run the VLAN-hop probe on *machine* and return the parsed ``result`` (``{'arrived': bool,
    ...}``)."""
    out, _ = grade.test(machine, vlan_hop_cmd(send_iface, sniff_iface, marker, tags=tags, **kwargs),
                        step=step, allow_error=True)
    return parse_switch_probe(out or "").get("result", {})


def source_spoof(grade: Grade0, machine: str, step: int = 1, **kwargs) -> dict:
    """Run the source-spoof probe on *machine* and return the parsed ``result``
    (``{'legit_arrived': bool, 'spoof_arrived': bool}``)."""
    out, _ = grade.test(machine, source_spoof_cmd(**kwargs), step=step, allow_error=True)
    return parse_switch_probe(out or "").get("result", {})


def send_bpdu(grade: Grade0, machine: str, send_iface: str, step: int = 1, **kwargs) -> dict:
    """Run the BPDU probe on *machine* and return the parsed ``result`` (``{'sent': n, ...}``)."""
    out, _ = grade.test(machine, bpdu_cmd(send_iface, **kwargs), step=step, allow_error=True)
    return parse_switch_probe(out or "").get("result", {})
