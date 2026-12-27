"""Helpers of the ICMP tunnelling lab (``lab/sre/_DRAFT_misc/icmp-tunnel.py``).

An **ICMP tunnel** smuggles a TCP session inside the payload of ICMP echo packets: when a firewall
lets ``ping`` through but blocks everything else, ``ptunnel-ng`` (a TCP-over-ICMP proxy) rides that
one opening.  The client carries the outbound bytes in **echo-requests** (type 8) and the proxy
carries the answers back in **echo-replies** (type 0); both directions therefore hold far more data
than a normal 56-byte ping.

Everything here stays **inside the lab**: the tunnel reaches the lab's own hidden relay only
(direct TCP to it is blocked, so the only way through is the tunnel the student drives), the capture
analysis and the Suricata detection run on pre-built pcaps, and the mitigation parts are graded
behaviourally — a hidden ``probe`` drives the tunnel and a legitimate ``ping`` / ``traceroute`` from
inside, so a part scores only when the defence really stops the tunnel while the network still works.

State side:

- :func:`install_token_service` — a tiny TCP service that hands a secret token to whoever connects
  (on the hidden relay, reachable only through the tunnel);
- :func:`start_ptunnel_proxy` — the ``ptunnel-ng`` proxy on the relay (the far end of the tunnel);
- renderers of the nftables rulesets: :func:`forward_icmp_only_ruleset` (the ``initial`` gateway that
  blocks TCP but forwards ICMP, so the tunnel is the only way), :func:`icmp_cap_ruleset`
  (part 4 solution: cap the size / rate of ICMP echo), :func:`icmp_policy_ruleset` (part 5 solution:
  drop echo but keep the ICMP the network needs);
- renderers of the Suricata rules: :func:`detect_rule` (part 3), :func:`reverse_detect_rule` (bonus);
- the pcap specs :func:`tunnel_spec`, :func:`ping_spec`, :func:`reply_spec` (built for
  ``lib/suricata_pcap.py`` through ``lib/suricata.py``), and :func:`install_capture` /
  :func:`install_sensor` that drop the student's captures and set a sensor up.

Grade side (a command builder + a pure parser each):

- :func:`fetch_token_cmd` / :func:`parse_token` — drive the tunnel and read the token the relay
  serves (empty once the tunnel is capped);
- :func:`ping_cmd` / :func:`parse_reach` — a legitimate ping (still up once echo is only capped,
  down once echo is blocked);
- :func:`traceroute_cmd` / :func:`hop_seen` — a traceroute across a gateway (a hop beyond it appears
  only while ``time-exceeded`` is forwarded);
- :func:`pmtu_cmd` / :func:`pmtu_learned` — a path-MTU probe (the ``frag-needed`` error reaches the
  sender only while ``destination-unreachable`` is forwarded);
- :func:`ruleset_has` — read a live nftables ruleset;
- :func:`sid_fired` — did a Suricata signature fire on a capture (wraps ``suricata.offline_alerts``).

Tests ``tests/test_icmp_tunnel.py`` (the commands run with ``sh`` against stand-ins, the parsers on
captured and synthetic outputs, the scripts compiled); fixtures ``tests/mock_data/icmp-tunnel/``.
"""
import base64
import re
import shlex
from typing import Dict, List, Optional, Tuple

from SRE.lib_sre import Grade0, NetScheme0
from net_config import remount_proc_sys
import firewall
import suricata

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

#: where the token service and the ptunnel pid files live
TOKEN_SERVICE_PATH = "/usr/local/sbin/sre_token_service.py"
TOKEN_SERVICE_PID = "/run/sre_token_service.pid"
PTUNNEL_PID = "/run/sre_ptunnel.pid"

#: the TCP port the token service listens on behind the tunnel (fixed by the lab, not drawn)
TOKEN_PORT = 7
#: the local TCP port the tunnel client exposes (fixed by the lab)
LOCAL_PORT = 8000

#: how the token line is sent and recognised (``TOKEN=<value>``)
TOKEN_PREFIX = "TOKEN="
#: the marker that wraps the base64 token smuggled in the capture of part 2
CAPTURE_MARKER = "SRE-TUNNEL"

#: the end-of-line words of the probe commands, for the parsers
UP, DOWN = "UP", "DOWN"

#: where the student's captures and rules live on the sensors
CAPTURE_PCAP = "/root/capture.pcap"      # the tunnel traffic (part 2 reads it)
PING_PCAP = "/root/ping.pcap"            # a normal ping beside it (part 2 compares)
RULES_PATH = "/etc/suricata/rules/local.rules"

#: the signature ids the student is told to use (part 3 and the bonus, each on its own sensor)
DETECT_SID = 1000001
REVERSE_SID = 1000002

# ---------------------------------------------------------------------------
# the token service copied onto the relay
# ---------------------------------------------------------------------------

#: a TCP service that writes ``TOKEN=<token>`` to every client and closes.  It is the only thing
#: the tunnel reaches, and it runs on a hidden machine: the token cannot be read without driving the
#: tunnel.  Daemonises (double fork), writes its pid, kills a previous instance.
TOKEN_SERVICE_SCRIPT = r'''#!/usr/bin/env python3
import os, signal, socket, sys
port = int(sys.argv[1])
token = sys.argv[2]
pidfile = sys.argv[3] if len(sys.argv) > 3 else None
if pidfile and os.path.exists(pidfile):
    try:
        os.kill(int(open(pidfile).read().strip()), signal.SIGTERM)
    except (OSError, ValueError):
        pass
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", port))
srv.listen(16)
if os.fork():
    os._exit(0)
os.setsid()
if os.fork():
    os._exit(0)
if pidfile:
    open(pidfile, "w").write(str(os.getpid()))
# a token line, then padding to ~1.2 kB: a real transfer forces the tunnel to carry large ICMP
# echo-replies, which is what the size cap of part 4 bites (a bare ping stays at 56 bytes)
body = "TOKEN=" + token + "\n" + ("# lab payload padding, ignore\n" * 40)
line = body.encode()
while True:
    try:
        conn, _ = srv.accept()
    except OSError:
        continue
    try:
        conn.sendall(line)
    except OSError:
        pass
    try:
        conn.shutdown(socket.SHUT_RDWR)
        conn.close()
    except OSError:
        pass
'''


def _addr(value) -> str:
    """The bare address of an ``IPv4Interface`` / ``IPv4Address`` / string (no prefix)."""
    return str(value).split("/")[0]


# ---------------------------------------------------------------------------
# state side
# ---------------------------------------------------------------------------


def install_token_service(net_scheme: NetScheme0, machine: str, token: str, port: int = TOKEN_PORT,
                          step: int = 1) -> None:
    """Start :data:`TOKEN_SERVICE_SCRIPT` on *machine*:*port*, serving ``TOKEN=<token>``.  Put it on
    a **hidden** machine behind the tunnel: the token is then only reachable by driving the tunnel."""
    net_scheme.file(machine, TOKEN_SERVICE_PATH, TOKEN_SERVICE_SCRIPT, permissions=0o755, step=step)
    net_scheme.cmd(machine, f"python3 {TOKEN_SERVICE_PATH} {int(port)} {shlex.quote(token)} {TOKEN_SERVICE_PID}",
                   step=step)


def start_ptunnel_proxy(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    """Start the ``ptunnel-ng`` proxy on *machine* (the far end of the tunnel), daemonised with a
    pidfile.  The proxy forwards the tunnelled TCP connection to the destination the client names.
    (ptunnel-ng 1.42 wants its value attached: ``-d<pidfile>``.)"""
    net_scheme.cmd(machine, f"ptunnel-ng -d{PTUNNEL_PID} >/dev/null 2>&1 || true", step=step)


def nft_load_cmd(ruleset: str) -> str:
    """A shell command loading *ruleset* with ``nft -f -`` (the ruleset is piped in, no file left)."""
    return f"printf %s {shlex.quote(ruleset)} | nft -f -"


def forward_icmp_only_ruleset() -> str:
    """A gateway ruleset that **forwards ICMP but drops forwarded TCP and UDP**: a host behind it can
    ping across but cannot open a TCP connection, so the ICMP tunnel is the only way through.  Loaded
    by ``initial`` on the part-1 and part-4 gateways (the student does not write it)."""
    return ("table inet gate {\n"
            "    chain forward {\n"
            "        type filter hook forward priority filter; policy accept;\n"
            "        ip protocol tcp drop;\n"
            "        ip protocol udp drop;\n"
            "    }\n"
            "}\n")


def icmp_cap_ruleset(max_len: int = 128, rate: int = 5) -> str:
    """Part 4 solution: the gateway still blocks forwarded TCP/UDP, and now **caps ICMP echo** so a
    tunnel cannot carry data — oversized echo packets are dropped and the rest is rate limited, while
    a normal ping (a small, slow echo) still passes."""
    return ("table inet gate {\n"
            "    chain forward {\n"
            "        type filter hook forward priority filter; policy accept;\n"
            "        ip protocol tcp drop;\n"
            "        ip protocol udp drop;\n"
            f"        icmp type {{ echo-request, echo-reply }} ip length > {int(max_len)} drop;\n"
            f"        icmp type {{ echo-request, echo-reply }} limit rate over {int(rate)}/second drop;\n"
            "    }\n"
            "}\n")


def icmp_policy_ruleset() -> str:
    """Part 5 solution: **drop ICMP echo** across the gateway (no ping covert channel) but keep the
    ICMP the network needs — ``destination-unreachable`` (path-MTU discovery) and ``time-exceeded``
    (traceroute) are left to pass."""
    return ("table inet gate {\n"
            "    chain forward {\n"
            "        type filter hook forward priority filter; policy accept;\n"
            "        icmp type { echo-request, echo-reply } drop;\n"
            "    }\n"
            "}\n")


def detect_rule(sid: int = DETECT_SID) -> str:
    """Part 3 solution: a Suricata rule flagging an ICMP **echo-request** whose payload is far larger
    than a normal ping's 56 bytes (the outbound half of a tunnel)."""
    return (f'alert icmp any any -> any any (msg:"SRE ICMP tunnel (large echo-request)"; '
            f'itype:8; dsize:>100; sid:{int(sid)}; rev:1;)\n')


def reverse_detect_rule(sid: int = REVERSE_SID) -> str:
    """Bonus solution: the same, on ICMP **echo-reply** (type 0) — the return half of the tunnel, which
    a rule matching ``itype:8`` alone never sees."""
    return (f'alert icmp any any -> any any (msg:"SRE ICMP tunnel (large echo-reply)"; '
            f'itype:0; dsize:>100; sid:{int(sid)}; rev:1;)\n')


# --- pcap specs (for lib/suricata_pcap.py through lib/suricata.py) ---------------------------


def _tunnel_payload(token: str, size: int) -> str:
    """A tunnel ICMP payload of *size* bytes carrying ``SRE-TUNNEL <base64(token)>`` then padding
    (latin-1 text, so :mod:`suricata_pcap` can embed it)."""
    blob = base64.b64encode(token.encode()).decode()
    head = f"{CAPTURE_MARKER} {blob} "
    pad = max(0, int(size) - len(head))
    return (head + "x" * pad)[:max(len(head), int(size))]


def tunnel_spec(src, dst, token: str, size: int, count: int = 24, itype: int = 8, at: float = 0.0,
                start: Optional[float] = None) -> dict:
    """A capture of a tunnel: *count* ICMP echo packets of type *itype* (8 = the outbound requests,
    0 = the return replies) from *src* to *dst*, each carrying a *size*-byte payload with the token
    (:func:`_tunnel_payload`), sent fast (20 ms apart)."""
    spec = {"events": [{"kind": "icmp", "src": _addr(src), "dst": _addr(dst), "itype": int(itype),
                        "payload": _tunnel_payload(token, size), "count": int(count),
                        "interval": 0.02, "at": at}]}
    if start is not None:
        spec["start"] = start
    return spec


def ping_spec(src, dst, count: int = 5, itype: int = 8, at: float = 0.0,
              start: Optional[float] = None) -> dict:
    """A capture of a normal ping: *count* ICMP echo packets of type *itype* with a 56-byte payload,
    one per second (what a tunnel must not be confused with)."""
    spec = {"events": [{"kind": "icmp", "src": _addr(src), "dst": _addr(dst), "itype": int(itype),
                        "payload": "x" * 56, "count": int(count), "interval": 1.0, "at": at}]}
    if start is not None:
        spec["start"] = start
    return spec


def reply_spec(src, dst, token: str, size: int, **kw) -> dict:
    """A capture of the **return** half of a tunnel: large ICMP echo-replies (type 0)."""
    return tunnel_spec(src, dst, token, size, itype=0, **kw)


def install_capture(net_scheme: NetScheme0, machine: str, tunnel: dict, ping: dict, step: int = 1) -> None:
    """Drop the two captures the student reads in part 2 onto *machine*: the tunnel at
    :data:`CAPTURE_PCAP` and a normal ping at :data:`PING_PCAP`."""
    suricata.install_pcap_tool(net_scheme, machine, step=step)
    suricata.write_pcap(net_scheme, machine, CAPTURE_PCAP, tunnel, step=step)
    suricata.write_pcap(net_scheme, machine, PING_PCAP, ping, step=step)


def install_sensor(net_scheme: NetScheme0, machine: str, home_net, interface: str = "eth0",
                   step: int = 1) -> None:
    """Set *machine* up as a Suricata sensor the grader can run offline: a minimal yaml, the pcap
    tool, the saved offline config, and an empty rules file for the student to fill."""
    net_scheme.file(machine, suricata.SURICATA_YAML,
                    suricata.render_minimal_yaml([home_net], interface, ["local.rules"]), step=step)
    net_scheme.cmd(machine, f"mkdir -p {RULES_PATH.rsplit('/', 1)[0]} && : > {RULES_PATH}", step=step)
    suricata.install_pcap_tool(net_scheme, machine, step=step)
    suricata.save_offline_config(net_scheme, machine, step=step)


# ---------------------------------------------------------------------------
# grade side: command builders and pure parsers
# ---------------------------------------------------------------------------


def fetch_token_cmd(proxy, dest, local_port: int = LOCAL_PORT, dport: int = TOKEN_PORT,
                    settle: int = 4, wait: int = 6) -> str:
    """Drive the tunnel and read the token: start a ``ptunnel-ng`` client to *proxy* forwarding the
    local port to *dest*:*dport*, wait, read one line from the local port, stop the client, and print
    ``TUNNEL TOKEN=<value>`` or ``TUNNEL DOWN``.  One line (``ptunnel-ng -d`` daemonises, so no
    trailing ``&``).  Parse with :func:`parse_token`."""
    p, d = _addr(proxy), _addr(dest)
    # ptunnel-ng (1.42, Debian) wants its option values attached: -p<addr>, -l<port>, -r<addr>, ...
    return (f"ptunnel-ng -p{p} -l{int(local_port)} -r{d} -R{int(dport)} -d{PTUNNEL_PID} "
            f">/dev/null 2>&1; sleep {int(settle)}; "
            f"out=$(timeout {int(wait)} nc -w {int(wait) - 1} 127.0.0.1 {int(local_port)} 2>/dev/null); "
            f"kill $(cat {PTUNNEL_PID} 2>/dev/null) 2>/dev/null; "
            f'case "$out" in *{TOKEN_PREFIX}*) echo "TUNNEL $out" ;; *) echo "TUNNEL {DOWN}" ;; esac')


def parse_token(output: str) -> Optional[str]:
    """The token read through the tunnel (the value after ``TOKEN=`` on a ``TUNNEL`` line), or
    ``None`` when the tunnel carried nothing."""
    for line in (output or "").splitlines():
        line = line.strip()
        if line.startswith("TUNNEL ") and TOKEN_PREFIX in line:
            return line.split(TOKEN_PREFIX, 1)[1].strip()
    return None


def ping_cmd(target, label: str = "PING", count: int = 3, interval: float = 0.3, timeout: int = 2) -> str:
    """A small legitimate ping of *target*: print ``<label> UP`` when at least one reply comes back,
    ``<label> DOWN`` otherwise.  Parse with :func:`parse_reach`."""
    ip = _addr(target)
    return (f"if ping -n -q -c {int(count)} -i {float(interval):g} -W {int(timeout)} {ip} "
            f">/dev/null 2>&1; then echo '{label} {UP}'; else echo '{label} {DOWN}'; fi")


def parse_reach(output: str, label: str = "PING") -> bool:
    """True when *output* holds ``<label> UP``."""
    return f"{label} {UP}" in (output or "")


def traceroute_cmd(target, hop, label: str = "HOP") -> str:
    """Trace the path to *target* with ``tracepath`` (base13 has no classic ``traceroute``) and report
    whether the address *hop* — a router **beyond** the gateway — appears: ``<label> UP`` if it does,
    ``<label> DOWN`` otherwise.  That hop answers with ``time-exceeded`` which the gateway must forward,
    so it shows only while the gateway keeps that ICMP.  Parse with :func:`parse_reach`."""
    ip, hop_ip = _addr(target), _addr(hop)
    return (f"out=$(tracepath -n -m 5 {ip} 2>/dev/null); "
            f"if printf %s \"$out\" | grep -qF {shlex.quote(hop_ip)}; "
            f"then echo '{label} {UP}'; else echo '{label} {DOWN}'; fi")


def pmtu_cmd(target, size: int = 1500, label: str = "PMTU") -> str:
    """Send one don't-fragment ping of *size* bytes to *target* (past a smaller-MTU hop beyond the
    gateway) and report whether the ``frag-needed`` error came back: ``<label> UP`` when the sender
    learns the path MTU, ``<label> DOWN`` otherwise.  The error reaches the sender only while the
    gateway forwards ``destination-unreachable``.  Parse with :func:`parse_reach`."""
    ip = _addr(target)
    return (f"out=$(ping -n -c 2 -W 2 -M do -s {int(size)} {ip} 2>&1); "
            f"if printf %s \"$out\" | grep -qiE 'frag needed|message too long|mtu[= ]'; "
            f"then echo '{label} {UP}'; else echo '{label} {DOWN}'; fi")


# --- config and detection readers -----------------------------------------------------------


def ruleset_has(grade: Grade0, machine: str, *needles: str, step: int = 1) -> bool:
    """True when the live ``nft list ruleset`` of *machine* mentions every *needle* (case folded)."""
    return firewall.ruleset_mentions(firewall.get_ruleset(grade, machine, step=step), *needles)


def sid_fired(grade: Grade0, machine: str, spec: dict, sid: int, home_net, name: str = "run",
              rule_file: str = RULES_PATH, step: int = 1, timeout: int = 60) -> Optional[bool]:
    """Run the student's rules offline on a fresh capture of *spec* and say whether signature *sid*
    fired.  ``None`` when Suricata did not run (a broken rule file): the caller treats that as "no
    alert", so a syntactically wrong rule scores nothing.  Wraps ``suricata.offline_alerts``."""
    result = suricata.offline_alerts(grade, machine, spec, rule_file, [home_net], name=name,
                                     step=step, timeout=timeout)
    if result.get("rc") is None:
        return None
    return any(a.get("sid") == int(sid) for a in result.get("alerts", []))
