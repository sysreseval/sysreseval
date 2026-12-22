"""Helpers of the denial-of-service lab (``lab/sre/_DRAFT_misc/dos.py``).

Every attack is **capped** and stays inside the lab: the flood builders here send a bounded number
of packets at a fixed interval (``hping3 -i uN`` / ``ping -i``), well under the ~45-50 Mbit/s a VDE
link carries.  The grading is **behavioural**: a hidden ``probe`` launches the capped attack at the
student's target *and*, from a second source, tries a legitimate use of the service; an element
scores when the defence is configured on the real target (read with the parsers here, which wrap
``firewall`` / ``dns`` / ``quic``) **and** the legitimate client is still served under the attack.

State side (one target per part, each starting with the defence absent):

- :func:`install_tcp_service` — an HTTP echo server on a TCP port (``server_echo_helpers``);
- :func:`install_tcp_sink` — a TCP listener that accepts and never closes (the connection-limit
  part needs connections that persist in the conntrack table);
- :func:`set_backlog_and_syncookies` — the ``initial`` sysctls of the SYN-flood target;
- :func:`install_web_target` — nginx with a small ``worker_connections`` (the slowloris target);
- :func:`install_open_resolver` — bind9, recursive and authoritative for a zone with one large
  ``TXT`` record (the amplification target);
- :func:`install_slowloris` — copies the small stdlib slowloris client onto the probe;
- renderers of the reference solutions: :func:`synproxy_ruleset`, :func:`conn_limit_ruleset`,
  :func:`nginx_hardening`, :func:`resolver_hardening_options`, :func:`icmp_limit_ruleset`.

Grade side (a command builder + a pure parser each):

- :func:`syn_flood_probe_cmd` / :func:`parse_served` — SYN flood + legitimate connects, or whole
  HTTP requests (``http=True``: a target behind ``synproxy``);
- :func:`conn_limit_probe_cmd` / :func:`parse_conn_limit` — hold N connections from one source,
  then one more from that source and one from another;
- :func:`slowloris_probe_cmd` / :func:`parse_served` — slowloris + a legitimate ``GET``;
- :func:`dns_amplification_cmd` / :func:`parse_dig_size`, :func:`dns_flood_cmd` /
  :func:`parse_dns_flood`, :func:`dns_recursion_cmd` (``dns.parse_dig``);
- :func:`reachable_cmd` / :func:`parse_served` — one connect (the blackhole check);
- :func:`icmp_flood_cmd` / :func:`parse_ping_replies` — a capped ping flood, replies counted.

Tests ``tests/test_dos.py`` (the commands run with ``sh`` against stand-ins, the parsers on
captured and synthetic outputs); fixtures ``tests/mock_data/dos/``.
"""
import re
import shlex
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from SRE.lib_sre import Grade0, NetScheme0
from net_config import remount_proc_sys
from server_echo_helpers import install_echo_server
import firewall
import quic
import dns as dnslib

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

#: where the probe's slowloris and sink scripts are copied
SLOWLORIS_PATH = '/usr/local/sbin/sre_slowloris.py'
SINK_PATH = '/usr/local/sbin/sre_tcp_sink.py'
SINK_PID_FILE = '/run/sre_tcp_sink.pid'

#: marks the end of each line a probe command prints, for the parsers
UP = 'UP'
DOWN = 'DOWN'

# ---------------------------------------------------------------------------
# the two small stdlib scripts copied into machines
# ---------------------------------------------------------------------------

#: a TCP listener that accepts connections and never reads or closes them, so they stay in the
#: conntrack table of the target: what :func:`conn_limit_probe_cmd` needs to reach the per-source
#: connection limit.  Daemonises (double fork), writes its pid, kills a previous instance.
TCP_SINK_SCRIPT = r'''#!/usr/bin/env python3
import os, signal, socket, sys
port = int(sys.argv[1])
pidfile = sys.argv[2] if len(sys.argv) > 2 else None
if pidfile and os.path.exists(pidfile):
    try:
        os.kill(int(open(pidfile).read().strip()), signal.SIGTERM)
    except (OSError, ValueError):
        pass
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", port))
srv.listen(1024)
if os.fork():
    os._exit(0)
os.setsid()
if os.fork():
    os._exit(0)
if pidfile:
    open(pidfile, "w").write(str(os.getpid()))
held = []
while True:
    conn, _ = srv.accept()      # never read, never close: the connection is held open
    held.append(conn)
'''

#: a minimal slowloris client: open *n* connections, send an incomplete request header on each,
#: then stay **silent** for *window* seconds and count how many connections the server still holds
#: open (a server with a short request-header timeout drops them; one without keeps them).  A single
#: ``send`` after a close still succeeds from the local buffer, so liveness is tested with ``recv``:
#: a dropped connection returns data (e.g. a 408) or a clean close, one still waiting for the rest
#: of the header blocks and times out.
SLOWLORIS_SCRIPT = r'''#!/usr/bin/env python3
import socket, sys, time
host = sys.argv[1]
port = int(sys.argv[2])
n = int(sys.argv[3])
window = float(sys.argv[4])
socks = []
for i in range(n):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(4)
        s.connect((host, port))
        s.sendall(b"GET /?%d HTTP/1.1\r\nHost: slowloris\r\n" % i)   # a partial header, then silence
        socks.append(s)
    except OSError:
        pass
opened = len(socks)
time.sleep(window)
held = 0
for s in socks:
    try:
        s.settimeout(2)
        s.recv(1)                 # data (408) or clean close: the server dropped us
    except socket.timeout:
        held += 1                 # still waiting for the rest of the header: held open
    except OSError:
        pass
    try:
        s.close()
    except OSError:
        pass
print("held %d of %d" % (held, opened))
'''

# ---------------------------------------------------------------------------
# state side
# ---------------------------------------------------------------------------


def install_tcp_service(net_scheme: NetScheme0, machine: str, port: int = 80, name: str = None,
                        step: int = 1) -> None:
    """Start an HTTP echo server on *machine* (``server_echo_helpers``) on the TCP *port*: a
    legitimate ``connect`` to it is the "service alive" check of the SYN-flood parts."""
    install_echo_server(net_scheme, machine, name=name, ports=(port,), step=step)


def install_tcp_sink(net_scheme: NetScheme0, machine: str, port: int = 80, step: int = 1) -> None:
    """Start the :data:`TCP_SINK_SCRIPT` listener on *machine*:*port* (connections accepted and
    held open, so they persist in conntrack for the connection-limit part)."""
    net_scheme.file(machine, SINK_PATH, TCP_SINK_SCRIPT, permissions=0o755, step=step)
    net_scheme.cmd(machine, f"python3 {SINK_PATH} {int(port)} {SINK_PID_FILE}", step=step)


def set_backlog_and_syncookies(net_scheme: NetScheme0, machine: str, syncookies: bool,
                               backlog: int = 64, step: int = 1) -> None:
    """Set the SYN-flood sysctls on *machine*: ``tcp_syncookies`` on/off and a small
    ``tcp_max_syn_backlog`` / ``somaxconn`` so a capped flood fills the backlog."""
    remount_proc_sys(net_scheme, machine)
    net_scheme.cmd(machine, f"sysctl -w net.ipv4.tcp_syncookies={1 if syncookies else 0}", step=step)
    net_scheme.cmd(machine, f"sysctl -w net.ipv4.tcp_max_syn_backlog={int(backlog)}", step=step)
    net_scheme.cmd(machine, f"sysctl -w net.core.somaxconn={int(backlog)}", step=step)


#: the nginx configuration of the slowloris target: one worker, few connections (so a bounded
#: slowloris fills them), generous header/body timeouts and no connection limit.  The student
#: edits it to add the directives of :func:`nginx_hardening`.
NGINX_CONF = """user root;
worker_processes 1;
events {
    worker_connections %(worker_connections)d;
}
http {
    # --- hardening goes here (part 4) ---
    server {
        listen 80 default_server;
        server_name _;
        location / {
            return 200 "SRE-WEB-OK\\n";
        }
    }
}
"""


def install_web_target(net_scheme: NetScheme0, machine: str, worker_connections: int = 64,
                       step: int = 1) -> None:
    """Write :data:`NGINX_CONF` on *machine* and start nginx (the slowloris target: a small
    ``worker_connections`` and no mitigation)."""
    net_scheme.file(machine, "/etc/nginx/nginx.conf",
                    NGINX_CONF % {"worker_connections": int(worker_connections)}, step=step)
    net_scheme.cmd(machine, "nginx -t && (nginx -s reload 2>/dev/null || nginx)", step=step)


def nginx_hardening(limit: int = 10, timeout: int = 5) -> str:
    """The reference solution of the slowloris part: the ``http`` directives the student adds to
    ``/etc/nginx/nginx.conf`` (short header/body timeouts and a per-IP connection limit)."""
    return (f"client_header_timeout {int(timeout)}s;\n"
            f"client_body_timeout {int(timeout)}s;\n"
            f"limit_conn_zone $binary_remote_addr zone=perip:10m;\n"
            f"limit_conn perip {int(limit)};\n")


def install_open_resolver(net_scheme: NetScheme0, machine: str, zone: str, big_label: str,
                          txt_chunks: int, step: int = 1) -> None:
    """Set up bind9 on *machine* as an **open recursive resolver** that is also authoritative for
    *zone*, which holds one large ``TXT`` record at *big_label* (``txt_chunks`` strings of 255
    characters): the DNS amplification target.  No rate limiting, recursion open to all."""
    options = ('options {\n'
               '    directory "/var/cache/bind";\n'
               '    recursion yes;\n'
               '    allow-recursion { any; };\n'
               '    allow-query { any; };\n'
               '    dnssec-validation no;\n'
               '    listen-on { any; };\n'
               '};\n'
               f'zone "{zone}" {{ type master; file "/etc/bind/db.{zone}"; }};\n')
    net_scheme.file(machine, "/etc/bind/named.conf.options", options, step=step)
    net_scheme.file(machine, "/etc/bind/named.conf.local", "", step=step)
    net_scheme.file(machine, "/etc/bind/named.conf.default-zones", "", step=step)
    net_scheme.file(machine, "/etc/bind/named.conf",
                    'include "/etc/bind/named.conf.options";\n'
                    'include "/etc/bind/named.conf.local";\n', step=step)
    net_scheme.file(machine, f"/etc/bind/db.{zone}", render_amp_zone(zone, big_label, txt_chunks),
                    step=step)
    # BIND on base13 reads named.conf.root-hints; empty it (no root servers in the lab)
    net_scheme.file(machine, "/etc/bind/named.conf.root-hints", "", step=step)
    net_scheme.cmd(machine, "named-checkconf && (rndc reload 2>/dev/null || named -u bind)", step=step)


def render_amp_zone(zone: str, big_label: str, txt_chunks: int) -> str:
    """The zone file of *zone* with a large ``TXT`` record at *big_label* (``txt_chunks`` strings
    of 255 ``x``): the record a small query amplifies into a large answer."""
    chunk = '"' + "x" * 255 + '"'
    big_txt = " ".join([chunk] * int(txt_chunks))
    return (f"$TTL 300\n"
            f"@ IN SOA ns.{zone}. admin.{zone}. ( 1 3600 600 86400 300 )\n"
            f"@ IN NS ns.{zone}.\n"
            f"ns IN A 127.0.0.1\n"
            f"{big_label} IN TXT {big_txt}\n")


def resolver_hardening_options(zone: str) -> str:
    """The reference solution of the amplification part: ``named.conf.options`` with recursion
    closed (``recursion no``) and response rate limiting (``rate-limit``)."""
    return ('options {\n'
            '    directory "/var/cache/bind";\n'
            '    recursion no;\n'
            '    allow-query { any; };\n'
            '    dnssec-validation no;\n'
            '    listen-on { any; };\n'
            '    rate-limit {\n'
            '        responses-per-second 5;\n'
            '    };\n'
            '};\n'
            f'zone "{zone}" {{ type master; file "/etc/bind/db.{zone}"; }};\n')


def install_slowloris(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    """Copy the slowloris client :data:`SLOWLORIS_SCRIPT` onto *machine* (the probe)."""
    net_scheme.file(machine, SLOWLORIS_PATH, SLOWLORIS_SCRIPT, permissions=0o755, step=step)


# --- reference nftables rulesets (the solutions of parts 2, 3 and the bonus) ---------------


def synproxy_ruleset(port: int) -> str:
    """A ``nft -f`` ruleset putting ``synproxy`` in front of TCP *port*: new SYNs are not tracked
    (``raw`` hook) and ``synproxy`` validates them before the stack sees a connection.  It needs
    ``net.ipv4.tcp_syncookies=1``, ``net.ipv4.tcp_timestamps=1`` and
    ``net.netfilter.nf_conntrack_tcp_loose=0`` (with 1, the last ACK of the handshake is not ``invalid``,
    never reaches ``synproxy``, and every connection is reset once open)."""
    return (f"table ip synp {{\n"
            f"    chain prerouting {{\n"
            f"        type filter hook prerouting priority raw; policy accept;\n"
            f"        tcp dport {int(port)} tcp flags syn notrack;\n"
            f"    }}\n"
            f"    chain input {{\n"
            f"        type filter hook input priority filter; policy accept;\n"
            f"        tcp dport {int(port)} ct state invalid,untracked "
            f"synproxy mss 1460 wscale 7 timestamp sack-perm;\n"
            f"        ct state invalid drop;\n"
            f"    }}\n"
            f"}}\n")


def conn_limit_ruleset(port: int, limit: int = 10) -> str:
    """A ``nft -f`` ruleset limiting each source address to *limit* concurrent connections to TCP
    *port* (a ``meter`` keyed by ``ip saddr`` with ``ct count``)."""
    return (f"table inet connlimit {{\n"
            f"    chain input {{\n"
            f"        type filter hook input priority filter; policy accept;\n"
            f"        ct state new tcp dport {int(port)} "
            f"meter conns {{ ip saddr ct count over {int(limit)} }} drop;\n"
            f"    }}\n"
            f"}}\n")


def icmp_limit_ruleset(rate: int = 10) -> str:
    """A ``nft -f`` ruleset rate-limiting incoming ICMP echo-requests to *rate* per second (the
    excess dropped): the bonus solution against a ping flood."""
    return (f"table inet icmplimit {{\n"
            f"    chain input {{\n"
            f"        type filter hook input priority filter; policy accept;\n"
            f"        icmp type echo-request limit rate {int(rate)}/second accept;\n"
            f"        icmp type echo-request drop;\n"
            f"    }}\n"
            f"}}\n")


def nft_load_cmd(ruleset: str) -> str:
    """A shell command loading *ruleset* with ``nft -f -`` (what a solve state runs; the ruleset is
    piped in, so no file is left)."""
    return f"printf %s {shlex.quote(ruleset)} | nft -f -"


# ---------------------------------------------------------------------------
# grade side: command builders and pure parsers
# ---------------------------------------------------------------------------


def _flood_prefix(target, port: int, seconds: int, interval_us: int, extra: str = "-S") -> str:
    """A backgrounded, capped ``hping3`` flood of *target*:*port* for *seconds* (one packet every
    *interval_us* microseconds), its output discarded; *extra* is the hping3 mode (``-S`` = SYN)."""
    ip = str(target).split('/')[0]
    return (f"timeout {int(seconds)} hping3 {extra} -p {int(port)} --rand-source "
            f"-i u{int(interval_us)} {ip} >/dev/null 2>&1 &")


def _connect_test(target, port: int, label: str, source: Optional[str] = None,
                  timeout: int = 2) -> str:
    """One TCP connect test to *target*:*port* printing ``<label> UP`` / ``<label> DOWN`` (bound to
    *source* when given)."""
    ip = str(target).split('/')[0]
    src = f"-s {str(source).split('/')[0]} " if source else ""
    return (f"if timeout {int(timeout) + 1} nc -z -w {int(timeout)} {src}{ip} {int(port)} 2>/dev/null; "
            f"then echo '{label} {UP}'; else echo '{label} {DOWN}'; fi")


def _http_test(target, port: int, label: str, source: Optional[str] = None, timeout: int = 2) -> str:
    """One HTTP request to *target*:*port* printing ``<label> UP`` when it gets its whole answer,
    ``<label> DOWN`` otherwise (bound to *source* when given)."""
    ip = str(target).split('/')[0]
    src = f"--interface {str(source).split('/')[0]} " if source else ""
    return (f"if curl -s -o /dev/null -m {int(timeout)} {src}http://{ip}:{int(port)}/; "
            f"then echo '{label} {UP}'; else echo '{label} {DOWN}'; fi")


def syn_flood_probe_cmd(target, port: int = 80, seconds: int = 5, interval_us: int = 200,
                        tries: int = 3, source: Optional[str] = None, http: bool = False) -> str:
    """Run a capped SYN flood at *target*:*port* and, one second in, try *tries* legitimate
    connects; the flood runs the whole time.  *http*: whole HTTP requests in place of the connects
    (behind ``synproxy``, a handshake completes even when no data can follow it).  One line (a
    ``\\n``-joined command is split by the test runner and runs empty): the background ``&`` is
    followed by a space, the rest by ``;``.  Parse with :func:`parse_served`."""
    test = _http_test if http else _connect_test
    tests = "; ".join(test(target, port, "LEGIT", source) for _ in range(tries))
    return f"{_flood_prefix(target, port, seconds, interval_us)} sleep 1; {tests}; wait"


def slowloris_probe_cmd(target, port: int = 80, connections: int = 120, window: int = 8) -> str:
    """Open *connections* slowloris connections to *target*:*port*, stay silent *window* seconds and
    report ``held N of M`` — how many the server still holds open (:data:`SLOWLORIS_SCRIPT`).  A
    server with a short request-header timeout drops them (held low), one without keeps them (held
    high).  Parse with :func:`parse_held`."""
    ip = str(target).split('/')[0]
    return (f"timeout {int(window) + 6} python3 {SLOWLORIS_PATH} {ip} {int(port)} "
            f"{int(connections)} {int(window)} 2>/dev/null")


def conn_limit_probe_cmd(target, port: int = 80, hold: int = 20, attack_source: str = None,
                         legit_source: str = None) -> str:
    """Hold *hold* connections to *target*:*port* from *attack_source*, then try one more connect
    from that same source (``SAME``) and one from *legit_source* (``OTHER``).  With a per-source
    limit the ``SAME`` connect is refused and the ``OTHER`` one still works.  One line (see
    :func:`syn_flood_probe_cmd`).  Parse with :func:`parse_conn_limit`."""
    ip = str(target).split('/')[0]
    asrc = str(attack_source).split('/')[0]
    hold_loop = (f"for i in $(seq {int(hold)}); do (sleep 12 | nc -w 12 -s {asrc} {ip} "
                 f"{int(port)} >/dev/null 2>&1) & done")
    same = _connect_test(target, port, "SAME", attack_source)
    other = _connect_test(target, port, "OTHER", legit_source)
    return f"{hold_loop}; sleep 3; {same}; {other}; wait"


def reachable_cmd(target, port: int = 80, label: str = "VICTIM", timeout: int = 2) -> str:
    """One connect test to *target*:*port* (the blackhole check: ``UP`` while forwarded, ``DOWN``
    once the provider blackholes it).  Parse with :func:`parse_served`."""
    return _connect_test(target, port, label, timeout=timeout)


def parse_served(output: str, label: str = "LEGIT") -> Tuple[int, int]:
    """``(up, total)``: how many ``<label> UP`` lines and how many ``<label>`` lines in all."""
    lines = [ln.strip() for ln in (output or "").splitlines() if ln.strip().startswith(label + " ")]
    up = sum(1 for ln in lines if ln.endswith(" " + UP))
    return up, len(lines)


def parse_held(output: str) -> Tuple[int, int]:
    """``(held, opened)`` of a :func:`slowloris_probe_cmd` output (``held N of M``); ``(0, 0)`` with
    no such line.  *held* low = the server dropped the stalled connections (a short timeout works)."""
    m = re.search(r"held\s+(\d+)\s+of\s+(\d+)", output or "")
    if not m:
        return 0, 0
    return int(m.group(1)), int(m.group(2))


def served(output: str, label: str = "LEGIT", need: int = 2) -> bool:
    """True when at least *need* ``<label> UP`` lines are in *output* (the service survived)."""
    up, total = parse_served(output, label)
    return up >= need


def parse_conn_limit(output: str) -> Dict[str, Optional[bool]]:
    """``{'same': bool|None, 'other': bool|None}`` from a :func:`conn_limit_probe_cmd` output: did
    the extra connect from the flooding source and the one from the other source succeed."""
    def one(label):
        up, total = parse_served(output, label)
        if total == 0:
            return None
        return up > 0
    return {"same": one("SAME"), "other": one("OTHER")}


def icmp_flood_cmd(target, count: int = 100, interval_ms: int = 5, timeout: int = 2) -> str:
    """A capped ping flood: *count* echo-requests to *target*, one every *interval_ms* ms; the
    summary line is on stdout.  Parse with :func:`parse_ping_replies`."""
    ip = str(target).split('/')[0]
    interval = max(0.002, int(interval_ms) / 1000.0)
    return f"ping -q -n -c {int(count)} -i {interval:g} -W {int(timeout)} {ip} 2>/dev/null"


def parse_ping_replies(output: str) -> Tuple[int, int]:
    """``(received, transmitted)`` of a ``ping -q`` summary (``N packets transmitted, M received``;
    ``(0, 0)`` without a summary)."""
    m = re.search(r"(\d+)\s+packets transmitted,\s+(\d+)\s+received", output or "")
    if not m:
        return 0, 0
    return int(m.group(2)), int(m.group(1))


# --- DNS amplification ----------------------------------------------------------------------


def dns_amplification_cmd(resolver, name: str, rtype: str = "TXT", timeout: int = 2) -> str:
    """One ``dig`` of *name*/*rtype* at *resolver*, printing the whole answer including the
    ``;; MSG SIZE  rcvd:`` line (the response size the student measures).  Parse the size with
    :func:`parse_dig_size`, the answer with :func:`dns.parse_dig`."""
    ip = str(resolver).split('/')[0]
    return f"dig +tries=1 +time={int(timeout)} +bufsize=4096 @{ip} {name} {rtype}"


def parse_dig_size(output: str) -> Optional[int]:
    """The DNS response size in bytes (``;; MSG SIZE  rcvd: N``), ``None`` when absent."""
    m = re.search(r";; MSG SIZE\s+rcvd:\s+(\d+)", output or "")
    return int(m.group(1)) if m else None


def dns_flood_cmd(resolver, name: str, rtype: str = "TXT", count: int = 40,
                  timeout: int = 1) -> str:
    """Send *count* identical queries at *resolver* as fast as they go and count the answers that
    carry the record (``dig +short`` prints the rdata when answered, nothing when rate-limited):
    one line ``ANSWERED n of count``.  Parse with :func:`parse_dns_flood`."""
    ip = str(resolver).split('/')[0]
    return (f"n=0; for i in $(seq {int(count)}); do "
            f"out=$(dig +short +tries=1 +time={int(timeout)} @{ip} {name} {rtype} 2>/dev/null); "
            f"[ -n \"$out\" ] && n=$((n+1)); done; echo \"ANSWERED $n of {int(count)}\"")


def parse_dns_flood(output: str) -> Tuple[int, int]:
    """``(answered, sent)`` of a :func:`dns_flood_cmd` output (``ANSWERED n of N``)."""
    m = re.search(r"ANSWERED\s+(\d+)\s+of\s+(\d+)", output or "")
    if not m:
        return 0, 0
    return int(m.group(1)), int(m.group(2))


def dns_recursion_cmd(resolver, name: str = "example.com", timeout: int = 2) -> str:
    """A recursive query at *resolver* for a name it is not authoritative for: ``dns.parse_dig``
    gives ``REFUSED`` once recursion is closed, and another status while it is open."""
    ip = str(resolver).split('/')[0]
    return f"dig +tries=1 +time={int(timeout)} @{ip} {name} A"


# --- config readers (thin wrappers over firewall / quic / dns) ------------------------------


def ruleset_has(grade: Grade0, machine: str, *needles: str, step: int = 1) -> bool:
    """True when the live ``nft list ruleset`` of *machine* mentions every *needle* (case folded)."""
    return firewall.ruleset_mentions(firewall.get_ruleset(grade, machine, step=step), *needles)


def nginx_directive_present(grade: Grade0, machine: str, name: str, step: int = 1,
                            max_seconds: Optional[int] = None) -> bool:
    """True when ``nginx -T`` on *machine* holds the directive *name*; when *max_seconds* is set,
    also that its first value is a duration ``<= max_seconds`` (``5s`` / ``5`` / ``5000ms``)."""
    out, code = grade.test(machine, "nginx -T 2>/dev/null", step=step, allow_error=True)
    values = quic.nginx_directive_values(out, name)
    if not values:
        return False
    if max_seconds is None:
        return True
    return any(_duration_seconds(v[0]) is not None and _duration_seconds(v[0]) <= max_seconds
               for v in values if v)


def _duration_seconds(token: str) -> Optional[float]:
    """Seconds of an nginx time token (``5s``, ``5``, ``500ms``, ``2m``); ``None`` if unparsable."""
    m = re.fullmatch(r"(\d+)(ms|s|m|h)?", (token or "").strip())
    if not m:
        return None
    n = int(m.group(1))
    return {"ms": n / 1000.0, None: n, "s": n, "m": n * 60, "h": n * 3600}[m.group(2)]


def resolver_recursion_open(grade: Grade0, machine: str, step: int = 1) -> Optional[bool]:
    """Whether the bind9 of *machine* still recurses for everyone, read from its configuration
    (``named-checkconf -p`` through ``dns.parse_named_conf``); ``None`` when it cannot be read.
    The behavioural check (:func:`dns_recursion_cmd`) is the graded one; this is a helper."""
    out, code = grade.test(machine, "named-checkconf -p 2>/dev/null", step=step, allow_error=True)
    if code != 0 or not out.strip():
        return None
    conf = dnslib.parse_named_conf(out)
    options = conf.get("options", {})
    recursion = str(options.get("recursion", "yes")).strip().lower()
    return recursion != "no"


def resolver_has_rrl(grade: Grade0, machine: str, step: int = 1) -> bool:
    """True when the bind9 of *machine* has Response Rate Limiting configured
    (``rate-limit { responses-per-second … }`` in its options), read from ``named-checkconf -p``.
    Graded structurally: RRL throttles a reflected flood, which is awkward to prove by a single
    probe (the client would retry truncated answers over TCP)."""
    out, code = grade.test(machine, "named-checkconf -p 2>/dev/null", step=step, allow_error=True)
    if code != 0 or not out.strip():
        return False
    return "responses-per-second" in out and "rate-limit" in out


def route_is_blackhole(grade: Grade0, machine: str, target, step: int = 1) -> bool:
    """True when *machine* has a ``blackhole`` (or ``unreachable`` / ``prohibit``) route for the
    host address *target* (``ip route show`` read live)."""
    host = str(target).split('/')[0]
    out, code = grade.test(machine, f"ip route show {host}/32 2>/dev/null; ip route show {host} 2>/dev/null",
                           step=step, allow_error=True)
    return bool(re.search(r"\b(blackhole|unreachable|prohibit)\b", out or ""))
