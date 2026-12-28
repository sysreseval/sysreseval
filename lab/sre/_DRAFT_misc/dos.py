"""Denial of service: capped attacks and their mitigations (English first, its French in _TRANSLATIONS['fr']).

The student mounts a **capped, lab-contained** denial-of-service attack against a server, sees the
service fail, configures the mitigation, and sees it survive.  Every flood is rate-limited and
stays inside the lab (VDE links carry ~45-50 Mbit/s; the floods send a bounded number of packets
at a fixed interval).  One target per part, each on the shared hub `lan` but reached at its own
address, so a flood of one part does not disturb the grading of another (a hidden `probe` runs the
attack to one target's address only, and the targets drop frames addressed to their neighbours).

Machines (image base13):
  - `attacker`  : the visible console the student launches the attacks from;
  - `probe`     : **hidden**, the grader's own attacker and legitimate client;
  - `target1`   : TCP service, SYN flood -> SYN cookies (and the bonus: ICMP flood -> nft limit);
  - `target2`   : TCP service, SYN flood -> nftables synproxy;
  - `target3`   : TCP sink,   connection flood from one source -> per-source ct count;
  - `target4`   : nginx,       slowloris -> short timeouts + limit_conn;
  - `target5`   : bind9 open resolver, DNS amplification -> close recursion + RRL;
  - `provider`  : a plain Linux router to `victim`; blackhole route (part 6);
  - `victim`    : a host behind `provider` (part 6).

Parts (100 points + 6 bonus, each independent):
  1. SYN flood & SYN cookies (14)            4. slowloris & nginx (14)       7. quiz (12)
  2. nftables synproxy (16)                  5. DNS amplification & RRL (18)  bonus ICMP limit (6)
  3. connection limits per source (14)       6. upstream blackhole (12)

Grading is behavioural: during the evaluation the `probe` launches each capped attack and, from a
second source, tries a legitimate use of the service; an element scores when the defence is
configured on the real target (read with the parsers of ``lib/dos.py``) AND the legitimate client
is still served under the attack.  An untouched project scores 0 everywhere (the defence is absent
and the client fails under attack), and no answer is readable from a machine the student can open.

States: ``initial`` sets up each target with its defence absent; ``solve_part1`` .. ``solve_part7``,
``solve_bonus`` apply one part each (``user_allowed=False``); ``final`` applies them all and fills
the two forms (``cheat_answers``), giving the maximum with the bonus.

Helpers: ``lib/dos.py`` (floods, probes, config renderers and parsers), ``lib/server_echo_helpers``
(the TCP targets), ``lib/net_config`` (addressing).

Live-proven on z01 (Kathara on Docker, base13 1.38, 2026-12-15): untouched 0 / 100 + 0, ``final``
100 + 6, each ``solve_partN`` / ``solve_bonus`` alone its own part, and the ``instructor()``
solutions applied as written 100 + 6.
"""
import random
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network

from SRE.common import TranslatedText
from SRE.lib_sre import (Data0, Grade0, NetScheme0, info_subtitle, info_toc, hint, instructor,
                         make_tr, no_tr, sre_state)
from ips import random_ipv4networks
from net_config import remount_proc_sys, set_ip_forward, set_net_config_entry
import dns as dnslib
import dos

default_language = "en"
tr = make_tr(default_language)

title = tr("Denial of service: capped attacks and their mitigations",
           fr="Déni de service : attaques bridées et leurs parades")
lab_version = "1.0"

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
allow_user_states = True
eval_interval_without_exam_mode = 180
eval_before_exit = True

# ---------------------------------------------------------------------------
# Constants (English identifiers; no value of the instance appears in the course)
# ---------------------------------------------------------------------------

SERVICE_PORT = 80
DNS_ZONE = "amp.dos.lab"
DNS_BIG_LABEL = "big"
DNS_BIG_NAME = f"{DNS_BIG_LABEL}.{DNS_ZONE}"

#: SYN flood (parts 1 and 2): 5 s at one SYN every 200 us (~5000 pps, ~1.6 Mbit/s), a small backlog
FLOOD_SECONDS = 5
FLOOD_INTERVAL_US = 200
BACKLOG = 64
#: connection-limit part: at most CONN_LIMIT connections per source, the attack holds CONN_HOLD
CONN_LIMIT = 10
CONN_HOLD = 20
#: slowloris part: the attack opens SLOWLORIS_CONNS connections for SLOWLORIS_SECONDS; nginx starts
#: with few worker connections so a bounded slowloris fills them
SLOWLORIS_CONNS = 120
SLOWLORIS_SECONDS = 8
NGINX_WORKER_CONNECTIONS = 64
NGINX_TIMEOUT = 5
#: bonus: a ping flood of ICMP_COUNT echo-requests, the rule allows ICMP_RATE/second
ICMP_COUNT = 120
ICMP_RATE = 10

#: host parts on the two /24 hubs
LAN_PARTS = {"attacker": 10, "probe": 9, "probe2": 8, "target1": 1, "target2": 2, "target3": 3,
             "target4": 4, "target5": 5, "provider_lan": 254}
VNET_PARTS = {"provider": 254, "victim": 1}

MACHINE = {}


def amp_expected_size(txt_chunks: int) -> int:
    """The rough DNS response size (bytes) of a query for the big TXT record (one 255-byte string
    per chunk plus header / question / EDNS): the central value the form answer is graded around."""
    return 96 + 256 * int(txt_chunks)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    txt_chunks: int = 10          # number of 255-byte strings in the big TXT record (amplification)

    @classmethod
    def generate(cls):
        data = cls(txt_chunks=random.randint(8, 12))
        lan, vnet = random_ipv4networks(masks=[24, 24], from_private_network=True,
                                        exclude=[IPv4Network("172.17.0.0/16"), IPv4Network("10.0.0.0/16")])
        data.nets.lan = lan
        data.nets.vnet = vnet
        for name, part in LAN_PARTS.items():
            setattr(data.ips, name, IPv4Interface(f"{lan.network_address + part}/{lan.prefixlen}"))
        setattr(data.ips, "provider_vnet",
                IPv4Interface(f"{vnet.network_address + VNET_PARTS['provider']}/{vnet.prefixlen}"))
        setattr(data.ips, "victim",
                IPv4Interface(f"{vnet.network_address + VNET_PARTS['victim']}/{vnet.prefixlen}"))
        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "attacker": {**MACHINE, "color": "mistyrose"},     # the student's attack console
        "target1": {**MACHINE, "color": "lightyellow"},
        "target2": {**MACHINE, "color": "lightyellow"},
        "target3": {**MACHINE, "color": "lightyellow"},
        "target4": {**MACHINE, "color": "lightyellow"},
        "target5": {**MACHINE, "color": "lightcyan"},
        "provider": {**MACHINE, "color": "lightgreen"},
        "victim": {**MACHINE, "color": "lightgrey"},
        "probe": {**MACHINE, "hidden": True},               # the grader's attacker + legit client
    }
    _network_specs = {
        "lan": {"color": "lightcyan"},
        "vnet": {"color": "lightgrey"},
    }
    _topology = {
        "lan": {"attacker": 0, "probe": 0, "target1": 0, "target2": 0, "target3": 0,
                "target4": 0, "target5": 0, "provider": 0},
        "vnet": {"provider": 1, "victim": 0},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = _course()

    # ---- initial: addresses, routes, every target with its defence absent ----

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        provider_lan = d.ips.provider_lan.ip
        provider_vnet = d.ips.provider_vnet.ip
        # addresses and the route to the victim's network through the provider
        set_net_config_entry(self, "attacker",
                             [([d.ips.attacker], [(d.nets.vnet, provider_lan)])])
        set_net_config_entry(self, "probe",
                             [([d.ips.probe, d.ips.probe2], [(d.nets.vnet, provider_lan)])])
        for name in ("target1", "target2", "target3", "target4", "target5"):
            # target1 has a default route: without it, the kernel drops the SYNs of spoofed addresses before
            # the backlog (it has no route to answer them), and the flood of part 1 has no effect to see
            routes = [(IPv4Network("0.0.0.0/0"), provider_lan)] if name == "target1" else []
            set_net_config_entry(self, name, [([getattr(d.ips, name)], routes)])
        set_net_config_entry(self, "provider",
                             [([d.ips.provider_lan], []), ([d.ips.provider_vnet], [])])
        set_net_config_entry(self, "victim",
                             [([d.ips.victim], [(IPv4Network("0.0.0.0/0"), provider_vnet)])])
        set_ip_forward(self, "provider", True)

        # part 1 / bonus target: a TCP echo service, SYN cookies off, small backlog
        dos.install_tcp_service(self, "target1", port=SERVICE_PORT)
        dos.set_backlog_and_syncookies(self, "target1", syncookies=False, backlog=BACKLOG)
        # part 2 target: same, the student adds synproxy
        dos.install_tcp_service(self, "target2", port=SERVICE_PORT)
        dos.set_backlog_and_syncookies(self, "target2", syncookies=False, backlog=BACKLOG)
        # part 3 target: a TCP sink (held connections), no limit yet
        dos.install_tcp_sink(self, "target3", port=SERVICE_PORT)
        # part 4 target: nginx with few worker connections, no hardening
        dos.install_web_target(self, "target4", worker_connections=NGINX_WORKER_CONNECTIONS)
        # part 5 target: an open recursive resolver authoritative for a big TXT record
        dos.install_open_resolver(self, "target5", DNS_ZONE, DNS_BIG_LABEL, d.txt_chunks)
        # part 6 target behind the provider: a TCP service
        dos.install_tcp_service(self, "victim", port=SERVICE_PORT)
        # the probe's slowloris client
        dos.install_slowloris(self, "probe")

    # ---- per-part solutions (used by the solve_ states and by final) ----

    def _enable_syncookies(self, machine, timestamps=False):
        remount_proc_sys(self, machine)
        self.cmd(machine, "sysctl -w net.ipv4.tcp_syncookies=1")
        if timestamps:
            self.cmd(machine, "sysctl -w net.ipv4.tcp_timestamps=1")

    def _solve_part1(self):
        self._enable_syncookies("target1")

    def _solve_part2(self):
        self._enable_syncookies("target2", timestamps=True)
        self.cmd("target2", dos.nft_load_cmd(dos.synproxy_ruleset(SERVICE_PORT)))
        # after the ruleset: the key belongs to conntrack, which the ruleset loads if the host has not
        self.cmd("target2", "sysctl -w net.netfilter.nf_conntrack_tcp_loose=0")

    def _solve_part3(self):
        self.cmd("target3", dos.nft_load_cmd(dos.conn_limit_ruleset(SERVICE_PORT, CONN_LIMIT)))

    def _solve_part4(self):
        conf = dos.NGINX_CONF % {"worker_connections": NGINX_WORKER_CONNECTIONS}
        hardened = conf.replace("    # --- hardening goes here (part 4) ---\n",
                                _indent(dos.nginx_hardening(limit=CONN_LIMIT, timeout=NGINX_TIMEOUT), 4))
        self.file("target4", "/etc/nginx/nginx.conf", hardened)
        self.cmd("target4", "nginx -t && nginx -s reload")

    def _solve_part5(self):
        self.file("target5", "/etc/bind/named.conf.options", dos.resolver_hardening_options(DNS_ZONE))
        self.cmd("target5", "rndc reload 2>/dev/null || (pkill named; named -u bind)")

    def _solve_part6(self):
        self.cmd("provider", f"ip route add blackhole {self.data.ips.victim.ip}/32")

    def _solve_bonus(self):
        self.cmd("target1", dos.nft_load_cmd(dos.icmp_limit_ruleset(ICMP_RATE)))

    @sre_state(user_allowed=False, description=tr("Part 1: enable SYN cookies on target1.",
                                                  fr="Partie 1 : activer les SYN cookies sur target1."))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: synproxy in front of target2.",
                                                  fr="Partie 2 : synproxy devant target2."))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: per-source connection limit on target3.",
                                                  fr="Partie 3 : limite de connexions par source sur target3."))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False,
               description=tr("Part 4: nginx timeouts and limit_conn on target4.",
                              fr="Partie 4 : délais d'attente de nginx et limit_conn sur target4."))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False,
               description=tr("Part 5: close recursion and add RRL on the resolver target5.",
                              fr="Partie 5 : fermer la récursion et ajouter le RRL sur le résolveur target5."))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: blackhole the victim on the provider.",
                                                  fr="Partie 6 : mettre la victime en trou noir chez le fournisseur."))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Part 7: the quiz form (answers filled).",
                                                  fr="Partie 7 : le formulaire du quiz (réponses remplies)."))
    def solve_part7(self):
        pass

    @sre_state(user_allowed=False, description=tr("Bonus: nftables ICMP rate limit on target1.",
                                                  fr="Bonus : limitation de débit ICMP par nftables sur target1."))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False,
               description=tr("Reference solution: every part and the bonus, both forms filled.",
                              fr="Solution de référence : toutes les parties et le bonus, "
                                 "les deux formulaires remplis."))
    def final(self):
        """Every grade element at its maximum, bonus included (the forms through cheat_answers)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus()


def _indent(text: str, spaces: int) -> str:
    pad = " " * spaces
    return "".join(pad + line + "\n" for line in text.splitlines())


# ---------------------------------------------------------------------------
# The course (generic: no value of the instance)
# ---------------------------------------------------------------------------


def _course():
    return (
        no_tr("## ") + title + no_tr("\n")
        + tr("**Contents**\n") + info_toc()
        + info_subtitle(tr("What a denial of service is"), tag="intro")
        + tr("""
A **denial of service** (DoS) makes a service unavailable to its legitimate users. The families
seen in this lab:

- **volumetric / flooding**: send so many packets that a resource runs out — the SYN backlog of a
  server (section @@ref:syn@@), the connection slots of a web server (section @@ref:slow@@), the
  bandwidth of a link;
- **reflection / amplification**: send a small spoofed request to a third party that answers a
  much larger reply to the victim (section @@ref:ampl@@);
- **resource exhaustion at the application**: a slow attack that holds connections open with almost
  no traffic (section @@ref:slow@@).

Every attack in this lab is **capped**: the floods send a bounded number of packets at a fixed
rate, well below what the lab's links carry, so nothing leaves the lab. The lesson is **defence in
depth**: each layer — the host, a stateful firewall, the application, the upstream provider — has
its own mitigation, and no single one covers every attack (section @@ref:quiz@@).
""")
        + info_subtitle(tr("SYN flood and SYN cookies"), tag="syn")
        + tr("""
A TCP handshake is SYN → SYN-ACK → ACK. Between the SYN-ACK and the ACK the connection is
**half-open** and sits in the kernel's **SYN backlog** (`net.ipv4.tcp_max_syn_backlog`). A **SYN
flood** sends many SYNs from **spoofed** source addresses: the SYN-ACKs go nowhere, no ACK comes
back, the half-open entries pile up, the backlog fills and legitimate SYNs are dropped.

**SYN cookies** (`net.ipv4.tcp_syncookies`) remove the need for a backlog entry: the server encodes
the connection state in the sequence number of the SYN-ACK and allocates nothing until a valid ACK
comes back. With cookies on, a SYN flood no longer blocks new connections. Read and set them with
`sysctl net.ipv4.tcp_syncookies`. `sysctl -w` changes the running kernel only: a file of `/etc/sysctl.d/`
keeps the value after a reboot (Debian 13 no longer reads `/etc/sysctl.conf` at boot).
""")
        + info_subtitle(tr("Validating SYNs at the firewall: synproxy"), tag="synproxy")
        + tr("""
`synproxy` is an nftables / conntrack feature that answers the handshake **at the firewall** and
only hands a fully established connection to the stack. New SYNs to the protected port are left
untracked in a `prerouting` chain of priority `raw`, and an `input` rule runs `synproxy` on the
untracked / invalid packets (the table is named `synp`, not `synproxy`, which is a reserved
keyword):

```
table ip synp {
    chain prerouting {
        type filter hook prerouting priority raw; policy accept;
        tcp dport 80 tcp flags syn notrack;
    }
    chain input {
        type filter hook input priority filter; policy accept;
        tcp dport 80 ct state invalid,untracked synproxy mss 1460 wscale 7 timestamp sack-perm;
        ct state invalid drop;
    }
}
```

`synproxy` needs three kernel settings: `net.ipv4.tcp_syncookies=1`, `net.ipv4.tcp_timestamps=1` and
`net.netfilter.nf_conntrack_tcp_loose=0`. With the default value of the last one, 1, conntrack takes the
final ACK of the handshake for a packet of a connection already open: it is not `invalid`, `synproxy`
never sees it, and the client is connected, then reset before any data goes through.

`synproxy` protects a server that cannot be changed, and a router can run it for the hosts behind it.
""")
        + info_subtitle(tr("Connection limits per source"), tag="conn")
        + tr("""
A single source that opens thousands of connections starves a server even without spoofing.
nftables counts the connections of each source with `ct count` inside a **meter** keyed by the
address, and drops the ones above a limit:

```
table inet connlimit {
    chain input {
        type filter hook input priority filter; policy accept;
        ct state new tcp dport 80 meter conns { ip saddr ct count over 10 } drop;
    }
}
```

The limit is **per source** (the `ip saddr` key): one abusive address is capped while the others
keep their own budget. A limit without the `ip saddr` key would count every connection together and
punish the legitimate clients with the attacker.
""")
        + info_subtitle(tr("Slow attacks and application timeouts"), tag="slow")
        + tr("""
**Slowloris** opens many connections to a web server and sends the request headers one byte at a
time, never finishing them, holding a worker or a connection slot for each. An event-driven server
such as nginx survives many idle connections, but with a small `worker_connections` a slowloris
still fills them.

Two application-level defences:

- short **timeouts** (`client_header_timeout`, `client_body_timeout`): a connection that does not
  finish its request in a few seconds is closed, so a slow client cannot hold a slot;
- a **per-IP connection limit** (`limit_conn`), which caps how many connections one address may
  hold at once:

```
http {
    client_header_timeout 5s;
    client_body_timeout 5s;
    limit_conn_zone $binary_remote_addr zone=perip:10m;
    limit_conn perip 10;
}
```
""")
        + info_subtitle(tr("DNS amplification and resolver hardening"), tag="ampl")
        + tr("""
A small DNS query can draw a large answer — a `TXT` record of a few thousand bytes, a `DNSKEY`, an
`ANY`. An attacker spoofs the victim's address as the source of the query, and the resolver sends
the large answer **to the victim**: a small packet becomes a flood. The **amplification factor** is
the response size divided by the query size.

Two things make a resolver dangerous: it is an **open recursive resolver** (it answers recursive
queries for anyone), and it serves large records. Mitigations:

- **close recursion** to outsiders (`recursion no;`, or `allow-recursion` to the local network): an
  authoritative server should not recurse for strangers;
- **Response Rate Limiting** (RRL): bind9 limits how many identical answers it sends to a given
  client per second, so a reflected flood is throttled:

```
options {
    recursion no;
    rate-limit { responses-per-second 5; };
};
```
""")
        + info_subtitle(tr("Upstream mitigation: blackholing and RTBH"), tag="rtbh")
        + tr("""
When a flood saturates the link to one host, no defence **on** the host helps — the packets already
fill the pipe upstream. The operator then **blackholes** the victim: a route that drops every packet
to the victim's address, installed on the provider's router, so the flood is dropped before it
reaches the saturated link. On Linux:

```
ip route add blackhole 203.0.113.7/32
```

This **sacrifices the victim** (it is now unreachable) to protect the rest of the network. In a real
network the customer triggers it automatically by announcing the victim's `/32` to the provider over
BGP with an agreed **blackhole community** (RTBH — remote-triggered black hole), and the provider's
routers set the route themselves.
""")
        + info_subtitle(tr("Rate limiting at the firewall"), tag="ratelimit")
        + tr("""
nftables can cap the rate of any traffic with `limit rate`: the packets under the rate are accepted,
the excess is dropped. It tames a flood of ICMP echo-requests (a "ping flood") or of any single
packet type:

```
icmp type echo-request limit rate 10/second accept;
icmp type echo-request drop;
```
""")
        + info_subtitle(tr("Which mitigation, and where"), tag="quiz")
        + tr("""
No single mitigation covers every attack: SYN cookies and synproxy protect the handshake at the
host and at a stateful firewall, `limit_conn` and timeouts protect the application, closing
recursion and RRL protect a DNS resolver, and blackholing / RTBH is the only answer to a flood that
already saturates the upstream link. The last part of the lab asks you to match each attack to its
layer.
""")
    )


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(value) -> str:
    return (value or "").strip() if isinstance(value, str) else ""


class Grade(Grade0):
    def grade(self):
        d = self.get_data()

        # --- register every test unconditionally (no short-circuit) ---
        # part 1: SYN cookies
        sc1, sc1_code = self.test("target1", "cat /proc/sys/net/ipv4/tcp_syncookies", allow_error=True)
        syn1_out, _ = self.test("probe", dos.syn_flood_probe_cmd(
            d.ips.target1.ip, SERVICE_PORT, FLOOD_SECONDS, FLOOD_INTERVAL_US),
            timeout=FLOOD_SECONDS + 15, allow_error=True)

        # part 2: synproxy
        synproxy_present = dos.ruleset_has(self, "target2", "synproxy")
        syn2_out, _ = self.test("probe", dos.syn_flood_probe_cmd(
            d.ips.target2.ip, SERVICE_PORT, FLOOD_SECONDS, FLOOD_INTERVAL_US, http=True),
            timeout=FLOOD_SECONDS + 15, allow_error=True)

        # part 3: per-source connection limit
        ctcount_present = dos.ruleset_has(self, "target3", "ct count")
        conn_out, _ = self.test("probe", dos.conn_limit_probe_cmd(
            d.ips.target3.ip, SERVICE_PORT, hold=CONN_HOLD,
            attack_source=d.ips.probe.ip, legit_source=d.ips.probe2.ip),
            timeout=25, allow_error=True)

        # part 4: slowloris
        header_timeout = dos.nginx_directive_present(self, "target4", "client_header_timeout",
                                                     max_seconds=NGINX_TIMEOUT + 10)
        limit_conn = dos.nginx_directive_present(self, "target4", "limit_conn")
        slow_out, _ = self.test("probe", dos.slowloris_probe_cmd(
            d.ips.target4.ip, SERVICE_PORT, connections=SLOWLORIS_CONNS, window=SLOWLORIS_SECONDS),
            timeout=SLOWLORIS_SECONDS + 20, allow_error=True)

        # part 5: DNS amplification (form), recursion closed (behavioural), RRL configured (structural)
        amp_out, _ = self.test("probe", dos.dns_amplification_cmd(d.ips.target5.ip, DNS_BIG_NAME),
                               timeout=8, allow_error=True)
        rec_out, _ = self.test("probe", dos.dns_recursion_cmd(d.ips.target5.ip),
                               timeout=8, allow_error=True)
        rrl_present = dos.resolver_has_rrl(self, "target5")

        # part 6: upstream blackhole
        blackhole = dos.route_is_blackhole(self, "provider", d.ips.victim.ip)
        victim_out, _ = self.test("probe", dos.reachable_cmd(d.ips.victim.ip, SERVICE_PORT),
                                  timeout=8, allow_error=True)

        # bonus: ICMP rate limit (own step, so it never overlaps the part-1 SYN flood)
        icmp_present = dos.ruleset_has(self, "target1", "limit rate", step=2)
        icmp_out, _ = self.test("probe", dos.icmp_flood_cmd(d.ips.target1.ip, count=ICMP_COUNT),
                                step=2, timeout=20, allow_error=True)

        # --- session sheet (the words of its rows in every language of the lab) ---
        part = tr("part {n}")
        machines = no_tr("")
        for name, address, service, used_in in (
                ("target1", d.ips.target1.ip, f"TCP {SERVICE_PORT}", tr("part 1 + bonus")),
                ("target2", d.ips.target2.ip, f"TCP {SERVICE_PORT}", part.format(n=2)),
                ("target3", d.ips.target3.ip, f"TCP {SERVICE_PORT}", part.format(n=3)),
                ("target4", d.ips.target4.ip, f"HTTP {SERVICE_PORT}", part.format(n=4)),
                ("target5", d.ips.target5.ip, "DNS 53", part.format(n=5)),
                ("provider", f"{d.ips.provider_lan.ip} / {d.ips.provider_vnet.ip}", tr("router"), part.format(n=6)),
                ("victim", d.ips.victim.ip, f"TCP {SERVICE_PORT}", part.format(n=6)),
                ("attacker", d.ips.attacker.ip, tr("your console"), "—")):
            machines = machines + no_tr(f"| `{name}` | {address} | ") + service + no_tr(" | ") + used_in + no_tr(" |\n")
        self.question_dummy(
            title=tr("How the lab works"),
            hash="947dbe7a81b995a4",
            description=TranslatedText({lang: text.format(machines=machines.resolve(lang)) for lang, text in tr("""
Read the **Informations** tab for the theory. You work from the **`attacker`** console; each part
targets one machine. The machines of your instance:

| machine | address | service | part |
|---------|---------|---------|------|
{machines}
`attacker` can reach every target and the `victim` (through `provider`). The grader runs each capped
attack itself from a hidden machine and checks whether a legitimate client is still served, so a
part scores only once its mitigation is really in place.
""").items()})
            + instructor(tr("""
**For the instructor.** The states `solve_part1`..`solve_part7`, `solve_bonus` and `final` apply the
solutions and fill the two forms. The hidden `probe` launches the floods (SYN with `hping3
--rand-source`, a held-connection flood with `nc`, slowloris, a DNS query flood, a capped ping
flood) and a legitimate connect from a second source (`probe2`). An element scores on the
configuration read on the real target AND the legitimate client surviving; an untouched project
scores 0.
""")),
        )

        # --- part 1 ---
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — SYN flood and SYN cookies"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Absorb a SYN flood"),
            hash="8820a243c9fd0002",
            description=tr("""
`target1` ({ip}) runs a TCP service on port {port}; SYN cookies are **off** and its SYN backlog is
small. From `attacker`, flood it and watch the service fail, then enable SYN cookies on `target1`
and watch it recover.

- flood: `hping3 -S -p {port} --rand-source -i u200 {ip}` (stop it with Ctrl-C);
- watch the backlog on `target1`: `ss -tn state syn-recv | wc -l`;
- the fix on `target1`: `sysctl -w net.ipv4.tcp_syncookies=1`.

Section @@ref:syn@@.
""").format(ip=d.ips.target1.ip, port=SERVICE_PORT)
            + hint(tr("""
**Hint 1.** How the flood fills the backlog, and what `net.ipv4.tcp_syncookies` changes, is in
section @@ref:syn@@; `sysctl`, without `-w`, reads a value.
"""))
            + hint(tr("""
**Hint 2.**

- Use two terminals on `attacker`: the flood runs in the first one, and in the second one you test the
  service like a legitimate client, `nc -z -w 3 {ip} {port} && echo served`.
- The setting is made on `target1`, not on `attacker`. `sysctl net.ipv4.tcp_syncookies` must then answer
  `1`, and `served` must appear **while the flood is still running**.
- `ss` displays a header line, which `wc -l` counts too: `1` means that no connection is half-open.
- `sysctl -w` is lost at the next boot: write the setting in a file of `/etc/sysctl.d/` as well.
""").format(ip=d.ips.target1.ip, port=SERVICE_PORT), level=2)
            + hint(tr("""
**Hint 3.** On `target1`:

```
sysctl -w net.ipv4.tcp_syncookies=1
echo 'net.ipv4.tcp_syncookies = 1' > /etc/sysctl.d/90-syncookies.conf
```

then on `attacker`, during the flood of the statement:

```
nc -z -w 3 {ip} {port} && echo served
```
""").format(ip=d.ips.target1.ip, port=SERVICE_PORT), level=3)
            + instructor(tr("""
**Solution.** On `target1`: `sysctl -w net.ipv4.tcp_syncookies=1` (persist it in a file of
`/etc/sysctl.d/`). The grader floods `target1` with spoofed SYNs and checks that a legitimate
connect still completes: it does once cookies are on.
""")),
        )
        syncookies_on = _norm(sc1) == "1"
        self.add_grade_element(title=no_tr("syncookies_enabled"), max_grade=6, grade_part=part1,
                               grade=6 * int(syncookies_on),
                               description=tr("SYN cookies enabled on target1"))
        self.add_grade_element(title=no_tr("syn_flood_survived"), max_grade=8, grade_part=part1,
                               grade=8 * int(syncookies_on and dos.served(syn1_out, need=2)),
                               description=tr("target1 still serves clients under the SYN flood"))

        # --- part 2 ---
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — nftables synproxy"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Put synproxy in front of target2"),
            hash="e2ba9e400aa54439",
            description=tr("""
`target2` ({ip}) runs the same TCP service on port {port}, again with SYN cookies off. This time,
defend it with **synproxy** at its own nftables firewall, so the handshake is validated before the
stack sees a connection.

Write the ruleset of section @@ref:synproxy@@, load it with `nft -f`, and set the three kernel settings
that synproxy needs: `net.ipv4.tcp_syncookies=1`, `net.ipv4.tcp_timestamps=1` and
`net.netfilter.nf_conntrack_tcp_loose=0`. During a flood of `target2`, a whole request from `attacker`
must still get its answer: `curl -m 3 http://{ip}:{port}/`.

Section @@ref:synproxy@@.
""").format(ip=d.ips.target2.ip, port=SERVICE_PORT)
            + hint(tr("""
**Hint 1.** Section @@ref:synproxy@@ gives the whole ruleset, says what each chain does and names
the three kernel settings it needs.
"""))
            + hint(tr("""
**Hint 2.**

- `unexpected synproxy, expecting string or last`: the table bears the reserved name; call it `synp`.
- `nft -f` loads a file whole or not at all: after an error message, nothing of it is in place. Loading
  it twice adds the rules a second time: `nft delete table ip synp` first.
- Two chains are needed: without the `notrack` of `prerouting`, the SYNs are tracked as new connections
  and never match the `synproxy` rule.
- Test from `attacker`, during a flood of `target2`, with `curl`: `nc -z` stops at the handshake, which
  synproxy completes in every case. `curl` ending with `Connection reset by peer`: read
  `net.netfilter.nf_conntrack_tcp_loose` on `target2`.
""").format(ip=d.ips.target2.ip, port=SERVICE_PORT), level=2)
            + hint(tr("""
**Hint 3.** On `target2`, two of the settings:

```
sysctl -w net.ipv4.tcp_syncookies=1
sysctl -w net.ipv4.tcp_timestamps=1
```

then a file `/etc/nftables.conf`:

```
{rules}```

loaded and read again, with the third setting:

```
nft -f /etc/nftables.conf
nft list ruleset
sysctl -w net.netfilter.nf_conntrack_tcp_loose=0
```

From `attacker`, `curl -m 3 http://{ip}:{port}/` must get its answer, also during a flood.
""").format(rules=dos.synproxy_ruleset(SERVICE_PORT), ip=d.ips.target2.ip, port=SERVICE_PORT), level=3)
            + instructor(tr("""
**Solution.** On `target2`, `sysctl -w net.ipv4.tcp_syncookies=1` and
`net.ipv4.tcp_timestamps=1`, then load the synproxy ruleset of section @@ref:synproxy@@ for port
{port}, then `sysctl -w net.netfilter.nf_conntrack_tcp_loose=0`. The grader floods `target2` and checks
that a legitimate HTTP request still gets its whole answer (without the third setting, every request is
reset although `nc -z` succeeds), and that the ruleset uses `synproxy`.
""").format(port=SERVICE_PORT)),
        )
        self.add_grade_element(title=no_tr("synproxy_configured"), max_grade=8, grade_part=part2,
                               grade=8 * int(synproxy_present),
                               description=tr("a synproxy rule is in place on target2"))
        self.add_grade_element(title=no_tr("synproxy_survived"), max_grade=8, grade_part=part2,
                               grade=8 * int(synproxy_present and dos.served(syn2_out, need=2)),
                               description=tr("target2 still serves clients under the SYN flood"))

        # --- part 3 ---
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Connection limits per source"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Limit the connections of one source"),
            hash="2ae284ad2f3f30df",
            description=tr("""
`target3` ({ip}) accepts and holds TCP connections on port {port}. One source that opens hundreds
of connections starves it. Add an nftables rule that lets each source hold **at most {limit}**
connections at once, dropping the rest (section @@ref:conn@@).

The limit must be **per source** (keyed by `ip saddr`): one abusive address is capped while another
is still served.
""").format(ip=d.ips.target3.ip, port=SERVICE_PORT, limit=CONN_LIMIT)
            + hint(tr("""
**Hint 1.** The table with `ct count`, and why its key matters, is in section @@ref:conn@@.
"""))
            + hint(tr("""
**Hint 2.**

- `over {limit}` drops the connection that would be one too many: the first {limit} pass, the next one
  does not.
- To test, open more than {limit} connections from `attacker` and keep them open, then count on
  `target3`: `ss -tn state established | grep -c :{port}`. The dropped ones give no error message: they
  stay in `SYN-SENT` on `attacker` (`ss -tn`).
- Connections that you have just closed still count for about a minute: a second test made at once is
  refused entirely.
- Loading the file twice adds the rule twice: `nft delete table inet connlimit` before a new attempt.
""").format(port=SERVICE_PORT, limit=CONN_LIMIT), level=2)
            + hint(tr("""
**Hint 3.** On `target3`, a file `/etc/nftables.conf`:

```
{rules}```

then `nft -f /etc/nftables.conf`. To test, on `attacker`:

```
for i in $(seq {more}); do timeout 10 nc -d {ip} {port} >/dev/null & done
sleep 2
ss -tn dst {ip}
```

`ss` must show {limit} lines `ESTAB`, and the others in `SYN-SENT`.
""").format(rules=dos.conn_limit_ruleset(SERVICE_PORT, CONN_LIMIT), ip=d.ips.target3.ip,
                  port=SERVICE_PORT, limit=CONN_LIMIT, more=CONN_LIMIT + 5), level=3)
            + instructor(tr("""
**Solution.** On `target3`, load the per-source `ct count` ruleset of section @@ref:conn@@
(`ct count over {limit}` in a meter keyed by `ip saddr`, port {port}). The grader holds {hold}
connections from one source, then checks that one more from **that** source is refused while one
from **another** source still works.
""").format(limit=CONN_LIMIT, port=SERVICE_PORT, hold=CONN_HOLD)),
        )
        conn = dos.parse_conn_limit(conn_out)
        per_source_ok = ctcount_present and conn.get("same") is False and conn.get("other") is True
        self.add_grade_element(title=no_tr("conn_limit_configured"), max_grade=5, grade_part=part3,
                               grade=5 * int(ctcount_present),
                               description=tr("a ct count rule is in place on target3"))
        self.add_grade_element(title=no_tr("conn_limit_per_source"), max_grade=9, grade_part=part3,
                               grade=9 * int(per_source_ok),
                               description=tr("the flooding source is capped, another source is served"))

        # --- part 4 ---
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Slowloris and nginx"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Defend nginx against slowloris"),
            hash="4ec8401dc5643b2d",
            description=tr("""
`target4` ({ip}) runs nginx on port {port} with few worker connections. A **slowloris** holds them
all open with half-finished requests and a legitimate `GET` can no longer get through. Harden nginx
with short request timeouts and a per-IP connection limit (section @@ref:slow@@), then reload it
(`nginx -t && nginx -s reload`).
""").format(ip=d.ips.target4.ip, port=SERVICE_PORT)
            + hint(tr("""
**Hint 1.** The four directives, and the block they belong to, are in section @@ref:slow@@; the file
is `/etc/nginx/nginx.conf`, where a comment marks the place.
"""))
            + hint(tr("""
**Hint 2.**

- All four lines go directly in `http {{ … }}`, before `server`. Elsewhere, `nginx -t` answers
  `"limit_conn_zone" directive is not allowed here`.
- `limit_conn` must name the zone that `limit_conn_zone` creates: otherwise
  `zero size shared memory zone`.
- `nginx -t` only checks the file: the running server keeps its old settings until `nginx -s reload`.
- `limit_conn` counts a connection once its request header is complete: it is the timeout that closes
  the unfinished ones. To see it from `attacker`, `time nc -d {ip} {port}` opens a connection and sends
  nothing: nginx closes it after 60 seconds before the change, after 5 seconds with it.
""").format(ip=d.ips.target4.ip, port=SERVICE_PORT), level=2)
            + hint(tr("""
**Hint 3.** On `target4`, in `/etc/nginx/nginx.conf`, inside `http {{ … }}`, in place of the line
`# --- hardening goes here (part 4) ---`:

```
{conf}```

then:

```
nginx -t && nginx -s reload
```

From `attacker`, `curl -sI http://{ip}/` must still answer `HTTP/1.1 200 OK`.
""").format(conf=_indent(dos.nginx_hardening(limit=CONN_LIMIT, timeout=NGINX_TIMEOUT), 4),
                  ip=d.ips.target4.ip), level=3)
            + instructor(tr("""
**Solution.** In the `http` block of `/etc/nginx/nginx.conf` on `target4`: `client_header_timeout
{t}s;`, `client_body_timeout {t}s;`, `limit_conn_zone $binary_remote_addr zone=perip:10m;`,
`limit_conn perip {limit};` (section @@ref:slow@@), then `nginx -s reload`. The grader runs a
slowloris from one source and checks a legitimate `GET` from another source still returns 200.
""").format(t=NGINX_TIMEOUT, limit=CONN_LIMIT)),
        )
        self.add_grade_element(title=no_tr("nginx_timeouts"), max_grade=4, grade_part=part4,
                               grade=4 * int(header_timeout),
                               description=tr("short client header/body timeouts on nginx"))
        self.add_grade_element(title=no_tr("nginx_limit_conn"), max_grade=4, grade_part=part4,
                               grade=4 * int(limit_conn),
                               description=tr("a per-IP limit_conn on nginx"))
        held, opened = dos.parse_held(slow_out)
        slowloris_dropped = header_timeout and opened > 0 and held <= max(5, opened // 4)
        self.add_grade_element(title=no_tr("slowloris_dropped"), max_grade=6, grade_part=part4,
                               grade=6 * int(slowloris_dropped),
                               description=tr("nginx drops the stalled slowloris connections"))

        # --- part 5 ---
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — DNS amplification and RRL"))
        live_size = dos.parse_dig_size(amp_out)
        rec = dnslib.parse_dig(rec_out)
        q5 = self.question_form(
            section=self.section(0),
            title=tr("Measure and mitigate DNS amplification"),
            hash="013c0d849d36d2bf",
            description=tr("""
`target5` ({ip}) is an **open recursive resolver** that also serves a large `TXT` record. A small
query draws a large answer — the seed of a reflection attack. From `attacker`, measure it:

```
dig +bufsize=4096 @{ip} {name} TXT
```

and read the `;; MSG SIZE  rcvd:` line. Then harden `target5`: **close recursion** to outsiders
and add **Response Rate Limiting** (section @@ref:ampl@@), and reload bind9
(`rndc reload`).
""").format(ip=d.ips.target5.ip, name=DNS_BIG_NAME)
            + hint(tr("""
**Hint 1.** What makes a resolver dangerous, and the two mitigations with their syntax, are in
section @@ref:ampl@@; the options of bind9 are in `/etc/bind/named.conf.options` on `target5`.
"""))
            + hint(tr("""
**Hint 2.**

- Change the `options` block that is already in the file; a second one gives `'options' redefined`.
  `recursion yes;` becomes `no`, the line `allow-recursion {{ any; }};` goes away.
- `unknown option 'rate-limit'`: it is written outside `options`, it must be inside.
- Run `named-checkconf` before `rndc reload`: it names the line of an error, and says nothing when the
  file is right.
- Check from `attacker`: `dig @{ip} www.example.com` must show `status: REFUSED` (`SERVFAIL`: the
  resolver still tries to look for the answer), while `{name}` is still answered (the zone stays
  authoritative).
""").format(ip=d.ips.target5.ip, name=DNS_BIG_NAME), level=2)
            + hint(tr("""
**Hint 3.** On `target5`, the whole file `/etc/bind/named.conf.options`:

```
{conf}```

then:

```
named-checkconf && rndc reload
```

and on `attacker`:

```
dig @{ip} www.example.com | grep status
```
""").format(conf=dos.resolver_hardening_options(DNS_ZONE), ip=d.ips.target5.ip), level=3)
            + instructor(tr("""
**Solution.** The big `TXT` answer is about {size} bytes for a ~50-byte query (factor ~{factor}).
On `target5`, set `recursion no;` and a `rate-limit {{ responses-per-second 5; }}` block in
`named.conf.options` (section @@ref:ampl@@), then `rndc reload`. The grader checks: a recursive
query for an outside name is now `REFUSED`; `responses-per-second` rate limiting is configured; and
the reported size is in the right range.
""").format(size=amp_expected_size(d.txt_chunks), factor=amp_expected_size(d.txt_chunks) // 50))
            + tr("""
**Question.**

- response size reported by `dig`, in bytes: @@{rcvd:[0-9]+}@@
""")
            + hint(tr("""
**Hint 1.** The number is on the last line of the output of the `dig` command of the statement,
`;; MSG SIZE  rcvd:`. The hardening does not change it: the command may be run again at any time.
""")),
            cheat_answers={"final": {"rcvd": str(amp_expected_size(d.txt_chunks))},
                           "solve_part5": {"rcvd": str(amp_expected_size(d.txt_chunks))}},
        )
        # the reported size is graded against the grader's own live measurement (robust to EDNS etc.)
        try:
            reported = int(_norm(q5.get("rcvd")))
        except (TypeError, ValueError):
            reported = 0
        size_ok = live_size is not None and live_size > 0 and 0.6 * live_size <= reported <= 1.6 * live_size
        recursion_closed = rec.status == "REFUSED"
        self.add_grade_element(title=no_tr("amplification_measured"), max_grade=5, grade_part=part5,
                               grade=5 * int(size_ok),
                               description=tr("the amplification response size was measured"))
        self.add_grade_element(title=no_tr("recursion_closed"), max_grade=7, grade_part=part5,
                               grade=7 * int(recursion_closed),
                               description=tr("the resolver refuses recursion for outsiders"))
        self.add_grade_element(title=no_tr("rrl_configured"), max_grade=6, grade_part=part5,
                               grade=6 * int(rrl_present),
                               description=tr("response rate limiting is configured on the resolver"))

        # --- part 6 ---
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Upstream blackhole"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Blackhole the victim at the provider"),
            hash="97e0aab8efe054b4",
            description=tr("""
`victim` ({victim}) sits behind the router `provider`. A flood from `attacker` reaches it through
`provider`. When a flood saturates the victim's link, the operator **blackholes** it on the
provider's router — a route that drops every packet to the victim, sacrificing it to protect the
rest of the network (section @@ref:rtbh@@).

On `provider`: `ip route add blackhole {victim}/32`. Check from `attacker` that `victim` is no
longer reachable (`nc -z {victim} {port}`).
""").format(victim=d.ips.victim.ip, port=SERVICE_PORT)
            + hint(tr("""
**Hint 1.** The blackhole route, and what is sacrificed, are in section @@ref:rtbh@@.
"""))
            + hint(tr("""
**Hint 2.**

- The command is typed on `provider`, the router upstream of the link, neither on `victim` nor on
  `attacker`.
- Keep the `/32`: this route is more specific than the one of the network of `victim`, so it wins for
  that single address.
- `RTNETLINK answers: File exists`: the route is already there (`ip route show type blackhole` lists
  it).
- A blackhole drops the packets without a message: from `attacker`, give `nc` a time limit,
  `nc -z -w 3 {victim} {port}`, and read its exit status (`echo $?`).
""").format(victim=d.ips.victim.ip, port=SERVICE_PORT), level=2)
            + hint(tr("""
**Hint 3.** On `provider`:

```
ip route add blackhole {victim}/32
ip route show type blackhole
```

then on `attacker`:

```
nc -z -w 3 {victim} {port} && echo reachable || echo dropped
```
""").format(victim=d.ips.victim.ip, port=SERVICE_PORT), level=3)
            + instructor(tr("""
**Solution.** On `provider`: `ip route add blackhole {victim}/32`. The grader checks the blackhole
route is present on `provider` and that `victim` can no longer be reached from the `lan` network. In a real
network this is triggered by a BGP announcement with a blackhole community (RTBH).
""").format(victim=d.ips.victim.ip)),
        )
        victim_dropped = not dos.served(victim_out, label="VICTIM", need=1)
        self.add_grade_element(title=no_tr("blackhole_route"), max_grade=6, grade_part=part6,
                               grade=6 * int(blackhole),
                               description=tr("a blackhole route for the victim on the provider"))
        self.add_grade_element(title=no_tr("victim_traffic_dropped"), max_grade=6, grade_part=part6,
                               grade=6 * int(blackhole and victim_dropped),
                               description=tr("traffic to the victim is dropped at the provider"))

        # --- part 7: the quiz ---
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — Which mitigation, and where"))
        quiz_answers = {"q_syn": "syncookies", "q_synproxy": "firewall", "q_slow": "timeouts",
                        "q_ampl": "open_resolver", "q_rrl": "dns_server", "q_rtbh": "upstream"}
        q7 = self.question_form(
            section=self.section(0),
            title=tr("Match each attack to its mitigation"),
            hash="da7be98d0f9505b5",
            description=tr("""
Each line pairs an attack or a tool with the layer it belongs to (section @@ref:quiz@@).

**Questions.**

- a SYN flood from spoofed sources is best absorbed at the host by @@{q_syn:>SYN cookies>>>syncookies|a smaller MTU>>>mtu|disabling ICMP>>>icmp}@@
- `synproxy` and per-source `ct count` act at the @@{q_synproxy:>stateful firewall>>>firewall|physical layer>>>physical|DNS server>>>dns}@@
- slowloris is defeated mainly by @@{q_slow:>short timeouts and a per-IP connection limit>>>timeouts|a faster CPU>>>cpu|SYN cookies>>>syncookies}@@
- DNS amplification is made possible by @@{q_ampl:>an open recursive resolver>>>open_resolver|a closed firewall>>>firewall|a small TTL>>>ttl}@@
- Response Rate Limiting (RRL) is configured on the @@{q_rrl:>authoritative/recursive DNS server>>>dns_server|client>>>client|switch>>>switch}@@
- a remote-triggered black hole (RTBH) drops the flood at the @@{q_rtbh:>upstream provider's routers>>>upstream|victim's application>>>application|local switch>>>switch}@@
""")
            + hint(tr("""
**Hint 1.** Section @@ref:quiz@@ sums up the layers; each line of the form also has its own section:
@@ref:syn@@, @@ref:synproxy@@ and @@ref:conn@@, @@ref:slow@@, @@ref:ampl@@ (two lines), @@ref:rtbh@@.
"""))
            + hint(tr("""
**Hint 2.**

- For each line, ask what runs out during the attack (half-open connections, connection slots, the
  bandwidth of a link), then who can still act on it.
- For a tool, remember on which machine and in which program you configured it in parts 1 to 6.
- A protection placed after the point that saturates cannot help: this decides the last line.
"""), level=2)
            + hint(tr("""
**Hint 3.** Where to read each line, in the order of the form:

- first line: what a server does to keep no state for a SYN, second paragraph of section @@ref:syn@@;
- second line: the command that loaded the rules of parts 2 and 3, and what that command configures;
- third line: the two defences listed in section @@ref:slow@@;
- fourth line: the first of the "two things" of section @@ref:ampl@@;
- fifth line: the program whose options hold `rate-limit`, same section;
- last line: the machine where the route of part 6 is, and who runs it, section @@ref:rtbh@@.
"""), level=3)
            + instructor(tr("""
**Solution.** SYN cookies (host); a stateful firewall; short timeouts and a per-IP connection
limit; an open recursive resolver; the DNS server; the upstream provider's routers.
""")),
            cheat_answers={"final": quiz_answers, "solve_part7": quiz_answers},
        )
        for i, (field, right) in enumerate(quiz_answers.items()):
            self.add_grade_element(title=no_tr(f"quiz_{field}"), max_grade=2, grade_part=part7,
                                   grade=2 * int(_norm(q7.get(field)) == right),
                                   description=tr("quiz: {field}").format(field=field))

        # --- bonus ---
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — Rate-limit a ping flood"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: tame an ICMP flood with nftables"),
            hash="f9300d428cfdf489",
            description=tr("""
A **ping flood** sends ICMP echo-requests as fast as possible. On `target1` ({ip}), add an nftables
rule that accepts at most **{rate} echo-requests per second** and drops the excess (section
@@ref:ratelimit@@):

```
icmp type echo-request limit rate {rate}/second accept;
icmp type echo-request drop;
```
""").format(ip=d.ips.target1.ip, rate=ICMP_RATE)
            + hint(tr("""
**Hint 1.** The two rules are explained in section @@ref:ratelimit@@; the table and the chain that
must hold them look like those of section @@ref:conn@@.
"""))
            + hint(tr("""
**Hint 2.**

- The rules only act in a chain attached to the traffic received:
  `type filter hook input priority filter`.
- Both rules are needed, in this order: the first one accepts what is under the rate, the excess goes on
  to the second one. Without the `drop`, everything is still answered.
- Test from `attacker` with `ping -c 100 -i 0.01 {ip}`: the summary must show far fewer packets received
  than sent, while a normal `ping` (one per second) loses nothing.
""").format(ip=d.ips.target1.ip), level=2)
            + hint(tr("""
**Hint 3.** On `target1`, a file `/etc/nftables.conf`:

```
{rules}```

loaded and read again:

```
nft -f /etc/nftables.conf
nft list ruleset
```

then on `attacker`:

```
ping -q -c 100 -i 0.01 {ip}
```
""").format(rules=dos.icmp_limit_ruleset(ICMP_RATE), ip=d.ips.target1.ip), level=3)
            + instructor(tr("""
**Solution.** On `target1`, load an `inet` input chain with `icmp type echo-request limit rate
{rate}/second accept` followed by `icmp type echo-request drop`. The grader sends {count}
echo-requests as fast as it can and checks that far fewer than {count} are answered (the rule caps
them).
""").format(rate=ICMP_RATE, count=ICMP_COUNT)),
        )
        received, transmitted = dos.parse_ping_replies(icmp_out)
        flood_capped = transmitted > 0 and received <= max(ICMP_RATE * 3, transmitted // 2)
        self.add_grade_element(title=no_tr("icmp_limit_configured"), max_grade=3, grade_part=bonus,
                               bonus=True, grade=3 * int(icmp_present),
                               description=tr("an nftables ICMP rate limit on target1"))
        self.add_grade_element(title=no_tr("icmp_flood_capped"), max_grade=3, grade_part=bonus,
                               bonus=True, grade=3 * int(icmp_present and flood_capped),
                               description=tr("the ping flood is rate-limited on target1"))


_TRANSLATIONS = {'fr': {
    "Denial of service: capped attacks and their mitigations": "Déni de service : attaques bridées et leurs parades",
    "Part 1: enable SYN cookies on target1.": "Partie 1 : activer les SYN cookies sur target1.",
    "Part 2: synproxy in front of target2.": "Partie 2 : synproxy devant target2.",
    "Part 3: per-source connection limit on target3.": "Partie 3 : limite de connexions par source sur target3.",
    "Part 4: nginx timeouts and limit_conn on target4.": "Partie 4 : délais d'attente de nginx et limit_conn sur target4.",
    "Part 5: close recursion and add RRL on the resolver target5.": "Partie 5 : fermer la récursion et ajouter le RRL sur le résolveur target5.",
    "Part 6: blackhole the victim on the provider.": "Partie 6 : mettre la victime en trou noir chez le fournisseur.",
    "Part 7: the quiz form (answers filled).": "Partie 7 : le formulaire du quiz (réponses remplies).",
    "Bonus: nftables ICMP rate limit on target1.": "Bonus : limitation de débit ICMP par nftables sur target1.",
    "Reference solution: every part and the bonus, both forms filled.": "Solution de référence : toutes les parties et le bonus, les deux formulaires remplis.",
    "**Contents**\n": """**Sommaire**
""",
    "What a denial of service is": "Ce qu'est un déni de service",
    """
A **denial of service** (DoS) makes a service unavailable to its legitimate users. The families
seen in this lab:

- **volumetric / flooding**: send so many packets that a resource runs out — the SYN backlog of a
  server (section @@ref:syn@@), the connection slots of a web server (section @@ref:slow@@), the
  bandwidth of a link;
- **reflection / amplification**: send a small spoofed request to a third party that answers a
  much larger reply to the victim (section @@ref:ampl@@);
- **resource exhaustion at the application**: a slow attack that holds connections open with almost
  no traffic (section @@ref:slow@@).

Every attack in this lab is **capped**: the floods send a bounded number of packets at a fixed
rate, well below what the lab's links carry, so nothing leaves the lab. The lesson is **defence in
depth**: each layer — the host, a stateful firewall, the application, the upstream provider — has
its own mitigation, and no single one covers every attack (section @@ref:quiz@@).
""": """
Un **déni de service** (DoS, *denial of service*) rend un service indisponible pour ses utilisateurs
légitimes. Les familles vues dans ce TP :

- **volumétrique / inondation** (*flooding*) : envoyer tant de paquets qu'une ressource s'épuise — le
  backlog SYN d'un serveur (section @@ref:syn@@), les emplacements de connexion d'un serveur web
  (section @@ref:slow@@), la bande passante d'un lien ;
- **réflexion / amplification** : envoyer à un tiers une petite requête dont l'adresse source est
  usurpée, et ce tiers répond à la victime par une réponse bien plus grosse (section @@ref:ampl@@) ;
- **épuisement des ressources de l'application** : une attaque lente qui garde des connexions ouvertes
  avec presque aucun trafic (section @@ref:slow@@).

Toutes les attaques de ce TP sont **bridées** : les inondations envoient un nombre borné de paquets à
un rythme fixe, bien en dessous de ce que transportent les liens du TP, si bien que rien ne sort du
TP. La leçon est la **défense en profondeur** : chaque couche — l'hôte, un pare-feu à états,
l'application, le fournisseur en amont — a sa propre parade, et aucune ne couvre à elle seule toutes
les attaques (section @@ref:quiz@@).
""",
    "SYN flood and SYN cookies": "Inondation SYN et SYN cookies",
    """
A TCP handshake is SYN → SYN-ACK → ACK. Between the SYN-ACK and the ACK the connection is
**half-open** and sits in the kernel's **SYN backlog** (`net.ipv4.tcp_max_syn_backlog`). A **SYN
flood** sends many SYNs from **spoofed** source addresses: the SYN-ACKs go nowhere, no ACK comes
back, the half-open entries pile up, the backlog fills and legitimate SYNs are dropped.

**SYN cookies** (`net.ipv4.tcp_syncookies`) remove the need for a backlog entry: the server encodes
the connection state in the sequence number of the SYN-ACK and allocates nothing until a valid ACK
comes back. With cookies on, a SYN flood no longer blocks new connections. Read and set them with
`sysctl net.ipv4.tcp_syncookies`. `sysctl -w` changes the running kernel only: a file of `/etc/sysctl.d/`
keeps the value after a reboot (Debian 13 no longer reads `/etc/sysctl.conf` at boot).
""": """
La poignée de main TCP enchaîne SYN → SYN-ACK → ACK. Entre le SYN-ACK et l'ACK, la connexion est
**semi-ouverte** et attend dans le **backlog SYN** du noyau (`net.ipv4.tcp_max_syn_backlog`). Une
**inondation SYN** (*SYN flood*) envoie de nombreux SYN depuis des adresses source **usurpées** : les
SYN-ACK partent dans le vide, aucun ACK ne revient, les entrées semi-ouvertes s'accumulent, le
backlog se remplit et les SYN légitimes sont détruits.

Les **SYN cookies** (`net.ipv4.tcp_syncookies`) rendent inutile l'entrée dans le backlog : le serveur
code l'état de la connexion dans le numéro de séquence du SYN-ACK et n'alloue rien tant qu'un ACK
valide n'est pas revenu. Avec les cookies activés, une inondation SYN ne bloque plus les nouvelles
connexions. Lisez-les et réglez-les avec `sysctl net.ipv4.tcp_syncookies`. `sysctl -w` ne change que le noyau en
cours : un fichier de `/etc/sysctl.d/` conserve la valeur après un redémarrage (Debian 13 ne lit plus
`/etc/sysctl.conf` au démarrage).
""",
    "Validating SYNs at the firewall: synproxy": "Valider les SYN au pare-feu : synproxy",
    """
`synproxy` is an nftables / conntrack feature that answers the handshake **at the firewall** and
only hands a fully established connection to the stack. New SYNs to the protected port are left
untracked in a `prerouting` chain of priority `raw`, and an `input` rule runs `synproxy` on the
untracked / invalid packets (the table is named `synp`, not `synproxy`, which is a reserved
keyword):

```
table ip synp {
    chain prerouting {
        type filter hook prerouting priority raw; policy accept;
        tcp dport 80 tcp flags syn notrack;
    }
    chain input {
        type filter hook input priority filter; policy accept;
        tcp dport 80 ct state invalid,untracked synproxy mss 1460 wscale 7 timestamp sack-perm;
        ct state invalid drop;
    }
}
```

`synproxy` needs three kernel settings: `net.ipv4.tcp_syncookies=1`, `net.ipv4.tcp_timestamps=1` and
`net.netfilter.nf_conntrack_tcp_loose=0`. With the default value of the last one, 1, conntrack takes the
final ACK of the handshake for a packet of a connection already open: it is not `invalid`, `synproxy`
never sees it, and the client is connected, then reset before any data goes through.

`synproxy` protects a server that cannot be changed, and a router can run it for the hosts behind it.
""": """
`synproxy` est une fonction de nftables / conntrack qui répond à la poignée de main **au pare-feu** et
ne remet à la pile réseau qu'une connexion entièrement établie. Les nouveaux SYN vers le port protégé
sont exclus du suivi de connexions dans une chaîne `prerouting` de priorité `raw`, et une règle de la
chaîne `input` applique `synproxy` aux paquets non suivis / invalides (la table s'appelle `synp`, et non
`synproxy`, qui est un mot-clé réservé) :

```
table ip synp {
    chain prerouting {
        type filter hook prerouting priority raw; policy accept;
        tcp dport 80 tcp flags syn notrack;
    }
    chain input {
        type filter hook input priority filter; policy accept;
        tcp dport 80 ct state invalid,untracked synproxy mss 1460 wscale 7 timestamp sack-perm;
        ct state invalid drop;
    }
}
```

`synproxy` exige trois réglages du noyau : `net.ipv4.tcp_syncookies=1`, `net.ipv4.tcp_timestamps=1` et
`net.netfilter.nf_conntrack_tcp_loose=0`. Avec la valeur par défaut du dernier, 1, conntrack prend l'ACK
final de la poignée de main pour un paquet d'une connexion déjà ouverte : il n'est pas `invalid`,
`synproxy` ne le voit jamais, et le client est connecté, puis coupé par un RST avant tout échange de données.

`synproxy` protège un serveur que l'on ne peut pas modifier, et un routeur peut le faire tourner pour les
hôtes situés derrière lui.
""",
    "Connection limits per source": "Limites de connexions par source",
    """
A single source that opens thousands of connections starves a server even without spoofing.
nftables counts the connections of each source with `ct count` inside a **meter** keyed by the
address, and drops the ones above a limit:

```
table inet connlimit {
    chain input {
        type filter hook input priority filter; policy accept;
        ct state new tcp dport 80 meter conns { ip saddr ct count over 10 } drop;
    }
}
```

The limit is **per source** (the `ip saddr` key): one abusive address is capped while the others
keep their own budget. A limit without the `ip saddr` key would count every connection together and
punish the legitimate clients with the attacker.
""": """
Une seule source qui ouvre des milliers de connexions affame un serveur, même sans usurpation.
nftables compte les connexions de chaque source avec `ct count` dans un **meter** indexé par
l'adresse, et détruit celles qui dépassent une limite :

```
table inet connlimit {
    chain input {
        type filter hook input priority filter; policy accept;
        ct state new tcp dport 80 meter conns { ip saddr ct count over 10 } drop;
    }
}
```

La limite est **par source** (la clé `ip saddr`) : une adresse abusive est plafonnée tandis que les
autres gardent leur propre quota. Une limite sans la clé `ip saddr` compterait toutes les connexions
ensemble et punirait les clients légitimes en même temps que l'attaquant.
""",
    "Slow attacks and application timeouts": "Attaques lentes et délais d'attente de l'application",
    """
**Slowloris** opens many connections to a web server and sends the request headers one byte at a
time, never finishing them, holding a worker or a connection slot for each. An event-driven server
such as nginx survives many idle connections, but with a small `worker_connections` a slowloris
still fills them.

Two application-level defences:

- short **timeouts** (`client_header_timeout`, `client_body_timeout`): a connection that does not
  finish its request in a few seconds is closed, so a slow client cannot hold a slot;
- a **per-IP connection limit** (`limit_conn`), which caps how many connections one address may
  hold at once:

```
http {
    client_header_timeout 5s;
    client_body_timeout 5s;
    limit_conn_zone $binary_remote_addr zone=perip:10m;
    limit_conn perip 10;
}
```
""": """
**Slowloris** ouvre de nombreuses connexions vers un serveur web et envoie les en-têtes de la requête
un octet à la fois, sans jamais les terminer, en occupant un worker ou un emplacement de connexion
pour chacune. Un serveur événementiel comme nginx supporte de nombreuses connexions inactives, mais
avec une petite valeur de `worker_connections`, un slowloris finit quand même par les remplir.

Deux défenses au niveau de l'application :

- des **délais d'attente** courts (`client_header_timeout`, `client_body_timeout`) : une connexion qui
  ne termine pas sa requête en quelques secondes est fermée, si bien qu'un client lent ne peut pas
  garder un emplacement ;
- une **limite de connexions par IP** (`limit_conn`), qui plafonne le nombre de connexions qu'une
  adresse peut tenir à la fois :

```
http {
    client_header_timeout 5s;
    client_body_timeout 5s;
    limit_conn_zone $binary_remote_addr zone=perip:10m;
    limit_conn perip 10;
}
```
""",
    "DNS amplification and resolver hardening": "Amplification DNS et durcissement du résolveur",
    """
A small DNS query can draw a large answer — a `TXT` record of a few thousand bytes, a `DNSKEY`, an
`ANY`. An attacker spoofs the victim's address as the source of the query, and the resolver sends
the large answer **to the victim**: a small packet becomes a flood. The **amplification factor** is
the response size divided by the query size.

Two things make a resolver dangerous: it is an **open recursive resolver** (it answers recursive
queries for anyone), and it serves large records. Mitigations:

- **close recursion** to outsiders (`recursion no;`, or `allow-recursion` to the local network): an
  authoritative server should not recurse for strangers;
- **Response Rate Limiting** (RRL): bind9 limits how many identical answers it sends to a given
  client per second, so a reflected flood is throttled:

```
options {
    recursion no;
    rate-limit { responses-per-second 5; };
};
```
""": """
Une petite requête DNS peut provoquer une grosse réponse — un enregistrement `TXT` de quelques milliers
d'octets, un `DNSKEY`, un `ANY`. Un attaquant usurpe l'adresse de la victime, qu'il met comme source de
la requête, et le résolveur envoie la grosse réponse **à la victime** : un petit paquet devient une
inondation. Le **facteur d'amplification** est la taille de la réponse divisée par celle de la
requête.

Deux choses rendent un résolveur dangereux : c'est un **résolveur récursif ouvert** (il répond aux
requêtes récursives de n'importe qui), et il sert de gros enregistrements.
Parades :

- **fermer la récursion** aux clients extérieurs (`recursion no;`, ou `allow-recursion` limité au
  réseau local) : un serveur autoritatif n'a pas à faire de récursion pour des inconnus ;
- **Response Rate Limiting** (RRL, limitation du débit des réponses) : bind9 limite le nombre de
  réponses identiques qu'il envoie par seconde à un client donné, si bien qu'une inondation réfléchie
  est freinée :

```
options {
    recursion no;
    rate-limit { responses-per-second 5; };
};
```
""",
    "Upstream mitigation: blackholing and RTBH": "Parade en amont : mise en trou noir et RTBH",
    """
When a flood saturates the link to one host, no defence **on** the host helps — the packets already
fill the pipe upstream. The operator then **blackholes** the victim: a route that drops every packet
to the victim's address, installed on the provider's router, so the flood is dropped before it
reaches the saturated link. On Linux:

```
ip route add blackhole 203.0.113.7/32
```

This **sacrifices the victim** (it is now unreachable) to protect the rest of the network. In a real
network the customer triggers it automatically by announcing the victim's `/32` to the provider over
BGP with an agreed **blackhole community** (RTBH — remote-triggered black hole), and the provider's
routers set the route themselves.
""": """
Quand une inondation sature le lien vers un hôte, aucune défense **sur** l'hôte n'aide — les paquets
remplissent déjà le tuyau en amont. L'opérateur procède alors à la **mise en trou noir**
(*blackholing*) de la victime : une route qui détruit tous les paquets à destination de l'adresse de la victime,
installée sur le routeur du fournisseur, si bien que l'inondation est détruite avant d'atteindre le
lien saturé. Sous Linux :

```
ip route add blackhole 203.0.113.7/32
```

Cela **sacrifie la victime** (elle devient injoignable) pour protéger le reste du réseau. Dans un vrai
réseau, le client le déclenche automatiquement en annonçant le `/32` de la victime au fournisseur en
BGP avec une **communauté blackhole** convenue (RTBH — *remote-triggered black hole*, trou noir
déclenché à distance), et les routeurs du fournisseur posent la route eux-mêmes.
""",
    "Rate limiting at the firewall": "Limitation de débit au pare-feu",
    """
nftables can cap the rate of any traffic with `limit rate`: the packets under the rate are accepted,
the excess is dropped. It tames a flood of ICMP echo-requests (a "ping flood") or of any single
packet type:

```
icmp type echo-request limit rate 10/second accept;
icmp type echo-request drop;
```
""": """
nftables peut plafonner le débit de n'importe quel trafic avec `limit rate` : les paquets sous le
débit fixé sont acceptés, l'excédent est détruit. Cela dompte une inondation d'echo-request ICMP (un
« ping flood ») ou de n'importe quel type de paquet :

```
icmp type echo-request limit rate 10/second accept;
icmp type echo-request drop;
```
""",
    "Which mitigation, and where": "Quelle parade, et où",
    """
No single mitigation covers every attack: SYN cookies and synproxy protect the handshake at the
host and at a stateful firewall, `limit_conn` and timeouts protect the application, closing
recursion and RRL protect a DNS resolver, and blackholing / RTBH is the only answer to a flood that
already saturates the upstream link. The last part of the lab asks you to match each attack to its
layer.
""": """
Aucune parade ne couvre à elle seule toutes les attaques : les SYN cookies et synproxy protègent la
poignée de main sur l'hôte et sur un pare-feu à états, `limit_conn` et les délais d'attente
protègent l'application, la fermeture de la récursion et le RRL protègent un résolveur DNS, et la
mise en trou noir / le RTBH est la seule réponse à une inondation qui sature déjà le lien amont. La
dernière partie du TP vous demande d'associer chaque attaque à sa couche.
""",
    "part {n}": "partie {n}",
    "part 1 + bonus": "partie 1 + bonus",
    "router": "routeur",
    "your console": "votre console",
    "How the lab works": "Fonctionnement du TP",
    """
Read the **Informations** tab for the theory. You work from the **`attacker`** console; each part
targets one machine. The machines of your instance:

| machine | address | service | part |
|---------|---------|---------|------|
{machines}
`attacker` can reach every target and the `victim` (through `provider`). The grader runs each capped
attack itself from a hidden machine and checks whether a legitimate client is still served, so a
part scores only once its mitigation is really in place.
""": """
Lisez l'onglet **Informations** pour la théorie. Vous travaillez depuis la console **`attacker`** ;
chaque partie vise une machine. Les machines de votre instance :

| machine | adresse | service | partie |
|---------|---------|---------|------|
{machines}
`attacker` peut joindre toutes les cibles et la machine `victim` (en passant par `provider`).
L'évaluation lance elle-même chaque attaque bridée depuis une machine cachée et vérifie si un client
légitime est encore servi : une partie ne rapporte ses points qu'une fois sa parade réellement en
place.
""",
    """
**For the instructor.** The states `solve_part1`..`solve_part7`, `solve_bonus` and `final` apply the
solutions and fill the two forms. The hidden `probe` launches the floods (SYN with `hping3
--rand-source`, a held-connection flood with `nc`, slowloris, a DNS query flood, a capped ping
flood) and a legitimate connect from a second source (`probe2`). An element scores on the
configuration read on the real target AND the legitimate client surviving; an untouched project
scores 0.
""": """
**Pour l'enseignant.** Les états `solve_part1`..`solve_part7`, `solve_bonus` et `final` appliquent les
solutions et remplissent les deux formulaires. La machine cachée `probe` lance les inondations (SYN
avec `hping3
--rand-source`, une inondation de connexions maintenues avec `nc`, slowloris, une inondation de
requêtes DNS, une inondation de ping bridée) et une connexion légitime depuis une seconde source
(`probe2`). Un élément rapporte ses points sur la configuration lue sur la vraie cible ET la survie du
client légitime ; un projet intact obtient 0.
""",
    "Part 1 — SYN flood and SYN cookies": "Partie 1 — Inondation SYN et SYN cookies",
    "Absorb a SYN flood": "Absorber une inondation SYN",
    """
`target1` ({ip}) runs a TCP service on port {port}; SYN cookies are **off** and its SYN backlog is
small. From `attacker`, flood it and watch the service fail, then enable SYN cookies on `target1`
and watch it recover.

- flood: `hping3 -S -p {port} --rand-source -i u200 {ip}` (stop it with Ctrl-C);
- watch the backlog on `target1`: `ss -tn state syn-recv | wc -l`;
- the fix on `target1`: `sysctl -w net.ipv4.tcp_syncookies=1`.

Section @@ref:syn@@.
""": """
`target1` ({ip}) fait tourner un service TCP sur le port {port} ; les SYN cookies sont **désactivés**
et son backlog SYN est petit. Depuis `attacker`, inondez-le et regardez le service tomber, puis
activez les SYN cookies sur `target1` et regardez-le se rétablir.

- inondation : `hping3 -S -p {port} --rand-source -i u200 {ip}` (arrêtez-la avec Ctrl-C) ;
- surveiller le backlog sur `target1` : `ss -tn state syn-recv | wc -l` ;
- la correction sur `target1` : `sysctl -w net.ipv4.tcp_syncookies=1`.

Section @@ref:syn@@.
""",
    """
**Hint 1.** How the flood fills the backlog, and what `net.ipv4.tcp_syncookies` changes, is in
section @@ref:syn@@; `sysctl`, without `-w`, reads a value.
""": """
**Indice 1.** La façon dont le flot remplit la file des SYN et ce que change `net.ipv4.tcp_syncookies`
sont dans la section @@ref:syn@@ ; `sysctl`, sans `-w`, lit une valeur.
""",
    """
**Hint 2.**

- Use two terminals on `attacker`: the flood runs in the first one, and in the second one you test the
  service like a legitimate client, `nc -z -w 3 {ip} {port} && echo served`.
- The setting is made on `target1`, not on `attacker`. `sysctl net.ipv4.tcp_syncookies` must then answer
  `1`, and `served` must appear **while the flood is still running**.
- `ss` displays a header line, which `wc -l` counts too: `1` means that no connection is half-open.
- `sysctl -w` is lost at the next boot: write the setting in a file of `/etc/sysctl.d/` as well.
""": """
**Indice 2.**

- Prenez deux terminaux sur `attacker` : le flot tourne dans le premier, et dans le second vous testez
  le service comme un client légitime, `nc -z -w 3 {ip} {port} && echo served`.
- Le réglage se fait sur `target1`, pas sur `attacker`. `sysctl net.ipv4.tcp_syncookies` doit ensuite
  répondre `1`, et `served` doit apparaître **alors que le flot tourne encore**.
- `ss` affiche une ligne d'en-tête, que `wc -l` compte aussi : `1` veut dire qu'aucune connexion n'est à
  demi ouverte.
- `sysctl -w` est perdu au redémarrage suivant : écrivez aussi le réglage dans un fichier de
  `/etc/sysctl.d/`.
""",
    """
**Hint 3.** On `target1`:

```
sysctl -w net.ipv4.tcp_syncookies=1
echo 'net.ipv4.tcp_syncookies = 1' > /etc/sysctl.d/90-syncookies.conf
```

then on `attacker`, during the flood of the statement:

```
nc -z -w 3 {ip} {port} && echo served
```
""": """
**Indice 3.** Sur `target1` :

```
sysctl -w net.ipv4.tcp_syncookies=1
echo 'net.ipv4.tcp_syncookies = 1' > /etc/sysctl.d/90-syncookies.conf
```

puis sur `attacker`, pendant le flot de l'énoncé :

```
nc -z -w 3 {ip} {port} && echo served
```
""",
    """
**Solution.** On `target1`: `sysctl -w net.ipv4.tcp_syncookies=1` (persist it in a file of
`/etc/sysctl.d/`). The grader floods `target1` with spoofed SYNs and checks that a legitimate
connect still completes: it does once cookies are on.
""": """
**Solution.** Sur `target1` : `sysctl -w net.ipv4.tcp_syncookies=1` (à rendre permanent dans un fichier
de `/etc/sysctl.d/`). L'évaluation inonde `target1` de SYN usurpés et vérifie qu'une connexion
légitime aboutit encore : c'est le cas une fois les cookies activés.
""",
    "SYN cookies enabled on target1": "SYN cookies activés sur target1",
    "target1 still serves clients under the SYN flood": "target1 sert encore les clients sous l'inondation SYN",
    "Part 2 — nftables synproxy": "Partie 2 — synproxy de nftables",
    "Put synproxy in front of target2": "Placer synproxy devant target2",
    """
`target2` ({ip}) runs the same TCP service on port {port}, again with SYN cookies off. This time,
defend it with **synproxy** at its own nftables firewall, so the handshake is validated before the
stack sees a connection.

Write the ruleset of section @@ref:synproxy@@, load it with `nft -f`, and set the three kernel settings
that synproxy needs: `net.ipv4.tcp_syncookies=1`, `net.ipv4.tcp_timestamps=1` and
`net.netfilter.nf_conntrack_tcp_loose=0`. During a flood of `target2`, a whole request from `attacker`
must still get its answer: `curl -m 3 http://{ip}:{port}/`.

Section @@ref:synproxy@@.
""": """
`target2` ({ip}) fait tourner le même service TCP sur le port {port}, là encore avec les SYN cookies
désactivés. Cette fois, défendez-le avec **synproxy** dans son propre pare-feu nftables, pour que la
poignée de main soit validée avant que la pile réseau ne voie une connexion.

Écrivez le jeu de règles de la section @@ref:synproxy@@, chargez-le avec `nft -f`, et faites les trois
réglages du noyau dont synproxy a besoin : `net.ipv4.tcp_syncookies=1`, `net.ipv4.tcp_timestamps=1` et
`net.netfilter.nf_conntrack_tcp_loose=0`. Pendant un flot vers `target2`, une requête entière depuis
`attacker` doit encore recevoir sa réponse : `curl -m 3 http://{ip}:{port}/`.

Section @@ref:synproxy@@.
""",
    """
**Hint 1.** Section @@ref:synproxy@@ gives the whole ruleset, says what each chain does and names
the three kernel settings it needs.
""": """
**Indice 1.** La section @@ref:synproxy@@ donne tout le jeu de règles, dit ce que fait chaque chaîne
et nomme les trois réglages du noyau dont il a besoin.
""",
    """
**Hint 2.**

- `unexpected synproxy, expecting string or last`: the table bears the reserved name; call it `synp`.
- `nft -f` loads a file whole or not at all: after an error message, nothing of it is in place. Loading
  it twice adds the rules a second time: `nft delete table ip synp` first.
- Two chains are needed: without the `notrack` of `prerouting`, the SYNs are tracked as new connections
  and never match the `synproxy` rule.
- Test from `attacker`, during a flood of `target2`, with `curl`: `nc -z` stops at the handshake, which
  synproxy completes in every case. `curl` ending with `Connection reset by peer`: read
  `net.netfilter.nf_conntrack_tcp_loose` on `target2`.
""": """
**Indice 2.**

- `unexpected synproxy, expecting string or last` : la table porte le nom réservé ; appelez-la `synp`.
- `nft -f` charge un fichier en entier ou pas du tout : après un message d'erreur, rien n'est en place.
  Le charger deux fois ajoute les règles une seconde fois : `nft delete table ip synp` d'abord.
- Il faut les deux chaînes : sans le `notrack` de `prerouting`, les SYN sont suivis comme de nouvelles
  connexions et ne correspondent jamais à la règle `synproxy`.
- Testez depuis `attacker`, pendant un flot vers `target2`, avec `curl` : `nc -z` s'arrête à la poignée
  de main, que synproxy termine dans tous les cas. Si `curl` finit par `Connection reset by peer`, lisez
  `net.netfilter.nf_conntrack_tcp_loose` sur `target2`.
""",
    """
**Hint 3.** On `target2`, two of the settings:

```
sysctl -w net.ipv4.tcp_syncookies=1
sysctl -w net.ipv4.tcp_timestamps=1
```

then a file `/etc/nftables.conf`:

```
{rules}```

loaded and read again, with the third setting:

```
nft -f /etc/nftables.conf
nft list ruleset
sysctl -w net.netfilter.nf_conntrack_tcp_loose=0
```

From `attacker`, `curl -m 3 http://{ip}:{port}/` must get its answer, also during a flood.
""": """
**Indice 3.** Sur `target2`, deux des réglages :

```
sysctl -w net.ipv4.tcp_syncookies=1
sysctl -w net.ipv4.tcp_timestamps=1
```

puis un fichier `/etc/nftables.conf` :

```
{rules}```

chargé et relu, avec le troisième réglage :

```
nft -f /etc/nftables.conf
nft list ruleset
sysctl -w net.netfilter.nf_conntrack_tcp_loose=0
```

Depuis `attacker`, `curl -m 3 http://{ip}:{port}/` doit recevoir sa réponse, aussi pendant un flot.
""",
    """
**Solution.** On `target2`, `sysctl -w net.ipv4.tcp_syncookies=1` and
`net.ipv4.tcp_timestamps=1`, then load the synproxy ruleset of section @@ref:synproxy@@ for port
{port}, then `sysctl -w net.netfilter.nf_conntrack_tcp_loose=0`. The grader floods `target2` and checks
that a legitimate HTTP request still gets its whole answer (without the third setting, every request is
reset although `nc -z` succeeds), and that the ruleset uses `synproxy`.
""": """
**Solution.** Sur `target2`, `sysctl -w net.ipv4.tcp_syncookies=1` et
`net.ipv4.tcp_timestamps=1`, puis chargez le jeu de règles synproxy de la section @@ref:synproxy@@
pour le port {port}, puis `sysctl -w net.netfilter.nf_conntrack_tcp_loose=0`. L'évaluation inonde
`target2` et vérifie qu'une requête HTTP légitime reçoit encore toute sa réponse (sans le troisième
réglage, chaque requête est coupée par un RST alors que `nc -z` réussit), et que le jeu de règles utilise
`synproxy`.
""",
    "a synproxy rule is in place on target2": "une règle synproxy est en place sur target2",
    "target2 still serves clients under the SYN flood": "target2 sert encore les clients sous l'inondation SYN",
    "Part 3 — Connection limits per source": "Partie 3 — Limites de connexions par source",
    "Limit the connections of one source": "Limiter les connexions d'une source",
    """
`target3` ({ip}) accepts and holds TCP connections on port {port}. One source that opens hundreds
of connections starves it. Add an nftables rule that lets each source hold **at most {limit}**
connections at once, dropping the rest (section @@ref:conn@@).

The limit must be **per source** (keyed by `ip saddr`): one abusive address is capped while another
is still served.
""": """
`target3` ({ip}) accepte et maintient des connexions TCP sur le port {port}. Une source qui ouvre des
centaines de connexions l'affame. Ajoutez une règle nftables qui laisse chaque source tenir **au plus
{limit}** connexions à la fois et détruit les autres (section @@ref:conn@@).

La limite doit être **par source** (indexée par `ip saddr`) : une adresse abusive est plafonnée
tandis qu'une autre reste servie.
""",
    """
**Hint 1.** The table with `ct count`, and why its key matters, is in section @@ref:conn@@.
""": """
**Indice 1.** La table avec `ct count`, et l'importance de sa clé, sont dans la section @@ref:conn@@.
""",
    """
**Hint 2.**

- `over {limit}` drops the connection that would be one too many: the first {limit} pass, the next one
  does not.
- To test, open more than {limit} connections from `attacker` and keep them open, then count on
  `target3`: `ss -tn state established | grep -c :{port}`. The dropped ones give no error message: they
  stay in `SYN-SENT` on `attacker` (`ss -tn`).
- Connections that you have just closed still count for about a minute: a second test made at once is
  refused entirely.
- Loading the file twice adds the rule twice: `nft delete table inet connlimit` before a new attempt.
""": """
**Indice 2.**

- `over {limit}` jette la connexion de trop : les {limit} premières passent, pas la suivante.
- Pour tester, ouvrez plus de {limit} connexions depuis `attacker` en les gardant ouvertes, puis comptez
  sur `target3` : `ss -tn state established | grep -c :{port}`. Celles qui sont jetées ne donnent aucun
  message d'erreur : elles restent en `SYN-SENT` sur `attacker` (`ss -tn`).
- Les connexions que vous venez de fermer comptent encore pendant une minute environ : un second essai
  fait aussitôt est refusé en entier.
- Charger le fichier deux fois ajoute la règle deux fois : `nft delete table inet connlimit` avant un
  nouvel essai.
""",
    """
**Hint 3.** On `target3`, a file `/etc/nftables.conf`:

```
{rules}```

then `nft -f /etc/nftables.conf`. To test, on `attacker`:

```
for i in $(seq {more}); do timeout 10 nc -d {ip} {port} >/dev/null & done
sleep 2
ss -tn dst {ip}
```

`ss` must show {limit} lines `ESTAB`, and the others in `SYN-SENT`.
""": """
**Indice 3.** Sur `target3`, un fichier `/etc/nftables.conf` :

```
{rules}```

puis `nft -f /etc/nftables.conf`. Pour tester, sur `attacker` :

```
for i in $(seq {more}); do timeout 10 nc -d {ip} {port} >/dev/null & done
sleep 2
ss -tn dst {ip}
```

`ss` doit montrer {limit} lignes `ESTAB`, et les autres en `SYN-SENT`.
""",
    """
**Solution.** On `target3`, load the per-source `ct count` ruleset of section @@ref:conn@@
(`ct count over {limit}` in a meter keyed by `ip saddr`, port {port}). The grader holds {hold}
connections from one source, then checks that one more from **that** source is refused while one
from **another** source still works.
""": """
**Solution.** Sur `target3`, chargez le jeu de règles `ct count` par source de la section
@@ref:conn@@ (`ct count over {limit}` dans un meter indexé par `ip saddr`, port {port}). L'évaluation
maintient {hold} connexions depuis une source, puis vérifie qu'une connexion de plus depuis
**cette** source est refusée alors qu'une connexion depuis une **autre** source fonctionne encore.
""",
    "a ct count rule is in place on target3": "une règle ct count est en place sur target3",
    "the flooding source is capped, another source is served": "la source qui inonde est plafonnée, une autre source est servie",
    "Part 4 — Slowloris and nginx": "Partie 4 — Slowloris et nginx",
    "Defend nginx against slowloris": "Défendre nginx contre slowloris",
    """
`target4` ({ip}) runs nginx on port {port} with few worker connections. A **slowloris** holds them
all open with half-finished requests and a legitimate `GET` can no longer get through. Harden nginx
with short request timeouts and a per-IP connection limit (section @@ref:slow@@), then reload it
(`nginx -t && nginx -s reload`).
""": """
`target4` ({ip}) fait tourner nginx sur le port {port} avec peu de connexions par worker. Un
**slowloris** les garde toutes ouvertes avec des requêtes à moitié envoyées, et un `GET` légitime ne
passe plus. Durcissez nginx avec des délais d'attente de requête courts et une limite de connexions
par IP (section @@ref:slow@@), puis rechargez-le (`nginx -t && nginx -s reload`).
""",
    """
**Hint 1.** The four directives, and the block they belong to, are in section @@ref:slow@@; the file
is `/etc/nginx/nginx.conf`, where a comment marks the place.
""": """
**Indice 1.** Les quatre directives, et le bloc où elles vont, sont dans la section @@ref:slow@@ ; le
fichier est `/etc/nginx/nginx.conf`, où un commentaire marque l'endroit.
""",
    """
**Hint 2.**

- All four lines go directly in `http {{ … }}`, before `server`. Elsewhere, `nginx -t` answers
  `"limit_conn_zone" directive is not allowed here`.
- `limit_conn` must name the zone that `limit_conn_zone` creates: otherwise
  `zero size shared memory zone`.
- `nginx -t` only checks the file: the running server keeps its old settings until `nginx -s reload`.
- `limit_conn` counts a connection once its request header is complete: it is the timeout that closes
  the unfinished ones. To see it from `attacker`, `time nc -d {ip} {port}` opens a connection and sends
  nothing: nginx closes it after 60 seconds before the change, after 5 seconds with it.
""": """
**Indice 2.**

- Les quatre lignes vont directement dans `http {{ … }}`, avant `server`. Ailleurs, `nginx -t` répond
  `"limit_conn_zone" directive is not allowed here`.
- `limit_conn` doit nommer la zone que crée `limit_conn_zone` : sinon, `zero size shared memory zone`.
- `nginx -t` ne fait que vérifier le fichier : le serveur garde ses anciens réglages jusqu'à
  `nginx -s reload`.
- `limit_conn` ne compte une connexion qu'une fois l'en-tête de sa requête complet : c'est le délai
  d'attente qui ferme celles qui restent inachevées. Pour le voir depuis `attacker`,
  `time nc -d {ip} {port}` ouvre une connexion et n'envoie rien : nginx la ferme au bout de 60 secondes
  avant la modification, de 5 secondes après.
""",
    """
**Hint 3.** On `target4`, in `/etc/nginx/nginx.conf`, inside `http {{ … }}`, in place of the line
`# --- hardening goes here (part 4) ---`:

```
{conf}```

then:

```
nginx -t && nginx -s reload
```

From `attacker`, `curl -sI http://{ip}/` must still answer `HTTP/1.1 200 OK`.
""": """
**Indice 3.** Sur `target4`, dans `/etc/nginx/nginx.conf`, à l'intérieur de `http {{ … }}`, à la place
de la ligne `# --- hardening goes here (part 4) ---` :

```
{conf}```

puis :

```
nginx -t && nginx -s reload
```

Depuis `attacker`, `curl -sI http://{ip}/` doit toujours répondre `HTTP/1.1 200 OK`.
""",
    """
**Solution.** In the `http` block of `/etc/nginx/nginx.conf` on `target4`: `client_header_timeout
{t}s;`, `client_body_timeout {t}s;`, `limit_conn_zone $binary_remote_addr zone=perip:10m;`,
`limit_conn perip {limit};` (section @@ref:slow@@), then `nginx -s reload`. The grader runs a
slowloris from one source and checks a legitimate `GET` from another source still returns 200.
""": """
**Solution.** Dans le bloc `http` de `/etc/nginx/nginx.conf` sur `target4` : `client_header_timeout
{t}s;`, `client_body_timeout {t}s;`, `limit_conn_zone $binary_remote_addr zone=perip:10m;`,
`limit_conn perip {limit};` (section @@ref:slow@@), puis `nginx -s reload`. L'évaluation lance un
slowloris depuis une source et vérifie qu'un `GET` légitime depuis une autre source renvoie encore
200.
""",
    "short client header/body timeouts on nginx": "délais d'attente courts pour l'en-tête et le corps des requêtes, sur nginx",
    "a per-IP limit_conn on nginx": "un limit_conn par IP sur nginx",
    "nginx drops the stalled slowloris connections": "nginx coupe les connexions slowloris en suspens",
    "Part 5 — DNS amplification and RRL": "Partie 5 — Amplification DNS et RRL",
    "Measure and mitigate DNS amplification": "Mesurer et contrer l'amplification DNS",
    """
`target5` ({ip}) is an **open recursive resolver** that also serves a large `TXT` record. A small
query draws a large answer — the seed of a reflection attack. From `attacker`, measure it:

```
dig +bufsize=4096 @{ip} {name} TXT
```

and read the `;; MSG SIZE  rcvd:` line. Then harden `target5`: **close recursion** to outsiders
and add **Response Rate Limiting** (section @@ref:ampl@@), and reload bind9
(`rndc reload`).
""": """
`target5` ({ip}) est un **résolveur récursif ouvert** qui sert aussi un gros enregistrement `TXT`.
Une petite requête provoque une grosse réponse — le point de départ d'une attaque par réflexion. Depuis
`attacker`, mesurez-la :

```
dig +bufsize=4096 @{ip} {name} TXT
```

et lisez la ligne `;; MSG SIZE  rcvd:`. Durcissez ensuite `target5` : **fermez la récursion** aux
clients extérieurs et ajoutez le **Response Rate Limiting** (section @@ref:ampl@@), puis rechargez
bind9 (`rndc reload`).
""",
    """
**Hint 1.** What makes a resolver dangerous, and the two mitigations with their syntax, are in
section @@ref:ampl@@; the options of bind9 are in `/etc/bind/named.conf.options` on `target5`.
""": """
**Indice 1.** Ce qui rend un résolveur dangereux, et les deux parades avec leur syntaxe, sont dans la
section @@ref:ampl@@ ; les options de bind9 sont dans `/etc/bind/named.conf.options` sur `target5`.
""",
    """
**Hint 2.**

- Change the `options` block that is already in the file; a second one gives `'options' redefined`.
  `recursion yes;` becomes `no`, the line `allow-recursion {{ any; }};` goes away.
- `unknown option 'rate-limit'`: it is written outside `options`, it must be inside.
- Run `named-checkconf` before `rndc reload`: it names the line of an error, and says nothing when the
  file is right.
- Check from `attacker`: `dig @{ip} www.example.com` must show `status: REFUSED` (`SERVFAIL`: the
  resolver still tries to look for the answer), while `{name}` is still answered (the zone stays
  authoritative).
""": """
**Indice 2.**

- Modifiez le bloc `options` déjà présent dans le fichier ; un second donne `'options' redefined`.
  `recursion yes;` devient `no`, la ligne `allow-recursion {{ any; }};` disparaît.
- `unknown option 'rate-limit'` : elle est écrite hors de `options`, elle doit être dedans.
- Lancez `named-checkconf` avant `rndc reload` : il nomme la ligne d'une erreur, et ne dit rien quand le
  fichier est correct.
- Vérifiez depuis `attacker` : `dig @{ip} www.example.com` doit montrer `status: REFUSED` (`SERVFAIL` :
  le résolveur essaie encore de chercher la réponse), alors que `{name}` reçoit toujours sa réponse (la
  zone fait toujours autorité).
""",
    """
**Hint 3.** On `target5`, the whole file `/etc/bind/named.conf.options`:

```
{conf}```

then:

```
named-checkconf && rndc reload
```

and on `attacker`:

```
dig @{ip} www.example.com | grep status
```
""": """
**Indice 3.** Sur `target5`, le fichier `/etc/bind/named.conf.options` en entier :

```
{conf}```

puis :

```
named-checkconf && rndc reload
```

et sur `attacker` :

```
dig @{ip} www.example.com | grep status
```
""",
    """
**Solution.** The big `TXT` answer is about {size} bytes for a ~50-byte query (factor ~{factor}).
On `target5`, set `recursion no;` and a `rate-limit {{ responses-per-second 5; }}` block in
`named.conf.options` (section @@ref:ampl@@), then `rndc reload`. The grader checks: a recursive
query for an outside name is now `REFUSED`; `responses-per-second` rate limiting is configured; and
the reported size is in the right range.
""": """
**Solution.** La grosse réponse `TXT` fait environ {size} octets pour une requête d'environ 50 octets
(facteur d'environ {factor}). Sur `target5`, mettez `recursion no;` et un bloc
`rate-limit {{ responses-per-second 5; }}` dans `named.conf.options` (section @@ref:ampl@@), puis
`rndc reload`. L'évaluation vérifie qu'une requête récursive pour un nom extérieur reçoit désormais
`REFUSED`, qu'une limitation de débit `responses-per-second` est configurée, et que la taille donnée
est dans le bon intervalle.
""",
    """
**Question.**

- response size reported by `dig`, in bytes: @@{rcvd:[0-9]+}@@
""": """
**Question.**

- taille de la réponse indiquée par `dig`, en octets : @@{rcvd:[0-9]+}@@
""",
    """
**Hint 1.** The number is on the last line of the output of the `dig` command of the statement,
`;; MSG SIZE  rcvd:`. The hardening does not change it: the command may be run again at any time.
""": """
**Indice 1.** Le nombre est sur la dernière ligne de la sortie de la commande `dig` de l'énoncé,
`;; MSG SIZE  rcvd:`. Le durcissement ne le change pas : la commande peut être relancée à tout moment.
""",
    "the amplification response size was measured": "la taille de la réponse d'amplification a été mesurée",
    "the resolver refuses recursion for outsiders": "le résolveur refuse la récursion aux clients extérieurs",
    "response rate limiting is configured on the resolver": "la limitation du débit des réponses est configurée sur le résolveur",
    "Part 6 — Upstream blackhole": "Partie 6 — Trou noir en amont",
    "Blackhole the victim at the provider": "Mettre la victime en trou noir chez le fournisseur",
    """
`victim` ({victim}) sits behind the router `provider`. A flood from `attacker` reaches it through
`provider`. When a flood saturates the victim's link, the operator **blackholes** it on the
provider's router — a route that drops every packet to the victim, sacrificing it to protect the
rest of the network (section @@ref:rtbh@@).

On `provider`: `ip route add blackhole {victim}/32`. Check from `attacker` that `victim` is no
longer reachable (`nc -z {victim} {port}`).
""": """
`victim` ({victim}) se trouve derrière le routeur `provider`. Une inondation partie d'`attacker`
l'atteint en passant par `provider`. Quand une inondation sature le lien de la victime, l'opérateur
la **met en trou noir** sur le routeur du fournisseur — une route qui détruit tous les paquets à
destination de la victime, en la sacrifiant pour protéger le reste du réseau (section @@ref:rtbh@@).

Sur `provider` : `ip route add blackhole {victim}/32`. Vérifiez depuis `attacker` que `victim` n'est
plus joignable (`nc -z {victim} {port}`).
""",
    """
**Hint 1.** The blackhole route, and what is sacrificed, are in section @@ref:rtbh@@.
""": """
**Indice 1.** La route « trou noir », et ce que l'on sacrifie, sont dans la section @@ref:rtbh@@.
""",
    """
**Hint 2.**

- The command is typed on `provider`, the router upstream of the link, neither on `victim` nor on
  `attacker`.
- Keep the `/32`: this route is more specific than the one of the network of `victim`, so it wins for
  that single address.
- `RTNETLINK answers: File exists`: the route is already there (`ip route show type blackhole` lists
  it).
- A blackhole drops the packets without a message: from `attacker`, give `nc` a time limit,
  `nc -z -w 3 {victim} {port}`, and read its exit status (`echo $?`).
""": """
**Indice 2.**

- La commande se tape sur `provider`, le routeur en amont du lien, ni sur `victim` ni sur `attacker`.
- Gardez le `/32` : cette route est plus précise que celle du réseau de `victim`, elle l'emporte donc
  pour cette seule adresse.
- `RTNETLINK answers: File exists` : la route est déjà là (`ip route show type blackhole` la montre).
- Un trou noir jette les paquets sans message : depuis `attacker`, donnez une limite de temps à `nc`,
  `nc -z -w 3 {victim} {port}`, et lisez son code de retour (`echo $?`).
""",
    """
**Hint 3.** On `provider`:

```
ip route add blackhole {victim}/32
ip route show type blackhole
```

then on `attacker`:

```
nc -z -w 3 {victim} {port} && echo reachable || echo dropped
```
""": """
**Indice 3.** Sur `provider` :

```
ip route add blackhole {victim}/32
ip route show type blackhole
```

puis sur `attacker` :

```
nc -z -w 3 {victim} {port} && echo reachable || echo dropped
```
""",
    """
**Solution.** On `provider`: `ip route add blackhole {victim}/32`. The grader checks the blackhole
route is present on `provider` and that `victim` can no longer be reached from the `lan` network. In a real
network this is triggered by a BGP announcement with a blackhole community (RTBH).
""": """
**Solution.** Sur `provider` : `ip route add blackhole {victim}/32`. L'évaluation vérifie que la
route blackhole est présente sur `provider` et que `victim` n'est plus joignable depuis le réseau `lan`. Dans
un vrai réseau, la mise en trou noir est déclenchée par une annonce BGP portant une communauté blackhole (RTBH).
""",
    "a blackhole route for the victim on the provider": "une route blackhole vers la victime sur le fournisseur",
    "traffic to the victim is dropped at the provider": "le trafic vers la victime est détruit chez le fournisseur",
    "Part 7 — Which mitigation, and where": "Partie 7 — Quelle parade, et où",
    "Match each attack to its mitigation": "Associer chaque attaque à sa parade",
    """
Each line pairs an attack or a tool with the layer it belongs to (section @@ref:quiz@@).

**Questions.**

- a SYN flood from spoofed sources is best absorbed at the host by @@{q_syn:>SYN cookies>>>syncookies|a smaller MTU>>>mtu|disabling ICMP>>>icmp}@@
- `synproxy` and per-source `ct count` act at the @@{q_synproxy:>stateful firewall>>>firewall|physical layer>>>physical|DNS server>>>dns}@@
- slowloris is defeated mainly by @@{q_slow:>short timeouts and a per-IP connection limit>>>timeouts|a faster CPU>>>cpu|SYN cookies>>>syncookies}@@
- DNS amplification is made possible by @@{q_ampl:>an open recursive resolver>>>open_resolver|a closed firewall>>>firewall|a small TTL>>>ttl}@@
- Response Rate Limiting (RRL) is configured on the @@{q_rrl:>authoritative/recursive DNS server>>>dns_server|client>>>client|switch>>>switch}@@
- a remote-triggered black hole (RTBH) drops the flood at the @@{q_rtbh:>upstream provider's routers>>>upstream|victim's application>>>application|local switch>>>switch}@@
""": """
Chaque ligne associe une attaque ou un outil à la couche dont il relève (section @@ref:quiz@@).

**Questions.**

- une inondation SYN depuis des sources usurpées s'absorbe au mieux sur l'hôte par @@{q_syn:>les SYN cookies>>>syncookies|un MTU plus petit>>>mtu|la désactivation d'ICMP>>>icmp}@@
- `synproxy` et le `ct count` par source agissent au niveau @@{q_synproxy:>du pare-feu à états>>>firewall|de la couche physique>>>physical|du serveur DNS>>>dns}@@
- slowloris est surtout mis en échec par @@{q_slow:>des délais d'attente courts et une limite de connexions par IP>>>timeouts|un processeur plus rapide>>>cpu|les SYN cookies>>>syncookies}@@
- l'amplification DNS est rendue possible par @@{q_ampl:>un résolveur récursif ouvert>>>open_resolver|un pare-feu fermé>>>firewall|un TTL court>>>ttl}@@
- le Response Rate Limiting (RRL) se configure sur @@{q_rrl:>le serveur DNS (autoritatif ou récursif)>>>dns_server|le client>>>client|le switch>>>switch}@@
- un trou noir déclenché à distance (RTBH) détruit l'inondation au niveau @@{q_rtbh:>des routeurs du fournisseur en amont>>>upstream|de l'application de la victime>>>application|du switch local>>>switch}@@
""",
    """
**Hint 1.** Section @@ref:quiz@@ sums up the layers; each line of the form also has its own section:
@@ref:syn@@, @@ref:synproxy@@ and @@ref:conn@@, @@ref:slow@@, @@ref:ampl@@ (two lines), @@ref:rtbh@@.
""": """
**Indice 1.** La section @@ref:quiz@@ résume les couches ; chaque ligne du formulaire a aussi sa
section : @@ref:syn@@, @@ref:synproxy@@ et @@ref:conn@@, @@ref:slow@@, @@ref:ampl@@ (deux lignes),
@@ref:rtbh@@.
""",
    """
**Hint 2.**

- For each line, ask what runs out during the attack (half-open connections, connection slots, the
  bandwidth of a link), then who can still act on it.
- For a tool, remember on which machine and in which program you configured it in parts 1 to 6.
- A protection placed after the point that saturates cannot help: this decides the last line.
""": """
**Indice 2.**

- Pour chaque ligne, demandez-vous ce qui s'épuise pendant l'attaque (connexions à demi ouvertes, places
  de connexion, débit d'un lien), puis qui peut encore agir dessus.
- Pour un outil, rappelez-vous sur quelle machine et dans quel programme vous l'avez configuré dans les
  parties 1 à 6.
- Une protection placée après le point saturé ne sert à rien : cela décide de la dernière ligne.
""",
    """
**Hint 3.** Where to read each line, in the order of the form:

- first line: what a server does to keep no state for a SYN, second paragraph of section @@ref:syn@@;
- second line: the command that loaded the rules of parts 2 and 3, and what that command configures;
- third line: the two defences listed in section @@ref:slow@@;
- fourth line: the first of the "two things" of section @@ref:ampl@@;
- fifth line: the program whose options hold `rate-limit`, same section;
- last line: the machine where the route of part 6 is, and who runs it, section @@ref:rtbh@@.
""": """
**Indice 3.** Où lire chaque ligne, dans l'ordre du formulaire :

- première ligne : ce que fait un serveur pour ne garder aucun état pour un SYN, deuxième paragraphe de
  la section @@ref:syn@@ ;
- deuxième ligne : la commande qui a chargé les règles des parties 2 et 3, et ce que cette commande
  configure ;
- troisième ligne : les deux défenses énumérées dans la section @@ref:slow@@ ;
- quatrième ligne : la première des « deux choses » de la section @@ref:ampl@@ ;
- cinquième ligne : le programme dont les options contiennent `rate-limit`, même section ;
- dernière ligne : la machine où se trouve la route de la partie 6, et qui l'exploite, section
  @@ref:rtbh@@.
""",
    """
**Solution.** SYN cookies (host); a stateful firewall; short timeouts and a per-IP connection
limit; an open recursive resolver; the DNS server; the upstream provider's routers.
""": """
**Solution.** Les SYN cookies (hôte) ; un pare-feu à états ; des délais d'attente courts et une
limite de connexions par IP ; un résolveur récursif ouvert ; le serveur DNS ; les routeurs du
fournisseur en amont.
""",
    "quiz: {field}": "quiz : {field}",
    "Bonus — Rate-limit a ping flood": "Bonus — Limiter le débit d'une inondation de ping",
    "Bonus: tame an ICMP flood with nftables": "Bonus : dompter une inondation ICMP avec nftables",
    """
A **ping flood** sends ICMP echo-requests as fast as possible. On `target1` ({ip}), add an nftables
rule that accepts at most **{rate} echo-requests per second** and drops the excess (section
@@ref:ratelimit@@):

```
icmp type echo-request limit rate {rate}/second accept;
icmp type echo-request drop;
```
""": """
Une **inondation de ping** (*ping flood*) envoie des echo-request ICMP aussi vite que possible. Sur
`target1` ({ip}), ajoutez une règle nftables qui accepte au plus **{rate} echo-request par seconde**
et détruit l'excédent (section @@ref:ratelimit@@) :

```
icmp type echo-request limit rate {rate}/second accept;
icmp type echo-request drop;
```
""",
    """
**Hint 1.** The two rules are explained in section @@ref:ratelimit@@; the table and the chain that
must hold them look like those of section @@ref:conn@@.
""": """
**Indice 1.** Les deux règles sont expliquées dans la section @@ref:ratelimit@@ ; la table et la
chaîne qui doivent les contenir ressemblent à celles de la section @@ref:conn@@.
""",
    """
**Hint 2.**

- The rules only act in a chain attached to the traffic received:
  `type filter hook input priority filter`.
- Both rules are needed, in this order: the first one accepts what is under the rate, the excess goes on
  to the second one. Without the `drop`, everything is still answered.
- Test from `attacker` with `ping -c 100 -i 0.01 {ip}`: the summary must show far fewer packets received
  than sent, while a normal `ping` (one per second) loses nothing.
""": """
**Indice 2.**

- Les règles n'agissent que dans une chaîne attachée au trafic reçu :
  `type filter hook input priority filter`.
- Il faut les deux règles, dans cet ordre : la première accepte ce qui est sous le débit, l'excédent
  passe à la seconde. Sans le `drop`, tout reçoit encore une réponse.
- Testez depuis `attacker` avec `ping -c 100 -i 0.01 {ip}` : le résumé doit montrer bien moins de
  paquets reçus qu'envoyés, alors qu'un `ping` normal (un par seconde) ne perd rien.
""",
    """
**Hint 3.** On `target1`, a file `/etc/nftables.conf`:

```
{rules}```

loaded and read again:

```
nft -f /etc/nftables.conf
nft list ruleset
```

then on `attacker`:

```
ping -q -c 100 -i 0.01 {ip}
```
""": """
**Indice 3.** Sur `target1`, un fichier `/etc/nftables.conf` :

```
{rules}```

chargé et relu :

```
nft -f /etc/nftables.conf
nft list ruleset
```

puis sur `attacker` :

```
ping -q -c 100 -i 0.01 {ip}
```
""",
    """
**Solution.** On `target1`, load an `inet` input chain with `icmp type echo-request limit rate
{rate}/second accept` followed by `icmp type echo-request drop`. The grader sends {count}
echo-requests as fast as it can and checks that far fewer than {count} are answered (the rule caps
them).
""": """
**Solution.** Sur `target1`, chargez une chaîne input dans une table `inet` avec `icmp type echo-request limit rate
{rate}/second accept` suivie de `icmp type echo-request drop`. L'évaluation envoie {count}
echo-request aussi vite qu'elle le peut et vérifie que bien moins de {count} reçoivent une réponse
(la règle les plafonne).
""",
    "an nftables ICMP rate limit on target1": "une limitation de débit ICMP par nftables sur target1",
    "the ping flood is rate-limited on target1": "l'inondation de ping est bridée sur target1",
}}
