"""QUIC and HTTP/3: a first connection read in a capture, HTTP/3 with nginx, the HTTPS record of the DNS, a firewall,
connections that change address, Retry, 0-RTT behind a proxy, repairs.

The network ``wan`` plays the Internet: the student's ``client``, a site of somebody else, ``ref`` (``www.news.tp``, no
terminal), and the servers of a company, one per part; ``fw`` is in front of its office network ``corp`` and its workstation
``pc``.  A hidden ``probe`` is the client of the grader.

- ``client``: a page served over HTTP/3 only, a capture that its key log decrypts, two transport parameters of ``ref`` and the
  connection ID it gave itself (part 1); the versions of a server (bonus);
- ``web``: a site from nothing with nginx, over HTTP/3 and HTTP/2, with given limits (part 2); the same with Caddy (bonus);
- ``ns``: three HTTPS records: a service, an alias at the top of the zone, a service on another port (part 3);
- ``fw``: UDP 443 may leave ``corp``, any other UDP is refused at once (part 4);
- ``edge``: connections that survive a change of address with several workers, then several changes in a row (part 5); larger
  UDP buffers (bonus);
- ``gate``: Retry, with a key of its own (part 6);
- ``shop``: 0-RTT accepted in front of an application, which must know it to refuse an order (part 7);
- ``desk``: three sites, one fault each, drawn among five: the port announced by Alt-Svc, a firewall, HTTP/3 switched off, the
  certificate of another site, no QUIC listener (part 8).

``edge`` is a small Debian 13 with a **kernel of its own** (User Mode Linux, ``lib/uml.py``, image ``storage13``): ``quic_bpf``
loads an eBPF program and the buffers are limited by ``net.core.rmem_max``, two things of the kernel that a rootless machine
(Podman) may not change.  The lab is the same with every engine.  ``/shared`` does not exist in that guest.

Points: part 1 = 14, part 2 = 18, part 3 = 8, part 4 = 14, part 5 = 16, part 6 = 10, part 7 = 16, part 8 = 12 (108), bonuses 5
(Caddy), 3 (versions) and 4 (buffers).

Each instance draws (rule 16) the networks and the addresses, the domain, the sentence to find, the limits of ``ref`` and those
to configure, the ports, the number of workers and of changes of address, the size of the buffers, the versions, the names of
the sites of ``desk`` and their faults.

The grading looks at what the servers do: ``probe`` talks to them with ``curl --http3-only`` and ``quic-client``
(``lib/quic_probe.py``, also given to the students), ``pc`` goes through ``fw``, the capture is read with tshark.  Three typed
answers in part 1 (one more in a bonus), no menu.

``final`` (and one ``solve_...`` state per part and per bonus) applies the reference solution; every question ends with its
solution, shown to the instructor only.  The students may start ``edge`` again as it was (``restart_edge``).

Written in English first (``_TRANSLATIONS`` is empty).
"""

import hashlib
import random
import re
import secrets
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import Dict, List

import uml
from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from dns import dig_query, render_zone_file
from http_proxy import http_request
from ips import random_ipv4networks, random_ipv4s
from net_config import set_ip_forward, set_net_config_entry
from quic import (
    alt_svc_offers, capture_summary, file_status_cmd, install_quic_app, install_quic_client, nginx_directive_values,
    nginx_files_status_cmd, parse_alt_svc, parse_file_status, parse_https_rr, parse_tshark_rows, parse_udp_buffers,
    refused_at_once, render_caddyfile, render_fw_ruleset, render_nginx_h3_server, response_of, run_quic_client, strip_comments,
    tshark_quic_cmd, udp_buffers_cmd,
)
from state_helpers import restore_firewall, save_firewall
from static_routes import SYSCTL_FILES_CMD, parse_sysctls
from sysadmin import marked_cmd, parse_marked, same
from tls import generate_ca_pem, generate_server_cert_pem
from wireguard import get_unit_state

default_language = "en"
tr = make_tr(default_language)

title = tr("QUIC and HTTP/3: handshake, encryption, migration, 0-RTT")
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
export_kathara_project = False        # it would show the hidden probe
eval_interval_without_exam_mode = 180
eval_before_exit = True
allow_save_restore = True
allow_user_states = True              # only "Start edge again" (restart_edge)

BASE13 = {"image": sre_docker_image("base13")}
INIT13 = {"image": sre_docker_image("init13"), "privileged": True, "entrypoint": "/sbin/init"}
TOPOLOGY = {
    "wan": {"client": 0, "ref": 0, "web": 0, "ns": 0, "fw": 0, "edge": 0, "gate": 0, "shop": 0, "desk": 0, "probe": 0},
    "corp": {"fw": 1, "pc": 0},
}
# one of the documentation ranges plays the Internet
WAN_NETWORKS = (IPv4Network("192.0.2.0/24"), IPv4Network("198.51.100.0/24"), IPv4Network("203.0.113.0/24"))

NEWS = "www.news.tp"
SSL_DIR = "/etc/nginx/ssl"
CONF_DIR = "/etc/nginx/conf.d"
CA_FILE = "/usr/local/share/ca-certificates/quic-lab-ca.crt"
NFT_CONF = "/etc/nftables.conf"
PCAP = "/shared/quic.pcapng"
KEYLOG = "/shared/quic.keys"
SERVER_ID = "/shared/server-id.txt"
SYSCTL_CONF = "/etc/sysctl.d/60-quic.conf"
RMEM, WMEM = "net.core.rmem_max", "net.core.wmem_max"
MIGRATIONS = 5                        # connections of the probe that change address once
TRIPS = 2                             # connections of the probe that change address several times

# "example" (the course) is in neither of these lists
DOMAINS = ("atlas", "boreal", "cobalt", "ember", "fjord", "garnet", "harbor", "indigo", "jasper", "lagoon", "meadow", "onyx")
SITES = ("wiki", "forum", "photos", "maps", "radio", "library", "tickets", "weather", "museum", "garden")

# the faults of part 8
PORT, FILTER, OFF, NAME, LISTEN = "port", "filter", "off", "name", "listen"
FAULTS = (PORT, FILTER, OFF, NAME, LISTEN)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(kw_only=True, slots=True)
class Data(Data0):
    seed: str
    domain: str
    ca_cert: str
    certs: Dict[str, List[str]]     # full name -> [certificate, key]
    # part 1: the site of somebody else
    sentence: str
    ref_streams: int
    ref_idle: int                   # seconds
    # part 2
    web_streams: int
    web_idle: int                   # seconds
    web_age: int                    # seconds
    # part 3
    beta_port: int
    # part 4
    other_port: int                 # UDP, where ref listens too
    # part 5
    workers: int
    changes: int
    # part 7
    app_port: int
    # part 8
    sites: List[str]
    faults: List[str]
    wrong_port: int
    tool_port: int
    # bonuses
    caddy_port: int
    versions_port: int
    versions: List[str]             # as the server lists them
    version: str                    # the experimental one
    buffer: int                     # MiB
    limit: int                      # bytes

    @classmethod
    def generate(cls):
        rnd = random.SystemRandom()
        # 443, 8080, 8443 and 8444 are in the course or taken
        ports = iter(rnd.sample([p for p in range(8101, 9900) if p not in (8443, 8444)], 5))
        quic_ports = iter(rnd.sample([p for p in range(4401, 4999) if p != 4433], 2))
        # not the defaults of nginx (128 streams; 65 s, 75 s in older versions), nor the same on two servers
        streams = rnd.sample([n for n in range(40, 251) if n not in (100, 128)], 2)
        idle = rnd.sample([n for n in range(20, 91) if n not in (60, 65, 75)], 2)
        domain = f"{rnd.choice(DOMAINS)}.tp"
        sites = rnd.sample(SITES, 3)
        ca_cert, ca_key = generate_ca_pem("QUIC lab CA")
        names = [NEWS, *(f"{name}.{domain}" for name in ("www", "cdn", "portal", "shop", *sites))]
        version = f"0x{rnd.randrange(0x10000000, 0x60000000) & ~0x0F | 0x07:08x}"       # neither reserved nor of the IETF
        reserved = f"0x{''.join(f'{rnd.choice([n for n in range(16) if n not in (1, 2, 3, 4)]):x}a' for _ in range(4))}"
        versions = ["0x00000001", "0x6b3343cf", reserved, version]
        rnd.shuffle(versions)
        data = cls(
            seed=secrets.token_hex(8), domain=domain, ca_cert=ca_cert,
            certs={name: list(generate_server_cert_pem(ca_cert, ca_key, name)) for name in names},
            sentence=" ".join(rnd.sample(WORDS, 4)), ref_streams=streams[0], ref_idle=idle[0],
            web_streams=streams[1], web_idle=idle[1], web_age=3600 * rnd.randrange(2, 23),
            beta_port=next(ports), other_port=next(quic_ports), workers=rnd.randrange(3, 7), changes=rnd.randrange(3, 7),
            app_port=next(ports), sites=sites, faults=rnd.sample(FAULTS, 3), wrong_port=next(ports), tool_port=next(ports),
            caddy_port=next(ports), versions_port=next(quic_ports), versions=versions, version=version,
            buffer=rnd.randrange(3, 7), limit=rnd.choice([n for n in range(6_500_000, 10_000_000, 500_000) if n != 7_500_000]))
        data.nets.wan = rnd.choice(WAN_NETWORKS)
        data.nets.corp = random_ipv4networks(
            masks=[24], from_private_network=True, exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.16.0.0/12")])[0]
        machines = [m for m in TOPOLOGY["wan"] if m not in ("fw", "desk")]
        addresses = random_ipv4s(data.nets.wan, len(machines) + 4)
        for name, address in zip([*machines, "fw_wan", "desk1", "desk2", "desk3"], addresses):
            setattr(data.ips, name, address)
        data.ips.fw_corp, data.ips.pc = random_ipv4s(data.nets.corp, 2)
        return data

    def host(self, name: str) -> str:
        return f"{name}.{self.domain}"

    def site_ip(self, site: str) -> str:
        """The address of a site of desk: one each."""
        return str(getattr(self.ips, f"desk{self.sites.index(site) + 1}").ip)

    def fault(self, site: str) -> str:
        return self.faults[self.sites.index(site)]


WORDS = ("amber", "basalt", "cedar", "comet", "coral", "falcon", "glacier", "heron", "juniper", "kestrel", "lantern", "maple",
         "nimbus", "orchid", "pebble", "raven", "saffron", "tundra", "walnut", "zephyr")


# ---------------------------------------------------------------------------
# what is on the machines (deterministic from Data)
# ---------------------------------------------------------------------------


def _token(d, host: str) -> str:
    """The reference in the page of a site, which the grader looks for."""
    return hashlib.sha256(f"{d.seed}:{host}".encode()).hexdigest()[:12]


def _page(d, host: str) -> str:
    return f"<html><body><h1>{host}</h1><p>reference {_token(d, host)}</p></body></html>\n"


def _cert(host: str) -> str:
    return f"{SSL_DIR}/{host}.crt"


def _key(host: str) -> str:
    return f"{SSL_DIR}/{host}.key"


def _root(host: str) -> str:
    return f"/var/www/{host.split('.')[0]}"


def _conf(host: str) -> str:
    return f"{CONF_DIR}/{host.split('.')[0]}.conf"


def _server(host: str, **options) -> str:
    return render_nginx_h3_server(host, _cert(host), _key(host), _root(host), **options)


def news_conf(d) -> str:
    """ref: www.news.tp on UDP 443 and on another UDP port; the sentence over HTTP/3 only."""
    only = ["default_type text/plain;", 'if ($server_protocol != "HTTP/3.0") { return 426 "HTTP/3 only\\n"; }']
    return _server(NEWS, quic_ports=[d.other_port], max_streams=d.ref_streams, keepalive_timeout=d.ref_idle,
                   locations=[("= /h3-secret.txt", only)])


def web_conf(d) -> str:
    return _server(d.host("www"), max_streams=d.web_streams, keepalive_timeout=d.web_idle, alt_svc_ma=d.web_age)


def host_key(d) -> str:
    return "/etc/nginx/quic_host.key"


def gate_conf(d, solved: bool = False) -> str:
    return _server(d.host("portal"), quic_retry=solved, quic_host_key=host_key(d) if solved else None)


def shop_conf(d, solved: bool = False) -> str:
    proxy = [f"proxy_pass http://127.0.0.1:{d.app_port};", "proxy_set_header Host $host;"]
    if solved:
        proxy.append("proxy_set_header Early-Data $ssl_early_data;")
    return _server(d.host("shop"), early_data=solved, locations=[("/", proxy)])


def caddy_site(d) -> str:
    return f"https://{d.host('www')}:{d.caddy_port}"


def caddyfile(d) -> str:
    host = d.host("www")
    return render_caddyfile(caddy_site(d), f"/etc/caddy/{host}.crt", f"/etc/caddy/{host}.key", _root(host))


def site_conf(d, site: str, solved: bool = False) -> str:
    """A site of desk, with its fault or repaired."""
    host, fault = d.host(site), None if solved else d.fault(site)
    shown = d.host(d.sites[(d.sites.index(site) + 1) % 3]) if fault == NAME else host
    return render_nginx_h3_server(host, _cert(shown), _key(shown), _root(host), address=d.site_ip(site), quic=fault != LISTEN,
                                  http3=fault != OFF, alt_svc_port=d.wrong_port if fault == PORT else 443)


def tool_conf(d, site: str) -> str:
    return f"server {{\n    listen {d.site_ip(site)}:{d.tool_port};\n    return 200 \"internal tool\\n\";\n}}\n"


def desk_ruleset(d, site: str, solved: bool = False) -> str:
    """The firewall of desk, when one of its sites has the fault FILTER: it closes everything of that address but the site."""
    ip = d.site_ip(site)
    quic = f"\t\tip daddr {ip} udp dport 443 accept\n" if solved else ""
    return ("#!/usr/sbin/nft -f\nflush ruleset\n\ntable inet filter {\n\tchain input {\n"
            "\t\ttype filter hook input priority filter; policy accept;\n\t\tct state established,related accept\n"
            f"\t\tip daddr {ip} icmp type echo-request accept\n\t\tip daddr {ip} tcp dport {{ 80, 443 }} accept\n{quic}"
            f"\t\tip daddr {ip} drop\n\t}}\n}}\n")


def zone_file(d) -> str:
    return f"/etc/bind/db.{d.domain}"


def https_records(d) -> List[tuple]:
    """The solution of part 3."""
    www = d.host("www")
    return [("www", "HTTPS", '1 . alpn="h3,h2"'), ("@", "HTTPS", f"0 {www}."),
            ("beta", "HTTPS", f'1 {www}. alpn="h3" port={d.beta_port}')]


def zone_company(d, solved: bool = False) -> str:
    records = [("@", "NS", f"ns.{d.domain}."), ("ns", "A", d.ips.ns.ip), ("www", "A", d.ips.web.ip), ("beta", "A", d.ips.web.ip),
               ("cdn", "A", d.ips.edge.ip), ("portal", "A", d.ips.gate.ip), ("shop", "A", d.ips.shop.ip),
               *((site, "A", d.site_ip(site)) for site in d.sites)]
    return render_zone_file(d.domain, f"ns.{d.domain}", f"hostmaster.{d.domain}", 2026122802 if solved else 2026122801,
                            records + (https_records(d) if solved else []), ttl=300)


def zone_news(d) -> str:
    records = [("@", "NS", "ns.news.tp."), ("ns", "A", d.ips.ns.ip), ("www", "A", d.ips.ref.ip), ("www", "HTTPS", '1 . alpn="h3,h2"')]
    return render_zone_file("news.tp", "ns.news.tp", "hostmaster.news.tp", 2026122801, records, ttl=300)


def hosts(d) -> str:
    """The lines of /etc/hosts of every machine, after localhost."""
    rows = [(d.ips.client, "client"), (d.ips.ref, f"ref {NEWS}"), (d.ips.web, f"web {d.host('www')} {d.host('beta')}"),
            (d.ips.ns, f"ns ns.{d.domain}"), (d.ips.fw_wan, "fw"), (d.ips.fw_corp, "fw_corp"), (d.ips.pc, "pc"),
            (d.ips.edge, f"edge {d.host('cdn')}"), (d.ips.gate, f"gate {d.host('portal')}"), (d.ips.shop, f"shop {d.host('shop')}")]
    lines = [f"{address.ip} {names}\n" for address, names in rows]
    lines += [f"{d.site_ip(site)} {'desk ' if site == d.sites[0] else ''}{d.host(site)}\n" for site in d.sites]
    return "".join(lines)


def given_edge(d) -> str:
    """edge, in its guest: its address, the site, several workers."""
    host = d.host("cdn")
    script = uml.network_script({"eth0": [str(d.ips.edge)]}, hosts=hosts(d)) + uml.write_file(CA_FILE, d.ca_cert)
    for path, content, mode in ((_cert(host), d.certs[host][0], 0o644), (_key(host), d.certs[host][1], 0o600),
                                (f"{_root(host)}/index.html", _page(d, host), 0o644), (_conf(host), _server(host), 0o644)):
        script += uml.write_file(path, content, mode)
    return script + (f"sed -i -E 's/^worker_processes .*/worker_processes {d.workers};/' /etc/nginx/nginx.conf\n"
                     "nginx -t\nsystemctl enable -q nginx\nsystemctl restart nginx\n")


# ---------------------------------------------------------------------------
# the reference solutions of edge, as scripts of its guest: each one changes its own lines
# ---------------------------------------------------------------------------


def spare_ids(d) -> int:
    """quic_active_connection_id_limit of the solution: the ID in use and one per change (3 is enough: the client replaces
    those it gives up)."""
    return d.changes + 1


def solve_migration(d) -> str:
    conf = _conf(d.host("cdn"))
    return (f"sed -i '/^quic_bpf /d' /etc/nginx/nginx.conf\nsed -i '1i quic_bpf on;' /etc/nginx/nginx.conf\n"
            f"sed -i '/quic_active_connection_id_limit/d' {conf}\n"
            f"sed -i 's/^    http3 on;/&\\n    quic_active_connection_id_limit {spare_ids(d)};/' {conf}\n"
            "nginx -t\nsystemctl restart nginx\n")


def sysctl_lines(d) -> str:
    return f"{RMEM} = {d.limit}\n{WMEM} = {d.limit}\n"


def solve_buffers(d) -> str:
    listen = f"listen 443 quic reuseport rcvbuf={d.buffer}m sndbuf={d.buffer}m;"
    return (uml.write_file(SYSCTL_CONF, sysctl_lines(d)) + "sysctl --system > /dev/null\n"
            + f"sed -i -E 's/listen 443 quic reuseport[^;]*;/{listen}/' {_conf(d.host('cdn'))}\nnginx -t\nsystemctl restart nginx\n")


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "client": {**BASE13, "bridged": True, "x11_host": True, "color": "lightyellow"},
        "web": {**INIT13, "color": "lightblue"},
        "ns": {**INIT13, "color": "lightblue"},
        "fw": {**BASE13, "color": "lightsalmon"},
        "pc": {**BASE13, "color": "lightyellow"},
        "edge": {**uml.GUEST_MACHINE, "color": "lightblue"},
        "gate": {**INIT13, "color": "lightblue"},
        "shop": {**INIT13, "color": "lightblue"},
        "desk": {**INIT13, "color": "lightblue"},
        "ref": {**INIT13, "allow_connection": False, "color": "lightgrey"},
        "probe": {**BASE13, "hidden": True, "allow_connection": False},          # the client of the grader
    }
    _network_specs = {"wan": {"mode": "switch", "color": "lightyellow"}, "corp": {"mode": "cable", "color": "lightgreen"}}
    _topology = TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Why QUIC?"), tag="why")
            + tr("""
The Web long relied on **TCP + TLS**: TCP provides a reliable, ordered byte stream, TLS encrypts it
and authenticates the server. This stack has three flaws that QUIC fixes.

- **Connection set-up latency.** A TCP handshake (1 round trip, *RTT*) is needed, then a TLS
  handshake (1 RTT with TLS 1.3, 2 with TLS 1.2) before the first request can be sent: 2 to 3 RTT,
  that is several hundred milliseconds over a distant or mobile link.
- **Head-of-line blocking.** HTTP/2 multiplexes dozens of requests in **one** TCP connection; a
  single lost segment blocks the delivery of everything that follows, all requests together, until
  it is retransmitted.
- **Ossification.** TCP lives in the kernel of the operating systems and its headers are read — and
  sometimes changed — by thousands of middleboxes (firewalls, NATs, accelerators): any change to the
  protocol (a new option, a new behaviour) runs into equipment that breaks it. Evolving TCP takes a
  decade.

**QUIC** (originally *Quick UDP Internet Connections*, now a proper name) was born at Google in 2012
("gQUIC"), then standardised by the IETF from 2016 to 2021 in a rather different form. It is a
**reliable, multiplexed and encrypted** transport protocol, built on top of **UDP** and implemented
**in user space** (in browsers, servers, libraries): it evolves at the pace of the applications, and
almost all of its header is encrypted, which prevents middleboxes from depending on it. HTTP/3 is
the mapping of HTTP onto QUIC; in 2026 it carries a large share of Web traffic (Google, Meta,
Cloudflare, Akamai...).
""")
            + info_subtitle(tr("QUIC in the network stack"), tag="layers")
            + tr("""
```
   HTTP/1.1, HTTP/2           HTTP/3 (RFC 9114) + QPACK (RFC 9204)
   TLS 1.2 / 1.3              QUIC (RFC 9000) with TLS 1.3 built in (RFC 9001)
   TCP                        UDP
   IP                         IP
```

QUIC takes over what TCP did (reliability, flow control, congestion control), what TLS did
(encryption, authentication) and part of HTTP/2 (stream multiplexing). The main documents:

| RFC | content |
|-----|---------|
| 8999 | version-independent properties of QUIC (what will remain true in every version) |
| 9000 | the transport: packets, frames, streams, connection IDs, migration |
| 9001 | using TLS 1.3 to protect QUIC |
| 9002 | loss detection and congestion control |
| 9114 | HTTP/3; 9204: QPACK, header compression |
| 9369 | QUIC version 2 (identical to v1 except for constants, to avoid ossification) |
| 9221 | unreliable datagrams; 9297 / 9298: HTTP datagrams and `CONNECT-UDP` (MASQUE) |
| 9250 | DNS over QUIC (DoQ); 9460: SVCB / HTTPS DNS records; 7838: `Alt-Svc` |
| 9312 | what network operators can still observe and manage |

The usual port is **UDP 443** (the same number as HTTPS over TCP). QUIC is not limited to the Web:
DNS over QUIC, SMB over QUIC, MASQUE tunnels, WebTransport (@@ref:beyond@@).
""")
            + info_subtitle(tr("Packets, headers and frames"), tag="packets")
            + tr("""
A **UDP datagram** holds one or more **QUIC packets** (they are said to be *coalesced*), and each
packet holds a sequence of **frames**.

### @@sec@@ Two header forms

- **Long header** (first bit set to 1), during connection set-up: version (32 bits), length and
  value of the destination connection ID (**DCID**), then of the source one (**SCID**). Long packet
  types (QUIC v1): **Initial** (0), **0-RTT** (1), **Handshake** (2), **Retry** (3). A **Version
  Negotiation** packet has its version field set to 0: the server lists its versions in it, in answer to
  a version it does not support. Those of the form `0x?a?a?a?a` (`?`: any hexadecimal digit) are
  reserved (RFC 9000, section 15): no server accepts them, and a client offers one to trigger this
  answer.
- **Short header** (first bit set to 0), once the connection is established (so-called **1-RTT**
  packets): only a few bits (among them the *spin bit* and the *key phase*), the DCID (without a
  length: each end knows the length of its own IDs) and the packet number.

The **packet number** and the low-order bits of the first byte are masked by a **header
protection**: an observer sees neither the packet numbers nor the acknowledgements.

### @@sec@@ Number spaces

There are three independent packet number spaces: Initial, Handshake and application data (0-RTT
and 1-RTT). Each has its own keys and its own acknowledgements. A packet number is **never
reused**: retransmitted data leaves in a new packet, with a new number, which removes the ambiguity
of TCP ("does the acknowledgement received concern the original or the retransmission?").

### @@sec@@ Frames

| type | frame | role |
|------|-------|------|
| 0x00 / 0x01 | PADDING / PING | padding / trigger an acknowledgement (keep-alive) |
| 0x02, 0x03 | ACK | acknowledgements by ranges, with the acknowledgement delay |
| 0x06 | CRYPTO | the messages of the TLS handshake |
| 0x07 | NEW_TOKEN | a token for a future connection (@@ref:validation@@) |
| 0x08 to 0x0f | STREAM | data of a stream (bits: offset, length, end of stream) |
| 0x04 / 0x05 | RESET_STREAM / STOP_SENDING | abandoning a stream |
| 0x10 to 0x17 | MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS, *_BLOCKED | flow control |
| 0x18 / 0x19 | NEW_CONNECTION_ID / RETIRE_CONNECTION_ID | management of the IDs (@@ref:cid@@) |
| 0x1a / 0x1b | PATH_CHALLENGE / PATH_RESPONSE | validation of a path |
| 0x1c, 0x1d | CONNECTION_CLOSE | closing (transport or application error) |
| 0x1e | HANDSHAKE_DONE | the server confirms the end of the handshake |
""")
            + info_subtitle(tr("The handshake: TLS 1.3 inside QUIC"), tag="handshake")
            + tr("""
QUIC does not use TLS records: it carries the **messages of the TLS 1.3 handshake** in CRYPTO frames
and derives its own packet keys from them. Only **TLS 1.3** is possible. **ALPN** (application
protocol negotiation) is mandatory: `h3` for HTTP/3.

```
client                                               server
Initial [CRYPTO: ClientHello + transport parameters]   ------>   (datagram of at least 1200 bytes)
          <------   Initial [CRYPTO: ServerHello, ACK]
                    Handshake [CRYPTO: EncryptedExtensions, Certificate,
                               CertificateVerify, Finished]
                    1-RTT [possible data from the server]
Handshake [CRYPTO: Finished, ACK]
1-RTT [STREAM 0: the HTTP/3 request]       ------>
          <------   1-RTT [HANDSHAKE_DONE, STREAM 0: the response]
```

The request therefore leaves after **a single round trip**, against two with TCP + TLS 1.3.

The **keys of the Initial packets** are derived from the DCID chosen by the client and from a salt
published in the RFC: they protect against accidental changes, **not** against an observer, who can
compute them again. Wireshark therefore decrypts the Initial packets without any key and reads the
ClientHello in them: **server name (SNI)**, ALPN, transport parameters of the client (only the ECH
extension, *Encrypted Client Hello*, would hide the SNI). The Handshake and 1-RTT packets are
protected by keys derived from the Diffie-Hellman exchange of TLS: the TLS secrets are needed to
read them (@@ref:decrypt@@).

The **transport parameters** (a TLS extension) set the limits of each end: `initial_max_data`,
`initial_max_stream_data_*`, `initial_max_streams_bidi` / `_uni` (number of streams the peer may
open), `max_idle_timeout` (closing after inactivity, in milliseconds), `max_udp_payload_size`,
`active_connection_id_limit`, `disable_active_migration`, `stateless_reset_token`... Those of the
server travel in the **EncryptedExtensions**, hence encrypted.
""")
            + info_subtitle(tr("Streams, flow control and HTTP/3"), tag="streams")
            + tr("""
A QUIC connection carries independent **streams**, bidirectional or unidirectional, opened by
either end without any prior exchange. The two low-order bits of the stream ID say who opened it and
in which direction:

| IDs | streams |
|-----|---------|
| 0, 4, 8... | bidirectional, opened by the client |
| 1, 5, 9... | bidirectional, opened by the server |
| 2, 6, 10... | unidirectional, opened by the client |
| 3, 7, 11... | unidirectional, opened by the server |

A loss **only delays the stream** whose data was lost: the others keep being delivered. That is the
end of head-of-line blocking between requests.

**Flow control** limits what the sender may send, per stream (MAX_STREAM_DATA) and for the whole
connection (MAX_DATA), and the number of open streams (MAX_STREAMS).

**HTTP/3** puts each request and its response on a bidirectional stream opened by the client, as
HTTP/3 frames (HEADERS, DATA). Each end also opens unidirectional streams, whose first byte gives
the type: the **control** stream (type 0x00, mandatory: SETTINGS, GOAWAY frames) and, as needed, the
streams of the **QPACK encoder** (0x02) and **decoder** (0x03), which maintain the dynamic header
compression table (QPACK replaces the HPACK of HTTP/2 because QUIC streams do not arrive in order).
curl opens all three; nginx, which inserts nothing in the dynamic table, only opens the control and
decoder streams. The pseudo-headers `:method`, `:scheme`, `:authority`, `:path`, `:status` are those
of HTTP/2.
""")
            + info_subtitle(tr("Losses and congestion"), tag="recovery")
            + tr("""
The receiver acknowledges by **ranges** of packet numbers (up to hundreds of gaps described in one
ACK frame), stating the delay before the acknowledgement: the sender measures the RTT without error.
A packet is declared lost when more recent packets have been acknowledged (threshold of 3 packets
or a delay of 9/8 RTT); if nothing more is acknowledged, the **PTO** (*probe timeout*) sends a probe
packet. Lost frames are sent again in new packets (except what has become useless, an abandoned
stream for example).

Congestion control is that of TCP: RFC 9002 describes NewReno; the implementations often use CUBIC
or BBR, chosen by the application and not by the kernel. ECN is supported. On the server side,
optimisations such as **GSO** (sending several datagrams in one system call, `quic_gso on` in nginx)
matter a lot: in user space, QUIC costs more CPU than TCP per byte transmitted.
""")
            + info_subtitle(tr("Address validation: anti-amplification and Retry"), tag="validation")
            + tr("""
UDP does not check the source address: an attacker can send an Initial with the address of a victim,
and if the server answered with several kilobytes (certificates!), it would act as an
**amplifier**. Two mechanisms prevent it:

- the client must **pad** its Initial datagrams to **at least 1200 bytes** (this is also the minimum
  size every path must carry);
- as long as the client's address is not **validated** (by receiving a Handshake packet it could
  only have written after receiving the reply), the server sends **no more than 3 times** the bytes
  received.

A server can require an explicit validation before any costly computation: it answers the first
Initial with a **Retry** packet holding a **token** (encrypted by the server: client address, date,
original DCID) and a new source ID. The client starts its Initial again with the token in it, and
with the ID given by the Retry as its DCID; the server checks the token without keeping any state
between the two. Cost: **one more round trip**. At the end of a connection, the server can give, in
a **NEW_TOKEN** frame, a token for the **next** connection, which will avoid the Retry. The Retry
packet carries an integrity tag (computed with a published key) that the client checks.

With several processes or several servers behind one address, all of them must decrypt the tokens
of the others: nginx encrypts them with the key of **`quic_host_key`** (a random key by default,
created again at each reload, which invalidates the tokens already given), which is also used for
*stateless resets* (@@ref:cid@@).
""")
            + info_subtitle(tr("Connection IDs and migration"), tag="cid")
            + tr("""
A TCP connection is identified by its 4-tuple (addresses, ports): if one of them changes, it is
lost. A QUIC connection is identified by its **connection IDs**, chosen by each end for the packets
it **receives**: the server recognises a connection by the DCID of the client's packets, whatever
the address and port they come from.

- **NAT rebinding.** A NAT forgets a mapping (timeout, reboot) and creates a new one with another
  port, at the next packet the client sends. With TCP, the server then receives segments from an
  unknown 4-tuple and answers with an RST; until then, what it sends to the old port no longer
  arrives, and a client that only receives waits without an error. With QUIC, the server sees the
  same DCID from a new address.
- **Active migration.** The client changes network (Wi-Fi to 4G) and goes on with its connection
  from its new address.

In both cases, the server **validates the new path**: it sends a **PATH_CHALLENGE** frame (8 random
bytes) that the client must send back in a **PATH_RESPONSE**; until then, the amplification limit
applies to the new path. So that an observer cannot link the old path to the new one, each end uses
a **new ID** on a new path: they give each other some in advance with NEW_CONNECTION_ID frames.
A server can refuse active migration (`disable_active_migration`).

How many of them a server keeps for its client is what it announces in `active_connection_id_limit`: with nginx,
**2** by default, the ID in use and **one** spare. The first change of address takes the spare one, and a second
change may come before the server has another: nginx then refuses the new path (`no available client ids for new
path` in its log). For clients that change address several times, a train passenger for example, the directive
**`quic_active_connection_id_limit`** (`http` or `server` context) raises it: from 3, the client replaces in time
the IDs it gives up.

The downside: anything that spreads the datagrams **by addresses and ports** sends the packets of a
migrated client elsewhere. That is the case of load balancers, but also of the kernel: with
`reuseport`, each nginx worker has its own UDP socket and the kernel chooses the socket by a hash of
the addresses and ports. The packets from a new port reach a worker that does not know the
connection. **`quic_bpf on`** (main context of `nginx.conf`) loads an eBPF program that steers the
datagrams by DCID (the IDs of nginx encode the worker). Load balancers do the same (QUIC-LB: an ID that encodes the server).
A single worker has no such problem, at the price of a single processor for all the clients.

A server that has lost the state of a connection (restart) answers unknown packets with a
**stateless reset**: a packet that looks like an ordinary one but ends with a token announced for
that ID; the client then closes the connection without waiting for the idle timeout.
""")
            + info_subtitle(tr("Session resumption and 0-RTT"), tag="zerortt")
            + tr("""
After a handshake, the server sends a **session ticket** (TLS NewSessionTicket message). At the next
connection, the client presents this ticket: the handshake is **resumed** (no certificate to
check), and if the ticket allows it (`max_early_data_size`), the client can send data **in its very
first datagram**, in **0-RTT** packets encrypted with a key derived from the ticket: the request
leaves without waiting for any round trip.

0-RTT has two weaknesses:

- **replay**: an attacker who captured the 0-RTT packets can send them again, and the server cannot
  tell the copy from the original; an "order", "pay" or "delete" request would be executed twice;
- no forward secrecy for this data: it only depends on the key of the ticket.

0-RTT is therefore kept for **idempotent** requests (the GET of a page). The server knows that a
request arrived in 0-RTT: nginx sets `$ssl_early_data` to `1` (it is passed on to the application
in the header `Early-Data: 1`), and the response **425 Too Early** (RFC 8470) asks the client to
send the request again after the end of the handshake. The server can also refuse all 0-RTT: the
client then sends its requests again normally, in 1-RTT.

In front of an application, the web server does not know which requests are safe. It accepts 0-RTT, **tells** the
application which requests came early, and the application decides:

```
ssl_early_data on;                                   # nginx (server): accept 0-RTT
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header Early-Data $ssl_early_data;     # "1" in 0-RTT; an empty value sends no header
}
```

The first line without the last one is dangerous: the application takes a replayed order for a normal one. A
`location` that has a `proxy_set_header` of its own inherits none of those of the `server` block: write them together.
Without an application, nginx can answer by itself: `if ($ssl_early_data) { return 425; }` in a `location`.
""")
            + info_subtitle(tr("Discovering HTTP/3: Alt-Svc, HTTPS record, fallback to TCP"), tag="discovery")
            + tr("""
An `https://` URL does not say whether the server speaks HTTP/3. Three mechanisms:

- **`Alt-Svc`** (RFC 7838): a server reached over HTTP/1.1 or HTTP/2 (TCP) announces
  `Alt-Svc: h3=":443"; ma=86400`, "the same service is available over HTTP/3 on UDP port 443,
  information valid for 86,400 s". The client remembers it and switches to QUIC for the following
  connections. The very first connection is therefore over TCP.
- **The HTTPS DNS record** (type 65, RFC 9460, a special case of SVCB): the DNS answer says in
  advance which protocols are available, and the first connection can be over QUIC straight away.
- **Fallback**: UDP is blocked on part of the networks. A browser starts QUIC and, if nothing answers
  very quickly, TCP in parallel (*Happy Eyeballs*), and keeps what works. curl: `--http3` tries QUIC
  and falls back to TCP, `--http3-only` only tries QUIC.

The server must therefore **keep listening on TCP 443**: that is what makes clients discover HTTP/3
and what serves the clients whose UDP is filtered.

An HTTPS record has a priority, a target and parameters:

```
www   IN HTTPS 1 . alpn="h3,h2" ipv4hint=192.0.2.10
@     IN HTTPS 0 www.example.tp.
api   IN HTTPS 1 www.example.tp. alpn="h3" port=8443
```

- Priority **0** is the **alias mode**: like a CNAME, but allowed at the top of the zone; the client asks for the HTTPS record of
  the target.
- **1 and above** is the **service mode**. The target `.` is the name itself; with another name, the service is on that machine. The
  parameters: `alpn`, `port` (443 when it is absent), `ipv4hint`, `ipv6hint`, `ech` (the key of the Encrypted Client Hello).

Chrome, Safari and Firefox use these records (depending on versions and systems); the curl 8.14 of Debian does not read them.
""")
            + info_subtitle(tr("QUIC, firewalls and NAT"), tag="middleboxes")
            + tr("""
What a middlebox sees of a QUIC connection:

- the **UDP addresses and ports**, the size and timing of the datagrams;
- during set-up, the long headers: version, DCID and SCID; the content of the Initial packets
  (decryptable by anyone: the ClientHello, its SNI);
- afterwards, short header: the **DCID** only, and possibly the *spin bit* (a bit that flips once
  per round trip, which the client may let be enabled so that operators can measure the RTT);
- **nothing** of the packet numbers, acknowledgements, streams, closings (encrypted).

A stateful firewall therefore tracks QUIC like any UDP flow: **with timeouts**. With Netfilter,
`conntrack` creates the entry with the first datagram (state `NEW`), marks it `ASSURED` when the
reply comes back, and deletes it after a time without traffic (on Linux, 30 s without a reply, 120 s
afterwards); there is no FIN or RST to observe. A NAT does the same for its mappings: a QUIC
connection idle for longer than this timeout loses its mapping and must be kept alive with PINGs
(or survive the rebinding, @@ref:cid@@).

Many corporate networks only open TCP 80/443 to the outside; QUIC then fails and the clients fall
back to TCP (@@ref:discovery@@). Blocking UDP 443 is in fact a deliberate way of forcing TCP (for TLS
inspection, for example). A **`drop`** leaves the client without
an answer: it waits, until its timeout when it has nothing else to try. A **`reject`** answers with an ICMP *port
unreachable*: the attempt fails within milliseconds. A network that closes UDP does its users a favour by rejecting it.

```
# nftables, chain forward: QUIC may leave the internal network, any other UDP is refused at once
iifname "eth1" oifname "eth0" udp dport 443 accept
iifname "eth1" meta l4proto udp reject
```

The rules are read in order and the first `accept`, `drop` or `reject` that fits decides: a `reject` that large comes
after everything that must pass, DNS included.
""")
            + info_subtitle(tr("Observing QUIC: captures and key log"), tag="decrypt")
            + tr("""
Without a key, a capture shows the datagrams, the long headers and the content of the Initial
packets. To see the rest, the **TLS secrets** of the connection are needed. The clients and servers
based on OpenSSL, GnuTLS, NSS or aioquic can write them in a **key log** in the `SSLKEYLOGFILE`
format when the environment variable of the same name is set:

```
SSLKEYLOGFILE=/shared/quic.keys curl --http3-only https://www.example.tp/
```

The file holds one line per secret: `CLIENT_HANDSHAKE_TRAFFIC_SECRET`,
`SERVER_HANDSHAKE_TRAFFIC_SECRET` (Handshake packets), `CLIENT_TRAFFIC_SECRET_0`,
`SERVER_TRAFFIC_SECRET_0` (1-RTT packets), and `CLIENT_EARLY_TRAFFIC_SECRET` with 0-RTT. Wireshark
reads it in *Edit > Preferences > Protocols > TLS > (Pre)-Master-Secret log filename*; tshark with
`-o tls.keylog_file:FILE`.

| display filter | what it keeps |
|----------------|---------------|
| `quic` | all of QUIC |
| `quic.long.packet_type == 0` (1, 2, 3) | the Initial packets (0-RTT, Handshake, Retry) |
| `quic.header_form == 0` | the short-header packets (1-RTT) |
| `quic.frame_type == 0x1a` | the PATH_CHALLENGEs |
| `quic.stream.stream_id == 0` | the STREAM frames of stream 0 |
| `tls.handshake.type == 1` / `== 8` | ClientHello / EncryptedExtensions (transport parameters) |
| `http3` | the HTTP/3 frames (HEADERS, DATA, SETTINGS...) |

```
tshark -r f.pcapng -Y quic -T fields -e frame.number -e udp.length -e quic.long.packet_type
tshark -r f.pcapng -o tls.keylog_file:f.keys -Y http3 -T fields -e http3.headers.method -e http3.headers.path
tshark -r f.pcapng -o tls.keylog_file:f.keys -Y 'tls.handshake.type == 8' -V | grep -i parameter
```

Wireshark recognises QUIC on port 443; if the ephemeral port of the client is that of another
protocol (37008: TZSP), force the decoding: *Analyze > Decode As...* or `tshark -d
udp.port==443,quic`.

The implementations can also write **qlog** logs (JSON of the QUIC events), which are visualised
with qvis (`quic-client --qlog DIR`).
""")
            + info_subtitle(tr("Configuring HTTP/3: nginx and Caddy"), tag="nginx")
            + tr("""
nginx has spoken HTTP/3 since version 1.25; 0-RTT requires a TLS library with a QUIC interface
(OpenSSL 3.5 and nginx 1.29 or later, BoringSSL, QuicTLS). A typical HTTP/3 server (a file of
`/etc/nginx/conf.d/`):

```
server {
    listen 443 quic reuseport;      # UDP: QUIC / HTTP/3
    listen 443 ssl;                 # TCP: HTTP/1.1 and HTTP/2
    http2 on;
    http3 on;
    server_name www.example.tp;
    ssl_certificate     /etc/nginx/ssl/www.example.tp.crt;
    ssl_certificate_key /etc/nginx/ssl/www.example.tp.key;
    add_header Alt-Svc 'h3=":443"; ma=86400' always;
    root /var/www/example;
}
```

| directive | context | effect |
|-----------|---------|--------|
| `listen ... quic` | server | UDP listening; `reuseport` (only once per address and port) gives one socket per worker. Without it the workers share a single one, and a connection only works when all its packets happen to reach the same worker |
| `http3 on` | http, server | HTTP/3 on the quic listeners |
| `quic_retry on` | http, server | Retry: address validation before the handshake |
| `quic_host_key file` | http, server | key of the tokens and of the stateless resets (shared by the workers and across reloads) |
| `quic_bpf on` | main | steering of the datagrams by eBPF according to the DCID: migration with several workers |
| `quic_active_connection_id_limit N` | http, server | IDs kept for each client (2 by default): several changes of address in a row (@@ref:cid@@) |
| `quic_gso on` | http, server | grouped sending of datagrams (GSO) |
| `ssl_early_data on` | http, server | 0-RTT; variable `$ssl_early_data` |
| `http3_max_concurrent_streams N` | http, server | concurrent request streams: parameter `initial_max_streams_bidi` |
| `keepalive_timeout` | http, server | for HTTP/3, the idle timeout: parameter `max_idle_timeout` |

Useful commands: `nginx -t` (check), `nginx -T` (show the whole configuration),
`systemctl reload nginx`, `systemctl enable --now nginx`, `ss -ulnp` (the UDP sockets) and the log
`/var/log/nginx/error.log`.

**Caddy** enables HTTP/3 on its own and adds the `Alt-Svc` header. With a certificate provided and
no automatic certificate retrieval:

```
{
	auto_https off
}
https://www.example.tp:8444 {
	tls /etc/caddy/www.crt /etc/caddy/www.key
	root * /var/www/example
	file_server
}
```

(Caddy runs as the user `caddy`, which must be able to read the key.)
""")
            + info_subtitle(tr("The UDP buffers of a server"), tag="buffers")
            + tr("""
With TCP, the kernel does the work of the protocol and sizes its buffers by itself. With QUIC, it only hands over
datagrams: those that arrive while the program is busy wait in the **receive buffer** of the UDP socket, and once it is
full the next ones are **lost**, without a message anywhere. QUIC sends them again and slows down. The default size,
212992 bytes, holds a hundred datagrams or so: little for a server.

Two settings, which go together:

- the program asks for a size: with nginx, `listen 443 quic reuseport rcvbuf=2m sndbuf=2m;` (reception, sending);
- the kernel sets the maximum a program may ask for, `net.core.rmem_max` and `net.core.wmem_max`. Asking for more is
  not an error: the program gets the maximum, and nobody tells it.

```
# /etc/sysctl.d/60-quic.conf (applied at each boot, or now by: sysctl --system)
net.core.rmem_max = 7500000
net.core.wmem_max = 7500000
```

`ss -ulnm` shows what the sockets really have: `skmem:(r0,rb4194304,t0,tb4194304,...)`, `rb` for reception and `tb` for
sending. The kernel counts **twice** what was asked, for its own needs: 2 MiB give 4194304.
""")
            + info_subtitle(tr("Tools of the lab"), tag="tools")
            + tr("""
**curl** (8.14, HTTP/3 through the QUIC interface of OpenSSL 3.5; give it **one URL per command**
over HTTP/3: the second request of a connection sometimes gets no answer):

```
curl -v --http3-only https://www.example.tp/          # QUIC only
curl -v --http3 https://www.example.tp/               # QUIC, fallback to TCP
curl --alt-svc /tmp/altsvc https://www.example.tp/    # remembers the Alt-Svc and follows them
curl -sS -o /dev/null -w '%{http_version} %{http_code}\\n' --http3-only https://www.example.tp/
curl --connect-to ::192.0.2.10:443 https://www.example.tp/   # force the address of the server
```

**quic-client** (installed on `client` and `pc`, based on aioquic) shows what curl does not:
version, connection IDs, Retry, resumption and 0-RTT, migration.

```
quic-client get -i https://www.example.tp/ https://www.example.tp/other   # -i: headers
quic-client get --keylog /shared/q.keys --qlog /tmp/qlog https://www.example.tp/
quic-client resume -i https://www.example.tp/ https://www.example.tp/order  # 2 connections: 0-RTT
quic-client migrate --connections 5 https://www.example.tp/   # 5 connections change address, once each
quic-client migrate --rebinds 2 https://www.example.tp/       # one connection changes address twice
quic-client vn www.example.tp 443                             # the versions a server knows
```

**tshark** / **Wireshark** (@@ref:decrypt@@); **dig** / **kdig** (`dig www.example.tp HTTPS`);
**conntrack** (`conntrack -L`, `conntrack -E` to follow the events); **nft** (`nft list ruleset`, `nft -f /etc/nftables.conf`).
""")
            + info_subtitle(tr("When HTTP/3 does not work"), tag="repair")
            + tr("""
A site whose HTTP/3 is broken goes unnoticed for a long time: the browsers fall back to TCP. Test each way on its own, and
read the error of curl, which says a lot:

| what you see | what it means |
|---|---|
| `--http3-only`: `Connection refused`, at once | nothing listens on this UDP port (`ss -uln`), or a firewall *rejects* |
| `--http3-only`: `Connection timed out` | the datagrams are lost: a firewall *drops* them (`nft list ruleset`) |
| `--http3-only`: `QUIC connection has been shut down` | a QUIC server answers, and refuses `h3` |
| `no alternative certificate subject name matches` | the server shows the certificate of another name |
| `--http3-only` works, the browsers never come over HTTP/3 or fail the second time | what the site **announces** is wrong: `Alt-Svc`, the HTTPS record |

`openssl x509 -in FILE -noout -subject -ext subjectAltName` shows the names of a certificate, and
`curl --alt-svc FILE` follows what a site announces, as a browser does: run it twice with the same file.
""")
            + info_subtitle(tr("Beyond the Web"), tag="beyond")
            + tr("""
- **DNS over QUIC** (DoQ, RFC 9250, UDP port 853): one DNS query per stream, without the
  head-of-line blocking of DNS over TLS (`kdig +quic @server name`).
- **MASQUE** (RFC 9298, 9484): UDP or IP tunnels inside HTTP/3 (`CONNECT-UDP`); this is the
  technique of privacy relays (iCloud Private Relay, for example).
- **WebTransport**: streams and datagrams between a browser and a server over HTTP/3 (games,
  video conferencing), a possible successor of WebSocket.
- **Unreliable datagrams** (RFC 9221): data without retransmission inside an encrypted,
  congestion-controlled connection (real-time media, tunnels).
- **SMB over QUIC** (Windows shares without a VPN), **QUIC v2** (RFC 9369, same mechanisms, other
  constants: the diversity of versions keeps middleboxes from depending on v1).
""")
        )

    # -- states -------------------------------------------------------------------------------

    def _network(self):
        """The addresses, the names and the certification authority of every machine but edge, whose interface is its guest's."""
        d = self.data
        own = {m: [([getattr(d.ips, m)], [])] for m in ("client", "ref", "web", "ns", "gate", "shop", "probe")}
        own["desk"] = [([d.ips.desk1, d.ips.desk2, d.ips.desk3], [])]
        own["fw"] = [([d.ips.fw_wan], []), ([d.ips.fw_corp], [])]
        own["pc"] = [([d.ips.pc], [(IPv4Network("0.0.0.0/0"), d.ips.fw_corp.ip)])]
        for m, entry in own.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=entry)
            self.file(m, "/etc/hosts", f"127.0.0.1 localhost\n127.0.1.1 {m}\n" + hosts(d))
            self.file(m, "/etc/resolv.conf", f"nameserver {d.ips.ns.ip}\n")
            self.file(m, CA_FILE, d.ca_cert)
            self.cmd(m, "update-ca-certificates >/dev/null 2>&1; true")
        set_ip_forward(net_scheme=self, machine_name="fw", ip_forward=True)

    def _site(self, machine: str, host: str):
        """The certificate, the key and the page of a site."""
        d = self.data
        self.file(machine, _cert(host), d.certs[host][0])
        self.file(machine, _key(host), d.certs[host][1], permissions=0o600)
        self.file(machine, f"{_root(host)}/index.html", _page(d, host))

    def _nginx(self, machine: str):
        self.cmd(machine, "nginx -t && systemctl enable -q nginx && systemctl restart nginx")

    def _nft(self, machine: str, content: str):
        self.file(machine, NFT_CONF, content, permissions=0o755)
        self.cmd(machine, f"nft -f {NFT_CONF}")

    def initial(self):
        d = self.data
        self._network()
        for m in ("client", "pc", "probe"):
            install_quic_client(self, m)
        # ref: the site of somebody else, and a server that only says which versions it knows
        self._site("ref", NEWS)
        self.file("ref", f"{_root(NEWS)}/h3-secret.txt", d.sentence + "\n")
        self.file("ref", _conf(NEWS), news_conf(d))
        self._nginx("ref")
        install_quic_app(self, "ref", "quic-versions", "A QUIC server that lists its versions", "versions", d.versions_port, *d.versions)
        # web: nginx is left to the student
        self._site("web", d.host("www"))
        self.file("ns", "/etc/bind/db.news.tp", zone_news(d))
        self.file("ns", zone_file(d), zone_company(d))
        self.file("ns", "/etc/bind/named.conf.local", "".join(
            f'zone "{zone}" {{ type primary; file "/etc/bind/db.{zone}"; }};\n' for zone in ("news.tp", d.domain)))
        self.cmd("ns", "systemctl restart named")         # its image has no link for `systemctl enable named` to change
        self._nft("fw", render_fw_ruleset())
        uml.start_guest(self, "edge", disks={}, nets=["eth0"])
        uml.guest_script(self, "edge", given_edge(d))
        self._site("gate", d.host("portal"))
        self.file("gate", _conf(d.host("portal")), gate_conf(d))
        self._nginx("gate")
        self._site("shop", d.host("shop"))
        install_quic_app(self, "shop", "shop", "The application of the shop", "shop", d.app_port)
        self.file("shop", _conf(d.host("shop")), shop_conf(d))
        self._nginx("shop")
        for site in d.sites:
            self._site("desk", d.host(site))
            self.file("desk", _conf(d.host(site)), site_conf(d, site))
            if d.fault(site) == FILTER:
                self.file("desk", f"{CONF_DIR}/tool.conf", tool_conf(d, site))
                self._nft("desk", desk_ruleset(d, site))
                self.cmd("desk", "systemctl enable -q nftables")
        self._nginx("desk")

    def save(self):
        """The disks of the guest and the rules of the two firewalls, which are not in the files of the machines."""
        uml.save_guest(self, "edge")
        for m in ("fw", "desk"):
            save_firewall(self, m)

    def restore(self):
        """What a machine loses when it starts again: its addresses, its rules, the services that started without them."""
        self._network()
        uml.restore_guest(self, "edge")
        self.cmd("ns", "systemctl restart named", step=2)
        for m, units in (("ref", "nginx quic-versions"), ("web", "nginx caddy"), ("gate", "nginx"), ("shop", "shop nginx"),
                         ("desk", "nginx")):
            self.cmd(m, f"for u in {units}; do if systemctl is-enabled -q $u; then systemctl restart $u; fi; done; true", step=2)
        for m in ("fw", "desk"):
            restore_firewall(self, m, step=2)

    @sre_state(user_allowed=True, description=tr("Start edge again as at the beginning (your work on edge for part 5 and for the bonus on the buffers is lost)."))
    def restart_edge(self):
        uml.start_guest(self, "edge", disks={}, nets=["eth0"], fresh=True)
        uml.guest_script(self, "edge", given_edge(self.data))

    # -- solutions ----------------------------------------------------------------------------

    @sre_state(user_allowed=False, description=tr("Part 1: solution (a capture of client and its keys in /shared, the answers typed)."))
    def solve_part1(self):
        # curl runs once the capture has begun; tshark is stopped by SIGINT once curl is done
        ref = self.data.ips.ref.ip
        self.cmd("client", f"rm -f {PCAP} {KEYLOG} {SERVER_ID}; "
                 f"tshark -q -i eth0 -w {PCAP} -a duration:15 -f 'udp port 443 and host {ref}' >/dev/null 2>&1 & "
                 f"tp=$!; for i in $(seq 40); do [ -s {PCAP} ] && break; sleep 0.25; done; sleep 0.5; "
                 f"SSLKEYLOGFILE={KEYLOG} curl -sS --http3-only --max-time 5 -o /dev/null https://{NEWS}/h3-secret.txt; "
                 f"sleep 1; kill -INT $tp 2>/dev/null; wait $tp; {server_id_cmd(ref)} > {SERVER_ID}; "
                 f"chmod a+r {PCAP} {KEYLOG}; test -s {SERVER_ID}", timeout=40)

    @sre_state(user_allowed=False, description=tr("Part 2: solution (nginx on web)."))
    def solve_part2(self):
        self.file("web", _conf(self.data.host("www")), web_conf(self.data))
        self._nginx("web")

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the HTTPS records of ns)."))
    def solve_part3(self):
        self.file("ns", zone_file(self.data), zone_company(self.data, solved=True))
        self.cmd("ns", f"named-checkzone {self.data.domain} {zone_file(self.data)} && systemctl restart named")

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the firewall of fw)."))
    def solve_part4(self):
        self._nft("fw", render_fw_ruleset(quic=True, reject=True))

    @sre_state(user_allowed=False, description=tr("Part 5: solution (migrations on edge)."))
    def solve_part5(self):
        uml.guest_script(self, "edge", solve_migration(self.data))

    @sre_state(user_allowed=False, description=tr("Part 6: solution (Retry on gate)."))
    def solve_part6(self):
        key = host_key(self.data)
        self.cmd("gate", f"test -s {key} || openssl rand -out {key} 80; chmod 600 {key}")
        self.file("gate", _conf(self.data.host("portal")), gate_conf(self.data, solved=True))
        self._nginx("gate")

    @sre_state(user_allowed=False, description=tr("Part 7: solution (0-RTT on shop)."))
    def solve_part7(self):
        self.file("shop", _conf(self.data.host("shop")), shop_conf(self.data, solved=True))
        self._nginx("shop")

    @sre_state(user_allowed=False, description=tr("Part 8: solution (the three sites of desk)."))
    def solve_part8(self):
        d = self.data
        for site in d.sites:
            self.file("desk", _conf(d.host(site)), site_conf(d, site, solved=True))
            if d.fault(site) == FILTER:
                self._nft("desk", desk_ruleset(d, site, solved=True))
        self._nginx("desk")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (Caddy on web)."))
    def solve_bonus_caddy(self):
        d = self.data
        host = d.host("www")
        self.file("web", f"/etc/caddy/{host}.crt", d.certs[host][0], owner="caddy:caddy")
        self.file("web", f"/etc/caddy/{host}.key", d.certs[host][1], permissions=0o600, owner="caddy:caddy")
        self.file("web", "/etc/caddy/Caddyfile", caddyfile(d))
        self.cmd("web", "systemctl enable -q caddy; systemctl restart caddy")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the version, typed)."))
    def solve_bonus_versions(self):
        self.cmd("client", f"quic-client vn {NEWS} {self.data.versions_port}")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the buffers of edge)."))
    def solve_bonus_buffers(self):
        uml.guest_script(self, "edge", solve_buffers(self.data))

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and every bonus, the answers typed."))
    def final(self):
        for solve in (self.solve_part1, self.solve_part2, self.solve_part3, self.solve_part4, self.solve_part5, self.solve_part6,
                      self.solve_part7, self.solve_part8, self.solve_bonus_caddy, self.solve_bonus_versions, self.solve_bonus_buffers):
            solve()


def server_id_cmd(ref, pcap: str = PCAP) -> str:
    """The connection ID the server gave itself, read in the capture."""
    return (f"tshark -r {pcap} -Y 'quic.long.packet_type == 0 && ip.src == {ref}' -T fields -e quic.scid 2>/dev/null"
            " | head -n 1 | cut -d, -f1")


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _number(value) -> str:
    return re.sub(r"\D", "", str(value or ""))


def _hexadecimal(value) -> str:
    return re.sub(r"^0x", "", re.sub(r"[\s:]", "", str(value or "").lower()))


def _lines(text: str) -> List[str]:
    return [" ".join(line.split()) for line in strip_comments(text).splitlines()]


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _element(self, name, points, part, ok, description, bonus=False):
        self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, grade=points * int(bool(ok)),
                               description=description, bonus=bonus, scope=params.BOTH_EVAL_SCOPE)

    def _part(self, name, description):
        return self.add_grade_part(no_tr(name), description)

    def _get(self, host: str, address, port: int = 443, **options):
        # over HTTP/3, one request in a thousand gets no answer from a server that is fine: asked again after a timeout
        if options.get("http3"):
            options["retry"] = 1
        return http_request(self, "probe", f"https://{host}{'' if port == 443 else f':{port}'}/", address, port, max_time=3, **options)

    def _serves(self, reply, host: str, version: str) -> bool:
        return reply.ok and reply.http_version == version and _token(self.get_data(), host) in reply.body

    def grade(self):
        d = self.get_data()
        www, cdn, portal, shop = (d.host(name) for name in ("www", "cdn", "portal", "shop"))

        # ---------------------------------------------------------------------
        # what the machines show (every test registered on every pass)
        # ---------------------------------------------------------------------
        # part 1: the files of /shared, read by the probe
        files = parse_file_status(self.test("probe", file_status_cmd(PCAP, KEYLOG), allow_error=True)[0])
        own_id = self.test("probe", f"head -c 200 {SERVER_ID} 2>/dev/null; true", allow_error=True)[0]
        plain, clear = (capture_summary(parse_tshark_rows(self.test("probe", command, timeout=30, allow_error=True)[0]), d.ips.client, d.ips.ref)
                        for command in (tshark_quic_cmd(PCAP), tshark_quic_cmd(PCAP, KEYLOG)))
        captured = bool(files.get(PCAP)) and plain.long_types.get("initial", 0) > 0 and bool(plain.server_ids)
        decrypted = captured and bool(files.get(KEYLOG)) and bool(clear.requests)
        # part 2 and the bonus on Caddy
        web_h3, web_h2 = self._get(www, d.ips.web, http3=True), self._get(www, d.ips.web, http2=True)
        web_quic = run_quic_client(self, "probe", "get", [f"https://{www}/"], d.ips.web, 443, parameters=True)
        web_unit = get_unit_state(self, "web", "nginx")
        caddy, caddy_unit = self._get(www, d.ips.web, d.caddy_port, http3=True), get_unit_state(self, "web", "caddy")
        # part 3
        records = {}
        for name in ("www", "@", "beta"):
            found = dig_query(self, "probe", d.ips.ns.ip, f"{d.domain if name == '@' else d.host(name)} HTTPS")
            records[name] = [rr for rr in map(parse_https_rr, found.rdata("HTTPS")) if rr] if found.has_flag("aa") else []
        # part 4: three requests of pc to ref
        fw_file = self.test("fw", f"cat {NFT_CONF}", allow_error=True)[0]
        self.test("fw", "nft list ruleset", allow_error=True)
        pc_h3 = http_request(self, "pc", f"https://{NEWS}/", d.ips.ref, 443, http3=True, max_time=3, retry=1)
        pc_other = http_request(self, "pc", f"https://{NEWS}:{d.other_port}/", d.ips.ref, d.other_port, http3=True, max_time=4)
        pc_h2 = http_request(self, "pc", f"https://{NEWS}/", d.ips.ref, 443, http2=True, max_time=4)
        # part 5 and the bonus on the buffers
        edge = parse_marked(self.test("edge", uml.guest_cmd(marked_cmd({
            "sockets": udp_buffers_cmd(443), "conf": "nginx -T 2>/dev/null", "limits": f"sysctl {RMEM} {WMEM}", "files": SYSCTL_FILES_CMD,
            "log": "tail -n 5 /var/log/nginx/error.log"})), timeout=uml.TEST_TIMEOUT, allow_error=True)[0])
        edge = {key: edge.get(key, ("", None))[0] for key in ("sockets", "conf", "limits", "files")}
        once, trip = (run_quic_client(self, "probe", "migrate", [f"https://{cdn}/"], d.ips.edge, 443, connections=connections,
                                      rebinds=rebinds, step_timeout=2) for connections, rebinds in ((MIGRATIONS, 1), (TRIPS, d.changes)))
        sockets = parse_udp_buffers(edge["sockets"])
        # one socket per worker, and as many as at the start
        workers = len(sockets) == d.workers and ["on"] in nginx_directive_values(edge["conf"], "quic_bpf")
        # part 6
        gate_quic = run_quic_client(self, "probe", "get", [f"https://{portal}/"], d.ips.gate, 443)
        gate_dump = self.test("gate", "nginx -T 2>&1", allow_error=True)[0]
        gate_files = parse_file_status(self.test("gate", nginx_files_status_cmd("quic_host_key", host_key(d)), allow_error=True)[0])
        # nginx takes a relative path from /etc/nginx
        named = [gate_files.get(words[0] if words[0].startswith("/") else f"/etc/nginx/{words[0]}")
                 for words in nginx_directive_values(gate_dump, "quic_host_key") if words]
        # part 7
        resumed = run_quic_client(self, "probe", "resume", [f"https://{shop}/", f"https://{shop}/order"], d.ips.shop, 443)
        first, second = resumed.get("first") or {}, resumed.get("second") or {}
        self.test("shop", "nginx -T 2>&1", allow_error=True)
        # part 8
        self.test("desk", "nginx -T 2>&1; nft list ruleset", allow_error=True)
        repaired = {}
        for site in d.sites:
            host, address = d.host(site), d.site_ip(site)
            h3, h2 = self._get(host, address, http3=True), self._get(host, address, http2=True)
            repaired[site] = all([self._serves(h3, host, "3"), self._serves(h2, host, "2"), alt_svc_offers(h2.header("alt-svc"))])
            if d.fault(site) == FILTER:
                tool = http_request(self, "probe", f"http://{address}:{d.tool_port}/", max_time=2)
                repaired[site] = repaired[site] and tool.code is None

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("QUIC: this session"),
            hash="4b1fd0a9c7e25836",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Then open a terminal on the machine of the part you want to do; you
work as **root**. The parts are **independent**, in any order.

| part | you work on | with |
|---|---|---|
| 1 - a connection seen from outside, then from inside | `client` | `ref` |
| 2 - a site over HTTP/3 | `web` | `client` to test |
| 3 - HTTP/3 in the DNS | `ns` | `client` to test |
| 4 - a firewall | `fw` | `pc` to test |
| 5 - connections that move | `edge` | `client` to test |
| 6 - Retry | `gate` | `client` to test |
| 7 - 0-RTT and an application | `shop` | `client` to test |
| 8 - repairs | `desk` | `client` to test |

The company `{domain}` has its servers on `wan` ({wan}), which plays the Internet; its office network `corp` ({corp}) is behind `fw`.

| machine | address | |
|---|---|---|
| `client` | {client} | your workstation: curl, `quic-client`, tshark, Wireshark, Firefox |
| `ref` = `{news}` | {ref} | a site of somebody else, over HTTP/3 already; no terminal |
| `web` = `{www}` | {web} | |
| `ns` | {ns} | the DNS server of `{domain}` and `news.tp` |
| `fw` | {fw_wan} and {fw_corp} | |
| `pc` | {pc} | a workstation of the office |
| `edge` = `{cdn}` | {edge} | |
| `gate` = `{portal}` | {gate} | |
| `shop` = `{shop}` | {shop_ip} | |
| `desk` | {desk1}, {desk2}, {desk3} | `{site1}`, `{site2}` and `{site3}`, one address each |
""").format(domain=d.domain, wan=d.nets.wan, corp=d.nets.corp, news=NEWS, www=www, cdn=cdn, portal=portal, shop=shop, client=d.ips.client.ip,
            ref=d.ips.ref.ip, web=d.ips.web.ip, ns=d.ips.ns.ip, fw_wan=d.ips.fw_wan.ip, fw_corp=d.ips.fw_corp.ip, pc=d.ips.pc.ip,
            edge=d.ips.edge.ip, gate=d.ips.gate.ip, shop_ip=d.ips.shop.ip, desk1=d.site_ip(d.sites[0]), desk2=d.site_ip(d.sites[1]),
            desk3=d.site_ip(d.sites[2]), site1=d.host(d.sites[0]), site2=d.host(d.sites[1]), site3=d.host(d.sites[2]))
            + tr("""
- Every machine knows these names, and trusts the certification authority that signed the certificates. On each server, the certificate
  and the key of a site are in `{ssl}/`, named after the site, and its pages in `/var/www/`.
- `/shared` is a directory that the machines have in common, but for `edge`, which does not see it.
- `edge` has a kernel of its own: you may change its limits, and `reboot` it (about ten seconds; the terminal comes back by itself). The
  state *Start edge again* gives it back as it was at the beginning.
- Write what you do in the configuration files: it must still be there after a restart.

The evaluation talks to your servers as a browser would, from another machine of `wan`, and from `pc` through `fw`; it reads your files of
`/shared` and the configuration of `fw`, `edge` and `gate`.
""").format(ssl=SSL_DIR)
            + instructor(tr("""
**For the teacher.** Every question ends with its solution, computed for this project. The state `final` applies them all and types the
answers; there is one state per part and per bonus.

- Faults of `desk`: {faults}.
- `edge` is a User Mode Linux guest: `quic_bpf` and `net.core.rmem_max` belong to the kernel, which a rootless machine may not change.
- An evaluation lasts about 20 s on an untouched project, which makes the clients wait for their timeouts, and 6 s once everything is done.
""").format(faults=", ".join(f"{d.host(site)} = {d.fault(site)}" for site in d.sites))),
        )

        # =====================================================================
        # Part 1
        # =====================================================================
        part1 = self._part("part1", tr("Part 1 - A connection seen from outside, then from inside"))
        q = self.question_form(
            section=self.section(0),
            title=tr("What a capture shows, and what the keys add"),
            hash="b7c3e85d10f49a62",
            description=tr("""
Everything happens on `client`, with the site `{news}` of `ref`. Sections @@ref:handshake@@ and @@ref:decrypt@@.

**1.** `https://{news}/h3-secret.txt` holds a sentence that `ref` gives over HTTP/3 only. Ask for it over HTTP/2, then over HTTP/3.

**2.** Capture into `{pcap}` one HTTP/3 request to `ref`, from its first packet, while curl writes the TLS secrets of that connection
into `{keys}`.

**3.** Read the capture **without** the keys: who chooses which connection ID is still visible. `ref` gives itself an ID, the *source* ID of
its first packet. Write it in `{own}`, in hexadecimal, alone on its line.

**4.** Read it **with** the keys. The transport parameters of a server travel in its *EncryptedExtensions*: find how many request streams
`ref` lets a client open at the same time, and after how long without traffic it closes a connection.

Leave the three files in `/shared`.
""").format(news=NEWS, pcap=PCAP, keys=KEYLOG, own=SERVER_ID)
            + hint(tr("""
**Hint 1.** The options of curl: section @@ref:tools@@. `SSLKEYLOGFILE`, the filters and the options of tshark: section @@ref:decrypt@@. The two forms of
header and the IDs they carry: section @@ref:packets@@.
"""))
            + hint(tr("""
**Hint 2.**

- Over HTTP/2 the answer is `HTTP/3 only` (code 426), on purpose.
- Start tshark **before** curl, or the first packets are missing. The variable goes in front of `curl`, in the same command.
- `-Y http3` shows nothing although `-Y quic` shows packets: the keys are those of another connection. curl **appends** to the file: make the
  capture and the request again together, and keep the file of the keys.
- Of the packets of `ref`, `-T fields -e quic.scid` prints the source ID. Two values with a comma between them: two packets in one datagram, with
  the same ID.
- The parameters are in the TLS message of type 8, `-V` shows them one by one; for each, the value is **after** the parenthesis, `(len=...)` is its length.
"""), level=2)
            + hint(tr("""
**Hint 3.** In a single terminal of `client` (tshark runs ten seconds in the background):

```
curl -sS --http3-only https://{news}/h3-secret.txt
rm -f {pcap} {keys}
tshark -q -i eth0 -f "udp port 443 and host {ref}" -a duration:10 -w {pcap} &
sleep 2
SSLKEYLOGFILE={keys} curl -sS --http3-only -o /dev/null https://{news}/
wait
tshark -r {pcap} -Y 'quic.long.packet_type == 0 && ip.src == {ref}' -T fields -e quic.scid
tshark -r {pcap} -o tls.keylog_file:{keys} -Y 'tls.handshake.type == 8' -V | grep -E 'max_streams_bidi|max_idle_timeout'
```

Copy the ID of the last command but one, up to the comma if there is one, into `{own}`: `echo ID > {own}`.
""").format(news=NEWS, pcap=PCAP, keys=KEYLOG, ref=d.ips.ref.ip, own=SERVER_ID), level=3)
            + instructor(tr("""
**Solution.** The sentence is "{sentence}". Then:

```
tshark -q -i eth0 -f "udp port 443 and host {ref}" -a duration:10 -w {pcap} &
sleep 2
SSLKEYLOGFILE={keys} curl -sS --http3-only -o /dev/null https://{news}/
wait
{own_id} > {own}
tshark -r {pcap} -o tls.keylog_file:{keys} -Y 'tls.handshake.type == 8' -V | grep -i parameter
```

`initial_max_streams_bidi` = **{streams}** (`http3_max_concurrent_streams` of nginx) and `max_idle_timeout` = **{idle}** ms
(`keepalive_timeout {seconds}s`). The Initial packets are readable without the keys: theirs come from the ID the client chose, which everybody
sees; the EncryptedExtensions are not. The ID changes at each connection: any connection of the capture is accepted.
""").format(sentence=d.sentence, ref=d.ips.ref.ip, pcap=PCAP, keys=KEYLOG, news=NEWS, own=SERVER_ID, own_id=server_id_cmd(d.ips.ref.ip),
            streams=d.ref_streams, idle=d.ref_idle * 1000, seconds=d.ref_idle))
            + tr("""
**Your answers.**

- The sentence of `h3-secret.txt`: @@{sentence:.*}@@
- Request streams a client may open at the same time (`initial_max_streams_bidi`): @@{streams:[0-9 ]*}@@
- Time without traffic before `ref` closes, in milliseconds (`max_idle_timeout`): @@{idle:[0-9 ]*}@@
"""),
            cheat_answers={state: {"sentence": d.sentence, "streams": str(d.ref_streams), "idle": str(d.ref_idle * 1000)}
                           for state in ("final", "solve_part1")},
        )
        self._element("sentence", 3, part1, same(q.get("sentence"), d.sentence), tr("the sentence served over HTTP/3 only"))
        self._element("capture", 2, part1, captured, tr("{pcap}: a QUIC connection between client and ref, from its first packet").format(pcap=PCAP))
        self._element("keys", 3, part1, decrypted, tr("{keys} decrypts it: an HTTP/3 request is readable").format(keys=KEYLOG))
        self._element("server_id", 2, part1, captured and _hexadecimal(own_id) in plain.server_ids, tr("the connection ID ref gave itself"))
        self._element("streams", 2, part1, _number(q.get("streams")) == str(d.ref_streams), tr("the streams a client may open"))
        self._element("idle", 2, part1, _number(q.get("idle")) == str(d.ref_idle * 1000), tr("the idle timeout of ref"))

        # =====================================================================
        # Part 2
        # =====================================================================
        part2 = self._part("part2", tr("Part 2 - A site over HTTP/3"))
        conf = _conf(www)
        self.question_text(
            section=self.section(0),
            title=tr("Serve {www} with nginx").format(www=www),
            hash="e2906fb48ad1573c",
            description=tr("""
Section @@ref:nginx@@. On `web`, nginx is installed, stopped, and has no site. In a file of `{directory}`, write the server of `{www}`: its pages are
in `{root}`, its certificate and its key in `{ssl}/`.

- It serves HTTP/3 on UDP 443, and HTTP/2 on TCP 443 for the clients that cannot or do not know yet;
- its answers announce HTTP/3 on port 443, an information the clients may keep **{age}** seconds;
- a client may open **{streams}** request streams at the same time;
- a connection without traffic is closed after **{idle}** seconds;
- nginx starts with the machine.

From `client`:

```
curl -sS --http3-only -w '%{{http_version}}\\n' https://{www}/
curl -sSI --http2 https://{www}/
rm -f /tmp/as; for i in 1 2; do curl -sS --alt-svc /tmp/as -o /dev/null -w '%{{http_version}}\\n' https://{www}/; done
```

The last line shows a client that comes over HTTP/2, reads the announcement, and comes back over HTTP/3.
""").format(directory=CONF_DIR, www=www, root=_root(www), ssl=SSL_DIR, age=d.web_age, streams=d.web_streams, idle=d.web_idle)
            + hint(tr("""
**Hint 1.** Section @@ref:nginx@@ has a complete `server` block and a table of the directives: the two limits are those that become the transport parameters
`initial_max_streams_bidi` and `max_idle_timeout`. The lifetime of the announcement is the `ma` of section @@ref:discovery@@.
"""))
            + hint(tr("""
**Hint 2.**

- `nginx -t` first, always. `unknown directive "ma=..."`: the value of the header has a semicolon and double quotes, put it between single quotes.
- `Connection refused` with `--http3-only`: nothing listens on UDP 443 (`ss -uln`). **Two** `listen` lines are needed, one with `quic`, one with `ssl`.
- Over HTTP/3, the page that comes one time and not the next: `reuseport` is missing.
- `curl --http2` that answers `HTTP/1.1`: the line that enables HTTP/2 is missing.
- `systemctl reload nginx` applies a change; *not active, cannot reload* means that it has never been started.
"""), level=2)
            + hint(tr("""
**Hint 3.** `{conf}`:

```
{block}```

then `nginx -t && systemctl enable --now nginx`, and `systemctl reload nginx` after each change.
""").format(conf=conf, block=web_conf(d)), level=3)
            + instructor(tr("""
**Solution.** `{conf}`:

```
{block}```

then `nginx -t && systemctl enable --now nginx`. With `reuseport`, `ss -uln` shows one socket per worker.
""").format(conf=conf, block=web_conf(d))),
        )
        limits = web_quic.get("server_parameters") or {}
        served = self._serves(web_h3, www, "3")
        ages = [offer["ma"] for offer in parse_alt_svc(web_h2.header("alt-svc")) if offer["alpn"] == "h3" and offer["port"] == 443]
        self._element("http3", 5, part2, served, tr("the site over HTTP/3, its certificate accepted"))
        self._element("http2", 3, part2, self._serves(web_h2, www, "2"), tr("the site over HTTP/2 as well"))
        self._element("announcement", 3, part2, self._serves(web_h2, www, "2") and ages == [d.web_age],
                      tr("HTTP/3 announced on port 443, for the time asked"))
        self._element("web_streams", 2, part2, limits.get("initial_max_streams_bidi") == d.web_streams, tr("the number of request streams"))
        self._element("web_idle", 2, part2, limits.get("max_idle_timeout") == d.web_idle * 1000, tr("the idle timeout"))
        self._element("web_boot", 3, part2, served and web_unit == {"active": "active", "enabled": "enabled"},
                      tr("nginx runs and starts with the machine"))

        # =====================================================================
        # Part 3
        # =====================================================================
        part3 = self._part("part3", tr("Part 3 - HTTP/3 in the DNS"))
        zone, beta = zone_file(d), d.host("beta")
        self.question_text(
            section=self.section(0),
            title=tr("Tell the clients before they connect"),
            hash="5d8a27c1f6b0e394",
            description=tr("""
Section @@ref:discovery@@. `ns` (BIND) serves `{domain}` from `{zone}`. Add three HTTPS records to it:

- `{www}`: HTTP/3 and HTTP/2, on the name itself, on the usual port;
- `{domain}`, the top of the zone, where no `CNAME` is allowed: an **alias** of `{www}`;
- `{beta}`: a test site on the machine of `{www}`, HTTP/3 only, on port **{port}** (only the record is asked, the site comes later).

`www.news.tp` already has such a record. Check the zone, load it again and ask, from any machine:

```
dig www.news.tp HTTPS +short
dig {www} HTTPS +short
```
""").format(domain=d.domain, zone=zone, www=www, beta=beta, port=d.beta_port)
            + hint(tr("""
**Hint 1.** Section @@ref:discovery@@ has one record of each kind, in the order priority, target, parameters. The other lines of `{zone}` show how the names are
written there.
""").format(zone=zone))
            + hint(tr("""
**Hint 2.**

- Without a final dot, the zone is added to a name: `{www}` becomes `{www}.{domain}`. `named-checkzone` says `OK`, dig finds nothing.
- An alias has the priority 0 and no parameter. The top of the zone is written `@`.
- A forgotten target: `unexpected token`, and `not loaded due to errors`.
- `rndc reload` says that all is well even when the zone is refused: `journalctl -u named -n 5` tells. `zone serial (...) unchanged`: increase the first number
  of the `SOA`.
""").format(www=www, domain=d.domain), level=2)
            + hint(tr("""
**Hint 3.** In `{zone}`, a larger number on the `SOA` line, and at the end:

```
{records}
```

then `named-checkzone {domain} {zone} && rndc reload {domain}`.
""").format(zone=zone, domain=d.domain, records="\n".join(f"{name}\tIN\t{kind}\t{value}" for name, kind, value in https_records(d))), level=3)
            + instructor(tr("""
**Solution.** In `{zone}`, a larger serial number, and:

```
{records}
```

then `named-checkzone {domain} {zone} && rndc reload {domain}`. The target `.` is the name itself; for `beta` it is `{www}.`, whose address the client then
uses, with the port of the record.
""").format(zone=zone, domain=d.domain, www=www, records="\n".join(f"{name}\tIN\t{kind}\t{value}" for name, kind, value in https_records(d)))),
        )

        def service(name: str, targets, alpn: List[str], port: int) -> bool:
            found = records[name]
            return bool(found) and all(rr["priority"] >= 1 and rr["target"].lower() in targets and sorted(rr["alpn"]) == alpn
                                       and rr["params"].get("port", "443") == str(port) for rr in found)

        self._element("service", 3, part3, service("www", (".", f"{www}."), ["h2", "h3"], 443), tr("the service of {www}").format(www=www))
        self._element("alias", 2, part3, [(rr["priority"], rr["target"].lower()) for rr in records["@"]] == [(0, f"{www}.")],
                      tr("the alias at the top of the zone"))
        self._element("other_port", 3, part3, service("beta", (f"{www}.",), ["h3"], d.beta_port), tr("the service of {beta}").format(beta=beta))

        # =====================================================================
        # Part 4
        # =====================================================================
        part4 = self._part("part4", tr("Part 4 - A firewall"))
        self.question_text(
            section=self.section(0),
            title=tr("Let QUIC out, and refuse the rest politely"),
            hash="93f6b20e7d4c1a58",
            description=tr("""
Section @@ref:middleboxes@@. `fw` is between the office network (`eth1`) and the outside (`eth0`). It translates the addresses and lets out TCP 80 and 443, DNS and
ping; the rest is dropped without a word. Its rules are in `{conf}`.

**1.** From `pc`, look at what a user gets: `--http3` tries QUIC **and** TCP, `--http3-only` has no way out. `ref` also listens with QUIC on UDP {other}.

```
curl -sS --http3 -o /dev/null -w '%{{http_version}} %{{time_total}} s\\n' https://{news}/
curl -sS --http3-only --max-time 5 https://{news}/
curl -sS --http3-only --max-time 5 https://{news}:{other}/
```

**2.** On `fw`, change `{conf}`, and load it (`nft -f {conf}`), so that from the office:

- QUIC leaves to UDP port 443, and to no other port;
- any other UDP is **refused at once**: a program that tries it gets an error immediately, not after a timeout;
- what already passed still passes.
""").format(conf=NFT_CONF, other=d.other_port, news=NEWS)
            + hint(tr("""
**Hint 1.** The two rules are at the end of section @@ref:middleboxes@@, with a word on their order. The chain to change is `forward`: what crosses the firewall.
"""))
            + hint(tr("""
**Hint 2.**

- The replies need no rule: `ct state established,related accept` takes them.
- `Connection timed out` after five seconds: the datagrams are dropped. `Connection refused` in a few milliseconds: they are rejected. The third command must
  end the second way.
- A `reject` of UDP placed before the rule of DNS also stops the names: `dig {news}` from `pc` tells.
- A rule added by `nft add rule` works, and goes away with the next `nft -f`: write it in the file.
""").format(news=NEWS), level=2)
            + hint(tr("""
**Hint 3.** In the chain `forward` of `{conf}`, the first line under the one of TCP, the second one at the end of the chain:

```
		iifname "eth1" oifname "eth0" udp dport 443 accept
		iifname "eth1" meta l4proto udp reject
```

then `nft -f {conf}`.
""").format(conf=NFT_CONF), level=3)
            + instructor(tr("""
**Solution.** `{conf}`:

```
{ruleset}```

then `nft -f {conf}`. Before: `--http3` answers 2 (curl gives up QUIC), `--http3-only` waits for its timeout (error 28). After: 3, and for UDP {other} the error 7 in
a few milliseconds, thanks to the ICMP *port unreachable* of `fw`.
""").format(conf=NFT_CONF, other=d.other_port, ruleset=render_fw_ruleset(quic=True, reject=True))),
        )
        quic_leaves = pc_h3.ok and pc_h3.http_version == "3"
        rules = _lines(fw_file)
        self._element("quic_leaves", 5, part4, quic_leaves, tr("pc reaches {news} over HTTP/3").format(news=NEWS))
        self._element("refused", 4, part4, refused_at_once(pc_other), tr("UDP {other} is refused at once").format(other=d.other_port))
        self._element("tcp_kept", 2, part4, quic_leaves and pc_h2.ok and pc_h2.http_version == "2", tr("HTTP/2 over TCP still passes"))
        self._element("rules_kept", 3, part4, any("udp" in rule and re.search(r"\b443\b", rule) and "accept" in rule for rule in rules)
                      and any("reject" in rule for rule in rules), tr("both rules are in {conf}").format(conf=NFT_CONF))

        # =====================================================================
        # Part 5
        # =====================================================================
        part5 = self._part("part5", tr("Part 5 - Connections that move"))
        self.question_text(
            section=self.section(0),
            title=tr("Survive a change of address, then several"),
            hash="0c7be4915fa2d386",
            description=tr("""
Section @@ref:cid@@. `edge` serves `{cdn}` over HTTP/3 with **{workers}** nginx workers. A phone that leaves the Wi-Fi keeps its connection, but changes address and port;
`quic-client` does the same. From `client`:

```
quic-client migrate --connections 5 https://{cdn}/              # each one changes address once
quic-client migrate --connections 2 --rebinds {changes} https://{cdn}/  # each one changes address {changes} times in a row
```

On `edge`, make every connection survive, in both cases, and **keep the {workers} workers**, each with its own UDP socket (`ss -uln`): with a single one
the connections would survive too, but the server would use one processor only, and this does not count here.
""").format(cdn=cdn, workers=d.workers, changes=d.changes)
            + hint(tr("""
**Hint 1.** Two causes, two directives, both explained in section @@ref:cid@@; the table of section @@ref:nginx@@ gives the context of each.
"""))
            + hint(tr("""
**Hint 2.**

- A lost connection ends with `TimeoutError` after `after rebinding #1`: the datagrams reach a worker that does not know it. By chance some reach the right one: the
  total changes from one run to the next until you have corrected it.
- With the second command, everything passes at the first change and nothing at the second: the spare connection IDs are missing.
- The first directive goes in the *main* context, outside any brace, before `events {{`. Elsewhere `nginx -t` says `"quic_bpf" directive is not allowed here`.
""").format(), level=2)
            + hint(tr("""
**Hint 3.** First line of `/etc/nginx/nginx.conf`:

```
quic_bpf on;
```

In `{conf}`, under `http3 on;`:

```
    quic_active_connection_id_limit {spare};
```

then `nginx -t && systemctl restart nginx`.
""").format(conf=_conf(cdn), spare=spare_ids(d)), level=3)
            + instructor(tr("""
**Solution.** With `reuseport`, the kernel chooses the socket, hence the worker, from the addresses and the ports. `quic_bpf on;`, first line of
`/etc/nginx/nginx.conf`, loads a program in the kernel that chooses by connection ID. For several changes in a row, `quic_active_connection_id_limit {spare};` in the
`server` block of `{conf}` (3 is enough; 2 is the default). Then `nginx -t && systemctl restart nginx`: 5 of 5, and 2 of 2.

The evaluation wants {workers} UDP sockets, {once} connections that all survive one change, {trips} that survive {changes} changes.
""").format(conf=_conf(cdn), spare=spare_ids(d), workers=d.workers, once=MIGRATIONS, trips=TRIPS, changes=d.changes)),
        )
        self._element("migration", 10, part5, workers and once.get("migrated") == MIGRATIONS,
                      tr("every connection survives a change of address, with all the workers"))
        self._element("trip", 6, part5, workers and trip.get("migrated") == TRIPS,
                      tr("connections survive {changes} changes in a row").format(changes=d.changes))

        # =====================================================================
        # Part 6
        # =====================================================================
        part6 = self._part("part6", tr("Part 6 - Retry"))
        key = host_key(d)
        self.question_text(
            section=self.section(0),
            title=tr("Check who asks before working for them"),
            hash="a81d64f03be9c275",
            description=tr("""
Section @@ref:validation@@. `gate` serves `{portal}` over HTTP/3, and does its cryptography for anybody who sends a datagram, whatever the source address it carries.
`quic-client get https://{portal}/`, from `client`, says `Retry received: no`.

On `gate`:

- a client must show that it receives what is sent to its address **before** the handshake;
- the tokens given to the clients must still be good after nginx has been restarted: give nginx a key of 80 random bytes for them, in `{key}`, that **only root can
  read**.
""").format(portal=portal, key=key)
            + hint(tr("""
**Hint 1.** Section @@ref:validation@@ explains both; the two directives are in the table of section @@ref:nginx@@. `openssl rand` makes random bytes.
"""))
            + hint(tr("""
**Hint 2.**

- Make the key first: without the file, `nginx -t` says `open() "{key}" failed (2: No such file or directory)`.
- `openssl rand` makes a file that everybody can read: `ls -l` shows it.
- `systemctl reload nginx` says nothing when the configuration is wrong, and the old one stays: `nginx -t` first.
- To see it on the wire: `tshark -i eth0 -f "udp port 443" -T fields -e ip.src -e quic.long.packet_type -e quic.token_length`; the type 3 is the Retry, and the next
  Initial carries a token.
""").format(key=key), level=2)
            + hint(tr("""
**Hint 3.**

```
openssl rand -out {key} 80
chmod 600 {key}
```

In `{conf}`, under `http3 on;`:

```
    quic_retry on;
    quic_host_key {key};
```

then `nginx -t && systemctl reload nginx`.
""").format(key=key, conf=_conf(portal)), level=3)
            + instructor(tr("""
**Solution.** `openssl rand -out {key} 80; chmod 600 {key}`, then in the `server` block of `{conf}`:

```
    quic_retry on;
    quic_host_key {key};
```

and `nginx -t && systemctl reload nginx`. `quic-client get` says `Retry received: yes`: one more round trip, for the first connection only (the `NEW_TOKEN` of the
server serves for the next one).
""").format(key=key, conf=_conf(portal))),
        )
        self._element("retry", 6, part6, bool(gate_quic.get("retry")) and response_of(gate_quic, "/").get("status") == 200,
                      tr("gate answers with a Retry, then serves the page"))
        self._element("host_key", 4, part6, any(found and found[0] >= 80 and not found[1] & 0o077 for found in named),
                      tr("the key of the tokens, readable by root only"))

        # =====================================================================
        # Part 7
        # =====================================================================
        part7 = self._part("part7", tr("Part 7 - 0-RTT and an application"))
        self.question_text(
            section=self.section(0),
            title=tr("Answer at the first packet, without selling twice"),
            hash="7e52c9ab06d8f413",
            description=tr("""
Section @@ref:zerortt@@. On `shop`, nginx receives the requests for `{shop}` and passes them to an application (service `shop`, 127.0.0.1:{port}), which you cannot change:
`/` is the catalog, `/order` places an order. The application knows that an early request can be a replayed one, and refuses to take an order from it, with `425 Too
Early`... provided it is told, by the header `Early-Data: 1`.

`quic-client resume` opens two connections; in the second one it sends its requests in 0-RTT. From `client`:

```
quic-client resume https://{shop}/ https://{shop}/order
```

On `shop`, in `{conf}`, make nginx accept 0-RTT, so that the catalog is served without waiting for the handshake, and make sure the application knows which requests came
that way. Its catalog says what it was told (`early data: yes`), and `journalctl -u shop` too.
""").format(shop=shop, port=d.app_port, conf=_conf(shop))
            + hint(tr("""
**Hint 1.** The block of section @@ref:zerortt@@ has the two lines to add, each in its context.
"""))
            + hint(tr("""
**Hint 2.**

- Read the **second** connection. `session resumed: yes; 0-RTT: rejected`: nginx does not accept early data yet.
- `0-RTT: accepted` but `early data: no`, and `/order` answers 200: the application was not told. This is the dangerous state.
- A `proxy_set_header` in the `server` block has no effect here: the `location` has one of its own, and then inherits none.
- `/order` must still answer 200 in the first connection, after its handshake.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `{conf}`, under `http3 on;`:

```
    ssl_early_data on;
```

and in `location /`, under the other `proxy_set_header`:

```
        proxy_set_header Early-Data $ssl_early_data;
```

then `nginx -t && systemctl reload nginx`.
""").format(conf=_conf(shop)), level=3)
            + instructor(tr("""
**Solution.** `{conf}`:

```
{block}```

then `nginx -t && systemctl reload nginx`. In the second connection: `GET / (stream 0, 0-RTT) -> 200` with `early data: yes`, `GET /order (stream 4, 0-RTT) -> 425`; in the
first one `/order` answers 200. A client that gets 425 sends its order again after the handshake.
""").format(conf=_conf(shop), block=shop_conf(d, solved=True))),
        )
        early = response_of(second, "/")
        told = bool(second.get("early_data_accepted")) and early.get("status") == 200 and "early data: yes" in (early.get("body") or "")
        self._element("early_page", 6, part7, told, tr("the catalog is served in 0-RTT, and the application knows it"))
        self._element("early_order", 6, part7, bool(second.get("early_data_accepted")) and response_of(second, "/order").get("status") == 425,
                      tr("an order in 0-RTT is refused with 425"))
        self._element("normal_order", 4, part7, told and response_of(first, "/order").get("status") == 200,
                      tr("an order after the handshake is taken"))

        # =====================================================================
        # Part 8
        # =====================================================================
        part8 = self._part("part8", tr("Part 8 - Repairs"))
        complaints = {
            PORT: tr("the first visit is fine, the next ones fail or are slow: *cannot connect*. The page itself has not changed."),
            FILTER: tr("the site is fine in a browser, but always over HTTP/2; the monitoring tool, which only speaks HTTP/3, says *timed out*."),
            OFF: tr("since the last change of its configuration, the monitoring tool says that its QUIC connection is closed as soon as it is opened."),
            NAME: tr("every browser shows a security warning, whatever the version of HTTP."),
            LISTEN: tr("never over HTTP/3; the monitoring tool says *connection refused* at once, though HTTP/2 is fine."),
        }
        tickets = no_tr("")
        for site in d.sites:
            tickets += no_tr(f"- `{d.host(site)}` ({d.site_ip(site)}): ") + complaints[d.fault(site)] + no_tr("\n")
        clues = {
            PORT: tr("`curl -sSI --http2 https://{host}/` shows what the site announces: compare it with the port it listens on (`ss -uln`)."),
            FILTER: tr("nginx listens (`ss -uln`), nothing arrives: `nft list ruleset`, and the file it comes from. A tool of the company listens on TCP {tool} of the same address."),
            OFF: tr("a QUIC server answers, and does not speak HTTP/3: read its `server` block line by line."),
            NAME: tr("`openssl x509 -in FILE -noout -ext subjectAltName` on the file its `server` block names."),
            LISTEN: tr("`ss -uln` shows two addresses out of three: what does its `server` block listen on?"),
        }
        repairs = {
            PORT: tr("in `{conf}`, the header says `h3=\":443\"`."),
            FILTER: tr("in `{nft}`, before the `drop`: `ip daddr {address} udp dport 443 accept`, then `nft -f {nft}`."),
            OFF: tr("in `{conf}`, `http3 on;`."),
            NAME: tr("in `{conf}`, `ssl_certificate {cert};` and `ssl_certificate_key {key};`."),
            LISTEN: tr("in `{conf}`, one more line: `listen {address}:443 quic reuseport;`."),
        }

        def about(texts):
            """One line per site, for its own fault."""
            lines = no_tr("")
            for site in d.sites:
                host = d.host(site)
                lines += no_tr(f"- `{host}`: ") + texts[d.fault(site)].format(
                    host=host, conf=_conf(host), cert=_cert(host), key=_key(host), address=d.site_ip(site), nft=NFT_CONF, tool=d.tool_port) + no_tr("\n")
            return lines

        self.question_text(
            section=self.section(0),
            title=tr("Three tickets"),
            hash="f49d13b8e6507ac2",
            description=tr("""
`desk` serves three sites, one address each, one file each in `{directory}`. Each one has **one** fault. The users say:

""").format(directory=CONF_DIR)
            + tickets
            + tr("""
Section @@ref:repair@@. Find each fault from `client`, then repair it on `desk`. A site is repaired when it answers over HTTP/3 and over HTTP/2, with a certificate the clients
accept, and announces HTTP/3 on the usual port. Repair, do not remove: what a firewall closes must stay closed.
""")
            + hint(tr("""
**Hint 1.** For each site, from `client`: `curl -sS --http3-only --max-time 4 https://SITE/`, then `curl -sSI --http2 https://SITE/`. The table of section @@ref:repair@@
gives the meaning of each error.
"""))
            + hint(tr("""
**Hint 2.**

""") + about(clues), level=2)
            + hint(tr("""
**Hint 3.**

""") + about(repairs) + tr("""
Then `nginx -t && systemctl restart nginx`.
"""), level=3)
            + instructor(tr("""
**Solution.**

""") + about(repairs) + tr("""
Then `nginx -t && systemctl restart nginx`.
""")),
        )
        for number, site in enumerate(d.sites, 1):
            self._element(f"ticket_{number}", 4, part8, repaired[site], tr("{host} is repaired").format(host=d.host(site)))

        # =====================================================================
        # Bonuses
        # =====================================================================
        bonus = self._part("bonus_caddy", tr("Bonus - Caddy"))
        self.question_text(
            section=self.section(0),
            title=tr("Bonus: the same site with Caddy"),
            hash="3a0e7f5c82b1d964",
            description=tr("""
Section @@ref:nginx@@. On `web`, also serve `{www}` with **Caddy**, on port **{port}**, over HTTP/3 too, with the same pages and the same certificate. It starts with the machine.

```
curl -sS --http3-only -w '%{{http_version}}\\n' https://{www}:{port}/
```
""").format(www=www, port=d.caddy_port)
            + hint(tr("""
**Hint 1.** The end of section @@ref:nginx@@ has a whole `Caddyfile`, and says who must be able to read the key.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl` only says that the service failed, `journalctl -u caddy -n 5` says why.
- `permission denied` on the key: Caddy runs as `caddy`, not as root. Give it copies of its own in `/etc/caddy`.
- `listen tcp :80: bind: address already in use`: `auto_https off` is missing, or the site `:80` of the original file is still there.
"""), level=2)
            + hint(tr("""
**Hint 3.** `cp {cert} {key} /etc/caddy/` and `chown caddy:caddy /etc/caddy/{www}.*`; the whole `/etc/caddy/Caddyfile`:

```
{caddyfile}```

then `systemctl enable caddy && systemctl restart caddy`.
""").format(cert=_cert(www), key=_key(www), www=www, caddyfile=caddyfile(d)), level=3)
            + instructor(tr("""
**Solution.** `cp {cert} {key} /etc/caddy/; chown caddy:caddy /etc/caddy/{www}.*`; `/etc/caddy/Caddyfile`:

```
{caddyfile}```

then `systemctl enable caddy && systemctl restart caddy`. Caddy enables HTTP/3 and announces it by itself.
""").format(cert=_cert(www), key=_key(www), www=www, caddyfile=caddyfile(d))),
        )
        self._element("caddy", 5, bonus, self._serves(caddy, www, "3") and caddy_unit["enabled"] == "enabled",
                      tr("the site over HTTP/3 on port {port}, also after a start of the machine").format(port=d.caddy_port), bonus=True)

        bonus = self._part("bonus_versions", tr("Bonus - Versions"))
        q = self.question_form(
            section=self.section(0),
            title=tr("Bonus: which QUIC do you speak?"),
            hash="d6b4910c3e7fa825",
            description=tr("""
Section @@ref:packets@@. On UDP port **{port}** of `{news}`, a server lists the versions of QUIC it knows to whoever proposes one it does not. One of them is an **experimental**
version: neither one of the two published by the IETF (sections @@ref:packets@@ and @@ref:layers@@), nor a reserved one, which only serves to provoke this answer. From `client`:

```
quic-client vn {news} {port}
```
""").format(port=d.versions_port, news=NEWS)
            + hint(tr("""
**Hint 1.** The packet *Version Negotiation* and the form of the reserved versions are with the long headers, in section @@ref:packets@@.
"""))
            + hint(tr("""
**Hint 2.** Four versions are listed. `quic-client` names two of them. Of the other two, look at every second digit.
"""), level=2)
            + hint(tr("""
**Hint 3.** The reserved one has an `a` as its second, fourth, sixth and eighth digit after `0x`. The answer is the other one that `quic-client` does not name.
"""), level=3)
            + instructor(tr("""
**Solution.** The list is {versions}: QUIC v1, QUIC v2 (`0x6b3343cf`), a reserved version (`0x?a?a?a?a`) and the experimental one, **{version}**.
""").format(versions=", ".join(f"`{v}`" for v in d.versions), version=d.version))
            + tr("""
The experimental version, in hexadecimal: @@{version:[0-9A-Fa-fxX ]*}@@
"""),
            cheat_answers={state: {"version": d.version} for state in ("final", "solve_bonus_versions")},
        )
        self._element("version", 3, bonus, _hexadecimal(q.get("version")) == _hexadecimal(d.version), tr("the experimental version"), bonus=True)

        bonus = self._part("bonus_buffers", tr("Bonus - Larger buffers"))
        self.question_text(
            section=self.section(0),
            title=tr("Bonus: room for the datagrams"),
            hash="68c2fa1d9e5b7043",
            description=tr("""
Section @@ref:buffers@@. On `edge`:

- let a program ask for buffers of up to **{limit}** bytes, for reception and for sending, now and after each boot;
- give the QUIC sockets of nginx buffers of **{size} MiB** in both directions. `ss -ulnm` must show it.
""").format(limit=d.limit, size=d.buffer)
            + hint(tr("""
**Hint 1.** Everything is in section @@ref:buffers@@: a file of `/etc/sysctl.d` for the kernel, two options of `listen` for nginx.
"""))
            + hint(tr("""
**Hint 2.**

- `rb425984` in `ss -ulnm`: nginx asked for more than the kernel allowed, and got twice the default maximum. Set the limits first, then restart nginx.
- The file must have a name that ends with `.conf`; `sysctl --system` reads it as the boot does.
- `ss` must show twice the size asked: {double} for {size} MiB.
""").format(double=2 * d.buffer * 1024 * 1024, size=d.buffer), level=2)
            + hint(tr("""
**Hint 3.** In `{file}`:

```
{lines}```

then `sysctl --system`. In `{conf}`:

```
    listen 443 quic reuseport rcvbuf={size}m sndbuf={size}m;
```

then `nginx -t && systemctl restart nginx`.
""").format(file=SYSCTL_CONF, lines=sysctl_lines(d), conf=_conf(cdn), size=d.buffer), level=3)
            + instructor(tr("""
**Solution.** `{file}`:

```
{lines}```

then `sysctl --system`; in `{conf}`, `listen 443 quic reuseport rcvbuf={size}m sndbuf={size}m;`, then `nginx -t && systemctl restart nginx`. `ss -ulnm` shows
`rb{double}` and `tb{double}` on each socket.
""").format(file=SYSCTL_CONF, lines=sysctl_lines(d), conf=_conf(cdn), size=d.buffer, double=2 * d.buffer * 1024 * 1024)),
        )
        now, written = parse_sysctls(edge["limits"]), parse_sysctls(edge["files"])
        size = 2 * d.buffer * 1024 * 1024
        self._element("buffer_limits", 2, bonus, all(values.get(name) == str(d.limit) for values in (now, written) for name in (RMEM, WMEM)),
                      tr("the limits of the kernel, now and at each boot"), bonus=True)
        self._element("buffers", 2, bonus, bool(sockets) and all(pair == (size, size) for pair in sockets),
                      tr("the buffers of the sockets of nginx"), bonus=True)


_TRANSLATIONS = {}
