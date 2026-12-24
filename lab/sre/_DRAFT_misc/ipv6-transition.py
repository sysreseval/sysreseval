"""IPv6 transition lab: dual stack, NAT64, DNS64, 464XLAT, DS-Lite, PREF64 (English first).

What it teaches: what a dual-stack host does when its IPv6 path is broken, and the four ways an
IPv6 network still reaches the IPv4 Internet: a NAT64 (tayga), the DNS64 that goes with it
(unbound, BIND), a CLAT in front of the operator's NAT64 (464XLAT, clatd), and an IPv4-in-IPv6
tunnel to the operator's address family transition router (DS-Lite).

Machines (26, none privileged, none bridged). Two are given and have no terminal:

- `isp`: the operator.  A router with one link per site, a NAT64 (tayga, a network-specific
  prefix drawn per instance, a static map for the CLAT of part 4), a recursive resolver (BIND;
  DNS64 for the clients of site D only), a black hole for one IPv6 prefix (parts 1 and 3) and a
  filter that drops the "fragmentation needed" errors of the AFTR (part 5);
- `internet`: nginx on IPv4 and IPv6 (`/ip` answers the address the server sees, `/big` 1 MiB)
  and the authoritative BIND of the instance's signed zone (a name with A only, one with A and
  AAAA, one whose AAAA is in the black hole, a delegated child that fails validation).

One site per part, each with a hidden probe on its LAN that sends the graded traffic:

1. dual stack (10): `a_gw`, `a_pc`, `a_old`.  The fallback delay of wget typed (3), an
   `unreachable` route on `a_gw` (2 + 2), IPv4 first in `/etc/gai.conf` of `a_old` (3).
2. NAT64 (18): `b_gw`, `b_pc`.  `tayga.conf` (3), device and daemon (2), routes (2), ping (3),
   HTTP (3) and the masqueraded source (2) from the probe, two RFC 6052 addresses typed (1 + 2).
3. DNS64 (14): `c_dns`, `c_pc`.  unbound: synthesis (4), native AAAA kept (2),
   `dns64-ignore-aaaa` (3), validation before synthesis (3), HTTP by name (2).
4. 464XLAT (16): `d_cpe`, `d_app`.  clatd: device and daemon (3), IPv4 from the CPE (3), ping
   (3) and HTTP (3) from the IPv4-only probe, the CLAT address the operator expects (2), the
   address the server sees typed (2).
5. DS-Lite (16): `e_b4`, `e_aftr`, `e_pc`.  Both tunnel ends (2 + 2), routes (2), ping (3), the
   NAT44 of the AFTR (3), a 1 MiB download behind a PMTUD black hole (4).
6. Troubleshooting (16): `f_gw`, `f_dns`, `f_pc`.  A stale route (5), a DNS64 on the wrong
   prefix (5), an application with an IPv4 literal (6).
Bonus PREF64 (+6): `g_gw`, `g_pc`.  `nat64prefix` in radvd.conf: the prefix (4), its lifetime (2).

States: `initial`; `solve_part1` ... `solve_part6`, `solve_bonus` (each its own site, with the
cheat answers of its form); `final` = all of them (90 + 6).  Grading is behavioural wherever it
can be (what the probe reaches and what the server sees); the files are read for the values the
instance drew (pool, prefix).  Nothing is graded on a machine another part configures.

Helpers: lib/nat64.py; PREF64 in lib/ipv6_probe.py.  Image: netdev13 (tayga, clatd) for `isp`,
`b_gw` and `d_cpe`, base13 for the others.
"""
import random
import secrets
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network, IPv6Interface, IPv6Network, ip_address

from SRE.lib_sre import (Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, hint, info_subtitle,
                         info_toc)
from SRE.params import sre_docker_image
import nat64
from dns import (dig_query, dnskey_rdata_from_public, new_ecdsa_key, render_bind_key_files,
                 render_bind_trust_anchors, render_zone_block, render_zone_file, trust_anchor_line)
from ips import random_ipv4networks, random_ipv4s
from ipv6 import (install_ipv6_probe, ipv6_probe, ipv6_probe_spec, ipv6_subnet, parse_ipv6, same_ipv6,
                  small_ipv6s)
from net_config import set_ip_forward, set_ipv6_forward, set_net_config_entry
from ping import get_ping_series
from state_helpers import render_radvd_conf, set_radvd, set_slaac_client

ipv6 = True   # IPv6 enabled in every container (the IPv4-only hosts turn it off at start)

default_language = "en"
tr = make_tr(default_language)

title = tr("IPv6 transition: dual stack, NAT64, DNS64, 464XLAT and DS-Lite")

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
# An evaluation waits for the probes of an untouched site to time out (about 20 s).
eval_interval_without_exam_mode = 180
eval_before_exit = True
# The Kathara export would reveal the operator's configuration, the probes and the solutions.
export_kathara_project = False

# ---------------------------------------------------------------------------
# What an instance draws from
# ---------------------------------------------------------------------------

#: Public-looking IPv4 space of the lab (no machine is bridged): tayga refuses the non-global
#: addresses, the documentation blocks included, under the well-known prefix.
PUBLIC_V4 = IPv4Network("80.0.0.0/5")
#: IPv6 space of the draws; the course takes its examples below it (2001:db8:1::, 2001:db8:64::...).
#: Not a unique local range: with a ULA source, glibc would sort IPv4 before IPv6.
V6_SPACE = IPv6Network("2001:db8:4000::/34")
#: Private networks the course or the tools use as examples (tayga's default pool...).
PRIVATE_EXAMPLES = [IPv4Network(n) for n in ("192.168.255.0/24", "192.168.0.0/23", "10.0.0.0/16",
                                              "172.17.0.0/16", "192.168.122.0/24")]

TLDS = ("campus", "plant", "depot", "harbor", "studio", "works", "quarry", "orchard", "wharf",
        "foundry", "meadow", "granary")
V4ONLY_NAMES = ("archive", "ledger", "intranet", "wiki", "payroll", "catalog")
DUAL_NAMES = ("www", "portal", "news", "shop")
STALE_NAMES = ("billing", "mirror", "tracker", "helpdesk")
CHILD_NAMES = ("labs", "partners", "events", "press")
APP_NAMES = ("stock-sync", "meter-read", "badge-check", "fleet-report")
#: net.ipv4.tcp_syn_retries of a_pc: the fallback delay is 7, 15 or 31 s.
SYN_RETRIES = (2, 3, 4)
#: The prefix length of the second address to compute in part 2 (not /96: the octet u matters).
QUIZ_LENGTHS = (40, 48, 56)
#: The wrong DNS64 prefix of part 6: the well-known one, or two digits of the right one swapped.
DNS64_FAULTS = ("well-known", "digits")
PLAT_SUBNET = 0x64            # the operator's NAT64 prefix is <site>:64::/96
SWAPPED_SUBNET = 0x46

# ---------------------------------------------------------------------------
# Fixed by the subject
# ---------------------------------------------------------------------------

UNBOUND_CONF = "/etc/unbound/unbound.conf"
UNBOUND_DEFAULTS = "ROOT_TRUST_ANCHOR_UPDATE=false\n"
UNBOUND_LOG = "/var/log/unbound/unbound.log"
NAMED_OPTIONS = "/etc/bind/named.conf.options"
NAMED_LOCAL = "/etc/bind/named.conf.local"
ZONE_DIR = "/var/lib/bind"
KEY_DIR = f"{ZONE_DIR}/keys"
GAI_CONF = "/etc/gai.conf"
TUNNEL_DEVICE = "dslite"
NAT_RULES = "/etc/nftables-nat.nft"
MSS_RULES = "/etc/nftables-mss.nft"
BLACKHOLE_RULES = "/etc/nftables-sre.nft"
RADVD_CONF = "/etc/radvd.conf"
PROBE_TIMEOUT = 5             # seconds the probe's wget waits for each address of a name
FAST_FETCH = 3                # a fetch by name that lasts less did not wait for a timeout

SITES = {
    "a": ("a_gw", "a_pc", "a_old"), "b": ("b_gw", "b_pc"), "c": ("c_dns", "c_pc"), "d": ("d_cpe", "d_app"),
    "e": ("e_b4", "e_aftr", "e_pc"), "f": ("f_gw", "f_dns", "f_pc"), "g": ("g_gw", "g_pc"),
}
PROBES = ("a_probe", "b_probe", "c_probe", "d_probe", "e_probe", "f_probe", "g_probe")
#: The machines that run tayga: they need /dev/net/tun and the netdev13 image.
TUN_MACHINES = ("isp", "b_gw", "d_cpe")
#: Forwarding at start, per family (every other machine: off; Kathara starts them all with both on).
FORWARD_V4 = ("isp", "a_gw", "e_b4", "e_aftr")
FORWARD_V6 = ("isp", "a_gw", "b_gw", "f_gw", "g_gw")

HOST_SYSCTLS = ("net.ipv6.conf.default.addr_gen_mode=0", "net.ipv6.conf.default.use_tempaddr=0",
                "net.ipv6.conf.all.use_tempaddr=0")
STATIC_SYSCTLS = HOST_SYSCTLS + ("net.ipv6.conf.default.accept_ra=0", "net.ipv6.conf.default.autoconf=0")
MACHINE = {"sysctls": STATIC_SYSCTLS}
#: tayga and clatd are in netdev13; these machines run no routing daemon, hence a weight of their own.
#: The weights of the lab are the memory measured after `final` and an evaluation, 3.9 MiB a unit: named
#: with one worker thread 20 MiB (with tayga or nginx beside it), clatd with its tayga 24 MiB, unbound
#: 9 MiB, tayga alone 2 MiB, any other machine 1.2 MiB.
TRANSLATOR = {**MACHINE, "image": sre_docker_image("netdev13"), "weight": 1}
GIVEN = {"allow_connection": False, "color": "lightgrey"}
PROBE = {**MACHINE, "hidden": True}
#: The hosts of the IPv4-only LANs: `initial` turns IPv6 off on them.
V4_HOSTS = ("d_app", "d_probe", "e_pc", "e_probe")
#: The hosts of the LAN of the bonus take their address and their route from the advertisements.
AUTO_HOSTS = ("g_pc", "g_probe")

_TOPOLOGY = {
    "core": {"isp": 0, "internet": 0},
    "wan_a": {"isp": 1, "a_gw": 0},
    "lan_a": {"a_gw": 1, "a_pc": 0, "a_old": 0, "a_probe": 0},
    "wan_b": {"isp": 2, "b_gw": 0},
    "lan_b": {"b_gw": 1, "b_pc": 0, "b_probe": 0},
    "lan_c": {"isp": 3, "c_dns": 0, "c_pc": 0, "c_probe": 0},
    "wan_d": {"isp": 4, "d_cpe": 0},
    "lan_d": {"d_cpe": 1, "d_app": 0, "d_probe": 0},
    "wan_e": {"isp": 5, "e_b4": 0},
    "lan_e": {"e_b4": 1, "e_pc": 0, "e_probe": 0},
    "aftr_e": {"isp": 6, "e_aftr": 0},
    "wan_f": {"isp": 7, "f_gw": 0},
    "lan_f": {"f_gw": 1, "f_dns": 0, "f_pc": 0, "f_probe": 0},
    "wan_g": {"isp": 8, "g_gw": 0},
    "lan_g": {"g_gw": 1, "g_pc": 0, "g_probe": 0},
}
#: The links between two machines are cables; a LAN is a hub.
_LINKS = ("core", "wan_a", "wan_b", "wan_d", "wan_e", "aftr_e", "wan_f", "wan_g")

DEFAULT4 = IPv4Network("0.0.0.0/0")
DEFAULT6 = IPv6Network("::/0")


def _v4(net, offset: int) -> IPv4Interface:
    return IPv4Interface((int(net.network_address) + offset, net.prefixlen))


def _v6(net, offset: int) -> IPv6Interface:
    return IPv6Interface((int(net.network_address) + offset, net.prefixlen))


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    tld: str = "campus"             # the made-up top-level domain of the instance (signed)
    host_v4only: str = "archive"    # label of the name with an A record only
    host_dual: str = "www"          # label of the name with A and AAAA
    host_stale: str = "billing"     # label of the name whose AAAA is in a prefix nobody routes any more
    child: str = "labs"             # label of the delegated zone that fails validation
    keys: dict = field(default_factory=dict)    # {'zone': {'private': b64, 'public': b64}}
    forged_ds: str = ""             # the DS of the child in the parent: it matches no key
    syn_retries: int = 3            # net.ipv4.tcp_syn_retries of a_pc
    quiz_length: int = 48           # prefix length of the second RFC 6052 address of part 2
    app_name: str = "stock-sync"    # the application of part 6
    dns64_fault: str = "digits"     # which wrong prefix f_dns starts with
    pref64_lifetime: int = 1808     # the lifetime to announce in the bonus, a multiple of 8

    @classmethod
    def generate(cls):
        data = cls(
            tld=random.choice(TLDS), host_v4only=random.choice(V4ONLY_NAMES), host_dual=random.choice(DUAL_NAMES),
            host_stale=random.choice(STALE_NAMES), child=random.choice(CHILD_NAMES),
            keys={"zone": new_ecdsa_key(set())},
            forged_ds=f"{random.randint(1000, 65000)} 13 2 {secrets.token_hex(32).upper()}",
            syn_retries=random.choice(SYN_RETRIES), quiz_length=random.choice(QUIZ_LENGTHS),
            app_name=random.choice(APP_NAMES), dns64_fault=random.choice(DNS64_FAULTS),
            # never the 1800 of the course's example, never the default of radvd
            pref64_lifetime=random.choice([n for n in range(1200, 3601, 8) if n != 1800]))

        # IPv4: public-looking networks routed by the operator, private LANs behind a translator
        core, wan_a, lan_a, wan_b, aftr_e, plat_pool, quiz = random_ipv4networks([24] * 7, from_network=PUBLIC_V4)
        lan_d, lan_e, b_pool = random_ipv4networks([24] * 3, from_private_network=True, exclude=PRIVATE_EXAMPLES)
        for name, net in (("core", core), ("wan_a", wan_a), ("lan_a", lan_a), ("wan_b", wan_b), ("aftr_e", aftr_e),
                          ("plat_pool", plat_pool), ("quiz", quiz), ("lan_d", lan_d), ("lan_e", lan_e),
                          ("b_pool", b_pool)):
            setattr(data.nets, name, net)
        ips = data.ips
        ips.isp_core, ips.isp_wan_a, ips.isp_wan_b, ips.isp_aftr = (_v4(n, 1) for n in (core, wan_a, wan_b, aftr_e))
        ips.internet = random_ipv4s(core, 1, exclude_ips=[ips.isp_core])[0]
        ips.a_gw_wan, ips.b_gw_wan, ips.e_aftr = (random_ipv4s(n, 1, exclude_ips=[_v4(n, 1)])[0]
                                                  for n in (wan_a, wan_b, aftr_e))
        ips.a_gw_lan, ips.d_cpe_lan, ips.e_b4_lan = (_v4(n, 1) for n in (lan_a, lan_d, lan_e))
        ips.a_pc, ips.a_old, ips.a_probe = random_ipv4s(lan_a, 3, exclude_ips=[ips.a_gw_lan])
        ips.d_app, ips.d_probe = random_ipv4s(lan_d, 2, exclude_ips=[ips.d_cpe_lan])
        ips.e_pc, ips.e_probe = random_ipv4s(lan_e, 2, exclude_ips=[ips.e_b4_lan])
        ips.quiz = random_ipv4s(quiz, 1)[0]
        # the operator's NAT64: its own address, a dynamic pool (the lower half) and, in the other
        # half, the fixed address of the CLAT of part 4
        ips.plat_tayga = _v4(plat_pool, 1)
        ips.clat_public = _v4(plat_pool, random.randint(130, 253))

        # IPv6: three /48, the /64 of the links in the first one
        site, gone, quiz_site = random_ipv6networks_48(3)
        subnets = random.sample([n for n in range(0x10, 0x100) if n not in (PLAT_SUBNET, SWAPPED_SUBNET)], 13)
        nets6 = data.nets6
        for name, index in zip(("core", "wan_a", "lan_a", "wan_b", "lan_b", "lan_c", "wan_d", "wan_e", "aftr_e",
                                "wan_f", "lan_f", "wan_g", "lan_g"), subnets):
            setattr(nets6, name, ipv6_subnet(site, index))
        nets6.site = site
        nets6.plat = IPv6Network((int(site.network_address) | (PLAT_SUBNET << 64), 96))
        nets6.gone = gone
        if data.quiz_length == 40:
            nets6.quiz = quiz_site.supernet(new_prefix=40)
        elif data.quiz_length == 56:
            nets6.quiz = IPv6Network((int(quiz_site.network_address) | (random.randrange(1, 256) << 72), 56))
        else:
            nets6.quiz = quiz_site
        ips6 = data.ips6
        for name in ("core", "wan_a", "wan_b", "lan_c", "wan_d", "wan_e", "aftr_e", "wan_f", "wan_g"):
            setattr(ips6, f"isp_{name}", _v6(getattr(nets6, name), 1))
        for gw, name in (("a_gw", "a"), ("b_gw", "b"), ("f_gw", "f"), ("g_gw", "g")):
            setattr(ips6, f"{gw}_wan", _v6(getattr(nets6, f"wan_{name}"), 2))
            setattr(ips6, f"{gw}_lan", _v6(getattr(nets6, f"lan_{name}"), 1))
        ips6.internet = small_ipv6s(nets6.core, 1, low=0x10, exclude=[1])[0]
        ips6.a_pc, ips6.a_old, ips6.a_probe = small_ipv6s(nets6.lan_a, 3, low=0x10)
        ips6.b_pc, ips6.b_probe, ips6.b_tayga = small_ipv6s(nets6.lan_b, 3, low=0x10)
        ips6.c_dns, ips6.c_pc, ips6.c_probe = small_ipv6s(nets6.lan_c, 3, low=0x10)
        ips6.d_cpe = _v6(nets6.wan_d, 2)
        ips6.d_clat = small_ipv6s(nets6.wan_d, 1, low=0x100)[0]
        ips6.e_b4 = _v6(nets6.wan_e, 2)
        ips6.e_aftr = small_ipv6s(nets6.aftr_e, 1, low=0x10)[0]
        ips6.f_dns, ips6.f_pc, ips6.f_probe, ips6.f_dead = small_ipv6s(nets6.lan_f, 4, low=0x10)
        ips6.stale = small_ipv6s(ipv6_subnet(gone, random.randrange(1, 0x100)), 1, low=0x10)[0]
        return data

    def dnskey(self) -> str:
        """The DNSKEY rdata of the key that signs the zone of the instance."""
        return dnskey_rdata_from_public(self.keys["zone"]["public"])


def random_ipv6networks_48(count: int) -> list:
    """*count* /48 of V6_SPACE, each in a /40 of its own: the /40 around one never holds another
    (the second prefix of part 2 may be a /40)."""
    base, blocks = int(V6_SPACE.network_address), 1 << (40 - V6_SPACE.prefixlen)
    return [IPv6Network((base + (block << 88) + (random.randrange(1, 256) << 80), 48))
            for block in random.sample(range(blocks), count)]


class Plan:
    """What every part derives from the Data of an instance: names, addresses, the configuration
    texts of the given machines and of the solutions.  Pure: the states, the questions and the
    grading all read the same values."""

    def __init__(self, data):
        d = self.d = data
        self.server4, self.server6 = d.ips.internet.ip, d.ips6.internet.ip
        self.plat = d.nets6.plat
        self.wkp = nat64.WELL_KNOWN_PREFIX
        self.v4only, self.dual, self.stale = (f"{label}.{d.tld}" for label in (d.host_v4only, d.host_dual,
                                                                              d.host_stale))
        self.child_zone = f"{d.child}.{d.tld}"
        self.forged = f"www.{self.child_zone}"
        self.banner = f"portal of {d.tld}"
        self.plat_server = nat64.embed_ipv4(self.plat, self.server4)      # the server through the operator's NAT64
        self.wkp_server = nat64.embed_ipv4(self.wkp, self.server4)        # the server through the NAT64 of part 2
        self.plat_dynamic = IPv4Network((int(d.nets.plat_pool.network_address), 25))
        self.quiz_wkp = nat64.embed_ipv4(self.wkp, d.ips.quiz.ip)
        self.quiz_nsp = nat64.embed_ipv4(d.nets6.quiz, d.ips.quiz.ip)
        self.fallback = nat64.connect_timeout(d.syn_retries)
        self.b_tayga4 = _v4(d.nets.b_pool, 1).ip
        self.tunnel_mss = nat64.dslite_mtu() - 40
        self.anchor_file = f"/etc/unbound/{d.tld}.key"
        self.anchor_bind = f"/root/{d.tld}.anchors"
        self.app = f"/usr/local/bin/{d.app_name}"
        self.app_conf_file = f"/etc/{d.app_name}.conf"
        swapped = IPv6Network((int(d.nets6.site.network_address) | (SWAPPED_SUBNET << 64), 96))
        self.wrong_plat = self.wkp if d.dns64_fault == "well-known" else swapped

    # -- the zone of the instance (internet) --------------------------------------------------

    def zone_records(self) -> list:
        d, v4 = self.d, self.server4
        return [("@", "NS", f"ns.{d.tld}."), ("ns", "A", v4), ("ns", "AAAA", self.server6),
                (d.host_v4only, "A", v4),
                (d.host_dual, "A", v4), (d.host_dual, "AAAA", self.server6),
                (d.host_stale, "A", v4), (d.host_stale, "AAAA", d.ips6.stale.ip),
                (d.child, "NS", f"ns.{d.tld}."), (d.child, "DS", d.forged_ds)]

    def zone_files(self) -> dict:
        """{path: text} of internet: the zone to sign, its key, the unsigned child, named's files."""
        d = self.d
        key = d.keys["zone"]
        files = {f"{ZONE_DIR}/db.{d.tld}": render_zone_file(d.tld, f"ns.{d.tld}", f"admin.{d.tld}", 1,
                                                           self.zone_records(), ttl=300),
                 f"{ZONE_DIR}/db.{self.child_zone}": render_zone_file(
                     self.child_zone, f"ns.{d.tld}", f"admin.{d.tld}", 1,
                     [("@", "NS", f"ns.{d.tld}."), ("www", "A", self.server4)], ttl=300),
                 NAMED_OPTIONS: nat64.render_named_options(recursion=False),
                 NAMED_LOCAL: (render_zone_block(d.tld, file=f"{ZONE_DIR}/db.{d.tld}.signed")
                               + render_zone_block(self.child_zone, file=f"{ZONE_DIR}/db.{self.child_zone}"))}
        for name, text in render_bind_key_files(d.tld, key["private"], key["public"], state=False).items():
            files[f"{KEY_DIR}/{name}"] = text
        return files

    def sign_cmd(self) -> str:
        tld = self.d.tld
        # signatures good for a year: a project saved and restored later still validates
        return (f"cd {ZONE_DIR} && dnssec-signzone -S -z -e now+31536000 -K {KEY_DIR} -O full -o {tld} "
                f"-f db.{tld}.signed db.{tld} >/dev/null 2>&1; chown -R bind:bind {ZONE_DIR}; true")

    def anchor(self) -> str:
        """The trust anchor of the zone, as unbound's trust-anchor-file wants it."""
        return trust_anchor_line(self.d.tld, self.d.dnskey())

    # -- the operator (isp) --------------------------------------------------------------------

    def isp_named_options(self) -> str:
        return nat64.render_named_options(dns64_prefix=self.plat, dns64_clients=[self.d.nets6.wan_d])

    def stub(self, family: int) -> str:
        return nat64.render_static_stub(self.d.tld, [self.server4 if family == 4 else self.server6])

    def isp_blackhole_rules(self) -> str:
        """The operator's firewall between the AFTR and the Internet drops the ICMP errors of path
        MTU discovery (part 5).  Only those of the AFTR: no other part meets it."""
        return ("table ip sre_blackhole {\n    chain forward {\n"
                "        type filter hook forward priority filter; policy accept;\n"
                f"        ip saddr {self.d.ips.e_aftr.ip} icmp type destination-unreachable icmp code frag-needed "
                "counter drop\n    }\n}\n")

    # -- part 2 ------------------------------------------------------------------------------

    def tayga_conf(self) -> str:
        d = self.d
        return nat64.render_tayga_conf(self.wkp, self.b_tayga4, d.nets.b_pool, ipv6_addr=d.ips6.b_tayga.ip)

    def b_nat_rules(self) -> str:
        return nat64.masquerade_rules("nat", self.d.nets.b_pool, "eth0")

    # -- part 3 ------------------------------------------------------------------------------

    def unbound_conf(self, solved: bool = False) -> str:
        """unbound.conf of c_dns: the given plain resolver, or the solution of part 3."""
        d = self.d
        lines = ["server:", "    interface: ::0", "    do-ip4: no", "    access-control: ::1/128 allow",
                 f"    access-control: {d.nets6.lan_c} allow", '    username: "unbound"', '    chroot: ""',
                 '    directory: "/etc/unbound"', "    use-syslog: no", f'    logfile: "{UNBOUND_LOG}"',
                 "    verbosity: 1", "    val-log-level: 1"]
        if solved:
            lines += ['    module-config: "dns64 validator iterator"', f"    dns64-prefix: {self.plat}",
                      f"    dns64-ignore-aaaa: {self.stale}", f'    trust-anchor-file: "{self.anchor_file}"']
        else:
            lines.append('    module-config: "iterator"')
        lines += ["stub-zone:", f'    name: "{d.tld}."', f"    stub-addr: {self.server6}"]
        return "\n".join(lines) + "\n"

    def unbound_lines(self) -> str:
        """The lines of the solution that the given file does not have."""
        return (f'    module-config: "dns64 validator iterator"\n    dns64-prefix: {self.plat}\n'
                f"    dns64-ignore-aaaa: {self.stale}\n    trust-anchor-file: \"{self.anchor_file}\"\n")

    # -- part 4 ------------------------------------------------------------------------------

    def clatd_conf(self) -> str:
        return nat64.render_clatd_conf(clat_v6_addr=self.d.ips6.d_clat.ip, plat_prefix=self.plat)

    def d_nat_rules(self) -> str:
        return nat64.masquerade_rules("nat", self.d.nets.lan_d, nat64.CLAT_DEVICE)

    # -- part 5 ------------------------------------------------------------------------------

    def b4_commands(self) -> list:
        d = self.d
        return (nat64.dslite_commands(TUNNEL_DEVICE, d.ips6.e_b4.ip, d.ips6.e_aftr.ip, nat64.B4_ADDRESS)
                + [f"ip route replace default via {nat64.AFTR_ADDRESS.ip}"])

    def aftr_commands(self) -> list:
        d = self.d
        return (nat64.dslite_commands(TUNNEL_DEVICE, d.ips6.e_aftr.ip, d.ips6.e_b4.ip, nat64.AFTR_ADDRESS)
                + [f"ip route replace {d.nets.lan_e} via {nat64.B4_ADDRESS.ip}"])

    def aftr_nat_rules(self) -> str:
        return nat64.masquerade_rules("nat", self.d.nets.lan_e, "eth0")

    def mss_rules(self) -> str:
        return ("table ip mangle {\n    chain forward {\n"
                "        type filter hook forward priority mangle; policy accept;\n"
                f"        oifname \"{TUNNEL_DEVICE}\" tcp flags syn tcp option maxseg size set {self.tunnel_mss}\n"
                "    }\n}\n")

    # -- part 6 ------------------------------------------------------------------------------

    def f_named_options(self, fixed: bool = False) -> str:
        return nat64.render_named_options(dns64_prefix=self.plat if fixed else self.wrong_plat)

    def app_script(self) -> str:
        name = self.d.app_name
        return (f"#!/bin/sh\n# {name}: prints the status page of the partner's server.\n"
                f"# The server is named in {self.app_conf_file} (SERVER=...).\n"
                f". {self.app_conf_file}\n"
                'exec curl -g -sS --connect-timeout 4 -m 8 "http://$SERVER/status"\n')

    def app_conf(self, fixed: bool = False) -> str:
        return f"# the partner's server\nSERVER={self.v4only if fixed else self.server4}\n"

    # -- bonus -------------------------------------------------------------------------------

    def radvd_conf(self, solved: bool = False) -> str:
        text = render_radvd_conf({1: [self.d.nets6.lan_g]})
        return nat64.add_nat64prefix(text, self.plat, self.d.pref64_lifetime) if solved else text

    def nat64prefix_line(self) -> str:
        return f"nat64prefix {self.plat} {{ AdvValidLifetime {self.d.pref64_lifetime}; }};"

    # -- the addresses of the machines -----------------------------------------------------------

    def net_config(self) -> dict:
        """{machine: [([addresses], [(network, gateway)]) per interface]}: what `initial` gives."""
        d = self.d
        i4, i6 = d.ips, d.ips6
        nc = {
            "isp": [([i4.isp_core, i6.isp_core], []),
                    ([i4.isp_wan_a, i6.isp_wan_a], [(d.nets.lan_a, i4.a_gw_wan), (d.nets6.lan_a, i6.a_gw_wan)]),
                    ([i4.isp_wan_b, i6.isp_wan_b], [(d.nets6.lan_b, i6.b_gw_wan)]),
                    ([i6.isp_lan_c], []), ([i6.isp_wan_d], []), ([i6.isp_wan_e], []),
                    ([i4.isp_aftr, i6.isp_aftr_e], []),
                    ([i6.isp_wan_f], [(d.nets6.lan_f, i6.f_gw_wan)]),
                    ([i6.isp_wan_g], [(d.nets6.lan_g, i6.g_gw_wan)])],
            "internet": [([i4.internet, i6.internet], [(DEFAULT4, i4.isp_core), (DEFAULT6, i6.isp_core)])],
            "a_gw": [([i4.a_gw_wan, i6.a_gw_wan], [(DEFAULT4, i4.isp_wan_a), (DEFAULT6, i6.isp_wan_a)]),
                     ([i4.a_gw_lan, i6.a_gw_lan], [])],
            "b_gw": [([i4.b_gw_wan, i6.b_gw_wan], [(DEFAULT4, i4.isp_wan_b), (DEFAULT6, i6.isp_wan_b)]),
                     ([i6.b_gw_lan], [])],
            "d_cpe": [([i6.d_cpe], [(DEFAULT6, i6.isp_wan_d)]), ([i4.d_cpe_lan], [])],
            "e_b4": [([i6.e_b4], [(DEFAULT6, i6.isp_wan_e)]), ([i4.e_b4_lan], [])],
            "e_aftr": [([i4.e_aftr, i6.e_aftr], [(DEFAULT4, i4.isp_aftr), (DEFAULT6, i6.isp_aftr_e)])],
            "f_gw": [([i6.f_gw_wan], [(DEFAULT6, i6.isp_wan_f)]), ([i6.f_gw_lan], [])],
            "g_gw": [([i6.g_gw_wan], [(DEFAULT6, i6.isp_wan_g)]), ([i6.g_gw_lan], [])],
            "g_pc": [([], [])], "g_probe": [([], [])],
        }
        for m in ("a_pc", "a_old", "a_probe"):
            nc[m] = [([getattr(i4, m), getattr(i6, m)], [(DEFAULT4, i4.a_gw_lan), (DEFAULT6, i6.a_gw_lan)])]
        for m in ("b_pc", "b_probe"):
            nc[m] = [([getattr(i6, m)], [(DEFAULT6, i6.b_gw_lan)])]
        for m in ("c_dns", "c_pc", "c_probe"):
            nc[m] = [([getattr(i6, m)], [(DEFAULT6, i6.isp_lan_c)])]
        for m in ("d_app", "d_probe"):
            nc[m] = [([getattr(i4, m)], [(DEFAULT4, i4.d_cpe_lan)])]
        for m in ("e_pc", "e_probe"):
            nc[m] = [([getattr(i4, m)], [(DEFAULT4, i4.e_b4_lan)])]
        for m in ("f_dns", "f_pc", "f_probe"):
            nc[m] = [([getattr(i6, m)], [(DEFAULT6, i6.f_gw_lan)])]
        return nc

    def resolvers(self) -> dict:
        """{machine: text of /etc/resolv.conf}."""
        i4, i6 = self.d.ips, self.d.ips6
        conf = {m: f"nameserver {i6.isp_wan_a.ip}\n" for m in ("a_gw", "a_pc", "a_old", "a_probe")}
        conf.update({m: f"nameserver {i6.isp_wan_b.ip}\n" for m in ("b_gw", "b_pc", "b_probe")})
        conf.update({"c_dns": "nameserver ::1\n", "c_pc": f"nameserver {i6.c_dns.ip}\n",
                     "c_probe": f"nameserver {i6.c_dns.ip}\n", "d_cpe": f"nameserver {i6.isp_wan_d.ip}\n",
                     "d_app": f"nameserver {i4.isp_core.ip}\n", "d_probe": f"nameserver {i4.isp_core.ip}\n",
                     "e_b4": f"nameserver {i6.isp_wan_e.ip}\n", "e_aftr": f"nameserver {i6.isp_aftr_e.ip}\n",
                     "e_pc": f"nameserver {i4.isp_core.ip}\n", "e_probe": f"nameserver {i4.isp_core.ip}\n",
                     "f_gw": f"nameserver {i6.f_dns.ip}\n", "f_dns": "nameserver ::1\n",
                     "f_pc": f"nameserver {i6.f_dns.ip}\n", "f_probe": f"nameserver {i6.f_dns.ip}\n",
                     "g_gw": "", "g_pc": "", "g_probe": "", "isp": "nameserver ::1\n", "internet": ""})
        return conf

    def values(self) -> dict:
        """The plain values the texts are formatted with."""
        d = self.d
        i4, i6 = d.ips, d.ips6
        return dict(
            tld=d.tld, v4only=self.v4only, dual=self.dual, stale=self.stale, forged=self.forged,
            server4=self.server4, server6=self.server6, plat=self.plat, wkp=self.wkp,
            plat_server=self.plat_server, wkp_server=self.wkp_server, gone=d.nets6.gone, stale6=i6.stale.ip,
            retries=d.syn_retries, fallback=self.fallback,
            isp_a6=i6.isp_wan_a.ip, lan_a4=d.nets.lan_a, lan_a6=d.nets6.lan_a,
            a_pc4=i4.a_pc.ip, a_pc6=i6.a_pc.ip, a_old4=i4.a_old.ip, a_old6=i6.a_old.ip,
            b_pool=d.nets.b_pool, b_tayga4=self.b_tayga4, b_tayga6=i6.b_tayga.ip, b_gw4=i4.b_gw_wan.ip,
            b_gw6=i6.b_gw_lan.ip, b_pc6=i6.b_pc.ip, lan_b6=d.nets6.lan_b,
            quiz4=i4.quiz.ip, quiz_net=d.nets6.quiz, quiz_wkp=self.quiz_wkp, quiz_nsp=self.quiz_nsp,
            c_dns6=i6.c_dns.ip, c_pc6=i6.c_pc.ip, lan_c6=d.nets6.lan_c, anchor_file=self.anchor_file,
            anchor_bind=self.anchor_bind, unbound_conf=UNBOUND_CONF, unbound_log=UNBOUND_LOG,
            d_cpe6=i6.d_cpe.ip, d_clat=i6.d_clat.ip, lan_d=d.nets.lan_d, d_cpe4=i4.d_cpe_lan.ip, d_app4=i4.d_app.ip,
            clat_public=i4.clat_public.ip, isp_d6=i6.isp_wan_d.ip,
            e_b46=i6.e_b4.ip, e_aftr6=i6.e_aftr.ip, e_aftr4=i4.e_aftr.ip, lan_e=d.nets.lan_e, e_b44=i4.e_b4_lan.ip,
            e_pc4=i4.e_pc.ip, b4=nat64.B4_ADDRESS, aftr=nat64.AFTR_ADDRESS, b4_ip=nat64.B4_ADDRESS.ip,
            aftr_ip=nat64.AFTR_ADDRESS.ip, dev=TUNNEL_DEVICE, mss=self.tunnel_mss, mtu=nat64.dslite_mtu(),
            f_dns6=i6.f_dns.ip, f_pc6=i6.f_pc.ip, lan_f6=d.nets6.lan_f, f_dead=i6.f_dead.ip, app=self.app,
            app_conf=self.app_conf_file, wrong_plat=self.wrong_plat,
            lan_g6=d.nets6.lan_g, lifetime=d.pref64_lifetime, radvd_conf=RADVD_CONF,
            tayga_conf=nat64.TAYGA_CONF, clatd_conf=nat64.CLATD_CONF, gai_conf=GAI_CONF,
            named_options=NAMED_OPTIONS, banner=self.banner)


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------

_ROUTER = {**MACHINE, "color": "lightblue"}
_HOST = {**MACHINE, "color": "lightyellow"}
_SERVER = {**MACHINE, "color": "lightgreen"}


class NetScheme(NetScheme0):
    _machine_specs = {
        # the operator and the Internet: given, no terminal
        "isp": {**TRANSLATOR, **GIVEN, "weight": 6},
        "internet": {**MACHINE, **GIVEN, "weight": 5},
        # site A: dual stack
        "a_gw": _ROUTER, "a_pc": _HOST, "a_old": _HOST, "a_probe": PROBE,
        # site B: IPv6-only LAN behind the student's NAT64
        "b_gw": {**TRANSLATOR, "color": "lightblue"}, "b_pc": _HOST, "b_probe": PROBE,
        # site C: IPv6 only, the student's DNS64
        "c_dns": {**_SERVER, "weight": 2}, "c_pc": _HOST, "c_probe": PROBE,
        # site D: IPv4-only LAN behind the student's CLAT
        "d_cpe": {**TRANSLATOR, "color": "lightblue", "weight": 6}, "d_app": _HOST, "d_probe": PROBE,
        # site E: DS-Lite, both ends
        "e_b4": _ROUTER, "e_aftr": _ROUTER, "e_pc": _HOST, "e_probe": PROBE,
        # site F: three faults
        "f_gw": _ROUTER, "f_dns": {**_SERVER, "weight": 5}, "f_pc": _HOST, "f_probe": PROBE,
        # site G: the bonus (g_pc and the probe configure themselves from the advertisements)
        "g_gw": _ROUTER, "g_pc": {"sysctls": HOST_SYSCTLS, "color": "lightyellow"}, "g_probe": PROBE,
    }
    _network_specs = {net: {"mode": "cable"} for net in _LINKS}
    _topology = _TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.plan = Plan(data)
        self.net_config = self.plan.net_config()
        self.informations = _course()

    # ---- initial ---------------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        self._kernel_settings()
        self._addresses()
        self._internet()
        self._operator()
        self._starting_points()

    def _kernel_settings(self):
        """Forwarding per role (Kathara starts every machine with both on), no router
        advertisement taken on the static machines, no IPv6 at all on the IPv4-only hosts."""
        for m in self.get_machine_names():
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=m in FORWARD_V4)
            if m in V4_HOSTS:
                self.cmd(m, "sysctl -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1")
                continue
            set_ipv6_forward(net_scheme=self, machine_name=m, ipv6_forward=m in FORWARD_V6)
            if m in AUTO_HOSTS:
                continue
            for i in range(len(self.net_config[m])):
                self.cmd(m, f"sysctl -w net.ipv6.conf.eth{i}.accept_ra=0 net.ipv6.conf.eth{i}.autoconf=0")
        for m in TUN_MACHINES:
            self.cmd(m, nat64.MAKE_TUN_CMD)
        for m in PROBES:
            if m not in V4_HOSTS:
                self.cmd(m, "sysctl -w net.ipv6.icmp.echo_ignore_multicast=1", allow_error=True)

    def _addresses(self):
        resolvers = self.plan.resolvers()
        for m, nc in self.net_config.items():
            if m in AUTO_HOSTS:
                self.cmd(m, "ip link set eth0 up")
            else:
                set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            for i in range(len(nc)):
                # whole segments on the wire: the sizes of part 5 are those the students compute
                self.cmd(m, f"ethtool -K eth{i} gso off tso off gro off", allow_error=True)
            self.file(m, "/etc/resolv.conf", resolvers[m])

    def _internet(self):
        """The web server and the authoritative server of the signed zone of the instance."""
        p = self.plan
        self.cmd("internet", f"systemctl stop named 2>/dev/null; mkdir -p {KEY_DIR}; true")
        for path, text in p.zone_files().items():
            self.file("internet", path, text)
        self.cmd("internet", p.sign_cmd())
        self.file("internet", nat64.NAMED_DEFAULTS, nat64.render_named_defaults())
        self.cmd("internet", f"chown root:bind {NAMED_OPTIONS} {NAMED_LOCAL}; named-checkconf -z >/dev/null; "
                             "systemctl restart named")
        nat64.install_web_server(self, "internet", p.banner)

    def _operator(self):
        """isp: its resolver (DNS64 for site D only), its NAT64 with the fixed address of the CLAT
        of part 4, the prefix it no longer routes, the filter that breaks path MTU discovery
        between the AFTR and the Internet."""
        d, p = self.data, self.plan
        self.file("isp", NAMED_OPTIONS, p.isp_named_options())
        self.file("isp", NAMED_LOCAL, p.stub(4))
        self.file("isp", nat64.NAMED_DEFAULTS, nat64.render_named_defaults())
        self.cmd("isp", "systemctl restart named")
        nat64.install_nat64(self, "isp", prefix=p.plat, ipv4_addr=d.ips.plat_tayga.ip, pool=p.plat_dynamic,
                            route_pool=d.nets.plat_pool, maps=[(d.ips.clat_public.ip, d.ips6.d_clat.ip)])
        self.cmd("isp", f"ip -6 route replace blackhole {d.nets6.gone}")
        self.file("isp", BLACKHOLE_RULES, p.isp_blackhole_rules())
        self.cmd("isp", f"nft delete table ip sre_blackhole 2>/dev/null; nft -f {BLACKHOLE_RULES}")

    def _starting_points(self):
        """What each site starts with: nothing of its own part is done."""
        d, p = self.data, self.plan
        # part 1: a client that gives up after a few SYN, doubling the interval from the first one
        self.cmd("a_pc", f"sysctl -w net.ipv4.tcp_syn_retries={d.syn_retries}")
        self.cmd("a_pc", "sysctl -w net.ipv4.tcp_syn_linear_timeouts=0", allow_error=True)
        # part 2: Debian's init script would build the whole NAT64 from tayga.conf
        self.file("b_gw", nat64.TAYGA_DEFAULTS, nat64.TAYGA_DEFAULTS_BY_HAND)
        # part 3: a plain resolver, the key of the zone beside it
        self.cmd("c_dns", "systemctl stop unbound 2>/dev/null; mkdir -p /var/log/unbound; "
                          "chown unbound:unbound /var/log/unbound; true")
        self.file("c_dns", "/etc/default/unbound", UNBOUND_DEFAULTS)
        self.file("c_dns", UNBOUND_CONF, p.unbound_conf())
        self.file("c_dns", p.anchor_file, p.anchor())
        self.cmd("c_dns", "systemctl reset-failed unbound 2>/dev/null; systemctl restart unbound")
        self.file("c_pc", p.anchor_bind, render_bind_trust_anchors(d.tld, d.dnskey()))
        # part 6: a stale route, a DNS64 on the wrong prefix, an application with an IPv4 literal
        self.cmd("f_gw", f"ip -6 route replace {p.plat} via {d.ips6.f_dead.ip}")
        self.file("f_dns", NAMED_OPTIONS, p.f_named_options())
        self.file("f_dns", NAMED_LOCAL, p.stub(6))
        self.file("f_dns", nat64.NAMED_DEFAULTS, nat64.render_named_defaults())
        self.cmd("f_dns", "systemctl restart named")
        self.file("f_pc", p.app, p.app_script(), permissions=0o755)
        self.file("f_pc", p.app_conf_file, p.app_conf())
        # bonus: router advertisements for the LAN, without the NAT64 prefix
        set_radvd(self, "g_gw", {1: [d.nets6.lan_g]})
        set_slaac_client(self, "g_pc")
        install_ipv6_probe(self, "g_probe")

    # ---- solutions -----------------------------------------------------------------------------

    def _load_rules(self, machine: str, path: str, text: str):
        """Write an nftables file and load it in place of the table it declares."""
        table = text.split("{", 1)[0].strip()                 # "table ip nat"
        self.file(machine, path, text)
        self.cmd(machine, f"nft delete {table} 2>/dev/null; nft -f {path}")

    def _solve_part1(self):
        self.cmd("a_gw", f"ip -6 route replace unreachable {self.data.nets6.gone}")
        self.cmd("a_old", f"sed -i -E 's|^#(precedence[[:space:]]+::ffff:0:0/96[[:space:]]+100)|\\1|' {GAI_CONF}")

    def _solve_part2(self):
        d, p = self.data, self.plan
        self.file("b_gw", nat64.TAYGA_CONF, p.tayga_conf())
        for command in nat64.nat64_commands(p.wkp, d.nets.b_pool):
            self.cmd("b_gw", command)
        self.cmd("b_gw", "sysctl -w net.ipv4.ip_forward=1")
        self._load_rules("b_gw", NAT_RULES, p.b_nat_rules())

    def _solve_part3(self):
        self.file("c_dns", UNBOUND_CONF, self.plan.unbound_conf(solved=True))
        self.cmd("c_dns", "unbound-checkconf >/dev/null && systemctl restart unbound")

    def _solve_part4(self):
        p = self.plan
        self.file("d_cpe", nat64.CLATD_CONF, p.clatd_conf())
        self.cmd("d_cpe", "systemctl stop clatd 2>/dev/null; sleep 1; systemctl start clatd")
        # clatd looks for an IPv4 default route for ten seconds before it builds the CLAT
        self.cmd("d_cpe", f"for i in $(seq 40); do ip route show default | grep -q {nat64.CLAT_DEVICE} && break; "
                          "sleep 1; done", timeout=60)
        self.cmd("d_cpe", "sysctl -w net.ipv4.ip_forward=1")
        self._load_rules("d_cpe", NAT_RULES, p.d_nat_rules())

    def _solve_part5(self):
        p = self.plan
        for command in p.b4_commands():
            self.cmd("e_b4", command)
        self._load_rules("e_b4", MSS_RULES, p.mss_rules())
        for command in p.aftr_commands():
            self.cmd("e_aftr", command)
        self._load_rules("e_aftr", NAT_RULES, p.aftr_nat_rules())

    def _solve_part6(self):
        p = self.plan
        self.cmd("f_gw", f"ip -6 route del {p.plat} 2>/dev/null; true")
        self.file("f_dns", NAMED_OPTIONS, p.f_named_options(fixed=True))
        self.cmd("f_dns", "systemctl restart named")
        self.file("f_pc", p.app_conf_file, p.app_conf(fixed=True))

    def _solve_bonus(self):
        self.file("g_gw", RADVD_CONF, self.plan.radvd_conf(solved=True))
        self.cmd("g_gw", "systemctl restart radvd")

    @sre_state(user_allowed=False, description=tr("Solution of part 1: the unreachable route on a_gw, IPv4 first "
                                                  "on a_old, the delay in the form."))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Solution of part 2: the NAT64 of b_gw and the two addresses of "
                                                  "the form."))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Solution of part 3: the DNS64 of c_dns, with validation."))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Solution of part 4: the CLAT of d_cpe and the address of the "
                                                  "form."))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Solution of part 5: the DS-Lite tunnel between e_b4 and e_aftr."))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Solution of part 6: the three faults of site F repaired."))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Solution of the bonus: the NAT64 prefix in the router "
                                                  "advertisements of g_gw."))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus, the forms filled."))
    def final(self):
        """Every grade element at its maximum, the bonus included (the forms through cheat_answers)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus()


# ---------------------------------------------------------------------------
# The course (the same text for every instance)
# ---------------------------------------------------------------------------


def _course():
    return (
        no_tr("## ") + title + no_tr("\n")
        + tr("**Contents**\n") + info_toc()
        + info_subtitle(tr("Dual stack, and what a host does with two addresses"), tag="dual-stack")
        + tr("""
IPv4 and IPv6 do not talk to each other: an IPv6 packet cannot be delivered to an IPv4 host. Since
the two protocols will live side by side for a long time, every network chooses how its hosts reach
both. The simplest choice is **dual stack**: every host and every router has both protocols. The
others, seen in this lab, remove IPv4 from a part of the network and put a **translator** or a
**tunnel** where it stops (section @@ref:others@@ compares them).

On a dual-stack host, a name often has an `A` record and an `AAAA` record. The resolver function
`getaddrinfo()` returns **both, sorted** (RFC 6724), and the program tries them in that order.
`getent ahosts NAME` shows the order:

```
$ getent ahosts www.example.org
2001:db8:1::80  STREAM www.example.org
2001:db8:1::80  DGRAM
2001:db8:1::80  RAW
192.0.2.80      STREAM
...
```

The sort compares, for each destination, the address itself and the source address the kernel
would use to reach it. Its main rules, in order: a destination without a route goes last; a
destination whose scope matches its source goes first; then the one with the highest
**precedence** in this table:

| Prefix | Precedence | What it covers |
|---|---|---|
| `::1/128` | 50 | the loopback |
| `::/0` | 40 | IPv6 in general |
| `2002::/16` | 30 | 6to4 |
| `::/96` | 20 | IPv4-compatible addresses (obsolete) |
| `::ffff:0:0/96` | 10 | **IPv4** (written as IPv4-mapped addresses) |

Hence **IPv6 before IPv4** by default. The file `/etc/gai.conf` replaces the table; it ships with
every line commented out. Two facts about it:

- as soon as it holds **one** `precedence` line, the built-in table is no longer used: the
  prefixes the file does not name get the precedence of `::/0`, 40. Uncommenting the single line
  `precedence ::ffff:0:0/96  100` is therefore enough to put IPv4 first;
- it is read by each program when it starts: nothing to restart, but a running program keeps the
  former order.

A host that has no global IPv6 address, or no IPv6 route, gets IPv4 first without any file: its
IPv6 destinations are "unusable". So a wrong order is only seen on a host whose IPv6 looks fine.

**When the first address does not answer.** What happens next depends on how the attempt fails:

| What comes back | What `connect()` does | Seen by the user |
|---|---|---|
| a TCP reset | fails at once, *Connection refused* | the next address is tried at once |
| an ICMPv6 *destination unreachable* (no route, address unreachable, prohibited) | fails at once, *Network is unreachable* or *No route to host* | the next address is tried at once |
| **nothing** (a filter or a router that drops silently: a *black hole*) | the kernel sends the SYN again and again | a long wait |

In the last case the kernel retransmits the SYN after 1 s, then doubles the interval each time:
1, 2, 4, 8... seconds. `net.ipv4.tcp_syn_retries` (it also governs IPv6) is the number of
retransmissions; with the value `k`, `connect()` gives up after

```
1 + 2 + 4 + ... + 2^k  =  2^(k+1) - 1 seconds
```

that is 127 s with the default of 6, and 3 s with 1. Since Linux 6.5 the first retransmissions may
be sent one second apart before the doubling starts (`net.ipv4.tcp_syn_linear_timeouts`, 4 by
default), which makes the wait a little longer for small values of `k`; where that setting is 0,
the formula above is exact.

**A router that knows a destination is gone should say so.** Three kinds of routes discard
packets, and only one of them is silent:

| Route | The sender receives | Its connection fails |
|---|---|---|
| `ip -6 route add blackhole 2001:db8:dead::/48` | nothing | after the whole wait |
| `ip -6 route add unreachable 2001:db8:dead::/48` | ICMPv6 *no route to destination* | at once |
| `ip -6 route add prohibit 2001:db8:dead::/48` | ICMPv6 *administratively prohibited* | at once |

`ip -6 route get ADDRESS` shows which route a router would use, and `traceroute6` where the
answers stop.
""")
        + info_subtitle(tr("Happy Eyeballs"), tag="happy-eyeballs")
        + tr("""
Waiting for a timeout before trying IPv4 is what made broken IPv6 painful. **Happy Eyeballs**
(RFC 8305) is the answer of the applications: start with the first address and, if the connection
is not established after a short *connection attempt delay* (250 ms recommended), start the next
address family **in parallel**; the first connection established wins, the other is closed.

| Program | Happy Eyeballs |
|---|---|
| web browsers, `curl` (200 ms by default, `--happy-eyeballs-timeout-ms`) | yes |
| `wget`, `nc`, `ssh`, `git` over ssh, most scripts | no: one address after the other |

`curl -v` shows the two attempts (`Trying [2001:db8:1::80]:80...` then `Trying 192.0.2.80:80...`)
and which one connected; `curl -6` and `curl -4` force one family, which is the way to test a
single path.

The consequence for an administrator: Happy Eyeballs **hides** a broken IPv6 path. The browser of
the user works, `curl` works, and the nightly `wget` of a script waits for a quarter of a minute at
each request. Measure with a program that has no Happy Eyeballs, or force the family:

```
time wget -q -O /dev/null http://www.example.org/       # the whole wait, then IPv4
curl -6 -sS -m 5 -o /dev/null http://www.example.org/   # the IPv6 path alone
```
""")
        + info_subtitle(tr("IPv4 addresses inside IPv6 addresses (RFC 6052)"), tag="rfc6052")
        + tr("""
Every translator of this lab writes an IPv4 address **inside** an IPv6 address, under a prefix that
the network routes to the translator. RFC 6052 fixes how, for six prefix lengths. The 32 bits of
the IPv4 address follow the prefix, except that **bits 64 to 71 are always zero** (the octet `u`):
the address is cut around them. Whatever follows the address is zero.

```
  octet   0   1   2   3   4   5   6   7   8   9   10  11  12  13  14  15
  /32   |     prefix    |    v4 (32)    | u |           suffix          |
  /40   |       prefix      |  v4 (24)  | u |(8)|         suffix        |
  /48   |         prefix        |v4 (16)| u |  (16) |       suffix      |
  /56   |           prefix          |(8)| u |  v4 (24)  |     suffix    |
  /64   |             prefix            | u |    v4 (32)    |   suffix  |
  /96   |                     prefix                    |    v4 (32)    |
```

The examples of the RFC, for the IPv4 address `192.0.2.33`, in hexadecimal `c0 00 02 21`:

| Prefix | IPv6 address | How it is cut |
|---|---|---|
| `2001:db8::/32` | `2001:db8:c000:221::` | the four octets follow the prefix |
| `2001:db8:100::/40` | `2001:db8:1c0:2:21::` | `c0 00 02`, then `u`, then `21` |
| `2001:db8:122::/48` | `2001:db8:122:c000:2:2100::` | `c0 00`, then `u`, then `02 21` |
| `2001:db8:122:300::/56` | `2001:db8:122:3c0:0:221::` | `c0`, then `u`, then `00 02 21` |
| `2001:db8:122:344::/64` | `2001:db8:122:344:c0:2:2100::` | `u`, then the four octets |
| `2001:db8:122:344::/96` | `2001:db8:122:344::c000:221` | the four octets end the address |

To compute one by hand: write the prefix in full, octet by octet, append the four octets of the
IPv4 address in hexadecimal, insert a `00` octet when you reach octet 8, fill with zeros up to
16 octets, then compress. Only a **/96** lets you write the IPv4 part in decimal, which every tool
accepts: `ping 2001:db8:122:344::192.0.2.33`.

Two families of prefixes:

- the **well-known prefix** `64:ff9b::/96`: the same everywhere, nothing to register. It must not
  carry a **non-global** IPv4 address (private, shared, documentation...): a translator refuses
  them. `64:ff9b:1::/48` exists for local uses;
- a **network-specific prefix**: a /96 (or shorter) taken by an operator in its own IPv6 space.
  No restriction on the IPv4 addresses, and the return traffic comes back to the operator
  naturally.
""")
        + info_subtitle(tr("NAT64 with tayga"), tag="nat64")
        + tr("""
A **NAT64** is the router at the edge of an IPv6-only network that turns IPv6 packets sent to
`PREFIX::IPv4` into IPv4 packets sent to that IPv4 address, and the answers back. Two kinds:

- **stateless** (SIIT, RFC 7915): each IPv6 host is given one IPv4 address, and the translation
  only rewrites headers. It needs as many IPv4 addresses as hosts;
- **stateful** (RFC 6146): many IPv6 hosts share a few IPv4 addresses, with a table of flows as in
  the usual IPv4 NAT.

**tayga** is a stateless translator that runs in user space behind a TUN device. It lends each
IPv6 source one IPv4 address of a **dynamic pool** and remembers the pair. With a private pool and
an ordinary IPv4 masquerade after it, the whole is a stateful NAT64:

```
 IPv6 host                    the NAT64 router                               IPv4 server
            IPv6 packet    +--------------------------------------------+
 --------------------->  eth1 -> route PREFIX/96 -> [nat64] -> tayga     |
  to PREFIX::IPv4          |   IPv4 packet from a pool address <- [nat64]|   IPv4 packet
                           |   -> IPv4 forwarding -> masquerade -> eth0 ----------------->
                           +--------------------------------------------+
```

`/etc/tayga.conf`, one directive per line:

```
tun-device nat64
ipv4-addr 192.168.255.1             # tayga's own IPv4 address (it answers the pings of the router)
ipv6-addr 2001:db8:1::64            # its own IPv6 address: the source of its ICMPv6 errors
prefix 64:ff9b::/96                 # the NAT64 prefix
dynamic-pool 192.168.255.0/24       # the IPv4 addresses lent to the IPv6 hosts
data-dir /var/spool/tayga           # where the pairs are saved (dynamic.map)
```

- `ipv4-addr` is taken in the pool (tayga never lends it);
- `ipv6-addr` may be left out when tayga can build its own IPv6 address from `prefix` and
  `ipv4-addr`. That is not allowed with the well-known prefix and a private `ipv4-addr`: tayga then
  stops with `Error: ipv6-addr directive must be specified if prefix is 64:ff9b::/96 and ipv4-addr
  is a non-global (RFC 1918) address`;
- `map IPv4 IPv6` fixes a pair by hand, outside the dynamic pool.

Bringing it up by hand:

```
tayga --mktun                              # creates the TUN device named in the file
ip link set nat64 up
ip route add 192.168.255.0/24 dev nat64    # the pool: the answers come back to tayga
ip -6 route add 64:ff9b::/96 dev nat64     # the prefix: what must be translated goes to tayga
tayga                                      # the daemon (tayga -d: in the foreground, with its messages)
sysctl -w net.ipv4.ip_forward=1            # the IPv4 packets go from nat64 to the uplink
sysctl -w net.ipv6.conf.all.forwarding=1   # the IPv6 packets go from the LAN to nat64
```

and, for a private pool, the IPv4 NAT that hides it behind the address of the uplink:

```
nft add table ip nat
nft add chain ip nat postrouting '{ type nat hook postrouting priority srcnat; }'
nft add rule ip nat postrouting ip saddr 192.168.255.0/24 oifname "eth0" masquerade
```

Notes:

- `tayga --mktun` needs the device node `/dev/net/tun`; where it is missing (some containers),
  `mkdir -p /dev/net && mknod /dev/net/tun c 10 200` creates it;
- the device and the routes must exist **before** the daemon starts: `systemctl start tayga` only
  runs the daemon. On Debian, `service tayga start` can also create the device, add both routes
  and add an IPv4 masquerade rule, when `/etc/default/tayga` says so (`CONFIGURE_IFACE`,
  `CONFIGURE_NAT44`);
- each IPv6 host takes one address of the pool: a /24 serves about 250 hosts at a time.

Checks, from the outside in:

| Check | Command |
|---|---|
| the route of the prefix | `ip -6 route get 64:ff9b::c000:221` : `dev nat64` |
| tayga answers | `ping 192.168.255.1` on the router (tayga's own `ipv4-addr`, through `nat64`) |
| what goes through | `tcpdump -ni nat64` : the IPv6 packet in, the IPv4 packet out |
| the pairs | `cat /var/spool/tayga/dynamic.map` (saved from time to time, not at each new pair) |
| after the NAT | `tcpdump -ni eth0 icmp` : the source must be the uplink address |
| its messages | `pkill tayga; tayga -d` |

**Limits of NAT64.** It only helps a host that *has* an IPv6 address of the server to connect to:
a name resolved through a DNS64 (section @@ref:dns64@@), or an address built by hand. An
application that holds an **IPv4 literal** (`http://192.0.2.80/` in a configuration file) or that
opens IPv4 sockets only cannot use it: that is what 464XLAT is for (section @@ref:xlat@@). The
IPv6 header is 20 octets longer than the IPv4 one, so a translated packet grows: a path MTU of
1500 on the IPv4 side is 1480 octets of IPv4 packet for the IPv6 side.
""")
        + info_subtitle(tr("DNS64"), tag="dns64")
        + tr("""
A **DNS64** (RFC 6147) is a resolver that makes up the missing `AAAA` records. When a client asks
for the `AAAA` of a name that only has `A` records, it answers `PREFIX::IPv4` for each of them. The
client connects to that address, the network routes it to the NAT64. A name that has a real `AAAA`
is answered as it is: native IPv6 is always preferred.

```
 client: AAAA archive.example.org ?
 DNS64:  asks AAAA -> no record;  asks A -> 192.0.2.33;  answers AAAA 64:ff9b::c000:221
```

The DNS64 and the NAT64 are two separate machines and **nothing checks that they use the same
prefix**: a DNS64 on another prefix answers addresses that are routed nowhere.

**unbound** has a `dns64` module:

```
server:
    module-config: "dns64 validator iterator"
    dns64-prefix: 64:ff9b::/96
    dns64-ignore-aaaa: broken.example.org    # synthesise for this name although it has an AAAA
    trust-anchor-file: "/etc/unbound/example.key"
```

- `module-config` lists the modules from the client side to the network side. The default is
  `"validator iterator"`. `dns64` goes **first**: the records are fetched (`iterator`), checked
  (`validator`), and only then is an `AAAA` made up. `unbound-checkconf` refuses the other order;
- `dns64-prefix` is `64:ff9b::/96` when the line is absent;
- `dns64-ignore-aaaa: NAME` is for a name whose `AAAA` is known to be wrong or unreachable: its
  `AAAA` is dropped and replaced by a synthesised one. `dns64-synthall: yes` does so for every
  name (tests);
- after a change: `unbound-checkconf`, then `systemctl restart unbound`.

**BIND** has a `dns64` statement in `options`:

```
options {
    dns64 64:ff9b::/96 {
        clients { any; };       // who gets synthesised answers
    };
};
```

then `named-checkconf` and `systemctl restart named`.

**Finding the prefix: `ipv4only.arpa`.** This name (RFC 7050) is defined to have two `A` records,
`192.0.0.170` and `192.0.0.171`, and no `AAAA`. So its `AAAA` exists only through a DNS64, and
shows the prefix:

```
$ dig +short AAAA ipv4only.arpa
64:ff9b::c000:aa
64:ff9b::c000:ab
```

`c000:aa` is `192.0.0.170`: the prefix is what precedes it. No answer: this resolver is not a
DNS64. Hosts use it to learn whether the network has a NAT64 and under which prefix.

**DNS64 and DNSSEC.** A synthesised record has no signature: nobody could sign it. Two cases:

- the **resolver validates** and the client trusts it (the usual case). The resolver checks the
  `A` records of a signed zone, then synthesises: the answer carries the `ad` flag, which here
  means "the data this was built from is authentic". If the validation fails, the answer is
  `SERVFAIL` and nothing is synthesised: a forged `A` record never becomes an `AAAA`;
- the **client validates itself**. When it sends its queries with the `CD` bit (*checking disabled*:
  "give me the raw records, I check them"), a DNS64 must not synthesise, since the client would
  reject an unsigned record: the client receives the signed proof that there is no `AAAA`. When it
  does not set the bit, it receives the synthesised `AAAA`, finds no signature for it in a signed
  zone, and rejects it. Either way it cannot reach the server through the NAT64, unless it knows
  the prefix and builds the address itself (section @@ref:pref64@@).

```
dig AAAA archive.example.org              # synthesised, flags: ... ad
dig +cd +dnssec AAAA archive.example.org  # no AAAA: the proof (NSEC, RRSIG) in the authority section
delv @RESOLVER AAAA archive.example.org   # a validating client: "resolution failed", it rejects the AAAA
```
""")
        + info_subtitle(tr("464XLAT: a CLAT in front of the operator's NAT64"), tag="xlat")
        + tr("""
An IPv6-only access network with NAT64 and DNS64 leaves out what only speaks IPv4: old
applications, IPv4 literals, devices that have no IPv6 at all. **464XLAT** (RFC 6877) adds a second
translator on the customer side:

```
 IPv4-only host or app        CLAT (customer side)            PLAT (operator)          IPv4 Internet
   IPv4 packet        ->   stateless: IPv4 -> IPv6    ->   the NAT64: IPv6 -> IPv4  ->   IPv4 packet
   to 192.0.2.33           to PLAT-PREFIX::192.0.2.33      from a public IPv4 address
                           from the CLAT's IPv6 address
```

- the **PLAT** (*provider-side translator*) is the operator's stateful NAT64, unchanged;
- the **CLAT** (*customer-side translator*) is stateless: it gives the IPv4 traffic of the host one
  IPv6 source address of its own, and writes the destination under the prefix of the PLAT.

No DNS64 is needed for this traffic: the application resolves `A` records, or uses a literal. The
access network carries IPv6 only. Phones do this on mobile networks; a home router can do it for
its whole LAN.

**clatd** is a CLAT for Linux (it drives a tayga of its own). `/etc/clatd.conf`, `key=value` lines:

```
clat-v6-addr=2001:db8:1:20::c1a7    # the IPv6 address of the CLAT, taken in the /64 of the uplink
plat-prefix=2001:db8:64::/96        # the prefix of the operator's NAT64
```

Both have defaults: without `plat-prefix`, clatd asks the resolver for `ipv4only.arpa` (section
@@ref:dns64@@) and stops if it gets no prefix; without `clat-v6-addr`, it derives an address from
the one of the uplink. The other defaults: the device is `clat`, the host side has `192.0.0.1` and
the translator `192.0.0.2`, both in `192.0.0.0/29` (reserved for this use).

What `systemctl start clatd` (or `clatd` in a terminal, `clatd -d` for more messages) does:

1. waits ten seconds and checks that the system has **no IPv4 default route**; if it has one,
   clatd stops with `This system already has IPv4 connectivity; no need for a CLAT.`;
2. creates the device `clat`, starts its tayga, and answers on the uplink for the CLAT address
   (proxy neighbour discovery), so that the access router delivers it;
3. enables IPv6 forwarding and adds an IPv4 default route through `clat`
   (`default dev clat metric 2048 mtu 1260`).

From then on the machine itself has IPv4: `ping 192.0.2.33` works on it. To serve **a LAN of
IPv4-only hosts**, the machine must also route IPv4 and hide the LAN behind its own CLAT address,
since the CLAT translates `192.0.0.1` only:

```
sysctl -w net.ipv4.ip_forward=1
nft add table ip nat
nft add chain ip nat postrouting '{ type nat hook postrouting priority srcnat; }'
nft add rule ip nat postrouting ip saddr 192.168.0.0/24 oifname "clat" masquerade
```

The operator sees one IPv6 address per customer, the CLAT's: it can log it, limit it, or give it a
fixed public IPv4 address.

Checks: `ip addr show clat`, `ip route show default`, `systemctl status clatd`, `tcpdump -ni eth0
ip6` on the uplink (the packets leave from the CLAT address towards the PLAT prefix), and a page
that tells the address the server sees.
""")
        + info_subtitle(tr("DS-Lite: IPv4 in an IPv6 tunnel"), tag="dslite")
        + tr("""
**DS-Lite** (*Dual-Stack Lite*, RFC 6333) keeps IPv4 packets as they are and carries them **inside
IPv6 packets** across the IPv6-only access network:

```
 IPv4 host         B4 (customer router)                AFTR (operator)              IPv4 Internet
  private   ->   IPv4-in-IPv6 tunnel  ===============  end of the tunnel + NAT44  ->   public
  address        no NAT here                           one for all its customers       address
```

- the **B4** (*basic bridging broadband element*) is the customer's router: it sends every IPv4
  packet of the LAN into the tunnel. It does **no NAT**;
- the **AFTR** (*address family transition router*) ends the tunnels and does the only NAT, from
  the private addresses of the customers to its public IPv4 addresses.

The tunnel itself has addresses in `192.0.0.0/29`: `192.0.0.2` on the B4, `192.0.0.1` on the AFTR.
On Linux the tunnel is an `ip6tnl` device in `ipip6` mode (IPv4 in IPv6):

```
# on the B4
ip link add name dslite type ip6tnl mode ipip6 local B4-IPV6 remote AFTR-IPV6 encaplimit none
ip link set dslite up
ip addr add 192.0.0.2/29 dev dslite
ip route add default via 192.0.0.1
```

and on the AFTR the same with `local` and `remote` exchanged and `192.0.0.1/29`, then a route to
the customer's LAN through the tunnel (`ip route add 192.168.0.0/24 via 192.0.0.2`), IPv4
forwarding, and a masquerade of the customer's addresses on its IPv4 interface. `local` must be an
address the machine has, and `remote` must be reachable in IPv6: check with `ping` first.
`ip -d link show dslite` shows the two ends; `tcpdump -ni eth0 ip6 proto 4` shows the tunnel
packets (protocol 4 = IPv4 inside).

You will also meet the older form, `ip -6 tunnel add dslite mode ipip6 local ... remote ...`. It
makes the same device, but on some systems it answers `add tunnel "ip6tnl0" failed: No such
device`: it goes through a device of the tunnel module, and the kernel does not always load that
module for it. `ip link add` does not have that limit.

**The MTU of the tunnel.** The outer IPv6 header takes 40 octets: over a link of 1500, the tunnel
carries IPv4 packets of **1460** octets at most (1452 without `encaplimit none`, since `ip` then
adds an 8-octet option). A host of the LAN does not know it: its interface has 1500, so it
announces a TCP segment size (MSS) of 1460, and the server sends packets of 1500 octets with the
*don't fragment* bit. They do not fit in the tunnel. The tunnel end drops them and answers with
ICMP *fragmentation needed*, the server lowers its packet size: this is path MTU discovery.

If a firewall on the way **drops those ICMP messages**, the server never learns. The symptom is
typical: `ping` works, a small page loads, and **a large transfer hangs** after the first octets.
Three remedies:

| Remedy | Where | How |
|---|---|---|
| a larger access MTU (1540), what the RFC recommends | the operator's network | not always possible |
| **MSS clamping**: lower the MSS written in the SYN segments that cross the tunnel | B4 or AFTR | nftables, below |
| let the ICMP messages through | the firewall | not always yours |

```
nft add table ip mangle
nft add chain ip mangle forward '{ type filter hook forward priority mangle; }'
nft add rule ip mangle forward oifname "dslite" tcp flags syn tcp option maxseg size set rt mtu
```

`rt mtu` is the MTU of the route the packet leaves by, less 40: here 1460 - 40 = **1420**; a number
may be written instead. The rule acts on the SYN of each new connection that leaves by the tunnel:
on the B4 it corrects what the hosts of the LAN announce, hence what the servers send them.

To see the size that passes: `ping -M do -s 1432 ADDRESS` (1432 + 28 octets of headers = 1460)
answers, `-s 1433` does not; `tracepath -n ADDRESS` prints the `pmtu` it finds; and
`curl -o /dev/null http://ADDRESS/big-file` either ends or stalls.
""")
        + info_subtitle(tr("Telling the hosts the prefix: PREF64"), tag="pref64")
        + tr("""
A host that knows the NAT64 prefix can do by itself what the DNS64 does: build `PREFIX::IPv4`. It
needs it to run a CLAT, to validate DNSSEC itself (section @@ref:dns64@@), or to reach an IPv4
literal. `ipv4only.arpa` gives the prefix through the DNS; **PREF64** (RFC 8781) gives it in the
**router advertisements**, with the rest of the IPv6 configuration: option 38, sixteen octets.

```
 type 38 | length 2 | scaled lifetime (13 bits) | PLC (3 bits) | the 96 highest bits of the prefix
```

- the lifetime is counted in units of **8 seconds** (at most 65528 s): a value that is not a
  multiple of 8 is rounded up;
- PLC, the prefix length code: 0 for /96, 1 for /64, 2 for /56, 3 for /48, 4 for /40, 5 for /32.

With radvd (2.20 and later), inside the `interface` block that already announces the prefix of
the LAN:

```
interface eth1
{
    AdvSendAdvert on;
    prefix 2001:db8:1:20::/64 { AdvOnLink on; AdvAutonomous on; };
    nat64prefix 64:ff9b::/96 { AdvValidLifetime 1800; };
};
```

then `radvd -c` (the syntax) and `systemctl restart radvd`. On a host of the LAN, `rdisc6 -1 eth0`
sends a solicitation and prints the advertisement, with a line `NAT64 prefix` and its lifetime
(read the first 96 bits: `rdisc6` may print leftovers after them). The Linux kernel does nothing
with the option; the programs that manage the network read it (systemd-networkd, the systems of
phones).
""")
        + info_subtitle(tr("The other mechanisms, and how to choose"), tag="others")
        + tr("""
| Mechanism | The hosts of the LAN have | The access network carries | At the operator | State at the operator |
|---|---|---|---|---|
| dual stack | IPv4 and IPv6 | both | nothing (or an IPv4 NAT) | none (or per flow) |
| NAT64 + DNS64 | IPv6 only | IPv6 | a NAT64 and a DNS64 | per flow |
| 464XLAT | IPv4 (and IPv6) | IPv6 | the same NAT64 | per flow |
| DS-Lite | IPv4 (and IPv6) | IPv6 | an AFTR: tunnels and NAT44 | per flow |
| MAP-E, MAP-T | IPv4 (and IPv6) | IPv6 | a border relay | **none** |

- **MAP-E** (RFC 7597, encapsulation) and **MAP-T** (RFC 7599, translation) move the NAT back to
  the customer's router: each customer gets a share of a public IPv4 address, a **range of ports**,
  computed from its IPv6 prefix by a rule. The operator's relay keeps no table of flows, which
  scales better and logs less; the price is a fixed number of ports per customer;
- **NPTv6** (RFC 6296) translates one IPv6 prefix into another: it has nothing to do with reaching
  IPv4 (see the IPv6 lab);
- **6to4** and **Teredo**, which carried IPv6 over IPv4, are obsolete: the question today is
  reaching IPv4 from IPv6, not the reverse.

Rules of thumb: dual stack where IPv4 addresses are not short; NAT64 + DNS64 for networks whose
software is recent (it removes IPv4 from the network entirely); 464XLAT on top of it as soon as
one IPv4-only application remains; DS-Lite or MAP where the customers' LANs must stay IPv4.
""")
        + info_subtitle(tr("A method to find a fault"), tag="method")
        + tr("""
"The IPv6-only host does not reach the IPv4 server": follow the packet, one question at a time.

| Step | Question | Command |
|---|---|---|
| 1 | What does the name give? | `dig AAAA NAME`, `dig A NAME`: a synthesised address, under which prefix? |
| 2 | Is it the prefix of the NAT64? | `dig AAAA ipv4only.arpa`; compare with what the operator announces |
| 3 | Where does the address go? | `ip -6 route get ADDRESS` on each router; `traceroute6 -n ADDRESS` |
| 4 | Does the translator answer? | `ping PREFIX::IPv4` of a known server |
| 5 | What does the application connect to? | `curl -v URL`; a literal in its configuration? |
| 6 | Do large packets pass? | `ping -M do -s SIZE`, a large download |

Things worth knowing while you search:

- a route to a next hop that does not exist is not an error for `ip route`: the packets wait for a
  neighbour that never answers, and the sender gets *address unreachable* after three seconds;
- `ip -6 route get` gives the answer of the routing table **of the machine you type it on**;
- a resolver keeps what it learned: after correcting a DNS server, restart it, and ask it directly
  (`dig @SERVER`);
- an address written in a configuration file never goes through the DNS: no DNS64 can help it.

| Tool | For |
|---|---|
| `ip -6 route`, `ip -6 route get`, `ip -6 neigh` | routes and neighbours |
| `ping`, `traceroute6 -n`, `tracepath -n` | reachability, the path, its MTU |
| `dig`, `delv`, `getent ahosts` | what the DNS answers, what the system does with it |
| `curl -v`, `curl -4`, `curl -6`, `wget` | an application with, and without, Happy Eyeballs |
| `tcpdump -ni IFACE` | what really passes |
| `rdisc6 -1 IFACE` | the router advertisements |
""")
    )


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _aaaa(result) -> set:
    """The addresses of the AAAA records of the answer of a DigResult."""
    return {a for a in (parse_ipv6(text) for text in result.rdata("AAAA")) if a is not None}


def _same_ip(text, expected) -> bool:
    """True when *text* (a typed answer, what a page printed) is the address *expected*."""
    try:
        return ip_address(str(text or "").strip()) == ip_address(str(expected))
    except ValueError:
        return False


def _answered(received) -> bool:
    """Two echo replies at least out of the three of a series."""
    return received is not None and received >= 2


class Grade(Grade0):
    def grade(self):
        p = Plan(self.get_data())
        v = p.values()
        self._session_sheet(v)
        self._part1(p, v)
        self._part2(p, v)
        self._part3(p, v)
        self._part4(p, v)
        self._part5(p, v)
        self._part6(p, v)
        self._bonus(p, v)

    # ---- the session sheet ---------------------------------------------------------------------

    def _session_sheet(self, v):
        self.question_dummy(
            section=self.section(0),
            title=tr("Your session"),
            hash="22ddbdd5e2c06402",
            description=tr("""
This lab has **seven independent sites**, one per part and one for the bonus: do them in any order.
Each site is a small network of its own, connected to the operator `isp`, which leads to the server
`internet`. You have no terminal on `isp` nor on `internet`.

**The server** `internet`

| | |
|---|---|
| IPv4 address | `{server4}` |
| IPv6 address | `{server6}` |
| `http://…/` | one line: `{banner}` |
| `http://…/ip` | the address **the server sees** the request come from |
| `http://…/big` | a file of 1 MiB |

**The names** of the zone `{tld}` (signed with DNSSEC), all of them on that server:

| Name | Records | |
|---|---|---|
| `{v4only}` | `A` | a site without IPv6 |
| `{dual}` | `A` and `AAAA` | a dual-stack site |
| `{stale}` | `A` and `AAAA` | its `AAAA`, `{stale6}`, is in `{gone}`: a prefix the operator stopped routing. Packets sent there are dropped without an answer |
| `{forged}` | `A` | in a delegated zone whose records fail DNSSEC validation |

**The operator's NAT64** serves its IPv6-only customers under the prefix **`{plat}`**: parts 3, 4,
6 and the bonus use it. Part 2 builds another NAT64, yours.

**The sites**

| Part | Site | Machines you open | LAN |
|---|---|---|---|
| 1 | A: dual stack | `a_gw` (router), `a_pc`, `a_old` | `{lan_a4}`, `{lan_a6}` |
| 2 | B: IPv6-only LAN, dual-stack router | `b_gw` (router), `b_pc` | `{lan_b6}` |
| 3 | C: IPv6 only | `c_dns` (resolver), `c_pc` | `{lan_c6}` |
| 4 | D: IPv4-only LAN, IPv6-only uplink | `d_cpe` (router), `d_app` | `{lan_d}` |
| 5 | E: IPv4-only LAN, IPv6-only uplink | `e_b4` (router), `e_aftr` (at the operator's), `e_pc` | `{lan_e}` |
| 6 | F: IPv6 only | `f_gw` (router), `f_dns` (resolver), `f_pc` | `{lan_f6}` |
| Bonus | G: IPv6 only | `g_gw` (router), `g_pc` | `{lan_g6}` |

Every machine starts with its addresses and its routes (`ip addr`, `ip route`, `ip -6 route`). The
values a part needs are in its question.

**How the lab is graded.** On each LAN, a hidden machine sends the graded traffic (pings, web
requests, DNS queries) through what you configured: it must work for **any host of the LAN**, not
only on the machine you typed on. Files are read where a question gives a value to configure.
An evaluation takes about twenty seconds.

**Good to know**

- The machines keep what you type until the project is stopped: nothing has to survive a reboot.
- The firewall is nftables (`nft`); `systemctl start|stop|restart|status NAME` drives the services.
- `dig`, `curl`, `wget`, `ping`, `traceroute6`, `tracepath`, `tcpdump` and `rdisc6` are installed.
""").format(**v)
            + instructor(tr("""
**Instructor.** States: `solve_part1` to `solve_part6` and `solve_bonus` (each its own site, with
the answers of its form), `final` (everything: 90 + 6).

Hidden machines: `a_probe` to `g_probe`, one per LAN. `isp` and `internet` have no terminal: the
operator's NAT64 (tayga, `{plat}`), its resolver (BIND, a DNS64 for site D only), the black hole
of `{gone}` and the filter that drops the *fragmentation needed* messages of `e_aftr` are on `isp`.

Drawn for this instance: every network, address and name; `tcp_syn_retries` of `a_pc`
({retries}: `wget` waits {fallback} s); the pool of part 2; the prefix length of the second address
of part 2; the IPv4 address the operator's NAT64 gives the CLAT of part 4 (`{clat_public}`, only
when the CLAT uses `{d_clat}`); the wrong prefix of `f_dns` (`{wrong_plat}`); the application of
part 6; the lifetime of the bonus ({lifetime} s).
""").format(**v)),
        )

    # ---- part 1: dual stack ----------------------------------------------------------------------

    def _part1(self, p, v):
        d = p.d
        part = self.add_grade_part(no_tr("part1"), tr("Part 1 — Dual stack: a broken IPv6 path"))
        answers = {"delay": str(p.fallback)}
        q = self.question_form(
            section=self.section(0),
            title=tr("Part 1 — Dual stack: a broken IPv6 path"),
            hash="4b35c73ede498332",
            description=tr("""
Site A is dual stack: `a_pc` (`{a_pc4}`, `{a_pc6}`) and `a_old` (`{a_old4}`, `{a_old6}`) are behind
the router `a_gw` (sections @@ref:dual-stack@@ and @@ref:happy-eyeballs@@). The site `{stale}` has
an `A` and an `AAAA` record, but its IPv6 address `{stale6}` is in `{gone}`, a prefix the operator
stopped routing: what is sent there is dropped without an answer.

1. On `a_pc`, fetch the page with both programs: `curl -s http://{stale}/` and
   `wget -q -O - http://{stale}/`. Measure how long `wget` takes (`time`), and see why with
   `curl -v`, `wget` without `-q` and `getent ahosts {stale}`.
2. The users of the site must not wait. Make **`a_gw`** answer at once, with an ICMPv6 error, to
   every packet sent to `{gone}`. The rest of IPv6 must go on as before: `curl -6 http://{dual}/`
   still answers. Then measure `wget` again.
3. `a_old` runs an old program that must use IPv4 whenever a name has both kinds of addresses.
   **Without removing anything of its IPv6 configuration**, make `getent ahosts {dual}` list the
   IPv4 address first on `a_old`.
""").format(**v)
            + hint(tr("""
**Hint 1.** Section @@ref:dual-stack@@ has everything: the table of what `connect()` does when
nothing comes back, the three kinds of routes that discard packets, and `/etc/gai.conf`
(`man gai.conf`). Section @@ref:happy-eyeballs@@ explains why `curl` and `wget` differ.
"""))
            + hint(tr("""
**Hint 2.**

- `time wget -q -O /dev/null http://{stale}/` on `a_pc`. Without `-q`, `wget` prints each address
  it tries: `failed: Connection timed out.` then the IPv4 address.
- The wait is the time the kernel of `a_pc` keeps sending its SYN again:
  `sysctl net.ipv4.tcp_syn_retries`, and the formula of the course.
- On `a_gw`, `ip -6 route get {stale6}` shows that the packet follows the default route to the
  operator. A more specific route on `a_gw` takes over; its kind decides whether the sender is told.
  A `blackhole` route changes nothing for the users.
- Check from `a_pc`: `curl -6 -m 5 http://{stale}/` must fail **at once**, not after 5 s, and
  `curl -6 http://{dual}/` must still work.
- `/etc/gai.conf` is read by each program when it starts: just run `getent ahosts {dual}` again.
""").format(**v), level=2)
            + hint(tr("""
**Hint 3.** On `a_gw`:

```
ip -6 route add unreachable {gone}
```

On `a_old`, in `/etc/gai.conf`, remove the `#` of the line

```
precedence ::ffff:0:0/96  100
```

The delay of the form is 2^(k+1) - 1 seconds, where k is what `sysctl net.ipv4.tcp_syn_retries`
answers on `a_pc`.
""").format(**v), level=3)
            + instructor(tr("""
**Solution.**

1. On `a_pc`, `curl` answers at once and `wget` after **{fallback} s**. `getent ahosts {stale}`
   lists `{stale6}` first: both programs start with IPv6. `curl -v` shows `Trying [{stale6}]:80...`
   then, 200 ms later, `Trying {server4}:80...`: Happy Eyeballs. `wget` waits for the kernel to
   give up: `tcp_syn_retries` is {retries} on `a_pc`, hence 2^({retries}+1) - 1 = {fallback} s
   (`failed: Connection timed out.`), then it tries IPv4.
2. On `a_gw`: `ip -6 route add unreachable {gone}`. `a_gw` now answers *no route to destination*:
   `wget` falls back to IPv4 at once (`failed: Network is unreachable.`), and `curl -6 -m 5
   http://{stale}/` fails at once with `Could not connect to server` instead of a timeout.
   `prohibit` works as well; `blackhole` does not (it is as silent as the operator).
3. On `a_old`, uncomment `precedence ::ffff:0:0/96  100` in `/etc/gai.conf`:
   `getent ahosts {dual}` lists `{server4}` first, and `curl -6 http://{dual}/` still works.

Form: **{fallback}** (a second more or less is accepted).
""").format(**v))
            + tr("""
**Question.**

- Seconds `wget` took on `a_pc` at step 1, before your change on `a_gw`: @@{delay:[0-9]+([.,][0-9]+)?}@@
""")
            + hint(tr("""
**Hint 1.** It is the `real` line of `time wget -q -O /dev/null http://{stale}/` on `a_pc`, rounded
to the second. If your route of step 2 is already there, remove it for the measure
(`ip -6 route del`) and put it back.
""").format(**v)),
            cheat_answers={"final": answers, "solve_part1": answers},
        )
        refused = nat64.get_http(self, "a_probe", f"http://[{d.ips6.stale.ip}]/", family=6, max_time=5)
        by_name = nat64.get_wget(self, "a_probe", f"http://{p.stale}/", timeout=PROBE_TIMEOUT)
        native = nat64.get_http(self, "a_probe", f"http://{p.dual}/ip", family=6)
        old_native = nat64.get_http(self, "a_old", f"http://{p.dual}/ip", family=6)
        ahosts, _ = self.test("a_old", f"getent ahosts {p.dual}", allow_error=True)
        families = nat64.ahosts_families(ahosts)
        # the rest of IPv6 still goes through a_gw (a site without IPv6 would "fail fast" too)
        ipv6_kept = native.ok and native.address() == d.ips6.a_probe.ip
        fast = by_name.ok and by_name.seconds is not None and by_name.seconds < FAST_FETCH
        self.add_grade_element(title=no_tr("dual_stack_delay"), max_grade=3, grade_part=part,
                               grade=3 * int(nat64.delay_matches(q.get("delay", ""), d.syn_retries)),
                               description=tr("the time wget waits before it falls back to IPv4"))
        self.add_grade_element(title=no_tr("dual_stack_refused"), max_grade=2, grade_part=part,
                               grade=2 * int(refused.refused_at_once and ipv6_kept),
                               description=tr("a connection to the dead prefix fails at once, the rest of IPv6 works"))
        self.add_grade_element(title=no_tr("dual_stack_fast_fetch"), max_grade=2, grade_part=part,
                               grade=2 * int(fast and ipv6_kept),
                               description=tr("a client without Happy Eyeballs gets the page at once"))
        self.add_grade_element(title=no_tr("dual_stack_ipv4_first"), max_grade=3, grade_part=part,
                               grade=3 * int(families[:1] == [4] and 6 in families and old_native.ok
                                             and old_native.address() == d.ips6.a_old.ip),
                               description=tr("a_old sorts IPv4 first and still has IPv6"))

    # ---- part 2: NAT64 -----------------------------------------------------------------------------

    def _part2(self, p, v):
        d = p.d
        part = self.add_grade_part(no_tr("part2"), tr("Part 2 — A NAT64 with tayga"))
        answers = {"wkp_address": str(p.quiz_wkp), "nsp_address": str(p.quiz_nsp)}
        q = self.question_form(
            section=self.section(0),
            title=tr("Part 2 — A NAT64 with tayga"),
            hash="6c995d39e292a848",
            description=tr("""
Site B has an IPv6-only LAN, `{lan_b6}`. Its router `b_gw` is the only machine of the site with an
IPv4 address: `{b_gw4}`, on `eth0`. Build on `b_gw` the NAT64 that lets the LAN reach IPv4 servers
(sections @@ref:rfc6052@@ and @@ref:nat64@@):

| | |
|---|---|
| NAT64 prefix | the well-known prefix, `64:ff9b::/96` |
| IPv4 addresses lent to the hosts | `{b_pool}` |
| tayga's own addresses | `{b_tayga4}` and `{b_tayga6}` |
| seen from the Internet | every host of the LAN comes from `{b_gw4}` |

1. Write `{tayga_conf}`, create the device, add the two routes, start tayga.
2. Let the IPv4 packets go from the translator to the uplink, and hide the pool behind `{b_gw4}`.
3. Check from `b_pc`: `ping 64:ff9b::{server4}`, then `curl http://[64:ff9b::{server4}]/ip`, which
   must answer `{b_gw4}`.

On `b_gw`, the device node `/dev/net/tun` exists, and the helpers of Debian's start script are
turned off in `/etc/default/tayga`: with them, `service tayga start` would create the device, the
routes and a NAT rule for you.
""").format(**v)
            + hint(tr("""
**Hint 1.** Section @@ref:nat64@@ gives the file, the commands in their order and a table of
checks. Section @@ref:rfc6052@@ says what the well-known prefix refuses, which explains one line of
the file.
"""))
            + hint(tr("""
**Hint 2.**

- Run `tayga -d` once in a terminal: it prints what stops it, for instance `Error: ipv6-addr
  directive must be specified if prefix is 64:ff9b::/96 and ipv4-addr is a non-global (RFC 1918)
  address`. Stop it with Ctrl-C, then start the daemon (`tayga`).
- The device comes before the daemon: `tayga --mktun`, `ip link set nat64 up`, the two routes.
- `ip -6 route get 64:ff9b::{server4}` on `b_gw` must say `dev nat64`. Without that route the
  packets follow the default route to the operator, which does not know the prefix.
- The ping works from `b_gw` but not from `b_pc`, or `tcpdump -ni eth0 icmp` shows packets leaving
  with a source in `{b_pool}`: the operator has no route for your private pool. IPv4 forwarding
  (`sysctl net.ipv4.ip_forward`) and the masquerade are missing.
""").format(**v), level=2)
            + hint(tr("""
**Hint 3.** `{tayga_conf}` on `b_gw`:

```
{conf}```

then:

```
tayga --mktun
ip link set nat64 up
ip route add {b_pool} dev nat64
ip -6 route add 64:ff9b::/96 dev nat64
tayga
sysctl -w net.ipv4.ip_forward=1
nft add table ip nat
nft add chain ip nat postrouting '{{ type nat hook postrouting priority srcnat; }}'
nft add rule ip nat postrouting ip saddr {b_pool} oifname "eth0" masquerade
```
""").format(conf=p.tayga_conf(), **v), level=3)
            + instructor(tr("""
**Solution.** `{tayga_conf}` on `b_gw`:

```
{conf}```

`ipv6-addr` is required here: with the well-known prefix, tayga may not build its own IPv6 address
from the private `{b_tayga4}`. Then:

```
tayga --mktun
ip link set nat64 up
ip route add {b_pool} dev nat64
ip -6 route add 64:ff9b::/96 dev nat64
tayga
sysctl -w net.ipv4.ip_forward=1
nft add table ip nat
nft add chain ip nat postrouting '{{ type nat hook postrouting priority srcnat; }}'
nft add rule ip nat postrouting ip saddr {b_pool} oifname "eth0" masquerade
```

IPv6 forwarding is already on (`b_gw` is the router of the LAN). From `b_pc`,
`ping 64:ff9b::{server4}` answers and `curl http://[64:ff9b::{server4}]/ip` prints `{b_gw4}`;
a few minutes later, `cat /var/spool/tayga/dynamic.map` on `b_gw` shows the address of the pool lent
to `b_pc` (tayga does not save the file at each new pair).

Form: `{quiz4}` under `64:ff9b::/96` is **`{quiz_wkp}`** (the four octets end the address); under
`{quiz_net}` it is **`{quiz_nsp}`**: the octets of the IPv4 address follow the prefix, and octet 8
of the IPv6 address stays zero.
""").format(conf=p.tayga_conf(), **v))
            + tr("""
**Questions.** By hand first (section @@ref:rfc6052@@), then check your first answer with `ping`:

- The IPv6 address of the IPv4 server `{quiz4}` under `64:ff9b::/96`: @@{{wkp_address:[0-9A-Fa-f:.]+}}@@
- The IPv6 address of the same server under the prefix `{quiz_net}`: @@{{nsp_address:[0-9A-Fa-f:.]+}}@@
""").format(**v)
            + hint(tr("""
**Hint 1.** The diagram of section @@ref:rfc6052@@ shows, for each prefix length, where the four
octets of the IPv4 address go, and the table under it has one worked example per length.
`printf '%02x\\n' 203` converts one octet to hexadecimal. Any spelling of the address is accepted.
""")),
            cheat_answers={"final": answers, "solve_part2": answers},
        )
        conf_text, _ = self.test("b_gw", f"cat {nat64.TAYGA_CONF}", allow_error=True)
        links, _ = self.test("b_gw", "ip -j -d link show", allow_error=True)
        routes4, _ = self.test("b_gw", "ip -j route show", allow_error=True)
        routes6, _ = self.test("b_gw", "ip -j -6 route show", allow_error=True)
        daemon, _ = self.test("b_gw", "pidof tayga", allow_error=True)
        _sent, received = get_ping_series(self, "b_probe", p.wkp_server, 3, 0.3)
        page = nat64.get_http(self, "b_probe", f"http://[{p.wkp_server}]/ip")
        conf = nat64.parse_tayga_conf(conf_text)
        device = conf.tun_device or nat64.TAYGA_DEVICE
        self.add_grade_element(title=no_tr("nat64_configuration"), max_grade=3, grade_part=part,
                               grade=3 * int(conf.prefix == p.wkp and conf.dynamic_pool == d.nets.b_pool),
                               description=tr("tayga.conf: the well-known prefix and the pool of the site"))
        self.add_grade_element(title=no_tr("nat64_running"), max_grade=2, grade_part=part,
                               grade=2 * int(nat64.link_is_up(links, device, kind="tun") and bool(daemon.strip())),
                               description=tr("the TUN device is up and tayga runs"))
        self.add_grade_element(title=no_tr("nat64_routes"), max_grade=2, grade_part=part,
                               grade=2 * int(nat64.has_route(routes4, d.nets.b_pool, device)
                                             and nat64.has_route(routes6, p.wkp, device)),
                               description=tr("the pool and the prefix are routed to the translator"))
        self.add_grade_element(title=no_tr("nat64_ping"), max_grade=3, grade_part=part,
                               grade=3 * int(_answered(received)),
                               description=tr("a host of the LAN pings the IPv4 server through the NAT64"))
        self.add_grade_element(title=no_tr("nat64_http"), max_grade=3, grade_part=part, grade=3 * int(page.ok),
                               description=tr("a host of the LAN gets a page of the IPv4 server"))
        self.add_grade_element(title=no_tr("nat64_masquerade"), max_grade=2, grade_part=part,
                               grade=2 * int(page.ok and page.address() == d.ips.b_gw_wan.ip),
                               description=tr("the server sees the IPv4 address of the router"))
        self.add_grade_element(title=no_tr("rfc6052_well_known"), max_grade=1, grade_part=part,
                               grade=int(same_ipv6(q.get("wkp_address", ""), p.quiz_wkp)),
                               description=tr("an IPv4 address under the well-known prefix"))
        self.add_grade_element(title=no_tr("rfc6052_other_length"), max_grade=2, grade_part=part,
                               grade=2 * int(same_ipv6(q.get("nsp_address", ""), p.quiz_nsp)),
                               description=tr("an IPv4 address under a shorter prefix"))

    # ---- part 3: DNS64 -----------------------------------------------------------------------------

    def _part3(self, p, v):
        d = p.d
        part = self.add_grade_part(no_tr("part3"), tr("Part 3 — DNS64 with unbound, and DNSSEC"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Part 3 — DNS64 with unbound, and DNSSEC"),
            hash="0939387179ae1817",
            description=tr("""
Site C is IPv6 only and reaches IPv4 servers through the **operator's NAT64**, which works
already: on `c_pc`, `curl http://[{plat_server}]/` answers (that address is `{server4}` under
`{plat}`). But no name of an IPv4-only site works: `curl http://{v4only}/` fails.

The resolver of the site is `c_dns` (`{c_dns6}`): unbound, configured in `{unbound_conf}`, which
resolves and does nothing more. Make it a DNS64 (section @@ref:dns64@@):

1. It synthesises `AAAA` records under `{plat}` for the names that have none, such as `{v4only}`.
2. A name with a working `AAAA` keeps it: `{dual}`.
3. `{stale}` has an `AAAA` that leads nowhere (see *Your session*). For this name only, the `AAAA`
   is ignored and a synthesised one is answered instead.
4. It **validates** DNSSEC before it synthesises. The key of the zone `{tld}` is in `{anchor_file}`
   on `c_dns`. `{dual}` must then be answered with the `ad` flag, and `{forged}`, whose records fail
   validation, with `SERVFAIL`.

Check from `c_pc`: `dig AAAA {v4only}`, then `curl http://{v4only}/`.

**To observe** (no points). On `c_pc`, compare `dig AAAA {v4only}` and
`dig +cd +dnssec AAAA {v4only}`: what does a client that validates by itself receive from a DNS64?
Then let such a client ask: `delv @{c_dns6} -a {anchor_bind} +root={tld} AAAA {v4only}` (the two
options give `delv` the key of the zone `{tld}`, which is not under the public root).
""").format(**v)
            + hint(tr("""
**Hint 1.** Section @@ref:dns64@@: the unbound paragraph has the four settings, and the DNSSEC
paragraph explains the order of the modules. `man unbound.conf` describes `module-config`,
`dns64-prefix`, `dns64-ignore-aaaa` and `trust-anchor-file`. unbound writes to `{unbound_log}`.
""").format(**v))
            + hint(tr("""
**Hint 2.**

- `unbound-checkconf` after each change, then `systemctl restart unbound` (the restart also empties
  the cache). It refuses the modules in the wrong order: `module conf 'validator dns64 iterator'
  is not known to work`.
- Ask the resolver itself from `c_dns`: `dig @::1 AAAA {v4only}`.
- The default prefix of unbound is `64:ff9b::/96`: without `dns64-prefix` the synthesised addresses
  are routed nowhere at this operator's.
- `dns64-ignore-aaaa` takes a **name**, not an address.
- If every name of `{tld}` gets `SERVFAIL` once validation is on, the key is not read: check the
  path of `trust-anchor-file`, and the lines `validation failure` of `{unbound_log}`.
""").format(**v), level=2)
            + hint(tr("""
**Hint 3.** In the `server:` section of `{unbound_conf}` on `c_dns`, replace the `module-config`
line and add three lines:

```
{lines}```

then `unbound-checkconf` and `systemctl restart unbound`.
""").format(lines=p.unbound_lines(), **v), level=3)
            + instructor(tr("""
**Solution.** In the `server:` section of `{unbound_conf}` on `c_dns`:

```
{lines}```

then `unbound-checkconf` and `systemctl restart unbound`. From `c_pc`:

- `dig AAAA {v4only}` answers `{plat_server}` with the `ad` flag;
- `dig AAAA {dual}` answers `{server6}`, its real address;
- `dig AAAA {stale}` answers `{plat_server}` instead of `{stale6}`;
- `dig A {forged}` answers `SERVFAIL` (the log of unbound says `validation failure`);
- `curl http://{v4only}/` prints `{banner}`.

`dns64` comes first in `module-config`: the answer is validated, then synthesised.

Observation: with `+cd +dnssec` the answer has **no** `AAAA`, only the signed proof that the name
has none (`NSEC` and `RRSIG` records in the authority section): a DNS64 does not synthesise for a
client that says it validates itself, since that client would reject an unsigned record. `delv`
does not set the `CD` bit: it receives the synthesised `AAAA`, finds no signature for it and
answers `resolution failed: insecurity proof failed` (for the `A` record of the same name it prints
`; fully validated`). Either way, a validating client reaches the server only if it knows the
prefix and builds the address itself.
""").format(lines=p.unbound_lines(), **v)),
        )
        server = d.ips6.c_dns.ip
        synth = dig_query(self, "c_probe", server, f"{p.v4only} AAAA", timeout=3)
        native = dig_query(self, "c_probe", server, f"{p.dual} AAAA", timeout=3)
        ignored = dig_query(self, "c_probe", server, f"{p.stale} AAAA", timeout=3)
        signed = dig_query(self, "c_probe", server, f"{p.dual} A", timeout=3)
        forged = dig_query(self, "c_probe", server, f"{p.forged} A", timeout=3)
        page = nat64.get_http(self, "c_probe", f"http://{p.v4only}/")
        synthesised = _aaaa(synth) == {p.plat_server}
        native_kept = _aaaa(native) == {p.server6}
        self.add_grade_element(title=no_tr("dns64_synthesis"), max_grade=4, grade_part=part,
                               grade=4 * int(synthesised),
                               description=tr("an AAAA under the operator's prefix for a name without AAAA"))
        self.add_grade_element(title=no_tr("dns64_native_kept"), max_grade=2, grade_part=part,
                               grade=2 * int(synthesised and native_kept),
                               description=tr("a name with a working AAAA keeps it"))
        self.add_grade_element(title=no_tr("dns64_ignore_aaaa"), max_grade=3, grade_part=part,
                               grade=3 * int(_aaaa(ignored) == {p.plat_server} and native_kept),
                               description=tr("the dead AAAA is replaced by a synthesised one, for that name only"))
        self.add_grade_element(title=no_tr("dns64_validation"), max_grade=3, grade_part=part,
                               grade=3 * int(signed.ok and signed.has_flag("ad") and forged.status == "SERVFAIL"),
                               description=tr("signed data is validated, forged data is refused"))
        self.add_grade_element(title=no_tr("dns64_http"), max_grade=2, grade_part=part,
                               grade=2 * int(page.ok and _same_ip(page.remote_ip, p.plat_server)),
                               description=tr("a host of the LAN gets a page of the IPv4-only site by its name"))

    # ---- part 4: 464XLAT ---------------------------------------------------------------------------

    def _part4(self, p, v):
        d = p.d
        part = self.add_grade_part(no_tr("part4"), tr("Part 4 — 464XLAT: a CLAT with clatd"))
        answers = {"seen": str(d.ips.clat_public.ip)}
        q = self.question_form(
            section=self.section(0),
            title=tr("Part 4 — 464XLAT: a CLAT with clatd"),
            hash="43f5b579f756a495",
            description=tr("""
Site D has an IPv4-only LAN, `{lan_d}`: `d_app` (`{d_app4}`) stands for a device that only speaks
IPv4 and talks to the address `{server4}`. Its router `d_cpe` has an IPv6-only uplink
(`{d_cpe6}`, on `eth0`) and no IPv4 route to the Internet. The operator opens its NAT64 to the site
and assigned it one IPv6 address for its CLAT: **`{d_clat}`**. Make `d_cpe` the CLAT of the site
(section @@ref:xlat@@):

1. From `d_cpe`, find the prefix of the operator's NAT64 with the DNS (section @@ref:dns64@@): it
   must be the one of *Your session*.
2. Configure clatd in `{clatd_conf}` with the assigned address and that prefix, and start it.
   `d_cpe` must then reach IPv4: `curl http://{server4}/ip`.
3. Serve the LAN: from `d_app`, `ping {server4}` and `curl http://{server4}/ip` must answer.

On `d_cpe`, the device node `/dev/net/tun` exists.
""").format(**v)
            + hint(tr("""
**Hint 1.** Section @@ref:xlat@@: the two lines of `clatd.conf`, what clatd does when it starts,
and the paragraph on a LAN of IPv4-only hosts. `ipv4only.arpa` is at the end of section
@@ref:dns64@@.
"""))
            + hint(tr("""
**Hint 2.**

- `dig +short AAAA ipv4only.arpa` on `d_cpe`: the prefix is what precedes `c000:aa`.
- clatd waits ten seconds before it creates anything. `systemctl status clatd` shows whether it
  runs; `clatd` typed in a terminal shows its messages (Ctrl-C stops it and removes the device).
- When it is up: `ip addr show clat` and `ip route show default` (`default dev clat`).
- `d_cpe` reaches IPv4 but `d_app` does not: `d_cpe` does not route IPv4
  (`sysctl net.ipv4.ip_forward`), or the LAN is not hidden behind the CLAT, which only translates
  its own address `192.0.0.1`. `tcpdump -ni clat` shows the source of what enters the CLAT.
- The page `/ip` must answer the same address at each request. If it changes after a restart of
  clatd, the CLAT does not use the address the operator assigned.
""").format(**v), level=2)
            + hint(tr("""
**Hint 3.** `{clatd_conf}` on `d_cpe`:

```
{conf}```

then:

```
systemctl start clatd
sysctl -w net.ipv4.ip_forward=1
nft add table ip nat
nft add chain ip nat postrouting '{{ type nat hook postrouting priority srcnat; }}'
nft add rule ip nat postrouting ip saddr {lan_d} oifname "clat" masquerade
```
""").format(conf=p.clatd_conf(), **v), level=3)
            + instructor(tr("""
**Solution.** On `d_cpe`, `dig +short AAAA ipv4only.arpa` answers `{plat_probe}` and its twin:
`c000:aa` is `192.0.0.170`, the prefix is `{plat}`. `{clatd_conf}`:

```
{conf}```

then:

```
systemctl start clatd
sysctl -w net.ipv4.ip_forward=1
nft add table ip nat
nft add chain ip nat postrouting '{{ type nat hook postrouting priority srcnat; }}'
nft add rule ip nat postrouting ip saddr {lan_d} oifname "clat" masquerade
```

After about ten seconds `ip route show default` gives `default dev clat`. clatd answers on `eth0`
for `{d_clat}` (proxy neighbour discovery) and enables IPv6 forwarding itself.

Form: from `d_app`, `curl http://{server4}/ip` prints **`{clat_public}`**: the IPv4 address the
operator's NAT64 gives to the CLAT address `{d_clat}`. With another CLAT address the traffic still
passes, from an address of the operator's shared pool that changes.
""").format(conf=p.clatd_conf(), plat_probe=nat64.ipv4only_answers(p.plat)[0], **v))
            + tr("""
**Question.**

- The address that `http://{server4}/ip` answers when it is asked from `d_app`: @@{{seen:[0-9.]+}}@@
""").format(**v)
            + hint(tr("""
**Hint 1.** It is the line `curl http://{server4}/ip` prints on `d_app` once step 3 works: the
address of your site as the server sees it, chosen by the operator's NAT64. It is neither an
address of the LAN nor `192.0.0.1`.
""").format(**v)),
            cheat_answers={"final": answers, "solve_part4": answers},
        )
        conf_text, _ = self.test("d_cpe", f"cat {nat64.CLATD_CONF}", allow_error=True)
        links, _ = self.test("d_cpe", "ip -j -d link show", allow_error=True)
        routes, _ = self.test("d_cpe", "ip -j route show", allow_error=True)
        daemon, _ = self.test("d_cpe", "pidof -x clatd", allow_error=True)
        own = nat64.get_http(self, "d_cpe", f"http://{p.server4}/ip", family=4)
        _sent, received = get_ping_series(self, "d_probe", p.server4, 3, 0.3)
        page = nat64.get_http(self, "d_probe", f"http://{p.server4}/ip")
        device = nat64.parse_clatd_conf(conf_text).get("clat-dev") or nat64.CLAT_DEVICE
        self.add_grade_element(title=no_tr("clat_running"), max_grade=3, grade_part=part,
                               grade=3 * int(nat64.link_is_up(links, device, kind="tun") and bool(daemon.strip())),
                               description=tr("clatd runs and its device is up"))
        self.add_grade_element(title=no_tr("clat_router_ipv4"), max_grade=3, grade_part=part,
                               grade=3 * int(nat64.has_route(routes, "default", device) and own.ok),
                               description=tr("the router reaches IPv4 through the CLAT"))
        self.add_grade_element(title=no_tr("clat_lan_ping"), max_grade=3, grade_part=part,
                               grade=3 * int(_answered(received)),
                               description=tr("an IPv4-only host of the LAN pings the IPv4 server"))
        self.add_grade_element(title=no_tr("clat_lan_http"), max_grade=3, grade_part=part, grade=3 * int(page.ok),
                               description=tr("an IPv4-only host of the LAN gets a page of the IPv4 server"))
        self.add_grade_element(title=no_tr("clat_assigned_address"), max_grade=2, grade_part=part,
                               grade=2 * int(page.ok and page.address() == d.ips.clat_public.ip),
                               description=tr("the CLAT uses the IPv6 address the operator assigned"))
        self.add_grade_element(title=no_tr("clat_seen_address"), max_grade=2, grade_part=part,
                               grade=2 * int(_same_ip(q.get("seen", ""), d.ips.clat_public.ip)),
                               description=tr("the address the server sees for the site"))

    # ---- part 5: DS-Lite ---------------------------------------------------------------------------

    def _part5(self, p, v):
        d = p.d
        part = self.add_grade_part(no_tr("part5"), tr("Part 5 — DS-Lite: the tunnel and its MTU"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Part 5 — DS-Lite: the tunnel and its MTU"),
            hash="b91360f87f961bfa",
            description=tr("""
Site E keeps an IPv4-only LAN, `{lan_e}`, behind the router `e_b4`, whose uplink is IPv6 only. In
this part you also hold the operator's end, `e_aftr`. Build the DS-Lite tunnel between them
(section @@ref:dslite@@):

| | B4: `e_b4` | AFTR: `e_aftr` |
|---|---|---|
| IPv6 end of the tunnel | `{e_b46}` | `{e_aftr6}` |
| IPv4 address in the tunnel | `{b4}` | `{aftr}` |
| IPv4 address towards the Internet | none | `{e_aftr4}` |

1. On both machines: the `ipip6` tunnel, up, with its IPv4 address.
2. The routes: `e_b4` sends everything into the tunnel; `e_aftr` reaches `{lan_e}` through it.
3. The address translation is on the AFTR only: the server must see `{e_aftr4}`.
4. From `e_pc` (`{e_pc4}`): `ping {server4}`, `curl http://{server4}/ip`, then the large file:
   `curl -o /dev/null http://{server4}/big`. If it stalls, find out why and repair it on your two
   machines: the operator's firewall between `e_aftr` and the Internet is not yours.

IPv4 forwarding is already on on both machines.
""").format(**v)
            + hint(tr("""
**Hint 1.** Section @@ref:dslite@@: the commands of both ends, then the paragraph on the MTU of the
tunnel with its table of remedies. `ip link help ip6tnl` lists the options of the tunnel.
"""))
            + hint(tr("""
**Hint 2.**

- Before the tunnel, check its two ends reach each other: `ping {e_aftr6}` from `e_b4`.
- `ip -d link show` shows `ipip6`, `remote` and `local` of each end: they must mirror each other.
  `ping {aftr_ip}` from `e_b4` then tests the tunnel alone.
- `ping {server4}` from `e_pc` is silent: `tcpdump -ni eth0` on `e_aftr` shows whether the packets
  leave with a source in `{lan_e}`, which nobody can answer: the NAT of the AFTR is missing.
- The small page works and the large file stalls at 0 octet: from `e_pc`,
  `ping -M do -s 1432 {server4}` answers and `-s 1433` does not. The servers are never told, since
  the firewall drops the ICMP messages: lower the MSS of the connections instead.
- An MSS rule belongs to a chain of the `forward` hook and only acts on new connections.
""").format(**v), level=2)
            + hint(tr("""
**Hint 3.** On `e_b4`:

```
{b4_commands}
nft add table ip mangle
nft add chain ip mangle forward '{{ type filter hook forward priority mangle; }}'
nft add rule ip mangle forward oifname "{dev}" tcp flags syn tcp option maxseg size set {mss}
```

On `e_aftr`:

```
{aftr_commands}
nft add table ip nat
nft add chain ip nat postrouting '{{ type nat hook postrouting priority srcnat; }}'
nft add rule ip nat postrouting ip saddr {lan_e} oifname "eth0" masquerade
```
""").format(b4_commands=_typed(p.b4_commands()), aftr_commands=_typed(p.aftr_commands()), **v), level=3)
            + instructor(tr("""
**Solution.** On `e_b4`:

```
{b4_commands}
```

On `e_aftr`:

```
{aftr_commands}
nft add table ip nat
nft add chain ip nat postrouting '{{ type nat hook postrouting priority srcnat; }}'
nft add rule ip nat postrouting ip saddr {lan_e} oifname "eth0" masquerade
```

`ping {server4}` and `curl http://{server4}/ip` (which prints `{e_aftr4}`) work from `e_pc`, and the
large file stalls: the tunnel carries {mtu} octets (1500 - 40), `e_pc` announces an MSS of 1460,
the server sends packets of 1500 octets that `e_aftr` cannot put in the tunnel, and the operator's
firewall drops the *fragmentation needed* messages `e_aftr` sends back. On `e_b4` (or on `e_aftr`,
in the other direction):

```
nft add table ip mangle
nft add chain ip mangle forward '{{ type filter hook forward priority mangle; }}'
nft add rule ip mangle forward oifname "{dev}" tcp flags syn tcp option maxseg size set {mss}
```

`set rt mtu` instead of `{mss}` gives the same value. The download then ends in a second.
""").format(b4_commands=_typed(p.b4_commands()), aftr_commands=_typed(p.aftr_commands()), **v)),
        )
        b4_links, _ = self.test("e_b4", "ip -j -d link show", allow_error=True)
        b4_routes, _ = self.test("e_b4", "ip -j route show", allow_error=True)
        aftr_links, _ = self.test("e_aftr", "ip -j -d link show", allow_error=True)
        aftr_routes, _ = self.test("e_aftr", "ip -j route show", allow_error=True)
        _sent, received = get_ping_series(self, "e_probe", p.server4, 3, 0.3)
        page = nat64.get_http(self, "e_probe", f"http://{p.server4}/ip")
        big = nat64.get_http(self, "e_probe", f"http://{p.server4}/big", discard=True)
        b4_tunnel = nat64.find_tunnel(nat64.parse_ip6_tunnels(b4_links), d.ips6.e_b4.ip, d.ips6.e_aftr.ip)
        aftr_tunnel = nat64.find_tunnel(nat64.parse_ip6_tunnels(aftr_links), d.ips6.e_aftr.ip, d.ips6.e_b4.ip)
        b4_up = b4_tunnel is not None and b4_tunnel.up
        aftr_up = aftr_tunnel is not None and aftr_tunnel.up
        self.add_grade_element(title=no_tr("dslite_b4_tunnel"), max_grade=2, grade_part=part, grade=2 * int(b4_up),
                               description=tr("the IPv4-in-IPv6 tunnel of the B4"))
        self.add_grade_element(title=no_tr("dslite_aftr_tunnel"), max_grade=2, grade_part=part,
                               grade=2 * int(aftr_up), description=tr("the IPv4-in-IPv6 tunnel of the AFTR"))
        self.add_grade_element(title=no_tr("dslite_routes"), max_grade=2, grade_part=part,
                               grade=2 * int(b4_up and aftr_up
                                             and nat64.has_route(b4_routes, "default", b4_tunnel.name)
                                             and nat64.has_route(aftr_routes, d.nets.lan_e, aftr_tunnel.name)),
                               description=tr("the default route of the B4 and the route of the AFTR to the LAN"))
        self.add_grade_element(title=no_tr("dslite_ping"), max_grade=3, grade_part=part,
                               grade=3 * int(_answered(received)),
                               description=tr("a host of the LAN pings the IPv4 server through the tunnel"))
        self.add_grade_element(title=no_tr("dslite_nat_at_aftr"), max_grade=3, grade_part=part,
                               grade=3 * int(page.ok and page.address() == d.ips.e_aftr.ip),
                               description=tr("the server sees the IPv4 address of the AFTR"))
        self.add_grade_element(title=no_tr("dslite_large_transfer"), max_grade=4, grade_part=part,
                               grade=4 * int(big.ok and big.size == nat64.BIG_SIZE),
                               description=tr("a large download ends in spite of the filtered ICMP messages"))

    # ---- part 6: troubleshooting -------------------------------------------------------------------

    def _part6(self, p, v):
        d = p.d
        part = self.add_grade_part(no_tr("part6"), tr("Part 6 — Troubleshooting"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Part 6 — Troubleshooting"),
            hash="b99adf5a3c40a22a",
            description=tr("""
Site F is IPv6 only. It uses the operator's NAT64 (`{plat}`) and a DNS64 of its own, `f_dns`
(`{f_dns6}`, BIND). Since this morning nothing reaches the IPv4-only site `{v4only}` (`{server4}`)
any more. Three things are wrong, one on each machine: `f_gw`, `f_dns`, `f_pc`. Find and repair
them (section @@ref:method@@). The site is repaired when, from `f_pc`:

1. `ping {plat_server}` answers: this is the server, through the operator's NAT64;
2. `dig AAAA {v4only}` gives that address;
3. the application `{app}` prints the page of the server, `{banner}`. Its setting is in
   `{app_conf}`.

Nothing is wrong at the operator's.
""").format(**v)
            + hint(tr("""
**Hint 1.** Follow the table of section @@ref:method@@ from `f_pc`, one step at a time. The DNS64
statement of BIND is in section @@ref:dns64@@, and the last paragraph of section @@ref:nat64@@
says what a NAT64 cannot do for an application.
"""))
            + hint(tr("""
**Hint 2.**

- One fault per machine, and each of the three checks of the question tests one of them, in order.
- `ping {plat_server}` from `f_pc` answers `Destination unreachable: Address unreachable` from
  `f_gw`: on `f_gw`, `ip -6 route get {plat_server}` shows which route takes the packet, and
  `ip -6 neigh` whether its next hop exists.
- On `f_pc`, `dig AAAA {v4only}` answers an address: is it under the operator's prefix? The
  statement is in `{named_options}` on `f_dns`; after a change, `named-checkconf` then
  `systemctl restart named`, and ask `dig @::1 AAAA {v4only}` on `f_dns`.
- `sh -x {app}` shows the command the application runs. `f_pc` has no IPv4 at all: an IPv4 address
  written in a file cannot be reached, a name goes through the DNS64.
""").format(**v), level=2)
            + hint(tr("""
**Hint 3.**

- On `f_gw`: `ip -6 route del {plat}` (a leftover route sends the prefix to `{f_dead}`, which does
  not exist; the default route already leads to the operator).
- On `f_dns`, in `{named_options}`: `dns64 {plat} {{ clients {{ any; }}; }};` in place of the
  `dns64` line, then `systemctl restart named`.
- On `f_pc`, in `{app_conf}`: `SERVER={v4only}`.
""").format(**v), level=3)
            + instructor(tr("""
**Solution.**

1. `f_gw` has a leftover route `{plat} via {f_dead}`, an address of the LAN that no machine has:
   `ip -6 neigh` shows it `FAILED`, and `f_pc` receives *Address unreachable*.
   `ip -6 route del {plat}`: the default route leads to the operator, which routes the prefix.
2. `f_dns` synthesises under `{wrong_plat}` instead of `{plat}` (`{named_options}`): correct the
   `dns64` line, `named-checkconf`, `systemctl restart named`. `dig AAAA {v4only}` then answers
   `{plat_server}`.
3. `{app_conf}` on `f_pc` holds the IPv4 literal `SERVER={server4}`: an IPv6-only host cannot
   connect to it and no DNS64 sees it. `SERVER={v4only}` (or `SERVER=[{plat_server}]`, which works
   but ties the file to the operator's prefix).

`{app}` then prints `{banner}`.
""").format(**v)),
        )
        _sent, received = get_ping_series(self, "f_probe", p.plat_server, 3, 0.3)
        answer = dig_query(self, "f_probe", d.ips6.f_dns.ip, f"{p.v4only} AAAA", timeout=3)
        app_output, app_code = self.test("f_pc", f"{p.app} 2>&1", timeout=15, allow_error=True)
        self.add_grade_element(title=no_tr("fault_route"), max_grade=5, grade_part=part,
                               grade=5 * int(_answered(received)),
                               description=tr("a host of the LAN pings the server through the operator's NAT64"))
        self.add_grade_element(title=no_tr("fault_dns64"), max_grade=5, grade_part=part,
                               grade=5 * int(_aaaa(answer) == {p.plat_server}),
                               description=tr("the DNS64 of the site synthesises under the operator's prefix"))
        self.add_grade_element(title=no_tr("fault_application"), max_grade=6, grade_part=part,
                               grade=6 * int(app_code == 0 and p.banner in app_output),
                               description=tr("the application of f_pc gets its page"))

    # ---- bonus: PREF64 -----------------------------------------------------------------------------

    def _bonus(self, p, v):
        d = p.d
        part = self.add_grade_part(no_tr("bonus"), tr("Bonus — The NAT64 prefix in the router advertisements"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus — The NAT64 prefix in the router advertisements"),
            hash="f8dd2d25df7f6002",
            description=tr("""
Site G is IPv6 only. Its router `g_gw` announces the prefix of the LAN (`{lan_g6}`) with radvd,
configured in `{radvd_conf}`, and `g_pc` configures itself from it. Add the operator's NAT64 prefix
to the router advertisements (section @@ref:pref64@@):

| | |
|---|---|
| prefix | `{plat}` |
| lifetime | {lifetime} s |

The prefix of the LAN must still be announced. Check on `g_pc` with `rdisc6 -1 eth0`.
""").format(**v)
            + hint(tr("""
**Hint 1.** Section @@ref:pref64@@ shows the statement and where it goes; `man radvd.conf`
describes `nat64prefix` and its option `AdvValidLifetime`.
"""))
            + hint(tr("""
**Hint 2.**

- The statement goes **inside** the `interface eth1` block, beside the `prefix` block, and ends
  with `;` after its closing brace.
- `radvd -c` checks the syntax of `{radvd_conf}`; then `systemctl restart radvd`, and `pidof radvd`
  to see that it runs.
- On `g_pc`, `rdisc6 -1 eth0` prints one advertisement: look for the line `NAT64 prefix` and the
  lifetime under it.
""").format(**v), level=2)
            + hint(tr("""
**Hint 3.** In `{radvd_conf}` on `g_gw`, before the last `}};` of the file:

```
    {line}
```

then `radvd -c` and `systemctl restart radvd`.
""").format(line=p.nat64prefix_line(), **v), level=3)
            + instructor(tr("""
**Solution.** In `{radvd_conf}` on `g_gw`, inside the `interface eth1` block:

```
    {line}
```

then `radvd -c` and `systemctl restart radvd`. On `g_pc`, `rdisc6 -1 eth0` prints
`NAT64 prefix` with `{plat}` and `NAT64 prefix lifetime` {lifetime}, beside the prefix of the LAN. The
kernel does nothing with the option: it is read by the programs that manage the network.
""").format(line=p.nat64prefix_line(), **v)),
        )
        advertisements, _replies = ipv6_probe(self, "g_probe", ipv6_probe_spec(rs=True, wait=3.0), timeout=20)
        # only the advertisements that still announce the LAN count
        options = [ra.nat64_prefix(p.plat) for ra in advertisements if ra.prefix(d.nets6.lan_g) is not None]
        announced = [option for option in options if option is not None]
        self.add_grade_element(title=no_tr("pref64_prefix"), max_grade=4, grade_part=part, bonus=True,
                               grade=4 * int(bool(announced)),
                               description=tr("the router advertisements carry the operator's NAT64 prefix"))
        self.add_grade_element(title=no_tr("pref64_lifetime"), max_grade=2, grade_part=part, bonus=True,
                               grade=2 * int(any(option.lifetime == d.pref64_lifetime for option in announced)),
                               description=tr("with the lifetime asked"))


def _typed(commands: list) -> str:
    """The commands of a solution as a student types them: no clean-up of a former run, `add` in
    place of `replace`."""
    kept = [c for c in commands if not c.startswith("ip link del ")]
    return "\n".join(c.replace(" replace ", " add ") for c in kept)


_TRANSLATIONS = {}
