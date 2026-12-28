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

Texts: English first (`default_language = "en"`), their French in `_TRANSLATIONS['fr']`, keyed by
the English literal; what `initial` writes on the machines stays English.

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

title = tr("IPv6 transition: dual stack, NAT64, DNS64, 464XLAT and DS-Lite",
           fr="Transition IPv6 : double pile, NAT64, DNS64, 464XLAT et DS-Lite")
lab_version = "1.0"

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
                                                  "on a_old, the delay in the form.",
                                                  fr="Solution de la partie 1 : la route unreachable sur a_gw, IPv4 d'abord sur a_old, le délai dans le formulaire."))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Solution of part 2: the NAT64 of b_gw and the two addresses of "
                                                  "the form.",
                                                  fr="Solution de la partie 2 : le NAT64 de b_gw et les deux adresses du formulaire."))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Solution of part 3: the DNS64 of c_dns, with validation.",
                                                  fr="Solution de la partie 3 : le DNS64 de c_dns, avec validation."))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Solution of part 4: the CLAT of d_cpe and the address of the "
                                                  "form.",
                                                  fr="Solution de la partie 4 : le CLAT de d_cpe et l'adresse du formulaire."))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Solution of part 5: the DS-Lite tunnel between e_b4 and e_aftr.",
                                                  fr="Solution de la partie 5 : le tunnel DS-Lite entre e_b4 et e_aftr."))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Solution of part 6: the three faults of site F repaired.",
                                                  fr="Solution de la partie 6 : les trois pannes du site F réparées."))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Solution of the bonus: the NAT64 prefix in the router "
                                                  "advertisements of g_gw.",
                                                  fr="Solution du bonus : le préfixe NAT64 dans les annonces de routeur de g_gw."))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus, the forms filled.",
                                                  fr="Solution de référence : toutes les parties et le bonus, les formulaires remplis."))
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
IPv6 header is 20 octets longer than the IPv4 one, so a packet grows when it is translated from
IPv4 to IPv6: a path MTU of 1500 on the IPv6 side leaves 1480 octets for the IPv4 packet.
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


_TRANSLATIONS = {'fr': {
    "IPv6 transition: dual stack, NAT64, DNS64, 464XLAT and DS-Lite": "Transition IPv6 : double pile, NAT64, DNS64, 464XLAT et DS-Lite",
    "Solution of part 1: the unreachable route on a_gw, IPv4 first "
                                                  "on a_old, the delay in the form.": "Solution de la partie 1 : la route unreachable sur a_gw, IPv4 d'abord sur a_old, le délai dans le formulaire.",
    "Solution of part 2: the NAT64 of b_gw and the two addresses of "
                                                  "the form.": "Solution de la partie 2 : le NAT64 de b_gw et les deux adresses du formulaire.",
    "Solution of part 3: the DNS64 of c_dns, with validation.": "Solution de la partie 3 : le DNS64 de c_dns, avec validation.",
    "Solution of part 4: the CLAT of d_cpe and the address of the "
                                                  "form.": "Solution de la partie 4 : le CLAT de d_cpe et l'adresse du formulaire.",
    "Solution of part 5: the DS-Lite tunnel between e_b4 and e_aftr.": "Solution de la partie 5 : le tunnel DS-Lite entre e_b4 et e_aftr.",
    "Solution of part 6: the three faults of site F repaired.": "Solution de la partie 6 : les trois pannes du site F réparées.",
    "Solution of the bonus: the NAT64 prefix in the router "
                                                  "advertisements of g_gw.": "Solution du bonus : le préfixe NAT64 dans les annonces de routeur de g_gw.",
    "Reference solution: every part and the bonus, the forms filled.": "Solution de référence : toutes les parties et le bonus, les formulaires remplis.",
    "**Contents**\n": """**Sommaire**
""",
    "Dual stack, and what a host does with two addresses": "La double pile, et ce qu'un hôte fait de deux adresses",
    """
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
""": """
IPv4 et IPv6 ne se parlent pas : un paquet IPv6 ne peut pas être remis à un hôte IPv4. Comme les
deux protocoles vont cohabiter longtemps, chaque réseau choisit comment ses hôtes joignent l'un et
l'autre. Le choix le plus simple est la **double pile** (*dual stack*) : chaque hôte et chaque
routeur a les deux protocoles. Les autres, vus dans ce TP, retirent IPv4 d'une partie du réseau
et placent un **traducteur** ou un **tunnel** là où il s'arrête (la section @@ref:others@@ les
compare).

Sur un hôte double pile, un nom a souvent un enregistrement `A` et un enregistrement `AAAA`. La
fonction de résolution `getaddrinfo()` renvoie **les deux, triés** (RFC 6724), et le programme les
essaie dans cet ordre. `getent ahosts NOM` montre l'ordre :

```
$ getent ahosts www.example.org
2001:db8:1::80  STREAM www.example.org
2001:db8:1::80  DGRAM
2001:db8:1::80  RAW
192.0.2.80      STREAM
...
```

Le tri compare, pour chaque destination, l'adresse elle-même et l'adresse source que le noyau
utiliserait pour la joindre. Ses règles principales, dans l'ordre : une destination sans route
passe en dernier ; une destination dont la portée correspond à celle de sa source passe en
premier ; puis celle qui a la plus haute **précédence** dans cette table :

| Préfixe | Précédence | Ce qu'il couvre |
|---|---|---|
| `::1/128` | 50 | l'adresse de bouclage |
| `::/0` | 40 | IPv6 en général |
| `2002::/16` | 30 | 6to4 |
| `::/96` | 20 | les adresses compatibles IPv4 (obsolètes) |
| `::ffff:0:0/96` | 10 | **IPv4** (écrit sous la forme d'adresses IPv4 projetées, *IPv4-mapped*) |

D'où **IPv6 avant IPv4** par défaut. Le fichier `/etc/gai.conf` remplace la table ; il est livré
avec toutes ses lignes en commentaire. Deux faits à son sujet :

- dès qu'il contient **une** ligne `precedence`, la table intégrée n'est plus utilisée : les
  préfixes que le fichier ne nomme pas reçoivent la précédence de `::/0`, 40. Décommenter la seule
  ligne `precedence ::ffff:0:0/96  100` suffit donc à mettre IPv4 en premier ;
- il est lu par chaque programme à son démarrage : rien à redémarrer, mais un programme qui tourne
  garde l'ordre d'avant.

Un hôte qui n'a pas d'adresse IPv6 globale, ou pas de route IPv6, obtient IPv4 en premier sans
aucun fichier : ses destinations IPv6 sont « inutilisables ». Un mauvais ordre ne se voit donc que
sur un hôte dont l'IPv6 a l'air en bon état.

**Quand la première adresse ne répond pas.** La suite dépend de la façon dont la tentative échoue :

| Ce qui revient | Ce que fait `connect()` | Ce que voit l'utilisateur |
|---|---|---|
| un segment TCP RST | échoue aussitôt, *Connection refused* | l'adresse suivante est essayée aussitôt |
| un ICMPv6 *destination unreachable* (pas de route, adresse injoignable, destination interdite) | échoue aussitôt, *Network is unreachable* ou *No route to host* | l'adresse suivante est essayée aussitôt |
| **rien** (un filtre ou un routeur qui jette en silence : un *trou noir*) | le noyau renvoie le SYN encore et encore | une longue attente |

Dans le dernier cas, le noyau retransmet le SYN après 1 s, puis double l'intervalle à chaque fois :
1, 2, 4, 8… secondes. `net.ipv4.tcp_syn_retries` (il régit aussi IPv6) est le nombre de
retransmissions ; avec la valeur `k`, `connect()` abandonne après

```
1 + 2 + 4 + ... + 2^k  =  2^(k+1) - 1 secondes
```

soit 127 s avec la valeur par défaut, 6, et 3 s avec 1. Depuis Linux 6.5, les premières
retransmissions peuvent être envoyées à une seconde d'intervalle avant que le doublement ne
commence (`net.ipv4.tcp_syn_linear_timeouts`, 4 par défaut), ce qui allonge un peu l'attente pour
les petites valeurs de `k` ; là où ce réglage vaut 0, la formule ci-dessus est exacte.

**Un routeur qui sait qu'une destination a disparu doit le dire.** Trois types de routes jettent
les paquets, et un seul d'entre eux est silencieux :

| Route | L'émetteur reçoit | Sa connexion échoue |
|---|---|---|
| `ip -6 route add blackhole 2001:db8:dead::/48` | rien | après toute l'attente |
| `ip -6 route add unreachable 2001:db8:dead::/48` | ICMPv6 *no route to destination* | aussitôt |
| `ip -6 route add prohibit 2001:db8:dead::/48` | ICMPv6 *administratively prohibited* | aussitôt |

`ip -6 route get ADRESSE` montre quelle route un routeur utiliserait, et `traceroute6` où les
réponses s'arrêtent.
""",
    "Happy Eyeballs": "L'algorithme Happy Eyeballs",
    """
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
""": """
Attendre l'expiration d'un délai avant d'essayer IPv4, voilà ce qui rendait pénible un IPv6 en
panne. **Happy Eyeballs** (RFC 8305) est la réponse des applications : commencer par la première
adresse et, si la connexion n'est pas établie après un court délai (*connection attempt delay*,
250 ms recommandés), lancer la famille d'adresses suivante **en parallèle** ; la première
connexion établie l'emporte, l'autre est fermée.

| Programme | Happy Eyeballs |
|---|---|
| les navigateurs web, `curl` (200 ms par défaut, `--happy-eyeballs-timeout-ms`) | oui |
| `wget`, `nc`, `ssh`, `git` sur ssh, la plupart des scripts | non : une adresse après l'autre |

`curl -v` montre les deux tentatives (`Trying [2001:db8:1::80]:80...` puis
`Trying 192.0.2.80:80...`) et celle qui a abouti ; `curl -6` et `curl -4` forcent une famille, ce
qui est le moyen de tester un seul chemin.

La conséquence pour un administrateur : Happy Eyeballs **masque** un chemin IPv6 en panne. Le
navigateur de l'utilisateur fonctionne, `curl` fonctionne, et le `wget` nocturne d'un script attend
un quart de minute à chaque requête. Mesurez avec un programme qui n'a pas Happy Eyeballs, ou
forcez la famille :

```
time wget -q -O /dev/null http://www.example.org/       # toute l'attente, puis IPv4
curl -6 -sS -m 5 -o /dev/null http://www.example.org/   # le chemin IPv6 seul
```
""",
    "IPv4 addresses inside IPv6 addresses (RFC 6052)": "Des adresses IPv4 dans des adresses IPv6 (RFC 6052)",
    """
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
""": """
Chaque traducteur de ce TP écrit une adresse IPv4 **dans** une adresse IPv6, sous un préfixe que
le réseau route vers le traducteur. La RFC 6052 fixe comment, pour six longueurs de préfixe. Les
32 bits de l'adresse IPv4 suivent le préfixe, sauf que **les bits 64 à 71 sont toujours à zéro**
(l'octet `u`) : l'adresse est coupée autour d'eux. Tout ce qui suit l'adresse est à zéro.

```
  octet   0   1   2   3   4   5   6   7   8   9   10  11  12  13  14  15
  /32   |     préfixe   |    v4 (32)    | u |           suffixe         |
  /40   |       préfixe     |  v4 (24)  | u |(8)|         suffixe       |
  /48   |         préfixe       |v4 (16)| u |  (16) |       suffixe     |
  /56   |           préfixe         |(8)| u |  v4 (24)  |     suffixe   |
  /64   |             préfixe           | u |    v4 (32)    |   suffixe |
  /96   |                     préfixe                   |    v4 (32)    |
```

Les exemples de la RFC, pour l'adresse IPv4 `192.0.2.33`, en hexadécimal `c0 00 02 21` :

| Préfixe | Adresse IPv6 | Comment elle est coupée |
|---|---|---|
| `2001:db8::/32` | `2001:db8:c000:221::` | les quatre octets suivent le préfixe |
| `2001:db8:100::/40` | `2001:db8:1c0:2:21::` | `c0 00 02`, puis `u`, puis `21` |
| `2001:db8:122::/48` | `2001:db8:122:c000:2:2100::` | `c0 00`, puis `u`, puis `02 21` |
| `2001:db8:122:300::/56` | `2001:db8:122:3c0:0:221::` | `c0`, puis `u`, puis `00 02 21` |
| `2001:db8:122:344::/64` | `2001:db8:122:344:c0:2:2100::` | `u`, puis les quatre octets |
| `2001:db8:122:344::/96` | `2001:db8:122:344::c000:221` | les quatre octets terminent l'adresse |

Pour en calculer une à la main : écrivez le préfixe en entier, octet par octet, ajoutez les quatre
octets de l'adresse IPv4 en hexadécimal, insérez un octet `00` en arrivant à l'octet 8, complétez
par des zéros jusqu'à 16 octets, puis compressez. Seul un **/96** permet d'écrire la partie IPv4
en décimal, ce que tous les outils acceptent : `ping 2001:db8:122:344::192.0.2.33`.

Deux familles de préfixes :

- le **préfixe bien connu** (*well-known prefix*) `64:ff9b::/96` : le même partout, rien à
  enregistrer. Il ne doit pas porter une adresse IPv4 **non globale** (privée, partagée, de
  documentation…) : un traducteur les refuse. `64:ff9b:1::/48` existe pour les usages locaux ;
- un **préfixe propre au réseau** (*network-specific prefix*) : un /96 (ou plus court) pris par un
  opérateur dans son propre espace IPv6. Aucune restriction sur les adresses IPv4, et le trafic de
  retour revient naturellement à l'opérateur.
""",
    "NAT64 with tayga": "NAT64 avec tayga",
    """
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
IPv6 header is 20 octets longer than the IPv4 one, so a packet grows when it is translated from
IPv4 to IPv6: a path MTU of 1500 on the IPv6 side leaves 1480 octets for the IPv4 packet.
""": """
Un **NAT64** est le routeur qui, en bordure d'un réseau IPv6 seulement, transforme les paquets
IPv6 envoyés à `PRÉFIXE::IPv4` en paquets IPv4 envoyés à cette adresse IPv4, et les réponses en
sens inverse. Deux sortes :

- **sans état** (*stateless*, SIIT, RFC 7915) : chaque hôte IPv6 reçoit une adresse IPv4, et la
  traduction ne fait que réécrire les en-têtes. Il faut autant d'adresses IPv4 que d'hôtes ;
- **avec état** (*stateful*, RFC 6146) : de nombreux hôtes IPv6 se partagent quelques adresses
  IPv4, avec une table de flux comme dans le NAT IPv4 habituel.

**tayga** est un traducteur sans état qui tourne en espace utilisateur derrière une interface TUN.
Il prête à chaque source IPv6 une adresse IPv4 d'une **plage dynamique** (*dynamic pool*) et
mémorise la paire. Avec une plage privée et un *masquerade* IPv4 ordinaire derrière lui, l'ensemble
est un NAT64 avec état :

```
 hôte IPv6                    le routeur NAT64                               serveur IPv4
            paquet IPv6    +--------------------------------------------+
 --------------------->  eth1 -> route PRÉFIXE/96 -> [nat64] -> tayga    |
  vers PRÉFIXE::IPv4       |   paquet IPv4 venant de la plage  <- [nat64]|   paquet IPv4
                           |   -> routage IPv4 -> masquerade -> eth0 -------------------->
                           +--------------------------------------------+
```

`/etc/tayga.conf`, une directive par ligne :

```
tun-device nat64
ipv4-addr 192.168.255.1             # l'adresse IPv4 propre à tayga (il répond aux pings du routeur)
ipv6-addr 2001:db8:1::64            # son adresse IPv6 propre : la source de ses erreurs ICMPv6
prefix 64:ff9b::/96                 # le préfixe NAT64
dynamic-pool 192.168.255.0/24       # les adresses IPv4 prêtées aux hôtes IPv6
data-dir /var/spool/tayga           # où les paires sont enregistrées (dynamic.map)
```

- `ipv4-addr` est prise dans la plage (tayga ne la prête jamais) ;
- `ipv6-addr` peut être omise quand tayga peut construire sa propre adresse IPv6 à partir de
  `prefix` et de `ipv4-addr`. Ce n'est pas permis avec le préfixe bien connu et une `ipv4-addr`
  privée : tayga s'arrête alors avec `Error: ipv6-addr directive must be specified if prefix is
  64:ff9b::/96 and ipv4-addr is a non-global (RFC 1918) address` ;
- `map IPv4 IPv6` fixe une paire à la main, hors de la plage dynamique.

Le mettre en route à la main :

```
tayga --mktun                              # crée l'interface TUN nommée dans le fichier
ip link set nat64 up
ip route add 192.168.255.0/24 dev nat64    # la plage : les réponses reviennent à tayga
ip -6 route add 64:ff9b::/96 dev nat64     # le préfixe : ce qui doit être traduit va à tayga
tayga                                      # le démon (tayga -d : au premier plan, avec ses messages)
sysctl -w net.ipv4.ip_forward=1            # les paquets IPv4 vont de nat64 au lien montant
sysctl -w net.ipv6.conf.all.forwarding=1   # les paquets IPv6 vont du LAN à nat64
```

et, pour une plage privée, le NAT IPv4 qui la cache derrière l'adresse du lien montant :

```
nft add table ip nat
nft add chain ip nat postrouting '{ type nat hook postrouting priority srcnat; }'
nft add rule ip nat postrouting ip saddr 192.168.255.0/24 oifname "eth0" masquerade
```

Remarques :

- `tayga --mktun` a besoin du fichier de périphérique `/dev/net/tun` ; là où il manque (certains
  conteneurs), `mkdir -p /dev/net && mknod /dev/net/tun c 10 200` le crée ;
- l'interface et les routes doivent exister **avant** le démarrage du démon :
  `systemctl start tayga` ne lance que le démon. Sur Debian, `service tayga start` peut aussi créer
  l'interface, ajouter les deux routes et ajouter une règle de masquerade IPv4, quand
  `/etc/default/tayga` le demande (`CONFIGURE_IFACE`, `CONFIGURE_NAT44`) ;
- chaque hôte IPv6 prend une adresse de la plage : un /24 sert environ 250 hôtes à la fois.

Vérifications, de l'extérieur vers l'intérieur :

| Vérification | Commande |
|---|---|
| la route du préfixe | `ip -6 route get 64:ff9b::c000:221` : `dev nat64` |
| tayga répond | `ping 192.168.255.1` sur le routeur (l'`ipv4-addr` propre à tayga, par `nat64`) |
| ce qui passe | `tcpdump -ni nat64` : le paquet IPv6 qui entre, le paquet IPv4 qui sort |
| les paires | `cat /var/spool/tayga/dynamic.map` (enregistré de temps en temps, pas à chaque nouvelle paire) |
| après le NAT | `tcpdump -ni eth0 icmp` : la source doit être l'adresse du lien montant |
| ses messages | `pkill tayga; tayga -d` |

**Limites du NAT64.** Il n'aide qu'un hôte qui *a* une adresse IPv6 du serveur à laquelle se
connecter : un nom résolu par un DNS64 (section @@ref:dns64@@), ou une adresse construite à la
main. Une application qui détient une **adresse IPv4 littérale** (`http://192.0.2.80/` dans un
fichier de configuration) ou qui n'ouvre que des sockets IPv4 ne peut pas s'en servir : c'est à
cela que sert 464XLAT (section @@ref:xlat@@). L'en-tête IPv6 a 20 octets de plus que l'en-tête
IPv4, donc un paquet grossit quand il est traduit d'IPv4 vers IPv6 : un MTU de chemin de 1500 du
côté IPv6 laisse 1480 octets au paquet IPv4.
""",
    "DNS64": "DNS64",
    """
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
""": """
Un **DNS64** (RFC 6147) est un résolveur qui fabrique les enregistrements `AAAA` manquants. Quand
un client demande le `AAAA` d'un nom qui n'a que des enregistrements `A`, il répond
`PRÉFIXE::IPv4` pour chacun d'eux. Le client se connecte à cette adresse, le réseau la route vers
le NAT64. Un nom qui a un vrai `AAAA` reçoit sa réponse telle quelle : l'IPv6 natif est toujours
préféré.

```
 client : AAAA archive.example.org ?
 DNS64 :  demande AAAA -> aucun enregistrement ;  demande A -> 192.0.2.33 ;  répond AAAA 64:ff9b::c000:221
```

Le DNS64 et le NAT64 sont deux machines distinctes et
**rien ne vérifie qu'ils utilisent le même préfixe** : un DNS64 sur un autre préfixe répond des
adresses qui ne sont routées nulle part.

**unbound** a un module `dns64` :

```
server:
    module-config: "dns64 validator iterator"
    dns64-prefix: 64:ff9b::/96
    dns64-ignore-aaaa: broken.example.org    # synthétiser pour ce nom bien qu'il ait un AAAA
    trust-anchor-file: "/etc/unbound/example.key"
```

- `module-config` liste les modules du côté du client vers le côté du réseau. La valeur par défaut
  est `"validator iterator"`. `dns64` vient **en premier** : les enregistrements sont récupérés
  (`iterator`), vérifiés (`validator`), et alors seulement un `AAAA` est fabriqué.
  `unbound-checkconf` refuse l'autre ordre ;
- `dns64-prefix` vaut `64:ff9b::/96` quand la ligne est absente ;
- `dns64-ignore-aaaa: NOM` sert pour un nom dont le `AAAA` est connu pour être faux ou
  injoignable : son `AAAA` est écarté et remplacé par un `AAAA` synthétisé. `dns64-synthall: yes`
  le fait pour tous les noms (tests) ;
- après une modification : `unbound-checkconf`, puis `systemctl restart unbound`.

**BIND** a une instruction `dns64` dans `options` :

```
options {
    dns64 64:ff9b::/96 {
        clients { any; };       // qui reçoit des réponses synthétisées
    };
};
```

puis `named-checkconf` et `systemctl restart named`.

**Trouver le préfixe : `ipv4only.arpa`.** Ce nom (RFC 7050) est défini avec deux enregistrements
`A`, `192.0.0.170` et `192.0.0.171`, et aucun `AAAA`. Son `AAAA` n'existe donc qu'à travers un
DNS64, et montre le préfixe :

```
$ dig +short AAAA ipv4only.arpa
64:ff9b::c000:aa
64:ff9b::c000:ab
```

`c000:aa` est `192.0.0.170` : le préfixe est ce qui précède. Pas de réponse : ce résolveur n'est
pas un DNS64. Les hôtes s'en servent pour savoir si le réseau a un NAT64 et sous quel préfixe.

**DNS64 et DNSSEC.** Un enregistrement synthétisé n'a pas de signature : personne ne pourrait le
signer. Deux cas :

- le **résolveur valide** et le client lui fait confiance (le cas habituel). Le résolveur vérifie
  les enregistrements `A` d'une zone signée, puis synthétise : la réponse porte le drapeau `ad`,
  qui signifie ici « les données à partir desquelles ceci a été construit sont authentiques ». Si
  la validation échoue, la réponse est `SERVFAIL` et rien n'est synthétisé : un enregistrement `A`
  forgé ne devient jamais un `AAAA` ;
- le **client valide lui-même**. Quand il envoie ses requêtes avec le bit `CD`
  (*checking disabled* : « donnez-moi les enregistrements bruts, je les vérifie »), un DNS64 ne
  doit pas synthétiser, puisque le client rejetterait un enregistrement non signé : le client
  reçoit la preuve signée qu'il n'y a pas de `AAAA`. Quand il ne positionne pas le bit, il reçoit
  le `AAAA` synthétisé, ne lui trouve pas de signature dans une zone signée, et le rejette. Dans
  les deux cas il ne peut pas joindre le serveur à travers le NAT64, sauf s'il connaît le préfixe
  et construit l'adresse lui-même (section @@ref:pref64@@).

```
dig AAAA archive.example.org              # synthétisé, flags: ... ad
dig +cd +dnssec AAAA archive.example.org  # pas de AAAA : la preuve (NSEC, RRSIG) en section d'autorité
delv @RÉSOLVEUR AAAA archive.example.org  # un client qui valide : "resolution failed", il rejette le AAAA
```
""",
    "464XLAT: a CLAT in front of the operator's NAT64": "464XLAT : un CLAT devant le NAT64 de l'opérateur",
    """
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
""": """
Un réseau d'accès IPv6 seulement, avec NAT64 et DNS64, laisse de côté ce qui ne parle qu'IPv4 :
les vieilles applications, les adresses IPv4 littérales, les équipements qui n'ont pas d'IPv6 du
tout. **464XLAT** (RFC 6877) ajoute un second traducteur du côté de l'abonné :

```
 hôte/appli IPv4 seulement    CLAT (côté abonné)              PLAT (opérateur)         Internet IPv4
   paquet IPv4        ->   sans état : IPv4 -> IPv6   ->   le NAT64 : IPv6 -> IPv4  ->   paquet IPv4
   vers 192.0.2.33         vers PRÉFIXE-PLAT::192.0.2.33   d'une adresse IPv4 publique
                           depuis l'adresse IPv6 du CLAT
```

- le **PLAT** (*provider-side translator*) est le NAT64 avec état de l'opérateur, inchangé ;
- le **CLAT** (*customer-side translator*) est sans état : il donne au trafic IPv4 de l'hôte une
  adresse source IPv6 qui lui est propre, et écrit la destination sous le préfixe du PLAT.

Aucun DNS64 n'est nécessaire pour ce trafic : l'application résout des enregistrements `A`, ou
utilise une adresse littérale. Le réseau d'accès ne transporte que de l'IPv6. Les téléphones font
cela sur les réseaux mobiles ; un routeur domestique peut le faire pour tout son LAN.

**clatd** est un CLAT pour Linux (il pilote un tayga qui lui est propre). `/etc/clatd.conf`, des
lignes `clé=valeur` :

```
clat-v6-addr=2001:db8:1:20::c1a7    # l'adresse IPv6 du CLAT, prise dans le /64 du lien montant
plat-prefix=2001:db8:64::/96        # le préfixe du NAT64 de l'opérateur
```

Les deux ont des valeurs par défaut : sans `plat-prefix`, clatd demande `ipv4only.arpa` au
résolveur (section @@ref:dns64@@) et s'arrête s'il n'obtient pas de préfixe ; sans
`clat-v6-addr`, il dérive une adresse de celle du lien montant. Les autres valeurs par défaut :
l'interface est `clat`, le côté hôte a `192.0.0.1` et le traducteur `192.0.0.2`, toutes deux dans
`192.0.0.0/29` (réservé à cet usage).

Ce que fait `systemctl start clatd` (ou `clatd` dans un terminal, `clatd -d` pour plus de
messages) :

1. il attend dix secondes et vérifie que le système n'a **pas de route par défaut IPv4** ; s'il en
   a une, clatd s'arrête avec `This system already has IPv4 connectivity; no need for a CLAT.` ;
2. il crée l'interface `clat`, démarre son tayga, et répond sur le lien montant pour l'adresse du
   CLAT (découverte de voisins par procuration, *proxy neighbour discovery*), pour que le routeur
   d'accès la lui remette ;
3. il active le routage IPv6 et ajoute une route par défaut IPv4 par `clat`
   (`default dev clat metric 2048 mtu 1260`).

Dès lors la machine elle-même a IPv4 : `ping 192.0.2.33` y fonctionne. Pour servir
**un LAN d'hôtes IPv4 seulement**, la machine doit aussi router IPv4 et cacher le LAN derrière sa
propre adresse de CLAT, puisque le CLAT ne traduit que `192.0.0.1` :

```
sysctl -w net.ipv4.ip_forward=1
nft add table ip nat
nft add chain ip nat postrouting '{ type nat hook postrouting priority srcnat; }'
nft add rule ip nat postrouting ip saddr 192.168.0.0/24 oifname "clat" masquerade
```

L'opérateur voit une adresse IPv6 par abonné, celle du CLAT : il peut la journaliser, la limiter,
ou lui donner une adresse IPv4 publique fixe.

Vérifications : `ip addr show clat`, `ip route show default`, `systemctl status clatd`,
`tcpdump -ni eth0 ip6` sur le lien montant (les paquets partent de l'adresse du CLAT vers le
préfixe du PLAT), et une page qui dit l'adresse que le serveur voit.
""",
    "DS-Lite: IPv4 in an IPv6 tunnel": "DS-Lite : IPv4 dans un tunnel IPv6",
    """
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
""": """
**DS-Lite** (*Dual-Stack Lite*, RFC 6333) garde les paquets IPv4 tels quels et les transporte
**dans des paquets IPv6** à travers le réseau d'accès IPv6 seulement :

```
 hôte IPv4         B4 (routeur de l'abonné)            AFTR (opérateur)             Internet IPv4
  adresse   ->   tunnel IPv4 dans IPv6  =============  fin du tunnel + NAT44      ->   adresse
  privée         pas de NAT ici                        un seul pour tous ses abonnés   publique
```

- le **B4** (*basic bridging broadband element*) est le routeur de l'abonné : il envoie chaque
  paquet IPv4 du LAN dans le tunnel. Il ne fait **aucun NAT** ;
- l'**AFTR** (*address family transition router*) termine les tunnels et fait le seul NAT, des
  adresses privées des abonnés vers ses adresses IPv4 publiques.

Le tunnel lui-même a des adresses dans `192.0.0.0/29` : `192.0.0.2` sur le B4, `192.0.0.1` sur
l'AFTR. Sous Linux le tunnel est une interface `ip6tnl` en mode `ipip6` (IPv4 dans IPv6) :

```
# sur le B4
ip link add name dslite type ip6tnl mode ipip6 local B4-IPV6 remote AFTR-IPV6 encaplimit none
ip link set dslite up
ip addr add 192.0.0.2/29 dev dslite
ip route add default via 192.0.0.1
```

et sur l'AFTR la même chose avec `local` et `remote` échangés et `192.0.0.1/29`, puis une route
vers le LAN de l'abonné par le tunnel (`ip route add 192.168.0.0/24 via 192.0.0.2`), le routage
IPv4, et un masquerade des adresses de l'abonné sur son interface IPv4. `local` doit être une
adresse que la machine possède, et `remote` doit être joignable en IPv6 : vérifiez d'abord avec
`ping`. `ip -d link show dslite` montre les deux extrémités ; `tcpdump -ni eth0 ip6 proto 4`
montre les paquets du tunnel (protocole 4 = IPv4 à l'intérieur).

Vous rencontrerez aussi l'ancienne forme, `ip -6 tunnel add dslite mode ipip6 local ... remote ...`.
Elle crée la même interface, mais sur certains systèmes elle répond `add tunnel "ip6tnl0" failed:
No such device` : elle passe par une interface du module de tunnel, et le noyau ne charge pas
toujours ce module pour elle. `ip link add` n'a pas cette limite.

**Le MTU du tunnel.** L'en-tête IPv6 extérieur prend 40 octets : sur un lien de 1500, le tunnel
transporte des paquets IPv4 de **1460** octets au plus (1452 sans `encaplimit none`, car `ip`
ajoute alors une option de 8 octets). Un hôte du LAN ne le sait pas : son interface a 1500, il
annonce donc une taille de segment TCP (MSS) de 1460, et le serveur envoie des paquets de
1500 octets avec le bit *don't fragment*. Ils n'entrent pas dans le tunnel. L'extrémité du tunnel
les jette et répond par un ICMP *fragmentation needed*, le serveur réduit la taille de ses
paquets : c'est la découverte du MTU du chemin.

Si un pare-feu sur le chemin **jette ces messages ICMP**, le serveur n'apprend jamais rien. Le
symptôme est typique : `ping` passe, une petite page se charge, et **un gros transfert se fige**
après les premiers octets. Trois remèdes :

| Remède | Où | Comment |
|---|---|---|
| un MTU d'accès plus grand (1540), ce que recommande la RFC | le réseau de l'opérateur | pas toujours possible |
| **MSS clamping** : abaisser le MSS écrit dans les segments SYN qui traversent le tunnel | B4 ou AFTR | nftables, ci-dessous |
| laisser passer les messages ICMP | le pare-feu | pas toujours le vôtre |

```
nft add table ip mangle
nft add chain ip mangle forward '{ type filter hook forward priority mangle; }'
nft add rule ip mangle forward oifname "dslite" tcp flags syn tcp option maxseg size set rt mtu
```

`rt mtu` est le MTU de la route par laquelle le paquet sort, moins 40 : ici 1460 - 40 = **1420** ;
on peut écrire un nombre à la place. La règle agit sur le SYN de chaque nouvelle connexion qui
sort par le tunnel : sur le B4 elle corrige ce que les hôtes du LAN annoncent, donc ce que les
serveurs leur envoient.

Pour voir la taille qui passe : `ping -M do -s 1432 ADRESSE` (1432 + 28 octets d'en-têtes = 1460)
répond, `-s 1433` non ; `tracepath -n ADRESSE` affiche le `pmtu` qu'il trouve ; et
`curl -o /dev/null http://ADRESSE/gros-fichier` se termine ou reste bloqué.
""",
    "Telling the hosts the prefix: PREF64": "Donner le préfixe aux hôtes : PREF64",
    """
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
""": """
Un hôte qui connaît le préfixe NAT64 peut faire lui-même ce que fait le DNS64 : construire
`PRÉFIXE::IPv4`. Il en a besoin pour faire tourner un CLAT, pour valider DNSSEC lui-même (section
@@ref:dns64@@), ou pour joindre une adresse IPv4 littérale. `ipv4only.arpa` donne le préfixe par
le DNS ; **PREF64** (RFC 8781) le donne dans les **annonces de routeur**, avec le reste de la
configuration IPv6 : option 38, seize octets.

```
 type 38 | longueur 2 | durée de vie mise à l'échelle (13 bits) | PLC (3 bits) | 96 premiers bits du préfixe
```

- la durée de vie est comptée en unités de **8 secondes** (au plus 65 528 s) : une valeur qui
  n'est pas un multiple de 8 est arrondie au multiple supérieur ;
- PLC, le code de longueur du préfixe (*prefix length code*) : 0 pour /96, 1 pour /64, 2 pour /56,
  3 pour /48, 4 pour /40, 5 pour /32.

Avec radvd (2.20 et suivants), dans le bloc `interface` qui annonce déjà le préfixe du LAN :

```
interface eth1
{
    AdvSendAdvert on;
    prefix 2001:db8:1:20::/64 { AdvOnLink on; AdvAutonomous on; };
    nat64prefix 64:ff9b::/96 { AdvValidLifetime 1800; };
};
```

puis `radvd -c` (la syntaxe) et `systemctl restart radvd`. Sur un hôte du LAN, `rdisc6 -1 eth0`
envoie une sollicitation et affiche l'annonce, avec une ligne `NAT64 prefix` et sa durée de vie
(lisez les 96 premiers bits : `rdisc6` peut afficher des restes après eux). Le noyau Linux ne
fait rien de l'option ; les programmes qui gèrent le réseau la lisent (systemd-networkd, les
systèmes des téléphones).
""",
    "The other mechanisms, and how to choose": "Les autres mécanismes, et comment choisir",
    """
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
""": """
| Mécanisme | Les hôtes du LAN ont | Le réseau d'accès transporte | Chez l'opérateur | État chez l'opérateur |
|---|---|---|---|---|
| double pile | IPv4 et IPv6 | les deux | rien (ou un NAT IPv4) | aucun (ou par flux) |
| NAT64 + DNS64 | IPv6 seulement | IPv6 | un NAT64 et un DNS64 | par flux |
| 464XLAT | IPv4 (et IPv6) | IPv6 | le même NAT64 | par flux |
| DS-Lite | IPv4 (et IPv6) | IPv6 | un AFTR : tunnels et NAT44 | par flux |
| MAP-E, MAP-T | IPv4 (et IPv6) | IPv6 | un relais de bordure (*border relay*) | **aucun** |

- **MAP-E** (RFC 7597, encapsulation) et **MAP-T** (RFC 7599, traduction) ramènent le NAT dans le
  routeur de l'abonné : chaque abonné reçoit une part d'une adresse IPv4 publique, une
  **plage de ports**, calculée à partir de son préfixe IPv6 par une règle. Le relais de
  l'opérateur ne garde aucune table de flux, ce qui passe mieux à l'échelle et journalise moins ;
  le prix est un nombre fixe de ports par abonné ;
- **NPTv6** (RFC 6296) traduit un préfixe IPv6 en un autre : il n'a rien à voir avec l'accès à
  IPv4 (voir le TP IPv6) ;
- **6to4** et **Teredo**, qui transportaient IPv6 sur IPv4, sont obsolètes : la question
  aujourd'hui est de joindre IPv4 depuis IPv6, pas l'inverse.

Règles pratiques : la double pile là où les adresses IPv4 ne manquent pas ; NAT64 + DNS64 pour
les réseaux dont les logiciels sont récents (cela retire entièrement IPv4 du réseau) ; 464XLAT
par-dessus dès qu'il reste une application IPv4 seulement ; DS-Lite ou MAP là où les LAN des
abonnés doivent rester en IPv4.
""",
    "A method to find a fault": "Une méthode pour trouver une panne",
    """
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
""": """
« L'hôte IPv6 seulement ne joint pas le serveur IPv4 » : suivez le paquet, une question à la fois.

| Étape | Question | Commande |
|---|---|---|
| 1 | Que donne le nom ? | `dig AAAA NOM`, `dig A NOM` : une adresse synthétisée, sous quel préfixe ? |
| 2 | Est-ce le préfixe du NAT64 ? | `dig AAAA ipv4only.arpa` ; comparez avec ce que l'opérateur annonce |
| 3 | Où va l'adresse ? | `ip -6 route get ADRESSE` sur chaque routeur ; `traceroute6 -n ADRESSE` |
| 4 | Le traducteur répond-il ? | `ping PRÉFIXE::IPv4` d'un serveur connu |
| 5 | À quoi l'application se connecte-t-elle ? | `curl -v URL` ; une adresse littérale dans sa configuration ? |
| 6 | Les gros paquets passent-ils ? | `ping -M do -s TAILLE`, un gros téléchargement |

Ce qu'il est bon de savoir pendant la recherche :

- une route vers un saut suivant qui n'existe pas n'est pas une erreur pour `ip route` : les
  paquets attendent un voisin qui ne répond jamais, et l'émetteur reçoit *address unreachable* au
  bout de trois secondes ;
- `ip -6 route get` donne la réponse de la table de routage
  **de la machine sur laquelle vous le tapez** ;
- un résolveur garde ce qu'il a appris : après avoir corrigé un serveur DNS, redémarrez-le, et
  interrogez-le directement (`dig @SERVEUR`) ;
- une adresse écrite dans un fichier de configuration ne passe jamais par le DNS : aucun DNS64 ne
  peut l'aider.

| Outil | Pour |
|---|---|
| `ip -6 route`, `ip -6 route get`, `ip -6 neigh` | les routes et les voisins |
| `ping`, `traceroute6 -n`, `tracepath -n` | l'accessibilité, le chemin, son MTU |
| `dig`, `delv`, `getent ahosts` | ce que le DNS répond, ce que le système en fait |
| `curl -v`, `curl -4`, `curl -6`, `wget` | une application avec, et sans, Happy Eyeballs |
| `tcpdump -ni IFACE` | ce qui passe vraiment |
| `rdisc6 -1 IFACE` | les annonces de routeur |
""",
    "Your session": "Votre séance",
    """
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
""": """
Ce TP a **sept sites indépendants**, un par partie et un pour le bonus : faites-les dans l'ordre
que vous voulez. Chaque site est un petit réseau à part, relié à l'opérateur `isp`, qui mène au
serveur `internet`. Vous n'avez de terminal ni sur `isp` ni sur `internet`.

**Le serveur** `internet`

| | |
|---|---|
| Adresse IPv4 | `{server4}` |
| Adresse IPv6 | `{server6}` |
| `http://…/` | une ligne : `{banner}` |
| `http://…/ip` | l'adresse d'où **le serveur voit** venir la requête |
| `http://…/big` | un fichier de 1 Mio |

**Les noms** de la zone `{tld}` (signée avec DNSSEC), tous sur ce serveur :

| Nom | Enregistrements | |
|---|---|---|
| `{v4only}` | `A` | un site sans IPv6 |
| `{dual}` | `A` et `AAAA` | un site double pile |
| `{stale}` | `A` et `AAAA` | son `AAAA`, `{stale6}`, est dans `{gone}` : un préfixe que l'opérateur a cessé de router. Les paquets envoyés là sont jetés sans réponse |
| `{forged}` | `A` | dans une zone déléguée dont les enregistrements échouent à la validation DNSSEC |

**Le NAT64 de l'opérateur** sert ceux de ses abonnés qui sont en IPv6 seulement, sous le préfixe
**`{plat}`** : les parties 3, 4, 6 et le bonus l'utilisent. La partie 2 construit un autre NAT64,
le vôtre.

**Les sites**

| Partie | Site | Machines que vous ouvrez | LAN |
|---|---|---|---|
| 1 | A : double pile | `a_gw` (routeur), `a_pc`, `a_old` | `{lan_a4}`, `{lan_a6}` |
| 2 | B : LAN IPv6 seulement, routeur double pile | `b_gw` (routeur), `b_pc` | `{lan_b6}` |
| 3 | C : IPv6 seulement | `c_dns` (résolveur), `c_pc` | `{lan_c6}` |
| 4 | D : LAN IPv4 seulement, lien montant IPv6 seulement | `d_cpe` (routeur), `d_app` | `{lan_d}` |
| 5 | E : LAN IPv4 seulement, lien montant IPv6 seulement | `e_b4` (routeur), `e_aftr` (chez l'opérateur), `e_pc` | `{lan_e}` |
| 6 | F : IPv6 seulement | `f_gw` (routeur), `f_dns` (résolveur), `f_pc` | `{lan_f6}` |
| Bonus | G : IPv6 seulement | `g_gw` (routeur), `g_pc` | `{lan_g6}` |

Chaque machine démarre avec ses adresses et ses routes (`ip addr`, `ip route`, `ip -6 route`). Les
valeurs dont une partie a besoin sont dans sa question.

**Comment le TP est évalué.** Sur chaque LAN, une machine cachée envoie le trafic évalué (pings,
requêtes web, requêtes DNS) à travers ce que vous avez configuré : cela doit fonctionner pour
**n'importe quel hôte du LAN**, pas seulement sur la machine où vous avez tapé. Les fichiers sont
lus là où une question donne une valeur à configurer. Une évaluation prend une vingtaine de
secondes.

**Bon à savoir**

- Les machines gardent ce que vous tapez jusqu'à l'arrêt du projet : rien n'a à survivre à un
  redémarrage.
- Le pare-feu est nftables (`nft`) ; `systemctl start|stop|restart|status NOM` pilote les services.
- `dig`, `curl`, `wget`, `ping`, `traceroute6`, `tracepath`, `tcpdump` et `rdisc6` sont installés.
""",
    """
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
""": """
**Pour l'enseignant.** États : `solve_part1` à `solve_part6` et `solve_bonus` (chacun son propre
site, avec les réponses de son formulaire), `final` (tout : 90 + 6).

Machines cachées : `a_probe` à `g_probe`, une par LAN. `isp` et `internet` n'ont pas de terminal :
le NAT64 de l'opérateur (tayga, `{plat}`), son résolveur (BIND, un DNS64 pour le site D
seulement), le trou noir de `{gone}` et le filtre qui jette les messages *fragmentation needed* de
`e_aftr` sont sur `isp`.

Tiré au sort pour cette instance : chaque réseau, adresse et nom ; `tcp_syn_retries` de `a_pc`
({retries} : `wget` attend {fallback} s) ; la plage de la partie 2 ; la longueur de préfixe de la
seconde adresse de la partie 2 ; l'adresse IPv4 que le NAT64 de l'opérateur donne au CLAT de la
partie 4 (`{clat_public}`, seulement quand le CLAT utilise `{d_clat}`) ; le mauvais préfixe de
`f_dns` (`{wrong_plat}`) ; l'application de la partie 6 ; la durée de vie du bonus ({lifetime} s).
""",
    "Part 1 — Dual stack: a broken IPv6 path": "Partie 1 — Double pile : un chemin IPv6 en panne",
    """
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
""": """
Le site A est en double pile : `a_pc` (`{a_pc4}`, `{a_pc6}`) et `a_old` (`{a_old4}`, `{a_old6}`)
sont derrière le routeur `a_gw` (sections @@ref:dual-stack@@ et @@ref:happy-eyeballs@@). Le site
`{stale}` a un enregistrement `A` et un enregistrement `AAAA`, mais son adresse IPv6 `{stale6}`
est dans `{gone}`, un préfixe que l'opérateur a cessé de router : ce qui y est envoyé est jeté
sans réponse.

1. Sur `a_pc`, récupérez la page avec les deux programmes : `curl -s http://{stale}/` et
   `wget -q -O - http://{stale}/`. Mesurez le temps que met `wget` (`time`), et voyez pourquoi
   avec `curl -v`, `wget` sans `-q` et `getent ahosts {stale}`.
2. Les utilisateurs du site ne doivent pas attendre. Faites en sorte que **`a_gw`** réponde
   aussitôt, par une erreur ICMPv6, à tout paquet envoyé vers `{gone}`. Le reste d'IPv6 doit
   continuer comme avant : `curl -6 http://{dual}/` répond toujours. Puis mesurez `wget` de
   nouveau.
3. `a_old` fait tourner un vieux programme qui doit utiliser IPv4 chaque fois qu'un nom a les deux
   sortes d'adresses. **Sans rien retirer de sa configuration IPv6**, faites en sorte que
   `getent ahosts {dual}` liste l'adresse IPv4 en premier sur `a_old`.
""",
    """
**Hint 1.** Section @@ref:dual-stack@@ has everything: the table of what `connect()` does when
nothing comes back, the three kinds of routes that discard packets, and `/etc/gai.conf`
(`man gai.conf`). Section @@ref:happy-eyeballs@@ explains why `curl` and `wget` differ.
""": """
**Indice 1.** La section @@ref:dual-stack@@ a tout ce qu'il faut : le tableau de ce que fait
`connect()` quand rien ne revient, les trois types de routes qui jettent les paquets, et
`/etc/gai.conf` (`man gai.conf`). La section @@ref:happy-eyeballs@@ explique pourquoi `curl` et
`wget` diffèrent.
""",
    """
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
""": """
**Indice 2.**

- `time wget -q -O /dev/null http://{stale}/` sur `a_pc`. Sans `-q`, `wget` affiche chaque adresse
  qu'il essaie : `failed: Connection timed out.` puis l'adresse IPv4.
- L'attente est le temps pendant lequel le noyau de `a_pc` continue de renvoyer son SYN :
  `sysctl net.ipv4.tcp_syn_retries`, et la formule du cours.
- Sur `a_gw`, `ip -6 route get {stale6}` montre que le paquet suit la route par défaut vers
  l'opérateur. Une route plus spécifique sur `a_gw` prend le dessus ; son type décide si
  l'émetteur est prévenu. Une route `blackhole` ne change rien pour les utilisateurs.
- Vérifiez depuis `a_pc` : `curl -6 -m 5 http://{stale}/` doit échouer **aussitôt**, pas après
  5 s, et `curl -6 http://{dual}/` doit toujours fonctionner.
- `/etc/gai.conf` est lu par chaque programme à son démarrage : relancez simplement
  `getent ahosts {dual}`.
""",
    """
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
""": """
**Indice 3.** Sur `a_gw` :

```
ip -6 route add unreachable {gone}
```

Sur `a_old`, dans `/etc/gai.conf`, retirez le `#` de la ligne

```
precedence ::ffff:0:0/96  100
```

Le délai du formulaire est 2^(k+1) - 1 secondes, où k est ce que répond
`sysctl net.ipv4.tcp_syn_retries` sur `a_pc`.
""",
    """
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
""": """
**Solution.**

1. Sur `a_pc`, `curl` répond aussitôt et `wget` après **{fallback} s**. `getent ahosts {stale}`
   liste `{stale6}` en premier : les deux programmes commencent par IPv6. `curl -v` montre
   `Trying [{stale6}]:80...` puis, 200 ms plus tard, `Trying {server4}:80...` : Happy Eyeballs.
   `wget` attend que le noyau abandonne : `tcp_syn_retries` vaut {retries} sur `a_pc`, d'où
   2^({retries}+1) - 1 = {fallback} s (`failed: Connection timed out.`), puis il essaie IPv4.
2. Sur `a_gw` : `ip -6 route add unreachable {gone}`. `a_gw` répond maintenant
   *no route to destination* : `wget` se replie sur IPv4 aussitôt
   (`failed: Network is unreachable.`), et `curl -6 -m 5 http://{stale}/` échoue aussitôt avec
   `Could not connect to server` au lieu d'attendre l'expiration du délai. `prohibit` convient
   aussi ; `blackhole` non (elle est aussi silencieuse que l'opérateur).
3. Sur `a_old`, décommentez `precedence ::ffff:0:0/96  100` dans `/etc/gai.conf` :
   `getent ahosts {dual}` liste `{server4}` en premier, et `curl -6 http://{dual}/` fonctionne
   toujours.

Formulaire : **{fallback}** (une seconde de plus ou de moins est acceptée).
""",
    """
**Question.**

- Seconds `wget` took on `a_pc` at step 1, before your change on `a_gw`: @@{delay:[0-9]+([.,][0-9]+)?}@@
""": """
**Question.**

- Secondes que `wget` a mises sur `a_pc` à l'étape 1, avant votre modification sur `a_gw` : @@{delay:[0-9]+([.,][0-9]+)?}@@
""",
    """
**Hint 1.** It is the `real` line of `time wget -q -O /dev/null http://{stale}/` on `a_pc`, rounded
to the second. If your route of step 2 is already there, remove it for the measure
(`ip -6 route del`) and put it back.
""": """
**Indice 1.** C'est la ligne `real` de `time wget -q -O /dev/null http://{stale}/` sur `a_pc`,
arrondie à la seconde. Si votre route de l'étape 2 est déjà là, retirez-la pour la mesure
(`ip -6 route del`) et remettez-la.
""",
    "the time wget waits before it falls back to IPv4": "le temps que wget attend avant de se replier sur IPv4",
    "a connection to the dead prefix fails at once, the rest of IPv6 works": "une connexion vers le préfixe mort échoue aussitôt, le reste d'IPv6 fonctionne",
    "a client without Happy Eyeballs gets the page at once": "un client sans Happy Eyeballs obtient la page aussitôt",
    "a_old sorts IPv4 first and still has IPv6": "a_old trie IPv4 en premier et a toujours IPv6",
    "Part 2 — A NAT64 with tayga": "Partie 2 — Un NAT64 avec tayga",
    """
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
""": """
Le site B a un LAN IPv6 seulement, `{lan_b6}`. Son routeur `b_gw` est la seule machine du site
qui ait une adresse IPv4 : `{b_gw4}`, sur `eth0`. Construisez sur `b_gw` le NAT64 qui permet au
LAN de joindre les serveurs IPv4 (sections @@ref:rfc6052@@ et @@ref:nat64@@) :

| | |
|---|---|
| préfixe NAT64 | le préfixe bien connu, `64:ff9b::/96` |
| adresses IPv4 prêtées aux hôtes | `{b_pool}` |
| adresses propres à tayga | `{b_tayga4}` et `{b_tayga6}` |
| vu d'Internet | chaque hôte du LAN vient de `{b_gw4}` |

1. Écrivez `{tayga_conf}`, créez l'interface, ajoutez les deux routes, démarrez tayga.
2. Laissez les paquets IPv4 aller du traducteur au lien montant, et cachez la plage derrière
   `{b_gw4}`.
3. Vérifiez depuis `b_pc` : `ping 64:ff9b::{server4}`, puis
   `curl http://[64:ff9b::{server4}]/ip`, qui doit répondre `{b_gw4}`.

Sur `b_gw`, le fichier de périphérique `/dev/net/tun` existe, et les aides du script de démarrage
de Debian sont désactivées dans `/etc/default/tayga` : avec elles, `service tayga start` créerait
l'interface, les routes et une règle de NAT à votre place.
""",
    """
**Hint 1.** Section @@ref:nat64@@ gives the file, the commands in their order and a table of
checks. Section @@ref:rfc6052@@ says what the well-known prefix refuses, which explains one line of
the file.
""": """
**Indice 1.** La section @@ref:nat64@@ donne le fichier, les commandes dans leur ordre et un
tableau de vérifications. La section @@ref:rfc6052@@ dit ce que le préfixe bien connu refuse, ce
qui explique une ligne du fichier.
""",
    """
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
""": """
**Indice 2.**

- Lancez `tayga -d` une fois dans un terminal : il affiche ce qui l'arrête, par exemple `Error:
  ipv6-addr directive must be specified if prefix is 64:ff9b::/96 and ipv4-addr is a non-global
  (RFC 1918) address`. Arrêtez-le avec Ctrl-C, puis démarrez le démon (`tayga`).
- L'interface vient avant le démon : `tayga --mktun`, `ip link set nat64 up`, les deux routes.
- `ip -6 route get 64:ff9b::{server4}` sur `b_gw` doit dire `dev nat64`. Sans cette route, les
  paquets suivent la route par défaut vers l'opérateur, qui ne connaît pas le préfixe.
- Le ping fonctionne depuis `b_gw` mais pas depuis `b_pc`, ou `tcpdump -ni eth0 icmp` montre des
  paquets qui partent avec une source dans `{b_pool}` : l'opérateur n'a pas de route pour votre
  plage privée. Il manque le routage IPv4 (`sysctl net.ipv4.ip_forward`) et le masquerade.
""",
    """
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
""": """
**Indice 3.** `{tayga_conf}` sur `b_gw` :

```
{conf}```

puis :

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
""",
    """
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
""": """
**Solution.** `{tayga_conf}` sur `b_gw` :

```
{conf}```

`ipv6-addr` est obligatoire ici : avec le préfixe bien connu, tayga n'a pas le droit de construire
sa propre adresse IPv6 à partir de l'adresse privée `{b_tayga4}`. Puis :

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

Le routage IPv6 est déjà activé (`b_gw` est le routeur du LAN). Depuis `b_pc`,
`ping 64:ff9b::{server4}` répond et `curl http://[64:ff9b::{server4}]/ip` affiche `{b_gw4}` ;
quelques minutes plus tard, `cat /var/spool/tayga/dynamic.map` sur `b_gw` montre l'adresse de la
plage prêtée à `b_pc` (tayga n'enregistre pas le fichier à chaque nouvelle paire).

Formulaire : `{quiz4}` sous `64:ff9b::/96` est **`{quiz_wkp}`** (les quatre octets terminent
l'adresse) ; sous `{quiz_net}` c'est **`{quiz_nsp}`** : les octets de l'adresse IPv4 suivent le
préfixe, et l'octet 8 de l'adresse IPv6 reste à zéro.
""",
    """
**Questions.** By hand first (section @@ref:rfc6052@@), then check your first answer with `ping`:

- The IPv6 address of the IPv4 server `{quiz4}` under `64:ff9b::/96`: @@{{wkp_address:[0-9A-Fa-f:.]+}}@@
- The IPv6 address of the same server under the prefix `{quiz_net}`: @@{{nsp_address:[0-9A-Fa-f:.]+}}@@
""": """
**Questions.** À la main d'abord (section @@ref:rfc6052@@), puis vérifiez votre première réponse avec `ping` :

- L'adresse IPv6 du serveur IPv4 `{quiz4}` sous `64:ff9b::/96` : @@{{wkp_address:[0-9A-Fa-f:.]+}}@@
- L'adresse IPv6 du même serveur sous le préfixe `{quiz_net}` : @@{{nsp_address:[0-9A-Fa-f:.]+}}@@
""",
    """
**Hint 1.** The diagram of section @@ref:rfc6052@@ shows, for each prefix length, where the four
octets of the IPv4 address go, and the table under it has one worked example per length.
`printf '%02x\\n' 203` converts one octet to hexadecimal. Any spelling of the address is accepted.
""": """
**Indice 1.** Le schéma de la section @@ref:rfc6052@@ montre, pour chaque longueur de préfixe, où
vont les quatre octets de l'adresse IPv4, et le tableau en dessous a un exemple détaillé par
longueur. `printf '%02x\\n' 203` convertit un octet en hexadécimal. Toute écriture de l'adresse est
acceptée.
""",
    "tayga.conf: the well-known prefix and the pool of the site": "tayga.conf : le préfixe bien connu et la plage du site",
    "the TUN device is up and tayga runs": "l'interface TUN est active et tayga tourne",
    "the pool and the prefix are routed to the translator": "la plage et le préfixe sont routés vers le traducteur",
    "a host of the LAN pings the IPv4 server through the NAT64": "ping d'un hôte du LAN vers le serveur IPv4 à travers le NAT64",
    "a host of the LAN gets a page of the IPv4 server": "un hôte du LAN obtient une page du serveur IPv4",
    "the server sees the IPv4 address of the router": "le serveur voit l'adresse IPv4 du routeur",
    "an IPv4 address under the well-known prefix": "une adresse IPv4 sous le préfixe bien connu",
    "an IPv4 address under a shorter prefix": "une adresse IPv4 sous un préfixe plus court",
    "Part 3 — DNS64 with unbound, and DNSSEC": "Partie 3 — DNS64 avec unbound, et DNSSEC",
    """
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
""": """
Le site C est en IPv6 seulement et joint les serveurs IPv4 par le **NAT64 de l'opérateur**, qui
fonctionne déjà : sur `c_pc`, `curl http://[{plat_server}]/` répond (cette adresse est
`{server4}` sous `{plat}`). Mais aucun nom d'un site IPv4 seulement ne fonctionne :
`curl http://{v4only}/` échoue.

Le résolveur du site est `c_dns` (`{c_dns6}`) : unbound, configuré dans `{unbound_conf}`, qui
résout et ne fait rien de plus. Faites-en un DNS64 (section @@ref:dns64@@) :

1. Il synthétise des enregistrements `AAAA` sous `{plat}` pour les noms qui n'en ont pas, comme
   `{v4only}`.
2. Un nom dont le `AAAA` fonctionne le garde : `{dual}`.
3. `{stale}` a un `AAAA` qui ne mène nulle part (voir *Votre séance*). Pour ce nom seulement, le
   `AAAA` est ignoré et un `AAAA` synthétisé est répondu à sa place.
4. Il **valide** DNSSEC avant de synthétiser. La clé de la zone `{tld}` est dans `{anchor_file}`
   sur `c_dns`. `{dual}` doit alors recevoir une réponse avec le drapeau `ad`, et `{forged}`, dont
   les enregistrements échouent à la validation, `SERVFAIL`.

Vérifiez depuis `c_pc` : `dig AAAA {v4only}`, puis `curl http://{v4only}/`.

**À observer** (sans point). Sur `c_pc`, comparez `dig AAAA {v4only}` et
`dig +cd +dnssec AAAA {v4only}` : que reçoit d'un DNS64 un client qui valide lui-même ?
Puis laissez un tel client poser la question :
`delv @{c_dns6} -a {anchor_bind} +root={tld} AAAA {v4only}` (les deux options donnent à `delv` la
clé de la zone `{tld}`, qui n'est pas sous la racine publique).
""",
    """
**Hint 1.** Section @@ref:dns64@@: the unbound paragraph has the four settings, and the DNSSEC
paragraph explains the order of the modules. `man unbound.conf` describes `module-config`,
`dns64-prefix`, `dns64-ignore-aaaa` and `trust-anchor-file`. unbound writes to `{unbound_log}`.
""": """
**Indice 1.** Section @@ref:dns64@@ : le paragraphe sur unbound a les quatre réglages, et le
paragraphe sur DNSSEC explique l'ordre des modules. `man unbound.conf` décrit `module-config`,
`dns64-prefix`, `dns64-ignore-aaaa` et `trust-anchor-file`. unbound écrit dans `{unbound_log}`.
""",
    """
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
""": """
**Indice 2.**

- `unbound-checkconf` après chaque modification, puis `systemctl restart unbound` (le redémarrage
  vide aussi le cache). Il refuse les modules dans le mauvais ordre : `module conf 'validator
  dns64 iterator' is not known to work`.
- Interrogez le résolveur lui-même depuis `c_dns` : `dig @::1 AAAA {v4only}`.
- Le préfixe par défaut d'unbound est `64:ff9b::/96` : sans `dns64-prefix`, les adresses
  synthétisées ne sont routées nulle part chez cet opérateur.
- `dns64-ignore-aaaa` prend un **nom**, pas une adresse.
- Si tous les noms de `{tld}` reçoivent `SERVFAIL` une fois la validation activée, la clé n'est
  pas lue : vérifiez le chemin de `trust-anchor-file`, et les lignes `validation failure` de
  `{unbound_log}`.
""",
    """
**Hint 3.** In the `server:` section of `{unbound_conf}` on `c_dns`, replace the `module-config`
line and add three lines:

```
{lines}```

then `unbound-checkconf` and `systemctl restart unbound`.
""": """
**Indice 3.** Dans la clause `server:` de `{unbound_conf}` sur `c_dns`, remplacez la ligne
`module-config` et ajoutez trois lignes :

```
{lines}```

puis `unbound-checkconf` et `systemctl restart unbound`.
""",
    """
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
""": """
**Solution.** Dans la clause `server:` de `{unbound_conf}` sur `c_dns` :

```
{lines}```

puis `unbound-checkconf` et `systemctl restart unbound`. Depuis `c_pc` :

- `dig AAAA {v4only}` répond `{plat_server}` avec le drapeau `ad` ;
- `dig AAAA {dual}` répond `{server6}`, sa vraie adresse ;
- `dig AAAA {stale}` répond `{plat_server}` au lieu de `{stale6}` ;
- `dig A {forged}` répond `SERVFAIL` (le journal d'unbound dit `validation failure`) ;
- `curl http://{v4only}/` affiche `{banner}`.

`dns64` vient en premier dans `module-config` : la réponse est validée, puis synthétisée.

Observation : avec `+cd +dnssec` la réponse n'a **aucun** `AAAA`, seulement la preuve signée que
le nom n'en a pas (enregistrements `NSEC` et `RRSIG` dans la section d'autorité) : un DNS64 ne
synthétise pas pour un client qui dit valider lui-même, puisque ce client rejetterait un
enregistrement non signé. `delv` ne positionne pas le bit `CD` : il reçoit le `AAAA` synthétisé,
ne lui trouve pas de signature et répond `resolution failed: insecurity proof failed` (pour
l'enregistrement `A` du même nom il affiche `; fully validated`). Dans les deux cas, un client qui
valide ne joint le serveur que s'il connaît le préfixe et construit l'adresse lui-même.
""",
    "an AAAA under the operator's prefix for a name without AAAA": "un AAAA sous le préfixe de l'opérateur pour un nom sans AAAA",
    "a name with a working AAAA keeps it": "un nom dont le AAAA fonctionne le garde",
    "the dead AAAA is replaced by a synthesised one, for that name only": "le AAAA mort est remplacé par un AAAA synthétisé, pour ce nom seulement",
    "signed data is validated, forged data is refused": "les données signées sont validées, les données forgées sont refusées",
    "a host of the LAN gets a page of the IPv4-only site by its name": "un hôte du LAN obtient par son nom une page du site IPv4 seulement",
    "Part 4 — 464XLAT: a CLAT with clatd": "Partie 4 — 464XLAT : un CLAT avec clatd",
    """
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
""": """
Le site D a un LAN IPv4 seulement, `{lan_d}` : `d_app` (`{d_app4}`) représente un équipement qui
ne parle qu'IPv4 et dialogue avec l'adresse `{server4}`. Son routeur `d_cpe` a un lien montant
IPv6 seulement (`{d_cpe6}`, sur `eth0`) et pas de route IPv4 vers Internet. L'opérateur ouvre son
NAT64 au site et lui a attribué une adresse IPv6 pour son CLAT : **`{d_clat}`**. Faites de `d_cpe`
le CLAT du site (section @@ref:xlat@@) :

1. Depuis `d_cpe`, trouvez le préfixe du NAT64 de l'opérateur avec le DNS (section
   @@ref:dns64@@) : ce doit être celui de *Votre séance*.
2. Configurez clatd dans `{clatd_conf}` avec l'adresse attribuée et ce préfixe, et démarrez-le.
   `d_cpe` doit alors joindre IPv4 : `curl http://{server4}/ip`.
3. Servez le LAN : depuis `d_app`, `ping {server4}` et `curl http://{server4}/ip` doivent
   répondre.

Sur `d_cpe`, le fichier de périphérique `/dev/net/tun` existe.
""",
    """
**Hint 1.** Section @@ref:xlat@@: the two lines of `clatd.conf`, what clatd does when it starts,
and the paragraph on a LAN of IPv4-only hosts. `ipv4only.arpa` is at the end of section
@@ref:dns64@@.
""": """
**Indice 1.** Section @@ref:xlat@@ : les deux lignes de `clatd.conf`, ce que fait clatd à son
démarrage, et le paragraphe sur un LAN d'hôtes IPv4 seulement. `ipv4only.arpa` est à la fin de la
section @@ref:dns64@@.
""",
    """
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
""": """
**Indice 2.**

- `dig +short AAAA ipv4only.arpa` sur `d_cpe` : le préfixe est ce qui précède `c000:aa`.
- clatd attend dix secondes avant de créer quoi que ce soit. `systemctl status clatd` montre s'il
  tourne ; `clatd` tapé dans un terminal montre ses messages (Ctrl-C l'arrête et supprime
  l'interface).
- Quand il est en route : `ip addr show clat` et `ip route show default` (`default dev clat`).
- `d_cpe` joint IPv4 mais pas `d_app` : `d_cpe` ne route pas IPv4
  (`sysctl net.ipv4.ip_forward`), ou le LAN n'est pas caché derrière le CLAT, qui ne traduit que
  sa propre adresse `192.0.0.1`. `tcpdump -ni clat` montre la source de ce qui entre dans le CLAT.
- La page `/ip` doit répondre la même adresse à chaque requête. Si elle change après un
  redémarrage de clatd, le CLAT n'utilise pas l'adresse que l'opérateur a attribuée.
""",
    """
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
""": """
**Indice 3.** `{clatd_conf}` sur `d_cpe` :

```
{conf}```

puis :

```
systemctl start clatd
sysctl -w net.ipv4.ip_forward=1
nft add table ip nat
nft add chain ip nat postrouting '{{ type nat hook postrouting priority srcnat; }}'
nft add rule ip nat postrouting ip saddr {lan_d} oifname "clat" masquerade
```
""",
    """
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
""": """
**Solution.** Sur `d_cpe`, `dig +short AAAA ipv4only.arpa` répond `{plat_probe}` et sa jumelle :
`c000:aa` est `192.0.0.170`, le préfixe est `{plat}`. `{clatd_conf}` :

```
{conf}```

puis :

```
systemctl start clatd
sysctl -w net.ipv4.ip_forward=1
nft add table ip nat
nft add chain ip nat postrouting '{{ type nat hook postrouting priority srcnat; }}'
nft add rule ip nat postrouting ip saddr {lan_d} oifname "clat" masquerade
```

Au bout d'une dizaine de secondes, `ip route show default` donne `default dev clat`. clatd répond
sur `eth0` pour `{d_clat}` (découverte de voisins par procuration) et active lui-même le routage
IPv6.

Formulaire : depuis `d_app`, `curl http://{server4}/ip` affiche **`{clat_public}`** : l'adresse
IPv4 que le NAT64 de l'opérateur donne à l'adresse de CLAT `{d_clat}`. Avec une autre adresse de
CLAT le trafic passe quand même, depuis une adresse de la plage partagée de l'opérateur, qui
change.
""",
    """
**Question.**

- The address that `http://{server4}/ip` answers when it is asked from `d_app`: @@{{seen:[0-9.]+}}@@
""": """
**Question.**

- L'adresse que répond `http://{server4}/ip` quand on l'interroge depuis `d_app` : @@{{seen:[0-9.]+}}@@
""",
    """
**Hint 1.** It is the line `curl http://{server4}/ip` prints on `d_app` once step 3 works: the
address of your site as the server sees it, chosen by the operator's NAT64. It is neither an
address of the LAN nor `192.0.0.1`.
""": """
**Indice 1.** C'est la ligne qu'affiche `curl http://{server4}/ip` sur `d_app` une fois que
l'étape 3 fonctionne : l'adresse de votre site telle que le serveur la voit, choisie par le NAT64
de l'opérateur. Ce n'est ni une adresse du LAN ni `192.0.0.1`.
""",
    "clatd runs and its device is up": "clatd tourne et son interface est active",
    "the router reaches IPv4 through the CLAT": "le routeur joint IPv4 par le CLAT",
    "an IPv4-only host of the LAN pings the IPv4 server": "ping d'un hôte IPv4 seulement du LAN vers le serveur IPv4",
    "an IPv4-only host of the LAN gets a page of the IPv4 server": "un hôte IPv4 seulement du LAN obtient une page du serveur IPv4",
    "the CLAT uses the IPv6 address the operator assigned": "le CLAT utilise l'adresse IPv6 que l'opérateur a attribuée",
    "the address the server sees for the site": "l'adresse que le serveur voit pour le site",
    "Part 5 — DS-Lite: the tunnel and its MTU": "Partie 5 — DS-Lite : le tunnel et son MTU",
    """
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
""": """
Le site E garde un LAN IPv4 seulement, `{lan_e}`, derrière le routeur `e_b4`, dont le lien montant
est IPv6 seulement. Dans cette partie vous tenez aussi l'extrémité de l'opérateur, `e_aftr`.
Construisez le tunnel DS-Lite entre eux (section @@ref:dslite@@) :

| | B4 : `e_b4` | AFTR : `e_aftr` |
|---|---|---|
| extrémité IPv6 du tunnel | `{e_b46}` | `{e_aftr6}` |
| adresse IPv4 dans le tunnel | `{b4}` | `{aftr}` |
| adresse IPv4 vers Internet | aucune | `{e_aftr4}` |

1. Sur les deux machines : le tunnel `ipip6`, actif, avec son adresse IPv4.
2. Les routes : `e_b4` envoie tout dans le tunnel ; `e_aftr` joint `{lan_e}` par lui.
3. La traduction d'adresses se fait sur l'AFTR seulement : le serveur doit voir `{e_aftr4}`.
4. Depuis `e_pc` (`{e_pc4}`) : `ping {server4}`, `curl http://{server4}/ip`, puis le gros
   fichier : `curl -o /dev/null http://{server4}/big`. S'il reste bloqué, trouvez pourquoi et
   réparez-le sur vos deux machines : le pare-feu de l'opérateur entre `e_aftr` et Internet n'est
   pas le vôtre.

Le routage IPv4 est déjà activé sur les deux machines.
""",
    """
**Hint 1.** Section @@ref:dslite@@: the commands of both ends, then the paragraph on the MTU of the
tunnel with its table of remedies. `ip link help ip6tnl` lists the options of the tunnel.
""": """
**Indice 1.** Section @@ref:dslite@@ : les commandes des deux extrémités, puis le paragraphe sur
le MTU du tunnel avec son tableau de remèdes. `ip link help ip6tnl` liste les options du tunnel.
""",
    """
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
""": """
**Indice 2.**

- Avant le tunnel, vérifiez que ses deux extrémités se joignent : `ping {e_aftr6}` depuis `e_b4`.
- `ip -d link show` montre `ipip6`, `remote` et `local` de chaque extrémité : ils doivent être le
  miroir l'un de l'autre. `ping {aftr_ip}` depuis `e_b4` teste alors le tunnel seul.
- `ping {server4}` depuis `e_pc` reste sans réponse : `tcpdump -ni eth0` sur `e_aftr` montre si
  les paquets partent avec une source dans `{lan_e}`, à laquelle personne ne peut répondre : il
  manque le NAT de l'AFTR.
- La petite page fonctionne et le gros fichier reste bloqué à 0 octet : depuis `e_pc`,
  `ping -M do -s 1432 {server4}` répond et `-s 1433` non. Les serveurs ne sont jamais prévenus,
  puisque le pare-feu jette les messages ICMP : abaissez plutôt le MSS des connexions.
- Une règle de MSS se place dans une chaîne du hook `forward` et n'agit que sur les nouvelles
  connexions.
""",
    """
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
""": """
**Indice 3.** Sur `e_b4` :

```
{b4_commands}
nft add table ip mangle
nft add chain ip mangle forward '{{ type filter hook forward priority mangle; }}'
nft add rule ip mangle forward oifname "{dev}" tcp flags syn tcp option maxseg size set {mss}
```

Sur `e_aftr` :

```
{aftr_commands}
nft add table ip nat
nft add chain ip nat postrouting '{{ type nat hook postrouting priority srcnat; }}'
nft add rule ip nat postrouting ip saddr {lan_e} oifname "eth0" masquerade
```
""",
    """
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
""": """
**Solution.** Sur `e_b4` :

```
{b4_commands}
```

Sur `e_aftr` :

```
{aftr_commands}
nft add table ip nat
nft add chain ip nat postrouting '{{ type nat hook postrouting priority srcnat; }}'
nft add rule ip nat postrouting ip saddr {lan_e} oifname "eth0" masquerade
```

`ping {server4}` et `curl http://{server4}/ip` (qui affiche `{e_aftr4}`) fonctionnent depuis
`e_pc`, et le gros fichier reste bloqué : le tunnel transporte {mtu} octets (1500 - 40), `e_pc`
annonce un MSS de 1460, le serveur envoie des paquets de 1500 octets que `e_aftr` ne peut pas
mettre dans le tunnel, et le pare-feu de l'opérateur jette les messages *fragmentation needed* que
`e_aftr` renvoie. Sur `e_b4` (ou sur `e_aftr`, dans l'autre sens) :

```
nft add table ip mangle
nft add chain ip mangle forward '{{ type filter hook forward priority mangle; }}'
nft add rule ip mangle forward oifname "{dev}" tcp flags syn tcp option maxseg size set {mss}
```

`set rt mtu` au lieu de `{mss}` donne la même valeur. Le téléchargement se termine alors en une
seconde.
""",
    "the IPv4-in-IPv6 tunnel of the B4": "le tunnel IPv4 dans IPv6 du B4",
    "the IPv4-in-IPv6 tunnel of the AFTR": "le tunnel IPv4 dans IPv6 de l'AFTR",
    "the default route of the B4 and the route of the AFTR to the LAN": "la route par défaut du B4 et la route de l'AFTR vers le LAN",
    "a host of the LAN pings the IPv4 server through the tunnel": "ping d'un hôte du LAN vers le serveur IPv4 à travers le tunnel",
    "the server sees the IPv4 address of the AFTR": "le serveur voit l'adresse IPv4 de l'AFTR",
    "a large download ends in spite of the filtered ICMP messages": "un gros téléchargement se termine malgré les messages ICMP filtrés",
    "Part 6 — Troubleshooting": "Partie 6 — Dépannage",
    """
Site F is IPv6 only. It uses the operator's NAT64 (`{plat}`) and a DNS64 of its own, `f_dns`
(`{f_dns6}`, BIND). Since this morning nothing reaches the IPv4-only site `{v4only}` (`{server4}`)
any more. Three things are wrong, one on each machine: `f_gw`, `f_dns`, `f_pc`. Find and repair
them (section @@ref:method@@). The site is repaired when, from `f_pc`:

1. `ping {plat_server}` answers: this is the server, through the operator's NAT64;
2. `dig AAAA {v4only}` gives that address;
3. the application `{app}` prints the page of the server, `{banner}`. Its setting is in
   `{app_conf}`.

Nothing is wrong at the operator's.
""": """
Le site F est en IPv6 seulement. Il utilise le NAT64 de l'opérateur (`{plat}`) et un DNS64 qui
lui est propre, `f_dns` (`{f_dns6}`, BIND). Depuis ce matin plus rien ne joint le site IPv4
seulement `{v4only}` (`{server4}`). Trois choses ne vont pas, une sur chaque machine : `f_gw`,
`f_dns`, `f_pc`. Trouvez-les et réparez-les (section @@ref:method@@). Le site est réparé quand,
depuis `f_pc` :

1. `ping {plat_server}` répond : c'est le serveur, à travers le NAT64 de l'opérateur ;
2. `dig AAAA {v4only}` donne cette adresse ;
3. l'application `{app}` affiche la page du serveur, `{banner}`. Son réglage est dans
   `{app_conf}`.

Rien n'est en panne chez l'opérateur.
""",
    """
**Hint 1.** Follow the table of section @@ref:method@@ from `f_pc`, one step at a time. The DNS64
statement of BIND is in section @@ref:dns64@@, and the last paragraph of section @@ref:nat64@@
says what a NAT64 cannot do for an application.
""": """
**Indice 1.** Suivez le tableau de la section @@ref:method@@ depuis `f_pc`, une étape à la fois.
L'instruction DNS64 de BIND est dans la section @@ref:dns64@@, et le dernier paragraphe de la
section @@ref:nat64@@ dit ce qu'un NAT64 ne peut pas faire pour une application.
""",
    """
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
""": """
**Indice 2.**

- Une panne par machine, et chacune des trois vérifications de la question en teste une, dans
  l'ordre.
- `ping {plat_server}` depuis `f_pc` répond `Destination unreachable: Address unreachable` venant
  de `f_gw` : sur `f_gw`, `ip -6 route get {plat_server}` montre quelle route prend le paquet, et
  `ip -6 neigh` si son saut suivant existe.
- Sur `f_pc`, `dig AAAA {v4only}` répond une adresse : est-elle sous le préfixe de l'opérateur ?
  L'instruction est dans `{named_options}` sur `f_dns` ; après une modification,
  `named-checkconf` puis `systemctl restart named`, et interrogez `dig @::1 AAAA {v4only}` sur
  `f_dns`.
- `sh -x {app}` montre la commande que lance l'application. `f_pc` n'a pas d'IPv4 du tout : une
  adresse IPv4 écrite dans un fichier ne peut pas être jointe, un nom passe par le DNS64.
""",
    """
**Hint 3.**

- On `f_gw`: `ip -6 route del {plat}` (a leftover route sends the prefix to `{f_dead}`, which does
  not exist; the default route already leads to the operator).
- On `f_dns`, in `{named_options}`: `dns64 {plat} {{ clients {{ any; }}; }};` in place of the
  `dns64` line, then `systemctl restart named`.
- On `f_pc`, in `{app_conf}`: `SERVER={v4only}`.
""": """
**Indice 3.**

- Sur `f_gw` : `ip -6 route del {plat}` (une route oubliée envoie le préfixe vers `{f_dead}`, qui
  n'existe pas ; la route par défaut mène déjà à l'opérateur).
- Sur `f_dns`, dans `{named_options}` : `dns64 {plat} {{ clients {{ any; }}; }};` à la place de la
  ligne `dns64`, puis `systemctl restart named`.
- Sur `f_pc`, dans `{app_conf}` : `SERVER={v4only}`.
""",
    """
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
""": """
**Solution.**

1. `f_gw` a une route oubliée `{plat} via {f_dead}`, une adresse du LAN qu'aucune machine n'a :
   `ip -6 neigh` la montre `FAILED`, et `f_pc` reçoit *Address unreachable*.
   `ip -6 route del {plat}` : la route par défaut mène à l'opérateur, qui route le préfixe.
2. `f_dns` synthétise sous `{wrong_plat}` au lieu de `{plat}` (`{named_options}`) : corrigez la
   ligne `dns64`, `named-checkconf`, `systemctl restart named`. `dig AAAA {v4only}` répond alors
   `{plat_server}`.
3. `{app_conf}` sur `f_pc` contient l'adresse IPv4 littérale `SERVER={server4}` : un hôte IPv6
   seulement ne peut pas s'y connecter et aucun DNS64 ne la voit. `SERVER={v4only}` (ou
   `SERVER=[{plat_server}]`, qui fonctionne mais lie le fichier au préfixe de l'opérateur).

`{app}` affiche alors `{banner}`.
""",
    "a host of the LAN pings the server through the operator's NAT64": "ping d'un hôte du LAN vers le serveur à travers le NAT64 de l'opérateur",
    "the DNS64 of the site synthesises under the operator's prefix": "le DNS64 du site synthétise sous le préfixe de l'opérateur",
    "the application of f_pc gets its page": "l'application de f_pc obtient sa page",
    "Bonus — The NAT64 prefix in the router advertisements": "Bonus — Le préfixe NAT64 dans les annonces de routeur",
    """
Site G is IPv6 only. Its router `g_gw` announces the prefix of the LAN (`{lan_g6}`) with radvd,
configured in `{radvd_conf}`, and `g_pc` configures itself from it. Add the operator's NAT64 prefix
to the router advertisements (section @@ref:pref64@@):

| | |
|---|---|
| prefix | `{plat}` |
| lifetime | {lifetime} s |

The prefix of the LAN must still be announced. Check on `g_pc` with `rdisc6 -1 eth0`.
""": """
Le site G est en IPv6 seulement. Son routeur `g_gw` annonce le préfixe du LAN (`{lan_g6}`) avec
radvd, configuré dans `{radvd_conf}`, et `g_pc` se configure d'après ses annonces. Ajoutez le
préfixe NAT64 de l'opérateur aux annonces de routeur (section @@ref:pref64@@) :

| | |
|---|---|
| préfixe | `{plat}` |
| durée de vie | {lifetime} s |

Le préfixe du LAN doit toujours être annoncé. Vérifiez sur `g_pc` avec `rdisc6 -1 eth0`.
""",
    """
**Hint 1.** Section @@ref:pref64@@ shows the statement and where it goes; `man radvd.conf`
describes `nat64prefix` and its option `AdvValidLifetime`.
""": """
**Indice 1.** La section @@ref:pref64@@ montre l'instruction et où elle se place ;
`man radvd.conf` décrit `nat64prefix` et son option `AdvValidLifetime`.
""",
    """
**Hint 2.**

- The statement goes **inside** the `interface eth1` block, beside the `prefix` block, and ends
  with `;` after its closing brace.
- `radvd -c` checks the syntax of `{radvd_conf}`; then `systemctl restart radvd`, and `pidof radvd`
  to see that it runs.
- On `g_pc`, `rdisc6 -1 eth0` prints one advertisement: look for the line `NAT64 prefix` and the
  lifetime under it.
""": """
**Indice 2.**

- L'instruction se place **dans** le bloc `interface eth1`, à côté du bloc `prefix`, et se termine
  par `;` après son accolade fermante.
- `radvd -c` vérifie la syntaxe de `{radvd_conf}` ; puis `systemctl restart radvd`, et
  `pidof radvd` pour voir qu'il tourne.
- Sur `g_pc`, `rdisc6 -1 eth0` affiche une annonce : cherchez la ligne `NAT64 prefix` et la durée
  de vie en dessous.
""",
    """
**Hint 3.** In `{radvd_conf}` on `g_gw`, before the last `}};` of the file:

```
    {line}
```

then `radvd -c` and `systemctl restart radvd`.
""": """
**Indice 3.** Dans `{radvd_conf}` sur `g_gw`, avant le dernier `}};` du fichier :

```
    {line}
```

puis `radvd -c` et `systemctl restart radvd`.
""",
    """
**Solution.** In `{radvd_conf}` on `g_gw`, inside the `interface eth1` block:

```
    {line}
```

then `radvd -c` and `systemctl restart radvd`. On `g_pc`, `rdisc6 -1 eth0` prints
`NAT64 prefix` with `{plat}` and `NAT64 prefix lifetime` {lifetime}, beside the prefix of the LAN. The
kernel does nothing with the option: it is read by the programs that manage the network.
""": """
**Solution.** Dans `{radvd_conf}` sur `g_gw`, dans le bloc `interface eth1` :

```
    {line}
```

puis `radvd -c` et `systemctl restart radvd`. Sur `g_pc`, `rdisc6 -1 eth0` affiche
`NAT64 prefix` avec `{plat}` et `NAT64 prefix lifetime` {lifetime}, à côté du préfixe du LAN. Le
noyau ne fait rien de l'option : elle est lue par les programmes qui gèrent le réseau.
""",
    "the router advertisements carry the operator's NAT64 prefix": "les annonces de routeur portent le préfixe NAT64 de l'opérateur",
    "with the lifetime asked": "avec la durée de vie demandée",
}}
