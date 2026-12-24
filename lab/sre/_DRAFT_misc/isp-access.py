"""ISP access network: PPPoE, subscriber RADIUS, DHCPv6 prefix delegation, CGNAT, shaping, option 82.

What it teaches: how an operator attaches its subscribers. A PPPoE access concentrator and its clients
(discovery, CHAP, the address pool, the MTU of 1492 and the MSS clamp it calls for), the authentication
and the accounting of the sessions by RADIUS (fixed addresses), IPv6 for a subscriber (a prefix
delegated by DHCPv6 and announced behind the box), carrier-grade NAT with deterministic port blocks and
what an abuse report needs, a rate per subscriber taken from a RADIUS attribute, the troubleshooting of
a line, and as a bonus IPoE with DHCP option 82.

Machines (31, image identity13; `www` and the hidden ones have no terminal). One site per part, around
the server `www` (echo page, a large file behind a firewall that drops the ICMP errors of path MTU
discovery, iperf3):

  - site 1: `bng1` (PPPoE server), `cpe1` (PPPoE client, masquerade given), `pc1`; hidden `sub1`;
  - site 2: `bng2`, `radius2` (FreeRADIUS), `test2` (a test line); hidden `sub2`;
  - site 3 (IPv6): `bng3` (Kea), `cpe3` (dhcp6c, radvd), `pc3`; hidden `sub3`;
  - site 4: `cgn4`, `sub4a`, `sub4b`; hidden `sub4c`;
  - site 5: `bng5`, `test5`; hidden `radius5` (the plans), hidden `sub5`;
  - site 6: `bng6`, `radius6`, `cpe6`, `pc6`, `test6` (a test line); hidden `sub6`;
  - site 7 (bonus): `an7` (relay), `bng7` (dhcpd), `home7`; hidden `sub7`.

Every machine that runs pppd is privileged (it opens /dev/ppp), so the lab runs with Kathara and
kathara-kvm only. The machines whose daemons log to the journal are systemd machines.

Parts (100 + 6), each graded alone:

  1. PPPoE (18): `cpe1` online with a pool address and MTU 1492; the hidden subscriber accepted with
     the second account, refused with a wrong password and with PAP; `pc1` (MTU 1500 kept) gets the
     echo page and the whole large file.
  2. RADIUS (16): the hidden subscriber gets the fixed address of each of the two accounts, is refused
     with a wrong password and an unknown login, reaches `www`; Start and Stop accounting records.
  3. Prefix delegation (18): the hidden router is offered a /56 of the pool, Kea leases the reserved
     /56 to the DUID of `cpe3`, whose LAN holds the /64 of the drawn number, `pc3` has a SLAAC address
     in it and reaches `www`.
  4. CGNAT (18): `www` sees each subscriber from the public address inside its own block of ports (TCP
     burst and UDP; the hidden one too), ping translated; three typed answers (two abuse reports
     resolved with the block plan and the session log given on `cgn4`, the capacity of an address).
  5. Shaping (14): the hidden subscriber dials two accounts whose plans the hidden RADIUS server sends
     in Filter-Id, and measures with iperf3: download (TCP) and upload (UDP) at the rate of each plan.
  6. Troubleshooting (16): four tickets, one fault drawn per family (the box, the RADIUS entry of a
     subscriber, a subscriber cut on the BNG, the MSS clamp), graded by the symptom.
  Bonus (+6): the hidden client is offered an address of the range of each of the two lines with the
     same MAC address, `home7` holds an address of its line and reaches `www`.

States: `initial` gives the addresses, the routes, `www`, the hidden RADIUS server of site 5, the
faulty site 6 and the tools; `solve_part1` … `solve_part6` and `solve_bonus` apply the reference
solution of one part (the form of part 4 through its cheat answers); `final` applies them all.

Grading is behavioural: sessions dialled by hidden subscribers (`lib/pppoe_probe.py`), what `www`
saw, DHCPv6 and DHCP probes; nothing is read from a configuration file but Kea's leases.
"""
import json
import random
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, IPv6Interface, IPv6Network

from SRE.lib_sre import (Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, hint, info_subtitle,
                         info_toc)
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s, random_ipv6networks
from net_config import set_net_config_entry, set_ip_forward, set_ipv6_forward
from state_helpers import set_slaac_client, WAIT_FOR_SYSTEMD_CMD
from radius import (CLIENTS_FILE, USERS_FILE, PRISTINE_DIR, render_client, reset_cmd, restart_cmd,
                    get_detail_records)
from server_echo_helpers import install_echo_server, get_http_echo, get_http_echo_burst, get_udp_echo
from dhcp import install_dhcp_probe, dhcp_probe_query, dhcp_probe
from ipv6 import (install_ipv6_probe, dhcp6_query, ipv6_probe_spec, ipv6_probe, advertised, get_ip6_addrs,
                  ipv6_subnet, normalize_duid)
from isp_access import (
    PPP_MTU, PPPOE_SERVER_OPTIONS, CHAP_SECRETS, PEERS_DIR, PEER_NAME, RADIUSCLIENT_SERVERS, KEA_CONF, KEA_UNIT,
    DHCP6C_CONF, DHCP6C_UNIT, WWW_NGINX_CONF, WWW_PORTS, WWW_IPERF_PORTS, WWW_BIG_FILE, CPE_FAULTS, RADIUS_FAULTS,
    BNG_FAULTS, MSS_FAULTS,
    render_pppoe_server_options, pppoe_server_cmd, pppoe_server_restart_cmd, render_secrets, render_peer,
    redial_cmd, wait_ppp_cmd, get_ppp_links, install_pppoe_probe, echo_check, iperf3_check, pppoe_dial,
    pppoe_probe_spec, pppoe_probe, radiusclient_server_cmd, render_radiusclient_servers, plan_text,
    render_shaping_script, rate_within, accounting_record, render_kea_dhcp6, kea_leases_cmd, parse_kea_leases,
    kea_prefix_holder, render_dhcp6c_conf, dhcp6c_interface_cmd, duid_file_cmd, delegated_subnet,
    render_radvd_delegated, cgn_capacity, cgn_block, cgn_subscriber, cgnat_generator_script, line_sessions,
    render_line_sessions, draw_line_sessions, draw_logins, stamp, render_mss_clamp, render_mss_fault,
    render_www_nginx, render_pmtu_blackhole, www_start_cmd, download_cmd, downloaded, cpe_fault_files,
    radius_fault_entry, bng_fault, bng_fault_clear_cmd, render_dhcpd_option82, dhcrelay_option82_cmd)

default_language = "en"
tr = make_tr(default_language)

title = tr("ISP access network: PPPoE, RADIUS, prefix delegation and CGNAT")

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
allow_user_states = True
eval_interval_without_exam_mode = 180
eval_before_exit = True

#: pppd opens /dev/ppp, which a rootless Podman machine does not have
container_engines = ("kathara", "kathara-kvm")

# ---------------------------------------------------------------------------
# Constants (English identifiers; no value of the instance appears in the course)
# ---------------------------------------------------------------------------

IMAGE = sre_docker_image("identity13")
# The weights are what the machines used in a solved project (3.9 MiB a unit): 30 MiB for a systemd machine,
# 73 MiB with FreeRADIUS, 15 MiB for www, 1 to 2 MiB for a plain one.
SYSTEMD = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init", "weight": 8}
RADIUS = {**SYSTEMD, "weight": 19}
PPP_HOST = {"image": IMAGE, "privileged": True, "weight": 1}       # a plain machine that runs pppd
HOST = {"image": IMAGE, "weight": 1}
HIDDEN = {"hidden": True, "allow_connection": False}
IPV6 = {"ipv6": True}

#: host parts on the drawn /24 networks
CORE_PARTS = {"www": 80, "bng1": 1, "bng2": 2, "bng3": 3, "cgn4": 4, "bng5": 5, "bng6": 6, "bng7": 7}
PPP_LOCAL_PART = 1                    # the address of a BNG at its end of every session
PPP_FIRST_PART = 10                   # the first address of the dynamic pool of a BNG
PPP_COUNT = 20                        # sessions of a BNG
FIXED_PARTS = range(100, 250)         # the fixed addresses RADIUS gives
ROUTER_PART = 1
PC_PART = 10
CGN_PART = 254
CGN_COUNT = 100                       # the subscribers the block plan covers
CGN_BLOCKS = (64, 128, 256, 512)
CGN_LOG = "/var/log/cgn/line-sessions.log"
CGN_SCRIPT = "/usr/local/sbin/cgnat-plan"
CGN_NFT = "/etc/nftables.d/cgnat.nft"
DAY0 = 1767225600                     # 2026-01-01T00:00:00Z, the first day a session log may be of
PASSWORD_CHARS = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
NAT_NFT = "/etc/nftables.d/nat.nft"
MSS_NFT = "/etc/nftables.d/mss.nft"
SHAPING_SCRIPT = "/etc/ppp/ip-up.d/50-shaping"
#: plans (kbit/s) of the two subscribers the grader dials in part 5: one at least twice the other, so
#: that no single rate is within the tolerance of both (RATE_HIGH * low < RATE_LOW * high)
DOWN_PAIRS = ((6000, 12000), (6000, 16000), (6000, 20000), (8000, 16000), (8000, 20000), (10000, 20000))
UP_PAIRS = ((1000, 2000), (1000, 3000), (1000, 4000), (2000, 4000))
TEST_DOWNS = (6000, 8000, 10000, 12000, 16000, 20000)
TEST_UPS = (1000, 2000, 3000, 4000)
#: the grader's measures of part 5: a TCP download, a UDP upload offered at three times the plan
UPLOAD_FACTOR = 3
RATE_LOW, RATE_HIGH = 0.7, 1.15
#: bonus: the MAC addresses of the grader's clients (the first one asks on both lines)
PROBE_MACS = ("02:53:52:07:00:01", "02:53:52:07:00:02", "02:53:52:07:00:03")
BURST = 12                            # simultaneous connections of a subscriber of part 4
BURST_MIN = 10                        # of which at least that many must be answered


def host(network, part: int) -> IPv4Interface:
    """The address of rank *part* in *network*, with its prefix length."""
    return IPv4Interface((int(network.network_address) + part, network.prefixlen))


def host6(network, part: int) -> IPv6Interface:
    return IPv6Interface((int(network.network_address) + part, network.prefixlen))


def cgnat_script(d) -> str:
    """The script of part 4 that writes and loads the block plan (the one the solve state runs)."""
    return cgnat_generator_script(d.nets.access4, d.ips.cgn4_public.ip, d.p4_block, CGN_COUNT, "eth0", path=CGN_NFT)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    # Every value below is drawn per project (and every network: data.nets / data.nets6).
    p1_logins: list = field(default_factory=list)       # the account of cpe1, the second account
    p1_passwords: list = field(default_factory=list)
    p2_secret: str = ""
    p2_logins: list = field(default_factory=list)       # the two subscribers of radius2
    p2_passwords: list = field(default_factory=list)
    p2_parts: list = field(default_factory=list)        # host parts of their fixed addresses
    p2_unknown: str = ""                                # a login nobody has
    p3_duid: str = ""                                   # the DUID of cpe3
    p3_probe_duid: str = ""                             # the DUID of the grader's router
    p3_sla_id: int = 0                                  # the subnet number of the LAN of cpe3
    p3_reserved: int = 0                                # the index of the /56 reserved for cpe3 in the pool
    p4_block: int = 0                                   # ports per subscriber
    p4_parts: list = field(default_factory=list)        # subscriber numbers of sub4a, sub4b, sub4c
    p4_sessions: list = field(default_factory=list)     # flat: login, number, start, stop, login, ...
    p4_ports: list = field(default_factory=list)        # the two abuse reports: public port,
    p4_times: list = field(default_factory=list)        # time (epoch),
    p4_answers: list = field(default_factory=list)      # and the login behind each
    p5_secret: str = ""
    p5_logins: list = field(default_factory=list)       # the test account, then the grader's two
    p5_passwords: list = field(default_factory=list)
    p5_downs: list = field(default_factory=list)        # kbit/s
    p5_ups: list = field(default_factory=list)
    p5_parts: list = field(default_factory=list)
    p6_secret: str = ""
    p6_logins: list = field(default_factory=list)       # the box cpe6, subscriber X, subscriber Y
    p6_passwords: list = field(default_factory=list)
    p6_parts: list = field(default_factory=list)
    p6_wrong_passwords: list = field(default_factory=list)
    p6_cpe_fault: str = ""
    p6_radius_fault: str = ""
    p6_bng_fault: str = ""
    p6_mss_fault: str = ""
    p7_blocks: list = field(default_factory=list)       # the /28 numbers of the two lines

    @classmethod
    def generate(cls):
        rng = random

        def password():
            return "".join(rng.choice(PASSWORD_CHARS) for _ in range(10))

        logins = draw_logins(rng, 28)
        block = rng.choice(CGN_BLOCKS)
        numbers = rng.sample(range(2, CGN_COUNT + 1), 13)
        logged = sorted(numbers[3:])
        shared = rng.sample(logged, 3)
        rows = draw_line_sessions(rng, logins[12:28], logged, DAY0 + 86400 * rng.randrange(300), shared)
        ports, times, answers = [], [], []
        for number, rank in ((shared[0], 1), (shared[1], rng.choice((0, 2)))):
            login, _, start, stop = sorted((r for r in rows if r[1] == number), key=lambda r: r[2])[rank]
            first, last = cgn_block(number, block)
            ports.append(rng.randint(first, last))
            times.append(rng.randrange(start + 900, stop - 900))
            answers.append(login)
        downs, ups = list(rng.choice(DOWN_PAIRS)), list(rng.choice(UP_PAIRS))
        rng.shuffle(downs)
        rng.shuffle(ups)
        mac = [0x02] + [rng.randrange(256) for _ in range(5)]
        probe_mac = [0x02] + [rng.randrange(256) for _ in range(5)]
        data = cls(
            p1_logins=logins[0:2], p1_passwords=[password(), password()],
            p2_secret=password(), p2_logins=logins[2:4], p2_passwords=[password(), password()],
            p2_parts=rng.sample(FIXED_PARTS, 2), p2_unknown=logins[4],
            p3_duid="00:03:00:01:" + ":".join(f"{b:02x}" for b in mac),
            p3_probe_duid="00:03:00:01:" + ":".join(f"{b:02x}" for b in probe_mac),
            p3_sla_id=rng.randrange(16, 256), p3_reserved=rng.randrange(16, 256),
            p4_block=block, p4_parts=numbers[:3], p4_sessions=[value for row in rows for value in row],
            p4_ports=ports, p4_times=times, p4_answers=answers,
            p5_secret=password(), p5_logins=logins[5:8], p5_passwords=[password() for _ in range(3)],
            p5_downs=[rng.choice([v for v in TEST_DOWNS if v not in downs])] + downs,
            p5_ups=[rng.choice(TEST_UPS)] + ups, p5_parts=rng.sample(FIXED_PARTS, 3),
            p6_secret=password(), p6_logins=logins[8:11], p6_passwords=[password() for _ in range(3)],
            p6_parts=rng.sample(FIXED_PARTS, 3), p6_wrong_passwords=[password(), password()],
            p6_cpe_fault=rng.choice(CPE_FAULTS), p6_radius_fault=rng.choice(RADIUS_FAULTS),
            p6_bng_fault=rng.choice(BNG_FAULTS), p6_mss_fault=rng.choice(MSS_FAULTS),
            p7_blocks=rng.sample(range(1, 15), 2))

        nets = random_ipv4networks(masks=[24] * 13, from_private_network=True)
        for name, net in zip(("core", "pool1", "lan1", "pool2", "mgmt2", "pool5", "mgmt5", "pool6", "mgmt6",
                              "lan6", "old6", "up7", "subs7"), nets):
            setattr(data.nets, name, net)
        # the shared address space of RFC 6598 (the course takes its examples in 100.64.0.0/24)
        data.nets.access4 = random_ipv4networks(masks=24, from_network=IPv4Network("100.64.0.0/10"),
                                                exclude=[IPv4Network("100.64.0.0/24")])[0]
        public = random_ipv4s(IPv4Network("198.18.0.0/15"), 1)[0]
        data.ips.cgn4_public = IPv4Interface(f"{public.ip}/32")
        for machine, part in CORE_PARTS.items():
            setattr(data.ips, machine if machine == "www" else f"{machine}_core", host(data.nets.core, part))
        for site in (1, 2, 5, 6):
            setattr(data.ips, f"bng{site}_ppp", host(getattr(data.nets, f"pool{site}"), PPP_LOCAL_PART))
        for site in (2, 5, 6):
            mgmt = getattr(data.nets, f"mgmt{site}")
            setattr(data.ips, f"bng{site}_mgmt", host(mgmt, 1))
            setattr(data.ips, f"radius{site}", host(mgmt, 2))
        for site in (1, 6):
            lan = getattr(data.nets, f"lan{site}")
            setattr(data.ips, f"cpe{site}_lan", host(lan, ROUTER_PART))
            setattr(data.ips, f"pc{site}", host(lan, PC_PART))
        data.ips.cgn4_access = host(data.nets.access4, CGN_PART)
        for machine, number in zip(("sub4a", "sub4b", "sub4c"), data.p4_parts):
            setattr(data.ips, machine, host(data.nets.access4, number))
        data.ips.bng7_up, data.ips.an7_up = host(data.nets.up7, 1), host(data.nets.up7, 2)
        data.ips.an7_gateway = IPv4Interface(f"{host(data.nets.subs7, ROUTER_PART).ip}/32")
        data.nets.line7a, data.nets.line7b = (list(data.nets.subs7.subnets(new_prefix=28))[k]
                                              for k in data.p7_blocks)

        operator = random_ipv6networks(masks=40, exclude=[IPv6Network("2001:db8::/32")])[0]
        data.nets6.core, data.nets6.line3 = ipv6_subnet(operator, 0), ipv6_subnet(operator, 1)
        data.nets6.pd_pool = ipv6_subnet(operator, 1, 48)
        data.nets6.reserved = ipv6_subnet(data.nets6.pd_pool, data.p3_reserved, 56)
        data.nets6.lan3 = delegated_subnet(data.nets6.reserved, data.p3_sla_id)
        data.ips6.www = host6(data.nets6.core, CORE_PARTS["www"])
        data.ips6.bng3_core = host6(data.nets6.core, CORE_PARTS["bng3"])
        data.ips6.bng3_line, data.ips6.cpe3_line = host6(data.nets6.line3, 1), host6(data.nets6.line3, 2)
        return data

    # --- derived values -------------------------------------------------------------------------

    def pool_first(self, site: int) -> IPv4Address:
        return getattr(self.nets, f"pool{site}")[PPP_FIRST_PART]

    def pool_last(self, site: int) -> IPv4Address:
        return getattr(self.nets, f"pool{site}")[PPP_FIRST_PART + PPP_COUNT - 1]

    def fixed(self, site: int, part: int) -> IPv4Address:
        return getattr(self.nets, f"pool{site}")[part]

    def plan(self, n: int) -> str:
        return plan_text(self.p5_downs[n], self.p5_ups[n])

    def sessions(self):
        flat = list(self.p4_sessions)
        return line_sessions([flat[i:i + 4] for i in range(0, len(flat), 4)])

    def line_range(self, n: int):
        """The first and last address the DHCP server gives on line *n* (0: A, 1: B) of the bonus."""
        hosts = list((self.nets.line7a, self.nets.line7b)[n].hosts())
        return hosts[0], hosts[-1]


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------

DEFAULT4 = IPv4Network("0.0.0.0/0")
DEFAULT6 = IPv6Network("::/0")


class NetScheme(NetScheme0):
    _machine_specs = {
        "www": {**HOST, **IPV6, "weight": 4, "allow_connection": False, "color": "lightgrey"},
        "bng1": {**SYSTEMD, "color": "lightyellow"},
        "cpe1": {**SYSTEMD, "color": "lightyellow"},
        "pc1": {**HOST, "color": "lightyellow"},
        "sub1": {**PPP_HOST, **HIDDEN},
        "bng2": {**SYSTEMD, "color": "lightgreen"},
        "radius2": {**RADIUS, "color": "lightgreen"},
        "test2": {**PPP_HOST, "color": "lightgreen"},
        "sub2": {**PPP_HOST, **HIDDEN},
        "bng3": {**SYSTEMD, **IPV6, "color": "lightblue"},
        "cpe3": {**SYSTEMD, **IPV6, "color": "lightblue"},
        "pc3": {**HOST, **IPV6, "color": "lightblue"},
        "sub3": {**HOST, **IPV6, **HIDDEN},
        "cgn4": {**HOST, "color": "lightpink"},
        "sub4a": {**HOST, "color": "lightpink"},
        "sub4b": {**HOST, "color": "lightpink"},
        "sub4c": {**HOST, **HIDDEN},
        "bng5": {**SYSTEMD, "color": "lightsalmon"},
        "test5": {**PPP_HOST, "color": "lightsalmon"},
        "radius5": {**RADIUS, **HIDDEN},
        "sub5": {**PPP_HOST, **HIDDEN},
        "bng6": {**SYSTEMD, "color": "lightcyan"},
        "radius6": {**RADIUS, "color": "lightcyan"},
        "cpe6": {**SYSTEMD, "color": "lightcyan"},
        "pc6": {**HOST, "color": "lightcyan"},
        "test6": {**PPP_HOST, "color": "lightcyan"},
        "sub6": {**PPP_HOST, **HIDDEN},
        "an7": {**HOST, "color": "thistle"},
        "bng7": {**SYSTEMD, "color": "thistle"},
        "home7": {**HOST, "color": "thistle"},
        "sub7": {**HOST, **HIDDEN},
    }
    _network_specs = {
        "core": {"color": "lightgrey"},
        "line1": {"color": "lightyellow"}, "lan1": {"color": "lightyellow"},
        "line2": {"color": "lightgreen"}, "mgmt2": {"color": "lightgreen"},
        "line3": {"color": "lightblue"}, "lan3": {"color": "lightblue"},
        "access4": {"color": "lightpink"},
        "line5": {"color": "lightsalmon"}, "mgmt5": {"color": "lightsalmon"},
        "line6": {"color": "lightcyan"}, "mgmt6": {"color": "lightcyan"}, "lan6": {"color": "lightcyan"},
        "line7a": {"color": "thistle"}, "line7b": {"color": "thistle"}, "up7": {"color": "thistle"},
    }
    _topology = {
        "core": {"www": 0, "bng1": 0, "bng2": 0, "bng3": 0, "cgn4": 0, "bng5": 0, "bng6": 0, "bng7": 0},
        "line1": {"bng1": 1, "cpe1": 0, "sub1": 0},
        "lan1": {"cpe1": 1, "pc1": 0},
        "line2": {"bng2": 1, "test2": 0, "sub2": 0},
        "mgmt2": {"bng2": 2, "radius2": 0},
        "line3": {"bng3": 1, "cpe3": 0, "sub3": 0},
        "lan3": {"cpe3": 1, "pc3": 0},
        "access4": {"cgn4": 1, "sub4a": 0, "sub4b": 0, "sub4c": 0},
        "line5": {"bng5": 1, "test5": 0, "sub5": 0},
        "mgmt5": {"bng5": 2, "radius5": 0},
        "line6": {"bng6": 1, "cpe6": 0, "test6": 0, "sub6": 0},
        "mgmt6": {"bng6": 2, "radius6": 0},
        "lan6": {"cpe6": 1, "pc6": 0},
        "line7a": {"an7": 0, "home7": 0, "sub7": 0},
        "line7b": {"an7": 1, "sub7": 1},
        "up7": {"an7": 2, "bng7": 1},
    }

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("The access network of an operator"), tag="access")
            + tr("""
Between a subscriber and the Internet, an operator runs a chain of machines:

| element | role |
|---------|------|
| **CPE** (the "box") | the router at the subscriber's: it opens the session and shares it with the home LAN |
| **access node** (DSLAM, OLT) | one port per line; it carries Ethernet frames to the operator and knows which port they came in by |
| **BNG** (broadband network gateway, formerly BRAS) | the first router of the operator: it ends the sessions, gives the addresses, applies the plan of each subscriber |
| **AAA server** (RADIUS) | the subscriber database: who may connect, with which address and plan, and the record of every session |
| **CGNAT** | the translator that lets many subscribers share one public IPv4 address |

A subscriber is attached in one of two ways. With **PPPoE** the box opens a PPP session with a login and
a password (sections @@ref:pppoe@@ to @@ref:radius@@). With **IPoE** the box is a plain DHCP client and
the operator identifies the *line* instead of a login (section @@ref:ipoe@@).
""")
            + info_subtitle(tr("PPPoE: discovery and session"), tag="pppoe")
            + tr("""
PPP was made for a link with two ends; Ethernet has many. PPPoE (RFC 2516) first finds the other end,
then carries PPP frames to it.

1. **Discovery** (EtherType `0x8863`): the client broadcasts a `PADI`; every access concentrator answers
   with a `PADO` carrying its name; the client picks one and sends it a `PADR`; the concentrator answers
   with a `PADS` that holds the **session id**. A `PADT` ends the session.
2. **Session** (EtherType `0x8864`): PPP runs between the two MAC addresses. **LCP** negotiates the
   link (MRU, authentication method), then comes the **authentication** (section @@ref:auth@@), then
   **IPCP** gives the client its IPv4 address. Each end gets an interface `ppp0`, `ppp1`…: a
   point-to-point link with a local and a peer address.

No IP address is needed on the Ethernet interfaces of the line: PPPoE runs below IP.

**The server**, `pppoe-server` (package `pppoe`), listens on one interface and starts one `pppd` per
session:

```
pppoe-server -I eth1 -L 198.51.100.1 -R 198.51.100.10 -N 50 -C my-bng -k
```

`-L` is its own address at its end of every session, `-R` the first address given to the subscribers
(the next sessions get the next addresses), `-N` the number of sessions, `-C` its name in the `PADO`,
`-k` the PPPoE of the kernel. The options of the `pppd` it starts are read from
`/etc/ppp/pppoe-server-options` **at each session**: a change there needs no restart. Debian ships no
service for it: start it by hand (`pkill -x pppoe-server` stops it).

**The client** is `pppd` with the plugin `pppoe.so`. A *peer file* `/etc/ppp/peers/<name>` holds its
options, one per line:

```
plugin pppoe.so
eth0
user "alice"
noauth
defaultroute
persist
maxfail 0
noipv6
```

The interface name follows the plugin line; `user` is the login, whose password is looked up in
`/etc/ppp/chap-secrets`; `noauth`: the client does not ask the operator to authenticate itself;
`defaultroute` adds a default route through the session; `persist` and `maxfail 0` dial again for ever
when the session drops; `noipv6`: the session carries IPv4 only (without it `pppd` also negotiates
IPv6, and logs errors on a machine that has no IPv6; the same option fits the options of a server).
`pon <name>` starts it, `poff <name>` hangs up; the options are read when `pppd` starts.

**Looking at it.** `ip addr show ppp0` (the two addresses, the MTU), `journalctl -t pppd -f` on either
end (each step of LCP, the authentication, IPCP, and the reason of a failure),
`journalctl -t pppoe-server`, `pppoe-discovery -I eth0` (which concentrators answer on a line),
`tcpdump -n -e -i eth0 pppoed or pppoes`.
""")
            + info_subtitle(tr("PAP, CHAP and the secrets files"), tag="auth")
            + tr("""
- **PAP** sends the login and the password in clear on the line.
- **CHAP** never sends the password: the server sends a random challenge, the client answers with a
  hash of the challenge and the password, and the server computes the same hash. Both ends therefore
  need the password **in clear**: a server that only stores a hash of it cannot do CHAP.

A server asks for a method with `require-chap` (or `require-pap`) in its options; a client refuses one
with `refuse-pap` or `refuse-chap`. When the two cannot agree, LCP ends before any password is tried.

`/etc/ppp/chap-secrets` (and `pap-secrets`) has one account per line, four fields:

```
# client    server    secret        addresses
"alice"     *         "s3cret"      *
```

On the server, the last field says which addresses the account may use (`*`: any). On the client, the
same line gives the password of its own login. The file must stay readable by root only.
""")
            + info_subtitle(tr("MTU 1492 and the MSS"), tag="mtu")
            + tr("""
An Ethernet frame carries 1500 bytes. PPPoE takes 6 of them and PPP 2: the MTU of a PPPoE session is
**1492** (options `mtu 1492` and `mru 1492`, which the two ends negotiate).

A machine behind the box still has an MTU of 1500. When it opens a TCP connection it announces an MSS of
1460 (1500 − 20 − 20), and the server then sends packets of 1500 bytes, which do not fit in the
session. The router before the session drops them and sends back an ICMP error *fragmentation needed*:
that is path MTU discovery, and it works as long as the error reaches the server. Many firewalls drop
ICMP: the server never learns, keeps sending the same packets, and the connection hangs as soon as it
carries a full-size packet. Small pages load, large downloads never do: a **PMTU black hole**.

Operators do not rely on the far end: the router at one end of the session rewrites the MSS option of
the TCP SYN segments that cross it (**MSS clamping**), to 1452 (1492 − 40) for IPv4. With nftables:

```
table inet mss {
    chain forward {
        type filter hook forward priority mangle; policy accept;
        oifname "ppp0" tcp flags syn tcp option maxseg size set rt mtu
    }
}
```

`rt mtu` is the MTU of the route the packet leaves by, less the headers: on the router that *sends* into
the session it gives 1452. On a router that *receives* from the session and forwards to Ethernet the
route has an MTU of 1500, so the value must be written (`… size set 1452`, matched with `iifname`).
Only forwarded packets pass the `forward` hook; `tcp flags syn` matches the SYN and the SYN-ACK.
`nft -f <file>` loads a file, `nft list ruleset` shows what is loaded.

To see it: `ping -M do -s 1464 <address>` passes through a session and `-s 1465` does not (1464 + 28 =
1492); `tcpdump -n -i ppp0 'tcp[tcpflags] & tcp-syn != 0'` shows the `mss` option of the SYN segments.
""")
            + info_subtitle(tr("RADIUS for subscribers"), tag="radius")
            + tr("""
A BNG with thousands of subscribers keeps no account file: it asks a RADIUS server (RFC 2865, UDP 1812),
with which it shares a **secret**.

- `Access-Request`: the login, the CHAP challenge and response, who asks (`NAS-IP-Address`, `NAS-Port`).
- `Access-Accept` with the parameters of the session (`Framed-IP-Address`: the address to give,
  `Filter-Id`, `Session-Timeout`…), or `Access-Reject`.
- **Accounting** (RFC 2866, UDP 1813): an `Accounting-Request` with `Acct-Status-Type = Start` when the
  session comes up and `Stop` when it ends (duration, bytes, cause). It is the legal record of who held
  which address when.

**FreeRADIUS** (`/etc/freeradius/3.0/`, unit `freeradius`):

- `clients.conf`: who may ask.

```
client my-bng {
    ipaddr = 192.0.2.1
    secret = a-shared-secret
}
```

- `mods-config/files/authorize` (the "users file"): one entry per subscriber. The first line holds the
  login and the **check** items, the indented lines the **reply** items, separated by commas:

```
alice   Cleartext-Password := "s3cret"
        Framed-IP-Address = 198.51.100.77,
        Filter-Id = "gold"
```

  The file is read from the top and stops at the first entry that matches. The file of the package ends
  with `DEFAULT` entries, one of which matches every PPP request: **write your entries above them**.
  `:=` sets a value; `==` *compares* with an attribute of the request, and no request carries a
  `Cleartext-Password`.
- The accounting is written by the module `detail` in
  `/var/log/freeradius/radacct/<client address>/detail-<date>`.
- `freeradius -XC` checks the configuration; `systemctl stop freeradius; freeradius -X` runs the server
  in the foreground and shows how each request is handled.
- FreeRADIUS 3.2 writes a loud warning (*BlastRADIUS*) at each request of `pppd`, whose RADIUS client
  sends no `Message-Authenticator`. It is right on a real network, and changes nothing here.

**pppd as a RADIUS client**: two plugins in the options of the server.

```
plugin radius.so
plugin radattr.so
```

`radius.so` sends the authentication and the accounting to the servers named in
`/etc/radiusclient/radiusclient.conf` (lines `authserver <address>:1812` and
`acctserver <address>:1813`), with the secret of each server in `/etc/radiusclient/servers`
(`<address> <secret>` per line). The accounts of `chap-secrets` are then no longer used.
`radattr.so` writes the attributes of the `Access-Accept` to `/var/run/radattr.<interface>`, one
`Name value` per line.
""")
            + info_subtitle(tr("IPv6 for a subscriber: prefix delegation"), tag="pd")
            + tr("""
In IPv6 a subscriber gets no single address: the operator gives the box a whole **prefix**, typically a
/56 (256 networks of /64), with DHCPv6 **prefix delegation** (RFC 8415). Two prefixes must not be
confused: the /64 of the *line* between the BNG and the box, and the prefix *delegated* to the box for
the networks behind it.

- The box (the *requesting router*) sends a `SOLICIT` with an `IA_PD` option; the server answers
  `ADVERTISE`, then `REQUEST` and `REPLY` as for an address. The client is known by its **DUID**, not by
  its MAC address.
- The BNG must **route** the delegated prefix to the box; the DHCPv6 server only hands it out.
- The box cuts /64 networks out of the prefix, puts one on each LAN and announces it with router
  advertisements: the machines of the LAN configure themselves (SLAAC).

**Kea** (`/etc/kea/kea-dhcp6.conf`, a JSON file; unit `kea-dhcp6-server`):

```
{ "Dhcp6": {
    "interfaces-config": { "interfaces": [ "eth1" ] },
    "lease-database": { "type": "memfile" },
    "preferred-lifetime": 3000, "valid-lifetime": 4000,
    "subnet6": [ {
        "id": 1, "subnet": "2001:db8:0:1::/64", "interface": "eth1",
        "pd-pools": [ { "prefix": "2001:db8:100::", "prefix-len": 40, "delegated-len": 56 } ],
        "reservations": [ { "duid": "00:03:00:01:02:00:5e:10:00:01",
                            "prefixes": [ "2001:db8:1ff:ff00::/56" ] } ]
    } ]
} }
```

`subnet` is the prefix of the line, `pd-pools` the pool the delegated prefixes are cut from
(`delegated-len` bits each), `reservations` gives a client always the same prefix. `kea-dhcp6 -t <file>`
checks the file, the leases are in `/var/lib/kea/kea-leases6.csv`, the log in
`journalctl -u kea-dhcp6-server`.

**The box**: `dhcp6c` (package `wide-dhcpv6-client`, `/etc/wide-dhcpv6/dhcp6c.conf`; the interface it
runs on is `INTERFACES` in `/etc/default/wide-dhcpv6-client`, the unit `wide-dhcpv6-client`):

```
interface eth0 {
    send ia-pd 0;
};
id-assoc pd 0 {
    prefix-interface eth1 {
        sla-id 1;
        sla-len 8;
    };
};
```

It asks for a prefix on `eth0` and gives `eth1` the /64 number `sla-id` of it. `sla-len` is what must be
added to the length of the delegated prefix to reach 64: 8 for a /56. With the prefix
`2001:db8:1ff:ff00::/56` and `sla-id 1`, `eth1` gets an address in `2001:db8:1ff:ff01::/64`.

**radvd** (`/etc/radvd.conf`, unit `radvd`) announces the prefix an interface holds without naming it:

```
interface eth1 {
    AdvSendAdvert on;
    MaxRtrAdvInterval 10;
    prefix ::/64 { };
};
```

A machine asks for an advertisement only when its interface comes up; after that it waits for the next
periodic one (up to `MaxRtrAdvInterval`, 600 seconds by default). `rdisc6 eth0` asks for one,
`ip -6 addr` and `ip -6 route` show the result.
""")
            + info_subtitle(tr("Carrier-grade NAT"), tag="cgnat")
            + tr("""
An operator has fewer public IPv4 addresses than subscribers. With **CGNAT** the subscribers get
addresses of the *shared address space* `100.64.0.0/10` (RFC 6598, reserved for this), and a translator
of the operator maps many of them onto one public address. The 65536 ports of that address are what is
shared.

- **Port blocks**: each subscriber gets a range of ports of one public address. A subscriber cannot
  exhaust the ports of the others, and one line identifies them: (public address, block).
- **Deterministic NAT**: the block is *computed* from the address of the subscriber. Nothing has to be
  logged for the translation itself: the plan answers. Example: blocks of 2048 ports starting at 1024;
  subscriber number 3 (the third address of the access network, `100.64.0.3`) uses ports
  1024 + 2 × 2048 = 5120 to 7167. One public address then serves (65536 − 1024) div 2048 = 31
  subscribers.
- **What an abuse report must hold**: the public address, the **source port** and the **time**. The port
  gives the block, hence the address of the subscriber; the session log (RADIUS accounting, DHCP
  leases) says who held that address *at that time*. Without the port, a report names every
  subscriber of the public address.

With nftables, a map from the subscriber address to a public address and a port range:

```
table ip cgnat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "eth0" meta l4proto { tcp, udp } snat ip to ip saddr map {
            100.64.0.1 : 203.0.113.7 . 1024-3071,
            100.64.0.2 : 203.0.113.7 . 3072-5119
        }
        oifname "eth0" ip saddr 100.64.0.0/24 snat to 203.0.113.7
    }
}
```

The first rule translates TCP and UDP inside the block; the second one catches what has no port
(ICMP). Nobody types hundreds of entries: a shell loop writes the file, `nft -f` loads it.
`conntrack -L` lists the translations in use.
""")
            + info_subtitle(tr("A rate per subscriber"), tag="shaping")
            + tr("""
The plan a subscriber pays for is enforced on the BNG, per session, and comes from RADIUS so that the
BNG holds no subscriber data.

- When a session comes up, `pppd` runs `/etc/ppp/ip-up`, which on Debian runs every executable of
  `/etc/ppp/ip-up.d/` (`run-parts`: a file whose name holds a dot, such as `shape.sh`, is skipped).
  The scripts see `PPP_IFACE` (the interface, `ppp3`), `PPP_LOCAL`, `PPP_REMOTE` (the address of the
  subscriber). The file `/var/run/radattr.$PPP_IFACE` of the plugin `radattr.so` is already there.
- **Download** is what the BNG *sends* into the session: a queue on the interface shapes it.

```
tc qdisc replace dev ppp3 root tbf rate 50000kbit burst 32kb latency 50ms
```

- **Upload** is what the BNG *receives* from the session: nothing can be queued there, the excess is
  dropped by a policer on the ingress hook.

```
tc qdisc replace dev ppp3 handle ffff: ingress
tc filter replace dev ppp3 parent ffff: protocol ip prio 1 u32 match u32 0 0 \\
    police rate 10000kbit burst 64kb drop flowid :1
```

`tc -s qdisc show dev ppp3` and `tc -s filter show dev ppp3 parent ffff:` show the rules and their
counters. To measure from a subscriber: `iperf3 -c <server>` (upload) and `iperf3 -c <server> -R`
(download).
""")
            + info_subtitle(tr("IPoE and DHCP option 82"), tag="ipoe")
            + tr("""
With IPoE there is no session and no login: the box is a DHCP client. The operator must still know
*which line* asks. The access node, which relays DHCP to the server, writes it in the request:
**option 82**, the relay agent information (RFC 3046), whose sub-option *circuit-id* names the port
the request came in by. The server answers through the relay, which removes the option and sends the
answer out of the same port. A subscriber cannot forge it: the relay writes it, on the operator's side.

- **The relay**, ISC `dhcrelay`: `dhcrelay -a -i eth0 -i eth1 -i eth2 192.0.2.53` listens on the listed
  interfaces (the lines **and** the one towards the server) and relays to the server; `-a` appends
  option 82, with the name of the incoming interface as circuit-id.
- **The server**, ISC `dhcpd` (`/etc/dhcp/dhcpd.conf`, the interface in `INTERFACESv4` of
  `/etc/default/isc-dhcp-server`, unit `isc-dhcp-server`; while `INTERFACESv4` is empty the unit also
  starts a DHCPv6 server and ends as `failed` when that one has no configuration): a **class** per
  line, and pools reserved for a class.

```
class "line-7" { match if option agent.circuit-id = "eth0"; }
subnet 192.0.2.0 netmask 255.255.255.0 { }
subnet 198.51.100.0 netmask 255.255.255.0 {
    option routers 198.51.100.1;
    pool { allow members of "line-7"; range 198.51.100.16 198.51.100.30; }
}
```

  The server must have a `subnet` declaration for the network of its own interface (empty here), and one
  for the network of the relay address the requests carry. `dhcpd -t` checks the file; a lease in
  `/var/lib/dhcp/dhcpd.leases` records the circuit-id it was given for.
""")
            + info_subtitle(tr("Troubleshooting a line"), tag="method")
            + tr("""
A session is built in steps, and each step that fails has its own symptom. Find the first step that
fails; what comes after it cannot work.

| step | symptom when it fails | where to look |
|------|-----------------------|---------------|
| discovery | `Timeout waiting for PADO packets` | the interface of the peer file, `pppoe-discovery`, is `pppoe-server` running on the line? |
| LCP | `LCP terminated by peer (peer refused to authenticate)` | the methods each end asks for or refuses; a client with no line for its `user` in `chap-secrets` gives the same message |
| authentication | `CHAP authentication failed` | the login and password of the client; on the server `chap-secrets`, or the RADIUS entry (`freeradius -X` says why) |
| IPCP | no address | the pool, `Framed-IP-Address` |
| routing, filtering | the session is up and nothing answers | on the BNG: `ip route get`, `ip rule`, `nft list ruleset`, `tc qdisc`, the scripts of `/etc/ppp/ip-up.d` |
| MTU | small pages load, large downloads hang | the MSS clamp: which hook, which interface, which value, which packets |

Compare with the reference: what the customer database says (login, password, address) against what
each machine holds. Change one thing at a time, and dial again after a change on the client: `pppd`
reads its options when it starts.
""")
        )

    # --- helpers --------------------------------------------------------------------------------

    def _nc(self, machine: str, entries) -> None:
        set_net_config_entry(net_scheme=self, machine_name=machine, nc_entry=entries)

    def _nft_file(self, machine: str, path: str, content: str, step: int = 1) -> None:
        """Write an nftables file and load it."""
        self.cmd(machine, "mkdir -p /etc/nftables.d", step=step)
        self.file(machine, path, content, step=step)
        self.cmd(machine, f"nft -f {path}", step=step)

    def _masquerade(self, machine: str) -> None:
        self._nft_file(machine, NAT_NFT, "table ip sre_nat\ndelete table ip sre_nat\ntable ip sre_nat {\n"
                       "    chain postrouting {\n        type nat hook postrouting priority srcnat; policy accept;\n"
                       "        oifname \"ppp0\" masquerade\n    }\n}\n")

    def _radius(self, machine: str, client, secret: str, entries: str, step: int = 1) -> None:
        """A fresh FreeRADIUS: one client, the given entries above those of the package, restarted."""
        self.cmd(machine, WAIT_FOR_SYSTEMD_CMD, step=step)
        self.cmd(machine, reset_cmd(), step=step)
        self.append_to_file(machine, CLIENTS_FILE, render_client("bng", str(client.ip), secret), step=step)
        self.file(machine, "/root/users.new", entries, permissions=0o600, step=step)
        self.cmd(machine, f"cat /root/users.new {PRISTINE_DIR}/3.0/mods-config/files/authorize > {USERS_FILE}; "
                          f"chown freerad:freerad {USERS_FILE}; chmod 640 {USERS_FILE}; rm -f /root/users.new",
                 step=step)
        self.cmd(machine, restart_cmd(), step=step)

    def _pppoe_server(self, site: int, radius=None, secret: str = "", radattr: bool = False,
                      accounts=(), step: int = 1) -> None:
        """The access concentrator of a site, with its accounts in chap-secrets or in RADIUS."""
        d, m = self.data, f"bng{site}"
        self.cmd(m, WAIT_FOR_SYSTEMD_CMD, step=step)
        self.file(m, PPPOE_SERVER_OPTIONS, render_pppoe_server_options(radius=radius is not None, radattr=radattr),
                  step=step)
        if radius is not None:
            self.cmd(m, radiusclient_server_cmd(radius), step=step)
            self.file(m, RADIUSCLIENT_SERVERS, render_radiusclient_servers(radius, secret), permissions=0o600,
                      step=step)
        else:
            self.file(m, CHAP_SECRETS, render_secrets(accounts), permissions=0o600, step=step)
        self.cmd(m, pppoe_server_restart_cmd("eth1", getattr(d.ips, f"bng{site}_ppp"), d.pool_first(site),
                                             PPP_COUNT, m), step=step)

    def _p6_entries(self, faults: bool) -> str:
        """The three subscribers of radius6, as the colleague left them or as they should be."""
        d = self.data
        radius_fault = d.p6_radius_fault if faults else None
        wrong_address = faults and d.p6_bng_fault == "wrong_address"
        y_address = self.data.nets.old6[d.p6_parts[2]] if wrong_address else d.fixed(6, d.p6_parts[2])
        return (radius_fault_entry(None, d.p6_logins[0], d.p6_passwords[0], d.fixed(6, d.p6_parts[0]), "")
                + radius_fault_entry(radius_fault, d.p6_logins[1], d.p6_passwords[1], d.fixed(6, d.p6_parts[1]),
                                     d.p6_wrong_passwords[1])
                + radius_fault_entry(None, d.p6_logins[2], d.p6_passwords[2], y_address, ""))

    # --- states ---------------------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        # the core: www and its routes to every site
        self._nc("www", [([d.ips.www, d.ips6.www], [
            (d.nets.pool1, d.ips.bng1_core), (d.nets.pool2, d.ips.bng2_core),
            (d.ips.cgn4_public.network, d.ips.cgn4_core), (d.nets.pool5, d.ips.bng5_core),
            (d.nets.pool6, d.ips.bng6_core), (d.nets.subs7, d.ips.bng7_core),
            (d.nets6.line3, d.ips6.bng3_core), (d.nets6.pd_pool, d.ips6.bng3_core)])])
        set_ip_forward(self, "www", False)
        set_ipv6_forward(self, "www", False)
        self.cmd("www", "mkdir -p /etc/sre-www")
        self.file("www", WWW_NGINX_CONF, render_www_nginx())
        self.file("www", "/etc/sre-www/blackhole.nft", render_pmtu_blackhole())
        self.cmd("www", "nft -f /etc/sre-www/blackhole.nft")
        self.cmd("www", www_start_cmd())
        install_echo_server(self, "www", name="www", ports=(80, 8080), udp_ports=(530,))

        # site 1: nothing of PPPoE; cpe1 masquerades what leaves by the session it does not have yet
        self._nc("bng1", [([d.ips.bng1_core], []), ([], [])])
        self._nc("cpe1", [([], []), ([d.ips.cpe1_lan], [])])
        self._nc("pc1", [([d.ips.pc1], [(DEFAULT4, d.ips.cpe1_lan)])])
        self._masquerade("cpe1")
        # site 2
        self._nc("bng2", [([d.ips.bng2_core], []), ([], []), ([d.ips.bng2_mgmt], [])])
        self._nc("radius2", [([d.ips.radius2], [(DEFAULT4, d.ips.bng2_mgmt)])])
        # site 3: IPv6 on the line (static), the DUID of the box
        self._nc("bng3", [([d.ips.bng3_core, d.ips6.bng3_core], []), ([d.ips6.bng3_line], [])])
        self._nc("cpe3", [([d.ips6.cpe3_line], [(DEFAULT6, d.ips6.bng3_line)]), ([], [])])
        self._nc("pc3", [([], [])])
        self._nc("sub3", [([], [])])
        set_ipv6_forward(self, "bng3", True)
        set_ipv6_forward(self, "cpe3", True)
        set_ipv6_forward(self, "pc3", False)
        set_slaac_client(self, "pc3", ["eth0"])
        self.cmd("cpe3", duid_file_cmd(d.p3_duid))
        install_ipv6_probe(self, "sub3")
        # site 4: the public address on cgn4, the session log of a past day
        self._nc("cgn4", [([d.ips.cgn4_core], []), ([d.ips.cgn4_access], [])])
        self.cmd("cgn4", f"ip addr add {d.ips.cgn4_public} dev lo")
        self.cmd("cgn4", "mkdir -p /var/log/cgn /etc/nftables.d")
        self.file("cgn4", CGN_LOG, render_line_sessions(d.sessions(), d.nets.access4))
        for m in ("sub4a", "sub4b", "sub4c"):
            self._nc(m, [([getattr(d.ips, m)], [(DEFAULT4, d.ips.cgn4_access)])])
        # site 5: the RADIUS server of another team (hidden), with the plans
        self._nc("bng5", [([d.ips.bng5_core], []), ([], []), ([d.ips.bng5_mgmt], [])])
        self._nc("radius5", [([d.ips.radius5], [(DEFAULT4, d.ips.bng5_mgmt)])])
        self._radius("radius5", d.ips.bng5_mgmt, d.p5_secret, "".join(
            radius_fault_entry(None, d.p5_logins[n], d.p5_passwords[n], d.fixed(5, d.p5_parts[n]), "",
                               plan=d.plan(n)) for n in range(3)), step=2)
        # site 6: a whole chain, with one fault per ticket
        self._nc("bng6", [([d.ips.bng6_core], []), ([], []), ([d.ips.bng6_mgmt], [])])
        self._nc("radius6", [([d.ips.radius6], [(DEFAULT4, d.ips.bng6_mgmt)])])
        self._nc("cpe6", [([], []), ([d.ips.cpe6_lan], [])])
        self._nc("pc6", [([d.ips.pc6], [(DEFAULT4, d.ips.cpe6_lan)])])
        self._masquerade("cpe6")
        self._radius("radius6", d.ips.bng6_mgmt, d.p6_secret, self._p6_entries(faults=True), step=2)
        self._pppoe_server(6, radius=d.ips.radius6, secret=d.p6_secret, step=2)
        commands, files = bng_fault(d.p6_bng_fault, d.fixed(6, d.p6_parts[2]))
        for path, content in files.items():
            self.file("bng6", path, content, permissions=0o755, step=2)
        for command in commands:
            self.cmd("bng6", command, step=2)
        peer, secrets = cpe_fault_files(d.p6_cpe_fault, "eth0", "eth1", d.p6_logins[0], d.p6_passwords[0],
                                        d.p6_wrong_passwords[0])
        self.file("cpe6", f"{PEERS_DIR}/{PEER_NAME}", peer, step=2)
        self.file("cpe6", CHAP_SECRETS, secrets, permissions=0o600, step=2)
        mss = render_mss_fault(d.p6_mss_fault, line="eth0", port=WWW_PORTS[0])
        if mss:
            self._nft_file("cpe6", MSS_NFT, mss, step=2)
        self.cmd("cpe6", WAIT_FOR_SYSTEMD_CMD, step=3)
        self.cmd("cpe6", f"pon {PEER_NAME}", step=3)
        # site 7: the access node has the gateway address on both lines and the route of each range
        self._nc("an7", [([d.ips.an7_gateway], []), ([d.ips.an7_gateway], []),
                         ([d.ips.an7_up], [(DEFAULT4, d.ips.bng7_up)])])
        self.cmd("an7", f"ip route replace {d.nets.line7a} dev eth0")
        self.cmd("an7", f"ip route replace {d.nets.line7b} dev eth1")
        self._nc("bng7", [([d.ips.bng7_core], []), ([d.ips.bng7_up], [(d.nets.subs7, d.ips.an7_up)])])
        self._nc("home7", [([], [])])
        self._nc("sub7", [([], []), ([], [])])
        install_dhcp_probe(self, "sub7")
        # the routers, the lines without address, the tools
        for m in ("bng1", "cpe1", "bng2", "cgn4", "bng5", "bng6", "cpe6", "an7", "bng7"):
            set_ip_forward(self, m, True)
        for m in ("sub1", "test2", "sub2", "test5", "sub5", "test6", "sub6"):
            self._nc(m, [([], [])])
        for m in ("sub1", "sub2", "sub5", "sub6"):
            install_pppoe_probe(self, m)
        for m in ("test2", "test5", "test6"):
            install_pppoe_probe(self, m, dial_tool=True)

    def _solve_part1(self):
        d = self.data
        self._pppoe_server(1, accounts=list(zip(d.p1_logins, d.p1_passwords)))
        self.file("cpe1", f"{PEERS_DIR}/{PEER_NAME}", render_peer("eth0", d.p1_logins[0]), step=2)
        self.file("cpe1", CHAP_SECRETS, render_secrets([(d.p1_logins[0], d.p1_passwords[0])]), permissions=0o600,
                  step=2)
        self._nft_file("cpe1", MSS_NFT, render_mss_clamp(), step=2)
        self.cmd("cpe1", redial_cmd(), step=2)
        self.cmd("cpe1", wait_ppp_cmd(), step=2)

    def _solve_part2(self):
        d = self.data
        self._radius("radius2", d.ips.bng2_mgmt, d.p2_secret, "".join(
            radius_fault_entry(None, d.p2_logins[n], d.p2_passwords[n], d.fixed(2, d.p2_parts[n]), "")
            for n in range(2)))
        self._pppoe_server(2, radius=d.ips.radius2, secret=d.p2_secret)

    def _solve_part3(self):
        d = self.data
        self.cmd("bng3", WAIT_FOR_SYSTEMD_CMD)
        self.file("bng3", KEA_CONF, render_kea_dhcp6("eth1", d.nets6.line3, d.nets6.pd_pool,
                                                     reservations=[(d.p3_duid, d.nets6.reserved)]))
        self.cmd("bng3", f"systemctl restart {KEA_UNIT}; sleep 2")
        self.cmd("bng3", f"ip -6 route replace {d.nets6.reserved} via {d.ips6.cpe3_line.ip}")
        self.cmd("cpe3", WAIT_FOR_SYSTEMD_CMD, step=2)
        self.file("cpe3", DHCP6C_CONF, render_dhcp6c_conf("eth0", "eth1", d.p3_sla_id), step=2)
        self.cmd("cpe3", dhcp6c_interface_cmd("eth0"), step=2)
        self.cmd("cpe3", f"systemctl restart {DHCP6C_UNIT}", step=2)
        self.file("cpe3", "/etc/radvd.conf", render_radvd_delegated("eth1"), step=2)
        self.cmd("cpe3", "i=0; while ! ip -6 -o addr show dev eth1 scope global | grep -q inet6 && [ $i -lt 30 ]; "
                         "do sleep 0.5; i=$((i+1)); done; systemctl restart radvd", step=2)
        self.cmd("pc3", "i=0; while ! ip -6 -o addr show dev eth0 scope global | grep -q inet6 && [ $i -lt 40 ]; "
                        "do sleep 0.5; i=$((i+1)); done; sleep 2; true", step=3)

    def _solve_part4(self):
        self.file("cgn4", CGN_SCRIPT, cgnat_script(self.data), permissions=0o755)
        self.cmd("cgn4", CGN_SCRIPT)

    def _solve_part5(self):
        d = self.data
        self.file("bng5", SHAPING_SCRIPT, render_shaping_script(), permissions=0o755)
        self._pppoe_server(5, radius=d.ips.radius5, secret=d.p5_secret, radattr=True)

    def _solve_part6(self):
        d = self.data
        self._radius("radius6", d.ips.bng6_mgmt, d.p6_secret, self._p6_entries(faults=False))
        self.cmd("bng6", bng_fault_clear_cmd(d.fixed(6, d.p6_parts[2])))
        self.file("cpe6", f"{PEERS_DIR}/{PEER_NAME}", render_peer("eth0", d.p6_logins[0]), step=2)
        self.file("cpe6", CHAP_SECRETS, render_secrets([(d.p6_logins[0], d.p6_passwords[0])]), permissions=0o600,
                  step=2)
        self._nft_file("cpe6", MSS_NFT, render_mss_clamp(), step=2)
        self.cmd("cpe6", redial_cmd(), step=2)
        self.cmd("cpe6", wait_ppp_cmd(), step=2)

    def _dhcpd_conf(self) -> str:
        d = self.data
        return render_dhcpd_option82(d.nets.up7, d.nets.subs7, d.ips.an7_gateway.ip,
                                     [("line-a", "eth0", *d.line_range(0)), ("line-b", "eth1", *d.line_range(1))])

    def _solve_bonus(self):
        d = self.data
        self.cmd("bng7", WAIT_FOR_SYSTEMD_CMD)
        self.file("bng7", "/etc/dhcp/dhcpd.conf", self._dhcpd_conf())
        self.cmd("bng7", "sed -i 's/^INTERFACESv4=.*/INTERFACESv4=\"eth1\"/' /etc/default/isc-dhcp-server")
        self.cmd("bng7", "systemctl restart isc-dhcp-server; sleep 1")
        self.cmd("an7", f"pkill -x dhcrelay; sleep 0.5; {dhcrelay_option82_cmd(d.ips.bng7_up.ip, ['eth0', 'eth1'], 'eth2')}")
        self.cmd("home7", "dhclient -r eth0 2>/dev/null; timeout 20 dhclient -1 eth0; true", step=2)

    @sre_state(user_allowed=False, description=tr(
        "Part 1: solution (PPPoE server of bng1, the session and the MSS clamp of cpe1)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr(
        "Part 2: solution (the subscribers of radius2, bng2 authenticating and accounting by RADIUS)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr(
        "Part 3: solution (Kea and the route on bng3, dhcp6c and radvd on cpe3)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr(
        "Part 4: solution (the port blocks of cgn4, the form)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr(
        "Part 5: solution (bng5: PPPoE by RADIUS and the shaping script)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr(
        "Part 6: solution (the four faults of site 6 repaired)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr(
        "Bonus: solution (the relay of an7 with option 82, the pools of bng7, the lease of home7)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr(
        "Reference solution: every part and the bonus, the form filled."))
    def final(self):
        """Every grade element at its maximum, bonus included (the form through cheat_answers)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def heredoc(path: str, content: str) -> str:
    """The shell lines that write *content* to *path* (for the solutions shown to the instructor)."""
    return f"cat > {path} <<'EOF'\n{content}EOF\n"


def ipv4_addresses(output: str) -> list:
    """The IPv4 addresses of the output of ``ip -j -4 addr show``."""
    try:
        entries = json.loads(output or "")
    except ValueError:
        return []
    found = []
    for entry in entries if isinstance(entries, list) else []:
        for info in (entry.get("addr_info") or []) if isinstance(entry, dict) else []:
            try:
                found.append(IPv4Address(info.get("local")))
            except ValueError:
                continue
    return found


def plain_host(output: str) -> bool:
    """Whether a PC kept an MTU of 1500 and plain routes (the output of ``PC_CHECK_CMD``): lowering the
    MTU or the MSS on the PC hides the problem the operator has to solve."""
    lines = (output or "").splitlines()
    return bool(lines) and lines[0].strip() == "1500" and "advmss" not in output and " mtu " not in output


PC_CHECK_CMD = "cat /sys/class/net/eth0/mtu; ip route show"


def pings(grade: Grade0, machine: str, address) -> bool:
    """Whether *machine* gets an answer to a ping of *address* (IPv4 or IPv6)."""
    out, _ = grade.test(machine, f"ping -n -c 2 -W 2 {address}", timeout=10, allow_error=True)
    return "bytes from" in out


class Grade(Grade0):
    def grade(self):
        d = self.get_data()
        www, www6 = d.ips.www.ip, d.ips6.www.ip
        public = d.ips.cgn4_public.ip
        pool, reserved, lan3 = d.nets6.pd_pool, d.nets6.reserved, d.nets6.lan3
        fixed2 = [d.fixed(2, part) for part in d.p2_parts]
        fixed5 = [d.fixed(5, part) for part in d.p5_parts]
        fixed6 = [d.fixed(6, part) for part in d.p6_parts]
        capacity = cgn_capacity(d.p4_block)
        ranges = [d.line_range(0), d.line_range(1)]
        gateway = d.ips.an7_gateway.ip

        # ----- every test is registered on every pass; the results are combined below -----
        # part 1
        cpe1_links = get_ppp_links(self, "cpe1")
        cpe1_ping = pings(self, "cpe1", www)
        pc1_check, _ = self.test("pc1", PC_CHECK_CMD, allow_error=True)
        pc1_echo = get_http_echo(self, "pc1", www, timeout=4)
        pc1_big, _ = self.test("pc1", download_cmd(www, WWW_PORTS[0]), timeout=15, allow_error=True)
        run1 = pppoe_probe(self, "sub1", pppoe_probe_spec([
            pppoe_dial("good", d.p1_logins[1], d.p1_passwords[1]),
            pppoe_dial("badpw", d.p1_logins[1], "x" + d.p1_passwords[1]),
            pppoe_dial("pap", d.p1_logins[1], d.p1_passwords[1], auth="pap")]))
        # part 2
        run2 = pppoe_probe(self, "sub2", pppoe_probe_spec([
            pppoe_dial("first", d.p2_logins[0], d.p2_passwords[0], checks=[echo_check("echo", www)]),
            pppoe_dial("second", d.p2_logins[1], d.p2_passwords[1], checks=[echo_check("echo", www)]),
            pppoe_dial("badpw", d.p2_logins[0], "x" + d.p2_passwords[0]),
            pppoe_dial("unknown", d.p2_unknown, d.p2_passwords[0])]))
        records2 = get_detail_records(self, "radius2", step=2)
        # part 3
        _, replies3 = ipv6_probe(self, "sub3", ipv6_probe_spec("eth0", rs=False, wait=4.0, queries=[
            dhcp6_query("pd", duid=d.p3_probe_duid, ia_pd=True, ia_na=False)]))
        leases_out, _ = self.test("bng3", kea_leases_cmd(), allow_error=True)
        cpe3_addrs = get_ip6_addrs(self, "cpe3", dev="eth1")
        pc3_addrs = get_ip6_addrs(self, "pc3", dev="eth0")
        pc3_ping = pings(self, "pc3", www6)
        # part 4
        subs4 = ("sub4a", "sub4b", "sub4c")
        bursts = {m: get_http_echo_burst(self, m, www, count=BURST) for m in subs4}
        udps = {m: get_udp_echo(self, m, www) for m in subs4}
        sub4a_ping = pings(self, "sub4a", www)
        # part 5
        run5 = pppoe_probe(self, "sub5", pppoe_probe_spec([
            pppoe_dial(name, d.p5_logins[n], d.p5_passwords[n], checks=[
                iperf3_check("down", www, WWW_IPERF_PORTS[1], reverse=True, udp=False),
                iperf3_check("up", www, WWW_IPERF_PORTS[1], kbit=UPLOAD_FACTOR * d.p5_ups[n])])
            for name, n in (("first", 1), ("second", 2))]), timeout=90)
        # part 6
        cpe6_links = get_ppp_links(self, "cpe6")
        cpe6_ping = pings(self, "cpe6", www)
        run6 = pppoe_probe(self, "sub6", pppoe_probe_spec([
            pppoe_dial("x", d.p6_logins[1], d.p6_passwords[1]),
            pppoe_dial("y", d.p6_logins[2], d.p6_passwords[2], checks=[echo_check("echo", www)])]))
        pc6_check, _ = self.test("pc6", PC_CHECK_CMD, allow_error=True)
        pc6_big = [self.test("pc6", download_cmd(www, port), timeout=15, allow_error=True)[0] for port in WWW_PORTS]
        # bonus
        replies7 = dhcp_probe(self, "sub7", {"wait": 2.5, "late_wait": 1.5, "interfaces": {
            "eth0": [dhcp_probe_query("a", PROBE_MACS[0]), dhcp_probe_query("a2", PROBE_MACS[1])],
            "eth1": [dhcp_probe_query("b", PROBE_MACS[0]), dhcp_probe_query("b2", PROBE_MACS[2])]}})
        home7_out, _ = self.test("home7", "ip -j -4 addr show dev eth0", allow_error=True)
        home7_ping = pings(self, "home7", www)

        # ----- the session sheet -----
        self.question_dummy(
            title=tr("How this lab works"),
            hash="5d0c2f7a91e4b386",
            description=tr("""
Read the **Informations** tab first. You run the access network of a small operator: seven sites
around one server, `www`. Each site is one part of the lab; the parts are independent and can be done in
any order. The values below are those of **your** project.

**The server `www`** ({www}, IPv6 `{www6}`) stands for the Internet. You cannot log into it. It offers:

| service | how to ask |
|---------|------------|
| a page that says from which address and port it was asked | `curl http://{www}/` |
| a large file | `curl -m 8 -o /dev/null http://{www}:8000/big.bin` (also on port 8001, and over IPv6) |
| an `iperf3` server | `iperf3 -c {www}` |

**The sites.** Every BNG reaches `www` through its `eth0`; the lines carry no IP address.

| site | part | machines | what is there at the start |
|------|------|----------|----------------------------|
| 1 | PPPoE | `bng1`, `cpe1`, `pc1` | the addresses; `cpe1` masquerades what leaves by `ppp0` |
| 2 | RADIUS | `bng2`, `radius2`, `test2` | the addresses; FreeRADIUS installed, not started |
| 3 | IPv6 prefix delegation | `bng3`, `cpe3`, `pc3` | the IPv6 addresses of the line |
| 4 | CGNAT | `cgn4`, `sub4a`, `sub4b` | the addresses, the public address, a session log |
| 5 | a rate per subscriber | `bng5`, `test5` | the addresses; a RADIUS server you cannot log into |
| 6 | troubleshooting | `bng6`, `radius6`, `cpe6`, `pc6`, `test6` | everything, with four faults |
| 7 | bonus: IPoE and option 82 | `an7`, `bng7`, `home7` | the addresses and the routes |

Each site also has subscribers you cannot see: at each evaluation they dial, ask for a prefix or for an
address, and try to reach `www`. That is how your work is checked: by what a subscriber gets.

**Tools.** `test2`, `test5` and `test6` have the command `pppoe-dial LOGIN PASSWORD`: it opens a PPPoE
session in the foreground, shows what `pppd` says, and hangs up on Ctrl-C (`--pap` asks for PAP,
`--interface ethN` picks the line). A session left open keeps its address: **hang up before an
evaluation**, or the subscriber of the grader that uses the same account is not routed.

What you configure is not kept across a restart of the machines; nothing asks for it.
""").format(www=www, www6=www6)
            + instructor(tr("""
**For the instructor.** The states `solve_part1` … `solve_part6` and `solve_bonus` apply the reference
solution of one part, `final` applies them all (the form of part 4 is filled by its cheat answers).
Every part is graded by behaviour: the hidden machines `sub1`, `sub2`, `sub5`, `sub6` dial PPPoE
sessions (`/usr/local/sbin/pppoe_probe.py`), `sub3` asks for a prefix, `sub4c` is a third CGNAT
subscriber, `sub7` asks for DHCP leases on both lines; `radius5` is the RADIUS server of site 5.
An evaluation takes about half a minute (the rate measures of part 5). The faults drawn for site 6:
box `{cpe_fault}`, RADIUS entry `{radius_fault}`, BNG `{bng_fault}`, MSS `{mss_fault}`.
""").format(cpe_fault=d.p6_cpe_fault, radius_fault=d.p6_radius_fault, bng_fault=d.p6_bng_fault,
            mss_fault=d.p6_mss_fault)),
        )

        # ----- part 1: PPPoE -----
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — PPPoE: the server, the box, the MSS"))
        server1 = pppoe_server_cmd("eth1", d.ips.bng1_ppp, d.pool_first(1), PPP_COUNT, "bng1")
        self.question_dummy(
            section=self.section(0),
            title=tr("Part 1 — A PPPoE line"),
            hash="b7e3a41c06d92f58",
            description=tr("""
Sections @@ref:pppoe@@, @@ref:auth@@ and @@ref:mtu@@.

Site 1: the line `line1` joins `bng1` (`eth1`) and the box `cpe1` (`eth0`). `pc1` ({pc1}) is behind
`cpe1` ({cpe1_lan}), which already masquerades what leaves by `ppp0` (table `ip sre_nat`: keep it).
Nothing of PPPoE is configured.

1. On `bng1`, run a PPPoE server on `eth1`: CHAP required, MTU and MRU of 1492, its own address
   `{local}`, the subscribers numbered from `{first}`, {count} sessions. Two accounts:

| login | password | |
|-------|----------|---|
| `{login}` | `{password}` | the box `cpe1` |
| `{login2}` | `{password2}` | another subscriber of the line |

2. On `cpe1`, write a peer `isp` that dials on `eth0` with the first account, takes its default route
   from the session and dials again by itself when the session drops. Start it: `ping {www}` must
   answer from `cpe1`.
3. From `pc1`, `curl http://{www}/` now answers, but
   `curl -m 8 -o /dev/null http://{www}:8000/big.bin` hangs. Fix it on the operator's side or on the
   box: `pc1` is the customer's machine and keeps its MTU of 1500.

Checked: the session of `cpe1`; a subscriber of the same line that dials with the second account, with
a wrong password and with PAP; the page and the large file from `pc1`.
""").format(pc1=d.ips.pc1.ip, cpe1_lan=d.ips.cpe1_lan.ip, local=d.ips.bng1_ppp.ip, first=d.pool_first(1),
            count=PPP_COUNT, login=d.p1_logins[0], password=d.p1_passwords[0], login2=d.p1_logins[1],
            password2=d.p1_passwords[1], www=www)
            + hint(tr("""
**Hint 1.** The server is one command and two files (its options, the accounts): section @@ref:pppoe@@
and @@ref:auth@@. The box is a peer file, the secrets file and `pon`: section @@ref:pppoe@@. The
download that hangs is explained in section @@ref:mtu@@.
"""))
            + hint(tr("""
**Hint 2.**

- `pppoe-server` reads the options of its sessions in `/etc/ppp/pppoe-server-options`: the method it
  requires, `mtu` and `mru`. The accounts are lines of `/etc/ppp/chap-secrets`.
- On `cpe1`, the interface of the line follows `plugin pppoe.so` in `/etc/ppp/peers/isp`, and the
  password of the `user` is a line of `/etc/ppp/chap-secrets` of `cpe1`.
- `journalctl -t pppd -f` on either machine says where a session stops. `ip addr show ppp0` shows the
  two addresses and the MTU.
- The large file: the packets of `www` are too big for the session, and `www` never hears about it.
  Lower the MSS of the SYN segments that `cpe1` forwards into `ppp0`. Lowering the MTU of `pc1` is not
  an answer.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `bng1`: `require-chap`, `mtu 1492` and `mru 1492` in `/etc/ppp/pppoe-server-options`, one
line `"login" * "password" *` per account in `/etc/ppp/chap-secrets`, then

```
{server}
```

On `cpe1`, `/etc/ppp/peers/isp` holds `plugin pppoe.so`, `eth0`, `user "{login}"`, `noauth`,
`defaultroute`, `persist`, `maxfail 0`, `mtu 1492`, `mru 1492`; `/etc/ppp/chap-secrets` holds
`"{login}" * "{password}" *`; then `pon isp`. The clamp, in a new table loaded with `nft -f`:

```
table inet mss {{
    chain forward {{
        type filter hook forward priority mangle; policy accept;
        oifname "ppp0" tcp flags syn tcp option maxseg size set rt mtu
    }}
}}
```
""").format(server=server1, login=d.p1_logins[0], password=d.p1_passwords[0]), level=3)
            + instructor(tr("""
**Solution.** On `bng1`:

```
{bng1}{server}
```

On `cpe1`:

```
{cpe1}nft -f {mss_nft}
pon isp
```

The clamp may also be on `bng1`, with the value written (`iifname "ppp*" tcp flags syn tcp option maxseg
size set 1452` in a `forward` chain): there the route of the packet has an MTU of 1500, and `rt mtu`
would change nothing.
""").format(bng1=heredoc(PPPOE_SERVER_OPTIONS, render_pppoe_server_options())
            + heredoc(CHAP_SECRETS, render_secrets(list(zip(d.p1_logins, d.p1_passwords)))),
            server=server1,
            cpe1=heredoc(f"{PEERS_DIR}/{PEER_NAME}", render_peer("eth0", d.p1_logins[0]))
            + heredoc(CHAP_SECRETS, render_secrets([(d.p1_logins[0], d.p1_passwords[0])]))
            + "mkdir -p /etc/nftables.d\n" + heredoc(MSS_NFT, render_mss_clamp()),
            mss_nft=MSS_NFT)),
        )

        def in_pool1(address) -> bool:
            return address is not None and d.pool_first(1) <= address <= d.pool_last(1)

        cpe1_link = next((link for link in cpe1_links if link.up and link.local is not None), None)
        cpe1_session = (cpe1_link is not None and in_pool1(cpe1_link.local)
                        and cpe1_link.peer == d.ips.bng1_ppp.ip and cpe1_link.mtu == PPP_MTU)
        good1, badpw1, pap1 = run1.dial("good"), run1.dial("badpw"), run1.dial("pap")
        second_account = good1.up and in_pool1(good1.local)
        refusals1 = second_account and badpw1.connected and badpw1.auth_failed and pap1.refused
        pc1_web = bool(pc1_echo.get("client_ip"))
        pc1_download = downloaded(pc1_big) and plain_host(pc1_check)
        self.add_grade_element(title=no_tr("p1_cpe_session"), max_grade=4, grade_part=part1,
                               grade=4 * int(cpe1_session),
                               description=tr("cpe1: session up, an address of the pool, MTU 1492"))
        self.add_grade_element(title=no_tr("p1_cpe_route"), max_grade=2, grade_part=part1,
                               grade=2 * int(cpe1_link is not None and cpe1_ping),
                               description=tr("cpe1 reaches www through its session"))
        self.add_grade_element(title=no_tr("p1_second_account"), max_grade=3, grade_part=part1,
                               grade=3 * int(second_account),
                               description=tr("a subscriber of the line is accepted with the second account"))
        self.add_grade_element(title=no_tr("p1_refusals"), max_grade=3, grade_part=part1,
                               grade=3 * int(refusals1),
                               description=tr("a wrong password and PAP are refused"))
        self.add_grade_element(title=no_tr("p1_pc_web"), max_grade=2, grade_part=part1,
                               grade=2 * int(pc1_web), description=tr("pc1 gets the page of www"))
        self.add_grade_element(title=no_tr("p1_pc_download"), max_grade=4, grade_part=part1,
                               grade=4 * int(pc1_download),
                               description=tr("pc1 (MTU 1500) downloads the whole large file"))

        # ----- part 2: RADIUS -----
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — RADIUS: authentication, addresses, accounting"))
        server2 = pppoe_server_cmd("eth1", d.ips.bng2_ppp, d.pool_first(2), PPP_COUNT, "bng2")
        entries2 = "".join(radius_fault_entry(None, d.p2_logins[n], d.p2_passwords[n], fixed2[n], "")
                           for n in range(2))
        client2 = render_client("bng", str(d.ips.bng2_mgmt.ip), d.p2_secret)
        self.question_dummy(
            section=self.section(0),
            title=tr("Part 2 — Subscribers in RADIUS"),
            hash="2c94e0b6f1a3d875",
            description=tr("""
Section @@ref:radius@@.

Site 2: `bng2` has the line `line2` on `eth1` and a management network on `eth2` ({bng2_mgmt}), where
`radius2` ({radius2}) is. FreeRADIUS is installed on `radius2`, as the package leaves it, and is not
started. Nothing of PPPoE is configured on `bng2`. `test2` is a test line: `pppoe-dial LOGIN PASSWORD`.

1. On `radius2`: accept the requests of `bng2` with the secret `{secret}`, and create two subscribers,
   each with its password and the address it must always get:

| login | password | address |
|-------|----------|---------|
| `{login}` | `{password}` | `{address}` |
| `{login2}` | `{password2}` | `{address2}` |

2. On `bng2`: a PPPoE server on `eth1` as in part 1 (CHAP required, MTU and MRU of 1492, its own
   address `{local}`, a pool from `{first}`, {count} sessions), with **no account** on `bng2`: `pppd`
   asks `radius2`, and sends it the accounting of each session.
3. Dial from `test2` with each account, check the address you get and that `ping {www}` answers, hang
   up, then read the accounting of your session on `radius2`.

Checked: a subscriber of the line dials with each account, with a wrong password and with a login that
does not exist, and asks the page of `www`; the Start and Stop records of its session on `radius2`.
""").format(bng2_mgmt=d.ips.bng2_mgmt.ip, radius2=d.ips.radius2.ip, secret=d.p2_secret, login=d.p2_logins[0],
            password=d.p2_passwords[0], address=fixed2[0], login2=d.p2_logins[1], password2=d.p2_passwords[1],
            address2=fixed2[1], local=d.ips.bng2_ppp.ip, first=d.pool_first(2), count=PPP_COUNT, www=www)
            + hint(tr("""
**Hint 1.** Section @@ref:radius@@ names the two files of FreeRADIUS to change (who may ask, the
subscribers), the two plugins of `pppd` and the two files of its RADIUS client.
"""))
            + hint(tr("""
**Hint 2.**

- On `radius2`: a `client` block in `clients.conf`; the subscribers in `mods-config/files/authorize`,
  **above** the entries of the package (one of them matches every PPP request and ends the search).
  CHAP needs `Cleartext-Password`, set with `:=`; the address is the reply item `Framed-IP-Address`.
  `freeradius -XC` checks, `systemctl restart freeradius` starts it.
- On `bng2`: `plugin radius.so` in the options of the server; the address of `radius2` in the lines
  `authserver` and `acctserver` of `/etc/radiusclient/radiusclient.conf`; the secret in
  `/etc/radiusclient/servers`.
- A session refused: `journalctl -t pppd` on `bng2`, and on `radius2` stop the service and run
  `freeradius -X`, which shows each request and why it is rejected.
- The accounting: `/var/log/freeradius/radacct/` on `radius2`, one directory per client.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `radius2`, at the end of `/etc/freeradius/3.0/clients.conf`:

```
{client}
```

and at the **top** of `/etc/freeradius/3.0/mods-config/files/authorize`:

```
{entries}
```

then `systemctl restart freeradius`. On `bng2`: `/etc/ppp/pppoe-server-options` as in part 1 plus the
line `plugin radius.so`; `authserver {radius2}:1812` and `acctserver {radius2}:1813` in
`/etc/radiusclient/radiusclient.conf`; the line `{radius2} {secret}` in `/etc/radiusclient/servers`; then

```
{server}
```
""").format(client=client2.strip("\n"), entries=entries2.rstrip("\n"), radius2=d.ips.radius2.ip, secret=d.p2_secret,
            server=server2), level=3)
            + instructor(tr("""
**Solution.** On `radius2`:

```
cat >> {clients_file} <<'EOF'
{client}
EOF
{users_new}cat /root/users.new {pristine}/3.0/mods-config/files/authorize > {users_file}
systemctl restart freeradius
```

On `bng2`:

```
{options}{set_server}
{servers}{server}
```

The accounting of a session: `cat /var/log/freeradius/radacct/{bng2_mgmt}/detail-*`.
""").format(clients_file=CLIENTS_FILE, client=client2.strip("\n"), users_new=heredoc("/root/users.new", entries2),
            pristine=PRISTINE_DIR, users_file=USERS_FILE,
            options=heredoc(PPPOE_SERVER_OPTIONS, render_pppoe_server_options(radius=True)),
            set_server=radiusclient_server_cmd(d.ips.radius2),
            servers=heredoc(RADIUSCLIENT_SERVERS, render_radiusclient_servers(d.ips.radius2, d.p2_secret)),
            server=server2, bng2_mgmt=d.ips.bng2_mgmt.ip)),
        )
        first2, second2 = run2.dial("first"), run2.dial("second")
        badpw2, unknown2 = run2.dial("badpw"), run2.dial("unknown")
        first2_ok = first2.up and first2.local == fixed2[0]
        second2_ok = second2.up and second2.local == fixed2[1]
        refusals2 = (first2_ok and badpw2.connected and badpw2.auth_failed
                     and unknown2.connected and unknown2.auth_failed)
        forwarded2 = ((first2_ok and first2.check("echo").get("client_ip") == str(fixed2[0]))
                      or (second2_ok and second2.check("echo").get("client_ip") == str(fixed2[1])))
        since2 = None if run2.started is None else run2.started - 2
        start2 = since2 is not None and accounting_record(records2, "Start", d.p2_logins[0], fixed2[0],
                                                          since2) is not None
        stop2 = since2 is not None and accounting_record(records2, "Stop", d.p2_logins[0], fixed2[0],
                                                         since2) is not None
        self.add_grade_element(title=no_tr("p2_first_subscriber"), max_grade=3, grade_part=part2,
                               grade=3 * int(first2_ok),
                               description=tr("the first subscriber is accepted and gets its address"))
        self.add_grade_element(title=no_tr("p2_second_subscriber"), max_grade=3, grade_part=part2,
                               grade=3 * int(second2_ok),
                               description=tr("the second subscriber is accepted and gets its address"))
        self.add_grade_element(title=no_tr("p2_refusals"), max_grade=3, grade_part=part2,
                               grade=3 * int(refusals2),
                               description=tr("a wrong password and an unknown login are refused"))
        self.add_grade_element(title=no_tr("p2_reaches_www"), max_grade=2, grade_part=part2,
                               grade=2 * int(forwarded2),
                               description=tr("a subscriber reaches www from its fixed address"))
        self.add_grade_element(title=no_tr("p2_accounting_start"), max_grade=3, grade_part=part2,
                               grade=3 * int(start2),
                               description=tr("radius2 records the start of the session"))
        self.add_grade_element(title=no_tr("p2_accounting_stop"), max_grade=2, grade_part=part2,
                               grade=2 * int(stop2),
                               description=tr("radius2 records the end of the session"))

        # ----- part 3: prefix delegation -----
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — IPv6: prefix delegation"))
        kea3 = render_kea_dhcp6("eth1", d.nets6.line3, pool, reservations=[(d.p3_duid, reserved)])
        route3 = f"ip -6 route add {reserved} via {d.ips6.cpe3_line.ip}"
        dhcp6c3 = render_dhcp6c_conf("eth0", "eth1", d.p3_sla_id)
        self.question_dummy(
            section=self.section(0),
            title=tr("Part 3 — A prefix for the box"),
            hash="e15a7c3d48b0926f",
            description=tr("""
Section @@ref:pd@@.

Site 3 is IPv6 only. On the line `line3` (`{line}`), `bng3` is `{bng3_line}` (`eth1`) and the box
`cpe3` is `{cpe3_line}` (`eth0`), with its default route through `bng3`: that is given. `pc3` is behind
`cpe3` (`eth1`) and waits for a router advertisement. The operator delegates /56 prefixes cut from
`{pool}`. The DUID of `cpe3` is `{duid}` (its `dhcp6c` already uses it).

1. On `bng3`, configure Kea to delegate /56 prefixes of `{pool}` on the line, and to give `cpe3`
   always the same one: `{reserved}`.
2. On `bng3`, route that prefix to `cpe3`.
3. On `cpe3`, ask for a prefix on `eth0` with `dhcp6c`, and give `eth1` the network number
   **{sla_id}** of the prefix (in decimal; `{sla_hex}` in hexadecimal): `{lan}`.
4. On `cpe3`, announce that network on `eth1` with radvd. `pc3` then configures itself, and
   `ping -6 {www6}` answers from `pc3`.

Checked: another box of the line, with another DUID, is offered a /56 of the pool; Kea has leased
`{reserved}` to `cpe3`; the address of `eth1` of `cpe3`; the address of `pc3` and its ping.
""").format(line=d.nets6.line3, bng3_line=d.ips6.bng3_line.ip, cpe3_line=d.ips6.cpe3_line.ip, pool=pool,
            duid=d.p3_duid, reserved=reserved, sla_id=d.p3_sla_id, sla_hex=f"{d.p3_sla_id:02x}", lan=lan3,
            www6=www6)
            + hint(tr("""
**Hint 1.** Section @@ref:pd@@ shows a Kea configuration with a pool of delegated prefixes and a
reservation, the `dhcp6c.conf` of a box and a radvd configuration that announces whatever prefix the
interface holds.
"""))
            + hint(tr("""
**Hint 2.**

- Kea: the `subnet` is the prefix of the **line**, the pool goes in `pd-pools`, the prefix of `cpe3` in
  `reservations` with its `duid`. Replace the file of the package, check it with
  `kea-dhcp6 -t /etc/kea/kea-dhcp6.conf`, then `systemctl restart kea-dhcp6-server`. The leases are in
  `/var/lib/kea/kea-leases6.csv`.
- Kea installs no route: the /56 of `cpe3` is reached through the address of `cpe3` on the line.
- `dhcp6c`: `sla-len` is 64 minus the length of the delegated prefix, `sla-id` is written in decimal.
  Name `eth0` in `INTERFACES` of `/etc/default/wide-dhcpv6-client`, then
  `systemctl restart wide-dhcpv6-client`; `ip -6 addr show dev eth1` must show an address of the /64.
- radvd: start it once `eth1` has its address. `pc3` only asks for an advertisement when its interface
  comes up: lower `MaxRtrAdvInterval`, or wait.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `bng3`, write `/etc/kea/kea-dhcp6.conf` after the example of section @@ref:pd@@, with the
subnet `{line}`, the interface `eth1` and, in its `subnet6` entry:

```
"pd-pools": [ {{ "prefix": "{pool_address}", "prefix-len": {pool_len}, "delegated-len": 56 }} ],
"reservations": [ {{ "duid": "{duid}", "prefixes": [ "{reserved}" ] }} ]
```

then `kea-dhcp6 -t /etc/kea/kea-dhcp6.conf`, `systemctl restart kea-dhcp6-server` and
`{route}`. On `cpe3`, `/etc/wide-dhcpv6/dhcp6c.conf`:

```
{dhcp6c}
```

with `INTERFACES="eth0"` in `/etc/default/wide-dhcpv6-client`, then
`systemctl restart wide-dhcpv6-client`. Once `eth1` has its address, `/etc/radvd.conf`:

```
{radvd}
```

and `systemctl restart radvd`.
""").format(line=d.nets6.line3, pool_address=pool.network_address, pool_len=pool.prefixlen, duid=d.p3_duid,
            reserved=reserved, route=route3, dhcp6c=dhcp6c3.rstrip("\n"),
            radvd=render_radvd_delegated("eth1").rstrip("\n")), level=3)
            + instructor(tr("""
**Solution.** On `bng3`:

```
{kea}kea-dhcp6 -t {kea_conf}
systemctl restart kea-dhcp6-server
{route}
```

On `cpe3`:

```
{dhcp6c}{interface}
systemctl restart wide-dhcpv6-client
sleep 5
ip -6 addr show dev eth1
{radvd}systemctl restart radvd
```

On `pc3`, at most ten seconds later: `ip -6 addr show dev eth0`, `ping -6 -c 2 {www6}`.
""").format(kea=heredoc(KEA_CONF, kea3), kea_conf=KEA_CONF, route=route3, dhcp6c=heredoc(DHCP6C_CONF, dhcp6c3),
            interface=dhcp6c_interface_cmd("eth0"), radvd=heredoc("/etc/radvd.conf", render_radvd_delegated("eth1")),
            www6=www6)),
        )
        offered3 = [p.prefix for reply in advertised(replies3.get("pd", [])) for p in reply.prefixes]
        pool3 = any(p.prefixlen == 56 and p.subnet_of(pool) and p != reserved for p in offered3)
        reservation3 = kea_prefix_holder(parse_kea_leases(leases_out), reserved) == normalize_duid(d.p3_duid)
        cpe3_lan = reservation3 and any(a["address"] in lan3 and a["scope"] == "global" for a in cpe3_addrs)
        pc3_address = any(a["address"] in lan3 and a["dynamic"] and not a["tentative"] for a in pc3_addrs)
        self.add_grade_element(title=no_tr("p3_pool"), max_grade=4, grade_part=part3, grade=4 * int(pool3),
                               description=tr("a box of the line is offered a /56 of the pool"))
        self.add_grade_element(title=no_tr("p3_reservation"), max_grade=4, grade_part=part3,
                               grade=4 * int(reservation3),
                               description=tr("Kea has leased the reserved prefix to cpe3"))
        self.add_grade_element(title=no_tr("p3_cpe_lan"), max_grade=4, grade_part=part3, grade=4 * int(cpe3_lan),
                               description=tr("eth1 of cpe3 holds the network of the asked number"))
        self.add_grade_element(title=no_tr("p3_pc_address"), max_grade=3, grade_part=part3,
                               grade=3 * int(pc3_address),
                               description=tr("pc3 configured an address of that network by itself"))
        self.add_grade_element(title=no_tr("p3_pc_reaches_www"), max_grade=3, grade_part=part3,
                               grade=3 * int(pc3_address and pc3_ping),
                               description=tr("pc3 reaches www over IPv6"))

        # ----- part 4: CGNAT -----
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — CGNAT: port blocks and abuse reports"))
        base4 = str(d.nets.access4.network_address).rsplit(".", 1)[0]
        block_a = cgn_block(d.p4_parts[0], d.p4_block)
        q4_answers = {"report1": d.p4_answers[0], "report2": d.p4_answers[1], "capacity": str(capacity)}
        q4 = self.question_form(
            section=self.section(0),
            title=tr("Part 4 — One public address for many subscribers"),
            hash="93f6b2d7a5c1e04b",
            description=tr("""
Section @@ref:cgnat@@.

Site 4: `cgn4` stands between the core (`eth0`, {cgn4_core}) and the access network `{access}` (`eth1`,
{cgn4_access}), where every subscriber has an address of the shared space: `sub4a` ({sub4a}), `sub4b`
({sub4b}), and lines you cannot log into. The site has one public address, `{public}`: `www` routes it
to `cgn4`, which already holds it on `lo`. Nothing is translated yet: `www` cannot answer the
subscribers.

1. On `cgn4`, translate the subscribers to `{public}` **deterministically**: the subscriber number N
   is the one whose address is `{base}.N`, and its TCP and UDP connections leave from the ports of
   block N only. The blocks have **{block} ports**, and block 1 starts at port 1024. Cover the
   subscribers 1 to {count}. The other protocols (a `ping`) must be translated too.
2. Check from `sub4a` and `sub4b`: `curl http://{www}/` shows the address and the port `www` saw.

Two abuse reports about `{public}` arrived. The session log of that day is on `cgn4`, in
`{log}`: which contract held which address, from when to when.

Checked: what `www` sees of several connections at once and of a UDP datagram from `sub4a`, `sub4b`
and a third subscriber; a ping; your three answers.
""").format(cgn4_core=d.ips.cgn4_core.ip, access=d.nets.access4, cgn4_access=d.ips.cgn4_access.ip,
            sub4a=d.ips.sub4a.ip, sub4b=d.ips.sub4b.ip, public=public, base=base4, block=d.p4_block,
            count=CGN_COUNT, www=www, log=CGN_LOG)
            + hint(tr("""
**Hint 1.** Section @@ref:cgnat@@ gives the rule of the blocks with an example, the nftables table with
its map, and what an abuse report is resolved with.
"""))
            + hint(tr("""
**Hint 2.**

- One map entry per subscriber: its address, the public address, its range of ports. With {count}
  subscribers, write the file with a shell loop (`$((…))` computes), then load it with `nft -f`.
- The rule with the map only takes TCP and UDP: a second rule translates the rest.
- The packets leave `cgn4` by `eth0`: match `oifname "eth0"` in a `postrouting` chain of type `nat`.
- A report: the port gives the number of the block, hence the address of the subscriber; the log says
  who held that address at the time of the report. The times of the log are in UTC, as the reports.
""").format(count=CGN_COUNT), level=2)
            + hint(tr("""
**Hint 3.** Block N holds the ports 1024 + (N − 1) × {block} to 1024 + N × {block} − 1: `sub4a`
({sub4a}) is number {number_a} and must leave from the ports {first_a} to {last_a}. A script that writes
and loads the whole table:

```
{script}
```
""").format(block=d.p4_block, sub4a=d.ips.sub4a.ip, number_a=d.p4_parts[0], first_a=block_a[0], last_a=block_a[1],
            script=cgnat_script(d).rstrip("\n")), level=3)
            + instructor(tr("""
**Solution.** On `cgn4`, the script below (`sh` runs it):

```
{script}
```

Report 1: port {port1} is in block {number1} ((port − 1024) div {block} + 1), the address `{base}.{number1}`,
held at that time by `{answer1}`. Report 2: port {port2}, block {number2}, `{base}.{number2}`, `{answer2}`.
One address serves (65536 − 1024) div {block} = {capacity} subscribers.
""").format(script=cgnat_script(d).rstrip("\n"), port1=d.p4_ports[0], port2=d.p4_ports[1], block=d.p4_block,
            number1=(d.p4_ports[0] - 1024) // d.p4_block + 1, number2=(d.p4_ports[1] - 1024) // d.p4_block + 1,
            base=base4, answer1=d.p4_answers[0], answer2=d.p4_answers[1], capacity=capacity))
            + tr("""
**Questions.**

- report 1 — `{public}`, source port **{port1}**, at {time1}; the login of the subscriber: @@{{report1:[a-z]+}}@@
- report 2 — `{public}`, source port **{port2}**, at {time2}; the login of the subscriber: @@{{report2:[a-z]+}}@@
- with blocks of {block} ports, how many subscribers one public address serves: @@{{capacity:[0-9]+}}@@
""").format(public=public, port1=d.p4_ports[0], time1=stamp(d.p4_times[0]), port2=d.p4_ports[1],
            time2=stamp(d.p4_times[1]), block=d.p4_block)
            + hint(tr("""
**Hint 1.** The block of a port and the number of blocks of one address: the example of section
@@ref:cgnat@@. An address may change hands during the day: read the log at the time of the report.
""")),
            cheat_answers={"final": q4_answers, "solve_part4": q4_answers},
        )

        def in_block(answer, number: int) -> bool:
            first, last = cgn_block(number, d.p4_block)
            port = str(answer.get("client_port", ""))
            return answer.get("client_ip") == str(public) and port.isdigit() and first <= int(port) <= last

        def tcp_in_block(machine: str, number: int) -> bool:
            answered = [a for a in bursts[machine] if a.get("client_ip")]
            return len(answered) >= BURST_MIN and all(in_block(a, number) for a in answered)

        tcp4 = [tcp_in_block(m, number) for m, number in zip(subs4, d.p4_parts)]
        udp4 = [in_block(udps[m], number) for m, number in zip(subs4, d.p4_parts)]
        self.add_grade_element(title=no_tr("p4_sub4a"), max_grade=3, grade_part=part4,
                               grade=2 * int(tcp4[0]) + int(udp4[0]),
                               description=tr("sub4a leaves from the public address, inside its block (TCP 2, UDP 1)"))
        self.add_grade_element(title=no_tr("p4_sub4b"), max_grade=3, grade_part=part4,
                               grade=2 * int(tcp4[1]) + int(udp4[1]),
                               description=tr("sub4b leaves from the public address, inside its block (TCP 2, UDP 1)"))
        self.add_grade_element(title=no_tr("p4_third_subscriber"), max_grade=4, grade_part=part4,
                               grade=2 * int(tcp4[2]) + 2 * int(udp4[2]),
                               description=tr("a third subscriber of the plan, inside its block (TCP 2, UDP 2)"))
        self.add_grade_element(title=no_tr("p4_other_protocols"), max_grade=2, grade_part=part4,
                               grade=2 * int(sub4a_ping), description=tr("a ping of sub4a is translated"))
        self.add_grade_element(title=no_tr("p4_report1"), max_grade=2, grade_part=part4,
                               grade=2 * int(q4.get("report1", "").strip().lower() == d.p4_answers[0]),
                               description=tr("the subscriber of the first report"))
        self.add_grade_element(title=no_tr("p4_report2"), max_grade=2, grade_part=part4,
                               grade=2 * int(q4.get("report2", "").strip().lower() == d.p4_answers[1]),
                               description=tr("the subscriber of the second report"))
        self.add_grade_element(title=no_tr("p4_capacity"), max_grade=2, grade_part=part4,
                               grade=2 * int(q4.get("capacity", "").strip() == str(capacity)),
                               description=tr("subscribers per public address"))

        # ----- part 5: shaping -----
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — A rate per subscriber, from RADIUS"))
        server5 = pppoe_server_cmd("eth1", d.ips.bng5_ppp, d.pool_first(5), PPP_COUNT, "bng5")
        self.question_dummy(
            section=self.section(0),
            title=tr("Part 5 — The plan of each subscriber"),
            hash="6a08d5e2c7f41b39",
            description=tr("""
Sections @@ref:shaping@@ and @@ref:radius@@.

Site 5: `bng5` has the line `line5` on `eth1` and a management network on `eth2` ({bng5_mgmt}). The
RADIUS server of the site, `{radius5}`, is run by another team: you cannot log into it. It accepts the
requests of `bng5` with the secret `{secret}`, and for each subscriber it returns the fixed address and
the **plan** in the attribute `Filter-Id`, written `DOWN/UP`: the download and upload rates in kbit/s.
Your test account is `{login}` / `{password}`, plan `{plan}`. `test5` is a test line (`pppoe-dial`).
Nothing of PPPoE is configured on `bng5`.

1. On `bng5`, a PPPoE server on `eth1` (CHAP required, MTU and MRU of 1492, its own address `{local}`,
   a pool from `{first}`, {count} sessions) that authenticates with that RADIUS server, as in parts 1
   and 2.
2. Make `pppd` keep the attributes RADIUS returned for each session.
3. Write a script that runs when a session comes up and limits it to its plan: what goes **to** the
   subscriber to `DOWN`, what comes **from** the subscriber to `UP`.
4. Measure from `test5`: `iperf3 -c {www}` (upload) and `iperf3 -c {www} -R` (download).

Checked: two other subscribers, with other plans, dial and measure their download and their upload.
""").format(bng5_mgmt=d.ips.bng5_mgmt.ip, radius5=d.ips.radius5.ip, secret=d.p5_secret, login=d.p5_logins[0],
            password=d.p5_passwords[0], plan=d.plan(0), local=d.ips.bng5_ppp.ip, first=d.pool_first(5),
            count=PPP_COUNT, www=www)
            + hint(tr("""
**Hint 1.** Section @@ref:shaping@@ says where `pppd` runs scripts when a session comes up, what they
know of the session, where the attributes of RADIUS are, and gives the two `tc` commands. The RADIUS
client of `pppd` is in section @@ref:radius@@.
"""))
            + hint(tr("""
**Hint 2.**

- Two plugins in `/etc/ppp/pppoe-server-options`: `radius.so` and `radattr.so`. After a dial from
  `test5`, `cat /var/run/radattr.ppp0` on `bng5` shows the attributes of your session.
- The script goes in `/etc/ppp/ip-up.d/`, executable, **without a dot in its name**. It reads the plan
  of `$PPP_IFACE` in its `radattr` file and splits it at the `/` (`${plan%/*}` and `${plan#*/}`).
- Download: a `tbf` queue at the root of the interface. Upload: an ingress policer.
  `tc -s qdisc show dev ppp0` shows whether the script did its work; run it by hand with
  `PPP_IFACE=ppp0 sh -x <script>` to see where it stops.
- A session opened before the script existed is not limited: dial again.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `bng5`: the options of part 1 plus `plugin radius.so` and `plugin radattr.so`;
`authserver {radius5}:1812` and `acctserver {radius5}:1813` in `/etc/radiusclient/radiusclient.conf`;
`{radius5} {secret}` in `/etc/radiusclient/servers`; `{server}`. The script,
`{script_path}` (`chmod 755`):

```
{script}
```
""").format(radius5=d.ips.radius5.ip, secret=d.p5_secret, server=server5, script_path=SHAPING_SCRIPT,
            script=render_shaping_script().rstrip("\n")), level=3)
            + instructor(tr("""
**Solution.** On `bng5`:

```
{options}{set_server}
{servers}{script}chmod 755 {script_path}
{server}
```

The grader's two subscribers have the plans `{plan1}` and `{plan2}`: a TCP download must be between
{low} and {high} times the plan, and so must what `www` receives of a UDP upload offered at three times
the plan.
""").format(options=heredoc(PPPOE_SERVER_OPTIONS, render_pppoe_server_options(radius=True, radattr=True)),
            set_server=radiusclient_server_cmd(d.ips.radius5),
            servers=heredoc(RADIUSCLIENT_SERVERS, render_radiusclient_servers(d.ips.radius5, d.p5_secret)),
            script=heredoc(SHAPING_SCRIPT, render_shaping_script()), script_path=SHAPING_SCRIPT, server=server5,
            plan1=d.plan(1), plan2=d.plan(2), low=RATE_LOW, high=RATE_HIGH)),
        )
        dials5 = [run5.dial("first"), run5.dial("second")]
        sessions5 = [dial.up and dial.local == fixed5[n + 1] for n, dial in enumerate(dials5)]
        down5 = [sessions5[n] and rate_within(dial.check("down").get("kbit"), d.p5_downs[n + 1], RATE_LOW, RATE_HIGH)
                 for n, dial in enumerate(dials5)]
        up5 = [sessions5[n] and rate_within(dial.check("up").get("kbit"), d.p5_ups[n + 1], RATE_LOW, RATE_HIGH)
               for n, dial in enumerate(dials5)]
        self.add_grade_element(title=no_tr("p5_sessions"), max_grade=4, grade_part=part5,
                               grade=2 * int(sessions5[0]) + 2 * int(sessions5[1]),
                               description=tr("two subscribers are accepted through RADIUS (2 each)"))
        self.add_grade_element(title=no_tr("p5_download_first"), max_grade=3, grade_part=part5,
                               grade=3 * int(down5[0]), description=tr("first subscriber: download at its plan"))
        self.add_grade_element(title=no_tr("p5_download_second"), max_grade=3, grade_part=part5,
                               grade=3 * int(down5[1]), description=tr("second subscriber: download at its plan"))
        self.add_grade_element(title=no_tr("p5_upload_first"), max_grade=2, grade_part=part5,
                               grade=2 * int(up5[0]), description=tr("first subscriber: upload at its plan"))
        self.add_grade_element(title=no_tr("p5_upload_second"), max_grade=2, grade_part=part5,
                               grade=2 * int(up5[1]), description=tr("second subscriber: upload at its plan"))

        # ----- part 6: troubleshooting -----
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Troubleshooting: four tickets"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Part 6 — Four tickets"),
            hash="0fd87a13b6e5c942",
            description=tr("""
Section @@ref:method@@.

Site 6 was set up by a colleague who has left: a PPPoE server on `bng6` (line on `eth1`) that
authenticates with `radius6` ({radius6}), and the box `cpe6` (peer `isp`) with `pc6` behind it. The
customer database, which is right, says:

| contract | login | password | address |
|----------|-------|----------|---------|
| the box `cpe6` | `{login}` | `{password}` | `{address}` |
| subscriber X | `{login_x}` | `{password_x}` | `{address_x}` |
| subscriber Y | `{login_y}` | `{password_y}` | `{address_y}` |

Four tickets are open; each has one cause, on `bng6`, `radius6` or `cpe6`. `test6` is a test line of
the site: `pppoe-dial LOGIN PASSWORD` dials any account from it (hang up afterwards).

1. *The box `cpe6` does not come online.*
2. *`{login_x}` cannot connect: its box says the authentication fails.* Its box is right.
3. *`{login_y}` is connected and no site answers.*
4. *From `pc6`, small pages load and large downloads hang*
   (`curl -m 8 -o /dev/null http://{www}:8000/big.bin`, and the same on port 8001). This one can only
   be seen once `cpe6` is online; `pc6` keeps its MTU of 1500.

Checked, one ticket at a time: `cpe6` online with its address and reaching `www`; X accepted; Y
reaching `www` from its address; both downloads complete from `pc6`.
""").format(radius6=d.ips.radius6.ip, login=d.p6_logins[0], password=d.p6_passwords[0], address=fixed6[0],
            login_x=d.p6_logins[1], password_x=d.p6_passwords[1], address_x=fixed6[1], login_y=d.p6_logins[2],
            password_y=d.p6_passwords[2], address_y=fixed6[2], www=www)
            + hint(tr("""
**Hint 1.** Section @@ref:method@@: find the step at which each session stops, and compare what the
machines hold with the customer database. Tickets 1 and 2 stop before the session is up, ticket 3
after it, ticket 4 is about the size of the packets.
"""))
            + hint(tr("""
**Hint 2.**

- Ticket 1: `journalctl -t pppd -n 30` on `cpe6` names the step that fails; read `/etc/ppp/peers/isp`
  and `/etc/ppp/chap-secrets` against the contract. After a change, `poff isp` then `pon isp`.
- Ticket 2: on `radius6`, `systemctl stop freeradius; freeradius -X` shows the request of X and the
  reason of the reject (dial X from `test6` meanwhile); then read its entry in
  `mods-config/files/authorize`. Start the service again afterwards.
- Ticket 3: dial Y from `test6` and look at the address it gets. On `bng6`: `ip rule`, `ip route get`,
  `nft list ruleset`, `tc qdisc show`, the scripts of `/etc/ppp/ip-up.d/`.
- Ticket 4: `nft list ruleset` on `cpe6`. Which packets does the clamp match, in which hook, on which
  interface, and what value does it write?
"""), level=2)
            + hint(tr("""
**Hint 3.** What must hold in the end, and what applies it:

- `cpe6`: `/etc/ppp/peers/isp` dials on `eth0` with `user "{login}"` and has no `refuse-…` line;
  `/etc/ppp/chap-secrets` holds `"{login}" * "{password}" *`. Then `poff isp` and, a few seconds
  later, `pon isp`.
- `radius6`: in `/etc/freeradius/3.0/mods-config/files/authorize`, the entry of X is
  `{login_x}  Cleartext-Password := "{password_x}"` with `Framed-IP-Address = {address_x}` and nothing
  else, and the entry of Y gives `Framed-IP-Address = {address_y}`. Then `systemctl restart freeradius`.
- `bng6`: nothing names `{address_y}`: no rule of `ip rule` (`ip rule del from {address_y}`), no table
  of `nft list ruleset` (`nft delete table inet quarantine`), no script of `/etc/ppp/ip-up.d/` (`rm` it).
- `cpe6`: the table `inet mss` holds one rule, in a `forward` chain, for every port:
  `oifname "ppp0" tcp flags syn tcp option maxseg size set rt mtu`. Write the table of section
  @@ref:mtu@@ in a file, `nft delete table inet mss` if the table exists, then `nft -f` the file.
""").format(login=d.p6_logins[0], password=d.p6_passwords[0], login_x=d.p6_logins[1], password_x=d.p6_passwords[1],
            address_x=fixed6[1], address_y=fixed6[2]), level=3)
            + instructor(tr("""
**Solution.** The faults of this project and their repair:

""") + cpe_fault_text(d.p6_cpe_fault) + radius_fault_text(d.p6_radius_fault) + bng_fault_text(d.p6_bng_fault)
                         + mss_fault_text(d.p6_mss_fault) + tr("""
The commands that repair everything, whatever the faults. On `radius6`:

```
{users_new}cat /root/users.new {pristine}/3.0/mods-config/files/authorize > {users_file}
systemctl restart freeradius
```

On `bng6`:

```
{clear}
```

On `cpe6`:

```
{cpe}nft -f {mss_nft}
poff isp; sleep 3; pon isp
```
""").format(users_new=heredoc("/root/users.new", "".join(
                radius_fault_entry(None, d.p6_logins[n], d.p6_passwords[n], fixed6[n], "") for n in range(3))),
            pristine=PRISTINE_DIR, users_file=USERS_FILE, clear=bng_fault_clear_cmd(fixed6[2]),
            cpe=heredoc(f"{PEERS_DIR}/{PEER_NAME}", render_peer("eth0", d.p6_logins[0]))
            + heredoc(CHAP_SECRETS, render_secrets([(d.p6_logins[0], d.p6_passwords[0])]))
            + "mkdir -p /etc/nftables.d\n" + heredoc(MSS_NFT, render_mss_clamp()), mss_nft=MSS_NFT)),
        )
        x6, y6 = run6.dial("x"), run6.dial("y")
        ticket1 = any(link.up and link.local == fixed6[0] for link in cpe6_links) and cpe6_ping
        ticket2 = x6.up
        ticket3 = y6.up and y6.check("echo").get("client_ip") == str(fixed6[2])
        ticket4 = all(downloaded(out) for out in pc6_big) and plain_host(pc6_check)
        self.add_grade_element(title=no_tr("p6_ticket1"), max_grade=4, grade_part=part6, grade=4 * int(ticket1),
                               description=tr("ticket 1: cpe6 is online with its address and reaches www"))
        self.add_grade_element(title=no_tr("p6_ticket2"), max_grade=4, grade_part=part6, grade=4 * int(ticket2),
                               description=tr("ticket 2: subscriber X is accepted"))
        self.add_grade_element(title=no_tr("p6_ticket3"), max_grade=4, grade_part=part6, grade=4 * int(ticket3),
                               description=tr("ticket 3: subscriber Y reaches www from its address"))
        self.add_grade_element(title=no_tr("p6_ticket4"), max_grade=4, grade_part=part6, grade=4 * int(ticket4),
                               description=tr("ticket 4: pc6 (MTU 1500) downloads the large file on both ports"))

        # ----- bonus: IPoE, option 82 -----
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — IPoE: one pool per line with option 82"))
        relay7 = dhcrelay_option82_cmd(d.ips.bng7_up.ip, ["eth0", "eth1"], "eth2")
        dhcpd7 = render_dhcpd_option82(d.nets.up7, d.nets.subs7, gateway,
                                       [("line-a", "eth0", *ranges[0]), ("line-b", "eth1", *ranges[1])])
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus — Which line is asking?"),
            hash="c4b19e60d27a8f35",
            description=tr("""
Section @@ref:ipoe@@.

Site 7 has no PPPoE: its subscribers get an address by DHCP. The access node `an7` has one port per
line (`eth0`: line A, where `home7` is; `eth1`: line B) and reaches `bng7` ({bng7_up}) through `eth2`.
Both ports of `an7` have the gateway address `{gateway}`, and the routes of the two ranges are in
place. The subscribers are in `{subs}`:

| line | port of `an7` | addresses to give |
|------|---------------|-------------------|
| A | `eth0` | `{a_first}` to `{a_last}` |
| B | `eth1` | `{b_first}` to `{b_last}` |

1. On `an7`, relay DHCP to `{bng7_up}` and add option 82 to the requests.
2. On `bng7`, configure ISC `dhcpd` (it listens on `eth1`): a client gets an address of the range of
   **its line**, whatever its MAC address, with `{gateway}` as router.
3. On `home7`: `dhclient -v eth0`, then `ping {www}`.

Checked: a client that asks on line A then on line B with the same MAC address is offered an address
of each range; `home7` holds an address of line A and reaches `www`.
""").format(bng7_up=d.ips.bng7_up.ip, gateway=gateway, subs=d.nets.subs7, a_first=ranges[0][0],
            a_last=ranges[0][1], b_first=ranges[1][0], b_last=ranges[1][1], www=www)
            + hint(tr("""
**Hint 1.** Section @@ref:ipoe@@ gives the option of the relay that adds option 82 and a `dhcpd.conf`
with a class per line and a pool reserved for a class.
"""))
            + hint(tr("""
**Hint 2.**

- `dhcrelay` must listen on the two lines **and** on the interface towards the server, and be asked
  to append the option. Run it in the foreground with `-d` to see what it relays.
- On `bng7`: `INTERFACESv4="eth1"` in `/etc/default/isc-dhcp-server` (left empty, the unit also starts
  a DHCPv6 server, which fails here, and ends as `failed`); an empty `subnet` declaration for the
  network of `eth1`, and the subnet of the subscribers with one `pool` per line.
- The circuit-id `dhcrelay` writes is the name of the port of `an7` the request came in by.
- `dhcpd -t` checks the file; `journalctl -u isc-dhcp-server -f` shows the requests, and
  `/var/lib/dhcp/dhcpd.leases` the circuit of each lease.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `an7`: `{relay}`. On `bng7`, `INTERFACESv4="eth1"` in `/etc/default/isc-dhcp-server`, and
`/etc/dhcp/dhcpd.conf`:

```
{dhcpd}
```

then `systemctl restart isc-dhcp-server`.
""").format(relay=relay7, dhcpd=dhcpd7.rstrip("\n")), level=3)
            + instructor(tr("""
**Solution.** On `bng7`:

```
{dhcpd}sed -i 's/^INTERFACESv4=.*/INTERFACESv4="eth1"/' /etc/default/isc-dhcp-server
systemctl restart isc-dhcp-server
```

On `an7`: `{relay}`. On `home7`: `dhclient -v eth0`. Without `-a` the relay adds no option: no class
matches and the server offers nothing.
""").format(dhcpd=heredoc("/etc/dhcp/dhcpd.conf", dhcpd7), relay=relay7)),
        )

        def offered(interface: str, query: str, line: int) -> bool:
            offers = [r for r in replies7.get(interface, {}).get(query, []) if r.msg_type == "OFFER"]
            return bool(offers) and all(
                r.yiaddr is not None and ranges[line][0] <= r.yiaddr <= ranges[line][1] and gateway in r.routers
                for r in offers)

        line_a = offered("eth0", "a", 0) and offered("eth0", "a2", 0)
        line_b = offered("eth1", "b", 1) and offered("eth1", "b2", 1)
        home7 = any(ranges[0][0] <= a <= ranges[0][1] for a in ipv4_addresses(home7_out)) and home7_ping
        self.add_grade_element(title=no_tr("bonus_line_a"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(line_a), description=tr("line A: an address of its range"))
        self.add_grade_element(title=no_tr("bonus_line_b"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(line_b),
                               description=tr("line B: an address of its range, for the same MAC address"))
        self.add_grade_element(title=no_tr("bonus_home"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(home7),
                               description=tr("home7 holds an address of line A and reaches www"))


# The faults of part 6 told to the instructor: one whole list item per fault (a tr() text is never an
# argument of format(), and no sentence is built from pieces).
def cpe_fault_text(fault: str):
    return {
        "wrong_password": tr("- Ticket 1 (`wrong_password`): `/etc/ppp/chap-secrets` of `cpe6` holds another "
                             "password than the contract (CHAP authentication failed). Write the password of "
                             "the contract.\n"),
        "wrong_interface": tr("- Ticket 1 (`wrong_interface`): the peer file of `cpe6` dials on `eth1`, its LAN "
                              "(timeout waiting for PADO). Name `eth0`.\n"),
        "pap_only": tr("- Ticket 1 (`pap_only`): the peer file of `cpe6` refuses CHAP, MS-CHAP and EAP, and "
                       "`bng6` requires CHAP (`LCP terminated by peer (peer refused to authenticate)`). Remove "
                       "the four `refuse-…` lines.\n"),
        "wrong_login": tr("- Ticket 1 (`wrong_login`): the `user` of the peer file of `cpe6` is misspelt, and "
                          "`chap-secrets` has no line for that name: `pppd` cannot answer the challenge (`LCP "
                          "terminated by peer (peer refused to authenticate)`, the message of a refused method). "
                          "Write the login of the contract.\n"),
    }[fault]


def radius_fault_text(fault: str):
    return {
        "wrong_password": tr("- Ticket 2 (`wrong_password`): the entry of X on `radius6` holds another password "
                             "than the contract. Write the password of the contract.\n"),
        "suspended": tr("- Ticket 2 (`suspended`): the entry of X holds `Auth-Type := Reject`. Remove it.\n"),
        "login_typo": tr("- Ticket 2 (`login_typo`): the login of the entry of X is misspelt, so X matches no "
                         "entry. Correct it.\n"),
        "hashed_password": tr("- Ticket 2 (`hashed_password`): the entry of X stores a hash (`SHA1-Password`), "
                              "with which CHAP cannot be checked. Store `Cleartext-Password`.\n"),
        "compare_operator": tr("- Ticket 2 (`compare_operator`): the entry of X compares "
                               "(`Cleartext-Password ==`) instead of setting (`:=`), so it never matches. "
                               "Write `:=`.\n"),
    }[fault]


def bng_fault_text(fault: str):
    return {
        "nft_drop": tr("- Ticket 3 (`nft_drop`): a table `inet quarantine` on `bng6` drops what comes from the "
                       "address of Y. `nft delete table inet quarantine`.\n"),
        "policy_rule": tr("- Ticket 3 (`policy_rule`): a rule `from <address of Y> prohibit` in `ip rule` on "
                          "`bng6`. Delete it with `ip rule del`.\n"),
        "ip_up_script": tr("- Ticket 3 (`ip_up_script`): the script `/etc/ppp/ip-up.d/90-suspended` of `bng6` "
                           "drops everything of the session of Y (`netem loss 100%`). Remove the script; Y "
                           "dials again.\n"),
        "wrong_address": tr("- Ticket 3 (`wrong_address`): the entry of Y on `radius6` gives an address of a "
                            "network that is routed nowhere. Give the address of the contract.\n"),
    }[fault]


def mss_fault_text(fault: str):
    return {
        "no_clamp": tr("- Ticket 4 (`no_clamp`): `cpe6` has no MSS clamp at all. Add one.\n"),
        "clamp_too_high": tr("- Ticket 4 (`clamp_too_high`): the clamp of `cpe6` writes 1460, which changes "
                             "nothing. 1452, or `rt mtu`.\n"),
        "wrong_interface": tr("- Ticket 4 (`wrong_interface`): the clamp of `cpe6` matches `oifname \"eth0\"`, "
                              "and the packets leave by `ppp0`.\n"),
        "wrong_hook": tr("- Ticket 4 (`wrong_hook`): the clamp of `cpe6` is in an `output` chain, and the "
                         "packets of `pc6` are forwarded.\n"),
        "one_port": tr("- Ticket 4 (`one_port`): the clamp of `cpe6` only matches `tcp dport 8000`. Port 8001 is "
                       "not clamped.\n"),
    }[fault]


_TRANSLATIONS = {}
