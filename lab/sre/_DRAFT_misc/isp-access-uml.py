"""ISP access network (UML version): PPPoE, subscriber RADIUS, DHCPv6 prefix delegation, CGNAT, shaping, option 82.

The lab of ``isp-access.py``, for every engine.  PPP belongs to the kernel, and a rootless machine (the Podman engine) may not
open ``/dev/ppp``: here each machine that runs ``pppd`` is a small Debian 13 with a **kernel of its own** (User Mode Linux,
``lib/uml.py``, image ``storage13``), which is an ordinary process of its machine.

What it teaches: how an operator attaches its subscribers. A PPPoE access concentrator and its clients
(discovery, CHAP, the address pool, the MTU of 1492 and the MSS clamp it calls for), the authentication
and the accounting of the sessions by RADIUS (fixed addresses), IPv6 for a subscriber (a prefix
delegated by DHCPv6 and announced behind the box), carrier-grade NAT with deterministic port blocks and
what an abuse report needs, a rate per subscriber taken from a RADIUS attribute, the troubleshooting of
a line, and as a bonus IPoE with DHCP option 82.

Machines (31; `www` and the hidden ones have no terminal). One site per part, around
the server `www` (echo page, a large file behind a firewall that drops the ICMP errors of path MTU
discovery, iperf3):

  - site 1: `bng1` (PPPoE server), `cpe1` (PPPoE client, masquerade given), `pc1`; hidden `sub1`;
  - site 2: `bng2`, `radius2` (FreeRADIUS), `test2` (a test line); hidden `sub2`;
  - site 3 (IPv6): `bng3` (Kea), `cpe3` (dhcp6c, radvd), `pc3`; hidden `sub3`;
  - site 4: `cgn4`, `sub4a`, `sub4b`; hidden `sub4c`;
  - site 5: `bng5`, `test5`; hidden `radius5` (the plans), hidden `sub5`;
  - site 6: `bng6`, `radius6`, `cpe6`, `pc6`, `test6` (a test line); hidden `sub6`;
  - site 7 (bonus): `an7` (relay), `bng7` (dhcpd), `home7`; hidden `sub7`.

The thirteen machines of `GUESTS` (the BNGs and the boxes of sites 1, 2, 5 and 6, the test lines and the
hidden subscribers that dial) have a kernel of their own; the eighteen others are ordinary machines of the
image identity13. No machine is refused by an engine. The helpers of `lib/isp_access.py` work on the
guests through `uml.Inside`.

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
solution of one part (the form of part 4 through its cheat answers); `final` applies them all. The
students may start one of the nine visible guests again as it was (`restart_...`): `_given()` is what a
guest has at the start, for `initial` and for these states. No save / restore.

Grading is behavioural: sessions dialled by hidden subscribers (`lib/pppoe_probe.py`), what `www`
saw, DHCPv6 and DHCP probes; nothing is read from a configuration file but Kea's leases.
"""
import json
import random
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, IPv6Interface, IPv6Network

from SRE.common import TranslatedText
from SRE.lib_sre import (Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, hint, info_subtitle,
                         info_toc)
from SRE.params import sre_docker_image
import uml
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

title = tr("ISP access network (UML version): PPPoE, RADIUS, prefix delegation and CGNAT",
           fr="Réseau d'accès d'un FAI (version UML) : PPPoE, RADIUS, délégation de préfixe et CGNAT")
lab_version = "1.0"

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
allow_user_states = True              # only "Start ... again" (restart_...)
eval_interval_without_exam_mode = 180
eval_before_exit = True

# ---------------------------------------------------------------------------
# Constants (English identifiers; no value of the instance appears in the course)
# ---------------------------------------------------------------------------

IMAGE = sre_docker_image("identity13")
# The weights are what the machines used in a solved project (3.9 MiB a unit): 30 MiB for a systemd machine,
# 73 MiB with FreeRADIUS, 15 MiB for www, 1 to 2 MiB for a plain one,
# up to 130 MiB for a guest, which never gives its memory back (115 MiB after a first evaluation).
SYSTEMD = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init", "weight": 8}
RADIUS = {**SYSTEMD, "weight": 19}
GUEST = {**uml.GUEST_MACHINE, "weight": 33}                     # a kernel of its own: it runs pppd
HOST = {"image": IMAGE, "weight": 1}
HIDDEN = {"hidden": True, "allow_connection": False}
IPV6 = {"ipv6": True}

#: the machines with a kernel of their own and the interfaces they have on the networks of the lab
GUESTS = {"bng1": 2, "cpe1": 2, "sub1": 1,
          "bng2": 3, "test2": 1, "sub2": 1,
          "bng5": 3, "test5": 1, "sub5": 1,
          "bng6": 3, "cpe6": 2, "test6": 1, "sub6": 1}
GUEST_MEMORY = 128                   # MiB
GUEST_ROUTERS = ("bng1", "cpe1", "bng2", "bng5", "bng6", "cpe6")
BOXES = {"cpe1": "bng1", "cpe6": "bng6"}               # a box and the BNG of its line
TEST_LINES = ("test2", "test5", "test6")
FORWARD_CONF = "/etc/sysctl.d/90-forward.conf"
#: what nftables.service loads when a guest starts: the files of /etc/nftables.d
NFTABLES_CONF = "#!/usr/sbin/nft -f\nflush ruleset\ninclude \"/etc/nftables.d/*.nft\"\n"
#: a pppd that keeps its session dials again: the BNG it was talking to is not the same any more
DIAL_AGAIN_CMD = "pkill -HUP -x pppd; true"
#: the same where a server answers: a box that was online is so again when the command ends (10 s: pppd first waits for the
#: farewell of the server that is gone), or an evaluation just after the state would find it offline
BACK_ONLINE_CMD = ("online() { ip -o -4 addr show dev ppp0 2>/dev/null | grep -q inet; }; online && was=1; pkill -HUP -x pppd; sleep 1; "
                   "n=0; while [ -n \"$was\" ] && ! online && [ $n -lt 20 ]; do sleep 1; n=$((n + 1)); done; true")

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
        "bng1": {**GUEST, "color": "lightyellow"},
        "cpe1": {**GUEST, "color": "lightyellow"},
        "pc1": {**HOST, "color": "lightyellow"},
        "sub1": {**GUEST, **HIDDEN},
        "bng2": {**GUEST, "color": "lightgreen"},
        "radius2": {**RADIUS, "color": "lightgreen"},
        "test2": {**GUEST, "color": "lightgreen"},
        "sub2": {**GUEST, **HIDDEN},
        "bng3": {**SYSTEMD, **IPV6, "color": "lightblue"},
        "cpe3": {**SYSTEMD, **IPV6, "color": "lightblue"},
        "pc3": {**HOST, **IPV6, "color": "lightblue"},
        "sub3": {**HOST, **IPV6, **HIDDEN},
        "cgn4": {**HOST, "color": "lightpink"},
        "sub4a": {**HOST, "color": "lightpink"},
        "sub4b": {**HOST, "color": "lightpink"},
        "sub4c": {**HOST, **HIDDEN},
        "bng5": {**GUEST, "color": "lightsalmon"},
        "test5": {**GUEST, "color": "lightsalmon"},
        "radius5": {**RADIUS, **HIDDEN},
        "sub5": {**GUEST, **HIDDEN},
        "bng6": {**GUEST, "color": "lightcyan"},
        "radius6": {**RADIUS, "color": "lightcyan"},
        "cpe6": {**GUEST, "color": "lightcyan"},
        "pc6": {**HOST, "color": "lightcyan"},
        "test6": {**GUEST, "color": "lightcyan"},
        "sub6": {**GUEST, **HIDDEN},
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

    @property
    def inside(self) -> uml.Inside:
        """This net scheme for the helpers of the libraries: what they do on a guest is done in it."""
        return uml.Inside(self, GUESTS)

    def _start_guest(self, machine: str, fresh: bool = False) -> None:
        uml.start_guest(self, machine, disks={}, memory=GUEST_MEMORY, fresh=fresh,
                        nets=[f"eth{i}" for i in range(GUESTS[machine])])

    def _given(self, machine: str) -> None:
        """What a guest has at the start, in its files: a reboot keeps it."""
        ips = self.data.ips
        addresses = {"bng1": {"eth0": [ips.bng1_core], "eth1": []},
                     "cpe1": {"eth0": [], "eth1": [ips.cpe1_lan]},
                     "bng2": {"eth0": [ips.bng2_core], "eth1": [], "eth2": [ips.bng2_mgmt]},
                     "bng5": {"eth0": [ips.bng5_core], "eth1": [], "eth2": [ips.bng5_mgmt]},
                     "bng6": {"eth0": [ips.bng6_core], "eth1": [], "eth2": [ips.bng6_mgmt]},
                     "cpe6": {"eth0": [], "eth1": [ips.cpe6_lan]}}
        addresses = addresses.get(machine, {"eth0": []})
        # pppd's RADIUS plugin looks its own machine up by its name: an engine writes that line, a guest has none
        own = [interface.ip for interfaces in addresses.values() for interface in interfaces] or ["127.0.1.1"]
        script = uml.network_script(addresses, hosts=f"{own[-1]} {machine}\n")
        if machine in GUEST_ROUTERS:
            script += (uml.write_file(FORWARD_CONF, "net.ipv4.ip_forward = 1\n") + f"sysctl -q -p {FORWARD_CONF}\n"
                       + "mkdir -p /etc/nftables.d\n" + uml.write_file("/etc/nftables.conf", NFTABLES_CONF, mode=0o755))
            if machine in BOXES:                    # the box masquerades what leaves by the session it does not have yet
                script += uml.write_file(NAT_NFT, (
                    "table ip sre_nat\ndelete table ip sre_nat\ntable ip sre_nat {\n"
                    "    chain postrouting {\n        type nat hook postrouting priority srcnat; policy accept;\n"
                    "        oifname \"ppp0\" masquerade\n    }\n}\n"))
            script += "systemctl enable -q --now nftables\n"
        uml.guest_script(self, machine, script)
        if machine in TEST_LINES or machine.startswith("sub"):
            install_pppoe_probe(self.inside, machine, dial_tool=machine in TEST_LINES)

    def _again(self, machine: str) -> None:
        """A guest as it was at the start of the project."""
        self._start_guest(machine, fresh=True)
        self._given(machine)
        if machine == "bng6":
            self._site6_bng(step=2)
        for box, bng in BOXES.items():
            if machine == bng:                          # the box still holds the session of before
                if bng == "bng6":                       # whose server runs again
                    self.inside.cmd(box, BACK_ONLINE_CMD, step=3)
                else:
                    self.inside.cmd(box, DIAL_AGAIN_CMD, step=3)
            elif machine == box:                        # and the BNG that of the box, with its address
                self.inside.cmd(bng, "pkill -x pppd; true", step=2)
        if machine == "cpe6":
            self._site6_box(step=3)

    def _nft_file(self, machine: str, path: str, content: str, step: int = 1) -> None:
        """Write an nftables file in a guest and load it."""
        self.inside.file(machine, path, content, step=step)
        self.inside.cmd(machine, f"nft -f {path}", step=step)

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
        d, m, guest = self.data, f"bng{site}", self.inside
        guest.file(m, PPPOE_SERVER_OPTIONS, render_pppoe_server_options(radius=radius is not None, radattr=radattr),
                   step=step)
        if radius is not None:
            guest.cmd(m, radiusclient_server_cmd(radius), step=step)
            guest.file(m, RADIUSCLIENT_SERVERS, render_radiusclient_servers(radius, secret), permissions=0o600,
                       step=step)
        else:
            guest.file(m, CHAP_SECRETS, render_secrets(accounts), permissions=0o600, step=step)
        guest.cmd(m, pppoe_server_restart_cmd("eth1", getattr(d.ips, f"bng{site}_ppp"), d.pool_first(site),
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

    def _site6_bng(self, step: int) -> None:
        """The access concentrator of site 6 as the colleague left it, its fault included."""
        d = self.data
        self._pppoe_server(6, radius=d.ips.radius6, secret=d.p6_secret, step=step)
        commands, files = bng_fault(d.p6_bng_fault, d.fixed(6, d.p6_parts[2]))
        for path, content in files.items():
            self.inside.file("bng6", path, content, permissions=0o755, step=step)
        for command in commands:
            self.inside.cmd("bng6", command, step=step)

    def _site6_box(self, step: int) -> None:
        """The box of site 6 as the colleague left it, its two faults included."""
        d = self.data
        peer, secrets = cpe_fault_files(d.p6_cpe_fault, "eth0", "eth1", d.p6_logins[0], d.p6_passwords[0],
                                        d.p6_wrong_passwords[0])
        self.inside.file("cpe6", f"{PEERS_DIR}/{PEER_NAME}", peer, step=step)
        self.inside.file("cpe6", CHAP_SECRETS, secrets, permissions=0o600, step=step)
        mss = render_mss_fault(d.p6_mss_fault, line="eth0", port=WWW_PORTS[0])
        if mss:
            self._nft_file("cpe6", MSS_NFT, mss, step=step)
        self.inside.cmd("cpe6", f"pon {PEER_NAME}", step=step)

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

        # the machines with a kernel of their own: their addresses, the NAT of the boxes, the tools
        for m in GUESTS:
            self._start_guest(m)
            self._given(m)
        # site 1: nothing of PPPoE
        self._nc("pc1", [([d.ips.pc1], [(DEFAULT4, d.ips.cpe1_lan)])])
        # site 2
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
        self._nc("radius5", [([d.ips.radius5], [(DEFAULT4, d.ips.bng5_mgmt)])])
        self._radius("radius5", d.ips.bng5_mgmt, d.p5_secret, "".join(
            radius_fault_entry(None, d.p5_logins[n], d.p5_passwords[n], d.fixed(5, d.p5_parts[n]), "",
                               plan=d.plan(n)) for n in range(3)), step=2)
        # site 6: a whole chain, with one fault per ticket
        self._nc("radius6", [([d.ips.radius6], [(DEFAULT4, d.ips.bng6_mgmt)])])
        self._nc("pc6", [([d.ips.pc6], [(DEFAULT4, d.ips.cpe6_lan)])])
        self._radius("radius6", d.ips.bng6_mgmt, d.p6_secret, self._p6_entries(faults=True), step=2)
        self._site6_bng(step=2)
        self._site6_box(step=3)
        # site 7: the access node has the gateway address on both lines and the route of each range
        self._nc("an7", [([d.ips.an7_gateway], []), ([d.ips.an7_gateway], []),
                         ([d.ips.an7_up], [(DEFAULT4, d.ips.bng7_up)])])
        self.cmd("an7", f"ip route replace {d.nets.line7a} dev eth0")
        self.cmd("an7", f"ip route replace {d.nets.line7b} dev eth1")
        self._nc("bng7", [([d.ips.bng7_core], []), ([d.ips.bng7_up], [(d.nets.subs7, d.ips.an7_up)])])
        self._nc("home7", [([], [])])
        self._nc("sub7", [([], []), ([], [])])
        install_dhcp_probe(self, "sub7")
        for m in ("cgn4", "an7", "bng7"):
            set_ip_forward(self, m, True)

    def _solve_part1(self):
        d, guest = self.data, self.inside
        self._pppoe_server(1, accounts=list(zip(d.p1_logins, d.p1_passwords)))
        guest.file("cpe1", f"{PEERS_DIR}/{PEER_NAME}", render_peer("eth0", d.p1_logins[0]), step=2)
        guest.file("cpe1", CHAP_SECRETS, render_secrets([(d.p1_logins[0], d.p1_passwords[0])]), permissions=0o600,
                   step=2)
        self._nft_file("cpe1", MSS_NFT, render_mss_clamp(), step=2)
        guest.cmd("cpe1", redial_cmd(), step=2)
        guest.cmd("cpe1", wait_ppp_cmd(), step=2)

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
        d, guest = self.data, self.inside
        guest.file("bng5", SHAPING_SCRIPT, render_shaping_script(), permissions=0o755)
        self._pppoe_server(5, radius=d.ips.radius5, secret=d.p5_secret, radattr=True)

    def _solve_part6(self):
        d, guest = self.data, self.inside
        self._radius("radius6", d.ips.bng6_mgmt, d.p6_secret, self._p6_entries(faults=False))
        guest.cmd("bng6", bng_fault_clear_cmd(d.fixed(6, d.p6_parts[2])))
        guest.file("cpe6", f"{PEERS_DIR}/{PEER_NAME}", render_peer("eth0", d.p6_logins[0]), step=2)
        guest.file("cpe6", CHAP_SECRETS, render_secrets([(d.p6_logins[0], d.p6_passwords[0])]), permissions=0o600,
                   step=2)
        self._nft_file("cpe6", MSS_NFT, render_mss_clamp(), step=2)
        guest.cmd("cpe6", redial_cmd(), step=2)
        guest.cmd("cpe6", wait_ppp_cmd(), step=2)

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

    @sre_state(user_allowed=True, description=tr(
        "Start bng1 again as at the beginning (your work on bng1 for part 1 is lost).",
        fr="Recommencer avec bng1 comme au début (votre travail sur bng1 pour la partie 1 est perdu)."))
    def restart_bng1(self):
        self._again("bng1")

    @sre_state(user_allowed=True, description=tr(
        "Start cpe1 again as at the beginning (your work on cpe1 for part 1 is lost).",
        fr="Recommencer avec cpe1 comme au début (votre travail sur cpe1 pour la partie 1 est perdu)."))
    def restart_cpe1(self):
        self._again("cpe1")

    @sre_state(user_allowed=True, description=tr(
        "Start bng2 again as at the beginning (your work on bng2 for part 2 is lost).",
        fr="Recommencer avec bng2 comme au début (votre travail sur bng2 pour la partie 2 est perdu)."))
    def restart_bng2(self):
        self._again("bng2")

    @sre_state(user_allowed=True, description=tr(
        "Start test2 again as at the beginning (a test line: nothing to lose).",
        fr="Recommencer avec test2 comme au début (une ligne de test : rien à perdre)."))
    def restart_test2(self):
        self._again("test2")

    @sre_state(user_allowed=True, description=tr(
        "Start bng5 again as at the beginning (your work on bng5 for part 5 is lost).",
        fr="Recommencer avec bng5 comme au début (votre travail sur bng5 pour la partie 5 est perdu)."))
    def restart_bng5(self):
        self._again("bng5")

    @sre_state(user_allowed=True, description=tr(
        "Start test5 again as at the beginning (a test line: nothing to lose).",
        fr="Recommencer avec test5 comme au début (une ligne de test : rien à perdre)."))
    def restart_test5(self):
        self._again("test5")

    @sre_state(user_allowed=True, description=tr(
        "Start bng6 again as at the beginning, with the faults it had (your repairs on bng6 for part 6 are lost).",
        fr="Recommencer avec bng6 comme au début, avec les pannes qu'il avait (vos réparations sur bng6 pour la partie 6 sont perdues)."))
    def restart_bng6(self):
        self._again("bng6")

    @sre_state(user_allowed=True, description=tr(
        "Start cpe6 again as at the beginning, with the faults it had (your repairs on cpe6 for part 6 are lost).",
        fr="Recommencer avec cpe6 comme au début, avec les pannes qu'il avait (vos réparations sur cpe6 pour la partie 6 sont perdues)."))
    def restart_cpe6(self):
        self._again("cpe6")

    @sre_state(user_allowed=True, description=tr(
        "Start test6 again as at the beginning (a test line: nothing to lose).",
        fr="Recommencer avec test6 comme au début (une ligne de test : rien à perdre)."))
    def restart_test6(self):
        self._again("test6")

    @sre_state(user_allowed=False, description=tr(
        "Part 1: solution (PPPoE server of bng1, the session and the MSS clamp of cpe1)",
        fr="Partie 1 : solution (serveur PPPoE de bng1, session et MSS clamping de cpe1)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr(
        "Part 2: solution (the subscribers of radius2, bng2 authenticating and accounting by RADIUS)",
        fr="Partie 2 : solution (les abonnés de radius2, authentification et comptabilité de bng2 par RADIUS)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr(
        "Part 3: solution (Kea and the route on bng3, dhcp6c and radvd on cpe3)",
        fr="Partie 3 : solution (Kea et la route sur bng3, dhcp6c et radvd sur cpe3)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr(
        "Part 4: solution (the port blocks of cgn4, the form)",
        fr="Partie 4 : solution (les blocs de ports de cgn4, le formulaire)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr(
        "Part 5: solution (bng5: PPPoE by RADIUS and the shaping script)",
        fr="Partie 5 : solution (bng5 : PPPoE par RADIUS et le script de régulation de débit)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr(
        "Part 6: solution (the four faults of site 6 repaired)",
        fr="Partie 6 : solution (les quatre pannes du site 6 réparées)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr(
        "Bonus: solution (the relay of an7 with option 82, the pools of bng7, the lease of home7)",
        fr="Bonus : solution (le relais de an7 avec l'option 82, les plages de bng7, le bail de home7)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr(
        "Reference solution: every part and the bonus, the form filled.",
        fr="Solution de référence : toutes les parties et le bonus, le formulaire rempli."))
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


def _dec(value: float) -> dict:
    """A number with decimals for a text, one value per language: the decimal point in English, the comma in
    French."""
    text = str(value)
    return {'en': text, 'fr': text.replace('.', ',')}


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value gives one value per language (:func:`_dec`)."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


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
        inside = uml.Inside(self, GUESTS)                # the tests of a guest run in it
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
        cpe1_links = get_ppp_links(inside, "cpe1")
        cpe1_ping = pings(inside, "cpe1", www)
        pc1_check, _ = self.test("pc1", PC_CHECK_CMD, allow_error=True)
        pc1_echo = get_http_echo(self, "pc1", www, timeout=4)
        pc1_big, _ = self.test("pc1", download_cmd(www, WWW_PORTS[0]), timeout=15, allow_error=True)
        run1 = pppoe_probe(inside, "sub1", pppoe_probe_spec([
            pppoe_dial("good", d.p1_logins[1], d.p1_passwords[1]),
            pppoe_dial("badpw", d.p1_logins[1], "x" + d.p1_passwords[1]),
            pppoe_dial("pap", d.p1_logins[1], d.p1_passwords[1], auth="pap")]))
        # part 2
        run2 = pppoe_probe(inside, "sub2", pppoe_probe_spec([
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
        run5 = pppoe_probe(inside, "sub5", pppoe_probe_spec([
            pppoe_dial(name, d.p5_logins[n], d.p5_passwords[n], checks=[
                iperf3_check("down", www, WWW_IPERF_PORTS[1], reverse=True, udp=False),
                iperf3_check("up", www, WWW_IPERF_PORTS[1], kbit=UPLOAD_FACTOR * d.p5_ups[n])])
            for name, n in (("first", 1), ("second", 2))]), timeout=90)
        # part 6
        cpe6_links = get_ppp_links(inside, "cpe6")
        cpe6_ping = pings(inside, "cpe6", www)
        run6 = pppoe_probe(inside, "sub6", pppoe_probe_spec([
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
            hash="f63afe5ac4382314",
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

**Machines with a kernel of their own.** PPP belongs to the kernel: the BNGs and the boxes of sites 1, 2,
5 and 6 and the three test lines are small Debian systems with their own.

- You may `reboot` them (about ten seconds; the terminal comes back by itself), and nothing asks for it. Your files,
  the addresses and the NAT that were given are kept, and the files of `/etc/nftables.d` are loaded again. What was
  started by hand is not running any more, on site 6 too: `pppoe-server`, the session of a box (`pon isp`).
- If you spoilt one of them, *Start … again* gives it back as at the beginning; your work on that machine is lost,
  the others keep theirs.

What you configure on the other machines is not kept across a restart; nothing asks for it.
""").format(www=www, www6=www6)
            + instructor(tr("""
**For the instructor.** The states `solve_part1` … `solve_part6` and `solve_bonus` apply the reference
solution of one part, `final` applies them all (the form of part 4 is filled by its cheat answers).
Every part is graded by behaviour: the hidden machines `sub1`, `sub2`, `sub5`, `sub6` dial PPPoE
sessions (`/usr/local/sbin/pppoe_probe.py`), `sub3` asks for a prefix, `sub4c` is a third CGNAT
subscriber, `sub7` asks for DHCP leases on both lines; `radius5` is the RADIUS server of site 5.
The machines that run `pppd` are User Mode Linux guests: no privileged machine, and the lab runs with every
engine (`isp-access.py` is the same lab without them, for Kathara). The states `restart_…` are the only ones the
students may apply. An evaluation takes about half a minute (the rate measures of part 5). The faults drawn
for site 6:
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
            hash="51104006b5c99ab0",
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
            hash="c3b9f6ee7c7f75e3",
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
            hash="70e775d7c145581b",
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
            hash="435ebc1a13679e0a",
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
            hash="7e430e846b651a99",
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
            + instructor(_by_language(tr("""
**Solution.** On `bng5`:

```
{options}{set_server}
{servers}{script}chmod 755 {script_path}
{server}
```

The grader's two subscribers have the plans `{plan1}` and `{plan2}`: a TCP download must be between
{low} and {high} times the plan, and so must what `www` receives of a UDP upload offered at three times
the plan.
"""), options=heredoc(PPPOE_SERVER_OPTIONS, render_pppoe_server_options(radius=True, radattr=True)),
            set_server=radiusclient_server_cmd(d.ips.radius5),
            servers=heredoc(RADIUSCLIENT_SERVERS, render_radiusclient_servers(d.ips.radius5, d.p5_secret)),
            script=heredoc(SHAPING_SCRIPT, render_shaping_script()), script_path=SHAPING_SCRIPT, server=server5,
            plan1=d.plan(1), plan2=d.plan(2), low=_dec(RATE_LOW), high=_dec(RATE_HIGH))),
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
            hash="29523912eed24c21",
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
            hash="d348a1f94ae0c45d",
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


_TRANSLATIONS = {'fr': {
    "ISP access network (UML version): PPPoE, RADIUS, prefix delegation and CGNAT": "Réseau d'accès d'un FAI (version UML) : PPPoE, RADIUS, délégation de préfixe et CGNAT",
    "**Contents**\n": """**Sommaire**
""",
    "The access network of an operator": "Le réseau d'accès d'un opérateur",
    """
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
""": """
Entre un abonné et Internet, un opérateur exploite une chaîne de machines :

| élément | rôle |
|---------|------|
| **CPE** (la « box ») | le routeur installé chez l'abonné : il ouvre la session et la partage avec le LAN du domicile |
| **nœud d'accès** (DSLAM, OLT) | un port par ligne ; il transporte les trames Ethernet jusqu'à l'opérateur et sait par quel port elles sont arrivées |
| **BNG** (*broadband network gateway*, anciennement BRAS) | le premier routeur de l'opérateur : il termine les sessions, attribue les adresses, applique le forfait de chaque abonné |
| **serveur AAA** (RADIUS) | la base des abonnés : qui peut se connecter, avec quelle adresse et quel forfait, et la trace de chaque session |
| **CGNAT** | le traducteur qui permet à de nombreux abonnés de partager une même adresse IPv4 publique |

Un abonné est raccordé de l'une de ces deux façons. Avec **PPPoE**, la box ouvre une session PPP avec un login
et un mot de passe (sections @@ref:pppoe@@ à @@ref:radius@@). Avec **IPoE**, la box est un simple client DHCP et
l'opérateur identifie la *ligne* au lieu d'un login (section @@ref:ipoe@@).
""",
    "PPPoE: discovery and session": "PPPoE : découverte et session",
    """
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
""": """
PPP a été conçu pour un lien à deux extrémités ; Ethernet en a beaucoup. PPPoE (RFC 2516) commence par trouver
l'autre extrémité, puis transporte les trames PPP jusqu'à elle.

1. **Découverte** (EtherType `0x8863`) : le client diffuse un `PADI` ; chaque concentrateur d'accès répond
   par un `PADO` qui porte son nom ; le client en choisit un et lui envoie un `PADR` ; le concentrateur répond
   par un `PADS` qui contient l'**identifiant de session**. Un `PADT` met fin à la session.
2. **Session** (EtherType `0x8864`) : PPP fonctionne entre les deux adresses MAC. **LCP** négocie le
   lien (MRU, méthode d'authentification), puis vient l'**authentification** (section @@ref:auth@@), puis
   **IPCP** donne au client son adresse IPv4. Chaque extrémité obtient une interface `ppp0`, `ppp1`… : un
   lien point à point avec une adresse locale et l'adresse du pair.

Aucune adresse IP n'est nécessaire sur les interfaces Ethernet de la ligne : PPPoE fonctionne en dessous d'IP.

**Le serveur**, `pppoe-server` (paquet `pppoe`), écoute sur une interface et lance un `pppd` par
session :

```
pppoe-server -I eth1 -L 198.51.100.1 -R 198.51.100.10 -N 50 -C my-bng -k
```

`-L` est sa propre adresse, à son extrémité de chaque session, `-R` la première adresse donnée aux abonnés
(les sessions suivantes reçoivent les adresses suivantes), `-N` le nombre de sessions, `-C` son nom dans le
`PADO`, `-k` le PPPoE du noyau. Les options du `pppd` qu'il lance sont lues dans
`/etc/ppp/pppoe-server-options` **à chaque session** : une modification de ce fichier ne demande aucun
redémarrage. Debian ne fournit pas de service pour lui : lancez-le à la main (`pkill -x pppoe-server` l'arrête).

**Le client** est `pppd` avec le greffon `pppoe.so`. Un *fichier de pair* `/etc/ppp/peers/<nom>` contient ses
options, une par ligne :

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

Le nom de l'interface suit la ligne du greffon ; `user` est le login, dont le mot de passe est cherché dans
`/etc/ppp/chap-secrets` ; `noauth` : le client ne demande pas à l'opérateur de s'authentifier ;
`defaultroute` ajoute une route par défaut qui passe par la session ; `persist` et `maxfail 0` font rouvrir la
session indéfiniment quand elle tombe ; `noipv6` : la session ne transporte que de l'IPv4 (sans cette option,
`pppd` négocie aussi IPv6 et journalise des erreurs sur une machine qui n'a pas d'IPv6 ; la même option
convient dans les options d'un serveur). `pon <nom>` le lance, `poff <nom>` raccroche ; les options sont lues au démarrage de
`pppd`.

**Observer.** `ip addr show ppp0` (les deux adresses, le MTU), `journalctl -t pppd -f` à l'une ou l'autre
extrémité (chaque étape de LCP, l'authentification, IPCP et la raison d'un échec),
`journalctl -t pppoe-server`, `pppoe-discovery -I eth0` (quels concentrateurs répondent sur une ligne),
`tcpdump -n -e -i eth0 pppoed or pppoes`.
""",
    "PAP, CHAP and the secrets files": "PAP, CHAP et les fichiers de secrets",
    """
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
""": """
- **PAP** envoie le login et le mot de passe en clair sur la ligne.
- **CHAP** n'envoie jamais le mot de passe : le serveur envoie un défi aléatoire, le client répond par une
  empreinte (*hash*) du défi et du mot de passe, et le serveur calcule la même empreinte. Les deux extrémités
  ont donc besoin du mot de passe **en clair** : un serveur qui n'en conserve qu'une empreinte ne peut pas faire
  de CHAP.

Un serveur exige une méthode avec `require-chap` (ou `require-pap`) dans ses options ; un client en refuse une
avec `refuse-pap` ou `refuse-chap`. Quand les deux ne peuvent pas s'accorder, LCP se termine avant qu'un mot de
passe ne soit essayé.

`/etc/ppp/chap-secrets` (et `pap-secrets`) contient un compte par ligne, en quatre champs :

```
# client    serveur   secret        adresses
"alice"     *         "s3cret"      *
```

Sur le serveur, le dernier champ dit quelles adresses le compte peut utiliser (`*` : n'importe laquelle). Sur
le client, la même ligne donne le mot de passe de son propre login. Le fichier ne doit rester lisible que par
root.
""",
    "MTU 1492 and the MSS": "Le MTU de 1492 et le MSS",
    """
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
""": """
Une trame Ethernet transporte 1500 octets. PPPoE en prend 6 et PPP 2 : le MTU d'une session PPPoE est de
**1492** (options `mtu 1492` et `mru 1492`, que les deux extrémités négocient).

Une machine derrière la box garde un MTU de 1500. Quand elle ouvre une connexion TCP, elle annonce un MSS de
1460 (1500 − 20 − 20), et le serveur envoie alors des paquets de 1500 octets, qui ne passent pas dans la
session. Le routeur placé avant la session les jette et renvoie une erreur ICMP *fragmentation needed* :
c'est la découverte du MTU du chemin, et elle fonctionne tant que l'erreur parvient au serveur. Beaucoup de
pare-feu jettent l'ICMP : le serveur n'apprend jamais rien, continue d'envoyer les mêmes paquets, et la
connexion se bloque dès qu'elle transporte un paquet de taille maximale. Les petites pages se chargent, les
gros téléchargements jamais : un **trou noir PMTUD**.

Les opérateurs ne comptent pas sur l'autre extrémité : le routeur placé à un bout de la session réécrit
l'option MSS des segments TCP SYN qui le traversent (**MSS clamping**), à 1452 (1492 − 40) en IPv4. Avec
nftables :

```
table inet mss {
    chain forward {
        type filter hook forward priority mangle; policy accept;
        oifname "ppp0" tcp flags syn tcp option maxseg size set rt mtu
    }
}
```

`rt mtu` est le MTU de la route par laquelle le paquet sort, moins les en-têtes : sur le routeur qui *émet*
dans la session, il donne 1452. Sur un routeur qui *reçoit* de la session et fait suivre vers Ethernet, la
route a un MTU de 1500 : la valeur doit donc être écrite (`… size set 1452`, avec un filtre sur `iifname`).
Seuls les paquets routés passent par le hook `forward` ; `tcp flags syn` sélectionne le SYN et le SYN-ACK.
`nft -f <fichier>` charge un fichier, `nft list ruleset` montre ce qui est chargé.

Pour le voir : `ping -M do -s 1464 <adresse>` passe à travers une session et `-s 1465` ne passe pas (1464 + 28 =
1492) ; `tcpdump -n -i ppp0 'tcp[tcpflags] & tcp-syn != 0'` montre l'option `mss` des segments SYN.
""",
    "RADIUS for subscribers": "RADIUS pour les abonnés",
    """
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
""": """
Un BNG qui a des milliers d'abonnés ne tient aucun fichier de comptes : il interroge un serveur RADIUS
(RFC 2865, UDP 1812), avec lequel il partage un **secret**.

- `Access-Request` : le login, le défi CHAP et sa réponse, et qui fait la demande (`NAS-IP-Address`,
  `NAS-Port`).
- `Access-Accept` avec les paramètres de la session (`Framed-IP-Address` : l'adresse à donner,
  `Filter-Id`, `Session-Timeout`…), ou `Access-Reject`.
- **Comptabilité** (*accounting*, RFC 2866, UDP 1813) : un `Accounting-Request` avec `Acct-Status-Type = Start`
  quand la session s'établit et `Stop` quand elle se termine (durée, octets, cause). C'est la trace légale de
  qui détenait quelle adresse à quel moment.

**FreeRADIUS** (`/etc/freeradius/3.0/`, unité `freeradius`) :

- `clients.conf` : qui peut interroger le serveur.

```
client my-bng {
    ipaddr = 192.0.2.1
    secret = a-shared-secret
}
```

- `mods-config/files/authorize` (le « fichier users ») : une entrée par abonné. La première ligne contient le
  login et les attributs de **contrôle** (*check items*), les lignes indentées les attributs de **réponse**
  (*reply items*), séparés par des virgules :

```
alice   Cleartext-Password := "s3cret"
        Framed-IP-Address = 198.51.100.77,
        Filter-Id = "gold"
```

  Le fichier est lu depuis le début et la lecture s'arrête à la première entrée qui correspond. Le fichier du
  paquet se termine par des entrées `DEFAULT`, dont l'une correspond à toute requête PPP : **écrivez vos
  entrées au-dessus**. `:=` pose une valeur ; `==` *compare* avec un attribut de la requête, et aucune requête
  ne porte de `Cleartext-Password`.
- La comptabilité est écrite par le module `detail` dans
  `/var/log/freeradius/radacct/<adresse du client>/detail-<date>`.
- `freeradius -XC` vérifie la configuration ; `systemctl stop freeradius; freeradius -X` lance le serveur
  au premier plan et montre comment chaque requête est traitée.
- FreeRADIUS 3.2 écrit un avertissement très visible (*BlastRADIUS*) à chaque requête de `pppd`, dont le
  client RADIUS n'envoie pas de `Message-Authenticator`. Il a raison sur un vrai réseau, et ne change rien ici.

**pppd comme client RADIUS** : deux greffons dans les options du serveur.

```
plugin radius.so
plugin radattr.so
```

`radius.so` envoie l'authentification et la comptabilité aux serveurs nommés dans
`/etc/radiusclient/radiusclient.conf` (lignes `authserver <adresse>:1812` et
`acctserver <adresse>:1813`), avec le secret de chaque serveur dans `/etc/radiusclient/servers`
(`<adresse> <secret>` par ligne). Les comptes de `chap-secrets` ne sont alors plus utilisés.
`radattr.so` écrit les attributs de l'`Access-Accept` dans `/var/run/radattr.<interface>`, un
`Nom valeur` par ligne.
""",
    "IPv6 for a subscriber: prefix delegation": "IPv6 pour un abonné : la délégation de préfixe",
    """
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
""": """
En IPv6, un abonné ne reçoit pas une adresse unique : l'opérateur donne à la box tout un **préfixe**,
typiquement un /56 (256 réseaux en /64), par la **délégation de préfixe** de DHCPv6 (RFC 8415). Deux préfixes
ne doivent pas être confondus : le /64 de la *ligne* entre le BNG et la box, et le préfixe *délégué* à la box
pour les réseaux situés derrière elle.

- La box (le *routeur demandeur*) envoie un `SOLICIT` avec une option `IA_PD` ; le serveur répond
  `ADVERTISE`, puis viennent `REQUEST` et `REPLY` comme pour une adresse. Le client est connu par son **DUID**,
  pas par son adresse MAC.
- Le BNG doit **router** le préfixe délégué vers la box ; le serveur DHCPv6 ne fait que l'attribuer.
- La box découpe des réseaux /64 dans le préfixe, en place un sur chaque LAN et l'annonce par des annonces de
  routeur : les machines du LAN se configurent seules (SLAAC).

**Kea** (`/etc/kea/kea-dhcp6.conf`, un fichier JSON ; unité `kea-dhcp6-server`) :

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

`subnet` est le préfixe de la ligne, `pd-pools` la plage dans laquelle les préfixes délégués sont découpés
(`delegated-len` bits chacun), `reservations` donne à un client toujours le même préfixe. `kea-dhcp6 -t <fichier>`
vérifie le fichier, les baux sont dans `/var/lib/kea/kea-leases6.csv`, le journal dans
`journalctl -u kea-dhcp6-server`.

**La box** : `dhcp6c` (paquet `wide-dhcpv6-client`, `/etc/wide-dhcpv6/dhcp6c.conf` ; l'interface sur laquelle
il tourne est `INTERFACES` dans `/etc/default/wide-dhcpv6-client`, l'unité `wide-dhcpv6-client`) :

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

Il demande un préfixe sur `eth0` et donne à `eth1` le /64 numéro `sla-id` de ce préfixe. `sla-len` est ce qu'il
faut ajouter à la longueur du préfixe délégué pour atteindre 64 : 8 pour un /56. Avec le préfixe
`2001:db8:1ff:ff00::/56` et `sla-id 1`, `eth1` reçoit une adresse dans `2001:db8:1ff:ff01::/64`.

**radvd** (`/etc/radvd.conf`, unité `radvd`) annonce le préfixe que porte une interface sans le nommer :

```
interface eth1 {
    AdvSendAdvert on;
    MaxRtrAdvInterval 10;
    prefix ::/64 { };
};
```

Une machine ne sollicite une annonce que lorsque son interface s'active ; ensuite, elle attend la prochaine
annonce périodique (jusqu'à `MaxRtrAdvInterval`, 600 secondes par défaut). `rdisc6 eth0` en sollicite une,
`ip -6 addr` et `ip -6 route` montrent le résultat.
""",
    "Carrier-grade NAT": "NAT d'opérateur (carrier-grade NAT)",
    """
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
""": """
Un opérateur a moins d'adresses IPv4 publiques que d'abonnés. Avec le **CGNAT**, les abonnés reçoivent des
adresses de l'*espace d'adresses partagé* `100.64.0.0/10` (RFC 6598, réservé à cet usage), et un traducteur
de l'opérateur en fait correspondre un grand nombre à une seule adresse publique. Ce sont les 65536 ports de
cette adresse qui sont partagés.

- **Blocs de ports** : chaque abonné reçoit une plage de ports d'une adresse publique. Un abonné ne peut pas
  épuiser les ports des autres, et une seule ligne de journal l'identifie : (adresse publique, bloc).
- **NAT déterministe** : le bloc est *calculé* à partir de l'adresse de l'abonné. Rien n'a besoin d'être
  journalisé pour la traduction elle-même : le plan répond. Exemple : des blocs de 2048 ports à partir du
  port 1024 ; l'abonné numéro 3 (la troisième adresse du réseau d'accès, `100.64.0.3`) utilise les ports
  1024 + 2 × 2048 = 5120 à 7167. Une adresse publique sert alors (65536 − 1024) div 2048 = 31
  abonnés.
- **Ce qu'un signalement d'abus doit contenir** : l'adresse publique, le **port source** et l'**heure**. Le
  port donne le bloc, donc l'adresse de l'abonné ; le journal des sessions (comptabilité RADIUS, baux
  DHCP) dit qui détenait cette adresse *à ce moment-là*. Sans le port, un signalement désigne tous les
  abonnés de l'adresse publique.

Avec nftables, un dictionnaire (*map*) qui associe à l'adresse de l'abonné une adresse publique et une plage
de ports :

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

La première règle traduit TCP et UDP à l'intérieur du bloc ; la seconde attrape ce qui n'a pas de port
(ICMP). Personne ne tape des centaines d'entrées : une boucle shell écrit le fichier, `nft -f` le charge.
`conntrack -L` liste les traductions en cours.
""",
    "A rate per subscriber": "Un débit par abonné",
    """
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
""": """
Le forfait que paie un abonné est appliqué sur le BNG, par session, et vient de RADIUS, de sorte que le
BNG ne détient aucune donnée d'abonné.

- Quand une session s'établit, `pppd` exécute `/etc/ppp/ip-up`, qui sous Debian lance chaque exécutable de
  `/etc/ppp/ip-up.d/` (`run-parts` : un fichier dont le nom contient un point, comme `shape.sh`, est ignoré).
  Les scripts voient `PPP_IFACE` (l'interface, `ppp3`), `PPP_LOCAL`, `PPP_REMOTE` (l'adresse de
  l'abonné). Le fichier `/var/run/radattr.$PPP_IFACE` du greffon `radattr.so` est déjà là.
- Le **sens descendant** est ce que le BNG *envoie* dans la session : une file d'attente sur l'interface le
  régule.

```
tc qdisc replace dev ppp3 root tbf rate 50000kbit burst 32kb latency 50ms
```

- Le **sens montant** est ce que le BNG *reçoit* de la session : rien ne peut y être mis en file d'attente,
  l'excédent est jeté par un *policer* sur le hook d'entrée (*ingress*).

```
tc qdisc replace dev ppp3 handle ffff: ingress
tc filter replace dev ppp3 parent ffff: protocol ip prio 1 u32 match u32 0 0 \\
    police rate 10000kbit burst 64kb drop flowid :1
```

`tc -s qdisc show dev ppp3` et `tc -s filter show dev ppp3 parent ffff:` montrent les règles et leurs
compteurs. Pour mesurer depuis un abonné : `iperf3 -c <serveur>` (sens montant) et `iperf3 -c <serveur> -R`
(sens descendant).
""",
    "IPoE and DHCP option 82": "IPoE et l'option 82 de DHCP",
    """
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
""": """
Avec IPoE, il n'y a ni session ni login : la box est un client DHCP. L'opérateur doit pourtant savoir
*quelle ligne* demande. Le nœud d'accès, qui relaie DHCP vers le serveur, l'écrit dans la requête :
l'**option 82**, les informations de l'agent relais (RFC 3046), dont la sous-option *circuit-id* nomme le port
par lequel la requête est arrivée. Le serveur répond à travers le relais, qui retire l'option et envoie la
réponse par ce même port. Un abonné ne peut pas la falsifier : c'est le relais qui l'écrit, du côté de
l'opérateur.

- **Le relais**, `dhcrelay` de l'ISC : `dhcrelay -a -i eth0 -i eth1 -i eth2 192.0.2.53` écoute sur les
  interfaces listées (les lignes **et** celle qui mène au serveur) et relaie vers le serveur ; `-a` ajoute
  l'option 82, avec le nom de l'interface d'arrivée comme circuit-id.
- **Le serveur**, `dhcpd` de l'ISC (`/etc/dhcp/dhcpd.conf`, l'interface dans `INTERFACESv4` de
  `/etc/default/isc-dhcp-server`, unité `isc-dhcp-server` ; tant que `INTERFACESv4` est vide, l'unité lance
  aussi un serveur DHCPv6 et finit en `failed` quand celui-ci n'a pas de configuration) : une **classe** par
  ligne, et des plages réservées à une classe.

```
class "line-7" { match if option agent.circuit-id = "eth0"; }
subnet 192.0.2.0 netmask 255.255.255.0 { }
subnet 198.51.100.0 netmask 255.255.255.0 {
    option routers 198.51.100.1;
    pool { allow members of "line-7"; range 198.51.100.16 198.51.100.30; }
}
```

  Le serveur doit avoir une déclaration `subnet` pour le réseau de sa propre interface (vide ici), et une
  pour le réseau de l'adresse de relais que portent les requêtes. `dhcpd -t` vérifie le fichier ; un bail de
  `/var/lib/dhcp/dhcpd.leases` enregistre le circuit-id pour lequel il a été accordé.
""",
    "Troubleshooting a line": "Diagnostic d'une ligne",
    """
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
""": """
Une session se construit par étapes, et chaque étape qui échoue a son propre symptôme. Trouvez la première
étape qui échoue ; ce qui vient après elle ne peut pas fonctionner.

| étape | symptôme en cas d'échec | où regarder |
|-------|-------------------------|-------------|
| découverte | `Timeout waiting for PADO packets` | l'interface du fichier de pair, `pppoe-discovery`, `pppoe-server` tourne-t-il sur la ligne ? |
| LCP | `LCP terminated by peer (peer refused to authenticate)` | les méthodes que chaque extrémité exige ou refuse ; un client sans ligne pour son `user` dans `chap-secrets` donne le même message |
| authentification | `CHAP authentication failed` | le login et le mot de passe du client ; sur le serveur, `chap-secrets` ou l'entrée RADIUS (`freeradius -X` dit pourquoi) |
| IPCP | pas d'adresse | la plage, `Framed-IP-Address` |
| routage, filtrage | la session est établie et rien ne répond | sur le BNG : `ip route get`, `ip rule`, `nft list ruleset`, `tc qdisc`, les scripts de `/etc/ppp/ip-up.d` |
| MTU | les petites pages se chargent, les gros téléchargements se bloquent | le MSS clamping : quel hook, quelle interface, quelle valeur, quels paquets |

Comparez avec la référence : ce que dit la base clients (login, mot de passe, adresse) face à ce que
détient chaque machine. Changez une seule chose à la fois, et rouvrez la session après une modification sur le
client : `pppd` lit ses options à son démarrage.
""",
    "Start bng1 again as at the beginning (your work on bng1 for part 1 is lost).": "Recommencer avec bng1 comme au début (votre travail sur bng1 pour la partie 1 est perdu).",
    "Start cpe1 again as at the beginning (your work on cpe1 for part 1 is lost).": "Recommencer avec cpe1 comme au début (votre travail sur cpe1 pour la partie 1 est perdu).",
    "Start bng2 again as at the beginning (your work on bng2 for part 2 is lost).": "Recommencer avec bng2 comme au début (votre travail sur bng2 pour la partie 2 est perdu).",
    "Start test2 again as at the beginning (a test line: nothing to lose).": "Recommencer avec test2 comme au début (une ligne de test : rien à perdre).",
    "Start bng5 again as at the beginning (your work on bng5 for part 5 is lost).": "Recommencer avec bng5 comme au début (votre travail sur bng5 pour la partie 5 est perdu).",
    "Start test5 again as at the beginning (a test line: nothing to lose).": "Recommencer avec test5 comme au début (une ligne de test : rien à perdre).",
    "Start bng6 again as at the beginning, with the faults it had (your repairs on bng6 for part 6 are lost).": "Recommencer avec bng6 comme au début, avec les pannes qu'il avait (vos réparations sur bng6 pour la partie 6 sont perdues).",
    "Start cpe6 again as at the beginning, with the faults it had (your repairs on cpe6 for part 6 are lost).": "Recommencer avec cpe6 comme au début, avec les pannes qu'il avait (vos réparations sur cpe6 pour la partie 6 sont perdues).",
    "Start test6 again as at the beginning (a test line: nothing to lose).": "Recommencer avec test6 comme au début (une ligne de test : rien à perdre).",
    "Part 1: solution (PPPoE server of bng1, the session and the MSS clamp of cpe1)": "Partie 1 : solution (serveur PPPoE de bng1, session et MSS clamping de cpe1)",
    "Part 2: solution (the subscribers of radius2, bng2 authenticating and accounting by RADIUS)": "Partie 2 : solution (les abonnés de radius2, authentification et comptabilité de bng2 par RADIUS)",
    "Part 3: solution (Kea and the route on bng3, dhcp6c and radvd on cpe3)": "Partie 3 : solution (Kea et la route sur bng3, dhcp6c et radvd sur cpe3)",
    "Part 4: solution (the port blocks of cgn4, the form)": "Partie 4 : solution (les blocs de ports de cgn4, le formulaire)",
    "Part 5: solution (bng5: PPPoE by RADIUS and the shaping script)": "Partie 5 : solution (bng5 : PPPoE par RADIUS et le script de régulation de débit)",
    "Part 6: solution (the four faults of site 6 repaired)": "Partie 6 : solution (les quatre pannes du site 6 réparées)",
    "Bonus: solution (the relay of an7 with option 82, the pools of bng7, the lease of home7)": "Bonus : solution (le relais de an7 avec l'option 82, les plages de bng7, le bail de home7)",
    "Reference solution: every part and the bonus, the form filled.": "Solution de référence : toutes les parties et le bonus, le formulaire rempli.",
    "How this lab works": "Fonctionnement du TP",
    """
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

**Machines with a kernel of their own.** PPP belongs to the kernel: the BNGs and the boxes of sites 1, 2,
5 and 6 and the three test lines are small Debian systems with their own.

- You may `reboot` them (about ten seconds; the terminal comes back by itself), and nothing asks for it. Your files,
  the addresses and the NAT that were given are kept, and the files of `/etc/nftables.d` are loaded again. What was
  started by hand is not running any more, on site 6 too: `pppoe-server`, the session of a box (`pon isp`).
- If you spoilt one of them, *Start … again* gives it back as at the beginning; your work on that machine is lost,
  the others keep theirs.

What you configure on the other machines is not kept across a restart; nothing asks for it.
""": """
Lisez d'abord l'onglet **Informations**. Vous exploitez le réseau d'accès d'un petit opérateur : sept sites
autour d'un serveur, `www`. Chaque site est une partie du TP ; les parties sont indépendantes et peuvent être
faites dans n'importe quel ordre. Les valeurs ci-dessous sont celles de **votre** projet.

**Le serveur `www`** ({www}, IPv6 `{www6}`) tient lieu d'Internet. Vous ne pouvez pas y ouvrir de terminal. Il offre :

| service | comment le demander |
|---------|---------------------|
| une page qui dit depuis quelle adresse et quel port elle a été demandée | `curl http://{www}/` |
| un gros fichier | `curl -m 8 -o /dev/null http://{www}:8000/big.bin` (aussi sur le port 8001, et en IPv6) |
| un serveur `iperf3` | `iperf3 -c {www}` |

**Les sites.** Chaque BNG atteint `www` par son `eth0` ; les lignes ne portent aucune adresse IP.

| site | partie | machines | ce qui est en place au départ |
|------|--------|----------|-------------------------------|
| 1 | PPPoE | `bng1`, `cpe1`, `pc1` | les adresses ; `cpe1` applique un `masquerade` à ce qui sort par `ppp0` |
| 2 | RADIUS | `bng2`, `radius2`, `test2` | les adresses ; FreeRADIUS installé, non démarré |
| 3 | délégation de préfixe IPv6 | `bng3`, `cpe3`, `pc3` | les adresses IPv6 de la ligne |
| 4 | CGNAT | `cgn4`, `sub4a`, `sub4b` | les adresses, l'adresse publique, un journal des sessions |
| 5 | un débit par abonné | `bng5`, `test5` | les adresses ; un serveur RADIUS sans terminal |
| 6 | dépannage | `bng6`, `radius6`, `cpe6`, `pc6`, `test6` | tout, avec quatre pannes |
| 7 | bonus : IPoE et option 82 | `an7`, `bng7`, `home7` | les adresses et les routes |

Chaque site a aussi des abonnés que vous ne voyez pas : à chaque évaluation, ils ouvrent une session, demandent
un préfixe ou une adresse, et essaient d'atteindre `www`. C'est ainsi que votre travail est vérifié : par ce
qu'obtient un abonné.

**Outils.** `test2`, `test5` et `test6` ont la commande `pppoe-dial LOGIN MOT_DE_PASSE` : elle ouvre une session
PPPoE au premier plan, affiche ce que dit `pppd` et raccroche sur Ctrl-C (`--pap` demande PAP,
`--interface ethN` choisit la ligne). Une session laissée ouverte garde son adresse : **raccrochez avant une
évaluation**, sinon l'abonné de l'évaluation qui utilise le même compte n'est pas routé.

**Des machines avec un noyau à elles.** PPP est l'affaire du noyau : les BNG et les box des sites 1, 2, 5 et 6
et les trois lignes de test sont de petits systèmes Debian qui ont le leur.

- Vous pouvez les redémarrer (`reboot` : une dizaine de secondes, le terminal revient tout seul), et rien ne le
  demande. Vos fichiers, les adresses et le NAT fournis sont conservés, et les fichiers de `/etc/nftables.d` sont
  chargés à nouveau. Ce qui a été lancé à la main ne tourne plus, sur le site 6 non plus : `pppoe-server`, la
  session d'une box (`pon isp`).
- Si vous avez abîmé l'une d'elles, *Recommencer avec …* la rend comme au début ; votre travail sur cette machine est
  perdu, les autres gardent le leur.

Ce que vous configurez sur les autres machines n'est pas conservé à leur redémarrage ; rien ne le demande.
""",
    """
**For the instructor.** The states `solve_part1` … `solve_part6` and `solve_bonus` apply the reference
solution of one part, `final` applies them all (the form of part 4 is filled by its cheat answers).
Every part is graded by behaviour: the hidden machines `sub1`, `sub2`, `sub5`, `sub6` dial PPPoE
sessions (`/usr/local/sbin/pppoe_probe.py`), `sub3` asks for a prefix, `sub4c` is a third CGNAT
subscriber, `sub7` asks for DHCP leases on both lines; `radius5` is the RADIUS server of site 5.
The machines that run `pppd` are User Mode Linux guests: no privileged machine, and the lab runs with every
engine (`isp-access.py` is the same lab without them, for Kathara). The states `restart_…` are the only ones the
students may apply. An evaluation takes about half a minute (the rate measures of part 5). The faults drawn
for site 6:
box `{cpe_fault}`, RADIUS entry `{radius_fault}`, BNG `{bng_fault}`, MSS `{mss_fault}`.
""": """
**Pour l'enseignant.** Les états `solve_part1` … `solve_part6` et `solve_bonus` appliquent la solution de
référence d'une partie, `final` les applique toutes (le formulaire de la partie 4 est rempli par ses réponses
de triche). Chaque partie est évaluée sur le comportement : les machines cachées `sub1`, `sub2`, `sub5`, `sub6`
ouvrent des sessions PPPoE (`/usr/local/sbin/pppoe_probe.py`), `sub3` demande un préfixe, `sub4c` est un
troisième abonné du CGNAT, `sub7` demande des baux DHCP sur les deux lignes ; `radius5` est le serveur RADIUS du
site 5. Les machines où tourne `pppd` sont des invités User Mode Linux : aucune machine privilégiée, et le TP tourne
avec tous les moteurs (`isp-access.py` est le même TP sans eux, pour Kathara). Les états `restart_…` sont les seuls
que les étudiants peuvent appliquer. Une évaluation prend environ une demi-minute (les mesures de débit de la
partie 5). Les pannes tirées pour le site 6 : box `{cpe_fault}`, entrée RADIUS `{radius_fault}`, BNG
`{bng_fault}`, MSS `{mss_fault}`.
""",
    "Part 1 — PPPoE: the server, the box, the MSS": "Partie 1 — PPPoE : le serveur, la box, le MSS",
    "Part 1 — A PPPoE line": "Partie 1 — Une ligne PPPoE",
    """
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
""": """
Sections @@ref:pppoe@@, @@ref:auth@@ et @@ref:mtu@@.

Site 1 : la ligne `line1` relie `bng1` (`eth1`) et la box `cpe1` (`eth0`). `pc1` ({pc1}) est derrière
`cpe1` ({cpe1_lan}), qui applique déjà un `masquerade` à ce qui sort par `ppp0` (table `ip sre_nat` :
conservez-la). Rien de PPPoE n'est configuré.

1. Sur `bng1`, lancez un serveur PPPoE sur `eth1` : CHAP exigé, MTU et MRU de 1492, sa propre adresse
   `{local}`, les abonnés numérotés à partir de `{first}`, {count} sessions. Deux comptes :

| login | mot de passe | |
|-------|--------------|---|
| `{login}` | `{password}` | la box `cpe1` |
| `{login2}` | `{password2}` | un autre abonné de la ligne |

2. Sur `cpe1`, écrivez un pair `isp` qui ouvre la session sur `eth0` avec le premier compte, fait passer sa
   route par défaut par la session et la rouvre de lui-même quand elle tombe. Lancez-le : `ping {www}` doit
   répondre depuis `cpe1`.
3. Depuis `pc1`, `curl http://{www}/` répond maintenant, mais
   `curl -m 8 -o /dev/null http://{www}:8000/big.bin` se bloque. Corrigez cela du côté de l'opérateur ou sur
   la box : `pc1` est la machine du client et garde son MTU de 1500.

Ce qui est vérifié : la session de `cpe1` ; un abonné de la même ligne qui ouvre une session avec le second
compte, avec un mauvais mot de passe et en PAP ; la page et le gros fichier depuis `pc1`.
""",
    """
**Hint 1.** The server is one command and two files (its options, the accounts): section @@ref:pppoe@@
and @@ref:auth@@. The box is a peer file, the secrets file and `pon`: section @@ref:pppoe@@. The
download that hangs is explained in section @@ref:mtu@@.
""": """
**Indice 1.** Le serveur, c'est une commande et deux fichiers (ses options, les comptes) : sections
@@ref:pppoe@@ et @@ref:auth@@. La box, c'est un fichier de pair, le fichier de secrets et `pon` : section
@@ref:pppoe@@. Le téléchargement qui se bloque est expliqué dans la section @@ref:mtu@@.
""",
    """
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
""": """
**Indice 2.**

- `pppoe-server` lit les options de ses sessions dans `/etc/ppp/pppoe-server-options` : la méthode qu'il
  exige, `mtu` et `mru`. Les comptes sont des lignes de `/etc/ppp/chap-secrets`.
- Sur `cpe1`, l'interface de la ligne suit `plugin pppoe.so` dans `/etc/ppp/peers/isp`, et le
  mot de passe du `user` est une ligne du `/etc/ppp/chap-secrets` de `cpe1`.
- `journalctl -t pppd -f`, sur l'une ou l'autre machine, dit où une session s'arrête. `ip addr show ppp0`
  montre les deux adresses et le MTU.
- Le gros fichier : les paquets de `www` sont trop gros pour la session, et `www` n'en est jamais informé.
  Abaissez le MSS des segments SYN que `cpe1` fait suivre dans `ppp0`. Abaisser le MTU de `pc1` n'est pas
  une réponse.
""",
    """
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
""": """
**Indice 3.** Sur `bng1` : `require-chap`, `mtu 1492` et `mru 1492` dans `/etc/ppp/pppoe-server-options`, une
ligne `"login" * "mot de passe" *` par compte dans `/etc/ppp/chap-secrets`, puis

```
{server}
```

Sur `cpe1`, `/etc/ppp/peers/isp` contient `plugin pppoe.so`, `eth0`, `user "{login}"`, `noauth`,
`defaultroute`, `persist`, `maxfail 0`, `mtu 1492`, `mru 1492` ; `/etc/ppp/chap-secrets` contient
`"{login}" * "{password}" *` ; puis `pon isp`. Le clamping, dans une nouvelle table chargée avec `nft -f` :

```
table inet mss {{
    chain forward {{
        type filter hook forward priority mangle; policy accept;
        oifname "ppp0" tcp flags syn tcp option maxseg size set rt mtu
    }}
}}
```
""",
    """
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
""": """
**Solution.** Sur `bng1` :

```
{bng1}{server}
```

Sur `cpe1` :

```
{cpe1}nft -f {mss_nft}
pon isp
```

Le clamping peut aussi se faire sur `bng1`, avec la valeur écrite (`iifname "ppp*" tcp flags syn tcp option maxseg
size set 1452` dans une chaîne `forward`) : là, la route du paquet a un MTU de 1500, et `rt mtu`
ne changerait rien.
""",
    "cpe1: session up, an address of the pool, MTU 1492": "cpe1 : session établie, une adresse de la plage, MTU 1492",
    "cpe1 reaches www through its session": "cpe1 atteint www par sa session",
    "a subscriber of the line is accepted with the second account": "un abonné de la ligne est accepté avec le second compte",
    "a wrong password and PAP are refused": "un mauvais mot de passe et PAP sont refusés",
    "pc1 gets the page of www": "pc1 obtient la page de www",
    "pc1 (MTU 1500) downloads the whole large file": "pc1 (MTU 1500) télécharge le gros fichier en entier",
    "Part 2 — RADIUS: authentication, addresses, accounting": "Partie 2 — RADIUS : authentification, adresses, comptabilité",
    "Part 2 — Subscribers in RADIUS": "Partie 2 — Les abonnés dans RADIUS",
    """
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
""": """
Section @@ref:radius@@.

Site 2 : `bng2` a la ligne `line2` sur `eth1` et un réseau d'administration sur `eth2` ({bng2_mgmt}), où se
trouve `radius2` ({radius2}). FreeRADIUS est installé sur `radius2`, tel que le paquet le laisse, et n'est pas
démarré. Rien de PPPoE n'est configuré sur `bng2`. `test2` est une ligne de test : `pppoe-dial LOGIN MOT_DE_PASSE`.

1. Sur `radius2` : acceptez les requêtes de `bng2` avec le secret `{secret}`, et créez deux abonnés,
   chacun avec son mot de passe et l'adresse qu'il doit toujours recevoir :

| login | mot de passe | adresse |
|-------|--------------|---------|
| `{login}` | `{password}` | `{address}` |
| `{login2}` | `{password2}` | `{address2}` |

2. Sur `bng2` : un serveur PPPoE sur `eth1` comme dans la partie 1 (CHAP exigé, MTU et MRU de 1492, sa propre
   adresse `{local}`, une plage à partir de `{first}`, {count} sessions), **sans aucun compte** sur `bng2` :
   `pppd` interroge `radius2`, et lui envoie la comptabilité de chaque session.
3. Ouvrez une session depuis `test2` avec chaque compte, vérifiez l'adresse obtenue et que `ping {www}`
   répond, raccrochez, puis lisez la comptabilité de votre session sur `radius2`.

Ce qui est vérifié : un abonné de la ligne ouvre une session avec chaque compte, avec un mauvais mot de passe
et avec un login qui n'existe pas, et demande la page de `www` ; les enregistrements Start et Stop de sa
session sur `radius2`.
""",
    """
**Hint 1.** Section @@ref:radius@@ names the two files of FreeRADIUS to change (who may ask, the
subscribers), the two plugins of `pppd` and the two files of its RADIUS client.
""": """
**Indice 1.** La section @@ref:radius@@ nomme les deux fichiers de FreeRADIUS à modifier (qui peut interroger
le serveur, les abonnés), les deux greffons de `pppd` et les deux fichiers de son client RADIUS.
""",
    """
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
""": """
**Indice 2.**

- Sur `radius2` : un bloc `client` dans `clients.conf` ; les abonnés dans `mods-config/files/authorize`,
  **au-dessus** des entrées du paquet (l'une d'elles correspond à toute requête PPP et termine la recherche).
  CHAP a besoin de `Cleartext-Password`, posé avec `:=` ; l'adresse est l'attribut de réponse
  `Framed-IP-Address`. `freeradius -XC` vérifie, `systemctl restart freeradius` le démarre.
- Sur `bng2` : `plugin radius.so` dans les options du serveur ; l'adresse de `radius2` dans les lignes
  `authserver` et `acctserver` de `/etc/radiusclient/radiusclient.conf` ; le secret dans
  `/etc/radiusclient/servers`.
- Une session refusée : `journalctl -t pppd` sur `bng2`, et sur `radius2` arrêtez le service et lancez
  `freeradius -X`, qui montre chaque requête et pourquoi elle est rejetée.
- La comptabilité : `/var/log/freeradius/radacct/` sur `radius2`, un répertoire par client.
""",
    """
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
""": """
**Indice 3.** Sur `radius2`, à la fin de `/etc/freeradius/3.0/clients.conf` :

```
{client}
```

et au **début** de `/etc/freeradius/3.0/mods-config/files/authorize` :

```
{entries}
```

puis `systemctl restart freeradius`. Sur `bng2` : `/etc/ppp/pppoe-server-options` comme dans la partie 1, plus
la ligne `plugin radius.so` ; `authserver {radius2}:1812` et `acctserver {radius2}:1813` dans
`/etc/radiusclient/radiusclient.conf` ; la ligne `{radius2} {secret}` dans `/etc/radiusclient/servers` ; puis

```
{server}
```
""",
    """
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
""": """
**Solution.** Sur `radius2` :

```
cat >> {clients_file} <<'EOF'
{client}
EOF
{users_new}cat /root/users.new {pristine}/3.0/mods-config/files/authorize > {users_file}
systemctl restart freeradius
```

Sur `bng2` :

```
{options}{set_server}
{servers}{server}
```

La comptabilité d'une session : `cat /var/log/freeradius/radacct/{bng2_mgmt}/detail-*`.
""",
    "the first subscriber is accepted and gets its address": "le premier abonné est accepté et reçoit son adresse",
    "the second subscriber is accepted and gets its address": "le second abonné est accepté et reçoit son adresse",
    "a wrong password and an unknown login are refused": "un mauvais mot de passe et un login inconnu sont refusés",
    "a subscriber reaches www from its fixed address": "un abonné atteint www depuis son adresse fixe",
    "radius2 records the start of the session": "radius2 enregistre le début de la session",
    "radius2 records the end of the session": "radius2 enregistre la fin de la session",
    "Part 3 — IPv6: prefix delegation": "Partie 3 — IPv6 : délégation de préfixe",
    "Part 3 — A prefix for the box": "Partie 3 — Un préfixe pour la box",
    """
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
""": """
Section @@ref:pd@@.

Le site 3 est en IPv6 seulement. Sur la ligne `line3` (`{line}`), `bng3` est `{bng3_line}` (`eth1`) et la box
`cpe3` est `{cpe3_line}` (`eth0`), avec sa route par défaut par `bng3` : tout cela est en place. `pc3` est derrière
`cpe3` (`eth1`) et attend une annonce de routeur. L'opérateur délègue des préfixes /56 découpés dans
`{pool}`. Le DUID de `cpe3` est `{duid}` (son `dhcp6c` l'utilise déjà).

1. Sur `bng3`, configurez Kea pour déléguer sur la ligne des préfixes /56 de `{pool}`, et pour donner à
   `cpe3` toujours le même : `{reserved}`.
2. Sur `bng3`, routez ce préfixe vers `cpe3`.
3. Sur `cpe3`, demandez un préfixe sur `eth0` avec `dhcp6c`, et donnez à `eth1` le réseau numéro
   **{sla_id}** du préfixe (en décimal ; `{sla_hex}` en hexadécimal) : `{lan}`.
4. Sur `cpe3`, annoncez ce réseau sur `eth1` avec radvd. `pc3` se configure alors tout seul, et
   `ping -6 {www6}` répond depuis `pc3`.

Ce qui est vérifié : une autre box de la ligne, avec un autre DUID, se voit proposer un /56 de la plage ; Kea
a accordé à `cpe3` le bail de `{reserved}` ; l'adresse de `eth1` de `cpe3` ; l'adresse de `pc3` et son ping.
""",
    """
**Hint 1.** Section @@ref:pd@@ shows a Kea configuration with a pool of delegated prefixes and a
reservation, the `dhcp6c.conf` of a box and a radvd configuration that announces whatever prefix the
interface holds.
""": """
**Indice 1.** La section @@ref:pd@@ montre une configuration de Kea avec une plage de préfixes délégués et une
réservation, le `dhcp6c.conf` d'une box et une configuration de radvd qui annonce le préfixe que porte
l'interface, quel qu'il soit.
""",
    """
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
""": """
**Indice 2.**

- Kea : le `subnet` est le préfixe de la **ligne**, la plage va dans `pd-pools`, le préfixe de `cpe3` dans
  `reservations` avec son `duid`. Remplacez le fichier du paquet, vérifiez-le avec
  `kea-dhcp6 -t /etc/kea/kea-dhcp6.conf`, puis `systemctl restart kea-dhcp6-server`. Les baux sont dans
  `/var/lib/kea/kea-leases6.csv`.
- Kea n'installe aucune route : le /56 de `cpe3` s'atteint par l'adresse de `cpe3` sur la ligne.
- `dhcp6c` : `sla-len` vaut 64 moins la longueur du préfixe délégué, `sla-id` s'écrit en décimal.
  Nommez `eth0` dans `INTERFACES` de `/etc/default/wide-dhcpv6-client`, puis
  `systemctl restart wide-dhcpv6-client` ; `ip -6 addr show dev eth1` doit montrer une adresse du /64.
- radvd : démarrez-le une fois que `eth1` a son adresse. `pc3` ne sollicite une annonce que lorsque son
  interface s'active : abaissez `MaxRtrAdvInterval`, ou attendez.
""",
    """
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
""": """
**Indice 3.** Sur `bng3`, écrivez `/etc/kea/kea-dhcp6.conf` d'après l'exemple de la section @@ref:pd@@, avec le
sous-réseau `{line}`, l'interface `eth1` et, dans son entrée `subnet6` :

```
"pd-pools": [ {{ "prefix": "{pool_address}", "prefix-len": {pool_len}, "delegated-len": 56 }} ],
"reservations": [ {{ "duid": "{duid}", "prefixes": [ "{reserved}" ] }} ]
```

puis `kea-dhcp6 -t /etc/kea/kea-dhcp6.conf`, `systemctl restart kea-dhcp6-server` et
`{route}`. Sur `cpe3`, `/etc/wide-dhcpv6/dhcp6c.conf` :

```
{dhcp6c}
```

avec `INTERFACES="eth0"` dans `/etc/default/wide-dhcpv6-client`, puis
`systemctl restart wide-dhcpv6-client`. Une fois que `eth1` a son adresse, `/etc/radvd.conf` :

```
{radvd}
```

et `systemctl restart radvd`.
""",
    """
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
""": """
**Solution.** Sur `bng3` :

```
{kea}kea-dhcp6 -t {kea_conf}
systemctl restart kea-dhcp6-server
{route}
```

Sur `cpe3` :

```
{dhcp6c}{interface}
systemctl restart wide-dhcpv6-client
sleep 5
ip -6 addr show dev eth1
{radvd}systemctl restart radvd
```

Sur `pc3`, au plus dix secondes plus tard : `ip -6 addr show dev eth0`, `ping -6 -c 2 {www6}`.
""",
    "a box of the line is offered a /56 of the pool": "une box de la ligne se voit proposer un /56 de la plage",
    "Kea has leased the reserved prefix to cpe3": "Kea a accordé à cpe3 le bail du préfixe réservé",
    "eth1 of cpe3 holds the network of the asked number": "eth1 de cpe3 porte le réseau du numéro demandé",
    "pc3 configured an address of that network by itself": "pc3 a configuré seul une adresse de ce réseau",
    "pc3 reaches www over IPv6": "pc3 atteint www en IPv6",
    "Part 4 — CGNAT: port blocks and abuse reports": "Partie 4 — CGNAT : blocs de ports et signalements d'abus",
    "Part 4 — One public address for many subscribers": "Partie 4 — Une adresse publique pour de nombreux abonnés",
    """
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
""": """
Section @@ref:cgnat@@.

Site 4 : `cgn4` se trouve entre le cœur (`eth0`, {cgn4_core}) et le réseau d'accès `{access}` (`eth1`,
{cgn4_access}), où chaque abonné a une adresse de l'espace partagé : `sub4a` ({sub4a}), `sub4b`
({sub4b}), et des lignes sans terminal. Le site a une seule adresse publique, `{public}` : `www` la route
vers `cgn4`, qui la porte déjà sur `lo`. Rien n'est encore traduit : `www` ne peut pas répondre aux
abonnés.

1. Sur `cgn4`, traduisez les abonnés vers `{public}` de façon **déterministe** : l'abonné numéro N
   est celui dont l'adresse est `{base}.N`, et ses connexions TCP et UDP sortent uniquement par les ports du
   bloc N. Les blocs font **{block} ports**, et le bloc 1 commence au port 1024. Couvrez les
   abonnés 1 à {count}. Les autres protocoles (un `ping`) doivent être traduits eux aussi.
2. Vérifiez depuis `sub4a` et `sub4b` : `curl http://{www}/` montre l'adresse et le port que `www` a vus.

Deux signalements d'abus concernant `{public}` sont arrivés. Le journal des sessions de ce jour-là est sur
`cgn4`, dans `{log}` : quel contrat détenait quelle adresse, de quand à quand.

Ce qui est vérifié : ce que `www` voit de plusieurs connexions simultanées et d'un datagramme UDP venant de
`sub4a`, de `sub4b` et d'un troisième abonné ; un ping ; vos trois réponses.
""",
    """
**Hint 1.** Section @@ref:cgnat@@ gives the rule of the blocks with an example, the nftables table with
its map, and what an abuse report is resolved with.
""": """
**Indice 1.** La section @@ref:cgnat@@ donne la règle des blocs avec un exemple, la table nftables avec
son dictionnaire, et ce qui permet de résoudre un signalement d'abus.
""",
    """
**Hint 2.**

- One map entry per subscriber: its address, the public address, its range of ports. With {count}
  subscribers, write the file with a shell loop (`$((…))` computes), then load it with `nft -f`.
- The rule with the map only takes TCP and UDP: a second rule translates the rest.
- The packets leave `cgn4` by `eth0`: match `oifname "eth0"` in a `postrouting` chain of type `nat`.
- A report: the port gives the number of the block, hence the address of the subscriber; the log says
  who held that address at the time of the report. The times of the log are in UTC, as the reports.
""": """
**Indice 2.**

- Une entrée de dictionnaire par abonné : son adresse, l'adresse publique, sa plage de ports. Avec {count}
  abonnés, écrivez le fichier avec une boucle shell (`$((…))` calcule), puis chargez-le avec `nft -f`.
- La règle avec le dictionnaire ne prend que TCP et UDP : une seconde règle traduit le reste.
- Les paquets sortent de `cgn4` par `eth0` : filtrez sur `oifname "eth0"` dans une chaîne `postrouting` de
  type `nat`.
- Un signalement : le port donne le numéro du bloc, donc l'adresse de l'abonné ; le journal dit
  qui détenait cette adresse à l'heure du signalement. Les heures du journal sont en UTC, comme celles des
  signalements.
""",
    """
**Hint 3.** Block N holds the ports 1024 + (N − 1) × {block} to 1024 + N × {block} − 1: `sub4a`
({sub4a}) is number {number_a} and must leave from the ports {first_a} to {last_a}. A script that writes
and loads the whole table:

```
{script}
```
""": """
**Indice 3.** Le bloc N contient les ports 1024 + (N − 1) × {block} à 1024 + N × {block} − 1 : `sub4a`
({sub4a}) est le numéro {number_a} et doit sortir par les ports {first_a} à {last_a}. Un script qui écrit
et charge toute la table :

```
{script}
```
""",
    """
**Solution.** On `cgn4`, the script below (`sh` runs it):

```
{script}
```

Report 1: port {port1} is in block {number1} ((port − 1024) div {block} + 1), the address `{base}.{number1}`,
held at that time by `{answer1}`. Report 2: port {port2}, block {number2}, `{base}.{number2}`, `{answer2}`.
One address serves (65536 − 1024) div {block} = {capacity} subscribers.
""": """
**Solution.** Sur `cgn4`, le script ci-dessous (`sh` l'exécute) :

```
{script}
```

Signalement 1 : le port {port1} est dans le bloc {number1} ((port − 1024) div {block} + 1), l'adresse `{base}.{number1}`,
détenue à ce moment-là par `{answer1}`. Signalement 2 : port {port2}, bloc {number2}, `{base}.{number2}`, `{answer2}`.
Une adresse sert (65536 − 1024) div {block} = {capacity} abonnés.
""",
    """
**Questions.**

- report 1 — `{public}`, source port **{port1}**, at {time1}; the login of the subscriber: @@{{report1:[a-z]+}}@@
- report 2 — `{public}`, source port **{port2}**, at {time2}; the login of the subscriber: @@{{report2:[a-z]+}}@@
- with blocks of {block} ports, how many subscribers one public address serves: @@{{capacity:[0-9]+}}@@
""": """
**Questions.**

- signalement 1 — `{public}`, port source **{port1}**, à {time1} ; le login de l'abonné : @@{{report1:[a-z]+}}@@
- signalement 2 — `{public}`, port source **{port2}**, à {time2} ; le login de l'abonné : @@{{report2:[a-z]+}}@@
- avec des blocs de {block} ports, combien d'abonnés sert une adresse publique : @@{{capacity:[0-9]+}}@@
""",
    """
**Hint 1.** The block of a port and the number of blocks of one address: the example of section
@@ref:cgnat@@. An address may change hands during the day: read the log at the time of the report.
""": """
**Indice 1.** Le bloc d'un port et le nombre de blocs d'une adresse : l'exemple de la section
@@ref:cgnat@@. Une adresse peut changer de mains dans la journée : lisez le journal à l'heure du signalement.
""",
    "sub4a leaves from the public address, inside its block (TCP 2, UDP 1)": "sub4a sort avec l'adresse publique, dans son bloc (TCP 2, UDP 1)",
    "sub4b leaves from the public address, inside its block (TCP 2, UDP 1)": "sub4b sort avec l'adresse publique, dans son bloc (TCP 2, UDP 1)",
    "a third subscriber of the plan, inside its block (TCP 2, UDP 2)": "un troisième abonné du plan, dans son bloc (TCP 2, UDP 2)",
    "a ping of sub4a is translated": "un ping de sub4a est traduit",
    "the subscriber of the first report": "l'abonné du premier signalement",
    "the subscriber of the second report": "l'abonné du second signalement",
    "subscribers per public address": "nombre d'abonnés par adresse publique",
    "Part 5 — A rate per subscriber, from RADIUS": "Partie 5 — Un débit par abonné, donné par RADIUS",
    "Part 5 — The plan of each subscriber": "Partie 5 — Le forfait de chaque abonné",
    """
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
""": """
Sections @@ref:shaping@@ et @@ref:radius@@.

Site 5 : `bng5` a la ligne `line5` sur `eth1` et un réseau d'administration sur `eth2` ({bng5_mgmt}). Le
serveur RADIUS du site, `{radius5}`, est géré par une autre équipe : vous ne pouvez pas y ouvrir de terminal.
Il accepte les requêtes de `bng5` avec le secret `{secret}`, et pour chaque abonné il renvoie l'adresse fixe et
le **forfait** dans l'attribut `Filter-Id`, écrit `DESCENDANT/MONTANT` : les débits descendant et montant en
kbit/s. Votre compte de test est `{login}` / `{password}`, forfait `{plan}`. `test5` est une ligne de test
(`pppoe-dial`). Rien de PPPoE n'est configuré sur `bng5`.

1. Sur `bng5`, un serveur PPPoE sur `eth1` (CHAP exigé, MTU et MRU de 1492, sa propre adresse `{local}`,
   une plage à partir de `{first}`, {count} sessions) qui authentifie auprès de ce serveur RADIUS, comme dans
   les parties 1 et 2.
2. Faites en sorte que `pppd` conserve les attributs que RADIUS a renvoyés pour chaque session.
3. Écrivez un script qui s'exécute quand une session s'établit et la limite à son forfait : ce qui va **vers**
   l'abonné à `DESCENDANT`, ce qui vient **de** l'abonné à `MONTANT`.
4. Mesurez depuis `test5` : `iperf3 -c {www}` (sens montant) et `iperf3 -c {www} -R` (sens descendant).

Ce qui est vérifié : deux autres abonnés, avec d'autres forfaits, ouvrent une session et mesurent leur débit
descendant et leur débit montant.
""",
    """
**Hint 1.** Section @@ref:shaping@@ says where `pppd` runs scripts when a session comes up, what they
know of the session, where the attributes of RADIUS are, and gives the two `tc` commands. The RADIUS
client of `pppd` is in section @@ref:radius@@.
""": """
**Indice 1.** La section @@ref:shaping@@ dit où `pppd` exécute des scripts quand une session s'établit, ce
qu'ils savent de la session, où se trouvent les attributs de RADIUS, et donne les deux commandes `tc`. Le
client RADIUS de `pppd` est dans la section @@ref:radius@@.
""",
    """
**Hint 2.**

- Two plugins in `/etc/ppp/pppoe-server-options`: `radius.so` and `radattr.so`. After a dial from
  `test5`, `cat /var/run/radattr.ppp0` on `bng5` shows the attributes of your session.
- The script goes in `/etc/ppp/ip-up.d/`, executable, **without a dot in its name**. It reads the plan
  of `$PPP_IFACE` in its `radattr` file and splits it at the `/` (`${plan%/*}` and `${plan#*/}`).
- Download: a `tbf` queue at the root of the interface. Upload: an ingress policer.
  `tc -s qdisc show dev ppp0` shows whether the script did its work; run it by hand with
  `PPP_IFACE=ppp0 sh -x <script>` to see where it stops.
- A session opened before the script existed is not limited: dial again.
""": """
**Indice 2.**

- Deux greffons dans `/etc/ppp/pppoe-server-options` : `radius.so` et `radattr.so`. Après l'ouverture d'une
  session depuis `test5`, `cat /var/run/radattr.ppp0` sur `bng5` montre les attributs de votre session.
- Le script va dans `/etc/ppp/ip-up.d/`, exécutable, **sans point dans son nom**. Il lit le forfait
  de `$PPP_IFACE` dans son fichier `radattr` et le coupe au `/` (`${plan%/*}` et `${plan#*/}`).
- Sens descendant : une file `tbf` à la racine de l'interface. Sens montant : un *policer* en entrée
  (*ingress*). `tc -s qdisc show dev ppp0` montre si le script a fait son travail ; lancez-le à la main avec
  `PPP_IFACE=ppp0 sh -x <script>` pour voir où il s'arrête.
- Une session ouverte avant que le script n'existe n'est pas limitée : rouvrez-la.
""",
    """
**Hint 3.** On `bng5`: the options of part 1 plus `plugin radius.so` and `plugin radattr.so`;
`authserver {radius5}:1812` and `acctserver {radius5}:1813` in `/etc/radiusclient/radiusclient.conf`;
`{radius5} {secret}` in `/etc/radiusclient/servers`; `{server}`. The script,
`{script_path}` (`chmod 755`):

```
{script}
```
""": """
**Indice 3.** Sur `bng5` : les options de la partie 1 plus `plugin radius.so` et `plugin radattr.so` ;
`authserver {radius5}:1812` et `acctserver {radius5}:1813` dans `/etc/radiusclient/radiusclient.conf` ;
`{radius5} {secret}` dans `/etc/radiusclient/servers` ; `{server}`. Le script,
`{script_path}` (`chmod 755`) :

```
{script}
```
""",
    """
**Solution.** On `bng5`:

```
{options}{set_server}
{servers}{script}chmod 755 {script_path}
{server}
```

The grader's two subscribers have the plans `{plan1}` and `{plan2}`: a TCP download must be between
{low} and {high} times the plan, and so must what `www` receives of a UDP upload offered at three times
the plan.
""": """
**Solution.** Sur `bng5` :

```
{options}{set_server}
{servers}{script}chmod 755 {script_path}
{server}
```

Les deux abonnés de l'évaluation ont les forfaits `{plan1}` et `{plan2}` : un débit descendant mesuré en TCP
doit être compris entre {low} et {high} fois celui du forfait, de même que ce que `www` reçoit d'un flux
montant UDP émis à trois fois le débit du forfait.
""",
    "two subscribers are accepted through RADIUS (2 each)": "deux abonnés sont acceptés par RADIUS (2 chacun)",
    "first subscriber: download at its plan": "premier abonné : débit descendant conforme à son forfait",
    "second subscriber: download at its plan": "second abonné : débit descendant conforme à son forfait",
    "first subscriber: upload at its plan": "premier abonné : débit montant conforme à son forfait",
    "second subscriber: upload at its plan": "second abonné : débit montant conforme à son forfait",
    "Part 6 — Troubleshooting: four tickets": "Partie 6 — Dépannage : quatre tickets",
    "Part 6 — Four tickets": "Partie 6 — Quatre tickets",
    """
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
""": """
Section @@ref:method@@.

Le site 6 a été mis en place par un collègue qui est parti : un serveur PPPoE sur `bng6` (ligne sur `eth1`)
qui authentifie auprès de `radius6` ({radius6}), et la box `cpe6` (pair `isp`) avec `pc6` derrière elle. La
base clients, qui est juste, dit :

| contrat | login | mot de passe | adresse |
|---------|-------|--------------|---------|
| la box `cpe6` | `{login}` | `{password}` | `{address}` |
| abonné X | `{login_x}` | `{password_x}` | `{address_x}` |
| abonné Y | `{login_y}` | `{password_y}` | `{address_y}` |

Quatre tickets sont ouverts ; chacun a une seule cause, sur `bng6`, `radius6` ou `cpe6`. `test6` est une ligne
de test du site : `pppoe-dial LOGIN MOT_DE_PASSE` y ouvre une session avec n'importe quel compte (raccrochez
ensuite).

1. *La box `cpe6` ne se met pas en ligne.*
2. *`{login_x}` n'arrive pas à se connecter : sa box dit que l'authentification échoue.* Sa box n'est pas en
   cause.
3. *`{login_y}` est connecté et aucun site ne répond.*
4. *Depuis `pc6`, les petites pages se chargent et les gros téléchargements se bloquent*
   (`curl -m 8 -o /dev/null http://{www}:8000/big.bin`, et de même sur le port 8001). Celui-ci ne peut
   se voir qu'une fois `cpe6` en ligne ; `pc6` garde son MTU de 1500.

Ce qui est vérifié, un ticket à la fois : `cpe6` en ligne avec son adresse et atteignant `www` ; X accepté ; Y
atteignant `www` depuis son adresse ; les deux téléchargements complets depuis `pc6`.
""",
    """
**Hint 1.** Section @@ref:method@@: find the step at which each session stops, and compare what the
machines hold with the customer database. Tickets 1 and 2 stop before the session is up, ticket 3
after it, ticket 4 is about the size of the packets.
""": """
**Indice 1.** Section @@ref:method@@ : trouvez l'étape à laquelle chaque session s'arrête, et comparez ce que
détiennent les machines avec la base clients. Les tickets 1 et 2 s'arrêtent avant que la session ne soit
établie, le ticket 3 après, le ticket 4 concerne la taille des paquets.
""",
    """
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
""": """
**Indice 2.**

- Ticket 1 : `journalctl -t pppd -n 30` sur `cpe6` nomme l'étape qui échoue ; comparez `/etc/ppp/peers/isp`
  et `/etc/ppp/chap-secrets` au contrat. Après une modification, `poff isp` puis `pon isp`.
- Ticket 2 : sur `radius6`, `systemctl stop freeradius; freeradius -X` montre la requête de X et la
  raison du rejet (ouvrez pendant ce temps une session de X depuis `test6`) ; lisez ensuite son entrée dans
  `mods-config/files/authorize`. Redémarrez ensuite le service.
- Ticket 3 : ouvrez une session de Y depuis `test6` et regardez l'adresse qu'il obtient. Sur `bng6` :
  `ip rule`, `ip route get`, `nft list ruleset`, `tc qdisc show`, les scripts de `/etc/ppp/ip-up.d/`.
- Ticket 4 : `nft list ruleset` sur `cpe6`. Quels paquets le clamping sélectionne-t-il, dans quel hook, sur
  quelle interface, et quelle valeur écrit-il ?
""",
    """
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
""": """
**Indice 3.** Ce qui doit être vrai à la fin, et ce qui l'applique :

- `cpe6` : `/etc/ppp/peers/isp` ouvre la session sur `eth0` avec `user "{login}"` et n'a aucune ligne
  `refuse-…` ; `/etc/ppp/chap-secrets` contient `"{login}" * "{password}" *`. Puis `poff isp` et, quelques
  secondes plus tard, `pon isp`.
- `radius6` : dans `/etc/freeradius/3.0/mods-config/files/authorize`, l'entrée de X est
  `{login_x}  Cleartext-Password := "{password_x}"` avec `Framed-IP-Address = {address_x}` et rien
  d'autre, et l'entrée de Y donne `Framed-IP-Address = {address_y}`. Puis `systemctl restart freeradius`.
- `bng6` : rien ne nomme `{address_y}` : aucune règle de `ip rule` (`ip rule del from {address_y}`), aucune
  table de `nft list ruleset` (`nft delete table inet quarantine`), aucun script de `/etc/ppp/ip-up.d/`
  (supprimez-le avec `rm`).
- `cpe6` : la table `inet mss` contient une seule règle, dans une chaîne `forward`, pour tous les ports :
  `oifname "ppp0" tcp flags syn tcp option maxseg size set rt mtu`. Écrivez la table de la section
  @@ref:mtu@@ dans un fichier, `nft delete table inet mss` si la table existe, puis `nft -f` sur ce fichier.
""",
    """
**Solution.** The faults of this project and their repair:

""": """
**Solution.** Les pannes de ce projet et leur réparation :

""",
    """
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
""": """
Les commandes qui réparent tout, quelles que soient les pannes. Sur `radius6` :

```
{users_new}cat /root/users.new {pristine}/3.0/mods-config/files/authorize > {users_file}
systemctl restart freeradius
```

Sur `bng6` :

```
{clear}
```

Sur `cpe6` :

```
{cpe}nft -f {mss_nft}
poff isp; sleep 3; pon isp
```
""",
    "ticket 1: cpe6 is online with its address and reaches www": "ticket 1 : cpe6 est en ligne avec son adresse et atteint www",
    "ticket 2: subscriber X is accepted": "ticket 2 : l'abonné X est accepté",
    "ticket 3: subscriber Y reaches www from its address": "ticket 3 : l'abonné Y atteint www depuis son adresse",
    "ticket 4: pc6 (MTU 1500) downloads the large file on both ports": "ticket 4 : pc6 (MTU 1500) télécharge le gros fichier sur les deux ports",
    "Bonus — IPoE: one pool per line with option 82": "Bonus — IPoE : une plage par ligne avec l'option 82",
    "Bonus — Which line is asking?": "Bonus — Quelle ligne demande ?",
    """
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
""": """
Section @@ref:ipoe@@.

Le site 7 n'a pas de PPPoE : ses abonnés obtiennent une adresse par DHCP. Le nœud d'accès `an7` a un port par
ligne (`eth0` : ligne A, où se trouve `home7` ; `eth1` : ligne B) et atteint `bng7` ({bng7_up}) par `eth2`.
Les deux ports de `an7` ont l'adresse de passerelle `{gateway}`, et les routes des deux plages sont en
place. Les abonnés sont dans `{subs}` :

| ligne | port de `an7` | adresses à donner |
|-------|---------------|-------------------|
| A | `eth0` | `{a_first}` à `{a_last}` |
| B | `eth1` | `{b_first}` à `{b_last}` |

1. Sur `an7`, relayez DHCP vers `{bng7_up}` et ajoutez l'option 82 aux requêtes.
2. Sur `bng7`, configurez `dhcpd` de l'ISC (il écoute sur `eth1`) : un client reçoit une adresse de la plage
   de **sa ligne**, quelle que soit son adresse MAC, avec `{gateway}` comme routeur.
3. Sur `home7` : `dhclient -v eth0`, puis `ping {www}`.

Ce qui est vérifié : un client qui demande sur la ligne A puis sur la ligne B avec la même adresse MAC se voit
proposer une adresse de chaque plage ; `home7` détient une adresse de la ligne A et atteint `www`.
""",
    """
**Hint 1.** Section @@ref:ipoe@@ gives the option of the relay that adds option 82 and a `dhcpd.conf`
with a class per line and a pool reserved for a class.
""": """
**Indice 1.** La section @@ref:ipoe@@ donne l'option du relais qui ajoute l'option 82 et un `dhcpd.conf`
avec une classe par ligne et une plage réservée à une classe.
""",
    """
**Hint 2.**

- `dhcrelay` must listen on the two lines **and** on the interface towards the server, and be asked
  to append the option. Run it in the foreground with `-d` to see what it relays.
- On `bng7`: `INTERFACESv4="eth1"` in `/etc/default/isc-dhcp-server` (left empty, the unit also starts
  a DHCPv6 server, which fails here, and ends as `failed`); an empty `subnet` declaration for the
  network of `eth1`, and the subnet of the subscribers with one `pool` per line.
- The circuit-id `dhcrelay` writes is the name of the port of `an7` the request came in by.
- `dhcpd -t` checks the file; `journalctl -u isc-dhcp-server -f` shows the requests, and
  `/var/lib/dhcp/dhcpd.leases` the circuit of each lease.
""": """
**Indice 2.**

- `dhcrelay` doit écouter sur les deux lignes **et** sur l'interface qui mène au serveur, et il faut lui
  demander d'ajouter l'option. Lancez-le au premier plan avec `-d` pour voir ce qu'il relaie.
- Sur `bng7` : `INTERFACESv4="eth1"` dans `/etc/default/isc-dhcp-server` (laissée vide, l'unité lance aussi
  un serveur DHCPv6, qui échoue ici, et finit en `failed`) ; une déclaration `subnet` vide pour le
  réseau de `eth1`, et le sous-réseau des abonnés avec un `pool` par ligne.
- Le circuit-id qu'écrit `dhcrelay` est le nom du port de `an7` par lequel la requête est arrivée.
- `dhcpd -t` vérifie le fichier ; `journalctl -u isc-dhcp-server -f` montre les requêtes, et
  `/var/lib/dhcp/dhcpd.leases` le circuit de chaque bail.
""",
    """
**Hint 3.** On `an7`: `{relay}`. On `bng7`, `INTERFACESv4="eth1"` in `/etc/default/isc-dhcp-server`, and
`/etc/dhcp/dhcpd.conf`:

```
{dhcpd}
```

then `systemctl restart isc-dhcp-server`.
""": """
**Indice 3.** Sur `an7` : `{relay}`. Sur `bng7`, `INTERFACESv4="eth1"` dans `/etc/default/isc-dhcp-server`, et
`/etc/dhcp/dhcpd.conf` :

```
{dhcpd}
```

puis `systemctl restart isc-dhcp-server`.
""",
    """
**Solution.** On `bng7`:

```
{dhcpd}sed -i 's/^INTERFACESv4=.*/INTERFACESv4="eth1"/' /etc/default/isc-dhcp-server
systemctl restart isc-dhcp-server
```

On `an7`: `{relay}`. On `home7`: `dhclient -v eth0`. Without `-a` the relay adds no option: no class
matches and the server offers nothing.
""": """
**Solution.** Sur `bng7` :

```
{dhcpd}sed -i 's/^INTERFACESv4=.*/INTERFACESv4="eth1"/' /etc/default/isc-dhcp-server
systemctl restart isc-dhcp-server
```

Sur `an7` : `{relay}`. Sur `home7` : `dhclient -v eth0`. Sans `-a`, le relais n'ajoute aucune option : aucune
classe ne correspond et le serveur ne propose rien.
""",
    "line A: an address of its range": "ligne A : une adresse de sa plage",
    "line B: an address of its range, for the same MAC address": "ligne B : une adresse de sa plage, pour la même adresse MAC",
    "home7 holds an address of line A and reaches www": "home7 détient une adresse de la ligne A et atteint www",
    "- Ticket 1 (`wrong_password`): `/etc/ppp/chap-secrets` of `cpe6` holds another "
                             "password than the contract (CHAP authentication failed). Write the password of "
                             "the contract.\n": """- Ticket 1 (`wrong_password`) : le `/etc/ppp/chap-secrets` de `cpe6` contient un autre mot de passe que celui du contrat (`CHAP authentication failed`). Écrivez le mot de passe du contrat.
""",
    "- Ticket 1 (`wrong_interface`): the peer file of `cpe6` dials on `eth1`, its LAN "
                              "(timeout waiting for PADO). Name `eth0`.\n": """- Ticket 1 (`wrong_interface`) : le fichier de pair de `cpe6` ouvre la session sur `eth1`, son LAN (`Timeout waiting for PADO packets`). Nommez `eth0`.
""",
    "- Ticket 1 (`pap_only`): the peer file of `cpe6` refuses CHAP, MS-CHAP and EAP, and "
                       "`bng6` requires CHAP (`LCP terminated by peer (peer refused to authenticate)`). Remove "
                       "the four `refuse-…` lines.\n": """- Ticket 1 (`pap_only`) : le fichier de pair de `cpe6` refuse CHAP, MS-CHAP et EAP, et `bng6` exige CHAP (`LCP terminated by peer (peer refused to authenticate)`). Supprimez les quatre lignes `refuse-…`.
""",
    "- Ticket 1 (`wrong_login`): the `user` of the peer file of `cpe6` is misspelt, and "
                          "`chap-secrets` has no line for that name: `pppd` cannot answer the challenge (`LCP "
                          "terminated by peer (peer refused to authenticate)`, the message of a refused method). "
                          "Write the login of the contract.\n": """- Ticket 1 (`wrong_login`) : le `user` du fichier de pair de `cpe6` est mal orthographié, et `chap-secrets` n'a aucune ligne pour ce nom : `pppd` ne peut pas répondre au défi (`LCP terminated by peer (peer refused to authenticate)`, le message d'une méthode refusée). Écrivez le login du contrat.
""",
    "- Ticket 2 (`wrong_password`): the entry of X on `radius6` holds another password "
                             "than the contract. Write the password of the contract.\n": """- Ticket 2 (`wrong_password`) : l'entrée de X sur `radius6` contient un autre mot de passe que celui du contrat. Écrivez le mot de passe du contrat.
""",
    "- Ticket 2 (`suspended`): the entry of X holds `Auth-Type := Reject`. Remove it.\n": """- Ticket 2 (`suspended`) : l'entrée de X contient `Auth-Type := Reject`. Supprimez-le.
""",
    "- Ticket 2 (`login_typo`): the login of the entry of X is misspelt, so X matches no "
                         "entry. Correct it.\n": """- Ticket 2 (`login_typo`) : le login de l'entrée de X est mal orthographié, si bien que X ne correspond à aucune entrée. Corrigez-le.
""",
    "- Ticket 2 (`hashed_password`): the entry of X stores a hash (`SHA1-Password`), "
                              "with which CHAP cannot be checked. Store `Cleartext-Password`.\n": """- Ticket 2 (`hashed_password`) : l'entrée de X stocke une empreinte (`SHA1-Password`), avec laquelle CHAP ne peut pas être vérifié. Stockez `Cleartext-Password`.
""",
    "- Ticket 2 (`compare_operator`): the entry of X compares "
                               "(`Cleartext-Password ==`) instead of setting (`:=`), so it never matches. "
                               "Write `:=`.\n": """- Ticket 2 (`compare_operator`) : l'entrée de X compare (`Cleartext-Password ==`) au lieu de poser (`:=`), si bien qu'elle ne correspond jamais. Écrivez `:=`.
""",
    "- Ticket 3 (`nft_drop`): a table `inet quarantine` on `bng6` drops what comes from the "
                       "address of Y. `nft delete table inet quarantine`.\n": """- Ticket 3 (`nft_drop`) : une table `inet quarantine` sur `bng6` jette ce qui vient de l'adresse de Y. `nft delete table inet quarantine`.
""",
    "- Ticket 3 (`policy_rule`): a rule `from <address of Y> prohibit` in `ip rule` on "
                          "`bng6`. Delete it with `ip rule del`.\n": """- Ticket 3 (`policy_rule`) : une règle `from <adresse de Y> prohibit` dans `ip rule` sur `bng6`. Supprimez-la avec `ip rule del`.
""",
    "- Ticket 3 (`ip_up_script`): the script `/etc/ppp/ip-up.d/90-suspended` of `bng6` "
                           "drops everything of the session of Y (`netem loss 100%`). Remove the script; Y "
                           "dials again.\n": """- Ticket 3 (`ip_up_script`) : le script `/etc/ppp/ip-up.d/90-suspended` de `bng6` jette tout le trafic de la session de Y (`netem loss 100%`). Supprimez le script ; Y rouvre sa session.
""",
    "- Ticket 3 (`wrong_address`): the entry of Y on `radius6` gives an address of a "
                            "network that is routed nowhere. Give the address of the contract.\n": """- Ticket 3 (`wrong_address`) : l'entrée de Y sur `radius6` donne une adresse d'un réseau qui n'est routé nulle part. Donnez l'adresse du contrat.
""",
    "- Ticket 4 (`no_clamp`): `cpe6` has no MSS clamp at all. Add one.\n": """- Ticket 4 (`no_clamp`) : `cpe6` n'a aucun MSS clamping. Ajoutez-le.
""",
    "- Ticket 4 (`clamp_too_high`): the clamp of `cpe6` writes 1460, which changes "
                             "nothing. 1452, or `rt mtu`.\n": """- Ticket 4 (`clamp_too_high`) : le clamping de `cpe6` écrit 1460, ce qui ne change rien. 1452, ou `rt mtu`.
""",
    "- Ticket 4 (`wrong_interface`): the clamp of `cpe6` matches `oifname \"eth0\"`, "
                              "and the packets leave by `ppp0`.\n": """- Ticket 4 (`wrong_interface`) : le clamping de `cpe6` filtre sur `oifname "eth0"`, alors que les paquets sortent par `ppp0`.
""",
    "- Ticket 4 (`wrong_hook`): the clamp of `cpe6` is in an `output` chain, and the "
                         "packets of `pc6` are forwarded.\n": """- Ticket 4 (`wrong_hook`) : le clamping de `cpe6` est dans une chaîne `output`, alors que les paquets de `pc6` sont routés.
""",
    "- Ticket 4 (`one_port`): the clamp of `cpe6` only matches `tcp dport 8000`. Port 8001 is "
                       "not clamped.\n": """- Ticket 4 (`one_port`) : le clamping de `cpe6` ne sélectionne que `tcp dport 8000`. Le MSS n'est pas réécrit pour le port 8001.
""",
}}
