"""Static routing 2: what comes after the first static routing lab (``lab/sre/static_routing.py``).

Nine small sites, one per part, each a separate network: a student who completes a part gets all its points,
whatever the state of the other sites (rule 6).  Every point is graded on the machines (no form: the user's
choice of 2026-12-12, "favor the configuration of machines over choice-in-a-menu questions"); what is only
observed (the loop, a redirect, an interface set down on one side) is a guided step of the question, without
points.  The sites, in the order of the parts:

- ``lpm`` (part 1, 10): longest prefix match.  ``lpm_r1`` has a default route via ``lpm_a`` and the site's /16
  via ``lpm_b``; two more specific routes (a /32 and a /24) send a server and a network through ``lpm_a``.
- ``sum`` (part 2, 10): summaries.  Six /24 behind ``sum_r2`` (a /22 and a /23 of one /21), the /24 of
  ``sum_r3`` in the same /21: at most two routes covering exactly the six.
- ``null`` (part 3, 12): the core ``null_r1`` routes a summary /22 to ``null_r2``, whose default route goes
  back: the unused /24 loops.  An ``unreachable`` route on ``null_r2``, a ``prohibit`` route on ``null_r1``
  for a quarantined LAN, a ``blackhole`` route for a bogon network.
- ``p2p`` (part 4, 10): a /31 link, then an unnumbered link (/32 addresses on ``lo``, ``dev`` or ``onlink``
  routes).
- ``lan`` (part 5, 14): two routers on one LAN: a host route on ``lan_h1`` instead of the ICMP redirects
  ``lan_r1`` sends, the redirects turned off, proxy ARP for an appliance with a wrong mask, both made
  permanent.
- ``src`` (part 6, 10): a management address on ``lo`` and the ``src`` hint of a route.
- ``bak`` (part 7, 14): a primary route through ``bak_carrier`` (a Linux bridge standing for an operator)
  and a backup route with a higher metric on a slow link, at both ends, made permanent with ifupdown, and
  ``ignore_routes_with_linkdown``.  The three kinds of failure are observed.
- ``fix`` (part 8, 20): seven faults to find and fix.
- ``bfd`` (bonus, 8): the same as ``bak`` with FRR static routes tracked by BFD.  The failover is tested on a
  hidden copy of the site (``bfd_*_h``): the running configurations are copied there, the hidden carrier is
  cut for 4 s while a ping series runs (the user's choice: the real network is never cut).

Points: 10 + 10 + 12 + 10 + 14 + 10 + 14 + 20 = 100, bonus 8.  States: ``initial``; ``solve_part1`` …
``solve_part8`` and ``solve_bonus_bfd``, each the reference solution of its site alone; ``final``, all of them.
Every question ends with its solution, shown to the instructor only.  The facts the texts rely on were
measured on both engines (Podman, Kathara / Docker) on 2026-12-12.

Texts in English (``tr()``), their French to come in ``_TRANSLATIONS``; identifiers in English.
"""
import random
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network
from typing import Dict, List

import hidden_mirror
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from frr import (
    get_bfd_peers, get_frr_route_candidates, parse_frr_config, transplant_frr_config_cmd,
)
from net_config import REMOUNT_PROC_SYS_CMD, set_ip_forward
from policy_routing import MAIN_TABLE, get_route_tables
from server_echo_helpers import get_http_echo, install_echo_server
from static_routes import (
    carrier_cut_cmd, exact_cover, get_addresses, get_interfaces_routes, get_route_get, get_sysctl_files,
    get_sysctls, null_routes, ping_losses, ping_rtts, ping_series_rtt_cmd, route_gateways, route_metric,
    route_prefix, routes_for, routes_via, stanza_has_route, static_routes,
)
from tcp import netem_cmd
from traceroute import parse_ping

default_language = "en"
tr = make_tr(default_language)

title = tr("Static routing 2: prefixes, summaries, null routes, backup routes and troubleshooting")

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 120
eval_before_exit = True
# the export replays `initial`: it would give away the faults of part 8 and the hidden copy of the bonus
export_kathara_project = False

NETDEV = sre_docker_image("netdev13")

# The sites in the order of the parts: code -> part (the bonus is part 9).  Site k has the block
# 10.<base + k>.0.0/16; the third octet of an address tells its network in the site.
SITES = {'lpm': 1, 'sum': 2, 'null': 3, 'p2p': 4, 'lan': 5, 'src': 6, 'bak': 7, 'fix': 8, 'bfd': 9}
SITE_COLORS = {'lpm': 'lightblue', 'sum': 'khaki', 'null': 'palegreen', 'p2p': 'lightpink', 'lan': 'plum',
               'src': 'lightsalmon', 'bak': 'lightcyan', 'fix': 'wheat', 'bfd': 'thistle'}
BONUS_SITE = 'bfd'

# Interfaces of every visible machine in ethN order: their network.  A carrier (a Linux bridge) joins two
# networks of one IP subnet (``bak_c1`` + ``bak_c2`` = the subnet ``bak_c``).
IFACES: Dict[str, List[str]] = {
    'lpm_r1': ['lpm_la', 'lpm_lb'],
    'lpm_a': ['lpm_la', 'lpm_far'],
    'lpm_b': ['lpm_lb', 'lpm_far'],
    'lpm_srv': ['lpm_far'],
    'sum_r1': ['sum_l12', 'sum_l13'],
    'sum_r2': ['sum_l12'],
    'sum_r3': ['sum_l13'],
    'null_h1': ['null_lan'],
    'null_r1': ['null_lan', 'null_l12'],
    'null_r2': ['null_l12'],
    'p2p_r1': ['p2p_l12'],
    'p2p_r2': ['p2p_l12', 'p2p_l23'],
    'p2p_r3': ['p2p_l23'],
    'lan_h1': ['lan_lan'],
    'lan_r1': ['lan_lan', 'lan_wan'],
    'lan_r2': ['lan_lan', 'lan_lab'],
    'lan_dev': ['lan_lan'],
    'lan_x1': ['lan_wan'],
    'lan_x2': ['lan_lab'],
    'src_r1': ['src_l12', 'src_lan'],
    'src_r2': ['src_l12', 'src_net'],
    'src_mon': ['src_net'],
    'bak_h1': ['bak_lan1'],
    'bak_r1': ['bak_lan1', 'bak_c1', 'bak_b12'],
    'bak_carrier': ['bak_c1', 'bak_c2'],
    'bak_r2': ['bak_lan2', 'bak_c2', 'bak_b12'],
    'bak_h2': ['bak_lan2'],
    'fix_h1': ['fix_lan1'],
    'fix_r1': ['fix_lan1', 'fix_l12'],
    'fix_r2': ['fix_lan2', 'fix_l12', 'fix_l23'],
    'fix_h2': ['fix_lan2'],
    'fix_r3': ['fix_lan3', 'fix_l23'],
    'fix_h3': ['fix_lan3'],
    'bfd_r1': ['bfd_c1', 'bfd_b12'],
    'bfd_carrier': ['bfd_c1', 'bfd_c2'],
    'bfd_r2': ['bfd_c2', 'bfd_b12'],
}
# The IP subnet of a network: its third octet (a carrier's two networks share one).
SUBNET_OCTET = {
    'lpm_la': 11, 'lpm_lb': 12, 'lpm_far': 50,
    'sum_l12': 12, 'sum_l13': 13,
    'null_lan': 1, 'null_l12': 12,
    'p2p_l12': 12, 'p2p_l23': 23,
    'lan_lan': 1, 'lan_wan': 2, 'lan_lab': 3,
    'src_l12': 12, 'src_lan': 1, 'src_net': 2,
    'bak_lan1': 1, 'bak_lan2': 2, 'bak_c1': 12, 'bak_c2': 12, 'bak_b12': 21,
    'fix_lan1': 1, 'fix_l12': 12, 'fix_lan2': 2, 'fix_l23': 23, 'fix_lan3': 3,
    'bfd_c1': 12, 'bfd_c2': 12, 'bfd_b12': 21,
}
# Host part of each address (machine, network) -> host; the p2p links get theirs from the instance.
HOST_PART = {
    ('lpm_r1', 'lpm_la'): 1, ('lpm_a', 'lpm_la'): 2, ('lpm_r1', 'lpm_lb'): 1, ('lpm_b', 'lpm_lb'): 2,
    ('lpm_a', 'lpm_far'): 1, ('lpm_b', 'lpm_far'): 2, ('lpm_srv', 'lpm_far'): 10,
    ('sum_r1', 'sum_l12'): 1, ('sum_r2', 'sum_l12'): 2, ('sum_r1', 'sum_l13'): 1, ('sum_r3', 'sum_l13'): 3,
    ('null_h1', 'null_lan'): 10, ('null_r1', 'null_lan'): 1, ('null_r1', 'null_l12'): 1, ('null_r2', 'null_l12'): 2,
    ('lan_h1', 'lan_lan'): 10, ('lan_r1', 'lan_lan'): 1, ('lan_r2', 'lan_lan'): 2, ('lan_dev', 'lan_lan'): 20,
    ('lan_r1', 'lan_wan'): 1, ('lan_x1', 'lan_wan'): 10, ('lan_r2', 'lan_lab'): 1, ('lan_x2', 'lan_lab'): 10,
    ('src_r1', 'src_l12'): 1, ('src_r2', 'src_l12'): 2, ('src_r1', 'src_lan'): 1, ('src_r2', 'src_net'): 1,
    ('src_mon', 'src_net'): 10,
    ('bak_h1', 'bak_lan1'): 10, ('bak_r1', 'bak_lan1'): 1, ('bak_h2', 'bak_lan2'): 10, ('bak_r2', 'bak_lan2'): 1,
    ('bak_r1', 'bak_c1'): 1, ('bak_r2', 'bak_c2'): 2, ('bak_r1', 'bak_b12'): 1, ('bak_r2', 'bak_b12'): 2,
    ('fix_h1', 'fix_lan1'): 10, ('fix_r1', 'fix_lan1'): 1, ('fix_r1', 'fix_l12'): 1, ('fix_r2', 'fix_l12'): 2,
    ('fix_h2', 'fix_lan2'): 10, ('fix_r2', 'fix_lan2'): 1, ('fix_r2', 'fix_l23'): 2, ('fix_r3', 'fix_l23'): 3,
    ('fix_r3', 'fix_lan3'): 1,
    ('bfd_r1', 'bfd_c1'): 1, ('bfd_r2', 'bfd_c2'): 2, ('bfd_r1', 'bfd_b12'): 1, ('bfd_r2', 'bfd_b12'): 2,
}
CARRIERS = ('bak_carrier', 'bfd_carrier')
CARRIER_LINKS = ('bak_c1', 'bak_c2', 'bfd_c1', 'bfd_c2')
ROUTERS = ('lpm_r1', 'lpm_a', 'lpm_b', 'sum_r1', 'sum_r2', 'sum_r3', 'null_r1', 'null_r2', 'p2p_r1', 'p2p_r2',
           'p2p_r3', 'lan_r1', 'lan_r2', 'src_r1', 'src_r2', 'bak_r1', 'bak_r2', 'fix_r1', 'fix_r2', 'fix_r3',
           'bfd_r1', 'bfd_r2')
FRR_ROUTERS = ('bfd_r1', 'bfd_r2')
# Machines students never open: the appliance of part 5 (graded from its own shell).
NO_TERMINAL = ('lan_dev',)
# The routers each part asks to configure (the other machines are given).
TO_CONFIGURE = {
    'lpm': ('lpm_r1',), 'sum': ('sum_r1',), 'null': ('null_r1', 'null_r2'), 'p2p': ('p2p_r1', 'p2p_r2', 'p2p_r3'),
    'lan': ('lan_h1', 'lan_r1'), 'src': ('src_r1', 'src_r2'), 'bak': ('bak_r1', 'bak_r2'),
    'fix': ('fix_h1', 'fix_r1', 'fix_r2', 'fix_h2', 'fix_r3', 'fix_h3'), 'bfd': ('bfd_r1', 'bfd_r2'),
}

BACKUP_DELAY_MS = 20                 # netem delay at each end of the backup links (bak, bfd): about 40 ms RTT
SLOW_RTT_MS = 15                     # a reply slower than this came through the backup link
LPM_OTHER_OCTET = 200                # an address of the lpm /16 outside its networks: 10.x.200.1
SUM_SIZE = 6                         # the /24 networks behind sum_r2 (a /22 and a /23)
FIX_BAD_GATEWAY_HOST = 9             # fix_r1's route to lan3 goes to 10.x.12.9: nobody
FIX_BAD_DEFAULT_HOST = 254           # fix_h1's default route goes to 10.x.1.254: nobody
# The bonus: the hidden copy of the bfd site and how its carrier is cut.
MIRROR_SUFFIX = "_h"
CUT_DELAY_S = 2                      # the cut starts this long after its step, the ping series in the next step
CUT_SECONDS = 4
SERIES_COUNT, SERIES_INTERVAL = 90, 0.1
MAX_LOST = 15                        # 39 of 90 are lost without BFD, 7 to 9 with its default timers, 3 at 100 ms x 3
MIN_SLOW = 15                        # replies through the backup during the cut (about 30 with BFD)
BFD_DISTANCE = 200                   # the backup's distance in the reference solution
BFD_UP_WAIT_CMD = ("i=0; while [ $i -lt 80 ]; do vtysh -c 'show bfd peers json' 2>/dev/null | "
                   "grep -q '\"status\":\"up\"' && break; sleep 0.25; i=$((i+1)); done")

FRR_DAEMONS = """# /etc/frr/daemons -- written by the lab: bfdd is enabled
# (zebra, mgmtd, staticd and watchfrr always start)
bgpd=no
ospfd=no
ospf6d=no
ripd=no
ripngd=no
isisd=no
pimd=no
pim6d=no
ldpd=no
nhrpd=no
eigrpd=no
babeld=no
sharpd=no
pbrd=no
bfdd=yes
fabricd=no
vrrpd=no
pathd=no

vtysh_enable=yes
zebra_options="  -A 127.0.0.1 -s 90000000"
mgmtd_options="  -A 127.0.0.1"
staticd_options="-A 127.0.0.1"
bfdd_options="   -A 127.0.0.1"
"""
FRR_VTYSH_CONF = "service integrated-vtysh-config\n"


def site_of(name: str) -> str:
    """Site of a machine or a network (``bak`` for ``bak_r1`` or ``bak_c1``)."""
    return name.split('_', 1)[0]


def iface(machine: str, net: str) -> str:
    """Name of the interface of *machine* on *net* (``eth1``)."""
    return f"eth{IFACES[machine].index(net)}"


_TOPOLOGY: Dict[str, Dict[str, int]] = {}
for _m, _nets in IFACES.items():
    for _i, _net in enumerate(_nets):
        _TOPOLOGY.setdefault(_net, {})[_m] = _i

_MACHINE_SPECS = {
    m: {**({'image': NETDEV} if m in FRR_ROUTERS else {}), 'color': SITE_COLORS[site_of(m)],
        **({'allow_connection': False} if m in NO_TERMINAL else {})}
    for m in IFACES
}
# The hidden copy of the bonus site: same networks, addresses and interface numbers, on links of its own.
_BFD_TOPOLOGY = {net: dict(members) for net, members in _TOPOLOGY.items() if site_of(net) == BONUS_SITE}
_FULL_BFD_TOPOLOGY, _FULL_BFD_SPECS = hidden_mirror.expand_topology(
    _BFD_TOPOLOGY, {m: s for m, s in _MACHINE_SPECS.items() if site_of(m) == BONUS_SITE}, suffix=MIRROR_SUFFIX)
_TOPOLOGY.update(_FULL_BFD_TOPOLOGY)
_MACHINE_SPECS.update(_FULL_BFD_SPECS)
MIRROR = {m: f"{m}{MIRROR_SUFFIX}" for m in ('bfd_r1', 'bfd_r2', 'bfd_carrier')}


# ---------------------------------------------------------------------------
# Data and the address plan
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    base: int = 0             # site k has 10.<base + k>.0.0/16
    lpm_new: int = 0          # part 1: third octet of lpm_new, the /24 on lpm_a's lo
    sum_block: int = 0        # part 2: third octet of the /21 (a multiple of 8)
    sum_r3: int = 0           # part 2: 6 or 7, the /24 of sum_r3 in that /21
    null_block: int = 0       # part 3: third octet of the summary /22 (a multiple of 4)
    null_unused: int = 0      # part 3: 0-3, the /24 of the /22 nobody uses
    null_quarantine: int = 0  # part 3: 0-2, which of the three LANs is quarantined
    bogon: str = ""           # part 3: a /24 of 198.18.0.0/15 that the core drops
    p2p_pair: int = 0         # part 4: the /31 is 10.x.12.<2n>/31
    fix_h3: int = 0           # part 8: host part of fix_h3, in the upper half of lan3

    @classmethod
    def generate(cls):
        data = cls()
        data.base = random.randrange(16, 224, 16)
        data.lpm_new = random.randint(60, 99)
        data.sum_block = 8 * random.randint(4, 24)
        data.sum_r3 = random.choice([6, 7])
        data.null_block = 4 * random.randint(10, 40)
        data.null_unused = random.randint(0, 3)
        data.null_quarantine = random.randint(0, 2)
        data.bogon = str(IPv4Network(f"198.{random.choice([18, 19])}.{random.randint(1, 254)}.0/24"))
        data.p2p_pair = random.randint(1, 120)
        data.fix_h3 = random.randint(130, 250)
        return data


class Plan:
    """Every address and network of an instance, computed from its :class:`Data` (nothing else is stored)."""

    def __init__(self, d: Data):
        self.d = d

    # -- building blocks --------------------------------------------------------
    def block(self, site: str) -> IPv4Network:
        return IPv4Network(f"10.{self.d.base + SITES[site]}.0.0/16")

    def net(self, site: str, octet: int, prefix: int = 24) -> IPv4Network:
        return IPv4Network(f"10.{self.d.base + SITES[site]}.{octet}.0/{prefix}", strict=False)

    def host(self, site: str, octet: int, host: int, prefix: int = 24) -> IPv4Interface:
        return IPv4Interface(f"10.{self.d.base + SITES[site]}.{octet}.{host}/{prefix}")

    def subnet(self, net: str) -> IPv4Network:
        """The IP subnet of a network of IFACES (the p2p links have none of their own)."""
        return self.net(site_of(net), SUBNET_OCTET[net])

    def ip(self, machine: str, net: str) -> IPv4Interface:
        """The address of *machine* on *net* (``None`` on the two p2p links: the students give them)."""
        if (machine, net) in HOST_PART:
            return self.host(site_of(net), SUBNET_OCTET[net], HOST_PART[(machine, net)])
        if machine == 'fix_h3':
            return self.host('fix', 3, self.d.fix_h3)
        return None

    # -- part 1 -----------------------------------------------------------------
    @property
    def lpm_new(self) -> IPv4Network:
        return self.net('lpm', self.d.lpm_new)

    @property
    def lpm_new_host(self) -> IPv4Interface:
        return self.host('lpm', self.d.lpm_new, 1)

    @property
    def lpm_far_other(self) -> IPv4Interface:
        return self.host('lpm', SUBNET_OCTET['lpm_far'], 200)

    @property
    def lpm_other(self) -> IPv4Interface:
        return self.host('lpm', LPM_OTHER_OCTET, 1)

    # -- part 2 -----------------------------------------------------------------
    @property
    def sum_r2_nets(self) -> List[IPv4Network]:
        return [self.net('sum', self.d.sum_block + i) for i in range(SUM_SIZE)]

    @property
    def sum_r3_net(self) -> IPv4Network:
        return self.net('sum', self.d.sum_block + self.d.sum_r3)

    @property
    def sum_summaries(self) -> List[IPv4Network]:
        return [self.net('sum', self.d.sum_block, 22), self.net('sum', self.d.sum_block + 4, 23)]

    @property
    def sum_block21(self) -> IPv4Network:
        return self.net('sum', self.d.sum_block, 21)

    # -- part 3 -----------------------------------------------------------------
    @property
    def null_summary(self) -> IPv4Network:
        return self.net('null', self.d.null_block, 22)

    @property
    def null_lans(self) -> List[IPv4Network]:
        """The three /24 of the /22 that null_r2 holds, in order."""
        return [self.net('null', self.d.null_block + i) for i in range(4) if i != self.d.null_unused]

    @property
    def null_unused(self) -> IPv4Network:
        return self.net('null', self.d.null_block + self.d.null_unused)

    @property
    def null_unused_host(self) -> IPv4Interface:
        return IPv4Interface(f"{self.null_unused.network_address + 9}/24")

    @property
    def null_quarantined(self) -> IPv4Network:
        return self.null_lans[self.d.null_quarantine]

    @property
    def null_open_lans(self) -> List[IPv4Network]:
        return [n for n in self.null_lans if n != self.null_quarantined]

    @property
    def null_bogon(self) -> IPv4Network:
        return IPv4Network(self.d.bogon)

    @property
    def null_bogon_host(self) -> IPv4Interface:
        return IPv4Interface(f"{self.null_bogon.network_address + 77}/24")

    @staticmethod
    def lan_host(net: IPv4Network) -> IPv4Interface:
        """The address a router holds on a LAN it keeps on ``lo``: the first one."""
        return IPv4Interface(f"{net.network_address + 1}/{net.prefixlen}")

    # -- part 4 -----------------------------------------------------------------
    @property
    def p2p_r1(self) -> IPv4Interface:
        return self.host('p2p', 12, 2 * self.d.p2p_pair, 31)

    @property
    def p2p_r2(self) -> IPv4Interface:
        return self.host('p2p', 12, 2 * self.d.p2p_pair + 1, 31)

    @property
    def p2p_l12(self) -> IPv4Network:
        return self.p2p_r1.network

    @property
    def p2p_id2(self) -> IPv4Interface:
        return self.host('p2p', 255, 2, 32)

    @property
    def p2p_id3(self) -> IPv4Interface:
        return self.host('p2p', 255, 3, 32)

    @property
    def p2p_lan1(self) -> IPv4Network:
        return self.net('p2p', 1)

    @property
    def p2p_lan3(self) -> IPv4Network:
        return self.net('p2p', 3)

    # -- part 5 -----------------------------------------------------------------
    @property
    def lan_dev(self) -> IPv4Interface:
        """The appliance: its address with the /16 mask of its site (a wrong mask)."""
        return IPv4Interface(f"{self.ip('lan_dev', 'lan_lan').ip}/16")

    # -- part 6 -----------------------------------------------------------------
    @property
    def src_mgmt(self) -> IPv4Interface:
        return self.host('src', 255, 1, 32)

    # -- part 8 -----------------------------------------------------------------
    @property
    def fix_lan3_low(self) -> IPv4Network:
        """The /25 of lan3 that fix_r2's faulty route covers (fix_h3 is in the other half)."""
        return self.net('fix', 3, 25)

    @property
    def fix_bad_gateway(self) -> IPv4Interface:
        return self.host('fix', 12, FIX_BAD_GATEWAY_HOST)

    @property
    def fix_bad_default(self) -> IPv4Interface:
        return self.host('fix', 1, FIX_BAD_DEFAULT_HOST)

    @property
    def fix_h2_wrong(self) -> IPv4Interface:
        return IPv4Interface(f"{self.ip('fix_h2', 'fix_lan2').ip}/16")

    # -- bonus ------------------------------------------------------------------
    @property
    def bfd_lan1(self) -> IPv4Network:
        return self.net('bfd', 1)

    @property
    def bfd_lan2(self) -> IPv4Network:
        return self.net('bfd', 2)


def _a(value) -> str:
    """An address without its prefix length."""
    return str(value).split('/')[0]


def _hosts_file(plan: Plan, site: str) -> str:
    """``/etc/hosts`` of the machines of *site*: each machine under its name (its first address) and
    ``<machine>-ethN`` per interface."""
    lines = ["127.0.0.1\tlocalhost", "::1\tlocalhost ip6-localhost"]
    for m, nets in IFACES.items():
        if site_of(m) != site:
            continue
        first = True
        for net in nets:
            ip = plan.ip(m, net)
            if ip is None:
                continue
            if first:
                lines.append(f"{ip.ip}\t{m}")
                first = False
            lines.append(f"{ip.ip}\t{m}-{iface(m, net)}")
    return "\n".join(lines) + "\n"


def _interfaces_file(plan: Plan, machine: str, gateway=None, routes=None) -> str:
    """``/etc/network/interfaces`` of *machine*: one ``inet static`` stanza per interface with its address,
    the ``gateway`` of the first one, and ``up ip route add`` lines per interface (*routes*: ``{iface:
    [line, ...]}``)."""
    lines = ["auto lo", "iface lo inet loopback", ""]
    for i, net in enumerate(IFACES[machine]):
        dev = f"eth{i}"
        lines += [f"auto {dev}", f"iface {dev} inet static", f"    address {plan.ip(machine, net)}"]
        if gateway is not None and i == 0:
            lines.append(f"    gateway {_a(gateway)}")
        for route in (routes or {}).get(dev, []):
            lines.append(f"    up ip route add {route}")
        lines.append("")
    return "\n".join(lines)


class NetScheme(NetScheme0):
    _machine_specs = _MACHINE_SPECS
    # a network that joins two machines is a cable (each end sees the other one go down): all of them but
    # lpm_far, lan_lan (more machines), src_lan (one) and the networks of the hidden copy.  The links of the
    # two carriers are hubs drawn as cables: a cut there stands for a failure beyond the router's own link,
    # which the router must not see
    _network_specs = {
        **{net: {'mode': 'cable-hub' if net in CARRIER_LINKS else 'cable'} for net in _TOPOLOGY
           if net not in ('lpm_far', 'lan_lan', 'src_lan') and not net.endswith('_h')},
        'bak_b12': {'mode': 'cable', 'color': 'orange'},
        'bfd_b12': {'mode': 'cable', 'color': 'orange'},
    }
    # Interface numbers follow IFACES (ethN = position in the list), the hidden copy the same.
    _topology = _TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.plan = Plan(self.data)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + tr("""
This lab continues the first static routing lab: the routing table, `ip route add`, forwarding and
`/etc/network/interfaces` are assumed known. Each part takes place in a small network of its own
(a *site*); the course below gives what every part needs.
""")
            + info_subtitle(tr("Longest prefix match"), tag="lpm")
            + tr("""
A routing table may hold several routes that contain a destination. The kernel always takes the one
with the **longest prefix**: the most specific. With the table

| destination | next hop |
|---|---|
| `0.0.0.0/0` (default) | A |
| `198.51.100.0/24` | B |
| `198.51.100.128/25` | C |
| `198.51.100.77/32` | D |

a packet to `198.51.100.77` goes to D, one to `198.51.100.200` to C, one to `198.51.100.5` to B and
one to `192.0.2.1` to A. The order of the lines plays no part, nor the order in which they were added.
The metric only separates routes of **the same prefix** (section @@ref:backup@@).

A more specific route is therefore the tool to send **part** of a destination elsewhere: a /32 (a
*host route*) for one machine, a /24 for a network inside a /16, without touching the wider route.

Ask the kernel instead of reading the table by eye:

```
ip route get 198.51.100.77          # the route chosen, its next hop, the source address
ip route show 198.51.100.0/24       # the routes of exactly this prefix
ip route show match 198.51.100.77   # every route that contains the address
```
""")
            + info_subtitle(tr("Summarising routes"), tag="summary")
            + tr("""
Networks that are **contiguous and aligned** can be reached through one shorter prefix, their
*summary* (or aggregate): the four networks `192.0.2.0/26`, `192.0.2.64/26`, `192.0.2.128/26` and
`192.0.2.192/26` are exactly `192.0.2.0/24`. Two prefixes of length N merge into one of length N−1
when they differ only in their last bit of prefix: `x.y.8.0/24` and `x.y.9.0/24` give `x.y.8.0/23`,
but `x.y.9.0/24` and `x.y.10.0/24` do not merge (`x.y.8.0/23` would also hold `x.y.8.0/24`, and
`x.y.10.0/23` `x.y.11.0/24`).

A summary must hold **what is behind its next hop and nothing else**. A summary too wide also sends
the neighbour's other networks, or addresses used elsewhere, to that next hop: a more specific route
may save them (section @@ref:lpm@@), but the table now lies, and the day that route goes the traffic
silently leaves the wrong way. The fewest exact prefixes of a set of networks are found by merging
pairs, again and again; Python's `ipaddress.collapse_addresses()` does it.
""")
            + info_subtitle(tr("Route types and the loop of a summary"), tag="types")
            + tr("""
A route need not lead anywhere. Besides the usual *unicast* routes, Linux has routes that **refuse**
the packets of their prefix:

| route | the router | what the sender's `ping` prints |
|---|---|---|
| `ip route add unreachable P` | drops, sends ICMP *host unreachable* | `From <router> … Destination Host Unreachable` |
| `ip route add prohibit P` | drops, sends ICMP *administratively prohibited* | `From <router> … Packet filtered` |
| `ip route add blackhole P` | drops silently | nothing: the request times out |

On the router itself a program gets an error at once (`connect: No route to host`,
`Invalid argument`…). `ip route` lists them with their type (`unreachable 198.51.100.0/24`), and
`ip -j route` gives a `"type"` key.

**The loop of a summary.** A core router reaches a site through a summary, and the site's router
reaches everything else through a default route pointing back to the core. A packet to an address of
the summary that the site does not use (a network not yet built) matches the summary on the core and
the default route on the site's router: it goes back and forth until its TTL runs out, eating the
link's capacity on the way; the sender finally gets `Time to live exceeded` from the router where the
TTL reaches 0, and `traceroute` shows the two routers in turn. The fix belongs on the site's router: a
null route for the whole summary, more specific than its default route and less specific than its
real networks, so that only the unused addresses match it. `unreachable` is the polite choice (the
sender learns at once); `blackhole` the silent one, used against traffic you do not want to answer
(a *bogon*, an attack); `prohibit` says that a policy refused the packet.
""")
            + info_subtitle(tr("Point-to-point links: /31 and unnumbered"), tag="p2p")
            + tr("""
A link between two routers needs two addresses only. A /30 holds four, two of which (network and
broadcast) are lost; **a /31** (RFC 3021) holds exactly two, both usable: Linux accepts
`ip addr add 192.0.2.6/31 dev eth0` on one end and `192.0.2.7/31` on the other, and they ping each
other.

A link may even have **no subnet** (*unnumbered*): each router uses an address it already has, often
a /32 on `lo` that names the router. The kernel then refuses a route through the neighbour's address,
which belongs to no connected network:

```
ip route add 198.51.100.0/24 via 192.0.2.3          # Error: Nexthop has invalid gateway.
```

Two ways tell it that the neighbour is on the link:

```
ip route add 192.0.2.3/32 dev eth1                   # a host route on the link: 192.0.2.3 is "connected"
ip route add 198.51.100.0/24 via 192.0.2.3           # now accepted
ip route add default via 192.0.2.2 dev eth0 onlink   # or: onlink, trust me, the next hop is on eth0
```

Packets leave with the router's own address (`ip route get` shows it after `src`), ARP works as on
any link, and the neighbour answers it once it has a route back (its own /32 route or `onlink`).
""")
            + info_subtitle(tr("Two routers on one LAN: host routes, ICMP redirects, proxy ARP"), tag="lan")
            + tr("""
A host usually has one default route. When a second router of its LAN is the better way to some
network, the first router forwards the packet back onto the LAN it came from, and tells the host so
with an **ICMP redirect** (`ping` prints `From <router> … Redirect Host(New nexthop: <other router>)`).
A host that accepts it (`accept_redirects`, a host with forwarding off) keeps it for 5 minutes, in a
route cache that `ip route` does not show:

```
ip route get 198.51.100.10        # … via <the other router> … cache <redirected> expires 299sec
ip route flush cache              # forget the redirects
```

Relying on redirects is fragile (they are rate limited, many hosts ignore them, and they are a classic
attack, see the LAN attacks lab): give the host **a route of its own** to that network through the
second router, and stop the first router sending redirects. A router sends them on an interface when
`send_redirects` is 1 for **that interface or for `all`** (the kernel ORs the two): both must be 0.

```
sysctl -w net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0
```

**Proxy ARP.** A machine with a too wide mask believes that distant addresses are on its LAN and
asks for them with ARP: nobody answers, and the ping fails with `Destination Host Unreachable` from
the machine itself. When that machine cannot be fixed (an appliance), its router can answer in its
place: with `net.ipv4.conf.<interface>.proxy_arp=1` (or on `all`), the router answers the ARP request
for any address it routes **through another interface**, with its own MAC address, and then forwards
the packets. It works, but it hides the error, makes every ARP table lie and stops at the first address
routed back through the same interface: a patch, not a design.

`sysctl -w` changes the running kernel only. A setting survives a restart when it is written in a file
of `/etc/sysctl.d/` ending in `.conf` (or in `/etc/sysctl.conf`), one `name = value` per line; `sysctl
-p <file>` or `sysctl --system` applies it at once.
""")
            + info_subtitle(tr("The source address of a router's own packets"), tag="src")
            + tr("""
A packet a machine sends itself (a ping, a log message, an SNMP trap) gets as source the address of
its **outgoing interface** (the `src` that `ip route get` shows). A router has several addresses, and
the one used changes with the route: a monitoring server sees the same router under several names.
A **management address** on `lo` (a /32 that stays up whatever link fails) and a **`src` hint** on the
route fix it:

```
ip addr add 192.0.2.200/32 dev lo
ip route replace default via 198.51.100.1 src 192.0.2.200
```

The address must be one of the router's own (`Error: Invalid prefsrc address.` otherwise), and the
others must have a route back to it: a /32 is just a small network, that the neighbours reach through
the router.
""")
            + info_subtitle(tr("Backup routes and link failures"), tag="backup")
            + tr("""
Two routes of **the same prefix** may coexist when their metrics differ; the lowest metric wins, the
other waits:

```
ip route add 198.51.100.0/24 via 203.0.113.2 metric 10    # primary
ip route add 198.51.100.0/24 via 192.0.2.2 metric 100     # backup, a slower link
```

A backup route takes over **only when the kernel removes the primary**, which depends on the failure:

1. **The router's own interface goes down** (`ip link set eth1 down`, `ifdown eth1`): the kernel removes
   every route through it, the backup is used at once. When the interface comes back (`ip link set
   eth1 up`), **the removed routes do not come back**: they must be added again. But the neighbour saw
   nothing: its own link is still up, and it keeps sending its replies through the primary link, into
   the void. A failure seen by one end only breaks both directions.
2. **The cable of its own port is pulled** (no carrier): the interface stays up without carrier,
   `ip route` marks its routes `linkdown`, and Linux **keeps using them** unless
   `net.ipv4.conf.<interface>.ignore_routes_with_linkdown=1`.
3. **A failure further away** (the neighbour or the operator's network between them stops): the
   interface stays `UP`, the route does not move, `ip route get` still chooses the primary. The
   neighbour's entry in `ip neigh` turns from `REACHABLE` to `STALE`, then `INCOMPLETE` and `FAILED`
   once its ARP requests go unanswered, and the pings of the hosts get `Destination Host Unreachable`
   from the router; but **static routing never fails over**. Detecting such a failure needs a
   protocol: a routing protocol, or BFD (section @@ref:bfd@@).

**Making the routes permanent.** Routes added with `ip` are lost at the next restart, and after the
case 1 above. With ifupdown, each route goes in the stanza of the interface it leaves by, so that
`ifup` of that interface adds it again:

```
auto eth1
iface eth1 inet static
    address 203.0.113.1/24
    up ip route add 198.51.100.0/24 via 203.0.113.2 metric 10
```

`ifdown eth1; ifup eth1` then brings the interface and its routes back. After a plain `ip link set
eth1 down` / `up`, ifupdown still believes the interface configured: `ifup eth1` answers `already
configured` and adds nothing.
""")
            + info_subtitle(tr("Detecting a failure: BFD and the static routes of FRR"), tag="bfd")
            + tr("""
**BFD** (*Bidirectional Forwarding Detection*, RFC 5880) is a tiny hello protocol between two
neighbours: each sends a packet every *interval* (300 ms by default in FRR) and declares the session
down after *multiplier* (3) intervals without hearing the other. FRR's `bfdd` runs it, and FRR's static
routes can depend on it: a route with `bfd` is withdrawn as soon as its session goes down, and comes
back when it is up again.

FRR (the suite of routing daemons) is configured with `vtysh`. Its static routes take a
**distance** (1 by default) instead of a metric: the lowest distance wins, a route with a higher one
waits as a backup (a *floating* static route).

```
vtysh
configure terminal
 ip route 198.51.100.0/24 203.0.113.2 bfd            # primary, tracked by BFD
 ip route 198.51.100.0/24 192.0.2.2 200              # backup, distance 200
 bfd
  profile fast
   receive-interval 100
   transmit-interval 100
 exit
 exit
 ip route 198.51.100.0/24 203.0.113.2 bfd profile fast   # optional: faster timers
end
write memory                     # saves /etc/frr/frr.conf
show bfd peers                   # the session: Status: up
show ip route 198.51.100.0/24    # both routes, the chosen one marked best
```

The neighbour must run BFD too (its own static route with `bfd` towards us is enough to open its
side). With the default timers a failure is noticed after about 0.9 s, with 100 ms × 3 after 0.3 s;
when the link comes back, BFD comes up and the primary route is installed again. A route added with
`ip route add` on the same router takes precedence over FRR's in the kernel (FRR installs its routes
with metric 20): configure such a router in FRR only.
""")
            + info_subtitle(tr("A troubleshooting method"), tag="fix")
            + tr("""
When a ping fails, follow the packet **hop by hop, in both directions**, and let each machine tell you
what it would do:

| what `ping` prints | where to look |
|---|---|
| `connect: Network is unreachable` | the sender has no route (often no default route) |
| `From <self> … Destination Host Unreachable` | the sender's ARP fails: wrong next hop, wrong mask, neighbour down |
| `From <router> … Destination Host Unreachable` | that router's ARP fails towards its next hop or the destination, or an `unreachable` route |
| `From <router> … Destination Net Unreachable` | that router has no route to the destination |
| `From <router> … Time to live exceeded` | a loop between routers |
| nothing at all | a `blackhole` route, forwarding off, or the **return** route is missing |

A router limits the ICMP errors it sends to one host (a short burst, then about one per second): right
after a `traceroute`, an error you expect may be missing. Ping again a few seconds later before
concluding.

On each machine of the path:

```
ip -br addr                      # addresses and masks
ip route get <destination>       # the route chosen, for the way there…
ip route get <source>            # …and on the way back
ip neigh                         # FAILED / INCOMPLETE: the next hop does not answer ARP
sysctl net.ipv4.ip_forward       # a router forwards only with 1
tcpdump -ni eth0 icmp            # does the request arrive? does the reply leave?
```

A missing return route is the most common fault: the request arrives, the reply is never sent or goes
the wrong way. Check the **way back** before changing anything on the way there.
""")
        )

    # -- states ------------------------------------------------------------------

    def _addresses(self, m: str, machine_plan_name: str = None) -> List[str]:
        """The ``ip addr add`` commands of the interfaces of *m* (the machine of the plan
        *machine_plan_name*: the hidden copy uses the addresses of its twin)."""
        name = machine_plan_name or m
        commands = []
        for i, net in enumerate(IFACES[name]):
            ip = self.plan.ip(name, net)
            if name == 'lan_dev':
                ip = self.plan.lan_dev
            elif name == 'fix_h2':
                ip = self.plan.fix_h2_wrong
            if ip is not None:
                commands.append(f"ip addr add {ip} dev eth{i}")
        return commands

    def _bridge(self, m: str):
        self.cmd(m, "ip link add br0 type bridge && ip link set eth0 master br0 && ip link set eth1 master br0 "
                    "&& ip link set br0 up")

    def _frr(self, m: str):
        self.file(m, "/etc/frr/daemons", FRR_DAEMONS, permissions=0o640, owner="frr:frr")
        self.file(m, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty")
        name = m[:-len(MIRROR_SUFFIX)] if m.endswith(MIRROR_SUFFIX) else m
        self.file(m, "/etc/frr/frr.conf", f"frr defaults traditional\nhostname {name}\n!\n", permissions=0o640,
                  owner="frr:frr")
        self.cmd(m, "systemctl start frr", step=2)

    @sre_state(user_allowed=False)
    def initial(self):
        p = self.plan
        ip = p.ip
        for m in IFACES:
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in ROUTERS))
            self.file(m, "/etc/hosts", _hosts_file(p, site_of(m)))
        for m in MIRROR.values():
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m != MIRROR['bfd_carrier']))

        # addresses (bak's routers and lan_h1 go through ifupdown below, the carriers have none)
        through_ifupdown = ('bak_r1', 'bak_r2', 'lan_h1')
        for m in IFACES:
            if m in through_ifupdown or m in CARRIERS:
                continue
            for command in self._addresses(m):
                self.cmd(m, command)

        # part 1: a default route via lpm_a, the /16 via lpm_b
        self.cmd('lpm_r1', f"ip route add default via {ip('lpm_a', 'lpm_la').ip}")
        self.cmd('lpm_r1', f"ip route add {p.block('lpm')} via {ip('lpm_b', 'lpm_lb').ip}")
        self.cmd('lpm_a', f"ip addr add {p.lpm_new_host} dev lo")
        self.cmd('lpm_b', f"ip route add {p.lpm_new} via {ip('lpm_a', 'lpm_far').ip}")
        self.cmd('lpm_srv', f"ip route add default via {ip('lpm_a', 'lpm_far').ip}")
        # part 2: six /24 on sum_r2's lo, one on sum_r3's
        for net in p.sum_r2_nets:
            self.cmd('sum_r2', f"ip addr add {p.lan_host(net)} dev lo")
        self.cmd('sum_r3', f"ip addr add {p.lan_host(p.sum_r3_net)} dev lo")
        self.cmd('sum_r2', f"ip route add default via {ip('sum_r1', 'sum_l12').ip}")
        self.cmd('sum_r3', f"ip route add default via {ip('sum_r1', 'sum_l13').ip}")
        # part 3: the core routes the summary to the site, the site's default route goes back
        for net in p.null_lans:
            self.cmd('null_r2', f"ip addr add {p.lan_host(net)} dev lo")
        self.cmd('null_r2', f"ip route add default via {ip('null_r1', 'null_l12').ip}")
        self.cmd('null_r1', f"ip route add {p.null_summary} via {ip('null_r2', 'null_l12').ip}")
        self.cmd('null_h1', f"ip route add default via {ip('null_r1', 'null_lan').ip}")
        # part 4: the router addresses and the LANs on lo, the links without address
        self.cmd('p2p_r1', f"ip addr add {p.lan_host(p.p2p_lan1)} dev lo")
        self.cmd('p2p_r2', f"ip addr add {p.p2p_id2} dev lo")
        self.cmd('p2p_r3', f"ip addr add {p.p2p_id3} dev lo")
        self.cmd('p2p_r3', f"ip addr add {p.lan_host(p.p2p_lan3)} dev lo")
        # part 5: lan_r1 is the default gateway and knows lab through lan_r2
        self.file('lan_h1', "/etc/network/interfaces", _interfaces_file(p, 'lan_h1', gateway=ip('lan_r1', 'lan_lan')))
        self.cmd('lan_h1', "ifup eth0")
        self.cmd('lan_r1', f"ip route add {p.subnet('lan_lab')} via {ip('lan_r2', 'lan_lan').ip}")
        self.cmd('lan_r2', f"ip route add default via {ip('lan_r1', 'lan_lan').ip}")
        self.cmd('lan_x1', f"ip route add default via {ip('lan_r1', 'lan_wan').ip}")
        self.cmd('lan_x2', f"ip route add default via {ip('lan_r2', 'lan_lab').ip}")
        # part 6: the management address, the default route of src_r1, the echo server
        self.cmd('src_r1', f"ip addr add {p.src_mgmt} dev lo")
        self.cmd('src_r1', f"ip route add default via {ip('src_r2', 'src_l12').ip}")
        self.cmd('src_mon', f"ip route add default via {ip('src_r2', 'src_net').ip}")
        install_echo_server(self, 'src_mon', ports=(80,))
        # part 7: the routers through ifupdown, the slow backup link, the carrier
        for r in ('bak_r1', 'bak_r2'):
            self.file(r, "/etc/network/interfaces", _interfaces_file(p, r))
            self.cmd(r, "ifup eth0 eth1 eth2")
            self.cmd(r, netem_cmd(iface(r, 'bak_b12'), BACKUP_DELAY_MS))
        self.cmd('bak_h1', f"ip route add default via {ip('bak_r1', 'bak_lan1').ip}")
        self.cmd('bak_h2', f"ip route add default via {ip('bak_r2', 'bak_lan2').ip}")
        self._bridge('bak_carrier')
        # part 8: the seven faults
        self.cmd('fix_h1', f"ip route add default via {p.fix_bad_default.ip}")                        # fault 6
        self.cmd('fix_r1', f"ip route add {p.subnet('fix_lan2')} via {ip('fix_r2', 'fix_l12').ip}")
        self.cmd('fix_r1', f"ip route add {p.subnet('fix_lan3')} via {p.fix_bad_gateway.ip}")         # fault 3
        self.cmd('fix_r2', "sysctl -w net.ipv4.ip_forward=0")                                         # fault 1
        self.cmd('fix_r2', f"ip route add {p.subnet('fix_lan1')} via {ip('fix_r1', 'fix_l12').ip}")
        self.cmd('fix_r2', f"ip route add {p.fix_lan3_low} via {ip('fix_r3', 'fix_l23').ip}")         # fault 7
        self.cmd('fix_r2', f"ip route add blackhole {ip('fix_h3', 'fix_lan3').ip}/32")                # fault 5
        self.cmd('fix_h2', f"ip route add default via {ip('fix_r2', 'fix_lan2').ip}")                 # fault 2: /16
        self.cmd('fix_r3', f"ip route add {p.subnet('fix_lan2')} via {ip('fix_r2', 'fix_l23').ip}")   # fault 4
        self.cmd('fix_h3', f"ip route add default via {ip('fix_r3', 'fix_lan3').ip}")
        # bonus: the LANs on lo, the slow backup link, the carrier, FRR; the hidden copy the same
        for twin in ('bfd_r1', 'bfd_r2', 'bfd_carrier'):
            for m in (twin, MIRROR[twin]):
                if twin == 'bfd_carrier':
                    self._bridge(m)
                    continue
                if m != twin:
                    for command in self._addresses(m, twin):
                        self.cmd(m, command)
                lan = p.bfd_lan1 if twin == 'bfd_r1' else p.bfd_lan2
                self.cmd(m, f"ip addr add {p.lan_host(lan)} dev lo")
                self.cmd(m, netem_cmd(iface(twin, 'bfd_b12'), BACKUP_DELAY_MS))
                self._frr(m)

    # -- reference solutions (one helper per part, used by its solve_ state and by final) -----------

    def _solve(self, part: int):
        p = self.plan
        ip = p.ip
        if part == 1:
            via_a = ip('lpm_a', 'lpm_la').ip
            self.cmd('lpm_r1', f"ip route add {ip('lpm_srv', 'lpm_far').ip}/32 via {via_a}")
            self.cmd('lpm_r1', f"ip route add {p.lpm_new} via {via_a}")
        elif part == 2:
            for summary in p.sum_summaries:
                self.cmd('sum_r1', f"ip route add {summary} via {ip('sum_r2', 'sum_l12').ip}")
            self.cmd('sum_r1', f"ip route add {p.sum_r3_net} via {ip('sum_r3', 'sum_l13').ip}")
        elif part == 3:
            self.cmd('null_r2', f"ip route add unreachable {p.null_summary}")
            self.cmd('null_r1', f"ip route add prohibit {p.null_quarantined}")
            self.cmd('null_r1', f"ip route add blackhole {p.null_bogon}")
        elif part == 4:
            self.cmd('p2p_r1', f"ip addr add {p.p2p_r1} dev eth0")
            self.cmd('p2p_r2', f"ip addr add {p.p2p_r2} dev eth0")
            self.cmd('p2p_r2', f"ip route add {p.p2p_id3.ip}/32 dev eth1")
            self.cmd('p2p_r3', f"ip route add {p.p2p_id2.ip}/32 dev eth0")
            self.cmd('p2p_r1', f"ip route add {p.p2p_lan3} via {p.p2p_r2.ip}")
            self.cmd('p2p_r2', f"ip route add {p.p2p_lan3} via {p.p2p_id3.ip}")
            self.cmd('p2p_r2', f"ip route add {p.p2p_lan1} via {p.p2p_r1.ip}")
            self.cmd('p2p_r3', f"ip route add default via {p.p2p_id2.ip}")
        elif part == 5:
            lab_route = f"{p.subnet('lan_lab')} via {ip('lan_r2', 'lan_lan').ip}"
            self.file('lan_h1', "/etc/network/interfaces",
                      _interfaces_file(p, 'lan_h1', gateway=ip('lan_r1', 'lan_lan'), routes={'eth0': [lab_route]}))
            self.cmd('lan_h1', f"ip route add {lab_route}")
            self.cmd('lan_r1', "sysctl -w net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0 "
                               "net.ipv4.conf.eth0.proxy_arp=1")
            self.file('lan_r1', "/etc/sysctl.d/90-lan.conf", LAN_SYSCTL_CONF)
        elif part == 6:
            via_r1 = ip('src_r1', 'src_l12').ip
            self.cmd('src_r2', f"ip route add {p.src_mgmt.ip}/32 via {via_r1}")
            self.cmd('src_r2', f"ip route add {p.subnet('src_lan')} via {via_r1}")
            self.cmd('src_r1', f"ip route replace default via {ip('src_r2', 'src_l12').ip} src {p.src_mgmt.ip}")
        elif part == 7:
            for r, other, far in (('bak_r1', 'bak_r2', 'bak_lan2'), ('bak_r2', 'bak_r1', 'bak_lan1')):
                primary = f"{p.subnet(far)} via {ip(other, 'bak_c2' if other == 'bak_r2' else 'bak_c1').ip} metric 10"
                backup = f"{p.subnet(far)} via {ip(other, 'bak_b12').ip} metric 100"
                self.cmd(r, f"ip route add {primary}")
                self.cmd(r, f"ip route add {backup}")
                self.file(r, "/etc/network/interfaces",
                          _interfaces_file(p, r, routes={'eth1': [primary], 'eth2': [backup]}))
                self.cmd(r, "sysctl -w net.ipv4.conf.eth1.ignore_routes_with_linkdown=1")
        elif part == 8:
            self.cmd('fix_r2', "sysctl -w net.ipv4.ip_forward=1")
            self.cmd('fix_r2', f"ip route del blackhole {ip('fix_h3', 'fix_lan3').ip}/32")
            self.cmd('fix_r2', f"ip route del {p.fix_lan3_low}")
            self.cmd('fix_r2', f"ip route add {p.subnet('fix_lan3')} via {ip('fix_r3', 'fix_l23').ip}")
            self.cmd('fix_r1', f"ip route replace {p.subnet('fix_lan3')} via {ip('fix_r2', 'fix_l12').ip}")
            self.cmd('fix_r3', f"ip route add {p.subnet('fix_lan1')} via {ip('fix_r2', 'fix_l23').ip}")
            self.cmd('fix_h1', f"ip route replace default via {ip('fix_r1', 'fix_lan1').ip}")
            self.cmd('fix_h2', f"ip addr del {p.fix_h2_wrong} dev eth0; ip addr add {ip('fix_h2', 'fix_lan2')} "
                               f"dev eth0; ip route replace default via {ip('fix_r2', 'fix_lan2').ip}")
        elif part == 9:
            for r, other, lan in (('bfd_r1', 'bfd_r2', p.bfd_lan2), ('bfd_r2', 'bfd_r1', p.bfd_lan1)):
                primary = ip(other, 'bfd_c2' if other == 'bfd_r2' else 'bfd_c1').ip
                backup = ip(other, 'bfd_b12').ip
                self.cmd(r, f"vtysh -c 'configure terminal' -c 'ip route {lan} {primary} bfd' "
                            f"-c 'ip route {lan} {backup} {BFD_DISTANCE}' -c 'end' -c 'write memory'")
                # an evaluation right after the state finds the session up (2 to 3 s after the routes, seen on x02)
                self.cmd(r, BFD_UP_WAIT_CMD, step=2, timeout=30)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (site lpm, longest prefix match)"))
    def solve_part1(self):
        self._solve(1)

    @sre_state(user_allowed=False, description=tr("Part 2: solution (site sum, summaries)"))
    def solve_part2(self):
        self._solve(2)

    @sre_state(user_allowed=False, description=tr("Part 3: solution (site null, null routes)"))
    def solve_part3(self):
        self._solve(3)

    @sre_state(user_allowed=False, description=tr("Part 4: solution (site p2p, /31 and unnumbered links)"))
    def solve_part4(self):
        self._solve(4)

    @sre_state(user_allowed=False, description=tr("Part 5: solution (site lan, host route, redirects, proxy ARP)"))
    def solve_part5(self):
        self._solve(5)

    @sre_state(user_allowed=False, description=tr("Part 6: solution (site src, management address)"))
    def solve_part6(self):
        self._solve(6)

    @sre_state(user_allowed=False, description=tr("Part 7: solution (site bak, backup routes)"))
    def solve_part7(self):
        self._solve(7)

    @sre_state(user_allowed=False, description=tr("Part 8: solution (site fix, the seven faults)"))
    def solve_part8(self):
        self._solve(8)

    @sre_state(user_allowed=False, description=tr("Bonus: solution (site bfd, FRR static routes with BFD)"))
    def solve_bonus_bfd(self):
        self._solve(9)

    @sre_state(user_allowed=False, description=tr("Complete solution: the eight parts and the bonus"))
    def final(self):
        """Reference solution of every part: every grade element is at its maximum."""
        for part in range(1, 10):
            self._solve(part)


LAN_SYSCTL_CONF = """# /etc/sysctl.d/90-lan.conf: no ICMP redirect, proxy ARP for the appliance
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.eth0.send_redirects = 0
net.ipv4.conf.eth0.proxy_arp = 1
"""


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _replied(output: str) -> bool:
    return 'bytes from' in (output or '')


def _ping_cmd(dest, source=None, count: int = 2) -> str:
    src = f"-I {_a(source)} " if source is not None else ""
    return f"ping -n -c {count} -i 0.3 -W 2 {src}{_a(dest)}"


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2)]

    def grade(self):
        super().grade()
        d = self.get_data()
        p = Plan(d)
        ip = p.ip
        tables = {}

        def main(m: str) -> list:
            if m not in tables:
                tables[m] = get_route_tables(self, m).get(MAIN_TABLE, [])
            return tables[m]

        def ping(m: str, dest, source=None) -> bool:
            out, _ = self.test(m, _ping_cmd(dest, source), timeout=15, allow_error=True)
            return _replied(out)

        def ping_output(m: str, dest) -> dict:
            out, _ = self.test(m, _ping_cmd(dest, count=1), timeout=15, allow_error=True)
            return parse_ping(out)

        def gateway(m: str, dest) -> str:
            return get_route_get(self, m, _a(dest)).get('gateway')

        # ---------------- the session -------------------------------------------------------------
        sites = "\n".join(
            f"| `{site}` | {'+' if site == BONUS_SITE else part} | "
            + ", ".join(f"`{m}`" for m in TO_CONFIGURE[site]) + " | "
            + ", ".join(f"`{m}`" for m in IFACES if site_of(m) == site and m not in TO_CONFIGURE[site]) + " |"
            for site, part in SITES.items())
        rows = []
        for net in dict.fromkeys(n for nets in IFACES.values() for n in nets):
            members = []
            for m, nets in IFACES.items():
                if net not in nets:
                    continue
                addr = ip(m, net)
                if m == 'lan_dev':
                    addr = p.lan_dev
                if m == 'fix_h2':
                    addr = p.fix_h2_wrong
                members.append(f"`{m}` {iface(m, net)}" + (f" `{addr}`" if addr is not None and m not in CARRIERS
                                                           else ""))
            prefix = "—" if net in ('p2p_l12', 'p2p_l23') else f"`{p.subnet(net)}`"
            rows.append(f"| `{net}` | {prefix} | {', '.join(members)} |")
        loopbacks = [
            ('lpm_a', [p.lpm_new_host]), ('sum_r2', [p.lan_host(n) for n in p.sum_r2_nets]),
            ('sum_r3', [p.lan_host(p.sum_r3_net)]), ('null_r2', [p.lan_host(n) for n in p.null_lans]),
            ('p2p_r1', [p.lan_host(p.p2p_lan1)]), ('p2p_r2', [p.p2p_id2]),
            ('p2p_r3', [p.p2p_id3, p.lan_host(p.p2p_lan3)]), ('src_r1', [p.src_mgmt]),
            ('bfd_r1', [p.lan_host(p.bfd_lan1)]), ('bfd_r2', [p.lan_host(p.bfd_lan2)]),
        ]
        rows += [f"| `lo` of `{m}` | — | " + ", ".join(f"`{a}`" for a in addrs) + " |" for m, addrs in loopbacks]
        addressing = "\n".join(rows)

        self.question_dummy(
            title=tr("How the lab works"),
            hash="0221809818d4b7c2",
            description=tr("""
Read the **Informations** tab first: each part refers to its sections.

**The sites.** The lab has **nine small sites**, one per part (the last one is a bonus). Each site is a
network of its own: what you do in one site changes nothing in the others, and a part is graded on its
site only (`+`: the bonus). In each site, configure **only the machines of the column "to
configure"**; the other machines are already configured (look at them, do not change them).

| site | part | to configure | other machines |
|------|------|--------------|----------------|
{sites}

**Addressing plan.** The second byte of an address tells its site, the third its network in the site.
The addresses of the two links of the `p2p` site are given in part 4. The `/etc/hosts` files hold the
names of the machines of each site: `bak_r1-eth2` is the address of `eth2` of `bak_r1`, `bak_r1` alone
that of its first interface.

| network | prefix | interfaces |
|---------|--------|------------|
{addressing}

The carriers `bak_carrier` and `bfd_carrier` are Linux bridges: the two networks they join are one IP
subnet. The links `bak_b12` and `bfd_b12` (in orange on the diagram) are slow: 20 ms each way.

**Rules.**

- The parts are independent: do them in any order. A finished part gets all its points, whatever the
  state of the other sites.
- Every point is read on the machines: routes, addresses, files, and what `ping` gets. Leave the
  machines configured when you ask for an evaluation (put back a link you cut).
- `ip route` and `sysctl -w` change the running kernel only; the parts that ask for a permanent
  configuration say so.
""").format(sites=sites, addressing=addressing)
            + instructor(tr("""
**For the instructor.** Each question ends with its solution for this instance. Three machines are
hidden from the students (they show in the *full diagram* of a debug project): `bfd_r1_h`, `bfd_r2_h`
and `bfd_carrier_h`, a copy of the `bfd` site with the same addresses. When both visible routers of
`bfd` have a static route with `bfd`, the evaluation copies their running configuration onto the
copies, restarts FRR there, cuts the hidden carrier for {cut} s and counts the replies of a ping
series: the real network is never cut. An evaluation takes about 20 s with the bonus done, a few
seconds otherwise.

States: `solve_part1` to `solve_part8` and `solve_bonus_bfd` apply the solution of one site;
`final` applies them all (100 points and 8 of bonus).
""").format(cut=CUT_SECONDS)),
        )

        # =========================================================================================
        # Part 1 — longest prefix match (site lpm)
        # =========================================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — Longest prefix match (site lpm)"))
        a_la, b_lb = ip('lpm_a', 'lpm_la').ip, ip('lpm_b', 'lpm_lb').ip
        srv = ip('lpm_srv', 'lpm_far').ip
        g_srv, g_far = gateway('lpm_r1', srv), gateway('lpm_r1', p.lpm_far_other)
        g_new, g_other = gateway('lpm_r1', p.lpm_new_host), gateway('lpm_r1', p.lpm_other)
        pings1 = [ping('lpm_r1', srv), ping('lpm_r1', p.lpm_new_host)]
        lpm_routes = {(route_prefix(r), tuple(route_gateways(r))) for r in static_routes(main('lpm_r1'))}
        srv_ok, new_ok = g_srv == str(a_la), g_new == str(a_la)
        far_ok, other_ok = srv_ok and g_far == str(b_lb), new_ok and g_other == str(b_lb)
        expected = {(IPv4Network("0.0.0.0/0"), (str(a_la),)), (p.block('lpm'), (str(b_lb),)),
                    (IPv4Network(f"{srv}/32"), (str(a_la),)), (p.lpm_new, (str(a_la),))}
        self.question_dummy(
            section=self.section(0),
            title=tr("Longest prefix match (site lpm)"),
            hash="675b9f564d84402b",
            description=tr("""
Section @@ref:lpm@@. `lpm_r1` reaches everything through `lpm_a` (its default route), except its site
`{block}`, that it sends to `lpm_b`. The server `lpm_srv` (`{srv}`, on `lpm_far`) and the network
`lpm_new` (`{new}`, behind `lpm_a`) are both in that /16, so `lpm_r1` sends their traffic to `lpm_b`:
check it with `ip route get` and `traceroute -n`.

On `lpm_r1`, without changing its two routes:

1. send the traffic to `lpm_srv` **alone** through `lpm_a`: the other addresses of `lpm_far` (such as
   `{far_other}`) still go through `lpm_b`;
2. send the traffic to `lpm_new` through `lpm_a`: the rest of the /16 (such as `{other}`) still goes
   through `lpm_b`;
3. with **two routes** only. Check each case with `ip route get`, and ping `{srv}` and `{new_host}`.
""").format(block=p.block('lpm'), srv=srv, new=p.lpm_new, far_other=p.lpm_far_other.ip, other=p.lpm_other.ip,
            new_host=p.lpm_new_host.ip)
            + instructor(tr("""
**Solution.** On `lpm_r1`:

```
ip route add {srv}/32 via {a}
ip route add {new} via {a}
```

The /32 is longer than the /16, the /24 too: each wins for its addresses only, the /16 keeps the
others. Grading: `lpm_server_via_a` (2), `lpm_far_still_via_b` (2, only with the first), `lpm_new_via_a`
(2), `lpm_block_still_via_b` (1, only with the third), `lpm_pings` (1), `lpm_two_routes` (2: the routes
through a gateway are exactly the two given ones and these two).
""").format(srv=srv, a=a_la, new=p.lpm_new)),
        )
        self.add_grade_element(title=no_tr("lpm_server_via_a"), max_grade=2, grade_part=part1, grade=2 * int(srv_ok),
                               description=tr("lpm_r1 sends lpm_srv through lpm_a"))
        self.add_grade_element(title=no_tr("lpm_far_still_via_b"), max_grade=2, grade_part=part1,
                               grade=2 * int(far_ok), description=tr("the rest of lpm_far still through lpm_b"))
        self.add_grade_element(title=no_tr("lpm_new_via_a"), max_grade=2, grade_part=part1, grade=2 * int(new_ok),
                               description=tr("lpm_r1 sends lpm_new through lpm_a"))
        self.add_grade_element(title=no_tr("lpm_block_still_via_b"), max_grade=1, grade_part=part1,
                               grade=int(other_ok), description=tr("the rest of the /16 still through lpm_b"))
        self.add_grade_element(title=no_tr("lpm_pings"), max_grade=1, grade_part=part1,
                               grade=int(srv_ok and new_ok and all(pings1)),
                               description=tr("lpm_r1 reaches lpm_srv and lpm_new"))
        self.add_grade_element(title=no_tr("lpm_two_routes"), max_grade=2, grade_part=part1,
                               grade=2 * int(srv_ok and new_ok and far_ok and other_ok and lpm_routes == expected),
                               description=tr("two routes added: a /32 and a /24"))

        # =========================================================================================
        # Part 2 — summaries (site sum)
        # =========================================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Summaries (site sum)"))
        r2_l12, r3_l13 = ip('sum_r2', 'sum_l12').ip, ip('sum_r3', 'sum_l13').ip
        answers2 = [ping('sum_r1', p.lan_host(n)) for n in p.sum_r2_nets]
        via_r2 = [route_prefix(r) for r in routes_via(main('sum_r1'), r2_l12)]
        g_r3 = gateway('sum_r1', p.lan_host(p.sum_r3_net))
        ping_r3 = ping('sum_r1', p.lan_host(p.sum_r3_net))
        reach2 = all(answers2)
        nets2 = ", ".join(f"`{n}`" for n in p.sum_r2_nets)
        self.question_dummy(
            section=self.section(0),
            title=tr("Summaries (site sum)"),
            hash="5a93cc5b447bcc6f",
            description=tr("""
Section @@ref:summary@@. `sum_r2` holds six networks: {nets} (each answers on its first address);
`sum_r3` holds `{r3net}`. `sum_r1` has no route to any of them yet.

On `sum_r1`:

1. reach the six networks of `sum_r2` with **at most two routes**, which hold **exactly** these six
   networks and no other address;
2. reach the network of `sum_r3` through `sum_r3`.

Check with `ping` from `sum_r1` (the first address of each network) and `ip route get`.
""").format(nets=nets2, r3net=p.sum_r3_net)
            + instructor(tr("""
**Solution.** The six /24 are a /22 and the /23 after it; a /21 would also hold `{r3net}` and the
eighth /24. On `sum_r1`:

```
ip route add {s1} via {r2}
ip route add {s2} via {r2}
ip route add {r3net} via {r3}
```

Grading: `sum_networks_answer` (3: the six answer), `sum_exact_summaries` (4: at most two routes through
`sum_r2`, holding exactly the six), `sum_r3_network` (3: through `sum_r3`, and it answers).
""").format(r3net=p.sum_r3_net, s1=p.sum_summaries[0], s2=p.sum_summaries[1], r2=r2_l12, r3=r3_l13)),
        )
        self.add_grade_element(title=no_tr("sum_networks_answer"), max_grade=3, grade_part=part2, grade=3 * int(reach2),
                               description=tr("the six networks of sum_r2 answer sum_r1"))
        self.add_grade_element(title=no_tr("sum_exact_summaries"), max_grade=4, grade_part=part2,
                               grade=4 * int(reach2 and 0 < len(via_r2) <= 2 and exact_cover(via_r2, p.sum_r2_nets)),
                               description=tr("at most two routes to sum_r2, exactly its networks"))
        self.add_grade_element(title=no_tr("sum_r3_network"), max_grade=3, grade_part=part2,
                               grade=3 * int(g_r3 == str(r3_l13) and ping_r3),
                               description=tr("the network of sum_r3 through sum_r3"))

        # =========================================================================================
        # Part 3 — null routes (site null)
        # =========================================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Null routes and the loop of a summary (site null)"))
        r2_null, r1_null = null_routes(main('null_r2')), null_routes(main('null_r1'))
        unused = ping_output('null_h1', p.null_unused_host)
        quarantined = ping_output('null_h1', p.lan_host(p.null_quarantined))
        bogon = ping_output('null_h1', p.null_bogon_host)
        open_answers = [ping('null_h1', p.lan_host(n)) for n in p.null_open_lans]
        r2_addr = str(ip('null_r2', 'null_l12').ip)
        unreachable_ok = any(kind == 'unreachable' and p.null_unused_host.ip in net and net.prefixlen <= 24
                             for net, kind in r2_null.items())
        host_unreachable = any(e['from'] == r2_addr and e['message'] == 'Destination Host Unreachable'
                               for e in unused['errors'])
        prohibit_ok = r1_null.get(p.null_quarantined) == 'prohibit'
        filtered = any(e['message'] == 'Packet filtered' for e in quarantined['errors'])
        blackhole_ok = r1_null.get(p.null_bogon) == 'blackhole'
        silent = bogon['sent'] == 1 and bogon['received'] == 0 and not bogon['errors'] and not bogon['error']
        self.question_dummy(
            section=self.section(0),
            title=tr("Null routes and the loop of a summary (site null)"),
            hash="473876bd320f25a5",
            description=tr("""
Sections @@ref:types@@ and @@ref:lpm@@. The core router `null_r1` reaches the site through the summary
`{summary}` (towards `null_r2`); `null_r2` reaches everything else through its default route, back to
`null_r1`. Behind `null_r2`: {lans} (on its `lo`). The fourth /24 of the summary, `{unused}`, is not
used yet.

1. From `null_h1`, ping `{unused_host}` and run `traceroute -n {unused_host}`: what happens, and which
   router answers?
2. On `null_r2`, stop the loop with a route of type `unreachable`, so that `null_h1` gets
   *Destination Host Unreachable* from `null_r2`; its three networks must still answer.
3. The network `{quarantined}` is in quarantine: on `null_r1`, a route of type `prohibit` for it, so that
   `null_h1` gets *Packet filtered* from the core.
4. The network `{bogon}` must never be answered: on `null_r1`, a route of type `blackhole` for it
   (before it, `null_h1` gets *Destination Net Unreachable*; after it, nothing). Right after a
   `traceroute` the router may stay silent for a few seconds: section @@ref:fix@@.
""").format(summary=p.null_summary, lans=", ".join(f"`{n}`" for n in p.null_lans), unused=p.null_unused,
            unused_host=p.null_unused_host.ip, quarantined=p.null_quarantined, bogon=p.null_bogon)
            + instructor(tr("""
**Solution.** The ping gets `From {r2} icmp_seq=1 Time to live exceeded`: the request goes back and
forth between `null_r1` and `null_r2` (`traceroute` shows them in turn) until its TTL, 64, reaches 0
on `null_r2` (the 64th router crossed). Then:

```
ip route add unreachable {summary}        # on null_r2
ip route add prohibit {quarantined}       # on null_r1
ip route add blackhole {bogon}            # on null_r1
```

The /22 is longer than the default route of `null_r2` and shorter than its three networks: it catches
the unused /24 only. Grading: `null_unreachable_route` (2), `null_host_unreachable` (3: the ping of
`null_h1` gets *Destination Host Unreachable* from `{r2}`), `null_lans_still_answer` (1, with the route),
`null_prohibit_route` (1), `null_packet_filtered` (2), `null_blackhole_route` (1), `null_bogon_silent`
(2, with the route: neither reply nor error).
""").format(r2=r2_addr, summary=p.null_summary, quarantined=p.null_quarantined, bogon=p.null_bogon)),
        )
        self.add_grade_element(title=no_tr("null_unreachable_route"), max_grade=2, grade_part=part3,
                               grade=2 * int(unreachable_ok), description=tr("an unreachable route on null_r2"))
        self.add_grade_element(title=no_tr("null_host_unreachable"), max_grade=3, grade_part=part3,
                               grade=3 * int(host_unreachable),
                               description=tr("null_h1 gets Destination Host Unreachable from null_r2"))
        self.add_grade_element(title=no_tr("null_lans_still_answer"), max_grade=1, grade_part=part3,
                               grade=int(unreachable_ok and all(open_answers)),
                               description=tr("the networks of null_r2 still answer"))
        self.add_grade_element(title=no_tr("null_prohibit_route"), max_grade=1, grade_part=part3,
                               grade=int(prohibit_ok), description=tr("a prohibit route on null_r1"))
        self.add_grade_element(title=no_tr("null_packet_filtered"), max_grade=2, grade_part=part3,
                               grade=2 * int(filtered), description=tr("null_h1 gets Packet filtered"))
        self.add_grade_element(title=no_tr("null_blackhole_route"), max_grade=1, grade_part=part3,
                               grade=int(blackhole_ok), description=tr("a blackhole route on null_r1"))
        self.add_grade_element(title=no_tr("null_bogon_silent"), max_grade=2, grade_part=part3,
                               grade=2 * int(blackhole_ok and silent),
                               description=tr("the bogon network is dropped silently"))

        # =========================================================================================
        # Part 4 — /31 and unnumbered links (site p2p)
        # =========================================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — /31 and unnumbered links (site p2p)"))
        a1, a2 = get_addresses(self, 'p2p_r1', 'eth0'), get_addresses(self, 'p2p_r2', 'eth0')
        u2, u3 = get_addresses(self, 'p2p_r2', 'eth1'), get_addresses(self, 'p2p_r3', 'eth0')
        ping12 = ping('p2p_r1', p.p2p_r2)
        ping23 = ping('p2p_r2', p.p2p_id3)
        ping_lans = ping('p2p_r1', p.lan_host(p.p2p_lan3), source=p.lan_host(p.p2p_lan1))
        defaults3 = [r for r in main('p2p_r3') if route_prefix(r) == IPv4Network("0.0.0.0/0")]
        slash31 = (str(p.p2p_r1.ip), 31) in a1 and (str(p.p2p_r2.ip), 31) in a2
        unnumbered = all(prefixlen == 32 for _, prefixlen in u2 + u3)
        default_ok = any(str(p.p2p_id2.ip) in route_gateways(r) for r in defaults3)
        self.question_dummy(
            section=self.section(0),
            title=tr("/31 and unnumbered links (site p2p)"),
            hash="e270b1bbda9d27d1",
            description=tr("""
Section @@ref:p2p@@. `p2p_r1` — `p2p_r2` — `p2p_r3`: the links have no address yet. `p2p_r1` holds the
network `{lan1}`, `p2p_r3` the network `{lan3}`, each on its `lo`. `p2p_r2` and `p2p_r3` have a router
address on `lo`: `{id2}` and `{id3}`.

1. The link `p2p_l12` is a /31: give `{r1}` to `p2p_r1` (`eth0`) and `{r2}` to `p2p_r2` (`eth0`), and
   check that they ping each other.
2. The link `p2p_l23` is **unnumbered**: no address on `eth1` of `p2p_r2` nor on `eth0` of `p2p_r3`.
   Make `p2p_r2` reach `{id3_ip}` and `p2p_r3` reach `{id2_ip}`.
3. `p2p_r3` reaches everything through a default route via `{id2_ip}`.
4. The two networks reach each other: `ping -I {lan1_host} {lan3_host}` on `p2p_r1`.
""").format(lan1=p.p2p_lan1, lan3=p.p2p_lan3, id2=p.p2p_id2, id3=p.p2p_id3, r1=p.p2p_r1, r2=p.p2p_r2,
            id3_ip=p.p2p_id3.ip, id2_ip=p.p2p_id2.ip, lan1_host=p.lan_host(p.p2p_lan1).ip,
            lan3_host=p.lan_host(p.p2p_lan3).ip)
            + instructor(tr("""
**Solution.**

```
ip addr add {r1} dev eth0                  # p2p_r1
ip route add {lan3} via {r2_ip}
ip addr add {r2} dev eth0                  # p2p_r2
ip route add {id3_ip}/32 dev eth1
ip route add {lan3} via {id3_ip}
ip route add {lan1} via {r1_ip}
ip route add {id2_ip}/32 dev eth0          # p2p_r3
ip route add default via {id2_ip}
```

(`ip route add default via {id2_ip} dev eth0 onlink` on `p2p_r3` works without its /32 route.)
Grading: `p2p_slash31` (2), `p2p_link_pings` (1, with the addresses), `p2p_unnumbered` (2: `p2p_r2`
pings `{id3_ip}`, no subnet address on the link), `p2p_lans` (3, with the unnumbered link),
`p2p_r3_default` (2).
""").format(r1=p.p2p_r1, r2=p.p2p_r2, r1_ip=p.p2p_r1.ip, r2_ip=p.p2p_r2.ip, lan1=p.p2p_lan1, lan3=p.p2p_lan3,
            id2_ip=p.p2p_id2.ip, id3_ip=p.p2p_id3.ip)),
        )
        self.add_grade_element(title=no_tr("p2p_slash31"), max_grade=2, grade_part=part4, grade=2 * int(slash31),
                               description=tr("the /31 addresses of p2p_l12"))
        self.add_grade_element(title=no_tr("p2p_link_pings"), max_grade=1, grade_part=part4,
                               grade=int(slash31 and ping12), description=tr("the two ends of the /31 ping"))
        self.add_grade_element(title=no_tr("p2p_unnumbered"), max_grade=2, grade_part=part4,
                               grade=2 * int(unnumbered and ping23),
                               description=tr("p2p_r2 reaches p2p_r3 over the unnumbered link"))
        self.add_grade_element(title=no_tr("p2p_lans"), max_grade=3, grade_part=part4,
                               grade=3 * int(unnumbered and ping_lans),
                               description=tr("the networks of p2p_r1 and p2p_r3 reach each other"))
        self.add_grade_element(title=no_tr("p2p_r3_default"), max_grade=2, grade_part=part4,
                               grade=2 * int(default_ok), description=tr("p2p_r3's default route via p2p_r2"))

        # =========================================================================================
        # Part 5 — two routers on one LAN (site lan)
        # =========================================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — Two routers on one LAN (site lan)"))
        lab, r2_lan, r1_lan = p.subnet('lan_lab'), ip('lan_r2', 'lan_lan').ip, ip('lan_r1', 'lan_lan').ip
        x1, x2 = ip('lan_x1', 'lan_wan').ip, ip('lan_x2', 'lan_lab').ip
        host_route = any(route_prefix(r) == lab and str(r2_lan) in route_gateways(r) for r in main('lan_h1'))
        reach_x2 = ping('lan_h1', x2)
        sysctls5 = get_sysctls(self, 'lan_r1', ["net.ipv4.conf.all.send_redirects", "net.ipv4.conf.eth0.send_redirects"])
        redirects_off = (sysctls5.get("net.ipv4.conf.all.send_redirects") == "0"
                         and sysctls5.get("net.ipv4.conf.eth0.send_redirects") == "0")
        dev_reaches_x1 = ping('lan_dev', x1)
        saved_route = stanza_has_route(get_interfaces_routes(self, 'lan_h1'), 'eth0', lab, r2_lan)
        files5 = get_sysctl_files(self, 'lan_r1')
        saved_sysctls = (files5.get("net.ipv4.conf.all.send_redirects") == "0"
                         and files5.get("net.ipv4.conf.eth0.send_redirects") == "0"
                         and "1" in (files5.get("net.ipv4.conf.eth0.proxy_arp"),
                                     files5.get("net.ipv4.conf.all.proxy_arp")))
        self.question_dummy(
            section=self.section(0),
            title=tr("Two routers on one LAN (site lan)"),
            hash="0dbd711c65e674c0",
            description=tr("""
Section @@ref:lan@@. On `lan_lan`, `lan_h1` has one default route, through `lan_r1` (the way to
`lan_x1`, `{x1}`). The network `lan_lab` (`{lab}`, with `lan_x2`, `{x2}`) is behind the other router,
`lan_r2`. `lan_dev` (`{dev}`) is an appliance that nobody can log into: its mask is wrong and it has no
gateway.

1. From `lan_h1`, ping `{x2}` and look at what `ping` prints, then at `ip route get {x2}`: who
   corrected the path, and how long will `lan_h1` remember it?
2. Give `lan_h1` its own route to `lan_lab` through `lan_r2`, and make it permanent in its
   `/etc/network/interfaces` (stanza of `eth0`).
3. Stop `lan_r1` sending ICMP redirects.
4. Without touching `lan_dev`, make it reach `lan_x1`: on `lan_r1`, proxy ARP on its `eth0`. Then
   `lan_dev` stores which MAC address for `{x1}`?
5. Make the settings of steps 3 and 4 permanent in a file of `/etc/sysctl.d/` on `lan_r1`.
""").format(x1=x1, lab=lab, x2=x2, dev=p.lan_dev)
            + instructor(tr("""
**Solution.** The first reply is followed by `From {r1} icmp_seq=… Redirect Host(New nexthop: {r2})`;
`ip route get {x2}` then shows `via {r2} … cache <redirected> expires 300sec`. `lan_dev` asks its ARP for
`{x1}`, and `lan_r1` answers with the MAC of its `eth0`.

On `lan_h1`: `ip route add {lab} via {r2}`, and in `/etc/network/interfaces`, stanza `eth0`:
`up ip route add {lab} via {r2}`. On `lan_r1`:

```
sysctl -w net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0 net.ipv4.conf.eth0.proxy_arp=1
cat > /etc/sysctl.d/90-lan.conf <<EOF
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.eth0.send_redirects = 0
net.ipv4.conf.eth0.proxy_arp = 1
EOF
```

Grading: `lan_host_route` (3), `lan_host_reaches_lab` (2, with the route), `lan_redirects_off` (2: `all`
and `eth0` at 0), `lan_proxy_arp` (3: `lan_dev` pings `{x1}`), `lan_route_saved` (2), `lan_sysctls_saved`
(2).
""").format(r1=r1_lan, r2=r2_lan, x2=x2, x1=x1, lab=lab)),
        )
        self.add_grade_element(title=no_tr("lan_host_route"), max_grade=3, grade_part=part5, grade=3 * int(host_route),
                               description=tr("lan_h1's route to lan_lab through lan_r2"))
        self.add_grade_element(title=no_tr("lan_host_reaches_lab"), max_grade=2, grade_part=part5,
                               grade=2 * int(host_route and reach_x2), description=tr("lan_h1 reaches lan_x2"))
        self.add_grade_element(title=no_tr("lan_redirects_off"), max_grade=2, grade_part=part5,
                               grade=2 * int(redirects_off), description=tr("lan_r1 sends no ICMP redirect"))
        self.add_grade_element(title=no_tr("lan_proxy_arp"), max_grade=3, grade_part=part5,
                               grade=3 * int(dev_reaches_x1), description=tr("lan_dev reaches lan_x1"))
        self.add_grade_element(title=no_tr("lan_route_saved"), max_grade=2, grade_part=part5,
                               grade=2 * int(saved_route), description=tr("lan_h1's route in /etc/network/interfaces"))
        self.add_grade_element(title=no_tr("lan_sysctls_saved"), max_grade=2, grade_part=part5,
                               grade=2 * int(saved_sysctls), description=tr("lan_r1's settings in /etc/sysctl.d"))

        # =========================================================================================
        # Part 6 — the source address (site src)
        # =========================================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — The source address of a router (site src)"))
        mgmt, mon = p.src_mgmt.ip, ip('src_mon', 'src_net').ip
        mgmt_answers = ping('src_mon', mgmt)
        echo = get_http_echo(self, 'src_r1', mon, port=80)
        hint = get_route_get(self, 'src_r1', mon).get('prefsrc')
        lan_answers = ping('src_mon', ip('src_r1', 'src_lan').ip)
        self.question_dummy(
            section=self.section(0),
            title=tr("The source address of a router (site src)"),
            hash="d3294d3b7dfc6331",
            description=tr("""
Section @@ref:src@@. The monitoring server `src_mon` (`{mon}`, behind `src_r2`) must see the router
`src_r1` under one name: its management address `{mgmt}`, on its `lo`. `src_r1` reaches everything
through its default route via `src_r2`; `src_r2` knows nothing of `src_r1`'s networks. An HTTP server
on `src_mon` prints the address it sees: `curl http://{mon}/` on `src_r1` (line `CLIENT_IP`).

1. Make `src_mon` reach the management address and the network `src_lan` of `src_r1` (`{lan}`).
2. Make every packet `src_r1` sends to `src_mon` leave with the management address as source.
""").format(mon=mon, mgmt=mgmt, lan=p.subnet('src_lan'))
            + instructor(tr("""
**Solution.** Without a hint `src_r1` uses the address of its outgoing interface, `{l12}`. On `src_r2`:

```
ip route add {mgmt}/32 via {l12}
ip route add {lan} via {l12}
```

On `src_r1`: `ip route replace default via {r2} src {mgmt}`. Grading: `src_mgmt_reachable` (2),
`src_client_address` (4: the echo server sees `{mgmt}`), `src_route_hint` (1: `ip route get` shows the
`src`), `src_lan_reachable` (3).
""").format(l12=ip('src_r1', 'src_l12').ip, mgmt=mgmt, lan=p.subnet('src_lan'), r2=ip('src_r2', 'src_l12').ip)),
        )
        self.add_grade_element(title=no_tr("src_mgmt_reachable"), max_grade=2, grade_part=part6,
                               grade=2 * int(mgmt_answers), description=tr("src_mon reaches the management address"))
        self.add_grade_element(title=no_tr("src_client_address"), max_grade=4, grade_part=part6,
                               grade=4 * int(echo.get('client_ip') == str(mgmt)),
                               description=tr("src_mon sees src_r1 under its management address"))
        self.add_grade_element(title=no_tr("src_route_hint"), max_grade=1, grade_part=part6,
                               grade=int(hint == str(mgmt)), description=tr("the src of src_r1's route"))
        self.add_grade_element(title=no_tr("src_lan_reachable"), max_grade=3, grade_part=part6,
                               grade=3 * int(lan_answers), description=tr("src_mon reaches src_lan"))

        # =========================================================================================
        # Part 7 — backup routes and link failures (site bak)
        # =========================================================================================
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — Backup routes and link failures (site bak)"))
        far7 = {'bak_r1': (p.subnet('bak_lan2'), ip('bak_r2', 'bak_c2').ip, ip('bak_r2', 'bak_b12').ip),
                'bak_r2': (p.subnet('bak_lan1'), ip('bak_r1', 'bak_c1').ip, ip('bak_r1', 'bak_b12').ip)}

        def backup_pair(r: str) -> bool:
            far, primary, backup = far7[r]
            routes = routes_for(main(r), far)
            first = [x for x in routes if str(primary) in route_gateways(x)]
            second = [x for x in routes if str(backup) in route_gateways(x)]
            return bool(first and second) and route_metric(first[0]) < route_metric(second[0])

        def saved_pair(r: str, written: dict) -> bool:
            far, primary, backup = far7[r]
            first = [x for x in written.get('eth1', []) if x['prefix'] == far and x['gateway'] == str(primary)]
            second = [x for x in written.get('eth2', []) if x['prefix'] == far and x['gateway'] == str(backup)]
            return bool(first and second) and (first[0]['metric'] or 0) < (second[0]['metric'] or 0)

        pair7 = {r: backup_pair(r) for r in far7}
        written7 = {r: get_interfaces_routes(self, r) for r in far7}
        reach7 = ping('bak_h1', ip('bak_h2', 'bak_lan2').ip)
        # both lookups registered on every pass (an `and` between them would hide the second one)
        lookups7 = [gateway('bak_r1', ip('bak_h2', 'bak_lan2')), gateway('bak_r2', ip('bak_h1', 'bak_lan1'))]
        path7 = lookups7 == [str(far7['bak_r1'][1]), str(far7['bak_r2'][1])]
        linkdown7 = [get_sysctls(self, r, ["net.ipv4.conf.eth1.ignore_routes_with_linkdown"]) for r in far7]
        self.question_dummy(
            section=self.section(0),
            title=tr("Backup routes and link failures (site bak)"),
            hash="93c760d449c0f024",
            description=tr("""
Sections @@ref:backup@@ and @@ref:fix@@. `bak_r1` and `bak_r2` are linked twice: through the operator
`bak_carrier` (the primary path, subnet `{c}`) and through the slow link `bak_b12` (`{b}`, 20 ms each
way). Their interfaces are configured by ifupdown (`/etc/network/interfaces`).

1. On both routers, a route to the other LAN through the carrier, and a **backup** route of the same
   prefix through `bak_b12` with a higher metric. Check that `bak_h1` pings `bak_h2` (about 1 ms).
2. On `bak_r1` only: `ip link set eth1 down`. Look at `ip route` on `bak_r1`, at the ping times, then
   at `ip route get` on `bak_r2`. Why does the ping fail although `bak_r1` uses its backup? Then
   `ip link set eth1 up`: what became of the primary route? Put it back.
3. Cut the carrier: `ip link set eth1 down` on `bak_carrier`. Ping again for 20 s from `bak_h1`, and look
   at `ip route get` and `ip neigh` on `bak_r1`. Then `ip link set eth1 up` on `bak_carrier`.
4. Make both routes permanent on both routers: each in the stanza of the interface it leaves by.
   `ifdown eth1; ifup eth1` then puts the primary route back.
5. Against a cable pulled out of the routers' own `eth1`: make both routers ignore the routes of
   `eth1` when it loses its carrier.
""").format(c=p.subnet('bak_c1'), b=p.subnet('bak_b12'))
            + instructor(tr("""
**Solution.** On `bak_r1` (on `bak_r2` the same with `{lan1}`, `{r1c}` and `{r1b}`):

```
ip route add {lan2} via {r2c} metric 10
ip route add {lan2} via {r2b} metric 100
sysctl -w net.ipv4.conf.eth1.ignore_routes_with_linkdown=1
```

and in `/etc/network/interfaces`, `up ip route add {lan2} via {r2c} metric 10` in the stanza of
`eth1`, `up ip route add {lan2} via {r2b} metric 100` in that of `eth2`.

Step 2: `bak_r1` removed the primary route and uses the backup, but `bak_r2` still sends its replies
through the carrier, its own `eth1` being up: a failure seen by one end breaks both directions. After
`up` the primary route is gone (`ip route add` again, or `ifdown eth1; ifup eth1` once it is in the
file). Step 3: nothing moves: `eth1` stays `UP`, `ip route get` still answers the carrier, and the
entry of `{r2c}` in `ip neigh` turns `INCOMPLETE` then `FAILED`; the backup never takes over (the bonus
does it with BFD).

Grading: `bak_r1_routes` and `bak_r2_routes` (2 each: both routes, the primary with the lower metric),
`bak_hosts_reach` (2), `bak_primary_path` (2: both routers use the carrier), `bak_r1_saved` and
`bak_r2_saved` (2 each: each route in the stanza of its interface, the metrics in the same order),
`bak_ignore_linkdown` (2: `eth1` of both routers).
""").format(lan1=p.subnet('bak_lan1'), lan2=p.subnet('bak_lan2'), r1c=far7['bak_r2'][1], r1b=far7['bak_r2'][2],
            r2c=far7['bak_r1'][1], r2b=far7['bak_r1'][2])),
        )
        self.add_grade_element(title=no_tr("bak_r1_routes"), max_grade=2, grade_part=part7,
                               grade=2 * int(pair7['bak_r1']), description=tr("primary and backup routes on bak_r1"))
        self.add_grade_element(title=no_tr("bak_r2_routes"), max_grade=2, grade_part=part7,
                               grade=2 * int(pair7['bak_r2']), description=tr("primary and backup routes on bak_r2"))
        self.add_grade_element(title=no_tr("bak_hosts_reach"), max_grade=2, grade_part=part7, grade=2 * int(reach7),
                               description=tr("bak_h1 reaches bak_h2"))
        self.add_grade_element(title=no_tr("bak_primary_path"), max_grade=2, grade_part=part7,
                               grade=2 * int(pair7['bak_r1'] and pair7['bak_r2'] and path7),
                               description=tr("both routers use the carrier"))
        self.add_grade_element(title=no_tr("bak_r1_saved"), max_grade=2, grade_part=part7,
                               grade=2 * int(saved_pair('bak_r1', written7['bak_r1'])),
                               description=tr("bak_r1's routes in /etc/network/interfaces"))
        self.add_grade_element(title=no_tr("bak_r2_saved"), max_grade=2, grade_part=part7,
                               grade=2 * int(saved_pair('bak_r2', written7['bak_r2'])),
                               description=tr("bak_r2's routes in /etc/network/interfaces"))
        self.add_grade_element(title=no_tr("bak_ignore_linkdown"), max_grade=2, grade_part=part7,
                               grade=2 * int(all(v.get("net.ipv4.conf.eth1.ignore_routes_with_linkdown") == "1"
                                                 for v in linkdown7)),
                               description=tr("the routes of eth1 ignored without carrier"))

        # =========================================================================================
        # Part 8 — troubleshooting (site fix)
        # =========================================================================================
        part8 = self.add_grade_part(no_tr("part8"), tr("Part 8 — Troubleshooting (site fix)"))
        h1, h2, h3 = ip('fix_h1', 'fix_lan1').ip, ip('fix_h2', 'fix_lan2').ip, ip('fix_h3', 'fix_lan3').ip
        r1_l12, r2_l23 = ip('fix_r2', 'fix_l12').ip, ip('fix_r2', 'fix_l23').ip
        r3_l23 = ip('fix_r3', 'fix_l23').ip
        forward8 = get_sysctls(self, 'fix_r2', ["net.ipv4.ip_forward"]).get("net.ipv4.ip_forward") == "1"
        h2_addresses = get_addresses(self, 'fix_h2', 'eth0')
        mask_ok = (str(h2), 24) in h2_addresses and (str(h2), 16) not in h2_addresses
        r1_ok = gateway('fix_r1', h3) == str(r1_l12)
        r3_ok = gateway('fix_r3', h1) == str(r2_l23)
        # read on a table that came back: an empty answer must not look like a removed null route
        no_blackhole = bool(main('fix_r2')) and not any(h3 in net for net in null_routes(main('fix_r2')))
        h1_ok = gateway('fix_h1', h3) == str(ip('fix_r1', 'fix_lan1').ip)
        lan3_ok = any(h3 in route_prefix(r) for r in routes_via(main('fix_r2'), r3_l23))
        hosts8 = {'fix_h1': h1, 'fix_h2': h2, 'fix_h3': h3}
        pairs8 = [ping(src, dest) for src in hosts8 for name, dest in hosts8.items() if name != src]
        self.question_dummy(
            section=self.section(0),
            title=tr("Troubleshooting (site fix)"),
            hash="651f267106201c33",
            description=tr("""
Section @@ref:fix@@. `fix_h1` — `fix_r1` — `fix_r2` (with `fix_h2`) — `fix_r3` — `fix_h3`: every host
must ping the two others. Somebody configured the site, and **seven faults** keep it from working: a
router that does not forward, a wrong mask, a next hop that does not exist, a missing return route, a
forgotten null route, a wrong default route, and a route whose prefix is too short.

Find and fix each fault, on the machine that holds it. Use the method of section @@ref:fix@@: what
`ping` prints, then `ip route get`, `ip neigh` and `tcpdump` hop by hop, in both directions.
""")
            + instructor(tr("""
**Solution.** The seven faults and their fix:

1. `fix_r2` does not forward: `sysctl -w net.ipv4.ip_forward=1`;
2. `fix_h2` has a /16 mask (`{h2_wrong}`): it believes the other hosts are on its LAN and its ARP fails
   (`From {h2} … Destination Host Unreachable`): `ip addr del {h2_wrong} dev eth0; ip addr add {h2_ok}
   dev eth0; ip route replace default via {r2_lan2}`;
3. `fix_r1` sends `lan3` to `{bad}`, which does not exist: `ip route replace {lan3} via {r2_l12}`;
4. `fix_r3` has no route back to `lan1` (requests from `fix_h1` arrive, replies are never sent):
   `ip route add {lan1} via {r2_l23}` (or a default route);
5. `fix_r2` drops `fix_h3` silently: `ip route del blackhole {h3}/32`;
6. `fix_h1`'s default route goes to `{bad_default}`, which does not exist: `ip route replace default
   via {r1_lan1}`;
7. `fix_r2` reaches only `{low}` of `lan3`, without `fix_h3`: `ip route del {low}; ip route add {lan3}
   via {r3_l23}`.

Grading: one element of 2 points per fault (`fix_forwarding`, `fix_h2_mask`, `fix_r1_next_hop`,
`fix_r3_return`, `fix_blackhole`, `fix_h1_default`, `fix_r2_lan3`), and `fix_pings` (6: one point per
host pinging another).
""").format(h2_wrong=p.fix_h2_wrong, h2=h2, h2_ok=ip('fix_h2', 'fix_lan2'), r2_lan2=ip('fix_r2', 'fix_lan2').ip,
            bad=p.fix_bad_gateway.ip, lan3=p.subnet('fix_lan3'), r2_l12=r1_l12, lan1=p.subnet('fix_lan1'),
            r2_l23=r2_l23, h3=h3, bad_default=p.fix_bad_default.ip, r1_lan1=ip('fix_r1', 'fix_lan1').ip,
            low=p.fix_lan3_low, r3_l23=r3_l23)),
        )
        for key, ok, text in (
                ("fix_forwarding", forward8, tr("fix_r2 forwards")),
                ("fix_h2_mask", mask_ok, tr("fix_h2's mask")),
                ("fix_r1_next_hop", r1_ok, tr("fix_r1's next hop towards lan3")),
                ("fix_r3_return", r3_ok, tr("fix_r3's route back to lan1")),
                ("fix_blackhole", no_blackhole, tr("no null route for fix_h3 on fix_r2")),
                ("fix_h1_default", h1_ok, tr("fix_h1's default route")),
                ("fix_r2_lan3", lan3_ok, tr("fix_r2's route to the whole of lan3"))):
            self.add_grade_element(title=no_tr(key), max_grade=2, grade_part=part8, grade=2 * int(ok),
                                   description=text)
        self.add_grade_element(title=no_tr("fix_pings"), max_grade=6, grade_part=part8, grade=sum(pairs8),
                               description=tr("the three hosts reach each other"))

        # =========================================================================================
        # Bonus — FRR static routes tracked by BFD (site bfd), the failover tested on the hidden copy
        # =========================================================================================
        bonus = self.add_grade_part(no_tr("bonus_bfd"), tr("Bonus — Static routes tracked by BFD (site bfd)"))
        far9 = {'bfd_r1': (p.bfd_lan2, ip('bfd_r2', 'bfd_c2').ip, ip('bfd_r2', 'bfd_b12').ip),
                'bfd_r2': (p.bfd_lan1, ip('bfd_r1', 'bfd_c1').ip, ip('bfd_r1', 'bfd_b12').ip)}
        peers9 = {r: get_bfd_peers(self, r) for r in far9}
        candidates9 = {r: get_frr_route_candidates(self, r, far9[r][0]).get(str(far9[r][0]), []) for r in far9}
        saved9 = {r: parse_frr_config(self.test(r, "cat /etc/frr/frr.conf", allow_error=True)[0]) for r in far9}
        running9 = {r: self.test(r, 'vtysh -c "show running-config"', allow_error=True)[0] for r in far9}

        def floating(r: str) -> bool:
            _far, primary, backup = far9[r]
            first = [c for c in candidates9[r] if any(n['ip'] == str(primary) for n in c['nexthops'])]
            second = [c for c in candidates9[r] if any(n['ip'] == str(backup) for n in c['nexthops'])]
            return (bool(first and second) and first[0]['selected']
                    and (second[0]['distance'] or 0) > (first[0]['distance'] or 0))

        def tracked(r: str, config: dict) -> bool:
            far, primary, backup = far9[r]
            routes = config.get('static_route_details', [])
            first = [x for x in routes if x['prefix'] == str(far) and x['nexthop'] == str(primary) and x['bfd']]
            second = [x for x in routes if x['prefix'] == str(far) and x['nexthop'] == str(backup)]
            return bool(first and second) and second[0]['distance'] > first[0]['distance']

        sessions_up = all(peers9[r].get(str(far9[r][1]), {}).get('up') for r in far9)
        copy_ready = all(tracked(r, parse_frr_config(running9[r])) for r in far9)
        failover = False
        if copy_ready:     # the later steps exist only when the first one found the routes (multi-pass)
            for r in far9:
                self.test(MIRROR[r], transplant_frr_config_cmd(running9[r], wait_bfd=15), step=2, timeout=40,
                          allow_error=True)
            self.test(MIRROR['bfd_carrier'], carrier_cut_cmd('eth1', CUT_DELAY_S, CUT_SECONDS), step=3,
                      allow_error=True)
            series, _ = self.test(MIRROR['bfd_r1'],
                                  ping_series_rtt_cmd(p.lan_host(p.bfd_lan2), SERIES_COUNT, SERIES_INTERVAL,
                                                      source=p.lan_host(p.bfd_lan1)),
                                  step=4, timeout=40, allow_error=True)
            lost = ping_losses(series)
            slow = sum(1 for rtt in ping_rtts(series) if rtt >= SLOW_RTT_MS)
            failover = lost is not None and lost <= MAX_LOST and slow >= MIN_SLOW
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: static routes tracked by BFD (site bfd)"),
            hash="6340603aa8b017d7",
            description=tr("""
Section @@ref:bfd@@. The `bfd` site is the `bak` site again, with FRR on `bfd_r1` and `bfd_r2` (`bfdd` is
running): `bfd_carrier` is the primary path (`{c}`), `bfd_b12` the slow backup (`{b}`). `bfd_r1` holds
`{lan1}` and `bfd_r2` `{lan2}`, each on its `lo`.

1. In `vtysh` on both routers: a static route to the other network through the carrier, tracked by
   BFD, and a backup route of the same prefix through `bfd_b12` with a higher distance. Check `show bfd
   peers` and `show ip route`. Do not add routes with `ip route`: they would hide FRR's.
2. Ping every 0.1 s from `bfd_r1` (`ping -i 0.1 -I {lan1_host} {lan2_host}`) and cut the carrier
   (`ip link set eth1 down` on `bfd_carrier`) for a few seconds: how many replies are lost, and what is
   the delay of the others? Put the carrier back: the primary route returns.
3. Save the configuration of both routers (`write memory`).

The evaluation copies your configuration onto a hidden copy of the site and cuts its carrier for {cut} s
during a ping series: at most {lost} lost replies out of {count}.
""").format(c=p.subnet('bfd_c1'), b=p.subnet('bfd_b12'), lan1=p.bfd_lan1, lan2=p.bfd_lan2,
            lan1_host=p.lan_host(p.bfd_lan1).ip, lan2_host=p.lan_host(p.bfd_lan2).ip, cut=CUT_SECONDS,
            lost=MAX_LOST, count=SERIES_COUNT)
            + instructor(tr("""
**Solution.** On `bfd_r1` (on `bfd_r2` the same with `{lan1}`, `{r1c}` and `{r1b}`):

```
vtysh
configure terminal
 ip route {lan2} {r2c} bfd
 ip route {lan2} {r2b} {distance}
end
write memory
```

With the default timers (300 ms × 3) a cut of 4 s loses 7 to 9 replies out of 90, then the backup
answers in about 40 ms; without BFD the whole cut is lost (39 of 90). Grading: `bfd_sessions_up` (2),
`bfd_floating_routes` (2: the primary selected, the backup at a higher distance, on both routers),
`bfd_saved` (1: both routes in `/etc/frr/frr.conf` of both routers), `bfd_failover` (3: on the hidden
copy, at most {lost} lost and at least {slow} replies through the backup).
""").format(lan1=p.bfd_lan1, lan2=p.bfd_lan2, r1c=far9['bfd_r2'][1], r1b=far9['bfd_r2'][2],
            r2c=far9['bfd_r1'][1], r2b=far9['bfd_r1'][2], distance=BFD_DISTANCE, lost=MAX_LOST, slow=MIN_SLOW)),
        )
        self.add_grade_element(title=no_tr("bfd_sessions_up"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(sessions_up), description=tr("the BFD session is up on both routers"))
        self.add_grade_element(title=no_tr("bfd_floating_routes"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(all(floating(r) for r in far9)),
                               description=tr("a primary route and a floating backup on both routers"))
        self.add_grade_element(title=no_tr("bfd_saved"), max_grade=1, grade_part=bonus, bonus=True,
                               grade=int(all(tracked(r, saved9[r]) for r in far9)),
                               description=tr("the routes saved in /etc/frr/frr.conf"))
        self.add_grade_element(title=no_tr("bfd_failover"), max_grade=3, grade_part=bonus, bonus=True,
                               grade=3 * int(failover), description=tr("the backup takes over within a second"))


_TRANSLATIONS = {}
