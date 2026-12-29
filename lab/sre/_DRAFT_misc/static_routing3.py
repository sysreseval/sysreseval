"""Static routing 3: static routes with FRR and vtysh, after the two static routing labs (``lab/sre/static_routing.py``,
``lab/sre/_DRAFT_misc/static_routing2.py``), which configure the kernel with ``ip``.

Eight small sites, one per part, each a separate network: a student who completes a part gets all its points,
whatever the state of the other sites (rule 6).  Every router to configure runs FRR (``netdev13``); the other
routers and the hosts are given, configured with ``ip`` (``base13``).  Every point is read on the machines (no
form): FRR's running configuration and its saved ``/etc/frr/frr.conf``, zebra's routing table, the kernel's,
``ping`` and ``ip route get``; what students only observe is a guided step of the question, without points.

- ``cli`` (part 1, 10): first steps in vtysh: an address on ``eth1`` and one on ``lo`` set in FRR, the
  description of ``eth0`` (the operator's circuit id), a default route, ``write memory``.
- ``rib`` (part 2, 12): ``rib_r1`` starts with three routes added by ``ip route add`` (``K`` in vtysh, which
  hide FRR's routes of the same prefix): moved into FRR; a ``blackhole`` route for the summary that loops, a
  ``reject`` route for a quarantined network.
- ``flt`` (part 3, 10): a default route through ``flt_isp1`` and a floating one through ``flt_isp2`` at a drawn
  distance; the failover of an interface set down is observed.
- ``rec`` (part 4, 12): recursive next hops: two far networks through the loopback of ``rec_far``, the route to
  that loopback through ``rec_p2``; ``show ip nht``.
- ``ecmp`` (part 5, 12): two static routes of the same distance (a multipath route), the hash policy that spreads
  the flows (``fib_multipath_hash_policy``), made permanent.
- ``bfd`` (part 6, 16): static routes tracked by BFD with a profile of drawn timers; the failover is tested on a
  hidden copy of the site (``bfd_*_h``): the running configurations are copied there, the hidden carrier is cut
  for 4 s during a ping series (the real network is never cut).
- ``cfg`` (part 7, 10): ``cfg_r1`` keeps the image's ``no service integrated-vtysh-config``: ``write memory``
  writes per-daemon files that FRR ignores at start.  The integrated configuration, a route saved, a route
  added by editing ``frr.conf`` and applied with ``systemctl reload frr`` (frr-reload.py).
- ``fix`` (part 8, 18): six faults on three FRR routers (``no ip forwarding``, an interface shut down in FRR, a
  next hop that resolves nowhere, a kernel route hiding FRR's, a route bound to the wrong interface, a ``Null0``
  host route), each fixed in FRR and saved.

Points: 10 + 12 + 10 + 12 + 12 + 16 + 10 + 18 = 100, no bonus.  States: ``initial``; ``solve_part1`` …
``solve_part8``, each the reference solution of its site alone; ``final``, all of them.  Every question ends with
its solution, shown to the instructor only.  The FRR 10.3 facts the texts rely on were measured on 2026-12-16 on
both engines (Podman, Kathara / Docker; ``.claude/rules/lib-static-routes.md``).

Texts in English (``tr()``), their French in ``_TRANSLATIONS['fr']``; identifiers in English.
"""
import json
import random
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network
from typing import Dict, List

import hidden_mirror
from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from frr import get_bfd_peers, get_frr_route_candidates, parse_frr_config, transplant_frr_config_cmd
from net_config import set_ip_forward
from policy_routing import MAIN_TABLE, get_route_tables
from static_routes import (
    carrier_cut_cmd, frr_static_routes, get_addresses, get_route_get, get_sysctl_files, get_sysctls, null_routes,
    ping_losses, ping_rtts, ping_series_rtt_cmd, route_gateways, route_prefix,
    static_routes,
)
from tcp import netem_cmd
from traceroute import parse_ping

default_language = "en"
tr = make_tr(default_language)

title = tr("Static routing 3: FRR and vtysh (static routes, distances, recursion, ECMP, BFD, saving, "
           "troubleshooting)",
           fr="Routage statique 3 : FRR et vtysh (routes statiques, distances, récursion, ECMP, BFD, enregistrement, "
              "dépannage)")
lab_version = "1.1"

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 120
eval_before_exit = True
# the export replays `initial`: it would give away the faults of part 8 and the hidden copy of part 6
export_kathara_project = False

NETDEV = sre_docker_image("netdev13")

# The sites in the order of the parts: code -> part.  Site k has the block 10.<base + k>.0.0/16; the third
# octet of an address tells its network in the site.
SITES = {'cli': 1, 'rib': 2, 'flt': 3, 'rec': 4, 'ecmp': 5, 'bfd': 6, 'cfg': 7, 'fix': 8}
SITE_COLORS = {'cli': 'lightblue', 'rib': 'khaki', 'flt': 'palegreen', 'rec': 'lightpink', 'ecmp': 'plum',
               'bfd': 'lightsalmon', 'cfg': 'lightcyan', 'fix': 'wheat'}

# Interfaces of every visible machine in ethN order: their network.  A carrier (a Linux bridge) joins two
# networks of one IP subnet (``bfd_c1`` + ``bfd_c2``).
IFACES: Dict[str, List[str]] = {
    'cli_r1': ['cli_up', 'cli_lan'],
    'cli_isp': ['cli_up'],
    'cli_h1': ['cli_lan'],
    'rib_r1': ['rib_lan', 'rib_la', 'rib_lb'],
    'rib_h1': ['rib_lan'],
    'rib_a': ['rib_la'],
    'rib_b': ['rib_lb'],
    'flt_r1': ['flt_lan', 'flt_u1', 'flt_u2'],
    'flt_h1': ['flt_lan'],
    'flt_isp1': ['flt_u1', 'flt_net'],
    'flt_isp2': ['flt_u2', 'flt_net'],
    'flt_srv': ['flt_net'],
    'rec_r1': ['rec_l1', 'rec_l2'],
    'rec_p1': ['rec_l1', 'rec_core'],
    'rec_p2': ['rec_l2', 'rec_core'],
    'rec_far': ['rec_core'],
    'ecmp_r1': ['ecmp_la', 'ecmp_lb'],
    'ecmp_a': ['ecmp_la', 'ecmp_far'],
    'ecmp_b': ['ecmp_lb', 'ecmp_far'],
    'ecmp_srv': ['ecmp_far'],
    'bfd_r1': ['bfd_c1', 'bfd_b12'],
    'bfd_carrier': ['bfd_c1', 'bfd_c2'],
    'bfd_r2': ['bfd_c2', 'bfd_b12'],
    'cfg_r1': ['cfg_l1'],
    'cfg_x': ['cfg_l1'],
    'fix_h1': ['fix_lan1'],
    'fix_r1': ['fix_lan1', 'fix_l12'],
    'fix_r2': ['fix_lan2', 'fix_l12', 'fix_l23'],
    'fix_h2': ['fix_lan2'],
    'fix_r3': ['fix_lan3', 'fix_l23'],
    'fix_h3': ['fix_lan3'],
}
# The IP subnet of a network: its third octet (a carrier's two networks share one).
SUBNET_OCTET = {
    'cli_up': 12, 'cli_lan': 1,
    'rib_lan': 1, 'rib_la': 11, 'rib_lb': 12,
    'flt_lan': 1, 'flt_u1': 11, 'flt_u2': 12, 'flt_net': 50,
    'rec_l1': 11, 'rec_l2': 12, 'rec_core': 50,
    'ecmp_la': 11, 'ecmp_lb': 12, 'ecmp_far': 50,
    'bfd_c1': 12, 'bfd_c2': 12, 'bfd_b12': 21,
    'cfg_l1': 11,
    'fix_lan1': 1, 'fix_l12': 12, 'fix_lan2': 2, 'fix_l23': 23, 'fix_lan3': 3,
}
# Host part of each address (machine, network) -> host; cli_r1's LAN address and fix_h3's come from the instance.
HOST_PART = {
    ('cli_r1', 'cli_up'): 1, ('cli_isp', 'cli_up'): 2, ('cli_h1', 'cli_lan'): 10,
    ('rib_r1', 'rib_lan'): 1, ('rib_r1', 'rib_la'): 1, ('rib_r1', 'rib_lb'): 1, ('rib_h1', 'rib_lan'): 10,
    ('rib_a', 'rib_la'): 2, ('rib_b', 'rib_lb'): 2,
    ('flt_r1', 'flt_lan'): 1, ('flt_r1', 'flt_u1'): 1, ('flt_r1', 'flt_u2'): 1, ('flt_h1', 'flt_lan'): 10,
    ('flt_isp1', 'flt_u1'): 2, ('flt_isp1', 'flt_net'): 2, ('flt_isp2', 'flt_u2'): 2, ('flt_isp2', 'flt_net'): 3,
    ('flt_srv', 'flt_net'): 10,
    ('rec_r1', 'rec_l1'): 1, ('rec_r1', 'rec_l2'): 1, ('rec_p1', 'rec_l1'): 2, ('rec_p1', 'rec_core'): 2,
    ('rec_p2', 'rec_l2'): 2, ('rec_p2', 'rec_core'): 3, ('rec_far', 'rec_core'): 10,
    ('ecmp_r1', 'ecmp_la'): 1, ('ecmp_r1', 'ecmp_lb'): 1, ('ecmp_a', 'ecmp_la'): 2, ('ecmp_a', 'ecmp_far'): 2,
    ('ecmp_b', 'ecmp_lb'): 2, ('ecmp_b', 'ecmp_far'): 3, ('ecmp_srv', 'ecmp_far'): 10,
    ('bfd_r1', 'bfd_c1'): 1, ('bfd_r2', 'bfd_c2'): 2, ('bfd_r1', 'bfd_b12'): 1, ('bfd_r2', 'bfd_b12'): 2,
    ('cfg_r1', 'cfg_l1'): 1, ('cfg_x', 'cfg_l1'): 2,
    ('fix_h1', 'fix_lan1'): 10, ('fix_r1', 'fix_lan1'): 1, ('fix_r1', 'fix_l12'): 1, ('fix_r2', 'fix_l12'): 2,
    ('fix_h2', 'fix_lan2'): 10, ('fix_r2', 'fix_lan2'): 1, ('fix_r2', 'fix_l23'): 2, ('fix_r3', 'fix_l23'): 3,
    ('fix_r3', 'fix_lan3'): 1,
}
CARRIERS = ('bfd_carrier',)
CARRIER_LINKS = ('bfd_c1', 'bfd_c2')
# The routers that run FRR: the ones students configure.
FRR_ROUTERS = ('cli_r1', 'rib_r1', 'flt_r1', 'rec_r1', 'ecmp_r1', 'bfd_r1', 'bfd_r2', 'cfg_r1', 'fix_r1', 'fix_r2',
               'fix_r3')
# The routers configured with ip by the lab (forwarding on).
GIVEN_ROUTERS = ('cli_isp', 'rib_a', 'rib_b', 'flt_isp1', 'flt_isp2', 'rec_p1', 'rec_p2', 'ecmp_a', 'ecmp_b')
# The routers each part asks to configure (the other machines are given).
TO_CONFIGURE = {site: tuple(m for m in FRR_ROUTERS if m.startswith(site + '_')) for site in SITES}
# The routers whose LAN is on lo (no host behind them): their first address of 10.<k>.1.0/24.
LAN_ON_LO = ('rec_r1', 'ecmp_r1', 'cfg_r1')

SERVER_OCTET = 99                    # cli / rib: "the Internet" on lo of the provider, 10.x.99.1
LOOPBACK_OCTET = 255                 # cli / rec: the /32 router addresses, 10.x.255.N
BACKUP_DELAY_MS = 20                 # netem delay at each end of the backup link of bfd: about 40 ms RTT
SLOW_RTT_MS = 15                     # a reply slower than this came through the backup link
FIX_BAD_GATEWAY_HOST = 9             # part 8: the kernel route of fix_r2 to lan1 goes to 10.x.12.9: nobody
ECMP_FLOWS = tuple(range(1001, 1017))   # part 5: the UDP source ports of the 16 flows ip route get looks up
ECMP_DPORT = 53
ECMP_SYSCTL = "net.ipv4.fib_multipath_hash_policy"
# Part 6: the hidden copy of the bfd site and how its carrier is cut.
MIRROR_SUFFIX = "_h"
CUT_DELAY_S = 2                      # the cut starts this long after its step, the ping series in the next step
CUT_SECONDS = 4
SERIES_COUNT, SERIES_INTERVAL = 90, 0.1
# Measured 2026-12-16 (x01, Podman): 100 ms x 3 lost 3 of 90 (49 slow), 200 ms x 5 lost 9 (36 slow);
# without BFD the whole cut is lost (39 of 90, static_routing2).
MAX_LOST = 15
MIN_SLOW = 15
BFD_DISTANCE = 200                   # the backup's distance in the reference solution of part 6
BFD_PROFILE = "lab"                  # the name of the profile in the reference solution
BFD_UP_WAIT_CMD = ("i=0; while [ $i -lt 80 ]; do vtysh -c 'show bfd peers json' 2>/dev/null | "
                   "grep -q '\"status\":\"up\"' && break; sleep 0.25; i=$((i+1)); done")
# Part 7: the files write memory leaves when vtysh does not write the integrated configuration.
SPLIT_FILES = ('zebra.conf', 'staticd.conf', 'mgmtd.conf', 'bfdd.conf')
INTEGRATED = "service integrated-vtysh-config"
FRR_VTYSH_CONF = INTEGRATED + "\n"

_FRR_DAEMONS = """# /etc/frr/daemons -- written by the lab{note}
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
bfdd={bfdd}
fabricd=no
vrrpd=no
pathd=no

vtysh_enable=yes
zebra_options="  -A 127.0.0.1 -s 90000000"
mgmtd_options="  -A 127.0.0.1"
staticd_options="-A 127.0.0.1"
bfdd_options="   -A 127.0.0.1"
"""


def frr_daemons(bfd: bool) -> str:
    """``/etc/frr/daemons`` of a router of the lab: bfdd on the routers of part 6 only."""
    return _FRR_DAEMONS.format(note=": bfdd is enabled" if bfd else "", bfdd="yes" if bfd else "no")


def site_of(name: str) -> str:
    """Site of a machine or a network (``bfd`` for ``bfd_r1`` or ``bfd_c1``)."""
    return name.split('_', 1)[0]


def iface(machine: str, net: str) -> str:
    """Name of the interface of *machine* on *net* (``eth1``)."""
    return f"eth{IFACES[machine].index(net)}"


_TOPOLOGY: Dict[str, Dict[str, int]] = {}
for _m, _nets in IFACES.items():
    for _i, _net in enumerate(_nets):
        _TOPOLOGY.setdefault(_net, {})[_m] = _i

_MACHINE_SPECS = {
    m: {**({'image': NETDEV} if m in FRR_ROUTERS else {}), 'color': SITE_COLORS[site_of(m)]}
    for m in IFACES
}
# The hidden copy of the bfd site: same networks, addresses and interface numbers, on links of its own.
_BFD_TOPOLOGY = {net: dict(members) for net, members in _TOPOLOGY.items() if site_of(net) == 'bfd'}
_FULL_BFD_TOPOLOGY, _FULL_BFD_SPECS = hidden_mirror.expand_topology(
    _BFD_TOPOLOGY, {m: s for m, s in _MACHINE_SPECS.items() if site_of(m) == 'bfd'}, suffix=MIRROR_SUFFIX)
_TOPOLOGY.update(_FULL_BFD_TOPOLOGY)
_MACHINE_SPECS.update(_FULL_BFD_SPECS)
MIRROR = {m: f"{m}{MIRROR_SUFFIX}" for m in ('bfd_r1', 'bfd_r2', 'bfd_carrier')}


# ---------------------------------------------------------------------------
# Data and the address plan
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    base: int = 0             # site k has 10.<base + k>.0.0/16
    cli_lan_host: int = 0     # part 1: host part of cli_r1's address on its LAN (set in FRR)
    cli_loopback: int = 0     # part 1: cli_r1's /32 on lo is 10.x.255.N
    cli_circuit: int = 0      # part 1: the description of eth0, CID-<N>
    rib_n1: int = 0           # part 2: third octets of the networks behind rib_a (n1) and rib_b (n2)
    rib_n2: int = 0
    rib_n3: int = 0           # part 2: the quarantined network, behind rib_b
    rib_block: int = 0        # part 2: third octet of the /22 of rib_r1's customers (a multiple of 4)
    rib_unused: int = 0       # part 2: 0-3, the /24 of the /22 nobody uses
    flt_distance: int = 0     # part 3: the distance of the floating default route
    rec_loopback: int = 0     # part 4: rec_far's loopback is 10.x.255.N
    rec_n1: int = 0           # part 4: third octets of the two networks of rec_far
    rec_n2: int = 0
    bfd_interval: int = 0     # part 6: the BFD intervals of the profile (ms)
    bfd_multiplier: int = 0   # part 6: its detect multiplier
    cfg_a: int = 0            # part 7: third octets of the networks of cfg_x: A typed in vtysh, B in frr.conf
    cfg_b: int = 0
    fix_h3: int = 0           # part 8: host part of fix_h3, in the upper half of lan3

    @classmethod
    def generate(cls):
        data = cls()
        data.base = random.randrange(16, 224, 16)
        data.cli_lan_host = random.choice([h for h in range(1, 255) if h != HOST_PART[('cli_h1', 'cli_lan')]])
        data.cli_loopback = random.randint(1, 254)
        data.cli_circuit = random.randint(10000, 99999)
        data.rib_n1, data.rib_n2, data.rib_n3 = random.sample(range(20, 99), 3)
        data.rib_block = 4 * random.randint(25, 49)
        data.rib_unused = random.randint(0, 3)
        data.flt_distance = random.randint(110, 190)
        data.rec_loopback = random.randint(1, 254)
        data.rec_n1, data.rec_n2 = random.sample([o for o in range(20, 99) if o != SUBNET_OCTET['rec_core']], 2)
        data.bfd_interval = random.choice([100, 150, 200])
        data.bfd_multiplier = random.randint(3, 5)
        data.cfg_a, data.cfg_b = random.sample(range(20, 99), 2)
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
        """The IP subnet of a network of IFACES."""
        return self.net(site_of(net), SUBNET_OCTET[net])

    def ip(self, machine: str, net: str) -> IPv4Interface:
        """The address of *machine* on *net*."""
        if (machine, net) in HOST_PART:
            return self.host(site_of(net), SUBNET_OCTET[net], HOST_PART[(machine, net)])
        if (machine, net) == ('cli_r1', 'cli_lan'):
            return self.host('cli', SUBNET_OCTET['cli_lan'], self.d.cli_lan_host)
        if (machine, net) == ('fix_h3', 'fix_lan3'):
            return self.host('fix', 3, self.d.fix_h3)
        return None

    @staticmethod
    def lan_host(net: IPv4Network) -> IPv4Interface:
        """The address a router holds on a network it keeps on ``lo``: the first one."""
        return IPv4Interface(f"{net.network_address + 1}/{net.prefixlen}")

    def lan(self, site: str) -> IPv4Network:
        """The LAN of the router of a site (10.x.1.0/24: behind it, or on its lo)."""
        return self.net(site, 1)

    def server(self, site: str) -> IPv4Interface:
        """"The Internet" of the cli and rib sites, on lo of their provider."""
        return self.host(site, SERVER_OCTET, 1)

    # -- part 1 -----------------------------------------------------------------
    @property
    def cli_loopback(self) -> IPv4Interface:
        return self.host('cli', LOOPBACK_OCTET, self.d.cli_loopback, 32)

    @property
    def cli_circuit(self) -> str:
        return f"CID-{self.d.cli_circuit}"

    # -- part 2 -----------------------------------------------------------------
    @property
    def rib_n1(self) -> IPv4Network:
        return self.net('rib', self.d.rib_n1)

    @property
    def rib_n2(self) -> IPv4Network:
        return self.net('rib', self.d.rib_n2)

    @property
    def rib_n3(self) -> IPv4Network:
        return self.net('rib', self.d.rib_n3)

    @property
    def rib_summary(self) -> IPv4Network:
        return self.net('rib', self.d.rib_block, 22)

    @property
    def rib_customers(self) -> List[IPv4Network]:
        """The three /24 of the /22 that rib_r1 holds on lo, in order."""
        return [self.net('rib', self.d.rib_block + i) for i in range(4) if i != self.d.rib_unused]

    @property
    def rib_unused(self) -> IPv4Network:
        return self.net('rib', self.d.rib_block + self.d.rib_unused)

    @property
    def rib_unused_host(self) -> IPv4Interface:
        return IPv4Interface(f"{self.rib_unused.network_address + 9}/24")

    # -- part 4 -----------------------------------------------------------------
    @property
    def rec_loopback(self) -> IPv4Interface:
        return self.host('rec', LOOPBACK_OCTET, self.d.rec_loopback, 32)

    @property
    def rec_far_nets(self) -> List[IPv4Network]:
        return [self.net('rec', self.d.rec_n1), self.net('rec', self.d.rec_n2)]

    # -- part 6 -----------------------------------------------------------------
    @property
    def bfd_lan1(self) -> IPv4Network:
        return self.net('bfd', 1)

    @property
    def bfd_lan2(self) -> IPv4Network:
        return self.net('bfd', 2)

    # -- part 7 -----------------------------------------------------------------
    @property
    def cfg_a(self) -> IPv4Network:
        return self.net('cfg', self.d.cfg_a)

    @property
    def cfg_b(self) -> IPv4Network:
        return self.net('cfg', self.d.cfg_b)

    # -- part 8 -----------------------------------------------------------------
    @property
    def fix_bad_gateway(self) -> IPv4Interface:
        return self.host('fix', 12, FIX_BAD_GATEWAY_HOST)


def _a(value) -> str:
    """An address without its prefix length."""
    return str(value).split('/')[0]


def _hosts_file(plan: Plan, site: str) -> str:
    """``/etc/hosts`` of the machines of *site*: each machine under its name (its first address) and
    ``<machine>-ethN`` per interface."""
    lines = ["127.0.0.1\tlocalhost", "::1\tlocalhost ip6-localhost"]
    for m, nets in IFACES.items():
        if site_of(m) != site or m in CARRIERS:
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


def _vtysh(*lines: str, save: bool = True) -> str:
    """One vtysh command running *lines* in configuration mode, then ``write memory``."""
    words = ["configure terminal", *lines, "end"] + (["write memory"] if save else [])
    return "vtysh " + " ".join(f"-c '{w}'" for w in words)


def _network_specs() -> dict:
    """A network that joins two visible machines is a cable (each end sees the other one go down, where the
    engine can show it); the links of the carrier are hubs drawn as cables: a cut there stands for a failure
    beyond the router's own link, which the router must not see.  The other networks are switches."""
    specs = {}
    for net, members in _TOPOLOGY.items():
        if net.endswith(MIRROR_SUFFIX):
            continue
        if net in CARRIER_LINKS:
            specs[net] = {'mode': 'cable-hub'}
        elif len(members) == 2:
            specs[net] = {'mode': 'cable'}
    specs['bfd_b12'] = {'mode': 'cable', 'color': 'orange'}
    return specs


class NetScheme(NetScheme0):
    _machine_specs = _MACHINE_SPECS
    _network_specs = _network_specs()
    # Interface numbers follow IFACES (ethN = position in the list), the hidden copy the same.
    _topology = _TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.plan = Plan(self.data)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + tr("""
This lab continues the two static routing labs, where the routes were added with `ip route`: here every
router to configure runs **FRR**, and is configured with **vtysh**. The routing table, forwarding, null
routes and backup routes are assumed known. Each part takes place in a small network of its own (a
*site*); the course below gives what every part needs.
""")
            + info_subtitle(tr("FRR in a router"), tag="frr")
            + tr("""
FRR (*Free Range Routing*) is the suite of routing daemons of a Linux router: one daemon per protocol
(`staticd` for the static routes, `bfdd` for BFD, `ospfd`, `bgpd`…) and **zebra**, which collects the routes
they propose, selects the best one of each prefix (its table, the *RIB*) and installs it in the kernel (the
*FIB*, which forwards the packets). `mgmtd` keeps the configuration of `staticd`, and `watchfrr` restarts a
daemon that dies.

| file | role |
|---|---|
| `/etc/frr/daemons` | the daemons that start (`bfdd=yes`…) |
| `/etc/frr/frr.conf` | the configuration read at start |
| `/etc/frr/vtysh.conf` | the settings of vtysh itself (section @@ref:save@@) |
| `/var/log/frr/` | the logs |

```
systemctl status frr        # the daemons that run
systemctl restart frr       # every daemon stopped, then started again from frr.conf
systemctl reload frr        # frr.conf applied without stopping anything
```

The difference between a restart and a reload is in section @@ref:save@@.

FRR and the kernel share **one** table: `ip route` shows FRR's routes, with `proto static metric 20` and a
`nhid` (a next-hop object of zebra, listed by `ip nexthop show`), and vtysh shows the kernel's routes. When
FRR stops, zebra takes its routes out of the kernel.
""")
            + info_subtitle(tr("vtysh, the command line"), tag="vtysh")
            + tr("""
`vtysh` is one command line for every daemon: what you type goes to the daemons it concerns. The prompt
tells the mode:

| prompt | mode | to enter, to leave |
|---|---|---|
| `r1#` | exec: `show …`, `write memory`, `ping` | `vtysh`; `exit` |
| `r1(config)#` | configuration | `configure terminal`; `end` (or Ctrl-Z) back to exec |
| `r1(config-if)#` | one interface | `interface eth1`; `exit` back to configuration |

- `?` lists what may come next, Tab completes, an abbreviation works when it is not ambiguous
  (`sh ip ro`).
- In configuration mode a command acts **at once**; `no` followed by the same words removes it. `do`
  runs an exec command without leaving the mode (`do show ip route`).
- The errors: `% Unknown command`, `% Ambiguous command` (the abbreviation fits two words: `show ip r`),
  `% Command incomplete` (a word is missing).
- From the shell, one `-c` per command, as in a session: `vtysh -c 'show ip route'`, or
  `vtysh -c 'configure terminal' -c 'ip route 198.51.100.0/24 192.0.2.2' -c 'end' -c 'write memory'`.

The commands to read the state: `show running-config` (the configuration in force), `show interface
brief`, `show interface description`, `show ip route`, `show ip route summary` (the routes of each source,
and how many are in the kernel), `show version`.
""")
            + info_subtitle(tr("Configuring a router"), tag="router")
            + tr("""
```
configure terminal
 interface eth1
  ip address 192.0.2.1/24                     # added to the kernel at once
  description CID-1234 link to the provider
  shutdown                                    # the link is set down; "no shutdown" sets it up
 exit
 no ip forwarding                             # the router stops forwarding; "ip forwarding" again
end
```

- An address set in FRR is in the kernel **and** in FRR's configuration, so `write memory` keeps it with the
  rest. An address set with `ip addr add` is in the kernel only: `show interface brief` shows it,
  `show running-config` does not.
- `ip forwarding` / `no ip forwarding` set `net.ipv4.ip_forward`; `show ip forwarding` tells the state. The
  line `show running-config` prints follows the kernel: after a `sysctl -w net.ipv4.ip_forward=1`, the
  `no ip forwarding` of `frr.conf` disappears from the running configuration, and comes back at the next
  start of FRR. Fix it in FRR.
- `hostname NAME` exists, but on FRR 10.3, typed in vtysh, it only changes the prompt of that vtysh: the
  daemons keep the name of `frr.conf`, and so does `write memory`. To rename a router, edit `frr.conf`
  (section @@ref:save@@).
""")
            + info_subtitle(tr("Static routes in FRR"), tag="static")
            + tr("""
```
ip route 198.51.100.0/24 192.0.2.2            # through a next hop
ip route 198.51.100.0/24 eth1                 # through an interface (a point-to-point link)
ip route 198.51.100.0/24 192.0.2.2 eth1       # a next hop that must be on eth1
ip route 0.0.0.0/0 192.0.2.2                  # the default route
ip route 203.0.113.0/24 blackhole             # dropped silently (Null0 is the same)
ip route 203.0.113.0/24 reject                # dropped, with an ICMP error to the sender
no ip route 198.51.100.0/24 192.0.2.2         # removed: the same words after no
```

In the kernel, `blackhole` and `Null0` give a `blackhole` route and `reject` an `unreachable` route: a host
behind the router gets no answer at all through the first, and `Destination Host Unreachable` from the router
through the second.

**Reading `show ip route`.**

```
K>* 198.51.100.0/24 [0/0] via 192.0.2.9, eth1, weight 1, 00:00:04
S   198.51.100.0/24 [1/0] via 192.0.2.2, eth1, weight 1, 00:00:08
S>* 203.0.113.0/24 [1/0] unreachable (blackhole), weight 1, 00:02:10
S   203.0.113.128/25 [1/0] via 192.0.2.2, eth2 inactive, weight 1, 00:01:02
C>* 192.0.2.0/24 is directly connected, eth1, weight 1, 00:39:01
L>* 192.0.2.1/32 is directly connected, eth1, weight 1, 00:39:01
```

- the first letter is the source of the route: `K` kernel (added with `ip route add`), `C` connected (the
  network of an address), `L` local (the address itself), `S` static (FRR's);
- `>`: the route zebra selected for its prefix; `*`: installed in the kernel;
- `[distance/metric]`: of the routes of one prefix, zebra selects the one of **lowest distance** (connected
  and kernel 0, static 1 unless given);
- `inactive`: a route that cannot be used (here its next hop is not on the interface it names).

**A route added with `ip route add` hides FRR's route.** It is a kernel route of distance 0: zebra selects it
before a static route of the same prefix (distance 1), whichever came first, and FRR's route stays out of the
kernel (`S` without `>*`). Nor is it in FRR's configuration: invisible in `show running-config`, and lost at the
next restart of the machine. Delete it (`ip route del …`) and zebra installs FRR's route at once. On a router
that FRR manages, configure the routes in FRR only.
""")
            + info_subtitle(tr("Distance and floating static routes"), tag="floating")
            + tr("""
A route of a higher distance than another of the same prefix waits: it is a **floating** static route, used
only when the better one goes.

```
ip route 0.0.0.0/0 192.0.2.2                  # distance 1: the primary
ip route 0.0.0.0/0 198.51.100.2 200           # distance 200: the backup
```

`show ip route 0.0.0.0/0` lists both, the primary marked `best`; `show ip route` shows the backup as
`S   0.0.0.0/0 [200/0] …`, without `>*`. A route of distance 255 is never used.

When the interface of the primary goes down (`ip link set eth1 down`, or `shutdown` in FRR), zebra stops using
the routes through it (`show ip route` no longer lists them; a default route replaced by a backup default route
stays listed, marked `inactive`) and installs the backup at once; when the interface comes back, **FRR installs
the primary again by itself**, where a route added with `ip route add` would be gone for good (static routing 2).
But the failure is seen by this router alone: a neighbour whose own link stays up keeps sending its traffic through
it, and a failure further away is not seen at all (section @@ref:bfd@@).
""")
            + info_subtitle(tr("Recursive next hops and next-hop tracking"), tag="recursive")
            + tr("""
The next hop of a route must be on a link of the router: Linux refuses any other one.

```
ip route add 198.51.100.0/24 via 203.0.113.7         # Error: Nexthop has invalid gateway.
```

FRR accepts it: a next hop that is not on a link is **recursive**. Zebra looks for a route to it (here a
route to `203.0.113.7/32`) and installs the route with the next hop of that route:

```
S>* 203.0.113.7/32 [1/0] via 192.0.2.2, eth1, weight 1
S>  198.51.100.0/24 [1/0] via 203.0.113.7 (recursive), weight 1
  *                         via 192.0.2.2, eth1, weight 1
```

The kernel only gets the result: `198.51.100.0/24 nhid 30 via 192.0.2.2 dev eth1 proto static metric 20`.
Zebra **tracks** every next hop a daemon gives it (*next-hop tracking*): when the route to `203.0.113.7`
changes, every route through it follows, without any change to their own lines. One line moves many routes
(this is also how BGP routes follow the paths the internal routing protocol computes). `show ip nht` lists
the tracked next hops with the route that resolves each one, or `unresolved`.

A route whose next hop resolves nowhere stays in the configuration but is **not even listed** by `show ip
route` (`% Network not in table`): look at `show ip nht`. And beware: the `traditional` defaults of FRR set
`ip nht resolve-via-default` (`show ip nht`: `Resolve via default: on`): once the router has a default route,
any next hop resolves through it, even a wrong one. So does the next hop of a primary route whose interface is
down: the route stays, through the default route, and its backup never takes over. Name the interface in the
line of such a primary route (`ip route 198.51.100.0/24 192.0.2.2 eth1`).
""")
            + info_subtitle(tr("Equal-cost routes (ECMP)"), tag="ecmp")
            + tr("""
Two routes of the same prefix **and the same distance** are used together: zebra makes one route with two
next hops, and the kernel a *multipath* route (a group of next hops, see `ip nexthop show`):

```
S>* 198.51.100.0/24 [1/0] via 192.0.2.2, eth1, weight 1
  *                       via 203.0.113.2, eth2, weight 1

198.51.100.0/24 nhid 45 proto static metric 20
        nexthop via 203.0.113.2 dev eth2 weight 1
        nexthop via 192.0.2.2 dev eth1 weight 1
```

The kernel does not deal out the packets one by one (they would arrive out of order): it hashes fields of each
packet, so that a whole **flow** takes one path. `net.ipv4.fib_multipath_hash_policy` says which fields: 0 (the
default) the source and destination addresses only, so all the traffic between two machines takes the same
path; 1 also the protocol and the ports, so that the connections between two machines spread over the paths.
`ip route get` tells the path of one flow:

```
sysctl -w net.ipv4.fib_multipath_hash_policy=1
ip route get 198.51.100.10 ipproto udp sport 4000 dport 53
```

A setting survives a restart when it is written in a file of `/etc/sysctl.d/` ending in `.conf`, one
`name = value` per line (`sysctl -p <file>` applies it at once).
""")
            + info_subtitle(tr("Detecting a failure: BFD"), tag="bfd")
            + tr("""
**BFD** (*Bidirectional Forwarding Detection*, RFC 5880) is a tiny hello protocol between two neighbours: each
sends a packet every *interval* and declares the session down after *multiplier* intervals without hearing the
other. FRR's `bfdd` runs it (`bfdd=yes` in `/etc/frr/daemons`), and a static route can depend on it: a route with
`bfd` is withdrawn as soon as its session goes down, and comes back when the session is up again. With a
floating backup (section @@ref:floating@@), the router then fails over even when the failure is beyond its own
link.

```
configure terminal
 bfd
  profile fast
   receive-interval 50
   transmit-interval 50
   detect-multiplier 6
  exit
 exit
 ip route 198.51.100.0/24 192.0.2.2 bfd profile fast    # the primary, tracked by BFD
 ip route 198.51.100.0/24 203.0.113.2 200               # the backup
end
show bfd peers                    # each session: Status: up, the local and remote timers
```

The neighbour must run BFD too: its own static route with `bfd` towards us opens its side of the session.
Without a profile the timers are 300 ms × 3 (`show running-config` leaves the default values out). Each end
declares the session down after the **remote** multiplier times the interval at which the packets really
arrive (the larger of its own receive interval and the other end's transmit interval): about 0.9 s with the
defaults, 0.3 s with the profile above. When the link comes back, the session comes up within a few seconds
and the primary route is installed again.
""")
            + info_subtitle(tr("Running and saved configuration"), tag="save")
            + tr("""
What you type is the **running configuration** (`show running-config`): lost when FRR restarts, unless it is
saved.

```
write memory              # or: copy running-config startup-config
```

With `service integrated-vtysh-config` in `/etc/frr/vtysh.conf`, vtysh writes one file, `/etc/frr/frr.conf`
(`Integrated configuration saved to /etc/frr/frr.conf`; the previous one is kept as `frr.conf.sav`), the file
FRR reads at start. Without it (`no service integrated-vtysh-config`, the setting of some packages), `write
memory` writes **one file per daemon** (`Configuration saved to /etc/frr/zebra.conf`, `staticd.conf`…) and
leaves `frr.conf` alone; but FRR starts from `frr.conf` when it exists: the change is lost at the next restart,
although it was "saved". `service integrated-vtysh-config` typed in vtysh lasts only until that vtysh exits
(vtysh never writes its own file): write it in `/etc/frr/vtysh.conf`, and remove the files of the daemons, so
that nobody takes them for the configuration.

`frr.conf` can also be edited by hand. Then:

```
/usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf    # what would change: Lines To Delete, Lines To Add
systemctl reload frr                                   # applies the difference, nothing stops
```

`systemctl reload frr` runs `frr-reload.py`: it compares the file with the running configuration and types the
difference, while the daemons keep running (its log: `/var/log/frr/frr-reload.log`). `systemctl restart frr`
stops every daemon and starts them again from the file: the routes leave the kernel for a moment, and every
BFD session goes down.
""")
            + info_subtitle(tr("A troubleshooting method"), tag="fix")
            + tr("""
From the daemon to the kernel, on each router of the path, in both directions:

1. **The configuration**: `show running-config`. Is the route there, with the right next hop and interface? Is
   an interface `shutdown`? Is there a `no ip forwarding`? And in `frr.conf`: is it saved?
2. **Zebra's table**: `show ip route <prefix>`. Is the route selected (`>`) and installed (`*`)? `inactive`:
   its next hop is not on the interface it names, or it is a default route whose interface is down and whose
   backup took over. Not listed at all: its interface is down, or its next hop resolves nowhere (`show ip
   nht`). A `K>*` route of the same prefix: a route added with `ip route add` hides it.
3. **The kernel**: `ip route get <destination>` (the next hop really used), `ip -br link` (an interface
   `DOWN`), `sysctl net.ipv4.ip_forward`, `ip neigh` (a next hop that does not answer ARP).
4. **The packets**: what `ping` prints, `traceroute -n`, `tcpdump -ni eth0 icmp`.

A change is finished when it is in the running configuration, works, and is saved.
""")
        )

    # -- states ------------------------------------------------------------------

    def _addresses(self, m: str, machine_plan_name: str = None) -> List[str]:
        """The ``ip addr add`` commands of the interfaces of *m* (the machine of the plan *machine_plan_name*:
        the hidden copy uses the addresses of its twin).  ``eth1`` of cli_r1 has none: part 1 sets it in FRR."""
        name = machine_plan_name or m
        commands = []
        for i, net in enumerate(IFACES[name]):
            if (name, net) == ('cli_r1', 'cli_lan'):
                continue
            ip = self.plan.ip(name, net)
            if ip is not None:
                commands.append(f"ip addr add {ip} dev eth{i}")
        return commands

    def _bridge(self, m: str):
        self.cmd(m, "ip link add br0 type bridge && ip link set eth0 master br0 && ip link set eth1 master br0 "
                    "&& ip link set br0 up")

    def _frr(self, m: str, config: str = ""):
        """FRR on *m*: its daemons, the integrated configuration (but on cfg_r1, which keeps the image's
        ``no service integrated-vtysh-config``), a ``frr.conf`` holding *config*, started at step 2 (after the
        addresses and the routes of step 1)."""
        name = m[:-len(MIRROR_SUFFIX)] if m.endswith(MIRROR_SUFFIX) else m
        self.file(m, "/etc/frr/daemons", frr_daemons(site_of(name) == 'bfd'), permissions=0o640, owner="frr:frr")
        if name != 'cfg_r1':
            self.file(m, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty")
        self.file(m, "/etc/frr/frr.conf", f"frr defaults traditional\nhostname {name}\n!\n{config}",
                  permissions=0o640, owner="frr:frr")
        self.cmd(m, "systemctl start frr", step=2)

    @sre_state(user_allowed=False)
    def initial(self):
        p = self.plan
        ip = p.ip
        for m in IFACES:
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in FRR_ROUTERS or m in GIVEN_ROUTERS))
            self.file(m, "/etc/hosts", _hosts_file(p, site_of(m)))
        for m in MIRROR.values():
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m != MIRROR['bfd_carrier']))
        for m in IFACES:
            if m not in CARRIERS:
                for command in self._addresses(m):
                    self.cmd(m, command)
        for m in LAN_ON_LO:
            self.cmd(m, f"ip addr add {p.lan_host(p.lan(site_of(m)))} dev lo")

        # part 1: the provider routes the LAN and the loopbacks back to cli_r1
        r1_up = ip('cli_r1', 'cli_up').ip
        self.cmd('cli_isp', f"ip addr add {p.server('cli')} dev lo")
        self.cmd('cli_isp', f"ip route add {p.lan('cli')} via {r1_up}")
        self.cmd('cli_isp', f"ip route add {p.net('cli', LOOPBACK_OCTET)} via {r1_up}")
        self.cmd('cli_h1', f"ip route add default via {ip('cli_r1', 'cli_lan').ip}")
        self._frr('cli_r1')
        # part 2: three routes added by hand, the customers on lo, the summary routed back by rib_a
        a, b = ip('rib_a', 'rib_la').ip, ip('rib_b', 'rib_lb').ip
        for net in p.rib_customers:
            self.cmd('rib_r1', f"ip addr add {p.lan_host(net)} dev lo")
        self.cmd('rib_r1', f"ip route add {p.rib_n1} via {a}")
        self.cmd('rib_r1', f"ip route add {p.rib_n2} via {b}")
        self.cmd('rib_r1', f"ip route add default via {a}")
        self.cmd('rib_a', f"ip addr add {p.lan_host(p.rib_n1)} dev lo")
        self.cmd('rib_a', f"ip addr add {p.server('rib')} dev lo")
        self.cmd('rib_a', f"ip route add {p.lan('rib')} via {ip('rib_r1', 'rib_la').ip}")
        self.cmd('rib_a', f"ip route add {p.rib_summary} via {ip('rib_r1', 'rib_la').ip}")
        self.cmd('rib_b', f"ip addr add {p.lan_host(p.rib_n2)} dev lo")
        self.cmd('rib_b', f"ip addr add {p.lan_host(p.rib_n3)} dev lo")
        self.cmd('rib_b', f"ip route add {p.lan('rib')} via {ip('rib_r1', 'rib_lb').ip}")
        self.cmd('rib_h1', f"ip route add default via {ip('rib_r1', 'rib_lan').ip}")
        self._frr('rib_r1')
        # part 3: both providers route the LAN back; the server answers through flt_isp1
        self.cmd('flt_isp1', f"ip route add {p.lan('flt')} via {ip('flt_r1', 'flt_u1').ip}")
        self.cmd('flt_isp2', f"ip route add {p.lan('flt')} via {ip('flt_r1', 'flt_u2').ip}")
        self.cmd('flt_srv', f"ip route add default via {ip('flt_isp1', 'flt_net').ip}")
        self.cmd('flt_h1', f"ip route add default via {ip('flt_r1', 'flt_lan').ip}")
        self._frr('flt_r1')
        # part 4: rec_far's loopback and networks, routed by both transit routers
        far = ip('rec_far', 'rec_core').ip
        self.cmd('rec_far', f"ip addr add {p.rec_loopback} dev lo")
        for net in p.rec_far_nets:
            self.cmd('rec_far', f"ip addr add {p.lan_host(net)} dev lo")
        self.cmd('rec_far', f"ip route add default via {ip('rec_p1', 'rec_core').ip}")
        for transit, link in (('rec_p1', 'rec_l1'), ('rec_p2', 'rec_l2')):
            self.cmd(transit, f"ip route add {p.lan('rec')} via {ip('rec_r1', link).ip}")
            for net in [p.rec_loopback.network] + p.rec_far_nets:
                self.cmd(transit, f"ip route add {net} via {far}")
        self._frr('rec_r1')
        # part 5: both routers route the LAN back; the server answers through ecmp_a
        self.cmd('ecmp_a', f"ip route add {p.lan('ecmp')} via {ip('ecmp_r1', 'ecmp_la').ip}")
        self.cmd('ecmp_b', f"ip route add {p.lan('ecmp')} via {ip('ecmp_r1', 'ecmp_lb').ip}")
        self.cmd('ecmp_srv', f"ip route add default via {ip('ecmp_a', 'ecmp_far').ip}")
        self._frr('ecmp_r1')
        # part 6: the LANs on lo, the slow backup link, the carrier, FRR with bfdd; the hidden copy the same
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
        # part 7: cfg_x's two networks; cfg_r1 keeps the image's vtysh.conf
        for net in (p.cfg_a, p.cfg_b):
            self.cmd('cfg_x', f"ip addr add {p.lan_host(net)} dev lo")
        self.cmd('cfg_x', f"ip route add {p.lan('cfg')} via {ip('cfg_r1', 'cfg_l1').ip}")
        self._frr('cfg_r1')
        # part 8: the six faults, in the frr.conf of the routers but the fourth (a kernel route)
        lan1, lan2, lan3 = p.subnet('fix_lan1'), p.subnet('fix_lan2'), p.subnet('fix_lan3')
        r1_l12, r2_l12 = ip('fix_r1', 'fix_l12').ip, ip('fix_r2', 'fix_l12').ip
        r2_l23, r3_l23 = ip('fix_r2', 'fix_l23').ip, ip('fix_r3', 'fix_l23').ip
        h3 = ip('fix_h3', 'fix_lan3').ip
        self.cmd('fix_h1', f"ip route add default via {ip('fix_r1', 'fix_lan1').ip}")
        self.cmd('fix_h2', f"ip route add default via {ip('fix_r2', 'fix_lan2').ip}")
        self.cmd('fix_h3', f"ip route add default via {ip('fix_r3', 'fix_lan3').ip}")
        self._frr('fix_r1', f"ip route {lan2} {r2_l12}\n"
                            f"ip route {lan3} {r3_l23}\n"                       # fault 3: resolves nowhere
                            "!\n")
        self._frr('fix_r2', "no ip forwarding\n"                                # fault 1
                            f"ip route {lan1} {r1_l12}\n"
                            f"ip route {lan3} {r3_l23}\n"
                            f"ip route {h3}/32 Null0\n"                         # fault 6
                            "!\n")
        self.cmd('fix_r2', f"ip route add {lan1} via {p.fix_bad_gateway.ip}")   # fault 4: hides FRR's route
        self._frr('fix_r3', "interface eth0\n shutdown\nexit\n!\n"             # fault 2
                            f"ip route {lan2} {r2_l23}\n"
                            f"ip route {lan1} {r2_l23} eth0\n"                  # fault 5: wrong interface
                            "!\n")

    # -- reference solutions (one helper per part, used by its solve_ state and by final) -----------

    def solution_commands(self, part: int) -> Dict[str, List[str]]:
        """The commands of the reference solution of *part*: ``{machine: [command, ...]}``, run at step 1 (the
        wait for BFD of part 6 is added by :meth:`_solve`)."""
        p = self.plan
        ip = p.ip
        if part == 1:
            return {'cli_r1': [_vtysh("interface eth0", f"description {p.cli_circuit}", "exit",
                                      "interface eth1", f"ip address {ip('cli_r1', 'cli_lan')}", "exit",
                                      "interface lo", f"ip address {p.cli_loopback}", "exit",
                                      f"ip route 0.0.0.0/0 {ip('cli_isp', 'cli_up').ip}")]}
        if part == 2:
            a, b = ip('rib_a', 'rib_la').ip, ip('rib_b', 'rib_lb').ip
            return {'rib_r1': [f"ip route del {p.rib_n1} via {a}", f"ip route del {p.rib_n2} via {b}",
                               f"ip route del default via {a}",
                               _vtysh(f"ip route {p.rib_n1} {a}", f"ip route {p.rib_n2} {b}",
                                      f"ip route 0.0.0.0/0 {a}", f"ip route {p.rib_summary} blackhole",
                                      f"ip route {p.rib_n3} reject")]}
        if part == 3:
            return {'flt_r1': [_vtysh(f"ip route 0.0.0.0/0 {ip('flt_isp1', 'flt_u1').ip}",
                                      f"ip route 0.0.0.0/0 {ip('flt_isp2', 'flt_u2').ip} {self.data.flt_distance}")]}
        if part == 4:
            lo = p.rec_loopback.ip
            return {'rec_r1': [_vtysh(f"ip route {lo}/32 {ip('rec_p2', 'rec_l2').ip}",
                                      *(f"ip route {net} {lo}" for net in p.rec_far_nets))]}
        if part == 5:
            far = p.subnet('ecmp_far')
            return {'ecmp_r1': [_vtysh(f"ip route {far} {ip('ecmp_a', 'ecmp_la').ip}",
                                       f"ip route {far} {ip('ecmp_b', 'ecmp_lb').ip}"),
                                f"sysctl -w {ECMP_SYSCTL}=1",
                                f"printf '{ECMP_SYSCTL} = 1\\n' > /etc/sysctl.d/90-ecmp.conf"]}
        if part == 6:
            result = {}
            for r, other, lan in (('bfd_r1', 'bfd_r2', p.bfd_lan2), ('bfd_r2', 'bfd_r1', p.bfd_lan1)):
                primary = ip(other, 'bfd_c2' if other == 'bfd_r2' else 'bfd_c1').ip
                backup = ip(other, 'bfd_b12').ip
                result[r] = [_vtysh("bfd", f"profile {BFD_PROFILE}", f"receive-interval {self.data.bfd_interval}",
                                    f"transmit-interval {self.data.bfd_interval}",
                                    f"detect-multiplier {self.data.bfd_multiplier}", "exit", "exit",
                                    f"ip route {lan} {primary} bfd profile {BFD_PROFILE}",
                                    f"ip route {lan} {backup} {BFD_DISTANCE}")]
            return result
        if part == 7:
            x = ip('cfg_x', 'cfg_l1').ip
            return {'cfg_r1': [f"printf '{INTEGRATED}\\n' > /etc/frr/vtysh.conf",
                               _vtysh(f"ip route {p.cfg_a} {x}"),
                               "rm -f " + " ".join(f"/etc/frr/{f}" for f in SPLIT_FILES),
                               f"sed -i '\\|^ip route {p.cfg_a} |a ip route {p.cfg_b} {x}' /etc/frr/frr.conf",
                               "systemctl reload frr"]}
        if part == 8:
            lan1, lan3 = p.subnet('fix_lan1'), p.subnet('fix_lan3')
            r1_l12, r2_l12 = ip('fix_r1', 'fix_l12').ip, ip('fix_r2', 'fix_l12').ip
            r2_l23, r3_l23 = ip('fix_r2', 'fix_l23').ip, ip('fix_r3', 'fix_l23').ip
            h3 = ip('fix_h3', 'fix_lan3').ip
            return {'fix_r1': [_vtysh(f"no ip route {lan3} {r3_l23}", f"ip route {lan3} {r2_l12}")],
                    'fix_r2': [f"ip route del {lan1} via {p.fix_bad_gateway.ip}",
                               _vtysh("ip forwarding", f"no ip route {h3}/32 Null0")],
                    'fix_r3': [_vtysh("interface eth0", "no shutdown", "exit",
                                      f"no ip route {lan1} {r2_l23} eth0", f"ip route {lan1} {r2_l23}")]}
        raise ValueError(part)

    def _solve(self, part: int):
        for m, commands in self.solution_commands(part).items():
            for command in commands:
                self.cmd(m, command)
        if part == 6:
            # an evaluation right after the state finds the sessions up (2 to 3 s after the routes)
            for r in ('bfd_r1', 'bfd_r2'):
                self.cmd(r, BFD_UP_WAIT_CMD, step=2, timeout=30)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (site cli, first steps in vtysh)",
                                                  fr="Partie 1 : solution (site cli, premiers pas dans vtysh)"))
    def solve_part1(self):
        self._solve(1)

    @sre_state(user_allowed=False, description=tr("Part 2: solution (site rib, FRR and the kernel's table)",
                                                  fr="Partie 2 : solution (site rib, FRR et la table du noyau)"))
    def solve_part2(self):
        self._solve(2)

    @sre_state(user_allowed=False, description=tr("Part 3: solution (site flt, floating static routes)",
                                                  fr="Partie 3 : solution (site flt, routes statiques flottantes)"))
    def solve_part3(self):
        self._solve(3)

    @sre_state(user_allowed=False, description=tr("Part 4: solution (site rec, recursive next hops)",
                                                  fr="Partie 4 : solution (site rec, prochains sauts récursifs)"))
    def solve_part4(self):
        self._solve(4)

    @sre_state(user_allowed=False, description=tr("Part 5: solution (site ecmp, equal-cost routes)",
                                                  fr="Partie 5 : solution (site ecmp, routes de même coût)"))
    def solve_part5(self):
        self._solve(5)

    @sre_state(user_allowed=False, description=tr("Part 6: solution (site bfd, static routes tracked by BFD)",
                                                  fr="Partie 6 : solution (site bfd, routes statiques suivies par "
                                                     "BFD)"))
    def solve_part6(self):
        self._solve(6)

    @sre_state(user_allowed=False, description=tr("Part 7: solution (site cfg, saving and reloading)",
                                                  fr="Partie 7 : solution (site cfg, enregistrement et rechargement)"))
    def solve_part7(self):
        self._solve(7)

    @sre_state(user_allowed=False, description=tr("Part 8: solution (site fix, the six faults)",
                                                  fr="Partie 8 : solution (site fix, les six pannes)"))
    def solve_part8(self):
        self._solve(8)

    @sre_state(user_allowed=False, description=tr("Complete solution: the eight parts",
                                                  fr="Solution complète : les huit parties"))
    def final(self):
        """Reference solution of every part: every grade element is at its maximum."""
        for part in range(1, 9):
            self._solve(part)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _replied(output: str) -> bool:
    return 'bytes from' in (output or '')


def _ping_cmd(dest, source=None, count: int = 2) -> str:
    src = f"-I {_a(source)} " if source is not None else ""
    return f"ping -n -c {count} -i 0.3 -W 2 {src}{_a(dest)}"


def _network(text):
    """The network of a prefix of a configuration line (FRR prints the network address), ``None`` for anything
    that is not an IPv4 prefix."""
    try:
        return IPv4Network(str(text), strict=False)
    except ValueError:
        return None


def _same_prefix(text, prefix) -> bool:
    """Whether the prefix *text* of a configuration line is *prefix*."""
    net = _network(text)
    return net is not None and net == _network(prefix)


def has_static(cfg: dict, prefix, nexthop, distance: int = None, interface: str = None) -> bool:
    """Whether the configuration *cfg* (``parse_frr_config``) holds a static route of *prefix* through
    *nexthop* (an address, ``blackhole``, ``Null0``, ``reject``), at *distance* and bound to *interface*
    when they are given."""
    return any(_same_prefix(d['prefix'], prefix) and str(d['nexthop']) == str(nexthop)
               and (distance is None or d['distance'] == distance)
               and (interface is None or d['interface'] == interface)
               for d in cfg.get('static_route_details', []))


def only_through(cfg: dict, prefix, *nexthops) -> bool:
    """Whether the static routes of *prefix* in the configuration *cfg* go through each of *nexthops* and
    through nothing else."""
    return ({str(x['nexthop']) for x in cfg.get('static_route_details', []) if _same_prefix(x['prefix'], prefix)}
            == {str(n) for n in nexthops})


def static_set(cfg: dict) -> set:
    """The static routes of a configuration, comparable between the running and the saved one."""
    return {(str(_network(d['prefix']) or d['prefix']), d['nexthop'], d['interface'], d['distance'], d['bfd'],
             d['bfd_profile'])
            for d in cfg.get('static_route_details', [])}


def _link_up(output: str) -> bool:
    """``ip -j link show dev X``: the interface is set up (``UP`` among its flags)."""
    try:
        data = json.loads(output or "")
    except ValueError:
        return False
    return bool(data) and isinstance(data, list) and "UP" in (data[0].get("flags") or [])


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2)]

    def grade(self):
        super().grade()
        d = self.get_data()
        p = Plan(d)
        ip = p.ip
        tables, configs = {}, {}

        def main(m: str) -> list:
            if m not in tables:
                tables[m] = get_route_tables(self, m).get(MAIN_TABLE, [])
            return tables[m]

        def running(m: str) -> dict:
            if ('run', m) not in configs:
                configs[('run', m)] = parse_frr_config(self.test(m, 'vtysh -c "show running-config"',
                                                                 allow_error=True)[0])
            return configs[('run', m)]

        def saved(m: str) -> dict:
            if ('saved', m) not in configs:
                configs[('saved', m)] = parse_frr_config(self.test(m, "cat /etc/frr/frr.conf", allow_error=True)[0])
            return configs[('saved', m)]

        def frr_route(m: str, prefix) -> list:
            """FRR's route of *prefix* in the kernel of *m* (``proto static``)."""
            return [r for r in frr_static_routes(main(m)) if _same_prefix(route_prefix(r), prefix)]

        def via(m: str, prefix, gateway, alone: bool = True) -> bool:
            """FRR's route of *prefix* is in the kernel of *m*, through *gateway* and no other next hop
            (*alone* False: whatever its other next hops)."""
            hops = [set(route_gateways(r)) for r in frr_route(m, prefix)]
            return any(h == {str(_a(gateway))} if alone else str(_a(gateway)) in h for h in hops)

        def ping(m: str, dest, source=None) -> bool:
            out, _ = self.test(m, _ping_cmd(dest, source), timeout=15, allow_error=True)
            return _replied(out)

        def ping_output(m: str, dest) -> dict:
            out, _ = self.test(m, _ping_cmd(dest, count=1), timeout=15, allow_error=True)
            return parse_ping(out)

        def silent(result: dict) -> bool:
            return result['sent'] == 1 and result['received'] == 0 and not result['errors'] and not result['error']

        # ---------------- the session -------------------------------------------------------------
        sites = "\n".join(
            f"| `{site}` | {part} | " + ", ".join(f"`{m}`" for m in TO_CONFIGURE[site]) + " | "
            + ", ".join(f"`{m}`" for m in IFACES if site_of(m) == site and m not in TO_CONFIGURE[site]) + " |"
            for site, part in SITES.items())
        rows = []
        for net in dict.fromkeys(n for nets in IFACES.values() for n in nets):
            members = []
            for m, nets in IFACES.items():
                if net not in nets:
                    continue
                addr = ip(m, net)
                members.append(f"`{m}` {iface(m, net)}" + (f" `{addr}`" if addr is not None and m not in CARRIERS
                                                           else ""))
            rows.append(f"| `{net}` | `{p.subnet(net)}` | {', '.join(members)} |")
        loopbacks = [
            ('cli_isp', [p.server('cli')]), ('rib_r1', [p.lan_host(n) for n in p.rib_customers]),
            ('rib_a', [p.lan_host(p.rib_n1), p.server('rib')]), ('rib_b', [p.lan_host(p.rib_n2), p.lan_host(p.rib_n3)]),
            ('rec_r1', [p.lan_host(p.lan('rec'))]),
            ('rec_far', [p.rec_loopback] + [p.lan_host(n) for n in p.rec_far_nets]),
            ('ecmp_r1', [p.lan_host(p.lan('ecmp'))]), ('bfd_r1', [p.lan_host(p.bfd_lan1)]),
            ('bfd_r2', [p.lan_host(p.bfd_lan2)]), ('cfg_r1', [p.lan_host(p.lan('cfg'))]),
            ('cfg_x', [p.lan_host(p.cfg_a), p.lan_host(p.cfg_b)]),
        ]
        # the first cell of a loopback row holds a word: the table is built in every language of the lab
        lo_of = tr("`lo` of `{m}`")
        addressing = "\n".join(rows)
        for m, addrs in loopbacks:
            addressing = (addressing + "\n| " + lo_of.format(m=m) + " | — | " + ", ".join(f"`{a}`" for a in addrs)
                          + " |")

        self.question_dummy(
            title=tr("How the lab works"),
            hash="4036d996572de79c",
            description=TranslatedText({lang: text.format(
                sites=sites, addressing=addressing.resolve(lang), circuit=p.cli_circuit, distance=d.flt_distance,
                interval=d.bfd_interval, mult=d.bfd_multiplier) for lang, text in tr("""
Read the **Informations** tab first: each part refers to its sections.

**The sites.** The lab has **eight small sites**, one per part. Each site is a network of its own: what you do
in one site changes nothing in the others, and a part is graded on its site only. In each site, configure
**only the routers of the column "to configure"**: they run FRR. The other machines are already configured
(look at them, do not change them).

| site | part | to configure | other machines |
|------|------|--------------|----------------|
{sites}

**Addressing plan.** The second byte of an address tells its site, the third its network in the site. The
`/etc/hosts` files hold the names of the machines of each site: `fix_r2-eth2` is the address of `eth2` of
`fix_r2`, `fix_r2` alone that of its first interface. The address of `eth1` of `cli_r1` is the one part 1 asks
you to set.

| network | prefix | interfaces |
|---------|--------|------------|
{addressing}

The carrier `bfd_carrier` is a Linux bridge: the two networks it joins are one IP subnet. The link `bfd_b12`
(in orange on the diagram) is slow: 20 ms each way.

**The values of your instance**: the circuit of `cli_r1` is `{circuit}`; the backup default route of `flt_r1`
has the distance **{distance}**; the BFD timers of `bfd_r1` and `bfd_r2` are **{interval} ms** with the
multiplier **{mult}**.

**Rules.**

- The parts are independent: do them in any order. A finished part gets all its points, whatever the state of
  the other sites.
- Configure the routers **in FRR** (`vtysh`), and save their configuration (`write memory`): the evaluation reads
  the running configuration, `/etc/frr/frr.conf`, the routing tables and what `ping` gets. A route added with
  `ip route add` earns nothing, and it hides FRR's route of the same prefix (section @@ref:static@@).
- Leave the machines configured when you ask for an evaluation (put back a link you cut).
""").items()})
            + instructor(tr("""
**For the instructor.** Each question ends with its solution for this instance. Three machines are hidden
from the students (they show in the *full diagram* of a debug project): `bfd_r1_h`, `bfd_r2_h` and
`bfd_carrier_h`, a copy of the `bfd` site with the same addresses. When both visible routers of `bfd` have a
static route with `bfd`, the evaluation copies their running configuration onto the copies, restarts FRR
there, cuts the hidden carrier for {cut} s and counts the replies of a ping series: the real network is never
cut. An evaluation takes about 20 s with part 6 done, a few seconds otherwise.

States: `solve_part1` to `solve_part8` apply the solution of one site; `final` applies them all (100 points).
""").format(cut=CUT_SECONDS)),
        )

        # =========================================================================================
        # Part 1 — first steps in vtysh (site cli)
        # =========================================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — First steps in vtysh (site cli)"))
        rc1, sv1 = running('cli_r1'), saved('cli_r1')
        lan_addr, lo_addr = ip('cli_r1', 'cli_lan'), p.cli_loopback
        isp, server = ip('cli_isp', 'cli_up').ip, p.server('cli').ip
        kernel_eth1 = get_addresses(self, 'cli_r1', 'eth1')
        kernel_lo = get_addresses(self, 'cli_r1', 'lo')

        def cfg_address(cfg: dict, dev: str, addr) -> bool:
            return str(addr) in cfg['interfaces'].get(dev, {}).get('addresses', [])

        def described(cfg: dict) -> bool:
            return p.cli_circuit in (cfg['interfaces'].get('eth0', {}).get('description') or '').split()

        lan_ok = (str(lan_addr.ip), 24) in kernel_eth1 and (cfg_address(rc1, 'eth1', lan_addr)
                                                           or cfg_address(sv1, 'eth1', lan_addr))
        lo_ok = (str(lo_addr.ip), 32) in kernel_lo and (cfg_address(rc1, 'lo', lo_addr) or cfg_address(sv1, 'lo', lo_addr))
        default1 = via('cli_r1', '0.0.0.0/0', isp)
        server1 = ping('cli_h1', server)
        saved1 = (cfg_address(sv1, 'eth1', lan_addr) and cfg_address(sv1, 'lo', lo_addr) and described(sv1)
                  and has_static(sv1, '0.0.0.0/0', isp))
        self.question_dummy(
            section=self.section(0),
            title=tr("First steps in vtysh (site cli)"),
            hash="1fc2956cbf2e0dc4",
            description=tr("""
Sections @@ref:frr@@, @@ref:vtysh@@, @@ref:router@@, @@ref:static@@ and @@ref:save@@. `cli_r1` runs FRR, with an
empty configuration. Its
`eth0` (`{up}`) leads to the provider `cli_isp`, whose address `{server}` stands for the Internet; its `eth1`,
towards the LAN of `cli_h1` (`{lan}`), has no address yet.

1. Open `vtysh` on `cli_r1`: `show version`, `show interface brief`, `show ip route` (what are the `C` and `L`
   routes?), `show running-config`. Try `?` and Tab, and an abbreviation.
2. **In FRR**, give `eth1` the address `{lan_addr}`, and `lo` the address `{loopback}`. Look at `ip -br addr`
   in the shell.
3. The provider's circuit is `{circuit}`: write it in the description of `eth0` (`show interface
   description`).
4. A default route through `cli_isp` (`{isp}`), in FRR: `cli_h1` must reach `{server}`.
5. Save the configuration, and read `/etc/frr/frr.conf`.
""").format(up=p.subnet('cli_up'), server=server, lan=p.subnet('cli_lan'), lan_addr=lan_addr, loopback=lo_addr,
            circuit=p.cli_circuit, isp=isp)
            + hint(tr("""
**Hint 1.** The modes of vtysh and their prompts are in the table of section @@ref:vtysh@@, the
`interface` block with an address and a description in section @@ref:router@@, the line of a default
route at the top of section @@ref:static@@, and `write memory` in section @@ref:save@@.
"""))
            + hint(tr("""
**Hint 2.**

- Look at the prompt before typing: `ip address` and `description` belong to one interface
  (`(config-if)#`), the route to `(config)#`, `show` and `write memory` to `#`. `% Unknown command`
  usually means the wrong mode.
- `lo` is an interface like the others: `interface lo`.
- An address given with `ip addr add` does not count: `show interface brief` shows it,
  `show running-config` does not. Type it in vtysh.
- After `write memory`, the two addresses, the description and the route must all be in
  `/etc/frr/frr.conf`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `cli_r1`, in `vtysh`, after `configure terminal`:

```
interface eth0
 description {circuit}
exit
interface eth1
 ip address {lan_addr}
exit
interface lo
 ip address {loopback}
exit
ip route 0.0.0.0/0 {isp}
```

then `end` and `write memory`.
""").format(circuit=p.cli_circuit, lan_addr=lan_addr, loopback=lo_addr, isp=isp), level=3)
            + instructor(tr("""
**Solution.** On `cli_r1`:

```
vtysh
configure terminal
 interface eth0
  description {circuit}
 exit
 interface eth1
  ip address {lan_addr}
 exit
 interface lo
  ip address {loopback}
 exit
 ip route 0.0.0.0/0 {isp}
end
write memory
```

Grading: `cli_lan_address` (2: in the kernel and in FRR's configuration), `cli_loopback` (1, the same),
`cli_description` (1), `cli_default_route` (2: FRR's route in the kernel), `cli_server` (2: `cli_h1` pings
`{server}`), `cli_saved` (2: the four in `frr.conf`).
""").format(circuit=p.cli_circuit, lan_addr=lan_addr, loopback=lo_addr, isp=isp, server=server)),
        )
        self.add_grade_element(title=no_tr("cli_lan_address"), max_grade=2, grade_part=part1, grade=2 * int(lan_ok),
                               description=tr("the address of eth1, set in FRR"))
        self.add_grade_element(title=no_tr("cli_loopback"), max_grade=1, grade_part=part1, grade=int(lo_ok),
                               description=tr("the address of lo, set in FRR"))
        self.add_grade_element(title=no_tr("cli_description"), max_grade=1, grade_part=part1,
                               grade=int(described(rc1)), description=tr("the circuit in the description of eth0"))
        self.add_grade_element(title=no_tr("cli_default_route"), max_grade=2, grade_part=part1,
                               grade=2 * int(default1), description=tr("FRR's default route through cli_isp"))
        self.add_grade_element(title=no_tr("cli_server"), max_grade=2, grade_part=part1,
                               grade=2 * int(lan_ok and default1 and server1),
                               description=tr("cli_h1 reaches the server"))
        self.add_grade_element(title=no_tr("cli_saved"), max_grade=2, grade_part=part1, grade=2 * int(saved1),
                               description=tr("the configuration saved in frr.conf"))

        # =========================================================================================
        # Part 2 — FRR and the kernel's table (site rib)
        # =========================================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — FRR and the kernel's table (site rib)"))
        sv2 = saved('rib_r1')
        a2, b2 = ip('rib_a', 'rib_la').ip, ip('rib_b', 'rib_lb').ip
        r1_lan2 = str(ip('rib_r1', 'rib_lan').ip)
        routes2 = ((p.rib_n1, a2), (p.rib_n2, b2), ('0.0.0.0/0', a2))
        frr2 = [via('rib_r1', net, gw) for net, gw in routes2]
        # a next hop too many costs its point of rib_frr_routes, not the two elements that need the routes there
        there2 = all([via('rib_r1', net, gw, alone=False) for net, gw in routes2])
        by_hand2 = static_routes(main('rib_r1'))
        reach2 = [ping('rib_h1', p.lan_host(p.rib_n1)), ping('rib_h1', p.lan_host(p.rib_n2)),
                  ping('rib_h1', p.server('rib'))]
        nulls2 = null_routes(frr_static_routes(main('rib_r1')))
        unused2 = ping_output('rib_h1', p.rib_unused_host)
        quarantined2 = ping_output('rib_h1', p.lan_host(p.rib_n3))
        blackhole2 = nulls2.get(p.rib_summary) == 'blackhole'
        reject2 = nulls2.get(p.rib_n3) == 'unreachable'
        unreachable2 = any(e['from'] == r1_lan2 and e['message'] == 'Destination Host Unreachable'
                           for e in quarantined2['errors'])
        saved2 = (all(only_through(sv2, net, gw) for net, gw in routes2)
                  and (only_through(sv2, p.rib_summary, 'blackhole') or only_through(sv2, p.rib_summary, 'Null0'))
                  and only_through(sv2, p.rib_n3, 'reject'))
        self.question_dummy(
            section=self.section(0),
            title=tr("FRR and the kernel's table (site rib)"),
            hash="ed4a1902ab90c05f",
            description=tr("""
Section @@ref:static@@. `rib_r1` was configured by hand with three routes added by `ip route add`: to `{n1}`
(behind `rib_a`), to `{n2}` (behind `rib_b`), and a default route through `rib_a`, behind which is `{server}`.
It holds on its `lo` the networks of its customers, {customers}, of the block `{summary}` that `rib_a` routes
to it; `{unused}` is not used yet. `{n3}`, behind `rib_b`, is in quarantine. `rib_r1` runs FRR, with an empty
configuration.

1. In `vtysh` on `rib_r1`: `show ip route`. What are the `K` routes? Are they in `show running-config`?
2. Configure the same three routes in FRR. Are they used (`show ip route`, `ip route`)? Delete the routes
   added by hand, and look again.
3. From `rib_h1`, ping `{unused_host}` and run `traceroute -n {unused_host}`: what happens? On `rib_r1`, a
   `blackhole` route for `{summary}`: what does the ping get now? And the customers?
4. On `rib_r1`, a `reject` route for `{n3}`: `rib_h1` must get *Destination Host Unreachable* from `rib_r1`.
   Compare `show ip route` and `ip route` for the two null routes.
5. Save. `rib_h1` must reach `{n1_host}`, `{n2_host}` and `{server}`.
""").format(n1=p.rib_n1, n2=p.rib_n2, server=p.server('rib').ip, customers=", ".join(f"`{n}`" for n in p.rib_customers),
            summary=p.rib_summary, unused=p.rib_unused, n3=p.rib_n3, unused_host=p.rib_unused_host.ip,
            n1_host=p.lan_host(p.rib_n1).ip, n2_host=p.lan_host(p.rib_n2).ip)
            + hint(tr("""
**Hint 1.** Section @@ref:static@@ has the lines to type (a next hop, `blackhole`, `reject`), the key
to `show ip route`, and at its end what a route added with `ip route add` does to FRR's.
"""))
            + hint(tr("""
**Hint 2.**

- Type the routes in FRR first and delete the others afterwards, in the shell: zebra replaces each one
  at once. As long as one is left, FRR's route of that prefix stays `S` without `>*`.
- When you have finished, every line of `ip route` with a `via` holds `proto static`: one without it is
  still a route added by hand.
- The `blackhole` route covers the whole block: the networks of the customers, more specific, keep
  answering.
- Test the two null routes from `rib_h1`, not from `rib_r1`, and only one ping at a time.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `rib_r1`, in `vtysh`, after `configure terminal`:

```
ip route {n1} {a}
ip route {n2} {b}
ip route 0.0.0.0/0 {a}
ip route {summary} blackhole
ip route {n3} reject
```

then `end` and `write memory`. In the shell:

```
ip route del {n1} via {a}
ip route del {n2} via {b}
ip route del default via {a}
```
""").format(n1=p.rib_n1, n2=p.rib_n2, a=a2, b=b2, summary=p.rib_summary, n3=p.rib_n3), level=3)
            + instructor(tr("""
**Solution.** The `K>*` routes are the kernel's: absent from the configuration. FRR's routes of the same
prefixes stay `S` without `>*` (distance 1 against 0) until the kernel routes are deleted. On `rib_r1`:

```
ip route del {n1} via {a}
ip route del {n2} via {b}
ip route del default via {a}
vtysh
configure terminal
 ip route {n1} {a}
 ip route {n2} {b}
 ip route 0.0.0.0/0 {a}
 ip route {summary} blackhole
 ip route {n3} reject
end
write memory
```

Step 3: the request goes back and forth between `rib_r1` (default route) and `rib_a` (the /22) until its TTL
runs out: `Time to live exceeded`, `traceroute` shows the two routers in turn. With the blackhole the ping gets
nothing; the customers' /24 are more specific and still answer. The kernel shows `blackhole {summary} proto
static metric 20` and `unreachable {n3} proto static metric 20`. Grading: `rib_frr_routes` (3: one per route,
FRR's in the kernel), `rib_no_kernel_routes` (2: no route added by hand left, FRR's three there),
`rib_h1_reaches` (2), `rib_blackhole` (2: the route, and the ping of the unused /24 dropped silently),
`rib_reject` (2: the route, and *Destination Host Unreachable* from `{r1}`), `rib_saved` (1: the five routes).
""").format(n1=p.rib_n1, n2=p.rib_n2, a=a2, b=b2, summary=p.rib_summary, n3=p.rib_n3, r1=r1_lan2)),
        )
        self.add_grade_element(title=no_tr("rib_frr_routes"), max_grade=3, grade_part=part2, grade=sum(frr2),
                               description=tr("FRR's three routes in the kernel"))
        self.add_grade_element(title=no_tr("rib_no_kernel_routes"), max_grade=2, grade_part=part2,
                               grade=2 * int(there2 and not by_hand2),
                               description=tr("no route added by hand left"))
        self.add_grade_element(title=no_tr("rib_h1_reaches"), max_grade=2, grade_part=part2,
                               grade=2 * int(there2 and all(reach2)),
                               description=tr("rib_h1 reaches the two networks and the server"))
        self.add_grade_element(title=no_tr("rib_blackhole"), max_grade=2, grade_part=part2,
                               grade=2 * int(blackhole2 and silent(unused2)),
                               description=tr("the unused part of the block dropped silently"))
        self.add_grade_element(title=no_tr("rib_reject"), max_grade=2, grade_part=part2,
                               grade=2 * int(reject2 and unreachable2),
                               description=tr("the quarantined network rejected"))
        self.add_grade_element(title=no_tr("rib_saved"), max_grade=1, grade_part=part2, grade=int(saved2),
                               description=tr("the five routes saved in frr.conf"))

        # =========================================================================================
        # Part 3 — floating static routes (site flt)
        # =========================================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Floating static routes (site flt)"))
        sv3 = saved('flt_r1')
        isp1, isp2 = ip('flt_isp1', 'flt_u1').ip, ip('flt_isp2', 'flt_u2').ip
        srv3 = ip('flt_srv', 'flt_net').ip
        cands3 = [c for c in get_frr_route_candidates(self, 'flt_r1', '0.0.0.0/0').get('0.0.0.0/0', [])
                  if c['protocol'] == 'static']

        def candidates_via(gw) -> list:
            return [c for c in cands3 if any(n['ip'] == str(gw) for n in c['nexthops'])]

        primary3, backup3 = candidates_via(isp1), candidates_via(isp2)
        # the kernel read on every pass (an `and` after the candidates would hide it on the first one)
        kernel3 = via('flt_r1', '0.0.0.0/0', isp1)
        primary_ok = bool(primary3) and primary3[0]['selected'] and primary3[0]['installed'] and kernel3
        backup_ok = bool(backup3) and backup3[0]['distance'] == d.flt_distance and not backup3[0]['selected']
        reach3 = ping('flt_h1', srv3)
        saved3 = (any(has_static(sv3, '0.0.0.0/0', isp1, distance=k) for k in range(1, d.flt_distance))
                  and has_static(sv3, '0.0.0.0/0', isp2, distance=d.flt_distance)
                  and only_through(sv3, '0.0.0.0/0', isp1, isp2))
        self.question_dummy(
            section=self.section(0),
            title=tr("Floating static routes (site flt)"),
            hash="db80c94ad40ed15b",
            description=tr("""
Section @@ref:floating@@. `flt_r1` has two providers: `flt_isp1` on its `eth1` (`{u1}`), its main link, and
`flt_isp2` on its `eth2` (`{u2}`), a backup. Both reach the server `flt_srv` (`{srv}`). `flt_h1` is on the LAN
of `flt_r1`.

1. In FRR on `flt_r1`: a default route through `flt_isp1`, and a floating default route through `flt_isp2` at
   the distance **{distance}**. Read `show ip route 0.0.0.0/0`.
2. `flt_h1` pings `{srv}`. Then, on `flt_r1`: `ip link set eth1 down`. Which default route is used now (`show
   ip route`, `ip route`)? `traceroute -n {srv}` from `flt_h1`: which provider is crossed? Why does the ping
   fail all the same? (Through which provider does `flt_srv` answer?)
3. `ip link set eth1 up` on `flt_r1`: which default route now? Compare with a route added by `ip route add`
   (static routing 2).
4. Save the configuration.
""").format(u1=p.subnet('flt_u1'), u2=p.subnet('flt_u2'), srv=srv3, distance=d.flt_distance)
            + hint(tr("""
**Hint 1.** Section @@ref:floating@@ gives the two lines of a primary and of its backup, how
`show ip route` shows the one that waits, and what each router sees when a link goes down.
"""))
            + hint(tr("""
**Hint 2.**

- The distance is the last word of the line, after the next hop. Without it both routes have the same
  distance and are used together: two next hops under one `S>*`, not a backup.
- A line typed without its distance is corrected by typing it again with it. A wrong next hop is not:
  that line stays beside the new one until `no ip route` with the same words. Check
  `show running-config`.
- Step 2: the request and the reply do not have to take the same way. `ip route` on `flt_srv` tells
  where the reply goes.
- Before the evaluation, `eth1` is up again and `show ip route 0.0.0.0/0` marks the route through
  `flt_isp1` as `best`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `flt_r1`, in `vtysh`, after `configure terminal`:

```
ip route 0.0.0.0/0 {isp1}
ip route 0.0.0.0/0 {isp2} {distance}
```

then `end` and `write memory`.
""").format(isp1=isp1, isp2=isp2, distance=d.flt_distance), level=3)
            + instructor(tr("""
**Solution.** On `flt_r1`:

```
vtysh
configure terminal
 ip route 0.0.0.0/0 {isp1}
 ip route 0.0.0.0/0 {isp2} {distance}
end
write memory
```

Step 2: the route through `eth1` turns `inactive` and zebra installs the backup (`S>* 0.0.0.0/0 [{distance}/0]
via {isp2}`); the traceroute crosses `flt_isp2`, but `flt_srv` answers through `flt_isp1`, which still sends the
replies to its link towards `flt_r1`: the failure is seen by `flt_r1` alone. Step 3: FRR installs the primary
again by itself. Grading: `flt_primary` (3: selected and in the kernel), `flt_backup` (3: waiting at distance
{distance}), `flt_h1_reaches` (2), `flt_saved` (2).
""").format(isp1=isp1, isp2=isp2, distance=d.flt_distance)),
        )
        self.add_grade_element(title=no_tr("flt_primary"), max_grade=3, grade_part=part3, grade=3 * int(primary_ok),
                               description=tr("the default route through flt_isp1"))
        self.add_grade_element(title=no_tr("flt_backup"), max_grade=3, grade_part=part3, grade=3 * int(backup_ok),
                               description=tr("the floating default route through flt_isp2"))
        self.add_grade_element(title=no_tr("flt_h1_reaches"), max_grade=2, grade_part=part3,
                               grade=2 * int(primary_ok and reach3), description=tr("flt_h1 reaches the server"))
        self.add_grade_element(title=no_tr("flt_saved"), max_grade=2, grade_part=part3, grade=2 * int(saved3),
                               description=tr("both routes saved in frr.conf"))

        # =========================================================================================
        # Part 4 — recursive next hops (site rec)
        # =========================================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Recursive next hops (site rec)"))
        rc4, sv4 = running('rec_r1'), saved('rec_r1')
        loopback = p.rec_loopback.ip
        p1, p2 = ip('rec_p1', 'rec_l1').ip, ip('rec_p2', 'rec_l2').ip
        nets4 = p.rec_far_nets
        loopback_ok = via('rec_r1', f"{loopback}/32", p2) and has_static(rc4, f"{loopback}/32", p2)
        far_cfg = all([has_static(rc4, net, loopback) for net in nets4])
        resolved4 = all([via('rec_r1', net, p2) for net in nets4])
        reach4 = [ping('rec_r1', p.lan_host(net), source=p.lan_host(p.lan('rec'))) for net in nets4]
        saved4 = (only_through(sv4, f"{loopback}/32", p2)
                  and all(only_through(sv4, net, loopback) for net in nets4))
        self.question_dummy(
            section=self.section(0),
            title=tr("Recursive next hops (site rec)"),
            hash="f49c5d4f245e59a8",
            description=tr("""
Section @@ref:recursive@@. `rec_r1` reaches `rec_far` through two routers, `rec_p1` (on its `eth0`) and
`rec_p2` (on its `eth1`). `rec_far` has the loopback address `{loopback}` and two networks, `{n1}` and `{n2}`.
The LAN of `rec_r1` is on its `lo`: `{lan}`.

1. On `rec_r1`, in the shell: `ip route add {n1} via {lo_ip}`. Why does Linux refuse it?
2. In FRR: a route to `{loopback}` through `rec_p1`, and a route to each network of `rec_far` with the next hop
   **`{lo_ip}`**. Read `show ip route`, `ip route` and `show ip nht`.
3. `rec_p1` goes into maintenance: make the route to `{loopback}` go through `rec_p2`, **without touching the
   routes of the two networks**. Check that they follow (`ip route`), and ping `{n1_host}` and `{n2_host}` from
   `rec_r1` (`ping -I {lan_host} …`).
4. Save the configuration.
""").format(loopback=p.rec_loopback, n1=nets4[0], n2=nets4[1], lan=p.lan('rec'), lo_ip=loopback,
            n1_host=p.lan_host(nets4[0]).ip, n2_host=p.lan_host(nets4[1]).ip, lan_host=p.lan_host(p.lan('rec')).ip)
            + hint(tr("""
**Hint 1.** Section @@ref:recursive@@ starts with the very refusal of step 1, then shows the two kinds
of lines in `show ip route`; `show ip nht` is described after them.
"""))
            + hint(tr("""
**Hint 2.**

- Three routes: one to `{loopback}` through a router of the link, and one per network of `rec_far` whose
  next hop is that loopback, not a router of the link.
- A network missing from `show ip route` although it is in `show running-config`: its next hop is not
  resolved. Look at `show ip nht`, then at the route to `{loopback}`.
- Step 3: adding the route through `rec_p2` is not enough, the one through `rec_p1` stays beside it and
  both are used. Remove it with `no ip route`.
- Ping with `-I {lan_host}`: without it the source is the address of the link to `rec_p2`, which
  `rec_p1`, the router of the replies, does not know.
""").format(loopback=p.rec_loopback, lan_host=p.lan_host(p.lan('rec')).ip), level=2)
            + hint(tr("""
**Hint 3.** On `rec_r1`, in `vtysh`, after `configure terminal`, for step 2:

```
ip route {lo_ip}/32 {p1}
ip route {n1} {lo_ip}
ip route {n2} {lo_ip}
```

and for step 3:

```
no ip route {lo_ip}/32 {p1}
ip route {lo_ip}/32 {p2}
```

then `end` and `write memory`.
""").format(lo_ip=loopback, p1=p1, p2=p2, n1=nets4[0], n2=nets4[1]), level=3)
            + instructor(tr("""
**Solution.** Linux answers `Error: Nexthop has invalid gateway.`: `{lo_ip}` is on no link of `rec_r1`. On
`rec_r1`:

```
vtysh
configure terminal
 ip route {lo_ip}/32 {p1}
 ip route {n1} {lo_ip}
 ip route {n2} {lo_ip}
end
```

`show ip route` shows `S>  {n1} [1/0] via {lo_ip} (recursive)` and under it `*  via {p1}, eth0`; the kernel
has `{n1} … via {p1} dev eth0 proto static`. Then:

```
vtysh
configure terminal
 no ip route {lo_ip}/32 {p1}
 ip route {lo_ip}/32 {p2}
end
write memory
```

The two networks now go through `{p2}` (`eth1`). Grading: `rec_loopback_route` (3: through `rec_p2`),
`rec_far_routes` (3: both with the next hop `{lo_ip}`), `rec_resolved` (2: in the kernel through `rec_p2`, with
those routes), `rec_reaches` (2), `rec_saved` (2).
""").format(lo_ip=loopback, p1=p1, p2=p2, n1=nets4[0], n2=nets4[1])),
        )
        self.add_grade_element(title=no_tr("rec_loopback_route"), max_grade=3, grade_part=part4,
                               grade=3 * int(loopback_ok), description=tr("the route to the loopback through rec_p2"))
        self.add_grade_element(title=no_tr("rec_far_routes"), max_grade=3, grade_part=part4, grade=3 * int(far_cfg),
                               description=tr("the far networks through the loopback"))
        self.add_grade_element(title=no_tr("rec_resolved"), max_grade=2, grade_part=part4,
                               grade=2 * int(far_cfg and resolved4),
                               description=tr("the far networks resolved through rec_p2"))
        self.add_grade_element(title=no_tr("rec_reaches"), max_grade=2, grade_part=part4,
                               grade=2 * int(far_cfg and all(reach4)), description=tr("rec_r1 reaches the far networks"))
        self.add_grade_element(title=no_tr("rec_saved"), max_grade=2, grade_part=part4, grade=2 * int(saved4),
                               description=tr("the three routes saved in frr.conf"))

        # =========================================================================================
        # Part 5 — equal-cost routes (site ecmp)
        # =========================================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — Equal-cost routes (site ecmp)"))
        rc5, sv5 = running('ecmp_r1'), saved('ecmp_r1')
        far5 = p.subnet('ecmp_far')
        a5, b5 = ip('ecmp_a', 'ecmp_la').ip, ip('ecmp_b', 'ecmp_lb').ip
        srv5 = ip('ecmp_srv', 'ecmp_far').ip
        pair5 = [x for x in rc5.get('static_route_details', []) if _same_prefix(x['prefix'], far5)
                 and x['nexthop'] in (str(a5), str(b5))]
        routes5 = ({x['nexthop'] for x in pair5} == {str(a5), str(b5)}
                   and len({x['distance'] for x in pair5}) == 1)
        multipath5 = any(set(route_gateways(r)) == {str(a5), str(b5)} for r in frr_route('ecmp_r1', far5))
        policy5 = get_sysctls(self, 'ecmp_r1', [ECMP_SYSCTL]).get(ECMP_SYSCTL) == "1"
        policy_file5 = get_sysctl_files(self, 'ecmp_r1').get(ECMP_SYSCTL) == "1"
        flows5 = [get_route_get(self, 'ecmp_r1', srv5, ipproto="udp", sport=port, dport=ECMP_DPORT).get('gateway')
                  for port in ECMP_FLOWS]
        spread5 = set(flows5) == {str(a5), str(b5)}
        saved5 = (has_static(sv5, far5, a5) and has_static(sv5, far5, b5)
                  and static_set(sv5) == static_set(rc5))
        self.question_dummy(
            section=self.section(0),
            title=tr("Equal-cost routes (site ecmp)"),
            hash="bc2bce552adeae1f",
            description=tr("""
Section @@ref:ecmp@@. `ecmp_r1` reaches the network `{far}` of the server `ecmp_srv` (`{srv}`) through `ecmp_a`
(on its `eth0`) and through `ecmp_b` (on its `eth1`). Its LAN is on its `lo`: `{lan}`.

1. In FRR on `ecmp_r1`: two routes to `{far}`, one through each router, **with the same distance**. Read `show
   ip route {far}` and `ip route show {far}`.
2. `ip route get {srv} ipproto udp sport N dport 53` for a few values of N: which path does each flow take?
3. Make the kernel spread the flows by their ports, and make that setting permanent (a file of
   `/etc/sysctl.d/`). Look at step 2 again.
4. Save FRR's configuration.
""").format(far=far5, srv=srv5, lan=p.lan('ecmp'))
            + hint(tr("""
**Hint 1.** Section @@ref:ecmp@@: what makes two routes be used together, how both tables show them,
the setting that chooses the fields of the hash, and the file that keeps it.
"""))
            + hint(tr("""
**Hint 2.**

- Two lines with the same prefix and no distance at the end. `ip route show {far}` must give one route
  with two `nexthop` lines: a single `via` means that one of the two is missing or has another distance.
- The setting is one of the kernel, not of FRR: `sysctl` in the shell, not a line of vtysh.
- Two values of N may fall on the same path by chance: try about ten of them before concluding.
- `sysctl -p` followed by the name of your file applies it, and shows at the same time that it is well
  written.
""").format(far=far5), level=2)
            + hint(tr("""
**Hint 3.** On `ecmp_r1`, in `vtysh`, after `configure terminal`:

```
ip route {far} {a}
ip route {far} {b}
```

then `end` and `write memory`. In `/etc/sysctl.d/90-ecmp.conf`:

```
{sysctl} = 1
```

then, in the shell, `sysctl -p /etc/sysctl.d/90-ecmp.conf`.
""").format(far=far5, a=a5, b=b5, sysctl=ECMP_SYSCTL), level=3)
            + instructor(tr("""
**Solution.** On `ecmp_r1`:

```
vtysh
configure terminal
 ip route {far} {a}
 ip route {far} {b}
end
write memory
exit
sysctl -w {sysctl}=1
echo '{sysctl} = 1' > /etc/sysctl.d/90-ecmp.conf
```

`ip route show {far}` gives one route with two `nexthop` lines. With the policy 0 every flow of step 2 takes
the same path (the addresses do not change); with 1 they spread over both. Grading: `ecmp_routes` (2: the same
distance), `ecmp_multipath` (3: one kernel route through both), `ecmp_hash_policy` (2), `ecmp_hash_saved` (1),
`ecmp_flows` (2: {flows} flows of `ip route get` use both next hops), `ecmp_saved` (2).
""").format(far=far5, a=a5, b=b5, sysctl=ECMP_SYSCTL, flows=len(ECMP_FLOWS))),
        )
        self.add_grade_element(title=no_tr("ecmp_routes"), max_grade=2, grade_part=part5, grade=2 * int(routes5),
                               description=tr("two routes of the same distance"))
        self.add_grade_element(title=no_tr("ecmp_multipath"), max_grade=3, grade_part=part5,
                               grade=3 * int(multipath5), description=tr("a multipath route in the kernel"))
        self.add_grade_element(title=no_tr("ecmp_hash_policy"), max_grade=2, grade_part=part5,
                               grade=2 * int(policy5), description=tr("the flows hashed with their ports"))
        self.add_grade_element(title=no_tr("ecmp_hash_saved"), max_grade=1, grade_part=part5,
                               grade=int(policy_file5), description=tr("the hash policy in /etc/sysctl.d"))
        self.add_grade_element(title=no_tr("ecmp_flows"), max_grade=2, grade_part=part5,
                               grade=2 * int(multipath5 and policy5 and spread5),
                               description=tr("the flows spread over both paths"))
        self.add_grade_element(title=no_tr("ecmp_saved"), max_grade=2, grade_part=part5, grade=2 * int(saved5),
                               description=tr("both routes saved in frr.conf"))

        # =========================================================================================
        # Part 6 — static routes tracked by BFD (site bfd), the failover tested on the hidden copy
        # =========================================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Static routes tracked by BFD (site bfd)"))
        far6 = {'bfd_r1': (p.bfd_lan2, ip('bfd_r2', 'bfd_c2').ip, ip('bfd_r2', 'bfd_b12').ip),
                'bfd_r2': (p.bfd_lan1, ip('bfd_r1', 'bfd_c1').ip, ip('bfd_r1', 'bfd_b12').ip)}
        peers6 = {r: get_bfd_peers(self, r) for r in far6}
        candidates6 = {r: get_frr_route_candidates(self, r, far6[r][0]).get(str(far6[r][0]), []) for r in far6}
        saved6 = {r: saved(r) for r in far6}
        running6 = {r: self.test(r, 'vtysh -c "show running-config"', allow_error=True)[0] for r in far6}

        def floating(r: str) -> bool:
            _far, primary, backup = far6[r]
            first = [c for c in candidates6[r] if any(n['ip'] == str(primary) for n in c['nexthops'])]
            second = [c for c in candidates6[r] if any(n['ip'] == str(backup) for n in c['nexthops'])]
            return (bool(first and second) and first[0]['selected']
                    and (second[0]['distance'] or 0) > (first[0]['distance'] or 0))

        def tracked(r: str, config: dict) -> bool:
            far, primary, backup = far6[r]
            routes = config.get('static_route_details', [])
            first = [x for x in routes if _same_prefix(x['prefix'], far) and x['nexthop'] == str(primary) and x['bfd']]
            second = [x for x in routes if _same_prefix(x['prefix'], far) and x['nexthop'] == str(backup)]
            return bool(first and second) and second[0]['distance'] > first[0]['distance']

        def saved_as_running(r: str) -> bool:
            config = parse_frr_config(running6[r])
            return static_set(saved6[r]) == static_set(config) and saved6[r]['bfd'] == config['bfd']

        def timers(r: str) -> bool:
            peer = peers6[r].get(str(far6[r][1]), {})
            return (peer.get('receive_interval') == d.bfd_interval and peer.get('transmit_interval') == d.bfd_interval
                    and peer.get('detect_multiplier') == d.bfd_multiplier)

        sessions_up = all(peers6[r].get(str(far6[r][1]), {}).get('up') for r in far6)
        copy_ready = all(tracked(r, parse_frr_config(running6[r])) for r in far6)
        failover = False
        if copy_ready:     # the later steps exist only when the first one found the routes (multi-pass)
            for r in far6:
                self.test(MIRROR[r], transplant_frr_config_cmd(running6[r], wait_bfd=15), step=2, timeout=40,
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
            title=tr("Static routes tracked by BFD (site bfd)"),
            hash="463ff6e6d556b09f",
            description=tr("""
Sections @@ref:bfd@@ and @@ref:floating@@. `bfd_r1` and `bfd_r2` are linked twice: through the operator
`bfd_carrier` (a Linux bridge: the primary path, `{c}`) and through the slow link `bfd_b12` (`{b}`, 20 ms each
way). `bfd_r1` holds `{lan1}` and `bfd_r2` `{lan2}`, each on its `lo`. Both run FRR, with `bfdd`.

1. On both routers, a BFD profile with the intervals **{interval} ms** (receive and transmit) and the
   multiplier **{mult}**.
2. On both routers: a static route to the other network through the carrier, tracked by BFD with that profile,
   and a backup route of the same prefix through `bfd_b12` with a higher distance. `show bfd peers`: the session
   and its timers; `show ip route`.
3. Ping every 0.1 s from `bfd_r1` (`ping -i 0.1 -I {lan1_host} {lan2_host}`) and cut the carrier (`ip link set
   eth1 down` on `bfd_carrier`) for a few seconds: how many replies are lost, and how slow are the others? Put
   the carrier back: the primary route returns.
4. Save the configuration of both routers.

The evaluation copies your running configurations onto a hidden copy of the site and cuts its carrier for {cut} s
during a series of {count} pings: at most {lost} may be lost.
""").format(c=p.subnet('bfd_c1'), b=p.subnet('bfd_b12'), lan1=p.bfd_lan1, lan2=p.bfd_lan2,
            interval=d.bfd_interval, mult=d.bfd_multiplier, lan1_host=p.lan_host(p.bfd_lan1).ip,
            lan2_host=p.lan_host(p.bfd_lan2).ip, cut=CUT_SECONDS, count=SERIES_COUNT, lost=MAX_LOST)
            + hint(tr("""
**Hint 1.** The example of section @@ref:bfd@@ is this very configuration, with other values: the
profile, the route that uses it, the backup. The values of your instance are in the question.
"""))
            + hint(tr("""
**Hint 2.**

- A session needs both ends: as long as only one router has its route with `bfd`, `show bfd peers` shows
  `Status: down`. Configure both before looking for a fault.
- `show bfd peers` must list your intervals and your multiplier. The default ones (300 ms, 3) mean that
  the route does not use the profile: another name, or `bfd` without `profile`.
- On each router, both routes have the prefix of the network **opposite**; the next hop of the primary
  is the address of the other router on the carrier's side, that of the backup its address on `bfd_b12`.
- `show ip route` must mark the primary `>*` and leave the backup waiting; after the cut, set `eth1` of
  `bfd_carrier` up again and wait for the session to come back.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `bfd_r1`, in `vtysh`, after `configure terminal`:

```
bfd
 profile {profile}
  receive-interval {interval}
  transmit-interval {interval}
  detect-multiplier {mult}
 exit
exit
ip route {lan2} {r2c} bfd profile {profile}
ip route {lan2} {r2b} {distance}
```

then `end` and `write memory`. On `bfd_r2`, the same with its own routes:

```
bfd
 profile {profile}
  receive-interval {interval}
  transmit-interval {interval}
  detect-multiplier {mult}
 exit
exit
ip route {lan1} {r1c} bfd profile {profile}
ip route {lan1} {r1b} {distance}
```

then `end` and `write memory`.
""").format(lan1=p.bfd_lan1, lan2=p.bfd_lan2, r1c=far6['bfd_r2'][1], r1b=far6['bfd_r2'][2],
                  r2c=far6['bfd_r1'][1], r2b=far6['bfd_r1'][2], profile=BFD_PROFILE,
                  interval=d.bfd_interval, mult=d.bfd_multiplier, distance=BFD_DISTANCE), level=3)
            + instructor(tr("""
**Solution.** On `bfd_r1` (on `bfd_r2` the same with `{lan1}`, `{r1c}` and `{r1b}`):

```
vtysh
configure terminal
 bfd
  profile {profile}
   receive-interval {interval}
   transmit-interval {interval}
   detect-multiplier {mult}
  exit
 exit
 ip route {lan2} {r2c} bfd profile {profile}
 ip route {lan2} {r2b} {distance}
end
write memory
```

A cut of {cut} s loses a few replies (3 of 90 at 100 ms × 3, 9 at 200 ms × 5), then the backup answers in about
40 ms; without BFD the whole cut is lost (39 of 90). Grading: `bfd_sessions_up` (2), `bfd_floating_routes` (3:
the primary selected, the backup at a higher distance, on both routers), `bfd_timers` (3: the intervals and the
multiplier of both sessions), `bfd_saved` (2: both routes in `/etc/frr/frr.conf` of both routers, with the
profile of the running configuration),
`bfd_failover` (6: on the hidden copy, at most {lost} lost and at least {slow} replies through the backup).
""").format(lan1=p.bfd_lan1, lan2=p.bfd_lan2, r1c=far6['bfd_r2'][1], r1b=far6['bfd_r2'][2],
            r2c=far6['bfd_r1'][1], r2b=far6['bfd_r1'][2], profile=BFD_PROFILE, interval=d.bfd_interval,
            mult=d.bfd_multiplier, distance=BFD_DISTANCE, cut=CUT_SECONDS, lost=MAX_LOST, slow=MIN_SLOW)),
        )
        self.add_grade_element(title=no_tr("bfd_sessions_up"), max_grade=2, grade_part=part6,
                               grade=2 * int(sessions_up), description=tr("the BFD session is up on both routers"))
        self.add_grade_element(title=no_tr("bfd_floating_routes"), max_grade=3, grade_part=part6,
                               grade=3 * int(all([floating(r) for r in far6])),
                               description=tr("a primary route and a floating backup on both routers"))
        self.add_grade_element(title=no_tr("bfd_timers"), max_grade=3, grade_part=part6,
                               grade=3 * int(all([timers(r) for r in far6])),
                               description=tr("the timers of the sessions"))
        self.add_grade_element(title=no_tr("bfd_saved"), max_grade=2, grade_part=part6,
                               grade=2 * int(all([tracked(r, saved6[r]) and saved_as_running(r) for r in far6])),
                               description=tr("the routes saved in /etc/frr/frr.conf"))
        self.add_grade_element(title=no_tr("bfd_failover"), max_grade=6, grade_part=part6,
                               grade=6 * int(failover), description=tr("the backup takes over within a second"))

        # =========================================================================================
        # Part 7 — saving, restarting, reloading (site cfg)
        # =========================================================================================
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — Saving, restarting, reloading (site cfg)"))
        rc7, sv7 = running('cfg_r1'), saved('cfg_r1')
        x7 = ip('cfg_x', 'cfg_l1').ip
        vtysh_conf = [line.strip() for line in self.test('cfg_r1', "cat /etc/frr/vtysh.conf",
                                                        allow_error=True)[0].splitlines()]
        integrated7 = INTEGRATED in vtysh_conf and f"no {INTEGRATED}" not in vtysh_conf
        listing7 = self.test('cfg_r1', "ls /etc/frr", allow_error=True)[0].split()
        route_a = has_static(rc7, p.cfg_a, x7) and has_static(sv7, p.cfg_a, x7)
        route_b = has_static(rc7, p.cfg_b, x7) and has_static(sv7, p.cfg_b, x7)
        kernel7 = all([via('cfg_r1', p.cfg_a, x7), via('cfg_r1', p.cfg_b, x7)])
        no_split7 = integrated7 and route_a and bool(listing7) and not any(f in listing7 for f in SPLIT_FILES)
        self.question_dummy(
            section=self.section(0),
            title=tr("Saving, restarting, reloading (site cfg)"),
            hash="71de6ea91d6de288",
            description=tr("""
Section @@ref:save@@. `cfg_r1` runs FRR; `cfg_x` (`{x}`) holds the networks `{a}` and `{b}`. The LAN of
`cfg_r1` is on its `lo`: `{lan}`.

1. In `vtysh` on `cfg_r1`: a route to `{a}` through `cfg_x`, then `write memory`. Which files are written?
   (`ls -l /etc/frr`.) Then `systemctl restart frr`: where is the route?
2. Make vtysh save the integrated configuration, for good. Then the route to `{a}` again, `write memory`, and
   remove the files the first `write memory` wrote.
3. Without vtysh: add the route to `{b}` through `cfg_x` to `/etc/frr/frr.conf` with an editor, look at what
   `/usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf` would change, then apply it with `systemctl reload frr`.
   Check `show running-config` and `ip route`.
""").format(x=x7, a=p.cfg_a, b=p.cfg_b, lan=p.lan('cfg'))
            + hint(tr("""
**Hint 1.** All three steps are in section @@ref:save@@: where `write memory` writes with and without
the integrated configuration, the file where that choice is kept, and what `systemctl reload frr` does
with a `frr.conf` edited by hand.
"""))
            + hint(tr("""
**Hint 2.**

- Read what `write memory` prints: `Configuration saved to /etc/frr/zebra.conf` is the form to leave
  behind, `Integrated configuration saved to /etc/frr/frr.conf` the one to obtain.
- In `/etc/frr/vtysh.conf`, the line of the integrated configuration replaces the one that starts with
  `no`. Then leave vtysh and open it again: it reads this file when it starts.
- The restart of step 1 has lost the route to the first network: type it again before `write memory`.
- `frr-reload.py --test` must list your new route alone under `Lines To Add`. A `no ip route …` there is
  a route that runs but is missing from the file: the reload would remove it.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `cfg_r1`, in the shell:

```
echo '{integrated}' > /etc/frr/vtysh.conf
rm -f {files}
```

in `vtysh`, after `configure terminal`:

```
ip route {a} {x}
```

then `end` and `write memory`. In `/etc/frr/frr.conf`, under the route to `{a}`:

```
ip route {b} {x}
```

then `systemctl reload frr`.
""").format(integrated=INTEGRATED, a=p.cfg_a, b=p.cfg_b, x=x7, files=' '.join(f'/etc/frr/{f}' for f
                  in SPLIT_FILES)), level=3)
            + instructor(tr("""
**Solution.** Step 1: `write memory` prints `Can't save to configuration file, using vtysh.` and writes
`zebra.conf` and `staticd.conf`; `frr.conf` is unchanged, so the route is gone after the restart. On `cfg_r1`:

```
echo 'service integrated-vtysh-config' > /etc/frr/vtysh.conf
vtysh -c 'configure terminal' -c 'ip route {a} {x}' -c 'end' -c 'write memory'
rm -f /etc/frr/zebra.conf /etc/frr/staticd.conf /etc/frr/mgmtd.conf /etc/frr/bfdd.conf
```

Then the line `ip route {b} {x}` added to `/etc/frr/frr.conf` (under the route to `{a}`),
`/usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf` lists it under *Lines To Add*, and `systemctl reload frr`
applies it without restarting the daemons. Grading: `cfg_integrated` (2: `/etc/frr/vtysh.conf`), `cfg_route_a` (2: running and saved),
`cfg_route_b` (2: running and saved), `cfg_kernel` (2: both in the kernel), `cfg_no_split_files` (2).
""").format(a=p.cfg_a, b=p.cfg_b, x=x7)),
        )
        self.add_grade_element(title=no_tr("cfg_integrated"), max_grade=2, grade_part=part7,
                               grade=2 * int(integrated7), description=tr("the integrated configuration for good"))
        self.add_grade_element(title=no_tr("cfg_route_a"), max_grade=2, grade_part=part7, grade=2 * int(route_a),
                               description=tr("the route typed in vtysh, running and saved"))
        self.add_grade_element(title=no_tr("cfg_route_b"), max_grade=2, grade_part=part7, grade=2 * int(route_b),
                               description=tr("the route added to frr.conf, running and saved"))
        self.add_grade_element(title=no_tr("cfg_kernel"), max_grade=2, grade_part=part7, grade=2 * int(kernel7),
                               description=tr("both routes in the kernel"))
        self.add_grade_element(title=no_tr("cfg_no_split_files"), max_grade=2, grade_part=part7,
                               grade=2 * int(no_split7), description=tr("no file of a daemon left in /etc/frr"))

        # =========================================================================================
        # Part 8 — troubleshooting with vtysh (site fix)
        # =========================================================================================
        part8 = self.add_grade_part(no_tr("part8"), tr("Part 8 — Troubleshooting with vtysh (site fix)"))
        lan1, lan2, lan3 = p.subnet('fix_lan1'), p.subnet('fix_lan2'), p.subnet('fix_lan3')
        h1, h2, h3 = ip('fix_h1', 'fix_lan1').ip, ip('fix_h2', 'fix_lan2').ip, ip('fix_h3', 'fix_lan3').ip
        r1_l12, r2_l12 = ip('fix_r1', 'fix_l12').ip, ip('fix_r2', 'fix_l12').ip
        r2_l23, r3_l23 = ip('fix_r2', 'fix_l23').ip, ip('fix_r3', 'fix_l23').ip
        sv_r1, sv_r2, sv_r3 = saved('fix_r1'), saved('fix_r2'), saved('fix_r3')
        rc_r1, rc_r3 = running('fix_r1'), running('fix_r3')
        forward8 = get_sysctls(self, 'fix_r2', ["net.ipv4.ip_forward"]).get("net.ipv4.ip_forward") == "1"
        link8 = _link_up(self.test('fix_r3', "ip -j link show dev eth0", allow_error=True)[0])
        table_r2 = main('fix_r2')
        f1 = forward8 and sv_r2['ip_forwarding']
        f2 = link8 and not sv_r3['interfaces'].get('eth0', {}).get('shutdown', False)
        # f3, f5: a new line does not replace the faulty one, which must be gone; lan3 may also stay through r3_l23
        # alone, resolved by another route
        f3 = (via('fix_r1', lan3, r2_l12) and static_set(rc_r1) == static_set(sv_r1)
              and not (has_static(rc_r1, lan3, r2_l12) and has_static(rc_r1, lan3, r3_l23)))
        f4 = (bool(table_r2) and not any(_same_prefix(route_prefix(r), lan1) for r in static_routes(table_r2))
              and via('fix_r2', lan1, r1_l12))
        f5 = (via('fix_r3', lan1, r2_l23) and static_set(rc_r3) == static_set(sv_r3)
              and not has_static(rc_r3, lan1, r2_l23, interface='eth0'))
        # read on a table that came back: an empty answer must not look like a removed null route
        f6 = (bool(table_r2) and not any(h3 in net for net in null_routes(table_r2))
              and not any(x['nexthop'] in ('Null0', 'blackhole', 'reject') and _network(x['prefix']) is not None
                          and h3 in _network(x['prefix']) for x in sv_r2.get('static_route_details', [])))
        hosts8 = {'fix_h1': h1, 'fix_h2': h2, 'fix_h3': h3}
        pairs8 = [ping(src, dest) for src in hosts8 for name, dest in hosts8.items() if name != src]
        # the route of fault 4 is given: left there, it costs fix_kernel_route and the pings it breaks, no more
        by_hand8 = [r for m in TO_CONFIGURE['fix'] for r in static_routes(main(m))
                    if not (m == 'fix_r2' and _same_prefix(route_prefix(r), lan1)
                            and route_gateways(r) == [str(p.fix_bad_gateway.ip)])]
        self.question_dummy(
            section=self.section(0),
            title=tr("Troubleshooting with vtysh (site fix)"),
            hash="380f50e17e9d4750",
            description=tr("""
Section @@ref:fix@@. `fix_h1` — `fix_r1` — `fix_r2` (with `fix_h2`) — `fix_r3` — `fix_h3`: every host must
ping the two others. The three routers run FRR, and somebody configured them; **six faults** keep the site
from working: a router that does not forward, an interface shut down, a route whose next hop resolves
nowhere, a route added by hand that hides FRR's route, a route bound to the wrong interface, and a forgotten
null route.

Find and fix each fault on the router that holds it, **in FRR** (but the route added by hand, which is not
FRR's), and save the configuration of the three routers. Use the method of section @@ref:fix@@: the
configuration, zebra's table, the kernel, then the packets.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:fix@@ says what to read, in which order; the letters and marks of
`show ip route` (`K`, `S`, `>*`, `inactive`) are explained in section @@ref:static@@. The interfaces of
each router and their addresses are in the addressing plan of the question "How the lab works".
"""))
            + hint(tr("""
**Hint 2.**

- Read `show running-config` on the three routers first: a line that turns something off, a route that
  drops packets, and for each `ip route` line: is the next hop on a link of this router, and on the
  interface the line names?
- Then compare with `show ip route`. A route of the configuration that is not listed: its next hop
  resolves nowhere (`show ip nht`), or the interface it names is down. An `S` without `>*` beside a
  `K>*` of the same prefix: a route added by hand hides it, and only `ip route del` in the shell removes
  that one.
- If an interface is shut down, bring it up before judging the routes that go through it.
- To correct a route, type the old line after `no`, word for word, then the new one: with another next
  hop or another interface, the new one does not replace the old one. Finish with `write memory` on the
  three routers.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `fix_r1`, in `vtysh`, after `configure terminal`:

```
no ip route {lan3} {r3_l23}
ip route {lan3} {r2_l12}
```

On `fix_r2`, in the shell:

```
ip route del {lan1} via {bad}
```

and in `vtysh`, after `configure terminal`:

```
ip forwarding
no ip route {h3}/32 Null0
```

On `fix_r3`, in `vtysh`, after `configure terminal`:

```
interface eth0
 no shutdown
exit
no ip route {lan1} {r2_l23} eth0
ip route {lan1} {r2_l23}
```

On each of the three routers, `end` and `write memory`.
""").format(lan1=lan1, lan3=lan3, r3_l23=r3_l23, r2_l12=r2_l12, r2_l23=r2_l23,
                  bad=p.fix_bad_gateway.ip, h3=h3), level=3)
            + instructor(tr("""
**Solution.** The six faults and their fix:

1. `fix_r2` does not forward: `no ip forwarding` in its configuration: `ip forwarding` in vtysh;
2. `fix_r3` has `eth0` (towards `fix_h3`) shut down: `interface eth0`, `no shutdown`;
3. `fix_r1` sends `{lan3}` to `{r3_l23}`, which is on no link of `fix_r1`: the route resolves nowhere, absent
   from `show ip route` (`show ip nht`: `unresolved`): `no ip route {lan3} {r3_l23}`, `ip route {lan3} {r2_l12}`;
4. `fix_r2` has a route added by hand, `{lan1} via {bad}` (nobody), which hides FRR's route (`K>*` against `S`):
   `ip route del {lan1} via {bad}` in the shell;
5. `fix_r3` has `ip route {lan1} {r2_l23} eth0`, but `{r2_l23}` is on `eth1`: `inactive` once `eth0` is up (while
   `eth0` is shut down the route is not even listed). `no ip route {lan1} {r2_l23} eth0`, `ip route {lan1}
   {r2_l23}`;
6. `fix_r2` drops `fix_h3` silently: `no ip route {h3}/32 Null0`.

Then `write memory` on the three routers. Grading: one element of 2 points per fault (`fix_forwarding`,
`fix_shutdown`, `fix_r1_next_hop`, `fix_kernel_route`, `fix_r3_interface`, `fix_null_route`), each fixed in the
running state and in `frr.conf` (the routes of `fix_r1` / `fix_r3`: the running ones saved), and `fix_pings`
(6: one point per host pinging another, none while one of the three routers has a route that you added with
`ip route add`; the given one of `fix_r2` does not count here).
""").format(lan1=lan1, lan3=lan3, r3_l23=r3_l23, r2_l12=r2_l12, r2_l23=r2_l23, bad=p.fix_bad_gateway.ip, h3=h3)),
        )
        for key, ok, text in (
                ("fix_forwarding", f1, tr("fix_r2 forwards, saved")),
                ("fix_shutdown", f2, tr("fix_r3's eth0 up, saved")),
                ("fix_r1_next_hop", f3, tr("fix_r1's route to lan3, saved")),
                ("fix_kernel_route", f4, tr("no route added by hand on fix_r2")),
                ("fix_r3_interface", f5, tr("fix_r3's route back to lan1, saved")),
                ("fix_null_route", f6, tr("no null route for fix_h3 on fix_r2, saved"))):
            self.add_grade_element(title=no_tr(key), max_grade=2, grade_part=part8, grade=2 * int(ok),
                                   description=text)
        self.add_grade_element(title=no_tr("fix_pings"), max_grade=6, grade_part=part8,
                               grade=0 if by_hand8 else sum(pairs8),
                               description=tr("the three hosts reach each other"))


_TRANSLATIONS = {'fr': {
    "Static routing 3: FRR and vtysh (static routes, distances, recursion, ECMP, BFD, saving, "
           "troubleshooting)": "Routage statique 3 : FRR et vtysh (routes statiques, distances, récursion, ECMP, BFD, enregistrement, dépannage)",
    "**Contents**\n": """**Sommaire**
""",
    """
This lab continues the two static routing labs, where the routes were added with `ip route`: here every
router to configure runs **FRR**, and is configured with **vtysh**. The routing table, forwarding, null
routes and backup routes are assumed known. Each part takes place in a small network of its own (a
*site*); the course below gives what every part needs.
""": """
Ce TP fait suite aux deux TP de routage statique, où les routes étaient ajoutées avec `ip route` : ici, chaque
routeur à configurer fait tourner **FRR**, et se configure avec **vtysh**. La table de routage, la retransmission
des paquets, les routes nulles et les routes de secours sont supposées connues. Chaque partie se déroule dans un
petit réseau qui lui est propre (un *site*) ; le cours ci-dessous donne ce dont chaque partie a besoin.
""",
    "FRR in a router": "FRR dans un routeur",
    """
FRR (*Free Range Routing*) is the suite of routing daemons of a Linux router: one daemon per protocol
(`staticd` for the static routes, `bfdd` for BFD, `ospfd`, `bgpd`…) and **zebra**, which collects the routes
they propose, selects the best one of each prefix (its table, the *RIB*) and installs it in the kernel (the
*FIB*, which forwards the packets). `mgmtd` keeps the configuration of `staticd`, and `watchfrr` restarts a
daemon that dies.

| file | role |
|---|---|
| `/etc/frr/daemons` | the daemons that start (`bfdd=yes`…) |
| `/etc/frr/frr.conf` | the configuration read at start |
| `/etc/frr/vtysh.conf` | the settings of vtysh itself (section @@ref:save@@) |
| `/var/log/frr/` | the logs |

```
systemctl status frr        # the daemons that run
systemctl restart frr       # every daemon stopped, then started again from frr.conf
systemctl reload frr        # frr.conf applied without stopping anything
```

The difference between a restart and a reload is in section @@ref:save@@.

FRR and the kernel share **one** table: `ip route` shows FRR's routes, with `proto static metric 20` and a
`nhid` (a next-hop object of zebra, listed by `ip nexthop show`), and vtysh shows the kernel's routes. When
FRR stops, zebra takes its routes out of the kernel.
""": """
FRR (*Free Range Routing*) est la suite de démons de routage d'un routeur Linux : un démon par protocole
(`staticd` pour les routes statiques, `bfdd` pour BFD, `ospfd`, `bgpd`…) et **zebra**, qui recueille les routes
qu'ils proposent, sélectionne la meilleure de chaque préfixe (sa table, la *RIB*) et l'installe dans le noyau (la
*FIB*, qui achemine les paquets). `mgmtd` garde la configuration de `staticd`, et `watchfrr` relance un démon
qui meurt.

| fichier | rôle |
|---|---|
| `/etc/frr/daemons` | les démons qui démarrent (`bfdd=yes`…) |
| `/etc/frr/frr.conf` | la configuration lue au démarrage |
| `/etc/frr/vtysh.conf` | les paramètres de vtysh lui-même (section @@ref:save@@) |
| `/var/log/frr/` | les journaux |

```
systemctl status frr        # les démons qui tournent
systemctl restart frr       # tous les démons arrêtés, puis relancés depuis frr.conf
systemctl reload frr        # frr.conf appliqué sans rien arrêter
```

La différence entre un redémarrage (restart) et un rechargement (reload) est traitée en section @@ref:save@@.

FRR et le noyau partagent **une seule** table : `ip route` montre les routes de FRR, avec `proto static metric 20`
et un `nhid` (un objet « prochain saut » de zebra, listé par `ip nexthop show`), et vtysh montre les routes du
noyau. Quand FRR s'arrête, zebra retire ses routes du noyau.
""",
    "vtysh, the command line": "vtysh, la ligne de commande",
    """
`vtysh` is one command line for every daemon: what you type goes to the daemons it concerns. The prompt
tells the mode:

| prompt | mode | to enter, to leave |
|---|---|---|
| `r1#` | exec: `show …`, `write memory`, `ping` | `vtysh`; `exit` |
| `r1(config)#` | configuration | `configure terminal`; `end` (or Ctrl-Z) back to exec |
| `r1(config-if)#` | one interface | `interface eth1`; `exit` back to configuration |

- `?` lists what may come next, Tab completes, an abbreviation works when it is not ambiguous
  (`sh ip ro`).
- In configuration mode a command acts **at once**; `no` followed by the same words removes it. `do`
  runs an exec command without leaving the mode (`do show ip route`).
- The errors: `% Unknown command`, `% Ambiguous command` (the abbreviation fits two words: `show ip r`),
  `% Command incomplete` (a word is missing).
- From the shell, one `-c` per command, as in a session: `vtysh -c 'show ip route'`, or
  `vtysh -c 'configure terminal' -c 'ip route 198.51.100.0/24 192.0.2.2' -c 'end' -c 'write memory'`.

The commands to read the state: `show running-config` (the configuration in force), `show interface
brief`, `show interface description`, `show ip route`, `show ip route summary` (the routes of each source,
and how many are in the kernel), `show version`.
""": """
`vtysh` est une ligne de commande unique pour tous les démons : ce que vous tapez va aux démons qu'il concerne.
L'invite indique le mode :

| invite | mode | pour y entrer, pour en sortir |
|---|---|---|
| `r1#` | exec : `show …`, `write memory`, `ping` | `vtysh` ; `exit` |
| `r1(config)#` | configuration | `configure terminal` ; `end` (ou Ctrl-Z) pour revenir en mode exec |
| `r1(config-if)#` | une interface | `interface eth1` ; `exit` pour revenir en mode configuration |

- `?` liste ce qui peut suivre, Tab complète, une abréviation fonctionne quand elle n'est pas ambiguë
  (`sh ip ro`).
- En mode configuration, une commande agit **immédiatement** ; `no` suivi des mêmes mots l'annule. `do`
  lance une commande du mode exec sans quitter le mode (`do show ip route`).
- Les erreurs : `% Unknown command`, `% Ambiguous command` (l'abréviation correspond à deux mots : `show ip r`),
  `% Command incomplete` (il manque un mot).
- Depuis le shell, un `-c` par commande, comme dans une session : `vtysh -c 'show ip route'`, ou
  `vtysh -c 'configure terminal' -c 'ip route 198.51.100.0/24 192.0.2.2' -c 'end' -c 'write memory'`.

Les commandes pour lire l'état : `show running-config` (la configuration en vigueur), `show interface
brief`, `show interface description`, `show ip route`, `show ip route summary` (les routes de chaque source, et
combien sont dans le noyau), `show version`.
""",
    "Configuring a router": "Configurer un routeur",
    """
```
configure terminal
 interface eth1
  ip address 192.0.2.1/24                     # added to the kernel at once
  description CID-1234 link to the provider
  shutdown                                    # the link is set down; "no shutdown" sets it up
 exit
 no ip forwarding                             # the router stops forwarding; "ip forwarding" again
end
```

- An address set in FRR is in the kernel **and** in FRR's configuration, so `write memory` keeps it with the
  rest. An address set with `ip addr add` is in the kernel only: `show interface brief` shows it,
  `show running-config` does not.
- `ip forwarding` / `no ip forwarding` set `net.ipv4.ip_forward`; `show ip forwarding` tells the state. The
  line `show running-config` prints follows the kernel: after a `sysctl -w net.ipv4.ip_forward=1`, the
  `no ip forwarding` of `frr.conf` disappears from the running configuration, and comes back at the next
  start of FRR. Fix it in FRR.
- `hostname NAME` exists, but on FRR 10.3, typed in vtysh, it only changes the prompt of that vtysh: the
  daemons keep the name of `frr.conf`, and so does `write memory`. To rename a router, edit `frr.conf`
  (section @@ref:save@@).
""": """
```
configure terminal
 interface eth1
  ip address 192.0.2.1/24                     # ajoutée au noyau aussitôt
  description CID-1234 link to the provider
  shutdown                                    # le lien est désactivé ; "no shutdown" le réactive
 exit
 no ip forwarding                             # le routeur ne retransmet plus ; "ip forwarding" pour revenir
end
```

- Une adresse définie dans FRR est dans le noyau **et** dans la configuration de FRR, si bien que `write memory`
  la conserve avec le reste. Une adresse définie avec `ip addr add` n'est que dans le noyau :
  `show interface brief` la montre, `show running-config` non.
- `ip forwarding` / `no ip forwarding` règlent `net.ipv4.ip_forward` ; `show ip forwarding` indique l'état. La
  ligne qu'affiche `show running-config` suit le noyau : après un `sysctl -w net.ipv4.ip_forward=1`, le
  `no ip forwarding` de `frr.conf` disparaît de la configuration courante, et revient au prochain démarrage de
  FRR. Corrigez-le dans FRR.
- `hostname NOM` existe, mais sous FRR 10.3, tapé dans vtysh, il ne change que l'invite de ce vtysh : les démons
  gardent le nom de `frr.conf`, et `write memory` aussi. Pour renommer un routeur, modifiez `frr.conf` (section
  @@ref:save@@).
""",
    "Static routes in FRR": "Les routes statiques dans FRR",
    """
```
ip route 198.51.100.0/24 192.0.2.2            # through a next hop
ip route 198.51.100.0/24 eth1                 # through an interface (a point-to-point link)
ip route 198.51.100.0/24 192.0.2.2 eth1       # a next hop that must be on eth1
ip route 0.0.0.0/0 192.0.2.2                  # the default route
ip route 203.0.113.0/24 blackhole             # dropped silently (Null0 is the same)
ip route 203.0.113.0/24 reject                # dropped, with an ICMP error to the sender
no ip route 198.51.100.0/24 192.0.2.2         # removed: the same words after no
```

In the kernel, `blackhole` and `Null0` give a `blackhole` route and `reject` an `unreachable` route: a host
behind the router gets no answer at all through the first, and `Destination Host Unreachable` from the router
through the second.

**Reading `show ip route`.**

```
K>* 198.51.100.0/24 [0/0] via 192.0.2.9, eth1, weight 1, 00:00:04
S   198.51.100.0/24 [1/0] via 192.0.2.2, eth1, weight 1, 00:00:08
S>* 203.0.113.0/24 [1/0] unreachable (blackhole), weight 1, 00:02:10
S   203.0.113.128/25 [1/0] via 192.0.2.2, eth2 inactive, weight 1, 00:01:02
C>* 192.0.2.0/24 is directly connected, eth1, weight 1, 00:39:01
L>* 192.0.2.1/32 is directly connected, eth1, weight 1, 00:39:01
```

- the first letter is the source of the route: `K` kernel (added with `ip route add`), `C` connected (the
  network of an address), `L` local (the address itself), `S` static (FRR's);
- `>`: the route zebra selected for its prefix; `*`: installed in the kernel;
- `[distance/metric]`: of the routes of one prefix, zebra selects the one of **lowest distance** (connected
  and kernel 0, static 1 unless given);
- `inactive`: a route that cannot be used (here its next hop is not on the interface it names).

**A route added with `ip route add` hides FRR's route.** It is a kernel route of distance 0: zebra selects it
before a static route of the same prefix (distance 1), whichever came first, and FRR's route stays out of the
kernel (`S` without `>*`). Nor is it in FRR's configuration: invisible in `show running-config`, and lost at the
next restart of the machine. Delete it (`ip route del …`) and zebra installs FRR's route at once. On a router
that FRR manages, configure the routes in FRR only.
""": """
```
ip route 198.51.100.0/24 192.0.2.2            # par un prochain saut
ip route 198.51.100.0/24 eth1                 # par une interface (un lien point à point)
ip route 198.51.100.0/24 192.0.2.2 eth1       # un prochain saut qui doit être sur eth1
ip route 0.0.0.0/0 192.0.2.2                  # la route par défaut
ip route 203.0.113.0/24 blackhole             # paquets jetés en silence (Null0 revient au même)
ip route 203.0.113.0/24 reject                # paquets jetés, avec une erreur ICMP pour l'émetteur
no ip route 198.51.100.0/24 192.0.2.2         # route supprimée : les mêmes mots après no
```

Dans le noyau, `blackhole` et `Null0` donnent une route `blackhole`, et `reject` une route `unreachable` : un
hôte derrière le routeur n'obtient aucune réponse avec la première, et `Destination Host Unreachable` de la part
du routeur avec la seconde.

**Lire `show ip route`.**

```
K>* 198.51.100.0/24 [0/0] via 192.0.2.9, eth1, weight 1, 00:00:04
S   198.51.100.0/24 [1/0] via 192.0.2.2, eth1, weight 1, 00:00:08
S>* 203.0.113.0/24 [1/0] unreachable (blackhole), weight 1, 00:02:10
S   203.0.113.128/25 [1/0] via 192.0.2.2, eth2 inactive, weight 1, 00:01:02
C>* 192.0.2.0/24 is directly connected, eth1, weight 1, 00:39:01
L>* 192.0.2.1/32 is directly connected, eth1, weight 1, 00:39:01
```

- la première lettre est la source de la route : `K` noyau (ajoutée avec `ip route add`), `C` connectée (le
  réseau d'une adresse), `L` locale (l'adresse elle-même), `S` statique (celles de FRR) ;
- `>` : la route que zebra a sélectionnée pour son préfixe ; `*` : installée dans le noyau ;
- `[distance/métrique]` : parmi les routes d'un même préfixe, zebra sélectionne celle de **plus petite
  distance** (0 pour les routes connectées et celles du noyau, 1 pour les routes statiques sauf indication
  contraire) ;
- `inactive` : une route inutilisable (ici, son prochain saut n'est pas sur l'interface qu'elle nomme).

**Une route ajoutée avec `ip route add` masque la route de FRR.** C'est une route du noyau, de distance 0 : zebra
la sélectionne avant une route statique du même préfixe (distance 1), quelle que soit celle arrivée en premier,
et la route de FRR reste hors du noyau (`S` sans `>*`). Elle n'est pas non plus dans la configuration de FRR :
invisible dans `show running-config`, et perdue au prochain redémarrage de la machine. Supprimez-la
(`ip route del …`) et zebra installe aussitôt la route de FRR. Sur un routeur que gère FRR, configurez les routes
dans FRR seulement.
""",
    "Distance and floating static routes": "Distance et routes statiques flottantes",
    """
A route of a higher distance than another of the same prefix waits: it is a **floating** static route, used
only when the better one goes.

```
ip route 0.0.0.0/0 192.0.2.2                  # distance 1: the primary
ip route 0.0.0.0/0 198.51.100.2 200           # distance 200: the backup
```

`show ip route 0.0.0.0/0` lists both, the primary marked `best`; `show ip route` shows the backup as
`S   0.0.0.0/0 [200/0] …`, without `>*`. A route of distance 255 is never used.

When the interface of the primary goes down (`ip link set eth1 down`, or `shutdown` in FRR), zebra stops using
the routes through it (`show ip route` no longer lists them; a default route replaced by a backup default route
stays listed, marked `inactive`) and installs the backup at once; when the interface comes back, **FRR installs
the primary again by itself**, where a route added with `ip route add` would be gone for good (static routing 2).
But the failure is seen by this router alone: a neighbour whose own link stays up keeps sending its traffic through
it, and a failure further away is not seen at all (section @@ref:bfd@@).
""": """
Une route de distance plus grande qu'une autre du même préfixe attend : c'est une route statique **flottante**,
utilisée seulement quand la meilleure disparaît.

```
ip route 0.0.0.0/0 192.0.2.2                  # distance 1 : la principale
ip route 0.0.0.0/0 198.51.100.2 200           # distance 200 : la route de secours
```

`show ip route 0.0.0.0/0` liste les deux, la principale marquée `best` ; `show ip route` montre la route de
secours sous la forme `S   0.0.0.0/0 [200/0] …`, sans `>*`. Une route de distance 255 n'est jamais utilisée.

Quand l'interface de la principale tombe (`ip link set eth1 down`, ou `shutdown` dans FRR), zebra cesse
d'utiliser les routes qui passent par elle (`show ip route` ne les liste plus ; une route par défaut remplacée par
une route par défaut de secours reste listée, marquée `inactive`) et installe aussitôt la route de secours ;
quand l'interface revient, **FRR réinstalle la principale de lui-même**, là où une route ajoutée avec
`ip route add` aurait disparu pour de bon (routage statique 2). Mais la panne n'est vue que par ce routeur : un
voisin dont le lien reste actif de son côté continue d'y envoyer son trafic, et une panne plus lointaine
n'est pas vue du tout (section @@ref:bfd@@).
""",
    "Recursive next hops and next-hop tracking": "Prochains sauts récursifs et suivi des prochains sauts",
    """
The next hop of a route must be on a link of the router: Linux refuses any other one.

```
ip route add 198.51.100.0/24 via 203.0.113.7         # Error: Nexthop has invalid gateway.
```

FRR accepts it: a next hop that is not on a link is **recursive**. Zebra looks for a route to it (here a
route to `203.0.113.7/32`) and installs the route with the next hop of that route:

```
S>* 203.0.113.7/32 [1/0] via 192.0.2.2, eth1, weight 1
S>  198.51.100.0/24 [1/0] via 203.0.113.7 (recursive), weight 1
  *                         via 192.0.2.2, eth1, weight 1
```

The kernel only gets the result: `198.51.100.0/24 nhid 30 via 192.0.2.2 dev eth1 proto static metric 20`.
Zebra **tracks** every next hop a daemon gives it (*next-hop tracking*): when the route to `203.0.113.7`
changes, every route through it follows, without any change to their own lines. One line moves many routes
(this is also how BGP routes follow the paths the internal routing protocol computes). `show ip nht` lists
the tracked next hops with the route that resolves each one, or `unresolved`.

A route whose next hop resolves nowhere stays in the configuration but is **not even listed** by `show ip
route` (`% Network not in table`): look at `show ip nht`. And beware: the `traditional` defaults of FRR set
`ip nht resolve-via-default` (`show ip nht`: `Resolve via default: on`): once the router has a default route,
any next hop resolves through it, even a wrong one. So does the next hop of a primary route whose interface is
down: the route stays, through the default route, and its backup never takes over. Name the interface in the
line of such a primary route (`ip route 198.51.100.0/24 192.0.2.2 eth1`).
""": """
Le prochain saut d'une route doit être sur un lien du routeur : Linux refuse tous les autres.

```
ip route add 198.51.100.0/24 via 203.0.113.7         # Error: Nexthop has invalid gateway.
```

FRR l'accepte : un prochain saut qui n'est pas sur un lien est **récursif**. Zebra cherche une route vers lui (ici
une route vers `203.0.113.7/32`) et installe la route avec le prochain saut de cette route :

```
S>* 203.0.113.7/32 [1/0] via 192.0.2.2, eth1, weight 1
S>  198.51.100.0/24 [1/0] via 203.0.113.7 (recursive), weight 1
  *                         via 192.0.2.2, eth1, weight 1
```

Le noyau ne reçoit que le résultat : `198.51.100.0/24 nhid 30 via 192.0.2.2 dev eth1 proto static metric 20`.
Zebra **suit** chaque prochain saut qu'un démon lui donne (le suivi des prochains sauts, *next-hop tracking*) :
quand la route vers `203.0.113.7` change, toutes les routes qui passent par lui suivent, sans aucune modification
de leurs propres lignes. Une seule ligne déplace de nombreuses routes (c'est aussi ainsi que les routes BGP suivent
les chemins que calcule le protocole de routage interne). `show ip nht` liste les prochains sauts suivis avec la
route qui résout chacun d'eux, ou `unresolved`.

Une route dont le prochain saut ne se résout par aucune route reste dans la configuration mais n'est **même pas
listée** par `show ip route` (`% Network not in table`) : regardez `show ip nht`. Et attention : les valeurs par
défaut `traditional` de FRR activent `ip nht resolve-via-default` (`show ip nht` : `Resolve via default: on`) :
dès que le routeur a une route par défaut, n'importe quel prochain saut se résout par elle, même un faux. C'est
aussi le cas du prochain saut d'une route principale dont l'interface est tombée : la route reste, par la route
par défaut, et sa route de secours ne la remplace jamais. Nommez l'interface dans la ligne d'une telle route
principale (`ip route 198.51.100.0/24 192.0.2.2 eth1`).
""",
    "Equal-cost routes (ECMP)": "Routes de même coût (ECMP)",
    """
Two routes of the same prefix **and the same distance** are used together: zebra makes one route with two
next hops, and the kernel a *multipath* route (a group of next hops, see `ip nexthop show`):

```
S>* 198.51.100.0/24 [1/0] via 192.0.2.2, eth1, weight 1
  *                       via 203.0.113.2, eth2, weight 1

198.51.100.0/24 nhid 45 proto static metric 20
        nexthop via 203.0.113.2 dev eth2 weight 1
        nexthop via 192.0.2.2 dev eth1 weight 1
```

The kernel does not deal out the packets one by one (they would arrive out of order): it hashes fields of each
packet, so that a whole **flow** takes one path. `net.ipv4.fib_multipath_hash_policy` says which fields: 0 (the
default) the source and destination addresses only, so all the traffic between two machines takes the same
path; 1 also the protocol and the ports, so that the connections between two machines spread over the paths.
`ip route get` tells the path of one flow:

```
sysctl -w net.ipv4.fib_multipath_hash_policy=1
ip route get 198.51.100.10 ipproto udp sport 4000 dport 53
```

A setting survives a restart when it is written in a file of `/etc/sysctl.d/` ending in `.conf`, one
`name = value` per line (`sysctl -p <file>` applies it at once).
""": """
Deux routes du même préfixe **et de même distance** sont utilisées ensemble : zebra en fait une route à deux
prochains sauts, et le noyau une route *multipath* (un groupe de prochains sauts, voir `ip nexthop show`) :

```
S>* 198.51.100.0/24 [1/0] via 192.0.2.2, eth1, weight 1
  *                       via 203.0.113.2, eth2, weight 1

198.51.100.0/24 nhid 45 proto static metric 20
        nexthop via 203.0.113.2 dev eth2 weight 1
        nexthop via 192.0.2.2 dev eth1 weight 1
```

Le noyau ne distribue pas les paquets un par un (ils arriveraient dans le désordre) : il calcule un hachage de
certains champs de chaque paquet, de sorte qu'un **flux** entier prenne un seul chemin.
`net.ipv4.fib_multipath_hash_policy` dit quels champs : 0 (la valeur par défaut) les adresses source et
destination seulement, si bien que tout le trafic entre deux machines prend le même chemin ; 1 aussi le protocole
et les ports, de sorte que les connexions entre deux machines se répartissent sur les chemins. `ip route get`
indique le chemin d'un flux :

```
sysctl -w net.ipv4.fib_multipath_hash_policy=1
ip route get 198.51.100.10 ipproto udp sport 4000 dport 53
```

Un paramètre survit à un redémarrage quand il est écrit dans un fichier de `/etc/sysctl.d/` dont le nom se termine
par `.conf`, un `nom = valeur` par ligne (`sysctl -p <fichier>` l'applique aussitôt).
""",
    "Detecting a failure: BFD": "Détecter une panne : BFD",
    """
**BFD** (*Bidirectional Forwarding Detection*, RFC 5880) is a tiny hello protocol between two neighbours: each
sends a packet every *interval* and declares the session down after *multiplier* intervals without hearing the
other. FRR's `bfdd` runs it (`bfdd=yes` in `/etc/frr/daemons`), and a static route can depend on it: a route with
`bfd` is withdrawn as soon as its session goes down, and comes back when the session is up again. With a
floating backup (section @@ref:floating@@), the router then fails over even when the failure is beyond its own
link.

```
configure terminal
 bfd
  profile fast
   receive-interval 50
   transmit-interval 50
   detect-multiplier 6
  exit
 exit
 ip route 198.51.100.0/24 192.0.2.2 bfd profile fast    # the primary, tracked by BFD
 ip route 198.51.100.0/24 203.0.113.2 200               # the backup
end
show bfd peers                    # each session: Status: up, the local and remote timers
```

The neighbour must run BFD too: its own static route with `bfd` towards us opens its side of the session.
Without a profile the timers are 300 ms × 3 (`show running-config` leaves the default values out). Each end
declares the session down after the **remote** multiplier times the interval at which the packets really
arrive (the larger of its own receive interval and the other end's transmit interval): about 0.9 s with the
defaults, 0.3 s with the profile above. When the link comes back, the session comes up within a few seconds
and the primary route is installed again.
""": """
**BFD** (*Bidirectional Forwarding Detection*, RFC 5880) est un tout petit protocole de hello entre deux voisins :
chacun envoie un paquet à chaque *intervalle* et déclare la session tombée après *multiplicateur* intervalles sans
nouvelles de l'autre. Le démon `bfdd` de FRR le fait tourner (`bfdd=yes` dans `/etc/frr/daemons`), et une route
statique peut en dépendre : une route avec `bfd` est retirée dès que sa session tombe, et revient quand la session
est de nouveau active. Avec une route de secours flottante (section @@ref:floating@@), le routeur bascule alors même
quand la panne est au-delà de son propre lien.

```
configure terminal
 bfd
  profile fast
   receive-interval 50
   transmit-interval 50
   detect-multiplier 6
  exit
 exit
 ip route 198.51.100.0/24 192.0.2.2 bfd profile fast    # la principale, suivie par BFD
 ip route 198.51.100.0/24 203.0.113.2 200               # la route de secours
end
show bfd peers                    # chaque session : Status: up, les temporisateurs local et distant
```

Le voisin doit lui aussi faire tourner BFD : sa propre route statique avec `bfd` vers nous ouvre son côté de la
session. Sans profil, les temporisateurs sont de 300 ms × 3 (`show running-config` omet les valeurs par défaut).
Chaque extrémité déclare la session tombée au bout du multiplicateur **distant** fois l'intervalle auquel les
paquets arrivent réellement (le plus grand de son propre intervalle de réception et de l'intervalle d'émission de
l'autre extrémité) : environ 0,9 s avec les valeurs par défaut, 0,3 s avec le profil ci-dessus. Quand le lien
revient, la session remonte en quelques secondes et la route principale est réinstallée.
""",
    "Running and saved configuration": "Configuration courante et configuration enregistrée",
    """
What you type is the **running configuration** (`show running-config`): lost when FRR restarts, unless it is
saved.

```
write memory              # or: copy running-config startup-config
```

With `service integrated-vtysh-config` in `/etc/frr/vtysh.conf`, vtysh writes one file, `/etc/frr/frr.conf`
(`Integrated configuration saved to /etc/frr/frr.conf`; the previous one is kept as `frr.conf.sav`), the file
FRR reads at start. Without it (`no service integrated-vtysh-config`, the setting of some packages), `write
memory` writes **one file per daemon** (`Configuration saved to /etc/frr/zebra.conf`, `staticd.conf`…) and
leaves `frr.conf` alone; but FRR starts from `frr.conf` when it exists: the change is lost at the next restart,
although it was "saved". `service integrated-vtysh-config` typed in vtysh lasts only until that vtysh exits
(vtysh never writes its own file): write it in `/etc/frr/vtysh.conf`, and remove the files of the daemons, so
that nobody takes them for the configuration.

`frr.conf` can also be edited by hand. Then:

```
/usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf    # what would change: Lines To Delete, Lines To Add
systemctl reload frr                                   # applies the difference, nothing stops
```

`systemctl reload frr` runs `frr-reload.py`: it compares the file with the running configuration and types the
difference, while the daemons keep running (its log: `/var/log/frr/frr-reload.log`). `systemctl restart frr`
stops every daemon and starts them again from the file: the routes leave the kernel for a moment, and every
BFD session goes down.
""": """
Ce que vous tapez est la **configuration courante** (`show running-config`) : perdue quand FRR redémarre, sauf si
elle est enregistrée.

```
write memory              # ou : copy running-config startup-config
```

Avec `service integrated-vtysh-config` dans `/etc/frr/vtysh.conf`, vtysh écrit un seul fichier, `/etc/frr/frr.conf`
(`Integrated configuration saved to /etc/frr/frr.conf` ; le précédent est conservé sous le nom `frr.conf.sav`), le
fichier que FRR lit au démarrage. Sans cette ligne (`no service integrated-vtysh-config`, le réglage de certains
paquets), `write memory` écrit **un fichier par démon** (`Configuration saved to /etc/frr/zebra.conf`,
`staticd.conf`…) et ne touche pas à `frr.conf` ; or FRR démarre depuis `frr.conf` quand il existe : la
modification est perdue au prochain redémarrage, bien qu'elle ait été « enregistrée ».
`service integrated-vtysh-config` tapé dans vtysh ne dure que jusqu'à la sortie de ce vtysh (vtysh n'écrit jamais
son propre fichier) : écrivez-le dans `/etc/frr/vtysh.conf`, et supprimez les fichiers des démons, pour que
personne ne les prenne pour la configuration.

`frr.conf` peut aussi être modifié à la main. Ensuite :

```
/usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf    # ce qui changerait : Lines To Delete, Lines To Add
systemctl reload frr                                   # applique la différence, rien ne s'arrête
```

`systemctl reload frr` lance `frr-reload.py` : il compare le fichier avec la configuration courante et tape la
différence, pendant que les démons continuent de tourner (son journal : `/var/log/frr/frr-reload.log`).
`systemctl restart frr` arrête tous les démons et les relance depuis le fichier : les routes quittent le noyau un
instant, et toutes les sessions BFD tombent.
""",
    "A troubleshooting method": "Une méthode de dépannage",
    """
From the daemon to the kernel, on each router of the path, in both directions:

1. **The configuration**: `show running-config`. Is the route there, with the right next hop and interface? Is
   an interface `shutdown`? Is there a `no ip forwarding`? And in `frr.conf`: is it saved?
2. **Zebra's table**: `show ip route <prefix>`. Is the route selected (`>`) and installed (`*`)? `inactive`:
   its next hop is not on the interface it names, or it is a default route whose interface is down and whose
   backup took over. Not listed at all: its interface is down, or its next hop resolves nowhere (`show ip
   nht`). A `K>*` route of the same prefix: a route added with `ip route add` hides it.
3. **The kernel**: `ip route get <destination>` (the next hop really used), `ip -br link` (an interface
   `DOWN`), `sysctl net.ipv4.ip_forward`, `ip neigh` (a next hop that does not answer ARP).
4. **The packets**: what `ping` prints, `traceroute -n`, `tcpdump -ni eth0 icmp`.

A change is finished when it is in the running configuration, works, and is saved.
""": """
Du démon au noyau, sur chaque routeur du chemin, dans les deux sens :

1. **La configuration** : `show running-config`. La route y est-elle, avec le bon prochain saut et la bonne
   interface ? Une interface est-elle en `shutdown` ? Y a-t-il un `no ip forwarding` ? Et dans `frr.conf` : est-elle
   enregistrée ?
2. **La table de zebra** : `show ip route <préfixe>`. La route est-elle sélectionnée (`>`) et installée (`*`) ?
   `inactive` : son prochain saut n'est pas sur l'interface qu'elle nomme, ou c'est une route par défaut dont
   l'interface est tombée et que sa route de secours remplace. Pas listée du tout : son interface est tombée, ou
   son prochain saut ne se résout par aucune route (`show ip nht`). Une route `K>*` du même préfixe : une route
   ajoutée avec `ip route add` la masque.
3. **Le noyau** : `ip route get <destination>` (le prochain saut réellement utilisé), `ip -br link` (une interface
   `DOWN`), `sysctl net.ipv4.ip_forward`, `ip neigh` (un prochain saut qui ne répond pas à ARP).
4. **Les paquets** : ce qu'affiche `ping`, `traceroute -n`, `tcpdump -ni eth0 icmp`.

Une modification est terminée quand elle est dans la configuration courante, qu'elle fonctionne et qu'elle est
enregistrée.
""",
    "Part 1: solution (site cli, first steps in vtysh)": "Partie 1 : solution (site cli, premiers pas dans vtysh)",
    "Part 2: solution (site rib, FRR and the kernel's table)": "Partie 2 : solution (site rib, FRR et la table du noyau)",
    "Part 3: solution (site flt, floating static routes)": "Partie 3 : solution (site flt, routes statiques flottantes)",
    "Part 4: solution (site rec, recursive next hops)": "Partie 4 : solution (site rec, prochains sauts récursifs)",
    "Part 5: solution (site ecmp, equal-cost routes)": "Partie 5 : solution (site ecmp, routes de même coût)",
    "Part 6: solution (site bfd, static routes tracked by BFD)": "Partie 6 : solution (site bfd, routes statiques suivies par BFD)",
    "Part 7: solution (site cfg, saving and reloading)": "Partie 7 : solution (site cfg, enregistrement et rechargement)",
    "Part 8: solution (site fix, the six faults)": "Partie 8 : solution (site fix, les six pannes)",
    "Complete solution: the eight parts": "Solution complète : les huit parties",
    "`lo` of `{m}`": "`lo` de `{m}`",
    "How the lab works": "Fonctionnement du TP",
    """
Read the **Informations** tab first: each part refers to its sections.

**The sites.** The lab has **eight small sites**, one per part. Each site is a network of its own: what you do
in one site changes nothing in the others, and a part is graded on its site only. In each site, configure
**only the routers of the column "to configure"**: they run FRR. The other machines are already configured
(look at them, do not change them).

| site | part | to configure | other machines |
|------|------|--------------|----------------|
{sites}

**Addressing plan.** The second byte of an address tells its site, the third its network in the site. The
`/etc/hosts` files hold the names of the machines of each site: `fix_r2-eth2` is the address of `eth2` of
`fix_r2`, `fix_r2` alone that of its first interface. The address of `eth1` of `cli_r1` is the one part 1 asks
you to set.

| network | prefix | interfaces |
|---------|--------|------------|
{addressing}

The carrier `bfd_carrier` is a Linux bridge: the two networks it joins are one IP subnet. The link `bfd_b12`
(in orange on the diagram) is slow: 20 ms each way.

**The values of your instance**: the circuit of `cli_r1` is `{circuit}`; the backup default route of `flt_r1`
has the distance **{distance}**; the BFD timers of `bfd_r1` and `bfd_r2` are **{interval} ms** with the
multiplier **{mult}**.

**Rules.**

- The parts are independent: do them in any order. A finished part gets all its points, whatever the state of
  the other sites.
- Configure the routers **in FRR** (`vtysh`), and save their configuration (`write memory`): the evaluation reads
  the running configuration, `/etc/frr/frr.conf`, the routing tables and what `ping` gets. A route added with
  `ip route add` earns nothing, and it hides FRR's route of the same prefix (section @@ref:static@@).
- Leave the machines configured when you ask for an evaluation (put back a link you cut).
""": """
Lisez d'abord l'onglet **Informations** : chaque partie renvoie à ses sections.

**Les sites.** Le TP comporte **huit petits sites**, un par partie. Chaque site est un réseau à part : ce que vous
faites dans un site ne change rien dans les autres, et une partie n'est évaluée que sur son site. Dans chaque site,
configurez **seulement les routeurs de la colonne « à configurer »** : ils font tourner FRR. Les autres machines
sont déjà configurées (observez-les, ne les modifiez pas).

| site | partie | à configurer | autres machines |
|------|------|--------------|----------------|
{sites}

**Plan d'adressage.** Le deuxième octet d'une adresse indique son site, le troisième son réseau dans le site. Les
fichiers `/etc/hosts` contiennent les noms des machines de chaque site : `fix_r2-eth2` est l'adresse de `eth2` de
`fix_r2`, et `fix_r2` seul celle de sa première interface. L'adresse de `eth1` de `cli_r1` est celle que la
partie 1 vous demande de définir.

| réseau | préfixe | interfaces |
|---------|--------|------------|
{addressing}

L'opérateur `bfd_carrier` est un pont Linux : les deux réseaux qu'il relie forment un seul sous-réseau IP. Le lien
`bfd_b12` (en orange sur le schéma) est lent : 20 ms dans chaque sens.

**Les valeurs de votre instance** : l'identifiant du circuit de `cli_r1` est `{circuit}` ; la route par défaut de
secours de `flt_r1` a la distance **{distance}** ; les temporisateurs BFD de `bfd_r1` et `bfd_r2` sont de
**{interval} ms**, avec le multiplicateur **{mult}**.

**Règles.**

- Les parties sont indépendantes : faites-les dans l'ordre que vous voulez. Une partie terminée obtient tous ses
  points, quel que soit l'état des autres sites.
- Configurez les routeurs **dans FRR** (`vtysh`), et enregistrez leur configuration (`write memory`) : l'évaluation
  lit la configuration courante, `/etc/frr/frr.conf`, les tables de routage et ce qu'obtient `ping`. Une route
  ajoutée avec `ip route add` ne rapporte rien, et elle masque la route de FRR du même préfixe (section
  @@ref:static@@).
- Laissez les machines configurées quand vous demandez une évaluation (rétablissez un lien que vous avez coupé).
""",
    """
**For the instructor.** Each question ends with its solution for this instance. Three machines are hidden
from the students (they show in the *full diagram* of a debug project): `bfd_r1_h`, `bfd_r2_h` and
`bfd_carrier_h`, a copy of the `bfd` site with the same addresses. When both visible routers of `bfd` have a
static route with `bfd`, the evaluation copies their running configuration onto the copies, restarts FRR
there, cuts the hidden carrier for {cut} s and counts the replies of a ping series: the real network is never
cut. An evaluation takes about 20 s with part 6 done, a few seconds otherwise.

States: `solve_part1` to `solve_part8` apply the solution of one site; `final` applies them all (100 points).
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution pour cette instance. Trois machines sont cachées
aux étudiants (elles apparaissent dans le *schéma complet* d'un projet de débogage) : `bfd_r1_h`, `bfd_r2_h` et
`bfd_carrier_h`, une copie du site `bfd` avec les mêmes adresses. Quand les deux routeurs visibles de `bfd` ont une
route statique avec `bfd`, l'évaluation copie leur configuration courante sur les copies, y redémarre FRR, coupe
la copie cachée de l'opérateur pendant {cut} s et compte les réponses d'une série de pings : le vrai réseau n'est
jamais coupé. Une évaluation prend environ 20 s quand la partie 6 est faite, quelques secondes sinon.

États : `solve_part1` à `solve_part8` appliquent la solution d'un site ; `final` les applique toutes (100 points).
""",
    "Part 1 — First steps in vtysh (site cli)": "Partie 1 — Premiers pas dans vtysh (site cli)",
    "First steps in vtysh (site cli)": "Premiers pas dans vtysh (site cli)",
    """
Sections @@ref:frr@@, @@ref:vtysh@@, @@ref:router@@, @@ref:static@@ and @@ref:save@@. `cli_r1` runs FRR, with an
empty configuration. Its
`eth0` (`{up}`) leads to the provider `cli_isp`, whose address `{server}` stands for the Internet; its `eth1`,
towards the LAN of `cli_h1` (`{lan}`), has no address yet.

1. Open `vtysh` on `cli_r1`: `show version`, `show interface brief`, `show ip route` (what are the `C` and `L`
   routes?), `show running-config`. Try `?` and Tab, and an abbreviation.
2. **In FRR**, give `eth1` the address `{lan_addr}`, and `lo` the address `{loopback}`. Look at `ip -br addr`
   in the shell.
3. The provider's circuit is `{circuit}`: write it in the description of `eth0` (`show interface
   description`).
4. A default route through `cli_isp` (`{isp}`), in FRR: `cli_h1` must reach `{server}`.
5. Save the configuration, and read `/etc/frr/frr.conf`.
""": """
Sections @@ref:frr@@, @@ref:vtysh@@, @@ref:router@@, @@ref:static@@ et @@ref:save@@. `cli_r1` fait tourner FRR,
avec une configuration vide. Son
`eth0` (`{up}`) mène au fournisseur d'accès `cli_isp`, dont l'adresse `{server}` représente Internet ; son `eth1`,
vers le LAN de `cli_h1` (`{lan}`), n'a pas encore d'adresse.

1. Ouvrez `vtysh` sur `cli_r1` : `show version`, `show interface brief`, `show ip route` (que sont les routes
   `C` et `L` ?), `show running-config`. Essayez `?` et Tab, et une abréviation.
2. **Dans FRR**, donnez à `eth1` l'adresse `{lan_addr}`, et à `lo` l'adresse `{loopback}`. Regardez `ip -br addr`
   dans le shell.
3. L'identifiant du circuit du fournisseur d'accès est `{circuit}` : écrivez-le dans la description de `eth0`
   (`show interface description`).
4. Une route par défaut par `cli_isp` (`{isp}`), dans FRR : `cli_h1` doit joindre `{server}`.
5. Enregistrez la configuration, et lisez `/etc/frr/frr.conf`.
""",
    """
**Hint 1.** The modes of vtysh and their prompts are in the table of section @@ref:vtysh@@, the
`interface` block with an address and a description in section @@ref:router@@, the line of a default
route at the top of section @@ref:static@@, and `write memory` in section @@ref:save@@.
""": """
**Indice 1.** Les modes de vtysh et leurs invites sont dans le tableau de la section @@ref:vtysh@@, le
bloc `interface` avec une adresse et une description dans la section @@ref:router@@, la ligne d'une
route par défaut au début de la section @@ref:static@@, et `write memory` dans la section @@ref:save@@.
""",
    """
**Hint 2.**

- Look at the prompt before typing: `ip address` and `description` belong to one interface
  (`(config-if)#`), the route to `(config)#`, `show` and `write memory` to `#`. `% Unknown command`
  usually means the wrong mode.
- `lo` is an interface like the others: `interface lo`.
- An address given with `ip addr add` does not count: `show interface brief` shows it,
  `show running-config` does not. Type it in vtysh.
- After `write memory`, the two addresses, the description and the route must all be in
  `/etc/frr/frr.conf`.
""": """
**Indice 2.**

- Regardez l'invite avant de taper : `ip address` et `description` concernent une interface
  (`(config-if)#`), la route se tape en `(config)#`, `show` et `write memory` en `#`.
  `% Unknown command` veut souvent dire que vous n'êtes pas dans le bon mode.
- `lo` est une interface comme les autres : `interface lo`.
- Une adresse donnée avec `ip addr add` ne compte pas : `show interface brief` la montre,
  `show running-config` non. Tapez-la dans vtysh.
- Après `write memory`, les deux adresses, la description et la route doivent toutes être dans
  `/etc/frr/frr.conf`.
""",
    """
**Hint 3.** On `cli_r1`, in `vtysh`, after `configure terminal`:

```
interface eth0
 description {circuit}
exit
interface eth1
 ip address {lan_addr}
exit
interface lo
 ip address {loopback}
exit
ip route 0.0.0.0/0 {isp}
```

then `end` and `write memory`.
""": """
**Indice 3.** Sur `cli_r1`, dans `vtysh`, après `configure terminal` :

```
interface eth0
 description {circuit}
exit
interface eth1
 ip address {lan_addr}
exit
interface lo
 ip address {loopback}
exit
ip route 0.0.0.0/0 {isp}
```

puis `end` et `write memory`.
""",
    """
**Solution.** On `cli_r1`:

```
vtysh
configure terminal
 interface eth0
  description {circuit}
 exit
 interface eth1
  ip address {lan_addr}
 exit
 interface lo
  ip address {loopback}
 exit
 ip route 0.0.0.0/0 {isp}
end
write memory
```

Grading: `cli_lan_address` (2: in the kernel and in FRR's configuration), `cli_loopback` (1, the same),
`cli_description` (1), `cli_default_route` (2: FRR's route in the kernel), `cli_server` (2: `cli_h1` pings
`{server}`), `cli_saved` (2: the four in `frr.conf`).
""": """
**Solution.** Sur `cli_r1` :

```
vtysh
configure terminal
 interface eth0
  description {circuit}
 exit
 interface eth1
  ip address {lan_addr}
 exit
 interface lo
  ip address {loopback}
 exit
 ip route 0.0.0.0/0 {isp}
end
write memory
```

Évaluation : `cli_lan_address` (2 : dans le noyau et dans la configuration de FRR), `cli_loopback` (1, de même),
`cli_description` (1), `cli_default_route` (2 : la route de FRR dans le noyau), `cli_server` (2 : `cli_h1` joint
`{server}` par ping), `cli_saved` (2 : les quatre dans `frr.conf`).
""",
    "the address of eth1, set in FRR": "l'adresse de eth1, définie dans FRR",
    "the address of lo, set in FRR": "l'adresse de lo, définie dans FRR",
    "the circuit in the description of eth0": "l'identifiant du circuit dans la description de eth0",
    "FRR's default route through cli_isp": "la route par défaut de FRR par cli_isp",
    "cli_h1 reaches the server": "cli_h1 joint le serveur",
    "the configuration saved in frr.conf": "la configuration enregistrée dans frr.conf",
    "Part 2 — FRR and the kernel's table (site rib)": "Partie 2 — FRR et la table du noyau (site rib)",
    "FRR and the kernel's table (site rib)": "FRR et la table du noyau (site rib)",
    """
Section @@ref:static@@. `rib_r1` was configured by hand with three routes added by `ip route add`: to `{n1}`
(behind `rib_a`), to `{n2}` (behind `rib_b`), and a default route through `rib_a`, behind which is `{server}`.
It holds on its `lo` the networks of its customers, {customers}, of the block `{summary}` that `rib_a` routes
to it; `{unused}` is not used yet. `{n3}`, behind `rib_b`, is in quarantine. `rib_r1` runs FRR, with an empty
configuration.

1. In `vtysh` on `rib_r1`: `show ip route`. What are the `K` routes? Are they in `show running-config`?
2. Configure the same three routes in FRR. Are they used (`show ip route`, `ip route`)? Delete the routes
   added by hand, and look again.
3. From `rib_h1`, ping `{unused_host}` and run `traceroute -n {unused_host}`: what happens? On `rib_r1`, a
   `blackhole` route for `{summary}`: what does the ping get now? And the customers?
4. On `rib_r1`, a `reject` route for `{n3}`: `rib_h1` must get *Destination Host Unreachable* from `rib_r1`.
   Compare `show ip route` and `ip route` for the two null routes.
5. Save. `rib_h1` must reach `{n1_host}`, `{n2_host}` and `{server}`.
""": """
Section @@ref:static@@. `rib_r1` a été configuré à la main avec trois routes ajoutées par `ip route add` : vers
`{n1}` (derrière `rib_a`), vers `{n2}` (derrière `rib_b`), et une route par défaut par `rib_a`, derrière lequel se
trouve `{server}`. Il porte sur son `lo` les réseaux de ses clients, {customers}, du bloc `{summary}` que `rib_a`
route vers lui ; `{unused}` n'est pas encore utilisé. `{n3}`, derrière `rib_b`, est en quarantaine. `rib_r1` fait
tourner FRR, avec une configuration vide.

1. Dans `vtysh` sur `rib_r1` : `show ip route`. Que sont les routes `K` ? Sont-elles dans `show running-config` ?
2. Configurez les trois mêmes routes dans FRR. Sont-elles utilisées (`show ip route`, `ip route`) ? Supprimez les
   routes ajoutées à la main, et regardez de nouveau.
3. Depuis `rib_h1`, faites un ping vers `{unused_host}` et lancez `traceroute -n {unused_host}` : que se
   passe-t-il ? Sur `rib_r1`, une route `blackhole` pour `{summary}` : qu'obtient le ping maintenant ? Et les
   clients ?
4. Sur `rib_r1`, une route `reject` pour `{n3}` : `rib_h1` doit obtenir *Destination Host Unreachable* de la part
   de `rib_r1`. Comparez `show ip route` et `ip route` pour les deux routes nulles.
5. Enregistrez. `rib_h1` doit joindre `{n1_host}`, `{n2_host}` et `{server}`.
""",
    """
**Hint 1.** Section @@ref:static@@ has the lines to type (a next hop, `blackhole`, `reject`), the key
to `show ip route`, and at its end what a route added with `ip route add` does to FRR's.
""": """
**Indice 1.** La section @@ref:static@@ donne les lignes à taper (un prochain saut, `blackhole`,
`reject`), la façon de lire `show ip route` et, à la fin, ce qu'une route ajoutée avec `ip route add`
fait à celle de FRR.
""",
    """
**Hint 2.**

- Type the routes in FRR first and delete the others afterwards, in the shell: zebra replaces each one
  at once. As long as one is left, FRR's route of that prefix stays `S` without `>*`.
- When you have finished, every line of `ip route` with a `via` holds `proto static`: one without it is
  still a route added by hand.
- The `blackhole` route covers the whole block: the networks of the customers, more specific, keep
  answering.
- Test the two null routes from `rib_h1`, not from `rib_r1`, and only one ping at a time.
""": """
**Indice 2.**

- Tapez d'abord les routes dans FRR, puis supprimez les autres dans le shell : zebra remplace chacune
  aussitôt. Tant qu'il en reste une, la route de FRR du même préfixe reste `S` sans `>*`.
- Quand vous avez fini, chaque ligne de `ip route` qui a un `via` contient `proto static` : une ligne
  qui ne l'a pas est encore une route ajoutée à la main.
- La route `blackhole` couvre tout le bloc : les réseaux des clients, plus spécifiques, répondent
  toujours.
- Testez les deux routes nulles depuis `rib_h1`, et non depuis `rib_r1`, un seul ping à la fois.
""",
    """
**Hint 3.** On `rib_r1`, in `vtysh`, after `configure terminal`:

```
ip route {n1} {a}
ip route {n2} {b}
ip route 0.0.0.0/0 {a}
ip route {summary} blackhole
ip route {n3} reject
```

then `end` and `write memory`. In the shell:

```
ip route del {n1} via {a}
ip route del {n2} via {b}
ip route del default via {a}
```
""": """
**Indice 3.** Sur `rib_r1`, dans `vtysh`, après `configure terminal` :

```
ip route {n1} {a}
ip route {n2} {b}
ip route 0.0.0.0/0 {a}
ip route {summary} blackhole
ip route {n3} reject
```

puis `end` et `write memory`. Dans le shell :

```
ip route del {n1} via {a}
ip route del {n2} via {b}
ip route del default via {a}
```
""",
    """
**Solution.** The `K>*` routes are the kernel's: absent from the configuration. FRR's routes of the same
prefixes stay `S` without `>*` (distance 1 against 0) until the kernel routes are deleted. On `rib_r1`:

```
ip route del {n1} via {a}
ip route del {n2} via {b}
ip route del default via {a}
vtysh
configure terminal
 ip route {n1} {a}
 ip route {n2} {b}
 ip route 0.0.0.0/0 {a}
 ip route {summary} blackhole
 ip route {n3} reject
end
write memory
```

Step 3: the request goes back and forth between `rib_r1` (default route) and `rib_a` (the /22) until its TTL
runs out: `Time to live exceeded`, `traceroute` shows the two routers in turn. With the blackhole the ping gets
nothing; the customers' /24 are more specific and still answer. The kernel shows `blackhole {summary} proto
static metric 20` and `unreachable {n3} proto static metric 20`. Grading: `rib_frr_routes` (3: one per route,
FRR's in the kernel), `rib_no_kernel_routes` (2: no route added by hand left, FRR's three there),
`rib_h1_reaches` (2), `rib_blackhole` (2: the route, and the ping of the unused /24 dropped silently),
`rib_reject` (2: the route, and *Destination Host Unreachable* from `{r1}`), `rib_saved` (1: the five routes).
""": """
**Solution.** Les routes `K>*` sont celles du noyau : absentes de la configuration. Les routes de FRR des mêmes
préfixes restent `S` sans `>*` (distance 1 contre 0) jusqu'à ce que les routes du noyau soient supprimées. Sur
`rib_r1` :

```
ip route del {n1} via {a}
ip route del {n2} via {b}
ip route del default via {a}
vtysh
configure terminal
 ip route {n1} {a}
 ip route {n2} {b}
 ip route 0.0.0.0/0 {a}
 ip route {summary} blackhole
 ip route {n3} reject
end
write memory
```

Étape 3 : la requête fait des allers-retours entre `rib_r1` (route par défaut) et `rib_a` (le /22) jusqu'à
l'épuisement de son TTL : `Time to live exceeded`, et `traceroute` montre les deux routeurs tour à tour. Avec le
blackhole, le ping n'obtient rien ; les /24 des clients sont plus spécifiques et répondent toujours. Le noyau
montre `blackhole {summary} proto static metric 20` et `unreachable {n3} proto static metric 20`. Évaluation :
`rib_frr_routes` (3 : une par route, celle de FRR dans le noyau), `rib_no_kernel_routes` (2 : plus aucune route
ajoutée à la main, les trois de FRR présentes), `rib_h1_reaches` (2), `rib_blackhole` (2 : la route, et le ping du
/24 inutilisé jeté en silence), `rib_reject` (2 : la route, et *Destination Host Unreachable* de la part de
`{r1}`), `rib_saved` (1 : les cinq routes).
""",
    "FRR's three routes in the kernel": "les trois routes de FRR dans le noyau",
    "no route added by hand left": "plus aucune route ajoutée à la main",
    "rib_h1 reaches the two networks and the server": "rib_h1 joint les deux réseaux et le serveur",
    "the unused part of the block dropped silently": "la partie inutilisée du bloc jetée en silence",
    "the quarantined network rejected": "le réseau en quarantaine rejeté",
    "the five routes saved in frr.conf": "les cinq routes enregistrées dans frr.conf",
    "Part 3 — Floating static routes (site flt)": "Partie 3 — Routes statiques flottantes (site flt)",
    "Floating static routes (site flt)": "Routes statiques flottantes (site flt)",
    """
Section @@ref:floating@@. `flt_r1` has two providers: `flt_isp1` on its `eth1` (`{u1}`), its main link, and
`flt_isp2` on its `eth2` (`{u2}`), a backup. Both reach the server `flt_srv` (`{srv}`). `flt_h1` is on the LAN
of `flt_r1`.

1. In FRR on `flt_r1`: a default route through `flt_isp1`, and a floating default route through `flt_isp2` at
   the distance **{distance}**. Read `show ip route 0.0.0.0/0`.
2. `flt_h1` pings `{srv}`. Then, on `flt_r1`: `ip link set eth1 down`. Which default route is used now (`show
   ip route`, `ip route`)? `traceroute -n {srv}` from `flt_h1`: which provider is crossed? Why does the ping
   fail all the same? (Through which provider does `flt_srv` answer?)
3. `ip link set eth1 up` on `flt_r1`: which default route now? Compare with a route added by `ip route add`
   (static routing 2).
4. Save the configuration.
""": """
Section @@ref:floating@@. `flt_r1` a deux fournisseurs d'accès : `flt_isp1` sur son `eth1` (`{u1}`), son lien
principal, et `flt_isp2` sur son `eth2` (`{u2}`), un lien de secours. Tous deux joignent le serveur `flt_srv`
(`{srv}`). `flt_h1` est sur le LAN de `flt_r1`.

1. Dans FRR sur `flt_r1` : une route par défaut par `flt_isp1`, et une route par défaut flottante par `flt_isp2`
   à la distance **{distance}**. Lisez `show ip route 0.0.0.0/0`.
2. Lancez un ping de `flt_h1` vers `{srv}`. Puis, sur `flt_r1` : `ip link set eth1 down`. Quelle route par défaut
   est utilisée maintenant (`show ip route`, `ip route`) ? `traceroute -n {srv}` depuis `flt_h1` : quel
   fournisseur d'accès est traversé ? Pourquoi le ping échoue-t-il malgré tout ? (Par quel fournisseur d'accès
   `flt_srv` répond-il ?)
3. `ip link set eth1 up` sur `flt_r1` : quelle route par défaut maintenant ? Comparez avec une route ajoutée par
   `ip route add` (routage statique 2).
4. Enregistrez la configuration.
""",
    """
**Hint 1.** Section @@ref:floating@@ gives the two lines of a primary and of its backup, how
`show ip route` shows the one that waits, and what each router sees when a link goes down.
""": """
**Indice 1.** La section @@ref:floating@@ donne les deux lignes d'une route principale et de sa route de
secours, la façon dont `show ip route` montre celle qui attend, et ce que voit chaque routeur quand un
lien tombe.
""",
    """
**Hint 2.**

- The distance is the last word of the line, after the next hop. Without it both routes have the same
  distance and are used together: two next hops under one `S>*`, not a backup.
- A line typed without its distance is corrected by typing it again with it. A wrong next hop is not:
  that line stays beside the new one until `no ip route` with the same words. Check
  `show running-config`.
- Step 2: the request and the reply do not have to take the same way. `ip route` on `flt_srv` tells
  where the reply goes.
- Before the evaluation, `eth1` is up again and `show ip route 0.0.0.0/0` marks the route through
  `flt_isp1` as `best`.
""": """
**Indice 2.**

- La distance est le dernier mot de la ligne, après le prochain saut. Sans elle, les deux routes ont la
  même distance et sont utilisées ensemble : deux prochains sauts sous un seul `S>*`, et non une route
  de secours.
- Une ligne tapée sans sa distance se corrige en la retapant avec. Un mauvais prochain saut, non : cette
  ligne reste à côté de la nouvelle jusqu'à un `no ip route` avec les mêmes mots. Vérifiez
  `show running-config`.
- Étape 2 : la requête et la réponse ne prennent pas forcément le même chemin. `ip route` sur `flt_srv`
  dit où va la réponse.
- Avant l'évaluation, `eth1` est de nouveau actif et `show ip route 0.0.0.0/0` marque `best` la route
  par `flt_isp1`.
""",
    """
**Hint 3.** On `flt_r1`, in `vtysh`, after `configure terminal`:

```
ip route 0.0.0.0/0 {isp1}
ip route 0.0.0.0/0 {isp2} {distance}
```

then `end` and `write memory`.
""": """
**Indice 3.** Sur `flt_r1`, dans `vtysh`, après `configure terminal` :

```
ip route 0.0.0.0/0 {isp1}
ip route 0.0.0.0/0 {isp2} {distance}
```

puis `end` et `write memory`.
""",
    """
**Solution.** On `flt_r1`:

```
vtysh
configure terminal
 ip route 0.0.0.0/0 {isp1}
 ip route 0.0.0.0/0 {isp2} {distance}
end
write memory
```

Step 2: the route through `eth1` turns `inactive` and zebra installs the backup (`S>* 0.0.0.0/0 [{distance}/0]
via {isp2}`); the traceroute crosses `flt_isp2`, but `flt_srv` answers through `flt_isp1`, which still sends the
replies to its link towards `flt_r1`: the failure is seen by `flt_r1` alone. Step 3: FRR installs the primary
again by itself. Grading: `flt_primary` (3: selected and in the kernel), `flt_backup` (3: waiting at distance
{distance}), `flt_h1_reaches` (2), `flt_saved` (2).
""": """
**Solution.** Sur `flt_r1` :

```
vtysh
configure terminal
 ip route 0.0.0.0/0 {isp1}
 ip route 0.0.0.0/0 {isp2} {distance}
end
write memory
```

Étape 2 : la route par `eth1` devient `inactive` et zebra installe la route de secours (`S>* 0.0.0.0/0 [{distance}/0]
via {isp2}`) ; le traceroute traverse `flt_isp2`, mais `flt_srv` répond par `flt_isp1`, qui envoie toujours les
réponses sur son lien vers `flt_r1` : la panne n'est vue que par `flt_r1`. Étape 3 : FRR réinstalle la principale
de lui-même. Évaluation : `flt_primary` (3 : sélectionnée et dans le noyau), `flt_backup` (3 : en attente à la
distance {distance}), `flt_h1_reaches` (2), `flt_saved` (2).
""",
    "the default route through flt_isp1": "la route par défaut par flt_isp1",
    "the floating default route through flt_isp2": "la route par défaut flottante par flt_isp2",
    "flt_h1 reaches the server": "flt_h1 joint le serveur",
    "both routes saved in frr.conf": "les deux routes enregistrées dans frr.conf",
    "Part 4 — Recursive next hops (site rec)": "Partie 4 — Prochains sauts récursifs (site rec)",
    "Recursive next hops (site rec)": "Prochains sauts récursifs (site rec)",
    """
Section @@ref:recursive@@. `rec_r1` reaches `rec_far` through two routers, `rec_p1` (on its `eth0`) and
`rec_p2` (on its `eth1`). `rec_far` has the loopback address `{loopback}` and two networks, `{n1}` and `{n2}`.
The LAN of `rec_r1` is on its `lo`: `{lan}`.

1. On `rec_r1`, in the shell: `ip route add {n1} via {lo_ip}`. Why does Linux refuse it?
2. In FRR: a route to `{loopback}` through `rec_p1`, and a route to each network of `rec_far` with the next hop
   **`{lo_ip}`**. Read `show ip route`, `ip route` and `show ip nht`.
3. `rec_p1` goes into maintenance: make the route to `{loopback}` go through `rec_p2`, **without touching the
   routes of the two networks**. Check that they follow (`ip route`), and ping `{n1_host}` and `{n2_host}` from
   `rec_r1` (`ping -I {lan_host} …`).
4. Save the configuration.
""": """
Section @@ref:recursive@@. `rec_r1` joint `rec_far` par deux routeurs, `rec_p1` (sur son `eth0`) et `rec_p2` (sur
son `eth1`). `rec_far` a l'adresse de bouclage `{loopback}` et deux réseaux, `{n1}` et `{n2}`. Le LAN de `rec_r1`
est sur son `lo` : `{lan}`.

1. Sur `rec_r1`, dans le shell : `ip route add {n1} via {lo_ip}`. Pourquoi Linux refuse-t-il cette route ?
2. Dans FRR : une route vers `{loopback}` par `rec_p1`, et une route vers chaque réseau de `rec_far` avec le
   prochain saut **`{lo_ip}`**. Lisez `show ip route`, `ip route` et `show ip nht`.
3. `rec_p1` part en maintenance : faites passer la route vers `{loopback}` par `rec_p2`, **sans toucher aux routes
   des deux réseaux**. Vérifiez qu'elles suivent (`ip route`), et faites un ping vers `{n1_host}` et `{n2_host}`
   depuis `rec_r1` (`ping -I {lan_host} …`).
4. Enregistrez la configuration.
""",
    """
**Hint 1.** Section @@ref:recursive@@ starts with the very refusal of step 1, then shows the two kinds
of lines in `show ip route`; `show ip nht` is described after them.
""": """
**Indice 1.** La section @@ref:recursive@@ commence par le refus même de l'étape 1, puis montre les deux
sortes de lignes dans `show ip route` ; `show ip nht` est décrit ensuite.
""",
    """
**Hint 2.**

- Three routes: one to `{loopback}` through a router of the link, and one per network of `rec_far` whose
  next hop is that loopback, not a router of the link.
- A network missing from `show ip route` although it is in `show running-config`: its next hop is not
  resolved. Look at `show ip nht`, then at the route to `{loopback}`.
- Step 3: adding the route through `rec_p2` is not enough, the one through `rec_p1` stays beside it and
  both are used. Remove it with `no ip route`.
- Ping with `-I {lan_host}`: without it the source is the address of the link to `rec_p2`, which
  `rec_p1`, the router of the replies, does not know.
""": """
**Indice 2.**

- Trois routes : une vers `{loopback}` par un routeur du lien, et une par réseau de `rec_far`, dont le
  prochain saut est cette adresse de bouclage et non un routeur du lien.
- Un réseau absent de `show ip route` alors qu'il est dans `show running-config` : son prochain saut
  n'est pas résolu. Regardez `show ip nht`, puis la route vers `{loopback}`.
- Étape 3 : ajouter la route par `rec_p2` ne suffit pas, celle par `rec_p1` reste à côté et les deux
  sont utilisées. Retirez-la avec `no ip route`.
- Faites le ping avec `-I {lan_host}` : sans cela, la source est l'adresse du lien vers `rec_p2`, que
  `rec_p1`, le routeur des réponses, ne connaît pas.
""",
    """
**Hint 3.** On `rec_r1`, in `vtysh`, after `configure terminal`, for step 2:

```
ip route {lo_ip}/32 {p1}
ip route {n1} {lo_ip}
ip route {n2} {lo_ip}
```

and for step 3:

```
no ip route {lo_ip}/32 {p1}
ip route {lo_ip}/32 {p2}
```

then `end` and `write memory`.
""": """
**Indice 3.** Sur `rec_r1`, dans `vtysh`, après `configure terminal`, pour l'étape 2 :

```
ip route {lo_ip}/32 {p1}
ip route {n1} {lo_ip}
ip route {n2} {lo_ip}
```

et pour l'étape 3 :

```
no ip route {lo_ip}/32 {p1}
ip route {lo_ip}/32 {p2}
```

puis `end` et `write memory`.
""",
    """
**Solution.** Linux answers `Error: Nexthop has invalid gateway.`: `{lo_ip}` is on no link of `rec_r1`. On
`rec_r1`:

```
vtysh
configure terminal
 ip route {lo_ip}/32 {p1}
 ip route {n1} {lo_ip}
 ip route {n2} {lo_ip}
end
```

`show ip route` shows `S>  {n1} [1/0] via {lo_ip} (recursive)` and under it `*  via {p1}, eth0`; the kernel
has `{n1} … via {p1} dev eth0 proto static`. Then:

```
vtysh
configure terminal
 no ip route {lo_ip}/32 {p1}
 ip route {lo_ip}/32 {p2}
end
write memory
```

The two networks now go through `{p2}` (`eth1`). Grading: `rec_loopback_route` (3: through `rec_p2`),
`rec_far_routes` (3: both with the next hop `{lo_ip}`), `rec_resolved` (2: in the kernel through `rec_p2`, with
those routes), `rec_reaches` (2), `rec_saved` (2).
""": """
**Solution.** Linux répond `Error: Nexthop has invalid gateway.` : `{lo_ip}` n'est sur aucun lien de `rec_r1`. Sur
`rec_r1` :

```
vtysh
configure terminal
 ip route {lo_ip}/32 {p1}
 ip route {n1} {lo_ip}
 ip route {n2} {lo_ip}
end
```

`show ip route` montre `S>  {n1} [1/0] via {lo_ip} (recursive)` et en dessous `*  via {p1}, eth0` ; le noyau a
`{n1} … via {p1} dev eth0 proto static`. Ensuite :

```
vtysh
configure terminal
 no ip route {lo_ip}/32 {p1}
 ip route {lo_ip}/32 {p2}
end
write memory
```

Les deux réseaux passent maintenant par `{p2}` (`eth1`). Évaluation : `rec_loopback_route` (3 : par `rec_p2`),
`rec_far_routes` (3 : les deux avec le prochain saut `{lo_ip}`), `rec_resolved` (2 : dans le noyau par `rec_p2`,
avec ces routes), `rec_reaches` (2), `rec_saved` (2).
""",
    "the route to the loopback through rec_p2": "la route vers l'adresse de bouclage par rec_p2",
    "the far networks through the loopback": "les réseaux lointains par l'adresse de bouclage",
    "the far networks resolved through rec_p2": "les réseaux lointains résolus par rec_p2",
    "rec_r1 reaches the far networks": "rec_r1 joint les réseaux lointains",
    "the three routes saved in frr.conf": "les trois routes enregistrées dans frr.conf",
    "Part 5 — Equal-cost routes (site ecmp)": "Partie 5 — Routes de même coût (site ecmp)",
    "Equal-cost routes (site ecmp)": "Routes de même coût (site ecmp)",
    """
Section @@ref:ecmp@@. `ecmp_r1` reaches the network `{far}` of the server `ecmp_srv` (`{srv}`) through `ecmp_a`
(on its `eth0`) and through `ecmp_b` (on its `eth1`). Its LAN is on its `lo`: `{lan}`.

1. In FRR on `ecmp_r1`: two routes to `{far}`, one through each router, **with the same distance**. Read `show
   ip route {far}` and `ip route show {far}`.
2. `ip route get {srv} ipproto udp sport N dport 53` for a few values of N: which path does each flow take?
3. Make the kernel spread the flows by their ports, and make that setting permanent (a file of
   `/etc/sysctl.d/`). Look at step 2 again.
4. Save FRR's configuration.
""": """
Section @@ref:ecmp@@. `ecmp_r1` joint le réseau `{far}` du serveur `ecmp_srv` (`{srv}`) par `ecmp_a` (sur son
`eth0`) et par `ecmp_b` (sur son `eth1`). Son LAN est sur son `lo` : `{lan}`.

1. Dans FRR sur `ecmp_r1` : deux routes vers `{far}`, une par chaque routeur, **avec la même distance**. Lisez
   `show ip route {far}` et `ip route show {far}`.
2. `ip route get {srv} ipproto udp sport N dport 53` pour quelques valeurs de N : quel chemin prend chaque flux ?
3. Faites répartir les flux par le noyau selon leurs ports, et rendez ce paramètre permanent (un fichier de
   `/etc/sysctl.d/`). Reprenez l'étape 2.
4. Enregistrez la configuration de FRR.
""",
    """
**Hint 1.** Section @@ref:ecmp@@: what makes two routes be used together, how both tables show them,
the setting that chooses the fields of the hash, and the file that keeps it.
""": """
**Indice 1.** Section @@ref:ecmp@@ : ce qui fait que deux routes sont utilisées ensemble, comment les
deux tables les montrent, le paramètre qui choisit les champs du hachage, et le fichier qui le conserve.
""",
    """
**Hint 2.**

- Two lines with the same prefix and no distance at the end. `ip route show {far}` must give one route
  with two `nexthop` lines: a single `via` means that one of the two is missing or has another distance.
- The setting is one of the kernel, not of FRR: `sysctl` in the shell, not a line of vtysh.
- Two values of N may fall on the same path by chance: try about ten of them before concluding.
- `sysctl -p` followed by the name of your file applies it, and shows at the same time that it is well
  written.
""": """
**Indice 2.**

- Deux lignes de même préfixe, sans distance à la fin. `ip route show {far}` doit donner une seule route
  avec deux lignes `nexthop` : un seul `via` veut dire que l'une des deux manque ou a une autre
  distance.
- Le paramètre est celui du noyau, pas de FRR : `sysctl` dans le shell, et non une ligne de vtysh.
- Deux valeurs de N peuvent tomber sur le même chemin par hasard : essayez-en une dizaine avant de
  conclure.
- `sysctl -p` suivi du nom de votre fichier l'applique, et montre en même temps qu'il est bien écrit.
""",
    """
**Hint 3.** On `ecmp_r1`, in `vtysh`, after `configure terminal`:

```
ip route {far} {a}
ip route {far} {b}
```

then `end` and `write memory`. In `/etc/sysctl.d/90-ecmp.conf`:

```
{sysctl} = 1
```

then, in the shell, `sysctl -p /etc/sysctl.d/90-ecmp.conf`.
""": """
**Indice 3.** Sur `ecmp_r1`, dans `vtysh`, après `configure terminal` :

```
ip route {far} {a}
ip route {far} {b}
```

puis `end` et `write memory`. Dans `/etc/sysctl.d/90-ecmp.conf` :

```
{sysctl} = 1
```

puis, dans le shell, `sysctl -p /etc/sysctl.d/90-ecmp.conf`.
""",
    """
**Solution.** On `ecmp_r1`:

```
vtysh
configure terminal
 ip route {far} {a}
 ip route {far} {b}
end
write memory
exit
sysctl -w {sysctl}=1
echo '{sysctl} = 1' > /etc/sysctl.d/90-ecmp.conf
```

`ip route show {far}` gives one route with two `nexthop` lines. With the policy 0 every flow of step 2 takes
the same path (the addresses do not change); with 1 they spread over both. Grading: `ecmp_routes` (2: the same
distance), `ecmp_multipath` (3: one kernel route through both), `ecmp_hash_policy` (2), `ecmp_hash_saved` (1),
`ecmp_flows` (2: {flows} flows of `ip route get` use both next hops), `ecmp_saved` (2).
""": """
**Solution.** Sur `ecmp_r1` :

```
vtysh
configure terminal
 ip route {far} {a}
 ip route {far} {b}
end
write memory
exit
sysctl -w {sysctl}=1
echo '{sysctl} = 1' > /etc/sysctl.d/90-ecmp.conf
```

`ip route show {far}` donne une seule route avec deux lignes `nexthop`. Avec la politique 0, tous les flux de
l'étape 2 prennent le même chemin (les adresses ne changent pas) ; avec 1, ils se répartissent sur les deux.
Évaluation : `ecmp_routes` (2 : la même distance), `ecmp_multipath` (3 : une route du noyau par les deux),
`ecmp_hash_policy` (2), `ecmp_hash_saved` (1), `ecmp_flows` (2 : {flows} flux de `ip route get` utilisent les deux
prochains sauts), `ecmp_saved` (2).
""",
    "two routes of the same distance": "deux routes de même distance",
    "a multipath route in the kernel": "une route multipath dans le noyau",
    "the flows hashed with their ports": "les flux hachés avec leurs ports",
    "the hash policy in /etc/sysctl.d": "la politique de hachage dans /etc/sysctl.d",
    "the flows spread over both paths": "les flux répartis sur les deux chemins",
    "Part 6 — Static routes tracked by BFD (site bfd)": "Partie 6 — Routes statiques suivies par BFD (site bfd)",
    "Static routes tracked by BFD (site bfd)": "Routes statiques suivies par BFD (site bfd)",
    """
Sections @@ref:bfd@@ and @@ref:floating@@. `bfd_r1` and `bfd_r2` are linked twice: through the operator
`bfd_carrier` (a Linux bridge: the primary path, `{c}`) and through the slow link `bfd_b12` (`{b}`, 20 ms each
way). `bfd_r1` holds `{lan1}` and `bfd_r2` `{lan2}`, each on its `lo`. Both run FRR, with `bfdd`.

1. On both routers, a BFD profile with the intervals **{interval} ms** (receive and transmit) and the
   multiplier **{mult}**.
2. On both routers: a static route to the other network through the carrier, tracked by BFD with that profile,
   and a backup route of the same prefix through `bfd_b12` with a higher distance. `show bfd peers`: the session
   and its timers; `show ip route`.
3. Ping every 0.1 s from `bfd_r1` (`ping -i 0.1 -I {lan1_host} {lan2_host}`) and cut the carrier (`ip link set
   eth1 down` on `bfd_carrier`) for a few seconds: how many replies are lost, and how slow are the others? Put
   the carrier back: the primary route returns.
4. Save the configuration of both routers.

The evaluation copies your running configurations onto a hidden copy of the site and cuts its carrier for {cut} s
during a series of {count} pings: at most {lost} may be lost.
""": """
Sections @@ref:bfd@@ et @@ref:floating@@. `bfd_r1` et `bfd_r2` sont reliés deux fois : par l'opérateur
`bfd_carrier` (un pont Linux : le chemin principal, `{c}`) et par le lien lent `bfd_b12` (`{b}`, 20 ms dans chaque
sens). `bfd_r1` porte `{lan1}` et `bfd_r2` `{lan2}`, chacun sur son `lo`. Les deux font tourner FRR, avec `bfdd`.

1. Sur les deux routeurs, un profil BFD avec les intervalles **{interval} ms** (réception et émission) et le
   multiplicateur **{mult}**.
2. Sur les deux routeurs : une route statique vers le réseau d'en face par l'opérateur, suivie par BFD avec ce
   profil, et une route de secours du même préfixe par `bfd_b12` avec une distance plus grande. `show bfd peers` :
   la session et ses temporisateurs ; `show ip route`.
3. Lancez un ping toutes les 0,1 s depuis `bfd_r1` (`ping -i 0.1 -I {lan1_host} {lan2_host}`) et coupez
   l'opérateur (`ip link set eth1 down` sur `bfd_carrier`) pendant quelques secondes : combien de réponses sont
   perdues, et quel est le temps de réponse des autres ? Remettez l'opérateur en service : la route principale revient.
4. Enregistrez la configuration des deux routeurs.

L'évaluation copie vos configurations courantes sur une copie cachée du site et coupe son opérateur {cut} s durant
une série de {count} pings : au plus {lost} peuvent être perdus.
""",
    """
**Hint 1.** The example of section @@ref:bfd@@ is this very configuration, with other values: the
profile, the route that uses it, the backup. The values of your instance are in the question.
""": """
**Indice 1.** L'exemple de la section @@ref:bfd@@ est cette configuration même, avec d'autres valeurs :
le profil, la route qui l'utilise, la route de secours. Les valeurs de votre instance sont dans la
question.
""",
    """
**Hint 2.**

- A session needs both ends: as long as only one router has its route with `bfd`, `show bfd peers` shows
  `Status: down`. Configure both before looking for a fault.
- `show bfd peers` must list your intervals and your multiplier. The default ones (300 ms, 3) mean that
  the route does not use the profile: another name, or `bfd` without `profile`.
- On each router, both routes have the prefix of the network **opposite**; the next hop of the primary
  is the address of the other router on the carrier's side, that of the backup its address on `bfd_b12`.
- `show ip route` must mark the primary `>*` and leave the backup waiting; after the cut, set `eth1` of
  `bfd_carrier` up again and wait for the session to come back.
""": """
**Indice 2.**

- Une session a besoin de ses deux extrémités : tant qu'un seul routeur a sa route avec `bfd`,
  `show bfd peers` affiche `Status: down`. Configurez les deux avant de chercher une panne.
- `show bfd peers` doit donner vos intervalles et votre multiplicateur. Ceux par défaut (300 ms, 3)
  veulent dire que la route n'utilise pas le profil : un autre nom, ou `bfd` sans `profile`.
- Sur chaque routeur, les deux routes ont le préfixe du réseau **d'en face** ; le prochain saut de la
  route principale est l'adresse de l'autre routeur du côté de l'opérateur, celui de la route de secours
  son adresse sur `bfd_b12`.
- `show ip route` doit marquer `>*` la route principale et laisser l'autre en attente ; après la
  coupure, réactivez `eth1` de `bfd_carrier` et attendez que la session revienne.
""",
    """
**Hint 3.** On `bfd_r1`, in `vtysh`, after `configure terminal`:

```
bfd
 profile {profile}
  receive-interval {interval}
  transmit-interval {interval}
  detect-multiplier {mult}
 exit
exit
ip route {lan2} {r2c} bfd profile {profile}
ip route {lan2} {r2b} {distance}
```

then `end` and `write memory`. On `bfd_r2`, the same with its own routes:

```
bfd
 profile {profile}
  receive-interval {interval}
  transmit-interval {interval}
  detect-multiplier {mult}
 exit
exit
ip route {lan1} {r1c} bfd profile {profile}
ip route {lan1} {r1b} {distance}
```

then `end` and `write memory`.
""": """
**Indice 3.** Sur `bfd_r1`, dans `vtysh`, après `configure terminal` :

```
bfd
 profile {profile}
  receive-interval {interval}
  transmit-interval {interval}
  detect-multiplier {mult}
 exit
exit
ip route {lan2} {r2c} bfd profile {profile}
ip route {lan2} {r2b} {distance}
```

puis `end` et `write memory`. Sur `bfd_r2`, la même chose avec ses propres routes :

```
bfd
 profile {profile}
  receive-interval {interval}
  transmit-interval {interval}
  detect-multiplier {mult}
 exit
exit
ip route {lan1} {r1c} bfd profile {profile}
ip route {lan1} {r1b} {distance}
```

puis `end` et `write memory`.
""",
    """
**Solution.** On `bfd_r1` (on `bfd_r2` the same with `{lan1}`, `{r1c}` and `{r1b}`):

```
vtysh
configure terminal
 bfd
  profile {profile}
   receive-interval {interval}
   transmit-interval {interval}
   detect-multiplier {mult}
  exit
 exit
 ip route {lan2} {r2c} bfd profile {profile}
 ip route {lan2} {r2b} {distance}
end
write memory
```

A cut of {cut} s loses a few replies (3 of 90 at 100 ms × 3, 9 at 200 ms × 5), then the backup answers in about
40 ms; without BFD the whole cut is lost (39 of 90). Grading: `bfd_sessions_up` (2), `bfd_floating_routes` (3:
the primary selected, the backup at a higher distance, on both routers), `bfd_timers` (3: the intervals and the
multiplier of both sessions), `bfd_saved` (2: both routes in `/etc/frr/frr.conf` of both routers, with the
profile of the running configuration),
`bfd_failover` (6: on the hidden copy, at most {lost} lost and at least {slow} replies through the backup).
""": """
**Solution.** Sur `bfd_r1` (sur `bfd_r2`, la même chose avec `{lan1}`, `{r1c}` et `{r1b}`) :

```
vtysh
configure terminal
 bfd
  profile {profile}
   receive-interval {interval}
   transmit-interval {interval}
   detect-multiplier {mult}
  exit
 exit
 ip route {lan2} {r2c} bfd profile {profile}
 ip route {lan2} {r2b} {distance}
end
write memory
```

Une coupure de {cut} s fait perdre quelques réponses (3 sur 90 à 100 ms × 3, 9 à 200 ms × 5), puis les réponses
reviennent par la route de secours en 40 ms environ ; sans BFD, toute la durée de la coupure est perdue (39 sur
90). Évaluation : `bfd_sessions_up` (2), `bfd_floating_routes` (3 : la principale sélectionnée, la route de
secours à une distance plus grande, sur les deux routeurs), `bfd_timers` (3 : les intervalles et le multiplicateur
des deux sessions), `bfd_saved` (2 : les deux routes dans `/etc/frr/frr.conf` des deux routeurs, avec le profil de
la configuration courante), `bfd_failover`
(6 : sur la copie cachée, au plus {lost} réponses perdues et au moins {slow} réponses par la route de secours).
""",
    "the BFD session is up on both routers": "la session BFD est active sur les deux routeurs",
    "a primary route and a floating backup on both routers": "une route principale et une route de secours flottante sur les deux routeurs",
    "the timers of the sessions": "les temporisateurs des sessions",
    "the routes saved in /etc/frr/frr.conf": "les routes enregistrées dans /etc/frr/frr.conf",
    "the backup takes over within a second": "la route de secours prend le relais en moins d'une seconde",
    "Part 7 — Saving, restarting, reloading (site cfg)": "Partie 7 — Enregistrer, redémarrer, recharger (site cfg)",
    "Saving, restarting, reloading (site cfg)": "Enregistrer, redémarrer, recharger (site cfg)",
    """
Section @@ref:save@@. `cfg_r1` runs FRR; `cfg_x` (`{x}`) holds the networks `{a}` and `{b}`. The LAN of
`cfg_r1` is on its `lo`: `{lan}`.

1. In `vtysh` on `cfg_r1`: a route to `{a}` through `cfg_x`, then `write memory`. Which files are written?
   (`ls -l /etc/frr`.) Then `systemctl restart frr`: where is the route?
2. Make vtysh save the integrated configuration, for good. Then the route to `{a}` again, `write memory`, and
   remove the files the first `write memory` wrote.
3. Without vtysh: add the route to `{b}` through `cfg_x` to `/etc/frr/frr.conf` with an editor, look at what
   `/usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf` would change, then apply it with `systemctl reload frr`.
   Check `show running-config` and `ip route`.
""": """
Section @@ref:save@@. `cfg_r1` fait tourner FRR ; `cfg_x` (`{x}`) porte les réseaux `{a}` et `{b}`. Le LAN de
`cfg_r1` est sur son `lo` : `{lan}`.

1. Dans `vtysh` sur `cfg_r1` : une route vers `{a}` par `cfg_x`, puis `write memory`. Quels fichiers sont
   écrits ? (`ls -l /etc/frr`.) Puis `systemctl restart frr` : où est passée la route ?
2. Faites enregistrer par vtysh la configuration intégrée, pour de bon. Puis de nouveau la route vers `{a}`,
   `write memory`, et supprimez les fichiers que le premier `write memory` a écrits.
3. Sans vtysh : ajoutez la route vers `{b}` par `cfg_x` à `/etc/frr/frr.conf` avec un éditeur, regardez ce que
   `/usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf` changerait, puis appliquez-la avec
   `systemctl reload frr`. Vérifiez `show running-config` et `ip route`.
""",
    """
**Hint 1.** All three steps are in section @@ref:save@@: where `write memory` writes with and without
the integrated configuration, the file where that choice is kept, and what `systemctl reload frr` does
with a `frr.conf` edited by hand.
""": """
**Indice 1.** Les trois étapes sont dans la section @@ref:save@@ : où `write memory` écrit avec et sans
la configuration intégrée, le fichier où ce choix est conservé, et ce que `systemctl reload frr` fait
d'un `frr.conf` modifié à la main.
""",
    """
**Hint 2.**

- Read what `write memory` prints: `Configuration saved to /etc/frr/zebra.conf` is the form to leave
  behind, `Integrated configuration saved to /etc/frr/frr.conf` the one to obtain.
- In `/etc/frr/vtysh.conf`, the line of the integrated configuration replaces the one that starts with
  `no`. Then leave vtysh and open it again: it reads this file when it starts.
- The restart of step 1 has lost the route to the first network: type it again before `write memory`.
- `frr-reload.py --test` must list your new route alone under `Lines To Add`. A `no ip route …` there is
  a route that runs but is missing from the file: the reload would remove it.
""": """
**Indice 2.**

- Lisez ce qu'affiche `write memory` : `Configuration saved to /etc/frr/zebra.conf` est la forme à
  abandonner, `Integrated configuration saved to /etc/frr/frr.conf` celle à obtenir.
- Dans `/etc/frr/vtysh.conf`, la ligne de la configuration intégrée remplace celle qui commence par
  `no`. Quittez ensuite vtysh et ouvrez-le de nouveau : il lit ce fichier à son démarrage.
- Le redémarrage de l'étape 1 a fait perdre la route vers le premier réseau : retapez-la avant
  `write memory`.
- `frr-reload.py --test` doit lister votre nouvelle route, seule, sous `Lines To Add`. Un
  `no ip route …` à cet endroit est une route active mais absente du fichier : le rechargement la
  retirerait.
""",
    """
**Hint 3.** On `cfg_r1`, in the shell:

```
echo '{integrated}' > /etc/frr/vtysh.conf
rm -f {files}
```

in `vtysh`, after `configure terminal`:

```
ip route {a} {x}
```

then `end` and `write memory`. In `/etc/frr/frr.conf`, under the route to `{a}`:

```
ip route {b} {x}
```

then `systemctl reload frr`.
""": """
**Indice 3.** Sur `cfg_r1`, dans le shell :

```
echo '{integrated}' > /etc/frr/vtysh.conf
rm -f {files}
```

dans `vtysh`, après `configure terminal` :

```
ip route {a} {x}
```

puis `end` et `write memory`. Dans `/etc/frr/frr.conf`, sous la route vers `{a}` :

```
ip route {b} {x}
```

puis `systemctl reload frr`.
""",
    """
**Solution.** Step 1: `write memory` prints `Can't save to configuration file, using vtysh.` and writes
`zebra.conf` and `staticd.conf`; `frr.conf` is unchanged, so the route is gone after the restart. On `cfg_r1`:

```
echo 'service integrated-vtysh-config' > /etc/frr/vtysh.conf
vtysh -c 'configure terminal' -c 'ip route {a} {x}' -c 'end' -c 'write memory'
rm -f /etc/frr/zebra.conf /etc/frr/staticd.conf /etc/frr/mgmtd.conf /etc/frr/bfdd.conf
```

Then the line `ip route {b} {x}` added to `/etc/frr/frr.conf` (under the route to `{a}`),
`/usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf` lists it under *Lines To Add*, and `systemctl reload frr`
applies it without restarting the daemons. Grading: `cfg_integrated` (2: `/etc/frr/vtysh.conf`), `cfg_route_a` (2: running and saved),
`cfg_route_b` (2: running and saved), `cfg_kernel` (2: both in the kernel), `cfg_no_split_files` (2).
""": """
**Solution.** Étape 1 : `write memory` affiche `Can't save to configuration file, using vtysh.` et écrit
`zebra.conf` et `staticd.conf` ; `frr.conf` est inchangé, si bien que la route a disparu après le redémarrage. Sur
`cfg_r1` :

```
echo 'service integrated-vtysh-config' > /etc/frr/vtysh.conf
vtysh -c 'configure terminal' -c 'ip route {a} {x}' -c 'end' -c 'write memory'
rm -f /etc/frr/zebra.conf /etc/frr/staticd.conf /etc/frr/mgmtd.conf /etc/frr/bfdd.conf
```

Ensuite, une fois la ligne `ip route {b} {x}` ajoutée à `/etc/frr/frr.conf` (sous la route vers `{a}`),
`/usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf` la liste sous *Lines To Add*, et `systemctl reload frr`
l'applique sans redémarrer les démons. Évaluation : `cfg_integrated` (2 : `/etc/frr/vtysh.conf`), `cfg_route_a`
(2 : en vigueur et enregistrée), `cfg_route_b` (2 : en vigueur et enregistrée), `cfg_kernel` (2 : les deux dans le
noyau), `cfg_no_split_files` (2).
""",
    "the integrated configuration for good": "la configuration intégrée, pour de bon",
    "the route typed in vtysh, running and saved": "la route tapée dans vtysh, en vigueur et enregistrée",
    "the route added to frr.conf, running and saved": "la route ajoutée à frr.conf, en vigueur et enregistrée",
    "both routes in the kernel": "les deux routes dans le noyau",
    "no file of a daemon left in /etc/frr": "plus aucun fichier de démon dans /etc/frr",
    "Part 8 — Troubleshooting with vtysh (site fix)": "Partie 8 — Dépannage avec vtysh (site fix)",
    "Troubleshooting with vtysh (site fix)": "Dépannage avec vtysh (site fix)",
    """
Section @@ref:fix@@. `fix_h1` — `fix_r1` — `fix_r2` (with `fix_h2`) — `fix_r3` — `fix_h3`: every host must
ping the two others. The three routers run FRR, and somebody configured them; **six faults** keep the site
from working: a router that does not forward, an interface shut down, a route whose next hop resolves
nowhere, a route added by hand that hides FRR's route, a route bound to the wrong interface, and a forgotten
null route.

Find and fix each fault on the router that holds it, **in FRR** (but the route added by hand, which is not
FRR's), and save the configuration of the three routers. Use the method of section @@ref:fix@@: the
configuration, zebra's table, the kernel, then the packets.
""": """
Section @@ref:fix@@. `fix_h1` — `fix_r1` — `fix_r2` (avec `fix_h2`) — `fix_r3` — `fix_h3` : chaque hôte doit
joindre les deux autres par ping. Les trois routeurs font tourner FRR, et quelqu'un les a configurés ; **six
pannes** empêchent le site de fonctionner : un routeur qui ne retransmet pas les paquets, une interface désactivée,
une route dont le prochain saut ne se résout par aucune route, une route ajoutée à la main qui masque la route de
FRR, une route liée à la mauvaise interface, et une route nulle oubliée.

Trouvez et corrigez chaque panne sur le routeur qui la porte, **dans FRR** (sauf la route ajoutée à la main, qui
n'est pas une route de FRR), et enregistrez la configuration des trois routeurs. Suivez la méthode de la section
@@ref:fix@@ : la configuration, la table de zebra, le noyau, puis les paquets.
""",
    """
**Hint 1.** Section @@ref:fix@@ says what to read, in which order; the letters and marks of
`show ip route` (`K`, `S`, `>*`, `inactive`) are explained in section @@ref:static@@. The interfaces of
each router and their addresses are in the addressing plan of the question "How the lab works".
""": """
**Indice 1.** La section @@ref:fix@@ dit quoi lire, et dans quel ordre ; les lettres et les marques de
`show ip route` (`K`, `S`, `>*`, `inactive`) sont expliquées dans la section @@ref:static@@. Les
interfaces de chaque routeur et leurs adresses sont dans le plan d'adressage de la question
« Fonctionnement du TP ».
""",
    """
**Hint 2.**

- Read `show running-config` on the three routers first: a line that turns something off, a route that
  drops packets, and for each `ip route` line: is the next hop on a link of this router, and on the
  interface the line names?
- Then compare with `show ip route`. A route of the configuration that is not listed: its next hop
  resolves nowhere (`show ip nht`), or the interface it names is down. An `S` without `>*` beside a
  `K>*` of the same prefix: a route added by hand hides it, and only `ip route del` in the shell removes
  that one.
- If an interface is shut down, bring it up before judging the routes that go through it.
- To correct a route, type the old line after `no`, word for word, then the new one: with another next
  hop or another interface, the new one does not replace the old one. Finish with `write memory` on the
  three routers.
""": """
**Indice 2.**

- Lisez d'abord `show running-config` sur les trois routeurs : une ligne qui désactive quelque chose,
  une route qui jette les paquets, et pour chaque ligne `ip route` : le prochain saut est-il sur un lien
  de ce routeur, et sur l'interface que nomme la ligne ?
- Comparez ensuite avec `show ip route`. Une route de la configuration qui n'est pas listée : son
  prochain saut n'est résolu par aucune route (`show ip nht`), ou l'interface qu'elle nomme est
  désactivée. Un `S` sans `>*` à côté d'un `K>*` du même préfixe : une route ajoutée à la main la
  masque, et seul `ip route del` dans le shell retire celle-là.
- Réactivez une interface désactivée avant de juger les routes qui passent par elle.
- Pour corriger une route, tapez l'ancienne ligne après `no`, mot pour mot, puis la nouvelle : avec un
  autre prochain saut ou une autre interface, la nouvelle ne remplace pas l'ancienne. Terminez par
  `write memory` sur les trois routeurs.
""",
    """
**Hint 3.** On `fix_r1`, in `vtysh`, after `configure terminal`:

```
no ip route {lan3} {r3_l23}
ip route {lan3} {r2_l12}
```

On `fix_r2`, in the shell:

```
ip route del {lan1} via {bad}
```

and in `vtysh`, after `configure terminal`:

```
ip forwarding
no ip route {h3}/32 Null0
```

On `fix_r3`, in `vtysh`, after `configure terminal`:

```
interface eth0
 no shutdown
exit
no ip route {lan1} {r2_l23} eth0
ip route {lan1} {r2_l23}
```

On each of the three routers, `end` and `write memory`.
""": """
**Indice 3.** Sur `fix_r1`, dans `vtysh`, après `configure terminal` :

```
no ip route {lan3} {r3_l23}
ip route {lan3} {r2_l12}
```

Sur `fix_r2`, dans le shell :

```
ip route del {lan1} via {bad}
```

et dans `vtysh`, après `configure terminal` :

```
ip forwarding
no ip route {h3}/32 Null0
```

Sur `fix_r3`, dans `vtysh`, après `configure terminal` :

```
interface eth0
 no shutdown
exit
no ip route {lan1} {r2_l23} eth0
ip route {lan1} {r2_l23}
```

Sur chacun des trois routeurs, `end` et `write memory`.
""",
    """
**Solution.** The six faults and their fix:

1. `fix_r2` does not forward: `no ip forwarding` in its configuration: `ip forwarding` in vtysh;
2. `fix_r3` has `eth0` (towards `fix_h3`) shut down: `interface eth0`, `no shutdown`;
3. `fix_r1` sends `{lan3}` to `{r3_l23}`, which is on no link of `fix_r1`: the route resolves nowhere, absent
   from `show ip route` (`show ip nht`: `unresolved`): `no ip route {lan3} {r3_l23}`, `ip route {lan3} {r2_l12}`;
4. `fix_r2` has a route added by hand, `{lan1} via {bad}` (nobody), which hides FRR's route (`K>*` against `S`):
   `ip route del {lan1} via {bad}` in the shell;
5. `fix_r3` has `ip route {lan1} {r2_l23} eth0`, but `{r2_l23}` is on `eth1`: `inactive` once `eth0` is up (while
   `eth0` is shut down the route is not even listed). `no ip route {lan1} {r2_l23} eth0`, `ip route {lan1}
   {r2_l23}`;
6. `fix_r2` drops `fix_h3` silently: `no ip route {h3}/32 Null0`.

Then `write memory` on the three routers. Grading: one element of 2 points per fault (`fix_forwarding`,
`fix_shutdown`, `fix_r1_next_hop`, `fix_kernel_route`, `fix_r3_interface`, `fix_null_route`), each fixed in the
running state and in `frr.conf` (the routes of `fix_r1` / `fix_r3`: the running ones saved), and `fix_pings`
(6: one point per host pinging another, none while one of the three routers has a route that you added with
`ip route add`; the given one of `fix_r2` does not count here).
""": """
**Solution.** Les six pannes et leur correction :

1. `fix_r2` ne retransmet pas les paquets : `no ip forwarding` dans sa configuration : `ip forwarding` dans vtysh ;
2. `fix_r3` a son interface `eth0` (vers `fix_h3`) désactivée : `interface eth0`, `no shutdown` ;
3. `fix_r1` envoie `{lan3}` vers `{r3_l23}`, qui n'est sur aucun lien de `fix_r1` : la route ne se résout par
   aucune route, elle est absente de `show ip route` (`show ip nht` : `unresolved`) : `no ip route {lan3} {r3_l23}`,
   `ip route {lan3} {r2_l12}` ;
4. `fix_r2` a une route ajoutée à la main, `{lan1} via {bad}` (une adresse que personne ne porte), qui masque la
   route de FRR (`K>*` contre `S`) : `ip route del {lan1} via {bad}` dans le shell ;
5. `fix_r3` a `ip route {lan1} {r2_l23} eth0`, mais `{r2_l23}` est sur `eth1` : la route est `inactive` une fois
   `eth0` réactivée (tant que `eth0` est désactivée, elle n'est même pas listée). `no ip route {lan1} {r2_l23}
   eth0`, `ip route {lan1} {r2_l23}` ;
6. `fix_r2` jette en silence les paquets vers `fix_h3` : `no ip route {h3}/32 Null0`.

Puis `write memory` sur les trois routeurs. Évaluation : un élément de 2 points par panne (`fix_forwarding`,
`fix_shutdown`, `fix_r1_next_hop`, `fix_kernel_route`, `fix_r3_interface`, `fix_null_route`), chacune corrigée
dans l'état en vigueur et dans `frr.conf` (pour les routes de `fix_r1` / `fix_r3` : celles en vigueur,
enregistrées), et `fix_pings` (6 : un point par hôte qui joint un autre hôte par ping, aucun tant que l'un des
trois routeurs a une route que vous avez ajoutée avec `ip route add` ; celle de `fix_r2`, donnée, ne compte pas ici).
""",
    "fix_r2 forwards, saved": "fix_r2 retransmet les paquets, correction enregistrée",
    "fix_r3's eth0 up, saved": "eth0 de fix_r3 active, correction enregistrée",
    "fix_r1's route to lan3, saved": "la route de fix_r1 vers lan3, enregistrée",
    "no route added by hand on fix_r2": "plus de route ajoutée à la main sur fix_r2",
    "fix_r3's route back to lan1, saved": "la route retour de fix_r3 vers lan1, enregistrée",
    "no null route for fix_h3 on fix_r2, saved": "plus de route nulle pour fix_h3 sur fix_r2, correction enregistrée",
    "the three hosts reach each other": "les trois hôtes se joignent",
}}
