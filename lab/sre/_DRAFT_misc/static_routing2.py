"""Static routing 2: what comes after the first static routing lab (``lab/sre/static_routing.py``).

Eight small sites, one per part, each a separate network: a student who completes a part gets all its points,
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

Points: 10 + 10 + 12 + 10 + 14 + 10 + 14 + 20 = 100, no bonus.  States: ``initial``; ``solve_part1`` …
``solve_part8``, each the reference solution of its site alone; ``final``, all of them.  FRR, vtysh and BFD
(the bonus of this lab until 2026-12-16) are the subject of ``static_routing3.py``.
Every question ends with its solution, shown to the instructor only.  The facts the texts rely on were
measured on both engines (Podman, Kathara / Docker) on 2026-12-12.

Texts in English (``tr()``), their French in ``_TRANSLATIONS['fr']``; identifiers in English.
"""
import random
from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network
from typing import Dict, List

from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from net_config import REMOUNT_PROC_SYS_CMD, set_ip_forward
from policy_routing import MAIN_TABLE, get_route_tables
from server_echo_helpers import get_http_echo, install_echo_server
from static_routes import (
    exact_cover, get_addresses, get_interfaces_routes, get_route_get, get_sysctl_files, get_sysctls, minimal_cover,
    null_routes, route_gateways, route_metric, route_prefix, routes_for, routes_via, stanza_has_route, static_routes,
)
from tcp import netem_cmd
from traceroute import parse_ping

default_language = "en"
tr = make_tr(default_language)

title = tr("Static routing 2: prefixes, summaries, null routes, backup routes and troubleshooting",
           fr="Routage statique 2 : préfixes, résumés de routes, routes nulles, routes de secours et dépannage")
lab_version = "1.1"

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 120
eval_before_exit = True
# the export replays `initial`: it would give away the faults of part 8
export_kathara_project = False

# The sites in the order of the parts: code -> part.  Site k has the block
# 10.<base + k>.0.0/16; the third octet of an address tells its network in the site.
SITES = {'lpm': 1, 'sum': 2, 'null': 3, 'p2p': 4, 'lan': 5, 'src': 6, 'bak': 7, 'fix': 8}
SITE_COLORS = {'lpm': 'lightblue', 'sum': 'khaki', 'null': 'palegreen', 'p2p': 'lightpink', 'lan': 'plum',
               'src': 'lightsalmon', 'bak': 'lightcyan', 'fix': 'wheat'}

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
}
CARRIERS = ('bak_carrier',)
CARRIER_LINKS = ('bak_c1', 'bak_c2')
ROUTERS = ('lpm_r1', 'lpm_a', 'lpm_b', 'sum_r1', 'sum_r2', 'sum_r3', 'null_r1', 'null_r2', 'p2p_r1', 'p2p_r2',
           'p2p_r3', 'lan_r1', 'lan_r2', 'src_r1', 'src_r2', 'bak_r1', 'bak_r2', 'fix_r1', 'fix_r2', 'fix_r3')
# Machines students never open: the appliance of part 5 (graded from its own shell).
NO_TERMINAL = ('lan_dev',)
# The routers each part asks to configure (the other machines are given).
TO_CONFIGURE = {
    'lpm': ('lpm_r1',), 'sum': ('sum_r1',), 'null': ('null_r1', 'null_r2'), 'p2p': ('p2p_r1', 'p2p_r2', 'p2p_r3'),
    'lan': ('lan_h1', 'lan_r1'), 'src': ('src_r1', 'src_r2'), 'bak': ('bak_r1', 'bak_r2'),
    'fix': ('fix_h1', 'fix_r1', 'fix_r2', 'fix_h2', 'fix_r3', 'fix_h3'),
}

BACKUP_DELAY_MS = 20                 # netem delay at each end of the backup link of bak: about 40 ms RTT
LPM_OTHER_OCTET = 200                # an address of the lpm /16 outside its networks: 10.x.200.1
SUM_SIZE = 6                         # the /24 networks behind sum_r2 (a /22 and a /23)
FIX_BAD_GATEWAY_HOST = 9             # fix_r1's route to lan3 goes to 10.x.12.9: nobody
FIX_BAD_DEFAULT_HOST = 254           # fix_h1's default route goes to 10.x.1.254: nobody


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
    m: {'color': SITE_COLORS[site_of(m)], **({'allow_connection': False} if m in NO_TERMINAL else {})}
    for m in IFACES
}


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
    [line, ...]}``).  It reads ``/etc/network/interfaces.d/`` as Debian's own file does, so that a stanza moved
    there is applied by ``ifup``; first, because a line added at the end of the file, after a ``source``, would
    belong to no stanza and ``ifup`` would refuse the whole file."""
    lines = ["source /etc/network/interfaces.d/*", "", "auto lo", "iface lo inet loopback", ""]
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
    # lpm_far, lan_lan (more machines) and src_lan (one).  The links of the carrier are hubs drawn as cables:
    # a cut there stands for a failure beyond the router's own link, which the router must not see
    _network_specs = {
        **{net: {'mode': 'cable-hub' if net in CARRIER_LINKS else 'cable'} for net in _TOPOLOGY
           if net not in ('lpm_far', 'lan_lan', 'src_lan')},
        'bak_b12': {'mode': 'cable', 'color': 'orange'},
    }
    # Interface numbers follow IFACES (ethN = position in the list).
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

Packets leave with the router's own address (`ip route get` shows it after `src`), and ARP works as on
any link: the neighbour answers it even without a route back, but its replies to your pings come only
once it has one (its own /32 route or `onlink`).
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
of `/etc/sysctl.d/` ending in `.conf`, one `name = value` per line (Debian 13 no longer reads
`/etc/sysctl.conf` at boot); `sysctl -p <file>` or `sysctl --system` applies it at once.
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
   `net.ipv4.conf.<interface>.ignore_routes_with_linkdown=1` (or the same setting on `all`).
3. **A failure further away** (the neighbour or the operator's network between them stops): the
   interface stays `UP`, the route does not move, `ip route get` still chooses the primary. The
   neighbour's entry in `ip neigh` turns from `REACHABLE` to `STALE`, then `INCOMPLETE` and `FAILED`
   once its ARP requests go unanswered, and the pings of the hosts get `Destination Host Unreachable`
   from the router; but **static routing never fails over**. Detecting such a failure needs a
   protocol: a routing protocol, or BFD (*Bidirectional Forwarding Detection*), which the lab *Static
   routing 3* sets up with FRR.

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

A router limits the ICMP errors it sends to one host for refused packets (about one per second): right
after a `traceroute`, or while another `ping` is running, an error you expect may be missing. Stop the
other pings, and ping again a few seconds later before concluding.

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

    def _addresses(self, m: str) -> List[str]:
        """The ``ip addr add`` commands of the interfaces of *m*."""
        commands = []
        for i, net in enumerate(IFACES[m]):
            ip = self.plan.ip(m, net)
            if m == 'lan_dev':
                ip = self.plan.lan_dev
            elif m == 'fix_h2':
                ip = self.plan.fix_h2_wrong
            if ip is not None:
                commands.append(f"ip addr add {ip} dev eth{i}")
        return commands

    def _bridge(self, m: str):
        self.cmd(m, "ip link add br0 type bridge && ip link set eth0 master br0 && ip link set eth1 master br0 "
                    "&& ip link set br0 up")

    @sre_state(user_allowed=False)
    def initial(self):
        p = self.plan
        ip = p.ip
        for m in IFACES:
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in ROUTERS))
            self.file(m, "/etc/hosts", _hosts_file(p, site_of(m)))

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

    @sre_state(user_allowed=False, description=tr("Part 1: solution (site lpm, longest prefix match)",
                                                  fr="Partie 1 : solution (site lpm, correspondance du préfixe le "
                                                     "plus long)"))
    def solve_part1(self):
        self._solve(1)

    @sre_state(user_allowed=False, description=tr("Part 2: solution (site sum, summaries)",
                                                  fr="Partie 2 : solution (site sum, résumés de routes)"))
    def solve_part2(self):
        self._solve(2)

    @sre_state(user_allowed=False, description=tr("Part 3: solution (site null, null routes)",
                                                  fr="Partie 3 : solution (site null, routes nulles)"))
    def solve_part3(self):
        self._solve(3)

    @sre_state(user_allowed=False, description=tr("Part 4: solution (site p2p, /31 and unnumbered links)",
                                                  fr="Partie 4 : solution (site p2p, /31 et liens non numérotés)"))
    def solve_part4(self):
        self._solve(4)

    @sre_state(user_allowed=False, description=tr("Part 5: solution (site lan, host route, redirects, proxy ARP)",
                                                  fr="Partie 5 : solution (site lan, route d'hôte, redirections, "
                                                     "proxy ARP)"))
    def solve_part5(self):
        self._solve(5)

    @sre_state(user_allowed=False, description=tr("Part 6: solution (site src, management address)",
                                                  fr="Partie 6 : solution (site src, adresse de gestion)"))
    def solve_part6(self):
        self._solve(6)

    @sre_state(user_allowed=False, description=tr("Part 7: solution (site bak, backup routes)",
                                                  fr="Partie 7 : solution (site bak, routes de secours)"))
    def solve_part7(self):
        self._solve(7)

    @sre_state(user_allowed=False, description=tr("Part 8: solution (site fix, the seven faults)",
                                                  fr="Partie 8 : solution (site fix, les sept pannes)"))
    def solve_part8(self):
        self._solve(8)

    @sre_state(user_allowed=False, description=tr("Complete solution: the eight parts",
                                                  fr="Solution complète : les huit parties"))
    def final(self):
        """Reference solution of every part: every grade element is at its maximum."""
        for part in range(1, 9):
            self._solve(part)


LAN_SYSCTL_CONF = """# /etc/sysctl.d/90-lan.conf: no ICMP redirect, proxy ARP for the appliance
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.eth0.send_redirects = 0
net.ipv4.conf.eth0.proxy_arp = 1
"""


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


LINKDOWN_SYSCTLS = [f"net.ipv4.conf.{name}.ignore_routes_with_linkdown" for name in ("eth1", "all")]


def _replied(output: str) -> bool:
    return 'bytes from' in (output or '')


def _ping_cmd(dest, source=None, count: int = 2) -> str:
    src = f"-I {_a(source)} " if source is not None else ""
    return f"ping -n -c {count} -i 0.3 -W 2 {src}{_a(dest)}"


def _ping_error_cmd(dest) -> str:
    """The first ICMP error of a fast series.  A router sends one host about one error per second for the packets
    its null routes refuse: a ``ping`` left running there takes it, and a single ping beside it gets none."""
    return f"ping -n -i 0.005 -w 2 {_a(dest)} 2>&1 | grep -m 1 '^From'"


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

        def ping_errors(m: str, dest, single: dict) -> list:
            """The errors of the *single* ping and of a series run after it."""
            out, _ = self.test(m, _ping_error_cmd(dest), step=2, timeout=15, allow_error=True)
            return single['errors'] + parse_ping(out)['errors']

        def gateway(m: str, dest) -> str:
            return get_route_get(self, m, _a(dest)).get('gateway')

        # ---------------- the session -------------------------------------------------------------
        sites = "\n".join(
            f"| `{site}` | {part} | "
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
        ]
        # the first cell of a loopback row holds a word: the table is built in every language of the lab
        lo_of = tr("`lo` of `{m}`")
        addressing = "\n".join(rows)
        for m, addrs in loopbacks:
            addressing = (addressing + "\n| " + lo_of.format(m=m) + " | — | " + ", ".join(f"`{a}`" for a in addrs)
                          + " |")

        self.question_dummy(
            title=tr("How the lab works"),
            hash="0221809818d4b7c2",
            description=TranslatedText({lang: text.format(sites=sites, addressing=addressing.resolve(lang))
                                        for lang, text in tr("""
Read the **Informations** tab first: each part refers to its sections.

**The sites.** The lab has **eight small sites**, one per part. Each site is a network of its own: what
you do in one site changes nothing in the others, and a part is graded on its site only. In each site,
configure **only the machines of the column "to configure"**; the other machines are already configured
(look at them, do not change them).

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

The carrier `bak_carrier` is a Linux bridge: the two networks it joins are one IP subnet. The link
`bak_b12` (in orange on the diagram) is slow: 20 ms each way.

**Rules.**

- The parts are independent: do them in any order. A finished part gets all its points, whatever the
  state of the other sites.
- Every point is read on the machines: routes, addresses, files, and what `ping` gets. Leave the
  machines configured when you ask for an evaluation (put back a link you cut, stop the pings you left
  running).
- `ip route` and `sysctl -w` change the running kernel only; the parts that ask for a permanent
  configuration say so.
""").items()})
            + instructor(tr("""
**For the instructor.** Each question ends with its solution for this instance. An evaluation takes a
few seconds.

States: `solve_part1` to `solve_part8` apply the solution of one site; `final` applies them all (100
points).
""")),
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
        # a prefix between the /24 and the /32 also moves addresses that the lookup above does not try
        far_via_a = [n for n in (route_prefix(r) for r in routes_via(main('lpm_r1'), a_la))
                     if n.subnet_of(p.subnet('lpm_far'))]
        far_ok = srv_ok and g_far == str(b_lb) and far_via_a == [IPv4Network(f"{srv}/32")]
        other_ok = new_ok and g_other == str(b_lb)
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
            + hint(tr("""
**Hint 1.** The example table at the start of section @@ref:lpm@@ is the situation of `lpm_r1`; the
*host route* and the three `ip route` commands to check with come right after it. The addresses of the
neighbours are in the addressing plan of the question "How the lab works".
"""))
            + hint(tr("""
**Hint 2.**

- `ip route show match {srv}` lists the routes that hold the address: the one you add must be more
  specific than all of them, and hold nothing but what the step asks for.
- A route to the whole of `{far}` would also move `{other}`: `ip route get {other}` must still give
  `lpm_b`.
- The next hop is the address of `lpm_a` on the link it shares with `lpm_r1`.
  `Error: Nexthop has invalid gateway.` means that you took its address on another network.
- A wrong route stays in the table beside the right one: remove it with `ip route del`.
""").format(far=p.subnet('lpm_far'), other=p.lpm_far_other.ip, srv=srv), level=2)
            + hint(tr("""
**Hint 3.** On `lpm_r1`:

```
ip route add {srv}/32 via {a}
ip route add {new} via {a}
```
""").format(srv=srv, a=a_la, new=p.lpm_new), level=3)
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
            + hint(tr("""
**Hint 1.** The rule that merges two prefixes, with an example that merges and one that does not, is
in the first paragraph of section @@ref:summary@@; the end of the section names a Python function that
checks the result.
"""))
            + hint(tr("""
**Hint 2.**

- Merge by pairs, in the order of the third octet: two /24 give a /23 when the lower of their two third
  octets is even, two /23 give a /22 when it is a multiple of 4. Stop when nothing merges any more.
- Six is not a power of two: one prefix cannot hold exactly six /24. If yours also holds `{r3net}`, it
  is too wide.
- `Error: Invalid prefix for given prefix length.` means that the address you typed is not the first one
  of a prefix of that length.
""").format(r3net=p.sum_r3_net), level=2)
            + hint(tr("""
**Hint 3.** The first four networks make a /22, the last two a /23. On `sum_r1`:

```
ip route add {s1} via {r2}
ip route add {s2} via {r2}
ip route add {r3net} via {r3}
```
""").format(r3net=p.sum_r3_net, s1=p.sum_summaries[0], s2=p.sum_summaries[1], r2=r2_l12, r3=r3_l13), level=3)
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
        unused_errors = ping_errors('null_h1', p.null_unused_host, unused)
        quarantined_errors = ping_errors('null_h1', p.lan_host(p.null_quarantined), quarantined)
        open_answers = [ping('null_h1', p.lan_host(n)) for n in p.null_open_lans]
        r2_addr = str(ip('null_r2', 'null_l12').ip)
        unreachable_ok = any(kind == 'unreachable' and p.null_unused_host.ip in net and net.prefixlen <= 24
                             for net, kind in r2_null.items())
        host_unreachable = any(e['from'] == r2_addr and e['message'] == 'Destination Host Unreachable'
                               for e in unused_errors)
        prohibit_ok = r1_null.get(p.null_quarantined) == 'prohibit'
        filtered = any(e['message'] == 'Packet filtered' for e in quarantined_errors)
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
            + hint(tr("""
**Hint 1.** The table of section @@ref:types@@ gives the command of each type and what the sender
sees; its last paragraph describes this very loop and says on which router, and for which prefix, to
stop it.
"""))
            + hint(tr("""
**Hint 2.**

- A null route has no next hop: the type, then the prefix, without `via`.
- On `null_r2`, the route must be more specific than the default route and less than those of the three
  networks in use: those keep winning. On `null_r1`, the route of the quarantined network only has to be
  more specific than the summary, which stays in place.
- Test from `null_h1`, not from the router that holds the route: there `ping` prints an error of its own
  (`No route to host`, `Invalid argument`, `Do you want to ping broadcast?`), not the message to obtain.
- What follows `From` tells which router answered: `null_r2` for the unused network, `null_r1` for the
  quarantined one.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `null_r2`:

```
ip route add unreachable {summary}
```

On `null_r1`:

```
ip route add prohibit {quarantined}
ip route add blackhole {bogon}
```
""").format(summary=p.null_summary, quarantined=p.null_quarantined, bogon=p.null_bogon), level=3)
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
            + hint(tr("""
**Hint 1.** Both links are in section @@ref:p2p@@: the two addresses of a /31 in its first paragraph,
then the two ways of telling the kernel that a neighbour without a subnet is on the link.
"""))
            + hint(tr("""
**Hint 2.**

- The order matters on `p2p_r2` and `p2p_r3`: first the route that puts the neighbour's /32 on the
  interface (`dev`, without `via`), then the routes through that neighbour. In the other order the
  kernel answers `Error: Nexthop has invalid gateway.`
- An unnumbered link needs its /32 route at **both** ends: with one end only, the ping gets no answer.
- `p2p_r2`, in the middle, must know both networks. If a plain ping from `p2p_r1` works but the one with
  `-I {lan1_host}` gets nothing, `p2p_r2` has no route back to `{lan1}`.
""").format(lan1=p.p2p_lan1, lan1_host=p.lan_host(p.p2p_lan1).ip), level=2)
            + hint(tr("""
**Hint 3.** On `p2p_r1`:

```
ip addr add {r1} dev eth0
ip route add {lan3} via {r2_ip}
```

On `p2p_r2`:

```
ip addr add {r2} dev eth0
ip route add {id3_ip}/32 dev eth1
ip route add {lan3} via {id3_ip}
ip route add {lan1} via {r1_ip}
```

On `p2p_r3`:

```
ip route add {id2_ip}/32 dev eth0
ip route add default via {id2_ip}
```
""").format(r1=p.p2p_r1, r2=p.p2p_r2, r1_ip=p.p2p_r1.ip, r2_ip=p.p2p_r2.ip, lan1=p.p2p_lan1,
                  lan3=p.p2p_lan3, id2_ip=p.p2p_id2.ip, id3_ip=p.p2p_id3.ip), level=3)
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
            + hint(tr("""
**Hint 1.** Redirects, proxy ARP and the files of `/etc/sysctl.d/` are, in this order, in section
@@ref:lan@@. The line that adds a route in `/etc/network/interfaces` is at the end of section
@@ref:backup@@ (*Making the routes permanent*).
"""))
            + hint(tr("""
**Hint 2.**

- Do step 1 before step 2: once `lan_h1` has its own route, `lan_r1` no longer sees these packets and
  sends no redirect. Let `ping` run for a few seconds: `lan_h1` ignores the first redirect and keeps the
  second.
- Test the file and not only the command: `ifdown eth0; ifup eth0` on `lan_h1`, then `ip route`. The
  `up` line must stand in the stanza of `eth0`, under its `address`.
- Read both redirect settings again (`all` **and** `eth0`): one left at 1 is enough for `lan_r1` to go
  on sending them.
- To test proxy ARP without opening `lan_dev`, ping `{dev}` from `lan_x1`: the reply of the appliance
  needs the same ARP answer. `tcpdump -eni eth0 arp` on `lan_r1` shows who answers, and with which MAC
  address.
""").format(dev=p.lan_dev.ip), level=2)
            + hint(tr("""
**Hint 3.** On `lan_h1`:

```
ip route add {lab} via {r2}
```

and, in `/etc/network/interfaces`, at the end of the stanza of `eth0`:

```
    up ip route add {lab} via {r2}
```

On `lan_r1`, in `/etc/sysctl.d/90-lan.conf`:

```
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.eth0.send_redirects = 0
net.ipv4.conf.eth0.proxy_arp = 1
```

then `sysctl -p /etc/sysctl.d/90-lan.conf`, which applies the three settings at once.
""").format(lab=lab, r2=r2_lan), level=3)
            + instructor(tr("""
**Solution.** The first replies come with a line `From {r1} icmp_seq=… Redirect Host(New nexthop: {r2})`.
After the second one, `ip route get {x2}` shows `via {r2} … cache <redirected> expires 300sec`. `lan_dev` asks
its ARP for `{x1}`, and `lan_r1` answers with the MAC of its `eth0`.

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
        src_hint = get_route_get(self, 'src_r1', mon).get('prefsrc')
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
            + hint(tr("""
**Hint 1.** The `src` hint and its command are in section @@ref:src@@, whose last paragraph says what
the neighbours need for such an address to be reachable.
"""))
            + hint(tr("""
**Hint 2.**

- Start with `src_r2`: as long as it has no route to the management address, `curl` stays stuck as soon
  as `src_r1` uses that address (the replies are lost).
- On `src_r1`, change the default route it already has with `replace`: `add` answers
  `RTNETLINK answers: File exists`.
- `Error: Invalid prefsrc address.` means that the address after `src` is not one of `src_r1`'s.
- `ip route get {mon}` on `src_r1` shows the source before any packet leaves; the ping that proves step
  1 is made from `src_mon`.
""").format(mon=mon), level=2)
            + hint(tr("""
**Hint 3.** On `src_r2`:

```
ip route add {mgmt}/32 via {l12}
ip route add {lan} via {l12}
```

On `src_r1`:

```
ip route replace default via {r2} src {mgmt}
```
""").format(l12=ip('src_r1', 'src_l12').ip, mgmt=mgmt, lan=p.subnet('src_lan'), r2=ip('src_r2',
                  'src_l12').ip), level=3)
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
                               grade=int(src_hint == str(mgmt)), description=tr("the src of src_r1's route"))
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
        # the kernel ignores these routes when the setting of the interface or the one of `all` is on
        linkdown7 = [[get_sysctls(self, r, [name]).get(name) for name in LINKDOWN_SYSCTLS] for r in far7]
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
2. On `bak_r1` only: `ip link set eth1 down`. Look at `ip route` on `bak_r1`, ping `bak_h2` from
   `bak_h1`, then look at `ip route get` on `bak_r2`. Why does the ping fail although `bak_r1` uses its
   backup? Then `ip link set eth1 up`: what became of the primary route? Put it back.
3. Cut the carrier: `ip link set eth1 down` on `bak_carrier`. Ping again for 20 s from `bak_h1`, and look
   at `ip route get` and `ip neigh` on `bak_r1`. Then `ip link set eth1 up` on `bak_carrier`.
4. Make both routes permanent on both routers: each in the stanza of the interface it leaves by.
   `ifdown eth1; ifup eth1` then puts the primary route back.
5. Against a cable pulled out of the routers' own `eth1`: make both routers ignore the routes of
   `eth1` when it loses its carrier.
""").format(c=p.subnet('bak_c1'), b=p.subnet('bak_b12'))
            + hint(tr("""
**Hint 1.** Section @@ref:backup@@ has it all: the two routes with their metrics, the three kinds of
failure in the order of steps 2, 5 and 3 (the setting of step 5 is in the second one), and at its end
the `up` lines of `/etc/network/interfaces`.
"""))
            + hint(tr("""
**Hint 2.**

- On each router, both routes have the prefix of the **other** LAN; only the next hop (the address of
  the other router on the link used) and the metric change. `RTNETLINK answers: File exists` for the
  second one means that it has the same metric as the first.
- Step 2: follow the reply as well as the request. `ip route get <address of bak_h1>` on `bak_r2` tells
  by which link the reply leaves.
- After an `ip link set eth1 down` then `up`, `ifup eth1` alone adds nothing (`already configured`):
  `ifdown eth1; ifup eth1`, and look at `ip route` on both routers.
- Before the evaluation, `eth1` of `bak_carrier` is up again, and `ip route get` gives the address on
  the carrier's side on `bak_r1` **and** on `bak_r2`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `bak_r1`:

```
ip route add {lan2} via {r2c} metric 10
ip route add {lan2} via {r2b} metric 100
sysctl -w net.ipv4.conf.eth1.ignore_routes_with_linkdown=1
```

On `bak_r2`:

```
ip route add {lan1} via {r1c} metric 10
ip route add {lan1} via {r1b} metric 100
sysctl -w net.ipv4.conf.eth1.ignore_routes_with_linkdown=1
```

In `/etc/network/interfaces` of each router, the same two routes, each on a line `up ip route add …`:
the one with `metric 10` at the end of the stanza of `eth1`, the one with `metric 100` at the end of
that of `eth2`.
""").format(lan1=p.subnet('bak_lan1'), lan2=p.subnet('bak_lan2'), r1c=far7['bak_r2'][1],
                  r1b=far7['bak_r2'][2], r2c=far7['bak_r1'][1], r2b=far7['bak_r1'][2]), level=3)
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
entry of `{r2c}` in `ip neigh` turns `INCOMPLETE` then `FAILED`; the backup never takes over (*Static
routing 3* does it with BFD).

Grading: `bak_r1_routes` and `bak_r2_routes` (2 each: both routes, the primary with the lower metric),
`bak_hosts_reach` (2), `bak_primary_path` (2: both routers use the carrier), `bak_r1_saved` and
`bak_r2_saved` (2 each: each route in the stanza of its interface, the metrics in the same order),
`bak_ignore_linkdown` (2: `eth1`, or `all`, on both routers).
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
                               grade=2 * int(all("1" in values for values in linkdown7)),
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
        lan3_cover = minimal_cover(route_prefix(r) for r in routes_via(main('fix_r2'), r3_l23))
        lan3_ok = any(p.subnet('fix_lan3').subnet_of(n) for n in lan3_cover)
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
forgotten null route, a wrong default route, and a route whose prefix is too long.

Find and fix each fault, on the machine that holds it. Use the method of section @@ref:fix@@: what
`ping` prints, then `ip route get`, `ip neigh` and `tcpdump` hop by hop, in both directions.
""")
            + hint(tr("""
**Hint 1.** The table of section @@ref:fix@@ goes from what `ping` prints to the place to look at, and
the list of commands under it is what to run on each machine. The prefix that each network should have
is in the column *prefix* of the addressing plan of the question "How the lab works".
"""))
            + hint(tr("""
**Hint 2.** Fix one thing at a time, then ping again: a fault hides the next one. For each machine of
the path:

- *Hosts*: is the mask of `ip -br addr` the one of the LAN? is the next hop of the default route an
  address that exists in the plan? `From <the host itself> … Destination Host Unreachable` points to one
  or the other.
- *Routers*: `sysctl net.ipv4.ip_forward`, then `ip route`, line by line: a type at the start of a line
  (`unreachable`, `blackhole`), a next hop that nobody has (`FAILED` in `ip neigh`), a prefix that does
  not hold the whole LAN, a LAN that has no line.
- When the ping prints nothing, `tcpdump -ni any icmp` on one machine of the path after the other: a
  request that enters a router and does not leave it is dropped there; a request that reaches the
  destination, and whose reply never comes back, is a fault of the **way back**.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `fix_h1`:

```
ip route replace default via {r1_lan1}
```

On `fix_h2`:

```
ip addr del {h2_wrong} dev eth0
ip addr add {h2_ok} dev eth0
ip route replace default via {r2_lan2}
```

On `fix_r1`:

```
ip route replace {lan3} via {r2_l12}
```

On `fix_r2`:

```
sysctl -w net.ipv4.ip_forward=1
ip route del blackhole {h3}/32
ip route del {low}
ip route add {lan3} via {r3_l23}
```

On `fix_r3`:

```
ip route add {lan1} via {r2_l23}
```
""").format(h2_wrong=p.fix_h2_wrong, h2_ok=ip('fix_h2', 'fix_lan2'), r2_lan2=ip('fix_r2',
                  'fix_lan2').ip, lan3=p.subnet('fix_lan3'), r2_l12=r1_l12, lan1=p.subnet('fix_lan1'),
                  r2_l23=r2_l23, h3=h3, r1_lan1=ip('fix_r1', 'fix_lan1').ip, low=p.fix_lan3_low,
                  r3_l23=r3_l23), level=3)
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


_TRANSLATIONS = {'fr': {
    "Static routing 2: prefixes, summaries, null routes, backup routes and troubleshooting": "Routage statique 2 : préfixes, résumés de routes, routes nulles, routes de secours et dépannage",
    "**Contents**\n": """**Sommaire**
""",
    """
This lab continues the first static routing lab: the routing table, `ip route add`, forwarding and
`/etc/network/interfaces` are assumed known. Each part takes place in a small network of its own
(a *site*); the course below gives what every part needs.
""": """
Ce TP fait suite au premier TP de routage statique : la table de routage, `ip route add`, la retransmission des
paquets et `/etc/network/interfaces` sont supposés connus. Chaque partie se déroule dans un petit réseau qui lui est
propre (un *site*) ; le cours ci-dessous donne ce dont chaque partie a besoin.
""",
    "Longest prefix match": "Correspondance du préfixe le plus long",
    """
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
""": """
Une table de routage peut contenir plusieurs routes qui couvrent une même destination. Le noyau prend toujours
celle qui a le **préfixe le plus long** : la plus spécifique. Avec la table

| destination | prochain saut |
|---|---|
| `0.0.0.0/0` (par défaut) | A |
| `198.51.100.0/24` | B |
| `198.51.100.128/25` | C |
| `198.51.100.77/32` | D |

un paquet vers `198.51.100.77` va à D, un paquet vers `198.51.100.200` à C, un vers `198.51.100.5` à B et un vers
`192.0.2.1` à A. L'ordre des lignes ne joue aucun rôle, pas plus que l'ordre dans lequel elles ont été ajoutées.
La métrique ne départage que des routes **du même préfixe** (section @@ref:backup@@).

Une route plus spécifique est donc l'outil pour envoyer **une partie** d'une destination ailleurs : un /32 (une
*route d'hôte*) pour une machine, un /24 pour un réseau à l'intérieur d'un /16, sans toucher à la route plus large.

Interrogez le noyau plutôt que de lire la table à l'œil :

```
ip route get 198.51.100.77          # la route choisie, son prochain saut, l'adresse source
ip route show 198.51.100.0/24       # les routes de ce préfixe exactement
ip route show match 198.51.100.77   # toutes les routes qui contiennent l'adresse
```
""",
    "Summarising routes": "Résumer des routes",
    """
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
""": """
Des réseaux **contigus et alignés** peuvent être joints par un seul préfixe plus court, leur *résumé* (ou
agrégat) : les quatre réseaux `192.0.2.0/26`, `192.0.2.64/26`, `192.0.2.128/26` et `192.0.2.192/26` forment
exactement `192.0.2.0/24`. Deux préfixes de longueur N fusionnent en un préfixe de longueur N−1 quand ils ne
diffèrent que par leur dernier bit de préfixe : `x.y.8.0/24` et `x.y.9.0/24` donnent `x.y.8.0/23`, mais
`x.y.9.0/24` et `x.y.10.0/24` ne fusionnent pas (`x.y.8.0/23` contiendrait aussi `x.y.8.0/24`, et `x.y.10.0/23`,
`x.y.11.0/24`).

Un résumé doit contenir **ce qui est derrière son prochain saut, et rien d'autre**. Un résumé trop large envoie
aussi vers ce prochain saut les autres réseaux du voisin, ou des adresses utilisées ailleurs : une route plus
spécifique peut les sauver (section @@ref:lpm@@), mais la table ment désormais, et le jour où cette route disparaît,
le trafic part en silence du mauvais côté. On trouve le plus petit nombre de préfixes exacts couvrant un ensemble
de réseaux en fusionnant des paires, encore et encore ; la fonction `ipaddress.collapse_addresses()` de Python le
fait.
""",
    "Route types and the loop of a summary": "Les types de routes et la boucle d'un résumé",
    """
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
""": """
Une route ne mène pas forcément quelque part. À côté des routes *unicast* habituelles, Linux a des routes qui
**refusent** les paquets de leur préfixe :

| route | le routeur | ce qu'affiche le `ping` de l'émetteur |
|---|---|---|
| `ip route add unreachable P` | jette le paquet, envoie un ICMP *host unreachable* | `From <routeur> … Destination Host Unreachable` |
| `ip route add prohibit P` | jette le paquet, envoie un ICMP *administratively prohibited* | `From <routeur> … Packet filtered` |
| `ip route add blackhole P` | jette le paquet en silence | rien : la requête expire |

Sur le routeur lui-même, un programme obtient aussitôt une erreur (`connect: No route to host`,
`Invalid argument`…). `ip route` les liste avec leur type (`unreachable 198.51.100.0/24`), et `ip -j route` donne
une clé `"type"`.

**La boucle d'un résumé.** Un routeur de cœur de réseau joint un site par un résumé, et le routeur du site joint
tout le reste par une route par défaut qui pointe vers le cœur. Un paquet vers une adresse du résumé que le site
n'utilise pas (un réseau pas encore construit) correspond au résumé sur le cœur et à la route par défaut sur le
routeur du site : il fait des allers-retours jusqu'à l'épuisement de son TTL, en consommant au passage la capacité
du lien ; l'émetteur reçoit finalement `Time to live exceeded` du routeur où le TTL atteint 0, et `traceroute`
montre les deux routeurs tour à tour. La correction se fait sur le routeur du site : une route nulle pour tout le
résumé, plus spécifique que sa route par défaut et moins spécifique que ses vrais réseaux, de sorte que seules les
adresses inutilisées y correspondent. `unreachable` est le choix poli (l'émetteur est prévenu aussitôt) ;
`blackhole` le choix silencieux, employé contre un trafic auquel on ne veut pas répondre (un *bogon*, une
attaque) ; `prohibit` indique qu'une politique a refusé le paquet.
""",
    "Point-to-point links: /31 and unnumbered": "Liens point à point : /31 et liens non numérotés",
    """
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

Packets leave with the router's own address (`ip route get` shows it after `src`), and ARP works as on
any link: the neighbour answers it even without a route back, but its replies to your pings come only
once it has one (its own /32 route or `onlink`).
""": """
Un lien entre deux routeurs n'a besoin que de deux adresses. Un /30 en contient quatre, dont deux (réseau et
diffusion) sont perdues ; **un /31** (RFC 3021) en contient exactement deux, toutes deux utilisables : Linux accepte
`ip addr add 192.0.2.6/31 dev eth0` à une extrémité et `192.0.2.7/31` à l'autre, et elles se joignent par ping.

Un lien peut même n'avoir **aucun sous-réseau** (lien *non numéroté*, *unnumbered*) : chaque routeur utilise une
adresse qu'il possède déjà, souvent un /32 sur `lo` qui nomme le routeur. Le noyau refuse alors une route par
l'adresse du voisin, qui n'appartient à aucun réseau connecté :

```
ip route add 198.51.100.0/24 via 192.0.2.3          # Error: Nexthop has invalid gateway.
```

Deux façons de lui indiquer que le voisin est sur le lien :

```
ip route add 192.0.2.3/32 dev eth1                   # une route d'hôte sur le lien : 192.0.2.3 est "connecté"
ip route add 198.51.100.0/24 via 192.0.2.3           # acceptée maintenant
ip route add default via 192.0.2.2 dev eth0 onlink   # ou : onlink, croyez-moi, le prochain saut est sur eth0
```

Les paquets partent avec l'adresse propre du routeur (`ip route get` la montre après `src`), et ARP fonctionne
comme sur n'importe quel lien : le voisin y répond même sans route de retour, mais ses réponses à vos pings
n'arrivent qu'une fois qu'il en a une (sa propre route /32 ou `onlink`).
""",
    "Two routers on one LAN: host routes, ICMP redirects, proxy ARP": "Deux routeurs sur un même LAN : routes d'hôte, redirections ICMP, proxy ARP",
    """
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
of `/etc/sysctl.d/` ending in `.conf`, one `name = value` per line (Debian 13 no longer reads
`/etc/sysctl.conf` at boot); `sysctl -p <file>` or `sysctl --system` applies it at once.
""": """
Un hôte a d'ordinaire une seule route par défaut. Quand un second routeur de son LAN est le meilleur chemin vers
un réseau, le premier routeur retransmet le paquet sur le LAN d'où il vient, et le signale à l'hôte par une
**redirection ICMP** (`ping` affiche `From <routeur> … Redirect Host(New nexthop: <autre routeur>)`). Un hôte qui
l'accepte (`accept_redirects`, un hôte dont la retransmission est désactivée) la garde 5 minutes, dans un cache de
routes que `ip route` ne montre pas :

```
ip route get 198.51.100.10        # … via <l'autre routeur> … cache <redirected> expires 299sec
ip route flush cache              # oublier les redirections
```

S'appuyer sur les redirections est fragile (leur débit est limité, beaucoup d'hôtes les ignorent, et elles servent
à une attaque classique, voir le TP *Attaques LAN*) : donnez à l'hôte **sa propre route** vers ce réseau par le
second routeur, et empêchez le premier routeur d'envoyer des redirections. Un routeur en envoie sur une interface
quand `send_redirects` vaut 1 pour **cette interface ou pour `all`** (le noyau fait un OU des deux) : les deux
doivent valoir 0.

```
sysctl -w net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0
```

**Proxy ARP.** Une machine dont le masque est trop large croit que des adresses lointaines sont sur son LAN et les
demande par ARP : personne ne répond, et le ping échoue avec `Destination Host Unreachable` venant de la machine
elle-même. Quand cette machine ne peut pas être corrigée (un boîtier), son routeur peut répondre à sa place : avec
`net.ipv4.conf.<interface>.proxy_arp=1` (ou sur `all`), le routeur répond à la requête ARP pour toute adresse qu'il
route **par une autre interface**, avec sa propre adresse MAC, puis retransmet les paquets. Cela fonctionne, mais
cela masque l'erreur, fait mentir toutes les tables ARP et s'arrête à la première adresse routée en retour par la
même interface : une rustine, pas une architecture.

`sysctl -w` ne change que le noyau en cours d'exécution. Un paramètre survit à un redémarrage quand il est écrit
dans un fichier de `/etc/sysctl.d/` dont le nom se termine par `.conf`, un `nom = valeur` par ligne (Debian 13 ne
lit plus `/etc/sysctl.conf` au démarrage) ; `sysctl -p <fichier>` ou `sysctl --system` l'applique aussitôt.
""",
    "The source address of a router's own packets": "L'adresse source des paquets qu'un routeur émet lui-même",
    """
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
""": """
Un paquet qu'une machine envoie elle-même (un ping, un message de journal, un trap SNMP) prend pour source
l'adresse de son **interface de sortie** (le `src` que montre `ip route get`). Un routeur a plusieurs adresses, et
celle qui est utilisée change avec la route : un serveur de supervision voit le même routeur sous plusieurs noms.
Une **adresse de gestion** sur `lo` (un /32 qui reste actif quel que soit le lien qui tombe en panne) et une
**indication `src`** sur la route règlent le problème :

```
ip addr add 192.0.2.200/32 dev lo
ip route replace default via 198.51.100.1 src 192.0.2.200
```

L'adresse doit être l'une de celles du routeur (sinon `Error: Invalid prefsrc address.`), et les autres machines
doivent avoir une route de retour vers elle : un /32 n'est qu'un petit réseau, que les voisins joignent par le
routeur.
""",
    "Backup routes and link failures": "Routes de secours et pannes de lien",
    """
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
   `net.ipv4.conf.<interface>.ignore_routes_with_linkdown=1` (or the same setting on `all`).
3. **A failure further away** (the neighbour or the operator's network between them stops): the
   interface stays `UP`, the route does not move, `ip route get` still chooses the primary. The
   neighbour's entry in `ip neigh` turns from `REACHABLE` to `STALE`, then `INCOMPLETE` and `FAILED`
   once its ARP requests go unanswered, and the pings of the hosts get `Destination Host Unreachable`
   from the router; but **static routing never fails over**. Detecting such a failure needs a
   protocol: a routing protocol, or BFD (*Bidirectional Forwarding Detection*), which the lab *Static
   routing 3* sets up with FRR.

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
""": """
Deux routes **du même préfixe** peuvent coexister quand leurs métriques diffèrent ; la métrique la plus basse
l'emporte, l'autre attend :

```
ip route add 198.51.100.0/24 via 203.0.113.2 metric 10    # principale
ip route add 198.51.100.0/24 via 192.0.2.2 metric 100     # secours, un lien plus lent
```

Une route de secours prend le relais **seulement quand le noyau retire la principale**, ce qui dépend de la panne :

1. **L'interface du routeur lui-même est désactivée** (`ip link set eth1 down`, `ifdown eth1`) : le noyau retire
   toutes les routes qui passent par elle, la route de secours est utilisée aussitôt. Quand l'interface revient
   (`ip link set eth1 up`), **les routes retirées ne reviennent pas** : il faut les ajouter de nouveau. Mais le
   voisin n'a rien vu : son propre lien est toujours actif, et il continue d'envoyer ses réponses par le lien
   principal, dans le vide. Une panne vue par une seule extrémité coupe les deux sens.
2. **Le câble de son propre port est débranché** (perte de porteuse) : l'interface reste active sans porteuse,
   `ip route` marque ses routes `linkdown`, et Linux **continue de les utiliser**, sauf si
   `net.ipv4.conf.<interface>.ignore_routes_with_linkdown=1` (ou le même réglage sur `all`).
3. **Une panne plus loin** (le voisin, ou le réseau de l'opérateur entre eux, s'arrête) : l'interface reste `UP`, la
   route ne bouge pas, `ip route get` choisit toujours la principale. L'entrée du voisin dans `ip neigh` passe de
   `REACHABLE` à `STALE`, puis à `INCOMPLETE` et `FAILED` une fois que ses requêtes ARP restent sans réponse, et les
   pings des hôtes obtiennent `Destination Host Unreachable` de la part du routeur ; mais **le routage statique ne
   bascule jamais**. Détecter une telle panne demande un protocole : un protocole de routage, ou BFD
   (*Bidirectional Forwarding Detection*), que le TP *Routage statique 3* met en place avec FRR.

**Rendre les routes permanentes.** Les routes ajoutées avec `ip` sont perdues au prochain redémarrage, et après le
cas 1 ci-dessus. Avec ifupdown, chaque route va dans le bloc de l'interface par laquelle elle sort, pour que
`ifup` de cette interface l'ajoute de nouveau :

```
auto eth1
iface eth1 inet static
    address 203.0.113.1/24
    up ip route add 198.51.100.0/24 via 203.0.113.2 metric 10
```

`ifdown eth1; ifup eth1` rétablit alors l'interface et ses routes. Après un simple `ip link set eth1 down` / `up`,
ifupdown croit toujours l'interface configurée : `ifup eth1` répond `already configured` et n'ajoute rien.
""",
    "A troubleshooting method": "Une méthode de dépannage",
    """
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

A router limits the ICMP errors it sends to one host for refused packets (about one per second): right
after a `traceroute`, or while another `ping` is running, an error you expect may be missing. Stop the
other pings, and ping again a few seconds later before concluding.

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
""": """
Quand un ping échoue, suivez le paquet **saut par saut, dans les deux sens**, et laissez chaque machine vous dire
ce qu'elle ferait :

| ce qu'affiche `ping` | où chercher |
|---|---|
| `connect: Network is unreachable` | l'émetteur n'a pas de route (souvent pas de route par défaut) |
| `From <émetteur> … Destination Host Unreachable` | l'ARP de l'émetteur échoue : mauvais prochain saut, mauvais masque, voisin en panne |
| `From <routeur> … Destination Host Unreachable` | l'ARP de ce routeur échoue vers son prochain saut ou vers la destination, ou une route `unreachable` |
| `From <routeur> … Destination Net Unreachable` | ce routeur n'a pas de route vers la destination |
| `From <routeur> … Time to live exceeded` | une boucle entre routeurs |
| rien du tout | une route `blackhole`, la retransmission désactivée, ou la route de **retour** qui manque |

Un routeur limite les erreurs ICMP qu'il envoie à un même hôte pour les paquets refusés (environ une par
seconde) : juste après un `traceroute`, ou pendant qu'un autre `ping` tourne, une erreur que vous attendez peut
manquer. Arrêtez les autres pings, et refaites un ping quelques secondes plus tard avant de conclure.

Sur chaque machine du chemin :

```
ip -br addr                      # adresses et masques
ip route get <destination>       # la route choisie, pour l'aller…
ip route get <source>            # …et pour le retour
ip neigh                         # FAILED / INCOMPLETE : le prochain saut ne répond pas à ARP
sysctl net.ipv4.ip_forward       # un routeur ne retransmet qu'avec 1
tcpdump -ni eth0 icmp            # la requête arrive-t-elle ? la réponse repart-elle ?
```

Une route de retour manquante est la panne la plus fréquente : la requête arrive, la réponse n'est jamais envoyée
ou part du mauvais côté. Vérifiez le **chemin du retour** avant de changer quoi que ce soit à l'aller.
""",
    "Part 1: solution (site lpm, longest prefix match)": "Partie 1 : solution (site lpm, correspondance du préfixe le plus long)",
    "Part 2: solution (site sum, summaries)": "Partie 2 : solution (site sum, résumés de routes)",
    "Part 3: solution (site null, null routes)": "Partie 3 : solution (site null, routes nulles)",
    "Part 4: solution (site p2p, /31 and unnumbered links)": "Partie 4 : solution (site p2p, /31 et liens non numérotés)",
    "Part 5: solution (site lan, host route, redirects, proxy ARP)": "Partie 5 : solution (site lan, route d'hôte, redirections, proxy ARP)",
    "Part 6: solution (site src, management address)": "Partie 6 : solution (site src, adresse de gestion)",
    "Part 7: solution (site bak, backup routes)": "Partie 7 : solution (site bak, routes de secours)",
    "Part 8: solution (site fix, the seven faults)": "Partie 8 : solution (site fix, les sept pannes)",
    "Complete solution: the eight parts": "Solution complète : les huit parties",
    "`lo` of `{m}`": "`lo` de `{m}`",
    "How the lab works": "Fonctionnement du TP",
    """
Read the **Informations** tab first: each part refers to its sections.

**The sites.** The lab has **eight small sites**, one per part. Each site is a network of its own: what
you do in one site changes nothing in the others, and a part is graded on its site only. In each site,
configure **only the machines of the column "to configure"**; the other machines are already configured
(look at them, do not change them).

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

The carrier `bak_carrier` is a Linux bridge: the two networks it joins are one IP subnet. The link
`bak_b12` (in orange on the diagram) is slow: 20 ms each way.

**Rules.**

- The parts are independent: do them in any order. A finished part gets all its points, whatever the
  state of the other sites.
- Every point is read on the machines: routes, addresses, files, and what `ping` gets. Leave the
  machines configured when you ask for an evaluation (put back a link you cut, stop the pings you left
  running).
- `ip route` and `sysctl -w` change the running kernel only; the parts that ask for a permanent
  configuration say so.
""": """
Lisez d'abord l'onglet **Informations** : chaque partie renvoie à ses sections.

**Les sites.** Le TP comporte **huit petits sites**, un par partie. Chaque site est un réseau à part : ce que vous
faites dans un site ne change rien dans les autres, et une partie n'est évaluée que sur son site. Dans chaque site,
configurez **seulement les machines de la colonne « à configurer »** ; les autres machines sont déjà configurées
(observez-les, ne les modifiez pas).

| site | partie | à configurer | autres machines |
|------|------|--------------|----------------|
{sites}

**Plan d'adressage.** Le deuxième octet d'une adresse indique son site, le troisième son réseau dans le site. Les
adresses des deux liens du site `p2p` sont données dans la partie 4. Les fichiers `/etc/hosts` contiennent les noms
des machines de chaque site : `bak_r1-eth2` est l'adresse de `eth2` de `bak_r1`, et `bak_r1` seul celle de sa
première interface.

| réseau | préfixe | interfaces |
|---------|--------|------------|
{addressing}

L'opérateur `bak_carrier` est un pont Linux : les deux réseaux qu'il relie forment un seul sous-réseau IP. Le lien
`bak_b12` (en orange sur le schéma) est lent : 20 ms dans chaque sens.

**Règles.**

- Les parties sont indépendantes : faites-les dans l'ordre que vous voulez. Une partie terminée obtient tous ses
  points, quel que soit l'état des autres sites.
- Chaque point est relevé sur les machines : routes, adresses, fichiers, et ce qu'obtient `ping`. Laissez les
  machines configurées quand vous demandez une évaluation (rétablissez un lien que vous avez coupé, arrêtez les
  pings que vous avez laissés tourner).
- `ip route` et `sysctl -w` ne changent que le noyau en cours d'exécution ; les parties qui demandent une
  configuration permanente le disent.
""",
    """
**For the instructor.** Each question ends with its solution for this instance. An evaluation takes a
few seconds.

States: `solve_part1` to `solve_part8` apply the solution of one site; `final` applies them all (100
points).
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution pour cette instance. Une évaluation prend
quelques secondes.

États : `solve_part1` à `solve_part8` appliquent la solution d'un site ; `final` les applique toutes (100 points).
""",
    "Part 1 — Longest prefix match (site lpm)": "Partie 1 — Correspondance du préfixe le plus long (site lpm)",
    "Longest prefix match (site lpm)": "Correspondance du préfixe le plus long (site lpm)",
    """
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
""": """
Section @@ref:lpm@@. `lpm_r1` joint tout par `lpm_a` (sa route par défaut), sauf le bloc de son site, `{block}`,
qu'il envoie vers `lpm_b`. Le serveur `lpm_srv` (`{srv}`, sur `lpm_far`) et le réseau `lpm_new` (`{new}`,
derrière `lpm_a`) sont tous deux dans ce /16, si bien que `lpm_r1` envoie leur trafic vers `lpm_b` : vérifiez-le
avec `ip route get` et `traceroute -n`.

Sur `lpm_r1`, sans modifier ses deux routes :

1. envoyez le trafic vers `lpm_srv` **seul** par `lpm_a` : les autres adresses de `lpm_far` (comme
   `{far_other}`) passent toujours par `lpm_b` ;
2. envoyez le trafic vers `lpm_new` par `lpm_a` : le reste du /16 (comme `{other}`) passe toujours par
   `lpm_b` ;
3. avec **deux routes** seulement. Vérifiez chaque cas avec `ip route get`, et faites un ping vers `{srv}` et
   `{new_host}`.
""",
    """
**Hint 1.** The example table at the start of section @@ref:lpm@@ is the situation of `lpm_r1`; the
*host route* and the three `ip route` commands to check with come right after it. The addresses of the
neighbours are in the addressing plan of the question "How the lab works".
""": """
**Indice 1.** Le tableau d'exemple au début de la section @@ref:lpm@@ est la situation de `lpm_r1` ; la
*route d'hôte* et les trois commandes `ip route` de vérification viennent juste après. Les adresses des
voisins sont dans le plan d'adressage de la question « Fonctionnement du TP ».
""",
    """
**Hint 2.**

- `ip route show match {srv}` lists the routes that hold the address: the one you add must be more
  specific than all of them, and hold nothing but what the step asks for.
- A route to the whole of `{far}` would also move `{other}`: `ip route get {other}` must still give
  `lpm_b`.
- The next hop is the address of `lpm_a` on the link it shares with `lpm_r1`.
  `Error: Nexthop has invalid gateway.` means that you took its address on another network.
- A wrong route stays in the table beside the right one: remove it with `ip route del`.
""": """
**Indice 2.**

- `ip route show match {srv}` liste les routes qui contiennent l'adresse : celle que vous ajoutez doit
  être plus spécifique que toutes, et ne contenir que ce que demande l'étape.
- Une route vers tout `{far}` déplacerait aussi `{other}` : `ip route get {other}` doit toujours donner
  `lpm_b`.
- Le prochain saut est l'adresse de `lpm_a` sur le lien qu'il partage avec `lpm_r1`.
  `Error: Nexthop has invalid gateway.` veut dire que vous avez pris son adresse sur un autre réseau.
- Une route fausse reste dans la table à côté de la bonne : retirez-la avec `ip route del`.
""",
    """
**Hint 3.** On `lpm_r1`:

```
ip route add {srv}/32 via {a}
ip route add {new} via {a}
```
""": """
**Indice 3.** Sur `lpm_r1` :

```
ip route add {srv}/32 via {a}
ip route add {new} via {a}
```
""",
    """
**Solution.** On `lpm_r1`:

```
ip route add {srv}/32 via {a}
ip route add {new} via {a}
```

The /32 is longer than the /16, the /24 too: each wins for its addresses only, the /16 keeps the
others. Grading: `lpm_server_via_a` (2), `lpm_far_still_via_b` (2, only with the first), `lpm_new_via_a`
(2), `lpm_block_still_via_b` (1, only with the third), `lpm_pings` (1), `lpm_two_routes` (2: the routes
through a gateway are exactly the two given ones and these two).
""": """
**Solution.** Sur `lpm_r1` :

```
ip route add {srv}/32 via {a}
ip route add {new} via {a}
```

Le /32 est plus long que le /16, le /24 aussi : chacun l'emporte pour ses seules adresses, le /16 garde les
autres. Évaluation : `lpm_server_via_a` (2), `lpm_far_still_via_b` (2, seulement avec le premier),
`lpm_new_via_a` (2), `lpm_block_still_via_b` (1, seulement avec le troisième), `lpm_pings` (1), `lpm_two_routes`
(2 : les routes par une passerelle sont exactement les deux données et ces deux-là).
""",
    "lpm_r1 sends lpm_srv through lpm_a": "lpm_r1 envoie le trafic vers lpm_srv par lpm_a",
    "the rest of lpm_far still through lpm_b": "le reste de lpm_far toujours par lpm_b",
    "lpm_r1 sends lpm_new through lpm_a": "lpm_r1 envoie le trafic vers lpm_new par lpm_a",
    "the rest of the /16 still through lpm_b": "le reste du /16 toujours par lpm_b",
    "lpm_r1 reaches lpm_srv and lpm_new": "lpm_r1 joint lpm_srv et lpm_new",
    "two routes added: a /32 and a /24": "deux routes ajoutées : un /32 et un /24",
    "Part 2 — Summaries (site sum)": "Partie 2 — Résumés de routes (site sum)",
    "Summaries (site sum)": "Résumés de routes (site sum)",
    """
Section @@ref:summary@@. `sum_r2` holds six networks: {nets} (each answers on its first address);
`sum_r3` holds `{r3net}`. `sum_r1` has no route to any of them yet.

On `sum_r1`:

1. reach the six networks of `sum_r2` with **at most two routes**, which hold **exactly** these six
   networks and no other address;
2. reach the network of `sum_r3` through `sum_r3`.

Check with `ping` from `sum_r1` (the first address of each network) and `ip route get`.
""": """
Section @@ref:summary@@. `sum_r2` porte six réseaux : {nets} (chacun répond sur sa première adresse) ;
`sum_r3` porte `{r3net}`. `sum_r1` n'a encore de route vers aucun d'eux.

Sur `sum_r1` :

1. joignez les six réseaux de `sum_r2` avec **au plus deux routes**, qui contiennent **exactement** ces six
   réseaux et aucune autre adresse ;
2. joignez le réseau de `sum_r3` par `sum_r3`.

Vérifiez avec `ping` depuis `sum_r1` (la première adresse de chaque réseau) et avec `ip route get`.
""",
    """
**Hint 1.** The rule that merges two prefixes, with an example that merges and one that does not, is
in the first paragraph of section @@ref:summary@@; the end of the section names a Python function that
checks the result.
""": """
**Indice 1.** La règle qui fusionne deux préfixes, avec un exemple qui fusionne et un qui ne fusionne
pas, est dans le premier paragraphe de la section @@ref:summary@@ ; la fin de la section nomme une
fonction Python qui vérifie le résultat.
""",
    """
**Hint 2.**

- Merge by pairs, in the order of the third octet: two /24 give a /23 when the lower of their two third
  octets is even, two /23 give a /22 when it is a multiple of 4. Stop when nothing merges any more.
- Six is not a power of two: one prefix cannot hold exactly six /24. If yours also holds `{r3net}`, it
  is too wide.
- `Error: Invalid prefix for given prefix length.` means that the address you typed is not the first one
  of a prefix of that length.
""": """
**Indice 2.**

- Fusionnez deux par deux, dans l'ordre du troisième octet : deux /24 donnent un /23 quand le plus petit
  de leurs deux troisièmes octets est pair, deux /23 donnent un /22 quand c'est un multiple de 4.
  Arrêtez-vous quand plus rien ne fusionne.
- Six n'est pas une puissance de deux : un seul préfixe ne peut pas contenir exactement six /24. Si le
  vôtre contient aussi `{r3net}`, il est trop large.
- `Error: Invalid prefix for given prefix length.` veut dire que l'adresse tapée n'est pas la première
  d'un préfixe de cette longueur.
""",
    """
**Hint 3.** The first four networks make a /22, the last two a /23. On `sum_r1`:

```
ip route add {s1} via {r2}
ip route add {s2} via {r2}
ip route add {r3net} via {r3}
```
""": """
**Indice 3.** Les quatre premiers réseaux font un /22, les deux derniers un /23. Sur `sum_r1` :

```
ip route add {s1} via {r2}
ip route add {s2} via {r2}
ip route add {r3net} via {r3}
```
""",
    """
**Solution.** The six /24 are a /22 and the /23 after it; a /21 would also hold `{r3net}` and the
eighth /24. On `sum_r1`:

```
ip route add {s1} via {r2}
ip route add {s2} via {r2}
ip route add {r3net} via {r3}
```

Grading: `sum_networks_answer` (3: the six answer), `sum_exact_summaries` (4: at most two routes through
`sum_r2`, holding exactly the six), `sum_r3_network` (3: through `sum_r3`, and it answers).
""": """
**Solution.** Les six /24 forment un /22 et le /23 qui le suit ; un /21 contiendrait aussi `{r3net}` et le
huitième /24. Sur `sum_r1` :

```
ip route add {s1} via {r2}
ip route add {s2} via {r2}
ip route add {r3net} via {r3}
```

Évaluation : `sum_networks_answer` (3 : les six répondent), `sum_exact_summaries` (4 : au plus deux routes par
`sum_r2`, qui contiennent exactement les six), `sum_r3_network` (3 : par `sum_r3`, et il répond).
""",
    "the six networks of sum_r2 answer sum_r1": "les six réseaux de sum_r2 répondent à sum_r1",
    "at most two routes to sum_r2, exactly its networks": "au plus deux routes vers sum_r2, exactement ses réseaux",
    "the network of sum_r3 through sum_r3": "le réseau de sum_r3 par sum_r3",
    "Part 3 — Null routes and the loop of a summary (site null)": "Partie 3 — Routes nulles et boucle d'un résumé (site null)",
    "Null routes and the loop of a summary (site null)": "Routes nulles et boucle d'un résumé (site null)",
    """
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
""": """
Sections @@ref:types@@ et @@ref:lpm@@. Le routeur de cœur `null_r1` joint le site par le résumé `{summary}` (vers
`null_r2`) ; `null_r2` joint tout le reste par sa route par défaut, qui revient vers `null_r1`. Derrière
`null_r2` : {lans} (sur son `lo`). Le quatrième /24 du résumé, `{unused}`, n'est pas encore utilisé.

1. Depuis `null_h1`, faites un ping vers `{unused_host}` et lancez `traceroute -n {unused_host}` : que se
   passe-t-il, et quel routeur répond ?
2. Sur `null_r2`, arrêtez la boucle avec une route de type `unreachable`, de sorte que `null_h1` obtienne
   *Destination Host Unreachable* de la part de `null_r2` ; ses trois réseaux doivent toujours répondre.
3. Le réseau `{quarantined}` est en quarantaine : sur `null_r1`, une route de type `prohibit` pour lui, de sorte
   que `null_h1` obtienne *Packet filtered* de la part du cœur.
4. Le réseau `{bogon}` ne doit jamais recevoir de réponse : sur `null_r1`, une route de type `blackhole` pour lui
   (avant, `null_h1` obtient *Destination Net Unreachable* ; après, rien). Juste après un `traceroute`, le routeur
   peut rester muet quelques secondes : section @@ref:fix@@.
""",
    """
**Hint 1.** The table of section @@ref:types@@ gives the command of each type and what the sender
sees; its last paragraph describes this very loop and says on which router, and for which prefix, to
stop it.
""": """
**Indice 1.** Le tableau de la section @@ref:types@@ donne la commande de chaque type et ce que voit
l'émetteur ; son dernier paragraphe décrit exactement cette boucle et dit sur quel routeur, et pour quel
préfixe, l'arrêter.
""",
    """
**Hint 2.**

- A null route has no next hop: the type, then the prefix, without `via`.
- On `null_r2`, the route must be more specific than the default route and less than those of the three
  networks in use: those keep winning. On `null_r1`, the route of the quarantined network only has to be
  more specific than the summary, which stays in place.
- Test from `null_h1`, not from the router that holds the route: there `ping` prints an error of its own
  (`No route to host`, `Invalid argument`, `Do you want to ping broadcast?`), not the message to obtain.
- What follows `From` tells which router answered: `null_r2` for the unused network, `null_r1` for the
  quarantined one.
""": """
**Indice 2.**

- Une route nulle n'a pas de prochain saut : le type, puis le préfixe, sans `via`.
- Sur `null_r2`, la route doit être plus spécifique que la route par défaut et moins que celles des
  trois réseaux utilisés : ceux-ci continuent de l'emporter. Sur `null_r1`, il suffit que la route du
  réseau en quarantaine soit plus spécifique que le résumé, qui reste en place.
- Testez depuis `null_h1`, et non depuis le routeur qui porte la route : là, `ping` affiche une erreur à
  lui (`No route to host`, `Invalid argument`, `Do you want to ping broadcast?`), pas le message à obtenir.
- Ce qui suit `From` dit quel routeur a répondu : `null_r2` pour le réseau inutilisé, `null_r1` pour
  celui en quarantaine.
""",
    """
**Hint 3.** On `null_r2`:

```
ip route add unreachable {summary}
```

On `null_r1`:

```
ip route add prohibit {quarantined}
ip route add blackhole {bogon}
```
""": """
**Indice 3.** Sur `null_r2` :

```
ip route add unreachable {summary}
```

Sur `null_r1` :

```
ip route add prohibit {quarantined}
ip route add blackhole {bogon}
```
""",
    """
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
""": """
**Solution.** Le ping obtient `From {r2} icmp_seq=1 Time to live exceeded` : la requête fait des allers-retours
entre `null_r1` et `null_r2` (`traceroute` les montre tour à tour) jusqu'à ce que son TTL, 64, atteigne 0 sur
`null_r2` (le 64e routeur traversé). Ensuite :

```
ip route add unreachable {summary}        # sur null_r2
ip route add prohibit {quarantined}       # sur null_r1
ip route add blackhole {bogon}            # sur null_r1
```

Le /22 est plus long que la route par défaut de `null_r2` et plus court que ses trois réseaux : il n'attrape que
le /24 inutilisé. Évaluation : `null_unreachable_route` (2), `null_host_unreachable` (3 : le ping de `null_h1`
obtient *Destination Host Unreachable* de la part de `{r2}`), `null_lans_still_answer` (1, avec la route),
`null_prohibit_route` (1), `null_packet_filtered` (2), `null_blackhole_route` (1), `null_bogon_silent` (2, avec la
route : ni réponse ni erreur).
""",
    "an unreachable route on null_r2": "une route unreachable sur null_r2",
    "null_h1 gets Destination Host Unreachable from null_r2": "null_h1 obtient Destination Host Unreachable de la part de null_r2",
    "the networks of null_r2 still answer": "les réseaux de null_r2 répondent toujours",
    "a prohibit route on null_r1": "une route prohibit sur null_r1",
    "null_h1 gets Packet filtered": "null_h1 obtient Packet filtered",
    "a blackhole route on null_r1": "une route blackhole sur null_r1",
    "the bogon network is dropped silently": "le réseau bogon est jeté en silence",
    "Part 4 — /31 and unnumbered links (site p2p)": "Partie 4 — /31 et liens non numérotés (site p2p)",
    "/31 and unnumbered links (site p2p)": "/31 et liens non numérotés (site p2p)",
    """
Section @@ref:p2p@@. `p2p_r1` — `p2p_r2` — `p2p_r3`: the links have no address yet. `p2p_r1` holds the
network `{lan1}`, `p2p_r3` the network `{lan3}`, each on its `lo`. `p2p_r2` and `p2p_r3` have a router
address on `lo`: `{id2}` and `{id3}`.

1. The link `p2p_l12` is a /31: give `{r1}` to `p2p_r1` (`eth0`) and `{r2}` to `p2p_r2` (`eth0`), and
   check that they ping each other.
2. The link `p2p_l23` is **unnumbered**: no address on `eth1` of `p2p_r2` nor on `eth0` of `p2p_r3`.
   Make `p2p_r2` reach `{id3_ip}` and `p2p_r3` reach `{id2_ip}`.
3. `p2p_r3` reaches everything through a default route via `{id2_ip}`.
4. The two networks reach each other: `ping -I {lan1_host} {lan3_host}` on `p2p_r1`.
""": """
Section @@ref:p2p@@. `p2p_r1` — `p2p_r2` — `p2p_r3` : les liens n'ont pas encore d'adresse. `p2p_r1` porte le
réseau `{lan1}`, `p2p_r3` le réseau `{lan3}`, chacun sur son `lo`. `p2p_r2` et `p2p_r3` ont une adresse de
routeur sur `lo` : `{id2}` et `{id3}`.

1. Le lien `p2p_l12` est un /31 : donnez `{r1}` à `p2p_r1` (`eth0`) et `{r2}` à `p2p_r2` (`eth0`), et vérifiez
   qu'ils se joignent par ping.
2. Le lien `p2p_l23` est **non numéroté** : aucune adresse sur `eth1` de `p2p_r2` ni sur `eth0` de `p2p_r3`.
   Faites en sorte que `p2p_r2` joigne `{id3_ip}` et que `p2p_r3` joigne `{id2_ip}`.
3. `p2p_r3` joint tout par une route par défaut via `{id2_ip}`.
4. Les deux réseaux se joignent : `ping -I {lan1_host} {lan3_host}` sur `p2p_r1`.
""",
    """
**Hint 1.** Both links are in section @@ref:p2p@@: the two addresses of a /31 in its first paragraph,
then the two ways of telling the kernel that a neighbour without a subnet is on the link.
""": """
**Indice 1.** Les deux liens sont dans la section @@ref:p2p@@ : les deux adresses d'un /31 dans son
premier paragraphe, puis les deux façons de dire au noyau qu'un voisin sans sous-réseau est sur le lien.
""",
    """
**Hint 2.**

- The order matters on `p2p_r2` and `p2p_r3`: first the route that puts the neighbour's /32 on the
  interface (`dev`, without `via`), then the routes through that neighbour. In the other order the
  kernel answers `Error: Nexthop has invalid gateway.`
- An unnumbered link needs its /32 route at **both** ends: with one end only, the ping gets no answer.
- `p2p_r2`, in the middle, must know both networks. If a plain ping from `p2p_r1` works but the one with
  `-I {lan1_host}` gets nothing, `p2p_r2` has no route back to `{lan1}`.
""": """
**Indice 2.**

- L'ordre compte sur `p2p_r2` et `p2p_r3` : d'abord la route qui place le /32 du voisin sur l'interface
  (`dev`, sans `via`), puis les routes par ce voisin. Dans l'autre ordre, le noyau répond
  `Error: Nexthop has invalid gateway.`
- Un lien non numéroté demande sa route /32 aux **deux** extrémités : avec une seule, le ping reste sans
  réponse.
- `p2p_r2`, au milieu, doit connaître les deux réseaux. Si un simple ping depuis `p2p_r1` fonctionne
  mais que celui avec `-I {lan1_host}` n'obtient rien, `p2p_r2` n'a pas de route de retour vers
  `{lan1}`.
""",
    """
**Hint 3.** On `p2p_r1`:

```
ip addr add {r1} dev eth0
ip route add {lan3} via {r2_ip}
```

On `p2p_r2`:

```
ip addr add {r2} dev eth0
ip route add {id3_ip}/32 dev eth1
ip route add {lan3} via {id3_ip}
ip route add {lan1} via {r1_ip}
```

On `p2p_r3`:

```
ip route add {id2_ip}/32 dev eth0
ip route add default via {id2_ip}
```
""": """
**Indice 3.** Sur `p2p_r1` :

```
ip addr add {r1} dev eth0
ip route add {lan3} via {r2_ip}
```

Sur `p2p_r2` :

```
ip addr add {r2} dev eth0
ip route add {id3_ip}/32 dev eth1
ip route add {lan3} via {id3_ip}
ip route add {lan1} via {r1_ip}
```

Sur `p2p_r3` :

```
ip route add {id2_ip}/32 dev eth0
ip route add default via {id2_ip}
```
""",
    """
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
""": """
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

(`ip route add default via {id2_ip} dev eth0 onlink` sur `p2p_r3` fonctionne sans sa route /32.)
Évaluation : `p2p_slash31` (2), `p2p_link_pings` (1, avec les adresses), `p2p_unnumbered` (2 : `p2p_r2` joint
`{id3_ip}` par ping, aucune adresse de sous-réseau sur le lien), `p2p_lans` (3, avec le lien non numéroté),
`p2p_r3_default` (2).
""",
    "the /31 addresses of p2p_l12": "les adresses /31 de p2p_l12",
    "the two ends of the /31 ping": "les deux extrémités du /31 se joignent par ping",
    "p2p_r2 reaches p2p_r3 over the unnumbered link": "p2p_r2 joint p2p_r3 par le lien non numéroté",
    "the networks of p2p_r1 and p2p_r3 reach each other": "les réseaux de p2p_r1 et de p2p_r3 se joignent",
    "p2p_r3's default route via p2p_r2": "la route par défaut de p2p_r3 via p2p_r2",
    "Part 5 — Two routers on one LAN (site lan)": "Partie 5 — Deux routeurs sur un même LAN (site lan)",
    "Two routers on one LAN (site lan)": "Deux routeurs sur un même LAN (site lan)",
    """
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
""": """
Section @@ref:lan@@. Sur `lan_lan`, `lan_h1` a une seule route par défaut, par `lan_r1` (le chemin vers
`lan_x1`, `{x1}`). Le réseau `lan_lab` (`{lab}`, avec `lan_x2`, `{x2}`) est derrière l'autre routeur, `lan_r2`.
`lan_dev` (`{dev}`) est un boîtier sur lequel personne ne peut se connecter : son masque est faux et il n'a pas de
passerelle.

1. Depuis `lan_h1`, faites un ping vers `{x2}` et regardez ce qu'affiche `ping`, puis `ip route get {x2}` : qui a
   corrigé le chemin, et combien de temps `lan_h1` s'en souviendra-t-il ?
2. Donnez à `lan_h1` sa propre route vers `lan_lab` par `lan_r2`, et rendez-la permanente dans son
   `/etc/network/interfaces` (bloc de `eth0`).
3. Empêchez `lan_r1` d'envoyer des redirections ICMP.
4. Sans toucher à `lan_dev`, faites en sorte qu'il joigne `lan_x1` : sur `lan_r1`, le proxy ARP sur son `eth0`.
   Quelle adresse MAC `lan_dev` enregistre-t-il alors pour `{x1}` ?
5. Rendez permanents les paramètres des étapes 3 et 4 dans un fichier de `/etc/sysctl.d/` sur `lan_r1`.
""",
    """
**Hint 1.** Redirects, proxy ARP and the files of `/etc/sysctl.d/` are, in this order, in section
@@ref:lan@@. The line that adds a route in `/etc/network/interfaces` is at the end of section
@@ref:backup@@ (*Making the routes permanent*).
""": """
**Indice 1.** Les redirections, le proxy ARP et les fichiers de `/etc/sysctl.d/` sont, dans cet ordre,
dans la section @@ref:lan@@. La ligne qui ajoute une route dans `/etc/network/interfaces` est à la fin
de la section @@ref:backup@@ (*Rendre les routes permanentes*).
""",
    """
**Hint 2.**

- Do step 1 before step 2: once `lan_h1` has its own route, `lan_r1` no longer sees these packets and
  sends no redirect. Let `ping` run for a few seconds: `lan_h1` ignores the first redirect and keeps the
  second.
- Test the file and not only the command: `ifdown eth0; ifup eth0` on `lan_h1`, then `ip route`. The
  `up` line must stand in the stanza of `eth0`, under its `address`.
- Read both redirect settings again (`all` **and** `eth0`): one left at 1 is enough for `lan_r1` to go
  on sending them.
- To test proxy ARP without opening `lan_dev`, ping `{dev}` from `lan_x1`: the reply of the appliance
  needs the same ARP answer. `tcpdump -eni eth0 arp` on `lan_r1` shows who answers, and with which MAC
  address.
""": """
**Indice 2.**

- Faites l'étape 1 avant l'étape 2 : une fois que `lan_h1` a sa propre route, `lan_r1` ne voit plus ces
  paquets et n'envoie plus de redirection. Laissez tourner `ping` quelques secondes : `lan_h1` ignore la
  première redirection et retient la deuxième.
- Testez le fichier et pas seulement la commande : `ifdown eth0; ifup eth0` sur `lan_h1`, puis
  `ip route`. La ligne `up` doit être dans le bloc de `eth0`, sous son `address`.
- Relisez les deux paramètres des redirections (`all` **et** `eth0`) : un seul resté à 1 suffit pour que
  `lan_r1` continue d'en envoyer.
- Pour tester le proxy ARP sans ouvrir `lan_dev`, faites un ping vers `{dev}` depuis `lan_x1` : la
  réponse du boîtier a besoin de la même réponse ARP. `tcpdump -eni eth0 arp` sur `lan_r1` montre qui
  répond, et avec quelle adresse MAC.
""",
    """
**Hint 3.** On `lan_h1`:

```
ip route add {lab} via {r2}
```

and, in `/etc/network/interfaces`, at the end of the stanza of `eth0`:

```
    up ip route add {lab} via {r2}
```

On `lan_r1`, in `/etc/sysctl.d/90-lan.conf`:

```
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.eth0.send_redirects = 0
net.ipv4.conf.eth0.proxy_arp = 1
```

then `sysctl -p /etc/sysctl.d/90-lan.conf`, which applies the three settings at once.
""": """
**Indice 3.** Sur `lan_h1` :

```
ip route add {lab} via {r2}
```

et, dans `/etc/network/interfaces`, à la fin du bloc de `eth0` :

```
    up ip route add {lab} via {r2}
```

Sur `lan_r1`, dans `/etc/sysctl.d/90-lan.conf` :

```
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.eth0.send_redirects = 0
net.ipv4.conf.eth0.proxy_arp = 1
```

puis `sysctl -p /etc/sysctl.d/90-lan.conf`, qui applique aussitôt les trois paramètres.
""",
    """
**Solution.** The first replies come with a line `From {r1} icmp_seq=… Redirect Host(New nexthop: {r2})`.
After the second one, `ip route get {x2}` shows `via {r2} … cache <redirected> expires 300sec`. `lan_dev` asks
its ARP for `{x1}`, and `lan_r1` answers with the MAC of its `eth0`.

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
""": """
**Solution.** Les premières réponses arrivent avec une ligne `From {r1} icmp_seq=… Redirect Host(New nexthop: {r2})`.
Après la deuxième, `ip route get {x2}` montre `via {r2} … cache <redirected> expires 300sec`. `lan_dev` envoie sa
requête ARP pour `{x1}`, et `lan_r1` répond avec la MAC de son `eth0`.

Sur `lan_h1` : `ip route add {lab} via {r2}`, et dans `/etc/network/interfaces`, bloc `eth0` :
`up ip route add {lab} via {r2}`. Sur `lan_r1` :

```
sysctl -w net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0 net.ipv4.conf.eth0.proxy_arp=1
cat > /etc/sysctl.d/90-lan.conf <<EOF
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.eth0.send_redirects = 0
net.ipv4.conf.eth0.proxy_arp = 1
EOF
```

Évaluation : `lan_host_route` (3), `lan_host_reaches_lab` (2, avec la route), `lan_redirects_off` (2 : `all` et
`eth0` à 0), `lan_proxy_arp` (3 : `lan_dev` joint `{x1}` par ping), `lan_route_saved` (2), `lan_sysctls_saved`
(2).
""",
    "lan_h1's route to lan_lab through lan_r2": "la route de lan_h1 vers lan_lab par lan_r2",
    "lan_h1 reaches lan_x2": "lan_h1 joint lan_x2",
    "lan_r1 sends no ICMP redirect": "lan_r1 n'envoie aucune redirection ICMP",
    "lan_dev reaches lan_x1": "lan_dev joint lan_x1",
    "lan_h1's route in /etc/network/interfaces": "la route de lan_h1 dans /etc/network/interfaces",
    "lan_r1's settings in /etc/sysctl.d": "les paramètres de lan_r1 dans /etc/sysctl.d",
    "Part 6 — The source address of a router (site src)": "Partie 6 — L'adresse source d'un routeur (site src)",
    "The source address of a router (site src)": "L'adresse source d'un routeur (site src)",
    """
Section @@ref:src@@. The monitoring server `src_mon` (`{mon}`, behind `src_r2`) must see the router
`src_r1` under one name: its management address `{mgmt}`, on its `lo`. `src_r1` reaches everything
through its default route via `src_r2`; `src_r2` knows nothing of `src_r1`'s networks. An HTTP server
on `src_mon` prints the address it sees: `curl http://{mon}/` on `src_r1` (line `CLIENT_IP`).

1. Make `src_mon` reach the management address and the network `src_lan` of `src_r1` (`{lan}`).
2. Make every packet `src_r1` sends to `src_mon` leave with the management address as source.
""": """
Section @@ref:src@@. Le serveur de supervision `src_mon` (`{mon}`, derrière `src_r2`) doit voir le routeur
`src_r1` sous un seul nom : son adresse de gestion `{mgmt}`, sur son `lo`. `src_r1` joint tout par sa route par
défaut via `src_r2` ; `src_r2` ne connaît rien des réseaux de `src_r1`. Un serveur HTTP sur `src_mon` affiche
l'adresse qu'il voit : `curl http://{mon}/` sur `src_r1` (ligne `CLIENT_IP`).

1. Faites en sorte que `src_mon` joigne l'adresse de gestion et le réseau `src_lan` de `src_r1` (`{lan}`).
2. Faites en sorte que tout paquet que `src_r1` envoie à `src_mon` parte avec l'adresse de gestion comme source.
""",
    """
**Hint 1.** The `src` hint and its command are in section @@ref:src@@, whose last paragraph says what
the neighbours need for such an address to be reachable.
""": """
**Indice 1.** L'indication `src` et sa commande sont dans la section @@ref:src@@, dont le dernier
paragraphe dit ce qu'il faut aux voisins pour qu'une telle adresse soit joignable.
""",
    """
**Hint 2.**

- Start with `src_r2`: as long as it has no route to the management address, `curl` stays stuck as soon
  as `src_r1` uses that address (the replies are lost).
- On `src_r1`, change the default route it already has with `replace`: `add` answers
  `RTNETLINK answers: File exists`.
- `Error: Invalid prefsrc address.` means that the address after `src` is not one of `src_r1`'s.
- `ip route get {mon}` on `src_r1` shows the source before any packet leaves; the ping that proves step
  1 is made from `src_mon`.
""": """
**Indice 2.**

- Commencez par `src_r2` : tant qu'il n'a pas de route vers l'adresse de gestion, `curl` reste bloqué
  dès que `src_r1` utilise cette adresse (les réponses se perdent).
- Sur `src_r1`, modifiez la route par défaut qu'il a déjà avec `replace` : `add` répond
  `RTNETLINK answers: File exists`.
- `Error: Invalid prefsrc address.` veut dire que l'adresse qui suit `src` n'est pas une adresse de
  `src_r1`.
- `ip route get {mon}` sur `src_r1` montre la source avant qu'aucun paquet ne parte ; le ping qui prouve
  l'étape 1 se fait depuis `src_mon`.
""",
    """
**Hint 3.** On `src_r2`:

```
ip route add {mgmt}/32 via {l12}
ip route add {lan} via {l12}
```

On `src_r1`:

```
ip route replace default via {r2} src {mgmt}
```
""": """
**Indice 3.** Sur `src_r2` :

```
ip route add {mgmt}/32 via {l12}
ip route add {lan} via {l12}
```

Sur `src_r1` :

```
ip route replace default via {r2} src {mgmt}
```
""",
    """
**Solution.** Without a hint `src_r1` uses the address of its outgoing interface, `{l12}`. On `src_r2`:

```
ip route add {mgmt}/32 via {l12}
ip route add {lan} via {l12}
```

On `src_r1`: `ip route replace default via {r2} src {mgmt}`. Grading: `src_mgmt_reachable` (2),
`src_client_address` (4: the echo server sees `{mgmt}`), `src_route_hint` (1: `ip route get` shows the
`src`), `src_lan_reachable` (3).
""": """
**Solution.** Sans indication `src`, `src_r1` utilise l'adresse de son interface de sortie, `{l12}`. Sur
`src_r2` :

```
ip route add {mgmt}/32 via {l12}
ip route add {lan} via {l12}
```

Sur `src_r1` : `ip route replace default via {r2} src {mgmt}`. Évaluation : `src_mgmt_reachable` (2),
`src_client_address` (4 : le serveur d'écho voit `{mgmt}`), `src_route_hint` (1 : `ip route get` montre le
`src`), `src_lan_reachable` (3).
""",
    "src_mon reaches the management address": "src_mon joint l'adresse de gestion",
    "src_mon sees src_r1 under its management address": "src_mon voit src_r1 sous son adresse de gestion",
    "the src of src_r1's route": "le src de la route de src_r1",
    "src_mon reaches src_lan": "src_mon joint src_lan",
    "Part 7 — Backup routes and link failures (site bak)": "Partie 7 — Routes de secours et pannes de lien (site bak)",
    "Backup routes and link failures (site bak)": "Routes de secours et pannes de lien (site bak)",
    """
Sections @@ref:backup@@ and @@ref:fix@@. `bak_r1` and `bak_r2` are linked twice: through the operator
`bak_carrier` (the primary path, subnet `{c}`) and through the slow link `bak_b12` (`{b}`, 20 ms each
way). Their interfaces are configured by ifupdown (`/etc/network/interfaces`).

1. On both routers, a route to the other LAN through the carrier, and a **backup** route of the same
   prefix through `bak_b12` with a higher metric. Check that `bak_h1` pings `bak_h2` (about 1 ms).
2. On `bak_r1` only: `ip link set eth1 down`. Look at `ip route` on `bak_r1`, ping `bak_h2` from
   `bak_h1`, then look at `ip route get` on `bak_r2`. Why does the ping fail although `bak_r1` uses its
   backup? Then `ip link set eth1 up`: what became of the primary route? Put it back.
3. Cut the carrier: `ip link set eth1 down` on `bak_carrier`. Ping again for 20 s from `bak_h1`, and look
   at `ip route get` and `ip neigh` on `bak_r1`. Then `ip link set eth1 up` on `bak_carrier`.
4. Make both routes permanent on both routers: each in the stanza of the interface it leaves by.
   `ifdown eth1; ifup eth1` then puts the primary route back.
5. Against a cable pulled out of the routers' own `eth1`: make both routers ignore the routes of
   `eth1` when it loses its carrier.
""": """
Sections @@ref:backup@@ et @@ref:fix@@. `bak_r1` et `bak_r2` sont reliés deux fois : par l'opérateur
`bak_carrier` (le chemin principal, sous-réseau `{c}`) et par le lien lent `bak_b12` (`{b}`, 20 ms dans chaque
sens). Leurs interfaces sont configurées par ifupdown (`/etc/network/interfaces`).

1. Sur les deux routeurs, une route vers l'autre LAN par l'opérateur, et une route **de secours** du même préfixe
   par `bak_b12` avec une métrique plus élevée. Vérifiez que `bak_h1` joint `bak_h2` par ping (environ 1 ms).
2. Sur `bak_r1` seulement : `ip link set eth1 down`. Regardez `ip route` sur `bak_r1`, faites un ping de
   `bak_h2` depuis `bak_h1`, puis regardez `ip route get` sur `bak_r2`. Pourquoi le ping échoue-t-il alors que
   `bak_r1` utilise sa route de secours ? Puis `ip link set eth1 up` : qu'est devenue la route principale ?
   Rétablissez-la.
3. Coupez l'opérateur : `ip link set eth1 down` sur `bak_carrier`. Refaites un ping pendant 20 s depuis `bak_h1`,
   et regardez `ip route get` et `ip neigh` sur `bak_r1`. Puis `ip link set eth1 up` sur `bak_carrier`.
4. Rendez les deux routes permanentes sur les deux routeurs : chacune dans le bloc de l'interface par laquelle elle
   sort. `ifdown eth1; ifup eth1` rétablit alors la route principale.
5. Contre un câble débranché de l'interface `eth1` des routeurs eux-mêmes : faites en sorte que les deux routeurs
   ignorent les routes de `eth1` quand elle perd sa porteuse.
""",
    """
**Hint 1.** Section @@ref:backup@@ has it all: the two routes with their metrics, the three kinds of
failure in the order of steps 2, 5 and 3 (the setting of step 5 is in the second one), and at its end
the `up` lines of `/etc/network/interfaces`.
""": """
**Indice 1.** Tout est dans la section @@ref:backup@@ : les deux routes avec leurs métriques, les trois
sortes de panne dans l'ordre des étapes 2, 5 et 3 (le paramètre de l'étape 5 est dans la deuxième), et à
la fin les lignes `up` de `/etc/network/interfaces`.
""",
    """
**Hint 2.**

- On each router, both routes have the prefix of the **other** LAN; only the next hop (the address of
  the other router on the link used) and the metric change. `RTNETLINK answers: File exists` for the
  second one means that it has the same metric as the first.
- Step 2: follow the reply as well as the request. `ip route get <address of bak_h1>` on `bak_r2` tells
  by which link the reply leaves.
- After an `ip link set eth1 down` then `up`, `ifup eth1` alone adds nothing (`already configured`):
  `ifdown eth1; ifup eth1`, and look at `ip route` on both routers.
- Before the evaluation, `eth1` of `bak_carrier` is up again, and `ip route get` gives the address on
  the carrier's side on `bak_r1` **and** on `bak_r2`.
""": """
**Indice 2.**

- Sur chaque routeur, les deux routes ont le préfixe de l'**autre** LAN ; seuls changent le prochain
  saut (l'adresse de l'autre routeur sur le lien utilisé) et la métrique.
  `RTNETLINK answers: File exists` pour la seconde veut dire qu'elle a la même métrique que la première.
- Étape 2 : suivez la réponse autant que la requête. `ip route get <adresse de bak_h1>` sur `bak_r2` dit
  par quel lien la réponse part.
- Après un `ip link set eth1 down` puis `up`, `ifup eth1` seul n'ajoute rien (`already configured`) :
  `ifdown eth1; ifup eth1`, puis regardez `ip route` sur les deux routeurs.
- Avant l'évaluation, `eth1` de `bak_carrier` est de nouveau actif, et `ip route get` donne l'adresse du
  côté de l'opérateur sur `bak_r1` **et** sur `bak_r2`.
""",
    """
**Hint 3.** On `bak_r1`:

```
ip route add {lan2} via {r2c} metric 10
ip route add {lan2} via {r2b} metric 100
sysctl -w net.ipv4.conf.eth1.ignore_routes_with_linkdown=1
```

On `bak_r2`:

```
ip route add {lan1} via {r1c} metric 10
ip route add {lan1} via {r1b} metric 100
sysctl -w net.ipv4.conf.eth1.ignore_routes_with_linkdown=1
```

In `/etc/network/interfaces` of each router, the same two routes, each on a line `up ip route add …`:
the one with `metric 10` at the end of the stanza of `eth1`, the one with `metric 100` at the end of
that of `eth2`.
""": """
**Indice 3.** Sur `bak_r1` :

```
ip route add {lan2} via {r2c} metric 10
ip route add {lan2} via {r2b} metric 100
sysctl -w net.ipv4.conf.eth1.ignore_routes_with_linkdown=1
```

Sur `bak_r2` :

```
ip route add {lan1} via {r1c} metric 10
ip route add {lan1} via {r1b} metric 100
sysctl -w net.ipv4.conf.eth1.ignore_routes_with_linkdown=1
```

Dans `/etc/network/interfaces` de chaque routeur, les deux mêmes routes, chacune sur une ligne
`up ip route add …` : celle avec `metric 10` à la fin du bloc de `eth1`, celle avec `metric 100` à la
fin de celui de `eth2`.
""",
    """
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
entry of `{r2c}` in `ip neigh` turns `INCOMPLETE` then `FAILED`; the backup never takes over (*Static
routing 3* does it with BFD).

Grading: `bak_r1_routes` and `bak_r2_routes` (2 each: both routes, the primary with the lower metric),
`bak_hosts_reach` (2), `bak_primary_path` (2: both routers use the carrier), `bak_r1_saved` and
`bak_r2_saved` (2 each: each route in the stanza of its interface, the metrics in the same order),
`bak_ignore_linkdown` (2: `eth1`, or `all`, on both routers).
""": """
**Solution.** Sur `bak_r1` (sur `bak_r2`, la même chose avec `{lan1}`, `{r1c}` et `{r1b}`) :

```
ip route add {lan2} via {r2c} metric 10
ip route add {lan2} via {r2b} metric 100
sysctl -w net.ipv4.conf.eth1.ignore_routes_with_linkdown=1
```

et dans `/etc/network/interfaces`, `up ip route add {lan2} via {r2c} metric 10` dans le bloc de `eth1`,
`up ip route add {lan2} via {r2b} metric 100` dans celui de `eth2`.

Étape 2 : `bak_r1` a retiré la route principale et utilise la route de secours, mais `bak_r2` envoie toujours ses
réponses par l'opérateur, son propre `eth1` étant actif : une panne vue par une seule extrémité coupe les deux
sens. Après `up`, la route principale a disparu (`ip route add` de nouveau, ou `ifdown eth1; ifup eth1` une fois
qu'elle est dans le fichier). Étape 3 : rien ne bouge : `eth1` reste `UP`, `ip route get` désigne toujours
l'opérateur, et l'entrée de `{r2c}` dans `ip neigh` passe à `INCOMPLETE` puis à `FAILED` ; la route de secours ne
prend jamais le relais (*Routage statique 3* le fait avec BFD).

Évaluation : `bak_r1_routes` et `bak_r2_routes` (2 chacun : les deux routes, la principale avec la métrique la plus
basse), `bak_hosts_reach` (2), `bak_primary_path` (2 : les deux routeurs passent par l'opérateur), `bak_r1_saved` et
`bak_r2_saved` (2 chacun : chaque route dans le bloc de son interface, les métriques dans le même ordre),
`bak_ignore_linkdown` (2 : `eth1`, ou `all`, sur les deux routeurs).
""",
    "primary and backup routes on bak_r1": "routes principale et de secours sur bak_r1",
    "primary and backup routes on bak_r2": "routes principale et de secours sur bak_r2",
    "bak_h1 reaches bak_h2": "bak_h1 joint bak_h2",
    "both routers use the carrier": "les deux routeurs passent par l'opérateur",
    "bak_r1's routes in /etc/network/interfaces": "les routes de bak_r1 dans /etc/network/interfaces",
    "bak_r2's routes in /etc/network/interfaces": "les routes de bak_r2 dans /etc/network/interfaces",
    "the routes of eth1 ignored without carrier": "les routes de eth1 ignorées sans porteuse",
    "Part 8 — Troubleshooting (site fix)": "Partie 8 — Dépannage (site fix)",
    "Troubleshooting (site fix)": "Dépannage (site fix)",
    """
Section @@ref:fix@@. `fix_h1` — `fix_r1` — `fix_r2` (with `fix_h2`) — `fix_r3` — `fix_h3`: every host
must ping the two others. Somebody configured the site, and **seven faults** keep it from working: a
router that does not forward, a wrong mask, a next hop that does not exist, a missing return route, a
forgotten null route, a wrong default route, and a route whose prefix is too long.

Find and fix each fault, on the machine that holds it. Use the method of section @@ref:fix@@: what
`ping` prints, then `ip route get`, `ip neigh` and `tcpdump` hop by hop, in both directions.
""": """
Section @@ref:fix@@. `fix_h1` — `fix_r1` — `fix_r2` (avec `fix_h2`) — `fix_r3` — `fix_h3` : chaque hôte doit
joindre les deux autres par ping. Quelqu'un a configuré le site, et **sept pannes** l'empêchent de fonctionner : un
routeur qui ne retransmet pas les paquets, un mauvais masque, un prochain saut qui n'existe pas, une route de
retour manquante, une route nulle oubliée, une mauvaise route par défaut, et une route dont le préfixe est trop
long.

Trouvez et corrigez chaque panne, sur la machine qui la porte. Appliquez la méthode de la section @@ref:fix@@ : ce
qu'affiche `ping`, puis `ip route get`, `ip neigh` et `tcpdump` saut par saut, dans les deux sens.
""",
    """
**Hint 1.** The table of section @@ref:fix@@ goes from what `ping` prints to the place to look at, and
the list of commands under it is what to run on each machine. The prefix that each network should have
is in the column *prefix* of the addressing plan of the question "How the lab works".
""": """
**Indice 1.** Le tableau de la section @@ref:fix@@ mène de ce qu'affiche `ping` à l'endroit où regarder,
et la liste de commandes qui le suit est ce qu'il faut lancer sur chaque machine. Le préfixe que devrait
avoir chaque réseau est dans la colonne *préfixe* du plan d'adressage de la question « Fonctionnement du
TP ».
""",
    """
**Hint 2.** Fix one thing at a time, then ping again: a fault hides the next one. For each machine of
the path:

- *Hosts*: is the mask of `ip -br addr` the one of the LAN? is the next hop of the default route an
  address that exists in the plan? `From <the host itself> … Destination Host Unreachable` points to one
  or the other.
- *Routers*: `sysctl net.ipv4.ip_forward`, then `ip route`, line by line: a type at the start of a line
  (`unreachable`, `blackhole`), a next hop that nobody has (`FAILED` in `ip neigh`), a prefix that does
  not hold the whole LAN, a LAN that has no line.
- When the ping prints nothing, `tcpdump -ni any icmp` on one machine of the path after the other: a
  request that enters a router and does not leave it is dropped there; a request that reaches the
  destination, and whose reply never comes back, is a fault of the **way back**.
""": """
**Indice 2.** Corrigez une seule chose à la fois, puis refaites le ping : une panne cache la suivante.
Pour chaque machine du chemin :

- *Hôtes* : le masque de `ip -br addr` est-il celui du LAN ? le prochain saut de la route par défaut
  est-il une adresse qui existe dans le plan ? `From <l'hôte lui-même> … Destination Host Unreachable`
  désigne l'un ou l'autre.
- *Routeurs* : `sysctl net.ipv4.ip_forward`, puis `ip route`, ligne par ligne : un type en début de
  ligne (`unreachable`, `blackhole`), un prochain saut que personne ne porte (`FAILED` dans `ip neigh`),
  un préfixe qui ne contient pas tout le LAN, un LAN qui n'a pas de ligne.
- Quand le ping n'affiche rien, `tcpdump -ni any icmp` sur une machine du chemin après l'autre : une
  requête qui entre dans un routeur et n'en sort pas y est jetée ; une requête qui atteint la
  destination, et dont la réponse ne revient jamais, est une panne du **chemin du retour**.
""",
    """
**Hint 3.** On `fix_h1`:

```
ip route replace default via {r1_lan1}
```

On `fix_h2`:

```
ip addr del {h2_wrong} dev eth0
ip addr add {h2_ok} dev eth0
ip route replace default via {r2_lan2}
```

On `fix_r1`:

```
ip route replace {lan3} via {r2_l12}
```

On `fix_r2`:

```
sysctl -w net.ipv4.ip_forward=1
ip route del blackhole {h3}/32
ip route del {low}
ip route add {lan3} via {r3_l23}
```

On `fix_r3`:

```
ip route add {lan1} via {r2_l23}
```
""": """
**Indice 3.** Sur `fix_h1` :

```
ip route replace default via {r1_lan1}
```

Sur `fix_h2` :

```
ip addr del {h2_wrong} dev eth0
ip addr add {h2_ok} dev eth0
ip route replace default via {r2_lan2}
```

Sur `fix_r1` :

```
ip route replace {lan3} via {r2_l12}
```

Sur `fix_r2` :

```
sysctl -w net.ipv4.ip_forward=1
ip route del blackhole {h3}/32
ip route del {low}
ip route add {lan3} via {r3_l23}
```

Sur `fix_r3` :

```
ip route add {lan1} via {r2_l23}
```
""",
    """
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
""": """
**Solution.** Les sept pannes et leur correction :

1. `fix_r2` ne retransmet pas les paquets : `sysctl -w net.ipv4.ip_forward=1` ;
2. `fix_h2` a un masque /16 (`{h2_wrong}`) : il croit que les autres hôtes sont sur son LAN et son ARP échoue
   (`From {h2} … Destination Host Unreachable`) : `ip addr del {h2_wrong} dev eth0; ip addr add {h2_ok}
   dev eth0; ip route replace default via {r2_lan2}` ;
3. `fix_r1` envoie `lan3` vers `{bad}`, qui n'existe pas : `ip route replace {lan3} via {r2_l12}` ;
4. `fix_r3` n'a pas de route de retour vers `lan1` (les requêtes de `fix_h1` arrivent, les réponses ne sont jamais
   envoyées) : `ip route add {lan1} via {r2_l23}` (ou une route par défaut) ;
5. `fix_r2` jette en silence les paquets vers `fix_h3` : `ip route del blackhole {h3}/32` ;
6. la route par défaut de `fix_h1` va vers `{bad_default}`, qui n'existe pas : `ip route replace default
   via {r1_lan1}` ;
7. `fix_r2` ne joint que `{low}` de `lan3`, sans `fix_h3` : `ip route del {low}; ip route add {lan3}
   via {r3_l23}`.

Évaluation : un élément de 2 points par panne (`fix_forwarding`, `fix_h2_mask`, `fix_r1_next_hop`,
`fix_r3_return`, `fix_blackhole`, `fix_h1_default`, `fix_r2_lan3`), et `fix_pings` (6 : un point par hôte qui
joint un autre hôte par ping).
""",
    "fix_r2 forwards": "fix_r2 retransmet les paquets",
    "fix_h2's mask": "le masque de fix_h2",
    "fix_r1's next hop towards lan3": "le prochain saut de fix_r1 vers lan3",
    "fix_r3's route back to lan1": "la route de retour de fix_r3 vers lan1",
    "no null route for fix_h3 on fix_r2": "plus de route nulle pour fix_h3 sur fix_r2",
    "fix_h1's default route": "la route par défaut de fix_h1",
    "fix_r2's route to the whole of lan3": "la route de fix_r2 vers tout lan3",
    "the three hosts reach each other": "les trois hôtes se joignent",
}}
