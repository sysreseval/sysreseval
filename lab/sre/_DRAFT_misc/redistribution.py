"""Route redistribution lab: exchanging routes between RIP, OSPF, BGP, static and connected routes.

IPv4 only, FRR on the ``netdev13`` image.  Eight independent sites, one per part (completing a part
gives all its points whatever the others).  In every site the routing protocols themselves are
given (adjacencies up, RIP running): the students only write the redistribution, its filters, tags,
distances and summaries.

- ``stat``: static, connected, kernel and default routes into OSPF (route-map on the connected
  networks, E1 / E2 metrics, a route added with ``ip route add`` that ``redistribute static``
  misses, ``default-information originate``);
- ``mut``: mutual redistribution RIP <-> OSPF at one border (seed metrics, the border's own
  connected networks);
- ``dual``: the same at two borders: the second border reaches the RIP networks through OSPF
  (distance 110 < 120), a naive redistribution there loops; fixed with tags (deny the routes that
  come back) and ``distance ospf external``;
- ``edge``: OSPF <-> BGP (OSPF into BGP filtered: origin incomplete, MED; the BGP default and one
  partner prefix into OSPF, never the whole table);
- ``fix``: a RIP / OSPF border shipped with four faults (RIP seed metric 15, a prefix-list without
  ``le``, a static route with a wrong next hop, no ``redistribute connected``);
- bonus ``sum`` (``summary-address`` with a tag on an ASBR), ``nssa`` (a stub area turned into an
  NSSA: type 7 LSAs translated to type 5 by the ABR) and ``agg`` (``aggregate-address
  summary-only`` of redistributed routes).

Grading reads ospfd (external LSAs, routes, areas), ripd (``show ip rip``: metrics and tags), bgpd
(the operator's table), the kernel routes and pings.  The states ``solve_<site>`` apply the
reference solution of one part, ``final`` all of them.
"""
import random
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Dict, List, Optional

from SRE import params
from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks
from net_config import set_net_config_entry, set_ip_forward
from ping import eval_ping
from frr import (
    RIP_ROUTE_PROTOCOLS, get_bgp_routes, get_kernel_routes, get_ospf_external_lsas, get_ospf_info,
    get_ospf_neighbors, get_ospf_nssa_lsas, get_rip_routes, is_ospf_protocol, is_rip_protocol, kernel_route_gateways,
    neighbor_is_full, rip_route_metric,
)

default_language = 'fr'
tr = make_tr(default_language)

title = tr("Redistribution : échanger des routes entre RIP, OSPF, BGP et routes statiques",
           en="Route redistribution: exchanging routes between RIP, OSPF, BGP and static routes",
           de="Redistribution: Routen zwischen RIP, OSPF, BGP und statischen Routen austauschen")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 120
eval_before_exit = True
record_sessions = False

# ---------------------------------------------------------------------------
# topology
# ---------------------------------------------------------------------------

# FRR machines (routers, operators' routers) in ethN order: the network of each interface
ROUTER_IFACES = {
    # part 1: static, connected, kernel and default routes into OSPF
    'stat_asbr': ['stat_lan', 'stat_mgmt', 'stat_l12', 'stat_lgw'],
    'stat_ospf1': ['stat_l12', 'stat_lan2'],
    # part 2: RIP <-> OSPF at one border
    'mut_rip1': ['mut_lan1', 'mut_lrb'],
    'mut_b': ['mut_lrb', 'mut_lbo'],
    'mut_ospf1': ['mut_lbo', 'mut_lan2'],
    # part 3: RIP <-> OSPF at two borders
    'dual_rip1': ['dual_l1b1', 'dual_l1b2', 'dual_l12'],
    'dual_rip2': ['dual_l12', 'dual_l23'],
    'dual_rip3': ['dual_l23', 'dual_lan3'],
    'dual_b1': ['dual_l1b1', 'dual_lb1o'],
    'dual_b2': ['dual_l1b2', 'dual_lb2o'],
    'dual_ospf1': ['dual_lb1o', 'dual_lb2o', 'dual_lano'],
    # part 4: OSPF <-> BGP
    'edge_b': ['edge_l12', 'edge_lisp'],
    'edge_ospf1': ['edge_l12', 'edge_lan1', 'edge_lan2'],
    'edge_isp': ['edge_lisp', 'edge_linet'],
    # part 5: troubleshooting
    'fix_rip1': ['fix_lan1', 'fix_lrb'],
    'fix_b': ['fix_lrb', 'fix_lbo', 'fix_lgw'],
    'fix_ospf1': ['fix_lbo', 'fix_lan2'],
    # bonus: summarisation on an ASBR
    'sum_asbr': ['sum_l12', 'sum_lgw'],
    'sum_ospf1': ['sum_l12'],
    # bonus: NSSA
    'nssa_core': ['nssa_l01'],
    'nssa_abr': ['nssa_l01', 'nssa_l12'],
    'nssa_asbr': ['nssa_l12', 'nssa_lgw'],
    # bonus: BGP aggregation
    'agg_b': ['agg_l12', 'agg_lisp'],
    'agg_ospf1': ['agg_l12'],
    'agg_isp': ['agg_lisp'],
}
# hosts (one interface, eth0): their network and the router of their default route; the gateways
# (``*_gw``: networks on their lo, reached by static routes) are hosts too
HOSTS = {
    'stat_h1': ('stat_lan', 'stat_asbr'),
    'stat_h2': ('stat_lan2', 'stat_ospf1'),
    'stat_gw': ('stat_lgw', 'stat_asbr'),
    'mut_h1': ('mut_lan1', 'mut_rip1'),
    'mut_h2': ('mut_lan2', 'mut_ospf1'),
    'dual_h1': ('dual_lan3', 'dual_rip3'),
    'dual_h2': ('dual_lano', 'dual_ospf1'),
    'edge_h1': ('edge_lan1', 'edge_ospf1'),
    'edge_inet': ('edge_linet', 'edge_isp'),
    'fix_h1': ('fix_lan1', 'fix_rip1'),
    'fix_h2': ('fix_lan2', 'fix_ospf1'),
    'fix_gw': ('fix_lgw', 'fix_b'),
    'sum_gw': ('sum_lgw', 'sum_asbr'),
    'nssa_gw': ('nssa_lgw', 'nssa_asbr'),
}
# point-to-point links (/30): the first machine gets .1, the second .2
LINKS = {
    'stat_l12': ('stat_asbr', 'stat_ospf1'), 'stat_lgw': ('stat_asbr', 'stat_gw'),
    'mut_lrb': ('mut_rip1', 'mut_b'), 'mut_lbo': ('mut_b', 'mut_ospf1'),
    'dual_l1b1': ('dual_rip1', 'dual_b1'), 'dual_l1b2': ('dual_rip1', 'dual_b2'),
    'dual_l12': ('dual_rip1', 'dual_rip2'), 'dual_l23': ('dual_rip2', 'dual_rip3'),
    'dual_lb1o': ('dual_b1', 'dual_ospf1'), 'dual_lb2o': ('dual_b2', 'dual_ospf1'),
    'edge_l12': ('edge_b', 'edge_ospf1'), 'edge_lisp': ('edge_isp', 'edge_b'),
    'fix_lrb': ('fix_rip1', 'fix_b'), 'fix_lbo': ('fix_b', 'fix_ospf1'), 'fix_lgw': ('fix_b', 'fix_gw'),
    'sum_l12': ('sum_asbr', 'sum_ospf1'), 'sum_lgw': ('sum_asbr', 'sum_gw'),
    'nssa_l01': ('nssa_core', 'nssa_abr'), 'nssa_l12': ('nssa_abr', 'nssa_asbr'),
    'nssa_lgw': ('nssa_asbr', 'nssa_gw'),
    'agg_l12': ('agg_b', 'agg_ospf1'), 'agg_lisp': ('agg_isp', 'agg_b'),
}
# broadcast networks (/24): FRR machines get .1, .2... in the order of ROUTER_IFACES, hosts a random address
LANS = [n for n in dict.fromkeys(n for nets in ROUTER_IFACES.values() for n in nets) if n not in LINKS]

_TOPOLOGY: Dict[str, Dict[str, int]] = {}
for _m, _nets in ROUTER_IFACES.items():
    for _i, _n in enumerate(_nets):
        _TOPOLOGY.setdefault(_n, {})[_m] = _i
for _h, (_n, _gw) in HOSTS.items():
    _TOPOLOGY.setdefault(_n, {})[_h] = 0
MACHINES = list(ROUTER_IFACES) + list(HOSTS)

SITE_NUMBER = {'stat': 1, 'mut': 2, 'dual': 3, 'edge': 4, 'fix': 5, 'sum': 6, 'nssa': 7, 'agg': 8}
SITE_COLORS = {'stat': 'lightblue', 'mut': 'palegreen', 'dual': 'khaki', 'edge': 'plum', 'fix': 'lightsalmon',
               'sum': 'lightcyan', 'nssa': 'mistyrose', 'agg': 'wheat'}
ISPS = ('edge_isp', 'agg_isp')
GATEWAYS = ('stat_gw', 'fix_gw', 'sum_gw', 'nssa_gw')
ROUTERS = list(ROUTER_IFACES)

# the networks of each routing domain (what `router ospf` / `router rip` cover at start)
OSPF_NETS = {
    'stat_asbr': ['stat_l12'], 'stat_ospf1': ['stat_l12', 'stat_lan2'],
    'mut_b': ['mut_lbo'], 'mut_ospf1': ['mut_lbo', 'mut_lan2'],
    'dual_b1': ['dual_lb1o'], 'dual_b2': ['dual_lb2o'], 'dual_ospf1': ['dual_lb1o', 'dual_lb2o', 'dual_lano'],
    'edge_b': ['edge_l12'], 'edge_ospf1': ['edge_l12', 'edge_lan1', 'edge_lan2'],
    'fix_b': ['fix_lbo'], 'fix_ospf1': ['fix_lbo', 'fix_lan2'],
    'sum_asbr': ['sum_l12'], 'sum_ospf1': ['sum_l12'],
    'nssa_core': ['nssa_l01'], 'nssa_abr': ['nssa_l01', 'nssa_l12'], 'nssa_asbr': ['nssa_l12'],
    'agg_b': ['agg_l12'], 'agg_ospf1': ['agg_l12'],
}
RIP_NETS = {
    'mut_rip1': ['mut_lan1', 'mut_lrb'], 'mut_b': ['mut_lrb'],
    'dual_rip1': ['dual_l1b1', 'dual_l1b2', 'dual_l12'], 'dual_rip2': ['dual_l12', 'dual_l23'],
    'dual_rip3': ['dual_l23', 'dual_lan3'], 'dual_b1': ['dual_l1b1'], 'dual_b2': ['dual_l1b2'],
    'fix_rip1': ['fix_lan1', 'fix_lrb'], 'fix_b': ['fix_lrb'],
}
BGP_ROUTERS = ('edge_b', 'edge_isp', 'agg_b', 'agg_isp')
# networks of hosts: passive in OSPF / RIP
HOST_NETS = {n for n, _gw in HOSTS.values()} | {'stat_lan', 'edge_lan2'}
NSSA_AREA = 1                       # the area of the nssa site (area 0 elsewhere)

PUBLIC_POOL = IPv4Network("198.18.0.0/15")   # company blocks, partner and "Internet" prefixes
ISP_AS = 65010
RIP_TIMERS = (10, 60, 40)           # update, timeout, garbage (FRR default 30 180 120)
SUM_COUNT = 7                       # static /24 of the sum site: the /21 but its first /24 (see sum_nets())
AGG_COUNT = 4                       # /24 of the agg site (an aligned /22)
# OSPF: cost of an interface of a container (10 Gbit/s, reference 100 Gbit/s)
DEFAULT_COST = 10
# FRR defaults: seed metric of a route redistributed into RIP, into OSPF (type 2), the distances
RIP_DEFAULT_SEED = 1
OSPF_DEFAULT_METRIC = 20
OSPF_DISTANCE, RIP_DISTANCE, KERNEL_DISTANCE = 110, 120, 0
DUAL_EXTERNAL_DISTANCE = 125        # reference solution of the dual site
FIX_SEED = 2                        # reference solution of the fix site
FIX_BAD_SEED = 15
# OSPF MaxAge: an LSA flushed by its router (a route no longer redistributed, the /24 replaced by a
# summary) stays in the databases at this age for some seconds; it no longer counts (seen live)
OSPF_MAX_AGE = 3600
# waits of the reference states: until every expected route is there (or gone), at most
# CONVERGE_MAX s, then SETTLE s (triggered updates, the 5 s aggregation timer of OSPF)
CONVERGE_MAX = 90
SETTLE = 8
# A form answer picked from a short list is graded for the instructor only: shown in a
# self-evaluation, its grade would let a student try every choice. Typed answers count in both.
CHOICE_SCOPE = params.EXO_EVAL_SCOPE

_FRR_DAEMON_NAMES = ('bgpd', 'ospfd', 'ospf6d', 'ripd', 'ripngd', 'isisd', 'pimd', 'pim6d', 'ldpd', 'nhrpd',
                     'eigrpd', 'babeld', 'sharpd', 'pbrd', 'bfdd', 'fabricd', 'vrrpd', 'pathd')
_FRR_DAEMON_OPTIONS = """
vtysh_enable=yes
zebra_options="  -A 127.0.0.1 -s 90000000"
mgmtd_options="  -A 127.0.0.1"
bgpd_options="   -A 127.0.0.1"
ospfd_options="  -A 127.0.0.1"
ospf6d_options=" -A ::1"
ripd_options="   -A 127.0.0.1"
ripngd_options=" -A ::1"
isisd_options="  -A 127.0.0.1"
pimd_options="   -A 127.0.0.1"
pim6d_options="  -A ::1"
ldpd_options="   -A 127.0.0.1"
nhrpd_options="  -A 127.0.0.1"
eigrpd_options=" -A 127.0.0.1"
babeld_options=" -A 127.0.0.1"
sharpd_options=" -A 127.0.0.1"
pbrd_options="   -A 127.0.0.1"
staticd_options="-A 127.0.0.1"
bfdd_options="   -A 127.0.0.1"
fabricd_options="-A 127.0.0.1"
vrrpd_options="  -A 127.0.0.1"
pathd_options="  -A 127.0.0.1"
"""
FRR_VTYSH_CONF = "service integrated-vtysh-config\n"


def site_of(machine: str) -> str:
    return machine.split('_', 1)[0]


def iface(machine: str, net: str) -> str:
    """Name of the interface of *machine* on *net* (``eth1``)."""
    return f"eth{ROUTER_IFACES[machine].index(net)}"


def _frr_daemons(enabled: tuple) -> str:
    lines = ["# /etc/frr/daemons -- généré par le TP",
             "# (zebra, mgmtd, staticd et watchfrr démarrent toujours)"]
    lines += [f"{name}={'yes' if name in enabled else 'no'}" for name in _FRR_DAEMON_NAMES]
    return "\n".join(lines) + "\n" + _FRR_DAEMON_OPTIONS


def _distinct(count: int, low: int, high: int, avoid=()) -> List[int]:
    """*count* distinct random integers of [low, high], none of them in *avoid*."""
    values = [v for v in range(low, high + 1) if v not in avoid]
    return random.sample(values, count)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    asn: int = 0              # the company AS (edge and agg sites)
    lan_metric: int = 0       # part 1: external metric (type 2) of the server LAN
    far_metric: int = 0       # part 1: external metric (type 1) of the partner's networks
    mut_metric: int = 0       # part 2: external metric (type 1) of the RIP routes in OSPF
    mut_seed: int = 0         # part 2: seed metric of the OSPF routes in RIP
    tag_rip: int = 0          # part 3: tag of the routes going from RIP into OSPF
    tag_ospf: int = 0         # part 3: tag of the routes going from OSPF into RIP
    edge_metric: int = 0      # part 4: external metric (type 1) of the partner prefix
    tag_sum: int = 0          # bonus sum: tag of the summary

    @classmethod
    def generate(cls):
        data = cls()
        data.asn = random.randint(64512, 64999)
        # the course's examples stay out of these ranges (metrics 1000 / 5000, tags 1 / 2 / 7, seed 8)
        data.lan_metric = random.choice([n for n in range(31, 100) if n % 10])
        data.far_metric, data.mut_metric, data.edge_metric = _distinct(3, 101, 499, avoid=range(100, 500, 100))
        data.mut_seed = random.randint(2, 5)
        data.tag_rip, data.tag_ospf, data.tag_sum = _distinct(3, 101, 999, avoid=range(100, 1000, 100))

        lab = random_ipv4networks(16, from_network=IPv4Network('10.0.0.0/8'),
                                  exclude=[IPv4Network('10.0.0.0/16'), IPv4Network('10.255.0.0/16')])[0]
        data.nets.lab = lab

        def sub(site: str, third: int, prefixlen: int = 24, index: int = 0) -> IPv4Network:
            """A network of *site*: third octet 16N + *third*, the *index*-th /30 of that /24."""
            base = int(lab.network_address) + ((16 * SITE_NUMBER[site] + third) << 8)
            return IPv4Network((base + 4 * index, prefixlen))

        n = data.nets
        # stat: links in .0, then the LANs and the partner's networks
        n.stat_l12, n.stat_lgw = sub('stat', 0, 30, 0), sub('stat', 0, 30, 1)
        n.stat_lan, n.stat_mgmt, n.stat_lan2 = sub('stat', 1), sub('stat', 2), sub('stat', 3)
        n.stat_far1, n.stat_far2, n.stat_far3 = sub('stat', 4), sub('stat', 5), sub('stat', 6)
        # mut / dual / fix: the RIP domain in 16N..16N+3, the OSPF domain from 16N+4
        n.mut_lrb, n.mut_lan1 = sub('mut', 0, 30, 0), sub('mut', 1)
        n.mut_lbo, n.mut_lan2 = sub('mut', 4, 30, 0), sub('mut', 5)
        n.dual_l1b1, n.dual_l1b2 = sub('dual', 0, 30, 0), sub('dual', 0, 30, 1)
        n.dual_l12, n.dual_l23 = sub('dual', 0, 30, 2), sub('dual', 0, 30, 3)
        n.dual_lan3, n.dual_tago = sub('dual', 1), sub('dual', 2)
        n.dual_lb1o, n.dual_lb2o = sub('dual', 4, 30, 0), sub('dual', 4, 30, 1)
        n.dual_lano, n.dual_tagr = sub('dual', 5), sub('dual', 6)
        n.fix_lrb, n.fix_lan1 = sub('fix', 0, 30, 0), sub('fix', 1)
        n.fix_rip_block = sub('fix', 0, 22)
        n.fix_lbo, n.fix_lgw = sub('fix', 4, 30, 0), sub('fix', 4, 30, 1)
        n.fix_lan2, n.fix_srv = sub('fix', 5), sub('fix', 6)
        # edge: links of the company and the operator's link, private
        n.edge_l12, n.edge_lisp = sub('edge', 0, 30, 0), sub('edge', 1, 30, 0)
        # sum: an aligned /21 (16N + 8 .. 16N + 15) of static /24
        n.sum_l12, n.sum_lgw = sub('sum', 0, 30, 0), sub('sum', 0, 30, 1)
        n.sum_block = sub('sum', 8, 21)
        # nssa
        n.nssa_l01, n.nssa_l12, n.nssa_lgw = sub('nssa', 0, 30, 0), sub('nssa', 0, 30, 1), sub('nssa', 0, 30, 2)
        n.nssa_ext1, n.nssa_ext2, n.nssa_coreext = sub('nssa', 1), sub('nssa', 2), sub('nssa', 3)
        # agg
        n.agg_l12, n.agg_lisp = sub('agg', 0, 30, 0), sub('agg', 0, 30, 1)
        # router-ids: one /24 of the lab block, never routed
        n.router_ids = IPv4Network((int(lab.network_address) + (255 << 8), 24))

        # public addresses: the company blocks, the operator's prefixes
        (n.edge_company, n.edge_linet, n.edge_partner, n.edge_inet1, n.edge_inet2, n.agg_company,
         stat_inet_net) = random_ipv4networks([23, 24, 24, 24, 24, 22, 24], from_network=PUBLIC_POOL)
        n.edge_lan1, n.edge_lan2 = list(n.edge_company.subnets(new_prefix=24))
        data.ips.stat_inet = IPv4Interface((int(stat_inet_net.network_address) + random.randint(1, 254), 32))

        for net, (first, second) in LINKS.items():
            network = getattr(n, net)
            setattr(data.ips, f"{first}_{net}", IPv4Interface((int(network.network_address) + 1, 30)))
            setattr(data.ips, f"{second}_{net}", IPv4Interface((int(network.network_address) + 2, 30)))
        for net in LANS:
            network = getattr(n, net)
            members = [m for m, nets in ROUTER_IFACES.items() if net in nets]
            for k, m in enumerate(members):
                setattr(data.ips, f"{m}_{net}", IPv4Interface((int(network.network_address) + 1 + k, 24)))
        for host, (net, _gw) in HOSTS.items():
            if net in LANS:
                network = getattr(n, net)
                setattr(data.ips, host, IPv4Interface((int(network.network_address) + random.randint(10, 250), 24)))
        for k, router in enumerate(ROUTERS):
            setattr(data.ips, f"{router}_rid", IPv4Interface((int(n.router_ids.network_address) + k + 1, 32)))
        return data


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


def _machine_spec(machine: str) -> dict:
    spec = {'color': SITE_COLORS[site_of(machine)]}
    if machine in ROUTER_IFACES:
        spec['image'] = sre_docker_image("netdev13")
        spec['shape'] = 'box'
    if machine in ISPS:
        spec['allow_connection'] = False
    return spec


def _block_lines(lines: List[str], indent_unit: str = " ") -> List[str]:
    """Indent vtysh lines by block (``router``, ``interface``, ``route-map``, ``address-family``):
    what both frr.conf and the solution texts show."""
    out, depth = [], 0
    for line in lines:
        if line in ("exit", "exit-address-family"):
            depth = max(0, depth - 1)
            out.append(indent_unit * depth + line)
            continue
        out.append(indent_unit * depth + line)
        if line.startswith(("router ", "interface ", "route-map ", "address-family ")):
            depth += 1
    return out


class NetScheme(NetScheme0):
    _machine_specs = {m: _machine_spec(m) for m in MACHINES}
    # a network that joins two machines is a cable (each end sees the other one go down):
    # all of them but stat_mgmt and edge_lan2 (one machine)
    _network_specs = {net: {'mode': 'cable'} for net in _TOPOLOGY if net not in ('stat_mgmt', 'edge_lan2')}
    _topology = _TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        default = IPv4Network("0.0.0.0/0")

        self.net_config = {}
        for m, nets in ROUTER_IFACES.items():
            self.net_config[m] = [([getattr(self.data.ips, f"{m}_{net}")], []) for net in nets]
        for h, (net, gw) in HOSTS.items():
            self.net_config[h] = [([self.host_iface(h)], [(default, self.addr(gw, net))])]

        # /etc/hosts, one per site: every interface gets m-ethN (the first one also m)
        self.hosts_by_site: Dict[str, str] = {}
        for site in SITE_NUMBER:
            lines = []
            for m, nets in ROUTER_IFACES.items():
                if site_of(m) != site:
                    continue
                for i, net in enumerate(nets):
                    names = f"{m}-eth{i}" if i else f"{m}\t{m}-eth{i}"
                    lines.append(f"{self.addr(m, net)}\t{names}")
            for h in HOSTS:
                if site_of(h) == site:
                    lines.append(f"{self.host_ip(h)}\t{h}")
            if site == 'stat':
                lines.append(f"{self.data.ips.stat_inet.ip}\tinternet")
            if site == 'edge':
                lines.append(f"{self.first_host(self.net('edge_partner'))}\tpartner")
            self.hosts_by_site[site] = "\n".join(lines) + "\n"

        self.informations = self._informations()

    # -- addresses -------------------------------------------------------------------

    def addr(self, machine: str, net: str) -> IPv4Address:
        """Address (without prefix) of *machine* on *net*."""
        return getattr(self.data.ips, f"{machine}_{net}").ip

    def net(self, name: str) -> IPv4Network:
        return getattr(self.data.nets, name)

    def rid(self, router: str) -> str:
        """The OSPF / BGP router-id of *router* (given in its configuration)."""
        return str(getattr(self.data.ips, f"{router}_rid").ip)

    def host_iface(self, host: str) -> IPv4Interface:
        net, _gw = HOSTS[host]
        if net in LINKS:
            return getattr(self.data.ips, f"{host}_{net}")
        return getattr(self.data.ips, host)

    def host_ip(self, host: str) -> IPv4Address:
        return self.host_iface(host).ip

    @staticmethod
    def first_host(network: IPv4Network) -> IPv4Address:
        """The .1 of a network (the address a gateway or the operator puts on its lo)."""
        return network.network_address + 1

    def sum_nets(self) -> List[IPv4Network]:
        """The static /24 of the sum site.  Not the first /24 of the /21: its LSA would have the Link
        State ID of the summary, and ospfd 10.3 keeps the route of a /24 whose LSA the summary replaced
        in place (seen live: a stale `N E2 x.y.z.0/24` next to the /21)."""
        return list(self.net('sum_block').subnets(new_prefix=24))[1:1 + SUM_COUNT]

    def agg_nets(self) -> List[IPv4Network]:
        return list(self.net('agg_company').subnets(new_prefix=24))[:AGG_COUNT]

    def fix_wrong_nexthop(self) -> IPv4Address:
        """The next hop of the faulty static route of fix_b: the address of fix_gw + 4 (a typo),
        outside every network of fix_b."""
        return self.addr('fix_gw', 'fix_lgw') + 4

    def lo_addresses(self, m: str) -> List[IPv4Interface]:
        """The addresses `initial` puts on the lo of a gateway or of an operator."""
        n = self.net
        if m == 'stat_gw':
            nets = [n('stat_far1'), n('stat_far2'), n('stat_far3')]
            return [IPv4Interface((self.first_host(x), 24)) for x in nets] + [self.data.ips.stat_inet]
        if m == 'fix_gw':
            nets = [n('fix_srv')]
        elif m == 'sum_gw':
            nets = self.sum_nets()
        elif m == 'nssa_gw':
            nets = [n('nssa_ext1'), n('nssa_ext2')]
        elif m == 'edge_isp':
            nets = [n('edge_partner'), n('edge_inet1'), n('edge_inet2')]
        else:
            return []
        return [IPv4Interface((self.first_host(x), 24)) for x in nets]

    # -- course ------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("\n**Sommaire**\n") + info_toc()
            + info_subtitle(tr("Pourquoi redistribuer"), tag="principle")
            + tr("""
Un **domaine de routage** est un ensemble de routeurs qui échangent leurs routes avec un même
protocole : un domaine OSPF, un domaine RIP, une session BGP avec un opérateur. Un réseau réel en
contient souvent plusieurs :

- un ancien site encore en RIP raccordé à un cœur OSPF, le temps d'une migration ou après la fusion
  de deux entreprises ;
- des réseaux qui ne parlent aucun protocole de routage : les réseaux directement connectés à un
  routeur (serveurs, administration), les routes statiques vers un partenaire ou un équipement
  simple ;
- la frontière avec un opérateur, en BGP.

Chaque protocole ne connaît que ses propres routes. La **redistribution** fait entrer dans un
**protocole de destination** les routes d'une **source** : un autre protocole, les réseaux
connectés, les routes statiques, les routes du noyau. Le routeur qui la réalise, à cheval sur les
deux, est un **point de redistribution** ; en OSPF on l'appelle **ASBR** (*AS Boundary Router*).
Elle se configure **dans le protocole de destination** :

```
router ospf
 redistribute rip            ! les routes RIP deviennent des routes externes d'OSPF
router rip
 redistribute ospf           ! et les routes OSPF des routes RIP : redistribution mutuelle
```

Une redistribution ne va que dans **un sens** : `redistribute rip` sous `router ospf` fait
connaître les réseaux du domaine RIP au domaine OSPF, pas l'inverse. Pour que les machines des deux
domaines se joignent il faut les deux sens (**redistribution mutuelle**) : sans le retour, les
paquets partent mais les réponses ne reviennent pas.

Dans FRR, chaque démon (`ripd`, `ospfd`, `bgpd`, `staticd`) propose ses meilleures routes à
**zebra**, qui tient la table de routage du routeur (la **RIB**), choisit une route par préfixe
parmi celles qu'on lui propose et l'installe dans le noyau. Une redistribution est un abonnement :
`redistribute rip` dans `ospfd` demande à zebra les routes **choisies** dont la source est RIP. Une
route RIP qui a perdu face à une route d'une autre source (section @@ref:rib@@) n'est donc **pas**
redistribuée.
""")
            + info_subtitle(tr("La distance administrative"), tag="rib")
            + tr("""
Quand plusieurs sources proposent le même préfixe, zebra ne compare pas leurs métriques (un nombre
de sauts RIP et un coût OSPF ne se comparent pas) mais leur **distance administrative**, la
confiance accordée à la source : la plus petite gagne ; à distance égale, la métrique départage.

| source | code dans `show ip route` | distance (FRR) |
|--------|---------------------------|----------------|
| réseau connecté | `C` | 0 |
| route du noyau (`ip route add`) | `K` | 0 |
| route statique de FRR | `S` | 1 |
| eBGP | `B` | 20 |
| OSPF | `O` | 110 |
| IS-IS | `I` | 115 |
| RIP | `R` | 120 |
| iBGP | `B` | 200 |

`show ip route` affiche `[distance/métrique]` : `O>* 192.0.2.0/24 [110/20] via …` ; `>` marque la
route choisie, `*` une route installée dans le noyau. `show ip route 192.0.2.0/24` détaille toutes
les routes connues pour ce préfixe, choisies ou non.

Les distances se règlent dans chaque protocole :

```
router ospf
 distance ospf external 250    ! les routes externes (E1, E2) ; aussi intra-area, inter-area
router rip
 distance 100                  ! toutes les routes RIP
router bgp 64500
 address-family ipv4 unicast
  distance bgp 20 200 200      ! eBGP, iBGP, routes locales
```

FRR n'applique une nouvelle distance qu'aux routes qu'il installe **ensuite** : les routes déjà dans
la RIB gardent l'ancienne. Pour OSPF, `clear ip ospf process` (en mode privilégié, sur le routeur
modifié) recalcule et réinstalle toutes ses routes.
""")
            + info_subtitle(tr("Les métriques"), tag="metrics")
            + tr("""
Chaque protocole a sa métrique : un nombre de sauts de 1 à 15 en RIP (16 = inaccessible), un coût
cumulé en OSPF, l'attribut MED en BGP. Une route redistribuée reçoit donc une **métrique
d'amorçage** (*seed metric*) dans le protocole de destination, choisie par le point de
redistribution ; elle évolue ensuite normalement (RIP ajoute 1 à chaque routeur ; OSPF ajoute ou
non le coût interne).

| destination | métrique par défaut (FRR) | réglages |
|-------------|---------------------------|----------|
| RIP | 1 | `redistribute ospf metric 8`, `default-metric 8`, `set metric` |
| OSPF | 20, externe de type 2 | `redistribute rip metric-type 1 metric 1000`, `default-metric`, `set metric`, `set metric-type` |
| BGP | MED = métrique de la route dans la RIB, origine *incomplete* | `set metric` |

- **RIP** : un routeur ajoute 1 à la métrique qu'il reçoit. Une métrique d'amorçage trop grande rend
  les routes inaccessibles : annoncée à 15, une route arrive à 16 chez le voisin, qui ne la met pas
  dans sa table (`show ip rip` ne l'affiche pas). Une métrique trop petite fait croire qu'un réseau
  est tout proche, ce qui peut attirer le trafic dans un détour par l'autre domaine (section
  @@ref:multipoint@@).
- **OSPF** : une route externe de **type 2** (E2, le défaut) garde sa métrique externe dans tout le
  domaine ; entre deux routes E2 de même métrique, le coût jusqu'à l'ASBR départage. Une route de
  **type 1** (E1) reçoit en plus le coût du chemin jusqu'à l'ASBR, comme une route interne ; elle
  est toujours préférée à une route E2. `show ip ospf route` affiche `N E2 192.0.2.0/24 [10/20]`
  (coût jusqu'à l'ASBR / métrique externe) et `N E1 192.0.2.0/24 [30]` (la somme).
- **BGP** : section @@ref:bgp@@.
""")
            + info_subtitle(tr("Filtrer et marquer : listes de préfixes et route-maps"), tag="policy")
            + tr("""
Redistribuer « tout » est rarement ce qu'on veut. On choisit les routes avec une **route-map**,
attachée à la redistribution : `redistribute connected route-map NOM`.

**Liste de préfixes** (*prefix-list*) : des règles numérotées, examinées dans l'ordre ; la
première qui correspond décide ; un préfixe qu'aucune règle n'accepte est refusé (*deny* implicite
à la fin).

```
ip prefix-list LANS seq 10 permit 10.1.0.0/16 le 24   ! les préfixes de 10.1.0.0/16, du /16 au /24
ip prefix-list LANS seq 20 permit 192.0.2.0/24        ! exactement 192.0.2.0/24
```

Sans `ge` ni `le`, une règle ne correspond **qu'au préfixe exact** : `permit 10.1.0.0/16` ne laisse
pas passer `10.1.5.0/24`. `le N` (*less or equal*) accepte aussi les préfixes plus longs jusqu'à
/N, `ge N` impose une longueur minimale.

**Route-map** : des entrées `permit` ou `deny` numérotées, examinées dans l'ordre. Une entrée
contient des conditions `match` (toutes doivent être vraies ; sans condition, l'entrée correspond
toujours) et, pour `permit`, des actions `set`. La première entrée qui correspond décide : la route
est acceptée (et modifiée) ou refusée. Une route qui ne correspond à aucune entrée est **refusée**.

```
route-map RIP-TO-OSPF deny 10
 match tag 7                            ! refuse les routes marquées 7
exit
route-map RIP-TO-OSPF permit 20
 match ip address prefix-list LANS      ! accepte les préfixes de LANS...
 set metric 1000                        ! ...avec la métrique 1000
 set metric-type type-1                 ! en externe de type 1 (OSPF)
 set tag 1                              ! et les marque 1
exit
router ospf
 redistribute rip route-map RIP-TO-OSPF
```

| condition ou action | effet |
|---------------------|-------|
| `match ip address prefix-list L` | le préfixe est accepté par la liste L |
| `match interface ethX` | la route sort par ethX (le réseau connecté de ethX) |
| `match tag N` | la route porte l'étiquette N |
| `set metric N` | la métrique d'amorçage (prime sur `redistribute … metric`) |
| `set metric-type type-1` ou `type-2` | le type de la route externe OSPF |
| `set tag N` | pose l'étiquette N |

Une **étiquette** (*tag*) est un nombre attaché à une route, transporté par le protocole sans être
interprété : 32 bits dans un LSA externe d'OSPF, 16 bits dans une route RIPv2. Une route statique
peut en porter une (`ip route 192.0.2.0/24 10.0.0.1 tag 2`). Zebra garde l'étiquette d'une route
quand il la passe d'un démon à l'autre : on s'en sert pour reconnaître d'où vient une route au
moment de la redistribuer.

`show route-map` affiche les route-maps et le nombre de fois où elles ont été appliquées
(*Invoked*), `show ip prefix-list` les listes de préfixes et leurs compteurs.
""")
            + info_subtitle(tr("Réseaux connectés, routes statiques et routes du noyau"), tag="sources")
            + tr("""
- `redistribute connected` : les réseaux des interfaces du routeur (code `C`), **tous**, même ceux
  qui doivent rester privés. On le filtre presque toujours avec une route-map. Dans OSPF, FRR laisse
  de côté les réseaux que le protocole couvre déjà (`network … area …`) : il n'en fait pas une route
  externe en plus.
- `redistribute static` : les routes statiques **de FRR** (`ip route …` dans vtysh, gérées par
  `staticd`, code `S`). Une route statique dont le prochain saut n'est joignable par aucune route
  est **inactive** : `show ip route` ne la marque pas comme choisie, elle n'est ni installée ni
  redistribuée.
- `redistribute kernel` : les routes posées directement dans le noyau, par `ip route add` ou par un
  autre logiciel (code `K`). FRR leur donne la distance 0 : une route du noyau l'emporte sur une
  route statique de FRR vers le même préfixe, qui n'est alors ni choisie ni redistribuée. Mieux vaut
  supprimer la route du noyau (`ip route del`) et la déclarer dans FRR, où elle est enregistrée
  avec le reste de la configuration.

Un point de redistribution a ses propres réseaux connectés dans chacun des domaines. Ce sont des
routes `C` de sa RIB, pas des routes RIP ni OSPF : `redistribute rip` ne les emporte pas, même si
RIP est activé sur ces interfaces. Pour que l'autre domaine les connaisse, il faut en plus
`redistribute connected`, filtré sur ces réseaux.
""")
            + info_subtitle(tr("La route par défaut"), tag="default")
            + tr("""
La route par défaut est traitée à part : `redistribute static` ne l'emporte pas, même quand c'est
une route statique de FRR. En OSPF :

```
router ospf
 default-information originate                     ! si le routeur a lui-même une route par défaut
 default-information originate always              ! même sans (gare au trou noir)
 default-information originate metric 5000 metric-type 1
```

Le routeur annonce alors un LSA externe pour `0.0.0.0/0` (type 2, métrique 10 par défaut). Sans
`always`, il ne l'annonce que tant qu'il a une route par défaut active, quelle qu'en soit l'origine
(statique, BGP…) : l'annonce disparaît avec l'accès à l'extérieur, et le trafic part vers un autre
point de sortie s'il y en a un. En RIP : `default-information originate` sous `router rip`.
""")
            + info_subtitle(tr("Redistribuer en plusieurs points"), tag="multipoint")
            + tr("""
Un seul point de redistribution est un point de panne unique : on en met souvent deux. La
redistribution mutuelle en plusieurs points crée alors des problèmes qui n'existent pas avec un
seul.

```
                +----- B1 -----+
   réseau N --- R              O --- réseaux OSPF
                +----- B2 -----+
      domaine RIP          domaine OSPF
```

1. **Chemins sous-optimaux.** B1 redistribue dans OSPF le réseau N, qu'il connaît par RIP. B2
   connaît N par RIP (distance 120) **et** par OSPF, comme route externe venue de B1 (distance 110) :
   il choisit OSPF et envoie le trafic vers N à travers le domaine OSPF jusqu'à B1, alors que R est
   son voisin direct. Et comme la route choisie par B2 n'est plus une route RIP, B2 ne redistribue
   pas N : la redondance attendue n'existe pas.
2. **Boucles par retour des routes** (*route feedback*). Si B2 redistribue aussi OSPF dans RIP, il
   annonce N dans le domaine RIP avec **sa** métrique d'amorçage, qui ne dit rien de la distance
   réelle. Si elle est plus petite que la métrique RIP de N, les routeurs RIP proches de B2
   préfèrent ce chemin : les paquets vers N vont de R à B2, traversent OSPF jusqu'à B1, qui les
   rend à R… une **boucle**, entretenue par les redistributions elles-mêmes.
3. **Oscillations.** Quand les deux points redistribuent la même route au même moment, chacun peut
   préférer celle de l'autre, retirer la sienne, puis la reprendre : la route clignote.

Les remèdes, souvent combinés :

- **marquer et refuser le retour** : toute route qui entre dans OSPF depuis RIP reçoit une
  étiquette (`set tag 1`), et la redistribution d'OSPF dans RIP refuse les routes qui la portent
  (une entrée `deny` avec `match tag 1`) ; de même dans l'autre sens avec une autre étiquette. Une
  route ne repasse jamais la frontière en sens inverse, quel que soit le point de redistribution ;
- **ajuster les distances**, pour que chaque point de redistribution préfère la source d'origine
  d'une route : par exemple une distance des routes externes d'OSPF supérieure à celle de RIP, pour
  qu'une route RIP l'emporte sur la même route revenue par OSPF ;
- **filtrer par préfixes**, quand les plans d'adressage des domaines sont bien séparés.
""")
            + info_subtitle(tr("IGP et BGP"), tag="bgp")
            + tr("""
- **De l'IGP vers BGP.** On annonce ses réseaux à un opérateur avec `network` (le préfixe doit être
  dans la RIB ; origine *IGP*, code `i`) ou en redistribuant l'IGP (`redistribute ospf` sous
  `address-family ipv4 unicast` ; origine *incomplete*, code `?`, et MED = métrique de la route dans
  l'IGP). Le filtre est indispensable : sans lui partent aussi les réseaux d'interconnexion privés et
  tout ce que l'IGP a appris. Dans le choix du meilleur chemin BGP, l'origine `i` est préférée à `?`
  (après la longueur du chemin d'AS).
- **De BGP vers l'IGP.** **Jamais la table complète** : près d'un million de préfixes IPv4 sur
  Internet, que chaque routeur OSPF devrait stocker et recalculer à chaque changement. On donne aux
  routeurs internes une **route par défaut** (`default-information originate`, qui suit la présence
  de la route par défaut apprise de l'opérateur) et, au besoin, quelques préfixes choisis
  (`redistribute bgp route-map …` avec une liste de préfixes).
- La RFC 8212 impose une politique explicite sur chaque session eBGP (`bgp ebgp-requires-policy`,
  actif par défaut dans FRR) : sans route-map en entrée et en sortie, rien n'est échangé.
""")
            + info_subtitle(tr("Résumer à la redistribution"), tag="summary")
            + tr("""
Redistribuer beaucoup de petits réseaux grossit les tables de tout le domaine. S'ils sont
contigus, on les résume au point de redistribution :

- **OSPF** : `summary-address 10.1.0.0/21` (sous `router ospf`, sur l'ASBR) remplace tous les LSA
  externes contenus dans le préfixe par un seul ; `summary-address 10.1.0.0/21 tag 2` marque le
  résumé, `summary-address 10.1.0.0/21 no-advertise` supprime toute annonce. Le résumé remplace les
  routes au bout de quelques secondes (`aggregation timer`, 5 s par défaut). À ne pas confondre avec
  `area N range`, qui résume sur un ABR les routes **inter-aires** et n'agit pas sur les routes
  externes.
- **BGP** : `aggregate-address 10.1.0.0/21` (sous `address-family ipv4 unicast`) annonce le préfixe
  agrégé dès qu'au moins une route plus précise est dans la table BGP ; avec `summary-only`, les
  routes plus précises ne sont plus annoncées (elles restent dans la table, marquées `s`).
""")
            + info_subtitle(tr("Les aires NSSA"), tag="nssa")
            + tr("""
Une aire **stub** n'accepte aucun LSA externe (type 5) : elle ne peut donc pas contenir d'ASBR ; un
routeur d'une aire stub qui redistribue n'annonce rien. L'aire **NSSA** (*Not-So-Stubby Area*, RFC
3101) lève cette limite tout en refusant toujours les routes externes du reste du domaine :

- l'ASBR d'une NSSA décrit ses routes externes dans des **LSA de type 7**, qui ne circulent que
  dans l'aire (`show ip ospf database nssa-external`) ; on parle de routes N1 et N2, l'équivalent
  de E1 et E2, mais FRR les affiche `N E1` et `N E2` dans `show ip ospf route` ;
- l'ABR **traduit** chaque LSA de type 7 en LSA de type 5 pour le reste du domaine : les autres
  aires voient une route externe ordinaire, **annoncée par l'ABR** (*Advertising Router*) ;
- les LSA de type 5 des autres aires n'entrent pas dans la NSSA ; l'ABR peut y injecter une route
  par défaut (`area N nssa default-information-originate`) ; `area N nssa no-summary` refuse en
  plus les routes inter-aires.

Comme `stub`, le type `nssa` est un champ des Hello : **tous** les routeurs de l'aire doivent le
déclarer (`area N nssa` sous `router ospf`), sinon l'adjacence ne se forme pas. Une aire est stub
ou NSSA, pas les deux : dans FRR, `area N nssa` remplace la ligne `area N stub`.
""")
            + info_subtitle(tr("FRR et vtysh"), tag="frr")
            + tr("""
**FRRouting** (FRR) est fait de `zebra` (la RIB et l'interface avec le noyau), `staticd` et un
démon par protocole (`ripd`, `ospfd`, `bgpd`). On les configure avec `vtysh` :

```
vtysh                                  # le shell de configuration
configure terminal
 ip prefix-list LANS seq 10 permit 10.1.0.0/16 le 24
 route-map RIP-TO-OSPF permit 10
  match ip address prefix-list LANS
  exit
 router ospf
  redistribute rip route-map RIP-TO-OSPF
  exit
 end
write                                  # sauvegarde dans /etc/frr/frr.conf
```

Une ligne s'annule en la préfixant par `no` (`no redistribute rip`). Pour changer les options d'une
redistribution, on retape la commande complète. Une commande isolée depuis le shell :
`vtysh -c "show ip route"`.

| commande | ce qu'elle montre |
|----------|-------------------|
| `show ip route [P]` | la RIB : source, `[distance/métrique]`, route choisie `>` |
| `show ip ospf database external [P]` | les LSA de type 5 : *Advertising Router*, *Metric Type*, *Metric*, *External Route Tag* |
| `show ip ospf database nssa-external` | les LSA de type 7 |
| `show ip ospf route` | les routes calculées par OSPF (`N`, `N IA`, `N E1`, `N E2`) |
| `show ip ospf` | router-id, rôle d'ABR ou d'ASBR, type des aires |
| `show ip rip` | la table de RIP : métrique, source, étiquette (*Tag*) ; `R(r)` = redistribuée |
| `show ip rip status` | temporisateurs, interfaces, ligne `Redistributing:` |
| `show bgp ipv4 unicast [P]` | la table BGP : MED (*Metric*), origine (`i`, `?`), `s` = supprimée |
| `show route-map`, `show ip prefix-list` | les filtres et leurs compteurs |
| `traceroute -n IP` | le chemin réellement suivi : dans une boucle, les mêmes routeurs reviennent |

Documentation : [FRR — OSPFv2](https://docs.frrouting.org/en/latest/ospfd.html),
[RIP](https://docs.frrouting.org/en/latest/ripd.html), [BGP](https://docs.frrouting.org/en/latest/bgp.html),
[route-maps](https://docs.frrouting.org/en/latest/routemap.html).
""")
            + info_subtitle(tr("Diagnostic"), tag="diagnostic")
            + tr("""
| symptôme | causes à vérifier |
|----------|-------------------|
| la route n'arrive pas dans l'autre domaine | redistribution absente ou configurée dans le mauvais protocole ; route-map qui refuse tout (liste de préfixes sans `le`, route-map inexistante ou réduite à un `deny`) ; route non choisie dans la RIB du point de redistribution (source de distance plus faible, route du noyau, statique inactive) |
| le point de redistribution annonce la route dans RIP, son voisin ne l'a pas dans `show ip rip` | métrique d'amorçage de 15 ou plus : la route arrive à 16 (`tcpdump` montre la métrique annoncée) |
| un réseau d'interconnexion manque | réseau connecté du point de redistribution : `redistribute connected` |
| la route par défaut n'est pas annoncée | `redistribute static` ne la porte pas : `default-information originate` ; pas de route par défaut active sur le routeur |
| les paquets tournent (`traceroute` répète les mêmes routeurs) | redistribution mutuelle en plusieurs points sans étiquettes ni distances adaptées |
| détour par l'autre domaine alors qu'un voisin direct a la route | distance : la route externe d'OSPF (110) bat la route RIP (120) |
| une distance modifiée reste sans effet | elle ne vaut que pour les routes installées ensuite : `clear ip ospf process` |
| des réseaux privés partent chez l'opérateur | redistribution dans BGP sans filtre |
| une route externe n'entre pas dans une aire | aire stub ou NSSA (normal) ; ASBR dans une aire stub : passer l'aire en NSSA |
""")
        )

    # -- FRR configuration at start --------------------------------------------------

    def area_of(self, net: str) -> int:
        return NSSA_AREA if net in ('nssa_l12',) else 0

    def ospf_lines(self, m: str, extra: List[str] = ()) -> List[str]:
        """OSPF of *m* at start: point-to-point links, router-id, its networks, passive host LANs."""
        lines = []
        for net in OSPF_NETS[m]:
            if net in LINKS:
                lines += [f"interface {iface(m, net)}", "ip ospf network point-to-point", "exit"]
        lines += ["router ospf", f"ospf router-id {self.rid(m)}"]
        lines += [f"network {self.net(n)} area {self.area_of(n)}" for n in OSPF_NETS[m]]
        lines += [f"passive-interface {iface(m, n)}" for n in OSPF_NETS[m] if n in HOST_NETS]
        if m in ('nssa_abr', 'nssa_asbr'):
            lines.append(f"area {NSSA_AREA} stub")
        if m == 'agg_ospf1':
            lines.append(f"network {self.net('agg_company')} area 0")
            lines += [f"passive-interface dum{k}" for k in range(AGG_COUNT)]
        return lines + list(extra) + ["exit"]

    def rip_lines(self, m: str, extra: List[str] = ()) -> List[str]:
        """RIP of *m* at start: version 2, the lab's short timers, its networks, passive host LANs."""
        lines = ["router rip", "version 2", "timers basic {} {} {}".format(*RIP_TIMERS)]
        lines += [f"network {self.net(n)}" for n in RIP_NETS[m]]
        lines += [f"passive-interface {iface(m, n)}" for n in RIP_NETS[m] if n in HOST_NETS]
        return lines + list(extra) + ["exit"]

    def bgp_customer_lines(self, m: str, extra_af: List[str] = ()) -> List[str]:
        """BGP of edge_b / agg_b at start: the session with the operator, permit-all policies."""
        site = site_of(m)
        isp = f"{site}_isp"
        peer = self.addr(isp, f"{site}_lisp")
        lines = ["route-map ISP-IN permit 10", "exit", "route-map TO-ISP permit 10", "exit",
                 f"router bgp {self.data.asn}", f"bgp router-id {self.rid(m)}",
                 f"neighbor {peer} remote-as {ISP_AS}", f"neighbor {peer} description operator",
                 "address-family ipv4 unicast", f"neighbor {peer} route-map ISP-IN in",
                 f"neighbor {peer} route-map TO-ISP out"]
        return lines + list(extra_af) + ["exit-address-family", "exit"]

    def bgp_isp_lines(self, isp: str) -> List[str]:
        """BGP of an operator: no RFC 8212 policy, the default route and its prefixes to the customer."""
        site = site_of(isp)
        peer = self.addr(f"{site}_b", f"{site}_lisp")
        lines = [f"router bgp {ISP_AS}", f"bgp router-id {self.rid(isp)}", "no bgp ebgp-requires-policy",
                 f"neighbor {peer} remote-as {self.data.asn}", f"neighbor {peer} description customer",
                 "address-family ipv4 unicast"]
        if isp == 'edge_isp':
            lines += [f"network {self.net(n)}" for n in ('edge_partner', 'edge_inet1', 'edge_inet2', 'edge_linet')]
            lines.append(f"neighbor {peer} default-originate")
        return lines + ["exit-address-family", "exit"]

    def fix_faults(self) -> Dict[str, List[str]]:
        """The four faults of fix_b, by block: the static route, the prefix-list, OSPF, RIP."""
        n = self.net
        return {
            'static': [f"ip route {n('fix_srv')} {self.fix_wrong_nexthop()}"],
            'filter': [f"ip prefix-list RIP-NETS seq 10 permit {n('fix_rip_block')}",
                       "route-map RIP-TO-OSPF permit 10", "match ip address prefix-list RIP-NETS", "exit"],
            'ospf': ["redistribute static", "redistribute rip route-map RIP-TO-OSPF"],
            'rip': [f"redistribute ospf metric {FIX_BAD_SEED}"],
        }

    def _given_lines(self, m: str) -> List[str]:
        """The FRR configuration of *m* at start (statics, filters, then the protocols)."""
        d, n = self.data, self.net
        lines: List[str] = []
        if m == 'dual_ospf1':
            lines.append(f"ip route {n('dual_tagr')} blackhole tag {d.tag_rip}")
        elif m == 'dual_rip2':
            lines.append(f"ip route {n('dual_tago')} blackhole tag {d.tag_ospf}")
        elif m == 'sum_asbr':
            lines += [f"ip route {x} {self.addr('sum_gw', 'sum_lgw')}" for x in self.sum_nets()]
        elif m == 'nssa_core':
            lines.append(f"ip route {n('nssa_coreext')} blackhole")
        elif m == 'nssa_asbr':
            lines += [f"ip route {n(x)} {self.addr('nssa_gw', 'nssa_lgw')}" for x in ('nssa_ext1', 'nssa_ext2')]
        elif m == 'fix_b':
            faults = self.fix_faults()
            lines += faults['static'] + faults['filter']
        elif m == 'agg_b':
            lines += [f"ip prefix-list COMPANY seq 10 permit {n('agg_company')} le 24",
                      "route-map OSPF-TO-BGP permit 10", "match ip address prefix-list COMPANY", "exit"]

        ospf_extra = {
            'dual_ospf1': ["redistribute static"], 'dual_b1': ["redistribute rip"],
            'sum_asbr': ["redistribute static"], 'nssa_core': ["redistribute static"],
            'nssa_asbr': ["redistribute static"], 'fix_b': self.fix_faults()['ospf'],
        }
        rip_extra = {'dual_rip2': ["redistribute static"], 'dual_b1': ["redistribute ospf"],
                     'fix_b': self.fix_faults()['rip']}
        if m in OSPF_NETS:
            lines += self.ospf_lines(m, ospf_extra.get(m, []))
        if m in RIP_NETS:
            lines += self.rip_lines(m, rip_extra.get(m, []))
        if m in ('edge_b', 'agg_b'):
            lines += self.bgp_customer_lines(m, ["redistribute ospf route-map OSPF-TO-BGP"] if m == 'agg_b' else [])
        if m in ISPS:
            lines += self.bgp_isp_lines(m)
        return lines

    def frr_daemons_of(self, m: str) -> tuple:
        return tuple(name for name, table in (('ospfd', OSPF_NETS), ('ripd', RIP_NETS)) if m in table) + \
            (('bgpd',) if m in BGP_ROUTERS else ())

    def _frr_conf(self, m: str) -> str:
        """Initial /etc/frr/frr.conf of *m*."""
        lines = ["!", "! FRRouting configuration file (initial state generated by the lab)", "!",
                 "frr defaults traditional", f"hostname {m}", "log file /var/log/frr/frr.log", "!"]
        for line in _block_lines(self._given_lines(m)):
            lines.append(line)
            if line == "exit":
                lines.append("!")
        return "\n".join(lines) + "\n"

    def _vtysh(self, machine: str, *cmds: str, step: int = 1):
        """Register a vtysh configuration session: configure terminal, cmds..., end, write."""
        args = " ".join(f'-c "{c}"' for c in ("configure terminal", *cmds, "end", "write"))
        self.cmd(machine, f"vtysh {args}", step=step)

    # -- reference solutions: {machine: [(kind, payload)]}; kinds: sh, vtysh, exec ------------

    def solution_stat(self) -> Dict[str, list]:
        d, n = self.data, self.net
        gw = self.addr('stat_gw', 'stat_lgw')
        return {'stat_asbr': [
            ('sh', f"ip route del {n('stat_far3')} via {gw}"),
            ('vtysh', [f"ip route {n('stat_far1')} {gw}", f"ip route {n('stat_far2')} {gw}",
                       f"ip route {n('stat_far3')} {gw}", f"ip route 0.0.0.0/0 {gw}",
                       f"ip prefix-list SERVERS seq 10 permit {n('stat_lan')}",
                       "route-map CONNECTED permit 10", "match ip address prefix-list SERVERS",
                       f"set metric {d.lan_metric}", "exit",
                       "router ospf", "redistribute connected route-map CONNECTED",
                       f"redistribute static metric-type 1 metric {d.far_metric}",
                       "default-information originate", "exit"])]}

    def solution_mut(self) -> Dict[str, list]:
        d, n = self.data, self.net
        return {'mut_b': [('vtysh', [
            f"ip prefix-list RIP-LINK seq 10 permit {n('mut_lrb')}",
            f"ip prefix-list OSPF-LINK seq 10 permit {n('mut_lbo')}",
            "route-map RIP-LINK permit 10", "match ip address prefix-list RIP-LINK", "exit",
            "route-map OSPF-LINK permit 10", "match ip address prefix-list OSPF-LINK", "exit",
            "router ospf", f"redistribute rip metric-type 1 metric {d.mut_metric}",
            f"redistribute connected metric-type 1 metric {d.mut_metric} route-map RIP-LINK", "exit",
            "router rip", f"redistribute ospf metric {d.mut_seed}",
            f"redistribute connected metric {d.mut_seed} route-map OSPF-LINK", "exit"])]}

    def dual_border_lines(self) -> List[str]:
        d = self.data
        return ["route-map RIP-TO-OSPF deny 10", f"match tag {d.tag_ospf}", "exit",
                "route-map RIP-TO-OSPF permit 20", f"set tag {d.tag_rip}", "exit",
                "route-map OSPF-TO-RIP deny 10", f"match tag {d.tag_rip}", "exit",
                "route-map OSPF-TO-RIP permit 20", f"set tag {d.tag_ospf}", "exit",
                "router ospf", "redistribute rip route-map RIP-TO-OSPF",
                f"distance ospf external {DUAL_EXTERNAL_DISTANCE}", "exit",
                "router rip", "redistribute ospf route-map OSPF-TO-RIP", "exit"]

    def solution_dual(self) -> Dict[str, list]:
        """Both borders; ``clear ip ospf process``: ospfd 10.3 applies a new distance only to the routes
        it installs afterwards (seen live: the E2 route of dual_b2 kept distance 110)."""
        return {b: [('vtysh', self.dual_border_lines()), ('exec', "clear ip ospf process")]
                for b in ('dual_b1', 'dual_b2')}

    def solution_edge(self) -> Dict[str, list]:
        d, n = self.data, self.net
        return {'edge_b': [('vtysh', [
            f"ip prefix-list COMPANY seq 10 permit {n('edge_company')} le 24",
            f"ip prefix-list PARTNER seq 10 permit {n('edge_partner')}",
            "route-map OSPF-TO-BGP permit 10", "match ip address prefix-list COMPANY", "exit",
            "route-map BGP-TO-OSPF permit 10", "match ip address prefix-list PARTNER",
            f"set metric {d.edge_metric}", "set metric-type type-1", "exit",
            f"router bgp {d.asn}", "address-family ipv4 unicast", "redistribute ospf route-map OSPF-TO-BGP",
            "exit-address-family", "exit",
            "router ospf", "default-information originate", "redistribute bgp route-map BGP-TO-OSPF", "exit"])]}

    def solution_fix(self) -> Dict[str, list]:
        n = self.net
        return {'fix_b': [('vtysh', [
            f"no ip route {n('fix_srv')} {self.fix_wrong_nexthop()}",
            f"ip route {n('fix_srv')} {self.addr('fix_gw', 'fix_lgw')}",
            f"no ip prefix-list RIP-NETS seq 10 permit {n('fix_rip_block')}",
            f"ip prefix-list RIP-NETS seq 10 permit {n('fix_rip_block')} le 30",
            "router ospf", "redistribute connected route-map RIP-TO-OSPF", "exit",
            "router rip", "no redistribute ospf", f"redistribute ospf metric {FIX_SEED}", "exit"])]}

    def solution_sum(self) -> Dict[str, list]:
        return {'sum_asbr': [('vtysh', ["router ospf", f"summary-address {self.net('sum_block')} tag {self.data.tag_sum}",
                                        "exit"])]}

    def solution_nssa(self) -> Dict[str, list]:
        lines = ["router ospf", f"no area {NSSA_AREA} stub", f"area {NSSA_AREA} nssa", "exit"]
        return {m: [('vtysh', lines)] for m in ('nssa_abr', 'nssa_asbr')}

    def solution_agg(self) -> Dict[str, list]:
        return {'agg_b': [('vtysh', [f"router bgp {self.data.asn}", "address-family ipv4 unicast",
                                     f"aggregate-address {self.net('agg_company')} summary-only",
                                     "exit-address-family", "exit"])]}

    def solutions(self) -> Dict[str, Dict[str, list]]:
        return {'stat': self.solution_stat(), 'mut': self.solution_mut(), 'dual': self.solution_dual(),
                'edge': self.solution_edge(), 'fix': self.solution_fix(), 'sum': self.solution_sum(),
                'nssa': self.solution_nssa(), 'agg': self.solution_agg()}

    # -- waits of the reference states ------------------------------------------------

    def wait_conditions(self, site: str) -> Dict[str, List[str]]:
        """{observer: [shell conditions]} that hold once the solution of *site* has converged."""
        n, d = self.net, self.data

        def has(prefix, word: str = '.') -> str:
            return f"ip route show {prefix} | grep -q '{word}'"

        def lacks(prefix) -> str:
            return f"! ip route show {prefix} | grep -q ."

        ospf, rip, bgp = 'proto ospf', 'proto rip', 'proto bgp'
        if site == 'stat':
            return {'stat_ospf1': [has(n(x), ospf) for x in ('stat_lan', 'stat_far1', 'stat_far2', 'stat_far3')]
                    + [has('0.0.0.0/0', ospf)]}
        if site == 'mut':
            return {'mut_ospf1': [has(n('mut_lan1'), ospf), has(n('mut_lrb'), ospf)],
                    'mut_rip1': [has(n('mut_lan2'), rip), has(n('mut_lbo'), rip)]}
        if site == 'dual':
            lan3, lano = n('dual_lan3'), n('dual_lano')
            # after `clear ip ospf process` the neighbours keep the borders' former LSAs (untagged) until the
            # restarted ospfd outbids their sequence numbers: wait for both tagged LSAs
            tagged = (f"[ $(vtysh -c 'show ip ospf database external {lan3.network_address}' "
                      f"| grep -c 'External Route Tag: {d.tag_rip}$') -ge 2 ]")
            return {'dual_ospf1': [f"[ $(ip route show {lan3} | grep -c nexthop) -ge 2 ]", lacks(n('dual_tago')), tagged],
                    'dual_b1': [has(lan3, rip)], 'dual_b2': [has(lan3, rip)],
                    'dual_rip1': [lacks(n('dual_tagr')), has(lano, rip),
                                  f"vtysh -c 'show ip rip' | grep -F ' {lano} ' | grep -qw {d.tag_ospf}"]}
        if site == 'edge':
            return {'edge_isp': [has(n('edge_lan1'), bgp), has(n('edge_lan2'), bgp)],
                    'edge_ospf1': [has('0.0.0.0/0', ospf), has(n('edge_partner'), ospf)]}
        if site == 'fix':
            return {'fix_rip1': [has(n('fix_lan2'), rip)],
                    'fix_ospf1': [has(n(x), ospf) for x in ('fix_lan1', 'fix_srv', 'fix_lrb')]}
        if site == 'sum':
            return {'sum_ospf1': [has(n('sum_block'), ospf), lacks(self.sum_nets()[0])]}
        if site == 'nssa':
            return {'nssa_core': [has(n('nssa_ext1'), ospf), has(n('nssa_ext2'), ospf)]}
        if site == 'agg':
            return {'agg_isp': [has(n('agg_company'), bgp), lacks(self.agg_nets()[0])]}
        return {}

    def _wait(self, sites, step: int = 2):
        """Register, on every observer of *sites*, a wait until its conditions hold (at most
        CONVERGE_MAX s), then SETTLE s: the observers wait at the same time."""
        per_machine: Dict[str, List[str]] = {}
        for site in sites:
            for m, conditions in self.wait_conditions(site).items():
                per_machine.setdefault(m, []).extend(conditions)
        for m, conditions in per_machine.items():
            test = " && ".join(conditions)
            self.cmd(m, f"for i in $(seq {CONVERGE_MAX}); do {test} && break; sleep 1; done; sleep {SETTLE}",
                     step=step, timeout=CONVERGE_MAX + SETTLE + 20, allow_error=True)

    def _apply(self, solution: Dict[str, list], step: int = 1):
        for m, items in solution.items():
            for kind, payload in items:
                if kind == 'sh':
                    self.cmd(m, payload, step=step)
                elif kind == 'vtysh':
                    self._vtysh(m, *payload, step=step)
                elif kind == 'exec':
                    self.cmd(m, f'vtysh -c "{payload}"', step=step)

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        n = self.net
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
        for m in self.get_machine_names():
            # Kathara starts every container with ip_forward=1: routers only
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=(m in ROUTER_IFACES))
            self.file(m, "/etc/hosts", f"127.0.0.1\tlocalhost\n127.0.1.1\t{m}\n" + self.hosts_by_site[site_of(m)])
            for address in self.lo_addresses(m):
                self.cmd(m, f"ip addr add {address} dev lo")
        # the partner networks of stat: far3 by a route of the kernel, not of FRR (part 1)
        self.cmd('stat_asbr', f"ip route add {n('stat_far3')} via {self.addr('stat_gw', 'stat_lgw')}")
        # the company networks of agg: dummy interfaces of agg_ospf1
        for k, network in enumerate(self.agg_nets()):
            self.cmd('agg_ospf1', f"ip link add dum{k} type dummy; ip addr add {self.first_host(network)}/24 dev dum{k}; "
                                  f"ip link set dum{k} up")
        for m in ROUTER_IFACES:
            self.file(m, "/etc/frr/daemons", _frr_daemons(self.frr_daemons_of(m)), permissions=0o640,
                      owner="frr:frr", step=2)
            self.file(m, "/etc/frr/vtysh.conf", FRR_VTYSH_CONF, permissions=0o640, owner="frr:frrvty", step=2)
            self.file(m, "/etc/frr/frr.conf", self._frr_conf(m), permissions=0o640, owner="frr:frr", step=2)
            self.cmd(m, "systemctl start frr", step=2)

    @sre_state(user_allowed=False, description=tr("Partie 1 : solution (statiques, connectés, noyau)",
                                                  en="Part 1: solution (static, connected, kernel)",
                                                  de="Teil 1: Lösung (statisch, verbunden, Kernel)"))
    def solve_stat(self):
        self._apply(self.solution_stat())
        self._wait(('stat',))

    @sre_state(user_allowed=False, description=tr("Partie 2 : solution (RIP et OSPF, un point)",
                                                  en="Part 2: solution (RIP and OSPF, one point)",
                                                  de="Teil 2: Lösung (RIP und OSPF, ein Punkt)"))
    def solve_mut(self):
        self._apply(self.solution_mut())
        self._wait(('mut',))

    @sre_state(user_allowed=False, description=tr("Partie 3 : solution (deux points, étiquettes)",
                                                  en="Part 3: solution (two points, tags)",
                                                  de="Teil 3: Lösung (zwei Punkte, Tags)"))
    def solve_dual(self):
        self._apply(self.solution_dual())
        self._wait(('dual',))

    @sre_state(user_allowed=False, description=tr("Partie 4 : solution (OSPF et BGP)",
                                                  en="Part 4: solution (OSPF and BGP)",
                                                  de="Teil 4: Lösung (OSPF und BGP)"))
    def solve_edge(self):
        self._apply(self.solution_edge())
        self._wait(('edge',))

    @sre_state(user_allowed=False, description=tr("Partie 5 : solution (dépannage)",
                                                  en="Part 5: solution (troubleshooting)",
                                                  de="Teil 5: Lösung (Fehlersuche)"))
    def solve_fix(self):
        self._apply(self.solution_fix())
        self._wait(('fix',))

    @sre_state(user_allowed=False, description=tr("Bonus : solution (résumé sur l'ASBR)",
                                                  en="Bonus: solution (summary on the ASBR)",
                                                  de="Bonus: Lösung (Zusammenfassung auf dem ASBR)"))
    def solve_sum(self):
        self._apply(self.solution_sum())
        self._wait(('sum',))

    @sre_state(user_allowed=False, description=tr("Bonus : solution (NSSA)", en="Bonus: solution (NSSA)",
                                                  de="Bonus: Lösung (NSSA)"))
    def solve_nssa(self):
        self._apply(self.solution_nssa())
        self._wait(('nssa',))

    @sre_state(user_allowed=False, description=tr("Bonus : solution (agrégation BGP)",
                                                  en="Bonus: solution (BGP aggregation)",
                                                  de="Bonus: Lösung (BGP-Aggregation)"))
    def solve_agg(self):
        self._apply(self.solution_agg())
        self._wait(('agg',))

    @sre_state(user_allowed=False)
    def final(self):
        """Reference solution of every part and bonus: every grade element is at its maximum when
        the state returns.  Form questions are filled through cheat_answers."""
        for solution in self.solutions().values():
            self._apply(solution)
        self._wait(tuple(SITE_NUMBER))


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------

# the routers the students configure (their running configuration is kept in each archive)
CONFIGURED = ('stat_asbr', 'mut_b', 'dual_b1', 'dual_b2', 'edge_b', 'fix_b', 'sum_asbr', 'nssa_abr', 'nssa_asbr',
              'agg_b')
BGP_ORIGIN_INCOMPLETE = ('incomplete', '?')


def _norm(s) -> str:
    return " ".join((s or "").strip().lower().rstrip('.').split())


def _int(s):
    try:
        return int(_norm(s).replace(' ', ''))
    except ValueError:
        return None


def _solution_text(solution: Dict[str, list]) -> Dict[str, str]:
    """The reference solution of a part, machine by machine: shell commands, vtysh sessions; one text
    per language (the French one has a space before the colon)."""
    blocks = []
    for m, items in solution.items():
        parts = []
        for kind, payload in items:
            if kind == 'sh':
                parts.append(f"```\n{payload}\n```")
            elif kind == 'exec':
                parts.append(f"```\nvtysh -c \"{payload}\"\n```")
            elif kind == 'vtysh':
                body = ["configure terminal"] + [" " + x for x in _block_lines(payload)] + ["end", "write"]
                parts.append("```\n" + "\n".join(body) + "\n```")
        blocks.append((m, "\n\n".join(parts)))
    return {lang: "\n\n".join(f"`{m}`{colon}\n\n{body}" for m, body in blocks)
            for lang, colon in (('fr', " :"), ('en', ":"), ('de', ":"))}


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value (a tr() text, the result of
    _solution_text) gives one value per language."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


def _join(separator: str, items):
    """``separator.join(items)`` for plain strings and tr() texts (``str.join`` refuses translated texts)."""
    text = ""
    for k, item in enumerate(items):
        text = (text + separator if k else text) + item
    return text


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        super().grade()
        d = self.get_data()
        ns = self.net_scheme
        addr, net, rid, host_ip, first_host = ns.addr, ns.net, ns.rid, ns.host_ip, ns.first_host

        def alive(entry: Optional[dict]) -> bool:
            """An LSA in use: not being flushed (age MaxAge)."""
            return entry is not None and (entry.get('age') or 0) < OSPF_MAX_AGE

        def lsa(lsas: Dict, prefix, router: str) -> Optional[dict]:
            """The external LSA of *prefix* advertised by *router*, None when absent or being flushed."""
            entry = lsas.get((str(prefix), rid(router)))
            return entry if alive(entry) else None

        def advertised(lsas: Dict, router: str) -> set:
            """The prefixes of every external LSA of *router* that is not being flushed."""
            return {prefix for (prefix, adv), entry in lsas.items() if adv == rid(router) and alive(entry)}

        def external(entry: Optional[dict], metric_type: int, metric: int) -> bool:
            return bool(entry) and entry.get('metric_type') == metric_type and entry.get('metric') == metric

        def route_by(routes: Dict, prefix, check) -> bool:
            """True when the kernel has a route for *prefix* installed by the protocol *check* accepts."""
            entry = routes.get(str(prefix))
            return entry is not None and check(entry['protocol'])

        def gateways(routes: Dict, prefix, protocols=None) -> List[str]:
            return sorted(str(g) for g in kernel_route_gateways(routes, prefix, ospf_only=protocols is None,
                                                                protocols=protocols))

        def company_paths(table: Dict, prefix) -> List[dict]:
            """The paths of *prefix* the operator learned from the company AS."""
            return [p for p in table.get(str(prefix), []) if p.get('as_list')[:1] == [d.asn]]

        def ping(src: str, dest) -> bool:
            return eval_ping(self, src=src, dest=dest, count=3, deadline=5, allow_error=True)

        # ---------------- diagnostics kept in the archive -------------------------
        for m in CONFIGURED:
            self.test(m, 'vtysh -c "show running-config"', allow_error=True)

        # ---------------- what the elements read ----------------------------------
        stat_lsas = get_ospf_external_lsas(self, 'stat_ospf1')
        stat_k = get_kernel_routes(self, 'stat_ospf1', allow_error=True)
        stat_pings = [ping('stat_h2', host_ip('stat_h1')), ping('stat_h2', first_host(net('stat_far1'))),
                      ping('stat_h2', d.ips.stat_inet.ip)]

        mut_lsas = get_ospf_external_lsas(self, 'mut_ospf1')
        mut_k_ospf = get_kernel_routes(self, 'mut_ospf1', allow_error=True)
        mut_rip = get_rip_routes(self, 'mut_rip1', allow_error=True)
        mut_k_rip = get_kernel_routes(self, 'mut_rip1', allow_error=True)
        mut_pings = [ping('mut_h1', host_ip('mut_h2')), ping('mut_h2', host_ip('mut_h1'))]

        dual_lsas = get_ospf_external_lsas(self, 'dual_ospf1')
        dual_rip = get_rip_routes(self, 'dual_rip1', allow_error=True)
        dual_k = {m: get_kernel_routes(self, m, allow_error=True) for m in ('dual_b1', 'dual_b2', 'dual_rip1')}
        dual_pings = [ping('dual_h2', host_ip('dual_h1')), ping('dual_h1', host_ip('dual_h2'))]

        edge_bgp = get_bgp_routes(self, 'edge_isp', allow_error=True)
        edge_lsas = get_ospf_external_lsas(self, 'edge_ospf1')
        edge_k = get_kernel_routes(self, 'edge_ospf1', allow_error=True)
        edge_pings = [ping('edge_h1', host_ip('edge_inet')), ping('edge_h1', first_host(net('edge_partner')))]

        fix_rip = get_rip_routes(self, 'fix_rip1', allow_error=True)
        fix_k_rip = get_kernel_routes(self, 'fix_rip1', allow_error=True)
        fix_lsas = get_ospf_external_lsas(self, 'fix_ospf1')
        fix_k_ospf = get_kernel_routes(self, 'fix_ospf1', allow_error=True)
        fix_pings = [ping('fix_h2', host_ip('fix_h1')), ping('fix_h2', addr('fix_rip1', 'fix_lrb'))]

        sum_lsas = get_ospf_external_lsas(self, 'sum_ospf1')
        sum_ping = ping('sum_ospf1', first_host(ns.sum_nets()[0]))

        nssa_info = {m: get_ospf_info(self, m, allow_error=True) for m in ('nssa_abr', 'nssa_asbr')}
        nssa_nb = get_ospf_neighbors(self, 'nssa_abr', allow_error=True)
        nssa_type7_lsas = get_ospf_nssa_lsas(self, 'nssa_abr')
        nssa_lsas = get_ospf_external_lsas(self, 'nssa_core')
        nssa_k = get_kernel_routes(self, 'nssa_asbr', allow_error=True)

        agg_bgp = get_bgp_routes(self, 'agg_isp', allow_error=True)

        # ---------------- texts shared by the questions ---------------------------
        sites = [
            ('stat', tr("1 — routes statiques, connectées et du noyau dans OSPF"),
             tr("`stat_asbr` (à configurer), `stat_ospf1`, `stat_gw`, `stat_h1`, `stat_h2`")),
            ('mut', tr("2 — RIP et OSPF, un point de redistribution"),
             tr("`mut_b` (à configurer), `mut_rip1`, `mut_ospf1`, `mut_h1`, `mut_h2`")),
            ('dual', tr("3 — RIP et OSPF, deux points de redistribution"),
             tr("`dual_b1`, `dual_b2` (à configurer), `dual_rip1` à `dual_rip3`, `dual_ospf1`, `dual_h1`, "
                "`dual_h2`")),
            ('edge', tr("4 — OSPF et BGP"),
             tr("`edge_b` (à configurer), `edge_ospf1`, `edge_h1`, `edge_inet` ; `edge_isp` sans terminal")),
            ('fix', tr("5 — dépannage"),
             tr("`fix_b` (à corriger), `fix_rip1`, `fix_ospf1`, `fix_gw`, `fix_h1`, `fix_h2`")),
            ('sum', tr("bonus — résumé sur un ASBR"), tr("`sum_asbr` (à configurer), `sum_ospf1`, `sum_gw`")),
            ('nssa', tr("bonus — aire NSSA"),
             tr("`nssa_abr`, `nssa_asbr` (à configurer), `nssa_core`, `nssa_gw`")),
            ('agg', tr("bonus — agrégation BGP"),
             tr("`agg_b` (à configurer), `agg_ospf1` ; `agg_isp` sans terminal")),
        ]
        site_rows = _join("\n", ("| " + part + f" | `{site}_*` | " + machines + " |" for site, part, machines in sites))
        members: Dict[str, List[str]] = {n: [] for n in list(LINKS) + LANS}
        for m, nets in ROUTER_IFACES.items():
            for i, n in enumerate(nets):
                members[n].append(f"`{m}` eth{i} (`{addr(m, n)}`)")
        for h, (n, _gw) in HOSTS.items():
            members[n].append(f"`{h}` (`{host_ip(h)}`)")
        rows = [f"| `{n}` | `{net(n)}` | {', '.join(members[n])} |" for n in list(LINKS) + LANS]
        rows += [
            tr("| `stat_far1` à `stat_far3` | `{far1}`, `{far2}`, `{far3}` | `lo` de `stat_gw` (`.1`) |").format(
                far1=net('stat_far1'), far2=net('stat_far2'), far3=net('stat_far3')),
            tr("| `internet` | `{inet}` | `lo` de `stat_gw` |").format(inet=d.ips.stat_inet.ip),
            tr("| `fix_srv` | `{srv}` | `lo` de `fix_gw` (`.1`) |").format(srv=net('fix_srv')),
            tr("| `sum_block` | `{block}` ({count} /24) | `lo` de `sum_gw` (`.1` de chaque /24) |").format(
                block=net('sum_block'), count=SUM_COUNT),
            tr("| `nssa_ext1`, `nssa_ext2` | `{e1}`, `{e2}` | `lo` de `nssa_gw` (`.1`) |").format(
                e1=net('nssa_ext1'), e2=net('nssa_ext2')),
            tr("| `nssa_coreext` | `{coreext}` | route statique (`blackhole`) de `nssa_core` |").format(
                coreext=net('nssa_coreext')),
            tr("| `edge_partner` | `{partner}` | `lo` de `edge_isp` (`.1`, nom `partner`) |").format(
                partner=net('edge_partner')),
            tr("| `edge_inet1`, `edge_inet2` | `{i1}`, `{i2}` | `lo` de `edge_isp` |").format(
                i1=net('edge_inet1'), i2=net('edge_inet2')),
            tr("| `agg_company` | `{company}` ({count} /24) | interfaces `dum0` à `dum{last}` de "
               "`agg_ospf1` |").format(company=net('agg_company'), count=AGG_COUNT, last=AGG_COUNT - 1),
            tr("| `dual_tagr`, `dual_tago` | `{tagr}`, `{tago}` | routes de test (`blackhole`) de `dual_ospf1` et "
               "`dual_rip2` |").format(tagr=net('dual_tagr'), tago=net('dual_tago')),
        ]
        addressing = _join("\n", rows)
        rid_rows = ", ".join(f"`{m}` `{rid(m)}`" for m in ROUTER_IFACES if m in OSPF_NETS or m in BGP_ROUTERS)

        # ---------------- organisation ---------------------------------------------
        self.question_dummy(
            title=tr("Organisation du TP"),
            hash="7da6edddb1ea6810",
            description=_by_language(tr("""
Lisez l'onglet **Informations** : il présente la redistribution (sources, distance administrative,
métriques, route-maps et étiquettes, route par défaut, plusieurs points de redistribution, BGP,
résumés, aires NSSA) et les commandes de FRR utiles.

**Le réseau.** Il est fait de **huit sites indépendants**, un par partie, chacun avec sa couleur
sur le schéma.

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR) : configurez-les avec `vtysh` (section
  @@ref:frr@@). Dans chaque site, les protocoles de routage eux-mêmes sont **déjà configurés et
  fonctionnent** (adjacences OSPF établies, RIP actif) : vous n'avez à écrire que la redistribution,
  ses filtres et ses réglages.
- OSPF : une seule aire, l'aire 0 (sauf le site `nssa`) ; les liens entre routeurs sont déclarés
  point à point (`ip ospf network point-to-point`), d'où un coût de 10 par lien et pas d'élection de
  DR. Les réseaux d'hôtes sont passifs.
- RIP : version 2, temporisateurs raccourcis pour le TP (`timers basic {upd} {tmo} {gc}` : une
  mise à jour toutes les {upd} s au lieu de 30).
- Chaque routeur a un router-id fixé dans sa configuration : {rid_rows}.
- Les hôtes et les passerelles (`*_gw`) ont une route par défaut vers leur routeur ; les réseaux
  `stat_far*`, `fix_srv`, `nssa_ext*` et les {sum_count} /24 de `sum_block` sont portés par
  l'interface `lo` des passerelles.
- Les fichiers `/etc/hosts` contiennent les noms : `mut_b-eth1` désigne l'adresse de l'interface
  `eth1` de `mut_b`.
- AS de l'entreprise (sites `edge` et `agg`) : **{asn}** ; opérateur : AS {isp_as}.

**Plan d'adressage.** Les liens entre deux machines sont des /30, les autres réseaux des /24.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Ne modifiez que les routeurs indiqués « à configurer » : les autres sont les références par
  lesquelles l'évaluation regarde le résultat.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).

**Évaluation.** Chaque évaluation lit vos réponses, les bases OSPF (LSA externes, routes), les tables
de RIP et de BGP et les tables de routage des routeurs de référence, et lance des `ping` entre les
hôtes. Après une modification, laissez à RIP le temps d'une mise à jour ({upd} s) avant d'évaluer.
"""), site_rows=site_rows, addressing=addressing, rid_rows=rid_rows, asn=d.asn, isp_as=ISP_AS,
            upd=RIP_TIMERS[0], tmo=RIP_TIMERS[1], gc=RIP_TIMERS[2], sum_count=SUM_COUNT)
            + instructor(tr("""
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_stat`, `solve_mut`, `solve_dual`, `solve_edge`, `solve_fix`, `solve_sum`,
`solve_nssa` et `solve_agg` (onglet *Appliquer une configuration*) appliquent la solution d'une
seule partie, attendent que les routes attendues soient en place (au plus {wait} s) et remplissent
ses formulaires. L'état `final` les applique toutes : une évaluation lancée dès son retour donne
tous les points, bonus compris.

Valeurs de cette instance : métriques {lan} (`stat_lan`, E2), {far} (`stat_far*`, E1), {mut} (RIP
vers OSPF sur `mut_b`, E1), amorçage RIP {seed} (`mut_b`), {edge} (préfixe partenaire, E1) ;
étiquettes {trip} (RIP vers OSPF) et {tospf} (OSPF vers RIP) sur le site `dual`, {tsum} pour le
résumé du site `sum`.

Les pannes du site `fix` (sur `fix_b`) : `redistribute ospf metric {bad}` sous `router rip` ;
`RIP-NETS` = `{block}` sans `le` ; route statique vers `{srv}` par `{wrong}` (au lieu de `{gw}`) ;
pas de `redistribute connected` sous `router ospf`. Sur le site `dual`, `dual_b1` redistribue dès
le départ dans les deux sens sans route-map.
""").format(wait=CONVERGE_MAX, lan=d.lan_metric, far=d.far_metric, mut=d.mut_metric, seed=d.mut_seed,
            edge=d.edge_metric, trip=d.tag_rip, tospf=d.tag_ospf, tsum=d.tag_sum, bad=FIX_BAD_SEED,
            block=net('fix_rip_block'), srv=net('fix_srv'), wrong=ns.fix_wrong_nexthop(),
            gw=addr('fix_gw', 'fix_lgw'))),
        )

        # =====================================================================
        # Part 1 — static, connected, kernel and default routes into OSPF (stat)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("stat"),
                                    tr("Partie 1 — routes statiques, connectées et du noyau dans OSPF (site stat)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Annoncer dans OSPF des réseaux qui n'y sont pas"),
            hash="53542be210250bfb",
            description=tr("""
`stat_asbr` et `stat_ospf1` forment un domaine OSPF ; seul le lien `stat_l12` y est déclaré du côté
de `stat_asbr`. `stat_asbr` a en plus trois réseaux qui ne sont pas dans OSPF : `stat_lan` (eth0,
les serveurs, dont `stat_h1`), `stat_mgmt` (eth1, l'administration) et `stat_lgw` (eth3, le lien
vers la passerelle `stat_gw`). Derrière `stat_gw` se trouvent les réseaux d'un partenaire,
`stat_far1` `{far1}`, `stat_far2` `{far2}` et `stat_far3` `{far3}`, ainsi que l'accès à Internet
(l'adresse `internet`, `{inet}`). Un collègue a déjà ajouté une route vers `{far3}` avec
`ip route add`.

Sur `stat_asbr` uniquement :

1. créez dans FRR des routes statiques vers `stat_far1` et `stat_far2` et une route par défaut, par
   `stat_gw` (`{gw}`) ;
2. faites annoncer dans OSPF (sections @@ref:sources@@, @@ref:policy@@ et @@ref:default@@) :
   - `stat_lan` en route externe de **type 2**, métrique **{lan}** ;
   - `stat_far1`, `stat_far2` **et** `stat_far3` en routes externes de **type 1**, métrique
     **{far}** ;
   - la route par défaut ;
   - **et rien d'autre** : ni `stat_mgmt`, ni `stat_lgw`, ni `stat_l12`.

Vérifiez sur `stat_ospf1` (`show ip ospf database external`, `show ip ospf route`, `ip route`), puis
depuis `stat_h2` : `ping` vers `stat_h1`, vers `{far1_host}` et vers `internet`. Pourquoi
`stat_far3` n'apparaît-il pas d'abord ?
""").format(far1=net('stat_far1'), far2=net('stat_far2'), far3=net('stat_far3'), inet=d.ips.stat_inet.ip,
            gw=addr('stat_gw', 'stat_lgw'), lan=d.lan_metric, far=d.far_metric,
            far1_host=first_host(net('stat_far1')))
            + hint(tr("""
**Indice 1.** Les sources à redistribuer sont comparées dans la section @@ref:sources@@, le filtre et
ses actions `set` dans la section @@ref:policy@@, la route par défaut dans la section @@ref:default@@.
L'exemple de la section @@ref:frr@@ montre la suite complète des commandes, de `vtysh` à `write`.
"""))
            + hint(tr("""
**Indice 2.**

- Sur `stat_asbr`, `show ip route {far3}` donne toutes les routes connues vers ce préfixe et leur
  source. Seule celle qui est marquée `best` peut être redistribuée : ajoutez la vôtre, puis voyez
  laquelle gagne.
- Une ligne `redistribute` sans option annonce des routes `N E2` avec la métrique par défaut. Retapez la
  ligne entière avec ses options, elle remplace la première.
- Sans filtre, `redistribute connected` annonce aussi `stat_mgmt` et `stat_lgw`. Avec le nom d'une
  route-map qui n'existe pas (une faute de frappe), il n'annonce plus rien.
- Comptez les routes externes de `show ip ospf route` sur `stat_ospf1` : il en faut **cinq**. Après une
  modification, attendez quelques secondes : `ospfd` espace de 5 s deux versions d'une même annonce.
""").format(far3=net('stat_far3')), level=2)
            + hint(tr("""
**Indice 3.** Sur `stat_asbr`, dans le shell, retirez la route du collègue :

```
{sh}
```

Puis dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`.
""").format(sh=ns.solution_stat()['stat_asbr'][0][1],
                  conf="\n".join(_block_lines(ns.solution_stat()['stat_asbr'][1][1]))), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

La route vers `{far3}` ajoutée par `ip route add` est une route **du noyau** (`K` dans `show ip
route`), pas une route statique de FRR : `redistribute static` ne la voit pas. Une route statique
de FRR vers le même préfixe ne suffit pas tant que la route du noyau existe : distance 0 contre 1,
la route du noyau reste choisie. On la supprime (`ip route del`), ou bien on ajoute
`redistribute kernel metric-type 1 metric {far}`. La route par défaut n'est jamais emportée par
`redistribute static` : `default-information originate` (type 2, métrique 10).

Évaluation (LSA externes vus par `stat_ospf1`) : `stat_lan` (3 : type 2, métrique {lan}),
`stat_filter` (2 : aucun LSA externe de `stat_asbr` pour `stat_mgmt`, `stat_lgw`, `stat_l12`,
compté si `stat_lan` l'est), `stat_far` (4 : `stat_far1`, `stat_far2` en type 1, métrique {far}),
`stat_kernel` (3 : `stat_far3` de même), `stat_default` (3 : route par défaut de `stat_ospf1` par
`stat_asbr`), `stat_ping` (3 : `stat_h2` joint `stat_h1`, `stat_far1`, `internet`).
"""), solution=_solution_text(ns.solution_stat()), far3=net('stat_far3'), far=d.far_metric,
            lan=d.lan_metric)),
        )
        cheat_stat = {'cost_far': str(d.far_metric + DEFAULT_COST), 'dist_ospf': str(OSPF_DISTANCE),
                      'dist_kernel': str(KERNEL_DISTANCE), 'kernel': 'kernel', 'default': 'dio'}
        q1 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site stat"),
            hash="ca5b823095b983b9",
            description=tr("""
- coût de la route de `stat_ospf1` vers `stat_far1` dans `show ip ospf route` : @@{cost_far:[0-9]+}@@
- distance administrative de cette route dans `show ip route` : @@{dist_ospf:[0-9]+}@@
- distance administrative d'une route ajoutée par `ip route add` (FRR) : @@{dist_kernel:[0-9]+}@@
- `redistribute static` n'annonçait pas `stat_far3` parce que :
  @@{kernel:>c'est une route du noyau, pas une route statique de FRR>>>kernel|stat_gw ne répond pas sur cette adresse>>>gw|redistribute static n'emporte que deux routes>>>count|il manque une commande network pour ce préfixe>>>network}@@
- la route par défaut n'est pas annoncée par `redistribute static` parce que :
  @@{default:>la route par défaut ne suit jamais redistribute : il faut default-information originate>>>dio|il faut redistribute kernel>>>kernel|stat_ospf1 la filtre>>>filtered|OSPF ne sait pas transporter de route par défaut>>>never}@@
""")
            + hint(tr("""
**Indice 1.** Le coût et la première distance se lisent sur `stat_ospf1`, à la ligne de `stat_far1` :
`show ip ospf route` pour l'un, `show ip route` pour l'autre. La distance d'une route ajoutée par
`ip route add` est dans le tableau de la section @@ref:rib@@. Les deux choix : sections @@ref:sources@@
et @@ref:default@@.
"""))
            + hint(tr("""
**Indice 2.**

- `show ip ospf route` met un nombre entre crochets pour une route `N E1`, deux pour une route `N E2`.
  Si vous en voyez deux pour `stat_far1`, le type demandé dans la partie 1 n'est pas encore en place.
- `show ip route` écrit `[distance/métrique]` : la distance est le premier des deux nombres.
- Pour les deux choix, comparez sur `stat_asbr` la lettre de chaque route dans `show ip route` avec le
  nom de la source que vous donnez à `redistribute`, puis cherchez la route par défaut chez `stat_ospf1`
  avec la seule redistribution.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `stat_ospf1`, dans `vtysh` :

```
show ip ospf route
show ip route {far1}
```

- Coût : le nombre entre crochets de la ligne `N E1 {far1}`. Il se vérifie : la métrique demandée dans
  la partie 1, plus le coût jusqu'à l'ASBR (la ligne `R` de la table des routeurs).
- Première distance : le mot `distance` de la seconde commande.
- Distance d'une route ajoutée par `ip route add` : `show ip route {far3}` sur `stat_asbr` tant que la
  route du collègue y est ; ensuite, la ligne qui cite `ip route add` dans le tableau de la section
  @@ref:rib@@.
""").format(far1=net('stat_far1'), far3=net('stat_far3')), level=3)
            + instructor(tr("""
**Solution.** Coût **{cost}** (route E1 : {far} + {dc} pour le lien) ; distance **{dospf}** ;
distance **{dkern}** ; **une route du noyau** ; **default-information originate**.

Évaluation : `stat_q_cost`, `stat_q_dist` (1 chacun ; les deux distances pour le second) et, pour
l'enseignant seulement (choix dans une liste), `stat_q_kernel`, `stat_q_default` (1 chacun).
""").format(cost=d.far_metric + DEFAULT_COST, far=d.far_metric, dc=DEFAULT_COST, dospf=OSPF_DISTANCE,
            dkern=KERNEL_DISTANCE)),
            cheat_answers={"final": cheat_stat, "solve_stat": cheat_stat},
        )
        stat_lan = lsa(stat_lsas, net('stat_lan'), 'stat_asbr')
        stat_lan_ok = external(stat_lan, 2, d.lan_metric)
        stat_leaks = advertised(stat_lsas, 'stat_asbr') & {str(net(x)) for x in ('stat_mgmt', 'stat_lgw', 'stat_l12')}
        stat_far = [external(lsa(stat_lsas, net(x), 'stat_asbr'), 1, d.far_metric)
                    for x in ('stat_far1', 'stat_far2', 'stat_far3')]
        stat_default = (lsa(stat_lsas, '0.0.0.0/0', 'stat_asbr') is not None
                        and gateways(stat_k, '0.0.0.0/0') == [str(addr('stat_asbr', 'stat_l12'))])
        self.add_grade_element(title=no_tr("stat_lan"), max_grade=3, grade_part=part1, grade=3 * int(stat_lan_ok),
                               description=tr("stat_lan annoncé en externe de type 2 avec sa métrique"))
        self.add_grade_element(title=no_tr("stat_filter"), max_grade=2, grade_part=part1,
                               grade=2 * int(stat_lan_ok and not stat_leaks),
                               description=tr("aucun autre réseau connecté de stat_asbr annoncé"))
        self.add_grade_element(title=no_tr("stat_far"), max_grade=4, grade_part=part1, grade=2 * sum(stat_far[:2]),
                               description=tr("stat_far1 et stat_far2 en externes de type 1 avec leur métrique"))
        self.add_grade_element(title=no_tr("stat_kernel"), max_grade=3, grade_part=part1, grade=3 * int(stat_far[2]),
                               description=tr("stat_far3, ajouté par ip route add, annoncé de même"))
        self.add_grade_element(title=no_tr("stat_default"), max_grade=3, grade_part=part1,
                               grade=3 * int(stat_default), description=tr("route par défaut annoncée par stat_asbr"))
        self.add_grade_element(title=no_tr("stat_ping"), max_grade=3, grade_part=part1, grade=sum(stat_pings),
                               description=tr("stat_h2 joint stat_h1, stat_far1 et internet"))
        self.add_grade_element(title=no_tr("stat_q_cost"), max_grade=1, grade_part=part1,
                               grade=int(_int(q1.get('cost_far')) == d.far_metric + DEFAULT_COST),
                               description=tr("coût de la route E1"))
        self.add_grade_element(title=no_tr("stat_q_dist"), max_grade=1, grade_part=part1,
                               grade=int(_int(q1.get('dist_ospf')) == OSPF_DISTANCE
                                         and _int(q1.get('dist_kernel')) == KERNEL_DISTANCE),
                               description=tr("distances d'une route OSPF et d'une route du noyau"))
        self.add_grade_element(title=no_tr("stat_q_kernel"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
                               grade=int(_norm(q1.get('kernel')) == 'kernel'),
                               description=tr("pourquoi stat_far3 manquait"))
        self.add_grade_element(title=no_tr("stat_q_default"), max_grade=1, grade_part=part1, scope=CHOICE_SCOPE,
                               grade=int(_norm(q1.get('default')) == 'dio'),
                               description=tr("annonce de la route par défaut"))

        # =====================================================================
        # Part 2 — RIP <-> OSPF at one border (mut)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("mut"), tr("Partie 2 — RIP et OSPF, un point de redistribution (site mut)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Redistribution mutuelle entre RIP et OSPF"),
            hash="c61cd8623a93ce62",
            description=tr("""
`mut_rip1` fait partie d'un ancien domaine RIP (son réseau `mut_lan1`, avec `mut_h1`) ; `mut_ospf1`
du domaine OSPF (`mut_lan2`, avec `mut_h2`). `mut_b` est à la frontière : RIP sur `eth0` (lien
`mut_lrb`), OSPF sur `eth1` (lien `mut_lbo`). Les deux protocoles fonctionnent, mais aucune route ne
passe d'un domaine à l'autre.

Sur `mut_b` uniquement, faites que **toutes les adresses** de chaque domaine soient joignables
depuis l'autre (sections @@ref:principle@@, @@ref:metrics@@ et @@ref:sources@@) :

- les routes RIP entrent dans OSPF en externes de **type 1**, métrique **{metric}** ;
- les routes OSPF entrent dans RIP avec la métrique d'amorçage **{seed}** ;
- le lien `mut_lrb` doit être connu dans OSPF et le lien `mut_lbo` dans RIP, avec les mêmes
  métriques, sans rien annoncer d'autre de `mut_b`.

Vérifiez les tables de `mut_rip1` (`show ip rip`, `ip route`) et de `mut_ospf1` (`show ip ospf
route`), puis les `ping` entre `mut_h1` et `mut_h2`.
""").format(metric=d.mut_metric, seed=d.mut_seed)
            + hint(tr("""
**Indice 1.** La section @@ref:principle@@ dit sous quel protocole s'écrit chaque sens, la section
@@ref:metrics@@ donne les options de métrique et de type ; pour les deux liens, lisez la fin de la
section @@ref:sources@@. Les préfixes de `mut_lrb` et de `mut_lbo` sont dans le plan d'adressage de la
question « Organisation du TP ».
"""))
            + hint(tr("""
**Indice 2.**

- Vérifiez chaque sens à part. Sur `mut_b`, `show ip rip status` a une ligne `Redistributing:` pour le
  sens vers RIP, et `show ip rip` y marque `O(r)` les routes venues d'OSPF ; l'autre sens se lit sur
  `mut_ospf1`.
- Le lien `mut_lrb` se teste depuis `mut_h2` par un `ping` vers `mut_rip1` (`{r1}`) :
  `Destination Net Unreachable` veut dire que `mut_ospf1` n'a pas de route vers ce lien, même si
  `mut_h1` répond.
- Il faut quatre lignes `redistribute`, deux sous chaque protocole ; la métrique se répète sur chacune.
- RIP n'envoie ses routes que toutes les 10 s environ : attendez une mise à jour avant de lire
  `mut_rip1`.
""").format(r1=addr('mut_rip1', 'mut_lrb')), level=2)
            + hint(tr("""
**Indice 3.** Sur `mut_b`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`.
""").format(conf="\n".join(_block_lines(ns.solution_mut()['mut_b'][0][1]))), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

`redistribute rip` n'emporte pas `mut_lrb` : c'est un réseau connecté de `mut_b` (route `C`), pas
une route apprise par RIP ; de même `mut_lbo` n'est pas une route OSPF de `mut_b`. D'où les deux
`redistribute connected`, filtrés par une liste de préfixes chacun. `mut_rip1` voit `mut_lan2` à
{seen} ({seed} + 1) ; `mut_ospf1` voit `mut_lan1` en E1 à {cost} ({metric} + {dc}).

Évaluation : `mut_ospf_lan` (4 : LSA de `mut_lan1` par `mut_b`, type 1, métrique {metric}),
`mut_ospf_link` (2 : route OSPF de `mut_ospf1` vers `mut_lrb`), `mut_rip_lan` (4 : métrique {seen}
de `mut_lan2` sur `mut_rip1`), `mut_rip_link` (2 : route RIP de `mut_rip1` vers `mut_lbo`),
`mut_ping` (2 : `ping` dans les deux sens).
"""), solution=_solution_text(ns.solution_mut()), seed=d.mut_seed, seen=d.mut_seed + 1,
            metric=d.mut_metric, cost=d.mut_metric + DEFAULT_COST, dc=DEFAULT_COST)),
        )
        cheat_mut = {'rip_metric': str(d.mut_seed + 1), 'ospf_cost': str(d.mut_metric + DEFAULT_COST),
                     'seed_rip': str(RIP_DEFAULT_SEED), 'seed_ospf': str(OSPF_DEFAULT_METRIC), 'connected': 'connected'}
        q2 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site mut"),
            hash="20ac2342c4b6e66d",
            description=tr("""
- métrique de `mut_lan2` dans `show ip rip` de `mut_rip1` : @@{rip_metric:[0-9]+}@@
- coût de la route de `mut_ospf1` vers `mut_lan1` dans `show ip ospf route` : @@{ospf_cost:[0-9]+}@@
- métrique d'amorçage par défaut de FRR pour une route redistribuée dans RIP : @@{seed_rip:[0-9]+}@@
  et dans OSPF : @@{seed_ospf:[0-9]+}@@
- `redistribute rip` n'annonce pas `mut_lrb` dans OSPF parce que :
  @@{connected:>c'est un réseau connecté de mut_b, pas une route apprise par RIP>>>connected|RIP n'annonce jamais les /30>>>mask|l'horizon partagé (split horizon) le bloque>>>split|OSPF refuse les routes de métrique 1>>>metric}@@
""")
            + hint(tr("""
**Indice 1.** Les deux premières valeurs se lisent dans les commandes que cite la question, une fois la
partie 2 faite. Les métriques par défaut sont dans le tableau de la section @@ref:metrics@@, et le choix
est expliqué à la fin de la section @@ref:sources@@.
"""))
            + hint(tr("""
**Indice 2.**

- Lisez la métrique RIP sur `mut_rip1`, colonne `Metric`. Sur `mut_b`, la même route (`O(r)`) porte un
  autre nombre : ce n'est pas celui que reçoit le voisin.
- Le coût OSPF est le nombre entre crochets. S'il y en a deux, la route est encore de type 2 : le type
  demandé dans la partie 2 manque.
- Les métriques par défaut ne se voient plus chez les voisins si vous avez mis vos propres valeurs.
  Celle de RIP reste affichée sur `mut_b` par `show ip rip status`.
"""), level=2)
            + hint(tr("""
**Indice 3.** Une commande par routeur, `mut_rip1`, `mut_ospf1` puis `mut_b`, dans le shell :

```
vtysh -c "show ip rip"
```

```
vtysh -c "show ip ospf route"
```

```
vtysh -c "show ip rip status"
```

- `mut_rip1` : ligne `{lan2}`, colonne `Metric`. Vérification : la métrique d'amorçage de la partie 2,
  plus ce qu'ajoute un routeur RIP qui reçoit une route (section @@ref:metrics@@).
- `mut_ospf1` : ligne `N E1 {lan1}`, entre crochets. Vérification : la métrique de la partie 2 plus le
  coût du lien.
- `mut_b` : ligne `Default redistribution metric`. Celle d'OSPF : ligne « OSPF » du tableau, deuxième
  colonne.
""").format(lan1=net('mut_lan1'), lan2=net('mut_lan2')), level=3)
            + instructor(tr("""
**Solution.** **{seen}** ; **{cost}** ; **{srip}** et **{sospf}** ; **un réseau connecté de mut_b**.

Évaluation : `mut_q_rip`, `mut_q_cost`, `mut_q_seed` (1 chacun ; les deux valeurs pour le dernier)
et, pour l'enseignant seulement (choix dans une liste), `mut_q_connected` (1).
""").format(seen=d.mut_seed + 1, cost=d.mut_metric + DEFAULT_COST, srip=RIP_DEFAULT_SEED,
            sospf=OSPF_DEFAULT_METRIC)),
            cheat_answers={"final": cheat_mut, "solve_mut": cheat_mut},
        )
        self.add_grade_element(
            title=no_tr("mut_ospf_lan"), max_grade=4, grade_part=part2,
            grade=4 * int(external(lsa(mut_lsas, net('mut_lan1'), 'mut_b'), 1, d.mut_metric)),
            description=tr("mut_lan1 dans OSPF en externe de type 1 avec sa métrique"))
        self.add_grade_element(title=no_tr("mut_ospf_link"), max_grade=2, grade_part=part2,
                               grade=2 * int(route_by(mut_k_ospf, net('mut_lrb'), is_ospf_protocol)),
                               description=tr("mut_lrb connu dans OSPF"))
        self.add_grade_element(
            title=no_tr("mut_rip_lan"), max_grade=4, grade_part=part2,
            grade=4 * int(rip_route_metric(mut_rip, net('mut_lan2'), learned=True) == d.mut_seed + 1),
            description=tr("mut_lan2 dans RIP avec la métrique d'amorçage demandée"))
        self.add_grade_element(title=no_tr("mut_rip_link"), max_grade=2, grade_part=part2,
                               grade=2 * int(route_by(mut_k_rip, net('mut_lbo'), is_rip_protocol)),
                               description=tr("mut_lbo connu dans RIP"))
        self.add_grade_element(title=no_tr("mut_ping"), max_grade=2, grade_part=part2, grade=sum(mut_pings),
                               description=tr("mut_h1 et mut_h2 se joignent"))
        self.add_grade_element(title=no_tr("mut_q_rip"), max_grade=1, grade_part=part2,
                               grade=int(_int(q2.get('rip_metric')) == d.mut_seed + 1),
                               description=tr("métrique RIP de mut_lan2"))
        self.add_grade_element(title=no_tr("mut_q_cost"), max_grade=1, grade_part=part2,
                               grade=int(_int(q2.get('ospf_cost')) == d.mut_metric + DEFAULT_COST),
                               description=tr("coût OSPF de mut_lan1"))
        self.add_grade_element(title=no_tr("mut_q_seed"), max_grade=1, grade_part=part2,
                               grade=int(_int(q2.get('seed_rip')) == RIP_DEFAULT_SEED
                                         and _int(q2.get('seed_ospf')) == OSPF_DEFAULT_METRIC),
                               description=tr("métriques d'amorçage par défaut"))
        self.add_grade_element(title=no_tr("mut_q_connected"), max_grade=1, grade_part=part2, scope=CHOICE_SCOPE,
                               grade=int(_norm(q2.get('connected')) == 'connected'),
                               description=tr("pourquoi mut_lrb manque"))

        # =====================================================================
        # Part 3 — RIP <-> OSPF at two borders: tags and distance (dual)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("dual"),
                                    tr("Partie 3 — RIP et OSPF, deux points de redistribution (site dual)"))
        lan3, lano = net('dual_lan3'), net('dual_lano')
        self.question_dummy(
            section=self.section(0),
            title=tr("Deux points de redistribution : boucles, détours et étiquettes"),
            hash="6e63eb13dc04f0a5",
            description=tr("""
Le domaine RIP (`dual_rip1` — `dual_rip2` — `dual_rip3`, et derrière `dual_rip3` le réseau
`dual_lan3` `{lan3}` avec `dual_h1`) est raccordé au domaine OSPF (`dual_ospf1`, le réseau `dual_lano`
`{lano}` avec `dual_h2`) par **deux** points de redistribution, `dual_b1` et `dual_b2`, voisins RIP de
`dual_rip1` et voisins OSPF de `dual_ospf1`.

- `dual_b1` redistribue déjà dans les deux sens, sans aucun filtre (`redistribute rip` sous
  `router ospf`, `redistribute ospf` sous `router rip`) ;
- `dual_b2` fait tourner RIP et OSPF mais ne redistribue rien ;
- deux routes de test simulent des routes qui ont **déjà franchi la frontière** par un autre
  chemin : `dual_tagr` (`{tagr}`), une route du domaine OSPF qui porte l'étiquette **{trip}** comme si
  elle venait de RIP, et `dual_tago` (`{tago}`), une route du domaine RIP qui porte l'étiquette
  **{tospf}** comme si elle venait d'OSPF.

1. Regardez la route de `dual_b2` vers `dual_lan3` (`show ip route {lan3}`) : par où passe-t-elle,
   et pourquoi (section @@ref:rib@@) ?
2. Pour la redondance, ajoutez sur `dual_b2` la même redistribution que sur `dual_b1`. Lancez
   `traceroute -n {h1}` depuis `dual_h2`, regardez la route de `dual_rip1` vers `dual_lan3` : que
   se passe-t-il (section @@ref:multipoint@@) ?
3. Corrigez sur `dual_b1` **et** `dual_b2` :
   - toute route qui passe de RIP à OSPF reçoit l'étiquette **{trip}**, toute route qui passe
     d'OSPF à RIP l'étiquette **{tospf}** ;
   - une route marquée {tospf} ne passe jamais de RIP à OSPF, une route marquée {trip} jamais
     d'OSPF à RIP ;
   - `dual_b1` et `dual_b2` joignent les réseaux du domaine RIP **par RIP**, directement par
     `dual_rip1` (vérifiez avec `show ip route` que votre réglage s'applique bien aux routes déjà
     en place : section @@ref:rib@@) ;
   - les deux points redistribuent les réseaux RIP dans OSPF (redondance) ; gardez les métriques par
     défaut.
""").format(lan3=lan3, lano=lano, tagr=net('dual_tagr'), tago=net('dual_tago'), trip=d.tag_rip,
            tospf=d.tag_ospf, h1=host_ip('dual_h1'))
            + hint(tr("""
**Indice 1.** Les trois problèmes et leurs remèdes sont dans la section @@ref:multipoint@@. Les actions
`match tag` et `set tag` sont dans la section @@ref:policy@@, avec l'exemple d'une route-map à deux
entrées ; la distance des routes externes et la commande qui la fait appliquer, dans la section
@@ref:rib@@.
"""))
            + hint(tr("""
**Indice 2.**

- Une route-map par sens, de deux entrées : `deny` avec le `match tag`, **puis** `permit` avec le
  `set tag`. Un `deny` seul, ou dont le `match` manque, refuse tout.
- Sur `dual_ospf1`, `show ip ospf database external {lan3_id}` doit donner **deux** annonces, une par
  point (`Advertising Router`), avec la même `External Route Tag` ; sur `dual_rip1`, voyez la colonne
  `Tag` de `show ip rip`.
- Les étiquettes ne suffisent pas : `show ip route {lan3}` sur `dual_b2` donne encore
  `Known via "ospf"`. Donnez aux routes externes d'OSPF une distance supérieure à celle de la route RIP,
  puis relancez OSPF (`clear ip ospf process`).
- Laissez une dizaine de secondes entre les route-maps et cette relance : sinon une annonce d'avant peut
  rester avec `External Route Tag: 0`. S'il en reste une, relancez OSPF sur le point qui l'annonce. Une
  route RIP d'avant la correction ne quitte `dual_rip1` qu'au bout d'une minute (`timers basic`).
""").format(lan3=lan3, lan3_id=lan3.network_address), level=2)
            + hint(tr("""
**Indice 3.** Sur `dual_b1` **et** sur `dual_b2`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`. Attendez dix secondes, puis, dans le shell de chacun des deux :

```
vtysh -c "clear ip ospf process"
```

Attendez une minute avant d'évaluer.
""").format(conf="\n".join(_block_lines(ns.dual_border_lines()))), level=3)
            + instructor(_by_language(tr("""
**Solution.** Au départ, `dual_b2` connaît `{lan3}` par RIP (distance {drip}) et par OSPF, en
route externe venue de `dual_b1` (distance {dospf}) : il choisit OSPF et passe par `dual_ospf1`
(`{nh}`), puis `dual_b1`. Avec la redistribution naïve sur `dual_b2`, cette route OSPF (et non RIP)
part dans RIP avec la métrique d'amorçage 1 : `dual_rip1` la reçoit à 2, mieux que les 3 du vrai
chemin par `dual_rip2`. `dual_rip1` envoie alors les paquets vers `{lan3}` à `dual_b2`, qui les
envoie par OSPF à `dual_b1`, qui les rend à `dual_rip1` : boucle (`traceroute` répète
`dual_rip1`, `dual_b2`, `dual_ospf1`, `dual_b1`) jusqu'à l'expiration du TTL.

Sur `dual_b1` et `dual_b2` :

{solution}

Les étiquettes empêchent une route de repasser la frontière en sens inverse (les routes de test le
vérifient) ; la distance {dext} des routes externes d'OSPF, au-dessus de RIP ({drip}), fait choisir à
chaque point la route RIP vers les réseaux RIP, une fois les routes réinstallées par `clear ip ospf
process` (sans lui, `dual_b2` garde sa route OSPF de distance {dospf}). Autre solution acceptée : abaisser sous {dospf} la
distance des seules routes RIP natives (`distance 100 0.0.0.0/0 LISTE` sous `router rip`, avec une
`access-list`).

Évaluation : `dual_redundant` (4 : `dual_ospf1` voit des LSA de `{lan3}` venant de `dual_b1` **et**
de `dual_b2`), `dual_tag_rip` (3 : ces deux LSA portent l'étiquette {trip}), `dual_tag_ospf` (3 :
la route RIP de `dual_rip1` vers `{lano}` porte l'étiquette {tospf}), `dual_paths` (4 : `dual_b1` et
`dual_b2` routent `{lan3}` par RIP via `dual_rip1` ; compté si `dual_redundant` l'est : juste après le
démarrage, avant qu'OSPF converge, `dual_b2` n'a que sa route RIP), `dual_no_return_rip` (2 : `dual_rip1` n'a pas de
route vers `dual_tagr` ; compté si `dual_tag_ospf` l'est), `dual_no_return_ospf` (2 : aucun LSA de
`dual_b1` ou `dual_b2` pour `dual_tago` ; compté si `dual_tag_rip` l'est), `dual_ping` (2 : `ping`
entre `dual_h1` et `dual_h2`, compté si `dual_redundant` l'est : il marche déjà au départ).
"""), lan3=lan3, lano=lano, drip=RIP_DISTANCE, dospf=OSPF_DISTANCE, dext=DUAL_EXTERNAL_DISTANCE,
            nh=addr('dual_ospf1', 'dual_lb2o'), solution=_solution_text({'dual_b1': ns.solution_dual()['dual_b1']}),
            trip=d.tag_rip, tospf=d.tag_ospf)),
        )
        cheat_dual = {'nexthop': str(addr('dual_ospf1', 'dual_lb2o')), 'dist_chosen': str(OSPF_DISTANCE),
                      'dist_rip': str(RIP_DISTANCE), 'loop': 'loop', 'tags': 'return'}
        q3 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site dual"),
            hash="ea33a959ab92b4f8",
            description=tr("""
- avant toute modification, prochain saut de la route de `dual_b2` vers `dual_lan3` : @@{nexthop:[0-9.]+}@@
- distance administrative de cette route : @@{dist_chosen:[0-9]+}@@ et de la route RIP écartée :
  @@{dist_rip:[0-9]+}@@
- avec la même redistribution, sans filtre, sur `dual_b1` et `dual_b2`, un `ping` de `dual_h2` vers
  `dual_h1` :
  @@{loop:>tourne en boucle entre dual_rip1, dual_b2, dual_ospf1 et dual_b1>>>loop|fonctionne, par le chemin le plus court>>>ok|échoue sur dual_rip3, qui n'a pas de route de retour>>>noroute|est refusé par dual_b2>>>filter}@@
- les étiquettes servent à :
  @@{tags:>empêcher une route redistribuée de revenir dans son domaine d'origine par l'autre point>>>return|choisir la métrique d'amorçage>>>metric|accélérer la convergence de RIP>>>speed|authentifier les annonces>>>auth}@@
""")
            + hint(tr("""
**Indice 1.** Le prochain saut et les deux distances sont dans `show ip route {lan3}`, sur `dual_b2`.
Le résultat du `ping` s'observe à l'étape 2 de la partie 3. Les deux choix sont traités dans la section
@@ref:multipoint@@.
""").format(lan3=lan3))
            + hint(tr("""
**Indice 2.**

- `show ip route {lan3}` donne un bloc `Routing entry` par source : la route choisie porte `best`,
  l'autre est la route écartée. Chaque bloc a sa `distance`.
- Vous avez déjà corrigé la partie 3 ? Une fois les routes revenues, les deux blocs sont toujours là,
  celui d'OSPF sans `best` : son prochain saut n'a pas changé, mais sa distance est celle que vous avez
  réglée. La distance de départ est dans le tableau de la section @@ref:rib@@.
- Un `ping` qui échoue ne dit pas où : lancez aussi `traceroute -n` et regardez si les adresses se
  répètent.
""").format(lan3=lan3), level=2)
            + hint(tr("""
**Indice 3.** Sur `dual_b2` :

```
vtysh -c "show ip route {lan3}"
```

Dans le bloc `Known via "ospf"`, le prochain saut est l'adresse qui précède `via` ; relevez la
`distance` de ce bloc et celle du bloc `Known via "rip"`. Puis, avec la même redistribution sans filtre
sur les deux points, sur `dual_h2` :

```
ping -c 3 {h1}
traceroute -n -m 12 {h1}
```

Cherchez à quelle machine appartient chaque adresse affichée (plan d'adressage de la question
« Organisation du TP »).
""").format(lan3=lan3, h1=host_ip('dual_h1')), level=3)
            + instructor(tr("""
**Solution.** **{nh}** (`dual_ospf1`) ; **{dospf}** et **{drip}** ; **une boucle** ; **empêcher le
retour d'une route dans son domaine d'origine**.

Évaluation : `dual_q_nexthop`, `dual_q_distances` (1 chacun ; les deux valeurs pour le second) et,
pour l'enseignant seulement (choix dans une liste), `dual_q_loop`, `dual_q_tags` (1 chacun).
""").format(nh=addr('dual_ospf1', 'dual_lb2o'), dospf=OSPF_DISTANCE, drip=RIP_DISTANCE)),
            cheat_answers={"final": cheat_dual, "solve_dual": cheat_dual},
        )
        dual_from = {b: lsa(dual_lsas, lan3, b) for b in ('dual_b1', 'dual_b2')}
        dual_redundant = all(dual_from.values())
        dual_tag_rip = dual_redundant and all(e.get('tag') == d.tag_rip for e in dual_from.values())
        lano_paths = [p for p in dual_rip.get(str(lano), []) if p['source'] is not None and p['metric'] < 16]
        dual_tag_ospf = bool(lano_paths) and all(p['tag'] == d.tag_ospf for p in lano_paths)
        dual_paths = all(gateways(dual_k[b], lan3, protocols=RIP_ROUTE_PROTOCOLS) == [str(addr('dual_rip1', link))]
                         for b, link in (('dual_b1', 'dual_l1b1'), ('dual_b2', 'dual_l1b2')))
        tagr_in_rip = (str(net('dual_tagr')) in dual_k['dual_rip1']
                       or rip_route_metric(dual_rip, net('dual_tagr'), learned=True) not in (None, 16))
        tago_back = any(lsa(dual_lsas, net('dual_tago'), b) for b in ('dual_b1', 'dual_b2'))
        self.add_grade_element(title=no_tr("dual_redundant"), max_grade=4, grade_part=part3,
                               grade=4 * int(dual_redundant),
                               description=tr("les réseaux RIP redistribués par les deux points"))
        self.add_grade_element(title=no_tr("dual_tag_rip"), max_grade=3, grade_part=part3, grade=3 * int(dual_tag_rip),
                               description=tr("étiquette des routes passées de RIP à OSPF"))
        self.add_grade_element(title=no_tr("dual_tag_ospf"), max_grade=3, grade_part=part3,
                               grade=3 * int(dual_tag_ospf), description=tr("étiquette des routes passées d'OSPF à RIP"))
        self.add_grade_element(title=no_tr("dual_paths"), max_grade=4, grade_part=part3,
                               grade=4 * int(dual_redundant and dual_paths),
                               description=tr("les deux points joignent dual_lan3 par RIP"))
        self.add_grade_element(title=no_tr("dual_no_return_rip"), max_grade=2, grade_part=part3,
                               grade=2 * int(dual_tag_ospf and not tagr_in_rip),
                               description=tr("une route marquée comme venue de RIP ne retourne pas dans RIP"))
        self.add_grade_element(title=no_tr("dual_no_return_ospf"), max_grade=2, grade_part=part3,
                               grade=2 * int(dual_tag_rip and not tago_back),
                               description=tr("une route marquée comme venue d'OSPF ne retourne pas dans OSPF"))
        self.add_grade_element(title=no_tr("dual_ping"), max_grade=2, grade_part=part3,
                               grade=sum(dual_pings) if dual_redundant else 0,
                               description=tr("dual_h1 et dual_h2 se joignent"))
        self.add_grade_element(title=no_tr("dual_q_nexthop"), max_grade=1, grade_part=part3,
                               grade=int(_norm(q3.get('nexthop')) == str(addr('dual_ospf1', 'dual_lb2o'))),
                               description=tr("prochain saut de dual_b2 au départ"))
        self.add_grade_element(title=no_tr("dual_q_distances"), max_grade=1, grade_part=part3,
                               grade=int(_int(q3.get('dist_chosen')) == OSPF_DISTANCE
                                         and _int(q3.get('dist_rip')) == RIP_DISTANCE),
                               description=tr("distances des deux routes"))
        self.add_grade_element(title=no_tr("dual_q_loop"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
                               grade=int(_norm(q3.get('loop')) == 'loop'), description=tr("effet de la redistribution naïve"))
        self.add_grade_element(title=no_tr("dual_q_tags"), max_grade=1, grade_part=part3, scope=CHOICE_SCOPE,
                               grade=int(_norm(q3.get('tags')) == 'return'), description=tr("rôle des étiquettes"))

        # =====================================================================
        # Part 4 — OSPF <-> BGP (edge)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("edge"), tr("Partie 4 — OSPF et BGP (site edge)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Entre OSPF et BGP"),
            hash="47fddc7a7ec2eafc",
            description=tr("""
L'entreprise (AS {asn}) a un domaine OSPF : `edge_ospf1` porte ses réseaux publics `edge_lan1`
`{lan1}` (avec `edge_h1`) et `edge_lan2` `{lan2}`, tous deux dans le bloc `{company}`. `edge_b` la relie
en eBGP à son opérateur `edge_isp` (AS {isp_as}), par le lien `edge_lisp`. La session est établie ; les
route-maps `ISP-IN` et `TO-ISP` de `edge_b`, exigées par la RFC 8212, laissent tout passer : le
filtrage vous revient. L'opérateur envoie une route par défaut, le préfixe d'un partenaire
`{partner}` (adresse `partner`, `{partner_host}`) et d'autres préfixes d'Internet.

Sur `edge_b` uniquement (section @@ref:bgp@@) :

1. annoncez à l'opérateur les réseaux de l'entreprise **en redistribuant OSPF dans BGP**, filtré :
   les préfixes du bloc `{company}` et rien d'autre (ni `edge_l12`, ni `edge_lisp`) ;
2. donnez à OSPF la route par défaut apprise de l'opérateur ;
3. redistribuez dans OSPF **le seul préfixe du partenaire**, en externe de type 1 de métrique
   **{metric}** ; aucune autre route BGP.

Vérifiez sur `edge_b` (`show bgp ipv4 unicast`, `show bgp ipv4 unicast neighbors {peer}
advertised-routes`) et sur `edge_ospf1` (`show ip ospf route`), puis `ping` de `edge_h1` vers
`edge_inet` et vers `partner`.
""").format(asn=d.asn, lan1=net('edge_lan1'), lan2=net('edge_lan2'), company=net('edge_company'), isp_as=ISP_AS,
            partner=net('edge_partner'), partner_host=first_host(net('edge_partner')), metric=d.edge_metric,
            peer=addr('edge_isp', 'edge_lisp'))
            + hint(tr("""
**Indice 1.** Les deux sens et leurs pièges sont dans la section @@ref:bgp@@, les listes de préfixes et
les route-maps dans la section @@ref:policy@@, `default-information originate` dans la section
@@ref:default@@. L'exemple de la section @@ref:rib@@ montre où s'ouvre `address-family ipv4 unicast`.
"""))
            + hint(tr("""
**Indice 2.**

- Dans `advertised-routes`, ne regardez que les lignes **sans** `{isp_as}` dans le chemin : les autres
  sont les préfixes de l'opérateur, qu'il ignore quand ils lui reviennent. Il doit rester deux /24 et
  rien d'autre.
- S'il n'en reste aucune alors que la route-map est en place, relisez ce qu'une règle de liste de
  préfixes laisse passer (section @@ref:policy@@) : le bloc de l'entreprise est un /23.
- `redistribute bgp` n'apporte pas la route par défaut : tant qu'elle manque, `ping edge_inet` depuis
  `edge_h1` répond `Destination Net Unreachable`, même si `partner` répond.
- Réglez la métrique et le type du préfixe du partenaire dans sa route-map, et ne réglez aucune métrique
  vers BGP : l'évaluation attend celle que donne la redistribution.
""").format(isp_as=ISP_AS), level=2)
            + hint(tr("""
**Indice 3.** Sur `edge_b`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`.
""").format(conf="\n".join(_block_lines(ns.solution_edge()['edge_b'][0][1]))), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

L'opérateur reçoit `{lan1}` et `{lan2}` avec l'origine *incomplete* (`?`, redistribution) et le MED
{med} : la métrique OSPF des deux réseaux sur `edge_b` (lien `edge_l12` {dc} + réseau passif {dc}).
`default-information originate` (sans `always`) suit la route par défaut reçue de l'opérateur.
`redistribute bgp` sans filtre ferait entrer dans OSPF tous les préfixes de l'opérateur.

Évaluation (table BGP de `edge_isp`, LSA externes vus par `edge_ospf1`) : `edge_export` (4 : les
deux réseaux reçus de l'AS {asn}), `edge_export_only` (2 : rien d'autre de l'AS {asn} ; compté si
`edge_export` l'est), `edge_origin_med` (2 : origine *incomplete*, MED {med}), `edge_default` (3 :
route par défaut de `edge_ospf1` par `edge_b`), `edge_partner` (3 : LSA du préfixe partenaire,
type 1, métrique {metric}), `edge_partner_only` (2 : aucun autre préfixe de l'opérateur dans OSPF ;
compté si `edge_partner` l'est), `edge_ping` (2 : `edge_h1` joint `edge_inet` et `partner`).
"""), solution=_solution_text(ns.solution_edge()), lan1=net('edge_lan1'), lan2=net('edge_lan2'),
            med=2 * DEFAULT_COST, dc=DEFAULT_COST, asn=d.asn, metric=d.edge_metric)),
        )
        cheat_edge = {'origin': '?', 'med': str(2 * DEFAULT_COST), 'table': 'size', 'network': 'origin'}
        q4 = self.question_form(
            section=self.section(1),
            title=tr("Observations sur le site edge"),
            hash="c00c2dc999df23d4",
            description=tr("""
- code d'origine BGP (`i`, `e` ou `?`) des réseaux de l'entreprise reçus par l'opérateur : @@{origin:[a-zA-Z?]+}@@
- MED de `edge_lan1` (colonne *Metric* de `show bgp ipv4 unicast` sur `edge_b`) : @@{med:[0-9]+}@@
- on ne redistribue jamais toute la table BGP d'Internet dans OSPF parce que :
  @@{table:>des centaines de milliers de routes satureraient la base et les calculs de chaque routeur OSPF>>>size|BGP l'interdit techniquement>>>forbidden|OSPF n'accepte que 100 routes externes>>>limit|les routes BGP n'ont pas de métrique>>>metric}@@
- `network` et `redistribute` dans BGP diffèrent par :
  @@{network:>l'origine (i pour network, ? pour redistribute) et ce qui est annoncé (un préfixe choisi ou toute une source)>>>origin|rien, ce sont deux syntaxes de la même commande>>>same|network ne fonctionne qu'en iBGP>>>ibgp|redistribute n'est possible que depuis OSPF>>>ospf}@@
""")
            + hint(tr("""
**Indice 1.** L'opérateur n'a pas de terminal : le code d'origine et le MED se lisent sur `edge_b`,
dans `show bgp ipv4 unicast`, aux lignes des réseaux de l'entreprise. Les deux choix sont expliqués dans
la section @@ref:bgp@@.
"""))
            + hint(tr("""
**Indice 2.**

- Lisez ces lignes une fois la redistribution de la partie 4 en place : avant elle, la table ne contient
  que les préfixes de l'opérateur.
- Le code d'origine est le **dernier** caractère de la ligne, après le chemin d'AS ; sa légende est
  au-dessus du tableau (`Origin codes:`). Les signes du début de la ligne (`*`, `>`) sont l'état de la
  route.
- Pour vérifier le MED, comparez-le à la métrique de la même route dans `show ip route` sur `edge_b` :
  la section @@ref:metrics@@ dit comment l'une donne l'autre.
"""), level=2)
            + hint(tr("""
**Indice 3.** Sur `edge_b`, dans `vtysh` :

```
show bgp ipv4 unicast
show ip route {lan1}
```

À la ligne `{lan1}` de la première commande, le MED est sous `Metric` et le code d'origine est le
caractère isolé en fin de ligne (le chemin d'AS est vide). La seconde affiche `metric`, à comparer au
MED. Pour les deux choix, relisez les deux premiers points de la section @@ref:bgp@@.
""").format(lan1=net('edge_lan1')), level=3)
            + instructor(tr("""
**Solution.** **?** (*incomplete*) ; **{med}** ; **la taille de la table** ; **l'origine et ce qui
est annoncé**.

Évaluation : `edge_q_origin`, `edge_q_med` (1 chacun) et, pour l'enseignant seulement (choix dans
une liste), `edge_q_table`, `edge_q_network` (1 chacun).
""").format(med=2 * DEFAULT_COST)),
            cheat_answers={"final": cheat_edge, "solve_edge": cheat_edge},
        )
        edge_lans = [company_paths(edge_bgp, net(x)) for x in ('edge_lan1', 'edge_lan2')]
        edge_export = all(edge_lans)
        edge_others = {prefix for prefix in edge_bgp if company_paths(edge_bgp, prefix)} - \
            {str(net('edge_lan1')), str(net('edge_lan2'))}
        edge_origin_med = edge_export and all(str(p.get('origin') or '').lower() in BGP_ORIGIN_INCOMPLETE
                                              and p.get('med') == 2 * DEFAULT_COST for paths in edge_lans for p in paths)
        edge_default = (lsa(edge_lsas, '0.0.0.0/0', 'edge_b') is not None
                        and gateways(edge_k, '0.0.0.0/0') == [str(addr('edge_b', 'edge_l12'))])
        edge_partner = external(lsa(edge_lsas, net('edge_partner'), 'edge_b'), 1, d.edge_metric)
        edge_leaks = advertised(edge_lsas, 'edge_b') & {str(net(x)) for x in ('edge_inet1', 'edge_inet2', 'edge_linet')}
        self.add_grade_element(title=no_tr("edge_export"), max_grade=4, grade_part=part4,
                               grade=2 * sum(bool(x) for x in edge_lans),
                               description=tr("les réseaux de l'entreprise reçus par l'opérateur"))
        self.add_grade_element(title=no_tr("edge_export_only"), max_grade=2, grade_part=part4,
                               grade=2 * int(edge_export and not edge_others),
                               description=tr("rien d'autre envoyé à l'opérateur"))
        self.add_grade_element(title=no_tr("edge_origin_med"), max_grade=2, grade_part=part4,
                               grade=2 * int(edge_origin_med), description=tr("origine incomplete et MED"))
        self.add_grade_element(title=no_tr("edge_default"), max_grade=3, grade_part=part4, grade=3 * int(edge_default),
                               description=tr("route par défaut dans OSPF"))
        self.add_grade_element(title=no_tr("edge_partner"), max_grade=3, grade_part=part4, grade=3 * int(edge_partner),
                               description=tr("préfixe partenaire en externe de type 1 avec sa métrique"))
        self.add_grade_element(title=no_tr("edge_partner_only"), max_grade=2, grade_part=part4,
                               grade=2 * int(edge_partner and not edge_leaks),
                               description=tr("aucune autre route BGP dans OSPF"))
        self.add_grade_element(title=no_tr("edge_ping"), max_grade=2, grade_part=part4, grade=sum(edge_pings),
                               description=tr("edge_h1 joint edge_inet et partner"))
        self.add_grade_element(title=no_tr("edge_q_origin"), max_grade=1, grade_part=part4,
                               grade=int(_norm(q4.get('origin')) in ('?', 'incomplete', 'incomplet')),
                               description=tr("origine des routes redistribuées"))
        self.add_grade_element(title=no_tr("edge_q_med"), max_grade=1, grade_part=part4,
                               grade=int(_int(q4.get('med')) == 2 * DEFAULT_COST), description=tr("MED"))
        self.add_grade_element(title=no_tr("edge_q_table"), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
                               grade=int(_norm(q4.get('table')) == 'size'),
                               description=tr("pourquoi pas toute la table BGP"))
        self.add_grade_element(title=no_tr("edge_q_network"), max_grade=1, grade_part=part4, scope=CHOICE_SCOPE,
                               grade=int(_norm(q4.get('network')) == 'origin'),
                               description=tr("network et redistribute"))

        # =====================================================================
        # Part 5 — troubleshooting (fix)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("fix"), tr("Partie 5 — dépannage (site fix)"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Dépannage d'une redistribution"),
            hash="957844598ca00818",
            description=tr("""
Le site `fix` ressemble au site `mut` : `fix_rip1` dans le domaine RIP (`fix_lan1` avec `fix_h1`),
`fix_b` à la frontière, `fix_ospf1` dans le domaine OSPF (`fix_lan2` avec `fix_h2`), et des serveurs,
`fix_srv` `{srv}`, derrière la passerelle `fix_gw` de `fix_b`. Un administrateur a configuré la
redistribution de `fix_b`, mais presque rien ne marche. Ce qui est attendu :

- les réseaux du domaine RIP (le bloc `{block}`) sont annoncés dans OSPF, ceux d'OSPF dans RIP ;
- les serveurs `fix_srv` sont annoncés dans OSPF, par une route statique de FRR vers `fix_gw`
  (`{gw}`) ;
- le poste de supervision `fix_h2` joint `fix_h1` et **toutes les adresses** de `fix_rip1`.

Trouvez et corrigez les **quatre pannes** de `fix_b`, en corrigeant sa configuration plutôt qu'en la
réécrivant (configuration : `show running-config` ; symptômes : `show ip rip` sur `fix_rip1`, `show ip
ospf route` sur `fix_ospf1`, `show ip route` sur `fix_b`, `show route-map`, `show ip prefix-list` ;
section @@ref:diagnostic@@).
""").format(srv=net('fix_srv'), block=net('fix_rip_block'), gw=addr('fix_gw', 'fix_lgw'))
            + hint(tr("""
**Indice 1.** Le tableau de la section @@ref:diagnostic@@ part des symptômes. Comparez ensuite la
configuration de `fix_b` à ce qui est attendu, ligne par ligne, avec les sections @@ref:metrics@@,
@@ref:policy@@ et @@ref:sources@@ : une panne dans chacune, et une chose qui manque.
"""))
            + hint(tr("""
**Indice 2.**

- **OSPF vers RIP** : `fix_b` redistribue bien `fix_lan2` (`O(r)` dans son `show ip rip`), mais
  `fix_rip1` ne retient pas la route. Regardez l'option de la ligne `redistribute` sous `router rip`.
- **RIP vers OSPF** : dans `show route-map` sur `fix_b`, bloc `OSPF:`, la route-map a été appelée mais
  son entrée `sequence 10` reste à `Invoked 0` : aucune route RIP ne satisfait son `match`.
- **`fix_srv`** : la route statique est dans la configuration, mais pas dans `show ip route static`.
  Comparez chaque élément de sa ligne à l'énoncé et au plan d'adressage.
- **La quatrième** ne se voit qu'une fois les autres corrigées : `fix_h2` joint `fix_h1`, mais un `ping`
  vers `{r1}` répond `Destination Net Unreachable`.
""").format(r1=addr('fix_rip1', 'fix_lrb')), level=2)
            + hint(tr("""
**Indice 3.** L'état à atteindre sur `fix_b`, dans `vtysh`, après `configure terminal` (une ligne
retapée remplace l'ancienne) :

```
{conf}
```

Seule l'ancienne ligne `ip route {srv} …` reste à côté de la nouvelle : recopiez-la depuis
`show running-config` en la préfixant par `no`. Terminez par `end` et `write`.
""").format(conf="\n".join(_block_lines([x for x in ns.solution_fix()['fix_b'][0][1] if
                  x.split()[0]!='no'])), srv=net('fix_srv')), level=3)
            + instructor(_by_language(tr("""
**Solution.** Les quatre pannes et leur correction :

1. `redistribute ospf metric {bad}` sous `router rip` : annoncées à {bad}, les routes OSPF arrivent à
   16 chez `fix_rip1`, inaccessibles ; elles n'entrent pas dans son `show ip rip` ;
2. `ip prefix-list RIP-NETS seq 10 permit {block}` sans `le` : la liste ne laisse passer que le
   préfixe `{block}` lui-même, la route-map `RIP-TO-OSPF` refuse tous les réseaux RIP ;
3. `ip route {srv} {wrong}` : prochain saut injoignable (le bon est `{gw}`), la route est inactive
   et n'est pas redistribuée ;
4. pas de `redistribute connected` : le lien `fix_lrb` (l'adresse `{r1}` de `fix_rip1`) est un
   réseau connecté de `fix_b`, inconnu d'OSPF.

{solution}

Évaluation : `fix_seed` (3 : route de `fix_rip1` vers `fix_lan2`, métrique inférieure à 16),
`fix_filter` (3 : LSA de `fix_lan1` par `fix_b` vu de `fix_ospf1`), `fix_static` (3 : LSA de
`fix_srv`), `fix_connected` (3 : route OSPF de `fix_ospf1` vers `fix_lrb`), `fix_ping` (2 : `fix_h2`
joint `fix_h1` et `{r1}`).
"""), bad=FIX_BAD_SEED, block=net('fix_rip_block'), srv=net('fix_srv'), wrong=ns.fix_wrong_nexthop(),
            gw=addr('fix_gw', 'fix_lgw'), r1=addr('fix_rip1', 'fix_lrb'), solution=_solution_text(ns.solution_fix()))),
        )
        cheat_fix = {'metric_before': '16', 'seed': 'infinity', 'plist': 'exact', 'static': 'inactive'}
        q5 = self.question_form(
            section=self.section(1),
            title=tr("Les symptômes du site fix"),
            hash="f0e5caf2fd082f98",
            description=tr("""
- avant correction, métrique de `fix_lan2` à son arrivée chez `fix_rip1` (son `show ip rip` n'a pas cette route : lisez la
  métrique annoncée par `fix_b` avec `tcpdump -nvi eth1 udp port 520` sur `fix_rip1`, et ajoutez le saut) : @@{metric_before:[0-9]+}@@
- la première panne de RIP vient de ce que :
  @@{seed:>annoncée avec la métrique 15, une route arrive à 16 chez le voisin : inaccessible>>>infinity|RIP refuse les routes redistribuées depuis OSPF>>>refused|la version 1 de RIP ne transporte pas les masques>>>version|l'horizon partagé (split horizon) bloque la route>>>split}@@
- la liste de préfixes `RIP-NETS` refusait tout parce que :
  @@{plist:>sans le, une règle ne laisse passer que le préfixe exact, ici le /22 lui-même>>>exact|une liste de préfixes ne peut pas servir dans une route-map>>>usage|le numéro de séquence 10 est réservé>>>seq|il manque une règle deny à la fin>>>deny}@@
- la route statique vers `fix_srv` n'était pas redistribuée parce que :
  @@{static:>son prochain saut n'est joignable par aucune route : elle est inactive>>>inactive|une route statique ne se redistribue pas dans OSPF>>>never|fix_gw ne répond pas au ping>>>ping|il faudrait redistribute kernel>>>kernel}@@
""")
            + hint(tr("""
**Indice 1.** La règle qui donne la métrique reçue par un voisin RIP est dans la section
@@ref:metrics@@. Pour les trois choix : sections @@ref:metrics@@, @@ref:policy@@ et @@ref:sources@@,
dans l'ordre des champs, et le tableau de la section @@ref:diagnostic@@.
"""))
            + hint(tr("""
**Indice 2.**

- Dans `tcpdump`, les deux routeurs envoient des réponses (`Response`) : l'adresse source dit lesquelles
  viennent de `fix_b`, et chaque réseau y a sa `metric`.
- Ce que `fix_b` annonce se lit aussi dans sa configuration de départ. La colonne `Metric` de son
  propre `show ip rip` n'est pas la valeur annoncée.
- Pour chaque choix, demandez-vous ce que la correction a changé dans la ligne fautive : c'est la cause.
"""), level=2)
            + hint(tr("""
**Indice 3.** Avant la correction, sur `fix_rip1` :

```
timeout 20 tcpdump -nvi {i} udp port 520
```

Dans une réponse (`Response`) de `fix_b`, relevez `metric` à la ligne `{lan2}`, puis ajoutez ce
qu'ajoute un routeur RIP qui reçoit une route (section @@ref:metrics@@). La panne est déjà corrigée ? La
valeur annoncée est celle qui suivait `redistribute ospf metric` sous `router rip`.
""").format(i=iface('fix_rip1', 'fix_lrb'), lan2=net('fix_lan2')), level=3)
            + instructor(tr("""
**Solution.** **16** (15 annoncé, plus 1) ; **la métrique 15** ; **le préfixe exact** ; **une route statique inactive**.

Évaluation : `fix_q_metric` (1) et, pour l'enseignant seulement (choix dans une liste), `fix_q_seed`,
`fix_q_filter`, `fix_q_static` (1 chacun).
""")),
            cheat_answers={"final": cheat_fix, "solve_fix": cheat_fix},
        )
        fix_seed = (rip_route_metric(fix_rip, net('fix_lan2'), learned=True) not in (None, 16)
                    and route_by(fix_k_rip, net('fix_lan2'), is_rip_protocol))
        self.add_grade_element(title=no_tr("fix_seed"), max_grade=3, grade_part=part5, grade=3 * int(fix_seed),
                               description=tr("fix_lan2 accessible dans RIP"))
        self.add_grade_element(title=no_tr("fix_filter"), max_grade=3, grade_part=part5,
                               grade=3 * int(lsa(fix_lsas, net('fix_lan1'), 'fix_b') is not None),
                               description=tr("les réseaux RIP annoncés dans OSPF"))
        self.add_grade_element(title=no_tr("fix_static"), max_grade=3, grade_part=part5,
                               grade=3 * int(lsa(fix_lsas, net('fix_srv'), 'fix_b') is not None),
                               description=tr("fix_srv annoncé dans OSPF"))
        self.add_grade_element(title=no_tr("fix_connected"), max_grade=3, grade_part=part5,
                               grade=3 * int(route_by(fix_k_ospf, net('fix_lrb'), is_ospf_protocol)),
                               description=tr("fix_lrb connu dans OSPF"))
        self.add_grade_element(title=no_tr("fix_ping"), max_grade=2, grade_part=part5, grade=sum(fix_pings),
                               description=tr("fix_h2 joint fix_h1 et fix_rip1"))
        self.add_grade_element(title=no_tr("fix_q_metric"), max_grade=1, grade_part=part5,
                               grade=int(_int(q5.get('metric_before')) == 16),
                               description=tr("métrique avant correction"))
        self.add_grade_element(title=no_tr("fix_q_seed"), max_grade=1, grade_part=part5, scope=CHOICE_SCOPE,
                               grade=int(_norm(q5.get('seed')) == 'infinity'), description=tr("panne de la métrique"))
        self.add_grade_element(title=no_tr("fix_q_filter"), max_grade=1, grade_part=part5, scope=CHOICE_SCOPE,
                               grade=int(_norm(q5.get('plist')) == 'exact'), description=tr("panne de la liste"))
        self.add_grade_element(title=no_tr("fix_q_static"), max_grade=1, grade_part=part5, scope=CHOICE_SCOPE,
                               grade=int(_norm(q5.get('static')) == 'inactive'),
                               description=tr("panne de la route statique"))

        # =====================================================================
        # Bonus — summarisation on an ASBR (sum)
        # =====================================================================
        part6 = self.add_grade_part(no_tr("sum"), tr("Bonus — résumé sur un ASBR (site sum)"))
        sum_nets = ns.sum_nets()
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus : résumer les routes externes"),
            hash="2586db95ad9c7549",
            description=tr("""
`sum_asbr` est l'ASBR d'un domaine OSPF : il redistribue des routes statiques vers {count} réseaux
/24 contigus derrière `sum_gw`, de `{first}` à `{last}`, et `sum_ospf1` reçoit {count} LSA externes.
Sur `sum_asbr`, faites qu'OSPF n'annonce plus qu'**un seul préfixe**, `{block}`, marqué de
l'étiquette **{tag}** (section @@ref:summary@@). Vérifiez sur `sum_ospf1`.
""").format(count=SUM_COUNT, first=sum_nets[0], last=sum_nets[-1], block=net('sum_block'), tag=d.tag_sum)
            + hint(tr("""
**Indice 1.** La commande, avec son option pour l'étiquette, est dans le premier point de la section
@@ref:summary@@. Le résultat se lit sur `sum_ospf1` dans `show ip ospf database external`.
"""))
            + hint(tr("""
**Indice 2.**

- Le résumé n'est pas immédiat : pendant environ 5 s, `sum_ospf1` a encore les {count} /24.
- Sur `sum_asbr`, `show ip ospf summary-address detail` montre le résumé, sa colonne `Tag` et les /24
  qu'il couvre : s'il n'en couvre aucun, le préfixe est faux.
- L'étiquette se met sur la même ligne. Résumé déjà créé sans elle ? Retapez la ligne entière.
- Dans la base de `sum_ospf1`, une annonce à `LS age: 3600` est en cours de retrait : ne la comptez pas.
""").format(count=SUM_COUNT), level=2)
            + hint(tr("""
**Indice 3.** Sur `sum_asbr`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`, puis attendez une dizaine de secondes.
""").format(conf="\n".join(_block_lines(ns.solution_sum()['sum_asbr'][0][1]))), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Évaluation (bonus) : `sum_summary` (3 : LSA de `{block}` par `sum_asbr`, étiquette {tag}),
`sum_specifics` (2 : plus aucun LSA des /24), `sum_ping` (1 : `sum_ospf1` joint `{host}`) ; les deux
comptés si `sum_summary` l'est.
"""), solution=_solution_text(ns.solution_sum()), block=net('sum_block'), tag=d.tag_sum,
            host=first_host(sum_nets[0]))),
        )
        sum_entry = lsa(sum_lsas, net('sum_block'), 'sum_asbr')
        sum_ok = bool(sum_entry) and sum_entry.get('tag') == d.tag_sum
        sum_left = advertised(sum_lsas, 'sum_asbr') & {str(x) for x in sum_nets}
        self.add_grade_element(title=no_tr("sum_summary"), max_grade=3, grade_part=part6, bonus=True,
                               grade=3 * int(sum_ok), description=tr("le résumé, avec son étiquette"))
        self.add_grade_element(title=no_tr("sum_specifics"), max_grade=2, grade_part=part6, bonus=True,
                               grade=2 * int(sum_ok and not sum_left), description=tr("plus aucun /24 annoncé"))
        self.add_grade_element(title=no_tr("sum_ping"), max_grade=1, grade_part=part6, bonus=True,
                               grade=int(sum_ok and sum_ping), description=tr("sum_ospf1 joint un des réseaux résumés"))

        # =====================================================================
        # Bonus — NSSA (nssa)
        # =====================================================================
        part7 = self.add_grade_part(no_tr("nssa"), tr("Bonus — aire NSSA (site nssa)"))
        area = f"0.0.0.{NSSA_AREA}"
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus : un ASBR dans une aire qui refuse les routes externes"),
            hash="81ecf15c60153f7c",
            description=tr("""
L'aire {area} de ce domaine (`nssa_abr`, ABR entre l'aire 0 et l'aire {area}, et `nssa_asbr`) est une
aire **stub** : elle ne reçoit pas la route externe `nssa_coreext` (`{coreext}`) que redistribue
`nssa_core`, et c'est voulu. Mais `nssa_asbr` doit faire connaître au reste du domaine les réseaux
`nssa_ext1` `{e1}` et `nssa_ext2` `{e2}`, derrière `nssa_gw` : il a les routes statiques et
`redistribute static`, sans effet. Sur `nssa_abr` et `nssa_asbr`, faites que ces deux réseaux
atteignent `nssa_core`, l'aire {area} refusant toujours les routes externes du reste du domaine
(section @@ref:nssa@@).
""").format(area=NSSA_AREA, coreext=net('nssa_coreext'), e1=net('nssa_ext1'), e2=net('nssa_ext2'))
            + hint(tr("""
**Indice 1.** Le type d'aire qu'il faut, et la ligne qui le déclare, sont dans la section
@@ref:nssa@@ ; son dernier paragraphe dit sur quels routeurs. Les annonces à chercher sont des LSA de
type 7 dans l'aire, de type 5 chez `nssa_core`.
"""))
            + hint(tr("""
**Indice 2.**

- `show ip ospf` donne le type de l'aire à la ligne `Area ID: 0.0.0.{area}` : il doit être le même sur
  les deux routeurs.
- Un seul routeur modifié ? `show ip ospf neighbor` affiche encore `Full` pendant une quarantaine de
  secondes, puis `Init` : l'adjacence est perdue. Elle revient quelques secondes après la modification
  de l'autre.
- Suivez les deux réseaux dans l'ordre : `show ip ospf database nssa-external` sur `nssa_abr`, puis
  `show ip ospf database external` sur `nssa_core`, où leur `Advertising Router` est `nssa_abr`
  (`{rid}`).
""").format(area=NSSA_AREA, rid=rid('nssa_abr')), level=2)
            + hint(tr("""
**Indice 3.** Sur `nssa_abr` **et** sur `nssa_asbr`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write` sur chacun.
""").format(conf="\n".join(_block_lines(ns.solution_nssa()['nssa_abr'][0][1]))), level=3)
            + instructor(_by_language(tr("""
**Solution.** Sur `nssa_abr` et `nssa_asbr` :

{solution}

`nssa_abr` reçoit de `nssa_asbr` deux LSA de type 7 (`show ip ospf database nssa-external`) et les
traduit en LSA de type 5, annoncés en son nom (`{rid}`), l'adresse de `nssa_asbr` en *Forward
Address* : `nssa_core` les voit venir de `nssa_abr`, pas de `nssa_asbr`.

Évaluation (bonus) : `nssa_area` (1 : l'aire est NSSA sur les deux routeurs, adjacence `Full`),
`nssa_type7` (2 : LSA de type 7 de `nssa_asbr` pour les deux réseaux dans la base de `nssa_abr`),
`nssa_translated` (2 :
LSA de type 5 des deux réseaux annoncés par `nssa_abr`, vus de `nssa_core`), `nssa_blocked` (1 :
`nssa_asbr` n'a pas de route vers `nssa_coreext` ; compté si `nssa_area` l'est).
"""), solution=_solution_text({'nssa_abr': ns.solution_nssa()['nssa_abr']}), rid=rid('nssa_abr'))),
        )
        nssa_area = (all((nssa_info[m].get('areas', {}).get(area) or {}).get('type') == 'nssa'
                         for m in ('nssa_abr', 'nssa_asbr'))
                     and neighbor_is_full(nssa_nb, neighbor_id=rid('nssa_asbr')))
        nssa_type7 = all(lsa(nssa_type7_lsas, net(x), 'nssa_asbr') is not None for x in ('nssa_ext1', 'nssa_ext2'))
        nssa_translated = all(lsa(nssa_lsas, net(x), 'nssa_abr') is not None for x in ('nssa_ext1', 'nssa_ext2'))
        self.add_grade_element(title=no_tr("nssa_area"), max_grade=1, grade_part=part7, bonus=True,
                               grade=int(nssa_area), description=tr("aire NSSA sur les deux routeurs"))
        self.add_grade_element(title=no_tr("nssa_type7"), max_grade=2, grade_part=part7, bonus=True,
                               grade=2 * int(nssa_type7), description=tr("routes de type 7 sur l'ABR"))
        self.add_grade_element(title=no_tr("nssa_translated"), max_grade=2, grade_part=part7, bonus=True,
                               grade=2 * int(nssa_translated), description=tr("traduction en type 5 par l'ABR"))
        self.add_grade_element(title=no_tr("nssa_blocked"), max_grade=1, grade_part=part7, bonus=True,
                               grade=int(nssa_area and str(net('nssa_coreext')) not in nssa_k),
                               description=tr("les routes externes du domaine restent hors de l'aire"))

        # =====================================================================
        # Bonus — BGP aggregation (agg)
        # =====================================================================
        part8 = self.add_grade_part(no_tr("agg"), tr("Bonus — agrégation BGP (site agg)"))
        agg_nets = ns.agg_nets()
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus : agréger les routes redistribuées dans BGP"),
            hash="f3c4255611a454cf",
            description=tr("""
`agg_b` redistribue déjà dans BGP, vers l'opérateur `agg_isp`, les {count} réseaux /24 de l'entreprise
portés par `agg_ospf1` (bloc `{block}`) : l'opérateur reçoit {count} préfixes. Sur `agg_b`, faites
qu'il ne reçoive plus que le préfixe agrégé `{block}` (section @@ref:summary@@).
""").format(count=AGG_COUNT, block=net('agg_company'))
            + hint(tr("""
**Indice 1.** La commande et son option sont dans le second point de la section @@ref:summary@@. Le
résultat se lit sur `agg_b`, puisque l'opérateur n'a pas de terminal : `show bgp ipv4 unicast` (section
@@ref:frr@@).
"""))
            + hint(tr("""
**Indice 2.**

- Ce que reçoit l'opérateur : `show bgp ipv4 unicast neighbors {peer} advertised-routes` sur `agg_b`,
  ligne `Total number of prefixes`. Si elle dit {more}, l'agrégat s'est **ajouté** aux /24 : il manque
  l'option.
- En retapant la ligne avec l'option, FRR répond `There is already same aggregate network.` : la
  nouvelle ligne remplace quand même l'ancienne.
- Dans `show bgp ipv4 unicast`, les /24 restent, marqués `s` : c'est normal, ils ne sont plus annoncés.
""").format(peer=addr('agg_isp', 'agg_lisp'), more=AGG_COUNT + 1), level=2)
            + hint(tr("""
**Indice 3.** Sur `agg_b`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`.
""").format(conf="\n".join(_block_lines(ns.solution_agg()['agg_b'][0][1]))), level=3)
            + instructor(_by_language(tr("""
**Solution.**

{solution}

Les {count} /24 restent dans la table BGP de `agg_b`, marqués `s` (*suppressed*).

Évaluation (bonus) : `agg_aggregate` (4 : `agg_isp` reçoit `{block}` de l'AS {asn}), `agg_specifics`
(2 : il ne reçoit plus aucun des /24 ; compté si `agg_aggregate` l'est).
"""), solution=_solution_text(ns.solution_agg()), count=AGG_COUNT, block=net('agg_company'), asn=d.asn)),
        )
        agg_ok = bool(company_paths(agg_bgp, net('agg_company')))
        agg_left = [x for x in agg_nets if str(x) in agg_bgp]
        self.add_grade_element(title=no_tr("agg_aggregate"), max_grade=4, grade_part=part8, bonus=True,
                               grade=4 * int(agg_ok), description=tr("le préfixe agrégé reçu par l'opérateur"))
        self.add_grade_element(title=no_tr("agg_specifics"), max_grade=2, grade_part=part8, bonus=True,
                               grade=2 * int(agg_ok and not agg_left), description=tr("plus aucun /24 envoyé"))


_TRANSLATIONS = {'en': {
    "Redistribution : échanger des routes entre RIP, OSPF, BGP et routes statiques": "Route redistribution: exchanging routes between RIP, OSPF, BGP and static routes",
    """
**Sommaire**
""": """
**Contents**
""",
    "Pourquoi redistribuer": "Why redistribute",
    """
Un **domaine de routage** est un ensemble de routeurs qui échangent leurs routes avec un même
protocole : un domaine OSPF, un domaine RIP, une session BGP avec un opérateur. Un réseau réel en
contient souvent plusieurs :

- un ancien site encore en RIP raccordé à un cœur OSPF, le temps d'une migration ou après la fusion
  de deux entreprises ;
- des réseaux qui ne parlent aucun protocole de routage : les réseaux directement connectés à un
  routeur (serveurs, administration), les routes statiques vers un partenaire ou un équipement
  simple ;
- la frontière avec un opérateur, en BGP.

Chaque protocole ne connaît que ses propres routes. La **redistribution** fait entrer dans un
**protocole de destination** les routes d'une **source** : un autre protocole, les réseaux
connectés, les routes statiques, les routes du noyau. Le routeur qui la réalise, à cheval sur les
deux, est un **point de redistribution** ; en OSPF on l'appelle **ASBR** (*AS Boundary Router*).
Elle se configure **dans le protocole de destination** :

```
router ospf
 redistribute rip            ! les routes RIP deviennent des routes externes d'OSPF
router rip
 redistribute ospf           ! et les routes OSPF des routes RIP : redistribution mutuelle
```

Une redistribution ne va que dans **un sens** : `redistribute rip` sous `router ospf` fait
connaître les réseaux du domaine RIP au domaine OSPF, pas l'inverse. Pour que les machines des deux
domaines se joignent il faut les deux sens (**redistribution mutuelle**) : sans le retour, les
paquets partent mais les réponses ne reviennent pas.

Dans FRR, chaque démon (`ripd`, `ospfd`, `bgpd`, `staticd`) propose ses meilleures routes à
**zebra**, qui tient la table de routage du routeur (la **RIB**), choisit une route par préfixe
parmi celles qu'on lui propose et l'installe dans le noyau. Une redistribution est un abonnement :
`redistribute rip` dans `ospfd` demande à zebra les routes **choisies** dont la source est RIP. Une
route RIP qui a perdu face à une route d'une autre source (section @@ref:rib@@) n'est donc **pas**
redistribuée.
""": """
A **routing domain** is a set of routers that exchange their routes with the same protocol: an OSPF
domain, a RIP domain, a BGP session with an operator. A real network often contains several of
them:

- an old site still running RIP connected to an OSPF core, for the duration of a migration or after
  the merger of two companies;
- networks that speak no routing protocol at all: the networks directly connected to a router
  (servers, administration), the static routes to a partner or to a simple device;
- the border with an operator, in BGP.

Each protocol only knows its own routes. **Redistribution** brings the routes of a **source** into
a **destination protocol**: another protocol, the connected networks, the static routes, the kernel
routes. The router that does it, straddling both, is a **redistribution point**; in OSPF it is
called an **ASBR** (*AS Boundary Router*). It is configured **in the destination protocol**:

```
router ospf
 redistribute rip            ! the RIP routes become OSPF external routes
router rip
 redistribute ospf           ! and the OSPF routes become RIP routes: mutual redistribution
```

A redistribution only goes **one way**: `redistribute rip` under `router ospf` makes the networks
of the RIP domain known to the OSPF domain, not the reverse. For the machines of the two domains to
reach each other, both directions are needed (**mutual redistribution**): without the way back, the
packets go out but the replies do not come back.

In FRR, each daemon (`ripd`, `ospfd`, `bgpd`, `staticd`) offers its best routes to **zebra**, which
holds the routing table of the router (the **RIB**), chooses one route per prefix among those
offered and installs it in the kernel. A redistribution is a subscription: `redistribute rip` in
`ospfd` asks zebra for the **chosen** routes whose source is RIP. A RIP route that lost against a
route from another source (section @@ref:rib@@) is therefore **not** redistributed.
""",
    "La distance administrative": "The administrative distance",
    """
Quand plusieurs sources proposent le même préfixe, zebra ne compare pas leurs métriques (un nombre
de sauts RIP et un coût OSPF ne se comparent pas) mais leur **distance administrative**, la
confiance accordée à la source : la plus petite gagne ; à distance égale, la métrique départage.

| source | code dans `show ip route` | distance (FRR) |
|--------|---------------------------|----------------|
| réseau connecté | `C` | 0 |
| route du noyau (`ip route add`) | `K` | 0 |
| route statique de FRR | `S` | 1 |
| eBGP | `B` | 20 |
| OSPF | `O` | 110 |
| IS-IS | `I` | 115 |
| RIP | `R` | 120 |
| iBGP | `B` | 200 |

`show ip route` affiche `[distance/métrique]` : `O>* 192.0.2.0/24 [110/20] via …` ; `>` marque la
route choisie, `*` une route installée dans le noyau. `show ip route 192.0.2.0/24` détaille toutes
les routes connues pour ce préfixe, choisies ou non.

Les distances se règlent dans chaque protocole :

```
router ospf
 distance ospf external 250    ! les routes externes (E1, E2) ; aussi intra-area, inter-area
router rip
 distance 100                  ! toutes les routes RIP
router bgp 64500
 address-family ipv4 unicast
  distance bgp 20 200 200      ! eBGP, iBGP, routes locales
```

FRR n'applique une nouvelle distance qu'aux routes qu'il installe **ensuite** : les routes déjà dans
la RIB gardent l'ancienne. Pour OSPF, `clear ip ospf process` (en mode privilégié, sur le routeur
modifié) recalcule et réinstalle toutes ses routes.
""": """
When several sources offer the same prefix, zebra does not compare their metrics (a RIP hop count
and an OSPF cost cannot be compared) but their **administrative distance**, the trust given to the
source: the smallest one wins; at equal distance, the metric decides.

| source | code in `show ip route` | distance (FRR) |
|--------|-------------------------|----------------|
| connected network | `C` | 0 |
| kernel route (`ip route add`) | `K` | 0 |
| FRR static route | `S` | 1 |
| eBGP | `B` | 20 |
| OSPF | `O` | 110 |
| IS-IS | `I` | 115 |
| RIP | `R` | 120 |
| iBGP | `B` | 200 |

`show ip route` displays `[distance/metric]`: `O>* 192.0.2.0/24 [110/20] via …`; `>` marks the
chosen route, `*` a route installed in the kernel. `show ip route 192.0.2.0/24` details all the
routes known for this prefix, chosen or not.

The distances are set in each protocol:

```
router ospf
 distance ospf external 250    ! the external routes (E1, E2); also intra-area, inter-area
router rip
 distance 100                  ! all the RIP routes
router bgp 64500
 address-family ipv4 unicast
  distance bgp 20 200 200      ! eBGP, iBGP, local routes
```

FRR applies a new distance only to the routes it installs **afterwards**: the routes already in the
RIB keep the old one. For OSPF, `clear ip ospf process` (in privileged mode, on the modified router)
recomputes and reinstalls all its routes.
""",
    "Les métriques": "Metrics",
    """
Chaque protocole a sa métrique : un nombre de sauts de 1 à 15 en RIP (16 = inaccessible), un coût
cumulé en OSPF, l'attribut MED en BGP. Une route redistribuée reçoit donc une **métrique
d'amorçage** (*seed metric*) dans le protocole de destination, choisie par le point de
redistribution ; elle évolue ensuite normalement (RIP ajoute 1 à chaque routeur ; OSPF ajoute ou
non le coût interne).

| destination | métrique par défaut (FRR) | réglages |
|-------------|---------------------------|----------|
| RIP | 1 | `redistribute ospf metric 8`, `default-metric 8`, `set metric` |
| OSPF | 20, externe de type 2 | `redistribute rip metric-type 1 metric 1000`, `default-metric`, `set metric`, `set metric-type` |
| BGP | MED = métrique de la route dans la RIB, origine *incomplete* | `set metric` |

- **RIP** : un routeur ajoute 1 à la métrique qu'il reçoit. Une métrique d'amorçage trop grande rend
  les routes inaccessibles : annoncée à 15, une route arrive à 16 chez le voisin, qui ne la met pas
  dans sa table (`show ip rip` ne l'affiche pas). Une métrique trop petite fait croire qu'un réseau
  est tout proche, ce qui peut attirer le trafic dans un détour par l'autre domaine (section
  @@ref:multipoint@@).
- **OSPF** : une route externe de **type 2** (E2, le défaut) garde sa métrique externe dans tout le
  domaine ; entre deux routes E2 de même métrique, le coût jusqu'à l'ASBR départage. Une route de
  **type 1** (E1) reçoit en plus le coût du chemin jusqu'à l'ASBR, comme une route interne ; elle
  est toujours préférée à une route E2. `show ip ospf route` affiche `N E2 192.0.2.0/24 [10/20]`
  (coût jusqu'à l'ASBR / métrique externe) et `N E1 192.0.2.0/24 [30]` (la somme).
- **BGP** : section @@ref:bgp@@.
""": """
Each protocol has its own metric: a hop count from 1 to 15 in RIP (16 = unreachable), a cumulative
cost in OSPF, the MED attribute in BGP. A redistributed route therefore receives a **seed metric**
in the destination protocol, chosen by the redistribution point; it then evolves normally (RIP adds
1 at each router; OSPF adds the internal cost or not).

| destination | default metric (FRR) | settings |
|-------------|----------------------|----------|
| RIP | 1 | `redistribute ospf metric 8`, `default-metric 8`, `set metric` |
| OSPF | 20, external type 2 | `redistribute rip metric-type 1 metric 1000`, `default-metric`, `set metric`, `set metric-type` |
| BGP | MED = metric of the route in the RIB, origin *incomplete* | `set metric` |

- **RIP**: a router adds 1 to the metric it receives. A seed metric that is too large makes the
  routes unreachable: advertised at 15, a route arrives at 16 at the neighbour, which does not put
  it in its table (`show ip rip` does not display it). A metric that is too small makes a network
  look very close, which can draw the traffic into a detour through the other domain (section
  @@ref:multipoint@@).
- **OSPF**: an external route of **type 2** (E2, the default) keeps its external metric throughout
  the domain; between two E2 routes with the same metric, the cost to the ASBR decides. A route of
  **type 1** (E1) also receives the cost of the path to the ASBR, like an internal route; it is
  always preferred to an E2 route. `show ip ospf route` displays `N E2 192.0.2.0/24 [10/20]` (cost
  to the ASBR / external metric) and `N E1 192.0.2.0/24 [30]` (the sum).
- **BGP**: section @@ref:bgp@@.
""",
    "Filtrer et marquer : listes de préfixes et route-maps": "Filtering and tagging: prefix lists and route-maps",
    """
Redistribuer « tout » est rarement ce qu'on veut. On choisit les routes avec une **route-map**,
attachée à la redistribution : `redistribute connected route-map NOM`.

**Liste de préfixes** (*prefix-list*) : des règles numérotées, examinées dans l'ordre ; la
première qui correspond décide ; un préfixe qu'aucune règle n'accepte est refusé (*deny* implicite
à la fin).

```
ip prefix-list LANS seq 10 permit 10.1.0.0/16 le 24   ! les préfixes de 10.1.0.0/16, du /16 au /24
ip prefix-list LANS seq 20 permit 192.0.2.0/24        ! exactement 192.0.2.0/24
```

Sans `ge` ni `le`, une règle ne correspond **qu'au préfixe exact** : `permit 10.1.0.0/16` ne laisse
pas passer `10.1.5.0/24`. `le N` (*less or equal*) accepte aussi les préfixes plus longs jusqu'à
/N, `ge N` impose une longueur minimale.

**Route-map** : des entrées `permit` ou `deny` numérotées, examinées dans l'ordre. Une entrée
contient des conditions `match` (toutes doivent être vraies ; sans condition, l'entrée correspond
toujours) et, pour `permit`, des actions `set`. La première entrée qui correspond décide : la route
est acceptée (et modifiée) ou refusée. Une route qui ne correspond à aucune entrée est **refusée**.

```
route-map RIP-TO-OSPF deny 10
 match tag 7                            ! refuse les routes marquées 7
exit
route-map RIP-TO-OSPF permit 20
 match ip address prefix-list LANS      ! accepte les préfixes de LANS...
 set metric 1000                        ! ...avec la métrique 1000
 set metric-type type-1                 ! en externe de type 1 (OSPF)
 set tag 1                              ! et les marque 1
exit
router ospf
 redistribute rip route-map RIP-TO-OSPF
```

| condition ou action | effet |
|---------------------|-------|
| `match ip address prefix-list L` | le préfixe est accepté par la liste L |
| `match interface ethX` | la route sort par ethX (le réseau connecté de ethX) |
| `match tag N` | la route porte l'étiquette N |
| `set metric N` | la métrique d'amorçage (prime sur `redistribute … metric`) |
| `set metric-type type-1` ou `type-2` | le type de la route externe OSPF |
| `set tag N` | pose l'étiquette N |

Une **étiquette** (*tag*) est un nombre attaché à une route, transporté par le protocole sans être
interprété : 32 bits dans un LSA externe d'OSPF, 16 bits dans une route RIPv2. Une route statique
peut en porter une (`ip route 192.0.2.0/24 10.0.0.1 tag 2`). Zebra garde l'étiquette d'une route
quand il la passe d'un démon à l'autre : on s'en sert pour reconnaître d'où vient une route au
moment de la redistribuer.

`show route-map` affiche les route-maps et le nombre de fois où elles ont été appliquées
(*Invoked*), `show ip prefix-list` les listes de préfixes et leurs compteurs.
""": """
Redistributing "everything" is rarely what you want. The routes are chosen with a **route-map**,
attached to the redistribution: `redistribute connected route-map NAME`.

**Prefix list** (*prefix-list*): numbered rules, examined in order; the first one that matches
decides; a prefix that no rule accepts is refused (implicit *deny* at the end).

```
ip prefix-list LANS seq 10 permit 10.1.0.0/16 le 24   ! the prefixes of 10.1.0.0/16, from /16 to /24
ip prefix-list LANS seq 20 permit 192.0.2.0/24        ! exactly 192.0.2.0/24
```

Without `ge` or `le`, a rule matches **only the exact prefix**: `permit 10.1.0.0/16` does not let
`10.1.5.0/24` through. `le N` (*less or equal*) also accepts the longer prefixes up to /N, `ge N`
imposes a minimum length.

**Route-map**: numbered `permit` or `deny` entries, examined in order. An entry contains `match`
conditions (all of them must be true; without a condition, the entry always matches) and, for
`permit`, `set` actions. The first entry that matches decides: the route is accepted (and modified)
or refused. A route that matches no entry is **refused**.

```
route-map RIP-TO-OSPF deny 10
 match tag 7                            ! refuses the routes tagged 7
exit
route-map RIP-TO-OSPF permit 20
 match ip address prefix-list LANS      ! accepts the prefixes of LANS...
 set metric 1000                        ! ...with the metric 1000
 set metric-type type-1                 ! as external type 1 (OSPF)
 set tag 1                              ! and tags them 1
exit
router ospf
 redistribute rip route-map RIP-TO-OSPF
```

| condition or action | effect |
|---------------------|--------|
| `match ip address prefix-list L` | the prefix is accepted by the list L |
| `match interface ethX` | the route goes out through ethX (the connected network of ethX) |
| `match tag N` | the route carries the tag N |
| `set metric N` | the seed metric (takes precedence over `redistribute … metric`) |
| `set metric-type type-1` or `type-2` | the type of the OSPF external route |
| `set tag N` | sets the tag N |

A **tag** is a number attached to a route, carried by the protocol without being interpreted: 32
bits in an OSPF external LSA, 16 bits in a RIPv2 route. A static route can carry one (`ip route
192.0.2.0/24 10.0.0.1 tag 2`). Zebra keeps the tag of a route when it hands it from one daemon to
another: it is used to recognise where a route comes from at the moment it is redistributed.

`show route-map` displays the route-maps and the number of times they have been applied
(*Invoked*), `show ip prefix-list` the prefix lists and their counters.
""",
    "Réseaux connectés, routes statiques et routes du noyau": "Connected networks, static routes and kernel routes",
    """
- `redistribute connected` : les réseaux des interfaces du routeur (code `C`), **tous**, même ceux
  qui doivent rester privés. On le filtre presque toujours avec une route-map. Dans OSPF, FRR laisse
  de côté les réseaux que le protocole couvre déjà (`network … area …`) : il n'en fait pas une route
  externe en plus.
- `redistribute static` : les routes statiques **de FRR** (`ip route …` dans vtysh, gérées par
  `staticd`, code `S`). Une route statique dont le prochain saut n'est joignable par aucune route
  est **inactive** : `show ip route` ne la marque pas comme choisie, elle n'est ni installée ni
  redistribuée.
- `redistribute kernel` : les routes posées directement dans le noyau, par `ip route add` ou par un
  autre logiciel (code `K`). FRR leur donne la distance 0 : une route du noyau l'emporte sur une
  route statique de FRR vers le même préfixe, qui n'est alors ni choisie ni redistribuée. Mieux vaut
  supprimer la route du noyau (`ip route del`) et la déclarer dans FRR, où elle est enregistrée
  avec le reste de la configuration.

Un point de redistribution a ses propres réseaux connectés dans chacun des domaines. Ce sont des
routes `C` de sa RIB, pas des routes RIP ni OSPF : `redistribute rip` ne les emporte pas, même si
RIP est activé sur ces interfaces. Pour que l'autre domaine les connaisse, il faut en plus
`redistribute connected`, filtré sur ces réseaux.
""": """
- `redistribute connected`: the networks of the router's interfaces (code `C`), **all** of them,
  even those that must stay private. It is almost always filtered with a route-map. Into OSPF, FRR
  leaves out the networks that the protocol already covers (`network … area …`): it does not make
  one more external route of them.
- `redistribute static`: the static routes **of FRR** (`ip route …` in vtysh, managed by
  `staticd`, code `S`). A static route whose next hop is reachable by no route is **inactive**:
  `show ip route` does not mark it as chosen, it is neither installed nor redistributed.
- `redistribute kernel`: the routes set directly in the kernel, by `ip route add` or by another
  piece of software (code `K`). FRR gives them distance 0: a kernel route wins over an FRR static
  route to the same prefix, which is then neither chosen nor redistributed. It is better to delete
  the kernel route (`ip route del`) and declare it in FRR, where it is saved with the rest of the
  configuration.

A redistribution point has its own connected networks in each of the domains. They are `C` routes
of its RIB, not RIP or OSPF routes: `redistribute rip` does not carry them, even if RIP is enabled
on these interfaces. For the other domain to know them, `redistribute connected` is needed as well,
filtered on these networks.
""",
    "La route par défaut": "The default route",
    """
La route par défaut est traitée à part : `redistribute static` ne l'emporte pas, même quand c'est
une route statique de FRR. En OSPF :

```
router ospf
 default-information originate                     ! si le routeur a lui-même une route par défaut
 default-information originate always              ! même sans (gare au trou noir)
 default-information originate metric 5000 metric-type 1
```

Le routeur annonce alors un LSA externe pour `0.0.0.0/0` (type 2, métrique 10 par défaut). Sans
`always`, il ne l'annonce que tant qu'il a une route par défaut active, quelle qu'en soit l'origine
(statique, BGP…) : l'annonce disparaît avec l'accès à l'extérieur, et le trafic part vers un autre
point de sortie s'il y en a un. En RIP : `default-information originate` sous `router rip`.
""": """
The default route is handled separately: `redistribute static` does not carry it, even when it is
an FRR static route. In OSPF:

```
router ospf
 default-information originate                     ! if the router itself has a default route
 default-information originate always              ! even without one (beware of the black hole)
 default-information originate metric 5000 metric-type 1
```

The router then advertises an external LSA for `0.0.0.0/0` (type 2, metric 10 by default). Without
`always`, it advertises it only as long as it has an active default route, whatever its origin
(static, BGP…): the advertisement disappears with the access to the outside, and the traffic goes
to another exit point if there is one. In RIP: `default-information originate` under `router rip`.
""",
    "Redistribuer en plusieurs points": "Redistributing at several points",
    """
Un seul point de redistribution est un point de panne unique : on en met souvent deux. La
redistribution mutuelle en plusieurs points crée alors des problèmes qui n'existent pas avec un
seul.

```
                +----- B1 -----+
   réseau N --- R              O --- réseaux OSPF
                +----- B2 -----+
      domaine RIP          domaine OSPF
```

1. **Chemins sous-optimaux.** B1 redistribue dans OSPF le réseau N, qu'il connaît par RIP. B2
   connaît N par RIP (distance 120) **et** par OSPF, comme route externe venue de B1 (distance 110) :
   il choisit OSPF et envoie le trafic vers N à travers le domaine OSPF jusqu'à B1, alors que R est
   son voisin direct. Et comme la route choisie par B2 n'est plus une route RIP, B2 ne redistribue
   pas N : la redondance attendue n'existe pas.
2. **Boucles par retour des routes** (*route feedback*). Si B2 redistribue aussi OSPF dans RIP, il
   annonce N dans le domaine RIP avec **sa** métrique d'amorçage, qui ne dit rien de la distance
   réelle. Si elle est plus petite que la métrique RIP de N, les routeurs RIP proches de B2
   préfèrent ce chemin : les paquets vers N vont de R à B2, traversent OSPF jusqu'à B1, qui les
   rend à R… une **boucle**, entretenue par les redistributions elles-mêmes.
3. **Oscillations.** Quand les deux points redistribuent la même route au même moment, chacun peut
   préférer celle de l'autre, retirer la sienne, puis la reprendre : la route clignote.

Les remèdes, souvent combinés :

- **marquer et refuser le retour** : toute route qui entre dans OSPF depuis RIP reçoit une
  étiquette (`set tag 1`), et la redistribution d'OSPF dans RIP refuse les routes qui la portent
  (une entrée `deny` avec `match tag 1`) ; de même dans l'autre sens avec une autre étiquette. Une
  route ne repasse jamais la frontière en sens inverse, quel que soit le point de redistribution ;
- **ajuster les distances**, pour que chaque point de redistribution préfère la source d'origine
  d'une route : par exemple une distance des routes externes d'OSPF supérieure à celle de RIP, pour
  qu'une route RIP l'emporte sur la même route revenue par OSPF ;
- **filtrer par préfixes**, quand les plans d'adressage des domaines sont bien séparés.
""": """
A single redistribution point is a single point of failure: there are often two. Mutual
redistribution at several points then creates problems that do not exist with a single one.

```
                +----- B1 -----+
   network N -- R              O --- OSPF networks
                +----- B2 -----+
      RIP domain           OSPF domain
```

1. **Suboptimal paths.** B1 redistributes into OSPF the network N, which it knows through RIP. B2
   knows N through RIP (distance 120) **and** through OSPF, as an external route coming from B1
   (distance 110): it chooses OSPF and sends the traffic for N across the OSPF domain to B1,
   although R is its direct neighbour. And since the route chosen by B2 is no longer a RIP route, B2
   does not redistribute N: the expected redundancy does not exist.
2. **Loops caused by routes coming back** (*route feedback*). If B2 also redistributes OSPF into
   RIP, it advertises N in the RIP domain with **its** seed metric, which says nothing about the real
   distance. If it is smaller than the RIP metric of N, the RIP routers close to B2 prefer this path:
   the packets for N go from R to B2, cross OSPF to B1, which hands them back to R… a **loop**,
   sustained by the redistributions themselves.
3. **Oscillations.** When both points redistribute the same route at the same time, each of them
   may prefer the other's route, withdraw its own, then take it back: the route flaps.

The remedies, often combined:

- **tag and refuse the way back**: every route that enters OSPF from RIP receives a tag (`set tag
  1`), and the redistribution of OSPF into RIP refuses the routes that carry it (a `deny` entry with
  `match tag 1`); likewise in the other direction with another tag. A route never crosses the
  border back in the opposite direction, whatever the redistribution point;
- **adjust the distances**, so that each redistribution point prefers the original source of a
  route: for example a distance of the OSPF external routes higher than that of RIP, so that a RIP
  route wins over the same route come back through OSPF;
- **filter by prefixes**, when the addressing plans of the domains are well separated.
""",
    "IGP et BGP": "IGP and BGP",
    """
- **De l'IGP vers BGP.** On annonce ses réseaux à un opérateur avec `network` (le préfixe doit être
  dans la RIB ; origine *IGP*, code `i`) ou en redistribuant l'IGP (`redistribute ospf` sous
  `address-family ipv4 unicast` ; origine *incomplete*, code `?`, et MED = métrique de la route dans
  l'IGP). Le filtre est indispensable : sans lui partent aussi les réseaux d'interconnexion privés et
  tout ce que l'IGP a appris. Dans le choix du meilleur chemin BGP, l'origine `i` est préférée à `?`
  (après la longueur du chemin d'AS).
- **De BGP vers l'IGP.** **Jamais la table complète** : près d'un million de préfixes IPv4 sur
  Internet, que chaque routeur OSPF devrait stocker et recalculer à chaque changement. On donne aux
  routeurs internes une **route par défaut** (`default-information originate`, qui suit la présence
  de la route par défaut apprise de l'opérateur) et, au besoin, quelques préfixes choisis
  (`redistribute bgp route-map …` avec une liste de préfixes).
- La RFC 8212 impose une politique explicite sur chaque session eBGP (`bgp ebgp-requires-policy`,
  actif par défaut dans FRR) : sans route-map en entrée et en sortie, rien n'est échangé.
""": """
- **From the IGP into BGP.** You announce your networks to an operator with `network` (the prefix
  must be in the RIB; origin *IGP*, code `i`) or by redistributing the IGP (`redistribute ospf`
  under `address-family ipv4 unicast`; origin *incomplete*, code `?`, and MED = metric of the route
  in the IGP). The filter is essential: without it, the private interconnection networks and
  everything the IGP has learned go out too. In the BGP best path selection, origin `i` is
  preferred to `?` (after the AS path length).
- **From BGP into the IGP.** **Never the full table**: nearly a million IPv4 prefixes on the
  Internet, which every OSPF router would have to store and recompute at each change. The internal
  routers are given a **default route** (`default-information originate`, which follows the
  presence of the default route learned from the operator) and, if needed, a few chosen prefixes
  (`redistribute bgp route-map …` with a prefix list).
- RFC 8212 requires an explicit policy on every eBGP session (`bgp ebgp-requires-policy`, enabled
  by default in FRR): without an inbound and an outbound route-map, nothing is exchanged.
""",
    "Résumer à la redistribution": "Summarising at the redistribution",
    """
Redistribuer beaucoup de petits réseaux grossit les tables de tout le domaine. S'ils sont
contigus, on les résume au point de redistribution :

- **OSPF** : `summary-address 10.1.0.0/21` (sous `router ospf`, sur l'ASBR) remplace tous les LSA
  externes contenus dans le préfixe par un seul ; `summary-address 10.1.0.0/21 tag 2` marque le
  résumé, `summary-address 10.1.0.0/21 no-advertise` supprime toute annonce. Le résumé remplace les
  routes au bout de quelques secondes (`aggregation timer`, 5 s par défaut). À ne pas confondre avec
  `area N range`, qui résume sur un ABR les routes **inter-aires** et n'agit pas sur les routes
  externes.
- **BGP** : `aggregate-address 10.1.0.0/21` (sous `address-family ipv4 unicast`) annonce le préfixe
  agrégé dès qu'au moins une route plus précise est dans la table BGP ; avec `summary-only`, les
  routes plus précises ne sont plus annoncées (elles restent dans la table, marquées `s`).
""": """
Redistributing many small networks enlarges the tables of the whole domain. If they are
contiguous, they are summarised at the redistribution point:

- **OSPF**: `summary-address 10.1.0.0/21` (under `router ospf`, on the ASBR) replaces all the
  external LSAs contained in the prefix by a single one; `summary-address 10.1.0.0/21 tag 2` tags
  the summary, `summary-address 10.1.0.0/21 no-advertise` suppresses any advertisement. The summary
  replaces the routes after a few seconds (`aggregation timer`, 5 s by default). Not to be confused
  with `area N range`, which summarises the **inter-area** routes on an ABR and does not act on the
  external routes.
- **BGP**: `aggregate-address 10.1.0.0/21` (under `address-family ipv4 unicast`) announces the
  aggregate prefix as soon as at least one more specific route is in the BGP table; with
  `summary-only`, the more specific routes are no longer announced (they stay in the table, marked
  `s`).
""",
    "Les aires NSSA": "NSSA areas",
    """
Une aire **stub** n'accepte aucun LSA externe (type 5) : elle ne peut donc pas contenir d'ASBR ; un
routeur d'une aire stub qui redistribue n'annonce rien. L'aire **NSSA** (*Not-So-Stubby Area*, RFC
3101) lève cette limite tout en refusant toujours les routes externes du reste du domaine :

- l'ASBR d'une NSSA décrit ses routes externes dans des **LSA de type 7**, qui ne circulent que
  dans l'aire (`show ip ospf database nssa-external`) ; on parle de routes N1 et N2, l'équivalent
  de E1 et E2, mais FRR les affiche `N E1` et `N E2` dans `show ip ospf route` ;
- l'ABR **traduit** chaque LSA de type 7 en LSA de type 5 pour le reste du domaine : les autres
  aires voient une route externe ordinaire, **annoncée par l'ABR** (*Advertising Router*) ;
- les LSA de type 5 des autres aires n'entrent pas dans la NSSA ; l'ABR peut y injecter une route
  par défaut (`area N nssa default-information-originate`) ; `area N nssa no-summary` refuse en
  plus les routes inter-aires.

Comme `stub`, le type `nssa` est un champ des Hello : **tous** les routeurs de l'aire doivent le
déclarer (`area N nssa` sous `router ospf`), sinon l'adjacence ne se forme pas. Une aire est stub
ou NSSA, pas les deux : dans FRR, `area N nssa` remplace la ligne `area N stub`.
""": """
A **stub** area accepts no external LSA (type 5): it therefore cannot contain an ASBR; a router of
a stub area that redistributes advertises nothing. The **NSSA** area (*Not-So-Stubby Area*, RFC
3101) lifts this limit while still refusing the external routes of the rest of the domain:

- the ASBR of an NSSA describes its external routes in **type 7 LSAs**, which only travel within
  the area (`show ip ospf database nssa-external`); one speaks of N1 and N2 routes, the equivalent
  of E1 and E2, but FRR displays them as `N E1` and `N E2` in `show ip ospf route`;
- the ABR **translates** each type 7 LSA into a type 5 LSA for the rest of the domain: the other
  areas see an ordinary external route, **advertised by the ABR** (*Advertising Router*);
- the type 5 LSAs of the other areas do not enter the NSSA; the ABR can inject a default route
  into it (`area N nssa default-information-originate`); `area N nssa no-summary` also refuses the
  inter-area routes.

Like `stub`, the `nssa` type is a field of the Hellos: **all** the routers of the area must declare
it (`area N nssa` under `router ospf`), otherwise the adjacency does not form. An area is stub or
NSSA, not both: in FRR, `area N nssa` replaces the line `area N stub`.
""",
    "FRR et vtysh": "FRR and vtysh",
    """
**FRRouting** (FRR) est fait de `zebra` (la RIB et l'interface avec le noyau), `staticd` et un
démon par protocole (`ripd`, `ospfd`, `bgpd`). On les configure avec `vtysh` :

```
vtysh                                  # le shell de configuration
configure terminal
 ip prefix-list LANS seq 10 permit 10.1.0.0/16 le 24
 route-map RIP-TO-OSPF permit 10
  match ip address prefix-list LANS
  exit
 router ospf
  redistribute rip route-map RIP-TO-OSPF
  exit
 end
write                                  # sauvegarde dans /etc/frr/frr.conf
```

Une ligne s'annule en la préfixant par `no` (`no redistribute rip`). Pour changer les options d'une
redistribution, on retape la commande complète. Une commande isolée depuis le shell :
`vtysh -c "show ip route"`.

| commande | ce qu'elle montre |
|----------|-------------------|
| `show ip route [P]` | la RIB : source, `[distance/métrique]`, route choisie `>` |
| `show ip ospf database external [P]` | les LSA de type 5 : *Advertising Router*, *Metric Type*, *Metric*, *External Route Tag* |
| `show ip ospf database nssa-external` | les LSA de type 7 |
| `show ip ospf route` | les routes calculées par OSPF (`N`, `N IA`, `N E1`, `N E2`) |
| `show ip ospf` | router-id, rôle d'ABR ou d'ASBR, type des aires |
| `show ip rip` | la table de RIP : métrique, source, étiquette (*Tag*) ; `R(r)` = redistribuée |
| `show ip rip status` | temporisateurs, interfaces, ligne `Redistributing:` |
| `show bgp ipv4 unicast [P]` | la table BGP : MED (*Metric*), origine (`i`, `?`), `s` = supprimée |
| `show route-map`, `show ip prefix-list` | les filtres et leurs compteurs |
| `traceroute -n IP` | le chemin réellement suivi : dans une boucle, les mêmes routeurs reviennent |

Documentation : [FRR — OSPFv2](https://docs.frrouting.org/en/latest/ospfd.html),
[RIP](https://docs.frrouting.org/en/latest/ripd.html), [BGP](https://docs.frrouting.org/en/latest/bgp.html),
[route-maps](https://docs.frrouting.org/en/latest/routemap.html).
""": """
**FRRouting** (FRR) is made of `zebra` (the RIB and the interface with the kernel), `staticd` and
one daemon per protocol (`ripd`, `ospfd`, `bgpd`). They are configured with `vtysh`:

```
vtysh                                  # the configuration shell
configure terminal
 ip prefix-list LANS seq 10 permit 10.1.0.0/16 le 24
 route-map RIP-TO-OSPF permit 10
  match ip address prefix-list LANS
  exit
 router ospf
  redistribute rip route-map RIP-TO-OSPF
  exit
 end
write                                  # saves to /etc/frr/frr.conf
```

A line is cancelled by prefixing it with `no` (`no redistribute rip`). To change the options of a
redistribution, type the complete command again. A single command from the shell:
`vtysh -c "show ip route"`.

| command | what it shows |
|---------|---------------|
| `show ip route [P]` | the RIB: source, `[distance/metric]`, chosen route `>` |
| `show ip ospf database external [P]` | the type 5 LSAs: *Advertising Router*, *Metric Type*, *Metric*, *External Route Tag* |
| `show ip ospf database nssa-external` | the type 7 LSAs |
| `show ip ospf route` | the routes computed by OSPF (`N`, `N IA`, `N E1`, `N E2`) |
| `show ip ospf` | router-id, ABR or ASBR role, type of the areas |
| `show ip rip` | the RIP table: metric, source, tag (*Tag*); `R(r)` = redistributed |
| `show ip rip status` | timers, interfaces, `Redistributing:` line |
| `show bgp ipv4 unicast [P]` | the BGP table: MED (*Metric*), origin (`i`, `?`), `s` = suppressed |
| `show route-map`, `show ip prefix-list` | the filters and their counters |
| `traceroute -n IP` | the path actually followed: in a loop, the same routers come back |

Documentation: [FRR — OSPFv2](https://docs.frrouting.org/en/latest/ospfd.html),
[RIP](https://docs.frrouting.org/en/latest/ripd.html), [BGP](https://docs.frrouting.org/en/latest/bgp.html),
[route-maps](https://docs.frrouting.org/en/latest/routemap.html).
""",
    "Diagnostic": "Troubleshooting",
    """
| symptôme | causes à vérifier |
|----------|-------------------|
| la route n'arrive pas dans l'autre domaine | redistribution absente ou configurée dans le mauvais protocole ; route-map qui refuse tout (liste de préfixes sans `le`, route-map inexistante ou réduite à un `deny`) ; route non choisie dans la RIB du point de redistribution (source de distance plus faible, route du noyau, statique inactive) |
| le point de redistribution annonce la route dans RIP, son voisin ne l'a pas dans `show ip rip` | métrique d'amorçage de 15 ou plus : la route arrive à 16 (`tcpdump` montre la métrique annoncée) |
| un réseau d'interconnexion manque | réseau connecté du point de redistribution : `redistribute connected` |
| la route par défaut n'est pas annoncée | `redistribute static` ne la porte pas : `default-information originate` ; pas de route par défaut active sur le routeur |
| les paquets tournent (`traceroute` répète les mêmes routeurs) | redistribution mutuelle en plusieurs points sans étiquettes ni distances adaptées |
| détour par l'autre domaine alors qu'un voisin direct a la route | distance : la route externe d'OSPF (110) bat la route RIP (120) |
| une distance modifiée reste sans effet | elle ne vaut que pour les routes installées ensuite : `clear ip ospf process` |
| des réseaux privés partent chez l'opérateur | redistribution dans BGP sans filtre |
| une route externe n'entre pas dans une aire | aire stub ou NSSA (normal) ; ASBR dans une aire stub : passer l'aire en NSSA |
""": """
| symptom | causes to check |
|---------|-----------------|
| the route does not reach the other domain | redistribution missing or configured in the wrong protocol; route-map that refuses everything (prefix list without `le`, route-map that does not exist or is reduced to a `deny`); route not chosen in the RIB of the redistribution point (source with a lower distance, kernel route, inactive static route) |
| the redistribution point advertises the route in RIP, its neighbour does not have it in `show ip rip` | seed metric of 15 or more: the route arrives at 16 (`tcpdump` shows the metric advertised) |
| an interconnection network is missing | connected network of the redistribution point: `redistribute connected` |
| the default route is not advertised | `redistribute static` does not carry it: `default-information originate`; no active default route on the router |
| the packets go round in circles (`traceroute` repeats the same routers) | mutual redistribution at several points without suitable tags or distances |
| detour through the other domain although a direct neighbour has the route | distance: the OSPF external route (110) beats the RIP route (120) |
| a modified distance has no effect | it only applies to the routes installed afterwards: `clear ip ospf process` |
| private networks go out to the operator | redistribution into BGP without a filter |
| an external route does not enter an area | stub or NSSA area (normal); ASBR in a stub area: turn the area into an NSSA |
""",
    "Partie 1 : solution (statiques, connectés, noyau)": "Part 1: solution (static, connected, kernel)",
    "Partie 2 : solution (RIP et OSPF, un point)": "Part 2: solution (RIP and OSPF, one point)",
    "Partie 3 : solution (deux points, étiquettes)": "Part 3: solution (two points, tags)",
    "Partie 4 : solution (OSPF et BGP)": "Part 4: solution (OSPF and BGP)",
    "Partie 5 : solution (dépannage)": "Part 5: solution (troubleshooting)",
    "Bonus : solution (résumé sur l'ASBR)": "Bonus: solution (summary on the ASBR)",
    "Bonus : solution (NSSA)": "Bonus: solution (NSSA)",
    "Bonus : solution (agrégation BGP)": "Bonus: solution (BGP aggregation)",
    "1 — routes statiques, connectées et du noyau dans OSPF": "1 — static, connected and kernel routes into OSPF",
    "`stat_asbr` (à configurer), `stat_ospf1`, `stat_gw`, `stat_h1`, `stat_h2`": "`stat_asbr` (to configure), `stat_ospf1`, `stat_gw`, `stat_h1`, `stat_h2`",
    "2 — RIP et OSPF, un point de redistribution": "2 — RIP and OSPF, one redistribution point",
    "`mut_b` (à configurer), `mut_rip1`, `mut_ospf1`, `mut_h1`, `mut_h2`": "`mut_b` (to configure), `mut_rip1`, `mut_ospf1`, `mut_h1`, `mut_h2`",
    "3 — RIP et OSPF, deux points de redistribution": "3 — RIP and OSPF, two redistribution points",
    "`dual_b1`, `dual_b2` (à configurer), `dual_rip1` à `dual_rip3`, `dual_ospf1`, `dual_h1`, `dual_h2`": "`dual_b1`, `dual_b2` (to configure), `dual_rip1` to `dual_rip3`, `dual_ospf1`, `dual_h1`, `dual_h2`",
    "4 — OSPF et BGP": "4 — OSPF and BGP",
    "`edge_b` (à configurer), `edge_ospf1`, `edge_h1`, `edge_inet` ; `edge_isp` sans terminal": "`edge_b` (to configure), `edge_ospf1`, `edge_h1`, `edge_inet`; `edge_isp` without a terminal",
    "5 — dépannage": "5 — troubleshooting",
    "`fix_b` (à corriger), `fix_rip1`, `fix_ospf1`, `fix_gw`, `fix_h1`, `fix_h2`": "`fix_b` (to repair), `fix_rip1`, `fix_ospf1`, `fix_gw`, `fix_h1`, `fix_h2`",
    "bonus — résumé sur un ASBR": "bonus — summary on an ASBR",
    "`sum_asbr` (à configurer), `sum_ospf1`, `sum_gw`": "`sum_asbr` (to configure), `sum_ospf1`, `sum_gw`",
    "bonus — aire NSSA": "bonus — NSSA area",
    "`nssa_abr`, `nssa_asbr` (à configurer), `nssa_core`, `nssa_gw`": "`nssa_abr`, `nssa_asbr` (to configure), `nssa_core`, `nssa_gw`",
    "bonus — agrégation BGP": "bonus — BGP aggregation",
    "`agg_b` (à configurer), `agg_ospf1` ; `agg_isp` sans terminal": "`agg_b` (to configure), `agg_ospf1`; `agg_isp` without a terminal",
    "| `stat_far1` à `stat_far3` | `{far1}`, `{far2}`, `{far3}` | `lo` de `stat_gw` (`.1`) |": "| `stat_far1` to `stat_far3` | `{far1}`, `{far2}`, `{far3}` | `lo` of `stat_gw` (`.1`) |",
    "| `internet` | `{inet}` | `lo` de `stat_gw` |": "| `internet` | `{inet}` | `lo` of `stat_gw` |",
    "| `fix_srv` | `{srv}` | `lo` de `fix_gw` (`.1`) |": "| `fix_srv` | `{srv}` | `lo` of `fix_gw` (`.1`) |",
    "| `sum_block` | `{block}` ({count} /24) | `lo` de `sum_gw` (`.1` de chaque /24) |": "| `sum_block` | `{block}` ({count} /24) | `lo` of `sum_gw` (`.1` of each /24) |",
    "| `nssa_ext1`, `nssa_ext2` | `{e1}`, `{e2}` | `lo` de `nssa_gw` (`.1`) |": "| `nssa_ext1`, `nssa_ext2` | `{e1}`, `{e2}` | `lo` of `nssa_gw` (`.1`) |",
    "| `nssa_coreext` | `{coreext}` | route statique (`blackhole`) de `nssa_core` |": "| `nssa_coreext` | `{coreext}` | static route (`blackhole`) of `nssa_core` |",
    "| `edge_partner` | `{partner}` | `lo` de `edge_isp` (`.1`, nom `partner`) |": "| `edge_partner` | `{partner}` | `lo` of `edge_isp` (`.1`, name `partner`) |",
    "| `edge_inet1`, `edge_inet2` | `{i1}`, `{i2}` | `lo` de `edge_isp` |": "| `edge_inet1`, `edge_inet2` | `{i1}`, `{i2}` | `lo` of `edge_isp` |",
    "| `agg_company` | `{company}` ({count} /24) | interfaces `dum0` à `dum{last}` de `agg_ospf1` |": "| `agg_company` | `{company}` ({count} /24) | interfaces `dum0` to `dum{last}` of `agg_ospf1` |",
    "| `dual_tagr`, `dual_tago` | `{tagr}`, `{tago}` | routes de test (`blackhole`) de `dual_ospf1` et `dual_rip2` |": "| `dual_tagr`, `dual_tago` | `{tagr}`, `{tago}` | test routes (`blackhole`) of `dual_ospf1` and `dual_rip2` |",
    "Organisation du TP": "Organisation of the lab",
    """
Lisez l'onglet **Informations** : il présente la redistribution (sources, distance administrative,
métriques, route-maps et étiquettes, route par défaut, plusieurs points de redistribution, BGP,
résumés, aires NSSA) et les commandes de FRR utiles.

**Le réseau.** Il est fait de **huit sites indépendants**, un par partie, chacun avec sa couleur
sur le schéma.

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR) : configurez-les avec `vtysh` (section
  @@ref:frr@@). Dans chaque site, les protocoles de routage eux-mêmes sont **déjà configurés et
  fonctionnent** (adjacences OSPF établies, RIP actif) : vous n'avez à écrire que la redistribution,
  ses filtres et ses réglages.
- OSPF : une seule aire, l'aire 0 (sauf le site `nssa`) ; les liens entre routeurs sont déclarés
  point à point (`ip ospf network point-to-point`), d'où un coût de 10 par lien et pas d'élection de
  DR. Les réseaux d'hôtes sont passifs.
- RIP : version 2, temporisateurs raccourcis pour le TP (`timers basic {upd} {tmo} {gc}` : une
  mise à jour toutes les {upd} s au lieu de 30).
- Chaque routeur a un router-id fixé dans sa configuration : {rid_rows}.
- Les hôtes et les passerelles (`*_gw`) ont une route par défaut vers leur routeur ; les réseaux
  `stat_far*`, `fix_srv`, `nssa_ext*` et les {sum_count} /24 de `sum_block` sont portés par
  l'interface `lo` des passerelles.
- Les fichiers `/etc/hosts` contiennent les noms : `mut_b-eth1` désigne l'adresse de l'interface
  `eth1` de `mut_b`.
- AS de l'entreprise (sites `edge` et `agg`) : **{asn}** ; opérateur : AS {isp_as}.

**Plan d'adressage.** Les liens entre deux machines sont des /30, les autres réseaux des /24.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Ne modifiez que les routeurs indiqués « à configurer » : les autres sont les références par
  lesquelles l'évaluation regarde le résultat.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).

**Évaluation.** Chaque évaluation lit vos réponses, les bases OSPF (LSA externes, routes), les tables
de RIP et de BGP et les tables de routage des routeurs de référence, et lance des `ping` entre les
hôtes. Après une modification, laissez à RIP le temps d'une mise à jour ({upd} s) avant d'évaluer.
""": """
Read the **Informations** tab: it presents redistribution (sources, administrative distance,
metrics, route-maps and tags, default route, several redistribution points, BGP, summaries, NSSA
areas) and the useful FRR commands.

**The network.** It is made of **eight independent sites**, one per part, each with its own colour
on the diagram.

| part | site | machines |
|------|------|----------|
{site_rows}

- The routers run **FRRouting** (FRR): configure them with `vtysh` (section @@ref:frr@@). In each
  site, the routing protocols themselves are **already configured and working** (OSPF adjacencies
  established, RIP running): you only have to write the redistribution, its filters and its
  settings.
- OSPF: a single area, area 0 (except in the `nssa` site); the links between routers are declared
  point-to-point (`ip ospf network point-to-point`), hence a cost of 10 per link and no DR
  election. The host networks are passive.
- RIP: version 2, timers shortened for the lab (`timers basic {upd} {tmo} {gc}`: an update every
  {upd} s instead of 30).
- Each router has a router-id set in its configuration: {rid_rows}.
- The hosts and the gateways (`*_gw`) have a default route to their router; the networks
  `stat_far*`, `fix_srv`, `nssa_ext*` and the {sum_count} /24 networks of `sum_block` are carried by
  the `lo` interface of the gateways.
- The `/etc/hosts` files contain the names: `mut_b-eth1` stands for the address of the `eth1`
  interface of `mut_b`.
- AS of the company (sites `edge` and `agg`): **{asn}**; operator: AS {isp_as}.

**Addressing plan.** The links between two machines are /30s, the other networks /24s.

| network | prefix | interfaces |
|---------|--------|------------|
{addressing}

**Instructions.**

- The parts are **independent**: do them in any order you like. A completed part gives all its
  points, whatever the state of the others.
- Only modify the routers marked "to configure": the others are the references through which the
  evaluation looks at the result.
- Save the FRR configuration (`write` in `vtysh`).

**Evaluation.** Each evaluation reads your answers, the OSPF databases (external LSAs, routes), the
RIP and BGP tables and the routing tables of the reference routers, and runs `ping`s between the
hosts. After a change, give RIP the time of one update ({upd} s) before evaluating.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_stat`, `solve_mut`, `solve_dual`, `solve_edge`, `solve_fix`, `solve_sum`,
`solve_nssa` et `solve_agg` (onglet *Appliquer une configuration*) appliquent la solution d'une
seule partie, attendent que les routes attendues soient en place (au plus {wait} s) et remplissent
ses formulaires. L'état `final` les applique toutes : une évaluation lancée dès son retour donne
tous les points, bonus compris.

Valeurs de cette instance : métriques {lan} (`stat_lan`, E2), {far} (`stat_far*`, E1), {mut} (RIP
vers OSPF sur `mut_b`, E1), amorçage RIP {seed} (`mut_b`), {edge} (préfixe partenaire, E1) ;
étiquettes {trip} (RIP vers OSPF) et {tospf} (OSPF vers RIP) sur le site `dual`, {tsum} pour le
résumé du site `sum`.

Les pannes du site `fix` (sur `fix_b`) : `redistribute ospf metric {bad}` sous `router rip` ;
`RIP-NETS` = `{block}` sans `le` ; route statique vers `{srv}` par `{wrong}` (au lieu de `{gw}`) ;
pas de `redistribute connected` sous `router ospf`. Sur le site `dual`, `dual_b1` redistribue dès
le départ dans les deux sens sans route-map.
""": """
**For the instructor.** Each question ends with its solution for the values of this instance. The
states `solve_stat`, `solve_mut`, `solve_dual`, `solve_edge`, `solve_fix`, `solve_sum`,
`solve_nssa` and `solve_agg` (*Apply Configuration* tab) apply the solution of a single part, wait
until the expected routes are in place (at most {wait} s) and fill in its forms. The `final` state
applies them all: an evaluation started as soon as it returns gives all the points, bonus included.

Values of this instance: metrics {lan} (`stat_lan`, E2), {far} (`stat_far*`, E1), {mut} (RIP into
OSPF on `mut_b`, E1), RIP seed {seed} (`mut_b`), {edge} (partner prefix, E1); tags {trip} (RIP into
OSPF) and {tospf} (OSPF into RIP) in the `dual` site, {tsum} for the summary of the `sum` site.

The faults of the `fix` site (on `fix_b`): `redistribute ospf metric {bad}` under `router rip`;
`RIP-NETS` = `{block}` without `le`; static route to `{srv}` via `{wrong}` (instead of `{gw}`); no
`redistribute connected` under `router ospf`. In the `dual` site, `dual_b1` redistributes in both
directions from the start, without a route-map.
""",
    "Partie 1 — routes statiques, connectées et du noyau dans OSPF (site stat)": "Part 1 — static, connected and kernel routes into OSPF (site stat)",
    "Annoncer dans OSPF des réseaux qui n'y sont pas": "Advertising networks that are not in OSPF",
    """
`stat_asbr` et `stat_ospf1` forment un domaine OSPF ; seul le lien `stat_l12` y est déclaré du côté
de `stat_asbr`. `stat_asbr` a en plus trois réseaux qui ne sont pas dans OSPF : `stat_lan` (eth0,
les serveurs, dont `stat_h1`), `stat_mgmt` (eth1, l'administration) et `stat_lgw` (eth3, le lien
vers la passerelle `stat_gw`). Derrière `stat_gw` se trouvent les réseaux d'un partenaire,
`stat_far1` `{far1}`, `stat_far2` `{far2}` et `stat_far3` `{far3}`, ainsi que l'accès à Internet
(l'adresse `internet`, `{inet}`). Un collègue a déjà ajouté une route vers `{far3}` avec
`ip route add`.

Sur `stat_asbr` uniquement :

1. créez dans FRR des routes statiques vers `stat_far1` et `stat_far2` et une route par défaut, par
   `stat_gw` (`{gw}`) ;
2. faites annoncer dans OSPF (sections @@ref:sources@@, @@ref:policy@@ et @@ref:default@@) :
   - `stat_lan` en route externe de **type 2**, métrique **{lan}** ;
   - `stat_far1`, `stat_far2` **et** `stat_far3` en routes externes de **type 1**, métrique
     **{far}** ;
   - la route par défaut ;
   - **et rien d'autre** : ni `stat_mgmt`, ni `stat_lgw`, ni `stat_l12`.

Vérifiez sur `stat_ospf1` (`show ip ospf database external`, `show ip ospf route`, `ip route`), puis
depuis `stat_h2` : `ping` vers `stat_h1`, vers `{far1_host}` et vers `internet`. Pourquoi
`stat_far3` n'apparaît-il pas d'abord ?
""": """
`stat_asbr` and `stat_ospf1` form an OSPF domain; only the link `stat_l12` is declared in it on the
`stat_asbr` side. `stat_asbr` also has three networks that are not in OSPF: `stat_lan` (eth0, the
servers, including `stat_h1`), `stat_mgmt` (eth1, the administration) and `stat_lgw` (eth3, the
link to the gateway `stat_gw`). Behind `stat_gw` are the networks of a partner, `stat_far1`
`{far1}`, `stat_far2` `{far2}` and `stat_far3` `{far3}`, as well as the access to the Internet (the
address `internet`, `{inet}`). A colleague has already added a route to `{far3}` with
`ip route add`.

On `stat_asbr` only:

1. create in FRR static routes to `stat_far1` and `stat_far2` and a default route, via `stat_gw`
   (`{gw}`);
2. have OSPF advertise (sections @@ref:sources@@, @@ref:policy@@ and @@ref:default@@):
   - `stat_lan` as an external route of **type 2**, metric **{lan}**;
   - `stat_far1`, `stat_far2` **and** `stat_far3` as external routes of **type 1**, metric
     **{far}**;
   - the default route;
   - **and nothing else**: neither `stat_mgmt`, nor `stat_lgw`, nor `stat_l12`.

Check on `stat_ospf1` (`show ip ospf database external`, `show ip ospf route`, `ip route`), then
from `stat_h2`: `ping` to `stat_h1`, to `{far1_host}` and to `internet`. Why does `stat_far3` not
appear at first?
""",
    """
**Indice 1.** Les sources à redistribuer sont comparées dans la section @@ref:sources@@, le filtre et
ses actions `set` dans la section @@ref:policy@@, la route par défaut dans la section @@ref:default@@.
L'exemple de la section @@ref:frr@@ montre la suite complète des commandes, de `vtysh` à `write`.
""": """
**Hint 1.** The sources to redistribute are compared in section @@ref:sources@@, the filter and its
`set` actions are in section @@ref:policy@@, the default route in section @@ref:default@@. The example
of section @@ref:frr@@ shows the whole sequence of commands, from `vtysh` to `write`.
""",
    """
**Indice 2.**

- Sur `stat_asbr`, `show ip route {far3}` donne toutes les routes connues vers ce préfixe et leur
  source. Seule celle qui est marquée `best` peut être redistribuée : ajoutez la vôtre, puis voyez
  laquelle gagne.
- Une ligne `redistribute` sans option annonce des routes `N E2` avec la métrique par défaut. Retapez la
  ligne entière avec ses options, elle remplace la première.
- Sans filtre, `redistribute connected` annonce aussi `stat_mgmt` et `stat_lgw`. Avec le nom d'une
  route-map qui n'existe pas (une faute de frappe), il n'annonce plus rien.
- Comptez les routes externes de `show ip ospf route` sur `stat_ospf1` : il en faut **cinq**. Après une
  modification, attendez quelques secondes : `ospfd` espace de 5 s deux versions d'une même annonce.
""": """
**Hint 2.**

- On `stat_asbr`, `show ip route {far3}` gives all the routes known to this prefix and their source.
  Only the one marked `best` can be redistributed: add yours, then see which one wins.
- A `redistribute` line without options advertises `N E2` routes with the default metric. Type the whole
  line again with its options, it replaces the first one.
- Without a filter, `redistribute connected` also advertises `stat_mgmt` and `stat_lgw`. With the name
  of a route-map that does not exist (a typing mistake), it no longer advertises anything.
- Count the external routes of `show ip ospf route` on `stat_ospf1`: there must be **five**. After a
  change, wait a few seconds: `ospfd` leaves 5 s between two versions of the same advertisement.
""",
    """
**Indice 3.** Sur `stat_asbr`, dans le shell, retirez la route du collègue :

```
{sh}
```

Puis dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`.
""": """
**Hint 3.** On `stat_asbr`, in the shell, remove the colleague's route:

```
{sh}
```

Then in `vtysh`, after `configure terminal`:

```
{conf}
```

Finish with `end` and `write`.
""",
    """
**Solution.**

{solution}

La route vers `{far3}` ajoutée par `ip route add` est une route **du noyau** (`K` dans `show ip
route`), pas une route statique de FRR : `redistribute static` ne la voit pas. Une route statique
de FRR vers le même préfixe ne suffit pas tant que la route du noyau existe : distance 0 contre 1,
la route du noyau reste choisie. On la supprime (`ip route del`), ou bien on ajoute
`redistribute kernel metric-type 1 metric {far}`. La route par défaut n'est jamais emportée par
`redistribute static` : `default-information originate` (type 2, métrique 10).

Évaluation (LSA externes vus par `stat_ospf1`) : `stat_lan` (3 : type 2, métrique {lan}),
`stat_filter` (2 : aucun LSA externe de `stat_asbr` pour `stat_mgmt`, `stat_lgw`, `stat_l12`,
compté si `stat_lan` l'est), `stat_far` (4 : `stat_far1`, `stat_far2` en type 1, métrique {far}),
`stat_kernel` (3 : `stat_far3` de même), `stat_default` (3 : route par défaut de `stat_ospf1` par
`stat_asbr`), `stat_ping` (3 : `stat_h2` joint `stat_h1`, `stat_far1`, `internet`).
""": """
**Solution.**

{solution}

The route to `{far3}` added by `ip route add` is a **kernel** route (`K` in `show ip route`), not
an FRR static route: `redistribute static` does not see it. An FRR static route to the same prefix
is not enough as long as the kernel route exists: distance 0 against 1, the kernel route stays
chosen. Delete it (`ip route del`), or else add `redistribute kernel metric-type 1 metric {far}`.
The default route is never carried by `redistribute static`: `default-information originate` (type
2, metric 10).

Evaluation (external LSAs seen by `stat_ospf1`): `stat_lan` (3: type 2, metric {lan}),
`stat_filter` (2: no external LSA of `stat_asbr` for `stat_mgmt`, `stat_lgw`, `stat_l12`, counted
if `stat_lan` is), `stat_far` (4: `stat_far1`, `stat_far2` as type 1, metric {far}),
`stat_kernel` (3: `stat_far3` likewise), `stat_default` (3: default route of `stat_ospf1` via
`stat_asbr`), `stat_ping` (3: `stat_h2` reaches `stat_h1`, `stat_far1`, `internet`).
""",
    "Observations sur le site stat": "Observations in the stat site",
    """
- coût de la route de `stat_ospf1` vers `stat_far1` dans `show ip ospf route` : @@{cost_far:[0-9]+}@@
- distance administrative de cette route dans `show ip route` : @@{dist_ospf:[0-9]+}@@
- distance administrative d'une route ajoutée par `ip route add` (FRR) : @@{dist_kernel:[0-9]+}@@
- `redistribute static` n'annonçait pas `stat_far3` parce que :
  @@{kernel:>c'est une route du noyau, pas une route statique de FRR>>>kernel|stat_gw ne répond pas sur cette adresse>>>gw|redistribute static n'emporte que deux routes>>>count|il manque une commande network pour ce préfixe>>>network}@@
- la route par défaut n'est pas annoncée par `redistribute static` parce que :
  @@{default:>la route par défaut ne suit jamais redistribute : il faut default-information originate>>>dio|il faut redistribute kernel>>>kernel|stat_ospf1 la filtre>>>filtered|OSPF ne sait pas transporter de route par défaut>>>never}@@
""": """
- cost of the route of `stat_ospf1` to `stat_far1` in `show ip ospf route`: @@{cost_far:[0-9]+}@@
- administrative distance of this route in `show ip route`: @@{dist_ospf:[0-9]+}@@
- administrative distance of a route added by `ip route add` (FRR): @@{dist_kernel:[0-9]+}@@
- `redistribute static` did not advertise `stat_far3` because:
  @@{kernel:>it is a kernel route, not an FRR static route>>>kernel|stat_gw does not answer on this address>>>gw|redistribute static only carries two routes>>>count|a network command is missing for this prefix>>>network}@@
- the default route is not advertised by `redistribute static` because:
  @@{default:>the default route never follows redistribute: default-information originate is needed>>>dio|redistribute kernel is needed>>>kernel|stat_ospf1 filters it>>>filtered|OSPF cannot carry a default route>>>never}@@
""",
    """
**Indice 1.** Le coût et la première distance se lisent sur `stat_ospf1`, à la ligne de `stat_far1` :
`show ip ospf route` pour l'un, `show ip route` pour l'autre. La distance d'une route ajoutée par
`ip route add` est dans le tableau de la section @@ref:rib@@. Les deux choix : sections @@ref:sources@@
et @@ref:default@@.
""": """
**Hint 1.** The cost and the first distance are read on `stat_ospf1`, on the line of `stat_far1`:
`show ip ospf route` for the one, `show ip route` for the other. The distance of a route added by
`ip route add` is in the table of section @@ref:rib@@. The two choices: sections @@ref:sources@@ and
@@ref:default@@.
""",
    """
**Indice 2.**

- `show ip ospf route` met un nombre entre crochets pour une route `N E1`, deux pour une route `N E2`.
  Si vous en voyez deux pour `stat_far1`, le type demandé dans la partie 1 n'est pas encore en place.
- `show ip route` écrit `[distance/métrique]` : la distance est le premier des deux nombres.
- Pour les deux choix, comparez sur `stat_asbr` la lettre de chaque route dans `show ip route` avec le
  nom de la source que vous donnez à `redistribute`, puis cherchez la route par défaut chez `stat_ospf1`
  avec la seule redistribution.
""": """
**Hint 2.**

- `show ip ospf route` puts one number between square brackets for an `N E1` route, two for an `N E2`
  route. If you see two for `stat_far1`, the type asked in part 1 is not in place yet.
- `show ip route` writes `[distance/metric]`: the distance is the first of the two numbers.
- For the two choices, compare on `stat_asbr` the letter of each route in `show ip route` with the name
  of the source you give to `redistribute`, then look for the default route on `stat_ospf1` with the
  redistribution alone.
""",
    """
**Indice 3.** Sur `stat_ospf1`, dans `vtysh` :

```
show ip ospf route
show ip route {far1}
```

- Coût : le nombre entre crochets de la ligne `N E1 {far1}`. Il se vérifie : la métrique demandée dans
  la partie 1, plus le coût jusqu'à l'ASBR (la ligne `R` de la table des routeurs).
- Première distance : le mot `distance` de la seconde commande.
- Distance d'une route ajoutée par `ip route add` : `show ip route {far3}` sur `stat_asbr` tant que la
  route du collègue y est ; ensuite, la ligne qui cite `ip route add` dans le tableau de la section
  @@ref:rib@@.
""": """
**Hint 3.** On `stat_ospf1`, in `vtysh`:

```
show ip ospf route
show ip route {far1}
```

- Cost: the number between square brackets on the line `N E1 {far1}`. It can be checked: the metric
  asked in part 1, plus the cost to the ASBR (the line `R` of the table of the routers).
- First distance: the word `distance` of the second command.
- Distance of a route added by `ip route add`: `show ip route {far3}` on `stat_asbr` as long as the
  colleague's route is there; afterwards, the line that names `ip route add` in the table of section
  @@ref:rib@@.
""",
    """
**Solution.** Coût **{cost}** (route E1 : {far} + {dc} pour le lien) ; distance **{dospf}** ;
distance **{dkern}** ; **une route du noyau** ; **default-information originate**.

Évaluation : `stat_q_cost`, `stat_q_dist` (1 chacun ; les deux distances pour le second) et, pour
l'enseignant seulement (choix dans une liste), `stat_q_kernel`, `stat_q_default` (1 chacun).
""": """
**Solution.** Cost **{cost}** (E1 route: {far} + {dc} for the link); distance **{dospf}**;
distance **{dkern}**; **a kernel route**; **default-information originate**.

Evaluation: `stat_q_cost`, `stat_q_dist` (1 each; both distances for the second one) and, for the
instructor only (choice from a list), `stat_q_kernel`, `stat_q_default` (1 each).
""",
    "stat_lan annoncé en externe de type 2 avec sa métrique": "stat_lan advertised as external type 2 with its metric",
    "aucun autre réseau connecté de stat_asbr annoncé": "no other connected network of stat_asbr advertised",
    "stat_far1 et stat_far2 en externes de type 1 avec leur métrique": "stat_far1 and stat_far2 as external type 1 with their metric",
    "stat_far3, ajouté par ip route add, annoncé de même": "stat_far3, added by ip route add, advertised likewise",
    "route par défaut annoncée par stat_asbr": "default route advertised by stat_asbr",
    "stat_h2 joint stat_h1, stat_far1 et internet": "stat_h2 reaches stat_h1, stat_far1 and internet",
    "coût de la route E1": "cost of the E1 route",
    "distances d'une route OSPF et d'une route du noyau": "distances of an OSPF route and of a kernel route",
    "pourquoi stat_far3 manquait": "why stat_far3 was missing",
    "annonce de la route par défaut": "advertisement of the default route",
    "Partie 2 — RIP et OSPF, un point de redistribution (site mut)": "Part 2 — RIP and OSPF, one redistribution point (site mut)",
    "Redistribution mutuelle entre RIP et OSPF": "Mutual redistribution between RIP and OSPF",
    """
`mut_rip1` fait partie d'un ancien domaine RIP (son réseau `mut_lan1`, avec `mut_h1`) ; `mut_ospf1`
du domaine OSPF (`mut_lan2`, avec `mut_h2`). `mut_b` est à la frontière : RIP sur `eth0` (lien
`mut_lrb`), OSPF sur `eth1` (lien `mut_lbo`). Les deux protocoles fonctionnent, mais aucune route ne
passe d'un domaine à l'autre.

Sur `mut_b` uniquement, faites que **toutes les adresses** de chaque domaine soient joignables
depuis l'autre (sections @@ref:principle@@, @@ref:metrics@@ et @@ref:sources@@) :

- les routes RIP entrent dans OSPF en externes de **type 1**, métrique **{metric}** ;
- les routes OSPF entrent dans RIP avec la métrique d'amorçage **{seed}** ;
- le lien `mut_lrb` doit être connu dans OSPF et le lien `mut_lbo` dans RIP, avec les mêmes
  métriques, sans rien annoncer d'autre de `mut_b`.

Vérifiez les tables de `mut_rip1` (`show ip rip`, `ip route`) et de `mut_ospf1` (`show ip ospf
route`), puis les `ping` entre `mut_h1` et `mut_h2`.
""": """
`mut_rip1` belongs to an old RIP domain (its network `mut_lan1`, with `mut_h1`); `mut_ospf1` to
the OSPF domain (`mut_lan2`, with `mut_h2`). `mut_b` is at the border: RIP on `eth0` (link
`mut_lrb`), OSPF on `eth1` (link `mut_lbo`). Both protocols work, but no route goes from one
domain to the other.

On `mut_b` only, make **all the addresses** of each domain reachable from the other (sections
@@ref:principle@@, @@ref:metrics@@ and @@ref:sources@@):

- the RIP routes enter OSPF as external routes of **type 1**, metric **{metric}**;
- the OSPF routes enter RIP with the seed metric **{seed}**;
- the link `mut_lrb` must be known in OSPF and the link `mut_lbo` in RIP, with the same metrics,
  without advertising anything else of `mut_b`.

Check the tables of `mut_rip1` (`show ip rip`, `ip route`) and of `mut_ospf1` (`show ip ospf
route`), then the `ping`s between `mut_h1` and `mut_h2`.
""",
    """
**Indice 1.** La section @@ref:principle@@ dit sous quel protocole s'écrit chaque sens, la section
@@ref:metrics@@ donne les options de métrique et de type ; pour les deux liens, lisez la fin de la
section @@ref:sources@@. Les préfixes de `mut_lrb` et de `mut_lbo` sont dans le plan d'adressage de la
question « Organisation du TP ».
""": """
**Hint 1.** Section @@ref:principle@@ says under which protocol each direction is written, section
@@ref:metrics@@ gives the options for the metric and the type; for the two links, read the end of
section @@ref:sources@@. The prefixes of `mut_lrb` and `mut_lbo` are in the addressing plan of the
question "Organisation of the lab".
""",
    """
**Indice 2.**

- Vérifiez chaque sens à part. Sur `mut_b`, `show ip rip status` a une ligne `Redistributing:` pour le
  sens vers RIP, et `show ip rip` y marque `O(r)` les routes venues d'OSPF ; l'autre sens se lit sur
  `mut_ospf1`.
- Le lien `mut_lrb` se teste depuis `mut_h2` par un `ping` vers `mut_rip1` (`{r1}`) :
  `Destination Net Unreachable` veut dire que `mut_ospf1` n'a pas de route vers ce lien, même si
  `mut_h1` répond.
- Il faut quatre lignes `redistribute`, deux sous chaque protocole ; la métrique se répète sur chacune.
- RIP n'envoie ses routes que toutes les 10 s environ : attendez une mise à jour avant de lire
  `mut_rip1`.
""": """
**Hint 2.**

- Check each direction on its own. On `mut_b`, `show ip rip status` has a line `Redistributing:` for the
  direction towards RIP, and `show ip rip` marks there `O(r)` the routes that come from OSPF; the other
  direction is read on `mut_ospf1`.
- The link `mut_lrb` is tested from `mut_h2` with a `ping` to `mut_rip1` (`{r1}`):
  `Destination Net Unreachable` means that `mut_ospf1` has no route to this link, even if `mut_h1`
  answers.
- Four `redistribute` lines are needed, two under each protocol; the metric is repeated on each.
- RIP only sends its routes about every 10 s: wait for an update before you read `mut_rip1`.
""",
    """
**Indice 3.** Sur `mut_b`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`.
""": """
**Hint 3.** On `mut_b`, in `vtysh`, after `configure terminal`:

```
{conf}
```

Finish with `end` and `write`.
""",
    """
**Solution.**

{solution}

`redistribute rip` n'emporte pas `mut_lrb` : c'est un réseau connecté de `mut_b` (route `C`), pas
une route apprise par RIP ; de même `mut_lbo` n'est pas une route OSPF de `mut_b`. D'où les deux
`redistribute connected`, filtrés par une liste de préfixes chacun. `mut_rip1` voit `mut_lan2` à
{seen} ({seed} + 1) ; `mut_ospf1` voit `mut_lan1` en E1 à {cost} ({metric} + {dc}).

Évaluation : `mut_ospf_lan` (4 : LSA de `mut_lan1` par `mut_b`, type 1, métrique {metric}),
`mut_ospf_link` (2 : route OSPF de `mut_ospf1` vers `mut_lrb`), `mut_rip_lan` (4 : métrique {seen}
de `mut_lan2` sur `mut_rip1`), `mut_rip_link` (2 : route RIP de `mut_rip1` vers `mut_lbo`),
`mut_ping` (2 : `ping` dans les deux sens).
""": """
**Solution.**

{solution}

`redistribute rip` does not carry `mut_lrb`: it is a connected network of `mut_b` (`C` route), not
a route learned through RIP; likewise `mut_lbo` is not an OSPF route of `mut_b`. Hence the two
`redistribute connected`, each filtered by a prefix list. `mut_rip1` sees `mut_lan2` at {seen}
({seed} + 1); `mut_ospf1` sees `mut_lan1` as E1 at {cost} ({metric} + {dc}).

Evaluation: `mut_ospf_lan` (4: LSA of `mut_lan1` by `mut_b`, type 1, metric {metric}),
`mut_ospf_link` (2: OSPF route of `mut_ospf1` to `mut_lrb`), `mut_rip_lan` (4: metric {seen} of
`mut_lan2` on `mut_rip1`), `mut_rip_link` (2: RIP route of `mut_rip1` to `mut_lbo`), `mut_ping`
(2: `ping` in both directions).
""",
    "Observations sur le site mut": "Observations in the mut site",
    """
- métrique de `mut_lan2` dans `show ip rip` de `mut_rip1` : @@{rip_metric:[0-9]+}@@
- coût de la route de `mut_ospf1` vers `mut_lan1` dans `show ip ospf route` : @@{ospf_cost:[0-9]+}@@
- métrique d'amorçage par défaut de FRR pour une route redistribuée dans RIP : @@{seed_rip:[0-9]+}@@
  et dans OSPF : @@{seed_ospf:[0-9]+}@@
- `redistribute rip` n'annonce pas `mut_lrb` dans OSPF parce que :
  @@{connected:>c'est un réseau connecté de mut_b, pas une route apprise par RIP>>>connected|RIP n'annonce jamais les /30>>>mask|l'horizon partagé (split horizon) le bloque>>>split|OSPF refuse les routes de métrique 1>>>metric}@@
""": """
- metric of `mut_lan2` in `show ip rip` of `mut_rip1`: @@{rip_metric:[0-9]+}@@
- cost of the route of `mut_ospf1` to `mut_lan1` in `show ip ospf route`: @@{ospf_cost:[0-9]+}@@
- FRR's default seed metric for a route redistributed into RIP: @@{seed_rip:[0-9]+}@@
  and into OSPF: @@{seed_ospf:[0-9]+}@@
- `redistribute rip` does not advertise `mut_lrb` into OSPF because:
  @@{connected:>it is a connected network of mut_b, not a route learned through RIP>>>connected|RIP never advertises /30 networks>>>mask|split horizon blocks it>>>split|OSPF refuses routes with metric 1>>>metric}@@
""",
    """
**Indice 1.** Les deux premières valeurs se lisent dans les commandes que cite la question, une fois la
partie 2 faite. Les métriques par défaut sont dans le tableau de la section @@ref:metrics@@, et le choix
est expliqué à la fin de la section @@ref:sources@@.
""": """
**Hint 1.** The first two values are read in the commands the question names, once part 2 is done.
The default metrics are in the table of section @@ref:metrics@@, and the choice is explained at the end
of section @@ref:sources@@.
""",
    """
**Indice 2.**

- Lisez la métrique RIP sur `mut_rip1`, colonne `Metric`. Sur `mut_b`, la même route (`O(r)`) porte un
  autre nombre : ce n'est pas celui que reçoit le voisin.
- Le coût OSPF est le nombre entre crochets. S'il y en a deux, la route est encore de type 2 : le type
  demandé dans la partie 2 manque.
- Les métriques par défaut ne se voient plus chez les voisins si vous avez mis vos propres valeurs.
  Celle de RIP reste affichée sur `mut_b` par `show ip rip status`.
""": """
**Hint 2.**

- Read the RIP metric on `mut_rip1`, column `Metric`. On `mut_b`, the same route (`O(r)`) carries
  another number: it is not the one the neighbour receives.
- The OSPF cost is the number between square brackets. If there are two, the route is still of type 2:
  the type asked in part 2 is missing.
- The default metrics no longer show on the neighbours if you set your own values. That of RIP is still
  displayed on `mut_b` by `show ip rip status`.
""",
    """
**Indice 3.** Une commande par routeur, `mut_rip1`, `mut_ospf1` puis `mut_b`, dans le shell :

```
vtysh -c "show ip rip"
```

```
vtysh -c "show ip ospf route"
```

```
vtysh -c "show ip rip status"
```

- `mut_rip1` : ligne `{lan2}`, colonne `Metric`. Vérification : la métrique d'amorçage de la partie 2,
  plus ce qu'ajoute un routeur RIP qui reçoit une route (section @@ref:metrics@@).
- `mut_ospf1` : ligne `N E1 {lan1}`, entre crochets. Vérification : la métrique de la partie 2 plus le
  coût du lien.
- `mut_b` : ligne `Default redistribution metric`. Celle d'OSPF : ligne « OSPF » du tableau, deuxième
  colonne.
""": """
**Hint 3.** One command per router, `mut_rip1`, `mut_ospf1` then `mut_b`, in the shell:

```
vtysh -c "show ip rip"
```

```
vtysh -c "show ip ospf route"
```

```
vtysh -c "show ip rip status"
```

- `mut_rip1`: line `{lan2}`, column `Metric`. Check: the seed metric of part 2, plus what a RIP router
  adds when it receives a route (section @@ref:metrics@@).
- `mut_ospf1`: line `N E1 {lan1}`, between square brackets. Check: the metric of part 2 plus the cost of
  the link.
- `mut_b`: line `Default redistribution metric`. That of OSPF: line "OSPF" of the table, second column.
""",
    """
**Solution.** **{seen}** ; **{cost}** ; **{srip}** et **{sospf}** ; **un réseau connecté de mut_b**.

Évaluation : `mut_q_rip`, `mut_q_cost`, `mut_q_seed` (1 chacun ; les deux valeurs pour le dernier)
et, pour l'enseignant seulement (choix dans une liste), `mut_q_connected` (1).
""": """
**Solution.** **{seen}**; **{cost}**; **{srip}** and **{sospf}**; **a connected network of mut_b**.

Evaluation: `mut_q_rip`, `mut_q_cost`, `mut_q_seed` (1 each; both values for the last one) and,
for the instructor only (choice from a list), `mut_q_connected` (1).
""",
    "mut_lan1 dans OSPF en externe de type 1 avec sa métrique": "mut_lan1 in OSPF as external type 1 with its metric",
    "mut_lrb connu dans OSPF": "mut_lrb known in OSPF",
    "mut_lan2 dans RIP avec la métrique d'amorçage demandée": "mut_lan2 in RIP with the requested seed metric",
    "mut_lbo connu dans RIP": "mut_lbo known in RIP",
    "mut_h1 et mut_h2 se joignent": "mut_h1 and mut_h2 reach each other",
    "métrique RIP de mut_lan2": "RIP metric of mut_lan2",
    "coût OSPF de mut_lan1": "OSPF cost of mut_lan1",
    "métriques d'amorçage par défaut": "default seed metrics",
    "pourquoi mut_lrb manque": "why mut_lrb is missing",
    "Partie 3 — RIP et OSPF, deux points de redistribution (site dual)": "Part 3 — RIP and OSPF, two redistribution points (site dual)",
    "Deux points de redistribution : boucles, détours et étiquettes": "Two redistribution points: loops, detours and tags",
    """
Le domaine RIP (`dual_rip1` — `dual_rip2` — `dual_rip3`, et derrière `dual_rip3` le réseau
`dual_lan3` `{lan3}` avec `dual_h1`) est raccordé au domaine OSPF (`dual_ospf1`, le réseau `dual_lano`
`{lano}` avec `dual_h2`) par **deux** points de redistribution, `dual_b1` et `dual_b2`, voisins RIP de
`dual_rip1` et voisins OSPF de `dual_ospf1`.

- `dual_b1` redistribue déjà dans les deux sens, sans aucun filtre (`redistribute rip` sous
  `router ospf`, `redistribute ospf` sous `router rip`) ;
- `dual_b2` fait tourner RIP et OSPF mais ne redistribue rien ;
- deux routes de test simulent des routes qui ont **déjà franchi la frontière** par un autre
  chemin : `dual_tagr` (`{tagr}`), une route du domaine OSPF qui porte l'étiquette **{trip}** comme si
  elle venait de RIP, et `dual_tago` (`{tago}`), une route du domaine RIP qui porte l'étiquette
  **{tospf}** comme si elle venait d'OSPF.

1. Regardez la route de `dual_b2` vers `dual_lan3` (`show ip route {lan3}`) : par où passe-t-elle,
   et pourquoi (section @@ref:rib@@) ?
2. Pour la redondance, ajoutez sur `dual_b2` la même redistribution que sur `dual_b1`. Lancez
   `traceroute -n {h1}` depuis `dual_h2`, regardez la route de `dual_rip1` vers `dual_lan3` : que
   se passe-t-il (section @@ref:multipoint@@) ?
3. Corrigez sur `dual_b1` **et** `dual_b2` :
   - toute route qui passe de RIP à OSPF reçoit l'étiquette **{trip}**, toute route qui passe
     d'OSPF à RIP l'étiquette **{tospf}** ;
   - une route marquée {tospf} ne passe jamais de RIP à OSPF, une route marquée {trip} jamais
     d'OSPF à RIP ;
   - `dual_b1` et `dual_b2` joignent les réseaux du domaine RIP **par RIP**, directement par
     `dual_rip1` (vérifiez avec `show ip route` que votre réglage s'applique bien aux routes déjà
     en place : section @@ref:rib@@) ;
   - les deux points redistribuent les réseaux RIP dans OSPF (redondance) ; gardez les métriques par
     défaut.
""": """
The RIP domain (`dual_rip1` — `dual_rip2` — `dual_rip3`, and behind `dual_rip3` the network
`dual_lan3` `{lan3}` with `dual_h1`) is connected to the OSPF domain (`dual_ospf1`, the network
`dual_lano` `{lano}` with `dual_h2`) by **two** redistribution points, `dual_b1` and `dual_b2`, RIP
neighbours of `dual_rip1` and OSPF neighbours of `dual_ospf1`.

- `dual_b1` already redistributes in both directions, without any filter (`redistribute rip` under
  `router ospf`, `redistribute ospf` under `router rip`);
- `dual_b2` runs RIP and OSPF but redistributes nothing;
- two test routes simulate routes that have **already crossed the border** by another path:
  `dual_tagr` (`{tagr}`), a route of the OSPF domain that carries the tag **{trip}** as if it came
  from RIP, and `dual_tago` (`{tago}`), a route of the RIP domain that carries the tag **{tospf}**
  as if it came from OSPF.

1. Look at the route of `dual_b2` to `dual_lan3` (`show ip route {lan3}`): which way does it go,
   and why (section @@ref:rib@@)?
2. For redundancy, add on `dual_b2` the same redistribution as on `dual_b1`. Run
   `traceroute -n {h1}` from `dual_h2` and look at the route of `dual_rip1` to `dual_lan3`: what
   happens (section @@ref:multipoint@@)?
3. Fix on `dual_b1` **and** `dual_b2`:
   - every route that goes from RIP to OSPF receives the tag **{trip}**, every route that goes
     from OSPF to RIP the tag **{tospf}**;
   - a route tagged {tospf} never goes from RIP to OSPF, a route tagged {trip} never from OSPF to
     RIP;
   - `dual_b1` and `dual_b2` reach the networks of the RIP domain **through RIP**, directly via
     `dual_rip1` (check with `show ip route` that your setting really applies to the routes
     already in place: section @@ref:rib@@);
   - both points redistribute the RIP networks into OSPF (redundancy); keep the default metrics.
""",
    """
**Indice 1.** Les trois problèmes et leurs remèdes sont dans la section @@ref:multipoint@@. Les actions
`match tag` et `set tag` sont dans la section @@ref:policy@@, avec l'exemple d'une route-map à deux
entrées ; la distance des routes externes et la commande qui la fait appliquer, dans la section
@@ref:rib@@.
""": """
**Hint 1.** The three problems and their remedies are in section @@ref:multipoint@@. The actions
`match tag` and `set tag` are in section @@ref:policy@@, with the example of a route-map with two
entries; the distance of the external routes and the command that makes it apply, in section
@@ref:rib@@.
""",
    """
**Indice 2.**

- Une route-map par sens, de deux entrées : `deny` avec le `match tag`, **puis** `permit` avec le
  `set tag`. Un `deny` seul, ou dont le `match` manque, refuse tout.
- Sur `dual_ospf1`, `show ip ospf database external {lan3_id}` doit donner **deux** annonces, une par
  point (`Advertising Router`), avec la même `External Route Tag` ; sur `dual_rip1`, voyez la colonne
  `Tag` de `show ip rip`.
- Les étiquettes ne suffisent pas : `show ip route {lan3}` sur `dual_b2` donne encore
  `Known via "ospf"`. Donnez aux routes externes d'OSPF une distance supérieure à celle de la route RIP,
  puis relancez OSPF (`clear ip ospf process`).
- Laissez une dizaine de secondes entre les route-maps et cette relance : sinon une annonce d'avant peut
  rester avec `External Route Tag: 0`. S'il en reste une, relancez OSPF sur le point qui l'annonce. Une
  route RIP d'avant la correction ne quitte `dual_rip1` qu'au bout d'une minute (`timers basic`).
""": """
**Hint 2.**

- One route-map per direction, with two entries: `deny` with the `match tag`, **then** `permit` with the
  `set tag`. A `deny` alone, or without its `match`, refuses everything.
- On `dual_ospf1`, `show ip ospf database external {lan3_id}` must give **two** advertisements, one per
  point (`Advertising Router`), with the same `External Route Tag`; on `dual_rip1`, see the column `Tag`
  of `show ip rip`.
- The tags are not enough: `show ip route {lan3}` on `dual_b2` still gives `Known via "ospf"`. Give the
  external routes of OSPF a distance greater than that of the RIP route, then restart OSPF
  (`clear ip ospf process`).
- Leave about ten seconds between the route-maps and this restart: otherwise an earlier advertisement
  may stay with `External Route Tag: 0`. If one is left, restart OSPF on the point that advertises it. A
  RIP route from before the correction only leaves `dual_rip1` after one minute (`timers basic`).
""",
    """
**Indice 3.** Sur `dual_b1` **et** sur `dual_b2`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`. Attendez dix secondes, puis, dans le shell de chacun des deux :

```
vtysh -c "clear ip ospf process"
```

Attendez une minute avant d'évaluer.
""": """
**Hint 3.** On `dual_b1` **and** on `dual_b2`, in `vtysh`, after `configure terminal`:

```
{conf}
```

Finish with `end` and `write`. Wait ten seconds, then, in the shell of each of the two:

```
vtysh -c "clear ip ospf process"
```

Wait one minute before you evaluate.
""",
    """
**Solution.** Au départ, `dual_b2` connaît `{lan3}` par RIP (distance {drip}) et par OSPF, en
route externe venue de `dual_b1` (distance {dospf}) : il choisit OSPF et passe par `dual_ospf1`
(`{nh}`), puis `dual_b1`. Avec la redistribution naïve sur `dual_b2`, cette route OSPF (et non RIP)
part dans RIP avec la métrique d'amorçage 1 : `dual_rip1` la reçoit à 2, mieux que les 3 du vrai
chemin par `dual_rip2`. `dual_rip1` envoie alors les paquets vers `{lan3}` à `dual_b2`, qui les
envoie par OSPF à `dual_b1`, qui les rend à `dual_rip1` : boucle (`traceroute` répète
`dual_rip1`, `dual_b2`, `dual_ospf1`, `dual_b1`) jusqu'à l'expiration du TTL.

Sur `dual_b1` et `dual_b2` :

{solution}

Les étiquettes empêchent une route de repasser la frontière en sens inverse (les routes de test le
vérifient) ; la distance {dext} des routes externes d'OSPF, au-dessus de RIP ({drip}), fait choisir à
chaque point la route RIP vers les réseaux RIP, une fois les routes réinstallées par `clear ip ospf
process` (sans lui, `dual_b2` garde sa route OSPF de distance {dospf}). Autre solution acceptée : abaisser sous {dospf} la
distance des seules routes RIP natives (`distance 100 0.0.0.0/0 LISTE` sous `router rip`, avec une
`access-list`).

Évaluation : `dual_redundant` (4 : `dual_ospf1` voit des LSA de `{lan3}` venant de `dual_b1` **et**
de `dual_b2`), `dual_tag_rip` (3 : ces deux LSA portent l'étiquette {trip}), `dual_tag_ospf` (3 :
la route RIP de `dual_rip1` vers `{lano}` porte l'étiquette {tospf}), `dual_paths` (4 : `dual_b1` et
`dual_b2` routent `{lan3}` par RIP via `dual_rip1` ; compté si `dual_redundant` l'est : juste après le
démarrage, avant qu'OSPF converge, `dual_b2` n'a que sa route RIP), `dual_no_return_rip` (2 : `dual_rip1` n'a pas de
route vers `dual_tagr` ; compté si `dual_tag_ospf` l'est), `dual_no_return_ospf` (2 : aucun LSA de
`dual_b1` ou `dual_b2` pour `dual_tago` ; compté si `dual_tag_rip` l'est), `dual_ping` (2 : `ping`
entre `dual_h1` et `dual_h2`, compté si `dual_redundant` l'est : il marche déjà au départ).
""": """
**Solution.** At the start, `dual_b2` knows `{lan3}` through RIP (distance {drip}) and through
OSPF, as an external route coming from `dual_b1` (distance {dospf}): it chooses OSPF and goes via
`dual_ospf1` (`{nh}`), then `dual_b1`. With the naive redistribution on `dual_b2`, this OSPF (not
RIP) route goes into RIP with the seed metric 1: `dual_rip1` receives it at 2, better than the 3
of the real path via `dual_rip2`. `dual_rip1` then sends the packets for `{lan3}` to `dual_b2`,
which sends them through OSPF to `dual_b1`, which hands them back to `dual_rip1`: a loop
(`traceroute` repeats `dual_rip1`, `dual_b2`, `dual_ospf1`, `dual_b1`) until the TTL expires.

On `dual_b1` and `dual_b2`:

{solution}

The tags prevent a route from crossing the border back in the opposite direction (the test routes
check it); the distance {dext} of the OSPF external routes, above RIP ({drip}), makes each point
choose the RIP route to the RIP networks, once the routes have been reinstalled by `clear ip ospf
process` (without it, `dual_b2` keeps its OSPF route with distance {dospf}). Another accepted
solution: lowering below {dospf} the distance of the native RIP routes only (`distance 100
0.0.0.0/0 LIST` under `router rip`, with an `access-list`).

Evaluation: `dual_redundant` (4: `dual_ospf1` sees LSAs of `{lan3}` coming from `dual_b1` **and**
from `dual_b2`), `dual_tag_rip` (3: these two LSAs carry the tag {trip}), `dual_tag_ospf` (3: the
RIP route of `dual_rip1` to `{lano}` carries the tag {tospf}), `dual_paths` (4: `dual_b1` and
`dual_b2` route `{lan3}` through RIP via `dual_rip1`; counted if `dual_redundant` is: just after
the start, before OSPF converges, `dual_b2` only has its RIP route), `dual_no_return_rip` (2:
`dual_rip1` has no route to `dual_tagr`; counted if `dual_tag_ospf` is), `dual_no_return_ospf` (2:
no LSA of `dual_b1` or `dual_b2` for `dual_tago`; counted if `dual_tag_rip` is), `dual_ping` (2:
`ping` between `dual_h1` and `dual_h2`, counted if `dual_redundant` is: it already works at the
start).
""",
    "Observations sur le site dual": "Observations in the dual site",
    """
- avant toute modification, prochain saut de la route de `dual_b2` vers `dual_lan3` : @@{nexthop:[0-9.]+}@@
- distance administrative de cette route : @@{dist_chosen:[0-9]+}@@ et de la route RIP écartée :
  @@{dist_rip:[0-9]+}@@
- avec la même redistribution, sans filtre, sur `dual_b1` et `dual_b2`, un `ping` de `dual_h2` vers
  `dual_h1` :
  @@{loop:>tourne en boucle entre dual_rip1, dual_b2, dual_ospf1 et dual_b1>>>loop|fonctionne, par le chemin le plus court>>>ok|échoue sur dual_rip3, qui n'a pas de route de retour>>>noroute|est refusé par dual_b2>>>filter}@@
- les étiquettes servent à :
  @@{tags:>empêcher une route redistribuée de revenir dans son domaine d'origine par l'autre point>>>return|choisir la métrique d'amorçage>>>metric|accélérer la convergence de RIP>>>speed|authentifier les annonces>>>auth}@@
""": """
- before any change, next hop of the route of `dual_b2` to `dual_lan3`: @@{nexthop:[0-9.]+}@@
- administrative distance of this route: @@{dist_chosen:[0-9]+}@@ and of the discarded RIP route:
  @@{dist_rip:[0-9]+}@@
- with the same redistribution, without a filter, on `dual_b1` and `dual_b2`, a `ping` from
  `dual_h2` to `dual_h1`:
  @@{loop:>loops between dual_rip1, dual_b2, dual_ospf1 and dual_b1>>>loop|works, by the shortest path>>>ok|fails on dual_rip3, which has no route back>>>noroute|is refused by dual_b2>>>filter}@@
- the tags are used to:
  @@{tags:>prevent a redistributed route from coming back into its original domain through the other point>>>return|choose the seed metric>>>metric|speed up the convergence of RIP>>>speed|authenticate the advertisements>>>auth}@@
""",
    """
**Indice 1.** Le prochain saut et les deux distances sont dans `show ip route {lan3}`, sur `dual_b2`.
Le résultat du `ping` s'observe à l'étape 2 de la partie 3. Les deux choix sont traités dans la section
@@ref:multipoint@@.
""": """
**Hint 1.** The next hop and the two distances are in `show ip route {lan3}`, on `dual_b2`. The
result of the `ping` is observed at step 2 of part 3. The two choices are covered in section
@@ref:multipoint@@.
""",
    """
**Indice 2.**

- `show ip route {lan3}` donne un bloc `Routing entry` par source : la route choisie porte `best`,
  l'autre est la route écartée. Chaque bloc a sa `distance`.
- Vous avez déjà corrigé la partie 3 ? Une fois les routes revenues, les deux blocs sont toujours là,
  celui d'OSPF sans `best` : son prochain saut n'a pas changé, mais sa distance est celle que vous avez
  réglée. La distance de départ est dans le tableau de la section @@ref:rib@@.
- Un `ping` qui échoue ne dit pas où : lancez aussi `traceroute -n` et regardez si les adresses se
  répètent.
""": """
**Hint 2.**

- `show ip route {lan3}` gives one `Routing entry` block per source: the chosen route carries `best`,
  the other one is the discarded route. Each block has its `distance`.
- Have you already corrected part 3? Once the routes are back, the two blocks are still there, that of
  OSPF without `best`: its next hop has not changed, but its distance is the one you set. The distance
  at the start is in the table of section @@ref:rib@@.
- A `ping` that fails does not say where: also run `traceroute -n` and see whether the addresses repeat.
""",
    """
**Indice 3.** Sur `dual_b2` :

```
vtysh -c "show ip route {lan3}"
```

Dans le bloc `Known via "ospf"`, le prochain saut est l'adresse qui précède `via` ; relevez la
`distance` de ce bloc et celle du bloc `Known via "rip"`. Puis, avec la même redistribution sans filtre
sur les deux points, sur `dual_h2` :

```
ping -c 3 {h1}
traceroute -n -m 12 {h1}
```

Cherchez à quelle machine appartient chaque adresse affichée (plan d'adressage de la question
« Organisation du TP »).
""": """
**Hint 3.** On `dual_b2`:

```
vtysh -c "show ip route {lan3}"
```

In the block `Known via "ospf"`, the next hop is the address before `via`; note the `distance` of this
block and that of the block `Known via "rip"`. Then, with the same redistribution without a filter on
both points, on `dual_h2`:

```
ping -c 3 {h1}
traceroute -n -m 12 {h1}
```

Find to which machine each address displayed belongs (addressing plan of the question "Organisation of
the lab").
""",
    """
**Solution.** **{nh}** (`dual_ospf1`) ; **{dospf}** et **{drip}** ; **une boucle** ; **empêcher le
retour d'une route dans son domaine d'origine**.

Évaluation : `dual_q_nexthop`, `dual_q_distances` (1 chacun ; les deux valeurs pour le second) et,
pour l'enseignant seulement (choix dans une liste), `dual_q_loop`, `dual_q_tags` (1 chacun).
""": """
**Solution.** **{nh}** (`dual_ospf1`); **{dospf}** and **{drip}**; **a loop**; **preventing a
route from coming back into its original domain**.

Evaluation: `dual_q_nexthop`, `dual_q_distances` (1 each; both values for the second one) and, for
the instructor only (choice from a list), `dual_q_loop`, `dual_q_tags` (1 each).
""",
    "les réseaux RIP redistribués par les deux points": "the RIP networks redistributed by both points",
    "étiquette des routes passées de RIP à OSPF": "tag of the routes passed from RIP to OSPF",
    "étiquette des routes passées d'OSPF à RIP": "tag of the routes passed from OSPF to RIP",
    "les deux points joignent dual_lan3 par RIP": "both points reach dual_lan3 through RIP",
    "une route marquée comme venue de RIP ne retourne pas dans RIP": "a route tagged as coming from RIP does not go back into RIP",
    "une route marquée comme venue d'OSPF ne retourne pas dans OSPF": "a route tagged as coming from OSPF does not go back into OSPF",
    "dual_h1 et dual_h2 se joignent": "dual_h1 and dual_h2 reach each other",
    "prochain saut de dual_b2 au départ": "next hop of dual_b2 at the start",
    "distances des deux routes": "distances of the two routes",
    "effet de la redistribution naïve": "effect of the naive redistribution",
    "rôle des étiquettes": "role of the tags",
    "Partie 4 — OSPF et BGP (site edge)": "Part 4 — OSPF and BGP (site edge)",
    "Entre OSPF et BGP": "Between OSPF and BGP",
    """
L'entreprise (AS {asn}) a un domaine OSPF : `edge_ospf1` porte ses réseaux publics `edge_lan1`
`{lan1}` (avec `edge_h1`) et `edge_lan2` `{lan2}`, tous deux dans le bloc `{company}`. `edge_b` la relie
en eBGP à son opérateur `edge_isp` (AS {isp_as}), par le lien `edge_lisp`. La session est établie ; les
route-maps `ISP-IN` et `TO-ISP` de `edge_b`, exigées par la RFC 8212, laissent tout passer : le
filtrage vous revient. L'opérateur envoie une route par défaut, le préfixe d'un partenaire
`{partner}` (adresse `partner`, `{partner_host}`) et d'autres préfixes d'Internet.

Sur `edge_b` uniquement (section @@ref:bgp@@) :

1. annoncez à l'opérateur les réseaux de l'entreprise **en redistribuant OSPF dans BGP**, filtré :
   les préfixes du bloc `{company}` et rien d'autre (ni `edge_l12`, ni `edge_lisp`) ;
2. donnez à OSPF la route par défaut apprise de l'opérateur ;
3. redistribuez dans OSPF **le seul préfixe du partenaire**, en externe de type 1 de métrique
   **{metric}** ; aucune autre route BGP.

Vérifiez sur `edge_b` (`show bgp ipv4 unicast`, `show bgp ipv4 unicast neighbors {peer}
advertised-routes`) et sur `edge_ospf1` (`show ip ospf route`), puis `ping` de `edge_h1` vers
`edge_inet` et vers `partner`.
""": """
The company (AS {asn}) has an OSPF domain: `edge_ospf1` carries its public networks `edge_lan1`
`{lan1}` (with `edge_h1`) and `edge_lan2` `{lan2}`, both in the block `{company}`. `edge_b` connects
it in eBGP to its operator `edge_isp` (AS {isp_as}), through the link `edge_lisp`. The session is
established; the route-maps `ISP-IN` and `TO-ISP` of `edge_b`, required by RFC 8212, let everything
through: the filtering is up to you. The operator sends a default route, the prefix of a partner
`{partner}` (address `partner`, `{partner_host}`) and other Internet prefixes.

On `edge_b` only (section @@ref:bgp@@):

1. announce the networks of the company to the operator **by redistributing OSPF into BGP**,
   filtered: the prefixes of the block `{company}` and nothing else (neither `edge_l12` nor
   `edge_lisp`);
2. give OSPF the default route learned from the operator;
3. redistribute into OSPF **only the prefix of the partner**, as an external route of type 1 with
   metric **{metric}**; no other BGP route.

Check on `edge_b` (`show bgp ipv4 unicast`, `show bgp ipv4 unicast neighbors {peer}
advertised-routes`) and on `edge_ospf1` (`show ip ospf route`), then `ping` from `edge_h1` to
`edge_inet` and to `partner`.
""",
    """
**Indice 1.** Les deux sens et leurs pièges sont dans la section @@ref:bgp@@, les listes de préfixes et
les route-maps dans la section @@ref:policy@@, `default-information originate` dans la section
@@ref:default@@. L'exemple de la section @@ref:rib@@ montre où s'ouvre `address-family ipv4 unicast`.
""": """
**Hint 1.** The two directions and their pitfalls are in section @@ref:bgp@@, the prefix lists and
the route-maps in section @@ref:policy@@, `default-information originate` in section @@ref:default@@.
The example of section @@ref:rib@@ shows where `address-family ipv4 unicast` is opened.
""",
    """
**Indice 2.**

- Dans `advertised-routes`, ne regardez que les lignes **sans** `{isp_as}` dans le chemin : les autres
  sont les préfixes de l'opérateur, qu'il ignore quand ils lui reviennent. Il doit rester deux /24 et
  rien d'autre.
- S'il n'en reste aucune alors que la route-map est en place, relisez ce qu'une règle de liste de
  préfixes laisse passer (section @@ref:policy@@) : le bloc de l'entreprise est un /23.
- `redistribute bgp` n'apporte pas la route par défaut : tant qu'elle manque, `ping edge_inet` depuis
  `edge_h1` répond `Destination Net Unreachable`, même si `partner` répond.
- Réglez la métrique et le type du préfixe du partenaire dans sa route-map, et ne réglez aucune métrique
  vers BGP : l'évaluation attend celle que donne la redistribution.
""": """
**Hint 2.**

- In `advertised-routes`, look only at the lines **without** `{isp_as}` in the path: the others are the
  prefixes of the operator, which it ignores when they come back to it. Two /24 must be left and nothing
  else.
- If none is left although the route-map is in place, read again what a rule of a prefix list lets
  through (section @@ref:policy@@): the block of the company is a /23.
- `redistribute bgp` does not bring the default route: as long as it is missing, `ping edge_inet` from
  `edge_h1` answers `Destination Net Unreachable`, even if `partner` answers.
- Set the metric and the type of the partner's prefix in its route-map, and set no metric towards BGP:
  the evaluation expects the one the redistribution gives.
""",
    """
**Indice 3.** Sur `edge_b`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`.
""": """
**Hint 3.** On `edge_b`, in `vtysh`, after `configure terminal`:

```
{conf}
```

Finish with `end` and `write`.
""",
    """
**Solution.**

{solution}

L'opérateur reçoit `{lan1}` et `{lan2}` avec l'origine *incomplete* (`?`, redistribution) et le MED
{med} : la métrique OSPF des deux réseaux sur `edge_b` (lien `edge_l12` {dc} + réseau passif {dc}).
`default-information originate` (sans `always`) suit la route par défaut reçue de l'opérateur.
`redistribute bgp` sans filtre ferait entrer dans OSPF tous les préfixes de l'opérateur.

Évaluation (table BGP de `edge_isp`, LSA externes vus par `edge_ospf1`) : `edge_export` (4 : les
deux réseaux reçus de l'AS {asn}), `edge_export_only` (2 : rien d'autre de l'AS {asn} ; compté si
`edge_export` l'est), `edge_origin_med` (2 : origine *incomplete*, MED {med}), `edge_default` (3 :
route par défaut de `edge_ospf1` par `edge_b`), `edge_partner` (3 : LSA du préfixe partenaire,
type 1, métrique {metric}), `edge_partner_only` (2 : aucun autre préfixe de l'opérateur dans OSPF ;
compté si `edge_partner` l'est), `edge_ping` (2 : `edge_h1` joint `edge_inet` et `partner`).
""": """
**Solution.**

{solution}

The operator receives `{lan1}` and `{lan2}` with the origin *incomplete* (`?`, redistribution) and
the MED {med}: the OSPF metric of the two networks on `edge_b` (link `edge_l12` {dc} + passive
network {dc}). `default-information originate` (without `always`) follows the default route
received from the operator. `redistribute bgp` without a filter would bring all the operator's
prefixes into OSPF.

Evaluation (BGP table of `edge_isp`, external LSAs seen by `edge_ospf1`): `edge_export` (4: the two
networks received from AS {asn}), `edge_export_only` (2: nothing else from AS {asn}; counted if
`edge_export` is), `edge_origin_med` (2: origin *incomplete*, MED {med}), `edge_default` (3:
default route of `edge_ospf1` via `edge_b`), `edge_partner` (3: LSA of the partner prefix, type 1,
metric {metric}), `edge_partner_only` (2: no other prefix of the operator in OSPF; counted if
`edge_partner` is), `edge_ping` (2: `edge_h1` reaches `edge_inet` and `partner`).
""",
    "Observations sur le site edge": "Observations in the edge site",
    """
- code d'origine BGP (`i`, `e` ou `?`) des réseaux de l'entreprise reçus par l'opérateur : @@{origin:[a-zA-Z?]+}@@
- MED de `edge_lan1` (colonne *Metric* de `show bgp ipv4 unicast` sur `edge_b`) : @@{med:[0-9]+}@@
- on ne redistribue jamais toute la table BGP d'Internet dans OSPF parce que :
  @@{table:>des centaines de milliers de routes satureraient la base et les calculs de chaque routeur OSPF>>>size|BGP l'interdit techniquement>>>forbidden|OSPF n'accepte que 100 routes externes>>>limit|les routes BGP n'ont pas de métrique>>>metric}@@
- `network` et `redistribute` dans BGP diffèrent par :
  @@{network:>l'origine (i pour network, ? pour redistribute) et ce qui est annoncé (un préfixe choisi ou toute une source)>>>origin|rien, ce sont deux syntaxes de la même commande>>>same|network ne fonctionne qu'en iBGP>>>ibgp|redistribute n'est possible que depuis OSPF>>>ospf}@@
""": """
- BGP origin code (`i`, `e` or `?`) of the company's networks received by the operator: @@{origin:[a-zA-Z?]+}@@
- MED of `edge_lan1` (*Metric* column of `show bgp ipv4 unicast` on `edge_b`): @@{med:[0-9]+}@@
- the whole BGP table of the Internet is never redistributed into OSPF because:
  @@{table:>hundreds of thousands of routes would overload the database and the computations of every OSPF router>>>size|BGP technically forbids it>>>forbidden|OSPF only accepts 100 external routes>>>limit|BGP routes have no metric>>>metric}@@
- `network` and `redistribute` in BGP differ in:
  @@{network:>the origin (i for network, ? for redistribute) and what is announced (a chosen prefix or a whole source)>>>origin|nothing, they are two syntaxes of the same command>>>same|network only works in iBGP>>>ibgp|redistribute is only possible from OSPF>>>ospf}@@
""",
    """
**Indice 1.** L'opérateur n'a pas de terminal : le code d'origine et le MED se lisent sur `edge_b`,
dans `show bgp ipv4 unicast`, aux lignes des réseaux de l'entreprise. Les deux choix sont expliqués dans
la section @@ref:bgp@@.
""": """
**Hint 1.** The operator has no terminal: the origin code and the MED are read on `edge_b`, in
`show bgp ipv4 unicast`, on the lines of the company's networks. The two choices are explained in
section @@ref:bgp@@.
""",
    """
**Indice 2.**

- Lisez ces lignes une fois la redistribution de la partie 4 en place : avant elle, la table ne contient
  que les préfixes de l'opérateur.
- Le code d'origine est le **dernier** caractère de la ligne, après le chemin d'AS ; sa légende est
  au-dessus du tableau (`Origin codes:`). Les signes du début de la ligne (`*`, `>`) sont l'état de la
  route.
- Pour vérifier le MED, comparez-le à la métrique de la même route dans `show ip route` sur `edge_b` :
  la section @@ref:metrics@@ dit comment l'une donne l'autre.
""": """
**Hint 2.**

- Read these lines once the redistribution of part 4 is in place: before it, the table only holds the
  prefixes of the operator.
- The origin code is the **last** character of the line, after the AS path; its legend is above the
  table (`Origin codes:`). The signs at the beginning of the line (`*`, `>`) are the state of the route.
- To check the MED, compare it with the metric of the same route in `show ip route` on `edge_b`: section
  @@ref:metrics@@ says how the one gives the other.
""",
    """
**Indice 3.** Sur `edge_b`, dans `vtysh` :

```
show bgp ipv4 unicast
show ip route {lan1}
```

À la ligne `{lan1}` de la première commande, le MED est sous `Metric` et le code d'origine est le
caractère isolé en fin de ligne (le chemin d'AS est vide). La seconde affiche `metric`, à comparer au
MED. Pour les deux choix, relisez les deux premiers points de la section @@ref:bgp@@.
""": """
**Hint 3.** On `edge_b`, in `vtysh`:

```
show bgp ipv4 unicast
show ip route {lan1}
```

On the line `{lan1}` of the first command, the MED is under `Metric` and the origin code is the
character alone at the end of the line (the AS path is empty). The second one displays `metric`, to be
compared with the MED. For the two choices, read again the first two points of section @@ref:bgp@@.
""",
    """
**Solution.** **?** (*incomplete*) ; **{med}** ; **la taille de la table** ; **l'origine et ce qui
est annoncé**.

Évaluation : `edge_q_origin`, `edge_q_med` (1 chacun) et, pour l'enseignant seulement (choix dans
une liste), `edge_q_table`, `edge_q_network` (1 chacun).
""": """
**Solution.** **?** (*incomplete*); **{med}**; **the size of the table**; **the origin and what is
announced**.

Evaluation: `edge_q_origin`, `edge_q_med` (1 each) and, for the instructor only (choice from a
list), `edge_q_table`, `edge_q_network` (1 each).
""",
    "les réseaux de l'entreprise reçus par l'opérateur": "the company's networks received by the operator",
    "rien d'autre envoyé à l'opérateur": "nothing else sent to the operator",
    "origine incomplete et MED": "origin incomplete and MED",
    "route par défaut dans OSPF": "default route in OSPF",
    "préfixe partenaire en externe de type 1 avec sa métrique": "partner prefix as external type 1 with its metric",
    "aucune autre route BGP dans OSPF": "no other BGP route in OSPF",
    "edge_h1 joint edge_inet et partner": "edge_h1 reaches edge_inet and partner",
    "origine des routes redistribuées": "origin of the redistributed routes",
    "MED": "MED",
    "pourquoi pas toute la table BGP": "why not the whole BGP table",
    "network et redistribute": "network and redistribute",
    "Partie 5 — dépannage (site fix)": "Part 5 — troubleshooting (site fix)",
    "Dépannage d'une redistribution": "Troubleshooting a redistribution",
    """
Le site `fix` ressemble au site `mut` : `fix_rip1` dans le domaine RIP (`fix_lan1` avec `fix_h1`),
`fix_b` à la frontière, `fix_ospf1` dans le domaine OSPF (`fix_lan2` avec `fix_h2`), et des serveurs,
`fix_srv` `{srv}`, derrière la passerelle `fix_gw` de `fix_b`. Un administrateur a configuré la
redistribution de `fix_b`, mais presque rien ne marche. Ce qui est attendu :

- les réseaux du domaine RIP (le bloc `{block}`) sont annoncés dans OSPF, ceux d'OSPF dans RIP ;
- les serveurs `fix_srv` sont annoncés dans OSPF, par une route statique de FRR vers `fix_gw`
  (`{gw}`) ;
- le poste de supervision `fix_h2` joint `fix_h1` et **toutes les adresses** de `fix_rip1`.

Trouvez et corrigez les **quatre pannes** de `fix_b`, en corrigeant sa configuration plutôt qu'en la
réécrivant (configuration : `show running-config` ; symptômes : `show ip rip` sur `fix_rip1`, `show ip
ospf route` sur `fix_ospf1`, `show ip route` sur `fix_b`, `show route-map`, `show ip prefix-list` ;
section @@ref:diagnostic@@).
""": """
The `fix` site looks like the `mut` site: `fix_rip1` in the RIP domain (`fix_lan1` with `fix_h1`),
`fix_b` at the border, `fix_ospf1` in the OSPF domain (`fix_lan2` with `fix_h2`), and servers,
`fix_srv` `{srv}`, behind the gateway `fix_gw` of `fix_b`. An administrator has configured the
redistribution of `fix_b`, but almost nothing works. What is expected:

- the networks of the RIP domain (the block `{block}`) are advertised into OSPF, those of OSPF into
  RIP;
- the servers `fix_srv` are advertised into OSPF, through an FRR static route to `fix_gw`
  (`{gw}`);
- the monitoring host `fix_h2` reaches `fix_h1` and **all the addresses** of `fix_rip1`.

Find and fix the **four faults** of `fix_b`, by correcting its configuration rather than rewriting
it (configuration: `show running-config`; symptoms: `show ip rip` on `fix_rip1`, `show ip ospf
route` on `fix_ospf1`, `show ip route` on `fix_b`, `show route-map`, `show ip prefix-list`;
section @@ref:diagnostic@@).
""",
    """
**Indice 1.** Le tableau de la section @@ref:diagnostic@@ part des symptômes. Comparez ensuite la
configuration de `fix_b` à ce qui est attendu, ligne par ligne, avec les sections @@ref:metrics@@,
@@ref:policy@@ et @@ref:sources@@ : une panne dans chacune, et une chose qui manque.
""": """
**Hint 1.** The table of section @@ref:diagnostic@@ starts from the symptoms. Then compare the
configuration of `fix_b` with what is expected, line by line, with sections @@ref:metrics@@,
@@ref:policy@@ and @@ref:sources@@: one fault in each, and one thing that is missing.
""",
    """
**Indice 2.**

- **OSPF vers RIP** : `fix_b` redistribue bien `fix_lan2` (`O(r)` dans son `show ip rip`), mais
  `fix_rip1` ne retient pas la route. Regardez l'option de la ligne `redistribute` sous `router rip`.
- **RIP vers OSPF** : dans `show route-map` sur `fix_b`, bloc `OSPF:`, la route-map a été appelée mais
  son entrée `sequence 10` reste à `Invoked 0` : aucune route RIP ne satisfait son `match`.
- **`fix_srv`** : la route statique est dans la configuration, mais pas dans `show ip route static`.
  Comparez chaque élément de sa ligne à l'énoncé et au plan d'adressage.
- **La quatrième** ne se voit qu'une fois les autres corrigées : `fix_h2` joint `fix_h1`, mais un `ping`
  vers `{r1}` répond `Destination Net Unreachable`.
""": """
**Hint 2.**

- **OSPF to RIP**: `fix_b` does redistribute `fix_lan2` (`O(r)` in its `show ip rip`), but `fix_rip1`
  does not keep the route. Look at the option of the `redistribute` line under `router rip`.
- **RIP to OSPF**: in `show route-map` on `fix_b`, block `OSPF:`, the route-map has been called but its
  entry `sequence 10` stays at `Invoked 0`: no RIP route satisfies its `match`.
- **`fix_srv`**: the static route is in the configuration, but not in `show ip route static`. Compare
  each element of its line with the task and with the addressing plan.
- **The fourth one** only shows once the others are corrected: `fix_h2` reaches `fix_h1`, but a `ping`
  to `{r1}` answers `Destination Net Unreachable`.
""",
    """
**Indice 3.** L'état à atteindre sur `fix_b`, dans `vtysh`, après `configure terminal` (une ligne
retapée remplace l'ancienne) :

```
{conf}
```

Seule l'ancienne ligne `ip route {srv} …` reste à côté de la nouvelle : recopiez-la depuis
`show running-config` en la préfixant par `no`. Terminez par `end` et `write`.
""": """
**Hint 3.** The state to reach on `fix_b`, in `vtysh`, after `configure terminal` (a line typed again
replaces the former one):

```
{conf}
```

Only the former line `ip route {srv} …` stays beside the new one: copy it from `show running-config`
with `no` in front. Finish with `end` and `write`.
""",
    """
**Solution.** Les quatre pannes et leur correction :

1. `redistribute ospf metric {bad}` sous `router rip` : annoncées à {bad}, les routes OSPF arrivent à
   16 chez `fix_rip1`, inaccessibles ; elles n'entrent pas dans son `show ip rip` ;
2. `ip prefix-list RIP-NETS seq 10 permit {block}` sans `le` : la liste ne laisse passer que le
   préfixe `{block}` lui-même, la route-map `RIP-TO-OSPF` refuse tous les réseaux RIP ;
3. `ip route {srv} {wrong}` : prochain saut injoignable (le bon est `{gw}`), la route est inactive
   et n'est pas redistribuée ;
4. pas de `redistribute connected` : le lien `fix_lrb` (l'adresse `{r1}` de `fix_rip1`) est un
   réseau connecté de `fix_b`, inconnu d'OSPF.

{solution}

Évaluation : `fix_seed` (3 : route de `fix_rip1` vers `fix_lan2`, métrique inférieure à 16),
`fix_filter` (3 : LSA de `fix_lan1` par `fix_b` vu de `fix_ospf1`), `fix_static` (3 : LSA de
`fix_srv`), `fix_connected` (3 : route OSPF de `fix_ospf1` vers `fix_lrb`), `fix_ping` (2 : `fix_h2`
joint `fix_h1` et `{r1}`).
""": """
**Solution.** The four faults and their fix:

1. `redistribute ospf metric {bad}` under `router rip`: advertised at {bad}, the OSPF routes arrive at
   16 at `fix_rip1`, unreachable; they do not enter its `show ip rip`;
2. `ip prefix-list RIP-NETS seq 10 permit {block}` without `le`: the list only lets through the
   prefix `{block}` itself, the route-map `RIP-TO-OSPF` refuses all the RIP networks;
3. `ip route {srv} {wrong}`: unreachable next hop (the right one is `{gw}`), the route is inactive
   and is not redistributed;
4. no `redistribute connected`: the link `fix_lrb` (the address `{r1}` of `fix_rip1`) is a
   connected network of `fix_b`, unknown to OSPF.

{solution}

Evaluation: `fix_seed` (3: route of `fix_rip1` to `fix_lan2`, metric below 16), `fix_filter` (3:
LSA of `fix_lan1` by `fix_b` seen from `fix_ospf1`), `fix_static` (3: LSA of `fix_srv`),
`fix_connected` (3: OSPF route of `fix_ospf1` to `fix_lrb`), `fix_ping` (2: `fix_h2` reaches
`fix_h1` and `{r1}`).
""",
    "Les symptômes du site fix": "The symptoms of the fix site",
    """
- avant correction, métrique de `fix_lan2` à son arrivée chez `fix_rip1` (son `show ip rip` n'a pas cette route : lisez la
  métrique annoncée par `fix_b` avec `tcpdump -nvi eth1 udp port 520` sur `fix_rip1`, et ajoutez le saut) : @@{metric_before:[0-9]+}@@
- la première panne de RIP vient de ce que :
  @@{seed:>annoncée avec la métrique 15, une route arrive à 16 chez le voisin : inaccessible>>>infinity|RIP refuse les routes redistribuées depuis OSPF>>>refused|la version 1 de RIP ne transporte pas les masques>>>version|l'horizon partagé (split horizon) bloque la route>>>split}@@
- la liste de préfixes `RIP-NETS` refusait tout parce que :
  @@{plist:>sans le, une règle ne laisse passer que le préfixe exact, ici le /22 lui-même>>>exact|une liste de préfixes ne peut pas servir dans une route-map>>>usage|le numéro de séquence 10 est réservé>>>seq|il manque une règle deny à la fin>>>deny}@@
- la route statique vers `fix_srv` n'était pas redistribuée parce que :
  @@{static:>son prochain saut n'est joignable par aucune route : elle est inactive>>>inactive|une route statique ne se redistribue pas dans OSPF>>>never|fix_gw ne répond pas au ping>>>ping|il faudrait redistribute kernel>>>kernel}@@
""": """
- before the fix, metric of `fix_lan2` on its arrival at `fix_rip1` (its `show ip rip` does not have this route: read the
  metric advertised by `fix_b` with `tcpdump -nvi eth1 udp port 520` on `fix_rip1`, and add the hop): @@{metric_before:[0-9]+}@@
- the first RIP fault is caused by the fact that:
  @@{seed:>advertised with metric 15, a route arrives at 16 at the neighbour: unreachable>>>infinity|RIP refuses the routes redistributed from OSPF>>>refused|RIP version 1 does not carry the masks>>>version|split horizon blocks the route>>>split}@@
- the prefix list `RIP-NETS` refused everything because:
  @@{plist:>without le, a rule only lets the exact prefix through, here the /22 itself>>>exact|a prefix list cannot be used in a route-map>>>usage|sequence number 10 is reserved>>>seq|a deny rule is missing at the end>>>deny}@@
- the static route to `fix_srv` was not redistributed because:
  @@{static:>its next hop is reachable by no route: it is inactive>>>inactive|a static route cannot be redistributed into OSPF>>>never|fix_gw does not answer the ping>>>ping|redistribute kernel would be needed>>>kernel}@@
""",
    """
**Indice 1.** La règle qui donne la métrique reçue par un voisin RIP est dans la section
@@ref:metrics@@. Pour les trois choix : sections @@ref:metrics@@, @@ref:policy@@ et @@ref:sources@@,
dans l'ordre des champs, et le tableau de la section @@ref:diagnostic@@.
""": """
**Hint 1.** The rule that gives the metric a RIP neighbour receives is in section @@ref:metrics@@.
For the three choices: sections @@ref:metrics@@, @@ref:policy@@ and @@ref:sources@@, in the order of the
fields, and the table of section @@ref:diagnostic@@.
""",
    """
**Indice 2.**

- Dans `tcpdump`, les deux routeurs envoient des réponses (`Response`) : l'adresse source dit lesquelles
  viennent de `fix_b`, et chaque réseau y a sa `metric`.
- Ce que `fix_b` annonce se lit aussi dans sa configuration de départ. La colonne `Metric` de son
  propre `show ip rip` n'est pas la valeur annoncée.
- Pour chaque choix, demandez-vous ce que la correction a changé dans la ligne fautive : c'est la cause.
""": """
**Hint 2.**

- In `tcpdump`, both routers send responses (`Response`): the source address says which ones come from
  `fix_b`, and each network has its `metric` there.
- What `fix_b` advertises is also read in its configuration at the start. The column `Metric` of its own
  `show ip rip` is not the value advertised.
- For each choice, ask yourself what the correction changed in the faulty line: that is the cause.
""",
    """
**Indice 3.** Avant la correction, sur `fix_rip1` :

```
timeout 20 tcpdump -nvi {i} udp port 520
```

Dans une réponse (`Response`) de `fix_b`, relevez `metric` à la ligne `{lan2}`, puis ajoutez ce
qu'ajoute un routeur RIP qui reçoit une route (section @@ref:metrics@@). La panne est déjà corrigée ? La
valeur annoncée est celle qui suivait `redistribute ospf metric` sous `router rip`.
""": """
**Hint 3.** Before the correction, on `fix_rip1`:

```
timeout 20 tcpdump -nvi {i} udp port 520
```

In a `Response` of `fix_b`, note `metric` on the line `{lan2}`, then add what a RIP router adds when it
receives a route (section @@ref:metrics@@). Is the fault already corrected? The value advertised is the
one that followed `redistribute ospf metric` under `router rip`.
""",
    """
**Solution.** **16** (15 annoncé, plus 1) ; **la métrique 15** ; **le préfixe exact** ; **une route statique inactive**.

Évaluation : `fix_q_metric` (1) et, pour l'enseignant seulement (choix dans une liste), `fix_q_seed`,
`fix_q_filter`, `fix_q_static` (1 chacun).
""": """
**Solution.** **16** (15 advertised, plus 1); **metric 15**; **the exact prefix**; **an inactive static route**.

Evaluation: `fix_q_metric` (1) and, for the instructor only (choice from a list), `fix_q_seed`,
`fix_q_filter`, `fix_q_static` (1 each).
""",
    "fix_lan2 accessible dans RIP": "fix_lan2 reachable in RIP",
    "les réseaux RIP annoncés dans OSPF": "the RIP networks advertised into OSPF",
    "fix_srv annoncé dans OSPF": "fix_srv advertised into OSPF",
    "fix_lrb connu dans OSPF": "fix_lrb known in OSPF",
    "fix_h2 joint fix_h1 et fix_rip1": "fix_h2 reaches fix_h1 and fix_rip1",
    "métrique avant correction": "metric before the fix",
    "panne de la métrique": "fault of the metric",
    "panne de la liste": "fault of the prefix list",
    "panne de la route statique": "fault of the static route",
    "Bonus — résumé sur un ASBR (site sum)": "Bonus — summary on an ASBR (site sum)",
    "Bonus : résumer les routes externes": "Bonus: summarising the external routes",
    """
`sum_asbr` est l'ASBR d'un domaine OSPF : il redistribue des routes statiques vers {count} réseaux
/24 contigus derrière `sum_gw`, de `{first}` à `{last}`, et `sum_ospf1` reçoit {count} LSA externes.
Sur `sum_asbr`, faites qu'OSPF n'annonce plus qu'**un seul préfixe**, `{block}`, marqué de
l'étiquette **{tag}** (section @@ref:summary@@). Vérifiez sur `sum_ospf1`.
""": """
`sum_asbr` is the ASBR of an OSPF domain: it redistributes static routes to {count} contiguous /24
networks behind `sum_gw`, from `{first}` to `{last}`, and `sum_ospf1` receives {count} external
LSAs. On `sum_asbr`, make OSPF advertise **a single prefix** only, `{block}`, marked with the tag
**{tag}** (section @@ref:summary@@). Check on `sum_ospf1`.
""",
    """
**Indice 1.** La commande, avec son option pour l'étiquette, est dans le premier point de la section
@@ref:summary@@. Le résultat se lit sur `sum_ospf1` dans `show ip ospf database external`.
""": """
**Hint 1.** The command, with its option for the tag, is in the first point of section
@@ref:summary@@. The result is read on `sum_ospf1` in `show ip ospf database external`.
""",
    """
**Indice 2.**

- Le résumé n'est pas immédiat : pendant environ 5 s, `sum_ospf1` a encore les {count} /24.
- Sur `sum_asbr`, `show ip ospf summary-address detail` montre le résumé, sa colonne `Tag` et les /24
  qu'il couvre : s'il n'en couvre aucun, le préfixe est faux.
- L'étiquette se met sur la même ligne. Résumé déjà créé sans elle ? Retapez la ligne entière.
- Dans la base de `sum_ospf1`, une annonce à `LS age: 3600` est en cours de retrait : ne la comptez pas.
""": """
**Hint 2.**

- The summary is not immediate: for about 5 s, `sum_ospf1` still has the {count} /24.
- On `sum_asbr`, `show ip ospf summary-address detail` shows the summary, its column `Tag` and the /24
  it covers: if it covers none, the prefix is wrong.
- The tag goes on the same line. Is the summary already created without it? Type the whole line again.
- In the database of `sum_ospf1`, an advertisement at `LS age: 3600` is being withdrawn: do not count
  it.
""",
    """
**Indice 3.** Sur `sum_asbr`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`, puis attendez une dizaine de secondes.
""": """
**Hint 3.** On `sum_asbr`, in `vtysh`, after `configure terminal`:

```
{conf}
```

Finish with `end` and `write`, then wait about ten seconds.
""",
    """
**Solution.**

{solution}

Évaluation (bonus) : `sum_summary` (3 : LSA de `{block}` par `sum_asbr`, étiquette {tag}),
`sum_specifics` (2 : plus aucun LSA des /24), `sum_ping` (1 : `sum_ospf1` joint `{host}`) ; les deux
comptés si `sum_summary` l'est.
""": """
**Solution.**

{solution}

Evaluation (bonus): `sum_summary` (3: LSA of `{block}` by `sum_asbr`, tag {tag}), `sum_specifics`
(2: no LSA of the /24 networks any more), `sum_ping` (1: `sum_ospf1` reaches `{host}`); the last
two counted if `sum_summary` is.
""",
    "le résumé, avec son étiquette": "the summary, with its tag",
    "plus aucun /24 annoncé": "no /24 advertised any more",
    "sum_ospf1 joint un des réseaux résumés": "sum_ospf1 reaches one of the summarised networks",
    "Bonus — aire NSSA (site nssa)": "Bonus — NSSA area (site nssa)",
    "Bonus : un ASBR dans une aire qui refuse les routes externes": "Bonus: an ASBR in an area that refuses external routes",
    """
L'aire {area} de ce domaine (`nssa_abr`, ABR entre l'aire 0 et l'aire {area}, et `nssa_asbr`) est une
aire **stub** : elle ne reçoit pas la route externe `nssa_coreext` (`{coreext}`) que redistribue
`nssa_core`, et c'est voulu. Mais `nssa_asbr` doit faire connaître au reste du domaine les réseaux
`nssa_ext1` `{e1}` et `nssa_ext2` `{e2}`, derrière `nssa_gw` : il a les routes statiques et
`redistribute static`, sans effet. Sur `nssa_abr` et `nssa_asbr`, faites que ces deux réseaux
atteignent `nssa_core`, l'aire {area} refusant toujours les routes externes du reste du domaine
(section @@ref:nssa@@).
""": """
Area {area} of this domain (`nssa_abr`, ABR between area 0 and area {area}, and `nssa_asbr`) is a
**stub** area: it does not receive the external route `nssa_coreext` (`{coreext}`) that
`nssa_core` redistributes, and that is intended. But `nssa_asbr` must make the networks
`nssa_ext1` `{e1}` and `nssa_ext2` `{e2}`, behind `nssa_gw`, known to the rest of the domain: it
has the static routes and `redistribute static`, to no effect. On `nssa_abr` and `nssa_asbr`, make
these two networks reach `nssa_core`, area {area} still refusing the external routes of the rest
of the domain (section @@ref:nssa@@).
""",
    """
**Indice 1.** Le type d'aire qu'il faut, et la ligne qui le déclare, sont dans la section
@@ref:nssa@@ ; son dernier paragraphe dit sur quels routeurs. Les annonces à chercher sont des LSA de
type 7 dans l'aire, de type 5 chez `nssa_core`.
""": """
**Hint 1.** The type of area needed, and the line that declares it, are in section @@ref:nssa@@; its
last paragraph says on which routers. The advertisements to look for are type 7 LSAs in the area, type 5
on `nssa_core`.
""",
    """
**Indice 2.**

- `show ip ospf` donne le type de l'aire à la ligne `Area ID: 0.0.0.{area}` : il doit être le même sur
  les deux routeurs.
- Un seul routeur modifié ? `show ip ospf neighbor` affiche encore `Full` pendant une quarantaine de
  secondes, puis `Init` : l'adjacence est perdue. Elle revient quelques secondes après la modification
  de l'autre.
- Suivez les deux réseaux dans l'ordre : `show ip ospf database nssa-external` sur `nssa_abr`, puis
  `show ip ospf database external` sur `nssa_core`, où leur `Advertising Router` est `nssa_abr`
  (`{rid}`).
""": """
**Hint 2.**

- `show ip ospf` gives the type of the area on the line `Area ID: 0.0.0.{area}`: it must be the same on
  the two routers.
- Only one router changed? `show ip ospf neighbor` still displays `Full` for about forty seconds, then
  `Init`: the adjacency is lost. It comes back a few seconds after the change on the other one.
- Follow the two networks in order: `show ip ospf database nssa-external` on `nssa_abr`, then
  `show ip ospf database external` on `nssa_core`, where their `Advertising Router` is `nssa_abr`
  (`{rid}`).
""",
    """
**Indice 3.** Sur `nssa_abr` **et** sur `nssa_asbr`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write` sur chacun.
""": """
**Hint 3.** On `nssa_abr` **and** on `nssa_asbr`, in `vtysh`, after `configure terminal`:

```
{conf}
```

Finish with `end` and `write` on each.
""",
    """
**Solution.** Sur `nssa_abr` et `nssa_asbr` :

{solution}

`nssa_abr` reçoit de `nssa_asbr` deux LSA de type 7 (`show ip ospf database nssa-external`) et les
traduit en LSA de type 5, annoncés en son nom (`{rid}`), l'adresse de `nssa_asbr` en *Forward
Address* : `nssa_core` les voit venir de `nssa_abr`, pas de `nssa_asbr`.

Évaluation (bonus) : `nssa_area` (1 : l'aire est NSSA sur les deux routeurs, adjacence `Full`),
`nssa_type7` (2 : LSA de type 7 de `nssa_asbr` pour les deux réseaux dans la base de `nssa_abr`),
`nssa_translated` (2 :
LSA de type 5 des deux réseaux annoncés par `nssa_abr`, vus de `nssa_core`), `nssa_blocked` (1 :
`nssa_asbr` n'a pas de route vers `nssa_coreext` ; compté si `nssa_area` l'est).
""": """
**Solution.** On `nssa_abr` and `nssa_asbr`:

{solution}

`nssa_abr` receives from `nssa_asbr` two type 7 LSAs (`show ip ospf database nssa-external`) and
translates them into type 5 LSAs, advertised in its own name (`{rid}`), with the address of
`nssa_asbr` as *Forward Address*: `nssa_core` sees them coming from `nssa_abr`, not from
`nssa_asbr`.

Evaluation (bonus): `nssa_area` (1: the area is NSSA on both routers, adjacency `Full`),
`nssa_type7` (2: type 7 LSAs of `nssa_asbr` for both networks in the database of `nssa_abr`),
`nssa_translated` (2: type 5 LSAs of both networks advertised by `nssa_abr`, seen from
`nssa_core`), `nssa_blocked` (1: `nssa_asbr` has no route to `nssa_coreext`; counted if
`nssa_area` is).
""",
    "aire NSSA sur les deux routeurs": "NSSA area on both routers",
    "routes de type 7 sur l'ABR": "type 7 routes on the ABR",
    "traduction en type 5 par l'ABR": "translation into type 5 by the ABR",
    "les routes externes du domaine restent hors de l'aire": "the external routes of the domain stay out of the area",
    "Bonus — agrégation BGP (site agg)": "Bonus — BGP aggregation (site agg)",
    "Bonus : agréger les routes redistribuées dans BGP": "Bonus: aggregating the routes redistributed into BGP",
    """
`agg_b` redistribue déjà dans BGP, vers l'opérateur `agg_isp`, les {count} réseaux /24 de l'entreprise
portés par `agg_ospf1` (bloc `{block}`) : l'opérateur reçoit {count} préfixes. Sur `agg_b`, faites
qu'il ne reçoive plus que le préfixe agrégé `{block}` (section @@ref:summary@@).
""": """
`agg_b` already redistributes into BGP, towards the operator `agg_isp`, the {count} /24 networks of
the company carried by `agg_ospf1` (block `{block}`): the operator receives {count} prefixes. On
`agg_b`, make it receive only the aggregate prefix `{block}` (section @@ref:summary@@).
""",
    """
**Indice 1.** La commande et son option sont dans le second point de la section @@ref:summary@@. Le
résultat se lit sur `agg_b`, puisque l'opérateur n'a pas de terminal : `show bgp ipv4 unicast` (section
@@ref:frr@@).
""": """
**Hint 1.** The command and its option are in the second point of section @@ref:summary@@. The result
is read on `agg_b`, since the operator has no terminal: `show bgp ipv4 unicast` (section @@ref:frr@@).
""",
    """
**Indice 2.**

- Ce que reçoit l'opérateur : `show bgp ipv4 unicast neighbors {peer} advertised-routes` sur `agg_b`,
  ligne `Total number of prefixes`. Si elle dit {more}, l'agrégat s'est **ajouté** aux /24 : il manque
  l'option.
- En retapant la ligne avec l'option, FRR répond `There is already same aggregate network.` : la
  nouvelle ligne remplace quand même l'ancienne.
- Dans `show bgp ipv4 unicast`, les /24 restent, marqués `s` : c'est normal, ils ne sont plus annoncés.
""": """
**Hint 2.**

- What the operator receives: `show bgp ipv4 unicast neighbors {peer} advertised-routes` on `agg_b`,
  line `Total number of prefixes`. If it says {more}, the aggregate was **added** to the /24: the option
  is missing.
- When you type the line again with the option, FRR answers `There is already same aggregate network.`:
  the new line replaces the former one all the same.
- In `show bgp ipv4 unicast`, the /24 stay, marked `s`: this is normal, they are no longer announced.
""",
    """
**Indice 3.** Sur `agg_b`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`.
""": """
**Hint 3.** On `agg_b`, in `vtysh`, after `configure terminal`:

```
{conf}
```

Finish with `end` and `write`.
""",
    """
**Solution.**

{solution}

Les {count} /24 restent dans la table BGP de `agg_b`, marqués `s` (*suppressed*).

Évaluation (bonus) : `agg_aggregate` (4 : `agg_isp` reçoit `{block}` de l'AS {asn}), `agg_specifics`
(2 : il ne reçoit plus aucun des /24 ; compté si `agg_aggregate` l'est).
""": """
**Solution.**

{solution}

The {count} /24 networks stay in the BGP table of `agg_b`, marked `s` (*suppressed*).

Evaluation (bonus): `agg_aggregate` (4: `agg_isp` receives `{block}` from AS {asn}),
`agg_specifics` (2: it no longer receives any of the /24 networks; counted if `agg_aggregate` is).
""",
    "le préfixe agrégé reçu par l'opérateur": "the aggregate prefix received by the operator",
    "plus aucun /24 envoyé": "no /24 sent any more",
}, 'de': {
    "Redistribution : échanger des routes entre RIP, OSPF, BGP et routes statiques": "Redistribution: Routen zwischen RIP, OSPF, BGP und statischen Routen austauschen",
    """
**Sommaire**
""": """
**Inhalt**
""",
    "Pourquoi redistribuer": "Warum redistribuieren",
    """
Un **domaine de routage** est un ensemble de routeurs qui échangent leurs routes avec un même
protocole : un domaine OSPF, un domaine RIP, une session BGP avec un opérateur. Un réseau réel en
contient souvent plusieurs :

- un ancien site encore en RIP raccordé à un cœur OSPF, le temps d'une migration ou après la fusion
  de deux entreprises ;
- des réseaux qui ne parlent aucun protocole de routage : les réseaux directement connectés à un
  routeur (serveurs, administration), les routes statiques vers un partenaire ou un équipement
  simple ;
- la frontière avec un opérateur, en BGP.

Chaque protocole ne connaît que ses propres routes. La **redistribution** fait entrer dans un
**protocole de destination** les routes d'une **source** : un autre protocole, les réseaux
connectés, les routes statiques, les routes du noyau. Le routeur qui la réalise, à cheval sur les
deux, est un **point de redistribution** ; en OSPF on l'appelle **ASBR** (*AS Boundary Router*).
Elle se configure **dans le protocole de destination** :

```
router ospf
 redistribute rip            ! les routes RIP deviennent des routes externes d'OSPF
router rip
 redistribute ospf           ! et les routes OSPF des routes RIP : redistribution mutuelle
```

Une redistribution ne va que dans **un sens** : `redistribute rip` sous `router ospf` fait
connaître les réseaux du domaine RIP au domaine OSPF, pas l'inverse. Pour que les machines des deux
domaines se joignent il faut les deux sens (**redistribution mutuelle**) : sans le retour, les
paquets partent mais les réponses ne reviennent pas.

Dans FRR, chaque démon (`ripd`, `ospfd`, `bgpd`, `staticd`) propose ses meilleures routes à
**zebra**, qui tient la table de routage du routeur (la **RIB**), choisit une route par préfixe
parmi celles qu'on lui propose et l'installe dans le noyau. Une redistribution est un abonnement :
`redistribute rip` dans `ospfd` demande à zebra les routes **choisies** dont la source est RIP. Une
route RIP qui a perdu face à une route d'une autre source (section @@ref:rib@@) n'est donc **pas**
redistribuée.
""": """
Eine **Routing-Domäne** ist eine Menge von Routern, die ihre Routen mit demselben Protokoll
austauschen: eine OSPF-Domäne, eine RIP-Domäne, eine BGP-Sitzung mit einem Provider. Ein reales Netz
enthält oft mehrere davon:

- ein alter Standort, der noch mit RIP arbeitet und an einen OSPF-Kern angebunden ist, für die Dauer
  einer Migration oder nach der Fusion zweier Unternehmen;
- Netze, die gar kein Routing-Protokoll sprechen: die direkt mit einem Router verbundenen Netze
  (Server, Administration), die statischen Routen zu einem Partner oder zu einem einfachen Gerät;
- die Grenze zu einem Provider, mit BGP.

Jedes Protokoll kennt nur seine eigenen Routen. Die **Redistribution** bringt die Routen einer
**Quelle** in ein **Zielprotokoll**: ein anderes Protokoll, die verbundenen Netze, die statischen
Routen, die Kernel-Routen. Der Router, der sie durchführt und an beiden beteiligt ist, ist ein
**Redistributionspunkt**; bei OSPF heißt er **ASBR** (*AS Boundary Router*). Sie wird **im
Zielprotokoll** konfiguriert:

```
router ospf
 redistribute rip            ! die RIP-Routen werden externe OSPF-Routen
router rip
 redistribute ospf           ! und die OSPF-Routen werden RIP-Routen: gegenseitige Redistribution
```

Eine Redistribution wirkt nur in **eine Richtung**: `redistribute rip` unter `router ospf` macht die
Netze der RIP-Domäne in der OSPF-Domäne bekannt, nicht umgekehrt. Damit sich die Maschinen der beiden
Domänen erreichen, braucht es beide Richtungen (**gegenseitige Redistribution**): ohne den Rückweg
gehen die Pakete hinaus, aber die Antworten kommen nicht zurück.

In FRR bietet jeder Daemon (`ripd`, `ospfd`, `bgpd`, `staticd`) seine besten Routen **zebra** an,
das die Routingtabelle des Routers (die **RIB**) führt, unter den angebotenen Routen eine pro Präfix
auswählt und sie im Kernel installiert. Eine Redistribution ist ein Abonnement: `redistribute rip`
in `ospfd` fordert bei zebra die **ausgewählten** Routen an, deren Quelle RIP ist. Eine RIP-Route,
die gegen eine Route einer anderen Quelle verloren hat (Abschnitt @@ref:rib@@), wird daher **nicht**
redistribuiert.
""",
    "La distance administrative": "Die administrative Distanz",
    """
Quand plusieurs sources proposent le même préfixe, zebra ne compare pas leurs métriques (un nombre
de sauts RIP et un coût OSPF ne se comparent pas) mais leur **distance administrative**, la
confiance accordée à la source : la plus petite gagne ; à distance égale, la métrique départage.

| source | code dans `show ip route` | distance (FRR) |
|--------|---------------------------|----------------|
| réseau connecté | `C` | 0 |
| route du noyau (`ip route add`) | `K` | 0 |
| route statique de FRR | `S` | 1 |
| eBGP | `B` | 20 |
| OSPF | `O` | 110 |
| IS-IS | `I` | 115 |
| RIP | `R` | 120 |
| iBGP | `B` | 200 |

`show ip route` affiche `[distance/métrique]` : `O>* 192.0.2.0/24 [110/20] via …` ; `>` marque la
route choisie, `*` une route installée dans le noyau. `show ip route 192.0.2.0/24` détaille toutes
les routes connues pour ce préfixe, choisies ou non.

Les distances se règlent dans chaque protocole :

```
router ospf
 distance ospf external 250    ! les routes externes (E1, E2) ; aussi intra-area, inter-area
router rip
 distance 100                  ! toutes les routes RIP
router bgp 64500
 address-family ipv4 unicast
  distance bgp 20 200 200      ! eBGP, iBGP, routes locales
```

FRR n'applique une nouvelle distance qu'aux routes qu'il installe **ensuite** : les routes déjà dans
la RIB gardent l'ancienne. Pour OSPF, `clear ip ospf process` (en mode privilégié, sur le routeur
modifié) recalcule et réinstalle toutes ses routes.
""": """
Wenn mehrere Quellen dasselbe Präfix anbieten, vergleicht zebra nicht ihre Metriken (eine
RIP-Hop-Anzahl und OSPF-Kosten lassen sich nicht vergleichen), sondern ihre **administrative
Distanz**, das Vertrauen in die Quelle: die kleinste gewinnt; bei gleicher Distanz entscheidet die
Metrik.

| Quelle | Code in `show ip route` | Distanz (FRR) |
|--------|-------------------------|---------------|
| verbundenes Netz | `C` | 0 |
| Kernel-Route (`ip route add`) | `K` | 0 |
| statische Route von FRR | `S` | 1 |
| eBGP | `B` | 20 |
| OSPF | `O` | 110 |
| IS-IS | `I` | 115 |
| RIP | `R` | 120 |
| iBGP | `B` | 200 |

`show ip route` zeigt `[Distanz/Metrik]` an: `O>* 192.0.2.0/24 [110/20] via …`; `>` markiert die
ausgewählte Route, `*` eine im Kernel installierte Route. `show ip route 192.0.2.0/24` zeigt alle für
dieses Präfix bekannten Routen im Detail, ausgewählt oder nicht.

Die Distanzen werden in jedem Protokoll eingestellt:

```
router ospf
 distance ospf external 250    ! die externen Routen (E1, E2); auch intra-area, inter-area
router rip
 distance 100                  ! alle RIP-Routen
router bgp 64500
 address-family ipv4 unicast
  distance bgp 20 200 200      ! eBGP, iBGP, lokale Routen
```

FRR wendet eine neue Distanz nur auf die Routen an, die es **danach** installiert: die Routen, die
schon in der RIB stehen, behalten die alte. Für OSPF berechnet `clear ip ospf process` (im
privilegierten Modus, auf dem geänderten Router) alle seine Routen neu und installiert sie erneut.
""",
    "Les métriques": "Die Metriken",
    """
Chaque protocole a sa métrique : un nombre de sauts de 1 à 15 en RIP (16 = inaccessible), un coût
cumulé en OSPF, l'attribut MED en BGP. Une route redistribuée reçoit donc une **métrique
d'amorçage** (*seed metric*) dans le protocole de destination, choisie par le point de
redistribution ; elle évolue ensuite normalement (RIP ajoute 1 à chaque routeur ; OSPF ajoute ou
non le coût interne).

| destination | métrique par défaut (FRR) | réglages |
|-------------|---------------------------|----------|
| RIP | 1 | `redistribute ospf metric 8`, `default-metric 8`, `set metric` |
| OSPF | 20, externe de type 2 | `redistribute rip metric-type 1 metric 1000`, `default-metric`, `set metric`, `set metric-type` |
| BGP | MED = métrique de la route dans la RIB, origine *incomplete* | `set metric` |

- **RIP** : un routeur ajoute 1 à la métrique qu'il reçoit. Une métrique d'amorçage trop grande rend
  les routes inaccessibles : annoncée à 15, une route arrive à 16 chez le voisin, qui ne la met pas
  dans sa table (`show ip rip` ne l'affiche pas). Une métrique trop petite fait croire qu'un réseau
  est tout proche, ce qui peut attirer le trafic dans un détour par l'autre domaine (section
  @@ref:multipoint@@).
- **OSPF** : une route externe de **type 2** (E2, le défaut) garde sa métrique externe dans tout le
  domaine ; entre deux routes E2 de même métrique, le coût jusqu'à l'ASBR départage. Une route de
  **type 1** (E1) reçoit en plus le coût du chemin jusqu'à l'ASBR, comme une route interne ; elle
  est toujours préférée à une route E2. `show ip ospf route` affiche `N E2 192.0.2.0/24 [10/20]`
  (coût jusqu'à l'ASBR / métrique externe) et `N E1 192.0.2.0/24 [30]` (la somme).
- **BGP** : section @@ref:bgp@@.
""": """
Jedes Protokoll hat seine eigene Metrik: eine Hop-Anzahl von 1 bis 15 bei RIP (16 = unerreichbar),
kumulierte Kosten bei OSPF, das Attribut MED bei BGP. Eine redistribuierte Route erhält daher im
Zielprotokoll eine **Seed-Metrik** (Startmetrik), die der Redistributionspunkt wählt; danach
entwickelt sie sich normal weiter (RIP addiert an jedem Router 1; OSPF addiert die internen Kosten
oder nicht).

| Ziel | Standardmetrik (FRR) | Einstellungen |
|------|----------------------|---------------|
| RIP | 1 | `redistribute ospf metric 8`, `default-metric 8`, `set metric` |
| OSPF | 20, extern Typ 2 | `redistribute rip metric-type 1 metric 1000`, `default-metric`, `set metric`, `set metric-type` |
| BGP | MED = Metrik der Route in der RIB, Origin *incomplete* | `set metric` |

- **RIP**: Ein Router addiert 1 zu der Metrik, die er empfängt. Eine zu große Seed-Metrik macht die
  Routen unerreichbar: mit 15 angekündigt, kommt eine Route beim Nachbarn mit 16 an, der sie nicht
  in seine Tabelle aufnimmt (`show ip rip` zeigt sie nicht an). Eine zu kleine Metrik lässt ein Netz
  ganz nah erscheinen, was den Verkehr auf einen Umweg durch die andere Domäne ziehen kann
  (Abschnitt @@ref:multipoint@@).
- **OSPF**: Eine externe Route vom **Typ 2** (E2, der Standard) behält ihre externe Metrik in der
  ganzen Domäne; zwischen zwei E2-Routen mit gleicher Metrik entscheiden die Kosten bis zum ASBR.
  Eine Route vom **Typ 1** (E1) erhält zusätzlich die Kosten des Pfads bis zum ASBR, wie eine interne
  Route; sie wird einer E2-Route immer vorgezogen. `show ip ospf route` zeigt
  `N E2 192.0.2.0/24 [10/20]` (Kosten bis zum ASBR / externe Metrik) und `N E1 192.0.2.0/24 [30]`
  (die Summe).
- **BGP**: Abschnitt @@ref:bgp@@.
""",
    "Filtrer et marquer : listes de préfixes et route-maps": "Filtern und markieren: Präfixlisten und Route-Maps",
    """
Redistribuer « tout » est rarement ce qu'on veut. On choisit les routes avec une **route-map**,
attachée à la redistribution : `redistribute connected route-map NOM`.

**Liste de préfixes** (*prefix-list*) : des règles numérotées, examinées dans l'ordre ; la
première qui correspond décide ; un préfixe qu'aucune règle n'accepte est refusé (*deny* implicite
à la fin).

```
ip prefix-list LANS seq 10 permit 10.1.0.0/16 le 24   ! les préfixes de 10.1.0.0/16, du /16 au /24
ip prefix-list LANS seq 20 permit 192.0.2.0/24        ! exactement 192.0.2.0/24
```

Sans `ge` ni `le`, une règle ne correspond **qu'au préfixe exact** : `permit 10.1.0.0/16` ne laisse
pas passer `10.1.5.0/24`. `le N` (*less or equal*) accepte aussi les préfixes plus longs jusqu'à
/N, `ge N` impose une longueur minimale.

**Route-map** : des entrées `permit` ou `deny` numérotées, examinées dans l'ordre. Une entrée
contient des conditions `match` (toutes doivent être vraies ; sans condition, l'entrée correspond
toujours) et, pour `permit`, des actions `set`. La première entrée qui correspond décide : la route
est acceptée (et modifiée) ou refusée. Une route qui ne correspond à aucune entrée est **refusée**.

```
route-map RIP-TO-OSPF deny 10
 match tag 7                            ! refuse les routes marquées 7
exit
route-map RIP-TO-OSPF permit 20
 match ip address prefix-list LANS      ! accepte les préfixes de LANS...
 set metric 1000                        ! ...avec la métrique 1000
 set metric-type type-1                 ! en externe de type 1 (OSPF)
 set tag 1                              ! et les marque 1
exit
router ospf
 redistribute rip route-map RIP-TO-OSPF
```

| condition ou action | effet |
|---------------------|-------|
| `match ip address prefix-list L` | le préfixe est accepté par la liste L |
| `match interface ethX` | la route sort par ethX (le réseau connecté de ethX) |
| `match tag N` | la route porte l'étiquette N |
| `set metric N` | la métrique d'amorçage (prime sur `redistribute … metric`) |
| `set metric-type type-1` ou `type-2` | le type de la route externe OSPF |
| `set tag N` | pose l'étiquette N |

Une **étiquette** (*tag*) est un nombre attaché à une route, transporté par le protocole sans être
interprété : 32 bits dans un LSA externe d'OSPF, 16 bits dans une route RIPv2. Une route statique
peut en porter une (`ip route 192.0.2.0/24 10.0.0.1 tag 2`). Zebra garde l'étiquette d'une route
quand il la passe d'un démon à l'autre : on s'en sert pour reconnaître d'où vient une route au
moment de la redistribuer.

`show route-map` affiche les route-maps et le nombre de fois où elles ont été appliquées
(*Invoked*), `show ip prefix-list` les listes de préfixes et leurs compteurs.
""": """
„Alles“ zu redistribuieren ist selten das, was man will. Man wählt die Routen mit einer
**Route-Map** aus, die an die Redistribution gehängt wird: `redistribute connected route-map NAME`.

**Präfixliste** (*prefix-list*): nummerierte Regeln, die der Reihe nach geprüft werden; die erste
passende entscheidet; ein Präfix, das keine Regel akzeptiert, wird abgelehnt (implizites *deny* am
Ende).

```
ip prefix-list LANS seq 10 permit 10.1.0.0/16 le 24   ! die Präfixe von 10.1.0.0/16, von /16 bis /24
ip prefix-list LANS seq 20 permit 192.0.2.0/24        ! genau 192.0.2.0/24
```

Ohne `ge` oder `le` passt eine Regel **nur auf das exakte Präfix**: `permit 10.1.0.0/16` lässt
`10.1.5.0/24` nicht durch. `le N` (*less or equal*) akzeptiert auch die längeren Präfixe bis /N,
`ge N` erzwingt eine Mindestlänge.

**Route-Map**: nummerierte Einträge `permit` oder `deny`, die der Reihe nach geprüft werden. Ein
Eintrag enthält `match`-Bedingungen (alle müssen erfüllt sein; ohne Bedingung passt der Eintrag
immer) und, bei `permit`, `set`-Aktionen. Der erste passende Eintrag entscheidet: die Route wird
akzeptiert (und verändert) oder abgelehnt. Eine Route, die auf keinen Eintrag passt, wird
**abgelehnt**.

```
route-map RIP-TO-OSPF deny 10
 match tag 7                            ! lehnt die Routen mit dem Tag 7 ab
exit
route-map RIP-TO-OSPF permit 20
 match ip address prefix-list LANS      ! akzeptiert die Präfixe von LANS...
 set metric 1000                        ! ...mit der Metrik 1000
 set metric-type type-1                 ! als externe Route vom Typ 1 (OSPF)
 set tag 1                              ! und versieht sie mit dem Tag 1
exit
router ospf
 redistribute rip route-map RIP-TO-OSPF
```

| Bedingung oder Aktion | Wirkung |
|-----------------------|---------|
| `match ip address prefix-list L` | das Präfix wird von der Liste L akzeptiert |
| `match interface ethX` | die Route geht über ethX hinaus (das verbundene Netz von ethX) |
| `match tag N` | die Route trägt das Tag N |
| `set metric N` | die Seed-Metrik (hat Vorrang vor `redistribute … metric`) |
| `set metric-type type-1` oder `type-2` | der Typ der externen OSPF-Route |
| `set tag N` | setzt das Tag N |

Ein **Tag** (eine Markierung) ist eine Zahl, die an eine Route gehängt und vom Protokoll
transportiert wird, ohne interpretiert zu werden: 32 Bit in einem externen OSPF-LSA, 16 Bit in einer
RIPv2-Route. Eine statische Route kann eines tragen (`ip route 192.0.2.0/24 10.0.0.1 tag 2`). Zebra
behält das Tag einer Route, wenn es sie von einem Daemon an einen anderen weitergibt: daran erkennt
man beim Redistribuieren, woher eine Route kommt.

`show route-map` zeigt die Route-Maps und wie oft sie angewendet wurden (*Invoked*),
`show ip prefix-list` die Präfixlisten und ihre Zähler.
""",
    "Réseaux connectés, routes statiques et routes du noyau": "Verbundene Netze, statische Routen und Kernel-Routen",
    """
- `redistribute connected` : les réseaux des interfaces du routeur (code `C`), **tous**, même ceux
  qui doivent rester privés. On le filtre presque toujours avec une route-map. Dans OSPF, FRR laisse
  de côté les réseaux que le protocole couvre déjà (`network … area …`) : il n'en fait pas une route
  externe en plus.
- `redistribute static` : les routes statiques **de FRR** (`ip route …` dans vtysh, gérées par
  `staticd`, code `S`). Une route statique dont le prochain saut n'est joignable par aucune route
  est **inactive** : `show ip route` ne la marque pas comme choisie, elle n'est ni installée ni
  redistribuée.
- `redistribute kernel` : les routes posées directement dans le noyau, par `ip route add` ou par un
  autre logiciel (code `K`). FRR leur donne la distance 0 : une route du noyau l'emporte sur une
  route statique de FRR vers le même préfixe, qui n'est alors ni choisie ni redistribuée. Mieux vaut
  supprimer la route du noyau (`ip route del`) et la déclarer dans FRR, où elle est enregistrée
  avec le reste de la configuration.

Un point de redistribution a ses propres réseaux connectés dans chacun des domaines. Ce sont des
routes `C` de sa RIB, pas des routes RIP ni OSPF : `redistribute rip` ne les emporte pas, même si
RIP est activé sur ces interfaces. Pour que l'autre domaine les connaisse, il faut en plus
`redistribute connected`, filtré sur ces réseaux.
""": """
- `redistribute connected`: die Netze der Interfaces des Routers (Code `C`), und zwar **alle**, auch
  die, die privat bleiben müssen. Man filtert es fast immer mit einer Route-Map. In OSPF lässt FRR die
  Netze aus, die das Protokoll schon abdeckt (`network … area …`): Es macht daraus keine zusätzliche
  externe Route.
- `redistribute static`: die statischen Routen **von FRR** (`ip route …` in vtysh, verwaltet von
  `staticd`, Code `S`). Eine statische Route, deren Next Hop über keine Route erreichbar ist, ist
  **inaktiv**: `show ip route` markiert sie nicht als ausgewählt, sie wird weder installiert noch
  redistribuiert.
- `redistribute kernel`: die Routen, die direkt im Kernel gesetzt wurden, mit `ip route add` oder von
  einer anderen Software (Code `K`). FRR gibt ihnen die Distanz 0: eine Kernel-Route gewinnt gegen
  eine statische FRR-Route zum selben Präfix, die dann weder ausgewählt noch redistribuiert wird.
  Besser löscht man die Kernel-Route (`ip route del`) und deklariert sie in FRR, wo sie mit dem Rest
  der Konfiguration gespeichert wird.

Ein Redistributionspunkt hat in jeder der Domänen seine eigenen verbundenen Netze. Das sind
`C`-Routen seiner RIB, keine RIP- oder OSPF-Routen: `redistribute rip` nimmt sie nicht mit, selbst
wenn RIP auf diesen Interfaces aktiviert ist. Damit die andere Domäne sie kennt, braucht es
zusätzlich `redistribute connected`, gefiltert auf diese Netze.
""",
    "La route par défaut": "Die Default-Route",
    """
La route par défaut est traitée à part : `redistribute static` ne l'emporte pas, même quand c'est
une route statique de FRR. En OSPF :

```
router ospf
 default-information originate                     ! si le routeur a lui-même une route par défaut
 default-information originate always              ! même sans (gare au trou noir)
 default-information originate metric 5000 metric-type 1
```

Le routeur annonce alors un LSA externe pour `0.0.0.0/0` (type 2, métrique 10 par défaut). Sans
`always`, il ne l'annonce que tant qu'il a une route par défaut active, quelle qu'en soit l'origine
(statique, BGP…) : l'annonce disparaît avec l'accès à l'extérieur, et le trafic part vers un autre
point de sortie s'il y en a un. En RIP : `default-information originate` sous `router rip`.
""": """
Die Default-Route wird gesondert behandelt: `redistribute static` nimmt sie nicht mit, selbst wenn
sie eine statische Route von FRR ist. Bei OSPF:

```
router ospf
 default-information originate                     ! wenn der Router selbst eine Default-Route hat
 default-information originate always              ! auch ohne (Vorsicht, Blackhole)
 default-information originate metric 5000 metric-type 1
```

Der Router kündigt dann ein externes LSA für `0.0.0.0/0` an (Typ 2, standardmäßig Metrik 10). Ohne
`always` kündigt er es nur an, solange er eine aktive Default-Route hat, gleich welchen Ursprungs
(statisch, BGP…): die Ankündigung verschwindet mit dem Zugang nach außen, und der Verkehr geht zu
einem anderen Ausgangspunkt, falls es einen gibt. Bei RIP: `default-information originate` unter
`router rip`.
""",
    "Redistribuer en plusieurs points": "An mehreren Punkten redistribuieren",
    """
Un seul point de redistribution est un point de panne unique : on en met souvent deux. La
redistribution mutuelle en plusieurs points crée alors des problèmes qui n'existent pas avec un
seul.

```
                +----- B1 -----+
   réseau N --- R              O --- réseaux OSPF
                +----- B2 -----+
      domaine RIP          domaine OSPF
```

1. **Chemins sous-optimaux.** B1 redistribue dans OSPF le réseau N, qu'il connaît par RIP. B2
   connaît N par RIP (distance 120) **et** par OSPF, comme route externe venue de B1 (distance 110) :
   il choisit OSPF et envoie le trafic vers N à travers le domaine OSPF jusqu'à B1, alors que R est
   son voisin direct. Et comme la route choisie par B2 n'est plus une route RIP, B2 ne redistribue
   pas N : la redondance attendue n'existe pas.
2. **Boucles par retour des routes** (*route feedback*). Si B2 redistribue aussi OSPF dans RIP, il
   annonce N dans le domaine RIP avec **sa** métrique d'amorçage, qui ne dit rien de la distance
   réelle. Si elle est plus petite que la métrique RIP de N, les routeurs RIP proches de B2
   préfèrent ce chemin : les paquets vers N vont de R à B2, traversent OSPF jusqu'à B1, qui les
   rend à R… une **boucle**, entretenue par les redistributions elles-mêmes.
3. **Oscillations.** Quand les deux points redistribuent la même route au même moment, chacun peut
   préférer celle de l'autre, retirer la sienne, puis la reprendre : la route clignote.

Les remèdes, souvent combinés :

- **marquer et refuser le retour** : toute route qui entre dans OSPF depuis RIP reçoit une
  étiquette (`set tag 1`), et la redistribution d'OSPF dans RIP refuse les routes qui la portent
  (une entrée `deny` avec `match tag 1`) ; de même dans l'autre sens avec une autre étiquette. Une
  route ne repasse jamais la frontière en sens inverse, quel que soit le point de redistribution ;
- **ajuster les distances**, pour que chaque point de redistribution préfère la source d'origine
  d'une route : par exemple une distance des routes externes d'OSPF supérieure à celle de RIP, pour
  qu'une route RIP l'emporte sur la même route revenue par OSPF ;
- **filtrer par préfixes**, quand les plans d'adressage des domaines sont bien séparés.
""": """
Ein einziger Redistributionspunkt ist ein Single Point of Failure: oft setzt man zwei ein. Die
gegenseitige Redistribution an mehreren Punkten schafft dann Probleme, die es mit einem einzigen
nicht gibt.

```
                +----- B1 -----+
   Netz N ----- R              O --- OSPF-Netze
                +----- B2 -----+
      RIP-Domäne           OSPF-Domäne
```

1. **Suboptimale Pfade.** B1 redistribuiert das Netz N, das er über RIP kennt, in OSPF. B2 kennt N
   über RIP (Distanz 120) **und** über OSPF, als externe Route von B1 (Distanz 110): er wählt OSPF und
   schickt den Verkehr nach N durch die OSPF-Domäne bis zu B1, obwohl R sein direkter Nachbar ist.
   Und da die von B2 gewählte Route keine RIP-Route mehr ist, redistribuiert B2 N nicht: die
   erwartete Redundanz gibt es nicht.
2. **Schleifen durch zurückkehrende Routen** (*route feedback*). Wenn B2 auch OSPF in RIP
   redistribuiert, kündigt er N in der RIP-Domäne mit **seiner** Seed-Metrik an, die nichts über die
   wirkliche Entfernung aussagt. Ist sie kleiner als die RIP-Metrik von N, bevorzugen die RIP-Router
   in der Nähe von B2 diesen Pfad: die Pakete nach N gehen von R zu B2, durchqueren OSPF bis zu B1,
   der sie an R zurückgibt… eine **Schleife**, die von den Redistributionen selbst aufrechterhalten
   wird.
3. **Oszillationen.** Wenn beide Punkte dieselbe Route zur selben Zeit redistribuieren, kann jeder
   die des anderen bevorzugen, seine eigene zurückziehen und sie dann wieder aufnehmen: die Route
   flattert.

Die Abhilfen, oft kombiniert:

- **markieren und den Rückweg ablehnen**: jede Route, die von RIP in OSPF gelangt, erhält ein Tag
  (`set tag 1`), und die Redistribution von OSPF in RIP lehnt die Routen ab, die es tragen (ein
  `deny`-Eintrag mit `match tag 1`); ebenso in der anderen Richtung mit einem anderen Tag. Eine Route
  überquert die Grenze nie in umgekehrter Richtung, gleich an welchem Redistributionspunkt;
- **die Distanzen anpassen**, damit jeder Redistributionspunkt die ursprüngliche Quelle einer Route
  bevorzugt: zum Beispiel eine Distanz der externen OSPF-Routen, die höher ist als die von RIP, damit
  eine RIP-Route gegen dieselbe, über OSPF zurückgekehrte Route gewinnt;
- **nach Präfixen filtern**, wenn die Adresspläne der Domänen sauber getrennt sind.
""",
    "IGP et BGP": "IGP und BGP",
    """
- **De l'IGP vers BGP.** On annonce ses réseaux à un opérateur avec `network` (le préfixe doit être
  dans la RIB ; origine *IGP*, code `i`) ou en redistribuant l'IGP (`redistribute ospf` sous
  `address-family ipv4 unicast` ; origine *incomplete*, code `?`, et MED = métrique de la route dans
  l'IGP). Le filtre est indispensable : sans lui partent aussi les réseaux d'interconnexion privés et
  tout ce que l'IGP a appris. Dans le choix du meilleur chemin BGP, l'origine `i` est préférée à `?`
  (après la longueur du chemin d'AS).
- **De BGP vers l'IGP.** **Jamais la table complète** : près d'un million de préfixes IPv4 sur
  Internet, que chaque routeur OSPF devrait stocker et recalculer à chaque changement. On donne aux
  routeurs internes une **route par défaut** (`default-information originate`, qui suit la présence
  de la route par défaut apprise de l'opérateur) et, au besoin, quelques préfixes choisis
  (`redistribute bgp route-map …` avec une liste de préfixes).
- La RFC 8212 impose une politique explicite sur chaque session eBGP (`bgp ebgp-requires-policy`,
  actif par défaut dans FRR) : sans route-map en entrée et en sortie, rien n'est échangé.
""": """
- **Vom IGP nach BGP.** Man kündigt seine Netze bei einem Provider mit `network` an (das Präfix muss
  in der RIB sein; Origin *IGP*, Code `i`) oder durch Redistribution des IGP (`redistribute ospf`
  unter `address-family ipv4 unicast`; Origin *incomplete*, Code `?`, und MED = Metrik der Route im
  IGP). Der Filter ist unverzichtbar: ohne ihn gehen auch die privaten Transfernetze und alles, was
  das IGP gelernt hat, hinaus. Bei der Wahl des besten BGP-Pfads wird Origin `i` gegenüber `?`
  bevorzugt (nach der Länge des AS-Pfads).
- **Von BGP ins IGP.** **Niemals die vollständige Tabelle**: fast eine Million IPv4-Präfixe im
  Internet, die jeder OSPF-Router speichern und bei jeder Änderung neu berechnen müsste. Man gibt den
  internen Routern eine **Default-Route** (`default-information originate`, das dem Vorhandensein der
  vom Provider gelernten Default-Route folgt) und bei Bedarf einige ausgewählte Präfixe
  (`redistribute bgp route-map …` mit einer Präfixliste).
- RFC 8212 verlangt eine explizite Policy auf jeder eBGP-Sitzung (`bgp ebgp-requires-policy`, in FRR
  standardmäßig aktiv): ohne Route-Map in eingehender und in ausgehender Richtung wird nichts
  ausgetauscht.
""",
    "Résumer à la redistribution": "Zusammenfassen bei der Redistribution",
    """
Redistribuer beaucoup de petits réseaux grossit les tables de tout le domaine. S'ils sont
contigus, on les résume au point de redistribution :

- **OSPF** : `summary-address 10.1.0.0/21` (sous `router ospf`, sur l'ASBR) remplace tous les LSA
  externes contenus dans le préfixe par un seul ; `summary-address 10.1.0.0/21 tag 2` marque le
  résumé, `summary-address 10.1.0.0/21 no-advertise` supprime toute annonce. Le résumé remplace les
  routes au bout de quelques secondes (`aggregation timer`, 5 s par défaut). À ne pas confondre avec
  `area N range`, qui résume sur un ABR les routes **inter-aires** et n'agit pas sur les routes
  externes.
- **BGP** : `aggregate-address 10.1.0.0/21` (sous `address-family ipv4 unicast`) annonce le préfixe
  agrégé dès qu'au moins une route plus précise est dans la table BGP ; avec `summary-only`, les
  routes plus précises ne sont plus annoncées (elles restent dans la table, marquées `s`).
""": """
Viele kleine Netze zu redistribuieren vergrößert die Tabellen der ganzen Domäne. Wenn sie
zusammenhängend sind, fasst man sie am Redistributionspunkt zusammen:

- **OSPF**: `summary-address 10.1.0.0/21` (unter `router ospf`, auf dem ASBR) ersetzt alle im Präfix
  enthaltenen externen LSAs durch ein einziges; `summary-address 10.1.0.0/21 tag 2` versieht die
  Zusammenfassung mit einem Tag, `summary-address 10.1.0.0/21 no-advertise` unterdrückt jede
  Ankündigung. Die Zusammenfassung ersetzt die Routen nach einigen Sekunden (`aggregation timer`,
  standardmäßig 5 s). Nicht zu verwechseln mit `area N range`, das auf einem ABR die
  **Inter-Area**-Routen zusammenfasst und nicht auf die externen Routen wirkt.
- **BGP**: `aggregate-address 10.1.0.0/21` (unter `address-family ipv4 unicast`) kündigt das
  aggregierte Präfix an, sobald mindestens eine spezifischere Route in der BGP-Tabelle steht; mit
  `summary-only` werden die spezifischeren Routen nicht mehr angekündigt (sie bleiben in der Tabelle,
  markiert mit `s`).
""",
    "Les aires NSSA": "NSSA-Areas",
    """
Une aire **stub** n'accepte aucun LSA externe (type 5) : elle ne peut donc pas contenir d'ASBR ; un
routeur d'une aire stub qui redistribue n'annonce rien. L'aire **NSSA** (*Not-So-Stubby Area*, RFC
3101) lève cette limite tout en refusant toujours les routes externes du reste du domaine :

- l'ASBR d'une NSSA décrit ses routes externes dans des **LSA de type 7**, qui ne circulent que
  dans l'aire (`show ip ospf database nssa-external`) ; on parle de routes N1 et N2, l'équivalent
  de E1 et E2, mais FRR les affiche `N E1` et `N E2` dans `show ip ospf route` ;
- l'ABR **traduit** chaque LSA de type 7 en LSA de type 5 pour le reste du domaine : les autres
  aires voient une route externe ordinaire, **annoncée par l'ABR** (*Advertising Router*) ;
- les LSA de type 5 des autres aires n'entrent pas dans la NSSA ; l'ABR peut y injecter une route
  par défaut (`area N nssa default-information-originate`) ; `area N nssa no-summary` refuse en
  plus les routes inter-aires.

Comme `stub`, le type `nssa` est un champ des Hello : **tous** les routeurs de l'aire doivent le
déclarer (`area N nssa` sous `router ospf`), sinon l'adjacence ne se forme pas. Une aire est stub
ou NSSA, pas les deux : dans FRR, `area N nssa` remplace la ligne `area N stub`.
""": """
Eine **Stub**-Area akzeptiert keine externen LSAs (Typ 5): sie kann daher keinen ASBR enthalten; ein
Router einer Stub-Area, der redistribuiert, kündigt nichts an. Die **NSSA**-Area (*Not-So-Stubby
Area*, RFC 3101) hebt diese Grenze auf und lehnt dennoch weiterhin die externen Routen aus dem Rest
der Domäne ab:

- der ASBR einer NSSA beschreibt seine externen Routen in **LSAs vom Typ 7**, die nur innerhalb der
  Area verbreitet werden (`show ip ospf database nssa-external`); man spricht von N1- und N2-Routen,
  dem Gegenstück zu E1 und E2, aber FRR zeigt sie in `show ip ospf route` als `N E1` und `N E2` an;
- der ABR **übersetzt** jedes LSA vom Typ 7 in ein LSA vom Typ 5 für den Rest der Domäne: die anderen
  Areas sehen eine gewöhnliche externe Route, **angekündigt vom ABR** (*Advertising Router*);
- die LSAs vom Typ 5 der anderen Areas gelangen nicht in die NSSA; der ABR kann dort eine
  Default-Route einspeisen (`area N nssa default-information-originate`); `area N nssa no-summary`
  lehnt zusätzlich die Inter-Area-Routen ab.

Wie `stub` ist der Typ `nssa` ein Feld der Hellos: **alle** Router der Area müssen ihn deklarieren
(`area N nssa` unter `router ospf`), sonst bildet sich die Nachbarschaft nicht. Eine Area ist Stub
oder NSSA, nicht beides: In FRR ersetzt `area N nssa` die Zeile `area N stub`.
""",
    "FRR et vtysh": "FRR und vtysh",
    """
**FRRouting** (FRR) est fait de `zebra` (la RIB et l'interface avec le noyau), `staticd` et un
démon par protocole (`ripd`, `ospfd`, `bgpd`). On les configure avec `vtysh` :

```
vtysh                                  # le shell de configuration
configure terminal
 ip prefix-list LANS seq 10 permit 10.1.0.0/16 le 24
 route-map RIP-TO-OSPF permit 10
  match ip address prefix-list LANS
  exit
 router ospf
  redistribute rip route-map RIP-TO-OSPF
  exit
 end
write                                  # sauvegarde dans /etc/frr/frr.conf
```

Une ligne s'annule en la préfixant par `no` (`no redistribute rip`). Pour changer les options d'une
redistribution, on retape la commande complète. Une commande isolée depuis le shell :
`vtysh -c "show ip route"`.

| commande | ce qu'elle montre |
|----------|-------------------|
| `show ip route [P]` | la RIB : source, `[distance/métrique]`, route choisie `>` |
| `show ip ospf database external [P]` | les LSA de type 5 : *Advertising Router*, *Metric Type*, *Metric*, *External Route Tag* |
| `show ip ospf database nssa-external` | les LSA de type 7 |
| `show ip ospf route` | les routes calculées par OSPF (`N`, `N IA`, `N E1`, `N E2`) |
| `show ip ospf` | router-id, rôle d'ABR ou d'ASBR, type des aires |
| `show ip rip` | la table de RIP : métrique, source, étiquette (*Tag*) ; `R(r)` = redistribuée |
| `show ip rip status` | temporisateurs, interfaces, ligne `Redistributing:` |
| `show bgp ipv4 unicast [P]` | la table BGP : MED (*Metric*), origine (`i`, `?`), `s` = supprimée |
| `show route-map`, `show ip prefix-list` | les filtres et leurs compteurs |
| `traceroute -n IP` | le chemin réellement suivi : dans une boucle, les mêmes routeurs reviennent |

Documentation : [FRR — OSPFv2](https://docs.frrouting.org/en/latest/ospfd.html),
[RIP](https://docs.frrouting.org/en/latest/ripd.html), [BGP](https://docs.frrouting.org/en/latest/bgp.html),
[route-maps](https://docs.frrouting.org/en/latest/routemap.html).
""": """
**FRRouting** (FRR) besteht aus `zebra` (die RIB und die Anbindung an den Kernel), `staticd` und
einem Daemon pro Protokoll (`ripd`, `ospfd`, `bgpd`). Man konfiguriert sie mit `vtysh`:

```
vtysh                                  # die Konfigurations-Shell
configure terminal
 ip prefix-list LANS seq 10 permit 10.1.0.0/16 le 24
 route-map RIP-TO-OSPF permit 10
  match ip address prefix-list LANS
  exit
 router ospf
  redistribute rip route-map RIP-TO-OSPF
  exit
 end
write                                  # speichert in /etc/frr/frr.conf
```

Eine Zeile wird aufgehoben, indem man ihr `no` voranstellt (`no redistribute rip`). Um die Optionen
einer Redistribution zu ändern, gibt man den vollständigen Befehl erneut ein. Ein einzelner Befehl
aus der Shell: `vtysh -c "show ip route"`.

| Befehl | was er zeigt |
|--------|--------------|
| `show ip route [P]` | die RIB: Quelle, `[Distanz/Metrik]`, ausgewählte Route `>` |
| `show ip ospf database external [P]` | die LSAs vom Typ 5: *Advertising Router*, *Metric Type*, *Metric*, *External Route Tag* |
| `show ip ospf database nssa-external` | die LSAs vom Typ 7 |
| `show ip ospf route` | die von OSPF berechneten Routen (`N`, `N IA`, `N E1`, `N E2`) |
| `show ip ospf` | Router-ID, Rolle als ABR oder ASBR, Typ der Areas |
| `show ip rip` | die RIP-Tabelle: Metrik, Quelle, Tag (Spalte *Tag*); `R(r)` = redistribuiert |
| `show ip rip status` | Timer, Interfaces, Zeile `Redistributing:` |
| `show bgp ipv4 unicast [P]` | die BGP-Tabelle: MED (*Metric*), Origin (`i`, `?`), `s` = unterdrückt |
| `show route-map`, `show ip prefix-list` | die Filter und ihre Zähler |
| `traceroute -n IP` | der tatsächlich genommene Pfad: in einer Schleife tauchen dieselben Router wieder auf |

Dokumentation: [FRR — OSPFv2](https://docs.frrouting.org/en/latest/ospfd.html),
[RIP](https://docs.frrouting.org/en/latest/ripd.html), [BGP](https://docs.frrouting.org/en/latest/bgp.html),
[Route-Maps](https://docs.frrouting.org/en/latest/routemap.html).
""",
    "Diagnostic": "Diagnose",
    """
| symptôme | causes à vérifier |
|----------|-------------------|
| la route n'arrive pas dans l'autre domaine | redistribution absente ou configurée dans le mauvais protocole ; route-map qui refuse tout (liste de préfixes sans `le`, route-map inexistante ou réduite à un `deny`) ; route non choisie dans la RIB du point de redistribution (source de distance plus faible, route du noyau, statique inactive) |
| le point de redistribution annonce la route dans RIP, son voisin ne l'a pas dans `show ip rip` | métrique d'amorçage de 15 ou plus : la route arrive à 16 (`tcpdump` montre la métrique annoncée) |
| un réseau d'interconnexion manque | réseau connecté du point de redistribution : `redistribute connected` |
| la route par défaut n'est pas annoncée | `redistribute static` ne la porte pas : `default-information originate` ; pas de route par défaut active sur le routeur |
| les paquets tournent (`traceroute` répète les mêmes routeurs) | redistribution mutuelle en plusieurs points sans étiquettes ni distances adaptées |
| détour par l'autre domaine alors qu'un voisin direct a la route | distance : la route externe d'OSPF (110) bat la route RIP (120) |
| une distance modifiée reste sans effet | elle ne vaut que pour les routes installées ensuite : `clear ip ospf process` |
| des réseaux privés partent chez l'opérateur | redistribution dans BGP sans filtre |
| une route externe n'entre pas dans une aire | aire stub ou NSSA (normal) ; ASBR dans une aire stub : passer l'aire en NSSA |
""": """
| Symptom | zu prüfende Ursachen |
|---------|----------------------|
| die Route kommt nicht in der anderen Domäne an | Redistribution fehlt oder ist im falschen Protokoll konfiguriert; Route-Map, die alles ablehnt (Präfixliste ohne `le`, nicht existierende oder auf ein `deny` reduzierte Route-Map); Route in der RIB des Redistributionspunkts nicht ausgewählt (Quelle mit kleinerer Distanz, Kernel-Route, inaktive statische Route) |
| der Redistributionspunkt kündigt die Route in RIP an, sein Nachbar hat sie nicht in `show ip rip` | Seed-Metrik von 15 oder mehr: Die Route kommt mit 16 an (`tcpdump` zeigt die angekündigte Metrik) |
| ein Transfernetz fehlt | verbundenes Netz des Redistributionspunkts: `redistribute connected` |
| die Default-Route wird nicht angekündigt | `redistribute static` nimmt sie nicht mit: `default-information originate`; keine aktive Default-Route auf dem Router |
| die Pakete kreisen (`traceroute` wiederholt dieselben Router) | gegenseitige Redistribution an mehreren Punkten ohne passende Tags oder Distanzen |
| Umweg durch die andere Domäne, obwohl ein direkter Nachbar die Route hat | Distanz: die externe OSPF-Route (110) schlägt die RIP-Route (120) |
| eine geänderte Distanz bleibt wirkungslos | sie gilt nur für die danach installierten Routen: `clear ip ospf process` |
| private Netze gehen zum Provider hinaus | Redistribution in BGP ohne Filter |
| eine externe Route gelangt nicht in eine Area | Stub- oder NSSA-Area (normal); ASBR in einer Stub-Area: die Area in eine NSSA umwandeln |
""",
    "Partie 1 : solution (statiques, connectés, noyau)": "Teil 1: Lösung (statisch, verbunden, Kernel)",
    "Partie 2 : solution (RIP et OSPF, un point)": "Teil 2: Lösung (RIP und OSPF, ein Punkt)",
    "Partie 3 : solution (deux points, étiquettes)": "Teil 3: Lösung (zwei Punkte, Tags)",
    "Partie 4 : solution (OSPF et BGP)": "Teil 4: Lösung (OSPF und BGP)",
    "Partie 5 : solution (dépannage)": "Teil 5: Lösung (Fehlersuche)",
    "Bonus : solution (résumé sur l'ASBR)": "Bonus: Lösung (Zusammenfassung auf dem ASBR)",
    "Bonus : solution (NSSA)": "Bonus: Lösung (NSSA)",
    "Bonus : solution (agrégation BGP)": "Bonus: Lösung (BGP-Aggregation)",
    "1 — routes statiques, connectées et du noyau dans OSPF": "1 — statische, verbundene und Kernel-Routen in OSPF",
    "`stat_asbr` (à configurer), `stat_ospf1`, `stat_gw`, `stat_h1`, `stat_h2`": "`stat_asbr` (zu konfigurieren), `stat_ospf1`, `stat_gw`, `stat_h1`, `stat_h2`",
    "2 — RIP et OSPF, un point de redistribution": "2 — RIP und OSPF, ein Redistributionspunkt",
    "`mut_b` (à configurer), `mut_rip1`, `mut_ospf1`, `mut_h1`, `mut_h2`": "`mut_b` (zu konfigurieren), `mut_rip1`, `mut_ospf1`, `mut_h1`, `mut_h2`",
    "3 — RIP et OSPF, deux points de redistribution": "3 — RIP und OSPF, zwei Redistributionspunkte",
    "`dual_b1`, `dual_b2` (à configurer), `dual_rip1` à `dual_rip3`, `dual_ospf1`, `dual_h1`, `dual_h2`": "`dual_b1`, `dual_b2` (zu konfigurieren), `dual_rip1` bis `dual_rip3`, `dual_ospf1`, `dual_h1`, `dual_h2`",
    "4 — OSPF et BGP": "4 — OSPF und BGP",
    "`edge_b` (à configurer), `edge_ospf1`, `edge_h1`, `edge_inet` ; `edge_isp` sans terminal": "`edge_b` (zu konfigurieren), `edge_ospf1`, `edge_h1`, `edge_inet`; `edge_isp` ohne Terminal",
    "5 — dépannage": "5 — Fehlersuche",
    "`fix_b` (à corriger), `fix_rip1`, `fix_ospf1`, `fix_gw`, `fix_h1`, `fix_h2`": "`fix_b` (zu korrigieren), `fix_rip1`, `fix_ospf1`, `fix_gw`, `fix_h1`, `fix_h2`",
    "bonus — résumé sur un ASBR": "Bonus — Zusammenfassung auf einem ASBR",
    "`sum_asbr` (à configurer), `sum_ospf1`, `sum_gw`": "`sum_asbr` (zu konfigurieren), `sum_ospf1`, `sum_gw`",
    "bonus — aire NSSA": "Bonus — NSSA-Area",
    "`nssa_abr`, `nssa_asbr` (à configurer), `nssa_core`, `nssa_gw`": "`nssa_abr`, `nssa_asbr` (zu konfigurieren), `nssa_core`, `nssa_gw`",
    "bonus — agrégation BGP": "Bonus — BGP-Aggregation",
    "`agg_b` (à configurer), `agg_ospf1` ; `agg_isp` sans terminal": "`agg_b` (zu konfigurieren), `agg_ospf1`; `agg_isp` ohne Terminal",
    "| `stat_far1` à `stat_far3` | `{far1}`, `{far2}`, `{far3}` | `lo` de `stat_gw` (`.1`) |": "| `stat_far1` bis `stat_far3` | `{far1}`, `{far2}`, `{far3}` | `lo` von `stat_gw` (`.1`) |",
    "| `internet` | `{inet}` | `lo` de `stat_gw` |": "| `internet` | `{inet}` | `lo` von `stat_gw` |",
    "| `fix_srv` | `{srv}` | `lo` de `fix_gw` (`.1`) |": "| `fix_srv` | `{srv}` | `lo` von `fix_gw` (`.1`) |",
    "| `sum_block` | `{block}` ({count} /24) | `lo` de `sum_gw` (`.1` de chaque /24) |": "| `sum_block` | `{block}` ({count} /24) | `lo` von `sum_gw` (`.1` jedes /24) |",
    "| `nssa_ext1`, `nssa_ext2` | `{e1}`, `{e2}` | `lo` de `nssa_gw` (`.1`) |": "| `nssa_ext1`, `nssa_ext2` | `{e1}`, `{e2}` | `lo` von `nssa_gw` (`.1`) |",
    "| `nssa_coreext` | `{coreext}` | route statique (`blackhole`) de `nssa_core` |": "| `nssa_coreext` | `{coreext}` | statische Route (`blackhole`) von `nssa_core` |",
    "| `edge_partner` | `{partner}` | `lo` de `edge_isp` (`.1`, nom `partner`) |": "| `edge_partner` | `{partner}` | `lo` von `edge_isp` (`.1`, Name `partner`) |",
    "| `edge_inet1`, `edge_inet2` | `{i1}`, `{i2}` | `lo` de `edge_isp` |": "| `edge_inet1`, `edge_inet2` | `{i1}`, `{i2}` | `lo` von `edge_isp` |",
    "| `agg_company` | `{company}` ({count} /24) | interfaces `dum0` à `dum{last}` de `agg_ospf1` |": "| `agg_company` | `{company}` ({count} /24) | Interfaces `dum0` bis `dum{last}` von `agg_ospf1` |",
    "| `dual_tagr`, `dual_tago` | `{tagr}`, `{tago}` | routes de test (`blackhole`) de `dual_ospf1` et `dual_rip2` |": "| `dual_tagr`, `dual_tago` | `{tagr}`, `{tago}` | Testrouten (`blackhole`) von `dual_ospf1` und `dual_rip2` |",
    "Organisation du TP": "Aufbau des Labors",
    """
Lisez l'onglet **Informations** : il présente la redistribution (sources, distance administrative,
métriques, route-maps et étiquettes, route par défaut, plusieurs points de redistribution, BGP,
résumés, aires NSSA) et les commandes de FRR utiles.

**Le réseau.** Il est fait de **huit sites indépendants**, un par partie, chacun avec sa couleur
sur le schéma.

| partie | site | machines |
|--------|------|----------|
{site_rows}

- Les routeurs font tourner **FRRouting** (FRR) : configurez-les avec `vtysh` (section
  @@ref:frr@@). Dans chaque site, les protocoles de routage eux-mêmes sont **déjà configurés et
  fonctionnent** (adjacences OSPF établies, RIP actif) : vous n'avez à écrire que la redistribution,
  ses filtres et ses réglages.
- OSPF : une seule aire, l'aire 0 (sauf le site `nssa`) ; les liens entre routeurs sont déclarés
  point à point (`ip ospf network point-to-point`), d'où un coût de 10 par lien et pas d'élection de
  DR. Les réseaux d'hôtes sont passifs.
- RIP : version 2, temporisateurs raccourcis pour le TP (`timers basic {upd} {tmo} {gc}` : une
  mise à jour toutes les {upd} s au lieu de 30).
- Chaque routeur a un router-id fixé dans sa configuration : {rid_rows}.
- Les hôtes et les passerelles (`*_gw`) ont une route par défaut vers leur routeur ; les réseaux
  `stat_far*`, `fix_srv`, `nssa_ext*` et les {sum_count} /24 de `sum_block` sont portés par
  l'interface `lo` des passerelles.
- Les fichiers `/etc/hosts` contiennent les noms : `mut_b-eth1` désigne l'adresse de l'interface
  `eth1` de `mut_b`.
- AS de l'entreprise (sites `edge` et `agg`) : **{asn}** ; opérateur : AS {isp_as}.

**Plan d'adressage.** Les liens entre deux machines sont des /30, les autres réseaux des /24.

| réseau | préfixe | interfaces |
|--------|---------|------------|
{addressing}

**Consignes.**

- Les parties sont **indépendantes** : faites-les dans l'ordre que vous voulez. Une partie terminée
  rapporte tous ses points, quel que soit l'état des autres.
- Ne modifiez que les routeurs indiqués « à configurer » : les autres sont les références par
  lesquelles l'évaluation regarde le résultat.
- Enregistrez la configuration de FRR (`write` dans `vtysh`).

**Évaluation.** Chaque évaluation lit vos réponses, les bases OSPF (LSA externes, routes), les tables
de RIP et de BGP et les tables de routage des routeurs de référence, et lance des `ping` entre les
hôtes. Après une modification, laissez à RIP le temps d'une mise à jour ({upd} s) avant d'évaluer.
""": """
Lesen Sie den Reiter **Informationen**: er stellt die Redistribution vor (Quellen, administrative
Distanz, Metriken, Route-Maps und Tags, Default-Route, mehrere Redistributionspunkte, BGP,
Zusammenfassungen, NSSA-Areas) sowie die nützlichen FRR-Befehle.

**Das Netz.** Es besteht aus **acht unabhängigen Standorten**, einem pro Teil, jeder mit seiner
eigenen Farbe im Schema.

| Teil | Standort | Maschinen |
|------|----------|-----------|
{site_rows}

- Auf den Routern läuft **FRRouting** (FRR): konfigurieren Sie sie mit `vtysh` (Abschnitt
  @@ref:frr@@). An jedem Standort sind die Routing-Protokolle selbst **bereits konfiguriert und
  funktionieren** (OSPF-Nachbarschaften aufgebaut, RIP aktiv): Sie müssen nur die Redistribution,
  ihre Filter und ihre Einstellungen schreiben.
- OSPF: eine einzige Area, die Area 0 (außer am Standort `nssa`); die Links zwischen Routern sind als
  Punkt-zu-Punkt deklariert (`ip ospf network point-to-point`), daher Kosten von 10 pro Link und
  keine DR-Wahl. Die Host-Netze sind passiv.
- RIP: Version 2, Timer für das Labor verkürzt (`timers basic {upd} {tmo} {gc}`: ein Update alle
  {upd} s statt 30).
- Jeder Router hat eine in seiner Konfiguration festgelegte Router-ID: {rid_rows}.
- Die Hosts und die Gateways (`*_gw`) haben eine Default-Route zu ihrem Router; die Netze
  `stat_far*`, `fix_srv`, `nssa_ext*` und die {sum_count} /24-Netze von `sum_block` liegen auf dem
  Interface `lo` der Gateways.
- Die Dateien `/etc/hosts` enthalten die Namen: `mut_b-eth1` bezeichnet die Adresse des Interfaces
  `eth1` von `mut_b`.
- AS des Unternehmens (Standorte `edge` und `agg`): **{asn}**; Provider: AS {isp_as}.

**Adressplan.** Die Links zwischen zwei Maschinen sind /30-Netze, die anderen Netze /24-Netze.

| Netz | Präfix | Interfaces |
|------|--------|------------|
{addressing}

**Hinweise.**

- Die Teile sind **unabhängig**: bearbeiten Sie sie in beliebiger Reihenfolge. Ein abgeschlossener
  Teil bringt alle seine Punkte, unabhängig vom Zustand der anderen.
- Ändern Sie nur die als „zu konfigurieren“ angegebenen Router: die anderen sind die Referenzen, über
  die die Bewertung das Ergebnis betrachtet.
- Speichern Sie die FRR-Konfiguration (`write` in `vtysh`).

**Bewertung.** Jede Bewertung liest Ihre Antworten, die OSPF-Datenbanken (externe LSAs, Routen), die
RIP- und BGP-Tabellen und die Routingtabellen der Referenzrouter und startet `ping`s zwischen den
Hosts. Lassen Sie RIP nach einer Änderung die Zeit eines Updates ({upd} s), bevor Sie die Bewertung
starten.
""",
    """
**Pour l'enseignant.** Chaque question se termine par sa solution pour les valeurs de cette
instance. Les états `solve_stat`, `solve_mut`, `solve_dual`, `solve_edge`, `solve_fix`, `solve_sum`,
`solve_nssa` et `solve_agg` (onglet *Appliquer une configuration*) appliquent la solution d'une
seule partie, attendent que les routes attendues soient en place (au plus {wait} s) et remplissent
ses formulaires. L'état `final` les applique toutes : une évaluation lancée dès son retour donne
tous les points, bonus compris.

Valeurs de cette instance : métriques {lan} (`stat_lan`, E2), {far} (`stat_far*`, E1), {mut} (RIP
vers OSPF sur `mut_b`, E1), amorçage RIP {seed} (`mut_b`), {edge} (préfixe partenaire, E1) ;
étiquettes {trip} (RIP vers OSPF) et {tospf} (OSPF vers RIP) sur le site `dual`, {tsum} pour le
résumé du site `sum`.

Les pannes du site `fix` (sur `fix_b`) : `redistribute ospf metric {bad}` sous `router rip` ;
`RIP-NETS` = `{block}` sans `le` ; route statique vers `{srv}` par `{wrong}` (au lieu de `{gw}`) ;
pas de `redistribute connected` sous `router ospf`. Sur le site `dual`, `dual_b1` redistribue dès
le départ dans les deux sens sans route-map.
""": """
**Für die Lehrkraft.** Jede Frage endet mit ihrer Lösung für die Werte dieser Instanz. Die Zustände
`solve_stat`, `solve_mut`, `solve_dual`, `solve_edge`, `solve_fix`, `solve_sum`, `solve_nssa` und
`solve_agg` (Reiter *Konfiguration anwenden*) wenden die Lösung eines einzigen Teils an, warten, bis
die erwarteten Routen vorhanden sind (höchstens {wait} s), und füllen seine Formulare aus. Der
Zustand `final` wendet sie alle an: eine Bewertung, die gleich nach seiner Rückkehr gestartet wird,
ergibt alle Punkte, Bonus inbegriffen.

Werte dieser Instanz: Metriken {lan} (`stat_lan`, E2), {far} (`stat_far*`, E1), {mut} (RIP nach OSPF
auf `mut_b`, E1), RIP-Seed-Metrik {seed} (`mut_b`), {edge} (Partnerpräfix, E1); Tags {trip} (RIP nach
OSPF) und {tospf} (OSPF nach RIP) am Standort `dual`, {tsum} für die Zusammenfassung des Standorts
`sum`.

Die Fehler des Standorts `fix` (auf `fix_b`): `redistribute ospf metric {bad}` unter `router rip`;
`RIP-NETS` = `{block}` ohne `le`; statische Route nach `{srv}` über `{wrong}` (statt `{gw}`); kein
`redistribute connected` unter `router ospf`. Am Standort `dual` redistribuiert `dual_b1` von Anfang
an in beide Richtungen, ohne Route-Map.
""",
    "Partie 1 — routes statiques, connectées et du noyau dans OSPF (site stat)": "Teil 1 — statische, verbundene und Kernel-Routen in OSPF (Standort stat)",
    "Annoncer dans OSPF des réseaux qui n'y sont pas": "Netze in OSPF ankündigen, die nicht darin enthalten sind",
    """
`stat_asbr` et `stat_ospf1` forment un domaine OSPF ; seul le lien `stat_l12` y est déclaré du côté
de `stat_asbr`. `stat_asbr` a en plus trois réseaux qui ne sont pas dans OSPF : `stat_lan` (eth0,
les serveurs, dont `stat_h1`), `stat_mgmt` (eth1, l'administration) et `stat_lgw` (eth3, le lien
vers la passerelle `stat_gw`). Derrière `stat_gw` se trouvent les réseaux d'un partenaire,
`stat_far1` `{far1}`, `stat_far2` `{far2}` et `stat_far3` `{far3}`, ainsi que l'accès à Internet
(l'adresse `internet`, `{inet}`). Un collègue a déjà ajouté une route vers `{far3}` avec
`ip route add`.

Sur `stat_asbr` uniquement :

1. créez dans FRR des routes statiques vers `stat_far1` et `stat_far2` et une route par défaut, par
   `stat_gw` (`{gw}`) ;
2. faites annoncer dans OSPF (sections @@ref:sources@@, @@ref:policy@@ et @@ref:default@@) :
   - `stat_lan` en route externe de **type 2**, métrique **{lan}** ;
   - `stat_far1`, `stat_far2` **et** `stat_far3` en routes externes de **type 1**, métrique
     **{far}** ;
   - la route par défaut ;
   - **et rien d'autre** : ni `stat_mgmt`, ni `stat_lgw`, ni `stat_l12`.

Vérifiez sur `stat_ospf1` (`show ip ospf database external`, `show ip ospf route`, `ip route`), puis
depuis `stat_h2` : `ping` vers `stat_h1`, vers `{far1_host}` et vers `internet`. Pourquoi
`stat_far3` n'apparaît-il pas d'abord ?
""": """
`stat_asbr` und `stat_ospf1` bilden eine OSPF-Domäne; auf der Seite von `stat_asbr` ist nur der Link
`stat_l12` darin deklariert. `stat_asbr` hat außerdem drei Netze, die nicht in OSPF sind: `stat_lan`
(eth0, die Server, darunter `stat_h1`), `stat_mgmt` (eth1, die Administration) und `stat_lgw` (eth3,
der Link zum Gateway `stat_gw`). Hinter `stat_gw` liegen die Netze eines Partners, `stat_far1`
`{far1}`, `stat_far2` `{far2}` und `stat_far3` `{far3}`, sowie der Zugang zum Internet (die Adresse
`internet`, `{inet}`). Ein Kollege hat bereits mit `ip route add` eine Route nach `{far3}`
hinzugefügt.

Nur auf `stat_asbr`:

1. Legen Sie in FRR statische Routen nach `stat_far1` und `stat_far2` und eine Default-Route an,
   über `stat_gw` (`{gw}`);
2. Lassen Sie in OSPF ankündigen (Abschnitte @@ref:sources@@, @@ref:policy@@ und @@ref:default@@):
   - `stat_lan` als externe Route vom **Typ 2**, Metrik **{lan}**;
   - `stat_far1`, `stat_far2` **und** `stat_far3` als externe Routen vom **Typ 1**, Metrik
     **{far}**;
   - die Default-Route;
   - **und nichts anderes**: weder `stat_mgmt` noch `stat_lgw` noch `stat_l12`.

Prüfen Sie auf `stat_ospf1` (`show ip ospf database external`, `show ip ospf route`, `ip route`),
dann von `stat_h2` aus: `ping` nach `stat_h1`, nach `{far1_host}` und nach `internet`. Warum
erscheint `stat_far3` zunächst nicht?
""",
    """
**Indice 1.** Les sources à redistribuer sont comparées dans la section @@ref:sources@@, le filtre et
ses actions `set` dans la section @@ref:policy@@, la route par défaut dans la section @@ref:default@@.
L'exemple de la section @@ref:frr@@ montre la suite complète des commandes, de `vtysh` à `write`.
""": """
**Hinweis 1.** Die Quellen einer Redistribution vergleicht Abschnitt @@ref:sources@@, der Filter und
seine `set`-Aktionen stehen in Abschnitt @@ref:policy@@, die Default-Route in Abschnitt @@ref:default@@.
Das Beispiel in Abschnitt @@ref:frr@@ zeigt die vollständige Befehlsfolge, von `vtysh` bis `write`.
""",
    """
**Indice 2.**

- Sur `stat_asbr`, `show ip route {far3}` donne toutes les routes connues vers ce préfixe et leur
  source. Seule celle qui est marquée `best` peut être redistribuée : ajoutez la vôtre, puis voyez
  laquelle gagne.
- Une ligne `redistribute` sans option annonce des routes `N E2` avec la métrique par défaut. Retapez la
  ligne entière avec ses options, elle remplace la première.
- Sans filtre, `redistribute connected` annonce aussi `stat_mgmt` et `stat_lgw`. Avec le nom d'une
  route-map qui n'existe pas (une faute de frappe), il n'annonce plus rien.
- Comptez les routes externes de `show ip ospf route` sur `stat_ospf1` : il en faut **cinq**. Après une
  modification, attendez quelques secondes : `ospfd` espace de 5 s deux versions d'une même annonce.
""": """
**Hinweis 2.**

- Auf `stat_asbr` gibt `show ip route {far3}` alle bekannten Routen zu diesem Präfix und ihre Quelle
  aus. Nur die mit `best` markierte kann redistribuiert werden: Fügen Sie Ihre hinzu und sehen Sie dann
  nach, welche gewinnt.
- Eine `redistribute`-Zeile ohne Option kündigt `N E2`-Routen mit der Standardmetrik an. Geben Sie die
  ganze Zeile mit ihren Optionen erneut ein, sie ersetzt die erste.
- Ohne Filter kündigt `redistribute connected` auch `stat_mgmt` und `stat_lgw` an. Mit dem Namen einer
  Route-Map, die es nicht gibt (ein Tippfehler), kündigt es gar nichts mehr an.
- Zählen Sie die externen Routen von `show ip ospf route` auf `stat_ospf1`: Es müssen **fünf** sein.
  Warten Sie nach einer Änderung einige Sekunden: `ospfd` lässt 5 s zwischen zwei Versionen derselben
  Ankündigung.
""",
    """
**Indice 3.** Sur `stat_asbr`, dans le shell, retirez la route du collègue :

```
{sh}
```

Puis dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`.
""": """
**Hinweis 3.** Entfernen Sie auf `stat_asbr` in der Shell die Route des Kollegen:

```
{sh}
```

Dann in `vtysh`, nach `configure terminal`:

```
{conf}
```

Schließen Sie mit `end` und `write` ab.
""",
    """
**Solution.**

{solution}

La route vers `{far3}` ajoutée par `ip route add` est une route **du noyau** (`K` dans `show ip
route`), pas une route statique de FRR : `redistribute static` ne la voit pas. Une route statique
de FRR vers le même préfixe ne suffit pas tant que la route du noyau existe : distance 0 contre 1,
la route du noyau reste choisie. On la supprime (`ip route del`), ou bien on ajoute
`redistribute kernel metric-type 1 metric {far}`. La route par défaut n'est jamais emportée par
`redistribute static` : `default-information originate` (type 2, métrique 10).

Évaluation (LSA externes vus par `stat_ospf1`) : `stat_lan` (3 : type 2, métrique {lan}),
`stat_filter` (2 : aucun LSA externe de `stat_asbr` pour `stat_mgmt`, `stat_lgw`, `stat_l12`,
compté si `stat_lan` l'est), `stat_far` (4 : `stat_far1`, `stat_far2` en type 1, métrique {far}),
`stat_kernel` (3 : `stat_far3` de même), `stat_default` (3 : route par défaut de `stat_ospf1` par
`stat_asbr`), `stat_ping` (3 : `stat_h2` joint `stat_h1`, `stat_far1`, `internet`).
""": """
**Lösung.**

{solution}

Die mit `ip route add` hinzugefügte Route nach `{far3}` ist eine **Kernel**-Route (`K` in
`show ip route`), keine statische Route von FRR: `redistribute static` sieht sie nicht. Eine
statische FRR-Route zum selben Präfix reicht nicht, solange die Kernel-Route existiert: Distanz 0
gegen 1, die Kernel-Route bleibt ausgewählt. Man löscht sie (`ip route del`) oder fügt
`redistribute kernel metric-type 1 metric {far}` hinzu. Die Default-Route wird nie von
`redistribute static` mitgenommen: `default-information originate` (Typ 2, Metrik 10).

Bewertung (externe LSAs aus Sicht von `stat_ospf1`): `stat_lan` (3: Typ 2, Metrik {lan}),
`stat_filter` (2: kein externes LSA von `stat_asbr` für `stat_mgmt`, `stat_lgw`, `stat_l12`,
gezählt, wenn `stat_lan` gezählt wird), `stat_far` (4: `stat_far1`, `stat_far2` als Typ 1, Metrik
{far}), `stat_kernel` (3: `stat_far3` ebenso), `stat_default` (3: Default-Route von `stat_ospf1` über
`stat_asbr`), `stat_ping` (3: `stat_h2` erreicht `stat_h1`, `stat_far1`, `internet`).
""",
    "Observations sur le site stat": "Beobachtungen zum Standort stat",
    """
- coût de la route de `stat_ospf1` vers `stat_far1` dans `show ip ospf route` : @@{cost_far:[0-9]+}@@
- distance administrative de cette route dans `show ip route` : @@{dist_ospf:[0-9]+}@@
- distance administrative d'une route ajoutée par `ip route add` (FRR) : @@{dist_kernel:[0-9]+}@@
- `redistribute static` n'annonçait pas `stat_far3` parce que :
  @@{kernel:>c'est une route du noyau, pas une route statique de FRR>>>kernel|stat_gw ne répond pas sur cette adresse>>>gw|redistribute static n'emporte que deux routes>>>count|il manque une commande network pour ce préfixe>>>network}@@
- la route par défaut n'est pas annoncée par `redistribute static` parce que :
  @@{default:>la route par défaut ne suit jamais redistribute : il faut default-information originate>>>dio|il faut redistribute kernel>>>kernel|stat_ospf1 la filtre>>>filtered|OSPF ne sait pas transporter de route par défaut>>>never}@@
""": """
- Kosten der Route von `stat_ospf1` nach `stat_far1` in `show ip ospf route`: @@{cost_far:[0-9]+}@@
- administrative Distanz dieser Route in `show ip route`: @@{dist_ospf:[0-9]+}@@
- administrative Distanz einer mit `ip route add` hinzugefügten Route (FRR): @@{dist_kernel:[0-9]+}@@
- `redistribute static` kündigte `stat_far3` nicht an, denn:
  @@{kernel:>es ist eine Kernel-Route, keine statische Route von FRR>>>kernel|stat_gw antwortet nicht auf dieser Adresse>>>gw|redistribute static nimmt nur zwei Routen mit>>>count|für dieses Präfix fehlt ein network-Befehl>>>network}@@
- die Default-Route wird von `redistribute static` nicht angekündigt, denn:
  @@{default:>die Default-Route folgt nie redistribute: default-information originate ist nötig>>>dio|redistribute kernel ist nötig>>>kernel|stat_ospf1 filtert sie>>>filtered|OSPF kann keine Default-Route transportieren>>>never}@@
""",
    """
**Indice 1.** Le coût et la première distance se lisent sur `stat_ospf1`, à la ligne de `stat_far1` :
`show ip ospf route` pour l'un, `show ip route` pour l'autre. La distance d'une route ajoutée par
`ip route add` est dans le tableau de la section @@ref:rib@@. Les deux choix : sections @@ref:sources@@
et @@ref:default@@.
""": """
**Hinweis 1.** Die Kosten und die erste Distanz lesen Sie auf `stat_ospf1` in der Zeile von `stat_far1`
ab: die einen in `show ip ospf route`, die andere in `show ip route`. Die Distanz einer mit
`ip route add` hinzugefügten Route steht in der Tabelle in Abschnitt @@ref:rib@@. Die beiden
Auswahlfelder: Abschnitte @@ref:sources@@ und @@ref:default@@.
""",
    """
**Indice 2.**

- `show ip ospf route` met un nombre entre crochets pour une route `N E1`, deux pour une route `N E2`.
  Si vous en voyez deux pour `stat_far1`, le type demandé dans la partie 1 n'est pas encore en place.
- `show ip route` écrit `[distance/métrique]` : la distance est le premier des deux nombres.
- Pour les deux choix, comparez sur `stat_asbr` la lettre de chaque route dans `show ip route` avec le
  nom de la source que vous donnez à `redistribute`, puis cherchez la route par défaut chez `stat_ospf1`
  avec la seule redistribution.
""": """
**Hinweis 2.**

- `show ip ospf route` schreibt bei einer `N E1`-Route eine Zahl in eckige Klammern, bei einer
  `N E2`-Route zwei. Sehen Sie bei `stat_far1` zwei, ist der in Teil 1 verlangte Typ noch nicht gesetzt.
- `show ip route` schreibt `[Distanz/Metrik]`: Die Distanz ist die erste der beiden Zahlen.
- Vergleichen Sie für die beiden Auswahlfelder auf `stat_asbr` den Buchstaben jeder Route in
  `show ip route` mit dem Namen der Quelle, die Sie `redistribute` geben, und suchen Sie dann auf
  `stat_ospf1` die Default-Route, solange nur die Redistribution eingerichtet ist.
""",
    """
**Indice 3.** Sur `stat_ospf1`, dans `vtysh` :

```
show ip ospf route
show ip route {far1}
```

- Coût : le nombre entre crochets de la ligne `N E1 {far1}`. Il se vérifie : la métrique demandée dans
  la partie 1, plus le coût jusqu'à l'ASBR (la ligne `R` de la table des routeurs).
- Première distance : le mot `distance` de la seconde commande.
- Distance d'une route ajoutée par `ip route add` : `show ip route {far3}` sur `stat_asbr` tant que la
  route du collègue y est ; ensuite, la ligne qui cite `ip route add` dans le tableau de la section
  @@ref:rib@@.
""": """
**Hinweis 3.** Auf `stat_ospf1`, in `vtysh`:

```
show ip ospf route
show ip route {far1}
```

- Kosten: die Zahl in eckigen Klammern in der Zeile `N E1 {far1}`. Sie lässt sich nachrechnen: die in
  Teil 1 verlangte Metrik plus die Kosten bis zum ASBR (die Zeile `R` der Router-Tabelle).
- Erste Distanz: das Wort `distance` im zweiten Befehl.
- Distanz einer mit `ip route add` hinzugefügten Route: `show ip route {far3}` auf `stat_asbr`, solange
  die Route des Kollegen dort steht; danach die Zeile mit `ip route add` in der Tabelle in Abschnitt
  @@ref:rib@@.
""",
    """
**Solution.** Coût **{cost}** (route E1 : {far} + {dc} pour le lien) ; distance **{dospf}** ;
distance **{dkern}** ; **une route du noyau** ; **default-information originate**.

Évaluation : `stat_q_cost`, `stat_q_dist` (1 chacun ; les deux distances pour le second) et, pour
l'enseignant seulement (choix dans une liste), `stat_q_kernel`, `stat_q_default` (1 chacun).
""": """
**Lösung.** Kosten **{cost}** (E1-Route: {far} + {dc} für den Link); Distanz **{dospf}**;
Distanz **{dkern}**; **eine Kernel-Route**; **default-information originate**.

Bewertung: `stat_q_cost`, `stat_q_dist` (je 1; beide Distanzen für die zweite) und, nur für die
Lehrkraft (Auswahl aus einer Liste), `stat_q_kernel`, `stat_q_default` (je 1).
""",
    "stat_lan annoncé en externe de type 2 avec sa métrique": "stat_lan als externe Route vom Typ 2 mit seiner Metrik angekündigt",
    "aucun autre réseau connecté de stat_asbr annoncé": "kein anderes verbundenes Netz von stat_asbr angekündigt",
    "stat_far1 et stat_far2 en externes de type 1 avec leur métrique": "stat_far1 und stat_far2 als externe Routen vom Typ 1 mit ihrer Metrik",
    "stat_far3, ajouté par ip route add, annoncé de même": "stat_far3, mit ip route add hinzugefügt, ebenso angekündigt",
    "route par défaut annoncée par stat_asbr": "Default-Route von stat_asbr angekündigt",
    "stat_h2 joint stat_h1, stat_far1 et internet": "stat_h2 erreicht stat_h1, stat_far1 und internet",
    "coût de la route E1": "Kosten der E1-Route",
    "distances d'une route OSPF et d'une route du noyau": "Distanzen einer OSPF-Route und einer Kernel-Route",
    "pourquoi stat_far3 manquait": "warum stat_far3 fehlte",
    "annonce de la route par défaut": "Ankündigung der Default-Route",
    "Partie 2 — RIP et OSPF, un point de redistribution (site mut)": "Teil 2 — RIP und OSPF, ein Redistributionspunkt (Standort mut)",
    "Redistribution mutuelle entre RIP et OSPF": "Gegenseitige Redistribution zwischen RIP und OSPF",
    """
`mut_rip1` fait partie d'un ancien domaine RIP (son réseau `mut_lan1`, avec `mut_h1`) ; `mut_ospf1`
du domaine OSPF (`mut_lan2`, avec `mut_h2`). `mut_b` est à la frontière : RIP sur `eth0` (lien
`mut_lrb`), OSPF sur `eth1` (lien `mut_lbo`). Les deux protocoles fonctionnent, mais aucune route ne
passe d'un domaine à l'autre.

Sur `mut_b` uniquement, faites que **toutes les adresses** de chaque domaine soient joignables
depuis l'autre (sections @@ref:principle@@, @@ref:metrics@@ et @@ref:sources@@) :

- les routes RIP entrent dans OSPF en externes de **type 1**, métrique **{metric}** ;
- les routes OSPF entrent dans RIP avec la métrique d'amorçage **{seed}** ;
- le lien `mut_lrb` doit être connu dans OSPF et le lien `mut_lbo` dans RIP, avec les mêmes
  métriques, sans rien annoncer d'autre de `mut_b`.

Vérifiez les tables de `mut_rip1` (`show ip rip`, `ip route`) et de `mut_ospf1` (`show ip ospf
route`), puis les `ping` entre `mut_h1` et `mut_h2`.
""": """
`mut_rip1` gehört zu einer alten RIP-Domäne (sein Netz `mut_lan1`, mit `mut_h1`); `mut_ospf1` zur
OSPF-Domäne (`mut_lan2`, mit `mut_h2`). `mut_b` liegt an der Grenze: RIP auf `eth0` (Link
`mut_lrb`), OSPF auf `eth1` (Link `mut_lbo`). Beide Protokolle funktionieren, aber keine Route
gelangt von einer Domäne in die andere.

Sorgen Sie nur auf `mut_b` dafür, dass **alle Adressen** jeder Domäne von der anderen aus erreichbar
sind (Abschnitte @@ref:principle@@, @@ref:metrics@@ und @@ref:sources@@):

- die RIP-Routen gelangen als externe Routen vom **Typ 1** mit der Metrik **{metric}** in OSPF;
- die OSPF-Routen gelangen mit der Seed-Metrik **{seed}** in RIP;
- der Link `mut_lrb` muss in OSPF bekannt sein und der Link `mut_lbo` in RIP, mit denselben
  Metriken, ohne sonst etwas von `mut_b` anzukündigen.

Prüfen Sie die Tabellen von `mut_rip1` (`show ip rip`, `ip route`) und von `mut_ospf1`
(`show ip ospf route`), dann die `ping`s zwischen `mut_h1` und `mut_h2`.
""",
    """
**Indice 1.** La section @@ref:principle@@ dit sous quel protocole s'écrit chaque sens, la section
@@ref:metrics@@ donne les options de métrique et de type ; pour les deux liens, lisez la fin de la
section @@ref:sources@@. Les préfixes de `mut_lrb` et de `mut_lbo` sont dans le plan d'adressage de la
question « Organisation du TP ».
""": """
**Hinweis 1.** Abschnitt @@ref:principle@@ sagt, unter welchem Protokoll jede Richtung geschrieben wird,
Abschnitt @@ref:metrics@@ nennt die Optionen für Metrik und Typ; lesen Sie für die beiden Links das Ende
von Abschnitt @@ref:sources@@. Die Präfixe von `mut_lrb` und `mut_lbo` stehen im Adressplan der Frage
„Aufbau des Labors“.
""",
    """
**Indice 2.**

- Vérifiez chaque sens à part. Sur `mut_b`, `show ip rip status` a une ligne `Redistributing:` pour le
  sens vers RIP, et `show ip rip` y marque `O(r)` les routes venues d'OSPF ; l'autre sens se lit sur
  `mut_ospf1`.
- Le lien `mut_lrb` se teste depuis `mut_h2` par un `ping` vers `mut_rip1` (`{r1}`) :
  `Destination Net Unreachable` veut dire que `mut_ospf1` n'a pas de route vers ce lien, même si
  `mut_h1` répond.
- Il faut quatre lignes `redistribute`, deux sous chaque protocole ; la métrique se répète sur chacune.
- RIP n'envoie ses routes que toutes les 10 s environ : attendez une mise à jour avant de lire
  `mut_rip1`.
""": """
**Hinweis 2.**

- Prüfen Sie jede Richtung für sich. Auf `mut_b` hat `show ip rip status` eine Zeile `Redistributing:`
  für die Richtung nach RIP, und `show ip rip` markiert dort die aus OSPF stammenden Routen mit `O(r)`;
  die andere Richtung lesen Sie auf `mut_ospf1` ab.
- Den Link `mut_lrb` testen Sie von `mut_h2` aus mit einem `ping` nach `mut_rip1` (`{r1}`):
  `Destination Net Unreachable` heißt, dass `mut_ospf1` keine Route zu diesem Link hat, auch wenn
  `mut_h1` antwortet.
- Es braucht vier `redistribute`-Zeilen, zwei unter jedem Protokoll; die Metrik steht in jeder.
- RIP sendet seine Routen nur etwa alle 10 s: Warten Sie eine Aktualisierung ab, bevor Sie `mut_rip1`
  auslesen.
""",
    """
**Indice 3.** Sur `mut_b`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`.
""": """
**Hinweis 3.** Auf `mut_b`, in `vtysh`, nach `configure terminal`:

```
{conf}
```

Schließen Sie mit `end` und `write` ab.
""",
    """
**Solution.**

{solution}

`redistribute rip` n'emporte pas `mut_lrb` : c'est un réseau connecté de `mut_b` (route `C`), pas
une route apprise par RIP ; de même `mut_lbo` n'est pas une route OSPF de `mut_b`. D'où les deux
`redistribute connected`, filtrés par une liste de préfixes chacun. `mut_rip1` voit `mut_lan2` à
{seen} ({seed} + 1) ; `mut_ospf1` voit `mut_lan1` en E1 à {cost} ({metric} + {dc}).

Évaluation : `mut_ospf_lan` (4 : LSA de `mut_lan1` par `mut_b`, type 1, métrique {metric}),
`mut_ospf_link` (2 : route OSPF de `mut_ospf1` vers `mut_lrb`), `mut_rip_lan` (4 : métrique {seen}
de `mut_lan2` sur `mut_rip1`), `mut_rip_link` (2 : route RIP de `mut_rip1` vers `mut_lbo`),
`mut_ping` (2 : `ping` dans les deux sens).
""": """
**Lösung.**

{solution}

`redistribute rip` nimmt `mut_lrb` nicht mit: es ist ein verbundenes Netz von `mut_b` (Route `C`),
keine über RIP gelernte Route; ebenso ist `mut_lbo` keine OSPF-Route von `mut_b`. Daher die beiden
`redistribute connected`, jeweils durch eine Präfixliste gefiltert. `mut_rip1` sieht `mut_lan2` mit
{seen} ({seed} + 1); `mut_ospf1` sieht `mut_lan1` als E1 mit {cost} ({metric} + {dc}).

Bewertung: `mut_ospf_lan` (4: LSA von `mut_lan1` durch `mut_b`, Typ 1, Metrik {metric}),
`mut_ospf_link` (2: OSPF-Route von `mut_ospf1` nach `mut_lrb`), `mut_rip_lan` (4: Metrik {seen} von
`mut_lan2` auf `mut_rip1`), `mut_rip_link` (2: RIP-Route von `mut_rip1` nach `mut_lbo`), `mut_ping`
(2: `ping` in beide Richtungen).
""",
    "Observations sur le site mut": "Beobachtungen zum Standort mut",
    """
- métrique de `mut_lan2` dans `show ip rip` de `mut_rip1` : @@{rip_metric:[0-9]+}@@
- coût de la route de `mut_ospf1` vers `mut_lan1` dans `show ip ospf route` : @@{ospf_cost:[0-9]+}@@
- métrique d'amorçage par défaut de FRR pour une route redistribuée dans RIP : @@{seed_rip:[0-9]+}@@
  et dans OSPF : @@{seed_ospf:[0-9]+}@@
- `redistribute rip` n'annonce pas `mut_lrb` dans OSPF parce que :
  @@{connected:>c'est un réseau connecté de mut_b, pas une route apprise par RIP>>>connected|RIP n'annonce jamais les /30>>>mask|l'horizon partagé (split horizon) le bloque>>>split|OSPF refuse les routes de métrique 1>>>metric}@@
""": """
- Metrik von `mut_lan2` in `show ip rip` von `mut_rip1`: @@{rip_metric:[0-9]+}@@
- Kosten der Route von `mut_ospf1` nach `mut_lan1` in `show ip ospf route`: @@{ospf_cost:[0-9]+}@@
- Standard-Seed-Metrik von FRR für eine in RIP redistribuierte Route: @@{seed_rip:[0-9]+}@@
  und in OSPF: @@{seed_ospf:[0-9]+}@@
- `redistribute rip` kündigt `mut_lrb` nicht in OSPF an, denn:
  @@{connected:>es ist ein verbundenes Netz von mut_b, keine über RIP gelernte Route>>>connected|RIP kündigt nie /30-Netze an>>>mask|Split Horizon blockiert es>>>split|OSPF lehnt Routen mit Metrik 1 ab>>>metric}@@
""",
    """
**Indice 1.** Les deux premières valeurs se lisent dans les commandes que cite la question, une fois la
partie 2 faite. Les métriques par défaut sont dans le tableau de la section @@ref:metrics@@, et le choix
est expliqué à la fin de la section @@ref:sources@@.
""": """
**Hinweis 1.** Die ersten beiden Werte lesen Sie in den Befehlen ab, die die Frage nennt, sobald Teil 2
erledigt ist. Die Standardmetriken stehen in der Tabelle in Abschnitt @@ref:metrics@@, und das
Auswahlfeld wird am Ende von Abschnitt @@ref:sources@@ erklärt.
""",
    """
**Indice 2.**

- Lisez la métrique RIP sur `mut_rip1`, colonne `Metric`. Sur `mut_b`, la même route (`O(r)`) porte un
  autre nombre : ce n'est pas celui que reçoit le voisin.
- Le coût OSPF est le nombre entre crochets. S'il y en a deux, la route est encore de type 2 : le type
  demandé dans la partie 2 manque.
- Les métriques par défaut ne se voient plus chez les voisins si vous avez mis vos propres valeurs.
  Celle de RIP reste affichée sur `mut_b` par `show ip rip status`.
""": """
**Hinweis 2.**

- Lesen Sie die RIP-Metrik auf `mut_rip1` ab, Spalte `Metric`. Auf `mut_b` trägt dieselbe Route (`O(r)`)
  eine andere Zahl: Es ist nicht die, die der Nachbar empfängt.
- Die OSPF-Kosten sind die Zahl in eckigen Klammern. Stehen dort zwei, ist die Route noch vom Typ 2: Der
  in Teil 2 verlangte Typ fehlt.
- Die Standardmetriken sind bei den Nachbarn nicht mehr zu sehen, wenn Sie eigene Werte gesetzt haben.
  Die von RIP zeigt `show ip rip status` auf `mut_b` weiterhin an.
""",
    """
**Indice 3.** Une commande par routeur, `mut_rip1`, `mut_ospf1` puis `mut_b`, dans le shell :

```
vtysh -c "show ip rip"
```

```
vtysh -c "show ip ospf route"
```

```
vtysh -c "show ip rip status"
```

- `mut_rip1` : ligne `{lan2}`, colonne `Metric`. Vérification : la métrique d'amorçage de la partie 2,
  plus ce qu'ajoute un routeur RIP qui reçoit une route (section @@ref:metrics@@).
- `mut_ospf1` : ligne `N E1 {lan1}`, entre crochets. Vérification : la métrique de la partie 2 plus le
  coût du lien.
- `mut_b` : ligne `Default redistribution metric`. Celle d'OSPF : ligne « OSPF » du tableau, deuxième
  colonne.
""": """
**Hinweis 3.** Ein Befehl pro Router, `mut_rip1`, `mut_ospf1`, dann `mut_b`, in der Shell:

```
vtysh -c "show ip rip"
```

```
vtysh -c "show ip ospf route"
```

```
vtysh -c "show ip rip status"
```

- `mut_rip1`: Zeile `{lan2}`, Spalte `Metric`. Probe: die Seed-Metrik aus Teil 2 plus das, was ein
  RIP-Router beim Empfang einer Route addiert (Abschnitt @@ref:metrics@@).
- `mut_ospf1`: Zeile `N E1 {lan1}`, in eckigen Klammern. Probe: die Metrik aus Teil 2 plus die Kosten
  des Links.
- `mut_b`: Zeile `Default redistribution metric`. Die von OSPF: Zeile „OSPF“ der Tabelle, zweite Spalte.
""",
    """
**Solution.** **{seen}** ; **{cost}** ; **{srip}** et **{sospf}** ; **un réseau connecté de mut_b**.

Évaluation : `mut_q_rip`, `mut_q_cost`, `mut_q_seed` (1 chacun ; les deux valeurs pour le dernier)
et, pour l'enseignant seulement (choix dans une liste), `mut_q_connected` (1).
""": """
**Lösung.** **{seen}**; **{cost}**; **{srip}** und **{sospf}**; **ein verbundenes Netz von mut_b**.

Bewertung: `mut_q_rip`, `mut_q_cost`, `mut_q_seed` (je 1; beide Werte für die letzte) und, nur für
die Lehrkraft (Auswahl aus einer Liste), `mut_q_connected` (1).
""",
    "mut_lan1 dans OSPF en externe de type 1 avec sa métrique": "mut_lan1 in OSPF als externe Route vom Typ 1 mit seiner Metrik",
    "mut_lrb connu dans OSPF": "mut_lrb in OSPF bekannt",
    "mut_lan2 dans RIP avec la métrique d'amorçage demandée": "mut_lan2 in RIP mit der verlangten Seed-Metrik",
    "mut_lbo connu dans RIP": "mut_lbo in RIP bekannt",
    "mut_h1 et mut_h2 se joignent": "mut_h1 und mut_h2 erreichen sich",
    "métrique RIP de mut_lan2": "RIP-Metrik von mut_lan2",
    "coût OSPF de mut_lan1": "OSPF-Kosten von mut_lan1",
    "métriques d'amorçage par défaut": "Standard-Seed-Metriken",
    "pourquoi mut_lrb manque": "warum mut_lrb fehlt",
    "Partie 3 — RIP et OSPF, deux points de redistribution (site dual)": "Teil 3 — RIP und OSPF, zwei Redistributionspunkte (Standort dual)",
    "Deux points de redistribution : boucles, détours et étiquettes": "Zwei Redistributionspunkte: Schleifen, Umwege und Tags",
    """
Le domaine RIP (`dual_rip1` — `dual_rip2` — `dual_rip3`, et derrière `dual_rip3` le réseau
`dual_lan3` `{lan3}` avec `dual_h1`) est raccordé au domaine OSPF (`dual_ospf1`, le réseau `dual_lano`
`{lano}` avec `dual_h2`) par **deux** points de redistribution, `dual_b1` et `dual_b2`, voisins RIP de
`dual_rip1` et voisins OSPF de `dual_ospf1`.

- `dual_b1` redistribue déjà dans les deux sens, sans aucun filtre (`redistribute rip` sous
  `router ospf`, `redistribute ospf` sous `router rip`) ;
- `dual_b2` fait tourner RIP et OSPF mais ne redistribue rien ;
- deux routes de test simulent des routes qui ont **déjà franchi la frontière** par un autre
  chemin : `dual_tagr` (`{tagr}`), une route du domaine OSPF qui porte l'étiquette **{trip}** comme si
  elle venait de RIP, et `dual_tago` (`{tago}`), une route du domaine RIP qui porte l'étiquette
  **{tospf}** comme si elle venait d'OSPF.

1. Regardez la route de `dual_b2` vers `dual_lan3` (`show ip route {lan3}`) : par où passe-t-elle,
   et pourquoi (section @@ref:rib@@) ?
2. Pour la redondance, ajoutez sur `dual_b2` la même redistribution que sur `dual_b1`. Lancez
   `traceroute -n {h1}` depuis `dual_h2`, regardez la route de `dual_rip1` vers `dual_lan3` : que
   se passe-t-il (section @@ref:multipoint@@) ?
3. Corrigez sur `dual_b1` **et** `dual_b2` :
   - toute route qui passe de RIP à OSPF reçoit l'étiquette **{trip}**, toute route qui passe
     d'OSPF à RIP l'étiquette **{tospf}** ;
   - une route marquée {tospf} ne passe jamais de RIP à OSPF, une route marquée {trip} jamais
     d'OSPF à RIP ;
   - `dual_b1` et `dual_b2` joignent les réseaux du domaine RIP **par RIP**, directement par
     `dual_rip1` (vérifiez avec `show ip route` que votre réglage s'applique bien aux routes déjà
     en place : section @@ref:rib@@) ;
   - les deux points redistribuent les réseaux RIP dans OSPF (redondance) ; gardez les métriques par
     défaut.
""": """
Die RIP-Domäne (`dual_rip1` — `dual_rip2` — `dual_rip3`, und hinter `dual_rip3` das Netz
`dual_lan3` `{lan3}` mit `dual_h1`) ist mit der OSPF-Domäne (`dual_ospf1`, das Netz `dual_lano`
`{lano}` mit `dual_h2`) über **zwei** Redistributionspunkte verbunden, `dual_b1` und `dual_b2`,
RIP-Nachbarn von `dual_rip1` und OSPF-Nachbarn von `dual_ospf1`.

- `dual_b1` redistribuiert bereits in beide Richtungen, ganz ohne Filter (`redistribute rip` unter
  `router ospf`, `redistribute ospf` unter `router rip`);
- auf `dual_b2` laufen RIP und OSPF, aber er redistribuiert nichts;
- zwei Testrouten simulieren Routen, die auf einem anderen Weg **die Grenze bereits überquert
  haben**: `dual_tagr` (`{tagr}`), eine Route der OSPF-Domäne, die das Tag **{trip}** trägt, als
  käme sie aus RIP, und `dual_tago` (`{tago}`), eine Route der RIP-Domäne, die das Tag **{tospf}**
  trägt, als käme sie aus OSPF.

1. Sehen Sie sich die Route von `dual_b2` nach `dual_lan3` an (`show ip route {lan3}`): welchen Weg
   nimmt sie, und warum (Abschnitt @@ref:rib@@)?
2. Fügen Sie für die Redundanz auf `dual_b2` dieselbe Redistribution wie auf `dual_b1` hinzu. Starten
   Sie `traceroute -n {h1}` von `dual_h2` aus und sehen Sie sich die Route von `dual_rip1` nach
   `dual_lan3` an: was passiert (Abschnitt @@ref:multipoint@@)?
3. Korrigieren Sie auf `dual_b1` **und** `dual_b2`:
   - jede Route, die von RIP nach OSPF übergeht, erhält das Tag **{trip}**, jede Route, die von
     OSPF nach RIP übergeht, das Tag **{tospf}**;
   - eine Route mit dem Tag {tospf} geht nie von RIP nach OSPF über, eine Route mit dem Tag {trip}
     nie von OSPF nach RIP;
   - `dual_b1` und `dual_b2` erreichen die Netze der RIP-Domäne **über RIP**, direkt über
     `dual_rip1` (prüfen Sie mit `show ip route`, dass Ihre Einstellung auch wirklich für die bereits
     vorhandenen Routen gilt: Abschnitt @@ref:rib@@);
   - beide Punkte redistribuieren die RIP-Netze in OSPF (Redundanz); behalten Sie die
     Standardmetriken bei.
""",
    """
**Indice 1.** Les trois problèmes et leurs remèdes sont dans la section @@ref:multipoint@@. Les actions
`match tag` et `set tag` sont dans la section @@ref:policy@@, avec l'exemple d'une route-map à deux
entrées ; la distance des routes externes et la commande qui la fait appliquer, dans la section
@@ref:rib@@.
""": """
**Hinweis 1.** Die drei Probleme und ihre Gegenmittel stehen in Abschnitt @@ref:multipoint@@.
`match tag` und `set tag` finden Sie in Abschnitt @@ref:policy@@, mit dem Beispiel einer Route-Map mit
zwei Einträgen; die Distanz der externen Routen und den Befehl, der sie wirksam macht, in Abschnitt
@@ref:rib@@.
""",
    """
**Indice 2.**

- Une route-map par sens, de deux entrées : `deny` avec le `match tag`, **puis** `permit` avec le
  `set tag`. Un `deny` seul, ou dont le `match` manque, refuse tout.
- Sur `dual_ospf1`, `show ip ospf database external {lan3_id}` doit donner **deux** annonces, une par
  point (`Advertising Router`), avec la même `External Route Tag` ; sur `dual_rip1`, voyez la colonne
  `Tag` de `show ip rip`.
- Les étiquettes ne suffisent pas : `show ip route {lan3}` sur `dual_b2` donne encore
  `Known via "ospf"`. Donnez aux routes externes d'OSPF une distance supérieure à celle de la route RIP,
  puis relancez OSPF (`clear ip ospf process`).
- Laissez une dizaine de secondes entre les route-maps et cette relance : sinon une annonce d'avant peut
  rester avec `External Route Tag: 0`. S'il en reste une, relancez OSPF sur le point qui l'annonce. Une
  route RIP d'avant la correction ne quitte `dual_rip1` qu'au bout d'une minute (`timers basic`).
""": """
**Hinweis 2.**

- Eine Route-Map pro Richtung, mit zwei Einträgen: `deny` mit dem `match tag`, **dann** `permit` mit dem
  `set tag`. Ein `deny` allein oder ohne sein `match` lehnt alles ab.
- Auf `dual_ospf1` muss `show ip ospf database external {lan3_id}` **zwei** Ankündigungen ausgeben, eine
  pro Punkt (`Advertising Router`), mit demselben `External Route Tag`; auf `dual_rip1` sehen Sie die
  Spalte `Tag` von `show ip rip` an.
- Die Tags reichen nicht: `show ip route {lan3}` auf `dual_b2` gibt weiterhin `Known via "ospf"` aus.
  Geben Sie den externen OSPF-Routen eine größere Distanz als die der RIP-Route und starten Sie OSPF
  dann neu (`clear ip ospf process`).
- Lassen Sie etwa zehn Sekunden zwischen den Route-Maps und diesem Neustart: Sonst kann eine frühere
  Ankündigung mit `External Route Tag: 0` stehen bleiben. Bleibt eine übrig, starten Sie OSPF auf dem
  Punkt neu, der sie ankündigt. Eine RIP-Route aus der Zeit vor der Korrektur verschwindet erst nach
  einer Minute von `dual_rip1` (`timers basic`).
""",
    """
**Indice 3.** Sur `dual_b1` **et** sur `dual_b2`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`. Attendez dix secondes, puis, dans le shell de chacun des deux :

```
vtysh -c "clear ip ospf process"
```

Attendez une minute avant d'évaluer.
""": """
**Hinweis 3.** Auf `dual_b1` **und** auf `dual_b2`, in `vtysh`, nach `configure terminal`:

```
{conf}
```

Schließen Sie mit `end` und `write` ab. Warten Sie zehn Sekunden, dann in der Shell der beiden:

```
vtysh -c "clear ip ospf process"
```

Warten Sie vor der Bewertung eine Minute.
""",
    """
**Solution.** Au départ, `dual_b2` connaît `{lan3}` par RIP (distance {drip}) et par OSPF, en
route externe venue de `dual_b1` (distance {dospf}) : il choisit OSPF et passe par `dual_ospf1`
(`{nh}`), puis `dual_b1`. Avec la redistribution naïve sur `dual_b2`, cette route OSPF (et non RIP)
part dans RIP avec la métrique d'amorçage 1 : `dual_rip1` la reçoit à 2, mieux que les 3 du vrai
chemin par `dual_rip2`. `dual_rip1` envoie alors les paquets vers `{lan3}` à `dual_b2`, qui les
envoie par OSPF à `dual_b1`, qui les rend à `dual_rip1` : boucle (`traceroute` répète
`dual_rip1`, `dual_b2`, `dual_ospf1`, `dual_b1`) jusqu'à l'expiration du TTL.

Sur `dual_b1` et `dual_b2` :

{solution}

Les étiquettes empêchent une route de repasser la frontière en sens inverse (les routes de test le
vérifient) ; la distance {dext} des routes externes d'OSPF, au-dessus de RIP ({drip}), fait choisir à
chaque point la route RIP vers les réseaux RIP, une fois les routes réinstallées par `clear ip ospf
process` (sans lui, `dual_b2` garde sa route OSPF de distance {dospf}). Autre solution acceptée : abaisser sous {dospf} la
distance des seules routes RIP natives (`distance 100 0.0.0.0/0 LISTE` sous `router rip`, avec une
`access-list`).

Évaluation : `dual_redundant` (4 : `dual_ospf1` voit des LSA de `{lan3}` venant de `dual_b1` **et**
de `dual_b2`), `dual_tag_rip` (3 : ces deux LSA portent l'étiquette {trip}), `dual_tag_ospf` (3 :
la route RIP de `dual_rip1` vers `{lano}` porte l'étiquette {tospf}), `dual_paths` (4 : `dual_b1` et
`dual_b2` routent `{lan3}` par RIP via `dual_rip1` ; compté si `dual_redundant` l'est : juste après le
démarrage, avant qu'OSPF converge, `dual_b2` n'a que sa route RIP), `dual_no_return_rip` (2 : `dual_rip1` n'a pas de
route vers `dual_tagr` ; compté si `dual_tag_ospf` l'est), `dual_no_return_ospf` (2 : aucun LSA de
`dual_b1` ou `dual_b2` pour `dual_tago` ; compté si `dual_tag_rip` l'est), `dual_ping` (2 : `ping`
entre `dual_h1` et `dual_h2`, compté si `dual_redundant` l'est : il marche déjà au départ).
""": """
**Lösung.** Zu Beginn kennt `dual_b2` `{lan3}` über RIP (Distanz {drip}) und über OSPF, als externe
Route von `dual_b1` (Distanz {dospf}): er wählt OSPF und geht über `dual_ospf1` (`{nh}`), dann
`dual_b1`. Mit der naiven Redistribution auf `dual_b2` geht diese OSPF-Route (keine RIP-Route) mit
der Seed-Metrik 1 in RIP: `dual_rip1` empfängt sie mit 2, besser als die 3 des echten Pfads über
`dual_rip2`. `dual_rip1` schickt die Pakete nach `{lan3}` dann zu `dual_b2`, der sie über OSPF zu
`dual_b1` schickt, der sie an `dual_rip1` zurückgibt: eine Schleife (`traceroute` wiederholt
`dual_rip1`, `dual_b2`, `dual_ospf1`, `dual_b1`), bis die TTL abläuft.

Auf `dual_b1` und `dual_b2`:

{solution}

Die Tags verhindern, dass eine Route die Grenze in umgekehrter Richtung wieder überquert (die
Testrouten prüfen das); die Distanz {dext} der externen OSPF-Routen, oberhalb von RIP ({drip}), lässt
jeden Punkt die RIP-Route zu den RIP-Netzen wählen, sobald die Routen durch `clear ip ospf process`
neu installiert wurden (ohne das behält `dual_b2` seine OSPF-Route mit der Distanz {dospf}). Weitere
akzeptierte Lösung: nur die Distanz der nativen RIP-Routen unter {dospf} senken
(`distance 100 0.0.0.0/0 LISTE` unter `router rip`, mit einer `access-list`).

Bewertung: `dual_redundant` (4: `dual_ospf1` sieht LSAs von `{lan3}`, die von `dual_b1` **und** von
`dual_b2` kommen), `dual_tag_rip` (3: diese beiden LSAs tragen das Tag {trip}), `dual_tag_ospf` (3:
die RIP-Route von `dual_rip1` nach `{lano}` trägt das Tag {tospf}), `dual_paths` (4: `dual_b1` und
`dual_b2` routen `{lan3}` über RIP via `dual_rip1`; gezählt, wenn `dual_redundant` gezählt wird:
kurz nach dem Start, bevor OSPF konvergiert, hat `dual_b2` nur seine RIP-Route),
`dual_no_return_rip` (2: `dual_rip1` hat keine Route nach `dual_tagr`; gezählt, wenn
`dual_tag_ospf` gezählt wird), `dual_no_return_ospf` (2: kein LSA von `dual_b1` oder `dual_b2` für
`dual_tago`; gezählt, wenn `dual_tag_rip` gezählt wird), `dual_ping` (2: `ping` zwischen `dual_h1`
und `dual_h2`, gezählt, wenn `dual_redundant` gezählt wird: er funktioniert schon zu Beginn).
""",
    "Observations sur le site dual": "Beobachtungen zum Standort dual",
    """
- avant toute modification, prochain saut de la route de `dual_b2` vers `dual_lan3` : @@{nexthop:[0-9.]+}@@
- distance administrative de cette route : @@{dist_chosen:[0-9]+}@@ et de la route RIP écartée :
  @@{dist_rip:[0-9]+}@@
- avec la même redistribution, sans filtre, sur `dual_b1` et `dual_b2`, un `ping` de `dual_h2` vers
  `dual_h1` :
  @@{loop:>tourne en boucle entre dual_rip1, dual_b2, dual_ospf1 et dual_b1>>>loop|fonctionne, par le chemin le plus court>>>ok|échoue sur dual_rip3, qui n'a pas de route de retour>>>noroute|est refusé par dual_b2>>>filter}@@
- les étiquettes servent à :
  @@{tags:>empêcher une route redistribuée de revenir dans son domaine d'origine par l'autre point>>>return|choisir la métrique d'amorçage>>>metric|accélérer la convergence de RIP>>>speed|authentifier les annonces>>>auth}@@
""": """
- vor jeder Änderung, Next Hop der Route von `dual_b2` nach `dual_lan3`: @@{nexthop:[0-9.]+}@@
- administrative Distanz dieser Route: @@{dist_chosen:[0-9]+}@@ und der verworfenen RIP-Route:
  @@{dist_rip:[0-9]+}@@
- mit derselben Redistribution, ohne Filter, auf `dual_b1` und `dual_b2`, ein `ping` von `dual_h2`
  nach `dual_h1`:
  @@{loop:>kreist in einer Schleife zwischen dual_rip1, dual_b2, dual_ospf1 und dual_b1>>>loop|funktioniert, über den kürzesten Pfad>>>ok|scheitert an dual_rip3, der keine Route zurück hat>>>noroute|wird von dual_b2 abgelehnt>>>filter}@@
- die Tags dienen dazu,
  @@{tags:>zu verhindern, dass eine redistribuierte Route über den anderen Punkt in ihre Ursprungsdomäne zurückkehrt>>>return|die Seed-Metrik zu wählen>>>metric|die Konvergenz von RIP zu beschleunigen>>>speed|die Ankündigungen zu authentifizieren>>>auth}@@
""",
    """
**Indice 1.** Le prochain saut et les deux distances sont dans `show ip route {lan3}`, sur `dual_b2`.
Le résultat du `ping` s'observe à l'étape 2 de la partie 3. Les deux choix sont traités dans la section
@@ref:multipoint@@.
""": """
**Hinweis 1.** Der Next Hop und die beiden Distanzen stehen in `show ip route {lan3}` auf `dual_b2`. Das
Ergebnis des `ping` beobachten Sie in Schritt 2 von Teil 3. Beide Auswahlfelder behandelt Abschnitt
@@ref:multipoint@@.
""",
    """
**Indice 2.**

- `show ip route {lan3}` donne un bloc `Routing entry` par source : la route choisie porte `best`,
  l'autre est la route écartée. Chaque bloc a sa `distance`.
- Vous avez déjà corrigé la partie 3 ? Une fois les routes revenues, les deux blocs sont toujours là,
  celui d'OSPF sans `best` : son prochain saut n'a pas changé, mais sa distance est celle que vous avez
  réglée. La distance de départ est dans le tableau de la section @@ref:rib@@.
- Un `ping` qui échoue ne dit pas où : lancez aussi `traceroute -n` et regardez si les adresses se
  répètent.
""": """
**Hinweis 2.**

- `show ip route {lan3}` gibt pro Quelle einen Block `Routing entry` aus: Die gewählte Route trägt
  `best`, die andere ist die verworfene Route. Jeder Block hat seine `distance`.
- Haben Sie Teil 3 schon korrigiert? Sobald die Routen zurück sind, sind beide Blöcke noch da, der von
  OSPF ohne `best`: Sein Next Hop hat sich nicht geändert, aber seine Distanz ist die von Ihnen
  gesetzte. Die ursprüngliche Distanz steht in der Tabelle in Abschnitt @@ref:rib@@.
- Ein `ping`, der scheitert, sagt nicht wo: Starten Sie auch `traceroute -n` und sehen Sie nach, ob sich
  die Adressen wiederholen.
""",
    """
**Indice 3.** Sur `dual_b2` :

```
vtysh -c "show ip route {lan3}"
```

Dans le bloc `Known via "ospf"`, le prochain saut est l'adresse qui précède `via` ; relevez la
`distance` de ce bloc et celle du bloc `Known via "rip"`. Puis, avec la même redistribution sans filtre
sur les deux points, sur `dual_h2` :

```
ping -c 3 {h1}
traceroute -n -m 12 {h1}
```

Cherchez à quelle machine appartient chaque adresse affichée (plan d'adressage de la question
« Organisation du TP »).
""": """
**Hinweis 3.** Auf `dual_b2`:

```
vtysh -c "show ip route {lan3}"
```

Im Block `Known via "ospf"` ist der Next Hop die Adresse vor `via`; notieren Sie die `distance` dieses
Blocks und die des Blocks `Known via "rip"`. Dann, mit derselben Redistribution ohne Filter auf beiden
Punkten, auf `dual_h2`:

```
ping -c 3 {h1}
traceroute -n -m 12 {h1}
```

Suchen Sie, zu welcher Maschine jede angezeigte Adresse gehört (Adressplan der Frage „Aufbau des
Labors“).
""",
    """
**Solution.** **{nh}** (`dual_ospf1`) ; **{dospf}** et **{drip}** ; **une boucle** ; **empêcher le
retour d'une route dans son domaine d'origine**.

Évaluation : `dual_q_nexthop`, `dual_q_distances` (1 chacun ; les deux valeurs pour le second) et,
pour l'enseignant seulement (choix dans une liste), `dual_q_loop`, `dual_q_tags` (1 chacun).
""": """
**Lösung.** **{nh}** (`dual_ospf1`); **{dospf}** und **{drip}**; **eine Schleife**; **verhindern,
dass eine Route in ihre Ursprungsdomäne zurückkehrt**.

Bewertung: `dual_q_nexthop`, `dual_q_distances` (je 1; beide Werte für die zweite) und, nur für die
Lehrkraft (Auswahl aus einer Liste), `dual_q_loop`, `dual_q_tags` (je 1).
""",
    "les réseaux RIP redistribués par les deux points": "die von beiden Punkten redistribuierten RIP-Netze",
    "étiquette des routes passées de RIP à OSPF": "Tag der von RIP nach OSPF übergegangenen Routen",
    "étiquette des routes passées d'OSPF à RIP": "Tag der von OSPF nach RIP übergegangenen Routen",
    "les deux points joignent dual_lan3 par RIP": "beide Punkte erreichen dual_lan3 über RIP",
    "une route marquée comme venue de RIP ne retourne pas dans RIP": "eine als aus RIP stammend markierte Route kehrt nicht nach RIP zurück",
    "une route marquée comme venue d'OSPF ne retourne pas dans OSPF": "eine als aus OSPF stammend markierte Route kehrt nicht nach OSPF zurück",
    "dual_h1 et dual_h2 se joignent": "dual_h1 und dual_h2 erreichen sich",
    "prochain saut de dual_b2 au départ": "Next Hop von dual_b2 zu Beginn",
    "distances des deux routes": "Distanzen der beiden Routen",
    "effet de la redistribution naïve": "Wirkung der naiven Redistribution",
    "rôle des étiquettes": "Rolle der Tags",
    "Partie 4 — OSPF et BGP (site edge)": "Teil 4 — OSPF und BGP (Standort edge)",
    "Entre OSPF et BGP": "Zwischen OSPF und BGP",
    """
L'entreprise (AS {asn}) a un domaine OSPF : `edge_ospf1` porte ses réseaux publics `edge_lan1`
`{lan1}` (avec `edge_h1`) et `edge_lan2` `{lan2}`, tous deux dans le bloc `{company}`. `edge_b` la relie
en eBGP à son opérateur `edge_isp` (AS {isp_as}), par le lien `edge_lisp`. La session est établie ; les
route-maps `ISP-IN` et `TO-ISP` de `edge_b`, exigées par la RFC 8212, laissent tout passer : le
filtrage vous revient. L'opérateur envoie une route par défaut, le préfixe d'un partenaire
`{partner}` (adresse `partner`, `{partner_host}`) et d'autres préfixes d'Internet.

Sur `edge_b` uniquement (section @@ref:bgp@@) :

1. annoncez à l'opérateur les réseaux de l'entreprise **en redistribuant OSPF dans BGP**, filtré :
   les préfixes du bloc `{company}` et rien d'autre (ni `edge_l12`, ni `edge_lisp`) ;
2. donnez à OSPF la route par défaut apprise de l'opérateur ;
3. redistribuez dans OSPF **le seul préfixe du partenaire**, en externe de type 1 de métrique
   **{metric}** ; aucune autre route BGP.

Vérifiez sur `edge_b` (`show bgp ipv4 unicast`, `show bgp ipv4 unicast neighbors {peer}
advertised-routes`) et sur `edge_ospf1` (`show ip ospf route`), puis `ping` de `edge_h1` vers
`edge_inet` et vers `partner`.
""": """
Das Unternehmen (AS {asn}) hat eine OSPF-Domäne: `edge_ospf1` trägt seine öffentlichen Netze
`edge_lan1` `{lan1}` (mit `edge_h1`) und `edge_lan2` `{lan2}`, beide im Block `{company}`. `edge_b`
verbindet es per eBGP mit seinem Provider `edge_isp` (AS {isp_as}), über den Link `edge_lisp`. Die
Sitzung ist aufgebaut; die Route-Maps `ISP-IN` und `TO-ISP` von `edge_b`, die RFC 8212 verlangt,
lassen alles durch: das Filtern ist Ihre Aufgabe. Der Provider sendet eine Default-Route, das Präfix
eines Partners `{partner}` (Adresse `partner`, `{partner_host}`) und weitere Internet-Präfixe.

Nur auf `edge_b` (Abschnitt @@ref:bgp@@):

1. Kündigen Sie dem Provider die Netze des Unternehmens an, **indem Sie OSPF in BGP
   redistribuieren**, gefiltert: die Präfixe des Blocks `{company}` und nichts anderes (weder
   `edge_l12` noch `edge_lisp`);
2. Geben Sie OSPF die vom Provider gelernte Default-Route;
3. Redistribuieren Sie in OSPF **nur das Präfix des Partners**, als externe Route vom Typ 1 mit der
   Metrik **{metric}**; keine andere BGP-Route.

Prüfen Sie auf `edge_b` (`show bgp ipv4 unicast`,
`show bgp ipv4 unicast neighbors {peer} advertised-routes`) und auf `edge_ospf1`
(`show ip ospf route`), dann `ping` von `edge_h1` nach `edge_inet` und nach `partner`.
""",
    """
**Indice 1.** Les deux sens et leurs pièges sont dans la section @@ref:bgp@@, les listes de préfixes et
les route-maps dans la section @@ref:policy@@, `default-information originate` dans la section
@@ref:default@@. L'exemple de la section @@ref:rib@@ montre où s'ouvre `address-family ipv4 unicast`.
""": """
**Hinweis 1.** Die beiden Richtungen und ihre Fallen stehen in Abschnitt @@ref:bgp@@, die Präfixlisten
und Route-Maps in Abschnitt @@ref:policy@@, `default-information originate` in Abschnitt
@@ref:default@@. Das Beispiel in Abschnitt @@ref:rib@@ zeigt, wo `address-family ipv4 unicast` geöffnet
wird.
""",
    """
**Indice 2.**

- Dans `advertised-routes`, ne regardez que les lignes **sans** `{isp_as}` dans le chemin : les autres
  sont les préfixes de l'opérateur, qu'il ignore quand ils lui reviennent. Il doit rester deux /24 et
  rien d'autre.
- S'il n'en reste aucune alors que la route-map est en place, relisez ce qu'une règle de liste de
  préfixes laisse passer (section @@ref:policy@@) : le bloc de l'entreprise est un /23.
- `redistribute bgp` n'apporte pas la route par défaut : tant qu'elle manque, `ping edge_inet` depuis
  `edge_h1` répond `Destination Net Unreachable`, même si `partner` répond.
- Réglez la métrique et le type du préfixe du partenaire dans sa route-map, et ne réglez aucune métrique
  vers BGP : l'évaluation attend celle que donne la redistribution.
""": """
**Hinweis 2.**

- Sehen Sie in `advertised-routes` nur die Zeilen **ohne** `{isp_as}` im Pfad an: Die anderen sind die
  Präfixe des Providers, die er ignoriert, wenn sie zu ihm zurückkommen. Es müssen zwei /24 übrig
  bleiben und nichts anderes.
- Bleibt keine übrig, obwohl die Route-Map gesetzt ist, lesen Sie noch einmal, was eine Regel einer
  Präfixliste durchlässt (Abschnitt @@ref:policy@@): Der Block des Unternehmens ist ein /23.
- `redistribute bgp` bringt die Default-Route nicht mit: Solange sie fehlt, antwortet `ping edge_inet`
  von `edge_h1` aus `Destination Net Unreachable`, auch wenn `partner` antwortet.
- Setzen Sie Metrik und Typ des Partnerpräfixes in seiner Route-Map, und setzen Sie keine Metrik in
  Richtung BGP: Die Bewertung erwartet die, die die Redistribution ergibt.
""",
    """
**Indice 3.** Sur `edge_b`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`.
""": """
**Hinweis 3.** Auf `edge_b`, in `vtysh`, nach `configure terminal`:

```
{conf}
```

Schließen Sie mit `end` und `write` ab.
""",
    """
**Solution.**

{solution}

L'opérateur reçoit `{lan1}` et `{lan2}` avec l'origine *incomplete* (`?`, redistribution) et le MED
{med} : la métrique OSPF des deux réseaux sur `edge_b` (lien `edge_l12` {dc} + réseau passif {dc}).
`default-information originate` (sans `always`) suit la route par défaut reçue de l'opérateur.
`redistribute bgp` sans filtre ferait entrer dans OSPF tous les préfixes de l'opérateur.

Évaluation (table BGP de `edge_isp`, LSA externes vus par `edge_ospf1`) : `edge_export` (4 : les
deux réseaux reçus de l'AS {asn}), `edge_export_only` (2 : rien d'autre de l'AS {asn} ; compté si
`edge_export` l'est), `edge_origin_med` (2 : origine *incomplete*, MED {med}), `edge_default` (3 :
route par défaut de `edge_ospf1` par `edge_b`), `edge_partner` (3 : LSA du préfixe partenaire,
type 1, métrique {metric}), `edge_partner_only` (2 : aucun autre préfixe de l'opérateur dans OSPF ;
compté si `edge_partner` l'est), `edge_ping` (2 : `edge_h1` joint `edge_inet` et `partner`).
""": """
**Lösung.**

{solution}

Der Provider empfängt `{lan1}` und `{lan2}` mit dem Origin *incomplete* (`?`, Redistribution) und
dem MED {med}: die OSPF-Metrik der beiden Netze auf `edge_b` (Link `edge_l12` {dc} + passives Netz
{dc}). `default-information originate` (ohne `always`) folgt der vom Provider empfangenen
Default-Route. `redistribute bgp` ohne Filter würde alle Präfixe des Providers in OSPF bringen.

Bewertung (BGP-Tabelle von `edge_isp`, externe LSAs aus Sicht von `edge_ospf1`): `edge_export` (4:
die beiden vom AS {asn} empfangenen Netze), `edge_export_only` (2: sonst nichts vom AS {asn};
gezählt, wenn `edge_export` gezählt wird), `edge_origin_med` (2: Origin *incomplete*, MED {med}),
`edge_default` (3: Default-Route von `edge_ospf1` über `edge_b`), `edge_partner` (3: LSA des
Partnerpräfixes, Typ 1, Metrik {metric}), `edge_partner_only` (2: kein anderes Präfix des Providers
in OSPF; gezählt, wenn `edge_partner` gezählt wird), `edge_ping` (2: `edge_h1` erreicht `edge_inet`
und `partner`).
""",
    "Observations sur le site edge": "Beobachtungen zum Standort edge",
    """
- code d'origine BGP (`i`, `e` ou `?`) des réseaux de l'entreprise reçus par l'opérateur : @@{origin:[a-zA-Z?]+}@@
- MED de `edge_lan1` (colonne *Metric* de `show bgp ipv4 unicast` sur `edge_b`) : @@{med:[0-9]+}@@
- on ne redistribue jamais toute la table BGP d'Internet dans OSPF parce que :
  @@{table:>des centaines de milliers de routes satureraient la base et les calculs de chaque routeur OSPF>>>size|BGP l'interdit techniquement>>>forbidden|OSPF n'accepte que 100 routes externes>>>limit|les routes BGP n'ont pas de métrique>>>metric}@@
- `network` et `redistribute` dans BGP diffèrent par :
  @@{network:>l'origine (i pour network, ? pour redistribute) et ce qui est annoncé (un préfixe choisi ou toute une source)>>>origin|rien, ce sont deux syntaxes de la même commande>>>same|network ne fonctionne qu'en iBGP>>>ibgp|redistribute n'est possible que depuis OSPF>>>ospf}@@
""": """
- BGP-Origin-Code (`i`, `e` oder `?`) der Netze des Unternehmens, wie der Provider sie empfängt: @@{origin:[a-zA-Z?]+}@@
- MED von `edge_lan1` (Spalte *Metric* von `show bgp ipv4 unicast` auf `edge_b`): @@{med:[0-9]+}@@
- man redistribuiert nie die ganze BGP-Tabelle des Internets in OSPF, denn:
  @@{table:>Hunderttausende von Routen würden die Datenbank und die Berechnungen jedes OSPF-Routers überlasten>>>size|BGP verbietet es technisch>>>forbidden|OSPF akzeptiert nur 100 externe Routen>>>limit|BGP-Routen haben keine Metrik>>>metric}@@
- `network` und `redistribute` in BGP unterscheiden sich durch:
  @@{network:>das Origin-Attribut (i für network, ? für redistribute) und das, was angekündigt wird (ein gewähltes Präfix oder eine ganze Quelle)>>>origin|nichts, es sind zwei Schreibweisen desselben Befehls>>>same|network funktioniert nur in iBGP>>>ibgp|redistribute ist nur aus OSPF möglich>>>ospf}@@
""",
    """
**Indice 1.** L'opérateur n'a pas de terminal : le code d'origine et le MED se lisent sur `edge_b`,
dans `show bgp ipv4 unicast`, aux lignes des réseaux de l'entreprise. Les deux choix sont expliqués dans
la section @@ref:bgp@@.
""": """
**Hinweis 1.** Der Provider hat kein Terminal: Den Origin-Code und den MED lesen Sie auf `edge_b` in
`show bgp ipv4 unicast` ab, in den Zeilen der Netze des Unternehmens. Die beiden Auswahlfelder erklärt
Abschnitt @@ref:bgp@@.
""",
    """
**Indice 2.**

- Lisez ces lignes une fois la redistribution de la partie 4 en place : avant elle, la table ne contient
  que les préfixes de l'opérateur.
- Le code d'origine est le **dernier** caractère de la ligne, après le chemin d'AS ; sa légende est
  au-dessus du tableau (`Origin codes:`). Les signes du début de la ligne (`*`, `>`) sont l'état de la
  route.
- Pour vérifier le MED, comparez-le à la métrique de la même route dans `show ip route` sur `edge_b` :
  la section @@ref:metrics@@ dit comment l'une donne l'autre.
""": """
**Hinweis 2.**

- Lesen Sie diese Zeilen, sobald die Redistribution aus Teil 4 eingerichtet ist: Vorher enthält die
  Tabelle nur die Präfixe des Providers.
- Der Origin-Code ist das **letzte** Zeichen der Zeile, nach dem AS-Pfad; seine Legende steht über der
  Tabelle (`Origin codes:`). Die Zeichen am Zeilenanfang (`*`, `>`) geben den Zustand der Route an.
- Vergleichen Sie zur Probe den MED mit der Metrik derselben Route in `show ip route` auf `edge_b`:
  Abschnitt @@ref:metrics@@ sagt, wie die eine den anderen ergibt.
""",
    """
**Indice 3.** Sur `edge_b`, dans `vtysh` :

```
show bgp ipv4 unicast
show ip route {lan1}
```

À la ligne `{lan1}` de la première commande, le MED est sous `Metric` et le code d'origine est le
caractère isolé en fin de ligne (le chemin d'AS est vide). La seconde affiche `metric`, à comparer au
MED. Pour les deux choix, relisez les deux premiers points de la section @@ref:bgp@@.
""": """
**Hinweis 3.** Auf `edge_b`, in `vtysh`:

```
show bgp ipv4 unicast
show ip route {lan1}
```

In der Zeile `{lan1}` des ersten Befehls steht der MED unter `Metric`, und der Origin-Code ist das
einzelne Zeichen am Zeilenende (der AS-Pfad ist leer). Der zweite Befehl zeigt `metric` an, zum
Vergleich mit dem MED. Lesen Sie für die beiden Auswahlfelder noch einmal die ersten beiden Punkte von
Abschnitt @@ref:bgp@@.
""",
    """
**Solution.** **?** (*incomplete*) ; **{med}** ; **la taille de la table** ; **l'origine et ce qui
est annoncé**.

Évaluation : `edge_q_origin`, `edge_q_med` (1 chacun) et, pour l'enseignant seulement (choix dans
une liste), `edge_q_table`, `edge_q_network` (1 chacun).
""": """
**Lösung.** **?** (*incomplete*); **{med}**; **die Größe der Tabelle**; **das Origin-Attribut und
das, was angekündigt wird**.

Bewertung: `edge_q_origin`, `edge_q_med` (je 1) und, nur für die Lehrkraft (Auswahl aus einer
Liste), `edge_q_table`, `edge_q_network` (je 1).
""",
    "les réseaux de l'entreprise reçus par l'opérateur": "die vom Provider empfangenen Netze des Unternehmens",
    "rien d'autre envoyé à l'opérateur": "sonst nichts an den Provider gesendet",
    "origine incomplete et MED": "Origin incomplete und MED",
    "route par défaut dans OSPF": "Default-Route in OSPF",
    "préfixe partenaire en externe de type 1 avec sa métrique": "Partnerpräfix als externe Route vom Typ 1 mit seiner Metrik",
    "aucune autre route BGP dans OSPF": "keine andere BGP-Route in OSPF",
    "edge_h1 joint edge_inet et partner": "edge_h1 erreicht edge_inet und partner",
    "origine des routes redistribuées": "Origin der redistribuierten Routen",
    "MED": "MED",
    "pourquoi pas toute la table BGP": "warum nicht die ganze BGP-Tabelle",
    "network et redistribute": "network und redistribute",
    "Partie 5 — dépannage (site fix)": "Teil 5 — Fehlersuche (Standort fix)",
    "Dépannage d'une redistribution": "Fehlersuche bei einer Redistribution",
    """
Le site `fix` ressemble au site `mut` : `fix_rip1` dans le domaine RIP (`fix_lan1` avec `fix_h1`),
`fix_b` à la frontière, `fix_ospf1` dans le domaine OSPF (`fix_lan2` avec `fix_h2`), et des serveurs,
`fix_srv` `{srv}`, derrière la passerelle `fix_gw` de `fix_b`. Un administrateur a configuré la
redistribution de `fix_b`, mais presque rien ne marche. Ce qui est attendu :

- les réseaux du domaine RIP (le bloc `{block}`) sont annoncés dans OSPF, ceux d'OSPF dans RIP ;
- les serveurs `fix_srv` sont annoncés dans OSPF, par une route statique de FRR vers `fix_gw`
  (`{gw}`) ;
- le poste de supervision `fix_h2` joint `fix_h1` et **toutes les adresses** de `fix_rip1`.

Trouvez et corrigez les **quatre pannes** de `fix_b`, en corrigeant sa configuration plutôt qu'en la
réécrivant (configuration : `show running-config` ; symptômes : `show ip rip` sur `fix_rip1`, `show ip
ospf route` sur `fix_ospf1`, `show ip route` sur `fix_b`, `show route-map`, `show ip prefix-list` ;
section @@ref:diagnostic@@).
""": """
Der Standort `fix` ähnelt dem Standort `mut`: `fix_rip1` in der RIP-Domäne (`fix_lan1` mit
`fix_h1`), `fix_b` an der Grenze, `fix_ospf1` in der OSPF-Domäne (`fix_lan2` mit `fix_h2`), und
Server, `fix_srv` `{srv}`, hinter dem Gateway `fix_gw` von `fix_b`. Ein Administrator hat die
Redistribution von `fix_b` konfiguriert, aber fast nichts funktioniert. Erwartet wird:

- die Netze der RIP-Domäne (der Block `{block}`) werden in OSPF angekündigt, die von OSPF in RIP;
- die Server `fix_srv` werden in OSPF angekündigt, über eine statische FRR-Route nach `fix_gw`
  (`{gw}`);
- der Überwachungsrechner `fix_h2` erreicht `fix_h1` und **alle Adressen** von `fix_rip1`.

Finden und beheben Sie die **vier Fehler** von `fix_b`, indem Sie seine Konfiguration korrigieren,
statt sie neu zu schreiben (Konfiguration: `show running-config`; Symptome: `show ip rip` auf
`fix_rip1`, `show ip ospf route` auf `fix_ospf1`, `show ip route` auf `fix_b`, `show route-map`,
`show ip prefix-list`; Abschnitt @@ref:diagnostic@@).
""",
    """
**Indice 1.** Le tableau de la section @@ref:diagnostic@@ part des symptômes. Comparez ensuite la
configuration de `fix_b` à ce qui est attendu, ligne par ligne, avec les sections @@ref:metrics@@,
@@ref:policy@@ et @@ref:sources@@ : une panne dans chacune, et une chose qui manque.
""": """
**Hinweis 1.** Die Tabelle in Abschnitt @@ref:diagnostic@@ geht von den Symptomen aus. Vergleichen Sie
dann die Konfiguration von `fix_b` Zeile für Zeile mit dem, was erwartet wird, anhand der Abschnitte
@@ref:metrics@@, @@ref:policy@@ und @@ref:sources@@: in jedem ein Fehler, dazu etwas, das fehlt.
""",
    """
**Indice 2.**

- **OSPF vers RIP** : `fix_b` redistribue bien `fix_lan2` (`O(r)` dans son `show ip rip`), mais
  `fix_rip1` ne retient pas la route. Regardez l'option de la ligne `redistribute` sous `router rip`.
- **RIP vers OSPF** : dans `show route-map` sur `fix_b`, bloc `OSPF:`, la route-map a été appelée mais
  son entrée `sequence 10` reste à `Invoked 0` : aucune route RIP ne satisfait son `match`.
- **`fix_srv`** : la route statique est dans la configuration, mais pas dans `show ip route static`.
  Comparez chaque élément de sa ligne à l'énoncé et au plan d'adressage.
- **La quatrième** ne se voit qu'une fois les autres corrigées : `fix_h2` joint `fix_h1`, mais un `ping`
  vers `{r1}` répond `Destination Net Unreachable`.
""": """
**Hinweis 2.**

- **OSPF nach RIP**: `fix_b` redistribuiert `fix_lan2` durchaus (`O(r)` in seinem `show ip rip`), aber
  `fix_rip1` behält die Route nicht. Sehen Sie sich die Option der `redistribute`-Zeile unter
  `router rip` an.
- **RIP nach OSPF**: In `show route-map` auf `fix_b`, Block `OSPF:`, wurde die Route-Map aufgerufen,
  aber ihr Eintrag `sequence 10` bleibt bei `Invoked 0`: Keine RIP-Route erfüllt sein `match`.
- **`fix_srv`**: Die statische Route steht in der Konfiguration, aber nicht in `show ip route static`.
  Vergleichen Sie jeden Bestandteil ihrer Zeile mit der Aufgabe und dem Adressplan.
- **Der vierte Fehler** zeigt sich erst, wenn die anderen behoben sind: `fix_h2` erreicht `fix_h1`, aber
  ein `ping` nach `{r1}` antwortet `Destination Net Unreachable`.
""",
    """
**Indice 3.** L'état à atteindre sur `fix_b`, dans `vtysh`, après `configure terminal` (une ligne
retapée remplace l'ancienne) :

```
{conf}
```

Seule l'ancienne ligne `ip route {srv} …` reste à côté de la nouvelle : recopiez-la depuis
`show running-config` en la préfixant par `no`. Terminez par `end` et `write`.
""": """
**Hinweis 3.** Der Zielzustand auf `fix_b`, in `vtysh`, nach `configure terminal` (eine neu eingegebene
Zeile ersetzt die alte):

```
{conf}
```

Nur die alte Zeile `ip route {srv} …` bleibt neben der neuen stehen: Übernehmen Sie sie aus
`show running-config` mit vorangestelltem `no`. Schließen Sie mit `end` und `write` ab.
""",
    """
**Solution.** Les quatre pannes et leur correction :

1. `redistribute ospf metric {bad}` sous `router rip` : annoncées à {bad}, les routes OSPF arrivent à
   16 chez `fix_rip1`, inaccessibles ; elles n'entrent pas dans son `show ip rip` ;
2. `ip prefix-list RIP-NETS seq 10 permit {block}` sans `le` : la liste ne laisse passer que le
   préfixe `{block}` lui-même, la route-map `RIP-TO-OSPF` refuse tous les réseaux RIP ;
3. `ip route {srv} {wrong}` : prochain saut injoignable (le bon est `{gw}`), la route est inactive
   et n'est pas redistribuée ;
4. pas de `redistribute connected` : le lien `fix_lrb` (l'adresse `{r1}` de `fix_rip1`) est un
   réseau connecté de `fix_b`, inconnu d'OSPF.

{solution}

Évaluation : `fix_seed` (3 : route de `fix_rip1` vers `fix_lan2`, métrique inférieure à 16),
`fix_filter` (3 : LSA de `fix_lan1` par `fix_b` vu de `fix_ospf1`), `fix_static` (3 : LSA de
`fix_srv`), `fix_connected` (3 : route OSPF de `fix_ospf1` vers `fix_lrb`), `fix_ping` (2 : `fix_h2`
joint `fix_h1` et `{r1}`).
""": """
**Lösung.** Die vier Fehler und ihre Korrektur:

1. `redistribute ospf metric {bad}` unter `router rip`: Mit {bad} angekündigt, kommen die OSPF-Routen
   bei `fix_rip1` mit 16 an, unerreichbar; sie erscheinen nicht in seinem `show ip rip`;
2. `ip prefix-list RIP-NETS seq 10 permit {block}` ohne `le`: die Liste lässt nur das Präfix
   `{block}` selbst durch, die Route-Map `RIP-TO-OSPF` lehnt alle RIP-Netze ab;
3. `ip route {srv} {wrong}`: Next Hop nicht erreichbar (der richtige ist `{gw}`), die Route ist
   inaktiv und wird nicht redistribuiert;
4. kein `redistribute connected`: der Link `fix_lrb` (die Adresse `{r1}` von `fix_rip1`) ist ein
   verbundenes Netz von `fix_b`, das OSPF nicht kennt.

{solution}

Bewertung: `fix_seed` (3: Route von `fix_rip1` nach `fix_lan2`, Metrik kleiner als 16),
`fix_filter` (3: LSA von `fix_lan1` durch `fix_b`, von `fix_ospf1` aus gesehen), `fix_static` (3:
LSA von `fix_srv`), `fix_connected` (3: OSPF-Route von `fix_ospf1` nach `fix_lrb`), `fix_ping` (2:
`fix_h2` erreicht `fix_h1` und `{r1}`).
""",
    "Les symptômes du site fix": "Die Symptome des Standorts fix",
    """
- avant correction, métrique de `fix_lan2` à son arrivée chez `fix_rip1` (son `show ip rip` n'a pas cette route : lisez la
  métrique annoncée par `fix_b` avec `tcpdump -nvi eth1 udp port 520` sur `fix_rip1`, et ajoutez le saut) : @@{metric_before:[0-9]+}@@
- la première panne de RIP vient de ce que :
  @@{seed:>annoncée avec la métrique 15, une route arrive à 16 chez le voisin : inaccessible>>>infinity|RIP refuse les routes redistribuées depuis OSPF>>>refused|la version 1 de RIP ne transporte pas les masques>>>version|l'horizon partagé (split horizon) bloque la route>>>split}@@
- la liste de préfixes `RIP-NETS` refusait tout parce que :
  @@{plist:>sans le, une règle ne laisse passer que le préfixe exact, ici le /22 lui-même>>>exact|une liste de préfixes ne peut pas servir dans une route-map>>>usage|le numéro de séquence 10 est réservé>>>seq|il manque une règle deny à la fin>>>deny}@@
- la route statique vers `fix_srv` n'était pas redistribuée parce que :
  @@{static:>son prochain saut n'est joignable par aucune route : elle est inactive>>>inactive|une route statique ne se redistribue pas dans OSPF>>>never|fix_gw ne répond pas au ping>>>ping|il faudrait redistribute kernel>>>kernel}@@
""": """
- vor der Korrektur, Metrik von `fix_lan2` bei der Ankunft auf `fix_rip1` (dessen `show ip rip` hat diese Route nicht: Lesen
  Sie die von `fix_b` angekündigte Metrik mit `tcpdump -nvi eth1 udp port 520` auf `fix_rip1` ab, und addieren Sie den Hop): @@{metric_before:[0-9]+}@@
- der erste RIP-Fehler hat folgende Ursache:
  @@{seed:>mit der Metrik 15 angekündigt, kommt eine Route beim Nachbarn mit 16 an: unerreichbar>>>infinity|RIP lehnt die aus OSPF redistribuierten Routen ab>>>refused|RIP Version 1 transportiert die Masken nicht>>>version|Split Horizon blockiert die Route>>>split}@@
- die Präfixliste `RIP-NETS` lehnte alles ab, denn:
  @@{plist:>ohne le lässt eine Regel nur das exakte Präfix durch, hier das /22 selbst>>>exact|eine Präfixliste kann nicht in einer Route-Map verwendet werden>>>usage|die Sequenznummer 10 ist reserviert>>>seq|am Ende fehlt eine deny-Regel>>>deny}@@
- die statische Route nach `fix_srv` wurde nicht redistribuiert, denn:
  @@{static:>ihr Next Hop ist über keine Route erreichbar: sie ist inaktiv>>>inactive|eine statische Route lässt sich nicht in OSPF redistribuieren>>>never|fix_gw antwortet nicht auf den Ping>>>ping|redistribute kernel wäre nötig>>>kernel}@@
""",
    """
**Indice 1.** La règle qui donne la métrique reçue par un voisin RIP est dans la section
@@ref:metrics@@. Pour les trois choix : sections @@ref:metrics@@, @@ref:policy@@ et @@ref:sources@@,
dans l'ordre des champs, et le tableau de la section @@ref:diagnostic@@.
""": """
**Hinweis 1.** Die Regel für die Metrik, die ein RIP-Nachbar empfängt, steht in Abschnitt
@@ref:metrics@@. Für die drei Auswahlfelder: Abschnitte @@ref:metrics@@, @@ref:policy@@ und
@@ref:sources@@, in der Reihenfolge der Felder, und die Tabelle in Abschnitt @@ref:diagnostic@@.
""",
    """
**Indice 2.**

- Dans `tcpdump`, les deux routeurs envoient des réponses (`Response`) : l'adresse source dit lesquelles
  viennent de `fix_b`, et chaque réseau y a sa `metric`.
- Ce que `fix_b` annonce se lit aussi dans sa configuration de départ. La colonne `Metric` de son
  propre `show ip rip` n'est pas la valeur annoncée.
- Pour chaque choix, demandez-vous ce que la correction a changé dans la ligne fautive : c'est la cause.
""": """
**Hinweis 2.**

- In `tcpdump` senden beide Router Antworten (`Response`): Die Quelladresse sagt, welche von `fix_b`
  kommen, und jedes Netz hat dort seine `metric`.
- Was `fix_b` ankündigt, lesen Sie auch in seiner ursprünglichen Konfiguration. Die Spalte `Metric`
  seines eigenen `show ip rip` ist nicht der angekündigte Wert.
- Fragen Sie sich bei jedem Auswahlfeld, was die Korrektur in der fehlerhaften Zeile geändert hat: Das
  ist die Ursache.
""",
    """
**Indice 3.** Avant la correction, sur `fix_rip1` :

```
timeout 20 tcpdump -nvi {i} udp port 520
```

Dans une réponse (`Response`) de `fix_b`, relevez `metric` à la ligne `{lan2}`, puis ajoutez ce
qu'ajoute un routeur RIP qui reçoit une route (section @@ref:metrics@@). La panne est déjà corrigée ? La
valeur annoncée est celle qui suivait `redistribute ospf metric` sous `router rip`.
""": """
**Hinweis 3.** Vor der Korrektur, auf `fix_rip1`:

```
timeout 20 tcpdump -nvi {i} udp port 520
```

Notieren Sie in einer Antwort (`Response`) von `fix_b` das `metric` in der Zeile `{lan2}` und addieren
Sie, was ein RIP-Router beim Empfang einer Route addiert (Abschnitt @@ref:metrics@@). Ist der Fehler
schon behoben? Der angekündigte Wert ist der, der unter `router rip` auf `redistribute ospf metric`
folgte.
""",
    """
**Solution.** **16** (15 annoncé, plus 1) ; **la métrique 15** ; **le préfixe exact** ; **une route statique inactive**.

Évaluation : `fix_q_metric` (1) et, pour l'enseignant seulement (choix dans une liste), `fix_q_seed`,
`fix_q_filter`, `fix_q_static` (1 chacun).
""": """
**Lösung.** **16** (15 angekündigt, plus 1); **die Metrik 15**; **das exakte Präfix**; **eine inaktive statische Route**.

Bewertung: `fix_q_metric` (1) und, nur für die Lehrkraft (Auswahl aus einer Liste), `fix_q_seed`,
`fix_q_filter`, `fix_q_static` (je 1).
""",
    "fix_lan2 accessible dans RIP": "fix_lan2 in RIP erreichbar",
    "les réseaux RIP annoncés dans OSPF": "die in OSPF angekündigten RIP-Netze",
    "fix_srv annoncé dans OSPF": "fix_srv in OSPF angekündigt",
    "fix_lrb connu dans OSPF": "fix_lrb in OSPF bekannt",
    "fix_h2 joint fix_h1 et fix_rip1": "fix_h2 erreicht fix_h1 und fix_rip1",
    "métrique avant correction": "Metrik vor der Korrektur",
    "panne de la métrique": "Fehler der Metrik",
    "panne de la liste": "Fehler der Präfixliste",
    "panne de la route statique": "Fehler der statischen Route",
    "Bonus — résumé sur un ASBR (site sum)": "Bonus — Zusammenfassung auf einem ASBR (Standort sum)",
    "Bonus : résumer les routes externes": "Bonus: die externen Routen zusammenfassen",
    """
`sum_asbr` est l'ASBR d'un domaine OSPF : il redistribue des routes statiques vers {count} réseaux
/24 contigus derrière `sum_gw`, de `{first}` à `{last}`, et `sum_ospf1` reçoit {count} LSA externes.
Sur `sum_asbr`, faites qu'OSPF n'annonce plus qu'**un seul préfixe**, `{block}`, marqué de
l'étiquette **{tag}** (section @@ref:summary@@). Vérifiez sur `sum_ospf1`.
""": """
`sum_asbr` ist der ASBR einer OSPF-Domäne: er redistribuiert statische Routen zu {count}
zusammenhängenden /24-Netzen hinter `sum_gw`, von `{first}` bis `{last}`, und `sum_ospf1` empfängt
{count} externe LSAs. Sorgen Sie auf `sum_asbr` dafür, dass OSPF nur noch **ein einziges Präfix**
ankündigt, `{block}`, markiert mit dem Tag **{tag}** (Abschnitt @@ref:summary@@). Prüfen Sie auf
`sum_ospf1`.
""",
    """
**Indice 1.** La commande, avec son option pour l'étiquette, est dans le premier point de la section
@@ref:summary@@. Le résultat se lit sur `sum_ospf1` dans `show ip ospf database external`.
""": """
**Hinweis 1.** Der Befehl steht mit seiner Option für das Tag im ersten Punkt von Abschnitt
@@ref:summary@@. Das Ergebnis lesen Sie auf `sum_ospf1` in `show ip ospf database external` ab.
""",
    """
**Indice 2.**

- Le résumé n'est pas immédiat : pendant environ 5 s, `sum_ospf1` a encore les {count} /24.
- Sur `sum_asbr`, `show ip ospf summary-address detail` montre le résumé, sa colonne `Tag` et les /24
  qu'il couvre : s'il n'en couvre aucun, le préfixe est faux.
- L'étiquette se met sur la même ligne. Résumé déjà créé sans elle ? Retapez la ligne entière.
- Dans la base de `sum_ospf1`, une annonce à `LS age: 3600` est en cours de retrait : ne la comptez pas.
""": """
**Hinweis 2.**

- Die Zusammenfassung wirkt nicht sofort: Etwa 5 s lang hat `sum_ospf1` noch die {count} /24.
- Auf `sum_asbr` zeigt `show ip ospf summary-address detail` die Zusammenfassung, ihre Spalte `Tag` und
  die /24, die sie abdeckt: Deckt sie keines ab, ist das Präfix falsch.
- Das Tag steht in derselben Zeile. Haben Sie die Zusammenfassung schon ohne Tag angelegt? Geben Sie die
  ganze Zeile erneut ein.
- In der Datenbank von `sum_ospf1` wird eine Ankündigung mit `LS age: 3600` gerade zurückgezogen: Zählen
  Sie sie nicht mit.
""",
    """
**Indice 3.** Sur `sum_asbr`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`, puis attendez une dizaine de secondes.
""": """
**Hinweis 3.** Auf `sum_asbr`, in `vtysh`, nach `configure terminal`:

```
{conf}
```

Schließen Sie mit `end` und `write` ab und warten Sie dann etwa zehn Sekunden.
""",
    """
**Solution.**

{solution}

Évaluation (bonus) : `sum_summary` (3 : LSA de `{block}` par `sum_asbr`, étiquette {tag}),
`sum_specifics` (2 : plus aucun LSA des /24), `sum_ping` (1 : `sum_ospf1` joint `{host}`) ; les deux
comptés si `sum_summary` l'est.
""": """
**Lösung.**

{solution}

Bewertung (Bonus): `sum_summary` (3: LSA von `{block}` durch `sum_asbr`, Tag {tag}), `sum_specifics`
(2: kein LSA der /24-Netze mehr), `sum_ping` (1: `sum_ospf1` erreicht `{host}`); die beiden letzten
gezählt, wenn `sum_summary` gezählt wird.
""",
    "le résumé, avec son étiquette": "die Zusammenfassung, mit ihrem Tag",
    "plus aucun /24 annoncé": "kein /24 mehr angekündigt",
    "sum_ospf1 joint un des réseaux résumés": "sum_ospf1 erreicht eines der zusammengefassten Netze",
    "Bonus — aire NSSA (site nssa)": "Bonus — NSSA-Area (Standort nssa)",
    "Bonus : un ASBR dans une aire qui refuse les routes externes": "Bonus: ein ASBR in einer Area, die externe Routen ablehnt",
    """
L'aire {area} de ce domaine (`nssa_abr`, ABR entre l'aire 0 et l'aire {area}, et `nssa_asbr`) est une
aire **stub** : elle ne reçoit pas la route externe `nssa_coreext` (`{coreext}`) que redistribue
`nssa_core`, et c'est voulu. Mais `nssa_asbr` doit faire connaître au reste du domaine les réseaux
`nssa_ext1` `{e1}` et `nssa_ext2` `{e2}`, derrière `nssa_gw` : il a les routes statiques et
`redistribute static`, sans effet. Sur `nssa_abr` et `nssa_asbr`, faites que ces deux réseaux
atteignent `nssa_core`, l'aire {area} refusant toujours les routes externes du reste du domaine
(section @@ref:nssa@@).
""": """
Die Area {area} dieser Domäne (`nssa_abr`, ABR zwischen der Area 0 und der Area {area}, und
`nssa_asbr`) ist eine **Stub**-Area: sie empfängt die externe Route `nssa_coreext` (`{coreext}`)
nicht, die `nssa_core` redistribuiert, und das ist gewollt. Aber `nssa_asbr` muss dem Rest der
Domäne die Netze `nssa_ext1` `{e1}` und `nssa_ext2` `{e2}` hinter `nssa_gw` bekannt machen: er hat
die statischen Routen und `redistribute static`, ohne Wirkung. Sorgen Sie auf `nssa_abr` und
`nssa_asbr` dafür, dass diese beiden Netze `nssa_core` erreichen, während die Area {area} weiterhin
die externen Routen aus dem Rest der Domäne ablehnt (Abschnitt @@ref:nssa@@).
""",
    """
**Indice 1.** Le type d'aire qu'il faut, et la ligne qui le déclare, sont dans la section
@@ref:nssa@@ ; son dernier paragraphe dit sur quels routeurs. Les annonces à chercher sont des LSA de
type 7 dans l'aire, de type 5 chez `nssa_core`.
""": """
**Hinweis 1.** Den passenden Area-Typ und die Zeile, die ihn deklariert, finden Sie in Abschnitt
@@ref:nssa@@; sein letzter Absatz sagt, auf welchen Routern. Zu suchen sind Typ-7-LSAs in der Area und
Typ-5-LSAs auf `nssa_core`.
""",
    """
**Indice 2.**

- `show ip ospf` donne le type de l'aire à la ligne `Area ID: 0.0.0.{area}` : il doit être le même sur
  les deux routeurs.
- Un seul routeur modifié ? `show ip ospf neighbor` affiche encore `Full` pendant une quarantaine de
  secondes, puis `Init` : l'adjacence est perdue. Elle revient quelques secondes après la modification
  de l'autre.
- Suivez les deux réseaux dans l'ordre : `show ip ospf database nssa-external` sur `nssa_abr`, puis
  `show ip ospf database external` sur `nssa_core`, où leur `Advertising Router` est `nssa_abr`
  (`{rid}`).
""": """
**Hinweis 2.**

- `show ip ospf` nennt den Area-Typ in der Zeile `Area ID: 0.0.0.{area}`: Er muss auf beiden Routern
  derselbe sein.
- Nur ein Router geändert? `show ip ospf neighbor` zeigt noch etwa vierzig Sekunden lang `Full` an, dann
  `Init`: Die Nachbarschaft ist verloren. Sie kommt einige Sekunden nach der Änderung auf dem anderen
  zurück.
- Verfolgen Sie die beiden Netze der Reihe nach: `show ip ospf database nssa-external` auf `nssa_abr`,
  dann `show ip ospf database external` auf `nssa_core`, wo ihr `Advertising Router` `nssa_abr`
  (`{rid}`) ist.
""",
    """
**Indice 3.** Sur `nssa_abr` **et** sur `nssa_asbr`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write` sur chacun.
""": """
**Hinweis 3.** Auf `nssa_abr` **und** auf `nssa_asbr`, in `vtysh`, nach `configure terminal`:

```
{conf}
```

Schließen Sie auf beiden mit `end` und `write` ab.
""",
    """
**Solution.** Sur `nssa_abr` et `nssa_asbr` :

{solution}

`nssa_abr` reçoit de `nssa_asbr` deux LSA de type 7 (`show ip ospf database nssa-external`) et les
traduit en LSA de type 5, annoncés en son nom (`{rid}`), l'adresse de `nssa_asbr` en *Forward
Address* : `nssa_core` les voit venir de `nssa_abr`, pas de `nssa_asbr`.

Évaluation (bonus) : `nssa_area` (1 : l'aire est NSSA sur les deux routeurs, adjacence `Full`),
`nssa_type7` (2 : LSA de type 7 de `nssa_asbr` pour les deux réseaux dans la base de `nssa_abr`),
`nssa_translated` (2 :
LSA de type 5 des deux réseaux annoncés par `nssa_abr`, vus de `nssa_core`), `nssa_blocked` (1 :
`nssa_asbr` n'a pas de route vers `nssa_coreext` ; compté si `nssa_area` l'est).
""": """
**Lösung.** Auf `nssa_abr` und `nssa_asbr`:

{solution}

`nssa_abr` empfängt von `nssa_asbr` zwei LSAs vom Typ 7 (`show ip ospf database nssa-external`) und
übersetzt sie in LSAs vom Typ 5, die er in seinem eigenen Namen ankündigt (`{rid}`), mit der Adresse
von `nssa_asbr` als *Forward Address*: `nssa_core` sieht sie von `nssa_abr` kommen, nicht von
`nssa_asbr`.

Bewertung (Bonus): `nssa_area` (1: die Area ist auf beiden Routern NSSA, Nachbarschaft `Full`),
`nssa_type7` (2: LSAs vom Typ 7 von `nssa_asbr` für beide Netze in der Datenbank von `nssa_abr`),
`nssa_translated` (2: LSAs vom Typ 5 beider Netze, angekündigt von `nssa_abr`, von `nssa_core` aus
gesehen), `nssa_blocked` (1: `nssa_asbr` hat keine Route nach `nssa_coreext`; gezählt, wenn
`nssa_area` gezählt wird).
""",
    "aire NSSA sur les deux routeurs": "NSSA-Area auf beiden Routern",
    "routes de type 7 sur l'ABR": "Routen vom Typ 7 auf dem ABR",
    "traduction en type 5 par l'ABR": "Übersetzung in Typ 5 durch den ABR",
    "les routes externes du domaine restent hors de l'aire": "die externen Routen der Domäne bleiben außerhalb der Area",
    "Bonus — agrégation BGP (site agg)": "Bonus — BGP-Aggregation (Standort agg)",
    "Bonus : agréger les routes redistribuées dans BGP": "Bonus: die in BGP redistribuierten Routen aggregieren",
    """
`agg_b` redistribue déjà dans BGP, vers l'opérateur `agg_isp`, les {count} réseaux /24 de l'entreprise
portés par `agg_ospf1` (bloc `{block}`) : l'opérateur reçoit {count} préfixes. Sur `agg_b`, faites
qu'il ne reçoive plus que le préfixe agrégé `{block}` (section @@ref:summary@@).
""": """
`agg_b` redistribuiert bereits die {count} /24-Netze des Unternehmens, die `agg_ospf1` trägt (Block
`{block}`), in BGP zum Provider `agg_isp`: der Provider empfängt {count} Präfixe. Sorgen Sie auf
`agg_b` dafür, dass er nur noch das aggregierte Präfix `{block}` empfängt (Abschnitt
@@ref:summary@@).
""",
    """
**Indice 1.** La commande et son option sont dans le second point de la section @@ref:summary@@. Le
résultat se lit sur `agg_b`, puisque l'opérateur n'a pas de terminal : `show bgp ipv4 unicast` (section
@@ref:frr@@).
""": """
**Hinweis 1.** Der Befehl und seine Option stehen im zweiten Punkt von Abschnitt @@ref:summary@@. Das
Ergebnis lesen Sie auf `agg_b` ab, da der Provider kein Terminal hat: `show bgp ipv4 unicast` (Abschnitt
@@ref:frr@@).
""",
    """
**Indice 2.**

- Ce que reçoit l'opérateur : `show bgp ipv4 unicast neighbors {peer} advertised-routes` sur `agg_b`,
  ligne `Total number of prefixes`. Si elle dit {more}, l'agrégat s'est **ajouté** aux /24 : il manque
  l'option.
- En retapant la ligne avec l'option, FRR répond `There is already same aggregate network.` : la
  nouvelle ligne remplace quand même l'ancienne.
- Dans `show bgp ipv4 unicast`, les /24 restent, marqués `s` : c'est normal, ils ne sont plus annoncés.
""": """
**Hinweis 2.**

- Was der Provider empfängt: `show bgp ipv4 unicast neighbors {peer} advertised-routes` auf `agg_b`,
  Zeile `Total number of prefixes`. Steht dort {more}, kam das Aggregat zu den /24 **hinzu**: Die Option
  fehlt.
- Geben Sie die Zeile mit der Option erneut ein, antwortet FRR
  `There is already same aggregate network.`: Die neue Zeile ersetzt die alte trotzdem.
- In `show bgp ipv4 unicast` bleiben die /24, mit `s` markiert: Das ist normal, sie werden nicht mehr
  angekündigt.
""",
    """
**Indice 3.** Sur `agg_b`, dans `vtysh`, après `configure terminal` :

```
{conf}
```

Terminez par `end` et `write`.
""": """
**Hinweis 3.** Auf `agg_b`, in `vtysh`, nach `configure terminal`:

```
{conf}
```

Schließen Sie mit `end` und `write` ab.
""",
    """
**Solution.**

{solution}

Les {count} /24 restent dans la table BGP de `agg_b`, marqués `s` (*suppressed*).

Évaluation (bonus) : `agg_aggregate` (4 : `agg_isp` reçoit `{block}` de l'AS {asn}), `agg_specifics`
(2 : il ne reçoit plus aucun des /24 ; compté si `agg_aggregate` l'est).
""": """
**Lösung.**

{solution}

Die {count} /24-Netze bleiben in der BGP-Tabelle von `agg_b`, markiert mit `s` (*suppressed*).

Bewertung (Bonus): `agg_aggregate` (4: `agg_isp` empfängt `{block}` vom AS {asn}), `agg_specifics`
(2: er empfängt keines der /24-Netze mehr; gezählt, wenn `agg_aggregate` gezählt wird).
""",
    "le préfixe agrégé reçu par l'opérateur": "das vom Provider empfangene aggregierte Präfix",
    "plus aucun /24 envoyé": "kein /24 mehr gesendet",
}}
